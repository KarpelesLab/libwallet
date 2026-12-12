//! The KeyTool's Bitcoin-family transaction engine: plan, sign, PSBT and
//! preview transactions whose inputs belong to keys held in memory, by handle.
//!
//! One transaction may spend coins of several held keys — the user's own key
//! next to a one-time key handed over by someone else — each input signed by
//! the key that owns it, with full coin control. Nothing here holds a secret:
//! every signature borrows the key from a [`KeySource`] for the length of one
//! closure call, and a derived secret (a taproot-tweaked key) lives in a
//! [`Zeroizing`] buffer inside that call only.
//!
//! The pieces, in the order a send uses them:
//!
//! 1. [`plan::plan`] turns a [`plan::PlanRequest`] (the candidate coins of
//!    every key, the payments, the change, the fee rate, coin control) into a
//!    [`plan::Plan`]: the exact inputs, outputs and fee. Nothing is signed.
//! 2. [`preview::preview_plan`] (or `preview_tx` / `preview_psbt`) lists what
//!    the user is about to sign, which key signs each input, and warnings.
//! 3. [`sign::sign_plan`] signs that plan as it stands, after checking it
//!    again (fee = inputs − outputs, each input really locked to its key, a
//!    legacy input's amount against its previous transaction).
//! 4. Or [`psbt`]: export the plan as a BIP-174 PSBT, sign what the held keys
//!    can of any PSBT, combine, finalize, extract — co-signing with a third
//!    party, or signing offline.
//! 5. [`online`] fetches coins, previous transactions and fee estimates and
//!    broadcasts, over the same async RPC as the rest of the wallet (native and
//!    browser). Offline, the caller supplies all of that instead.
//!
//! Chains: `bitcoin`, `bitcoin-testnet` (testnet3/4, signet, regtest; alias
//! `testnet`), `litecoin`, `monacoin`, `dogecoin`, `bitcoin-cash`. Zcash has
//! its own transaction format (`crate::zcash`) and is not handled here.
//!
//! JSON shapes are in each type's documentation; plan-level fields are
//! PascalCase (as `Account:prepareTransaction`'s `Transaction`), per-coin and
//! per-output fields lowercase.

// The request routing (KeyTool:* requests) that calls into this engine lands
// in the next stage; until then most of it is reached from the tests only.
#![allow(dead_code)]

pub(crate) mod online;
pub(crate) mod plan;
pub(crate) mod preview;
pub(crate) mod psbt;
pub(crate) mod sign;
#[cfg(test)]
mod tests;

use purecrypto::ec::secp256k1::ecdsa::Secp256k1EcdsaPrivateKey;
use purecrypto::ec::secp256k1::schnorr::tagged_hash;
use purecrypto::hash::{ripemd160, sha256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::KeySource;
use crate::{Error, Result};

pub(crate) fn err(msg: impl Into<String>) -> Error {
    Error::Env(msg.into())
}

// ---------------------------------------------------------------------------
// Chains
// ---------------------------------------------------------------------------

/// What differs between the Bitcoin-family chains this engine signs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Chain {
    /// The chain id as the wallet names it (`bitcoin`, `bitcoin-cash`, …).
    pub id: &'static str,
    /// outscript's network tag, which addresses are parsed and rendered under.
    pub network: &'static str,
    /// Segregated witness (P2WPKH, P2SH-P2WPKH) is deployed.
    pub segwit: bool,
    /// Taproot (P2TR key-path) is deployed.
    pub taproot: bool,
    /// Bitcoin Cash's `SIGHASH_FORKID`: every signature commits to the amount
    /// it spends (a BIP-143-style digest), so no input needs its previous
    /// transaction, and there is neither segwit nor PSBT support.
    pub forkid: bool,
    /// Replace-by-fee is the default for a new transaction.
    pub rbf_default: bool,
    /// How the chain's nodes tell a dust output (see [`Dust`]).
    pub dust: Dust,
}

/// How a chain's reference node defines dust: an output too small to be
/// worth relaying. The values are each node's own defaults (cited below);
/// a node run with `-dustrelayfee` / `-dustlimit` may differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dust {
    /// Bitcoin Core's `GetDustThreshold`: an output is dust when it is worth
    /// less than spending it costs at `rate` sat/kvB (the output plus a
    /// 148-byte input, or a 67-vbyte one for a witness program on a segwit
    /// chain). `rate` is Bitcoin Core's `DUST_RELAY_TX_FEE` (3000), Litecoin
    /// Core's (30 000), Monacoin's (3000); Bitcoin Cash Node multiplies its
    /// 1000 sat/kB by 3 in `GetDustThreshold`, which is the same 3000.
    Relay { rate: u64 },
    /// Dogecoin Core 1.14: flat limits whatever the script. An output below
    /// `soft` (`DEFAULT_DUST_LIMIT`, 0.01 DOGE) makes the transaction owe
    /// `soft` more fee per such output (`GetDogecoinDustFee`), which nothing
    /// here pays; one below `hard` (`DEFAULT_HARD_DUST_LIMIT`, 0.001 DOGE) is
    /// non-standard and not relayed at all. The wallet's change discard
    /// threshold is `soft` too (`DEFAULT_DISCARD_THRESHOLD`).
    Flat { soft: u64, hard: u64 },
}

/// Bitcoin Core `src/policy/policy.h` `DUST_RELAY_TX_FEE` (sat/kvB).
pub(crate) const BITCOIN_DUST_RELAY_FEE: u64 = 3_000;
/// Litecoin Core v0.21.5.8 `src/policy/policy.h` `DUST_RELAY_TX_FEE`.
pub(crate) const LITECOIN_DUST_RELAY_FEE: u64 = 30_000;
/// Dogecoin Core v1.14.9 `src/policy/policy.h`: `DEFAULT_DUST_LIMIT =
/// RECOMMENDED_MIN_TX_FEE = COIN / 100`.
pub(crate) const DOGECOIN_SOFT_DUST: u64 = 1_000_000;
/// Dogecoin Core v1.14.9: `DEFAULT_HARD_DUST_LIMIT = DEFAULT_DUST_LIMIT / 10`.
pub(crate) const DOGECOIN_HARD_DUST: u64 = 100_000;

const RELAY_3000: Dust = Dust::Relay { rate: BITCOIN_DUST_RELAY_FEE };

const CHAINS: &[Chain] = &[
    Chain { id: "bitcoin", network: "bitcoin", segwit: true, taproot: true, forkid: false, rbf_default: true, dust: RELAY_3000 },
    Chain { id: "bitcoin-testnet", network: "bitcoin-testnet", segwit: true, taproot: true, forkid: false, rbf_default: true, dust: RELAY_3000 },
    Chain {
        id: "litecoin",
        network: "litecoin",
        segwit: true,
        taproot: true,
        forkid: false,
        rbf_default: true,
        dust: Dust::Relay { rate: LITECOIN_DUST_RELAY_FEE },
    },
    Chain { id: "monacoin", network: "monacoin", segwit: true, taproot: false, forkid: false, rbf_default: false, dust: RELAY_3000 },
    Chain {
        id: "dogecoin",
        network: "dogecoin",
        segwit: false,
        taproot: false,
        forkid: false,
        rbf_default: false,
        dust: Dust::Flat { soft: DOGECOIN_SOFT_DUST, hard: DOGECOIN_HARD_DUST },
    },
    Chain { id: "bitcoin-cash", network: "bitcoin-cash", segwit: false, taproot: false, forkid: true, rbf_default: false, dust: RELAY_3000 },
];

/// The chain `id` (or one of its aliases: `testnet`, `bitcoincash`).
pub(crate) fn chain(id: &str) -> Result<Chain> {
    let id = match id.trim() {
        "testnet" | "bitcoin-signet" | "signet" | "bitcoin-regtest" | "regtest" => "bitcoin-testnet",
        "bitcoincash" => "bitcoin-cash",
        other => other,
    };
    CHAINS
        .iter()
        .find(|c| c.id == id)
        .copied()
        .ok_or_else(|| err(format!("unsupported chain {id:?}: one of bitcoin, bitcoin-testnet, litecoin, monacoin, dogecoin, bitcoin-cash")))
}

impl Chain {
    /// The scriptPubKey `address` pays to, which must be an address of this
    /// chain (an address of another chain is refused, never auto-detected).
    pub(crate) fn output_script(&self, address: &str) -> Result<Vec<u8>> {
        let out = outscript::address::parse_bitcoin_based_address(self.network, address.trim())
            .map_err(|e| err(format!("{address:?} is not a {} address: {e}", self.id)))?;
        Ok(out.bytes().to_vec())
    }

    /// The address of `script` on this chain, if it has one (an `OP_RETURN`
    /// or a non-standard script has none).
    pub(crate) fn address_of(&self, script: &[u8]) -> Option<String> {
        if script.first() == Some(&0x6a) {
            return None;
        }
        let out = outscript::guess_out(script, None);
        out.address(&[self.network]).ok().filter(|a| !a.is_empty())
    }

    /// Whether an input of `script` can be spent on this chain.
    pub(crate) fn allows(&self, script: ScriptType) -> bool {
        match script {
            ScriptType::P2pkh | ScriptType::P2pkhUncompressed => true,
            ScriptType::P2wpkh | ScriptType::P2shP2wpkh => self.segwit,
            ScriptType::P2tr => self.taproot,
        }
    }

    /// Whether an input of `script` is signed without its signature
    /// committing to the amount, so that amount must be read from the
    /// previous transaction (the rule of `crate::bitcoin::amount_unsigned`).
    pub(crate) fn needs_prev_tx(&self, script: ScriptType) -> bool {
        !script.is_segwit() && !self.forkid
    }

    /// The dust threshold of an output paying `script` on this chain: an
    /// output worth less is not relayed by default (Dogecoin: costs an
    /// extra fee; see [`Dust`]). An `OP_RETURN` output has none.
    pub(crate) fn dust_threshold(&self, script: &[u8]) -> u64 {
        if script.first() == Some(&0x6a) {
            return 0;
        }
        match self.dust {
            Dust::Flat { soft, .. } => soft,
            Dust::Relay { rate } => {
                let len = script.len() as u64;
                let varint = match len {
                    0..=0xfc => 1,
                    0xfd..=0xffff => 3,
                    _ => 5,
                };
                let out_size = 8 + varint + len;
                // the input that would spend it: outpoint, script length,
                // a 107-byte scriptSig (or witness, discounted), sequence
                let spend = if self.segwit && is_witness_program(script) { 32 + 4 + 1 + 107 / 4 + 4 } else { 32 + 4 + 1 + 107 + 4 };
                ((out_size + spend) * rate).div_ceil(1000)
            }
        }
    }

    /// The smallest change (and "max" output) this engine makes an output:
    /// more than this, or it is left to the fee. The wallet's 546 satoshi
    /// ([`crate::bitcoin::DUST_SATS`]), raised to the chain's dust threshold
    /// for `script` where that is higher (Litecoin's, Dogecoin's), so a
    /// transaction never carries an output its nodes would refuse. On
    /// Bitcoin every standard script's threshold is at most 546 (P2PKH's),
    /// so nothing changes there.
    pub(crate) fn change_floor(&self, script: &[u8]) -> u64 {
        crate::bitcoin::DUST_SATS.max(self.dust_threshold(script))
    }
}

/// Bitcoin Core's `IsWitnessProgram`: a version opcode (OP_0, OP_1..OP_16)
/// then one push of 2 to 40 bytes, and nothing else.
fn is_witness_program(script: &[u8]) -> bool {
    (4..=42).contains(&script.len())
        && matches!(script[0], 0x00 | 0x51..=0x60)
        && script[1] as usize + 2 == script.len()
}

// ---------------------------------------------------------------------------
// Script types
// ---------------------------------------------------------------------------

/// How an input's output is locked — what this engine can sign. As JSON:
/// `"p2pkh"`, `"p2pkh-uncompressed"` (alias `"p2pukh"`, an old key's
/// uncompressed form), `"p2wpkh"`, `"p2sh-p2wpkh"` (alias `"p2sh:p2wpkh"`),
/// `"p2tr"` (key path; BIP-86 unless the input names a `tap_merkle_root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum ScriptType {
    #[serde(rename = "p2pkh")]
    P2pkh,
    #[serde(rename = "p2pkh-uncompressed", alias = "p2pukh")]
    P2pkhUncompressed,
    #[serde(rename = "p2wpkh")]
    P2wpkh,
    #[serde(rename = "p2sh-p2wpkh", alias = "p2sh:p2wpkh")]
    P2shP2wpkh,
    #[serde(rename = "p2tr")]
    P2tr,
}

pub(crate) const ALL_SCRIPT_TYPES: [ScriptType; 5] =
    [ScriptType::P2wpkh, ScriptType::P2tr, ScriptType::P2shP2wpkh, ScriptType::P2pkh, ScriptType::P2pkhUncompressed];

impl ScriptType {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "p2pkh",
            ScriptType::P2pkhUncompressed => "p2pkh-uncompressed",
            ScriptType::P2wpkh => "p2wpkh",
            ScriptType::P2shP2wpkh => "p2sh-p2wpkh",
            ScriptType::P2tr => "p2tr",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        serde_json::from_value(serde_json::Value::String(s.trim().to_ascii_lowercase()))
            .map_err(|_| err(format!("unknown script type {s:?}: p2pkh, p2pkh-uncompressed, p2wpkh, p2sh-p2wpkh or p2tr")))
    }

    /// Spent with a witness (segwit v0 or taproot).
    pub(crate) fn is_segwit(self) -> bool {
        matches!(self, ScriptType::P2wpkh | ScriptType::P2shP2wpkh | ScriptType::P2tr)
    }

    /// The scriptPubKey of `pubkey` (compressed SEC1) under this type. For
    /// P2TR, `pubkey` is the internal key and the output key commits to
    /// `merkle_root` (`None`: no script tree, BIP-86).
    pub(crate) fn script_pubkey(self, pubkey: &[u8; 33], merkle_root: Option<&[u8; 32]>) -> Result<Vec<u8>> {
        Ok(match self {
            ScriptType::P2pkh => p2pkh_script(&hash160(pubkey)),
            ScriptType::P2pkhUncompressed => p2pkh_script(&hash160(&uncompressed(pubkey)?)),
            ScriptType::P2wpkh => p2wpkh_program(&hash160(pubkey)),
            ScriptType::P2shP2wpkh => {
                let redeem = p2wpkh_program(&hash160(pubkey));
                let mut s = vec![0xa9, 0x14];
                s.extend_from_slice(&hash160(&redeem));
                s.push(0x87);
                s
            }
            ScriptType::P2tr => {
                let (output_key, _) = taproot_output_key(pubkey, merkle_root)?;
                let mut s = vec![0x51, 0x20];
                s.extend_from_slice(&output_key);
                s
            }
        })
    }

    /// The weight (WU) this input adds to a transaction, with the largest
    /// signature it can carry (a 72-byte DER ECDSA signature with its hash
    /// type; a 64-byte Schnorr one, 65 with a non-default hash type). An
    /// input without a witness in a segwit transaction also takes the one
    /// witness byte saying so: see [`tx_weight`].
    pub(crate) fn input_weight(self, taproot_hash_type_byte: bool) -> u64 {
        // outpoint 36 + sequence 4 = 40 bytes around the scriptSig
        const SIG: u64 = 72; // DER, low-S, high-R worst case, + hash type
        match self {
            // scriptSig: push(sig) push(33-byte key) = 1+72+1+33 = 107
            ScriptType::P2pkh => 4 * (40 + 1 + 1 + SIG + 1 + 33),
            // scriptSig: push(sig) push(65-byte key) = 1+72+1+65 = 139
            ScriptType::P2pkhUncompressed => 4 * (40 + 1 + 1 + SIG + 1 + 65),
            // empty scriptSig; witness: count, sig, key
            ScriptType::P2wpkh => 4 * (40 + 1) + 1 + 1 + SIG + 1 + 33,
            // scriptSig pushes the 22-byte program: 23 bytes
            ScriptType::P2shP2wpkh => 4 * (40 + 1 + 23) + 1 + 1 + SIG + 1 + 33,
            ScriptType::P2tr => 4 * (40 + 1) + 1 + 1 + 64 + u64::from(taproot_hash_type_byte),
        }
    }
}

/// `OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG`, also the BIP-143
/// scriptCode of a P2WPKH spend.
pub(crate) fn p2pkh_script(h: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(h);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// The segwit v0 key-hash program `0 <h>`.
pub(crate) fn p2wpkh_program(h: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(h);
    s
}

pub(crate) fn hash160(data: &[u8]) -> [u8; 20] {
    ripemd160(&sha256(data))
}

/// The uncompressed SEC1 form of a compressed public key.
pub(crate) fn uncompressed(pubkey: &[u8; 33]) -> Result<[u8; 65]> {
    let p = purecrypto::ec::secp256k1::AffinePoint::from_sec1(pubkey).map_err(|_| err("invalid public key"))?;
    Ok(p.to_sec1_uncompressed())
}

/// The BIP-341 output key of internal key `pubkey` committing to
/// `merkle_root` (none: BIP-86), with the parity of its Y.
pub(crate) fn taproot_output_key(pubkey: &[u8; 33], merkle_root: Option<&[u8; 32]>) -> Result<([u8; 32], bool)> {
    let internal: [u8; 32] = pubkey[1..].try_into().map_err(|_| err("invalid public key"))?;
    let tweak = tap_tweak(&internal, merkle_root);
    purecrypto::ec::secp256k1::xonly_tweak_add(&internal, &tweak).map_err(|_| err("taproot tweak failed"))
}

/// `TapTweak(P || merkle_root)`, the merkle root left out for a key-only output.
pub(crate) fn tap_tweak(internal_xonly: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> [u8; 32] {
    match merkle_root {
        Some(root) => tagged_hash("TapTweak", &[internal_xonly, root]),
        None => tagged_hash("TapTweak", &[internal_xonly]),
    }
}

/// The weight of a transaction of these inputs (script type, and whether a
/// taproot signature carries a hash-type byte) and outputs (scriptPubKeys).
pub(crate) fn tx_weight(inputs: &[(ScriptType, bool)], output_scripts: &[&[u8]]) -> u64 {
    let varint = |n: usize| -> u64 {
        match n {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            _ => 5,
        }
    };
    // version, locktime, input and output counts
    let mut weight = 4 * (4 + 4 + varint(inputs.len()) + varint(output_scripts.len()));
    for s in output_scripts {
        weight += 4 * (8 + varint(s.len()) + s.len() as u64);
    }
    for (t, flag) in inputs {
        weight += t.input_weight(*flag);
    }
    if inputs.iter().any(|(t, _)| t.is_segwit()) {
        // the marker and flag bytes, and an empty witness for each legacy input
        weight += 2 + inputs.iter().filter(|(t, _)| !t.is_segwit()).count() as u64;
    }
    weight
}

pub(crate) fn vsize_of(weight: u64) -> u64 {
    weight.div_ceil(4)
}

// ---------------------------------------------------------------------------
// Hash types
// ---------------------------------------------------------------------------

/// A signature hash type, as JSON a string: `"DEFAULT"` (taproot only, the
/// default there), `"ALL"` (the default elsewhere), `"NONE"`, `"SINGLE"`,
/// each but DEFAULT optionally `"|ANYONECANPAY"`; or the number. Bitcoin
/// Cash's FORKID bit is added by the signer, never written here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Sighash(pub u8);

pub(crate) const SIGHASH_DEFAULT: u8 = 0x00;
pub(crate) const SIGHASH_ALL: u8 = 0x01;
pub(crate) const SIGHASH_NONE: u8 = 0x02;
pub(crate) const SIGHASH_SINGLE: u8 = 0x03;
pub(crate) const SIGHASH_ANYONECANPAY: u8 = 0x80;
pub(crate) const SIGHASH_FORKID: u8 = 0x40;

impl Sighash {
    pub(crate) fn name(self) -> String {
        let base = match self.0 & 0x1f {
            0 if self.0 == 0 => "DEFAULT",
            1 => "ALL",
            2 => "NONE",
            3 => "SINGLE",
            _ => return format!("{}", self.0),
        };
        if self.0 & SIGHASH_ANYONECANPAY != 0 {
            format!("{base}|ANYONECANPAY")
        } else {
            base.to_owned()
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        let s = s.trim().to_ascii_uppercase().replace("SIGHASH_", "");
        if let Ok(n) = s.parse::<u8>() {
            return Ok(Sighash(n));
        }
        let (base, acp) = match s.split_once('|') {
            Some((b, "ANYONECANPAY")) => (b, true),
            Some(_) => return Err(err(format!("unknown sighash type {s:?}"))),
            None => (s.as_str(), false),
        };
        let v = match base {
            "DEFAULT" if !acp => SIGHASH_DEFAULT,
            "ALL" => SIGHASH_ALL,
            "NONE" => SIGHASH_NONE,
            "SINGLE" => SIGHASH_SINGLE,
            _ => return Err(err(format!("unknown sighash type {s:?}"))),
        };
        Ok(Sighash(if acp { v | SIGHASH_ANYONECANPAY } else { v }))
    }

    /// The default for an input of `script`.
    pub(crate) fn default_for(script: ScriptType) -> Self {
        Sighash(if script == ScriptType::P2tr { SIGHASH_DEFAULT } else { SIGHASH_ALL })
    }

    /// Whether `script` can be signed with this type.
    pub(crate) fn valid_for(self, script: ScriptType) -> bool {
        match self.0 {
            SIGHASH_DEFAULT => script == ScriptType::P2tr,
            0x01..=0x03 | 0x81..=0x83 => true,
            _ => false,
        }
    }

    /// Commits to every input and output (DEFAULT, ALL).
    pub(crate) fn is_whole_tx(self) -> bool {
        matches!(self.0, SIGHASH_DEFAULT | SIGHASH_ALL)
    }

    pub(crate) fn is_single(self) -> bool {
        self.0 & 0x1f == SIGHASH_SINGLE
    }
}

impl Serialize for Sighash {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.name())
    }
}

impl<'de> Deserialize<'de> for Sighash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) => Sighash::parse(&s).map_err(serde::de::Error::custom),
            serde_json::Value::Number(n) => n
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .map(Sighash)
                .ok_or_else(|| serde::de::Error::custom("sighash type is a byte")),
            _ => Err(serde::de::Error::custom("sighash type: a name (\"ALL\", \"NONE|ANYONECANPAY\", …) or a number")),
        }
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// The compressed public key of held key `handle`: the one the
/// [`KeySource`] knows (a watch-only key's), else computed inside its loan
/// (only the public key leaves it).
pub(crate) fn pubkey_of(keys: &dyn KeySource, handle: &str) -> Result<[u8; 33]> {
    if let Some(p) = keys.secp256k1_public(handle) {
        return Ok(p);
    }
    let mut out = None;
    keys.with_secp256k1(handle, &mut |secret| {
        let sk = Secp256k1EcdsaPrivateKey::from_bytes(secret).map_err(|_| "not a valid secp256k1 secret".to_owned())?;
        out = Some(sk.public_key().to_sec1_compressed());
        Ok(())
    })
    .map_err(|e| err(format!("key {handle:?}: {e}")))?;
    out.ok_or_else(|| err(format!("key {handle:?}: no public key")))
}

/// Find the script type under which `pubkey` locks `script_pubkey` (for P2TR,
/// a BIP-86 output, or one committing to `merkle_root`).
pub(crate) fn script_type_of(pubkey: &[u8; 33], script_pubkey: &[u8], merkle_root: Option<&[u8; 32]>) -> Option<ScriptType> {
    ALL_SCRIPT_TYPES.into_iter().find(|t| {
        let root = if *t == ScriptType::P2tr { merkle_root } else { None };
        t.script_pubkey(pubkey, root).is_ok_and(|s| s == script_pubkey)
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err("hex expected"));
    }
    Ok((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0)).collect())
}

pub(crate) fn unhex32(s: &str) -> Result<[u8; 32]> {
    unhex(s)?.try_into().map_err(|_| err("32 bytes of hex expected"))
}

pub(crate) fn unhex_pubkey(s: &str) -> Result<[u8; 33]> {
    let b: [u8; 33] = unhex(s)?.try_into().map_err(|_| err("a 33-byte compressed public key expected"))?;
    purecrypto::ec::secp256k1::AffinePoint::from_sec1(&b).map_err(|_| err("invalid public key"))?;
    Ok(b)
}

/// `"<txid>:<vout>"` → (display-order txid, vout).
pub(crate) fn parse_txo(txo: &str) -> Result<([u8; 32], u32)> {
    crate::bitcoin::parse_txo_ref(txo.trim())
}

pub(crate) fn txo_string(txid: &[u8; 32], vout: u32) -> String {
    format!("{}:{vout}", hex(txid))
}

/// An amount in satoshi as JSON: a number or a string of digits.
pub(crate) fn de_sats<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| serde::de::Error::custom("satoshi amount: a non-negative integer")),
        serde_json::Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(serde::de::Error::custom)
        }
        _ => Err(serde::de::Error::custom("satoshi amount: an integer or a string of digits")),
    }
}
