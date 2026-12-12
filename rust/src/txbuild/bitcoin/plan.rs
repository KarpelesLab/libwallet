//! Planning: from the coins of every held key and what is to be paid, choose
//! the inputs, work out the fee for the exact script types spent, and lay out
//! the outputs — the [`Plan`] the user reviews and then signs as it stands.
//!
//! # `PlanRequest` (JSON in)
//!
//! ```json
//! { "ChainId": "bitcoin",
//!   "UTXOs": [ { "txo": "<txid>:<vout>", "amount_sats": 50000, "key": "<handle>",
//!                "script": "p2wpkh", "address": "bc1q…", "height": 812345 }, … ],
//!   "Inputs": ["<txid>:<vout>"], "Exclude": [], "ConfirmedOnly": false,
//!   "Outputs": [ { "address": "bc1p…", "amount": 30000 },
//!                { "address": "bc1q…", "amount": "max" },
//!                { "text": "hello" } ],
//!   "Change": { "key": "<handle>", "script": "p2tr" },
//!   "FeeRate": 2.5,
//!   "Version": 2, "Locktime": 0, "RBF": true,
//!   "PrevTxs": { "<txid>": "<raw tx hex>" } }
//! ```
//!
//! - `UTXOs`: the candidate coins, of any number of held keys. Each names the
//!   `key` (KeySource handle) that signs it and how it is locked: `script`,
//!   and/or `address` / `script_pubkey` (hex) — the type is then found by
//!   matching the key's scripts, and a given type must match. Optional per
//!   coin: whether it is confirmed — `height` (0 or less = unconfirmed, as
//!   nodes report a mempool coin), `confirmations` (0 = unconfirmed, as
//!   explorers report it) or `confirmed` (a boolean); left out, it is
//!   unknown, and stays so (never taken for confirmed); given twice, they
//!   must agree —, `sequence`, `sighash` (advanced, see
//!   [`Sighash`]), `tap_merkle_root` (hex: a key-path spend of a P2TR output
//!   that also commits to a script tree), `prev_tx` (raw hex), `bip32`
//!   (`{fingerprint, path}`, written into an exported PSBT).
//! - Coin control, as `Account:prepareTransaction`: `Inputs` spends exactly
//!   these coins (in this order) and no other; `Exclude` never spends these;
//!   `ConfirmedOnly` skips every coin not known to be confirmed (an unknown
//!   one too). Otherwise coins are chosen
//!   largest first until the payments and the fee are covered.
//! - `Outputs`: payments `{address, amount}` (satoshi), at most one of them
//!   `"amount": "max"` (everything left after the other outputs and the fee,
//!   all the eligible coins spent, no change), and at most one `OP_RETURN`:
//!   `{text}` or `{data: hex}`, 80 bytes at most.
//! - `Change`: where what is left goes — `{"key", "script"}` (a held key's
//!   address of that type), `{"address"}` or a bare address string (anything
//!   of this chain), or `"none"` (no change output: the rest is fee). Absent:
//!   back to the first input's address. A change of 546 satoshi or less is
//!   never made an output (left to the fee), as in the wallet's own sends,
//!   nor one below the chain's dust threshold for its script where that is
//!   higher ([`Chain::change_floor`]: Litecoin 2940 to 5460 satoshi by
//!   script, Dogecoin 0.01 DOGE). The same floor bounds a `"max"` output.
//! - Fee: `FeeRate` in sat/vB (decimals allowed), or `Fee`, an absolute fee
//!   in satoshi (a change too small to be an output is then added to it).
//!   Sizes are computed per script type with the largest signature each can
//!   carry, so the rate paid is never below the one asked: the signed
//!   transaction is at most a byte per ECDSA signature smaller than planned,
//!   and exactly as planned when every input is taproot.
//! - `Version` (2), `Locktime` (0), `RBF` (on for bitcoin, testnet and
//!   litecoin: sequence 0xfffffffd; off: 0xffffffff, or 0xfffffffe with a
//!   locktime).
//! - `PrevTxs`: previous transactions by txid, as `Transaction.PrevTxs` in
//!   the account sends. A legacy (non-segwit, non-FORKID) input is signed
//!   only once its previous transaction shows its amount and script.
//!
//! # `Plan` (JSON out, and in for signing / PSBT / preview)
//!
//! ```json
//! { "ChainId": "bitcoin", "Version": 2, "Locktime": 0,
//!   "Inputs": [ { "txo": "<txid>:0", "amount_sats": 50000, "key": "<handle>",
//!                 "pubkey": "02…", "script": "p2wpkh", "script_pubkey": "0014…",
//!                 "address": "bc1q…", "sequence": 4294967293, "sighash": "ALL",
//!                 "height": 812345, "confirmed": true } ],
//!   "Outputs": [ { "address": "bc1p…", "script_pubkey": "5120…", "amount": 30000, "kind": "payment" },
//!                { "address": "bc1p…", "script_pubkey": "5120…", "amount": 19800, "kind": "change", "key": "<handle>" },
//!                { "script_pubkey": "6a0568656c6c6f", "amount": 0, "kind": "data", "text": "hello" } ],
//!   "Fee": 200, "FeeRate": 1.43, "VSize": 140, "Weight": 557,
//!   "PrevTxs": { "<txid>": "<raw hex>" } }
//! ```
//!
//! `Fee` must equal the inputs less the outputs: a plan edited after it was
//! shown is refused. `FeeRate`, `VSize` and `Weight` are the estimate (the
//! signed transaction is at most this large). A host may also write a `Plan`
//! by hand; `script_pubkey` of an output may then be left out (taken from its
//! `address`), and an input's `sighash` defaults to ALL (DEFAULT for P2TR).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Deserializer, Serialize};

use super::{
    chain, de_sats, err, hex, parse_txo, pubkey_of, script_type_of, tx_weight, unhex, unhex32, unhex_pubkey, vsize_of, Chain,
    ScriptType, Sighash,
};
use crate::bitcoin::{PrevTxs, MAX_MEMO_BYTES};
use crate::txbuild::KeySource;
use crate::Result;

/// Fee rates above this (sat/vB) are refused as a typo.
pub(crate) const MAX_FEE_RATE: f64 = 100_000.0;

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// A BIP-32 origin of an input's key: written into an exported PSBT so a
/// hardware or watch-only wallet can find the key. `fingerprint` is 8 hex
/// digits, `path` like `m/84'/0'/0'/0/1` (`h` also marks hardened).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Bip32Origin {
    pub fingerprint: String,
    pub path: String,
}

impl Bip32Origin {
    pub(crate) fn parse(&self) -> Result<([u8; 4], Vec<u32>)> {
        let fp: [u8; 4] = unhex(&self.fingerprint)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| err("bip32.fingerprint: 8 hex digits expected"))?;
        let mut path = Vec::new();
        let rest = self.path.trim();
        let rest = rest.strip_prefix('m').unwrap_or(rest);
        for part in rest.split('/').filter(|p| !p.is_empty()) {
            let (num, hardened) = match part.strip_suffix(['\'', 'h', 'H']) {
                Some(n) => (n, true),
                None => (part, false),
            };
            let n: u32 = num.parse().map_err(|_| err(format!("bip32.path: bad step {part:?}")))?;
            if n >= 0x8000_0000 {
                return Err(err(format!("bip32.path: step {part:?} out of range")));
            }
            path.push(if hardened { n | 0x8000_0000 } else { n });
        }
        Ok((fp, path))
    }
}

/// A coin a held key can spend (see the module docs for the JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Coin {
    pub txo: String,
    #[serde(alias = "amount", deserialize_with = "de_sats")]
    pub amount_sats: u64,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_pubkey: Option<String>,
    /// The block it confirmed in; 0 or less: unconfirmed. None: unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
    /// How many confirmations it has (0: unconfirmed). None: unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<u64>,
    /// Whether it is confirmed, said outright. None: unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sighash: Option<Sighash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_tx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bip32: Option<Bip32Origin>,
}

impl Coin {
    /// Whether this coin is confirmed, from whichever of `confirmed`,
    /// `confirmations` and `height` it carries (`None`: none of them, so
    /// unknown). Ones that disagree are refused.
    pub(crate) fn confirmation(&self) -> Result<Option<bool>> {
        let said = [self.confirmed, self.confirmations.map(|n| n > 0), self.height.map(|h| h > 0)];
        let mut known = said.into_iter().flatten();
        let first = known.next();
        if let Some(f) = first {
            if known.any(|k| k != f) {
                return Err(err(format!("coin {}: its confirmed / confirmations / height disagree", self.txo)));
            }
        }
        Ok(first)
    }
}

/// Whether a plan input is confirmed: `confirmed`, else from `height`.
pub(crate) fn confirmation_of(confirmed: Option<bool>, height: Option<i64>) -> Option<bool> {
    confirmed.or(height.map(|h| h > 0))
}

/// An output amount: satoshi, or `"max"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AmountSpec {
    Sats(u64),
    Max,
}

impl<'de> Deserialize<'de> for AmountSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) if s.trim().eq_ignore_ascii_case("max") => Ok(AmountSpec::Max),
            v => de_sats(v).map(AmountSpec::Sats).map_err(serde::de::Error::custom),
        }
    }
}

impl Serialize for AmountSpec {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            AmountSpec::Sats(n) => s.serialize_u64(*n),
            AmountSpec::Max => s.serialize_str("max"),
        }
    }
}

/// One entry of `Outputs`: a payment `{address, amount}` or an `OP_RETURN`
/// `{text}` / `{data}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct OutputSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<AmountSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Where the change goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChangeSpec {
    /// No change output: what is left is fee.
    None,
    /// Any address of the chain.
    Address(String),
    /// The `script`-type address of held key `key`.
    Key { key: String, script: ScriptType },
}

impl<'de> Deserialize<'de> for ChangeSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error as _;
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::Null => Ok(ChangeSpec::None),
            serde_json::Value::String(s) if s.trim().eq_ignore_ascii_case("none") => Ok(ChangeSpec::None),
            serde_json::Value::String(s) => Ok(ChangeSpec::Address(s)),
            serde_json::Value::Object(m) => {
                if let Some(a) = m.get("address").and_then(|a| a.as_str()) {
                    return Ok(ChangeSpec::Address(a.to_owned()));
                }
                let key = m.get("key").and_then(|k| k.as_str()).ok_or_else(|| D::Error::custom("Change: {address} or {key, script}"))?;
                let script = m.get("script").and_then(|k| k.as_str()).ok_or_else(|| D::Error::custom("Change.script required with Change.key"))?;
                let script = ScriptType::parse(script).map_err(|e| D::Error::custom(e.to_string()))?;
                Ok(ChangeSpec::Key { key: key.to_owned(), script })
            }
            _ => Err(D::Error::custom("Change: \"none\", an address, {address} or {key, script}")),
        }
    }
}

fn de_opt_sats<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<u64>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(None),
        v => de_sats(v).map(Some).map_err(serde::de::Error::custom),
    }
}

/// What to pay and from which coins (see the module docs for the JSON).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct PlanRequest {
    pub chain_id: String,
    #[serde(rename = "UTXOs", alias = "Utxos", alias = "Coins", default)]
    pub utxos: Vec<Coin>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub confirmed_only: bool,
    #[serde(default)]
    pub outputs: Vec<OutputSpec>,
    #[serde(default)]
    pub change: Option<ChangeSpec>,
    #[serde(default)]
    pub fee_rate: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_sats")]
    pub fee: Option<u64>,
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub locktime: Option<u32>,
    #[serde(default, rename = "RBF", alias = "Rbf")]
    pub rbf: Option<bool>,
    #[serde(default)]
    pub prev_txs: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// What an output is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OutputKind {
    #[default]
    Payment,
    Change,
    Data,
}

/// An input of a [`Plan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlanInput {
    pub txo: String,
    #[serde(alias = "amount", deserialize_with = "de_sats")]
    pub amount_sats: u64,
    pub key: String,
    /// The compressed public key; empty for a watch-only *address* (its key
    /// isn't known: the input is planned from its script alone).
    #[serde(default)]
    pub pubkey: String,
    pub script: ScriptType,
    pub script_pubkey: String,
    #[serde(default)]
    pub address: String,
    pub sequence: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sighash: Option<Sighash>,
    /// As the coin's: 0 or less unconfirmed; absent unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
    /// Whether the coin is confirmed (absent: unknown; then `height` says).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bip32: Option<Bip32Origin>,
}

/// An output of a [`Plan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlanOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default)]
    pub script_pubkey: String,
    #[serde(deserialize_with = "de_sats")]
    pub amount: u64,
    #[serde(default)]
    pub kind: OutputKind,
    /// The held key this output pays (change to a held key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The text of a data output, when it is UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// An unsigned transaction, complete (see the module docs for the JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Plan {
    pub chain_id: String,
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub locktime: u32,
    pub inputs: Vec<PlanInput>,
    pub outputs: Vec<PlanOutput>,
    #[serde(deserialize_with = "de_sats")]
    pub fee: u64,
    #[serde(default)]
    pub fee_rate: f64,
    #[serde(default, rename = "VSize")]
    pub vsize: u64,
    #[serde(default)]
    pub weight: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prev_txs: BTreeMap<String, String>,
}

fn default_version() -> u32 {
    2
}

/// A [`Plan`] checked and decoded, as signing, PSBT export and the preview
/// use it.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub chain: Chain,
    pub version: u32,
    pub locktime: u32,
    pub inputs: Vec<RInput>,
    pub outputs: Vec<ROutput>,
    pub fee: u64,
    pub prev_txs: PrevTxs,
}

#[derive(Debug, Clone)]
pub(crate) struct RInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub amount: u64,
    pub key: String,
    /// `None`: a watch-only address's input (see [`address_only_type`]).
    pub pubkey: Option<[u8; 33]>,
    pub script: ScriptType,
    pub script_pubkey: Vec<u8>,
    pub address: Option<String>,
    pub sequence: u32,
    pub sighash: Sighash,
    pub merkle_root: Option<[u8; 32]>,
    pub bip32: Option<([u8; 4], Vec<u32>)>,
    pub height: Option<i64>,
    /// Confirmed, unconfirmed, or unknown (`None`).
    pub confirmed: Option<bool>,
}

#[derive(Debug, Clone)]
pub(crate) struct ROutput {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
    pub kind: OutputKind,
    pub address: Option<String>,
    pub key: Option<String>,
}

impl Resolved {
    pub(crate) fn total_in(&self) -> u64 {
        self.inputs.iter().map(|i| i.amount).sum()
    }
    pub(crate) fn total_out(&self) -> u64 {
        self.outputs.iter().map(|o| o.amount).sum()
    }
    /// The estimated weight of the signed transaction.
    pub(crate) fn weight(&self) -> u64 {
        let ins: Vec<(ScriptType, bool)> = self.inputs.iter().map(|i| (i.script, i.sighash.0 != 0)).collect();
        let outs: Vec<&[u8]> = self.outputs.iter().map(|o| o.script_pubkey.as_slice()).collect();
        tx_weight(&ins, &outs)
    }
}

/// Read `PrevTxs` (`{txid: raw hex}`); nothing in it is trusted until checked
/// against its txid when used.
pub(crate) fn prev_txs_of(map: &BTreeMap<String, String>) -> Result<PrevTxs> {
    let mut out = PrevTxs::new();
    for (txid, raw) in map {
        let raw = unhex(raw).map_err(|_| err(format!("PrevTxs.{txid}: raw transaction hex expected")))?;
        out.insert(txid.trim().to_ascii_lowercase(), raw);
    }
    Ok(out)
}

/// The OP_RETURN script carrying `data` (1 to 80 bytes), as the wallet's memo.
pub(crate) fn op_return_script(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_MEMO_BYTES {
        return Err(err(format!("an OP_RETURN output carries 1 to {MAX_MEMO_BYTES} bytes, not {}", data.len())));
    }
    let mut script = vec![0x6a];
    if data.len() > 75 {
        script.push(0x4c);
    }
    script.push(data.len() as u8);
    script.extend_from_slice(data);
    Ok(script)
}

/// The data an `OP_RETURN <push>` script carries.
pub(crate) fn op_return_data(script: &[u8]) -> Option<&[u8]> {
    match script {
        [0x6a, 0x4c, n, rest @ ..] if rest.len() == *n as usize => Some(rest),
        [0x6a, n, rest @ ..] if (1..=75).contains(n) && rest.len() == *n as usize => Some(rest),
        _ => None,
    }
}

impl Plan {
    /// Check the plan and decode it. Does not touch keys or previous
    /// transactions; signing checks those too.
    pub(crate) fn resolve(&self) -> Result<Resolved> {
        let chain = chain(&self.chain_id)?;
        if self.inputs.is_empty() {
            return Err(err("the plan has no input"));
        }
        if self.outputs.is_empty() {
            return Err(err("the plan has no output"));
        }
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for i in &self.inputs {
            let (txid, vout) = parse_txo(&i.txo)?;
            if inputs.iter().any(|r: &RInput| r.txid == txid && r.vout == vout) {
                return Err(err(format!("{} is spent twice", i.txo)));
            }
            let what = |m: &str| err(format!("input {}: {m}", i.txo));
            if !chain.allows(i.script) {
                return Err(what(&format!("{} outputs are not spendable on {}", i.script.name(), chain.id)));
            }
            if i.amount_sats == 0 {
                return Err(what("no amount"));
            }
            let pubkey = if i.pubkey.trim().is_empty() { None } else { Some(unhex_pubkey(&i.pubkey).map_err(|e| what(&e.to_string()))?) };
            let merkle_root = match &i.tap_merkle_root {
                Some(r) if i.script == ScriptType::P2tr => Some(unhex32(r).map_err(|_| what("tap_merkle_root: 32 bytes of hex expected"))?),
                Some(_) => return Err(what("tap_merkle_root is for p2tr inputs")),
                None => None,
            };
            let script_pubkey = unhex(&i.script_pubkey).map_err(|_| what("script_pubkey: hex expected"))?;
            match &pubkey {
                Some(pk) => {
                    if i.script.script_pubkey(pk, merkle_root.as_ref())? != script_pubkey {
                        return Err(what(&format!("its output is not locked to key {:?} as {}", i.key, i.script.name())));
                    }
                }
                None => {
                    check_address_only(i.script, &script_pubkey).map_err(|e| what(&e))?;
                    if merkle_root.is_some() || i.bip32.is_some() {
                        return Err(what("tap_merkle_root and bip32 need the input's public key"));
                    }
                }
            }
            let address = if i.address.trim().is_empty() {
                chain.address_of(&script_pubkey)
            } else {
                if chain.output_script(&i.address)? != script_pubkey {
                    return Err(what("its address is not its script_pubkey"));
                }
                Some(i.address.trim().to_owned())
            };
            let sighash = i.sighash.unwrap_or(Sighash::default_for(i.script));
            if !sighash.valid_for(i.script) {
                return Err(what(&format!("sighash {} cannot sign a {} input", sighash.name(), i.script.name())));
            }
            if chain.forkid && sighash.0 == 0 {
                return Err(what("bitcoin-cash signatures have a hash type"));
            }
            if sighash.is_single() && inputs.len() >= self.outputs.len() {
                return Err(what("SINGLE signs the output of the same index, and there is none"));
            }
            inputs.push(RInput {
                txid,
                vout,
                amount: i.amount_sats,
                key: i.key.clone(),
                pubkey,
                script: i.script,
                script_pubkey,
                address,
                sequence: i.sequence,
                sighash,
                merkle_root,
                bip32: i.bip32.as_ref().map(Bip32Origin::parse).transpose()?,
                height: i.height,
                confirmed: confirmation_of(i.confirmed, i.height),
            });
        }
        let mut outputs = Vec::with_capacity(self.outputs.len());
        let mut data_outputs = 0;
        for (n, o) in self.outputs.iter().enumerate() {
            let what = |m: &str| err(format!("output {n}: {m}"));
            let script = if o.script_pubkey.trim().is_empty() {
                let address = o.address.as_deref().ok_or_else(|| what("address or script_pubkey required"))?;
                chain.output_script(address)?
            } else {
                unhex(&o.script_pubkey).map_err(|_| what("script_pubkey: hex expected"))?
            };
            let address = match &o.address {
                Some(a) if !a.trim().is_empty() => {
                    if chain.output_script(a)? != script {
                        return Err(what("its address is not its script_pubkey"));
                    }
                    Some(a.trim().to_owned())
                }
                _ => chain.address_of(&script),
            };
            let is_data = script.first() == Some(&0x6a);
            if is_data != (o.kind == OutputKind::Data) {
                return Err(what("an OP_RETURN output is the data kind, and only it"));
            }
            if is_data {
                data_outputs += 1;
                if o.amount != 0 {
                    return Err(what("a data output carries no amount"));
                }
                op_return_data(&script).ok_or_else(|| what("not a single-push OP_RETURN"))?;
            } else {
                if o.amount == 0 {
                    return Err(what("no amount"));
                }
                if address.is_none() {
                    return Err(what(&format!("not a standard {} output", chain.id)));
                }
            }
            outputs.push(ROutput { amount: o.amount, script_pubkey: script, kind: o.kind, address, key: o.key.clone() });
        }
        if data_outputs > 1 {
            return Err(err("at most one OP_RETURN output"));
        }
        let total_in = inputs.iter().try_fold(0u64, |s, i| s.checked_add(i.amount)).ok_or_else(|| err("input total overflows"))?;
        let total_out = outputs.iter().try_fold(0u64, |s, o| s.checked_add(o.amount)).ok_or_else(|| err("output total overflows"))?;
        let fee = total_in.checked_sub(total_out).ok_or_else(|| err(format!("the outputs ({total_out}) exceed the inputs ({total_in})")))?;
        if fee != self.fee {
            return Err(err(format!(
                "Fee is {} but the inputs less the outputs are {fee}: the plan changed after it was made, refusing",
                self.fee
            )));
        }
        Ok(Resolved {
            chain,
            version: self.version,
            locktime: self.locktime,
            inputs,
            outputs,
            fee,
            prev_txs: prev_txs_of(&self.prev_txs)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// A coin with its lock worked out.
#[derive(Debug, Clone)]
struct Candidate {
    coin: Coin,
    /// `None`: a watch-only address's coin.
    pubkey: Option<[u8; 33]>,
    script: ScriptType,
    script_pubkey: Vec<u8>,
    address: Option<String>,
    sighash: Sighash,
    confirmed: Option<bool>,
}

impl Candidate {
    fn weight_key(&self) -> (ScriptType, bool) {
        (self.script, self.sighash.0 != 0)
    }
}

enum FeeMode {
    /// milli-satoshi per vbyte
    Rate(u64),
    Absolute(u64),
}

impl FeeMode {
    fn fee(&self, weight: u64) -> Result<u64> {
        match self {
            FeeMode::Rate(msat) => vsize_of(weight)
                .checked_mul(*msat)
                .map(|m| m.div_ceil(1000))
                .ok_or_else(|| err("fee overflows")),
            FeeMode::Absolute(f) => Ok(*f),
        }
    }
}

/// Keys' public keys, each asked of the KeySource once.
struct Pubkeys<'a> {
    keys: &'a dyn KeySource,
    cache: HashMap<String, [u8; 33]>,
}

impl Pubkeys<'_> {
    fn get(&mut self, handle: &str) -> Result<[u8; 33]> {
        if let Some(p) = self.cache.get(handle) {
            return Ok(*p);
        }
        let p = pubkey_of(self.keys, handle)?;
        self.cache.insert(handle.to_owned(), p);
        Ok(p)
    }
}

/// The script type a watch-only *address* (no public key) is spent as, when
/// the spend's size is known from the script alone: P2WPKH (the key is
/// compressed by consensus-standard policy), P2PKH (taken to be of a
/// compressed key: say `p2pkh-uncompressed` otherwise) and P2TR (spent by
/// its key path). A P2SH address may hide any script, so it is refused.
pub(crate) fn address_only_type(script_pubkey: &[u8]) -> std::result::Result<ScriptType, String> {
    match script_pubkey {
        [0x00, 0x14, rest @ ..] if rest.len() == 20 => Ok(ScriptType::P2wpkh),
        [0x51, 0x20, rest @ ..] if rest.len() == 32 => Ok(ScriptType::P2tr),
        [0x76, 0xa9, 0x14, mid @ .., 0x88, 0xac] if mid.len() == 20 => Ok(ScriptType::P2pkh),
        [0xa9, 0x14, mid @ .., 0x87] if mid.len() == 20 => Err("a P2SH address may lock any script, so how large its spend is can't be known without it: import its public key (P2SH-P2WPKH) instead".into()),
        _ => Err("only a P2WPKH, P2PKH or P2TR address can be spent without its public key".into()),
    }
}

/// `script` is a type a watch-only address's `script_pubkey` can be spent
/// as (see [`address_only_type`]).
fn check_address_only(script: ScriptType, script_pubkey: &[u8]) -> std::result::Result<(), String> {
    let found = address_only_type(script_pubkey)?;
    let ok = script == found || (found == ScriptType::P2pkh && script == ScriptType::P2pkhUncompressed);
    if !ok {
        return Err(format!("a {} output is not spent as {}", found.name(), script.name()));
    }
    Ok(())
}

/// A coin of a watch-only address: planned from its script, no public key.
fn address_only_candidate(chain: &Chain, coin: &Coin, watched: Vec<u8>, given: Option<Vec<u8>>) -> Result<Candidate> {
    let what = |m: String| err(format!("coin {}: {m}", coin.txo));
    if given.as_ref().is_some_and(|g| *g != watched) {
        return Err(what(format!("its output is not watch-only address {:?}'s", coin.key)));
    }
    let script = match coin.script {
        Some(t) => {
            check_address_only(t, &watched).map_err(what)?;
            t
        }
        None => address_only_type(&watched).map_err(what)?,
    };
    if coin.tap_merkle_root.is_some() || coin.bip32.is_some() {
        return Err(what("tap_merkle_root and bip32 need the coin's public key (a watch-only address has none)".into()));
    }
    if !chain.allows(script) {
        return Err(what(format!("{} outputs are not spendable on {}", script.name(), chain.id)));
    }
    let sighash = coin.sighash.unwrap_or(Sighash::default_for(script));
    if !sighash.valid_for(script) {
        return Err(what(format!("sighash {} cannot sign a {} input", sighash.name(), script.name())));
    }
    let address = chain.address_of(&watched);
    let confirmed = coin.confirmation()?;
    Ok(Candidate { coin: coin.clone(), pubkey: None, script, script_pubkey: watched, address, sighash, confirmed })
}

fn candidate(chain: &Chain, coin: &Coin, pubkeys: &mut Pubkeys<'_>) -> Result<Candidate> {
    let what = |m: String| err(format!("coin {}: {m}", coin.txo));
    parse_txo(&coin.txo)?;
    if coin.amount_sats == 0 {
        return Err(what("no amount".into()));
    }
    if let Some(watched) = pubkeys.keys.watch_script(&coin.key) {
        let from_address = coin.address.as_deref().filter(|a| !a.trim().is_empty()).map(|a| chain.output_script(a)).transpose()?;
        let from_hex = coin.script_pubkey.as_deref().filter(|s| !s.trim().is_empty()).map(unhex).transpose().map_err(|_| what("script_pubkey: hex expected".into()))?;
        if let (Some(a), Some(h)) = (&from_address, &from_hex) {
            if a != h {
                return Err(what("its address and script_pubkey differ".into()));
            }
        }
        return address_only_candidate(chain, coin, watched, from_address.or(from_hex));
    }
    let pubkey = pubkeys.get(&coin.key)?;
    let merkle_root = coin.tap_merkle_root.as_deref().map(unhex32).transpose().map_err(|_| what("tap_merkle_root: 32 bytes of hex expected".into()))?;
    let from_address = coin.address.as_deref().filter(|a| !a.trim().is_empty()).map(|a| chain.output_script(a)).transpose()?;
    let from_hex = coin.script_pubkey.as_deref().filter(|s| !s.trim().is_empty()).map(unhex).transpose().map_err(|_| what("script_pubkey: hex expected".into()))?;
    let given = match (from_address, from_hex) {
        (Some(a), Some(h)) if a != h => return Err(what("its address and script_pubkey differ".into())),
        (a, h) => a.or(h),
    };
    let script = match (coin.script, &given) {
        (Some(t), _) => t,
        (None, Some(spk)) => script_type_of(&pubkey, spk, merkle_root.as_ref())
            .ok_or_else(|| what(format!("its output is not locked to key {:?}", coin.key)))?,
        (None, None) => return Err(what("say how it is locked: script, address or script_pubkey".into())),
    };
    if merkle_root.is_some() && script != ScriptType::P2tr {
        return Err(what("tap_merkle_root is for p2tr coins".into()));
    }
    if !chain.allows(script) {
        return Err(what(format!("{} outputs are not spendable on {}", script.name(), chain.id)));
    }
    let script_pubkey = script.script_pubkey(&pubkey, merkle_root.as_ref())?;
    if given.as_ref().is_some_and(|g| *g != script_pubkey) {
        return Err(what(format!("its output is not locked to key {:?} as {}", coin.key, script.name())));
    }
    let sighash = coin.sighash.unwrap_or(Sighash::default_for(script));
    if !sighash.valid_for(script) {
        return Err(what(format!("sighash {} cannot sign a {} input", sighash.name(), script.name())));
    }
    let address = chain.address_of(&script_pubkey);
    let confirmed = coin.confirmation()?;
    Ok(Candidate { coin: coin.clone(), pubkey: Some(pubkey), script, script_pubkey, address, sighash, confirmed })
}

/// A planned output before amounts are final.
struct Out {
    amount: AmountSpec,
    script: Vec<u8>,
    address: Option<String>,
    kind: OutputKind,
    key: Option<String>,
    text: Option<String>,
}

/// Plan a transaction (see the module docs). Only public keys are asked of
/// `keys`; nothing is signed.
pub(crate) fn plan(req: &PlanRequest, keys: &dyn KeySource) -> Result<Plan> {
    let chain = chain(&req.chain_id)?;
    let fee_mode = match (req.fee_rate, req.fee) {
        (Some(_), Some(_)) => return Err(err("FeeRate or Fee, not both")),
        (Some(r), None) => {
            if !r.is_finite() || r <= 0.0 || r > MAX_FEE_RATE {
                return Err(err(format!("FeeRate {r} sat/vB is out of range")));
            }
            FeeMode::Rate(((r * 1000.0).round() as u64).max(1))
        }
        (None, Some(f)) => FeeMode::Absolute(f),
        (None, None) => return Err(err("FeeRate (sat/vB) or Fee (satoshi) required")),
    };
    let mut pubkeys = Pubkeys { keys, cache: HashMap::new() };

    // Every candidate coin, its lock worked out.
    let mut all: Vec<Candidate> = Vec::with_capacity(req.utxos.len());
    for coin in &req.utxos {
        let c = candidate(&chain, coin, &mut pubkeys)?;
        if all.iter().any(|a| parse_txo(&a.coin.txo).ok() == parse_txo(&coin.txo).ok()) {
            return Err(err(format!("coin {} is listed twice", coin.txo)));
        }
        all.push(c);
    }
    let same = |a: &str, b: &str| parse_txo(a).ok().is_some_and(|x| parse_txo(b).ok() == Some(x));
    let excluded = |txo: &str| req.exclude.iter().any(|x| same(x, txo));

    // Coin control.
    let pinned = !req.inputs.is_empty();
    let pool: Vec<Candidate> = if pinned {
        let mut pool: Vec<Candidate> = Vec::new();
        for wanted in &req.inputs {
            parse_txo(wanted)?;
            if excluded(wanted) {
                return Err(err(format!("{wanted} is both chosen and excluded")));
            }
            if pool.iter().any(|c| same(&c.coin.txo, wanted)) {
                return Err(err(format!("{wanted} is chosen twice")));
            }
            let c = all
                .iter()
                .find(|c| same(&c.coin.txo, wanted))
                .ok_or_else(|| err(format!("{wanted} is not one of the UTXOs")))?;
            pool.push(c.clone());
        }
        pool
    } else {
        let mut pool: Vec<Candidate> = all
            .iter()
            .filter(|c| !excluded(&c.coin.txo))
            .filter(|c| !req.confirmed_only || c.confirmed == Some(true))
            .cloned()
            .collect();
        pool.sort_by_key(|c| std::cmp::Reverse(c.coin.amount_sats)); // largest first (stable)
        pool
    };
    if pool.is_empty() {
        let unknown = all.iter().filter(|c| c.confirmed.is_none() && !excluded(&c.coin.txo)).count();
        if req.confirmed_only && !pinned && unknown > 0 {
            return Err(err(format!(
                "no coin left to spend: ConfirmedOnly skips the {unknown} coin(s) whose confirmation is unknown (give their height, confirmations or confirmed)"
            )));
        }
        return Err(err("no coin left to spend"));
    }

    // Outputs.
    let mut outs: Vec<Out> = Vec::with_capacity(req.outputs.len() + 1);
    for (n, o) in req.outputs.iter().enumerate() {
        let what = |m: &str| err(format!("Outputs[{n}]: {m}"));
        match (&o.address, &o.data, &o.text) {
            (Some(address), None, None) => {
                let amount = o.amount.ok_or_else(|| what("amount (satoshi, or \"max\") required"))?;
                if amount == AmountSpec::Sats(0) {
                    return Err(what("amount is zero"));
                }
                let script = chain.output_script(address)?;
                outs.push(Out { amount, script, address: Some(address.trim().to_owned()), kind: OutputKind::Payment, key: None, text: None });
            }
            (None, data, text) if data.is_some() != text.is_some() => {
                if o.amount.is_some_and(|a| a != AmountSpec::Sats(0)) {
                    return Err(what("a data output carries no amount"));
                }
                let bytes = match (data, text) {
                    (Some(d), _) => unhex(d).map_err(|_| what("data: hex expected"))?,
                    (_, Some(t)) => t.as_bytes().to_vec(),
                    _ => unreachable!(),
                };
                let script = op_return_script(&bytes)?;
                let text = String::from_utf8(bytes).ok();
                outs.push(Out { amount: AmountSpec::Sats(0), script, address: None, kind: OutputKind::Data, key: None, text });
            }
            _ => return Err(what("a payment {address, amount} or a data output {text} / {data}")),
        }
    }
    if outs.is_empty() {
        return Err(err("no output to pay"));
    }
    if outs.iter().filter(|o| o.kind == OutputKind::Data).count() > 1 {
        return Err(err("at most one OP_RETURN output"));
    }
    let max_index = {
        let mut maxes = outs.iter().enumerate().filter(|(_, o)| o.amount == AmountSpec::Max).map(|(i, _)| i);
        let first = maxes.next();
        if maxes.next().is_some() {
            return Err(err("only one output can take the \"max\""));
        }
        first
    };
    let fixed: u64 = outs
        .iter()
        .filter_map(|o| match o.amount {
            AmountSpec::Sats(s) => Some(s),
            AmountSpec::Max => None,
        })
        .try_fold(0u64, |s, a| s.checked_add(a))
        .ok_or_else(|| err("output total overflows"))?;

    // Where change would go. Without a say, back to the first input.
    let known_key = |script: &[u8], pubkeys: &Pubkeys<'_>| -> Option<String> {
        all.iter().find(|c| c.script_pubkey == script).map(|c| c.coin.key.clone()).or_else(|| {
            pubkeys.cache.iter().find(|(_, pk)| super::ALL_SCRIPT_TYPES.iter().any(|t| t.script_pubkey(pk, None).is_ok_and(|s| s == script))).map(|(h, _)| h.clone())
        })
    };
    let change_target: Option<(Vec<u8>, Option<String>, Option<String>)> = match &req.change {
        Some(ChangeSpec::None) => None,
        Some(ChangeSpec::Address(a)) => {
            let script = chain.output_script(a)?;
            let key = known_key(&script, &pubkeys);
            Some((script, Some(a.trim().to_owned()), key))
        }
        Some(ChangeSpec::Key { key, script }) => {
            if !chain.allows(*script) {
                return Err(err(format!("Change: {} addresses are not used on {}", script.name(), chain.id)));
            }
            let pk = pubkeys.get(key)?;
            let spk = script.script_pubkey(&pk, None)?;
            let address = chain.address_of(&spk);
            Some((spk, address, Some(key.clone())))
        }
        None => {
            let first = &pool[0];
            Some((first.script_pubkey.clone(), first.address.clone(), Some(first.coin.key.clone())))
        }
    };

    let weight_of = |sel: &[Candidate], with_change: bool| -> u64 {
        let ins: Vec<(ScriptType, bool)> = sel.iter().map(Candidate::weight_key).collect();
        let mut scripts: Vec<&[u8]> = outs.iter().map(|o| o.script.as_slice()).collect();
        if let (true, Some((s, _, _))) = (with_change, &change_target) {
            scripts.push(s);
        }
        tx_weight(&ins, &scripts)
    };
    let total_of = |sel: &[Candidate]| sel.iter().try_fold(0u64, |s, c| s.checked_add(c.coin.amount_sats)).ok_or_else(|| err("coin total overflows"));

    // Choose the coins; settle the max output or the change.
    let mut change: Option<u64> = None;
    let selected: Vec<Candidate> = if let Some(mi) = max_index {
        let sel = pool.clone();
        let total = total_of(&sel)?;
        let fee = fee_mode.fee(weight_of(&sel, false))?;
        let floor = chain.change_floor(&outs[mi].script);
        let rest = fixed
            .checked_add(fee)
            .and_then(|need| total.checked_sub(need))
            .filter(|a| *a > floor)
            .ok_or_else(|| err(format!("{total} satoshi do not cover the other outputs ({fixed}) and the fee ({fee}) with something left for the max output")))?;
        outs[mi].amount = AmountSpec::Sats(rest);
        sel
    } else {
        let sel = if pinned {
            pool.clone()
        } else {
            let mut sel: Vec<Candidate> = Vec::new();
            let mut covered = false;
            for c in &pool {
                sel.push(c.clone());
                let total = total_of(&sel)?;
                let fee = fee_mode.fee(weight_of(&sel, false))?;
                if fixed.checked_add(fee).is_some_and(|need| total >= need) {
                    covered = true;
                    break;
                }
            }
            if !covered {
                let total = total_of(&sel)?;
                let fee = fee_mode.fee(weight_of(&sel, false))?;
                return Err(err(format!(
                    "insufficient funds: {total} satoshi in {} coins, {fixed} to pay and a fee of {fee}",
                    sel.len()
                )));
            }
            sel
        };
        let total = total_of(&sel)?;
        if let Some((change_script, _, _)) = &change_target {
            let fee = fee_mode.fee(weight_of(&sel, true))?;
            let floor = chain.change_floor(change_script);
            change = fixed.checked_add(fee).and_then(|need| total.checked_sub(need)).filter(|c| *c > floor);
        }
        if change.is_none() {
            let fee = fee_mode.fee(weight_of(&sel, false))?;
            if fixed.checked_add(fee).is_none_or(|need| total < need) {
                return Err(err(format!("insufficient funds: {total} satoshi, {fixed} to pay and a fee of {fee}")));
            }
        }
        sel
    };

    // Lay out the plan.
    let rbf = req.rbf.unwrap_or(chain.rbf_default);
    let locktime = req.locktime.unwrap_or(0);
    let default_sequence = if rbf {
        0xffff_fffd
    } else if locktime != 0 {
        0xffff_fffe
    } else {
        0xffff_ffff
    };
    let inputs: Vec<PlanInput> = selected
        .iter()
        .map(|c| PlanInput {
            txo: c.coin.txo.trim().to_ascii_lowercase(),
            amount_sats: c.coin.amount_sats,
            key: c.coin.key.clone(),
            pubkey: c.pubkey.as_ref().map(|p| hex(p)).unwrap_or_default(),
            script: c.script,
            script_pubkey: hex(&c.script_pubkey),
            address: c.address.clone().unwrap_or_default(),
            sequence: c.coin.sequence.unwrap_or(default_sequence),
            sighash: Some(c.sighash),
            height: c.coin.height,
            confirmed: c.confirmed,
            tap_merkle_root: c.coin.tap_merkle_root.as_ref().map(|r| r.trim().to_ascii_lowercase()),
            bip32: c.coin.bip32.clone(),
        })
        .collect();
    let mut outputs: Vec<PlanOutput> = outs
        .iter()
        .map(|o| PlanOutput {
            address: o.address.clone(),
            script_pubkey: hex(&o.script),
            amount: match o.amount {
                AmountSpec::Sats(s) => s,
                AmountSpec::Max => 0,
            },
            kind: o.kind,
            key: if o.kind == OutputKind::Payment { known_key(&o.script, &pubkeys) } else { o.key.clone() },
            text: o.text.clone(),
        })
        .collect();
    if let (Some(amount), Some((script, address, key))) = (change, &change_target) {
        // before a data output, which stays last
        let at = outputs.iter().position(|o| o.kind == OutputKind::Data).unwrap_or(outputs.len());
        outputs.insert(at, PlanOutput { address: address.clone(), script_pubkey: hex(script), amount, kind: OutputKind::Change, key: key.clone(), text: None });
    }

    // Previous transactions of the selected inputs: the request's and each
    // coin's own, checked against the inputs they describe.
    let mut prev = prev_txs_of(&req.prev_txs)?;
    for c in &selected {
        if let Some(raw) = &c.coin.prev_tx {
            let raw = unhex(raw).map_err(|_| err(format!("coin {}: prev_tx: hex expected", c.coin.txo)))?;
            let (txid, _) = parse_txo(&c.coin.txo)?;
            prev.insert(hex(&txid), raw);
        }
    }
    let mut prev_txs = BTreeMap::new();
    for c in &selected {
        let (txid, vout) = parse_txo(&c.coin.txo)?;
        let id = hex(&txid);
        if let Some(raw) = prev.get(&id) {
            crate::bitcoin::check_prev_output(&prev, &txid, vout, c.coin.amount_sats, &c.script_pubkey)?;
            prev_txs.insert(id, hex(raw));
        }
    }

    let mut plan = Plan {
        chain_id: chain.id.to_owned(),
        version: req.version.unwrap_or(2),
        locktime,
        inputs,
        outputs,
        fee: 0,
        fee_rate: 0.0,
        vsize: 0,
        weight: 0,
        prev_txs,
    };
    let total_in: u64 = plan.inputs.iter().map(|i| i.amount_sats).sum();
    let total_out: u64 = plan.outputs.iter().map(|o| o.amount).sum();
    plan.fee = total_in.checked_sub(total_out).ok_or_else(|| err("outputs exceed inputs"))?;
    let resolved = plan.resolve()?;
    plan.weight = resolved.weight();
    plan.vsize = vsize_of(plan.weight);
    plan.fee_rate = rate(plan.fee, plan.vsize);
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

/// The order of a plan's inputs and outputs. [`plan`] lays them out as given
/// (coins largest first or as pinned, payments as listed, change before a
/// data output), which tells an observer which output is the change; a
/// caller that cares reorders the plan with [`reorder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    /// As planned.
    AsGiven,
    /// A uniform shuffle from the OS RNG.
    Random,
    /// BIP-69: inputs by previous txid (display order) then index, outputs by
    /// amount then scriptPubKey bytes.
    Bip69,
}

impl Order {
    pub(crate) fn parse(s: &str) -> Result<Order> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "as-given" | "asgiven" | "none" => Order::AsGiven,
            "random" | "shuffle" => Order::Random,
            "bip69" | "bip-69" => Order::Bip69,
            _ => return Err(err(format!("unknown order {s:?}: random, bip69 or as-given"))),
        })
    }
}

fn random_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    purecrypto::rng::RngCore::fill_bytes(&mut purecrypto::rng::OsRng, &mut b);
    // n is a transaction's input or output count: the modulo bias is nil
    (u64::from_le_bytes(b) % n as u64) as usize
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, random_below(i + 1));
    }
}

/// Put `plan`'s outputs, and its inputs unless `keep_inputs` (coins the
/// caller pinned in an order), in `order`. Amounts, fee and size do not
/// change. Refused when an input signs with SINGLE, which ties it to the
/// output of the same index.
pub(crate) fn reorder(plan: &mut Plan, order: Order, keep_inputs: bool) -> Result<()> {
    if order == Order::AsGiven {
        return Ok(());
    }
    if plan.inputs.iter().any(|i| i.sighash.is_some_and(Sighash::is_single)) {
        return Err(err("an input signs with SINGLE (bound to the output of its index): keep the order as given"));
    }
    match order {
        Order::AsGiven => {}
        Order::Random => {
            shuffle(&mut plan.outputs);
            if !keep_inputs {
                shuffle(&mut plan.inputs);
            }
        }
        Order::Bip69 => {
            let script = |o: &PlanOutput| unhex(&o.script_pubkey).unwrap_or_default();
            plan.outputs.sort_by(|a, b| a.amount.cmp(&b.amount).then_with(|| script(a).cmp(&script(b))));
            if !keep_inputs {
                let outpoint = |i: &PlanInput| parse_txo(&i.txo).unwrap_or(([0xff; 32], u32::MAX));
                plan.inputs.sort_by_key(outpoint);
            }
        }
    }
    Ok(())
}

/// sat/vB, to the thousandth.
pub(crate) fn rate(fee: u64, vsize: u64) -> f64 {
    if vsize == 0 {
        return 0.0;
    }
    ((fee as f64 / vsize as f64) * 1000.0).round() / 1000.0
}
