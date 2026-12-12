//! Signing a [`Plan`]: every input by the held key that owns it, each with
//! its own sighash algorithm — legacy (pre-segwit), BIP-143 (segwit v0, and
//! Bitcoin Cash's FORKID digest), BIP-341 (taproot key path) — in one
//! transaction.
//!
//! Before anything is signed the plan is checked again: the fee is the
//! inputs less the outputs, each input's output really is locked to the key
//! named (the key's public key is asked of the [`KeySource`]), and a legacy
//! input's amount and script are read from its previous transaction (a legacy
//! signature does not commit to the amount). Every signature is verified
//! against its public key as it is made, and the finished transaction is run
//! through the script interpreter (Bitcoin Cash, whose FORKID digest the
//! interpreter does not know, relies on the per-signature check).
//!
//! # Result JSON ([`Signed::to_json`])
//!
//! `{ "Raw": "<hex>", "Txid": "…", "Wtxid": "…", "VSize": 140, "Weight": 557,
//!    "Fee": 200, "FeeRate": 1.429 }`

use std::collections::HashMap;

use outscript::btcraw::{PrevOut, RawTx, RawTxIn, RawTxOut, TapSighash};
use outscript::btctx::{BtcTx, BtcTxInput, BtcTxOutput};
use outscript::crypto::secp256k1::DerSignature;
use outscript::BtcAmount;
use purecrypto::ec::secp256k1::ecdsa::{Secp256k1EcdsaPrivateKey, Secp256k1EcdsaPublicKey, Secp256k1EcdsaSignature};
use purecrypto::ec::secp256k1::{schnorr, ProjectivePoint, Scalar};
use purecrypto::hash::{sha256, Sha256};
use purecrypto::zeroize::Zeroizing;
use serde_json::{json, Value};

use super::plan::{rate, Plan, Resolved};
use super::{
    err, hash160, hex, p2pkh_script, p2wpkh_program, pubkey_of, tap_tweak, taproot_output_key, uncompressed, vsize_of, ScriptType,
    SIGHASH_FORKID,
};
use crate::txbuild::KeySource;
use crate::Result;

/// Where a BIP-340 signature's auxiliary randomness comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AuxRand {
    /// 32 fresh random bytes per signature (BIP-340's recommendation).
    #[default]
    Random,
    /// All zero: deterministic signatures, as the BIP test vectors use.
    Zero,
}

/// How to sign.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SignOptions {
    pub aux: AuxRand,
}

/// A signed transaction.
#[derive(Debug, Clone)]
pub(crate) struct Signed {
    pub raw: Vec<u8>,
    /// Display order.
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub weight: u64,
    pub vsize: u64,
    pub fee: u64,
}

impl Signed {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "Raw": hex(&self.raw),
            "Txid": hex(&self.txid),
            "Wtxid": hex(&self.wtxid),
            "VSize": self.vsize,
            "Weight": self.weight,
            "Fee": self.fee,
            "FeeRate": rate(self.fee, self.vsize),
        })
    }
}

/// Sign `plan` with the held keys its inputs name; every key must be held
/// with its secret (to sign only some inputs — those of a watch-only key are
/// someone else's to sign — export a PSBT instead).
pub(crate) fn sign_plan(plan: &Plan, keys: &dyn KeySource) -> Result<Signed> {
    sign_plan_with(plan, keys, SignOptions::default())
}

/// [`sign_plan`] with options.
pub(crate) fn sign_plan_with(plan: &Plan, keys: &dyn KeySource, opts: SignOptions) -> Result<Signed> {
    let r = plan.resolve()?;
    let watch = watch_only_inputs(&r, keys);
    if !watch.is_empty() {
        let list: Vec<String> = watch.iter().map(|n| format!("{n} ({})", r.inputs[*n].key)).collect();
        return Err(err(format!(
            "input(s) {} belong to watch-only keys: someone else signs them. Export the plan as a PSBT, sign the inputs held here, and hand it to the co-signer",
            list.join(", ")
        )));
    }
    check_keys(&r, keys)?;
    check_prev_txs(&r)?;
    let tx = sign_resolved(&r, keys, opts)?;
    Ok(finish(&tx, r.fee))
}

/// The signing mechanics of [`sign_plan_with`], after its checks: sign every
/// input of `r`, assemble, and run the result through the interpreter.
pub(crate) fn sign_resolved(r: &Resolved, keys: &dyn KeySource, opts: SignOptions) -> Result<BtcTx> {
    let digests = sighashes(r)?;

    let mut tx = BtcTx { version: r.version, locktime: r.locktime, ..BtcTx::default() };
    for o in &r.outputs {
        let n = tx.outputs.len();
        tx.outputs.push(BtcTxOutput { amount: BtcAmount(o.amount), n, script: o.script_pubkey.clone() });
    }
    for (n, i) in r.inputs.iter().enumerate() {
        let digest = &digests[n];
        let hash_type = i.sighash.0;
        let pubkey = i.pubkey.ok_or_else(|| err(format!("input {n}: a watch-only address's (its public key isn't known): someone else signs it")))?;
        let (script_sig, witness) = match i.script {
            ScriptType::P2tr => {
                let (output_key, _) = taproot_output_key(&pubkey, i.merkle_root.as_ref())?;
                let mut sig = schnorr_sign(keys, &i.key, digest, Some(i.merkle_root.as_ref()), &output_key, opts.aux)?.to_vec();
                if hash_type != 0 {
                    sig.push(hash_type);
                }
                (Vec::new(), vec![sig])
            }
            _ => {
                let pubkey_bytes: Vec<u8> = match i.script {
                    ScriptType::P2pkhUncompressed => uncompressed(&pubkey)?.to_vec(),
                    _ => pubkey.to_vec(),
                };
                let mut sig = ecdsa_sign(keys, &i.key, digest, &pubkey_bytes)?;
                sig.push(if r.chain.forkid { hash_type | SIGHASH_FORKID } else { hash_type });
                match i.script {
                    ScriptType::P2pkh | ScriptType::P2pkhUncompressed => {
                        let mut s = push(&sig);
                        s.extend_from_slice(&push(&pubkey_bytes));
                        (s, Vec::new())
                    }
                    ScriptType::P2wpkh => (Vec::new(), vec![sig, pubkey_bytes]),
                    ScriptType::P2shP2wpkh => (push(&p2wpkh_program(&hash160(&pubkey))), vec![sig, pubkey_bytes]),
                    ScriptType::P2tr => unreachable!(),
                }
            }
        };
        tx.inputs.push(BtcTxInput { txid: i.txid, vout: i.vout, script: script_sig, sequence: i.sequence, witnesses: witness });
    }

    if !r.chain.forkid {
        let prevouts: Vec<PrevOut<'_>> = r.inputs.iter().map(|i| PrevOut { amount: i.amount, script: &i.script_pubkey }).collect();
        tx.with_raw(|raw| outscript::btcscript::verify_tx(raw, &prevouts, outscript::btcscript::STANDARD_SCRIPT_VERIFY_FLAGS))
            .map_err(|e| err(format!("the signed transaction does not verify: {e}")))?;
    }
    Ok(tx)
}

/// Measure and identify a finished transaction.
pub(crate) fn finish(tx: &BtcTx, fee: u64) -> Signed {
    let raw = tx.to_bytes();
    let mut stripped = tx.clone();
    for i in &mut stripped.inputs {
        i.witnesses.clear();
    }
    let base = stripped.to_bytes().len() as u64;
    let weight = base * 3 + raw.len() as u64;
    let mut wtxid = sha256(&sha256(&raw));
    wtxid.reverse();
    Signed { txid: tx.hash(), wtxid, weight, vsize: vsize_of(weight), fee, raw }
}

/// The indexes of the inputs whose key is watch-only (someone else signs).
pub(crate) fn watch_only_inputs(r: &Resolved, keys: &dyn KeySource) -> Vec<usize> {
    r.inputs.iter().enumerate().filter(|(_, i)| keys.is_watch_only(&i.key)).map(|(n, _)| n).collect()
}

/// Every input's key must be held and be the key the plan was made with.
pub(crate) fn check_keys(r: &Resolved, keys: &dyn KeySource) -> Result<()> {
    let mut seen: HashMap<&str, [u8; 33]> = HashMap::new();
    for i in &r.inputs {
        let pk = match seen.get(i.key.as_str()) {
            Some(pk) => *pk,
            None => {
                let pk = pubkey_of(keys, &i.key)?;
                seen.insert(&i.key, pk);
                pk
            }
        };
        if Some(pk) != i.pubkey {
            return Err(err(format!("key {:?} is not the key input {}:{} is locked to", i.key, hex(&i.txid), i.vout)));
        }
    }
    Ok(())
}

/// A legacy input is signed only once its previous transaction (checked
/// against its txid) shows exactly its amount and script.
pub(crate) fn check_prev_txs(r: &Resolved) -> Result<()> {
    for i in r.inputs.iter().filter(|i| r.chain.needs_prev_tx(i.script)) {
        crate::bitcoin::check_prev_output(&r.prev_txs, &i.txid, i.vout, i.amount, &i.script_pubkey)?;
    }
    // A segwit input whose previous transaction is at hand is checked too.
    for i in r.inputs.iter().filter(|i| !r.chain.needs_prev_tx(i.script)) {
        if r.prev_txs.contains_key(&hex(&i.txid)) {
            crate::bitcoin::check_prev_output(&r.prev_txs, &i.txid, i.vout, i.amount, &i.script_pubkey)?;
        }
    }
    Ok(())
}

/// The digest each input's signature commits to.
pub(crate) fn sighashes(r: &Resolved) -> Result<Vec<[u8; 32]>> {
    let ins: Vec<RawTxIn<'_>> = r
        .inputs
        .iter()
        .map(|i| RawTxIn { txid: i.txid, vout: i.vout, sequence: i.sequence, ..RawTxIn::default() })
        .collect();
    let outs: Vec<RawTxOut<'_>> = r.outputs.iter().map(|o| RawTxOut { amount: o.amount, script: &o.script_pubkey }).collect();
    let tx = RawTx { version: r.version, inputs: &ins, outputs: &outs, locktime: r.locktime };
    let prevouts: Vec<PrevOut<'_>> = r.inputs.iter().map(|i| PrevOut { amount: i.amount, script: &i.script_pubkey }).collect();
    let segwit = tx.segwit_v0_midstate();
    let taproot = if r.inputs.iter().any(|i| i.script == ScriptType::P2tr) {
        Some(tx.taproot_midstate(&prevouts).map_err(|e| err(format!("taproot sighash: {e}")))?)
    } else {
        None
    };
    let mut out = Vec::with_capacity(r.inputs.len());
    for (n, i) in r.inputs.iter().enumerate() {
        let ht = i.sighash.0;
        if i.sighash.is_single() && n >= r.outputs.len() {
            return Err(err(format!("input {n}: SINGLE without an output {n}")));
        }
        let fail = |e: outscript::Error| err(format!("input {n} sighash: {e}"));
        let digest = match i.script {
            ScriptType::P2pkh | ScriptType::P2pkhUncompressed if r.chain.forkid => {
                segwit.sighash_any_type(&tx, n, &i.script_pubkey, i.amount, u32::from(ht | SIGHASH_FORKID)).map_err(fail)?
            }
            ScriptType::P2pkh | ScriptType::P2pkhUncompressed => tx.legacy_sighash_any_type(n, &i.script_pubkey, u32::from(ht)).map_err(fail)?,
            ScriptType::P2wpkh | ScriptType::P2shP2wpkh => {
                // the key hash: from the key, else a P2WPKH program's own
                let h = match (&i.pubkey, i.script_pubkey.as_slice()) {
                    (Some(pk), _) => hash160(pk),
                    (None, [0x00, 0x14, h @ ..]) if h.len() == 20 => h.try_into().expect("20 bytes"),
                    (None, _) => return Err(err(format!("input {n}: its public key isn't known"))),
                };
                let code = p2pkh_script(&h);
                segwit.sighash_any_type(&tx, n, &code, i.amount, u32::from(ht)).map_err(fail)?
            }
            ScriptType::P2tr => {
                let mid = taproot.as_ref().ok_or_else(|| err("taproot midstate"))?;
                tx.taproot_sighash(mid, &prevouts, n, &TapSighash::new(ht)).map_err(fail)?
            }
        };
        out.push(digest);
    }
    Ok(out)
}

/// A minimal push of `data` (at most 520 bytes, as every push here is).
pub(crate) fn push(data: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(data.len() + 2);
    match data.len() {
        0..=75 => s.push(data.len() as u8),
        76..=255 => {
            s.push(0x4c);
            s.push(data.len() as u8);
        }
        n => {
            s.push(0x4d);
            s.extend_from_slice(&(n as u16).to_le_bytes());
        }
    }
    s.extend_from_slice(data);
    s
}

/// A DER, low-S ECDSA signature by held key `handle` over `digest` (RFC 6979
/// nonce), verified against `pubkey` (SEC1, compressed or not) before it is
/// returned. The secret is used inside the KeySource loan only.
pub(crate) fn ecdsa_sign(keys: &dyn KeySource, handle: &str, digest: &[u8; 32], pubkey: &[u8]) -> Result<Vec<u8>> {
    let mut rs: Option<([u8; 32], [u8; 32])> = None;
    keys.with_secp256k1(handle, &mut |secret| {
        let sk = Secp256k1EcdsaPrivateKey::from_bytes(secret).map_err(|_| "not a valid secp256k1 secret".to_owned())?;
        let (sig, _) = sk.sign_prehash_recoverable::<Sha256>(digest).map_err(|e| format!("ECDSA signing failed: {e:?}"))?;
        rs = Some((sig.r_bytes(), sig.s_bytes()));
        Ok(())
    })
    .map_err(|e| err(format!("key {handle:?}: {e}")))?;
    let (r, s) = rs.ok_or_else(|| err("no signature"))?;
    let sig = Secp256k1EcdsaSignature::from_components(&r, &s);
    let pk = Secp256k1EcdsaPublicKey::from_sec1(pubkey).map_err(|_| err("invalid public key"))?;
    if pk.verify_prehash(digest, &sig).is_err() || !sig.is_low_s() {
        return Err(err(format!("key {handle:?}: the signature does not verify under the input's public key")));
    }
    let der = DerSignature::from_rs_low_s(&r, &s).map_err(|e| err(format!("DER encode: {e}")))?;
    Ok(der.as_bytes().to_vec())
}

/// A BIP-340 signature by held key `handle` over `msg`. With `tweak`
/// `Some(merkle_root)` the key is first tweaked for a taproot key-path spend
/// (BIP-341: `None` root for BIP-86); with `tweak` `None` it signs as is (a
/// tapscript key). Verified against the x-only `verify_key` before it is
/// returned. The tweaked secret lives in a zeroized buffer inside the loan.
pub(crate) fn schnorr_sign(
    keys: &dyn KeySource,
    handle: &str,
    msg: &[u8; 32],
    tweak: Option<Option<&[u8; 32]>>,
    verify_key: &[u8; 32],
    aux: AuxRand,
) -> Result<[u8; 64]> {
    let mut aux_bytes = Zeroizing::new([0u8; 32]);
    if aux == AuxRand::Random {
        use purecrypto::rng::RngCore;
        purecrypto::rng::OsRng.fill_bytes(&mut aux_bytes[..]);
    }
    let mut out: Option<[u8; 64]> = None;
    keys.with_secp256k1(handle, &mut |secret| {
        let sig = match tweak {
            Some(root) => {
                let tweaked = tweak_secret(secret, root)?;
                schnorr::sign(&tweaked, msg, &aux_bytes)
            }
            None => schnorr::sign(secret, msg, &aux_bytes),
        }
        .map_err(|e| format!("BIP-340 signing failed: {e:?}"))?;
        out = Some(sig);
        Ok(())
    })
    .map_err(|e| err(format!("key {handle:?}: {e}")))?;
    let sig = out.ok_or_else(|| err("no signature"))?;
    schnorr::verify(verify_key, msg, &sig).map_err(|_| err(format!("key {handle:?}: the signature does not verify under the output key")))?;
    Ok(sig)
}

/// The BIP-341 tweaked secret `d' = d + TapTweak(P || root)`, `d` negated
/// first when `P = dG` has an odd Y.
pub(crate) fn tweak_secret(secret: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> std::result::Result<Zeroizing<[u8; 32]>, String> {
    let bad = || "not a valid secp256k1 secret".to_owned();
    let d0 = Scalar::from_bytes_be(secret).map_err(|_| bad())?;
    let p = ProjectivePoint::mul_generator(&d0).to_affine().ok_or_else(bad)?;
    let d = if p.y_bytes()[31] & 1 == 1 { d0.negate() } else { d0 };
    let t = Scalar::from_bytes_be(&tap_tweak(&p.x_bytes(), merkle_root)).map_err(|_| "taproot tweak out of range".to_owned())?;
    let tweaked = Zeroizing::new(d.add(&t).to_bytes_be());
    if tweaked.iter().all(|b| *b == 0) {
        return Err("taproot tweak gives the zero key".into());
    }
    Ok(tweaked)
}
