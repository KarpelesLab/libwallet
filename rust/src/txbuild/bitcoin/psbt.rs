//! BIP-174 (version 0) PSBTs: how a transaction is co-signed with a third
//! party or signed offline. Built on outscript's PSBT roles; the signer role
//! is fed by held keys through a [`KeySource`].
//!
//! - [`from_plan`]: the unsigned [`Plan`] as a PSBT: per input the
//!   `witness_utxo` (segwit / taproot), the `non_witness_utxo` (the previous
//!   transaction: required for a legacy input, added for any input whose
//!   previous transaction the plan carries), the P2SH redeem script, the
//!   taproot internal key (and merkle root), a non-default sighash type, and
//!   the BIP-32 origin when the input names one.
//! - [`decode`] / [`encode`]: base64 or hex in, both out
//!   (`{"Psbt": base64, "PsbtHex": hex}`).
//! - [`sign`]: sign every input any of the given held keys can (P2PKH,
//!   P2WPKH, P2SH-P2WPKH, P2TR key path, and the multisig / P2WSH / tapscript
//!   forms outscript's signer knows), whoever made the PSBT. Only sighash
//!   types committing to the whole transaction are signed unless more are
//!   allowed (ECDSA inputs: ALL only).
//! - [`combine`], [`finalize`], [`extract`] (the network transaction, checked
//!   by the script interpreter against the PSBT's UTXOs).
//!
//! Bitcoin Cash (FORKID) has no PSBT: its plans are signed directly.

use std::cell::RefCell;

use base64::Engine;
use outscript::btcraw::{PrevOut, RawTx, RawTxIn, RawTxOut};
use outscript::btctx::BtcTx;
use outscript::crypto::secp256k1::{DerSignature, SecpPublicKey};
use outscript::psbt::{Psbt, PsbtSigner, SignerError};
use serde_json::{json, Value};

use super::plan::Plan;
use super::sign::{ecdsa_sign, finish, schnorr_sign, AuxRand, Signed};
use super::{err, hash160, hex, p2wpkh_program, pubkey_of, taproot_output_key, uncompressed, unhex, ScriptType};
use crate::txbuild::KeySource;
use crate::Result;

const PSBT_IN_TAP_BIP32_DERIVATION: u8 = 0x16;

fn pe(what: &str) -> impl Fn(outscript::Error) -> crate::Error + '_ {
    move |e| err(format!("psbt {what}: {e}"))
}

/// Apply an outscript updater writing into a buffer `extra` bytes larger.
fn edit(psbt: &mut Vec<u8>, extra: usize, f: impl FnOnce(&Psbt<'_>, &mut [u8]) -> std::result::Result<usize, outscript::Error>) -> Result<()> {
    let p = Psbt::parse(psbt).map_err(pe("parse"))?;
    let mut out = vec![0u8; psbt.len() + extra + 64];
    let n = f(&p, &mut out).map_err(pe("update"))?;
    out.truncate(n);
    *psbt = out;
    Ok(())
}

/// A PSBT given as base64 or hex (whitespace ignored), checked to parse.
pub(crate) fn decode(text: &str) -> Result<Vec<u8>> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = if text.len() >= 10 && text[..10].eq_ignore_ascii_case("70736274ff") {
        unhex(&text)?
    } else {
        base64::engine::general_purpose::STANDARD.decode(text.as_bytes()).map_err(|_| err("a PSBT in base64 or hex expected"))?
    };
    Psbt::parse(&bytes).map_err(pe("parse"))?;
    Ok(bytes)
}

/// `{"Psbt": base64, "PsbtHex": hex}`.
pub(crate) fn encode(bytes: &[u8]) -> Value {
    json!({ "Psbt": base64::engine::general_purpose::STANDARD.encode(bytes), "PsbtHex": hex(bytes) })
}

/// The unsigned `plan` as a PSBT (see the module docs).
pub(crate) fn from_plan(plan: &Plan) -> Result<Vec<u8>> {
    let r = plan.resolve()?;
    if r.chain.forkid {
        return Err(err("Bitcoin Cash transactions have no PSBT form: sign the plan directly"));
    }
    let ins: Vec<RawTxIn<'_>> = r
        .inputs
        .iter()
        .map(|i| RawTxIn { txid: i.txid, vout: i.vout, sequence: i.sequence, ..RawTxIn::default() })
        .collect();
    let outs: Vec<RawTxOut<'_>> = r.outputs.iter().map(|o| RawTxOut { amount: o.amount, script: &o.script_pubkey }).collect();
    let tx = RawTx { version: r.version, inputs: &ins, outputs: &outs, locktime: r.locktime };
    let mut psbt = Psbt::create_to_vec(&tx).map_err(pe("create"))?;
    for (n, i) in r.inputs.iter().enumerate() {
        let id = hex(&i.txid);
        if let Some(prev) = r.prev_txs.get(&id) {
            crate::bitcoin::check_prev_output(&r.prev_txs, &i.txid, i.vout, i.amount, &i.script_pubkey)?;
            edit(&mut psbt, prev.len() + 16, |p, out| p.set_non_witness_utxo(n, prev, out))?;
        } else if r.chain.needs_prev_tx(i.script) {
            return Err(err(format!("input {id}:{}: a legacy input needs its previous transaction (PrevTxs)", i.vout)));
        }
        if i.script.is_segwit() {
            edit(&mut psbt, i.script_pubkey.len() + 32, |p, out| p.set_witness_utxo(n, i.amount, &i.script_pubkey, out))?;
        }
        // A watch-only address's input has no key: its owner's wallet knows
        // the rest (P2SH-P2WPKH, which needs the redeem script, never gets
        // here without one).
        let Some(pubkey) = i.pubkey else {
            if i.sighash != super::Sighash::default_for(i.script) {
                edit(&mut psbt, 16, |p, out| p.set_sighash_type(n, u32::from(i.sighash.0), out))?;
            }
            continue;
        };
        if i.script == ScriptType::P2shP2wpkh {
            let redeem = p2wpkh_program(&hash160(&pubkey));
            edit(&mut psbt, 48, |p, out| p.set_redeem_script(n, &redeem, out))?;
        }
        if i.script == ScriptType::P2tr {
            let xonly: [u8; 32] = pubkey[1..].try_into().map_err(|_| err("bad key"))?;
            edit(&mut psbt, 48, |p, out| p.set_tap_internal_key(n, &xonly, out))?;
            if let Some(root) = &i.merkle_root {
                edit(&mut psbt, 48, |p, out| p.set_tap_merkle_root(n, root, out))?;
            }
        }
        if i.sighash != super::Sighash::default_for(i.script) {
            edit(&mut psbt, 16, |p, out| p.set_sighash_type(n, u32::from(i.sighash.0), out))?;
        }
        if let Some((fp, path)) = &i.bip32 {
            match i.script {
                ScriptType::P2tr => {
                    let mut key = vec![PSBT_IN_TAP_BIP32_DERIVATION];
                    key.extend_from_slice(&pubkey[1..]);
                    let mut value = vec![0x00]; // no leaf hashes: the key path
                    value.extend_from_slice(fp);
                    for step in path {
                        value.extend_from_slice(&step.to_le_bytes());
                    }
                    edit(&mut psbt, key.len() + value.len() + 16, |p, out| p.set_input_record(n, &key, &value, out))?;
                }
                ScriptType::P2pkhUncompressed => {
                    let pk = uncompressed(&pubkey)?;
                    edit(&mut psbt, 100 + 4 * path.len(), |p, out| p.add_input_bip32_derivation(n, &pk, *fp, path, out))?;
                }
                _ => {
                    edit(&mut psbt, 100 + 4 * path.len(), |p, out| p.add_input_bip32_derivation(n, &pubkey, *fp, path, out))?;
                }
            }
        }
    }
    Ok(psbt)
}

/// A held key as outscript's PSBT signer: each signature borrows the secret
/// from the KeySource for that one call.
struct HeldSigner<'a> {
    keys: &'a dyn KeySource,
    handle: &'a str,
    pubkey: [u8; 33],
    public: SecpPublicKey,
    aux: AuxRand,
    /// Why the last signature failed (outscript's error carries no message).
    error: RefCell<Option<String>>,
}

impl HeldSigner<'_> {
    fn fail(&self, e: crate::Error) -> SignerError {
        *self.error.borrow_mut() = Some(e.to_string());
        SignerError
    }
    fn xonly(&self) -> [u8; 32] {
        let mut x = [0u8; 32];
        x.copy_from_slice(&self.pubkey[1..]);
        x
    }
}

impl PsbtSigner for HeldSigner<'_> {
    fn public_key(&self) -> SecpPublicKey {
        self.public.clone()
    }
    fn sign_ecdsa(&self, digest: &[u8; 32]) -> std::result::Result<DerSignature, SignerError> {
        let der = ecdsa_sign(self.keys, self.handle, digest, &self.pubkey).map_err(|e| self.fail(e))?;
        DerSignature::from_der(&der).map_err(|e| self.fail(err(format!("DER: {e}"))))
    }
    fn sign_taproot(&self, sighash: &[u8; 32]) -> std::result::Result<[u8; 64], SignerError> {
        self.sign_taproot_with_root(sighash, None)
    }
    fn sign_taproot_with_root(&self, sighash: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> std::result::Result<[u8; 64], SignerError> {
        let (output_key, _) = taproot_output_key(&self.pubkey, merkle_root).map_err(|e| self.fail(e))?;
        schnorr_sign(self.keys, self.handle, sighash, Some(merkle_root), &output_key, self.aux).map_err(|e| self.fail(e))
    }
    fn sign_schnorr(&self, sighash: &[u8; 32]) -> std::result::Result<[u8; 64], SignerError> {
        schnorr_sign(self.keys, self.handle, sighash, None, &self.xonly(), self.aux).map_err(|e| self.fail(e))
    }
}

/// What [`sign`] did.
#[derive(Debug, Clone)]
pub(crate) struct PsbtSigned {
    pub psbt: Vec<u8>,
    /// `(input index, key handle)` for every signature added.
    pub signed: Vec<(usize, String)>,
}

impl PsbtSigned {
    pub(crate) fn to_json(&self) -> Value {
        let mut v = encode(&self.psbt);
        v["Signed"] = Value::Array(self.signed.iter().map(|(n, k)| json!({ "input": n, "key": k })).collect());
        v
    }
}

/// Whether input `index` of `p` carries a signature by `pubkey`.
fn signed_by(p: &Psbt<'_>, index: usize, pubkey: &[u8; 33]) -> bool {
    let Some(inp) = p.input(index) else { return false };
    let unc = uncompressed(pubkey).ok();
    if inp.partial_sig(pubkey).is_some() || unc.is_some_and(|u| inp.partial_sig(&u).is_some()) {
        return true;
    }
    let xonly = &pubkey[1..];
    if inp.tap_key_sig().is_some() && inp.tap_internal_key().is_some_and(|k| k[..] == *xonly) {
        return true;
    }
    // no internal key recorded (a watch-only address's input): a BIP-86
    // output of this key
    if inp.tap_key_sig().is_some()
        && inp.tap_internal_key().is_none()
        && p.utxo(index).is_ok_and(|u| ScriptType::P2tr.script_pubkey(pubkey, None).is_ok_and(|s| s == u.script))
    {
        return true;
    }
    inp.tap_script_sigs().any(|(k, _, _)| k == xonly)
}

/// Sign every input of `psbt` that one of the held keys `handles` can sign
/// (a watch-only key among them is skipped: it has no secret).
/// `allow_sighash` adds hash types beyond those committing to the whole
/// transaction (see outscript's `sign_to_vec_with_sighash_types`: only for a
/// protocol that needs them).
pub(crate) fn sign(psbt: &[u8], keys: &dyn KeySource, handles: &[String], allow_sighash: &[u8], aux: AuxRand) -> Result<PsbtSigned> {
    let mut allowed: Vec<u8> = outscript::psbt::DEFAULT_SIGHASH_TYPES.to_vec();
    allowed.extend_from_slice(allow_sighash);
    let mut current = psbt.to_vec();
    let mut signed = Vec::new();
    for handle in handles {
        if keys.is_watch_only(handle) {
            // someone else signs this key's inputs
            continue;
        }
        let pubkey = pubkey_of(keys, handle)?;
        let public = SecpPublicKey::from_sec1(&pubkey).map_err(|_| err("invalid public key"))?;
        let signer = HeldSigner { keys, handle, pubkey, public, aux, error: RefCell::new(None) };
        let p = Psbt::parse(&current).map_err(pe("parse"))?;
        let n_inputs = p.unsigned_tx().input_count();
        let before: Vec<bool> = (0..n_inputs).map(|i| signed_by(&p, i, &pubkey)).collect();
        let (out, _) = p.sign_to_vec_with_sighash_types(&signer, &allowed).map_err(|e| match signer.error.borrow().clone() {
            Some(m) => err(format!("key {handle:?}: {m}")),
            None => err(format!("key {handle:?}: psbt sign: {e}")),
        })?;
        let q = Psbt::parse(&out).map_err(pe("parse"))?;
        for (i, was) in before.iter().enumerate() {
            if !was && signed_by(&q, i, &pubkey) {
                signed.push((i, handle.clone()));
            }
        }
        current = out;
    }
    signed.sort();
    Ok(PsbtSigned { psbt: current, signed })
}

/// The union of `psbts`, which must all be of the same transaction.
pub(crate) fn combine(psbts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let (first, rest) = psbts.split_first().ok_or_else(|| err("no PSBT to combine"))?;
    let mut acc = first.clone();
    for other in rest {
        let a = Psbt::parse(&acc).map_err(pe("parse"))?;
        let b = Psbt::parse(other).map_err(pe("parse"))?;
        acc = a.combine_to_vec(&b).map_err(pe("combine"))?;
    }
    Ok(acc)
}

/// Finalize every input that has the signatures it needs; returns the PSBT
/// and how many inputs are finalized.
pub(crate) fn finalize(psbt: &[u8]) -> Result<(Vec<u8>, usize)> {
    let p = Psbt::parse(psbt).map_err(pe("parse"))?;
    let (out, _) = p.finalize_to_vec().map_err(pe("finalize"))?;
    let q = Psbt::parse(&out).map_err(pe("parse"))?;
    let done = q.inputs().filter(|i| i.is_finalized()).count();
    Ok((out, done))
}

/// The network transaction of a fully finalized PSBT, checked by the script
/// interpreter against the outputs the PSBT says its inputs spend.
pub(crate) fn extract(psbt: &[u8]) -> Result<Signed> {
    let p = Psbt::parse(psbt).map_err(pe("parse"))?;
    if !p.is_finalized() {
        let missing = p.inputs().filter(|i| !i.is_finalized()).count();
        return Err(err(format!("{missing} input(s) are not finalized yet: more signatures are needed")));
    }
    let raw = p.extract_tx_to_vec().map_err(pe("extract"))?;
    let tx = BtcTx::from_bytes(&raw).map_err(|e| err(format!("extracted transaction: {e}")))?;
    let n = tx.inputs.len();
    let utxos: Vec<RawTxOut<'_>> = (0..n).map(|i| p.utxo(i)).collect::<std::result::Result<_, _>>().map_err(pe("utxo"))?;
    let prevouts: Vec<PrevOut<'_>> = utxos.iter().map(|u| PrevOut { amount: u.amount, script: u.script }).collect();
    tx.with_raw(|raw| outscript::btcscript::verify_tx(raw, &prevouts, outscript::btcscript::STANDARD_SCRIPT_VERIFY_FLAGS))
        .map_err(|e| err(format!("the extracted transaction does not verify: {e}")))?;
    let total_in = utxos.iter().try_fold(0u64, |s, u| s.checked_add(u.amount)).ok_or_else(|| err("input total overflows"))?;
    let total_out = tx.outputs.iter().try_fold(0u64, |s, o| s.checked_add(o.amount.0)).ok_or_else(|| err("output total overflows"))?;
    let fee = total_in.checked_sub(total_out).ok_or_else(|| err("the outputs exceed the inputs"))?;
    Ok(finish(&tx, fee))
}
