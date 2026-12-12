//! What a transaction does, for the user to read before signing (or after,
//! to check): its inputs with the held key that signs each, its outputs,
//! the fee and rate, the size, replace-by-fee, and warnings.
//!
//! Three sources: a [`Plan`] ([`preview_plan`]), a raw transaction, signed or
//! not, with the previous transactions of its inputs when known
//! ([`preview_tx`]), and a PSBT from this tool or another wallet
//! ([`preview_psbt`]). For the last two the caller names the held keys
//! ([`held_keys`]) so the inputs and outputs that are theirs can be told.
//!
//! # JSON ([`Preview`])
//!
//! ```json
//! { "ChainId": "bitcoin", "Txid": "…", "Version": 2, "Locktime": 0, "RBF": true,
//!   "Inputs": [ { "txo": "<txid>:0", "amount_sats": 50000, "address": "bc1q…",
//!                 "script": "p2wpkh", "key": "<handle>", "sighash": "ALL",
//!                 "sequence": 4294967293, "signed": false, "amount_verified": true,
//!                 "height": 812345, "confirmed": true } ],
//!   "Outputs": [ { "address": "bc1p…", "amount": 30000, "kind": "payment" },
//!                { "address": "bc1q…", "amount": 19800, "kind": "change", "key": "<handle>" } ],
//!   "TotalIn": 50000, "TotalOut": 49800, "Fee": 200, "FeeRate": 1.429,
//!   "VSize": 140, "Weight": 557, "SizeIsEstimate": true,
//!   "Keys": ["<handle>"], "Complete": false,
//!   "Warnings": [ { "code": "common_ownership", "message": "…" } ] }
//! ```
//!
//! An input of a watch-only key (one whose public key is held here, but
//! not its secret) carries `"watch_only": true` and `"signer": "watch-only
//! (someone else signs)"`; so does an input paying a watch-only address
//! (held without its public key), matched by its scriptPubKey.
//!
//! Warning codes: `high_fee_rate`, `high_fee`, `low_fee_rate`,
//! `fee_unknown`, `dust_output`, `change_not_held`, `address_reuse`,
//! `common_ownership`, `foreign_inputs`, `partial_sighash`,
//! `unconfirmed_inputs`, `watch_only_inputs`, `confirmation_unknown` (a plan's input whose
//! confirmation was not given), `prev_tx_missing`, `unverified_amount`.

use outscript::btcraw::{RawTx, RawTxIn, RawTxOut};
use outscript::btctx::BtcTx;
use outscript::psbt::Psbt;
use serde::Serialize;

use super::plan::{op_return_data, rate, OutputKind, Plan};
use super::{chain, err, hex, pubkey_of, script_type_of, tx_weight, txo_string, vsize_of, Chain, ScriptType, Sighash};
use crate::bitcoin::PrevTxs;
use crate::txbuild::KeySource;
use crate::Result;

/// Above this rate (sat/vB) a fee is flagged.
pub(crate) const HIGH_FEE_RATE: f64 = 250.0;
/// A fee above this many satoshi and a tenth of what is paid is flagged.
pub(crate) const HIGH_FEE_FLOOR: u64 = 10_000;

/// A held key, by handle and public key, to recognise its scripts — or a
/// watch-only address held without its public key, by its scriptPubKey.
/// `watch`: watch-only, someone else signs for it.
#[derive(Debug, Clone)]
pub(crate) struct HeldKey {
    pub handle: String,
    /// `None` for a watch-only address (then `script` is set).
    pub pubkey: Option<[u8; 33]>,
    /// A watch-only address's scriptPubKey: the one script it is known by.
    pub script: Option<Vec<u8>>,
    pub watch: bool,
}

impl HeldKey {
    /// A key known by its public key.
    pub(crate) fn key(handle: String, pubkey: [u8; 33], watch: bool) -> HeldKey {
        HeldKey { handle, pubkey: Some(pubkey), script: None, watch }
    }
    /// A watch-only address known only by its scriptPubKey.
    pub(crate) fn address(handle: String, script: Vec<u8>) -> HeldKey {
        HeldKey { handle, pubkey: None, script: Some(script), watch: true }
    }
    /// Whether `script` is this key's, and how it is spent when that is
    /// known (`Some(None)`: a watch-only P2SH address, whose redeem script
    /// isn't known here).
    fn locks(&self, script: &[u8]) -> Option<Option<ScriptType>> {
        match (&self.pubkey, &self.script) {
            (Some(pk), _) => script_type_of(pk, script, None).map(Some),
            (None, Some(own)) if own.as_slice() == script => Some(super::plan::address_only_type(script).ok()),
            _ => None,
        }
    }
}

/// What a watch-only key's input says of its signer.
pub(crate) const WATCH_SIGNER: &str = "watch-only (someone else signs)";

/// The held keys `handles`: their public keys, or the scriptPubKey of a
/// watch-only address.
pub(crate) fn held_keys(keys: &dyn KeySource, handles: &[String]) -> Result<Vec<HeldKey>> {
    handles
        .iter()
        .map(|h| match pubkey_of(keys, h) {
            Ok(pk) => Ok(HeldKey::key(h.clone(), pk, keys.is_watch_only(h))),
            Err(e) => keys.watch_script(h).map(|s| HeldKey::address(h.clone(), s)).ok_or(e),
        })
        .collect()
}

/// The held key `script` is locked to, if any, and how (when known).
fn owner<'a>(held: &'a [HeldKey], script: &[u8]) -> Option<(&'a HeldKey, Option<ScriptType>)> {
    held.iter().find_map(|k| k.locks(script).map(|t| (k, t)))
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PreviewInput {
    pub txo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_sats: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_pubkey: Option<String>,
    /// The held key that signs this input (none: someone else's).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// `key` is watch-only: its owner signs this input, not this tool.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub watch_only: bool,
    /// [`WATCH_SIGNER`] for a watch-only key's input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sighash: Option<Sighash>,
    pub sequence: u32,
    pub signed: bool,
    /// The amount is proven (a previous transaction matching the txid, or
    /// committed to by the signature) rather than merely stated.
    pub amount_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
    /// Confirmed or not; absent when unknown (always, for a raw
    /// transaction or PSBT: neither says).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PreviewOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub script_pubkey: String,
    pub amount: u64,
    pub kind: OutputKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Warning {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Preview {
    pub chain_id: String,
    /// Known once it cannot change: signed, or every input segwit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub version: u32,
    pub locktime: u32,
    #[serde(rename = "RBF")]
    pub rbf: bool,
    pub inputs: Vec<PreviewInput>,
    pub outputs: Vec<PreviewOutput>,
    pub total_in: Option<u64>,
    pub total_out: u64,
    pub fee: Option<u64>,
    pub fee_rate: Option<f64>,
    #[serde(rename = "VSize")]
    pub vsize: u64,
    pub weight: u64,
    pub size_is_estimate: bool,
    /// The held keys signing, each once.
    pub keys: Vec<String>,
    /// Fully signed.
    pub complete: bool,
    pub warnings: Vec<Warning>,
}

fn output_of(chain: &Chain, script: &[u8], amount: u64, kind: OutputKind, key: Option<String>) -> PreviewOutput {
    let data = op_return_data(script);
    PreviewOutput {
        address: chain.address_of(script),
        script_pubkey: hex(script),
        amount,
        kind,
        key,
        text: data.and_then(|d| String::from_utf8(d.to_vec()).ok()),
        data: data.map(hex),
    }
}

/// The digest-commitment byte of a signature as an input carries it.
fn sighash_of_signed(script: ScriptType, script_sig: &[u8], witness: &[Vec<u8>]) -> Option<Sighash> {
    match script {
        ScriptType::P2tr => match witness.first()?.len() {
            64 => Some(Sighash(0)),
            65 => witness[0].last().map(|b| Sighash(*b)),
            _ => None,
        },
        ScriptType::P2wpkh | ScriptType::P2shP2wpkh => witness.first()?.last().map(|b| Sighash(*b & !super::SIGHASH_FORKID)),
        ScriptType::P2pkh | ScriptType::P2pkhUncompressed => {
            let n = *script_sig.first()? as usize;
            script_sig.get(n).map(|b| Sighash(*b & !super::SIGHASH_FORKID))
        }
    }
}

impl Preview {
    fn finish(&mut self, chain: &Chain) {
        self.total_out = self.outputs.iter().map(|o| o.amount).sum();
        self.total_in = self.inputs.iter().map(|i| i.amount_sats).sum();
        self.fee = self.total_in.and_then(|i| i.checked_sub(self.total_out));
        self.fee_rate = self.fee.map(|f| rate(f, self.vsize));
        self.rbf = self.inputs.iter().any(|i| i.sequence < 0xffff_fffe);
        let mut keys: Vec<String> = Vec::new();
        for k in self.inputs.iter().filter_map(|i| i.key.clone()) {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        self.keys = keys;
        self.warnings = warnings(self, chain);
    }
}

fn warnings(p: &Preview, chain: &Chain) -> Vec<Warning> {
    let mut w = Vec::new();
    let mut add = |code: &'static str, message: String| w.push(Warning { code, message });
    let paid: u64 = p.outputs.iter().filter(|o| o.kind == OutputKind::Payment).map(|o| o.amount).sum();
    match (p.fee, p.fee_rate) {
        (Some(fee), Some(r)) => {
            if r > HIGH_FEE_RATE {
                add("high_fee_rate", format!("The fee rate is {r} sat/vB, far above what is usually needed."));
            }
            if fee > HIGH_FEE_FLOOR && fee > paid / 10 {
                add("high_fee", format!("The fee ({fee} satoshi) is more than a tenth of what is paid ({paid} satoshi)."));
            }
            if r < 1.0 {
                add("low_fee_rate", format!("The fee rate is {r} sat/vB: below 1 sat/vB some nodes will not relay it, and it may confirm slowly or never."));
            }
        }
        _ => add("fee_unknown", "The amounts of some inputs are not known, so the fee cannot be shown.".into()),
    }
    for (n, o) in p.outputs.iter().enumerate() {
        if o.kind == OutputKind::Data {
            continue;
        }
        let spk = super::unhex(&o.script_pubkey).unwrap_or_default();
        match chain.dust {
            super::Dust::Flat { hard, .. } if o.amount < hard => add(
                "dust_output",
                format!("Output {n} pays {} satoshi, below the {hard} satoshi {} nodes relay at all.", o.amount, chain.id),
            ),
            super::Dust::Flat { soft, .. } if o.amount < soft => add(
                "dust_output",
                format!(
                    "Output {n} pays {} satoshi, below {soft}: {} nodes then ask {soft} satoshi more fee per such output, which this fee does not include, so it may not relay.",
                    o.amount, chain.id
                ),
            ),
            _ => {
                let dust = chain.dust_threshold(&spk);
                if o.amount < dust {
                    add("dust_output", format!("Output {n} pays {} satoshi, below the {dust} satoshi {} nodes relay for such an output.", o.amount, chain.id));
                }
            }
        }
        if o.kind == OutputKind::Change && o.key.is_none() {
            add("change_not_held", format!("The change (output {n}) goes to an address none of the keys here controls: make sure it is yours."));
        }
        if o.kind == OutputKind::Change && p.inputs.iter().any(|i| i.script_pubkey.as_deref() == Some(o.script_pubkey.as_str())) {
            add("address_reuse", format!("The change (output {n}) goes back to an address this transaction spends from, which links them on chain."));
        }
    }
    if p.keys.len() > 1 {
        add(
            "common_ownership",
            format!(
                "Inputs of {} different keys are spent together: on-chain observers will usually take them to have one owner.",
                p.keys.len()
            ),
        );
    }
    let foreign = p.inputs.iter().filter(|i| i.key.is_none()).count();
    if foreign > 0 && foreign < p.inputs.len() {
        add("foreign_inputs", format!("{foreign} input(s) are signed by keys not held here: this transaction is shared with another signer."));
    }
    let partial: Vec<usize> = p.inputs.iter().enumerate().filter(|(_, i)| i.sighash.is_some_and(|s| !s.is_whole_tx())).map(|(n, _)| n).collect();
    if !partial.is_empty() {
        add(
            "partial_sighash",
            format!("Input(s) {partial:?} are signed with a hash type that does not cover the whole transaction: whoever holds the signature can change the parts it leaves out."),
        );
    }
    let watch: Vec<usize> = p.inputs.iter().enumerate().filter(|(_, i)| i.watch_only && !i.signed).map(|(n, _)| n).collect();
    if !watch.is_empty() {
        add(
            "watch_only_inputs",
            format!("Input(s) {watch:?} belong to watch-only keys: someone else signs them. Export a PSBT and have their owner sign it."),
        );
    }
    let unconfirmed = p.inputs.iter().filter(|i| i.confirmed == Some(false)).count();
    if unconfirmed > 0 {
        add("unconfirmed_inputs", format!("{unconfirmed} input(s) are unconfirmed: this transaction cannot confirm before they do."));
    }
    w
}

/// Preview a [`Plan`]. An output's `key` is a claim of the plan: it is kept
/// only when `keys` holds that key and the output really pays it (a payment
/// to a held key is shown with its key too).
pub(crate) fn preview_plan(plan: &Plan, keys: &dyn KeySource) -> Result<Preview> {
    let r = plan.resolve()?;
    let mut held: Vec<HeldKey> = Vec::new();
    for handle in r.inputs.iter().map(|i| &i.key).chain(r.outputs.iter().filter_map(|o| o.key.as_ref())) {
        if !held.iter().any(|k| k.handle == *handle) {
            if let Ok(k) = held_keys(keys, std::slice::from_ref(handle)) {
                held.extend(k);
            }
        }
    }
    let inputs: Vec<PreviewInput> = r
        .inputs
        .iter()
        .map(|i| PreviewInput {
            txo: txo_string(&i.txid, i.vout),
            amount_sats: Some(i.amount),
            address: i.address.clone(),
            script: Some(i.script),
            script_pubkey: Some(hex(&i.script_pubkey)),
            key: Some(i.key.clone()),
            watch_only: keys.is_watch_only(&i.key),
            signer: keys.is_watch_only(&i.key).then_some(WATCH_SIGNER),
            sighash: Some(i.sighash),
            sequence: i.sequence,
            signed: false,
            amount_verified: !r.chain.needs_prev_tx(i.script) || r.prev_txs.contains_key(&hex(&i.txid)),
            height: i.height,
            confirmed: i.confirmed,
        })
        .collect();
    let outputs: Vec<PreviewOutput> = r
        .outputs
        .iter()
        .map(|o| {
            let claimed = o.key.as_ref().and_then(|h| held.iter().find(|k| k.handle == *h)).filter(|k| k.locks(&o.script_pubkey).is_some());
            let key = claimed.or_else(|| owner(&held, &o.script_pubkey).map(|(k, _)| k)).map(|k| k.handle.clone());
            output_of(&r.chain, &o.script_pubkey, o.amount, o.kind, key)
        })
        .collect();
    let weight = r.weight();
    let txid = if r.inputs.iter().all(|i| i.script.is_segwit()) {
        let ins: Vec<RawTxIn<'_>> = r.inputs.iter().map(|i| RawTxIn { txid: i.txid, vout: i.vout, sequence: i.sequence, ..RawTxIn::default() }).collect();
        let outs: Vec<RawTxOut<'_>> = r.outputs.iter().map(|o| RawTxOut { amount: o.amount, script: &o.script_pubkey }).collect();
        Some(hex(&RawTx { version: r.version, inputs: &ins, outputs: &outs, locktime: r.locktime }.txid()))
    } else {
        None
    };
    let mut p = Preview {
        chain_id: r.chain.id.to_owned(),
        txid,
        version: r.version,
        locktime: r.locktime,
        rbf: false,
        inputs,
        outputs,
        total_in: None,
        total_out: 0,
        fee: None,
        fee_rate: None,
        vsize: vsize_of(weight),
        weight,
        size_is_estimate: true,
        keys: Vec::new(),
        complete: false,
        warnings: Vec::new(),
    };
    p.finish(&r.chain);
    let unknown = p.inputs.iter().filter(|i| i.confirmed.is_none()).count();
    if unknown > 0 {
        p.warnings.push(Warning {
            code: "confirmation_unknown",
            message: format!("Whether {unknown} input(s) are confirmed is not known (no height, confirmations or confirmed given): if one is not, this transaction cannot confirm before it does."),
        });
    }
    let missing: Vec<String> =
        r.inputs.iter().filter(|i| r.chain.needs_prev_tx(i.script) && !r.prev_txs.contains_key(&hex(&i.txid))).map(|i| txo_string(&i.txid, i.vout)).collect();
    if !missing.is_empty() {
        p.warnings.push(Warning {
            code: "prev_tx_missing",
            message: format!("Legacy input(s) {missing:?} need their previous transaction (PrevTxs) before they can be signed."),
        });
    }
    Ok(p)
}

/// Estimated weight of `tx` once its inputs of known type are signed; `None`
/// when some input's type is unknown.
fn estimated_weight(types: &[Option<(ScriptType, bool)>], tx: &BtcTx) -> Option<u64> {
    let ins: Vec<(ScriptType, bool)> = types.iter().copied().collect::<Option<_>>()?;
    let outs: Vec<&[u8]> = tx.outputs.iter().map(|o| o.script.as_slice()).collect();
    Some(tx_weight(&ins, &outs))
}

/// Preview a raw transaction, signed or not. `prev` holds the previous
/// transactions known (each used only once it hashes to its txid); `held`
/// are the keys to recognise.
pub(crate) fn preview_tx(chain_id: &str, raw: &[u8], prev: &PrevTxs, held: &[HeldKey]) -> Result<Preview> {
    let chain = chain(chain_id)?;
    let tx = BtcTx::from_bytes(raw).map_err(|e| err(format!("not a transaction: {e}")))?;
    let mut types = Vec::new();
    let mut inputs = Vec::new();
    for i in &tx.inputs {
        let prevout = crate::bitcoin::prev_output(prev, &i.txid, i.vout).ok();
        let own = prevout.as_ref().and_then(|(_, s)| owner(held, s));
        let script = own.and_then(|(_, t)| t).or_else(|| prevout.as_ref().and_then(|(_, s)| guess_type(s, &i.script, &i.witnesses)));
        let signed = !i.script.is_empty() || !i.witnesses.is_empty();
        types.push(script.map(|t| (t, sighash_of_signed(t, &i.script, &i.witnesses).is_some_and(|s| s.0 != 0))));
        inputs.push(PreviewInput {
            txo: txo_string(&i.txid, i.vout),
            amount_sats: prevout.as_ref().map(|(a, _)| *a),
            address: prevout.as_ref().and_then(|(_, s)| chain.address_of(s)),
            script,
            script_pubkey: prevout.as_ref().map(|(_, s)| hex(s)),
            key: own.map(|(k, _)| k.handle.clone()),
            watch_only: own.is_some_and(|(k, _)| k.watch),
            signer: own.filter(|(k, _)| k.watch).map(|_| WATCH_SIGNER),
            sighash: if signed { script.and_then(|t| sighash_of_signed(t, &i.script, &i.witnesses)) } else { None },
            sequence: i.sequence,
            signed,
            amount_verified: prevout.is_some(),
            height: None,
            confirmed: None,
        });
    }
    let outputs: Vec<PreviewOutput> = tx
        .outputs
        .iter()
        .map(|o| {
            let own = owner(held, &o.script);
            let kind = if o.script.first() == Some(&0x6a) {
                OutputKind::Data
            } else if own.is_some() {
                OutputKind::Change
            } else {
                OutputKind::Payment
            };
            output_of(&chain, &o.script, o.amount.0, kind, own.map(|(k, _)| k.handle.clone()))
        })
        .collect();
    let complete = tx.inputs.iter().all(|i| !i.script.is_empty() || !i.witnesses.is_empty());
    let (weight, estimate) = if complete {
        (super::sign::finish(&tx, 0).weight, false)
    } else {
        match estimated_weight(&types, &tx) {
            Some(w) => (w, true),
            None => (super::sign::finish(&tx, 0).weight, true),
        }
    };
    let mut p = Preview {
        chain_id: chain.id.to_owned(),
        txid: (complete || types.iter().all(|t| t.is_some_and(|(t, _)| t.is_segwit()))).then(|| hex(&tx.hash())),
        version: tx.version,
        locktime: tx.locktime,
        rbf: false,
        inputs,
        outputs,
        total_in: None,
        total_out: 0,
        fee: None,
        fee_rate: None,
        vsize: vsize_of(weight),
        weight,
        size_is_estimate: estimate,
        keys: Vec::new(),
        complete,
        warnings: Vec::new(),
    };
    p.finish(&chain);
    Ok(p)
}

/// The type of a standard single-key output, from its script (and for
/// P2SH, from how a signed input spends it).
fn guess_type(script_pubkey: &[u8], script_sig: &[u8], witness: &[Vec<u8>]) -> Option<ScriptType> {
    match script_pubkey {
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] if script_pubkey.len() == 25 => {
            // a signed input shows whether the key is compressed
            let n = *script_sig.first().unwrap_or(&0) as usize;
            match script_sig.get(n + 1) {
                Some(65) => Some(ScriptType::P2pkhUncompressed),
                _ => Some(ScriptType::P2pkh),
            }
        }
        [0x00, 0x14, ..] if script_pubkey.len() == 22 => Some(ScriptType::P2wpkh),
        [0x51, 0x20, ..] if script_pubkey.len() == 34 => Some(ScriptType::P2tr),
        [0xa9, 0x14, .., 0x87] if script_pubkey.len() == 23 && script_sig.len() == 23 && witness.len() == 2 => Some(ScriptType::P2shP2wpkh),
        _ => None,
    }
}

/// Preview a PSBT, from this tool or another wallet.
pub(crate) fn preview_psbt(chain_id: &str, psbt: &[u8], held: &[HeldKey]) -> Result<Preview> {
    let chain = chain(chain_id)?;
    let p = Psbt::parse(psbt).map_err(|e| err(format!("psbt: {e}")))?;
    let ut = p.unsigned_tx();
    let all_taproot_utxos = (0..ut.input_count()).all(|n| p.utxo(n).is_ok_and(|u| u.script.first() == Some(&0x51)));
    let mut types = Vec::new();
    let mut inputs = Vec::new();
    let mut unverified = 0;
    for (n, (raw_in, inp)) in ut.inputs().zip(p.inputs()).enumerate() {
        let utxo = match p.utxo(n) {
            Ok(u) => Some(u),
            Err(outscript::Error::MissingUtxo) => None,
            Err(e) => return Err(err(format!("input {n}: {e}: refusing this PSBT"))),
        };
        let spk = utxo.map(|u| u.script.to_vec());
        let own = spk.as_deref().and_then(|s| owner(held, s));
        // A key of ours may sign a script we don't model (multisig): its
        // signatures or BIP-32 records name it.
        let named = || {
            held.iter().find(|k| {
                k.pubkey.is_some_and(|pk| {
                    inp.partial_sig(&pk).is_some()
                        || inp.map().records_of(outscript::psbt::input::BIP32_DERIVATION).any(|r| r.key_data() == pk)
                        || inp.tap_internal_key().is_some_and(|x| x[..] == pk[1..])
                })
            })
        };
        let owner_key = own.map(|(k, _)| k).or_else(named);
        let key = owner_key.map(|k| k.handle.clone());
        let watch_only = owner_key.is_some_and(|k| k.watch);
        let script = own.and_then(|(_, t)| t).or_else(|| {
            let s = spk.as_deref()?;
            match inp.redeem_script() {
                Some([0x00, 0x14, ..]) if s.first() == Some(&0xa9) => Some(ScriptType::P2shP2wpkh),
                _ => guess_type(s, &[], &[]),
            }
        });
        let verified = inp.non_witness_utxo().is_some() || all_taproot_utxos;
        if utxo.is_some() && !verified {
            unverified += 1;
        }
        let signed = inp.is_finalized() || inp.partial_sigs().next().is_some() || inp.tap_key_sig().is_some();
        let sighash = inp.sighash_type().and_then(|t| u8::try_from(t).ok()).map(Sighash).or(script.map(Sighash::default_for));
        types.push(script.map(|t| (t, sighash.is_some_and(|s| s.0 != 0))));
        inputs.push(PreviewInput {
            txo: txo_string(&raw_in.txid, raw_in.vout),
            amount_sats: utxo.map(|u| u.amount),
            address: spk.as_deref().and_then(|s| chain.address_of(s)),
            script,
            script_pubkey: spk.as_deref().map(hex),
            key,
            watch_only,
            signer: watch_only.then_some(WATCH_SIGNER),
            sighash,
            sequence: raw_in.sequence,
            signed,
            amount_verified: verified,
            height: None,
            confirmed: None,
        });
    }
    let outputs: Vec<PreviewOutput> = ut
        .outputs()
        .map(|o| {
            let own = owner(held, o.script);
            let kind = if o.script.first() == Some(&0x6a) {
                OutputKind::Data
            } else if own.is_some() {
                OutputKind::Change
            } else {
                OutputKind::Payment
            };
            output_of(&chain, o.script, o.amount, kind, own.map(|(k, _)| k.handle.clone()))
        })
        .collect();
    let tx = BtcTx::from_bytes(ut.bytes()).map_err(|e| err(format!("psbt transaction: {e}")))?;
    let (weight, estimate) = match estimated_weight(&types, &tx) {
        Some(w) => (w, true),
        None => (super::sign::finish(&tx, 0).weight, true),
    };
    let mut pv = Preview {
        chain_id: chain.id.to_owned(),
        txid: types.iter().all(|t| t.is_some_and(|(t, _)| t.is_segwit())).then(|| hex(&ut.txid())),
        version: ut.version(),
        locktime: ut.locktime(),
        rbf: false,
        inputs,
        outputs,
        total_in: None,
        total_out: 0,
        fee: None,
        fee_rate: None,
        vsize: vsize_of(weight),
        weight,
        size_is_estimate: estimate,
        keys: Vec::new(),
        complete: p.is_finalized(),
        warnings: Vec::new(),
    };
    pv.finish(&chain);
    if unverified > 0 {
        pv.warnings.push(Warning {
            code: "unverified_amount",
            message: format!(
                "{unverified} input amount(s) are stated by the PSBT without their previous transaction: a wrong amount could hide a larger fee. Check them against your own records."
            ),
        });
    }
    Ok(pv)
}
