//! Solana transaction engine for the KeyTool: build a message from a JSON
//! spec, sign it with every held key it needs (through [`KeySource`]), export
//! it signed, partially signed or unsigned, complete it with signatures made
//! elsewhere, and decode any message or transaction for review.
//!
//! Everything here is offline. The async helpers in [`online`] (blockhash,
//! nonce state, rent, mints, ATAs, fee, simulate, send) only run when the
//! caller asks.
//!
//! # Message spec (JSON)
//!
//! ```json
//! {
//!   "feePayer": "<base58>",
//!   "recentBlockhash": "<base58>",
//!   "nonce": { "account": "<base58>", "authority": "<base58>", "value": "<base58 current nonce>" },
//!   "instructions": [ { "type": "transfer", "from": "<b58>", "to": "<b58>", "lamports": "1000000" } ],
//!   "signers": ["<KeySource handle>", "..."]
//! }
//! ```
//!
//! Give exactly one of `recentBlockhash` and `nonce`. With `nonce`,
//! `AdvanceNonceAccount` becomes the first instruction and the nonce value
//! anchors the message (the transaction then never expires). Offline,
//! `nonce.value` is required; [`online::prepare`] fetches a missing blockhash
//! or nonce value. Each handle in `signers` signs the slot of its public key
//! when the message needs it; the others are reported as unused. Amounts are
//! JSON numbers or strings.
//!
//! Instruction types (`type`):
//!
//! | type | fields |
//! |---|---|
//! | `transfer` | `from`, `to`, `lamports` or `amount` (decimal SOL) |
//! | `createAccount` | `from`, `newAccount`, `lamports`/`amount`, `space`, `owner` |
//! | `createNonceAccount` | `from`, `nonceAccount`, `authority`, `lamports`/`amount` (prepare: rent-exempt minimum) |
//! | `advanceNonce` | `nonceAccount`, `authority` |
//! | `withdrawNonce` | `nonceAccount`, `authority`, `to`, `lamports`/`amount` |
//! | `authorizeNonce` | `nonceAccount`, `authority`, `newAuthority` |
//! | `computeUnitLimit` | `units` |
//! | `computeUnitPrice` | `microLamports` (the priority fee per compute unit) |
//! | `memo` | `text`, optional `signers` (SPL Memo v2) |
//! | `tokenTransfer` | `owner`, `to` (the recipient WALLET), `mint`, `amount` (decimal) or `baseUnits`, `decimals`, `tokenProgram` (`spl-token` / `spl-token-2022`), optional `createRecipientAta` (default true), `payer` (ATA rent; default fee payer), `source` (default owner's ATA) |
//! | `createAta` | `owner`, `mint`, `tokenProgram`, optional `payer` |
//! | `raw` | `programId`, `accounts: [{pubkey, signer, writable}]`, `data`, `encoding` (`hex` default, `base58`, `base64`) |
//!
//! `tokenTransfer` uses `TransferChecked` with the amount scaled exactly (more
//! decimals than the mint has is an error) and sends to the ATA derived from
//! `to`. `to` must be a wallet, never a token account: [`online::prepare`]
//! refuses a token account (and Token-2022 mints with an active transfer fee);
//! offline only an off-curve `to` can be flagged, as a warning.
//!
//! Messages are legacy. v0 messages (address lookup tables) are decoded,
//! signed and completed, but not built: compiling one needs the tables'
//! contents from the network.
//!
//! # Output (build, sign, addSignatures, inspect)
//!
//! ```json
//! {
//!   "transaction": "<base64>", "transactionBase58": "<base58>",
//!   "message": "<base64>", "messageBase58": "<base58>",
//!   "signature": "<base58 fee-payer signature: the tx id>" | null,
//!   "complete": true,
//!   "missingSigners": ["<base58>"],
//!   "signedBy": [{ "pubkey": "<base58>", "key": "<handle>" }],
//!   "unusedKeys": ["<handle>"],
//!   "warnings": ["..."],
//!   "preview": { ... see preview::preview ... }
//! }
//! ```
//!
//! A partially signed `transaction` keeps all-zero signatures in the missing
//! slots: hand it (or `message`) to the other signers, then complete it with
//! [`add_signatures`] or [`sign`].

#![allow(dead_code)] // wired into KeyTool:* requests by the session layer

use base64::Engine as _;
use serde_json::{json, Value};

use super::KeySource;

pub(crate) mod ix;
pub(crate) mod message;
pub(crate) mod online;
pub(crate) mod preview;
pub(crate) mod sign;
pub(crate) mod spec;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use message::{Message, Transaction};
pub(crate) use spec::MessageSpec;

pub(crate) type Pubkey = [u8; 32];

fn b58(k: &[u8]) -> String {
    bs58::encode(k).into_string()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Compile a spec into an unsigned transaction, plus the spec's warnings.
pub(crate) fn compile(spec: &MessageSpec) -> Result<(Transaction, Vec<String>), String> {
    let lowered = spec.lower()?;
    let msg = Message::compile(&lowered.fee_payer, &lowered.instructions, &lowered.blockhash)?;
    let tx = Transaction::from_message(msg);
    if tx.size() > message::MAX_TX_SIZE {
        return Err(format!("transaction too large: {} bytes (at most {})", tx.size(), message::MAX_TX_SIZE));
    }
    Ok((tx, lowered.warnings))
}

/// Build from a spec and sign with its `signers`.
pub(crate) fn build(spec: &MessageSpec, keys: &dyn KeySource) -> Result<Value, String> {
    let (mut tx, warnings) = compile(spec)?;
    let signed = sign::sign_tx(&mut tx, keys, &spec.signers)?;
    Ok(output(&tx, &signed, warnings))
}

/// [`build`] from JSON.
pub(crate) fn build_json(spec: &Value, keys: &dyn KeySource) -> Result<Value, String> {
    build(&MessageSpec::from_json(spec)?, keys)
}

/// Decode a transaction or bare message given as base64 or base58.
pub(crate) fn decode_input(s: &str) -> Result<Transaction, String> {
    let s = s.trim();
    let mut first_err = None;
    let mut candidates = Vec::new();
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(s) {
        candidates.push(raw);
    }
    if let Ok(raw) = bs58::decode(s).into_vec() {
        candidates.push(raw);
    }
    for raw in candidates {
        match Transaction::parse_any(&raw) {
            Ok(tx) => return Ok(tx),
            Err(e) => first_err = first_err.or(Some(e)),
        }
    }
    Err(first_err.unwrap_or_else(|| "not base64 or base58".into()))
}

/// Sign an existing transaction or message with held keys `handles`.
pub(crate) fn sign(input: &str, keys: &dyn KeySource, handles: &[String]) -> Result<Value, String> {
    let mut tx = decode_input(input)?;
    let signed = sign::sign_tx(&mut tx, keys, handles)?;
    Ok(output(&tx, &signed, vec![]))
}

/// A signature made elsewhere: the signer and 64 bytes in base58, base64 or
/// hex.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct ExternalSignature {
    pub pubkey: String,
    pub signature: String,
}

fn decode_sig(s: &str) -> Result<[u8; 64], String> {
    let s = s.trim();
    let raw = if s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        spec::decode_data(s, Some("hex")).ok()
    } else {
        bs58::decode(s).into_vec().ok().filter(|v| v.len() == 64).or_else(|| base64::engine::general_purpose::STANDARD.decode(s).ok())
    };
    raw.and_then(|v| <[u8; 64]>::try_from(v).ok()).ok_or_else(|| format!("{s:?} is not a 64-byte signature"))
}

/// Complete a transaction with signatures made elsewhere; each must verify.
pub(crate) fn add_signatures(input: &str, sigs: &[ExternalSignature]) -> Result<Value, String> {
    let mut tx = decode_input(input)?;
    for s in sigs {
        sign::add_signature(&mut tx, &spec::b58_32(&s.pubkey, "pubkey")?, &decode_sig(&s.signature)?)?;
    }
    Ok(output(&tx, &sign::Signed::default(), vec![]))
}

/// Decode a transaction or message for review (no signing).
pub(crate) fn inspect(input: &str) -> Result<Value, String> {
    Ok(output(&decode_input(input)?, &sign::Signed::default(), vec![]))
}

/// The JSON every operation returns (see the module docs).
pub(crate) fn output(tx: &Transaction, signed: &sign::Signed, mut warnings: Vec<String>) -> Value {
    let preview = preview::preview(tx);
    if let Some(w) = preview["warnings"].as_array() {
        warnings.extend(w.iter().filter_map(|w| w.as_str().map(String::from)));
    }
    if tx.size() > message::MAX_TX_SIZE {
        warnings.push(format!("transaction too large: {} bytes (at most {})", tx.size(), message::MAX_TX_SIZE));
    }
    let missing = preview["missingSigners"].clone();
    let complete = missing.as_array().is_some_and(|m| m.is_empty());
    let raw = tx.serialize();
    let first = tx.signatures.first().filter(|s| s.iter().any(|b| *b != 0));
    json!({
        "transaction": b64(&raw),
        "transactionBase58": b58(&raw),
        "message": b64(&tx.message_bytes),
        "messageBase58": b58(&tx.message_bytes),
        "signature": first.map(|s| b58(s)),
        "complete": complete,
        "missingSigners": missing,
        "signedBy": signed.by.iter().map(|(pk, h)| json!({ "pubkey": b58(pk), "key": h })).collect::<Vec<_>>(),
        "unusedKeys": signed.unused,
        "warnings": warnings,
        "preview": preview,
    })
}
