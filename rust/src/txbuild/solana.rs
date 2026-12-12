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
//!   "version": "legacy" | "v0",
//!   "addressLookupTables": [{ "account": "<base58>", "addresses": ["<base58>"] }],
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
//! Messages are legacy unless `"version": "v0"`. A v0 message may load
//! accounts from address lookup tables, given in order as
//! `"addressLookupTables": [{ "account": "<b58>", "addresses": ["<b58>", ...] }]`
//! (the table's full contents, index 0 first). Offline the addresses must be
//! given; [`online::prepare`] fetches the missing ones
//! ([`online::lookup_table`]). Signers, the fee payer and every invoked
//! program stay static keys; each other account is loaded from the first
//! table that holds it (see [`message`] for the exact order, which matches
//! `@solana/web3.js` `MessageV0.compile`). A table that holds none of them is
//! left out, with a warning. The preview resolves looked-up accounts when the
//! tables are known (`build`, or `sign` / `addSignatures` / `inspect` given
//! the tables) and says so when they are not.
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
//!   "watchOnly": [{ "pubkey": "<base58>", "key": "<handle>" }],
//!   "warnings": ["..."],
//!   "preview": { ... see preview::preview ... }
//! }
//! ```
//!
//! A partially signed `transaction` keeps all-zero signatures in the missing
//! slots: hand it (or `message`) to the other signers, then complete it with
//! [`add_signatures`] or [`sign`]. A watch-only signer handle (a public key
//! held without its secret, [`KeySource::is_watch_only`]) signs nothing: its
//! slot stays empty and is listed in `watchOnly` (it is among
//! `missingSigners` too) — its owner signs `message` with an external
//! ed25519 signer and the signature is spliced in by [`add_signatures`].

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

pub(crate) use message::{Message, TableContents, Transaction};
pub(crate) use spec::MessageSpec;

pub(crate) type Pubkey = [u8; 32];

fn b58(k: &[u8]) -> String {
    bs58::encode(k).into_string()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A compiled spec: the unsigned transaction, the spec's warnings, and the
/// lookup tables it was compiled against (to resolve them in the preview).
pub(crate) struct Compiled {
    pub tx: Transaction,
    pub warnings: Vec<String>,
    pub tables: Vec<TableContents>,
}

/// Compile a spec into an unsigned transaction.
pub(crate) fn compile(spec: &MessageSpec) -> Result<Compiled, String> {
    let lowered = spec.lower()?;
    let mut warnings = lowered.warnings;
    let msg = if lowered.v0 {
        let m = Message::compile_v0(&lowered.fee_payer, &lowered.instructions, &lowered.blockhash, &lowered.tables)?;
        for t in &lowered.tables {
            if !m.lookups.iter().any(|l| l.account == t.account) {
                warnings.push(format!("lookup table {} holds none of the accounts this message can load from a table: left out", b58(&t.account)));
            }
        }
        m
    } else {
        Message::compile(&lowered.fee_payer, &lowered.instructions, &lowered.blockhash)?
    };
    let tx = Transaction::from_message(msg);
    if tx.size() > message::MAX_TX_SIZE {
        let hint = if lowered.v0 { "" } else { "; a v0 message with address lookup tables is smaller" };
        return Err(format!("transaction too large: {} bytes (at most {}){hint}", tx.size(), message::MAX_TX_SIZE));
    }
    Ok(Compiled { tx, warnings, tables: lowered.tables })
}

/// Build from a spec and sign with its `signers`.
pub(crate) fn build(spec: &MessageSpec, keys: &dyn KeySource) -> Result<Value, String> {
    let Compiled { mut tx, warnings, tables } = compile(spec)?;
    let signed = sign::sign_tx(&mut tx, keys, &spec.signers)?;
    Ok(output(&tx, &signed, warnings, &tables))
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
/// `tables` (optional) resolve a v0 message's lookups in the preview.
pub(crate) fn sign(input: &str, keys: &dyn KeySource, handles: &[String], tables: &[TableContents]) -> Result<Value, String> {
    let mut tx = decode_input(input)?;
    let signed = sign::sign_tx(&mut tx, keys, handles)?;
    Ok(output(&tx, &signed, vec![], tables))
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
pub(crate) fn add_signatures(input: &str, sigs: &[ExternalSignature], tables: &[TableContents]) -> Result<Value, String> {
    let mut tx = decode_input(input)?;
    for s in sigs {
        sign::add_signature(&mut tx, &spec::b58_32(&s.pubkey, "pubkey")?, &decode_sig(&s.signature)?)?;
    }
    Ok(output(&tx, &sign::Signed::default(), vec![], tables))
}

/// Decode a transaction or message for review (no signing); `tables`
/// (optional) resolve a v0 message's lookups.
pub(crate) fn inspect(input: &str, tables: &[TableContents]) -> Result<Value, String> {
    Ok(output(&decode_input(input)?, &sign::Signed::default(), vec![], tables))
}

/// The JSON every operation returns (see the module docs). `tables` resolve
/// the lookups of a v0 message in the preview.
pub(crate) fn output(tx: &Transaction, signed: &sign::Signed, mut warnings: Vec<String>, tables: &[TableContents]) -> Value {
    let preview = preview::preview_with(tx, tables);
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
        "watchOnly": signed.watch.iter().map(|(pk, h)| json!({ "pubkey": b58(pk), "key": h })).collect::<Vec<_>>(),
        "warnings": warnings,
        "preview": preview,
    })
}
