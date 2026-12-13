//! Unsigned requests for an air-gapped signer, and turning its answer into a
//! broadcastable transaction.
//!
//! [`build_request`] takes the same `Transaction` object the TSS
//! `Account:signAndSendTransaction` accepts and produces, per chain:
//!
//! - **bitcoin** → a BIP-174 PSBT with `witness_utxo` (+ `redeem_script` for
//!   wrapped segwit, `non_witness_utxo` for legacy when the node can supply the
//!   previous tx) and a `bip32_derivation` per input/change output naming the
//!   signer's master fingerprint and full path — what Keystone / Coldcard /
//!   SeedSigner need to find the key. UR `crypto-psbt` or BBQr `P`.
//! - **ethereum** → `eth-sign-request` whose sign-data is the exact signing
//!   preimage (EIP-155 RLP for legacy, `0x02||rlp` for type-2), with the leaf
//!   derivation path + fingerprint. The signer answers with just the 65-byte
//!   signature (`eth-signature`); we attach it to the unsigned tx.
//! - **solana** → `sol-sign-request` carrying the serialized message; the
//!   signer answers `sol-signature` (64 bytes) and we assemble the tx.
//!
//! Every request gets a uuid `request-id`; the unsigned material is kept in
//! the Env cache under it so [`accept`] can match the signer's response (or
//! the host passes `RequestId` explicitly for signed PSBTs, which carry none).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::time::Duration;

use super::decoder::Payload;
use super::import::{account_key_info, AccountKeyInfo};
use super::registry::{self, BtcSignRequest, BtcSignature, EthDataType, EthSignRequest, EthSignature, KeyPath, SolSignRequest, SolSignType, SolSignature, TronDataType, TronSignRequest, TronSignature};
use super::Transport;
use crate::models::account::Account;
use crate::{Env, Error, Result};

/// A blocking JSON-RPC call to the chain node. The browser cannot block, so
/// there the caller must supply what the node would have (the UTXOs, the
/// nonce and fees, the blockhash) — the Ledger path does, fetching it async.
#[cfg(not(target_arch = "wasm32"))]
fn node_call(url: &str, method: &str, params: Json) -> Result<Json> {
    crate::rpc::call(url, method, params)
}
#[cfg(target_arch = "wasm32")]
fn node_call(_url: &str, method: &str, _params: Json) -> Result<Json> {
    Err(Error::Env(format!("{method}: no blocking node access in this build — supply the data in the Transaction")))
}

const PENDING_TTL: Duration = Duration::from_secs(24 * 3600);

/// An unsigned request awaiting the signer, as stored in the cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub request_id: String,
    pub account: String,
    /// `bitcoin` | `ethereum` | `solana` | `tron`.
    pub chain: String,
    /// bitcoin: the unsigned PSBT (hex). ethereum: the EvmTxRequest as JSON.
    /// solana: the message bytes (hex). tron: `{rawData}` (hex). A message
    /// request: `{sign: "message", scheme, message}` (hex) — see
    /// [`build_message_request`].
    pub unsigned: Json,
    /// What the signer is asked to sign (hex): PSBT bytes, EVM sign-data,
    /// Solana message.
    pub sign_data: String,
    pub created: String,
}

fn pending_key(id: &str) -> String {
    format!("airgap:req:{id}")
}

pub fn pending_save(env: &Env, p: &Pending) -> Result<()> {
    env.cache_store(&pending_key(&p.request_id), &serde_json::to_vec(p).map_err(|e| Error::Env(e.to_string()))?, PENDING_TTL)
}

pub fn pending_load(env: &Env, id: &str) -> Result<Option<Pending>> {
    Ok(env.cache_load(&pending_key(id))?.and_then(|b| serde_json::from_slice(&b).ok()))
}

pub fn pending_delete(env: &Env, id: &str) -> Result<()> {
    env.cache_delete(&[&pending_key(id)])
}

/// Framing options.
#[derive(Debug, Clone, Default)]
pub struct Framing {
    pub transport: Transport,
    pub max_fragment_len: Option<usize>,
    pub max_part_len: Option<usize>,
    pub extra_parts: Option<usize>,
}

/// A built request, ready to display.
#[derive(Debug, Clone, Serialize)]
pub struct Built {
    pub request_id: String,
    pub chain: String,
    pub account: String,
    pub transport: String,
    /// UR type (`crypto-psbt`, `eth-sign-request`, `sol-sign-request`) or the
    /// BBQr file type letter.
    pub format: String,
    /// The QR frames, in display order (loop them for an animated QR).
    pub parts: Vec<String>,
    /// The unsigned material for hosts with another channel: `psbt` (base64),
    /// `signData` (hex), `message` (base58) — plus a human summary.
    pub payload: Json,
}

fn fp_bytes(info: &AccountKeyInfo) -> Result<[u8; 4]> {
    let s = info.master_fingerprint.as_deref().ok_or_else(|| Error::Env("signer master fingerprint unknown for this account — re-import the key with its origin".into()))?;
    let b = super::unhex(s)?;
    b.as_slice().try_into().map_err(|_| Error::Env("bad master fingerprint".into()))
}

fn fp_u32(info: &AccountKeyInfo) -> Option<u32> {
    info.master_fingerprint.as_deref().and_then(|s| super::unhex(s).ok()).and_then(|b| b.as_slice().try_into().ok()).map(u32::from_be_bytes)
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).map_err(|e| Error::Env(format!("base64url: {e}")))
}

fn load_airgap_account(env: &Env, account_id: &str) -> Result<(Account, AccountKeyInfo)> {
    let account = crate::models::account::fetch(env, account_id)?.ok_or_else(|| Error::Env("account not found".into()))?;
    let wallet = crate::models::wallet::fetch(env, &account.wallet)?.ok_or_else(|| Error::Env("wallet not found".into()))?;
    if !super::import::is_signer_protocol(&wallet.protocol) {
        return Err(Error::Env(format!("account {account_id} is not on an external signer wallet (protocol {})", wallet.protocol)));
    }
    let info = account_key_info(env, account_id)?.unwrap_or(AccountKeyInfo { master_fingerprint: None, path: account.path.clone(), script: String::new(), curve: account.curve.clone() });
    Ok((account, info))
}

/// Build the unsigned request for `account_id`. `tx` is the `Transaction`
/// object; `rpc` (optional) fills nonce/gas/blockhash/UTXOs from the node —
/// without it the host must supply them.
pub fn build_request(env: &Env, account_id: &str, tx: &Json, framing: &Framing, rpc: Option<&str>) -> Result<Built> {
    let (account, info) = load_airgap_account(env, account_id)?;
    let request_id = registry::new_request_id();
    let rid = registry::uuid_hyphenated(&request_id);
    match account.kind.as_str() {
        "bitcoin" => build_bitcoin(env, &account, &info, tx, framing, rpc, &rid),
        "ethereum" => build_ethereum(env, &account, &info, tx, framing, rpc, request_id),
        "solana" => build_solana(env, &account, &info, tx, framing, rpc, request_id),
        "tron" => build_tron(env, &account, &info, tx, framing, request_id),
        other => Err(Error::Env(format!("air-gap signing not supported for {other} accounts"))),
    }
}

// ── Messages ─────────────────────────────────────────────────────────────────

/// What a message request asks the signer to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// The chain's plain signed message: EIP-191 `personal_sign`, a Solana
    /// message, a Bitcoin signed message (BIP-137), TronWeb `signMessageV2`.
    Plain,
    /// EIP-712 typed data — `message` is the typed-data JSON (EVM only).
    TypedData,
}

fn is_message(p: &Pending) -> bool {
    p.unsigned.get("sign").and_then(Json::as_str) == Some("message")
}

/// The key a Bitcoin account signs messages with — its first receive address
/// (`…/0/0`): `(path, compressed public key)`.
pub(crate) fn bitcoin_message_key(account: &Account, info: &AccountKeyInfo) -> Result<(KeyPath, [u8; 33])> {
    let account_pub: [u8; 33] = b64url_decode(&account.pubkey)?.try_into().map_err(|_| Error::Env("account pubkey not 33 bytes".into()))?;
    let account_cc: [u8; 32] = b64url_decode(&account.chaincode)?.try_into().map_err(|_| Error::Env("account chaincode not 32 bytes".into()))?;
    let (child, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[0, 0]).map_err(|e| Error::Env(e.to_string()))?;
    Ok((KeyPath::parse(&info.path)?.child(&[0, 0]), child))
}

/// Build the request for `account_id` to sign `message` — arbitrary bytes, or
/// the typed-data JSON for [`MessageKind::TypedData`] — as the signer's own
/// request type: `eth-sign-request` (personal message / typed data),
/// `sol-sign-request` (message), `btc-sign-request`, `tron-sign-request`
/// (personal message). The answer comes back through [`accept`] like a
/// transaction's, and is only accepted if it is the account's signature over
/// exactly this message.
pub fn build_message_request(env: &Env, account_id: &str, message: &[u8], kind: MessageKind, framing: &Framing) -> Result<Built> {
    let (account, info) = load_airgap_account(env, account_id)?;
    if message.is_empty() {
        return Err(Error::Env("nothing to sign: the message is empty".into()));
    }
    // These are Keystone's request types; a BBQr signer has no reader for them.
    if framing.transport != Transport::Ur {
        return Err(Error::Env("message requests are UR requests (Keystone's): BBQr signers are not asked to sign messages this way".into()));
    }
    let request_id = registry::new_request_id();
    let rid = registry::uuid_hyphenated(&request_id);
    let mut path = KeyPath::parse(&info.path)?;
    path.source_fingerprint = fp_u32(&info);
    let origin = Some("libwallet".to_owned());
    if kind == MessageKind::TypedData && account.kind != "ethereum" {
        return Err(Error::Env(format!("typed data is signed by ethereum accounts, not {}", account.kind)));
    }
    let (scheme, ur_type, cbor) = match account.kind.as_str() {
        "ethereum" => {
            let data_type = match kind {
                MessageKind::Plain => EthDataType::PersonalMessage,
                MessageKind::TypedData => {
                    // What we will verify against must be what the signer shows.
                    let text = std::str::from_utf8(message).map_err(|_| Error::Env("typed data must be JSON text".into()))?;
                    crate::eip712::parse(text).and_then(|td| td.hash()).map_err(Error::Env)?;
                    EthDataType::TypedData
                }
            };
            let address: Option<[u8; 20]> = super::unhex(&account.address).ok().and_then(|a| a.try_into().ok());
            let r = EthSignRequest { request_id, sign_data: message.to_vec(), data_type, chain_id: None, derivation_path: path, address, origin };
            (if kind == MessageKind::TypedData { "eip712" } else { "eip191" }, registry::UR_ETH_SIGN_REQUEST, r.to_cbor())
        }
        "solana" => {
            let pk = crate::solana::pubkey_from_b64url(&account.pubkey).ok_or_else(|| Error::Env("bad account pubkey".into()))?;
            if crate::solana::payload_is_signable_tx(message, &pk) {
                return Err(Error::Env("refusing to sign: the message parses as a Solana transaction for this account".into()));
            }
            let r = SolSignRequest { request_id, sign_data: message.to_vec(), derivation_path: path, address: Some(pk), origin, sign_type: SolSignType::Message };
            ("solana", registry::UR_SOL_SIGN_REQUEST, r.to_cbor())
        }
        "bitcoin" => {
            let (mut key_path, _) = bitcoin_message_key(&account, &info)?;
            key_path.source_fingerprint = fp_u32(&info);
            let r = BtcSignRequest { request_id, sign_data: message.to_vec(), derivation_paths: vec![key_path], addresses: Some(vec![account.address.clone()]), origin };
            ("bip137", registry::UR_BTC_SIGN_REQUEST, r.to_cbor())
        }
        "tron" => {
            let r = TronSignRequest { request_id, sign_data: message.to_vec(), data_type: TronDataType::PersonalMessage, derivation_path: path, address: None, origin };
            ("tron", registry::UR_TRON_SIGN_REQUEST, r.to_cbor())
        }
        other => return Err(Error::Env(format!("air-gap message signing not supported for {other} accounts"))),
    };
    let cbor = super::cbor::to_bytes(&cbor)?;
    let (format, parts) = frames(ur_type, &cbor, outscript::bbqr::FileType::CBOR, &cbor, framing)?;
    pending_save(
        env,
        &Pending {
            request_id: rid.clone(),
            account: account.id.clone(),
            chain: account.kind.clone(),
            unsigned: json!({ "sign": "message", "scheme": scheme, "message": super::hex(message) }),
            sign_data: super::hex(message),
            created: crate::now_rfc3339(),
        },
    )?;
    use base64::Engine;
    Ok(Built {
        request_id: rid,
        chain: account.kind.clone(),
        account: account.id.clone(),
        transport: framing.transport.as_str().into(),
        format,
        parts,
        payload: json!({ "message": base64::engine::general_purpose::STANDARD.encode(message), "scheme": scheme, "derivationPath": info.path }),
    })
}

/// The signer's answer to a message request: its signature in the encoding
/// the chain's software path returns (EVM / Tron `0x` hex `r ‖ s ‖ v`, Solana
/// base58, Bitcoin base64), once it verifies under the account's key over the
/// pending message.
fn accept_message(env: &Env, p: &Pending, signature: &[u8]) -> Result<Accepted> {
    use base64::Engine;
    let account = crate::models::account::fetch(env, &p.account)?.ok_or_else(|| Error::Env("account not found".into()))?;
    let message = super::unhex(p.unsigned.get("message").and_then(Json::as_str).unwrap_or(""))?;
    let scheme = p.unsigned.get("scheme").and_then(Json::as_str).unwrap_or("");
    let wrong = |e: Error| Error::Env(format!("signature does not match account {}: {e}", account.address));
    let encoded = match scheme {
        "eip191" => format!("0x{}", super::hex(&crate::evm::rsv_for_address(&crate::evm::personal_sign_digest(&message), signature, &account.address).map_err(wrong)?)),
        "eip712" => {
            let digest = std::str::from_utf8(&message).map_err(|e| e.to_string()).and_then(crate::eip712::parse).and_then(|td| td.hash()).map_err(Error::Env)?;
            format!("0x{}", super::hex(&crate::evm::rsv_for_address(&digest, signature, &account.address).map_err(wrong)?))
        }
        "tron" => format!("0x{}", super::hex(&crate::tron::message_signature(&account, &message, signature).map_err(wrong)?)),
        "solana" => {
            let sig: [u8; 64] = signature.try_into().map_err(|_| Error::Env(format!("sol signature must be 64 bytes, got {}", signature.len())))?;
            let pk = crate::solana::pubkey_from_b64url(&account.pubkey).ok_or_else(|| Error::Env("bad account pubkey".into()))?;
            if !crate::tss::ed25519_verify(&pk, &message, &sig) {
                return Err(Error::Env(format!("sol signature does not verify under account {}", account.address)));
            }
            bs58::encode(sig).into_string()
        }
        "bip137" => {
            let info = account_key_info(env, &account.id)?.ok_or_else(|| Error::Env("signer key info missing for this account".into()))?;
            let (_, key) = bitcoin_message_key(&account, &info)?;
            if !crate::bitcoin::verify_message_compact("bitcoin", &message, signature, &key) {
                return Err(Error::Env(format!("bitcoin message signature does not verify under {}", account.address)));
            }
            base64::engine::general_purpose::STANDARD.encode(signature)
        }
        other => return Err(Error::Env(format!("unknown message scheme {other:?}"))),
    };
    pending_delete(env, &p.request_id)?;
    Ok(Accepted {
        request_id: Some(p.request_id.clone()),
        kind: "message",
        chain: p.chain.clone(),
        account: p.account.clone(),
        raw: String::new(),
        id: String::new(),
        signature: encoded,
        psbt: None,
        chain_id: None,
    })
}

/// A Bitcoin message signature as text: bare base64, or the armoured block
/// (`-----BEGIN BITCOIN SIGNED MESSAGE-----` … `-----BEGIN SIGNATURE-----`,
/// address, signature) some signers show.
fn bitcoin_signature_text(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let decode = |l: &str| base64::engine::general_purpose::STANDARD.decode(l.trim()).ok().filter(|b| b.len() == 65);
    if let Some(sig) = decode(text) {
        return Some(sig);
    }
    let after = text.split("-----BEGIN SIGNATURE-----").nth(1)?;
    after.lines().take_while(|l| !l.starts_with("-----END")).find_map(decode)
}

fn frames(ur_type: &str, cbor: &[u8], bbqr_type: outscript::bbqr::FileType, raw_for_bbqr: &[u8], f: &Framing) -> Result<(String, Vec<String>)> {
    match f.transport {
        Transport::Ur => Ok((ur_type.to_owned(), super::ur_parts(ur_type, cbor, f.max_fragment_len, f.extra_parts)?)),
        Transport::Bbqr => Ok((bbqr_type.as_char().to_string(), super::bbqr_parts(raw_for_bbqr, bbqr_type, f.max_part_len, true)?)),
    }
}

// ── Bitcoin: PSBT ────────────────────────────────────────────────────────────

/// The Bitcoin-family chains an air-gapped PSBT is built for: `(name, SLIP-44
/// coin type of the account that signs it, whether the chain has segwit)`.
/// A multi-chain signer (Keystone, Passport…) exports one account per coin —
/// Litecoin under coin type 2, Dogecoin under 3 — and signs a chain only with
/// that chain's keys.
fn bitcoin_chain(chain_id: &str) -> Option<(&'static str, u32, bool)> {
    match chain_id {
        "bitcoin" => Some(("Bitcoin", 0, true)),
        "litecoin" => Some(("Litecoin", 2, true)),
        "dogecoin" => Some(("Dogecoin", 3, false)),
        "bitcoin-cash" => Some(("Bitcoin Cash", 145, false)),
        _ => None,
    }
}

/// The SLIP-44 coin type in an account's origin path (`m/<purpose>'/<coin>'/…`).
fn path_coin_type(path: &str) -> Option<u32> {
    KeyPath::parse(path).ok()?.components.get(1).map(|c| c & !registry::HARDENED)
}

/// Refuse to sign `chain_id` with an account that is not the signer's account
/// for that chain (a Litecoin request with the Bitcoin `m/84'/0'/…` key, say),
/// naming the wallet's account for it when there is one. A chain without
/// segwit (Dogecoin, Bitcoin Cash) is signed with a P2PKH account only.
fn check_chain_account(env: &Env, account: &Account, info: &AccountKeyInfo, chain_id: &str, script: &str) -> Result<()> {
    let (name, want, segwit) = bitcoin_chain(chain_id).ok_or_else(|| Error::Env(format!("air-gapped signing on {chain_id:?} is not supported (bitcoin, litecoin, dogecoin, bitcoin-cash)")))?;
    let have = path_coin_type(&info.path);
    // An origin with no coin type cannot be checked: kept for Bitcoin only.
    if have != Some(want) && !(have.is_none() && want == 0) {
        let held = match have {
            Some(0) => format!("the signer's Bitcoin key ({})", info.path),
            Some(1) => format!("the signer's testnet key ({})", info.path),
            Some(2) => format!("the signer's Litecoin key ({})", info.path),
            Some(3) => format!("the signer's Dogecoin key ({})", info.path),
            Some(145) => format!("the signer's Bitcoin Cash key ({})", info.path),
            _ => format!("the key at {:?}", info.path),
        };
        let sibling = crate::models::account::list(env)?
            .into_iter()
            .filter(|a| a.wallet == account.wallet && a.kind == "bitcoin" && a.id != account.id)
            .find_map(|a| account_key_info(env, &a.id).ok().flatten().filter(|i| path_coin_type(&i.path) == Some(want)).map(|i| (a.id, i.path)));
        return Err(Error::Env(match sibling {
            Some((id, path)) => format!("account {} holds {held}, not a {name} one: sign {name} with account {id} ({path})", account.id),
            None => format!("account {} holds {held}, not a {name} one, and this signer has no {name} account (coin type {want}): import the device's {name} account", account.id),
        }));
    }
    if !segwit && script != "p2pkh" {
        return Err(Error::Env(format!("{name} has no segwit: account {} is {script} ({}); sign {name} with a P2PKH (m/44'/{want}'/…) account", account.id, info.path)));
    }
    Ok(())
}

/// Plan a one-shot PSBT spend exactly as the preview does. Online adapters
/// pass the resulting explicit transaction on so the device sees the inputs
/// whose previous transactions were fetched. Offline requests use it here.
pub(crate) fn bitcoin_auto_plan(
    account: &Account,
    script: &str,
    tx: &Json,
    all: &[crate::bitcoin::DiscoveredUtxo],
) -> Result<crate::bitcoin::TransferPlan> {
    if tx.get("Memo").is_some_and(|m| !m.is_null() && m.as_str() != Some("")) {
        return Err(Error::Env("Transaction.Memo is text, on a prepared transaction ({UTXOs, Outputs})".into()));
    }
    let to = tx.get("To").or_else(|| tx.get("to")).and_then(Json::as_str).ok_or_else(|| Error::Env("Transaction.To (or Outputs) required".into()))?;
    let amount = tx.get("Amount").or_else(|| tx.get("amount")).and_then(Json::as_u64).ok_or_else(|| Error::Env("Transaction.Amount (sats) required".into()))?;
    let fee_rate = tx.get("FeeRate").and_then(Json::as_u64).unwrap_or(10);
    let chain_id = tx.get("ChainId").and_then(Json::as_str).unwrap_or("bitcoin");
    let control = crate::handlers::account::coin_control(tx).map_err(|e| Error::Env(e.message))?;
    let spend = crate::bitcoin::Spend::Outputs(vec![(to.to_owned(), amount)]);
    crate::bitcoin::plan_transfer(account, chain_id, Some(script), &spend, fee_rate, all, &control)
}

fn build_bitcoin(env: &Env, account: &Account, info: &AccountKeyInfo, tx: &Json, framing: &Framing, rpc: Option<&str>, rid: &str) -> Result<Built> {
    use crate::bitcoin::DiscoveredUtxo;
    use outscript::btcraw::{RawTx, RawTxIn, RawTxOut};
    use outscript::psbt::Psbt;

    let memo = tx.get("Memo").and_then(Json::as_str).filter(|m| !m.is_empty());
    if tx.get("Memo").is_some_and(|m| !m.is_null() && !m.is_string()) {
        return Err(Error::Env("Transaction.Memo must be text".into()));
    }
    let fee_rate = tx.get("FeeRate").and_then(Json::as_u64).unwrap_or(10);
    let chain_id = tx.get("ChainId").and_then(Json::as_str).unwrap_or("bitcoin");
    let script = if info.script.is_empty() { "p2wpkh" } else { info.script.as_str() };
    check_chain_account(env, account, info, chain_id, script)?;
    let segwit = bitcoin_chain(chain_id).is_some_and(|(_, _, segwit)| segwit);

    let account_pub: [u8; 33] = b64url_decode(&account.pubkey)?.try_into().map_err(|_| Error::Env("account pubkey not 33 bytes".into()))?;
    let account_cc: [u8; 32] = b64url_decode(&account.chaincode)?.try_into().map_err(|_| Error::Env("account chaincode not 32 bytes".into()))?;
    let origin = KeyPath::parse(&info.path)?;
    let fp = fp_bytes(info)?;

    // UTXOs: supplied (offline) or discovered through the node.
    let all: Vec<DiscoveredUtxo> = match tx.get("UTXOs").and_then(Json::as_array) {
        Some(arr) if !arr.is_empty() => arr
            .iter()
            .map(|u| {
                Ok(DiscoveredUtxo {
                    // `txo` ("txid:vout"), or the software path's `txid` + `vout`.
                    txo: match (u.get("txo").and_then(Json::as_str), u.get("txid").and_then(Json::as_str)) {
                        (Some(txo), _) => txo.to_owned(),
                        (None, Some(txid)) => format!("{}:{}", txid.trim_start_matches("0x"), u.get("vout").and_then(Json::as_u64).unwrap_or(0)),
                        (None, None) => return Err(Error::Env("UTXO txo (or txid + vout) required".into())),
                    },
                    amount_sats: u.get("amount_sats").or_else(|| u.get("amount")).and_then(Json::as_u64).ok_or_else(|| Error::Env("UTXO amount_sats required".into()))?,
                    height: u.get("height").and_then(Json::as_i64).unwrap_or(0),
                    path: u.get("path").and_then(Json::as_str).unwrap_or("m/0/0").to_owned(),
                    // A script *kind* (`p2wpkh`, …). The software path's raw
                    // scriptPubKey hex is not one: the account's own is used.
                    script: u.get("script").and_then(Json::as_str).filter(|k| matches!(*k, "p2pkh" | "p2sh:p2wpkh" | "p2wpkh" | "p2tr")).unwrap_or(script).to_owned(),
                })
            })
            .collect::<Result<_>>()?,
        _ => {
            if tx.get("Outputs").and_then(Json::as_array).is_some_and(|a| !a.is_empty()) {
                return Err(Error::Env("explicit Outputs need UTXOs (use Account:prepareTransaction)".into()));
            }
            let url = rpc.ok_or_else(|| Error::Env("no RPC: pass Transaction.UTXOs or an RPC/network to discover them".into()))?;
            crate::bitcoin::parse_native_utxos(&node_call(url, "modchain_assets", json!([account.xpub()?]))?)?
        }
    };
    if all.is_empty() {
        return Err(Error::Env("no spendable UTXOs".into()));
    }
    // A prepared transaction spends every listed input, in order. A direct
    // {To, Amount} request still needs selection from the supplied coins.
    let (selected, outputs) = match tx.get("Outputs").and_then(Json::as_array).filter(|a| !a.is_empty()) {
        Some(arr) => {
            let control = crate::handlers::account::coin_control(tx).map_err(|e| Error::Env(e.message))?;
            if !control.inputs.is_empty() || !control.exclude.is_empty() || control.confirmed_only {
                return Err(Error::Env("apply coin control in Account:prepareTransaction before signing explicit outputs".into()));
            }
            let outputs = arr.iter().map(|o| {
                let address = o.get("address").and_then(Json::as_str).ok_or_else(|| Error::Env("output address required".into()))?;
                let amount = o.get("amount").and_then(Json::as_u64).ok_or_else(|| Error::Env("output amount (sats) required".into()))?;
                Ok(crate::bitcoin::PlannedOutput { address: address.to_owned(), amount, path: o.get("path").and_then(Json::as_str).map(str::to_owned) })
            }).collect::<Result<Vec<_>>>()?;
            (all, outputs)
        }
        None => {
            let plan = bitcoin_auto_plan(account, script, tx, &all)?;
            (plan.inputs.into_iter().map(|i| i.utxo).collect(), plan.outputs)
        }
    };
    let total_in = selected.iter().try_fold(0u64, |sum, u| sum.checked_add(u.amount_sats)).ok_or_else(|| Error::Env("input total overflows".into()))?;
    let total_out = outputs.iter().try_fold(0u64, |sum, o| sum.checked_add(o.amount)).ok_or_else(|| Error::Env("output total overflows".into()))?;
    let fee = total_in.checked_sub(total_out).ok_or_else(|| Error::Env(format!("insufficient funds: inputs {total_in} < outputs {total_out}")))?;
    if tx.get("Fee").is_some_and(|v| v.as_u64() != Some(fee)) {
        return Err(Error::Env("Transaction.Fee does not match the inputs less the outputs".into()));
    }
    // Paths are verified against the account below. Change is never part of
    // the amount shown to the user as paid to recipients.
    let change: u64 = outputs.iter().filter(|o| o.path.is_some()).map(|o| o.amount).sum();
    let want_sats = total_out - change;
    let to = outputs.iter().find(|o| o.path.is_none()).map(|o| o.address.as_str()).unwrap_or_default();

    // Per-input key + scriptPubKey.
    struct In {
        txid: [u8; 32],
        vout: u32,
        amount: u64,
        child_pub: [u8; 33],
        path: Vec<u32>,
        script_pubkey: Vec<u8>,
        redeem: Option<Vec<u8>>,
        scheme: String,
    }
    let mut ins = Vec::with_capacity(selected.len());
    let mut seen = std::collections::HashSet::new();
    for u in &selected {
        let (txid, vout) = crate::bitcoin::parse_txo_ref(&u.txo)?;
        if !seen.insert((txid, vout)) {
            return Err(Error::Env(format!("input {} is spent twice", u.txo)));
        }
        let (branch, index) = u.hd_path()?;
        let (child_pub, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[branch, index]).map_err(|e| Error::Env(e.to_string()))?;
        let scheme = if u.script.is_empty() { script.to_owned() } else { u.script.clone() };
        if !segwit && scheme != "p2pkh" {
            return Err(Error::Env(format!("input {}: {scheme} on {chain_id}, which has no segwit", u.txo)));
        }
        let pk = outscript::crypto::secp256k1::SecpPublicKey::from_sec1(&child_pub).map_err(|e| Error::Env(format!("{e:?}")))?;
        let s = outscript::script::Script::new(pk);
        let script_pubkey = s.out(&scheme).map_err(|e| Error::Env(format!("script {scheme}: {e}")))?.bytes().to_vec();
        let redeem = if scheme == "p2sh:p2wpkh" { Some(s.out("p2wpkh").map_err(|e| Error::Env(format!("{e}")))?.bytes().to_vec()) } else { None };
        let mut path = origin.components.clone();
        path.extend([branch, index]);
        ins.push(In { txid, vout, amount: u.amount_sats, child_pub, path, script_pubkey, redeem, scheme });
    }

    // Decode every output on the selected chain, including change. Litecoin
    // P2SH and Monacoin P2PKH share the Base58 version 0x32.
    let mut btx = outscript::btctx::BtcTx { version: 2, locktime: 0, ..Default::default() };
    // Outputs that pay back to the account: (index, key, path) — what tells
    // the signer they are change.
    let mut own_outputs: Vec<(usize, [u8; 33], Vec<u32>)> = Vec::new();
    let mut amounts: Vec<u64> = Vec::new();
    let tag = if chain_id == "bitcoin-cash" { "bitcoincash" } else { chain_id };
    for (n, crate::bitcoin::PlannedOutput { address, amount, path }) in outputs.iter().enumerate() {
        // An address of this chain only: `add_output` alone takes any
        // network's (a `bc1…` on a Litecoin request, a testnet one…).
        crate::bitcoin::add_chain_output(&mut btx, chain_id, address, *amount).map_err(|e| Error::Env(format!("output {n}: {e}")))?;
        amounts.push(*amount);
        // `path` ("m/1/5") names the account key an output pays to; it is
        // only taken as the account's when that key really gives the address.
        if let Some(path) = path {
            let rel: Vec<u32> = KeyPath::parse(path)?.components;
            if rel.len() != 2 || rel.iter().any(|c| c & 0x8000_0000 != 0) {
                return Err(Error::Env(format!("output path {path} is not a <change>/<index> path under the account")));
            }
            let (child, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &rel).map_err(|e| Error::Env(e.to_string()))?;
            if crate::bitcoin::address_for(&child, script, tag)? != *address {
                return Err(Error::Env(format!("output {address} is not this account's address at {path}")));
            }
            let mut p = origin.components.clone();
            p.extend(rel);
            own_outputs.push((n, child, p));
        }
    }
    if let Some(memo) = memo {
        crate::bitcoin::add_memo_output(&mut btx, memo)?;
        amounts.push(0);
    }
    let raw_ins: Vec<RawTxIn> = ins.iter().map(|i| RawTxIn { txid: i.txid, vout: i.vout, script_sig: &[], sequence: 0xffff_fffd, witness: &[] }).collect();
    let raw_outs: Vec<RawTxOut> = btx.outputs.iter().enumerate().map(|(n, o)| RawTxOut { amount: amounts[n], script: &o.script }).collect();
    let raw = RawTx { version: 2, inputs: &raw_ins, outputs: &raw_outs, locktime: 0 };

    let mut psbt = Psbt::create_to_vec(&raw).map_err(|e| Error::Env(format!("psbt create: {e}")))?;
    let sighash: u32 = if chain_id == "bitcoin-cash" { 0x41 } else { 1 };
    for (n, i) in ins.iter().enumerate() {
        psbt = with_psbt(&psbt, |p, out| p.set_witness_utxo(n, i.amount, &i.script_pubkey, out))?;
        if let Some(r) = &i.redeem {
            psbt = with_psbt(&psbt, |p, out| p.set_redeem_script(n, r, out))?;
        }
        // The whole previous transaction (`non_witness_utxo`): required for a
        // legacy input, and what lets a signer check a segwit input's amount.
        // Taken from `Transaction.PrevTxs` ({txid: raw hex}) when the caller
        // has it — only if it really is that transaction — else, for a legacy
        // input, fetched when a node is available (bitcoind getrawtransaction).
        if i.scheme != "p2tr" {
            let txid_hex = super::hex(&i.txid);
            let supplied = tx.get("PrevTxs").and_then(|m| m.get(&txid_hex)).and_then(Json::as_str).and_then(|h| super::unhex(h).ok()).filter(|prev| is_tx(prev, &i.txid));
            let prev = match (supplied, rpc) {
                (Some(prev), _) => Some(prev),
                (None, Some(url)) if i.scheme == "p2pkh" => match node_call(url, "getrawtransaction", json!([txid_hex])) {
                    Ok(Json::String(h)) => super::unhex(&h).ok(),
                    _ => None,
                },
                _ => None,
            };
            if let Some(prev) = prev {
                psbt = with_psbt(&psbt, |p, out| p.set_non_witness_utxo(n, &prev, out))?;
            }
        }
        if i.scheme == "p2tr" {
            let xonly: [u8; 32] = i.child_pub[1..].try_into().unwrap();
            psbt = with_psbt(&psbt, |p, out| p.set_tap_internal_key(n, &xonly, out))?;
            // PSBT_IN_TAP_BIP32_DERIVATION (0x16): key = xonly pubkey, value =
            // compact-size(0 leaf hashes) || fingerprint || path (LE u32s).
            let mut key = vec![0x16];
            key.extend_from_slice(&xonly);
            let mut val = vec![0u8];
            val.extend_from_slice(&fp);
            for c in &i.path {
                val.extend_from_slice(&c.to_le_bytes());
            }
            psbt = with_psbt(&psbt, |p, out| p.set_input_record(n, &key, &val, out))?;
        } else {
            psbt = with_psbt(&psbt, |p, out| p.add_input_bip32_derivation(n, &i.child_pub, fp, &i.path, out))?;
        }
        if sighash != 1 {
            psbt = with_psbt(&psbt, |p, out| p.set_sighash_type(n, sighash, out))?;
        }
    }
    for (n, child, path) in &own_outputs {
        psbt = with_psbt(&psbt, |p, out| p.add_output_bip32_derivation(*n, child, fp, path, out))?;
    }

    use base64::Engine;
    let psbt_b64 = base64::engine::general_purpose::STANDARD.encode(&psbt);
    let cbor = registry::psbt_to_cbor(&psbt);
    let (format, parts) = frames(registry::UR_PSBT, &cbor, outscript::bbqr::FileType::PSBT, &psbt, framing)?;
    let pending = Pending {
        request_id: rid.to_owned(),
        account: account.id.clone(),
        chain: "bitcoin".into(),
        unsigned: json!({ "psbt": super::hex(&psbt), "chainId": chain_id }),
        sign_data: super::hex(&psbt),
        created: crate::now_rfc3339(),
    };
    pending_save(env, &pending)?;
    Ok(Built {
        request_id: rid.to_owned(),
        chain: "bitcoin".into(),
        account: account.id.clone(),
        transport: framing.transport.as_str().into(),
        format,
        parts,
        payload: json!({
            "psbt": psbt_b64,
            "summary": { "to": to, "amount_sats": want_sats, "fee_sats": fee, "change_sats": change, "inputs": ins.len(), "outputs": amounts.len(), "feeRate": fee_rate, "chainId": chain_id },
        }),
    })
}

/// Whether `raw` is the transaction `txid` names (either byte order).
fn is_tx(raw: &[u8], txid: &[u8; 32]) -> bool {
    unsigned_txid(raw).is_ok_and(|id| id == *txid || id.iter().rev().eq(txid.iter()))
}

/// Apply one `*_to_slice` PSBT updater into a fresh Vec.
fn with_psbt<F>(psbt: &[u8], f: F) -> Result<Vec<u8>>
where
    F: Fn(&outscript::psbt::Psbt<'_>, &mut [u8]) -> std::result::Result<usize, outscript::Error>,
{
    let p = outscript::psbt::Psbt::parse(psbt).map_err(|e| Error::Env(format!("psbt: {e}")))?;
    let mut out = vec![0u8; psbt.len() + 1024];
    let n = f(&p, &mut out).map_err(|e| Error::Env(format!("psbt update: {e}")))?;
    out.truncate(n);
    Ok(out)
}

// ── Ethereum: eth-sign-request ───────────────────────────────────────────────

fn build_ethereum(env: &Env, account: &Account, info: &AccountKeyInfo, tx: &Json, framing: &Framing, rpc: Option<&str>, request_id: [u8; 16]) -> Result<Built> {
    // Fill nonce/gas/fees from the node when asked; otherwise the caller's
    // Transaction must be complete (offline flow).
    let tx = match rpc {
        #[cfg(not(target_arch = "wasm32"))]
        Some(url) => {
            let params = json!({ "Transaction": tx });
            let filled = crate::rt::block_on(crate::handlers::account::evm_fill(&account.address, url, &params)).map_err(|e| Error::Env(e.message))?;
            filled["Transaction"].clone()
        }
        #[cfg(target_arch = "wasm32")]
        Some(_) => {
            return Err(Error::Env("no blocking node access in this build — supply a complete Transaction".into()));
        }
        None => tx.clone(),
    };
    for required in ["nonce", "gas", "chainId"] {
        if tx.get(required).is_none() {
            return Err(Error::Env(format!("Transaction.{required} required (or pass RPC/Network to fill it)")));
        }
    }
    if tx.get("gasPrice").is_none() && tx.get("maxFeePerGas").is_none() {
        return Err(Error::Env("Transaction.gasPrice or maxFeePerGas required (or pass RPC/Network to fill it)".into()));
    }
    let req = crate::handlers::account::evm_request_from_tx(&tx).map_err(|e| Error::Env(e.message))?;
    let unsigned = crate::evm::build_unsigned(&req)?;
    let sign_data = unsigned.sign_bytes().map_err(|e| Error::Env(format!("{e}")))?;

    let mut path = KeyPath::parse(&info.path)?;
    path.source_fingerprint = fp_u32(info);
    let address: Option<[u8; 20]> = super::unhex(&account.address).ok().and_then(|a| a.try_into().ok());
    let r = EthSignRequest {
        request_id,
        sign_data: sign_data.clone(),
        data_type: if req.eip1559 { EthDataType::TypedTransaction } else { EthDataType::Transaction },
        chain_id: Some(req.chain_id),
        derivation_path: path,
        address,
        origin: Some("libwallet".into()),
    };
    let cbor = super::cbor::to_bytes(&r.to_cbor())?;
    let (format, parts) = frames(registry::UR_ETH_SIGN_REQUEST, &cbor, outscript::bbqr::FileType::CBOR, &cbor, framing)?;
    let rid = registry::uuid_hyphenated(&request_id);
    pending_save(
        env,
        &Pending {
            request_id: rid.clone(),
            account: account.id.clone(),
            chain: "ethereum".into(),
            unsigned: tx.clone(),
            sign_data: super::hex(&sign_data),
            created: crate::now_rfc3339(),
        },
    )?;
    Ok(Built {
        request_id: rid,
        chain: "ethereum".into(),
        account: account.id.clone(),
        transport: framing.transport.as_str().into(),
        format,
        parts,
        payload: json!({
            "signData": format!("0x{}", super::hex(&sign_data)),
            "dataType": r.data_type as u8,
            "transaction": tx,
            "derivationPath": info.path,
        }),
    })
}

// ── Solana: sol-sign-request ─────────────────────────────────────────────────

fn build_solana(env: &Env, account: &Account, info: &AccountKeyInfo, tx: &Json, framing: &Framing, rpc: Option<&str>, request_id: [u8; 16]) -> Result<Built> {
    let from = crate::solana::pubkey_from_b64url(&account.pubkey).ok_or_else(|| Error::Env("bad account pubkey".into()))?;
    // Either a prebuilt message (dApp tx) or a transfer {to, value, recentBlockhash?}.
    let message: Vec<u8> = if let Some(m) = tx.get("message").or_else(|| tx.get("Message")).and_then(Json::as_str) {
        signer_message(m, &from)?
    } else {
        let to_b58 = tx.get("to").and_then(Json::as_str).ok_or_else(|| Error::Env("Transaction.to required".into()))?;
        let lamports = crate::handlers::account::solana_lamports(tx.get("value")).map_err(|e| Error::Env(e.message))?;
        let bh_b58 = match tx.get("recentBlockhash").and_then(Json::as_str) {
            Some(b) => b.to_owned(),
            None => {
                let url = rpc.ok_or_else(|| Error::Env("Transaction.recentBlockhash required (or pass RPC/Network to fetch it)".into()))?;
                let bh = node_call(url, "getLatestBlockhash", json!([]))?;
                bh.get("value").and_then(|v| v.get("blockhash")).and_then(Json::as_str).ok_or_else(|| Error::Env("no blockhash in response".into()))?.to_owned()
            }
        };
        let blockhash = b58_32(&bh_b58)?;
        let to = b58_32(to_b58)?;
        crate::solana::build_transfer_message(&from, &to, lamports, &blockhash)
    };
    let mut path = KeyPath::parse(&info.path)?;
    path.source_fingerprint = fp_u32(info);
    let r = SolSignRequest { request_id, sign_data: message.clone(), derivation_path: path, address: Some(from), origin: Some("libwallet".into()), sign_type: SolSignType::Transaction };
    let cbor = super::cbor::to_bytes(&r.to_cbor())?;
    let (format, parts) = frames(registry::UR_SOL_SIGN_REQUEST, &cbor, outscript::bbqr::FileType::CBOR, &cbor, framing)?;
    let rid = registry::uuid_hyphenated(&request_id);
    pending_save(
        env,
        &Pending {
            request_id: rid.clone(),
            account: account.id.clone(),
            chain: "solana".into(),
            unsigned: json!({ "message": super::hex(&message) }),
            sign_data: super::hex(&message),
            created: crate::now_rfc3339(),
        },
    )?;
    Ok(Built {
        request_id: rid,
        chain: "solana".into(),
        account: account.id.clone(),
        transport: framing.transport.as_str().into(),
        format,
        parts,
        payload: json!({ "message": bs58::encode(&message).into_string(), "derivationPath": info.path }),
    })
}

fn b58_32(s: &str) -> Result<[u8; 32]> {
    bs58::decode(s).into_vec().map_err(|e| Error::Env(format!("base58: {e}")))?.try_into().map_err(|_| Error::Env("expected 32 bytes".into()))
}

/// A prebuilt message (base58 or base64), accepted only if it is a
/// transaction message naming `signer` as a signer — never arbitrary bytes.
/// Some strings decode both ways: the reading that names the signer wins.
fn signer_message(s: &str, signer: &[u8; 32]) -> Result<Vec<u8>> {
    use base64::Engine;
    let b58 = bs58::decode(s).into_vec().ok();
    let b64 = base64::engine::general_purpose::STANDARD.decode(s).ok();
    if b58.is_none() && b64.is_none() {
        return Err(Error::Env("Transaction.message must be base58 or base64".into()));
    }
    [b58, b64]
        .into_iter()
        .flatten()
        .find(|m| crate::solana::find_signer_slot(m, signer).is_some())
        .ok_or_else(|| Error::Env("Transaction.message does not name this account as a signer".into()))
}

// ── Accepting the signer's answer ────────────────────────────────────────────

/// A finalized, signed transaction.
#[derive(Debug, Clone, Serialize)]
pub struct Accepted {
    pub request_id: Option<String>,
    /// `transaction` (`raw` + `id`) or `message` (`signature` only).
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub chain: String,
    pub account: String,
    /// bitcoin/ethereum: `0x`-hex raw tx; solana: base58 raw tx.
    pub raw: String,
    /// bitcoin txid / ethereum tx hash (keccak of raw) / solana signature.
    pub id: String,
    /// The signature as received (hex), for the host's records.
    pub signature: String,
    /// bitcoin only: the finalized PSBT (base64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psbt: Option<String>,
    /// bitcoin only: the Bitcoin-family chain the transaction is for
    /// (`bitcoin`, `litecoin`, `dogecoin`, `bitcoin-cash`), whose node it is
    /// sent to.
    #[serde(rename = "chainId", skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
}

/// Turn the signer's response into a signed transaction. `request_id` is
/// required when the payload does not carry one (signed PSBTs, signed raw
/// transactions, bare signatures); when both are present they must agree.
/// Every answer is bound to a pending request: a payload with no matching
/// pending request is refused, never finalized on its own.
pub fn accept(env: &Env, payload: &Payload, request_id: Option<&str>) -> Result<Accepted> {
    match payload {
        Payload::Ur { ur_type, cbor } => {
            let v = super::cbor::from_bytes(cbor)?;
            match ur_type.as_str() {
                registry::UR_PSBT | registry::UR_PSBT_NEW => accept_psbt(env, &registry::psbt_from_cbor(cbor)?, request_id),
                registry::UR_ETH_SIGNATURE => {
                    let s = EthSignature::from_cbor(&v)?;
                    let rid = resolve_rid(s.request_id.as_ref(), request_id)?;
                    accept_eth(env, &rid, &s.signature)
                }
                registry::UR_SOL_SIGNATURE => {
                    let s = SolSignature::from_cbor(&v)?;
                    let rid = resolve_rid(s.request_id.as_ref(), request_id)?;
                    accept_sol(env, &rid, &s.signature)
                }
                registry::UR_TRON_SIGNATURE => {
                    let s = TronSignature::from_cbor(&v)?;
                    let rid = resolve_rid(s.request_id.as_ref(), request_id)?;
                    accept_tron(env, &rid, &s.signature)
                }
                registry::UR_BTC_SIGNATURE => {
                    let s = BtcSignature::from_cbor(&v)?;
                    let rid = resolve_rid(s.request_id.as_ref(), request_id)?;
                    accept_bytes(env, &s.signature, Some(&rid))
                }
                registry::UR_BYTES => {
                    let b = outscript::bcur::cbor_to_bytes(cbor).map_err(|e| Error::Env(format!("{e}")))?.to_vec();
                    accept_bytes(env, &b, request_id)
                }
                other => Err(Error::Env(format!("UR type {other} is not a signer response"))),
            }
        }
        Payload::Bbqr { file_type, data } => match file_type {
            'P' => accept_psbt(env, data, request_id),
            'T' => accept_signed_raw_tx(env, data, request_id),
            _ => accept_bytes(env, data, request_id),
        },
        Payload::Raw(text) => {
            let t = text.trim();
            use base64::Engine;
            if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(t) {
                if b.starts_with(b"psbt\xff") {
                    return accept_psbt(env, &b, request_id);
                }
            }
            // A Bitcoin message signature is base64 text (bare or armoured).
            let pending = request_id.and_then(|rid| pending_load(env, rid).ok().flatten());
            if pending.as_ref().is_some_and(|p| p.chain == "bitcoin" && is_message(p)) {
                let sig = bitcoin_signature_text(t).ok_or_else(|| Error::Env("not a Bitcoin message signature (base64, 65 bytes)".into()))?;
                return accept_bytes(env, &sig, request_id);
            }
            if let Ok(b) = super::unhex(t) {
                return accept_bytes(env, &b, request_id);
            }
            if let Ok(b) = bs58::decode(t).into_vec() {
                return accept_bytes(env, &b, request_id);
            }
            Err(Error::Env("unrecognized signature payload".into()))
        }
    }
}

fn resolve_rid(in_payload: Option<&[u8; 16]>, given: Option<&str>) -> Result<String> {
    match (in_payload, given) {
        (Some(p), Some(g)) => {
            let ps = registry::uuid_hyphenated(p);
            if registry::uuid_parse(g)? != *p {
                return Err(Error::Env(format!("signature is for request {ps}, not {g}")));
            }
            Ok(ps)
        }
        (Some(p), None) => Ok(registry::uuid_hyphenated(p)),
        (None, Some(g)) => Ok(g.to_owned()),
        (None, None) => Err(Error::Env("signature carries no request-id: pass RequestId".into())),
    }
}

/// Raw bytes with no type: decide by the pending request's chain.
fn accept_bytes(env: &Env, bytes: &[u8], request_id: Option<&str>) -> Result<Accepted> {
    if bytes.starts_with(b"psbt\xff") {
        return accept_psbt(env, bytes, request_id);
    }
    let rid = request_id.ok_or_else(|| Error::Env("bare signature: pass RequestId".into()))?;
    let p = pending_load(env, rid)?.ok_or_else(|| Error::Env(format!("no pending request {rid} (expired?)")))?;
    if is_message(&p) {
        return accept_message(env, &p, bytes);
    }
    match p.chain.as_str() {
        "ethereum" => accept_eth(env, rid, bytes),
        "solana" => accept_sol(env, rid, bytes),
        "tron" => accept_tron(env, rid, bytes),
        "bitcoin" => accept_signed_raw_tx(env, bytes, Some(rid)),
        other => Err(Error::Env(format!("unexpected chain {other}"))),
    }
}

/// The pending bitcoin request a signed PSBT / raw transaction answers. These
/// payloads carry no request id and — unlike an eth/sol signature, which is
/// verified against the account key — nothing in them proves which account
/// they spend from, so the *only* thing tying the signer's answer to what the
/// user approved is the pending unsigned transaction. No pending request, no
/// acceptance: a scanned PSBT/transaction that we did not ask for is never
/// finalized or handed back for broadcast.
fn pending_bitcoin(env: &Env, request_id: Option<&str>) -> Result<(Pending, Vec<u8>)> {
    let rid = request_id.ok_or_else(|| Error::Env("signed bitcoin transaction carries no request-id: pass RequestId".into()))?;
    let p = pending_load(env, rid)?.ok_or_else(|| Error::Env(format!("no pending request {rid} (expired?)")))?;
    if p.chain != "bitcoin" {
        return Err(Error::Env(format!("request {rid} is a {} request, not bitcoin", p.chain)));
    }
    if is_message(&p) {
        return Err(Error::Env(format!("request {rid} asks for a message signature, not a transaction")));
    }
    let ours = super::unhex(p.unsigned.get("psbt").and_then(Json::as_str).unwrap_or(""))?;
    Ok((p, ours))
}

pub(crate) fn accept_psbt(env: &Env, signed: &[u8], request_id: Option<&str>) -> Result<Accepted> {
    use outscript::psbt::Psbt;
    let theirs = Psbt::parse(signed).map_err(|e| Error::Env(format!("signed psbt: {e}")))?;
    // Combine with our unsigned PSBT (restores any records a signer dropped).
    // The signed PSBT must be for exactly the transaction we asked for.
    let (pending, ours) = pending_bitcoin(env, request_id)?;
    let ours_p = Psbt::parse(&ours).map_err(|e| Error::Env(format!("pending psbt: {e}")))?;
    if ours_p.unsigned_tx().txid() != theirs.unsigned_tx().txid() {
        return Err(Error::Env("signed PSBT is for a different transaction than the pending request".into()));
    }
    let combined = ours_p.combine_to_vec(&theirs).map_err(|e| Error::Env(format!("psbt combine: {e}")))?;
    let c = Psbt::parse(&combined).map_err(|e| Error::Env(format!("{e}")))?;
    let (finalized, done) = if c.is_finalized() { (combined.clone(), c.unsigned_tx().input_count()) } else { c.finalize_to_vec().map_err(|e| Error::Env(format!("psbt finalize: {e}")))? };
    let f = Psbt::parse(&finalized).map_err(|e| Error::Env(format!("{e}")))?;
    if done < f.unsigned_tx().input_count() || !f.is_finalized() {
        return Err(Error::Env(format!("PSBT not fully signed: {done}/{} inputs finalized", f.unsigned_tx().input_count())));
    }
    let raw = f.extract_tx_to_vec().map_err(|e| Error::Env(format!("psbt extract: {e}")))?;
    // Belt and braces: what we hand back for broadcast is the pending tx.
    if unsigned_txid(&raw)? != ours_p.unsigned_tx().txid() {
        return Err(Error::Env("finalized transaction differs from the pending request".into()));
    }
    let txid = {
        let h = outscript::hash::dsha256(&strip_witness(&raw).unwrap_or_else(|| raw.clone()));
        let mut t = h.to_vec();
        t.reverse();
        super::hex(&t)
    };
    use base64::Engine;
    let chain_id = pending_chain_id(&pending);
    let _ = pending_delete(env, &pending.request_id);
    Ok(Accepted {
        request_id: Some(pending.request_id),
        kind: "transaction",
        chain: "bitcoin".into(),
        account: pending.account,
        raw: format!("0x{}", super::hex(&raw)),
        id: txid,
        signature: String::new(),
        psbt: Some(base64::engine::general_purpose::STANDARD.encode(&finalized)),
        chain_id,
    })
}

/// A signer that returns the fully signed raw transaction (BBQr `T`, or bare
/// bytes). It is accepted only as the signed form of the pending request's
/// transaction: with its scriptSigs and witnesses removed it must hash to the
/// pending PSBT's unsigned-tx txid (same inputs, sequences, outputs, version
/// and locktime). Anything else is refused and the request stays pending.
fn accept_signed_raw_tx(env: &Env, raw: &[u8], request_id: Option<&str>) -> Result<Accepted> {
    use outscript::psbt::Psbt;
    let (pending, ours) = pending_bitcoin(env, request_id)?;
    let ours_p = Psbt::parse(&ours).map_err(|e| Error::Env(format!("pending psbt: {e}")))?;
    let tx = outscript::btctx::BtcTx::from_bytes(raw).map_err(|e| Error::Env(format!("signed transaction: {e}")))?;
    if tx.to_bytes().len() != raw.len() {
        return Err(Error::Env("signed transaction has trailing or non-canonical data".into()));
    }
    if unsigned_txid(raw)? != ours_p.unsigned_tx().txid() {
        return Err(Error::Env("signed transaction is not the transaction of the pending request".into()));
    }
    if tx.inputs.iter().any(|i| i.script.is_empty() && i.witnesses.is_empty()) {
        return Err(Error::Env("transaction is not fully signed".into()));
    }
    let txid = {
        let h = outscript::hash::dsha256(&strip_witness(raw).unwrap_or_else(|| raw.to_vec()));
        let mut t = h.to_vec();
        t.reverse();
        super::hex(&t)
    };
    let chain_id = pending_chain_id(&pending);
    let _ = pending_delete(env, &pending.request_id);
    Ok(Accepted {
        request_id: Some(pending.request_id),
        kind: "transaction",
        chain: "bitcoin".into(),
        account: pending.account,
        raw: format!("0x{}", super::hex(raw)),
        id: txid,
        signature: String::new(),
        psbt: None,
        chain_id,
    })
}

/// The chain a pending bitcoin request's PSBT was built for.
fn pending_chain_id(p: &Pending) -> Option<String> {
    Some(p.unsigned.get("chainId").and_then(Json::as_str).unwrap_or("bitcoin").to_owned())
}

/// The txid (display byte order) of `raw` with every scriptSig and witness
/// removed — what a PSBT's unsigned transaction hashes to.
fn unsigned_txid(raw: &[u8]) -> Result<[u8; 32]> {
    let mut tx = outscript::btctx::BtcTx::from_bytes(raw).map_err(|e| Error::Env(format!("signed transaction: {e}")))?;
    for i in &mut tx.inputs {
        i.script.clear();
        i.witnesses.clear();
    }
    let mut h = outscript::hash::dsha256(&tx.to_bytes());
    h.reverse();
    Ok(h)
}

/// The non-witness serialization of a segwit tx (for the txid), or None when
/// the tx is not segwit-serialized.
fn strip_witness(raw: &[u8]) -> Option<Vec<u8>> {
    let tx = outscript::btctx::BtcTx::from_bytes(raw).ok()?;
    let mut legacy = tx;
    for i in &mut legacy.inputs {
        i.witnesses.clear();
    }
    Some(legacy.to_bytes())
}

fn accept_eth(env: &Env, rid: &str, signature: &[u8]) -> Result<Accepted> {
    let p = pending_load(env, rid)?.ok_or_else(|| Error::Env(format!("no pending request {rid} (expired?)")))?;
    if p.chain != "ethereum" {
        return Err(Error::Env(format!("request {rid} is a {} request, not ethereum", p.chain)));
    }
    if is_message(&p) {
        return accept_message(env, &p, signature);
    }
    if signature.len() != 65 && signature.len() != 64 {
        return Err(Error::Env(format!("eth signature must be 64/65 bytes, got {}", signature.len())));
    }
    let account = crate::models::account::fetch(env, &p.account)?.ok_or_else(|| Error::Env("account not found".into()))?;
    let req = crate::handlers::account::evm_request_from_tx(&p.unsigned).map_err(|e| Error::Env(e.message))?;
    let r = &signature[..32];
    let s = &signature[32..64];
    // v may be a recovery id (0/1), 27/28, or EIP-155 (chainId*2+35+parity);
    // normalize, then confirm by recovering the sender — trying the other
    // parity if the device's convention surprised us.
    let v_hint = signature.get(64).copied();
    let mut parities: Vec<u8> = match v_hint {
        Some(v) if v < 2 => vec![v, 1 - v],
        Some(v) if v == 27 || v == 28 => vec![v - 27, 1 - (v - 27)],
        Some(v) if v >= 35 => {
            let par = ((v as u64 - 35) % 2) as u8;
            vec![par, 1 - par]
        }
        _ => vec![0, 1],
    };
    let want = account.address.to_lowercase();
    let mut last_err = None;
    for parity in parities.drain(..) {
        let unsigned = crate::evm::build_unsigned(&req)?;
        match crate::evm::attach_signature(unsigned, r, s, parity) {
            Ok(raw) => match crate::evm::recover_sender(&raw) {
                Ok(from) if from.to_lowercase() == want => {
                    let hash = purecrypto::hash::keccak256(&raw);
                    pending_delete(env, rid)?;
                    return Ok(Accepted {
                        request_id: Some(rid.to_owned()),
                        kind: "transaction",
                        chain: "ethereum".into(),
                        account: p.account.clone(),
                        raw: format!("0x{}", super::hex(&raw)),
                        id: format!("0x{}", super::hex(&hash)),
                        signature: format!("0x{}", super::hex(signature)),
                        psbt: None,
                        chain_id: None,
                    });
                }
                Ok(from) => last_err = Some(format!("signature recovers to {from}, expected {}", account.address)),
                Err(e) => last_err = Some(e.to_string()),
            },
            Err(e) => last_err = Some(e.to_string()),
        }
    }
    Err(Error::Env(format!("eth signature does not match account {}: {}", account.address, last_err.unwrap_or_default())))
}

fn accept_sol(env: &Env, rid: &str, signature: &[u8]) -> Result<Accepted> {
    let p = pending_load(env, rid)?.ok_or_else(|| Error::Env(format!("no pending request {rid} (expired?)")))?;
    if p.chain != "solana" {
        return Err(Error::Env(format!("request {rid} is a {} request, not solana", p.chain)));
    }
    if is_message(&p) {
        return accept_message(env, &p, signature);
    }
    let sig: [u8; 64] = signature.try_into().map_err(|_| Error::Env(format!("sol signature must be 64 bytes, got {}", signature.len())))?;
    let account = crate::models::account::fetch(env, &p.account)?.ok_or_else(|| Error::Env("account not found".into()))?;
    let pk = crate::solana::pubkey_from_b64url(&account.pubkey).ok_or_else(|| Error::Env("bad account pubkey".into()))?;
    let message = super::unhex(&p.sign_data)?;
    if !crate::tss::ed25519_verify(&pk, &message, &sig) {
        return Err(Error::Env(format!("sol signature does not verify under account {}", account.address)));
    }
    let raw = crate::solana::assemble_tx(&message, &sig);
    pending_delete(env, rid)?;
    Ok(Accepted {
        request_id: Some(rid.to_owned()),
        kind: "transaction",
        chain: "solana".into(),
        account: p.account.clone(),
        raw: bs58::encode(&raw).into_string(),
        id: bs58::encode(&sig).into_string(),
        signature: super::hex(&sig),
        psbt: None,
        chain_id: None,
    })
}

// ── Tron: tron-sign-request ──────────────────────────────────────────────────

/// A Tron request carries the transaction's protobuf `raw_data`: either the
/// caller's `rawDataHex` (it must be a contract we can read, owned by the
/// account) or a transfer built here on `refBlock`. The signer answers
/// `tron-signature` (65 bytes); it is attached only if it recovers to the
/// account.
fn build_tron(env: &Env, account: &Account, info: &AccountKeyInfo, tx: &Json, framing: &Framing, request_id: [u8; 16]) -> Result<Built> {
    let raw = crate::tron::unsigned_raw_data(account, tx)?;
    let mut path = KeyPath::parse(&info.path)?;
    path.source_fingerprint = fp_u32(info);
    let r = TronSignRequest { request_id, sign_data: raw.clone(), data_type: TronDataType::Transaction, derivation_path: path, address: None, origin: Some("libwallet".into()) };
    let cbor = super::cbor::to_bytes(&r.to_cbor())?;
    let (format, parts) = frames(registry::UR_TRON_SIGN_REQUEST, &cbor, outscript::bbqr::FileType::CBOR, &cbor, framing)?;
    let rid = registry::uuid_hyphenated(&request_id);
    pending_save(
        env,
        &Pending {
            request_id: rid.clone(),
            account: account.id.clone(),
            chain: "tron".into(),
            unsigned: json!({ "rawData": super::hex(&raw) }),
            sign_data: super::hex(&raw),
            created: crate::now_rfc3339(),
        },
    )?;
    Ok(Built {
        request_id: rid,
        chain: "tron".into(),
        account: account.id.clone(),
        transport: framing.transport.as_str().into(),
        format,
        parts,
        payload: json!({ "rawDataHex": super::hex(&raw), "derivationPath": info.path }),
    })
}

fn accept_tron(env: &Env, rid: &str, signature: &[u8]) -> Result<Accepted> {
    let p = pending_load(env, rid)?.ok_or_else(|| Error::Env(format!("no pending request {rid} (expired?)")))?;
    if p.chain != "tron" {
        return Err(Error::Env(format!("request {rid} is a {} request, not tron", p.chain)));
    }
    if is_message(&p) {
        return accept_message(env, &p, signature);
    }
    let account = crate::models::account::fetch(env, &p.account)?.ok_or_else(|| Error::Env("account not found".into()))?;
    let raw = super::unhex(&p.sign_data)?;
    let (txid, signed) = crate::tron::attach_device_signature(&account, &raw, signature)?;
    pending_delete(env, rid)?;
    Ok(Accepted {
        request_id: Some(rid.to_owned()),
        kind: "transaction",
        chain: "tron".into(),
        account: p.account.clone(),
        // What `broadcasthex` takes, and the txid — as the software path returns them.
        raw: super::hex(&signed),
        id: super::hex(&txid),
        signature: format!("0x{}", super::hex(signature)),
        psbt: None,
        chain_id: None,
    })
}

/// Broadcast an accepted transaction through the chain's node.
pub fn broadcast(url: &str, a: &Accepted) -> Result<Json> {
    match a.chain.as_str() {
        "ethereum" => node_call(url, "eth_sendRawTransaction", json!([a.raw])),
        "bitcoin" => node_call(url, "sendrawtransaction", json!([a.raw.trim_start_matches("0x")])),
        "solana" => node_call(url, "sendTransaction", json!([a.raw, { "encoding": "base58" }])),
        _ if a.kind != "transaction" => Err(Error::Env("a message signature is not broadcast".into())),
        other => Err(Error::Env(format!("cannot broadcast {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outscript::btcraw::{RawTx, RawTxIn, RawTxOut};
    use outscript::psbt::Psbt;

    const SPK: [u8; 22] = [0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7];
    const RID: &str = "11111111-2222-4333-8444-555555555555";
    const RID2: &str = "22222222-2222-4333-8444-555555555555";

    fn ser(tx: &RawTx<'_>) -> Vec<u8> {
        let mut buf = vec![0u8; tx.serialized_len()];
        let n = tx.serialize_to_slice(&mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    /// (unsigned PSBT, its unsigned tx, the same tx "signed" with a
    /// p2wpkh-shaped witness).
    fn tx_set(amount: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let outs = [RawTxOut { amount, script: &SPK }];
        let ins = [RawTxIn { txid: [0x11; 32], vout: 0, script_sig: &[], sequence: 0xffff_fffd, witness: &[] }];
        let unsigned = RawTx { version: 2, inputs: &ins, outputs: &outs, locktime: 0 };
        let psbt = Psbt::create_to_vec(&unsigned).unwrap();
        let (sig, pk) = ([0x30u8; 71], [0x02u8; 33]);
        let wit: [&[u8]; 2] = [&sig, &pk];
        let sins = [RawTxIn { txid: [0x11; 32], vout: 0, script_sig: &[], sequence: 0xffff_fffd, witness: &wit }];
        let signed = RawTx { version: 2, inputs: &sins, outputs: &outs, locktime: 0 };
        (psbt, ser(&unsigned), ser(&signed))
    }

    fn pend(env: &Env, rid: &str, chain: &str, psbt: &[u8]) {
        let p = Pending {
            request_id: rid.into(),
            account: "acct-test".into(),
            chain: chain.into(),
            unsigned: json!({ "psbt": crate::airgap::hex(psbt), "chainId": "bitcoin" }),
            sign_data: crate::airgap::hex(psbt),
            created: crate::now_rfc3339(),
        };
        pending_save(env, &p).unwrap();
    }

    #[test]
    fn signed_raw_tx_must_be_the_pending_transaction() {
        let env = Env::init_memory().unwrap();
        let (psbt, unsigned, signed) = tx_set(50_000);
        let (_, _, attacker) = tx_set(49_999); // same input, different output
        pend(&env, RID, "bitcoin", &psbt);
        let t = |data: &[u8]| Payload::Bbqr { file_type: 'T', data: data.to_vec() };

        // No request id / unknown request id: refused.
        assert!(accept(&env, &t(&signed), None).is_err());
        assert!(accept(&env, &t(&signed), Some("99999999-2222-4333-8444-555555555555")).is_err());
        // A different transaction: refused through every raw channel, and the
        // request stays pending.
        for p in [t(&attacker), Payload::Raw(crate::airgap::hex(&attacker)), Payload::Ur { ur_type: registry::UR_BYTES.into(), cbor: outscript::bcur::bytes_to_cbor(&attacker) }] {
            let e = accept(&env, &p, Some(RID)).unwrap_err().to_string();
            assert!(e.contains("not the transaction of the pending request"), "{e}");
        }
        // The right transaction but unsigned, or with trailing bytes: refused.
        assert!(accept(&env, &t(&unsigned), Some(RID)).is_err());
        let mut junk = signed.clone();
        junk.push(0);
        assert!(accept(&env, &t(&junk), Some(RID)).is_err());
        // Garbage does not panic.
        assert!(accept(&env, &t(&[0xff; 7]), Some(RID)).is_err());
        assert!(pending_load(&env, RID).unwrap().is_some(), "failed attempts keep the request");

        // A request of another chain is not a bitcoin request.
        pend(&env, RID2, "ethereum", &psbt);
        assert!(accept(&env, &t(&signed), Some(RID2)).is_err());

        let ok = accept(&env, &t(&signed), Some(RID)).unwrap();
        assert_eq!(ok.raw, format!("0x{}", crate::airgap::hex(&signed)));
        assert_eq!(ok.account, "acct-test");
        assert_eq!(ok.request_id.as_deref(), Some(RID));
        assert!(pending_load(&env, RID).unwrap().is_none());
    }

    #[test]
    fn psbt_without_matching_pending_request_is_refused() {
        use base64::Engine;
        let env = Env::init_memory().unwrap();
        let (psbt, _, _) = tx_set(50_000);
        let (other, _, _) = tx_set(1);
        let payloads = || {
            [
                Payload::Bbqr { file_type: 'P', data: other.clone() },
                Payload::Raw(base64::engine::general_purpose::STANDARD.encode(&other)),
                Payload::Ur { ur_type: registry::UR_PSBT.into(), cbor: registry::psbt_to_cbor(&other) },
            ]
        };

        // No pending request at all: never finalized standalone.
        for pl in payloads() {
            let e = accept(&env, &pl, None).unwrap_err().to_string();
            assert!(e.contains("RequestId"), "{e}");
            let e = accept(&env, &pl, Some(RID)).unwrap_err().to_string();
            assert!(e.contains("no pending request"), "{e}");
        }
        // Pending, but for another transaction.
        pend(&env, RID, "bitcoin", &psbt);
        for pl in payloads() {
            let e = accept(&env, &pl, Some(RID)).unwrap_err().to_string();
            assert!(e.contains("different transaction"), "{e}");
        }
        // Pending for another chain.
        pend(&env, RID2, "solana", &psbt);
        let e = accept(&env, &Payload::Bbqr { file_type: 'P', data: psbt.clone() }, Some(RID2)).unwrap_err().to_string();
        assert!(e.contains("not bitcoin"), "{e}");
        assert!(pending_load(&env, RID).unwrap().is_some());
    }
}
