//! Account object endpoints — fetch/list and create (ed25519/Solana path).

use base64::Engine;
use serde_json::Value;

use crate::Env;

use super::{ApiError, ApiResult};

/// `Account:exportPrivateKey` {Id, Keys(1)} — reveal one Solana / Ethereum /
/// Tron account's private key on a seed (mnemonic) wallet, without the recovery
/// phrase (see [`crate::models::wallet::export_account_private_key`]).
pub fn export_private_key(env: &Env, params: &Value) -> ApiResult {
    let account_id = params.get("Id").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let keys: Vec<crate::sign::KeyDescription> =
        params.get("Keys").and_then(|k| serde_json::from_value(k.clone()).ok()).unwrap_or_default();
    if keys.len() != 1 {
        return Err(ApiError::new(400, format!("exportPrivateKey requires exactly 1 KeyDescription (got {})", keys.len())));
    }
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    let unlock = vec![(keys[0].id.clone(), keys[0].key.clone())];
    crate::models::wallet::export_account_private_key(env, &account, &unlock).map_err(|e| ApiError::new(400, e.to_string()))
}

/// `Account:signMessage` — sign raw bytes with the account's wallet. For a
/// Solana (ed25519) account this is a raw EdDSA signature over the message,
/// returned base58-encoded (matching Go accountSignMessage). `Keys` carries the
/// unlock material (Password shares here).
pub fn sign_message(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let message_b64 = params
        .get("Message")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Message required"))?;
    let msg = base64::engine::general_purpose::STANDARD
        .decode(message_b64)
        .map_err(|e| ApiError::new(400, format!("bad Message base64: {e}")))?;

    let keys: Vec<crate::sign::KeyDescription> = params
        .get("Keys")
        .and_then(|k| serde_json::from_value(k.clone()).ok())
        .unwrap_or_default();
    let unlock: Vec<(String, String)> = keys
        .iter()
        .filter(|k| matches!(k.kind.as_str(), "Password" | "StoreKey" | "Plain"))
        .map(|k| (k.id.clone(), k.key.clone()))
        .collect();

    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;

    // A hardware wallet's account is signed for on the device. (The browser
    // build awaits this from dispatch::handle_parsed_async instead.)
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(protocol) = super::signer::hardware_protocol(env, &account) {
        return crate::rt::block_on(super::signer::sign_message(env, &account, &protocol, params, super::signer::Message::Plain(&msg)));
    }

    match account.kind.as_str() {
        // EIP-191 personal_sign — 65-byte R‖S‖V, hex-encoded.
        "ethereum" => {
            let sig = crate::evm::personal_sign(env, account_id, &unlock, &msg)
                .map_err(ApiError::internal)?;
            let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
            Ok(serde_json::json!({ "signature": format!("0x{hex}") }))
        }
        // TronWeb signMessageV2: keccak of "\x19TRON Signed Message:\n<len>" +
        // message, 65-byte R‖S‖V (V 27/28), hex-encoded.
        "tron" => {
            let digest = crate::tron::message_digest(&msg);
            let mut sig = crate::evm::sign_digest_recoverable(env, &account, &unlock, &digest)
                .map_err(ApiError::internal)?;
            sig[64] += 27;
            let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
            Ok(serde_json::json!({ "signature": format!("0x{hex}") }))
        }
        // Solana / ed25519 — FROST signature, base58 in its canonical encoding.
        _ => {
            // Blind-signing guard: refuse a "message" that is actually a Solana
            // transaction naming this account as a signer (matches Go).
            if let Some(pk) = crate::solana::pubkey_from_b64url(&account.pubkey) {
                if crate::solana::payload_is_signable_tx(&msg, &pk) {
                    return Err(ApiError::new(
                        400,
                        "refusing to sign: message parses as a Solana transaction for this account — use signTransaction",
                    ));
                }
            }
            let sig = crate::models::wallet::sign_ed25519_for_account(env, &account, &unlock, &msg)
                .map_err(ApiError::internal)?;
            Ok(serde_json::json!({ "signature": bs58::encode(&sig).into_string() }))
        }
    }
}

/// `Account:signTypedData` {Id, TypedData, Keys} — an EIP-712 signature by an
/// EVM account over `TypedData` (the JSON, as text or as an object): `{signature}`,
/// 65-byte R‖S‖V as `0x` hex. A hardware wallet's account signs on its device.
pub fn sign_typed_data(env: &Env, params: &Value) -> ApiResult {
    let account_id = params.get("Id").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let typed = super::signer::typed_data_param(params)?;
    let account = crate::models::account::fetch(env, account_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "ethereum" {
        return Err(ApiError::new(400, format!("typed data is signed by ethereum accounts, not {}", account.kind)));
    }
    // (The browser build awaits this from dispatch::handle_parsed_async instead.)
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(protocol) = super::signer::hardware_protocol(env, &account) {
        return crate::rt::block_on(super::signer::sign_message(env, &account, &protocol, params, super::signer::Message::TypedData(&typed)));
    }
    let digest = crate::eip712::parse(&typed).and_then(|td| td.hash()).map_err(|e| ApiError::new(400, e))?;
    let sig = crate::evm::sign_eth_digest(env, account_id, &unlock_keys(params), &digest).map_err(ApiError::internal)?;
    let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
    Ok(serde_json::json!({ "signature": format!("0x{hex}") }))
}

/// `Account:signTransaction` — build and threshold-sign an EVM transaction for
/// the account, returning the signed raw tx as `0x`-hex. Broadcast
/// (signAndSend) layers eth_sendRawTransaction on top once RPC is wired.
/// Extract the local unlock secrets from a request's `Keys` array — the
/// Password/StoreKey/Plain shares the committee signs with. Shared by every
/// chain's signer so the extraction lives in one place.
pub(super) fn unlock_keys(params: &Value) -> Vec<(String, String)> {
    let keys: Vec<crate::sign::KeyDescription> = params
        .get("Keys")
        .and_then(|k| serde_json::from_value(k.clone()).ok())
        .unwrap_or_default();
    keys.iter()
        .filter(|k| matches!(k.kind.as_str(), "Password" | "StoreKey" | "Plain"))
        .map(|k| (k.id.clone(), k.key.clone()))
        .collect()
}

/// `Account:signTransaction` — chain-agnostic offline transaction signing. The
/// caller passes an account `Id` and a `Transaction` object; we dispatch on the
/// account's chain and return a broadcast-ready `raw` (EVM/BTC = `0x`-hex,
/// Solana = base58, Tron = hex `Transaction` message plus its `txid`). There is NO RPC here — every value the signer needs
/// (nonce, blockhash, UTXOs) must be supplied in `Transaction`, which is what
/// lets this build and run on wasm. `Account:signAndSendTransaction` layers the
/// RPC (fee/blockhash/UTXO fetch + broadcast) on top of these same signers.
pub fn sign_transaction(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    // A hardware wallet's account is signed for on the device. (The browser
    // build awaits this from dispatch::handle_parsed_async instead.)
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(protocol) = super::signer::hardware_protocol(env, &account) {
        return crate::rt::block_on(super::signer::sign_transaction(env, &account, &protocol, params, false));
    }
    match account.kind.as_str() {
        "ethereum" => sign_tx_evm(env, &account, params),
        "solana" => sign_tx_solana(env, &account, params),
        "bitcoin" => sign_tx_bitcoin(env, &account, params),
        "tron" => sign_tx_tron(env, &account, params),
        other => Err(ApiError::new(400, format!("signTransaction not supported for {other}"))),
    }
}

fn sign_tx_evm(env: &Env, account: &crate::models::account::Account, params: &Value) -> ApiResult {
    let tx = params
        .get("Transaction")
        .ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    // This path signs an access list (EIP-2930) as given: a legacy-priced
    // transaction carrying one becomes type 1.
    let access_list = evm_access_list(tx)?;
    let req = evm_request_fields(tx)?;

    let unlock = unlock_keys(params);
    let raw = crate::evm::sign_tx_with_access_list(env, &account.id, &unlock, &req, &access_list).map_err(ApiError::internal)?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(serde_json::json!({ "raw": format!("0x{hex}") }))
}

/// The `Transaction` object of an EVM request ({nonce, gas, gasPrice |
/// maxFeePerGas + maxPriorityFeePerGas, to, value, data, chainId, type}) as
/// an `EvmTxRequest`. Shared by the TSS signer and the air-gap request builder.
///
/// `chainId` is required — a JSON number, or a decimal / `0x`-hex string. It
/// picks the replay domain of the signature, so nothing is assumed for it: a
/// missing or unreadable value is an error, never mainnet.
///
/// An `EvmTxRequest` has no access list, so a non-empty `accessList` is
/// refused (400) rather than dropped: the device, air-gap and sweep paths
/// that build from this do not sign one. (The MPC path, `sign_tx_evm`,
/// carries it.)
pub(crate) fn evm_request_from_tx(tx: &Value) -> Result<crate::evm::EvmTxRequest, ApiError> {
    if !evm_access_list(tx)?.is_empty() {
        return Err(ApiError::new(400, "accessList is not supported when signing on this path; send the transaction without one"));
    }
    evm_request_fields(tx)
}

/// The transaction's EVM `accessList`, checked (crate::evm::parse_access_list):
/// empty when absent. A malformed one is refused (400), not ignored.
pub(crate) fn evm_access_list(tx: &Value) -> Result<Vec<crate::evm::AccessListItem>, ApiError> {
    crate::evm::parse_access_list(tx.get("accessList")).map_err(|e| ApiError::new(400, e))
}

/// [`evm_request_from_tx`] without the access-list check, for a caller that
/// signs the list itself.
fn evm_request_fields(tx: &Value) -> Result<crate::evm::EvmTxRequest, ApiError> {
    let chain_id = match tx.get("chainId") {
        Some(v) => evm_chain_id(v)?,
        None => return Err(ApiError::new(400, "Transaction.chainId required")),
    };
    let eip1559 =
        tx.get("type").and_then(Value::as_u64) == Some(2) || tx.get("maxFeePerGas").is_some();
    let max_fee = if eip1559 { tx.get("maxFeePerGas") } else { tx.get("gasPrice") }
        .and_then(Value::as_str)
        .unwrap_or("0")
        .to_string();
    let req = crate::evm::EvmTxRequest {
        nonce: match tx.get("nonce") {
            None => 0,
            Some(n) => n.as_u64().ok_or_else(|| ApiError::new(400, "nonce must be an unsigned integer"))?,
        },
        gas: tx.get("gas").and_then(Value::as_u64).unwrap_or(21000),
        max_fee,
        max_priority: tx.get("maxPriorityFeePerGas").and_then(Value::as_str).unwrap_or("0").to_string(),
        to: tx.get("to").and_then(Value::as_str).unwrap_or("").to_string(),
        value: evm_wei(tx.get("value"))?.to_string(),
        data: match tx.get("data").and_then(Value::as_str) {
            Some(h) => decode_hex(h)?,
            None => Vec::new(),
        },
        chain_id,
        eip1559,
    };
    Ok(req)
}

/// An EVM chain id from a `chainId` field: a JSON number, or a decimal or
/// `0x`-hex string (dApps send `"0x89"`, hosts `137` or `"137"`). Zero and
/// anything unreadable are refused.
pub(crate) fn evm_chain_id(v: &Value) -> Result<u64, ApiError> {
    let id = match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) => u64::from_str_radix(h, 16).ok(),
            Some(_) => None,
            None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
            None => None,
        },
        _ => None,
    };
    match id {
        Some(id) if id != 0 => Ok(id),
        _ => Err(ApiError::new(400, format!("Transaction.chainId {v} is not a valid chain id"))),
    }
}

/// The account-level transaction uses base units. A missing value is
/// normal for contract calls, but a supplied one must decode exactly.
fn evm_wei(value: Option<&Value>) -> Result<num_bigint::BigUint, ApiError> {
    let n = match value {
        None => return Ok(0u32.into()),
        Some(Value::Number(n)) => n.as_u64().map(num_bigint::BigUint::from),
        Some(Value::String(s)) if s.len() <= 78 && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    };
    n.filter(|n| n.bits() <= 256).ok_or_else(|| ApiError::new(400, "value must be an unsigned integer in wei"))
}

/// `params` with its `Transaction.chainId` pinned to the EVM network the
/// request runs on (the `Network` param, else the current network when it is an
/// EVM one, else the default — see `network_for_kind`). A `chainId` the caller
/// supplied must name that same network. The chain id is the signature's replay
/// domain, so it comes from the Network model and never from the node: a
/// malicious RPC answering `eth_chainId` could otherwise have a transaction
/// meant for its chain signed for another.
pub(crate) fn evm_pin_chain_id(env: &Env, params: &Value) -> Result<Value, ApiError> {
    let net = super::network_for_kind(env, params, "evm")?;
    let want: u64 = net
        .chain_id
        .parse()
        .ok()
        .filter(|id| *id != 0)
        .ok_or_else(|| ApiError::new(400, "non-numeric EVM chain id"))?;
    let mut p = params.clone();
    let tx = p
        .get_mut("Transaction")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    if let Some(given) = tx.get("chainId") {
        let given = evm_chain_id(given)?;
        if given != want {
            return Err(ApiError::new(
                400,
                format!("Transaction.chainId {given} does not match the network's chain id {want}"),
            ));
        }
    }
    tx.insert("chainId".into(), serde_json::json!(want));
    Ok(p)
}

/// The fields that name a complete serialized Solana transaction.
const SOLANA_SERIALIZED_FIELDS: [&str; 3] = ["transaction", "serializedTransaction", "raw"];
/// The only fields of the native SOL transfer form.
const SOLANA_TRANSFER_FIELDS: [&str; 3] = ["to", "value", "recentBlockhash"];

/// Native transfers carry whole lamports. Keep the integer exact for both
/// JSON numbers and decimal strings, including amounts over JavaScript's
/// safe integer range sent as strings.
pub(crate) fn solana_lamports(value: Option<&Value>) -> Result<u64, ApiError> {
    match value {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
    .filter(|v| *v > 0)
    .ok_or_else(|| ApiError::new(400, "value must be a positive integer in lamports"))
}

/// Which of the two forms a Solana `Transaction` takes. `Some` is the serialized
/// transaction it carries: the bare string (base64 or base58) or an object whose
/// only field is one of [`SOLANA_SERIALIZED_FIELDS`]. `None` is a native transfer
/// `{to, value, recentBlockhash}` to build instead.
///
/// Anything else is refused rather than ignored: signing `{to, value, mint}` as a
/// plain transfer would move `value` lamports of SOL instead of the token the
/// caller meant, and a stray `to` next to a serialized transaction would describe
/// a transfer other than the one being signed.
fn solana_serialized_input(tx: &Value) -> Result<Option<&str>, ApiError> {
    let fields = match tx {
        Value::String(s) => return Ok(Some(s)),
        Value::Object(fields) => fields,
        _ => return Err(ApiError::new(400, "Transaction must be a serialized transaction string or an object")),
    };
    let Some(key) = fields.keys().find(|k| SOLANA_SERIALIZED_FIELDS.contains(&k.as_str())) else {
        return match fields.keys().find(|k| !SOLANA_TRANSFER_FIELDS.contains(&k.as_str())) {
            Some(unknown) => Err(ApiError::new(
                400,
                format!(
                    "unsupported field {unknown:?}: a Solana Transaction object is a native SOL transfer \
                     {{to, value, recentBlockhash}}; sign SPL transfers and swaps as a complete serialized transaction"
                ),
            )),
            None => Ok(None),
        };
    };
    if fields.len() > 1 {
        return Err(ApiError::new(400, format!("{key} must be the only field of a serialized Solana Transaction")));
    }
    fields[key]
        .as_str()
        .map(Some)
        .ok_or_else(|| ApiError::new(400, format!("{key} must be a base64 or base58 string")))
}

/// Sign a complete serialized Solana transaction (legacy or v0, as built by a
/// swap aggregator, a dApp or `@solana/web3.js`) for `account`: decode it,
/// locate the account's signature slot, sign the message bytes untouched with
/// the account's key (mnemonic, FROST committee, derived or imported), verify,
/// and splice the signature into that slot. Other signers' slots are left as
/// they are, so a partially signed transaction can be co-signed. Returns the
/// signed bytes and the signature.
pub(crate) fn sign_solana_serialized(
    env: &Env,
    account: &crate::models::account::Account,
    unlock: &[(String, String)],
    encoded: &str,
) -> Result<(Vec<u8>, [u8; 64]), ApiError> {
    let signer = crate::solana::pubkey_from_b64url(&account.pubkey)
        .ok_or_else(|| ApiError::new(500, "bad account pubkey"))?;
    let raw = crate::solana::decode_tx_for_signer(encoded, &signer)
        .ok_or_else(|| ApiError::new(400, "transaction is not a base64 or base58 serialized Solana transaction"))?;
    let slot = crate::solana::tx_signer_slot(&raw, &signer)
        .ok_or_else(|| ApiError::new(400, "transaction does not name this account as a required signer"))?;
    let message = crate::solana::tx_message(&raw).ok_or_else(|| ApiError::new(400, "solana tx: no message"))?;
    let sig = crate::models::wallet::sign_ed25519_for_account(env, account, unlock, message)
        .map_err(|e| ApiError::new(400, e.to_string()))?;
    let sig64: [u8; 64] = sig.try_into().map_err(|_| ApiError::new(500, "unexpected signature length"))?;
    if !crate::tss::ed25519_verify(&signer, message, &sig64) {
        return Err(ApiError::new(500, "signature does not verify under the account key"));
    }
    let signed = crate::solana::splice_signature_at(&raw, slot, &sig64)
        .ok_or_else(|| ApiError::new(500, "failed to splice signature"))?;
    Ok((signed, sig64))
}

/// Offline Solana signing. `Transaction` is either a complete serialized
/// transaction (see [`solana_serialized_input`]) — signed as-is, returned as
/// `{transaction (base64), raw (base58), signature (base58)}` — or a native
/// transfer `{to, value, recentBlockhash}`, built locally and returned as
/// `{raw}`.
fn sign_tx_solana(env: &Env, account: &crate::models::account::Account, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    if let Some(encoded) = solana_serialized_input(tx)? {
        let (signed, sig) = sign_solana_serialized(env, account, &unlock_keys(params), encoded)?;
        return Ok(serde_json::json!({
            "transaction": base64::engine::general_purpose::STANDARD.encode(&signed),
            "raw": bs58::encode(&signed).into_string(),
            "signature": bs58::encode(&sig).into_string(),
        }));
    }
    let to_b58 = tx.get("to").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "to required"))?;
    let lamports = solana_lamports(tx.get("value"))?;
    // Offline signing: the recent blockhash comes from the caller (no RPC here).
    // signAndSend fetches it from the node and injects it before delegating.
    let bh_b58 = tx
        .get("recentBlockhash")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "recentBlockhash required"))?;
    let blockhash = b58_32(bh_b58)?;
    let from = crate::solana::pubkey_from_b64url(&account.pubkey)
        .ok_or_else(|| ApiError::new(500, "bad account pubkey"))?;
    let to = b58_32(to_b58)?;

    let msg = crate::solana::build_transfer_message(&from, &to, lamports, &blockhash);
    let unlock = unlock_keys(params);
    let sig = crate::models::wallet::sign_ed25519_for_account(env, &account, &unlock, &msg)
        .map_err(ApiError::internal)?;
    let tx_bytes = crate::solana::assemble_tx(&msg, &sig);
    let raw = bs58::encode(&tx_bytes).into_string();
    Ok(serde_json::json!({ "raw": raw }))
}

/// Offline Tron signing. Either `rawDataHex` — raw data a node or dApp built,
/// parsed and checked to be this account's before it is signed — or a transfer
/// `{to, value, token?, feeLimit?}` anchored on `refBlock` (a `getnowblock`
/// reply), built locally. Returns `{raw, txid}`, `raw` being what `broadcasthex`
/// takes.
fn sign_tx_tron(env: &Env, account: &crate::models::account::Account, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    let unlock = unlock_keys(params);
    let (txid, signed) = match tx.get("rawDataHex").and_then(Value::as_str) {
        Some(raw) => crate::tron::sign_raw_data(env, account, &unlock, raw).map_err(|e| ApiError::new(400, e.to_string()))?,
        None => {
            let block = tx
                .get("refBlock")
                .ok_or_else(|| ApiError::new(400, "rawDataHex or refBlock (a getnowblock reply) required"))?;
            let block = crate::tron::parse_ref_block(block).map_err(|e| ApiError::new(400, e.to_string()))?;
            let transfer = tron_transfer(tx)?;
            crate::tron::sign_transfer(env, account, &unlock, &transfer, &block).map_err(|e| ApiError::new(400, e.to_string()))?
        }
    };
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(serde_json::json!({ "raw": hex(&signed), "txid": hex(&txid) }))
}

/// The transfer an Account-level Tron `Transaction` describes: `to` and `value`
/// (base units, decimal string or number), with `token` naming a TRC-20
/// contract (absent / "NATIVE": TRX) and `feeLimit` (sun) capping its energy.
fn tron_transfer(tx: &Value) -> Result<crate::tron::Transfer, ApiError> {
    crate::tron::Transfer::from_json(tx).map_err(|e| ApiError::new(400, e.to_string()))
}

fn sign_tx_bitcoin(env: &Env, account: &crate::models::account::Account, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    let unlock = unlock_keys(params);

    // A planned transfer (`Account:prepareTransaction`, or a host's own coin
    // control): inputs named as `txo` with their HD `path`, each signed under
    // its own derived key, and the `Fee` the user was shown checked first.
    if is_planned_bitcoin(tx) {
        let bad = |e: crate::Error| ApiError::new(400, e.to_string());
        let (chain_id, inputs, outputs, memo) = crate::bitcoin::parse_planned(account, tx, None).map_err(bad)?;
        if chain_id == crate::zcash::CHAIN_ID {
            let zparams = crate::zcash::ZcashParams::from_json(tx).map_err(bad)?;
            let (raw, txid) = crate::bitcoin::sign_planned_zcash(env, &account.id, &unlock, &inputs, &outputs, memo.as_deref(), zparams).map_err(bad)?;
            let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            return Ok(serde_json::json!({ "raw": format!("0x{}", hex(&raw)), "txid": hex(&txid) }));
        }
        // Legacy inputs' amounts are checked against `PrevTxs`.
        let prev = crate::bitcoin::prev_txs_from_json(tx.get("PrevTxs")).map_err(bad)?;
        let raw = crate::bitcoin::sign_planned_with(env, &account.id, &unlock, &chain_id, &inputs, &outputs, memo.as_deref(), &prev).map_err(bad)?;
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        return Ok(serde_json::json!({ "raw": format!("0x{hex}") }));
    }

    // A memo is only carried by a planned transfer: dropping it here would
    // send the payment without it.
    if has_memo(tx) {
        return Err(ApiError::new(400, "Transaction.Memo needs a prepared transaction (Account:prepareTransaction)"));
    }
    // Offline signing needs explicit inputs — auto UTXO discovery is an RPC
    // concern that lives in signAndSend's bitcoin_send.
    let mut utxos = Vec::new();
    for u in tx.get("UTXOs").and_then(Value::as_array).ok_or_else(|| ApiError::new(400, "UTXOs required"))? {
        let txid_v = decode_hex(u.get("txid").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "utxo txid"))?)?;
        let txid: [u8; 32] = txid_v.try_into().map_err(|_| ApiError::new(400, "txid must be 32 bytes"))?;
        let vout = u.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32;
        let amount = u.get("amount").and_then(Value::as_u64).unwrap_or(0);
        // `script` is optional: an omitted/empty prevout script means a self-spend
        // of the account's own coins — bitcoin::sign_transfer derives the P2WPKH
        // scriptPubKey from the account key, so the browser needs only txid/vout/amount.
        let script = match u.get("script").and_then(Value::as_str) {
            Some(h) if !h.is_empty() => decode_hex(h)?,
            _ => Vec::new(),
        };
        utxos.push(crate::bitcoin::Utxo { txid, vout, amount, script_pubkey: script });
    }
    let mut outputs = Vec::new();
    for o in tx.get("Outputs").and_then(Value::as_array).ok_or_else(|| ApiError::new(400, "Outputs required"))? {
        let address = o.get("address").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "output address"))?;
        let amount = o.get("amount").and_then(Value::as_u64).unwrap_or(0);
        outputs.push((address.to_string(), amount));
    }

    // With `Transaction.ChainId` the outputs must be addresses of that chain (an
    // `ltc1q…` address on a BTC spend is refused). Without it the offline path
    // has no chain context and the address network is auto-detected, as before.
    // An input with a `script` (legacy) is checked against `PrevTxs`.
    let prev = crate::bitcoin::prev_txs_from_json(tx.get("PrevTxs")).map_err(|e| ApiError::new(400, e.to_string()))?;
    let raw = match tx.get("ChainId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(chain_id) => crate::bitcoin::sign_transfer_with_prev(env, &account.id, &unlock, Some(chain_id), &utxos, &outputs, &prev)
            .map_err(|e| ApiError::new(400, e.to_string()))?,
        None => crate::bitcoin::sign_transfer_with_prev(env, &account.id, &unlock, None, &utxos, &outputs, &prev).map_err(ApiError::internal)?,
    };
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(serde_json::json!({ "raw": format!("0x{hex}") }))
}

/// Whether a Bitcoin `Transaction` is a planned transfer: its `UTXOs` are
/// named by `txo` (`"<txid>:<vout>"`, as `Account:utxos` lists them) rather
/// than the older `txid` + `vout` + raw `script` of an account-key spend.
fn is_planned_bitcoin(tx: &Value) -> bool {
    tx.get("UTXOs").and_then(Value::as_array).is_some_and(|a| !a.is_empty() && a.iter().all(|u| u.get("txo").is_some()))
}

/// Whether a Bitcoin `Transaction` asks for a memo (`OP_RETURN`) output.
fn has_memo(tx: &Value) -> bool {
    tx.get("Memo").is_some_and(|m| !m.is_null() && m.as_str() != Some(""))
}

/// Parse both the account and transfer forms of coin control. A malformed
/// list must never silently turn a restricted spend into automatic selection.
pub(crate) fn coin_control(tx: &Value) -> Result<crate::bitcoin::CoinControl, ApiError> {
    let field = |account: &'static str, transfer: &'static str| {
        match (tx.get(account), tx.get(transfer)) {
            (Some(a), Some(b)) if !a.is_null() && !b.is_null() => Err(ApiError::new(400, format!("pass either {account} or {transfer}"))),
            (_, Some(t)) if !t.is_null() => Ok(transfer),
            _ => Ok(account),
        }
    };
    let refs = |key: &str| -> Result<Vec<String>, ApiError> {
        match tx.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    let reference = v.as_str()
                        .or_else(|| v.get("txo").and_then(Value::as_str))
                        .map(str::trim)
                        .ok_or_else(|| ApiError::new(400, format!("Transaction.{key}: each entry is a \"<txid>:<vout>\" string")))?;
                    let (_, index) = crate::bitcoin::parse_txo_ref(reference).map_err(|e| ApiError::new(400, format!("Transaction.{key}: {e}")))?;
                    Ok(format!("{}:{index}", &reference[..64]))
                })
                .collect(),
            Some(_) => Err(ApiError::new(400, format!("Transaction.{key} must be a list"))),
        }
    };
    Ok(crate::bitcoin::CoinControl {
        inputs: refs(field("Inputs", "utxos")?)?,
        exclude: refs(field("Exclude", "excludeUtxos")?)?,
        confirmed_only: match tx.get(field("ConfirmedOnly", "confirmedOnly")?) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ApiError::new(400, "Transaction.ConfirmedOnly must be boolean")),
        },
    })
}

/// The address kind of a hardware wallet's account (`p2wpkh`, `p2sh:p2wpkh`,
/// `p2pkh`, …), which decides its change address; `None` for a software
/// account, whose kind is the chain's usual one.
pub(crate) fn own_script(env: &Env, account: &crate::models::account::Account) -> Option<String> {
    super::signer::hardware_protocol(env, account)?;
    crate::airgap::import::account_key_info(env, &account.id).ok().flatten().map(|i| i.script).filter(|s| !s.is_empty())
}

/// A satoshi amount: a JSON number or a decimal string.
fn sats(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        v => v.as_u64(),
    }
}

/// `Account:prepareTransaction` — plan a Bitcoin-family transfer (BTC, BCH,
/// LTC, DOGE) without signing it, so the user can be shown exactly what will
/// be signed: the inputs spent, the outputs (change included), and the fee.
///
/// `{Id, Network?, Transaction}` where `Transaction` is
/// `{To, Amount | "max"}` or `{Outputs: [{address, amount}]}`, plus
/// `FeeRate?` (sat/vB; else the node's estimate for `Priority`
/// low/medium/high), `ChainId?` (else the network's) and the coin control:
/// `Inputs?` (spend exactly these `"<txid>:<vout>"`), `Exclude?`,
/// `ConfirmedOnly?`; `Memo?` (text for an `OP_RETURN` output, 80 bytes at
/// most) and `ChangeToSender?` (change returns to the first input's address).
/// `UTXOs` (as `Account:utxos` lists them) replaces the
/// node lookup, so with a `FeeRate` the plan is made offline.
///
/// Returns `{Transaction, Chain, Amount, Fee, FeeRate, Change, Total, VSize,
/// Available}` (satoshi). `Transaction` is complete — `{ChainId, UTXOs,
/// Outputs, Fee, …}` — and is what `Account:signTransaction` /
/// `Account:signAndSendTransaction` take to sign that very transaction:
/// nothing is selected again, and a `Fee` that no longer matches the inputs
/// and outputs is refused. One async implementation for native and wasm.
pub async fn prepare_transaction_impl(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, format!("prepareTransaction is for Bitcoin-family accounts, not {}", account.kind)));
    }
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    let bad = |e: crate::Error| ApiError::new(400, e.to_string());

    // The chain: named by the transaction, else the network's (the `Network`
    // param, the account's own chain for a signer's Litecoin/Dogecoin/…
    // account, the current network when it is a Bitcoin-family one, or
    // Bitcoin). Its node is the one asked about the coins, the fee and the
    // previous transactions: never another chain's.
    let net = bitcoin_net(env, params, &account, tx.get("ChainId").and_then(Value::as_str))?;
    let chain_id = net.chain_id.clone();
    let script = own_script(env, &account);
    let (default_script, _) = crate::bitcoin::hd_address_kind(&chain_id).map_err(bad)?;
    let script_kind = script.as_deref().unwrap_or(default_script);
    // A single-key account's coins are at the key itself, its primary kind
    // when a supplied one names none.
    let single_primary = match account.is_single_key() {
        true => Some(crate::bitcoin::single_key_kind_on(&chain_id, crate::bitcoin::single_key_primary(&account).map_err(bad)?).map_err(bad)?),
        false => None,
    };

    // What to pay.
    let spend = match tx.get("Outputs").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        Some(outs) => crate::bitcoin::Spend::Outputs(
            outs.iter()
                .map(|o| {
                    let address = o.get("address").and_then(Value::as_str).filter(|s| !s.is_empty());
                    let amount = o.get("amount").and_then(sats).filter(|a| *a > 0);
                    match (address, amount) {
                        (Some(address), Some(amount)) => Ok((address.to_owned(), amount)),
                        _ => Err(ApiError::new(400, "each output needs an address and an amount (satoshi)")),
                    }
                })
                .collect::<Result<_, _>>()?,
        ),
        None => {
            let to = tx
                .get("To")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::new(400, "Transaction.To (or Outputs) required"))?;
            match tx.get("Amount") {
                Some(Value::String(s)) if s.eq_ignore_ascii_case("max") => crate::bitcoin::Spend::Max(to.to_owned()),
                Some(v) => {
                    let amount = sats(v).filter(|a| *a > 0).ok_or_else(|| ApiError::new(400, "Transaction.Amount is satoshi (a positive integer) or \"max\""))?;
                    crate::bitcoin::Spend::Outputs(vec![(to.to_owned(), amount)])
                }
                None => return Err(ApiError::new(400, "Transaction.Amount (satoshi, or \"max\") required")),
            }
        }
    };
    let control = coin_control(tx)?;

    // The account's coins: supplied, or asked of the node.
    let mut node = None;
    let all: Vec<crate::bitcoin::DiscoveredUtxo> = match tx.get("UTXOs").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        Some(list) => list
            .iter()
            .map(|u| match single_primary {
                Some(primary) => crate::bitcoin::single_key_utxo_from_json(u, &chain_id, primary),
                None => crate::bitcoin::utxo_from_json(u, script_kind),
            })
            .collect::<Result<_, _>>()
            .map_err(bad)?,
        None => {
            let url = super::bitcoin_rpc_for(params, &net)?;
            let all = crate::bitcoin::list_account_utxos_async(&url, &account, &chain_id).await.map_err(ApiError::internal)?;
            node = Some(url);
            all
        }
    };
    let zcash = chain_id == crate::zcash::CHAIN_ID;
    let fee_rate = match tx.get("FeeRate").and_then(Value::as_u64).filter(|r| *r > 0) {
        // Zcash pays ZIP-317's fee, which no rate enters.
        _ if zcash => 0,
        Some(r) => r,
        None => {
            let url = super::bitcoin_rpc_for(params, &net)?;
            let target = match tx.get("Priority").and_then(Value::as_str) {
                Some("low") => 144,
                Some("high") => 2,
                _ => 6,
            };
            crate::recovery::sweep::fee_rate_for(&url, target).await?
        }
    };

    let options = crate::bitcoin::PlanOptions {
        memo: match tx.get("Memo") {
            None | Some(Value::Null) => None,
            Some(Value::String(m)) => Some(m.clone()).filter(|m| !m.is_empty()),
            Some(_) => return Err(ApiError::new(400, "Transaction.Memo must be text")),
        },
        change_to_sender: tx.get("ChangeToSender").and_then(Value::as_bool).unwrap_or(false),
    };
    let plan = crate::bitcoin::plan_transfer_with(&account, &chain_id, script.as_deref(), &spend, fee_rate, &all, &control, &options).map_err(bad)?;
    let available = all.iter().fold(0u64, |sum, u| sum.saturating_add(u.amount_sats));
    // A legacy input's amount is signed only against its previous transaction:
    // carry the host's `PrevTxs`, the rest asked of the node the coins came from.
    let mut transaction = plan.to_json();
    let inputs: Vec<crate::bitcoin::DiscoveredUtxo> = plan.inputs.iter().map(|i| i.utxo.clone()).collect();
    let legacy = crate::bitcoin::legacy_txids(&chain_id, &inputs);
    if !legacy.is_empty() {
        let mut prev = crate::bitcoin::prev_txs_from_json(tx.get("PrevTxs")).map_err(bad)?;
        prev.retain(|txid, _| legacy.contains(txid));
        let missing: Vec<String> = legacy.iter().filter(|t| !prev.contains_key(*t)).cloned().collect();
        if let (Some(url), false) = (&node, missing.is_empty()) {
            prev.extend(crate::bitcoin::fetch_prev_txs_async(url, &missing).await.map_err(ApiError::internal)?);
        }
        transaction["PrevTxs"] = crate::bitcoin::prev_txs_to_json(&prev);
    }
    if zcash {
        // The upgrade the transaction is for and when it expires, from the node.
        let url = super::bitcoin_rpc_for(params, &net)?;
        let zparams = crate::zcash::fetch_params(&url).await.map_err(|e| ApiError::new(502, e.to_string()))?;
        zparams.write_json(&mut transaction);
    }
    Ok(serde_json::json!({
        "Transaction": transaction,
        "Chain": chain_id,
        "Amount": plan.amount(),
        "Fee": plan.fee,
        "FeeRate": fee_rate,
        "Change": plan.change(),
        "Total": plan.total_in(),
        "VSize": plan.vsize,
        "Available": available,
    }))
}

/// `Account:prepareTransaction` (native: the async implementation, driven here).
#[cfg(not(target_arch = "wasm32"))]
pub fn prepare_transaction(env: &Env, params: &Value) -> ApiResult {
    crate::rt::block_on(prepare_transaction_impl(env, params))
}

/// The reply of `Account:utxos`: the account's spendable outputs, largest
/// first, each with the address it is locked to.
fn utxos_reply(env: &Env, account: &crate::models::account::Account, chain_id: &str, all: &[crate::bitcoin::DiscoveredUtxo]) -> ApiResult {
    let script = own_script(env, account);
    let mut list = crate::bitcoin::describe_utxos(account, chain_id, script.as_deref(), all).map_err(|e| ApiError::new(400, e.to_string()))?;
    list.sort_by(|a, b| b.utxo.amount_sats.cmp(&a.utxo.amount_sats));
    // The amounts are the node's claims: add them without overflowing.
    let total: u64 = list.iter().fold(0u64, |sum, i| sum.saturating_add(i.utxo.amount_sats));
    let utxos: Vec<Value> = list
        .iter()
        .map(|i| {
            serde_json::json!({
                "txo": i.utxo.txo, "path": i.utxo.path, "script": i.utxo.script, "address": i.address,
                "amount": i.utxo.amount_sats.to_string(), "amount_sats": i.utxo.amount_sats, "height": i.utxo.height,
            })
        })
        .collect();
    Ok(serde_json::json!({ "chainId": chain_id, "utxos": utxos, "count": list.len(), "total_sats": total }))
}

/// `Account:utxos` in the browser: the same listing, the node asked over
/// Fetch. The network is the `Network` param, else the current one when it is
/// a Bitcoin-family network, else Bitcoin.
#[cfg(target_arch = "wasm32")]
pub async fn utxos_impl(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, "utxos is bitcoin-only"));
    }
    let net = bitcoin_net(env, params, &account, None)?;
    let url = super::bitcoin_rpc_for(params, &net)?;
    let all = crate::bitcoin::list_account_utxos_async(&url, &account, &net.chain_id).await.map_err(ApiError::internal)?;
    utxos_reply(env, &account, &net.chain_id, &all)
}

/// `Account:signAndSendTransaction` on native also records the receipt.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_and_send_transaction(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;

    // Every chain goes through the shared async impl (block_on here, awaited on
    // wasm) so the browser drives sends with no client-side RPC.
    match account.kind.as_str() {
        "ethereum" | "solana" | "bitcoin" | "tron" => {
            let out = crate::rt::block_on(sign_and_send_impl(env, params))?;
            Ok(super::transaction::record_after_broadcast(out, |receipt| record_send(env, &account, params, receipt)))
        }
        other => Err(ApiError::new(400, format!("signAndSend not supported for {other}"))),
    }
}

/// Store the `Transaction` row of a broadcast `Account:signAndSendTransaction`
/// (native), in the shape `Transaction:signAndSend` stores: local history, and
/// past sends for `Recipient:check`. Built from the request's `Transaction`
/// and the reply's id and signed transaction (public, as broadcast); `Keys`
/// and other unlock material are never read. Idempotent by hash: when a row
/// for the same hash on the same network exists (an earlier send, or
/// `Transaction:backfill`), nothing is stored.
#[cfg(not(target_arch = "wasm32"))]
fn record_send(env: &Env, account: &crate::models::account::Account, params: &Value, out: &Value) -> Result<(), ApiError> {
    use num_bigint::BigInt;
    let kind = account.kind.as_str();
    let id_key = match kind {
        "ethereum" => "hash",
        "solana" => "signature",
        _ => "txid",
    };
    let mut hash = out.get(id_key).and_then(Value::as_str).unwrap_or("").trim().to_owned();
    if hash.is_empty() {
        return Ok(());
    }
    if kind == "ethereum" {
        hash = hash.to_ascii_lowercase();
    }
    let net = match kind {
        "bitcoin" => bitcoin_net(env, params, account, params.get("Transaction").and_then(|t| t.get("ChainId")).and_then(Value::as_str)).ok(),
        _ => super::network_for_kind(env, params, if kind == "ethereum" { "evm" } else { kind }).ok(),
    };
    let network = net.as_ref().map(|n| if n.id.is_empty() { n.key_prefix() } else { n.id.clone() }).unwrap_or_default();
    let known = env
        .query(
            r#"SELECT "Id" FROM "Transaction" WHERE "Hash" = ?1 AND "Network" = ?2 LIMIT 1"#,
            vec![crate::SqlValue::Text(hash.clone()), crate::SqlValue::Text(network.clone())],
        )
        .map_err(ApiError::internal)?;
    if !known.is_empty() {
        return Ok(());
    }

    let tx = params.get("Transaction").cloned().unwrap_or(Value::Null);
    let raw_str = out.get("raw").and_then(Value::as_str).unwrap_or("");
    let raw = if kind == "solana" { bs58::decode(raw_str).into_vec().unwrap_or_default() } else { decode_hex(raw_str).unwrap_or_default() };
    let decimals = net.as_ref().map(|n| n.native_decimals()).unwrap_or(match kind {
        "ethereum" => 18,
        "solana" => 9,
        "tron" => 6,
        _ => 8,
    });
    let amount = |v: u128, d: i64| Some(crate::Amount::new_raw(BigInt::from(v), d));
    let mut row = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: tx.get("type").and_then(Value::as_str).filter(|t| !t.is_empty()).unwrap_or("transfer").to_owned(),
        asset: tx.get("asset").and_then(Value::as_str).unwrap_or("").to_owned(),
        from: account.address.clone(),
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        url: net.as_ref().map(|n| n.transaction_url(&hash)).unwrap_or_default(),
        hash,
        network,
        created: crate::now_rfc3339(),
        ..Default::default()
    };
    match kind {
        "ethereum" => {
            let t = outscript::evmtx::EvmTx::from_bytes(&raw).map_err(|e| ApiError::internal(e.to_string()))?;
            let eip1559 = t.tx_type == outscript::evmtx::EvmTxType::Eip1559;
            let max_fee = t.gas_fee_cap.to_string();
            let value = BigInt::parse_bytes(t.value.to_string().as_bytes(), 10).unwrap_or_default();
            row.to = t.to.clone();
            row.gas = t.gas;
            row.nonce = t.nonce;
            row.format = match t.tx_type {
                outscript::evmtx::EvmTxType::Eip1559 => "eip1559",
                outscript::evmtx::EvmTxType::Eip2930 => "eip2930",
                _ => "legacy",
            }.to_owned();
            if eip1559 {
                row.max_fee_per_gas = max_fee.clone();
                row.max_priority_fee_per_gas = t.gas_tip_cap.to_string();
            } else {
                row.gas_price = max_fee.clone();
            }
            row.fee = BigInt::parse_bytes(max_fee.as_bytes(), 10).map(|p| crate::Amount::new_raw(BigInt::from(t.gas) * p, 0));
            row.amount = Some(crate::Amount::new_raw(value.clone(), decimals));
            row.value = Some(crate::Amount::new_raw(value, 0));
            row.data = format!("0x{}", t.data.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        "solana" => match tx.get("to").and_then(Value::as_str) {
            // A SOL transfer {to, value (lamports)}.
            Some(to) if solana_serialized_input(&tx).ok().flatten().is_none() => {
                row.to = to.to_owned();
                row.amount = amount(solana_lamports(tx.get("value"))?.into(), 9);
            }
            // A pre-built transaction: its recipient is not known here.
            _ => row.kind = "other".into(),
        },
        "tron" => match tron_transfer(&tx) {
            Ok(crate::tron::Transfer::Trx { to, amount: sun }) => {
                row.to = to;
                row.amount = amount(sun.into(), crate::tron::TRX_DECIMALS);
            }
            Ok(crate::tron::Transfer::Trc20 { contract, to, amount: units, .. }) => {
                row.to = to;
                if row.asset.is_empty() {
                    if let Some(n) = &net {
                        row.asset = format!("{}.{contract}", n.key_prefix());
                    }
                }
                // In the token's decimals when it is registered; else unknown.
                row.amount = crate::models::token::lookup_by_mint(env, &row.network, &contract)
                    .ok()
                    .flatten()
                    .and_then(|t| amount(units, t.decimals));
            }
            // Raw data a dApp built: its recipient is not known here.
            Err(_) => row.kind = "other".into(),
        },
        "bitcoin" => {
            if let (Some(to), Some(sats)) = (tx.get("To").and_then(Value::as_str), tx.get("Amount").and_then(Value::as_u64)) {
                row.to = to.to_owned();
                row.amount = amount(sats.into(), decimals);
            } else {
                // Explicit outputs: the payee is the first one that is not
                // this account's change (a planned change output has a `path`).
                let outputs = tx.get("Outputs").and_then(Value::as_array).cloned().unwrap_or_default();
                let payee = outputs.iter().find(|o| o.get("path").and_then(Value::as_str).is_none_or(str::is_empty)).or(outputs.first());
                if let Some(o) = payee {
                    row.to = o.get("address").and_then(Value::as_str).unwrap_or("").to_owned();
                    row.amount = amount(o.get("amount").and_then(Value::as_u64).unwrap_or(0).into(), decimals);
                }
                row.fee = tx.get("Fee").and_then(Value::as_u64).and_then(|f| amount(f.into(), decimals));
            }
        }
        _ => return Ok(()),
    }
    crate::models::transaction::persist(env, &row).map_err(ApiError::internal)
}

/// `Account:signAndSendTransaction` — sign the tx and broadcast it via the node
/// RPC, returning the tx id. One async implementation shared by native
/// (`block_on`) and the browser (awaited in `handle_request_async`); chain I/O
/// runs over `rpc::call_async` and the endpoint is resolved from the Network
/// model, never named by the client. Currently covers ethereum + solana; bitcoin
/// auto-send stays on the native sync path until its builder is made async.
pub async fn sign_and_send_impl(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    let mut receipt = if let Some(protocol) = super::signer::hardware_protocol(env, &account) {
        super::signer::sign_transaction(env, &account, &protocol, params, true).await?
    } else if account.kind == "bitcoin" {
        // The chain the transaction is for (its `ChainId`, else the
        // network's), and that chain's node.
        let chain = params.get("Transaction").and_then(|t| t.get("ChainId")).and_then(Value::as_str);
        let net = bitcoin_net(env, params, &account, chain)?;
        let url = super::bitcoin_rpc_for(params, &net)?;
        bitcoin_send_async(env, &account, &url, &net.chain_id, params).await?
    } else {
        let url = resolve_rpc(env, params, &account.kind)?;
        match account.kind.as_str() {
            "ethereum" => evm_send_async(env, &account, &url, params).await?,
            "solana" => solana_send_async(env, &account, &url, params).await?,
            "tron" => tron_send_async(env, &account, &url, params).await?,
            other => return Err(ApiError::new(400, format!("signAndSend (async) not supported for {other}"))),
        }
    };
    if receipt.get("raw").is_some() {
        receipt["rawEncoding"] = serde_json::json!(if account.kind == "solana" { "base58" } else { "hex" });
    }
    Ok(receipt)
}

/// Decode an `0x`-hex quantity into a u64 (JSON-RPC returns hex strings).
/// A reply that isn't one is an error (502) — never a silent zero, which would
/// become a nonce, gas limit or fee the node didn't actually report.
fn u64_from_hex(s: &str) -> Result<u64, ApiError> {
    s.strip_prefix("0x")
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .ok_or_else(|| ApiError::new(502, format!("node returned a bad hex quantity {s:?}")))
}

/// The `0x`-hex quantity a node call returned, as a u64.
fn u64_from_reply(method: &str, v: &Value) -> Result<u64, ApiError> {
    let s = v.as_str().ok_or_else(|| ApiError::new(502, format!("{method}: reply is not a hex quantity")))?;
    u64_from_hex(s).map_err(|e| ApiError::new(502, format!("{method}: {}", e.message)))
}

/// EVM signAndSend: fill in any tx fields the caller didn't supply (nonce, gas,
/// EIP-1559 fees) from the node, sign offline via `sign_tx_evm`, then
/// broadcast. A field already present in `Transaction` is kept as-is, so a
/// fully-specified tx makes no read calls (native/Dart behaviour) while the
/// browser can pass just {to, value} and let Rust fetch the rest.
/// Autofill an EVM `Transaction` from the node (nonce, gas, EIP-1559 fees) for
/// any field the caller omitted, returning the params with those populated.
/// Shared by estimate (preview) and send (sign).
///
/// `chainId` is deliberately NOT filled here: the node is untrusted and the
/// chain id is the signature's replay domain. A caller with a Network pins it
/// with [`evm_pin_chain_id`] first; otherwise it stays whatever the caller
/// supplied and `evm_request_from_tx` refuses a transaction without one.
pub(crate) async fn evm_fill(address: &str, url: &str, params: &Value) -> Result<Value, ApiError> {
    // On the heap: the routes that await this (device signing included) run
    // on worker threads, and the filler's state would otherwise sit in each
    // of their futures.
    Box::pin(evm_fill_inner(address, url, params)).await
}

async fn evm_fill_inner(address: &str, url: &str, params: &Value) -> Result<Value, ApiError> {
    let mut p = params.clone();
    {
        let tx = p
            .get_mut("Transaction")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| ApiError::new(400, "Transaction required"))?;

        if !tx.contains_key("nonce") {
            let n = crate::rpc::call_async(url, "eth_getTransactionCount", serde_json::json!([address, "pending"]))
                .await
                .map_err(ApiError::internal)?;
            tx.insert("nonce".into(), serde_json::json!(u64_from_reply("eth_getTransactionCount", &n)?));
        }
        if !tx.contains_key("gas") {
            let to = tx.get("to").and_then(Value::as_str).unwrap_or("").to_owned();
            let value_hex = format!("0x{:x}", evm_wei(tx.get("value"))?);
            // The estimate is for the call being signed — calldata included.
            let data = tx.get("data").and_then(Value::as_str).filter(|d| !d.is_empty() && *d != "0x").map(str::to_owned);
            let mut call = serde_json::json!({ "from": address, "to": to, "value": value_hex });
            let list = crate::evm::parse_access_list(tx.get("accessList")).map_err(|e| ApiError::new(400, e))?;
            if !list.is_empty() {
                call["accessList"] = crate::evm::access_list_json(&list);
            }
            if let Some(d) = &data {
                call["data"] = serde_json::json!(d);
            }
            // A node that can't estimate leaves the plain-transfer 21000 — which
            // only a transaction without calldata can run on; one that answers
            // must answer with a quantity.
            let est = match crate::rpc::call_async(url, "eth_estimateGas", serde_json::json!([call])).await {
                Ok(g) => u64_from_reply("eth_estimateGas", &g)?,
                Err(e) if data.is_some() || !list.is_empty() => return Err(ApiError::new(400, format!("estimate gas: {e}"))),
                Err(_) => 21000,
            };
            tx.insert("gas".into(), serde_json::json!(est));
        }
        // Fees: what the caller set stays; the rest comes from the node,
        // EIP-1559 (baseFee×2 + tip) where the chain has a base fee, else a
        // legacy gasPrice. A caller's tip alone gets a max fee that can pay it;
        // a caller's max fee alone gets the node's tip, capped at that max.
        let has = |tx: &serde_json::Map<String, Value>, k: &str| tx.get(k).is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
        let node_tip = || async {
            match crate::rpc::call_async(url, "eth_maxPriorityFeePerGas", serde_json::json!([])).await {
                Ok(t) if !t.is_null() => u64_from_reply("eth_maxPriorityFeePerGas", &t).map(u128::from),
                _ => Ok(1_000_000_000), // 1 gwei
            }
        };
        let wei = |tx: &serde_json::Map<String, Value>, k: &str| -> Result<u128, ApiError> {
            let v = tx.get(k).cloned().unwrap_or(Value::Null);
            let s = match &v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            match s.strip_prefix("0x") {
                Some(h) => u128::from_str_radix(h, 16).ok(),
                None => s.parse::<u128>().ok(),
            }
            .ok_or_else(|| ApiError::new(400, format!("{k} must be a wei amount")))
        };
        let (has_max, has_tip, has_price) = (has(tx, "maxFeePerGas"), has(tx, "maxPriorityFeePerGas"), has(tx, "gasPrice"));
        if has_max && !has_tip {
            let max = wei(tx, "maxFeePerGas")?;
            let tip = node_tip().await?.min(max);
            tx.insert("maxPriorityFeePerGas".into(), serde_json::json!(tip.to_string()));
        } else if has_tip && !has_max {
            let tip = wei(tx, "maxPriorityFeePerGas")?;
            let base = match crate::rpc::call_async(url, "eth_getBlockByNumber", serde_json::json!(["latest", false]))
                .await
                .ok()
                .as_ref()
                .and_then(|b| b.get("baseFeePerGas"))
                .and_then(Value::as_str)
            {
                Some(s) => u128::from(u64_from_hex(s)?),
                None => {
                    let gp = crate::rpc::call_async(url, "eth_gasPrice", serde_json::json!([])).await.map_err(ApiError::internal)?;
                    u128::from(u64_from_reply("eth_gasPrice", &gp)?)
                }
            };
            tx.insert("maxFeePerGas".into(), serde_json::json!((base * 2 + tip).to_string()));
            tx.remove("gasPrice");
        } else if !has_max && !has_price {
            let base = match crate::rpc::call_async(url, "eth_getBlockByNumber", serde_json::json!(["latest", false]))
                .await
                .ok()
                .as_ref()
                .and_then(|b| b.get("baseFeePerGas"))
                .and_then(Value::as_str)
            {
                Some(s) => Some(u128::from(u64_from_hex(s)?)),
                None => None,
            };
            match base {
                Some(base_fee) => {
                    let tip = node_tip().await?;
                    let max_fee = base_fee * 2 + tip;
                    tx.insert("maxFeePerGas".into(), serde_json::json!(max_fee.to_string()));
                    tx.insert("maxPriorityFeePerGas".into(), serde_json::json!(tip.to_string()));
                    tx.insert("type".into(), serde_json::json!(2));
                }
                None => {
                    let gp = crate::rpc::call_async(url, "eth_gasPrice", serde_json::json!([]))
                        .await
                        .map_err(ApiError::internal)?;
                    let gp = u64_from_reply("eth_gasPrice", &gp)?;
                    tx.insert("gasPrice".into(), serde_json::json!(gp.to_string()));
                }
            }
        }
        if has(tx, "maxFeePerGas") && has(tx, "maxPriorityFeePerGas") && wei(tx, "maxPriorityFeePerGas")? > wei(tx, "maxFeePerGas")? {
            return Err(ApiError::new(400, "maxPriorityFeePerGas is above maxFeePerGas"));
        }
    }
    Ok(p)
}

async fn evm_send_async(env: &Env, account: &crate::models::account::Account, url: &str, params: &Value) -> ApiResult {
    // The chain id comes from the Network model, before anything is asked of
    // the node (which supplies the nonce and fees but must not pick the chain).
    let p = evm_pin_chain_id(env, params)?;
    let p = evm_fill(&account.address, url, &p).await?;
    let signed = sign_tx_evm(env, account, &p)?;
    let raw = signed["raw"].as_str().ok_or_else(|| ApiError::new(500, "no raw tx"))?;
    let hash = crate::rpc::call_async(url, "eth_sendRawTransaction", serde_json::json!([raw]))
        .await
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "hash": hash, "raw": raw }))
}

/// Solana signAndSend: fetch the recent blockhash, delegate signing to the
/// shared offline `sign_tx_solana`, then broadcast. Async twin of `solana_send`.
async fn solana_send_async(env: &Env, account: &crate::models::account::Account, url: &str, params: &Value) -> ApiResult {
    // A pre-built transaction already carries its blockhash: sign and send it.
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    if solana_serialized_input(tx)?.is_some() {
        let signed = sign_tx_solana(env, account, params)?;
        let tx_b58 = signed["raw"].as_str().ok_or_else(|| ApiError::new(500, "no raw tx"))?;
        // Sent as base64: base58 is capped at 1232 bytes, under a v1
        // transaction's 4096.
        let tx_b64 = signed["transaction"].as_str().ok_or_else(|| ApiError::new(500, "no raw tx"))?;
        let signature = crate::rpc::call_async(url, "sendTransaction", serde_json::json!([tx_b64, {"encoding":"base64"}]))
            .await
            .map_err(ApiError::internal)?;
        return Ok(serde_json::json!({ "signature": signature, "raw": tx_b58, "transaction": signed["transaction"] }));
    }
    solana_lamports(tx.get("value"))?;
    let bh = crate::rpc::call_async(url, "getLatestBlockhash", serde_json::json!([]))
        .await
        .map_err(ApiError::internal)?;
    let bh_b58 = bh
        .get("value")
        .and_then(|v| v.get("blockhash"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(502, "no blockhash in response"))?;

    let mut p = params.clone();
    p.get_mut("Transaction")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ApiError::new(400, "Transaction required"))?
        .insert("recentBlockhash".to_string(), Value::String(bh_b58.to_string()));

    let signed = sign_tx_solana(env, account, &p)?;
    let tx_b58 = signed["raw"].as_str().ok_or_else(|| ApiError::new(500, "no raw tx"))?;
    let signature = crate::rpc::call_async(url, "sendTransaction", serde_json::json!([tx_b58, {"encoding":"base58"}]))
        .await
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "signature": signature, "raw": tx_b58 }))
}

/// Tron signAndSend: anchor the transfer on the node's current block, sign it
/// locally and broadcast it (`broadcasthex`). Returns `{txid, raw}`.
async fn tron_send_async(env: &Env, account: &crate::models::account::Account, url: &str, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    let transfer = tron_transfer(tx)?;
    let unlock = unlock_keys(params);
    let (txid, signed) = crate::tron::send_async(env, account, &unlock, url, &transfer)
        .await
        .map_err(ApiError::internal)?;
    let raw: String = signed.iter().map(|b| format!("{b:02x}")).collect();
    Ok(serde_json::json!({ "txid": txid, "raw": raw }))
}

/// Build, DKLs-sign, and broadcast a Bitcoin P2PKH transfer. UTXOs and outputs
/// are supplied in the request (auto-discovery via modchain lands next).
/// Bitcoin signAndSend (async twin of the old sync path): auto-input
/// {To, Amount} discovers the account's UTXOs via modchain_assets over
/// call_async, builds+signs through the shared offline core, and broadcasts;
/// an explicit-UTXO Transaction goes through the offline sign_tx_bitcoin. One
/// impl for native (block_on) and the browser (await).
async fn bitcoin_send_async(env: &Env, account: &crate::models::account::Account, url: &str, chain_id: &str, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").ok_or_else(|| ApiError::new(400, "Transaction required"))?;
    let unlock = unlock_keys(params);

    let no_utxos = tx.get("UTXOs").and_then(Value::as_array).map(|a| a.is_empty()).unwrap_or(true);
    if no_utxos && has_memo(tx) {
        return Err(ApiError::new(400, "Transaction.Memo needs a prepared transaction (Account:prepareTransaction)"));
    }
    if no_utxos {
        if let (Some(to), Some(amount)) =
            (tx.get("To").and_then(Value::as_str), tx.get("Amount").and_then(Value::as_u64))
        {
            // Bitcoin-family chain id (for SIGHASH_FORKID + change address):
            // Transaction.ChainId, else the network's — the chain `url` is a
            // node of.
            let fee_rate = tx.get("FeeRate").and_then(Value::as_u64).unwrap_or(10);
            let all = crate::bitcoin::list_account_utxos_async(url, account, chain_id).await.map_err(ApiError::internal)?;
            let control = coin_control(tx)?;
            let raw = if chain_id == crate::zcash::CHAIN_ID {
                let zparams = crate::zcash::fetch_params(url).await.map_err(|e| ApiError::new(502, e.to_string()))?;
                crate::bitcoin::build_and_sign_zcash(env, &account.id, &unlock, to, amount, &all, &control, zparams)
                    .map_err(ApiError::internal)?
                    .0
            } else {
                crate::bitcoin::build_and_sign_controlled_async(
                    env, &account.id, &unlock, chain_id, to, amount, fee_rate, url, &all, &control,
                )
                .await
                .map_err(ApiError::internal)?
            };
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let txid = crate::rpc::call_async(url, "sendrawtransaction", serde_json::json!([hex]))
                .await
                .map_err(ApiError::internal)?;
            return Ok(serde_json::json!({ "txid": txid, "raw": format!("0x{hex}") }));
        }
    }

    // Explicit-UTXO path: the shared offline signer, then broadcast.
    let signed = sign_tx_bitcoin(env, account, params)?;
    let hex = signed["raw"].as_str().unwrap_or("").trim_start_matches("0x").to_string();
    let txid = crate::rpc::call_async(url, "sendrawtransaction", serde_json::json!([hex]))
        .await
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "txid": txid, "raw": format!("0x{hex}") }))
}

/// `Account:setCurrent` — mark an account as the active one.
pub fn set_current(env: &Env, params: &Value) -> ApiResult {
    let id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id required"))?;
    // Confirm it exists before selecting it.
    if crate::models::account::fetch(env, id).map_err(ApiError::internal)?.is_none() {
        return Err(ApiError::new(404, "account not found"));
    }
    env.set_current("account", id).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "account": id }))
}

fn b58_32(s: &str) -> Result<[u8; 32], ApiError> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| ApiError::new(400, format!("bad base58 32-byte value: {s}")))
}

/// `Account:balance` — the account's native balance via the node RPC. One async
/// implementation shared by native (driven through `crate::rt::block_on`) and
/// the browser (awaited in `handle_request_async`), so the logic is identical on
/// both. ethereum = eth_getBalance (wei); solana = getBalance (lamports, minus
/// the rent-exempt reserve); bitcoin = modchain_assets NATIVE sum (satoshi);
/// tron = getaccount (sun).
/// Returned as a decimal string. Chain I/O goes through `rpc::call_async`.
pub async fn balance_impl(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    // A Bitcoin-family account is read on its own chain's node.
    let btc_net = match account.kind.as_str() {
        "bitcoin" => Some(bitcoin_net(env, params, &account, None)?),
        _ => None,
    };
    let url = match &btc_net {
        Some(net) => super::bitcoin_rpc_for(params, net)?,
        None => resolve_rpc(env, params, &account.kind)?,
    };

    let bal = match account.kind.as_str() {
        "ethereum" => {
            let hex = crate::rpc::call_async(&url, "eth_getBalance", serde_json::json!([account.address, "latest"]))
                .await
                .map_err(ApiError::internal)?;
            let hex = hex.as_str().ok_or_else(|| ApiError::new(502, "balance not a string"))?;
            let stripped = hex.strip_prefix("0x").unwrap_or(hex);
            num_bigint::BigInt::parse_bytes(stripped.as_bytes(), 16)
                .ok_or_else(|| ApiError::new(502, format!("bad balance hex {hex}")))?
                .to_string()
        }
        "solana" => {
            let res = crate::rpc::call_async(&url, "getBalance", serde_json::json!([account.address]))
                .await
                .map_err(ApiError::internal)?;
            let raw = res
                .get("value")
                .and_then(Value::as_u64)
                .ok_or_else(|| ApiError::new(502, "unexpected getBalance response"))?;
            // Subtract the rent-exempt minimum so the reported balance is what
            // the user can actually spend (matching Go nativeBalance). RPC
            // failure falls back to the canonical 0-byte system-account reserve.
            let rent = crate::rpc::call_async(&url, "getMinimumBalanceForRentExemption", serde_json::json!([0]))
                .await
                .ok()
                .and_then(|v| v.as_u64())
                .unwrap_or(890_880);
            raw.saturating_sub(rent).to_string()
        }
        "bitcoin" if account.is_single_key() => {
            // A single key: the sum over its own addresses on the network's chain.
            let chain_id = btc_net.as_ref().map_or("bitcoin", |n| n.chain_id.as_str());
            crate::bitcoin::single_key_balance_async(&url, &account, chain_id).await.map_err(ApiError::internal)?.to_string()
        }
        "bitcoin" => {
            // Prefer the xpub (gap-limit scan across receive+change) when the
            // account has one; fall back to the single address. Matches Go
            // bitcoinBalance, which passes the xpub to modchain_assets.
            let lookup = account.xpub().unwrap_or_else(|_| account.address.clone());
            let raw = crate::rpc::call_async(&url, "modchain_assets", serde_json::json!([lookup]))
                .await
                .map_err(ApiError::internal)?;
            crate::bitcoin::parse_native_balance(&raw).map_err(ApiError::internal)?.to_string()
        }
        "tron" => {
            let res = crate::tron::post_async(&url, "getaccount", &crate::tron::account_body(&account.address))
                .await
                .map_err(ApiError::internal)?;
            crate::tron::parse_balance(&res).to_string()
        }
        other => return Err(ApiError::new(400, format!("balance not supported for {other}"))),
    };
    Ok(serde_json::json!({ "address": account.address, "balance": bal }))
}

/// Native `Account:balance`: drive the shared async impl on the FFI worker.
#[cfg(not(target_arch = "wasm32"))]
pub fn balance(env: &Env, params: &Value) -> ApiResult {
    crate::rt::block_on(balance_impl(env, params))
}

/// `Account:maxSendable` / `Transaction:maxSendable` — the largest amount of an
/// asset the account can send, net of the fee and (Solana) rent reservations.
///
/// Params, camelCase as `TransactionApi.maxSendable` sends them, with the older
/// PascalCase spellings still accepted:
///   - `from` (`Id` / `Account`): account id or address; default the current one.
///   - `asset`: the `Asset:list` key — "<type>.<chainId>.NATIVE",
///     "<type>.<chainId>.<contract|mint>", bare "NATIVE", a `tok-…` id — or
///     the legacy `Token` contract. Its "<type>.<chainId>" prefix picks the
///     network unless `network` (`Network`) names one; else the account
///     chain's current/default network.
///   - `to` (`To`): Solana recipient (new-account / new-ATA rent), EVM call target.
///   - `data`: EVM calldata — gas comes from `eth_estimateGas` instead of 21000.
///   - `priority` (low/medium/high) or `FeeRate` (sat/vB): bitcoin fee rate.
///   - `Eip1559`: EVM EIP-1559 fee reserve.
///
/// Returns `{chain, balance, fee, max, reserved?, reason?, token?,
/// bitcoinUtxos?, bitcoinFeeRate?}` as Amounts (`MaxSendableResult`). Tokens
/// (ERC-20 / TRC-20 / SPL) report their full balance as `max`; `fee` (and an
/// SPL new-recipient-ATA `recipient_rent`) is then in the native currency.
#[cfg(not(target_arch = "wasm32"))]
pub fn max_sendable(env: &Env, params: &Value) -> ApiResult {
    use num_bigint::BigInt;
    let p = |keys: &[&str]| {
        keys.iter().find_map(|k| params.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
    };
    let account = match p(&["from", "Id", "Account", "From"]) {
        Some(id) => crate::models::account::find(env, id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, "account not found"))?,
        None => crate::models::account::current(env)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(400, "from (account) required"))?,
    };
    let kind = if account.kind == "ethereum" { "evm" } else { account.kind.as_str() };
    let asset = p(&["asset", "Asset"]).unwrap_or("");
    let to = p(&["to", "To"]).unwrap_or("");

    // Network: explicit, else the asset key's "<type>.<chainId>" prefix, else
    // the chain's current/default one. network_for_kind rejects a mismatch.
    let asset_parts: Vec<&str> = asset.splitn(3, '.').collect();
    let net_ref = p(&["network", "Network"]).map(str::to_owned).or_else(|| {
        (asset_parts.len() == 3).then(|| format!("{}.{}", asset_parts[0], asset_parts[1]))
    });
    let mut np = serde_json::Map::new();
    if let Some(r) = net_ref {
        np.insert("Network".into(), Value::String(super::network_ref(env, &r)));
    }
    if let Some(r) = p(&["RPC"]) {
        np.insert("RPC".into(), Value::String(r.to_owned()));
    }
    let np = Value::Object(np);
    let (net, rpc) = match kind {
        // A Bitcoin-family account's coins are asked of its own chain's node.
        "bitcoin" => {
            let net = bitcoin_net(env, &np, &account, None)?;
            let rpc = super::bitcoin_rpc_for(&np, &net)?;
            (net, rpc)
        }
        _ => (super::network_for_kind(env, &np, kind)?, super::resolve_rpc_for_kind(env, &np, kind)?),
    };

    super::simulate::check_asset_network(env, &net, asset)?;
    // Token: the legacy `Token` contract, else the non-native `asset`.
    let token: Option<String> = match p(&["Token", "token"]) {
        Some(t) => Some(t.to_owned()),
        None if super::solana_build::is_native_asset(asset) => None,
        None if xuid::Xuid::parse_prefix(asset, "tok").is_ok() => Some(
            crate::models::token::fetch(env, asset)
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(400, format!("token {asset} not found")))?
                .address,
        ),
        None => Some(asset.rsplit('.').next().unwrap_or(asset).to_owned()),
    };
    let lamports = |v: u64| crate::Amount::new_raw(BigInt::from(v), 9);
    let hex_bi = |v: &Value| {
        let s = v.as_str().unwrap_or("0x0");
        BigInt::parse_bytes(s.strip_prefix("0x").unwrap_or(s).as_bytes(), 16).unwrap_or_else(|| BigInt::from(0))
    };

    if let Some(token) = token {
        return match account.kind.as_str() {
            // ERC-20: the whole token balance is spendable; native gas is paid
            // separately (Go maxSendableEVMERC20). `fee` = a 65k-gas transfer.
            "ethereum" => {
                let balance = crate::erc20::balance_of(&rpc, &token, &account.address).map_err(ApiError::internal)?;
                let dec = crate::erc20::decimals(&rpc, &token).map_err(ApiError::internal)?;
                let gp = crate::rpc::call(&rpc, "eth_gasPrice", serde_json::json!([])).map_err(ApiError::internal)?;
                let fee = BigInt::from(ERC20_TRANSFER_GAS) * hex_bi(&gp);
                let amt = crate::Amount::new_raw(balance, dec);
                Ok(serde_json::json!({
                    "chain": "evm", "token": token, "balance": amt, "max": amt,
                    "fee": crate::Amount::new_raw(fee, net.native_decimals()),
                }))
            }
            // TRC-20: the whole token balance; energy is paid in TRX.
            "tron" => {
                let balance = crate::tron::trc20_balance(&rpc, &token, &account.address).map_err(ApiError::internal)?;
                let dec = trc20_decimals(&rpc, &token)?;
                let amt = crate::Amount::new_raw(balance, dec);
                let fee = crate::Amount::new_raw(BigInt::from(0), crate::tron::TRX_DECIMALS);
                Ok(serde_json::json!({ "chain": "tron", "token": token, "balance": amt, "max": amt, "fee": fee }))
            }
            // SPL: the whole token balance. The fee is the SOL a transfer costs;
            // a recipient without an ATA for the mint also needs its rent, which
            // the sender pays in SOL (reported, not deducted from the token max).
            "solana" => {
                let mint = crate::rt::block_on(super::solana_build::resolve_spl_asset(env, &net, &rpc, &token))?
                    .ok_or_else(|| ApiError::new(400, "native asset"))?;
                let balance =
                    crate::swap::solana_spl_balance(&rpc, &account.address, &mint.mint_b58).map_err(ApiError::internal)?;
                let amt = crate::Amount::new_raw(balance, mint.decimals as i64);
                let fee = crate::solana_spl::fee_lamports(crate::solana_spl::SPL_DEFAULT_CU_LIMIT, 0);
                let mut reserved = Vec::new();
                if !to.is_empty() {
                    let owner = b58_32(to)?;
                    let ata = crate::solana_spl::derive_ata(&owner, &mint.mint, &mint.program)
                        .ok_or_else(|| ApiError::new(500, "failed to derive recipient ATA"))?;
                    let ata_b58 = bs58::encode(ata).into_string();
                    if crate::rt::block_on(super::solana_build::account_exists(&rpc, &ata_b58)) == Some(false) {
                        let rent = crate::swap::solana_rent_exempt_minimum(&rpc, 165)
                            .ok()
                            .filter(|r| *r > 0)
                            .unwrap_or(crate::swap::SOLANA_TOKEN_ACCOUNT_RENT);
                        reserved.push(serde_json::json!({ "kind": "recipient_rent", "amount": lamports(rent) }));
                    }
                }
                Ok(serde_json::json!({
                    "chain": "solana", "token": mint.mint_b58, "balance": amt, "max": amt,
                    "fee": lamports(fee), "reserved": reserved,
                }))
            }
            "bitcoin" => Err(ApiError::new(400, "bitcoin-family chains have no token assets")),
            other => Err(ApiError::new(400, format!("token maxSendable not supported for {other}"))),
        };
    }

    match account.kind.as_str() {
        "ethereum" => {
            let bal_dec = crate::rpc::eth_get_balance(&rpc, &account.address).map_err(ApiError::internal)?;
            let balance = BigInt::parse_bytes(bal_dec.as_bytes(), 10).unwrap_or_else(|| BigInt::from(0));
            // Gas: the caller's calldata against its target (a swap router call
            // costs far more than a plain transfer), else a 21000 EOA transfer.
            let gas = match p(&["data", "Data"]).filter(|d| *d != "0x") {
                Some(data) => {
                    let mut call = serde_json::json!({ "from": account.address, "data": data });
                    if !to.is_empty() {
                        call["to"] = Value::String(to.to_owned());
                    }
                    let g = crate::rpc::call(&rpc, "eth_estimateGas", serde_json::json!([call]))
                        .map_err(|e| ApiError::new(400, format!("estimate gas: {e}")))?;
                    hex_bi(&g)
                }
                None => BigInt::from(21000),
            };
            // Fee reserve. EIP-1559 (when requested): (2*baseFee + tip) * gas;
            // else legacy gasPrice * gas.
            let per_gas = if params.get("Eip1559").and_then(Value::as_bool).unwrap_or(false) {
                let block = crate::rpc::call(&rpc, "eth_getBlockByNumber", serde_json::json!(["latest", false]))
                    .map_err(ApiError::internal)?;
                let base_fee = block.get("baseFeePerGas").map(hex_bi).unwrap_or_else(|| BigInt::from(0));
                let tip = crate::rpc::call(&rpc, "eth_maxPriorityFeePerGas", serde_json::json!([]))
                    .ok()
                    .map(|v| hex_bi(&v))
                    .filter(|t| *t > BigInt::from(0))
                    .unwrap_or_else(|| BigInt::from(1_000_000_000u64)); // 1 gwei fallback
                base_fee * 2 + tip
            } else {
                let gp = crate::rpc::call(&rpc, "eth_gasPrice", serde_json::json!([])).map_err(ApiError::internal)?;
                hex_bi(&gp)
            };
            let fee = gas * &per_gas;
            let max = if balance <= fee { BigInt::from(0) } else { &balance - &fee };
            let reason = if max == BigInt::from(0) { "balance does not cover the network fee" } else { "" };
            let amt = |v: BigInt| crate::Amount::new_raw(v, net.native_decimals());
            Ok(serde_json::json!({
                "chain": "evm", "balance": amt(balance), "fee": amt(fee), "max": amt(max), "reason": reason,
            }))
        }
        "solana" => {
            // max = balance − 5000 (signature fee) − rent-exempt reserve.
            let res = crate::rpc::call(&rpc, "getBalance", serde_json::json!([account.address]))
                .map_err(ApiError::internal)?;
            let balance = res.get("value").and_then(Value::as_u64).unwrap_or(0);
            let fee = crate::transfer::SOLANA_BASE_FEE_LAMPORTS;
            let rent = crate::rpc::call(&rpc, "getMinimumBalanceForRentExemption", serde_json::json!([0]))
                .ok()
                .and_then(|v| v.as_u64())
                .unwrap_or(crate::transfer::SOLANA_DEFAULT_SENDER_RENT);
            // If a `to` is given and that account doesn't exist yet, an extra
            // rent-exempt reserve is held to fund its creation (Go maxSendableSolana).
            let mut recipient_exists = true;
            if !to.is_empty() {
                let info = crate::rpc::call(&rpc, "getAccountInfo", serde_json::json!([to, {"encoding":"base64"}]));
                recipient_exists =
                    info.ok().map(|v| !v.get("value").map(|x| x.is_null()).unwrap_or(true)).unwrap_or(true);
            }
            let (max, _, reason) =
                crate::transfer::compute_solana_max_sendable(balance, fee, rent, rent, recipient_exists);
            let mut reserved = vec![serde_json::json!({ "kind": "sender_rent", "amount": lamports(rent) })];
            if !recipient_exists {
                reserved.push(serde_json::json!({ "kind": "recipient_rent", "amount": lamports(rent) }));
            }
            Ok(serde_json::json!({
                "chain": "solana",
                "balance": lamports(balance),
                "fee": lamports(fee),
                "reserved": reserved,
                "max": lamports(max),
                "reason": reason.unwrap_or_default(),
            }))
        }
        "bitcoin" => {
            // max = sum(UTXOs) − fee to spend them all into one output. The
            // inputs + rate are returned so the send can pin them.
            let fee_rate = match params.get("FeeRate").and_then(Value::as_u64).filter(|r| *r > 0) {
                _ if net.chain_id == crate::zcash::CHAIN_ID => 0,
                Some(r) => r,
                None => bitcoin_priority_fee_rate(&rpc, p(&["priority", "Priority"])),
            };
            let mut all = crate::bitcoin::list_account_utxos(&rpc, &account, &net.chain_id).map_err(ApiError::internal)?;
            // Match the planner's fallback for a node that omits script kinds.
            let (default, _) = crate::bitcoin::hd_address_kind(&net.chain_id).map_err(ApiError::internal)?;
            let script = own_script(env, &account);
            for u in all.iter_mut().filter(|u| u.script.is_empty()) {
                u.script = script.as_deref().unwrap_or(default).to_owned();
            }
            let (total, fee, max, utxos) = crate::bitcoin::max_sendable_on(&net.chain_id, to, all, fee_rate)
                .map_err(|e| ApiError::new(400, e.to_string()))?;
            let amt = |v: u64| crate::Amount::new_raw(BigInt::from(v), 8);
            Ok(serde_json::json!({
                "chain": "bitcoin",
                "balance": amt(total),
                "fee": amt(fee),
                "max": amt(max),
                "reason": if max == 0 { "balance does not cover the network fee and minimum output" } else { "" },
                "bitcoinUtxos": utxos,
                "bitcoinFeeRate": fee_rate,
            }))
        }
        "tron" => {
            let (balance, fee, max) =
                crate::tron::max_sendable(&rpc, &account.address, to).map_err(ApiError::internal)?;
            let amt = |v: u64| crate::Amount::new_raw(BigInt::from(v), crate::tron::TRX_DECIMALS);
            Ok(serde_json::json!({ "chain": "tron", "balance": amt(balance), "fee": amt(fee), "max": amt(max) }))
        }
        other => Err(ApiError::new(400, format!("maxSendable not supported for {other}"))),
    }
}

/// Gas reserved for an ERC-20 `transfer` when reporting a token max's fee.
#[cfg(not(target_arch = "wasm32"))]
const ERC20_TRANSFER_GAS: u64 = 65_000;

/// The bitcoin max-send fee rate (sat/vB) for a `priority`: no priority keeps
/// the flat 10 sat/vB default; low/medium/high query `estimatesmartfee` at a
/// 144 / 6 / 2-block target (the `TransactionApi.maxSendable` contract),
/// falling back to 10 when the node can't estimate.
#[cfg(not(target_arch = "wasm32"))]
fn bitcoin_priority_fee_rate(rpc: &str, priority: Option<&str>) -> u64 {
    let target = match priority {
        Some("low") => 144,
        Some("medium") => 6,
        Some("high") => 2,
        _ => return 10,
    };
    crate::rpc::call(rpc, "estimatesmartfee", serde_json::json!([target]))
        .ok()
        .and_then(|v| v.get("feerate").and_then(Value::as_f64))
        // BTC/kvB → sat/vB.
        .map(|fr| (fr * 100_000.0).ceil() as u64)
        .filter(|r| *r > 0)
        .unwrap_or(10)
}

/// A TRC-20 contract's `decimals()`.
#[cfg(not(target_arch = "wasm32"))]
fn trc20_decimals(rpc: &str, token: &str) -> Result<i64, ApiError> {
    let out = crate::tron::trc20_view(rpc, token, "decimals()").map_err(ApiError::internal)?;
    let d = crate::tron::parse_uint(&out);
    i64::try_from(d).ok().filter(|d| (0..=77).contains(d)).ok_or_else(|| ApiError::new(502, "bad decimals()"))
}

/// `Account:tokenBalance` — the ERC-20 / TRC-20 balance of an EVM / Tron
/// account for a token contract, via a balanceOf call. {Token, RPC?} — decimal string base units.
#[cfg(not(target_arch = "wasm32"))]
pub fn token_balance(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let token = params
        .get("Token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Token (contract address) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    let rpc = resolve_rpc(env, params, &account.kind)?;
    let bal = match account.kind.as_str() {
        "ethereum" => crate::erc20::balance_of(&rpc, token, &account.address),
        "tron" => crate::tron::trc20_balance(&rpc, token, &account.address),
        _ => return Err(ApiError::new(400, "tokenBalance is EVM/Tron-only")),
    }
    .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "token": token, "owner": account.address, "balance": bal.to_string() }))
}

/// `Account:createView` {Name?, Type, Address|Xpub} — a watch-only account from
/// a bare address or a BIP-32 extended public key (Go `accountCreateView`).
/// Exactly one of `Address` or `Xpub` must be given; `Xpub` is bitcoin-only and
/// yields an account whose pubkey + chaincode drive HD gap-limit scans.
pub fn create_view(env: &Env, params: &Value) -> ApiResult {
    let typ = params.get("Type").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Type required"))?;
    let name = params.get("Name").and_then(Value::as_str).unwrap_or("");
    let address = params.get("Address").and_then(Value::as_str).filter(|s| !s.is_empty());
    let xpub = params.get("Xpub").and_then(Value::as_str).filter(|s| !s.is_empty());
    let a = match (address, xpub) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(ApiError::new(400, "exactly one of address or xpub is required"))
        }
        (Some(addr), None) => {
            crate::models::account::create_view(env, name, typ, addr).map_err(ApiError::internal)?
        }
        (None, Some(xp)) => crate::models::account::create_view_xpub(env, name, typ, xp)
            .map_err(ApiError::internal)?,
    };
    Ok(serde_json::to_value(a).unwrap())
}

/// `Account:xpub` — the BIP-32 extended public key for a bitcoin/ethereum
/// account (Go `Account:xpub`). Used for gap-limit UTXO/history discovery.
pub fn xpub(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    let xpub = account.xpub().map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "xpub": xpub }))
}

/// `Account:addressFormats` — every receive-address format (Native SegWit /
/// wrapped / Legacy …) for a bitcoin account on the current chain (Go
/// `accountAddressFormats`). No RPC — pure local derivation.
pub fn address_formats(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, "addressFormats is bitcoin-only"));
    }
    let net = super::bitcoin_network_for(env, params, &account, None, || resolve_bitcoin_network(env, params))?;
    if account.is_single_key() {
        // The key's own addresses: it has no HD children.
        let formats = crate::bitcoin::single_key_address_formats(&account, &net.chain_id).map_err(ApiError::internal)?;
        return Ok(serde_json::json!({ "chainId": net.chain_id, "formats": formats }));
    }
    let pubkey = decode_b64url_33(&account.pubkey)?;
    let chaincode = decode_b64url_32(&account.chaincode)?;
    let formats = crate::bitcoin::address_formats(&pubkey, &chaincode, &net.chain_id)
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "chainId": net.chain_id, "formats": formats }))
}

/// `Account:allAddresses` — all used HD addresses (receive + change) plus the
/// next clean address on each chain (Go `accountAllAddresses`).
#[cfg(not(target_arch = "wasm32"))]
pub fn all_addresses(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, "allAddresses is bitcoin-only"));
    }
    let net = super::bitcoin_network_for(env, params, &account, None, || resolve_bitcoin_network(env, params))?;
    if account.is_single_key() {
        // The key's own addresses, its primary one first; no change chain.
        let receive: Vec<crate::bitcoin::HdAddress> = crate::bitcoin::single_key_addresses(&account, &net.chain_id)
            .map_err(ApiError::internal)?
            .into_iter()
            .map(|(_, address)| crate::bitcoin::HdAddress { index: 0, address, path: crate::bitcoin::SINGLE_KEY_PATH.into(), clean: false })
            .collect();
        return Ok(serde_json::json!({ "receive": receive, "change": [] }));
    }
    let rpc = super::bitcoin_rpc_for(params, &net)?;
    let xpub = account.xpub().map_err(ApiError::internal)?;
    let pubkey = decode_b64url_33(&account.pubkey)?;
    let chaincode = decode_b64url_32(&account.chaincode)?;

    let receive = crate::bitcoin::scan_chain(&rpc, &xpub, &pubkey, &chaincode, &net.chain_id, false)
        .map_err(ApiError::internal)?;
    let change = crate::bitcoin::scan_chain(&rpc, &xpub, &pubkey, &chaincode, &net.chain_id, true)
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "receive": receive, "change": change }))
}

/// `Account:utxos` — the account's spendable NATIVE UTXOs (Go
/// `fetchBitcoinUTXOs`), for hosts that build/sign Bitcoin transactions.
#[cfg(not(target_arch = "wasm32"))]
pub fn utxos(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, "utxos is bitcoin-only"));
    }
    let net = super::bitcoin_network_for(env, params, &account, None, || resolve_bitcoin_network(env, params))?;
    let rpc = super::bitcoin_rpc_for(params, &net)?;
    let utxos = crate::bitcoin::list_account_utxos(&rpc, &account, &net.chain_id).map_err(ApiError::internal)?;
    utxos_reply(env, &account, &net.chain_id, &utxos)
}

/// `Account:nextAddress` — the next unused HD receive/change address for a
/// bitcoin-family account (Go `accountNextAddress`). Uses the account xpub +
/// modchain_lookupTxoBIP32 to find the highest used index and derives the next.
#[cfg(not(target_arch = "wasm32"))]
pub fn next_address(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, "nextAddress is bitcoin-only"));
    }
    let change = params.get("Change").and_then(Value::as_bool).unwrap_or(false);

    // The requested (or current) bitcoin-family network gives the chain id + RPC.
    let net = super::bitcoin_network_for(env, params, &account, None, || resolve_bitcoin_network(env, params))?;
    if account.is_single_key() {
        // A single key has one address per kind and no change chain: its
        // primary address, whether receiving or taking change.
        let (_, address) = crate::bitcoin::single_key_addresses(&account, &net.chain_id)
            .map_err(ApiError::internal)?
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::internal("no address for this key"))?;
        return Ok(serde_json::json!({
            "address": address,
            "index": 0,
            "path": crate::bitcoin::SINGLE_KEY_PATH,
            "chain": if change { "change" } else { "receive" },
        }));
    }
    let rpc = super::bitcoin_rpc_for(params, &net)?;
    let xpub = account.xpub().map_err(ApiError::internal)?;
    let pubkey = decode_b64url_33(&account.pubkey)?;
    let chaincode = decode_b64url_32(&account.chaincode)?;

    let (address, index, path) =
        crate::bitcoin::next_address(&rpc, &xpub, &pubkey, &chaincode, &net.chain_id, change)
            .map_err(ApiError::internal)?;
    Ok(serde_json::json!({
        "address": address,
        "index": index,
        "path": path,
        "chain": if change { "change" } else { "receive" },
    }))
}

fn decode_b64url_33(s: &str) -> Result<[u8; 33], ApiError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ApiError::new(400, e.to_string()))?
        .try_into()
        .map_err(|_| ApiError::new(400, "pubkey is not 33 bytes"))
}

fn decode_b64url_32(s: &str) -> Result<[u8; 32], ApiError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ApiError::new(400, e.to_string()))?
        .try_into()
        .map_err(|_| ApiError::new(400, "chaincode is not 32 bytes"))
}

/// `Account:nativeAsset` — the live native-currency asset for an account:
/// resolve the account's network (`Network`, else the current one when it
/// matches, else the chain default), fetch the
/// balance, and build the Asset (Key/Name/Symbol/Amount). With an optional
/// `Currency` it is priced into fiat. This is the computed (non-persisted)
/// native asset from Go's asset snapshot.
#[cfg(not(target_arch = "wasm32"))]
pub fn native_asset(env: &Env, params: &Value) -> ApiResult {
    let account_id = params
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;

    // The account's own chain: the Network param, the current network when it
    // matches, else that chain's default — so an imported Solana account reads
    // its SOL even while an EVM network is selected.
    let want = match account.kind.as_str() {
        "ethereum" => "evm",
        other => other,
    };
    let net = match want {
        "bitcoin" => bitcoin_net(env, params, &account, None)?,
        _ => super::network_for_kind(env, params, want)?,
    };
    let rpc = match params.get("RPC").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(url) => url.to_owned(),
        None => net.resolved_rpc().map_err(ApiError::internal)?,
    };

    let mut asset = net.native_asset(&rpc, &account.address).map_err(ApiError::internal)?;
    if let Some(cur) = super::fiat_currency(params) {
        let _ = asset.convert_to(env, cur);
    }
    Ok(serde_json::to_value(asset).unwrap())
}

/// The bitcoin-family network a bitcoin account endpoint operates on:
/// `params["Network"]` (a stored network id or `"bitcoin.<chainId>"`) when
/// supplied, else the current network. Lets a host resolve BTC/BCH/DOGE/LTC
/// addresses for one account without switching the global network.
fn resolve_bitcoin_network(env: &Env, params: &Value) -> Result<crate::models::network::Network, ApiError> {
    let requested = params.get("Network").and_then(Value::as_str).filter(|s| !s.is_empty());
    let id = requested.unwrap_or("@");
    let net = crate::models::network::fetch(env, id).map_err(ApiError::internal)?.ok_or_else(|| {
        if requested.is_some() {
            ApiError::new(404, format!("network {id} not found"))
        } else {
            ApiError::new(400, "no current network")
        }
    })?;
    if net.kind != "bitcoin" {
        let which = if requested.is_some() { "requested" } else { "current" };
        return Err(ApiError::new(400, format!("{which} network is {}, not bitcoin", net.kind)));
    }
    Ok(net)
}

/// An account as JSON, with `Chain` added for a bitcoin account whose keys
/// are for one Bitcoin-family chain only (a signer's Litecoin account:
/// `"litecoin"`; see [`Account::bitcoin_chain`](crate::models::account::Account::bitcoin_chain)).
/// An account without `Chain` serves every Bitcoin-family chain.
pub(crate) fn account_json(env: &Env, a: &crate::models::account::Account) -> Value {
    let mut v = serde_json::to_value(a).unwrap_or(Value::Null);
    if let (Some((chain, _)), Some(obj)) = (a.bitcoin_chain(env), v.as_object_mut()) {
        obj.insert("Chain".into(), Value::String(chain.to_owned()));
    }
    v
}

/// [`account_json`] for each of an import reply's `accounts` and `existing`.
pub(crate) fn with_account_chains(env: &Env, reply: &mut Value) {
    for key in ["accounts", "existing"] {
        if let Some(list) = reply.get_mut(key).and_then(Value::as_array_mut) {
            for a in list.iter_mut() {
                if let Ok(acct) = serde_json::from_value::<crate::models::account::Account>(a.clone()) {
                    *a = account_json(env, &acct);
                }
            }
        }
    }
}

/// The Bitcoin-family network a request on the bitcoin `account` runs on (see
/// [`super::bitcoin_network_for`]): the `Network` param, else `chain` (a
/// transaction's `ChainId`), else the account's own chain, else the current
/// network when it is a Bitcoin-family one, else Bitcoin.
fn bitcoin_net(env: &Env, params: &Value, account: &crate::models::account::Account, chain: Option<&str>) -> Result<crate::models::network::Network, ApiError> {
    super::bitcoin_network_for(env, params, account, chain, || super::network_for_kind(env, params, "bitcoin"))
}

/// The RPC URL for a request touching an account of `account_kind`: the `RPC`
/// param wins; otherwise resolve it from the Network model (Go resolves RPC from
/// the network). The current network `@` is used when its type matches the
/// account's chain; otherwise we fall back to the seeded DEFAULT network for
/// that chain (evm→1, solana→mainnet, bitcoin→bitcoin). The browser is
/// multi-chain — it has no single `@` that matches every account — so it always
/// takes the default-network path; native keeps its current-network behaviour
/// when `@` matches. Either way the endpoint comes from `Network::resolved_rpc`,
/// the one resolver, never a client-side URL.
fn resolve_rpc(env: &Env, params: &Value, account_kind: &str) -> Result<String, ApiError> {
    // account kind (ethereum/solana/bitcoin) -> network type (evm/solana/bitcoin).
    let want = match account_kind {
        "ethereum" => "evm",
        other => other,
    };
    super::resolve_rpc_for_kind(env, params, want)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, ApiError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err(ApiError::new(400, "odd-length hex"));
    }
    // Hex digits only — which also keeps the two-byte slices below on
    // character boundaries (a non-ASCII string would panic there).
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::new(400, "invalid hex string"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| ApiError::new(400, e.to_string())))
        .collect()
}

pub fn route(env: &Env, verb: &str, params: &Value) -> ApiResult {
    match verb {
        "GET" => match params.get("Id").and_then(Value::as_str) {
            Some(id) => match crate::models::account::fetch(env, id).map_err(ApiError::internal)? {
                Some(a) => Ok(account_json(env, &a)),
                None => Err(ApiError::new(404, "account not found")),
            },
            None => {
                let str_param = |k: &str| params.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
                let wallet = str_param("Wallet");
                // `Chain`: a Bitcoin-family chain id (`litecoin`), or a
                // `bitcoin.<chainId>` / network id: only the bitcoin accounts
                // whose coins can be on that chain — a signer's account of that
                // chain, or one that serves every chain — never a signer's
                // account of another chain.
                let chain = match str_param("Chain") {
                    None => None,
                    Some(c) if c.contains('.') || c.starts_with("net-") => {
                        let net = crate::models::network::fetch(env, &super::network_ref(env, c))
                            .map_err(ApiError::internal)?
                            .ok_or_else(|| ApiError::new(404, format!("network {c} not found")))?;
                        if net.kind != "bitcoin" {
                            return Err(ApiError::new(400, format!("Chain {c} is {}, not a Bitcoin-family chain", net.kind)));
                        }
                        Some(net.chain_id)
                    }
                    Some(c) => Some(c.to_owned()),
                };
                let list: Vec<Value> = crate::models::account::list(env)
                    .map_err(ApiError::internal)?
                    .into_iter()
                    .filter(|a| wallet.is_none_or(|w| a.wallet == w))
                    .filter(|a| match &chain {
                        None => true,
                        Some(c) => a.kind == "bitcoin" && a.bitcoin_chain(env).is_none_or(|(own, _)| own == c),
                    })
                    .map(|a| account_json(env, &a))
                    .collect();
                Ok(Value::Array(list))
            }
        },
        "POST" => {
            #[derive(serde::Deserialize)]
            struct CreateReq {
                #[serde(rename = "Wallet", default)]
                wallet: String,
                #[serde(rename = "Name", default)]
                name: String,
                #[serde(rename = "Type", default)]
                kind: String,
                /// Optional: omitted (or null) → the next free index for this
                /// wallet/type. An explicit index names a deterministic account,
                /// so re-posting one that already exists returns that account
                /// (idempotent) instead of inserting a duplicate row for the
                /// same address — hosts re-derive index 0 on every unlock.
                #[serde(rename = "Index", default)]
                index: Option<i64>,
            }
            let req: CreateReq =
                serde_json::from_value(params.clone()).map_err(|e| ApiError::new(400, e.to_string()))?;
            let index = match req.index {
                Some(i) => {
                    if let Some(existing) = crate::models::account::at_index(env, &req.wallet, &req.kind, i).map_err(ApiError::internal)? {
                        return Ok(serde_json::to_value(existing).unwrap());
                    }
                    i
                }
                None => crate::models::account::next_index(env, &req.wallet, &req.kind).map_err(ApiError::internal)?,
            };
            // Keys (KeyDescription[]) is required for a mnemonic-keep wallet,
            // whose accounts derive at standard hardened paths from the seed;
            // TSS wallets ignore it (accounts are public derivations).
            let unlock = unlock_keys(params);
            let a = if req.kind == "monero" {
                // Ledger's keys for the seed unless `Derivation` says Trezor.
                let derivation = crate::monero::Derivation::parse(params.get("Derivation").and_then(Value::as_str).unwrap_or(""))
                    .map_err(|e| ApiError::new(400, e.to_string()))?;
                crate::models::account::create_monero(env, &req.wallet, &req.name, index, &unlock, derivation)
            } else {
                // `Script`: the primary address kind of the single-key Bitcoin
                // account of an imported private key (an Electrum WIF's prefix).
                let script = params.get("Script").and_then(Value::as_str).filter(|s| !s.is_empty());
                crate::models::account::create_with_unlock_script(env, &req.wallet, &req.name, &req.kind, index, &unlock, script)
            }
            .map_err(|e| ApiError::new(400, e.to_string()))?;
            Ok(serde_json::to_value(a).unwrap())
        }
        // PATCH Account/<id> — ApiUpdate: only Name is mutable. Returns the
        // updated object.
        "PATCH" => {
            let id = params
                .get("Id")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::new(400, "Id required"))?;
            let name = params.get("Name").and_then(Value::as_str);
            match crate::models::account::update(env, id, name).map_err(ApiError::internal)? {
                Some(a) => Ok(serde_json::to_value(a).unwrap()),
                None => Err(ApiError::new(404, "account not found")),
            }
        }
        // DELETE Account/<id> — ApiDelete: cascade-drops the account's Web3
        // connections, notifies listeners, and returns the deleted object.
        "DELETE" => {
            let id = params
                .get("Id")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::new(400, "Id required"))?;
            let a = crate::models::account::fetch(env, id)
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(404, "account not found"))?;
            crate::models::account::delete(env, id).map_err(ApiError::internal)?;
            env.broadcast(&crate::response::event(
                "account:delete",
                serde_json::json!({ "id": a.id }),
            ));
            Ok(serde_json::to_value(a).unwrap())
        }
        other => Err(ApiError::new(405, format!("unsupported verb {other} for Account"))),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod balance_tests {
    use super::*;
    use crate::sign::KeyDescription;
    use crate::Env;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn pw(p: &str) -> KeyDescription {
        KeyDescription { kind: "Password".into(), key: p.into(), id: String::new() }
    }

    /// One-shot mock JSON-RPC server returning `result_json`.
    fn mock_rpc(result_json: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    // Proves the shared async balance runs through native block_on end to end:
    // block_on → balance_impl → resolve_rpc (RPC override) → call_async →
    // parse_native_balance. Bitcoin's modchain_assets NATIVE sum.
    #[test]
    fn bitcoin_balance_via_block_on() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "bitcoin", 0).unwrap();

        let url = mock_rpc(r#"{"assets":[{"asset":"NATIVE","balance":"0.00080000"}]}"#.to_string());
        let out = balance(&env, &serde_json::json!({ "Id": a.id, "RPC": url })).unwrap();
        assert_eq!(out["balance"], serde_json::json!("80000"));
        assert_eq!(out["address"], serde_json::json!(a.address));
    }

    // EVM balance decodes the hex wei into a decimal string.
    #[test]
    fn ethereum_balance_via_block_on() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "ETH", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "ethereum", 0).unwrap();

        // 0xde0b6b3a7640000 = 1e18 wei = 1 ETH.
        let url = mock_rpc(r#""0xde0b6b3a7640000""#.to_string());
        let out = balance(&env, &serde_json::json!({ "Id": a.id, "RPC": url })).unwrap();
        assert_eq!(out["balance"], serde_json::json!("1000000000000000000"));
    }

    /// Multi-request mock JSON-RPC server: accepts connections in a loop and
    /// replies to each with the result mapped from the request's `method`
    /// (substring match). Each `call_async` opens a fresh `Connection: close`
    /// socket, so several sequential calls hit this one server.
    fn mock_rpc_dispatch(routes: &'static [(&'static str, &'static str)]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let mut s = match conn {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let reqtxt = String::from_utf8_lossy(&buf[..n]);
                let result = routes
                    .iter()
                    .find(|(m, _)| reqtxt.contains(&format!("\"method\":\"{m}\"")))
                    .map(|(_, r)| *r)
                    .unwrap_or("null");
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn evm_env() -> (Env, crate::models::wallet::Wallet, crate::models::account::Account, Vec<Value>) {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "ETH", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "ethereum", 0).unwrap();
        let keys: Vec<_> = w
            .keys
            .iter()
            .zip(["passwordone", "passwordtwo", "passwordthree"])
            .map(|(k, p)| serde_json::json!({ "Type": "Password", "Id": k.id, "Key": p }))
            .collect();
        (env, w, a, keys)
    }

    fn raw_tx(out: &Value) -> outscript::evmtx::EvmTx {
        let bytes = decode_hex(out["raw"].as_str().unwrap()).unwrap();
        outscript::evmtx::EvmTx::from_bytes(&bytes).unwrap()
    }

    // Audit H1: the chain id of a signAndSend comes from the Network model. A
    // node claiming another chain (here Polygon, with the default network being
    // mainnet) must not move the signature's replay domain.
    #[test]
    fn ethereum_sign_and_send_takes_chain_id_from_network_not_node() {
        let (env, _w, a, keys) = evm_env();
        let url = mock_rpc_dispatch(&[
            ("eth_chainId", r#""0x89""#),
            ("eth_getTransactionCount", r#""0x0""#),
            ("eth_estimateGas", r#""0x5208""#),
            ("eth_getBlockByNumber", r#"{"baseFeePerGas":"0x7"}"#),
            ("eth_maxPriorityFeePerGas", r#""0x3b9aca00""#),
            ("eth_sendRawTransaction", r#""0xabc123""#),
        ]);
        let tx = serde_json::json!({ "to": "0x000000000000000000000000000000000000dead", "value": "1000" });
        let out = sign_and_send_transaction(
            &env,
            &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": tx }),
        )
        .unwrap();
        assert_eq!(raw_tx(&out).chain_id, 1, "{out}");

        // A chainId naming the network is fine, in any of the accepted spellings…
        for cid in [serde_json::json!(1), serde_json::json!("1"), serde_json::json!("0x1")] {
            let mut tx = tx.clone();
            tx["chainId"] = cid;
            let out = sign_and_send_transaction(
                &env,
                &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": tx }),
            )
            .unwrap();
            assert_eq!(raw_tx(&out).chain_id, 1, "{out}");
        }
        // …one naming another chain is refused, as is an unreadable one.
        for cid in [serde_json::json!(137), serde_json::json!("0x89"), serde_json::json!("polygon"), serde_json::json!(0)] {
            let mut tx = tx.clone();
            tx["chainId"] = cid.clone();
            let err = sign_and_send_transaction(
                &env,
                &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": tx }),
            )
            .unwrap_err();
            assert_eq!(err.code, 400, "chainId {cid}: {}", err.message);
        }
    }

    #[test]
    fn successful_broadcast_survives_missing_history_table() {
        // evm_env does not initialize the Transaction table. Both sends
        // reach the mock node successfully and fail only at the local write.
        let (env, _, a, keys) = evm_env();
        let url = mock_rpc_dispatch(&[("eth_sendRawTransaction", r#""0xabc123""#)]);
        let tx = serde_json::json!({
            "type":"evm", "from":a.address, "network":"evm.1", "nonce":0, "gas":21000,
            "gasPrice":"1", "value":"1", "to":"0x000000000000000000000000000000000000dead"
        });
        let params = serde_json::json!({"Id":a.id, "Keys":keys, "RPC":url, "Transaction":tx});
        let receipt = super::super::transaction::sign_and_send(&env, &params).unwrap();
        for out in [receipt, sign_and_send_transaction(&env, &params).unwrap()] {
            assert_eq!(out["rawEncoding"], "hex");
            assert_eq!(out["hash"], "0xabc123");
            assert!(out["persistenceWarning"].is_string(), "{out}");
            assert_eq!(raw_tx(&out).nonce, 0);
        }
    }

    // A send through Account:signAndSendTransaction stores a Transaction row,
    // as Transaction:signAndSend does, once per hash: it shows in the history
    // and counts as a past send for Recipient:check.
    #[test]
    fn ethereum_sign_and_send_records_one_row_per_hash() {
        let (env, _w, a, keys) = evm_env();
        crate::models::transaction::init(&env).unwrap();
        crate::models::contact::init(&env).unwrap();
        let url = mock_rpc_dispatch(&[
            ("eth_getTransactionCount", r#""0x7""#),
            ("eth_estimateGas", r#""0x5208""#),
            ("eth_getBlockByNumber", r#"{"baseFeePerGas":"0x7"}"#),
            ("eth_maxPriorityFeePerGas", r#""0x3b9aca00""#),
            ("eth_sendRawTransaction", r#""0xABC123""#),
        ]);
        let to = "0x000000000000000000000000000000000000dead";
        let params = serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": { "to": to, "value": "1000" } });
        let out = sign_and_send_transaction(&env, &params).unwrap();
        assert_eq!(out["hash"], "0xABC123", "the reply is unchanged");

        let rows = crate::models::transaction::list(&env).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.hash, "0xabc123");
        assert_eq!(row.from, a.address);
        assert_eq!(row.to, to);
        assert_eq!(row.kind, "transfer");
        assert_eq!(row.nonce, 7);
        assert_eq!(row.gas, 21000);
        assert_eq!(row.format, "eip1559");
        assert_eq!(row.max_fee_per_gas, (7 * 2 + 1_000_000_000u64).to_string());
        assert_eq!(row.value.as_ref().map(|v| v.to_string()), Some(crate::Amount::new_raw(1000.into(), 0).to_string()));
        assert_eq!(row.data, "0x");
        // The network a send resolves to (here the current one, the
        // ephemeral Ethereum mainnet when none is selected).
        assert_eq!(row.network, "evm.1");
        assert!(!row.created.is_empty());
        // The signed transaction (as broadcast) is kept like any other row;
        // nothing of the unlock keys is.
        let stored = serde_json::to_string(row).unwrap();
        for k in &keys {
            assert!(!stored.contains(k["Key"].as_str().unwrap()));
            assert!(!stored.contains(k["Id"].as_str().unwrap()));
        }
        let raw = base64::engine::general_purpose::STANDARD.decode(&row.raw).unwrap();
        assert_eq!(format!("0x{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>()), out["raw"].as_str().unwrap());

        // The same hash again (the mock node answers it to every send): no
        // second row.
        sign_and_send_transaction(&env, &params).unwrap();
        assert_eq!(crate::models::transaction::list(&env).unwrap().len(), 1);

        let check = crate::recipient::check(&env, &crate::recipient::CheckInput { chain: crate::recipient::Chain::Evm, address: to, account: Some(&a) }).unwrap();
        assert_eq!(check["sentCount"], 1, "{check}");
        assert_eq!(check["firstTime"], false, "{check}");
    }

    // Audit H1: offline signing has no Network to fall back on, so chainId is
    // required and read as a number or a decimal / 0x-hex string — never
    // defaulted to mainnet.
    #[test]
    fn evm_request_requires_a_readable_chain_id() {
        let base = serde_json::json!({ "nonce": 0, "gas": 21000, "gasPrice": "1", "to": "0x000000000000000000000000000000000000dead", "value": "1" });
        assert_eq!(evm_request_from_tx(&base).err().map(|e| e.code), Some(400));
        for (cid, want) in [
            (serde_json::json!(137), 137u64),
            (serde_json::json!("137"), 137),
            (serde_json::json!("0x89"), 137),
            (serde_json::json!("0X89"), 137),
        ] {
            let mut tx = base.clone();
            tx["chainId"] = cid;
            assert_eq!(evm_request_from_tx(&tx).unwrap().chain_id, want);
        }
        for cid in [
            serde_json::json!(0),
            serde_json::json!("0x0"),
            serde_json::json!(""),
            serde_json::json!("0x"),
            serde_json::json!("+1"),
            serde_json::json!("1e3"),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(null),
            serde_json::json!("0x1ffffffffffffffff"),
        ] {
            let mut tx = base.clone();
            tx["chainId"] = cid.clone();
            assert!(evm_request_from_tx(&tx).is_err(), "chainId {cid} accepted");
        }
        // The paths that build from this sign no access list: refused, not
        // dropped (an empty one is no list).
        let mut tx = base.clone();
        tx["chainId"] = serde_json::json!(1);
        tx["accessList"] = serde_json::json!([]);
        assert!(evm_request_from_tx(&tx).is_ok());
        tx["accessList"] = serde_json::json!([{ "address": "0x000000000000000000000000000000000000dEaD", "storageKeys": [] }]);
        let err = evm_request_from_tx(&tx).err().expect("refused");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("accessList"), "{}", err.message);
        assert!(evm_request_fields(&tx).is_ok());
    }

    // Audit L2: UTXO amounts are the node's claims; totalling them must not
    // overflow (a panic in debug builds, a wrapped total in release).
    #[test]
    fn utxo_total_saturates() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        // Two outputs of 1e11 BTC (1e19 sat) each: their sum exceeds u64::MAX.
        let url = mock_rpc_dispatch(&[(
            "modchain_assets",
            r#"{"assets":[{"asset":"NATIVE","txo":[
                {"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"100000000000.00000000","path":"m/0/0","script":"p2wpkh"},
                {"txo":"2222222222222222222222222222222222222222222222222222222222222222:0","amt":"100000000000.00000000","path":"m/0/1","script":"p2wpkh"}]}]}"#,
        )]);
        let out = utxos(&env, &serde_json::json!({ "Id": a.id, "RPC": url, "Network": "bitcoin.bitcoin" })).unwrap();
        assert_eq!(out["count"], 2, "{out}");
        assert_eq!(out["total_sats"], u64::MAX, "{out}");
    }

    // Audit L1: hex that isn't hex is an error, not a slicing panic.
    #[test]
    fn decode_hex_refuses_non_hex() {
        assert_eq!(decode_hex("0x0aFF").ok(), Some(vec![0x0a, 0xff]));
        for bad in ["0x\u{e9}\u{e9}", "a\u{e9}b", "+f", "0xzz", "abc"] {
            assert!(decode_hex(bad).is_err(), "{bad:?}");
        }
        let tx = serde_json::json!({ "chainId": 1, "to": "0x000000000000000000000000000000000000dead", "data": "0x\u{e9}\u{e9}" });
        assert!(evm_request_from_tx(&tx).is_err());
    }

    // Audit H1: a node quantity that isn't one is an error, not a zero.
    #[test]
    fn node_hex_quantities_are_strict() {
        assert_eq!(u64_from_hex("0x5208").unwrap(), 21000);
        for bad in ["", "0x", "garbage", "0xzz", "5208", "0x-1", "0x1ffffffffffffffff", "0x\u{e9}\u{e9}"] {
            assert_eq!(u64_from_hex(bad).err().map(|e| e.code), Some(502), "{bad:?}");
        }
        let (env, _w, a, keys) = evm_env();
        let url = mock_rpc_dispatch(&[("eth_getTransactionCount", r#""garbage""#)]);
        let err = sign_and_send_transaction(
            &env,
            &serde_json::json!({
                "Id": a.id, "RPC": url, "Keys": keys,
                "Transaction": { "to": "0x000000000000000000000000000000000000dead", "value": "1000" }
            }),
        )
        .unwrap_err();
        assert_eq!(err.code, 502, "{}", err.message);
    }

    // Audit L7: the gas estimate is asked for the call that gets signed, calldata
    // included — and a contract call the node can't estimate isn't sent on the
    // 21000 a plain transfer costs.
    #[test]
    fn ethereum_gas_estimate_covers_the_calldata() {
        let data = "0xa9059cbb00000000000000000000000000000000000000000000000000000000000000aa00000000000000000000000000000000000000000000000000000000000003e8";
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"0xea60"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let tx = serde_json::json!({
            "to": "0x00000000000000000000000000000000000000bb", "value": "0", "data": data,
            "nonce": 0, "gasPrice": "1", "chainId": 1,
        });
        let filled = crate::rt::block_on(evm_fill(
            "0x1111111111111111111111111111111111111111",
            &url,
            &serde_json::json!({ "Transaction": tx }),
        ))
        .unwrap();
        assert_eq!(filled["Transaction"]["gas"], 60000);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        assert!(reqs[0].contains("eth_estimateGas") && reqs[0].contains(data), "{}", reqs[0]);
        drop(reqs);

        // No node to estimate against: a plain transfer keeps 21000, a call fails.
        let dead = "http://127.0.0.1:1";
        let plain = serde_json::json!({ "Transaction": { "to": "0x00000000000000000000000000000000000000bb", "value": "1", "nonce": 0, "gasPrice": "1" } });
        assert_eq!(crate::rt::block_on(evm_fill("0x11", dead, &plain)).unwrap()["Transaction"]["gas"], 21000);
        let err = crate::rt::block_on(evm_fill("0x11", dead, &serde_json::json!({ "Transaction": tx }))).unwrap_err();
        assert_eq!(err.code, 400, "{}", err.message);
    }

    // EVM signAndSend end to end through native block_on: autofill nonce / gas /
    // EIP-1559 fees from the node (the chain id comes from the network), sign
    // offline, broadcast. Proves the browser can pass just {to, value} and Rust
    // does the rest.
    #[test]
    fn ethereum_sign_and_send_autofills_and_broadcasts() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "ETH", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "ethereum", 0).unwrap();

        let url = mock_rpc_dispatch(&[
            ("eth_getTransactionCount", r#""0x0""#),
            ("eth_estimateGas", r#""0x5208""#),
            ("eth_getBlockByNumber", r#"{"baseFeePerGas":"0x7"}"#),
            ("eth_maxPriorityFeePerGas", r#""0x3b9aca00""#),
            ("eth_sendRawTransaction", r#""0xabc123""#),
        ]);
        let keys: Vec<_> = w
            .keys
            .iter()
            .zip(["passwordone", "passwordtwo", "passwordthree"])
            .map(|(k, p)| serde_json::json!({ "Type": "Password", "Id": k.id, "Key": p }))
            .collect();

        let out = sign_and_send_transaction(
            &env,
            &serde_json::json!({
                "Id": a.id,
                "RPC": url,
                "Keys": keys,
                "Transaction": { "to": "0x000000000000000000000000000000000000dead", "value": "1000" }
            }),
        )
        .unwrap();
        assert_eq!(out["hash"], serde_json::json!("0xabc123"));
        assert!(out["raw"].as_str().unwrap().starts_with("0x02"), "EIP-1559 typed tx: {out}");
    }

    // Bitcoin signAndSend auto-input end to end: discover the account's UTXOs via
    // modchain_assets (mocked), build+sign through the shared offline core, and
    // broadcast via sendrawtransaction. Exercises the DKLs bitcoin sign path.
    #[test]
    fn bitcoin_sign_and_send_auto_discovers_and_broadcasts() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "bitcoin", 0).unwrap();

        let url = mock_rpc_dispatch(&[
            (
                "modchain_assets",
                r#"{"assets":[{"asset":"NATIVE","txo":[{"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"0.00080000","path":"m/0/0","script":"p2wpkh"}]}]}"#,
            ),
            ("sendrawtransaction", r#""btctxid""#),
        ]);
        let keys: Vec<_> = w
            .keys
            .iter()
            .zip(["passwordone", "passwordtwo", "passwordthree"])
            .map(|(k, p)| serde_json::json!({ "Type": "Password", "Id": k.id, "Key": p }))
            .collect();

        let out = sign_and_send_transaction(
            &env,
            &serde_json::json!({
                "Id": a.id,
                "RPC": url,
                "Keys": keys,
                "Transaction": { "To": a.address, "Amount": 50000u64 }
            }),
        )
        .unwrap();
        assert_eq!(out["txid"], serde_json::json!("btctxid"));
        assert!(out["raw"].as_str().unwrap().starts_with("0x"), "{out}");
    }
    // Prepare shows the transaction; signAndSend signs that very object; an
    // edit made in between is refused.
    /// A node whose replies are chosen by the first `needle` the request
    /// contains (an address, or `"method":"…"`).
    fn mock_rpc_needles(routes: Vec<(String, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let result = routes.iter().find(|(needle, _)| req.contains(needle.as_str())).map_or("null".to_owned(), |(_, r)| r.clone());
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    /// The Bitcoin account of an imported private key, through the request
    /// API: its coins at the key's P2WPKH and P2PKH addresses are listed,
    /// counted, prepared, signed and sent, the change back to the key.
    #[test]
    fn bitcoin_single_key_account_lists_prepares_and_sends_its_own_coins() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        let key: [u8; 32] = decode_hex("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d").unwrap().try_into().unwrap();
        let w = crate::models::wallet::import_private_key(&env, "k", "secp256k1", &key, &pw("passwordone")).unwrap();
        let a = route(&env, "POST", &serde_json::json!({ "Wallet": w.id, "Type": "bitcoin", "Index": 0 })).unwrap();
        let a: crate::models::account::Account = serde_json::from_value(a).unwrap();
        assert!(a.is_single_key());
        assert!(a.address.starts_with("bc1q"));
        let keys = serde_json::json!([{ "Type": "Password", "Id": w.keys[0].id, "Key": "passwordone" }]);
        // A Script is for that account only.
        assert_eq!(route(&env, "POST", &serde_json::json!({ "Wallet": w.id, "Type": "bitcoin", "Index": 1, "Script": "p2pkh" })).unwrap_err().code, 400);

        let addrs = crate::bitcoin::single_key_addresses(&a, "bitcoin").unwrap();
        let legacy_addr = addrs.iter().find(|(k, _)| *k == "p2pkh").unwrap().1.clone();
        assert_eq!(legacy_addr, "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK");
        // The P2PKH coin's previous transaction, which the node serves.
        let pk = outscript::crypto::secp256k1::SecpPublicKey::from_sec1(&crate::bitcoin::single_key_pubkey(&a).unwrap()).unwrap();
        let p2pkh = outscript::script::Script::new(pk).out("p2pkh").unwrap().bytes().to_vec();
        let mut prev = outscript::btctx::BtcTx { version: 1, ..Default::default() };
        prev.inputs.push(outscript::btctx::BtcTxInput { txid: [0x99; 32], vout: 0, script: vec![0x51], sequence: 0xffff_ffff, witnesses: Vec::new() });
        prev.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(50_000), n: 0, script: p2pkh });
        let prev_id: String = prev.hash().iter().map(|b| format!("{b:02x}")).collect();
        let prev_hex: String = prev.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let segwit_txo = format!("{}:0", "11".repeat(32));
        let legacy_txo = format!("{prev_id}:0");
        let url = mock_rpc_needles(vec![
            ("\"method\":\"getrawtransaction\"".into(), format!("\"{prev_hex}\"")),
            ("\"method\":\"sendrawtransaction\"".into(), "\"btctxid\"".into()),
            ("\"method\":\"estimatesmartfee\"".into(), r#"{"feerate":0.00002}"#.into()),
            (format!("\"{}\"", a.address), format!(r#"{{"assets":[{{"asset":"NATIVE","balance":"0.0008","txo":[{{"txo":"{segwit_txo}","amt":"0.0008","height":5}}]}}]}}"#)),
            (format!("\"{legacy_addr}\""), format!(r#"{{"assets":[{{"asset":"NATIVE","balance":"0.0005","txo":[{{"txo":"{legacy_txo}","amt":"0.0005","height":6}}]}}]}}"#)),
            ("\"method\":\"modchain_assets\"".into(), r#"{"assets":[]}"#.into()),
        ]);

        // Listed and counted at the key's own addresses.
        let bal = crate::rt::block_on(balance_impl(&env, &serde_json::json!({ "Id": a.id, "RPC": url }))).unwrap();
        assert_eq!(bal["balance"], "130000");
        let listed = crate::rt::block_on(prepare_transaction_impl(&env, &serde_json::json!({
            "Id": a.id, "RPC": url, "Transaction": { "ChainId": "bitcoin", "To": legacy_addr, "Amount": 100000u64, "FeeRate": 2 }
        })))
        .unwrap();
        assert_eq!(listed["Available"], 130_000u64);
        let tx = &listed["Transaction"];
        let ins: Vec<(String, String, String, String)> = tx["UTXOs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| (u["txo"].as_str().unwrap().into(), u["script"].as_str().unwrap().into(), u["path"].as_str().unwrap().into(), u["address"].as_str().unwrap().into()))
            .collect();
        assert_eq!(ins, vec![(segwit_txo.clone(), "p2wpkh".into(), "m".into(), a.address.clone()), (legacy_txo.clone(), "p2pkh".into(), "m".into(), legacy_addr.clone())]);
        // The change goes back to the key's own address; the P2PKH input's
        // previous transaction rides along for the signer.
        assert_eq!(tx["Outputs"][1]["address"], a.address.as_str());
        assert_eq!(tx["Outputs"][1]["path"], "m");
        assert!(tx["PrevTxs"][&prev_id].is_string());

        let out = sign_and_send_transaction(&env, &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": tx })).unwrap();
        assert_eq!(out["txid"], "btctxid");
        let raw = decode_hex(out["raw"].as_str().unwrap()).unwrap();
        let parsed = outscript::btctx::BtcTx::from_bytes(&raw).unwrap();
        assert_eq!(parsed.inputs.len(), 2);
        assert!(!parsed.inputs[0].witnesses.is_empty() && parsed.inputs[0].script.is_empty(), "p2wpkh");
        assert!(parsed.inputs[1].witnesses.is_empty() && !parsed.inputs[1].script.is_empty(), "p2pkh");

        // The one-shot send finds the same coins and proofs by itself.
        let out = sign_and_send_transaction(
            &env,
            &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": { "To": legacy_addr, "Amount": 100000u64, "FeeRate": 2 } }),
        )
        .unwrap();
        let parsed = outscript::btctx::BtcTx::from_bytes(&decode_hex(out["raw"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(parsed.inputs.len(), 2);
    }

    #[test]
    fn bitcoin_prepare_then_sign_and_send_the_same_transaction() {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = crate::models::wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = crate::models::account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let url = mock_rpc_dispatch(&[
            (
                "modchain_assets",
                r#"{"assets":[{"asset":"NATIVE","txo":[
                    {"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"0.00080000","path":"m/0/0","script":"p2wpkh","height":5},
                    {"txo":"2222222222222222222222222222222222222222222222222222222222222222:1","amt":"0.00050000","path":"m/1/2","script":"p2wpkh","height":6}
                ]}]}"#,
            ),
            ("estimatesmartfee", r#"{"feerate":0.00004}"#),
            ("sendrawtransaction", r#""btctxid""#),
        ]);
        let keys: Vec<_> = w
            .keys
            .iter()
            .zip(["passwordone", "passwordtwo", "passwordthree"])
            .map(|(k, p)| serde_json::json!({ "Type": "Password", "Id": k.id, "Key": p }))
            .collect();
        let small = "2222222222222222222222222222222222222222222222222222222222222222:1";

        // Nothing but the request: the node gives the coins and the fee rate.
        let auto = prepare_transaction(
            &env,
            &serde_json::json!({ "Id": a.id, "RPC": url, "Transaction": { "ChainId": "bitcoin", "To": a.address, "Amount": 30000u64 } }),
        )
        .unwrap();
        assert_eq!(auto["FeeRate"], 4, "{auto}");
        assert_eq!(auto["Available"], 130_000u64);
        assert_eq!(auto["Transaction"]["UTXOs"].as_array().unwrap().len(), 1);
        assert_eq!(auto["Transaction"]["UTXOs"][0]["amount_sats"], 80_000u64);

        // Coin control: spend the small coin instead.
        let p = prepare_transaction(
            &env,
            &serde_json::json!({
                "Id": a.id, "RPC": url,
                "Transaction": { "ChainId": "bitcoin", "To": a.address, "Amount": "30000", "FeeRate": 2, "Inputs": [small] }
            }),
        )
        .unwrap();
        let fee = (11 + 34 + 31 + 68) * 2;
        assert_eq!((p["Amount"].as_u64(), p["Fee"].as_u64(), p["Change"].as_u64(), p["Total"].as_u64()), (Some(30_000), Some(fee), Some(50_000 - 30_000 - fee), Some(50_000)));
        let tx = &p["Transaction"];
        assert_eq!(tx["UTXOs"][0]["txo"], small);
        assert_eq!(tx["UTXOs"][0]["path"], "m/1/2");
        assert!(tx["UTXOs"][0]["address"].as_str().unwrap().starts_with("bc1"));
        assert_eq!(tx["Outputs"][1]["path"], "m/1/3");
        assert_eq!(tx["Outputs"][1]["change"], true);

        // Edited after the user saw it: refused, before anything is signed.
        let mut edited = tx.clone();
        edited["Outputs"][0]["amount"] = serde_json::json!(30_001);
        let err = sign_and_send_transaction(&env, &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": edited })).unwrap_err();
        assert_eq!(err.code, 400);
        assert!(err.message.contains("Transaction.Fee"), "{}", err.message);

        // As prepared: signed and broadcast, with exactly that input.
        let out = sign_and_send_transaction(&env, &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": tx })).unwrap();
        assert_eq!(out["txid"], serde_json::json!("btctxid"));
        let raw = decode_hex(out["raw"].as_str().unwrap()).unwrap();
        let parsed = outscript::btctx::BtcTx::from_bytes(&raw).expect("valid tx");
        assert_eq!(parsed.inputs.len(), 1);
        assert_eq!(parsed.inputs[0].txid, [0x22u8; 32]);
        assert_eq!(parsed.inputs[0].vout, 1);
        assert_eq!(parsed.outputs.len(), 2);

        // The same object signs offline too (no broadcast).
        let signed = sign_transaction(&env, &serde_json::json!({ "Id": a.id, "Keys": keys, "Transaction": tx })).unwrap();
        assert!(signed["raw"].as_str().unwrap().starts_with("0x"));

        // The one-shot send takes the same coin control.
        let out = sign_and_send_transaction(
            &env,
            &serde_json::json!({ "Id": a.id, "RPC": url, "Keys": keys, "Transaction": { "To": a.address, "Amount": 30000u64, "FeeRate": 2, "Inputs": [small] } }),
        )
        .unwrap();
        let raw = decode_hex(out["raw"].as_str().unwrap()).unwrap();
        let parsed = outscript::btctx::BtcTx::from_bytes(&raw).expect("valid tx");
        assert_eq!(parsed.inputs.iter().map(|i| i.txid).collect::<Vec<_>>(), vec![[0x22u8; 32]]);

        // Not a Bitcoin-family account.
        let w2 = crate::models::wallet::create(&env, "SOL", "ed25519", &kds).unwrap();
        let sol = crate::models::account::create(&env, &w2.id, "", "solana", 0).unwrap();
        assert_eq!(prepare_transaction(&env, &serde_json::json!({ "Id": sol.id, "Transaction": { "To": "x", "Amount": 1 } })).unwrap_err().code, 400);
    }

    /// A Keystone-style signer's accounts at `keys` (`(origin path, script)`),
    /// imported as a host hands them over: each key's first address named in
    /// Bitcoin's format, whatever its chain.
    fn import_signer(env: &Env, keys: &[(&str, &str)]) -> Vec<crate::models::account::Account> {
        use crate::airgap::import::{DiscoveredKey, Export};
        let seed = [0x42u8; 64];
        let keys = keys
            .iter()
            .map(|(path, script)| {
                let (_, cc) = crate::hdderive::derive_secp_privkey_and_chaincode(&seed, path).unwrap();
                let pk: [u8; 33] = crate::hdderive::derive_pubkey_for_path(&seed, "secp256k1", path).unwrap().try_into().unwrap();
                let child = crate::hdderive::derive_pub(&pk, &cc, &[0, 0]).unwrap();
                DiscoveredKey {
                    chain: "bitcoin".into(),
                    curve: "secp256k1".into(),
                    coin_type: crate::models::account::path_coin_type(path),
                    path: (*path).into(),
                    master_fingerprint: Some("73c5da0a".into()),
                    pubkey: crate::airgap::hex(&pk),
                    chain_code: Some(crate::airgap::hex(&cc)),
                    script: (*script).into(),
                    address: crate::bitcoin::address_for(&child, script, "bitcoin").unwrap(),
                    name: None,
                    note: None,
                    reason: None,
                }
            })
            .collect();
        let export = Export { format: "test".into(), keys, ..Default::default() };
        crate::airgap::import::import(env, &export, &Default::default()).unwrap().accounts
    }

    /// The first receive address of `a` on `network` in `script`.
    fn first_address(a: &crate::models::account::Account, script: &str, network: &str) -> String {
        let pk = decode_b64url_33(&a.pubkey).unwrap();
        let cc = decode_b64url_32(&a.chaincode).unwrap();
        crate::bitcoin::address_for(&crate::hdderive::derive_pub(&pk, &cc, &[0, 0]).unwrap(), script, network).unwrap()
    }

    fn signer_env() -> Env {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        env
    }

    const BTC: (&str, &str) = ("m/84'/0'/0'", "p2wpkh");
    const LTC: (&str, &str) = ("m/49'/2'/0'", "p2sh:p2wpkh");
    const DOGE: (&str, &str) = ("m/44'/3'/0'", "p2pkh");

    /// A signer's Litecoin and Dogecoin accounts show their own chain's first
    /// address and URI — not Bitcoin's, nor the current network's — and say
    /// which chain they are for (`Chain`); `Account` lists the accounts of a
    /// chain (`Chain`) and of a wallet (`Wallet`).
    #[test]
    fn signer_accounts_are_shown_and_listed_on_their_own_chain() {
        let env = signer_env();
        // Whatever network is current when they are imported.
        env.set_current("network", "bitcoin.dogecoin").unwrap();
        let accts = import_signer(&env, &[BTC, LTC, DOGE]);
        let (btc, ltc, doge) = (&accts[0], &accts[1], &accts[2]);
        assert_eq!(btc.address, first_address(btc, "p2wpkh", "bitcoin"));
        assert!(btc.address.starts_with("bc1q"), "{}", btc.address);
        assert_eq!(btc.uri, format!("bitcoin:{}", btc.address));
        assert_eq!(ltc.address, first_address(ltc, "p2sh:p2wpkh", "litecoin"));
        assert!(ltc.address.starts_with('M'), "{}", ltc.address);
        assert_eq!(ltc.uri, format!("litecoin:{}", ltc.address));
        assert_eq!(doge.address, first_address(doge, "p2pkh", "dogecoin"));
        assert!(doge.address.starts_with('D'), "{}", doge.address);
        assert_eq!(doge.uri, format!("dogecoin:{}", doge.address));

        // Each says its chain; a view-only xpub serves every chain.
        let view = crate::models::account::create_view_xpub(&env, "v", "bitcoin", &crate::bitcoin::build_xpub(&decode_b64url_33(&btc.pubkey).unwrap(), &decode_b64url_32(&btc.chaincode).unwrap())).unwrap();
        let get = |id: &str| route(&env, "GET", &serde_json::json!({ "Id": id })).unwrap();
        assert_eq!(get(&btc.id)["Chain"], "bitcoin");
        assert_eq!(get(&ltc.id)["Chain"], "litecoin");
        assert_eq!(get(&doge.id)["Chain"], "dogecoin");
        assert!(get(&view.id).get("Chain").is_none());

        let ids = |params: Value| -> Vec<String> {
            let mut v: Vec<String> = route(&env, "GET", &params).unwrap().as_array().unwrap().iter().map(|a| a["Id"].as_str().unwrap().to_owned()).collect();
            v.sort();
            v
        };
        let sorted = |mut v: Vec<&String>| -> Vec<String> {
            v.sort();
            v.into_iter().cloned().collect()
        };
        assert_eq!(ids(serde_json::json!({})).len(), 4);
        assert_eq!(ids(serde_json::json!({ "Chain": "litecoin" })), sorted(vec![&ltc.id, &view.id]));
        assert_eq!(ids(serde_json::json!({ "Chain": "bitcoin.dogecoin" })), sorted(vec![&doge.id, &view.id]));
        assert_eq!(ids(serde_json::json!({ "Chain": "bitcoin" })), sorted(vec![&btc.id, &view.id]));
        assert_eq!(ids(serde_json::json!({ "Chain": "litecoin", "Wallet": ltc.wallet })), vec![ltc.id.clone()]);
        assert_eq!(ids(serde_json::json!({ "Wallet": btc.wallet })).len(), 3);
        assert_eq!(route(&env, "GET", &serde_json::json!({ "Chain": "evm.1" })).unwrap_err().code, 400);
    }

    /// A signer's Litecoin/Dogecoin account is read on its own chain's node:
    /// whatever network is current, its coins, balance and addresses are
    /// asked of that chain's, and a request naming another chain is refused
    /// rather than sent to that chain's node.
    #[test]
    fn signer_account_coins_are_asked_of_its_own_chain() {
        let env = signer_env();
        let accts = import_signer(&env, &[BTC, LTC, DOGE]);
        let (btc, ltc, doge) = (&accts[0], &accts[1], &accts[2]);
        let view = crate::models::account::create_view_xpub(&env, "v", "bitcoin", &ltc.xpub().unwrap()).unwrap();
        env.set_current("network", "bitcoin.bitcoin").unwrap();
        let none = serde_json::json!({});
        let net_of = |a: &crate::models::account::Account, params: &Value, chain: Option<&str>| bitcoin_net(&env, params, a, chain);
        let node_of = |a: &crate::models::account::Account, chain: Option<&str>| super::super::bitcoin_rpc_for(&none, &net_of(a, &none, chain).unwrap()).unwrap();

        // The account's own chain, and its node, while Bitcoin is current.
        assert_eq!(net_of(ltc, &none, None).unwrap().chain_id, "litecoin");
        assert_eq!(node_of(ltc, None), crate::models::network::modchain_rpc("litecoin"));
        assert_eq!(node_of(doge, Some("dogecoin")), crate::models::network::modchain_rpc("dogecoin"));
        // The signer's Bitcoin account stays on Bitcoin while Litecoin is current.
        env.set_current("network", "bitcoin.litecoin").unwrap();
        assert_eq!(node_of(btc, None), crate::models::network::modchain_rpc("bitcoin"));
        // An account of every chain follows the current network, or the chain asked.
        assert_eq!(net_of(&view, &none, None).unwrap().chain_id, "litecoin");
        assert_eq!(node_of(&view, Some("dogecoin")), crate::models::network::modchain_rpc("dogecoin"));
        env.set_current("network", "bitcoin.bitcoin").unwrap();

        // Another chain named: refused, saying whose key it is.
        let e = net_of(ltc, &serde_json::json!({ "Network": "bitcoin.bitcoin" }), None).unwrap_err();
        assert_eq!(e.code, 400);
        assert!(e.message.contains("Litecoin") && e.message.contains("only on litecoin"), "{}", e.message);
        assert_eq!(net_of(doge, &none, Some("bitcoin")).unwrap_err().code, 400);
        assert_eq!(net_of(btc, &none, Some("litecoin")).unwrap_err().code, 400);
        // A Network and a ChainId that disagree.
        assert_eq!(net_of(&view, &serde_json::json!({ "Network": "bitcoin.litecoin" }), Some("dogecoin")).unwrap_err().code, 400);

        // Through the requests, with the node mocked: the Litecoin account's
        // coins are described on Litecoin, prepared for Litecoin.
        let txo = format!("{}:0", "11".repeat(32));
        let url = mock_rpc_needles(vec![
            ("\"method\":\"modchain_assets\"".into(), format!(r#"{{"assets":[{{"asset":"NATIVE","balance":"0.002","txo":[{{"txo":"{txo}","amt":"0.002","height":5,"path":"m/0/0","script":"p2sh:p2wpkh"}}]}}]}}"#)),
            ("\"method\":\"estimatesmartfee\"".into(), r#"{"feerate":0.00002}"#.into()),
        ]);
        let listed = utxos(&env, &serde_json::json!({ "Id": ltc.id, "RPC": url })).unwrap();
        assert_eq!(listed["chainId"], "litecoin");
        assert_eq!(listed["utxos"][0]["address"], ltc.address.as_str());
        let to = first_address(doge, "p2pkh", "litecoin");
        let prepared = crate::rt::block_on(prepare_transaction_impl(&env, &serde_json::json!({
            "Id": ltc.id, "RPC": url, "Transaction": { "To": to, "Amount": 100_000u64 }
        })))
        .unwrap();
        assert_eq!(prepared["Chain"], "litecoin");
        assert_eq!(prepared["Transaction"]["ChainId"], "litecoin");
        // A Bitcoin request with the Litecoin account is refused before any lookup.
        let refused = crate::rt::block_on(prepare_transaction_impl(&env, &serde_json::json!({
            "Id": ltc.id, "Transaction": { "ChainId": "bitcoin", "To": btc.address, "Amount": 100_000u64 }
        })))
        .unwrap_err();
        assert_eq!(refused.code, 400, "{}", refused.message);
        assert_eq!(utxos(&env, &serde_json::json!({ "Id": doge.id, "Network": "bitcoin.bitcoin", "RPC": url })).unwrap_err().code, 400);
        assert_eq!(crate::rt::block_on(balance_impl(&env, &serde_json::json!({ "Id": ltc.id, "Network": "bitcoin.bitcoin", "RPC": url }))).unwrap_err().code, 400);
        // Its address formats are Litecoin's.
        let formats = address_formats(&env, &serde_json::json!({ "Id": ltc.id })).unwrap();
        assert_eq!(formats["chainId"], "litecoin");
    }

    /// A Bitcoin-family chain no node serves (a signer's testnet account,
    /// coin type 1) is refused, rather than asked of a mainnet node.
    #[test]
    fn bitcoin_family_chain_without_a_node_is_refused() {
        let env = signer_env();
        let accts = import_signer(&env, &[("m/84'/1'/0'", "p2wpkh")]);
        let tb = &accts[0];
        assert!(tb.address.starts_with("tb1q"), "{}", tb.address);
        env.set_current("network", "bitcoin.bitcoin").unwrap();
        let e = utxos(&env, &serde_json::json!({ "Id": tb.id })).unwrap_err();
        assert_eq!(e.code, 400);
        assert!(e.message.contains("no node for the bitcoin-family chain \"bitcoin-testnet\""), "{}", e.message);
        assert!(crate::rt::block_on(balance_impl(&env, &serde_json::json!({ "Id": tb.id }))).unwrap_err().message.contains("no node"));
        // A network of that chain with its own node is used.
        let net = crate::models::network::Network { kind: "bitcoin".into(), chain_id: "bitcoin-testnet".into(), rpc: "http://127.0.0.1:1/".into(), ..Default::default() };
        assert_eq!(net.resolved_rpc().unwrap(), "http://127.0.0.1:1/");
    }
}
