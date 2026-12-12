//! `KeyTool:evm*` — EVM transactions from KeyTool keys (`docs/keytool.md`),
//! over the engine in [`crate::txbuild::evm`].
//!
//! Offline unless asked: `evmSign`, `evmPrepare`, `evmAttachSignature`,
//! `evmSignAuthorization`, `evmPreview` and `evmDefaultRpc` never touch the
//! network; `evmFill`,
//! `evmBroadcast`, `evmBalance`, `evmBlockNumber` and the `Fill` /
//! `Broadcast` flags do, at the caller's `Rpc` or the chain registry's
//! public endpoint.
//!
//! The KeyTool lock is never held across a network call: the key's address
//! is read under the lock, the network work runs without it, and the lock is
//! taken again only for the signing call itself.
//!
//! A watch-only key (an EVM address, a public key or an xpub's child: no
//! secret) can be the sender: `evmSign` then returns the transaction
//! unsigned (`WatchOnly: true`, `Unsigned`) for its owner's signer, and
//! `evmAttachSignature` puts that signer's signature on it, checking that it
//! recovers to the key's address.

use serde_json::{json, Value};

use super::keytool::{bad, opt, session, text};
use super::{ApiError, ApiResult};
use crate::keytool::Session;
use crate::txbuild::evm::{self as engine, online, units, AuthorizationSpec, BlobSidecarSpec, EvmTxSpec, PreviewOptions, Quantity, SignOptions};

fn net(e: String) -> ApiError {
    ApiError::new(502, e)
}

fn flag(params: &Value, name: &str) -> bool {
    params.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn has_session(params: &Value) -> bool {
    opt(params, "Session").is_some()
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(ApiError::internal)
}

/// The RPC endpoint: the caller's `Rpc` (checked like a network's RPC URL),
/// else the chain registry's public endpoint for `chain_id`.
fn rpc(params: &Value, chain_id: u64) -> Result<String, ApiError> {
    if let Some(u) = opt(params, "Rpc") {
        crate::models::network::validate_rpc_url(u).map_err(|e| bad(e.to_string()))?;
    }
    online::rpc_url(chain_id, opt(params, "Rpc")).map_err(bad)
}

/// The held secp256k1 key named by its KeyTool id or by one of its
/// addresses: `(id, EIP-55 address)`. A watch-only EVM address is its own.
fn resolve(s: &Session, name: &str) -> Result<(String, String), ApiError> {
    let key = s
        .key(name)
        .or_else(|| s.key_by_address(name).map(|(k, _)| k))
        .ok_or_else(|| ApiError::new(404, format!("no key {name:?} in this session (a key id or one of its addresses)")))?;
    if let Some(w) = key.watch_address() {
        if w.chain != "evm" {
            return Err(bad(format!("key {} is a watch-only {} address, not an EVM one", key.id(), w.chain)));
        }
        // stored EIP-55 checksummed at import
        return Ok((key.id().to_owned(), w.address.clone()));
    }
    let public = key.secp_public().ok_or_else(|| bad(format!("key {} is an ed25519 key: EVM transactions need secp256k1", key.id())))?;
    let address = crate::hdderive::evm_address(&public).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((key.id().to_owned(), address))
}

/// `Tx`, the engine's JSON spec. `key` may be left out where nothing is
/// signed here (prepare, attach, preview).
fn spec_param(params: &Value, key_required: bool) -> Result<EvmTxSpec, ApiError> {
    let mut v = params.get("Tx").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("Tx required (the transaction spec)"))?;
    if v.get("key").is_none() {
        if key_required {
            return Err(bad("Tx.key required (the key id or address that signs)"));
        }
        v["key"] = json!("");
    }
    serde_json::from_value(v).map_err(|e| bad(format!("Tx: {e}")))
}

/// With a session, name `spec.key` by its KeyTool id and set `spec.from` to
/// its address (refusing a `from` that is another address). Returns the
/// sender: the key's address, or else the spec's `from`.
fn bind_key(params: &Value, spec: &mut EvmTxSpec) -> Result<Option<String>, ApiError> {
    if has_session(params) && !spec.key.is_empty() {
        let (id, address) = session(params, |s| resolve(s, &spec.key))?;
        if let Some(f) = &spec.from {
            if !f.eq_ignore_ascii_case(&address) {
                return Err(bad(format!("key {id} is {address}, not the expected sender {f}")));
            }
        }
        spec.key = id;
        spec.from = Some(address.clone());
        bind_authorities(params, spec)?;
        return Ok(Some(address));
    }
    if has_session(params) {
        bind_authorities(params, spec)?;
    }
    Ok(spec.from.clone())
}

/// With a session, name each `authorizationList` entry's `key` by its
/// KeyTool id and set its `authority` to the key's address (refusing an
/// `authority` that is another address).
fn bind_authorities(params: &Value, spec: &mut EvmTxSpec) -> Result<(), ApiError> {
    for (i, a) in spec.authorization_list.iter_mut().enumerate() {
        let Some(name) = a.key.clone() else { continue };
        let (id, address) = session(params, |s| resolve(s, &name))?;
        if let Some(want) = &a.authority {
            if !want.eq_ignore_ascii_case(&address) {
                return Err(bad(format!("authorizationList[{i}]: key {id} is {address}, not the expected authority {want}")));
            }
        }
        a.key = Some(id);
        a.authority = Some(address);
    }
    Ok(())
}

/// `BlobSidecar`: a blob transaction's blobs, commitments and proofs.
fn sidecar_param(params: &Value) -> Result<Option<BlobSidecarSpec>, ApiError> {
    match params.get("BlobSidecar") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| bad(format!("BlobSidecar: {e}"))),
    }
}

fn preview_options(params: &Value, balance: Option<Quantity>) -> Result<PreviewOptions, ApiError> {
    let balance = match (balance, params.get("Balance")) {
        (Some(b), _) => Some(b),
        (None, None | Some(Value::Null)) => None,
        (None, Some(v)) => Some(Quantity(units::quantity_from_json(v).map_err(|e| bad(format!("Balance: {e}")))?)),
    };
    let signatures = match params.get("Signatures") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.iter().map(|s| s.as_str().map(str::to_owned).ok_or_else(|| bad("Signatures must be strings"))).collect::<Result<_, _>>()?,
        Some(_) => return Err(bad("Signatures must be a list of function signatures")),
    };
    Ok(PreviewOptions { balance, signatures })
}

/// Complete `spec` from the node (`Fill`), with the sender `from`. Adds
/// `Filled`, `Balance` and `Rpc` to `out`.
async fn fill_into(params: &Value, from: &str, spec: &mut EvmTxSpec, out: &mut Value) -> Result<Quantity, ApiError> {
    let url = rpc(params, spec.chain_id.0)?;
    let f = Box::pin(online::fill_from(from, spec, &url)).await.map_err(net)?;
    *spec = f.spec;
    out["Filled"] = json!(f.filled);
    out["Balance"] = json!(f.balance.0.to_string());
    out["Rpc"] = json!(url);
    Ok(f.balance)
}

/// The confirmations an EIP-7702 authorization signed here needs:
/// `ConfirmDelegation` (delegating an account to a contract's code) and
/// `ConfirmAnyChain` (an authorization valid on every chain).
fn sign_options<'a>(params: &Value, sidecar: Option<&'a BlobSidecarSpec>) -> SignOptions<'a> {
    SignOptions { confirm_delegation: flag(params, "ConfirmDelegation"), confirm_any_chain: flag(params, "ConfirmAnyChain"), sidecar }
}

/// `KeyTool:evmSign` {Session, Tx, Fill?, Broadcast?, Rpc?, Balance?,
/// Signatures?, ConfirmDelegation?, ConfirmAnyChain?, BlobSidecar?} — build
/// and sign `Tx` with its key (`Tx.key`: a KeyTool key id or one of its
/// addresses). `Fill` first completes the spec from the node; `Broadcast`
/// sends the signed transaction. An EIP-7702 authorization with a `key` is
/// signed here only with `ConfirmDelegation` (and `ConfirmAnyChain` for
/// chain id 0); `BlobSidecar` gives a blob transaction its network form.
/// Returns `{Signed: {type, chainId, from, raw, hash, unsigned,
/// signingHash, networkRaw?}, Preview, Tx, Filled?, Balance?, Rpc?, Hash?}`.
///
/// With a watch-only key (someone else signs) the transaction is built but
/// not signed: `{WatchOnly: true, From, Unsigned: {type, chainId, unsigned,
/// signingHash}, Preview, Tx, Filled?, Balance?, Rpc?}`, for
/// `evmAttachSignature` once its owner has signed `signingHash`
/// (`Broadcast` is refused). Its authorizations to be signed by held keys
/// are signed (same confirmations), and `Tx` carries them signed.
pub(super) async fn sign(params: &Value) -> ApiResult {
    let mut spec = spec_param(params, true)?;
    let from = bind_key(params, &mut spec)?.ok_or_else(|| bad("Session required"))?;
    let sidecar = sidecar_param(params)?;
    let opts = sign_options(params, sidecar.as_ref());
    let watch = session(params, |s| Ok(s.key(&spec.key).is_some_and(crate::keytool::HeldKey::is_watch)))?;
    if watch && flag(params, "Broadcast") {
        return Err(bad(format!("key {} is watch-only: its owner signs, so there is nothing to broadcast yet (sign without Broadcast for the unsigned transaction)", spec.key)));
    }
    if flag(params, "Broadcast") && spec.kind() == Some(engine::TxKind::Eip4844) && sidecar.is_none() {
        return Err(bad("Broadcast of a blob transaction needs its BlobSidecar: nodes take it with its blobs"));
    }
    let mut out = json!({});
    let mut balance = None;
    if flag(params, "Fill") {
        balance = Some(fill_into(params, &from, &mut spec, &mut out).await?);
    }
    if watch {
        if spec.authorization_list.iter().any(|a| !a.is_signed()) {
            spec = session(params, |s| engine::sign_authorization_list(s, &spec, &opts).map_err(bad))?;
        }
        out["WatchOnly"] = json!(true);
        out["From"] = json!(from);
        out["Unsigned"] = to_json(&engine::prepare(&spec).map_err(bad)?)?;
        out["Preview"] = to_json(&engine::preview_spec(&spec, &preview_options(params, balance)?).map_err(bad)?)?;
        out["Tx"] = to_json(&spec)?;
        return Ok(out);
    }
    // The lock is held for the signing call only.
    let signed = session(params, |s| engine::sign_with(s, &spec, &opts).map_err(bad))?;
    let preview = engine::preview_raw(signed.broadcast_raw(), &preview_options(params, balance)?).map_err(bad)?;
    if flag(params, "Broadcast") {
        let url = rpc(params, spec.chain_id.0)?;
        online::check_chain(&url, spec.chain_id.0).await.map_err(net)?;
        out["Hash"] = json!(online::broadcast(&url, signed.broadcast_raw()).await.map_err(net)?);
        out["Rpc"] = json!(url);
    }
    out["Signed"] = to_json(&signed)?;
    out["Preview"] = to_json(&preview)?;
    out["Tx"] = to_json(&spec)?;
    Ok(out)
}

/// `KeyTool:evmPrepare` {Tx, Session?, Fill?, Rpc?, Balance?, Signatures?} —
/// the unsigned transaction and the hash an external signer signs. With a
/// session, `Tx.key` names the sender; otherwise `Tx.from` does (needed for
/// `Fill`). Returns `{Unsigned: {type, chainId, unsigned, signingHash},
/// Preview, Tx, Filled?, Balance?, Rpc?}`.
pub(super) async fn prepare(params: &Value) -> ApiResult {
    let mut spec = spec_param(params, false)?;
    let from = bind_key(params, &mut spec)?;
    let mut out = json!({});
    let mut balance = None;
    if flag(params, "Fill") {
        let from = from.ok_or_else(|| bad("Fill needs the sender: Tx.key with a Session, or Tx.from"))?;
        balance = Some(fill_into(params, &from, &mut spec, &mut out).await?);
    }
    out["Unsigned"] = to_json(&engine::prepare(&spec).map_err(bad)?)?;
    out["Preview"] = to_json(&engine::preview_spec(&spec, &preview_options(params, balance)?).map_err(bad)?)?;
    out["Tx"] = to_json(&spec)?;
    Ok(out)
}

/// `KeyTool:evmAttachSignature` {Tx, Signature | (R, S, YParity | V),
/// From?, Session?, BlobSidecar?} — put an external signer's 65-byte
/// `r ‖ s ‖ v` (or 64-byte `r ‖ s`) hex signature, or its `R`, `S` (32-byte
/// hex) and `YParity` (0/1; or `V`: 27/28 or EIP-155) on `Tx`. It must
/// recover to `From`, `Tx.from` or (with a session) the key's address when
/// any is given. Its authorizations must be signed already. Returns
/// `{Signed, Preview}`.
pub(super) fn attach_signature(params: &Value) -> ApiResult {
    let mut spec = spec_param(params, false)?;
    let bound = bind_key(params, &mut spec)?;
    let sig = signature_param(params)?;
    let expected = opt(params, "From").map(str::to_owned).or(bound);
    let sidecar = sidecar_param(params)?;
    let signed = engine::attach_signature(&spec, &sig, expected.as_deref(), sidecar.as_ref()).map_err(bad)?;
    let preview = engine::preview_raw(signed.broadcast_raw(), &preview_options(params, None)?).map_err(bad)?;
    Ok(json!({ "Signed": to_json(&signed)?, "Preview": to_json(&preview)? }))
}

/// `Signature` (hex), or `R`, `S` and `YParity` / `V`: `r ‖ s [‖ v]`.
fn signature_param(params: &Value) -> Result<Vec<u8>, ApiError> {
    if params.get("R").is_none() && params.get("S").is_none() {
        return engine::hex_decode(text(params, "Signature")?).map_err(|_| bad("Signature must be hex"));
    }
    if opt(params, "Signature").is_some() {
        return Err(bad("Signature, or R and S: not both"));
    }
    let word = |name: &str| -> Result<Vec<u8>, ApiError> {
        let b = engine::hex_decode(text(params, name)?).map_err(|_| bad(format!("{name} must be hex")))?;
        if b.len() > 32 || b.is_empty() {
            return Err(bad(format!("{name} must be 1 to 32 bytes")));
        }
        let mut w = vec![0u8; 32 - b.len()];
        w.extend_from_slice(&b);
        Ok(w)
    };
    let mut sig = word("R")?;
    sig.extend(word("S")?);
    let v = match (params.get("YParity").filter(|v| !v.is_null()), params.get("V").filter(|v| !v.is_null())) {
        (Some(_), Some(_)) => return Err(bad("YParity or V, not both")),
        (Some(y), None) => match units::u64_from_json(y).map_err(|e| bad(format!("YParity: {e}")))? {
            p @ (0 | 1) => Some(p as u8),
            _ => return Err(bad("YParity must be 0 or 1")),
        },
        // the engine reads 27/28, EIP-155 values and 0/1 alike; only its parity counts
        (None, Some(v)) => {
            let v = units::u64_from_json(v).map_err(|e| bad(format!("V: {e}")))?;
            Some(if v >= 35 { ((v - 35) % 2) as u8 } else { (v & 1) as u8 ^ u8::from(v >= 27) })
        }
        (None, None) => None,
    };
    sig.extend(v);
    Ok(sig)
}

/// `KeyTool:evmSignAuthorization` {Session, Key, Authorization: {chainId,
/// address, nonce}, ConfirmDelegation?, ConfirmAnyChain?} — sign one
/// EIP-7702 authorization with a held key (an id or one of its addresses),
/// for a transaction someone else sends. It delegates the key's account to
/// the contract `address` (the zero address revokes): refused without
/// `ConfirmDelegation`, and for `chainId` 0 (every chain) without
/// `ConfirmAnyChain`. Returns `{Authorization (an authorizationList
/// entry), Authority, SigningHash, Revocation, Warnings}`.
pub(super) fn sign_authorization(params: &Value) -> ApiResult {
    let name = text(params, "Key")?;
    let spec: AuthorizationSpec = params
        .get("Authorization")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| bad("Authorization required: {chainId, address, nonce}"))
        .and_then(|v| serde_json::from_value(v).map_err(|e| bad(format!("Authorization: {e}"))))?;
    if spec.key.is_some() {
        return Err(bad("Authorization.key: name the key in Key"));
    }
    let opts = sign_options(params, None);
    let signed = session(params, |s| {
        let (id, address) = resolve(s, name)?;
        let mut spec = spec.clone();
        if let Some(want) = &spec.authority {
            if !want.eq_ignore_ascii_case(&address) {
                return Err(bad(format!("key {id} is {address}, not the expected authority {want}")));
            }
        }
        spec.authority = Some(address);
        engine::sign_authorization(s, &id, &spec, &opts).map_err(bad)
    })?;
    Ok(json!({
        "Authorization": to_json(&signed.authorization)?,
        "Authority": signed.authority,
        "SigningHash": signed.signing_hash,
        "Revocation": signed.revocation,
        "Warnings": to_json(&signed.warnings)?,
    }))
}

/// `KeyTool:evmPreview` {Raw | Tx, Session?, Balance?, Signatures?} —
/// explain a raw transaction (signed, or an unsigned encoding) or what a spec
/// builds: fees, decoded calldata, warnings. Returns `{Preview}`.
pub(super) fn preview(params: &Value) -> ApiResult {
    let opts = preview_options(params, None)?;
    let p = match opt(params, "Raw") {
        Some(raw) => engine::preview_raw(raw, &opts).map_err(bad)?,
        None => {
            let mut spec = spec_param(params, false)?;
            bind_key(params, &mut spec)?;
            engine::preview_spec(&spec, &opts).map_err(bad)?
        }
    };
    Ok(json!({ "Preview": to_json(&p)? }))
}

/// `KeyTool:evmFill` {Tx, Session?, Rpc?} — online: complete `Tx` from the
/// node (nonce, fees, gas, ERC-20 decimals) without overriding what is set,
/// after checking the node's chain id. Returns `{Tx, From, Balance, Filled,
/// Rpc, Preview}`.
pub(super) async fn fill(params: &Value) -> ApiResult {
    let mut spec = spec_param(params, false)?;
    let from = bind_key(params, &mut spec)?.ok_or_else(|| bad("the sender is needed: Tx.key with a Session, or Tx.from"))?;
    let mut out = json!({ "From": from });
    let balance = fill_into(params, &from, &mut spec, &mut out).await?;
    let opts = PreviewOptions { balance: Some(balance), ..Default::default() };
    out["Preview"] = to_json(&engine::preview_spec(&spec, &opts).map_err(bad)?)?;
    out["Tx"] = to_json(&spec)?;
    Ok(out)
}

/// `KeyTool:evmBroadcast` {Raw, Rpc?, ChainId?} — online: check the node's
/// chain id against the transaction's, then `eth_sendRawTransaction`. The
/// node's answer must be the transaction's own hash. Returns `{Hash,
/// ChainId, Rpc}`.
pub(super) async fn broadcast(params: &Value) -> ApiResult {
    let raw = text(params, "Raw")?;
    let tx = online::parse_for_broadcast(&engine::hex_decode(raw).map_err(bad)?).map_err(bad)?;
    let mut chain_id = tx.chain_id;
    if chain_id == 0 {
        // a pre-EIP-155 transaction carries none
        chain_id = chain_id_param(params)?.ok_or_else(|| bad("ChainId required: the transaction does not say"))?;
    }
    let url = rpc(params, chain_id)?;
    online::check_chain(&url, chain_id).await.map_err(net)?;
    let hash = online::broadcast(&url, raw).await.map_err(net)?;
    Ok(json!({ "Hash": hash, "ChainId": chain_id, "Rpc": url }))
}

fn chain_id_param(params: &Value) -> Result<Option<u64>, ApiError> {
    match params.get("ChainId") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => units::u64_from_json(v).map(Some).map_err(|e| bad(format!("ChainId: {e}"))),
    }
}

/// `KeyTool:evmBalance` {ChainId, Address | (Session, Key), Rpc?} — online:
/// the native balance at the latest block, after checking the node's chain.
/// `Key` is a key id or one of its addresses. Returns `{Address, ChainId,
/// Balance (wei), Formatted, Symbol?, Rpc}`.
pub(super) async fn balance(params: &Value) -> ApiResult {
    let chain_id = chain_id_param(params)?.ok_or_else(|| bad("ChainId required"))?;
    let address = match opt(params, "Address") {
        Some(a) => {
            engine::parse_address(a).map_err(bad)?;
            a.to_owned()
        }
        None => {
            let name = text(params, "Key").map_err(|_| bad("Address or Key required"))?;
            session(params, |s| resolve(s, name))?.1
        }
    };
    let url = rpc(params, chain_id)?;
    online::check_chain(&url, chain_id).await.map_err(net)?;
    let wei = online::balance(&url, &address).await.map_err(net)?;
    let native = ethrpc_rs::chains::get(chain_id).and_then(|c| c.native_currency.as_ref());
    let decimals = native.and_then(|c| u8::try_from(c.decimals).ok()).unwrap_or(18);
    Ok(json!({
        "Address": address,
        "ChainId": chain_id,
        "Balance": wei.to_string(),
        "Formatted": units::format_units(wei, decimals),
        "Symbol": native.map(|c| c.symbol.clone()),
        "Rpc": url,
    }))
}

/// `KeyTool:evmBlockNumber` {ChainId, Rpc?} — online: the node's latest
/// block number (`eth_blockNumber`), after checking it serves `ChainId`.
/// Returns `{ChainId, BlockNumber, Rpc}`.
pub(super) async fn block_number(params: &Value) -> ApiResult {
    let chain_id = chain_id_param(params)?.ok_or_else(|| bad("ChainId required"))?;
    let url = rpc(params, chain_id)?;
    online::check_chain(&url, chain_id).await.map_err(net)?;
    let v = crate::rpc::call_async(&url, "eth_blockNumber", json!([])).await.map_err(|e| net(e.to_string()))?;
    let n = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|h| !h.is_empty() && h.len() <= 16)
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .ok_or_else(|| net(format!("eth_blockNumber: expected a hex quantity, got {v}")))?;
    Ok(json!({ "ChainId": chain_id, "BlockNumber": n, "Rpc": url }))
}

/// `KeyTool:evmDefaultRpc` {ChainId | ChainIds} — offline: the public RPC
/// endpoint the online requests use for each chain when no `Rpc` is given
/// (the chain registry's first https URL that needs no API key), as the
/// key tool page's allowed hosts are checked against. Returns `{Rpcs:
/// [{ChainId, Rpc (null: none known), Name?, Symbol?}]}`.
pub(super) fn default_rpcs(params: &Value) -> ApiResult {
    let mut ids: Vec<u64> = Vec::new();
    if let Some(id) = chain_id_param(params)? {
        ids.push(id);
    }
    match params.get("ChainIds") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for v in list {
                ids.push(units::u64_from_json(v).map_err(|e| bad(format!("ChainIds: {e}")))?);
            }
        }
        Some(_) => return Err(bad("ChainIds must be a list")),
    }
    if ids.is_empty() {
        return Err(bad("ChainId or ChainIds required"));
    }
    if ids.len() > 1000 {
        return Err(bad("at most 1000 ChainIds"));
    }
    let list: Vec<Value> = ids
        .iter()
        .map(|id| {
            let c = ethrpc_rs::chains::get(*id);
            json!({
                "ChainId": id,
                "Rpc": online::default_rpc(*id),
                "Name": c.map(|c| c.name.clone()),
                "Symbol": c.and_then(|c| c.native_currency.as_ref()).map(|n| n.symbol.clone()),
            })
        })
        .collect();
    Ok(json!({ "Rpcs": list }))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    fn call(action: &str, params: Value) -> Result<Value, String> {
        crate::rt::block_on(crate::handlers::keytool::route(action, &params)).map_err(|e| e.message)
    }

    fn ok(action: &str, params: Value) -> Value {
        call(action, params.clone()).unwrap_or_else(|e| panic!("KeyTool:{action} {params}: {e}"))
    }

    /// A session holding `secret` (hex secp256k1); returns (session, key id, EVM address).
    fn session_with(secret: &str) -> (String, String, String) {
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let r = ok("import", json!({ "Session": s, "Key": secret, "Curve": "secp256k1" }));
        let k = &r["Keys"][0];
        (s, k["Id"].as_str().unwrap().to_owned(), k["Addresses"]["evm"].as_str().unwrap().to_owned())
    }

    // ethers.js testcases/transactions.json "random-2", signed as EIP-1559
    // (the same vector as txbuild/evm/tests.rs).
    const RANDOM2_KEY: &str = "a248ca1e9bd9c10fb163baefd567da6658f7419f3b7ec8bb13800ef2c546cdc9";
    const RANDOM2_LONDON: &str = "0x02f89884ac9f74e30f8391bcff8558e8d1dda185331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c001a0e97853a3f394ebb19b1a152324c7f3f7ffde2e2a0dfa295dc61f8788dcfebe00a02f0c9626e967c4494ccd02f4e60c840ecce64216438f051efa95f0b8f196f7c9";

    fn random2(key: &str) -> Value {
        json!({
            "key": key, "chainId": "0xac9f74e3", "type": "eip1559", "nonce": 15, "gasLimit": "0x331bce0f90",
            "maxFeePerGas": "0x58e8d1dda1", "maxPriorityFeePerGas": "0x91bcff",
            "to": "0xD0F118AFa9C2c9cc50F10d94cCC1cbDda2758b36", "value": "0x91e32e2f5a", "data": "0xe0d1a7227d34c2ca72e3c0",
            "accessList": [{ "address": "0x032f5546f1B932555cB43e2b16C844d118078430", "storageKeys": [] }]
        })
    }

    #[test]
    fn sign_eip1559_by_id_and_by_address() {
        let (s, id, address) = session_with(RANDOM2_KEY);
        let by_id = ok("evmSign", json!({ "Session": s, "Tx": random2(&id) }));
        assert_eq!(by_id["Signed"]["raw"], RANDOM2_LONDON);
        assert_eq!(by_id["Signed"]["type"], "eip1559");
        assert_eq!(by_id["Signed"]["from"], address);
        assert_eq!(by_id["Preview"]["from"], address);
        assert_eq!(by_id["Tx"]["key"], id);
        assert!(by_id.get("Rpc").is_none() && by_id.get("Hash").is_none(), "offline");
        let by_addr = ok("evmSign", json!({ "Session": s, "Tx": random2(&address.to_lowercase()) }));
        assert_eq!(by_addr["Signed"]["raw"], RANDOM2_LONDON);

        // prepare + an external signature over the signing hash = the same tx
        let p = ok("evmPrepare", json!({ "Session": s, "Tx": random2(&id) }));
        assert_eq!(p["Unsigned"]["signingHash"], by_id["Signed"]["signingHash"]);
        let sig = &RANDOM2_LONDON[RANDOM2_LONDON.len() - 134..];
        let (r, ss) = (&sig[4..68], &sig[70..134]);
        let attached = ok("evmAttachSignature", json!({ "Tx": random2(""), "Signature": format!("{r}{ss}"), "From": address }));
        assert_eq!(attached["Signed"]["raw"], RANDOM2_LONDON);

        // errors name keys by id, never their secret
        let mut wrong = random2(&id);
        wrong["from"] = json!("0x3535353535353535353535353535353535353535");
        let e = call("evmSign", json!({ "Session": s, "Tx": wrong })).unwrap_err();
        assert!(e.contains("not the expected sender") && !e.to_lowercase().contains(RANDOM2_KEY), "{e}");
        let e = call("evmSign", json!({ "Session": s, "Tx": random2("k99") })).unwrap_err();
        assert!(e.contains("no key"), "{e}");
        let ed = ok("generate", json!({ "Session": s, "Curve": "ed25519" }))["Key"]["Id"].as_str().unwrap().to_owned();
        assert!(call("evmSign", json!({ "Session": s, "Tx": random2(&ed) })).unwrap_err().contains("secp256k1"));
        ok("close", json!({ "Session": s }));
    }

    /// A watch-only sender (its address, or its public key): evmSign hands
    /// back the unsigned transaction, and the owner's signature (r, s,
    /// yParity) is attached after it is checked to recover to that address.
    #[test]
    fn watch_only_sender_unsigned_then_attached() {
        let (signer, _, address) = session_with(RANDOM2_KEY);
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let w = ok("import", json!({ "Session": s, "Type": "watch", "Address": address.to_lowercase() }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let out = ok("evmSign", json!({ "Session": s, "Tx": random2(&w) }));
        assert_eq!(out["WatchOnly"], true);
        assert_eq!(out["From"], address);
        assert!(out.get("Signed").is_none());
        assert_eq!(out["Tx"]["from"], address);
        let signed = ok("evmSign", json!({ "Session": signer, "Tx": random2(&address) }));
        assert_eq!(out["Unsigned"]["signingHash"], signed["Signed"]["signingHash"]);
        assert_eq!(out["Unsigned"]["unsigned"], signed["Signed"]["unsigned"]);
        assert!(call("evmSign", json!({ "Session": s, "Tx": random2(&w), "Broadcast": true, "Rpc": "http://127.0.0.1:1" })).unwrap_err().contains("watch-only"));
        // the owner's signature, as r, s and yParity
        let sig = &RANDOM2_LONDON[RANDOM2_LONDON.len() - 134..];
        let (y, r, ss) = (&sig[..2], &sig[4..68], &sig[70..134]);
        let a = ok("evmAttachSignature", json!({ "Session": s, "Tx": out["Tx"], "R": r, "S": ss, "YParity": y.parse::<u8>().unwrap() }));
        assert_eq!(a["Signed"]["raw"], RANDOM2_LONDON);
        let a = ok("evmAttachSignature", json!({ "Session": s, "Tx": random2(&w), "R": format!("0x{r}"), "S": ss, "V": 27 + y.parse::<u64>().unwrap() }));
        assert_eq!(a["Signed"]["raw"], RANDOM2_LONDON);
        // a signature over another transaction is refused
        let other = ok("evmSign", json!({ "Session": signer, "Tx": { "key": address, "chainId": 1, "nonce": 0, "gas": 21000, "gasPrice": 1, "to": address, "value": 0 } }));
        let raw = other["Signed"]["raw"].as_str().unwrap();
        let tail = &raw[raw.len() - 134..];
        let e = call("evmAttachSignature", json!({ "Session": s, "Tx": random2(&w), "Signature": format!("{}{}", &tail[4..68], &tail[70..134]) })).unwrap_err();
        assert!(e.contains("not from"), "{e}");
        assert!(call("evmAttachSignature", json!({ "Tx": random2(""), "R": r, "Signature": "00" })).unwrap_err().contains("not both"));
        // a watch-only public key is a sender too
        let pk = ok("import", json!({ "Session": signer, "Key": RANDOM2_KEY, "Curve": "secp256k1" }))["Keys"][0]["PublicKey"].clone();
        let s2 = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let wp = ok("import", json!({ "Session": s2, "Type": "watch", "PublicKey": pk }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let out2 = ok("evmSign", json!({ "Session": s2, "Tx": random2(&wp) }));
        assert_eq!((out2["WatchOnly"].clone(), out2["From"].clone()), (json!(true), json!(address)));
        for x in [s, s2, signer] {
            ok("close", json!({ "Session": x }));
        }
    }

    // go-ethereum core/types/transaction_test.go signedEip2718Tx, through the
    // request API: prepare (no session), attach, preview.
    #[test]
    fn prepare_attach_preview_without_a_session() {
        let tx = json!({
            "chainId": 1, "type": "eip2930", "nonce": 3, "gasPrice": 1, "gas": 25000,
            "to": "0xb94f5374fce5edbc8e2a8697c15331677e6ebf0b", "value": 10, "data": "0x5544"
        });
        let p = ok("evmPrepare", json!({ "Tx": tx }));
        assert_eq!(p["Unsigned"]["signingHash"], "0x49b486f0ec0a60dfbbca2d30cb07c9e8ffb2a2ff41f29a1ab6737475f6ff69f3");
        let sig = "0xc9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b266032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d3752101";
        let a = ok("evmAttachSignature", json!({ "Tx": tx, "Signature": sig }));
        let raw = "0x01f8630103018261a894b94f5374fce5edbc8e2a8697c15331677e6ebf0b0a825544c001a0c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b2660a032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d37521";
        assert_eq!(a["Signed"]["raw"], raw);
        let pv = ok("evmPreview", json!({ "Raw": raw, "Balance": "0" }));
        assert_eq!(pv["Preview"]["from"], a["Signed"]["from"]);
        assert!(pv["Preview"]["warnings"].as_array().unwrap().iter().any(|w| w["code"] == "insufficientBalance"));
        let ps = ok("evmPreview", json!({ "Tx": tx }));
        assert_eq!(ps["Preview"]["signingHash"], p["Unsigned"]["signingHash"]);
        // Fill needs a sender
        assert!(call("evmFill", json!({ "Tx": tx, "Rpc": "http://127.0.0.1:1" })).unwrap_err().contains("sender"));
    }

    // EIP-712 "Mail" example: key keccak256("cow").
    #[test]
    fn sign_message_eip712() {
        let cow = crate::keytool::hex(&purecrypto::hash::keccak256(b"cow"));
        let (s, id, address) = session_with(&cow);
        assert_eq!(address, "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826");
        let mail = r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"Person":[{"name":"name","type":"string"},{"name":"wallet","type":"address"}],"Mail":[{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]},"primaryType":"Mail","domain":{"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},"message":{"from":{"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},"to":{"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},"contents":"Hello, Bob!"}}"#;
        let sig = ok("signMessage", json!({ "Session": s, "Key": id, "Scheme": "eip712", "Message": mail }));
        assert_eq!(sig["Digest"], "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
        assert_eq!(
            sig["Signature"],
            "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c"
        );
        let v = ok("verifyMessage", json!({ "Scheme": "eip712", "Message": mail, "Signature": sig["Signature"], "Address": address }));
        assert_eq!(v["Valid"], true);
        let other = mail.replace("Hello, Bob!", "Hello, Eve!");
        let v = ok("verifyMessage", json!({ "Scheme": "eip712", "Message": other, "Signature": sig["Signature"], "Address": address }));
        assert_eq!(v["Valid"], false);
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn fill_sign_broadcast_and_balance_against_a_mock_node() {
        use crate::txbuild::evm::online::tests::mock;
        let (s, id, address) = session_with("4646464646464646464646464646464646464646464646464646464646464646");
        let (url, seen) = mock(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x9")),
            ("eth_gasPrice", json!("0x3b9aca00")),
            ("eth_feeHistory", json!({"baseFeePerGas": ["0x3b9aca00"], "reward": [["0x5"], ["0x7"], ["0x6"]]})),
            ("eth_estimateGas", json!("0x5208")),
            ("eth_getBalance", json!("0xde0b6b3a7640000")),
        ]);
        let tx = json!({ "key": id, "chainId": 1, "to": "0x3535353535353535353535353535353535353535", "value": "1000" });
        // offline, the spec is incomplete
        assert!(call("evmSign", json!({ "Session": s, "Tx": tx })).unwrap_err().contains("missing"));
        assert!(seen.lock().unwrap().is_empty());
        let out = ok("evmSign", json!({ "Session": s, "Tx": tx, "Fill": true, "Rpc": url }));
        assert_eq!(out["Tx"]["nonce"], 9);
        assert_eq!(out["Tx"]["gas"], 21000);
        assert_eq!(out["Tx"]["maxPriorityFeePerGas"], "6");
        assert_eq!(out["Signed"]["type"], "eip1559");
        assert_eq!(out["Signed"]["from"], address);
        assert_eq!(out["Balance"], "1000000000000000000");
        assert_eq!(out["Rpc"], url);
        // the same filled spec signs to the same bytes offline
        let again = ok("evmSign", json!({ "Session": s, "Tx": out["Tx"] }));
        assert_eq!(again["Signed"]["raw"], out["Signed"]["raw"]);

        let filled = ok("evmFill", json!({ "Session": s, "Tx": tx, "Rpc": url }));
        assert_eq!(filled["Tx"], out["Tx"]);
        assert_eq!(filled["From"], address);

        let bal = ok("evmBalance", json!({ "Session": s, "Key": address, "ChainId": 1, "Rpc": url }));
        assert_eq!(bal["Balance"], "1000000000000000000");
        assert_eq!(bal["Formatted"], "1");

        let (url5, seen5) = mock(vec![("eth_chainId", json!("0x1")), ("eth_blockNumber", json!("0x1406f40"))]);
        let bn = ok("evmBlockNumber", json!({ "ChainId": 1, "Rpc": url5 }));
        assert_eq!((bn["BlockNumber"].clone(), bn["ChainId"].clone(), bn["Rpc"].clone()), (json!(21_000_000), json!(1), json!(url5)));
        assert_eq!(seen5.lock().unwrap().len(), 2);
        // a node of another chain is refused
        assert!(call("evmBlockNumber", json!({ "ChainId": 56, "Rpc": url5 })).unwrap_err().contains("chain"));

        let hash = out["Signed"]["hash"].clone();
        let (url2, _) = mock(vec![("eth_chainId", json!("0x1")), ("eth_sendRawTransaction", hash.clone())]);
        let sent = ok("evmBroadcast", json!({ "Raw": out["Signed"]["raw"], "Rpc": url2 }));
        assert_eq!(sent["Hash"], hash);
        let signed_and_sent = ok("evmSign", json!({ "Session": s, "Tx": out["Tx"], "Broadcast": true, "Rpc": url2 }));
        assert_eq!(signed_and_sent["Hash"], hash);
        // a node for another chain is refused before anything is sent
        let (url3, seen3) = mock(vec![("eth_chainId", json!("0x38")), ("eth_sendRawTransaction", hash)]);
        assert!(call("evmBroadcast", json!({ "Raw": out["Signed"]["raw"], "Rpc": url3 })).unwrap_err().contains("chain 56"));
        assert!(seen3.lock().unwrap().iter().all(|r| r["method"] != "eth_sendRawTransaction"));
        ok("close", json!({ "Session": s }));
    }

    // EIP-7702 through the request API: the confirmation flags, the
    // authority bound to the key, the lone authorization for a sponsor.
    #[test]
    fn set_code_needs_the_confirmation_flags() {
        let (s, id, address) = session_with("4646464646464646464646464646464646464646464646464646464646464646");
        let delegate = "0x69e6bd1c4082403fc7917a61f6216552fc1a541d";
        let tx = |auth: Value| {
            json!({ "key": id, "chainId": 1, "nonce": 7, "gas": 100000, "maxFeePerGas": "1000000000", "maxPriorityFeePerGas": "1",
                    "to": address, "authorizationList": [auth] })
        };
        let auth = json!({ "chainId": 1, "address": delegate, "key": address });
        let e = call("evmSign", json!({ "Session": s, "Tx": tx(auth.clone()) })).unwrap_err();
        assert!(e.contains("ConfirmDelegation"), "{e}");
        // a string "true" is no confirmation
        assert!(call("evmSign", json!({ "Session": s, "Tx": tx(auth.clone()), "ConfirmDelegation": "true" })).is_err());
        let out = ok("evmSign", json!({ "Session": s, "Tx": tx(auth.clone()), "ConfirmDelegation": true }));
        assert_eq!(out["Signed"]["type"], "eip7702");
        assert_eq!(out["Tx"]["authorizationList"][0]["key"], id);
        assert_eq!(out["Tx"]["authorizationList"][0]["authority"], address);
        let a = &out["Preview"]["authorizations"][0];
        assert_eq!((a["authority"].clone(), a["nonce"].clone(), a["signed"].clone()), (json!(address), json!(8), json!(true)));
        assert!(out["Preview"]["warnings"].as_array().unwrap().iter().any(|w| w["code"] == "delegation"));
        // the unsigned spec previews, and prepare refuses to leave it unsigned
        let pv = ok("evmPreview", json!({ "Session": s, "Tx": tx(auth.clone()) }));
        assert_eq!(pv["Preview"]["authorizations"][0]["signed"], false);
        assert!(call("evmPrepare", json!({ "Session": s, "Tx": tx(auth.clone()) })).unwrap_err().contains("evmSign"));
        // another expected authority is refused
        let mut other = auth.clone();
        other["authority"] = json!("0x3535353535353535353535353535353535353535");
        assert!(call("evmSign", json!({ "Session": s, "Tx": tx(other), "ConfirmDelegation": true })).unwrap_err().contains("expected authority"));
        // every chain: its own flag
        let mut any = auth.clone();
        any["chainId"] = json!(0);
        assert!(call("evmSign", json!({ "Session": s, "Tx": tx(any.clone()), "ConfirmDelegation": true })).unwrap_err().contains("ConfirmAnyChain"));
        ok("evmSign", json!({ "Session": s, "Tx": tx(any), "ConfirmDelegation": true, "ConfirmAnyChain": true }));

        // a lone authorization, for a sponsor
        let lone = json!({ "Session": s, "Key": id, "Authorization": { "chainId": 1, "address": delegate, "nonce": 0 } });
        assert!(call("evmSignAuthorization", lone.clone()).unwrap_err().contains("ConfirmDelegation"));
        let mut confirmed = lone.clone();
        confirmed["ConfirmDelegation"] = json!(true);
        let signed = ok("evmSignAuthorization", confirmed);
        assert_eq!(signed["Authority"], address);
        assert_eq!(signed["Revocation"], false);
        assert_eq!(signed["Warnings"][0]["code"], "delegation");
        // which a sponsor carries as is (here an offline spec, no key)
        let mut sponsored = tx(signed["Authorization"].clone());
        sponsored.as_object_mut().unwrap().remove("key");
        let p = ok("evmPrepare", json!({ "Tx": sponsored }));
        assert_eq!(p["Unsigned"]["type"], "eip7702");
        assert_eq!(p["Preview"]["authorizations"][0]["authority"], address);
        // revoking needs no confirmation
        let revoke = ok("evmSignAuthorization", json!({ "Session": s, "Key": id, "Authorization": { "chainId": 1, "address": "0x0000000000000000000000000000000000000000", "nonce": 1 } }));
        assert_eq!(revoke["Revocation"], true);
        assert!(call("evmSignAuthorization", json!({ "Session": s, "Key": id, "Authorization": { "chainId": 1, "address": delegate, "nonce": 0, "key": "x" }, "ConfirmDelegation": true })).is_err());
        ok("close", json!({ "Session": s }));
    }

    /// Guard: a whole `KeyTool:evmSign` with `Fill` (fees, nonces of an
    /// EIP-7702 authorization, estimate, signing) polled on a 512 KiB stack
    /// (a quarter of a test thread's): see
    /// `txbuild::evm::online::tests::fill_stays_small_on_a_small_stack`.
    #[test]
    fn fill_and_sign_run_on_a_small_stack() {
        use crate::txbuild::evm::online::tests::{mock, on_small_stack};
        let (s, id, _) = session_with("4646464646464646464646464646464646464646464646464646464646464646");
        let (url, _) = mock(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x9")),
            ("eth_gasPrice", json!("0x3b9aca00")),
            ("eth_feeHistory", json!({"baseFeePerGas": ["0x3b9aca00"], "reward": [["0x5"]]})),
            ("eth_estimateGas", json!("0x7530")),
            ("eth_getBalance", json!("0xde0b6b3a7640000")),
        ]);
        let tx = json!({ "key": id, "chainId": 1, "to": "0x3535353535353535353535353535353535353535",
                         "authorizationList": [{ "chainId": 1, "address": "0x69e6bd1c4082403fc7917a61f6216552fc1a541d", "key": id }] });
        let params = json!({ "Session": s, "Tx": tx, "Fill": true, "Rpc": url, "ConfirmDelegation": true });
        let out = on_small_stack(512, move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(crate::handlers::keytool::route("evmSign", &params)).map_err(|e| e.message)
        })
        .unwrap();
        assert_eq!(out["Signed"]["type"], "eip7702");
        assert_eq!(out["Tx"]["authorizationList"][0]["nonce"], 10);
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn fill_completes_a_delegation_and_a_blob_transaction() {
        use crate::txbuild::evm::online::tests::mock;
        let (s, id, address) = session_with("4646464646464646464646464646464646464646464646464646464646464646");
        let (url, seen) = mock(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x9")),
            ("eth_gasPrice", json!("0x3b9aca00")),
            ("eth_feeHistory", json!({"baseFeePerGas": ["0x3b9aca00"], "reward": [["0x5"]]})),
            ("eth_estimateGas", json!("0x7530")),
            ("eth_getBalance", json!("0xde0b6b3a7640000")),
            ("eth_blobBaseFee", json!("0x10")),
        ]);
        let delegate = "0x69e6bd1c4082403fc7917a61f6216552fc1a541d";
        let tx = json!({ "key": id, "chainId": 1, "to": "0x3535353535353535353535353535353535353535",
                         "authorizationList": [{ "chainId": 1, "address": delegate, "key": id }] });
        let out = ok("evmSign", json!({ "Session": s, "Tx": tx, "Fill": true, "Rpc": url, "ConfirmDelegation": true }));
        assert_eq!(out["Tx"]["nonce"], 9);
        assert_eq!(out["Tx"]["authorizationList"][0]["nonce"], 10, "the sender's own: nonce + 1");
        assert_eq!(out["Signed"]["type"], "eip7702");
        let est = seen.lock().unwrap().iter().find(|r| r["method"] == "eth_estimateGas").cloned().unwrap();
        assert_eq!(est["params"][0]["authorizationList"][0]["address"], delegate);
        // a call into the account being delegated cannot be estimated
        let mut self_call = tx.clone();
        self_call["to"] = json!(address);
        assert!(call("evmFill", json!({ "Session": s, "Tx": self_call, "Rpc": url })).unwrap_err().contains("set the gas limit"));

        let blob = json!({ "key": id, "chainId": 1, "to": "0x3535353535353535353535353535353535353535",
                           "blobVersionedHashes": ["0x012a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c"] });
        let f = ok("evmFill", json!({ "Session": s, "Tx": blob, "Rpc": url }));
        assert_eq!(f["Tx"]["maxFeePerBlobGas"], "32");
        assert_eq!(f["Tx"]["type"], "eip4844");
        assert!(f["Filled"].as_array().unwrap().contains(&json!("maxFeePerBlobGas")));
        // broadcasting a blob transaction needs its sidecar
        assert!(call("evmSign", json!({ "Session": s, "Tx": f["Tx"], "Broadcast": true, "Rpc": url })).unwrap_err().contains("BlobSidecar"));
        ok("close", json!({ "Session": s }));
    }

    /// A watch-only sender (a sponsor whose owner signs elsewhere) carrying
    /// the delegation of a held key: the authorization is signed here (with
    /// the confirmation), the transaction is left for its owner.
    #[test]
    fn watch_only_sponsor_carries_a_held_keys_delegation() {
        let (other, _, sponsor) = session_with(RANDOM2_KEY);
        ok("close", json!({ "Session": other }));
        let (s, id, address) = session_with("4646464646464646464646464646464646464646464646464646464646464646");
        let w = ok("import", json!({ "Session": s, "Type": "watch", "Address": sponsor.to_lowercase() }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let tx = json!({ "key": w, "chainId": 1, "nonce": 3, "gas": 100000, "maxFeePerGas": "1000000000", "maxPriorityFeePerGas": "1",
                         "to": address, "authorizationList": [{ "chainId": 1, "address": "0x69e6bd1c4082403fc7917a61f6216552fc1a541d", "key": id, "nonce": 0 }] });
        assert!(call("evmSign", json!({ "Session": s, "Tx": tx })).unwrap_err().contains("ConfirmDelegation"));
        let out = ok("evmSign", json!({ "Session": s, "Tx": tx, "ConfirmDelegation": true }));
        assert_eq!(out["WatchOnly"], true);
        assert_eq!(out["Unsigned"]["type"], "eip7702");
        let a = &out["Tx"]["authorizationList"][0];
        assert_eq!(a["authority"], address);
        assert!(a["r"].is_string() && a.get("key").is_none(), "{a}");
        assert_eq!(out["Preview"]["authorizations"][0]["authority"], address);
        // its owner's signature then finishes it: the returned Tx is complete
        let p = ok("evmPrepare", json!({ "Tx": out["Tx"] }));
        assert_eq!(p["Unsigned"]["signingHash"], out["Unsigned"]["signingHash"]);
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn default_rpcs_from_the_chain_registry() {
        let out = ok("evmDefaultRpc", json!({ "ChainIds": [1, "10", 999_999_999_999u64] }));
        let list = out["Rpcs"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["ChainId"], 1);
        assert_eq!(list[0]["Rpc"], json!(crate::txbuild::evm::online::default_rpc(1)));
        assert!(list[0]["Rpc"].as_str().unwrap().starts_with("https://"));
        assert_eq!(list[0]["Symbol"], "ETH");
        assert_eq!(list[1]["ChainId"], 10);
        assert!(list[2]["Rpc"].is_null() && list[2]["Name"].is_null(), "an unknown chain has none");
        assert_eq!(ok("evmDefaultRpc", json!({ "ChainId": 8453 }))["Rpcs"][0]["ChainId"], 8453);
        assert!(call("evmDefaultRpc", json!({})).is_err());
    }
}
