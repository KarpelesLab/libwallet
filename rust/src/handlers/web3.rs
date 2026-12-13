//! Web3 provider endpoints (port of `wltbase/injection.go` + `web3.go`). The
//! `Web3:injectionScript` builder plus the EIP-1193 `Web3:request` router.
//! Read-only + connect methods are wired here; the signing/send methods
//! (personal_sign, eth_sendTransaction, eth_signTypedData, solana_*, mpurse_*)
//! layer their transaction_sign / message_sign approvals on top and land next.

use num_bigint::BigInt;
use serde_json::{json, Value};

use crate::Env;

use super::{ApiError, ApiResult};

/// Object-scoped `Web3/Connection[/<id>]` routing (manage connected dApps).
/// GET (no id) lists (optional Host filter); GET/<id> fetches; POST creates a
/// {Host, Account} link; DELETE/<id> removes one.
pub fn connection_route(env: &Env, verb: &str, id: Option<&str>, params: &Value) -> ApiResult {
    match (verb, id) {
        ("GET", Some(id)) => match crate::models::connected_site::fetch(env, id).map_err(ApiError::internal)? {
            Some(c) => Ok(enrich_connection(env, &c)),
            None => Err(ApiError::new(404, "connection not found")),
        },
        ("GET", None) => {
            let host = params.get("Host").and_then(Value::as_str);
            let list = crate::models::connected_site::list(env, host).map_err(ApiError::internal)?;
            Ok(Value::Array(list.iter().map(|c| enrich_connection(env, c)).collect()))
        }
        ("POST", _) => {
            let host = params.get("Host").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| ApiError::new(400, "host cannot be empty"))?;
            let account = params.get("Account").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Account required"))?;
            let acct = crate::models::account::find(env, account).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "account not found"))?;
            crate::models::connected_site::connect(env, host, &acct.id).map_err(ApiError::internal)?;
            let created = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?
                .into_iter().find(|c| c.account == acct.id).ok_or_else(|| ApiError::new(500, "connection not saved"))?;
            Ok(enrich_connection(env, &created))
        }
        ("DELETE", Some(id)) => {
            let row = crate::models::connected_site::fetch(env, id).map_err(ApiError::internal)?;
            crate::models::connected_site::delete(env, id).map_err(ApiError::internal)?;
            // The open page drops the account it may have cached.
            if let Some(row) = row {
                emit_accounts_changed(env, &row.host);
            }
            Ok(json!({ "deleted": true }))
        }
        (other, _) => Err(ApiError::new(405, format!("unsupported verb {other} for Web3/Connection"))),
    }
}

/// Serialize a connection with its joined AccountInfo (Go apiFetch/List).
fn enrich_connection(env: &Env, c: &crate::models::connected_site::ConnectedSite) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
    if let Ok(Some(acct)) = crate::models::account::fetch(env, &c.account) {
        v["AccountInfo"] = serde_json::to_value(acct).unwrap_or(Value::Null);
    }
    v
}

/// `Web3:request` {origin, query:{method, params}} — the EIP-1193 provider
/// entry. `origin` is the authoritative `scheme://host` of the *requesting
/// frame*; it keys the per-origin permission store (which accounts this caller
/// may see), so it MUST come from the webview's per-frame message API, never the
/// top-level page URL (see the host contract in `doc/webview_integration.md`).
/// Resolves the origin's connected accounts and the current network, then
/// dispatches the JSON-RPC method.
pub fn request(env: &Env, params: &Value) -> ApiResult {
    let origin = params.get("origin").and_then(Value::as_str).unwrap_or("");

    // The origin is required and authoritative: it decides which accounts are
    // exposed. A caller that omits it (e.g. one still sending the old `url`
    // field) is rejected rather than silently defaulting to a wrong origin.
    let key = host_key(origin).ok_or_else(|| ApiError::new(
        400,
        "origin is required: the authoritative scheme://host of the requesting frame, from the webview's per-frame message API (iOS WKScriptMessage.frameInfo.securityOrigin, Android WebMessageListener sourceOrigin) — never the top-level page URL",
    ))?;
    // Origin gating, before anything else (and so before any prompt): an
    // insecure origin without the host's opt-in, or one on the phishing
    // denylist, is refused for every method.
    origin_gate(env, &key)?;
    request_for_key(env, &key, params)
}

/// [`request`] for an already-resolved permission key. `Web3:request` only
/// reaches it with a `scheme://host` key; `WalletConnect:handle` with the
/// synthetic `wc:<sessionTopic>` origin (which no WebView frame can produce,
/// as [`host_key`] requires `://`). Everything past the origin is the same
/// pipeline: per-origin accounts, approval prompts, refused methods.
pub(super) fn request_for_key(env: &Env, key: &str, params: &Value) -> ApiResult {
    let key = key.to_owned();
    let query = params.get("query").cloned().unwrap_or(Value::Null);
    let method = query.get("method").and_then(Value::as_str).unwrap_or("");
    let q_params = query.get("params").and_then(Value::as_array).cloned().unwrap_or_default();
    let net = crate::models::network::fetch(env, "@")
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(400, "no current network"))?;

    match method {
        "eth_chainId" => {
            let n = BigInt::parse_bytes(net.chain_id.as_bytes(), 10).unwrap_or_else(|| BigInt::from(0));
            Ok(json!(format!("0x{n:x}")))
        }
        "net_version" => Ok(json!(net.chain_id)),
        "web3_clientVersion" => Ok(json!(super::info::web3_client_version())),
        "web3_sha3" => {
            let v = q_params.first().and_then(Value::as_str).and_then(|s| decode_hex_0x(s))
                .ok_or_else(|| ApiError::new(400, "web3_sha3 expects one hex param"))?;
            let h = purecrypto::hash::keccak256(&v);
            Ok(json!(format!("0x{}", h.iter().map(|b| format!("{b:02x}")).collect::<String>())))
        }
        "eth_requestAccounts" => {
            connect_request(env, &key, "eth_requestAccounts", "evm", &[])?;
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!(collect_evm_addresses(env, &conn)))
        }
        "eth_accounts" => {
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!(collect_evm_addresses(env, &conn)))
        }
        "wallet_requestPermissions" => {
            let perms = extract_requested_perms(&q_params)?;
            if !perms.is_empty() {
                connect_request(env, &key, "wallet_requestPermissions", "evm", &perms)?;
            }
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!(eth_accounts_permission(env, &key, &conn)))
        }
        "wallet_getPermissions" => {
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!(eth_accounts_permission(env, &key, &conn)))
        }
        // EIP-2255: params = [{ <permName>: {} }]. The only permission libwallet
        // grants is `eth_accounts`; revoking it disconnects the dApp by removing
        // every ConnectedSite row for this origin (same semantics as
        // solana_disconnect). Unknown permissions are ignored for forward-compat
        // (matches MetaMask). Returns null on success per the EIP.
        //
        // Must be handled explicitly: without this arm the method falls through
        // to the chain-RPC relay below, which returns a non-JSON error AND — the
        // privacy bug — leaves the site connected, so eth_accounts keeps
        // returning the user's address after they believe they revoked access.
        "wallet_revokePermissions" => {
            let pmap = q_params
                .first()
                .and_then(Value::as_object)
                .ok_or_else(|| ApiError::new(400, "wallet_revokePermissions requires one object param"))?;
            if pmap.contains_key("eth_accounts") {
                let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
                for c in &conn {
                    crate::models::connected_site::delete(env, &c.id).map_err(ApiError::internal)?;
                }
                if !conn.is_empty() {
                    emit_accounts_changed(env, &key);
                }
            }
            Ok(Value::Null)
        }
        "personal_sign" => personal_sign(env, &key, &q_params),
        "personal_ecRecover" => {
            let msg = q_params.first().and_then(Value::as_str).and_then(decode_hex_0x)
                .ok_or_else(|| ApiError::new(400, "personal_ecRecover: message must be 0x-hex"))?;
            let sig = q_params.get(1).and_then(Value::as_str).and_then(decode_hex_0x)
                .ok_or_else(|| ApiError::new(400, "personal_ecRecover: signature must be 0x-hex"))?;
            let addr = crate::evm::personal_ec_recover(&msg, &sig).map_err(|e| ApiError::new(400, e.to_string()))?;
            Ok(json!(addr))
        }
        "eth_signTypedData_v4" | "eth_signTypedData_v3" | "eth_signTypedData" => sign_typed_data(env, &key, method, &q_params),
        "eth_sendTransaction" => eth_send_transaction(env, &key, &q_params),
        "solana_connect" | "solana_requestAccounts" => {
            connect_request(env, &key, method, "solana", &[])?;
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!({ "publicKey": connected_addresses(env, &conn) }))
        }
        "solana_accounts" => {
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            Ok(json!(connected_addresses(env, &conn)))
        }
        "solana_disconnect" => {
            let conn = crate::models::connected_site::for_host(env, &key).map_err(ApiError::internal)?;
            for c in &conn {
                crate::models::connected_site::delete(env, &c.id).map_err(ApiError::internal)?;
            }
            if !conn.is_empty() {
                emit_accounts_changed(env, &key);
            }
            Ok(Value::Null)
        }
        "solana_signMessage" => solana_sign_message(env, &key, &q_params),
        "solana_signTransaction" | "solana_signAndSendTransaction" => solana_sign_tx(env, &key, method, &q_params),
        "wallet_switchEthereumChain" => wallet_switch_chain(env, &key, &q_params),
        "wallet_addEthereumChain" => wallet_add_chain(env, &key, &q_params),
        "mpurse_getAddress" => mpurse_get_address(env, &key),
        "mpurse_sendRawTransaction" => rpc_passthrough(&net, params, "sendrawtransaction", &q_params),
        // mpurse_sendAsset validates its parameters and the origin's
        // connection, then refuses (4200) before any prompt or network call:
        // see `mpurse_send_asset` for why.
        "mpurse_sendAsset" => mpurse_send_asset(env, &key, &q_params),
        "mpurse_signMessage" => mpurse_sign_message(env, &key, &net, &q_params),
        "mpurse_signRawTransaction" => mpurse_sign_raw_tx(env, &key, &q_params),
        // Open relay: forward any other JSON-RPC method to the active network
        // (Go's default — many dApps depend on eth_call / eth_getLogs / etc.) —
        // except the node-management / key-holding methods no web page has any
        // business invoking on the user's node.
        other => {
            if passthrough_denied(other) {
                return Err(ApiError::new(4200, format!("The requested method {other} is not supported by this provider.")));
            }
            rpc_passthrough(&net, params, other, &q_params)
        }
    }
}

/// Namespaces never relayed to the user's RPC node: they manage the node, hold
/// or use its keys, or expose its internals. `wallet_*`, `solana_*`,
/// `mpurse_*`, `snap_*` and `metamask_*` are wallet namespaces — the methods
/// libwallet implements are routed before the relay, so anything left is
/// unimplemented rather than something a node should answer (and relaying it
/// would hand the node the dApp's wallet-level payload). `eth_sign` is a prefix
/// too: every signing method (`eth_sign`, `eth_signTransaction`, the
/// `eth_signTypedData` versions libwallet does not implement) is the wallet's
/// business, never the node's.
const PASSTHROUGH_DENIED_NAMESPACES: &[&str] = &[
    "personal_", "admin_", "debug_", "miner_", "txpool_", "engine_", "clique_", "les_", "parity_", "signer_", "wallet_",
    "solana_", "mpurse_", "snap_", "metamask_", "eth_sign",
];

/// Individual methods never relayed: node-side signing with the node's own
/// keys, account disclosure (the wallet answers those itself, per origin), and
/// the MetaMask encryption methods, which name the user's address and are not
/// implemented (EIP-1193 4200 rather than leaking the address to the node).
const PASSTHROUGH_DENIED_METHODS: &[&str] = &[
    "eth_sendtransaction", "eth_accounts", "eth_requestaccounts", "eth_coinbase", "eth_decrypt",
    "eth_getencryptionpublickey",
];

/// Whether `method` must not be forwarded by the open relay (compared
/// case-insensitively, so a node that is lax about case cannot be reached with
/// a re-cased name). Only consulted for methods the wallet does not handle
/// itself, so `personal_sign`, `eth_accounts`, `wallet_switchEthereumChain`, …
/// keep working through their own arms.
fn passthrough_denied(method: &str) -> bool {
    let m = method.to_ascii_lowercase();
    PASSTHROUGH_DENIED_NAMESPACES.iter().any(|ns| m.starts_with(ns)) || PASSTHROUGH_DENIED_METHODS.contains(&m.as_str())
}

/// `mpurse_signRawTransaction` params [txHex] — raise a `transaction_sign`
/// approval carrying the raw bitcoin tx; the approve arm signs every input under
/// the account's derived keys and returns the signed tx hex.
fn mpurse_sign_raw_tx(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let tx_hex = q_params.first().and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "mpurse_signRawTransaction param must be a hex string"))?;
    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    let account = crate::models::account::find(env, &conn.first().ok_or_else(|| ApiError::new(400, "no account connected; call mpurse_getAddress first"))?.account)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "connected account not found"))?;
    let req = crate::models::request::Request {
        kind: "transaction_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(json!({ "method": "mpurse_signRawTransaction", "chain": "bitcoin", "raw": tx_hex })),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "transaction approval produced no result"))
}

/// `mpurse_sendAsset` params `[{to, asset, amount, memoType, memoValue}]` —
/// validated, and the origin must have a connected account, but the method is
/// then refused with EIP-1193 4200 before any prompt is raised or any server
/// is contacted. The dApp composes the Counterparty transaction itself and
/// asks for it through `mpurse_signRawTransaction`, as with Go's build (which
/// answered "not implemented").
///
/// An earlier version composed the send through a Counterparty server's
/// `create_send` (`crate::counterparty`) and raised a `transaction_sign`
/// prompt whose approve step had no arm for it, so approving always failed.
/// It is not wired up because:
/// - the asset, quantity and (for an enhanced send) recipient live in an
///   ARC4-obfuscated OP_RETURN that the remote server writes; the wallet
///   cannot decode it against the Monaparty protocol here, so the prompt could
///   not show the user what they are signing, and a wrong or hostile server
///   would be signed for blind;
/// - Mpurse dApps pass `amount` in display units, while `create_send` takes
///   base units scaled by the asset's divisibility (another server lookup);
/// - the default Monaparty endpoint was never exercised against a live node.
fn mpurse_send_asset(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let [Value::Object(obj)] = q_params else {
        return Err(ApiError::new(400, "mpurse_sendAsset requires one object param {to, asset, amount, memoType, memoValue}"));
    };
    obj.get("to").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::new(400, "mpurse_sendAsset: 'to' is required"))?;
    let asset = obj.get("asset").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::new(400, "mpurse_sendAsset: 'asset' is required"))?;
    // Only check display syntax here. The provider does not fetch metadata or
    // use a JS floating-point value as a quantity for transaction composition.
    let bad_amount = || ApiError::new(400, "mpurse_sendAsset: 'amount' must be a positive display amount with at most eight decimal places");
    let amount = match obj.get("amount") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) if n.is_f64() => n.as_f64().ok_or_else(bad_amount)?.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return Err(bad_amount()),
    };
    if crate::counterparty::display_quantity(&amount, true).is_err()
        && (matches!(asset, "MONA" | "XMP") || crate::counterparty::display_quantity(&amount, false).is_err())
    {
        return Err(bad_amount());
    }
    let memo = obj.get("memoValue").map_or(Some(""), Value::as_str);
    let valid_memo = match (obj.get("memoType").map_or(Some("no"), Value::as_str), memo) {
        (Some("no"), Some("")) => true,
        (Some("plain"), Some(text)) => (1..=34).contains(&text.len()),
        (Some("hex"), Some(hex)) => (2..=68).contains(&hex.len()) && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => false,
    };
    if !valid_memo {
        return Err(ApiError::new(400, "mpurse_sendAsset: use 'no' without a memo, or 'plain' or 'hex' with 1 to 34 bytes"));
    }

    // Same per-origin rule as the other mpurse methods: only an origin with a
    // connected account gets past here.
    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    crate::models::account::find(
        env,
        &conn.first().ok_or_else(|| ApiError::new(400, "no account connected; call mpurse_getAddress first"))?.account,
    )
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::new(404, "connected account not found"))?;

    Err(ApiError::new(
        4200,
        "mpurse_sendAsset is not supported: the wallet cannot verify a Counterparty transaction composed by a remote server. \
         Compose the transaction in the dApp and sign it with mpurse_signRawTransaction.",
    ))
}

/// `mpurse_signMessage` params [message] — raise a `message_sign` approval; the
/// approve arm produces the 65-byte Bitcoin compact signature, base64-encoded.
fn mpurse_sign_message(env: &Env, host: &str, net: &crate::models::network::Network, q_params: &[Value]) -> ApiResult {
    use base64::Engine;
    let msg = q_params.first().and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "mpurse_signMessage param must be a string"))?;
    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    let account = crate::models::account::find(env, &conn.first().ok_or_else(|| ApiError::new(400, "no account connected; call mpurse_getAddress first"))?.account)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "connected account not found"))?;
    let mut value = json!({
        "method": "mpurse_signMessage",
        "chain": "bitcoin",
        "chainId": net.chain_id,
        "account": account.address,
        "origin": host,
        "messageBytes": base64::engine::general_purpose::STANDARD.encode(msg.as_bytes()),
    });
    if let Some(t) = message_text(msg.as_bytes()) {
        value["messageText"] = Value::String(t);
    }
    let req = crate::models::request::Request {
        kind: "message_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(value),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "sign approval produced no result"))
}

/// `mpurse_getAddress` — connect a bitcoin-family account (prompting once) and
/// return its address.
fn mpurse_get_address(env: &Env, host: &str) -> ApiResult {
    let mut conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    if conn.is_empty() {
        connect_request(env, host, "mpurse_getAddress", "bitcoin", &[])?;
        conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    }
    let account = crate::models::account::find(env, &conn.first().ok_or_else(|| ApiError::new(400, "no account connected"))?.account)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "connected account not found"))?;
    Ok(json!(account.address))
}

/// Forward a JSON-RPC call to the current network (the provider's open-relay /
/// broadcast path). The RPC endpoint is the current network's resolved RPC, or
/// a `RPC` param override (for tests / explicit routing).
fn rpc_passthrough(net: &crate::models::network::Network, params: &Value, method: &str, rpc_params: &[Value]) -> ApiResult {
    let rpc = match params.get("RPC").and_then(Value::as_str) {
        Some(u) if !u.is_empty() => u.to_string(),
        _ => net.resolved_rpc().map_err(|e| ApiError::new(400, e.to_string()))?,
    };
    crate::rpc::call(&rpc, method, Value::Array(rpc_params.to_vec())).map_err(ApiError::internal)
}

/// `personal_sign` params [messageHex, signAddr?] — raise a `message_sign`
/// approval; the Request:approve message_sign arm performs the EIP-191 sign and
/// stores the 0x-hex signature in the request Result, which we return.
fn personal_sign(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let msg_hex = q_params.first().and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "personal_sign requires a message"))?;
    if !msg_hex.starts_with("0x") {
        return Err(ApiError::new(400, "personal_sign: value must start with 0x"));
    }
    let message = decode_hex_0x(msg_hex).ok_or_else(|| ApiError::new(400, "personal_sign: invalid value hex"))?;

    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    if conn.is_empty() {
        return Err(ApiError::new(400, "no addr available"));
    }
    // Choose the account: params[1] address if given, else the first connected.
    let account = match q_params.get(1).and_then(Value::as_str) {
        Some(addr) => {
            let want = addr.to_lowercase();
            conn.iter()
                .filter_map(|c| crate::models::account::find(env, &c.account).ok().flatten())
                .find(|a| a.address.to_lowercase() == want)
                .ok_or_else(|| ApiError::new(400, "requested address not connected"))?
        }
        None => crate::models::account::find(env, &conn[0].account)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, "connected account not found"))?,
    };

    use base64::Engine;
    let mut value = json!({
        "method": "personal_sign",
        "chain": "evm",
        "account": account.address,
        "origin": host,
        "messageBytes": base64::engine::general_purpose::STANDARD.encode(&message),
    });
    if let Some(t) = message_text(&message) {
        // Sign-In With Ethereum: refused before the prompt when it is for
        // another site, else flagged and annotated for the prompt.
        let chain = super::network_for_kind(env, &json!({}), "evm").ok().and_then(|n| parse_chain_id_any(&n.chain_id));
        sign_in_checks(&mut value, &t, crate::siwe::Family::Ethereum, host, &account.address, chain.as_deref())?;
        value["messageText"] = Value::String(t);
    }
    let req = crate::models::request::Request {
        kind: "message_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(value),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "sign approval produced no result"))
}

/// Check a sign-in message (SIWE / SIWS) before its prompt. A message whose
/// domain or URI names another site than the requesting origin is refused
/// with EIP-1193 4100: approving it would hand this origin a login signature
/// for that site. Otherwise `isSiwe` / `isSiws`, `siweFields` and any
/// warnings (address, chain, validity window) are added to the prompt. A
/// message that is not a sign-in message is left alone.
fn sign_in_checks(
    value: &mut Value,
    text: &str,
    family: crate::siwe::Family,
    host: &str,
    signer: &str,
    chain_id: Option<&str>,
) -> Result<(), ApiError> {
    let ctx = crate::siwe::Context { origin: host, signer, chain_id, now: chrono::Utc::now().timestamp() };
    let Some(a) = crate::siwe::analyze(text, family, &ctx) else { return Ok(()) };
    if let Some(reason) = a.blocking {
        return Err(ApiError::new(4100, format!("Refused: {reason}")));
    }
    let flag = match family {
        crate::siwe::Family::Ethereum => "isSiwe",
        crate::siwe::Family::Solana => "isSiws",
    };
    value[flag] = json!(true);
    value["siweFields"] = json!(a.message.fields());
    push_warnings(value, a.warnings);
    Ok(())
}

/// Append `{code, severity, message, field}` warnings to the prompt value's
/// `warnings` list.
fn push_warnings(value: &mut Value, warnings: Vec<Value>) {
    if warnings.is_empty() {
        return;
    }
    match value.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(list) => list.extend(warnings),
        None => value["warnings"] = Value::Array(warnings),
    }
}

/// `wallet_addEthereumChain` params [AddEthereumChainParameter] — validate the
/// proposed chain, no-op if already registered, else raise an `add_network`
/// approval whose approve arm persists the Network row (Go path).
fn wallet_add_chain(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let p = q_params.first().and_then(Value::as_object).ok_or_else(|| ApiError::new(400, "wallet_addEthereumChain requires 1 parameter"))?;

    let chain_id_hex = p.get("chainId").and_then(Value::as_str).unwrap_or("");
    // EIP-3085: 0x-prefixed, unpadded, non-zero hex.
    let chain_dec = chain_id_hex
        .strip_prefix("0x")
        .and_then(|h| BigInt::parse_bytes(h.as_bytes(), 16))
        .filter(|n| format!("0x{n:x}") == chain_id_hex && n.sign() == num_bigint::Sign::Plus)
        .ok_or_else(|| ApiError::new(-32602, "Expected 0x-prefixed, unpadded, non-zero hexadecimal string 'chainId'."))?
        .to_string();
    // EVM chain ids are u64 everywhere downstream (signing, the chain registry).
    if chain_dec.parse::<u64>().is_err() {
        return Err(ApiError::new(-32602, "Invalid 'chainId': out of range."));
    }
    let name = p.get("chainName").and_then(Value::as_str).unwrap_or("");
    if name.len() < 3 {
        return Err(ApiError::new(-32602, "Expected chainName"));
    }
    let nc = p.get("nativeCurrency").and_then(Value::as_object);
    let symbol = nc.and_then(|c| c.get("symbol")).and_then(Value::as_str).unwrap_or("");
    if !(2..=6).contains(&symbol.len()) {
        return Err(ApiError::new(-32602, "Expected 2-6 character string 'nativeCurrency.symbol'."));
    }
    let decimals = match nc.and_then(|c| c.get("decimals")).filter(|d| !d.is_null()) {
        None => 18,
        Some(d) => d
            .as_i64()
            .filter(|d| (0..=36).contains(d))
            .ok_or_else(|| ApiError::new(-32602, "Expected an integer 0-36 'nativeCurrency.decimals'."))?,
    };
    let rpc = p.get("rpcUrls").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str).unwrap_or("auto");
    let explorer = p.get("blockExplorerUrls").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str).unwrap_or("auto");
    // The dApp-proposed RPC endpoint goes through the same gate as a
    // user-entered one (https only outside localhost, no internal / mDNS
    // targets) BEFORE the user is prompted; the approval re-checks it.
    if rpc != "auto" {
        crate::models::network::validate_rpc_url(rpc)
            .map_err(|e| ApiError::new(-32602, format!("Invalid rpcUrls entry: {e}")))?;
    }
    // The explorer is where the wallet's transaction links point: https only,
    // never an internal / loopback host. Refused (not stripped), like MetaMask.
    crate::models::network::validate_network_explorer(explorer)
        .map_err(|e| ApiError::new(-32602, format!("Invalid blockExplorerUrls entry: {e}")))?;

    let net_id = format!("evm.{chain_dec}");
    if evm_network_stored(env, &chain_dec) {
        return Ok(Value::Null); // already registered — no-op
    }

    let network = json!({
        "Id": net_id, "Type": "evm", "ChainId": chain_dec, "Name": name,
        "RPC": rpc, "CurrencySymbol": symbol, "CurrencyDecimals": decimals,
        "BlockExplorer": explorer,
    });
    let req = crate::models::request::Request {
        kind: "add_network".into(),
        host: host.to_owned(),
        value: Some(json!({ "method": "wallet_addEthereumChain", "network": network })),
        ..Default::default()
    };
    run_enriched(env, req)?;
    Ok(Value::Null)
}

/// `wallet_switchEthereumChain` params [{chainId:"0x…"}] (or a bare hex string) —
/// raise a `chain_switch` approval; the approve arm sets the current network.
/// EVM→EVM only, so the account address is unchanged (no re-derivation needed).
fn wallet_switch_chain(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let p = q_params.first().ok_or_else(|| ApiError::new(400, "wallet_switchEthereumChain requires 1 parameter"))?;
    let chain_hex = match p {
        Value::String(s) => s.clone(),
        Value::Object(o) => o.get("chainId").and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    };
    if chain_hex.is_empty() {
        return Err(ApiError::new(400, r#"wallet_switchEthereumChain: expected { chainId: "0x…" } or a bare hex chainId"#));
    }
    let chain_dec = parse_chain_id_any(&chain_hex).ok_or_else(|| ApiError::new(400, format!("failed to parse chain id {chain_hex}")))?;
    // Known if already stored or present in the static chain registry.
    let target_id = format!("evm.{chain_dec}");
    let known = evm_network_stored(env, &chain_dec) || chain_dec.parse::<u64>().map(|c| ethrpc_rs::chains::get(c).is_some()).unwrap_or(false);
    if !known {
        return Err(ApiError::new(4902, "Unrecognized chain ID. Try adding the chain using wallet_addEthereumChain first."));
    }
    let value = json!({
        "method": "wallet_switchEthereumChain",
        "chain": "evm",
        "targetNetworkId": target_id,
        "chainId": chain_hex,
    });
    let req = crate::models::request::Request {
        kind: "chain_switch".into(),
        host: host.to_owned(),
        value: Some(value),
        ..Default::default()
    };
    run_enriched(env, req)?;
    Ok(Value::Null)
}

/// Whether a stored Network row exists for EVM chain `chain_dec` (decimal).
/// Rows are keyed by the deterministic `net-…` id derived from type + chain id
/// (seeded, user-created and `wallet_addEthereumChain` networks); rows added
/// by older versions carry the literal `evm.<chainId>` id.
fn evm_network_stored(env: &Env, chain_dec: &str) -> bool {
    crate::models::network::by_id_opt(env, &crate::models::network::network_id_for("evm", chain_dec))
        || crate::models::network::by_id_opt(env, &format!("evm.{chain_dec}"))
}

/// Parse a chain id given as decimal or 0x-hex into its decimal-string form.
fn parse_chain_id_any(s: &str) -> Option<String> {
    let n = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        BigInt::parse_bytes(h.as_bytes(), 16)?
    } else {
        BigInt::parse_bytes(s.as_bytes(), 10)?
    };
    Some(n.to_string())
}

/// A chain id given as a JSON number or a decimal / 0x-hex string, in its
/// decimal-string form (dApps send all three shapes).
fn chain_id_value(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => n.as_u64().map(|n| n.to_string()),
        Value::String(s) => parse_chain_id_any(s.trim()),
        _ => None,
    }
}

/// `solana_signMessage` params [{message: base64, pubkey?: base58}] — raise a
/// `message_sign` approval (solana family); the approve arm FROST-signs and the
/// Result carries {signature, publicKey}.
fn solana_sign_message(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    use base64::Engine as _;
    let obj = q_params.first().and_then(Value::as_object).ok_or_else(|| ApiError::new(400, "solana_signMessage param must be an object"))?;
    let msg_b64 = obj.get("message").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, "solana_signMessage: message is required"))?;
    let pubkey = obj.get("pubkey").and_then(Value::as_str).unwrap_or("");

    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    if conn.is_empty() {
        return Err(ApiError::new(400, "no account connected"));
    }
    let account = if pubkey.is_empty() {
        crate::models::account::find(env, &conn[0].account).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "connected account not found"))?
    } else {
        conn.iter()
            .filter_map(|c| crate::models::account::find(env, &c.account).ok().flatten())
            .find(|a| a.address == pubkey)
            .ok_or_else(|| ApiError::new(400, "requested pubkey not connected"))?
    };

    // A serialized transaction for this account is not a message: refuse it
    // before the user is ever prompted (the approve arm re-checks).
    let raw = base64::engine::general_purpose::STANDARD
        .decode(msg_b64)
        .map_err(|e| ApiError::new(400, format!("solana_signMessage: message must be base64: {e}")))?;
    if super::request::solana_message_is_tx(&account, &raw) {
        return Err(super::request::solana_message_is_tx_error());
    }

    let mut value = json!({
        "method": "solana_signMessage",
        "chain": "solana",
        "account": account.address,
        "origin": host,
        "messageBytes": msg_b64, // already base64 from the dApp
    });
    // The dApp sends base64; decode to recover the printable text (if any).
    if let Some(t) = message_text(&raw) {
        // Sign-In With Solana: same origin checks as SIWE.
        let chain = super::network_for_kind(env, &json!({}), "solana").ok().map(|n| n.chain_id);
        sign_in_checks(&mut value, &t, crate::siwe::Family::Solana, host, &account.address, chain.as_deref())?;
        value["messageText"] = Value::String(t);
    }
    let req = crate::models::request::Request {
        kind: "message_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(value),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "sign approval produced no result"))
}

/// `solana_signTransaction` / `solana_signAndSendTransaction` params
/// [{transaction: base64}] — raise a `transaction_sign` approval; the approve
/// arm FROST-signs the message, splices the signature, and (for the send form)
/// broadcasts. Returns the approval Result.
fn solana_sign_tx(env: &Env, host: &str, method: &str, q_params: &[Value]) -> ApiResult {
    let obj = q_params.first().and_then(Value::as_object).ok_or_else(|| ApiError::new(400, format!("{method} param must be an object")))?;
    let tx_b64 = obj.get("transaction").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, format!("{method}: transaction is required")))?;

    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    if conn.is_empty() {
        return Err(ApiError::new(400, "no account connected"));
    }
    let account = crate::models::account::find(env, &conn[0].account)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "connected account not found"))?;

    let value = json!({ "method": method, "chain": "solana", "raw": tx_b64 });
    let req = crate::models::request::Request {
        kind: "transaction_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(value),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "transaction approval produced no result"))
}

/// Addresses of a host's connected accounts (any curve — used by solana_*).
fn connected_addresses(env: &Env, conn: &[crate::models::connected_site::ConnectedSite]) -> Vec<String> {
    conn.iter()
        .filter_map(|c| crate::models::account::find(env, &c.account).ok().flatten())
        .map(|a| a.address)
        .collect()
}

/// `eth_signTypedData_v3/v4` params [address, typedData] — raise a `message_sign`
/// approval carrying the typed-data JSON; the approve arm EIP-712 hashes + signs.
fn sign_typed_data(env: &Env, host: &str, method: &str, q_params: &[Value]) -> ApiResult {
    if q_params.len() < 2 {
        return Err(ApiError::new(400, format!("{method} requires [address, typedData]")));
    }
    let want = q_params[0].as_str().unwrap_or("").to_lowercase();
    // typedData is a JSON object or a JSON string; normalize to a string.
    let typed_data_str = match &q_params[1] {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    // Validate it up front so a malformed payload fails before the prompt.
    let typed = crate::eip712::parse(&typed_data_str).map_err(|e| ApiError::new(400, e))?;

    // A domain bound to a chain must be bound to the ACTIVE one (MetaMask
    // behaviour): otherwise a page can have the user sign, while looking at one
    // network, a permit/order that is only valid on another. The active chain is
    // the EVM network eth_sendTransaction would use. A domain without chainId is
    // chain-agnostic by construction and is left alone.
    if let Some(c) = typed.domain.get("chainId").filter(|c| !c.is_null()) {
        let net = super::network_for_kind(env, &json!({}), "evm")?;
        let active = parse_chain_id_any(&net.chain_id);
        let want = chain_id_value(c);
        if want.is_none() || want != active {
            return Err(ApiError::new(
                -32602,
                format!("Provided chainId {c} must match the active chainId {}", net.chain_id),
            ));
        }
    }
    // It must hash (every value of its declared type), and the prompt gets the
    // document reduced to its declared fields: keys the types do not declare
    // are not signed, so they are not shown either.
    typed.hash().map_err(|e| ApiError::new(400, e))?;
    let declared = typed.declared_only();
    let typed_data_str = declared.to_string();

    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    if conn.is_empty() {
        return Err(ApiError::new(400, "no addr available"));
    }
    let account = if want.is_empty() {
        crate::models::account::find(env, &conn[0].account).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "connected account not found"))?
    } else {
        conn.iter()
            .filter_map(|c| crate::models::account::find(env, &c.account).ok().flatten())
            .find(|a| a.address.to_lowercase() == want)
            .ok_or_else(|| ApiError::new(400, "requested address not connected"))?
    };

    let mut value = json!({
        "method": method,
        "chain": "evm",
        "account": account.address,
        "origin": host,
        "typedData": typed_data_str,
    });
    // Well-known messages (Permit, Permit2, Seaport) get a readable summary and
    // warnings, computed from the declared-only document, i.e. what is signed.
    if let Ok(signed) = serde_json::from_value::<crate::eip712::TypedData>(declared) {
        let net = super::network_for_kind(env, &json!({}), "evm").ok();
        let ctx = crate::eip712_summary::Context {
            chain_key: net.as_ref().and_then(|n| parse_chain_id_any(&n.chain_id)).map(|c| format!("evm.{c}")),
            native_symbol: net.map(|n| n.currency_symbol).filter(|s| !s.is_empty()),
            now: chrono::Utc::now().timestamp(),
        };
        if let Some(s) = crate::eip712_summary::summarize(&signed, &ctx) {
            value["typedDataSummary"] = s.summary;
            push_warnings(&mut value, s.warnings);
        }
    }
    let req = crate::models::request::Request {
        kind: "message_sign".into(),
        host: host.to_owned(),
        account: Some(account.id.clone()),
        value: Some(value),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "sign approval produced no result"))
}

/// `eth_sendTransaction` params [txObject] — normalize the dApp's hex-quantity
/// tx, authorize the sender, raise a `transaction_sign` approval, and return the
/// broadcast tx hash (the approval arm builds/signs/broadcasts + persists).
fn eth_send_transaction(env: &Env, host: &str, q_params: &[Value]) -> ApiResult {
    let raw_tx = q_params.first().and_then(Value::as_object).ok_or_else(|| ApiError::new(400, "eth_sendTransaction requires a transaction object"))?;
    // Refused before anything else: a transaction this wallet would sign
    // as another one (the fields below are not carried over) must not
    // reach a prompt.
    refuse_unsupported_tx_shape(raw_tx)?;
    let from = raw_tx.get("from").and_then(Value::as_str).unwrap_or("").to_string();

    // Authorization: `from` must be a connected EVM address for this origin.
    let conn = crate::models::connected_site::for_host(env, host).map_err(ApiError::internal)?;
    let authorized = collect_evm_addresses(env, &conn).iter().any(|a| a.eq_ignore_ascii_case(&from));
    if !authorized {
        return Err(ApiError::new(400, "eth_sendTransaction: from address is not a connected account for this origin"));
    }

    // Pin the network NOW: the approval must sign on the chain the dApp made
    // the request against, not on whatever network happens to be current when
    // the user taps approve (it can change in between — e.g. an approved
    // wallet_switchEthereumChain). This resolves the same network
    // transaction::sign_and_send would pick for an unpinned EVM tx.
    let net = super::network_for_kind(env, &json!({}), "evm")?;
    let pinned = if net.id.is_empty() { format!("{}.{}", net.kind, net.chain_id) } else { net.id.clone() };

    // A dApp-supplied chainId must name that chain; a mismatch means the dApp
    // and the wallet disagree about where this transaction is going.
    if let Some(c) = raw_tx.get("chainId").filter(|c| !c.is_null()) {
        let active = parse_chain_id_any(&net.chain_id);
        let want = chain_id_value(c);
        if want.is_none() || want != active {
            return Err(ApiError::new(
                -32602,
                format!("eth_sendTransaction: chainId {c} does not match the active chain {}", net.chain_id),
            ));
        }
    }

    // Calldata: `input` is the spec name, `data` the legacy one; accept either,
    // but refuse a transaction that carries two different payloads.
    let data = match (raw_tx.get("data").and_then(Value::as_str), raw_tx.get("input").and_then(Value::as_str)) {
        (Some(d), Some(i)) if !d.eq_ignore_ascii_case(i) => {
            return Err(ApiError::new(-32602, "eth_sendTransaction: data and input are both set and differ"));
        }
        (Some(d), _) => Some(d),
        (None, i) => i,
    };

    // Normalize hex quantities to the shape transaction::sign_and_send expects.
    let mut tx = json!({ "type": "evm", "from": from, "network": pinned });
    if let Some(to) = raw_tx.get("to").and_then(Value::as_str) {
        tx["to"] = json!(to);
    }
    if let Some(d) = data {
        tx["data"] = json!(d);
    }
    // Omitted quantities may be filled later. An unreadable quantity
    // must never turn into a default value or a newly allocated nonce.
    for field in ["value", "gas", "nonce", "gasPrice", "maxFeePerGas", "maxPriorityFeePerGas"] {
        let Some(raw) = raw_tx.get(field) else { continue };
        let quantity = raw.as_str().and_then(|s| s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")))
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        let parsed = match field {
            "gas" | "nonce" => quantity.and_then(|s| u64::from_str_radix(s, 16).ok())
                .filter(|&n| field == "nonce" || n > 0).map(Value::from),
            _ => quantity.and_then(|s| BigInt::parse_bytes(s.as_bytes(), 16)).map(|v| Value::String(v.to_string())),
        };
        tx[field] = parsed.ok_or_else(|| ApiError::new(-32602, format!("eth_sendTransaction: invalid {field} quantity")))?;
    }
    if let Some(al) = dapp_access_list(env, raw_tx, &from)? {
        tx["accessList"] = al;
    }
    let typ = raw_tx.get("type").and_then(dapp_tx_type);
    let dynamic = tx.get("maxFeePerGas").is_some() || tx.get("maxPriorityFeePerGas").is_some();
    if (dynamic && matches!(typ, Some(0 | 1))) || ((dynamic || typ == Some(2)) && tx.get("gasPrice").is_some()) {
        return Err(ApiError::new(-32602, "eth_sendTransaction: incompatible transaction type and fee fields"));
    }
    if let Some(t) = typ {
        tx["format"] = match t {
            0 => json!("legacy"),
            1 if tx.get("accessList").is_some() => json!("eip2930"),
            1 => return Err(ApiError::new(4200, "eth_sendTransaction: type 0x1 without an access list is not supported")),
            _ => json!("eip1559"),
        };
    }

    let req = crate::models::request::Request {
        kind: "transaction_sign".into(),
        host: host.to_owned(),
        account: Some(from),
        transaction: Some(tx),
        value: Some(json!({ "method": "eth_sendTransaction", "chain": "evm" })),
        ..Default::default()
    };
    let out = run_enriched(env, req)?;
    out.result.ok_or_else(|| ApiError::new(500, "transaction approval produced no result"))
}

/// The dApp's EIP-2930 `accessList`, checked and in canonical form, for the
/// transaction to carry: it is signed as given (a legacy-priced transaction
/// becomes EIP-2930, see crate::evm::build_unsigned_with_access_list), never
/// dropped. `None` when absent or empty. Refused before any prompt: a
/// malformed or oversized list (-32602), one on an explicit legacy `type`
/// 0x0 (-32602: that type has no access list), and one for a hardware
/// wallet's account (4200: its signing routes take none).
fn dapp_access_list(env: &Env, raw_tx: &serde_json::Map<String, Value>, from: &str) -> Result<Option<Value>, ApiError> {
    let list = crate::evm::parse_access_list(raw_tx.get("accessList"))
        .map_err(|e| ApiError::new(-32602, format!("eth_sendTransaction: {e}")))?;
    if list.is_empty() {
        return Ok(None);
    }
    if raw_tx.get("type").and_then(dapp_tx_type) == Some(0) {
        return Err(ApiError::new(-32602, "eth_sendTransaction: a legacy (type 0x0) transaction has no access list; use type 0x1 or 0x2"));
    }
    let account = crate::models::account::find(env, from).map_err(ApiError::internal)?;
    if account.is_some_and(|a| super::signer::hardware_protocol(env, &a).is_some()) {
        return Err(ApiError::new(4200, format!("eth_sendTransaction: {}", super::transaction::HARDWARE_ACCESS_LIST_REFUSED)));
    }
    Ok(Some(crate::evm::access_list_json(&list)))
}

/// A dApp transaction `type` (number or 0x-hex string), or None when it is
/// not a quantity.
fn dapp_tx_type(t: &Value) -> Option<u64> {
    match t {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) if !h.is_empty() && h.len() <= 16 => u64::from_str_radix(h, 16).ok(),
            _ => None,
        },
        _ => None,
    }
}

/// Refuse (EIP-1193 4200) a dApp transaction of a type this wallet does not
/// sign: the request is normalised field by field below, so an EIP-7702
/// `authorizationList` or the EIP-4844 blob fields would otherwise be
/// dropped silently and a different transaction signed. EIP-7702 is also
/// a known drain vector: one signature delegates the whole account to the
/// dApp's chosen contract code, so a dApp never gets to ask for it. Types
/// 0 to 2 (and none) pass; anything else is refused too, rather than
/// signed as type 2.
fn refuse_unsupported_tx_shape(raw_tx: &serde_json::Map<String, Value>) -> Result<(), ApiError> {
    let present = |k: &str| match raw_tx.get(k) {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    };
    let unsupported = |m: String| Err(ApiError::new(4200, m));
    if present("authorizationList") {
        return unsupported(
            "eth_sendTransaction: EIP-7702 authorizations (authorizationList) are not supported: this wallet does not let a dApp delegate an account to contract code"
                .into(),
        );
    }
    for k in ["blobVersionedHashes", "maxFeePerBlobGas", "blobs", "sidecar", "commitments", "proofs"] {
        if present(k) {
            return unsupported(format!("eth_sendTransaction: EIP-4844 blob transactions ({k}) are not supported"));
        }
    }
    let Some(t) = raw_tx.get("type").filter(|t| !t.is_null()) else { return Ok(()) };
    match dapp_tx_type(t) {
        Some(0..=2) => Ok(()),
        Some(3) => unsupported("eth_sendTransaction: EIP-4844 blob transactions (type 0x3) are not supported".into()),
        Some(4) => unsupported(
            "eth_sendTransaction: EIP-7702 set-code transactions (type 0x4) are not supported: this wallet does not let a dApp delegate an account to contract code"
                .into(),
        ),
        Some(k) => unsupported(format!("eth_sendTransaction: transaction type {k:#x} is not supported")),
        None => Err(ApiError::new(-32602, format!("eth_sendTransaction: type {t} is not a hex quantity"))),
    }
}

/// Raise a `connect` approval request and block until the host resolves it. On
/// approval the accounts are persisted by the Request:approve `connect` arm.
fn connect_request(env: &Env, host: &str, method: &str, family: &str, perms: &[String]) -> Result<(), ApiError> {
    let value = build_connect_value(env, host, method, family, perms);
    let req = crate::models::request::Request {
        kind: "connect".into(),
        host: host.to_owned(),
        value: Some(value),
        ..Default::default()
    };
    super::request::run_approved(env, req)?;
    Ok(())
}

/// Raise a signing / network approval whose prompt carries the display
/// fields of [`super::web3_enrich`] (decoded call, simulation, networks,
/// …). Enrichment runs once the request has passed the checks that could
/// refuse it, and never changes what the approve arm signs or applies.
fn run_enriched(env: &Env, req: crate::models::request::Request) -> Result<crate::models::request::Request, ApiError> {
    super::request::run_approved_with(env, req, |r| super::web3_enrich::enrich(env, r))
}

/// What `eth_chainId` answers now: the current network's chain id as 0x-hex,
/// or None when the current network is not EVM.
pub(super) fn current_evm_chain(env: &Env) -> Option<String> {
    let net = crate::models::network::fetch(env, "@").ok().flatten().filter(|n| n.kind == "evm")?;
    let n = BigInt::parse_bytes(net.chain_id.as_bytes(), 10)?;
    Some(format!("0x{n:x}"))
}

/// After the current network changed from `before` (what [`current_evm_chain`]
/// answered then): when the EVM chain the pages see is now different, emit one
/// `js:chainChanged` `{host, chainId}` per connected origin (and to `also`,
/// the origin that asked for the switch). Origins with no connection are not
/// told: a site the user never connected learns nothing of their activity.
/// The host forwards each event to that origin's frames only.
pub(super) fn emit_chain_changed(env: &Env, before: Option<&str>, also: Option<&str>) {
    let Some(after) = current_evm_chain(env) else { return };
    if before == Some(after.as_str()) {
        return;
    }
    let mut hosts: Vec<String> = crate::models::connected_site::list(env, None)
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.host)
        .collect();
    if let Some(h) = also.filter(|h| !h.is_empty()) {
        hosts.push(h.to_owned());
    }
    hosts.sort();
    hosts.dedup();
    for host in hosts {
        env.broadcast(&crate::response::event("js:chainChanged", json!({ "host": host, "chainId": after })));
    }
}

/// Emit `js:accountsChanged` `{host, accounts}` for `host` after its
/// connections changed: `accounts` is exactly what `eth_accounts` now returns
/// there (`[]` once disconnected), so the open page drops a revoked account.
pub(super) fn emit_accounts_changed(env: &Env, host: &str) {
    let conn = crate::models::connected_site::for_host(env, host).unwrap_or_default();
    let addrs = collect_evm_addresses(env, &conn);
    env.broadcast(&crate::response::event("js:accountsChanged", json!({ "host": host, "accounts": addrs })));
}

/// The `scheme://host` permission key for a frame origin (Go:
/// `url.URL{Scheme,Host}`). Accepts a bare origin (`https://dapp.example`) or a
/// full frame URL and reduces either to its origin; the path/query/fragment are
/// dropped. Returns None when no host is present.
fn host_key(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    // Host is everything up to the first '/', '?' or '#'.
    let host: String = rest.chars().take_while(|&c| c != '/' && c != '?' && c != '#').collect();
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// Refuse a request from `key` before it is handled (G7 / G6):
///
/// - an `http://` origin that is not loopback, unless the host enabled
///   `AllowInsecureOrigins` (`Web3:setConfig`): EIP-1193 4100;
/// - an origin on the host-loaded phishing denylist (blocklist or fuzzy
///   match, allowlist honoured): EIP-1193 4100, whatever the method.
fn origin_gate(env: &Env, key: &str) -> Result<(), ApiError> {
    let Some(o) = crate::origin::Origin::parse(key) else {
        return Err(ApiError::new(400, format!("invalid origin {key:?}")));
    };
    if let Some(msg) = crate::origin::insecure_refusal(env, &o) {
        return Err(ApiError::new(4100, msg));
    }
    if let Some((kind, m)) = crate::origin::phishing_match(env, &o) {
        return Err(ApiError::new(
            4100,
            format!("Blocked: {} is on the phishing denylist ({kind} match: {m}). The wallet will not connect to or sign for this site.", o.ascii()),
        ));
    }
    Ok(())
}

/// EVM (secp256k1) 0x-addresses among a host's connected accounts.
pub(super) fn collect_evm_addresses(env: &Env, conn: &[crate::models::connected_site::ConnectedSite]) -> Vec<String> {
    let mut out = Vec::with_capacity(conn.len());
    for c in conn {
        let Ok(Some(a)) = crate::models::account::find(env, &c.account) else { continue };
        if !a.curve.is_empty() && a.curve != "secp256k1" {
            continue;
        }
        if a.address.is_empty() || a.address == "N/A" {
            continue;
        }
        let lower = a.address.to_lowercase();
        if !lower.starts_with("0x") {
            continue;
        }
        out.push(a.address);
    }
    out
}

/// EIP-2255 permission wire shape for wallet_get/requestPermissions: a single
/// `eth_accounts` entry whose caveat carries every authorised EVM address.
fn eth_accounts_permission(env: &Env, host: &str, conn: &[crate::models::connected_site::ConnectedSite]) -> Vec<Value> {
    let addrs = collect_evm_addresses(env, conn);
    if addrs.is_empty() {
        return Vec::new();
    }
    // Stable id derived from the host so the dApp recognises it across calls.
    let id: String = purecrypto::hash::sha256(host.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
    vec![json!({
        "id": id,
        "parentCapability": "eth_accounts",
        "invoker": host,
        "caveats": [{ "type": "restrictReturnedAccounts", "value": addrs }],
    })]
}

/// The rich connect-approval Value (Go `buildConnectValue`): the method, family,
/// curve-compatible available accounts, and already-connected account ids.
fn build_connect_value(env: &Env, host: &str, method: &str, family: &str, perms: &[String]) -> Value {
    let curve = match family {
        "evm" | "bitcoin" => "secp256k1",
        "solana" => "ed25519",
        _ => "",
    };
    let available: Vec<Value> = if curve.is_empty() {
        Vec::new()
    } else {
        crate::models::account::list(env)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.curve == curve)
            .map(|a| serde_json::to_value(a).unwrap_or(Value::Null))
            .collect()
    };
    let already: Vec<String> = crate::models::connected_site::for_host(env, host)
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.account)
        .collect();
    let mut v = json!({ "method": method, "family": family });
    if !available.is_empty() {
        v["availableAccounts"] = json!(available);
    }
    if !already.is_empty() {
        v["alreadyConnected"] = json!(already);
    }
    if !perms.is_empty() {
        v["requestedPermissions"] = json!(perms);
    }
    // Origin classification (trusted / unknown / lookalike), its warnings,
    // and what connecting grants.
    crate::origin::annotate_connect(env, host, &mut v);
    v
}

fn extract_requested_perms(q_params: &[Value]) -> Result<Vec<String>, ApiError> {
    let obj = q_params
        .first()
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::new(400, "wallet_requestPermissions requires one object param"))?;
    let mut perms = Vec::new();
    for k in obj.keys() {
        match k.as_str() {
            "eth_accounts" => perms.push(k.clone()),
            other => return Err(ApiError::new(400, format!("unsupported permission {other}"))),
        }
    }
    Ok(perms)
}

/// Go `utf8Text`: the message rendered as text when it is printable UTF-8
/// (newline/CR/tab allowed; other control chars and 0x7f rejected), else None.
/// Populates the `messageText` field the host shows on the sign sheet.
fn message_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    for c in s.chars() {
        if c == '\n' || c == '\r' || c == '\t' {
            continue;
        }
        if (c as u32) < 0x20 || c as u32 == 0x7f {
            return None;
        }
    }
    Some(s.to_owned())
}

fn decode_hex_0x(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    // Hex digits only: besides rejecting junk (`from_str_radix` alone would
    // accept a sign, e.g. "+f"), this guarantees the input is ASCII, so the
    // two-byte slices below can never split a multi-byte UTF-8 character (which
    // panics) — the string comes straight from a web page.
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlValue;

    /// Env with a current EVM network and one connected secp256k1 account for
    /// `host`, returning (env, host, address).
    fn connected_env() -> (Env, String, String) {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap(); // drop seeded built-ins; this test controls its own networks
        crate::models::account::init(&env).unwrap();
        crate::models::connected_site::init(&env).unwrap();
        crate::models::request::init(&env).unwrap();

        env.exec(
            r#"INSERT INTO "Network" ("Id","Type","ChainId","Name","RPC","CurrencySymbol","CurrencyDecimals","BlockExplorer","TestNet","Priority","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#,
            vec![
                SqlValue::Text("evm.1".into()), SqlValue::Text("evm".into()), SqlValue::Text("1".into()),
                SqlValue::Text("Ethereum".into()), SqlValue::Text("https://rpc.invalid".into()),
                SqlValue::Text("ETH".into()), SqlValue::Int(18), SqlValue::Text("".into()),
                SqlValue::Int(0), SqlValue::Int(0), SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339()),
            ],
        ).unwrap();
        env.set_current("network", "evm.1").unwrap();
        // No transaction simulation: these tests have no node (web3_enrich
        // tests cover it against a mock one).
        super::super::web3_enrich::set_simulation_timeout(&env, &json!({ "Ms": 0 })).unwrap();

        let addr = "0x1111111111111111111111111111111111111111";
        env.exec(
            r#"INSERT INTO "Account" ("Id","Wallet","Name","Index","Type","Curve","Path","Address","URI","Pubkey","Chaincode","IL","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#,
            vec![
                SqlValue::Text("acct-1".into()), SqlValue::Text("wlt-1".into()), SqlValue::Text("A".into()),
                SqlValue::Int(0), SqlValue::Text("ethereum".into()), SqlValue::Text("secp256k1".into()),
                SqlValue::Text("m".into()), SqlValue::Text(addr.into()), SqlValue::Text("".into()),
                SqlValue::Text("".into()), SqlValue::Text("".into()), SqlValue::Text("".into()),
                SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339()),
            ],
        ).unwrap();

        let host = "https://dapp.example".to_string();
        crate::models::connected_site::connect(&env, &host, "acct-1").unwrap();
        (env, host, addr.to_string())
    }

    fn eth_accounts(env: &Env, host: &str) -> Vec<String> {
        let out = request(env, &json!({ "origin": host, "query": { "method": "eth_accounts", "params": [] } })).unwrap();
        out.as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn revoke_permissions_disconnects_and_stops_leaking_address() {
        let (env, host, addr) = connected_env();
        // Connected: eth_accounts returns the address (no prompt — expected).
        assert_eq!(eth_accounts(&env, &host), vec![addr]);

        // Revoke eth_accounts for this origin.
        let res = request(&env, &json!({
            "origin": host,
            "query": { "method": "wallet_revokePermissions", "params": [{ "eth_accounts": {} }] },
        })).unwrap();
        assert!(res.is_null(), "revoke returns null per EIP-2255");

        // The address must no longer be exposed to this origin.
        assert!(eth_accounts(&env, &host).is_empty(), "revoked origin still leaks address");
    }

    #[test]
    fn eth_accounts_is_scoped_to_the_connected_origin() {
        let (env, _host, _addr) = connected_env();
        // A different origin that never connected must get nothing.
        assert!(eth_accounts(&env, "https://evil.example").is_empty());
    }

    #[test]
    fn origin_is_required() {
        let (env, _host, _addr) = connected_env();
        // No `origin` (e.g. a caller still sending the old `url` field) must be
        // rejected, never defaulted to an empty/other origin.
        let err = request(&env, &json!({
            "url": "https://dapp.example",
            "query": { "method": "eth_accounts", "params": [] },
        })).unwrap_err();
        assert_eq!(err.code, 400);
        assert!(err.message.contains("origin is required"), "message: {}", err.message);
    }

    /// Audit F6: node-management / key-holding methods are refused (EIP-1193
    /// 4200) instead of being relayed to the user's RPC node.
    #[test]
    fn passthrough_refuses_node_management_and_key_methods() {
        let (env, host, _addr) = connected_env();
        for method in [
            "personal_unlockAccount", "personal_sendTransaction", "personal_listAccounts", "personal_importRawKey",
            "admin_addPeer", "admin_nodeInfo", "debug_setHead", "debug_traceTransaction", "miner_start",
            "txpool_content", "engine_newPayloadV3", "clique_propose", "les_addBalance", "parity_allAccountsInfo",
            "signer_confirmRequest", "eth_sign", "eth_signTransaction", "eth_coinbase", "wallet_unknownThing",
            "wallet_sendCalls", "PERSONAL_unlockAccount", "Eth_Sign",
        ] {
            // The RPC override points at a closed port: a relayed call would fail
            // with a transport error, not 4200.
            let err = request(&env, &json!({
                "origin": host, "RPC": "http://127.0.0.1:1",
                "query": { "method": method, "params": [] },
            })).unwrap_err();
            assert_eq!(err.code, 4200, "{method}: {}", err.message);
        }
        assert!(passthrough_denied("eth_sendTransaction") && passthrough_denied("eth_accounts"));
    }

    /// The methods the wallet implements itself are routed before the relay and
    /// ordinary read methods are still forwarded.
    #[test]
    fn passthrough_deny_list_spares_wallet_arms_and_reads() {
        let (env, host, addr) = connected_env();
        // Wallet-handled methods in denied namespaces still work.
        assert_eq!(eth_accounts(&env, &host), vec![addr]);
        let perms = request(&env, &json!({
            "origin": host, "query": { "method": "wallet_getPermissions", "params": [] },
        })).unwrap();
        assert_eq!(perms[0]["parentCapability"], "eth_accounts");
        let err = request(&env, &json!({
            "origin": host, "query": { "method": "personal_ecRecover", "params": ["0x00", "0x00"] },
        })).unwrap_err();
        assert_eq!(err.code, 400, "personal_ecRecover is handled by the wallet: {}", err.message);

        // Ordinary node reads are relayed (and here fail on the closed port).
        for method in ["eth_call", "eth_getLogs", "eth_blockNumber", "eth_getBalance", "eth_estimateGas", "eth_sendRawTransaction"] {
            assert!(!passthrough_denied(method), "{method} must stay relayable");
        }
        let err = request(&env, &json!({
            "origin": host, "RPC": "http://127.0.0.1:1",
            "query": { "method": "eth_blockNumber", "params": [] },
        })).unwrap_err();
        assert_ne!(err.code, 4200, "eth_blockNumber was not relayed: {}", err.message);
    }

    /// Run a `Web3:request` that parks on an approval, hand the pending Request
    /// row to `inspect`, then reject it so the parked call returns.
    fn with_pending_request(env: Env, body: Value, inspect: impl FnOnce(&crate::models::request::Request)) {
        let env = std::sync::Arc::new(env);
        let parked = {
            let env = env.clone();
            std::thread::spawn(move || request(&env, &body))
        };
        let mut pending = None;
        for _ in 0..400 {
            pending = crate::models::request::list(&env).unwrap().into_iter().find(|r| env.request_pending(&r.id));
            if pending.is_some() || parked.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let Some(pending) = pending else {
            panic!("no approval was raised: {:?}", parked.join().unwrap().map_err(|e| e.message));
        };
        inspect(&pending);
        super::super::request::reject(&env, &json!({ "Id": pending.id })).unwrap();
        // (What the parked call returns for a rejection differs per method and
        // is not what these tests are about.)
        let _ = parked.join().unwrap();
    }

    /// `solana_signMessage` refuses a payload that is really a Solana
    /// transaction (bare legacy / v0 message or full tx) naming the account as a
    /// signer, before any prompt; plain-text sign-in messages still prompt.
    #[test]
    fn solana_sign_message_refuses_serialized_transactions() {
        use base64::Engine as _;
        let (env, host, _) = connected_env();
        let pk = [7u8; 32];
        let sol_addr = bs58::encode(pk).into_string();
        env.exec(
            r#"INSERT INTO "Account" ("Id","Wallet","Name","Index","Type","Curve","Path","Address","URI","Pubkey","Chaincode","IL","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#,
            vec![
                SqlValue::Text("acct-sol".into()), SqlValue::Text("wlt-1".into()), SqlValue::Text("S".into()),
                SqlValue::Int(0), SqlValue::Text("solana".into()), SqlValue::Text("ed25519".into()),
                SqlValue::Text("m".into()), SqlValue::Text(sol_addr.clone()), SqlValue::Text("".into()),
                SqlValue::Text("".into()), SqlValue::Text("".into()), SqlValue::Text("".into()),
                SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339()),
            ],
        ).unwrap();
        crate::models::connected_site::connect(&env, &host, "acct-sol").unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let ask = |msg: &[u8]| json!({ "origin": host, "query": { "method": "solana_signMessage", "params": [{
            "message": b64(msg), "pubkey": sol_addr,
        }] } });

        let legacy = crate::solana::build_transfer_message(&pk, &[9u8; 32], 1_000_000, &[3u8; 32]);
        let mut v0 = vec![0x80];
        v0.extend_from_slice(&legacy);
        v0.push(0); // no address-table lookups
        let full_tx = crate::solana::assemble_tx(&legacy, &[0u8; 64]);
        for (name, payload) in [("legacy", &legacy), ("v0", &v0), ("full tx", &full_tx)] {
            let err = request(&env, &ask(payload)).expect_err(name);
            assert_eq!(err.code, -32602, "{name}: {}", err.message);
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no prompt may be raised");

        let sign_in = b"dapp.example wants you to sign in with your Solana account:\n".to_vec();
        with_pending_request(env, ask(&sign_in), |r| {
            assert_eq!(r.kind, "message_sign");
            assert_eq!(r.account.as_deref(), Some("acct-sol"));
        });
    }

    /// Audit F11: the network is pinned on the request when it is created, and
    /// `input` is accepted as the calldata field.
    #[test]
    fn eth_send_transaction_pins_network_and_accepts_input() {
        let (env, host, addr) = connected_env();
        let body = json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [{
            "from": addr, "to": "0x2222222222222222222222222222222222222222",
            "value": "0x1", "input": "0xa9059cbb", "chainId": "0x1", "type": "0x2", "nonce": "0x0",
        }] } });
        with_pending_request(env, body, |r| {
            assert_eq!(r.kind, "transaction_sign");
            let tx = r.transaction.as_ref().expect("Transaction");
            assert_eq!(tx["network"], "evm.1", "network must be pinned at request time: {tx}");
            assert_eq!(tx["data"], "0xa9059cbb", "input must be carried as data: {tx}");
            assert_eq!(tx["value"], "1");
            assert_eq!(tx["nonce"], 0);
            assert_eq!(tx["format"], "eip1559");
        });
    }

    /// Audit F11: a dApp chainId that is not the active chain is refused before
    /// any prompt; number / decimal / hex forms of the right one are accepted.
    #[test]
    fn eth_send_transaction_checks_chain_id_and_calldata_fields() {
        let (env, host, addr) = connected_env();
        let send = |extra: Value| {
            let mut tx = json!({ "from": addr, "to": "0x2222222222222222222222222222222222222222" });
            for (k, v) in extra.as_object().unwrap() {
                tx[k] = v.clone();
            }
            request(&env, &json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [tx] } }))
        };
        for wrong in [json!("0x89"), json!(137), json!("137"), json!("nope"), json!({})] {
            let err = send(json!({ "chainId": wrong })).unwrap_err();
            assert_eq!(err.code, -32602, "chainId {wrong}: {}", err.message);
            assert!(err.message.contains("chainId"), "{}", err.message);
        }
        for extra in [
            json!({"value":"3"}), json!({"nonce":"0xz"}), json!({"nonce":0}),
            json!({"gas":"0x10000000000000000"}), json!({"gas":"0x0"}),
            json!({"gasPrice":"0x1_2"}), json!({"maxFeePerGas":"0x-1"}),
            json!({"value":format!("0x1{}", "0".repeat(64))}),
            json!({"type":"0x2","gasPrice":"0x1"}), json!({"type":"0x0","maxFeePerGas":"0x1"}),
        ] {
            assert_eq!(send(extra.clone()).unwrap_err().code, -32602, "{extra}");
        }
        assert_eq!(send(json!({"type":"0x1","accessList":[]})).unwrap_err().code, 4200);
        // data + input that disagree.
        let err = send(json!({ "data": "0x01", "input": "0x02" })).unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("data and input"), "{}", err.message);
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");

        // The accepted chainId spellings, and identical data/input (any case).
        assert_eq!(chain_id_value(&json!(1)).as_deref(), Some("1"));
        assert_eq!(chain_id_value(&json!("1")).as_deref(), Some("1"));
        assert_eq!(chain_id_value(&json!("0x1")).as_deref(), Some("1"));
        assert_eq!(chain_id_value(&json!("0X89")).as_deref(), Some("137"));
        let body = json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [{
            "from": addr, "data": "0xAB", "input": "0xab", "chainId": 1,
        }] } });
        with_pending_request(env, body, |r| {
            assert_eq!(r.transaction.as_ref().unwrap()["data"], "0xAB");
        });
    }

    /// A dApp's EIP-2930 access list is carried into the transaction (in
    /// canonical form) and sized on the prompt, never dropped; a malformed,
    /// oversized or legacy-typed one is refused before any prompt, and so is
    /// one for a hardware wallet's account.
    #[test]
    fn eth_send_transaction_carries_the_access_list() {
        let (env, host, addr) = connected_env();
        let send = |extra: Value| {
            let mut tx = json!({ "from": addr, "to": "0x2222222222222222222222222222222222222222", "value": "0x1" });
            for (k, v) in extra.as_object().unwrap() {
                tx[k] = v.clone();
            }
            request(&env, &json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [tx] } }))
        };
        let key = format!("0x{}", "AB".repeat(32));
        for (al, code, why) in [
            (json!({ "address": "0x3333333333333333333333333333333333333333" }), -32602, "array"),
            (json!([{ "address": "0x33" }]), -32602, "20-byte"),
            (json!([{ "address": "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" }]), -32602, "checksum"),
            (json!([{ "address": "0x3333333333333333333333333333333333333333", "storageKeys": ["0x01"] }]), -32602, "32 bytes"),
            (json!(vec![json!({ "address": "0x3333333333333333333333333333333333333333" }); 257]), -32602, "at most 256"),
        ] {
            let err = send(json!({ "accessList": al })).unwrap_err();
            assert_eq!(err.code, code, "{al}: {}", err.message);
            assert!(err.message.contains(why), "{al}: {}", err.message);
        }
        let one = json!([{ "address": "0x3333333333333333333333333333333333333333", "storageKeys": [key] }]);
        for t in [json!("0x0"), json!(0)] {
            let err = send(json!({ "type": t, "accessList": one })).unwrap_err();
            assert_eq!(err.code, -32602, "{}", err.message);
            assert!(err.message.contains("legacy"), "{}", err.message);
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");

        let body = json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [{
            "from": addr, "to": "0x2222222222222222222222222222222222222222", "type": "0x1", "gasPrice": "0x3b9aca00",
            "accessList": [{ "address": "0x3333333333333333333333333333333333333333", "storageKeys": [key, key] },
                           { "address": "0x4444444444444444444444444444444444444444", "storageKeys": [] }],
        }] } });
        with_pending_request(env, body, |r| {
            let tx = r.transaction.as_ref().expect("Transaction");
            assert_eq!(
                tx["accessList"],
                json!([{ "address": "0x3333333333333333333333333333333333333333", "storageKeys": [key.to_lowercase(), key.to_lowercase()] },
                       { "address": "0x4444444444444444444444444444444444444444", "storageKeys": [] }]),
                "{tx}"
            );
            let v = r.value.as_ref().unwrap();
            assert_eq!(v["accessListAddresses"], 2, "{v}");
            assert_eq!(v["accessListStorageKeys"], 2, "{v}");
            assert_eq!(v["evmTransaction"]["accessList"], tx["accessList"]);
        });

        // An empty list is no list.
        let (env, host, addr) = connected_env();
        let body = json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [{
            "from": addr, "to": "0x2222222222222222222222222222222222222222", "accessList": [],
        }] } });
        with_pending_request(env, body, |r| {
            assert!(r.transaction.as_ref().unwrap().get("accessList").is_none());
            assert!(r.value.as_ref().unwrap().get("accessListAddresses").is_none());
        });

        // A hardware wallet's account: refused (4200), not signed without it.
        let (env, host, addr) = connected_env();
        crate::models::wallet::init(&env).unwrap();
        env.exec(
            r#"INSERT INTO "Wallet" ("Id","Name","Curve","Protocol","Threshold","Gen","Pubkey","Chaincode","Created","Modified") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"#,
            vec![SqlValue::Text("wlt-1".into()), SqlValue::Text("L".into()), SqlValue::Text("secp256k1".into()), SqlValue::Text("ledger".into()),
                 SqlValue::Int(0), SqlValue::Int(1), SqlValue::Text(String::new()), SqlValue::Text(String::new()),
                 SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339())],
        ).unwrap();
        let err = request(&env, &json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [{
            "from": addr, "to": "0x2222222222222222222222222222222222222222", "accessList": one,
        }] } })).unwrap_err();
        assert_eq!(err.code, 4200, "{}", err.message);
        assert!(err.message.contains("hardware"), "{}", err.message);
        assert!(crate::models::request::list(&env).unwrap().is_empty());
    }

    /// A dApp's EIP-7702 (set code) or EIP-4844 (blob) transaction, or one
    /// of an unknown type, is refused with 4200 before any prompt: its
    /// fields would otherwise be dropped and another transaction signed,
    /// and a dApp-requested delegation hands the account to its code.
    #[test]
    fn eth_send_transaction_refuses_set_code_blob_and_unknown_types() {
        let (env, host, addr) = connected_env();
        let send = |extra: Value| {
            let mut tx = json!({ "from": addr, "to": "0x2222222222222222222222222222222222222222", "value": "0x1" });
            for (k, v) in extra.as_object().unwrap() {
                tx[k] = v.clone();
            }
            request(&env, &json!({ "origin": host, "query": { "method": "eth_sendTransaction", "params": [tx] } }))
        };
        let auth = json!([{ "chainId": "0x1", "address": "0x69e6bd1c4082403fc7917a61f6216552fc1a541d", "nonce": "0x0",
                            "yParity": "0x1", "r": "0x1", "s": "0x1" }]);
        for (extra, what) in [
            (json!({ "type": "0x4", "authorizationList": auth }), "EIP-7702"),
            (json!({ "authorizationList": auth }), "EIP-7702"),
            (json!({ "type": "0x4" }), "EIP-7702"),
            (json!({ "type": 4 }), "EIP-7702"),
            (json!({ "type": "0x2", "authorizationList": auth }), "EIP-7702"),
            (json!({ "authorizationList": { "chainId": 1 } }), "EIP-7702"),
            (json!({ "type": "0x3", "blobVersionedHashes": ["0x01aa"], "maxFeePerBlobGas": "0x1" }), "EIP-4844"),
            (json!({ "blobVersionedHashes": ["0x01aa"] }), "EIP-4844"),
            (json!({ "maxFeePerBlobGas": "0x1" }), "EIP-4844"),
            (json!({ "blobs": ["0x00"] }), "EIP-4844"),
            (json!({ "type": "0x03" }), "EIP-4844"),
            (json!({ "type": "0x71" }), "type 0x71"),
            (json!({ "type": "0x7e" }), "type 0x7e"),
        ] {
            let err = send(extra.clone()).unwrap_err();
            assert_eq!(err.code, 4200, "{extra}: {}", err.message);
            assert!(err.message.contains(what), "{extra}: {}", err.message);
        }
        let err = send(json!({ "type": "eip7702" })).unwrap_err();
        assert_eq!(err.code, -32602, "{}", err.message);
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");
        // Over WalletConnect, 4200 reaches the peer as is.
        assert_eq!(super::super::wc::peer_error_for_test(&ApiError::new(4200, "x")).0, 4200);

        // Types 0 to 2, an empty list and nulls are left alone.
        for extra in [json!({ "type": "0x2" }), json!({ "type": "0x0" }), json!({ "type": 1 }), json!({ "authorizationList": [] }),
                      json!({ "blobVersionedHashes": null, "maxFeePerBlobGas": null, "type": null })] {
            assert_eq!(refuse_unsupported_tx_shape(extra.as_object().unwrap()).map_err(|e| e.message), Ok(()), "{extra}");
        }
    }

    /// The methods that would sign an EIP-7702 authorization or bundle calls
    /// for a smart account are refused (4200) and never relayed.
    #[test]
    fn authorization_signing_methods_are_refused() {
        for m in ["eth_signAuthorization", "wallet_signAuthorization", "wallet_sendCalls", "wallet_prepareCalls", "wallet_grantPermissions", "eth_signTransaction"] {
            assert!(passthrough_denied(m), "{m}");
        }
        let (env, host, _) = connected_env();
        let err = request(&env, &json!({ "origin": host, "query": { "method": "wallet_signAuthorization", "params": [{}] } })).unwrap_err();
        assert_eq!(err.code, 4200, "{}", err.message);
    }

    fn typed_data(chain_id: Option<Value>) -> Value {
        let mut domain_type = vec![json!({ "name": "name", "type": "string" })];
        let mut domain = json!({ "name": "Test" });
        if let Some(c) = chain_id {
            domain_type.push(json!({ "name": "chainId", "type": "uint256" }));
            domain["chainId"] = c;
        }
        json!({
            "types": { "EIP712Domain": domain_type, "Mail": [{ "name": "contents", "type": "string" }] },
            "primaryType": "Mail",
            "domain": domain,
            "message": { "contents": "hi" },
        })
    }

    /// Audit F12: typed data whose domain names another chain is refused before
    /// any prompt, whatever form the chainId takes.
    #[test]
    fn sign_typed_data_rejects_a_foreign_domain_chain_id() {
        let (env, host, addr) = connected_env();
        for method in ["eth_signTypedData_v4", "eth_signTypedData_v3", "eth_signTypedData"] {
            for wrong in [json!(137), json!("137"), json!("0x89"), json!("bogus")] {
                // Both the object and the JSON-string spelling of params[1].
                for td in [typed_data(Some(wrong.clone())), json!(typed_data(Some(wrong.clone())).to_string())] {
                    let err = request(&env, &json!({
                        "origin": host, "query": { "method": method, "params": [addr, td] },
                    })).unwrap_err();
                    assert_eq!(err.code, -32602, "{method} chainId {wrong}: {}", err.message);
                    assert!(err.message.contains("must match the active chainId"), "{}", err.message);
                }
            }
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");
    }

    /// The active chain (as number, decimal string or hex string) and a
    /// chain-less domain still reach the approval prompt.
    #[test]
    fn sign_typed_data_accepts_the_active_chain_and_chainless_domains() {
        for chain in [Some(json!(1)), Some(json!("1")), Some(json!("0x1")), None] {
            let (env, host, addr) = connected_env();
            let body = json!({
                "origin": host,
                "query": { "method": "eth_signTypedData_v4", "params": [addr, typed_data(chain.clone())] },
            });
            with_pending_request(env, body, |r| {
                assert_eq!(r.kind, "message_sign", "chainId {chain:?}");
            });
        }
    }

    /// The prompt shows only what is signed (undeclared keys dropped), and a
    /// value of the wrong JSON type is refused before any prompt.
    #[test]
    fn sign_typed_data_prompts_with_declared_fields_only() {
        let (env, host, addr) = connected_env();
        let mut bad = typed_data(None);
        bad["message"]["contents"] = json!(7);
        let err = request(&env, &json!({ "origin": host, "query": { "method": "eth_signTypedData_v4", "params": [addr, bad] } })).unwrap_err();
        assert_eq!(err.code, 400, "{}", err.message);
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");

        let mut extra = typed_data(None);
        extra["message"]["amount"] = json!("1000000");
        let body = json!({ "origin": host, "query": { "method": "eth_signTypedData_v4", "params": [addr, extra] } });
        with_pending_request(env, body, |r| {
            let shown: Value = serde_json::from_str(r.value.as_ref().unwrap()["typedData"].as_str().unwrap()).unwrap();
            assert_eq!(shown["message"], json!({ "contents": "hi" }), "{shown}");
        });
    }

    fn add_chain(env: &Env, host: &str, param: Value) -> ApiResult {
        request(env, &json!({ "origin": host, "query": { "method": "wallet_addEthereumChain", "params": [param] } }))
    }

    fn chain_param(chain_id: &str, rpc: &str, decimals: Value) -> Value {
        json!({
            "chainId": chain_id, "chainName": "Some Chain", "rpcUrls": [rpc],
            "nativeCurrency": { "name": "Coin", "symbol": "COIN", "decimals": decimals },
        })
    }

    /// Audit F13: a proposed chain is validated before the user is prompted —
    /// RPC URL through validate_rpc_url, chainId within u64, decimals 0..=36.
    #[test]
    fn add_chain_validates_rpc_chain_id_and_decimals() {
        let (env, host, _addr) = connected_env();
        for bad_rpc in [
            "http://rpc.evil.example",        // plain http to a public host
            "https://10.0.0.1/",              // internal address
            "https://169.254.169.254/latest", // link-local metadata endpoint
            "https://printer.local",          // mDNS
            "ftp://rpc.example",
            "file:///etc/passwd",
        ] {
            let err = add_chain(&env, &host, chain_param("0x2105", bad_rpc, json!(18))).unwrap_err();
            assert_eq!(err.code, -32602, "{bad_rpc}: {}", err.message);
            assert!(err.message.contains("rpcUrls"), "{bad_rpc}: {}", err.message);
        }
        // 2^64 does not fit a u64 chain id.
        let err = add_chain(&env, &host, chain_param("0x10000000000000000", "https://rpc.example", json!(18))).unwrap_err();
        assert_eq!(err.code, -32602, "{}", err.message);
        for bad_decimals in [json!(37), json!(-1), json!(255), json!("18"), json!(1.5)] {
            let err = add_chain(&env, &host, chain_param("0x2105", "https://rpc.example", bad_decimals.clone())).unwrap_err();
            assert_eq!(err.code, -32602, "decimals {bad_decimals}: {}", err.message);
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");

        // A well-formed proposal still raises the add_network approval.
        with_pending_request(env, json!({
            "origin": host,
            "query": { "method": "wallet_addEthereumChain", "params": [chain_param("0x2105", "https://rpc.example", json!(18))] },
        }), |r| {
            assert_eq!(r.kind, "add_network");
            assert_eq!(r.value.as_ref().unwrap()["network"]["ChainId"], "8453");
        });
    }

    /// G14: a dApp-proposed explorer must be https on a public host; it is
    /// refused (-32602) before any prompt.
    #[test]
    fn add_chain_refuses_an_unsafe_explorer() {
        let (env, host, _addr) = connected_env();
        for bad in ["http://explorer.example", "https://192.168.1.1", "https://localhost", "https://scan.local", "javascript:alert(1)"] {
            let mut p = chain_param("0x2105", "https://rpc.example", json!(18));
            p["blockExplorerUrls"] = json!([bad]);
            let err = add_chain(&env, &host, p).unwrap_err();
            assert_eq!(err.code, -32602, "{bad}: {}", err.message);
            assert!(err.message.contains("blockExplorerUrls"), "{bad}: {}", err.message);
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no approval may be raised");
        let mut p = chain_param("0x2105", "https://rpc.example", json!(18));
        p["blockExplorerUrls"] = json!(["https://basescan.org"]);
        with_pending_request(env, json!({ "origin": host, "query": { "method": "wallet_addEthereumChain", "params": [p] } }), |r| {
            assert_eq!(r.value.as_ref().unwrap()["network"]["BlockExplorer"], "https://basescan.org");
        });
    }

    fn chain_id_for(env: &Env, origin: &str) -> ApiResult {
        request(env, &json!({ "origin": origin, "query": { "method": "eth_chainId", "params": [] } }))
    }

    /// G7: a non-loopback http origin is refused (4100) unless the host opted
    /// in; loopback http and https are served.
    #[test]
    fn insecure_origins_are_refused_unless_opted_in() {
        let (env, _host, _addr) = connected_env();
        for bad in ["http://dapp.example", "http://192.168.1.20:3000", "http://10.0.0.2"] {
            let err = chain_id_for(&env, bad).unwrap_err();
            assert_eq!(err.code, 4100, "{bad}: {}", err.message);
            assert!(err.message.contains("Insecure origin"), "{}", err.message);
        }
        for ok in ["http://localhost:3000", "http://127.0.0.1:8080", "http://[::1]:5173", "https://dapp.example"] {
            assert_eq!(chain_id_for(&env, ok).unwrap(), json!("0x1"), "{ok}");
        }
        set_config(&env, &json!({ "AllowInsecureOrigins": true })).unwrap();
        assert_eq!(chain_id_for(&env, "http://192.168.1.20:3000").unwrap(), json!("0x1"));
        assert_eq!(get_config(&env).unwrap()["AllowInsecureOrigins"], true);
        // The injected provider is told too.
        let script = injection_script(&env, &json!({ "Name": "W", "Rdns": "x.w", "Uuid": "u", "Bridge": "b" })).unwrap();
        assert!(script["script"].as_str().unwrap().contains("\"allowInsecureOrigins\":true"));
        set_config(&env, &json!({ "AllowInsecureOrigins": false })).unwrap();
        assert_eq!(chain_id_for(&env, "http://192.168.1.20:3000").unwrap_err().code, 4100);
        assert!(set_config(&env, &json!({ "AllowInsecureOrigins": "yes" })).is_err());
    }

    /// G6: an origin on the phishing denylist (MetaMask format) is refused
    /// with 4100 for every method, before any prompt; the whitelist wins.
    #[test]
    fn phishing_origins_are_refused_before_any_prompt() {
        let (env, _host, _addr) = connected_env();
        set_phishing_list(&env, &json!({ "List": {
            "version": 2, "tolerance": 1,
            "blacklist": ["evil.example", "dapp.example"],
            "whitelist": ["metamask.io", "safe.dapp.example"],
            "fuzzylist": ["metamask.io"],
        } })).unwrap();
        // dapp.example is connected, and now listed: even eth_accounts is refused.
        for origin in ["https://dapp.example", "https://evil.example", "https://login.evil.example", "https://metamask.money"] {
            for method in ["eth_requestAccounts", "eth_accounts", "eth_chainId", "personal_sign", "wallet_requestPermissions"] {
                let err = request(&env, &json!({ "origin": origin, "query": { "method": method, "params": [] } })).unwrap_err();
                assert_eq!(err.code, 4100, "{origin} {method}: {}", err.message);
                assert!(err.message.contains("phishing"), "{}", err.message);
            }
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no prompt may be raised");
        // Whitelist overrides the blacklisted parent; unlisted sites work.
        assert_eq!(chain_id_for(&env, "https://safe.dapp.example").unwrap(), json!("0x1"));
        assert_eq!(chain_id_for(&env, "https://metamask.io").unwrap(), json!("0x1"));
        assert_eq!(chain_id_for(&env, "https://unrelated.example").unwrap(), json!("0x1"));
        let c = check_origin(&env, &json!({ "Origin": "https://www.evil.example/login" })).unwrap();
        assert_eq!(c["classification"], "phishing");
        assert_eq!(c["phishing"]["match"], "evil.example");
        assert_eq!(c["allowed"], false);
        assert_eq!(phishing_list_status(&env).unwrap()["blocklist"], 2);
        // Clearing the list lifts the block.
        set_phishing_list(&env, &json!({ "List": null })).unwrap();
        assert_eq!(chain_id_for(&env, "https://evil.example").unwrap(), json!("0x1"));
    }

    /// G6: the connect prompt carries the full / decoded origin, the
    /// classification, its warnings and the disclosure.
    #[test]
    fn connect_value_carries_origin_classification_and_disclosure() {
        let (env, _host, _addr) = connected_env();
        let v = build_connect_value(&env, "https://app.uniswap.org", "eth_requestAccounts", "evm", &[]);
        assert_eq!(v["origin"], "https://app.uniswap.org");
        assert_eq!(v["originClassification"], "trusted");
        assert_eq!(v["originTrusted"], true);
        assert_eq!(v["knownName"], "Uniswap");
        assert_eq!(v["disclosure"]["accountRead"], true);
        assert_eq!(v["disclosure"]["requestTransactions"], true);
        assert!(v["disclosure"]["text"].as_str().unwrap().contains("approve transactions"));

        let v = build_connect_value(&env, "https://xn--80ak6aa92e.com", "eth_requestAccounts", "evm", &[]);
        assert_eq!(v["originUnicode"], "https://аррӏе.com");
        assert_eq!(v["originClassification"], "unknown");
        let codes: Vec<&str> = v["originWarnings"].as_array().unwrap().iter().map(|w| w["code"].as_str().unwrap()).collect();
        assert!(codes.contains(&"punycode") && codes.contains(&"confusable_script"), "{codes:?}");

        let v = build_connect_value(&env, "https://app-uniswap.org", "eth_requestAccounts", "evm", &[]);
        assert_eq!(v["originClassification"], "lookalike");
        assert_eq!(v["originTrusted"], false);
        assert_eq!(v["lookalikeOf"]["origin"], "https://app.uniswap.org");
        assert!(v.get("knownName").is_none());
    }

    /// Audit F13: "already registered" must find networks stored under their
    /// real (`net-…`) id, not only a literal `evm.N` id.
    #[test]
    fn add_chain_is_a_noop_for_a_network_stored_under_its_net_id() {
        let (env, host, _addr) = connected_env();
        let polygon = crate::models::network::Network { kind: "evm".into(), chain_id: "137".into(), ..Default::default() };
        crate::models::network::save(&env, &polygon).unwrap();
        assert!(!crate::models::network::by_id_opt(&env, "evm.137"), "stored under its net- id");

        // Returns null straight away — no approval is raised (it would park).
        let out = add_chain(&env, &host, chain_param("0x89", "https://rpc.example", json!(18))).unwrap();
        assert!(out.is_null());
        assert!(crate::models::request::list(&env).unwrap().is_empty());
    }

    /// Audit F14: non-ASCII input must be rejected, not panic on a char boundary.
    #[test]
    fn decode_hex_0x_rejects_non_ascii_without_panicking() {
        assert_eq!(decode_hex_0x("0x00ff"), Some(vec![0x00, 0xff]));
        assert_eq!(decode_hex_0x("00FF"), Some(vec![0x00, 0xff]));
        assert_eq!(decode_hex_0x("0x"), Some(vec![]));
        assert_eq!(decode_hex_0x("0x0"), None);
        assert_eq!(decode_hex_0x("zz"), None);
        assert_eq!(decode_hex_0x("+f"), None);
        // Even byte lengths that used to slice through a multi-byte character.
        for evil in ["0x\u{e9}", "a\u{e9}1", "\u{20ac}1", "0x\u{1f600}", "0xab\u{e9}"] {
            assert_eq!(decode_hex_0x(evil), None, "{evil:?}");
        }
    }

    /// The same input through the provider entry points that feed it.
    #[test]
    fn hex_params_with_multibyte_utf8_are_errors_not_panics() {
        let (env, host, _addr) = connected_env();
        for (method, params) in [
            ("web3_sha3", json!(["0x\u{e9}"])),
            ("personal_sign", json!(["0x\u{20ac}1"])),
            ("personal_ecRecover", json!(["0x\u{e9}", "0x00"])),
            ("personal_ecRecover", json!(["0x00", "\u{1f600}"])),
        ] {
            let err = request(&env, &json!({ "origin": host, "query": { "method": method, "params": params } })).unwrap_err();
            assert_eq!(err.code, 400, "{method}: {}", err.message);
        }
    }

    /// G12: the MetaMask encryption methods (which name the user's address)
    /// and the other wallet-only methods are answered 4200 and never reach the
    /// RPC node: a listening mock node sees no connection at all.
    #[test]
    fn wallet_only_methods_are_refused_without_contacting_the_node() {
        let (env, host, addr) = connected_env();
        let node = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        node.set_nonblocking(true).unwrap();
        let rpc = format!("http://{}", node.local_addr().unwrap());
        for (method, params) in [
            ("eth_decrypt", json!(["0x7b7d", addr])),
            ("eth_getEncryptionPublicKey", json!([addr])),
            ("ETH_GETENCRYPTIONPUBLICKEY", json!([addr])),
            ("eth_signTypedData_v1", json!([[], addr])),
            ("eth_signTypedData_v2", json!([addr, {}])),
            ("eth_requestaccounts", json!([])),
            ("solana_signAllTransactions", json!([{ "transactions": [] }])),
            ("solana_signIn", json!([{}])),
            ("mpurse_unknown", json!([])),
            ("snap_getBip32Entropy", json!([])),
            ("metamask_getProviderState", json!([])),
        ] {
            let err = request(&env, &json!({
                "origin": host, "RPC": rpc, "query": { "method": method, "params": params },
            })).unwrap_err();
            assert_eq!(err.code, 4200, "{method}: {}", err.message);
        }
        match node.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("a refused method reached the RPC node: {other:?}"),
        }
        // The node is reachable: a read method does get there.
        let env = std::sync::Arc::new(env);
        let reader = {
            let (env, host, rpc) = (env.clone(), host.clone(), rpc.clone());
            std::thread::spawn(move || {
                request(&env, &json!({ "origin": host, "RPC": rpc, "query": { "method": "eth_blockNumber", "params": [] } }))
            })
        };
        node.set_nonblocking(false).unwrap();
        let (conn, _) = node.accept().expect("eth_blockNumber is relayed");
        drop(conn);
        let _ = reader.join();
    }

    fn personal_sign_text(host: &str, text: &str) -> Value {
        let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
        json!({ "origin": host, "query": { "method": "personal_sign", "params": [format!("0x{hex}")] } })
    }

    fn siwe_message(domain: &str, uri: &str, address: &str, chain: u64, extra: &str) -> String {
        format!(
            "{domain} wants you to sign in with your Ethereum account:\n{address}\n\nSign in.\n\nURI: {uri}\nVersion: 1\nChain ID: {chain}\nNonce: 32891756\nIssued At: 2021-09-30T16:25:24Z{extra}"
        )
    }

    /// G2 (WSR-PERM-001): a SIWE message for another site is refused before
    /// any prompt, by its domain or by its URI.
    #[test]
    fn personal_sign_refuses_siwe_for_another_origin() {
        let (env, host, addr) = connected_env();
        for msg in [
            siwe_message("evil.example", "https://evil.example/login", &addr, 1, ""),
            siwe_message("dapp.example.evil.example", "https://dapp.example/", &addr, 1, ""),
            siwe_message("dapp.example", "https://evil.example/login", &addr, 1, ""),
            siwe_message("http://dapp.example", "https://dapp.example/", &addr, 1, ""),
        ] {
            let err = request(&env, &personal_sign_text(&host, &msg)).unwrap_err();
            assert_eq!(err.code, 4100, "{msg}: {}", err.message);
            assert!(err.message.contains("https://dapp.example"), "{}", err.message);
        }
        assert!(crate::models::request::list(&env).unwrap().is_empty(), "no prompt may be raised");
    }

    /// A SIWE message for this origin prompts, flagged and parsed, with the
    /// address / chain / expiry warnings; a plain message is not SIWE.
    #[test]
    fn personal_sign_annotates_siwe_and_leaves_plain_messages_alone() {
        let (env, host, addr) = connected_env();
        let other = "0x2222222222222222222222222222222222222222";
        let msg = siwe_message("dapp.example", "https://dapp.example/login", other, 137, "\nExpiration Time: 2021-09-30T17:25:24Z");
        with_pending_request(env, personal_sign_text(&host, &msg), |r| {
            let v = r.value.as_ref().unwrap();
            assert_eq!(v["isSiwe"], true, "{v}");
            assert_eq!(v["siweFields"]["domain"], "dapp.example");
            assert_eq!(v["siweFields"]["uri"], "https://dapp.example/login");
            assert_eq!(v["siweFields"]["chainid"], "137");
            assert_eq!(v["siweFields"]["expirationtime"], "2021-09-30T17:25:24Z");
            let codes: Vec<&str> = v["warnings"].as_array().unwrap().iter().map(|w| w["code"].as_str().unwrap()).collect();
            assert_eq!(codes, ["siwe_address_mismatch", "siwe_chain_mismatch", "siwe_expired"]);
            assert_eq!(v["messageText"], msg.as_str());
        });

        let (env, host, addr2) = connected_env();
        assert_eq!(addr, addr2);
        with_pending_request(env, personal_sign_text(&host, "Hello, dapp.example!"), |r| {
            let v = r.value.as_ref().unwrap();
            assert!(v.get("isSiwe").is_none() && v.get("siweFields").is_none() && v.get("warnings").is_none(), "{v}");
        });
    }

    /// G3: a Permit2 allowance gets its summary and unlimited-amount warning.
    #[test]
    fn sign_typed_data_summarises_permit2() {
        let (env, host, addr) = connected_env();
        let td = json!({
            "types": {
                "EIP712Domain": [{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "PermitSingle": [{"name":"details","type":"PermitDetails"},{"name":"spender","type":"address"},{"name":"sigDeadline","type":"uint256"}],
                "PermitDetails": [{"name":"token","type":"address"},{"name":"amount","type":"uint160"},{"name":"expiration","type":"uint48"},{"name":"nonce","type":"uint48"}]
            },
            "primaryType": "PermitSingle",
            "domain": {"name":"Permit2","chainId":1,"verifyingContract":crate::eip712_summary::PERMIT2},
            "message": {
                "details": {"token":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","amount":"1461501637330902918203684832716283019655932542975","expiration":"4102444800","nonce":0},
                "spender": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                "sigDeadline": "4102444800"
            }
        });
        let body = json!({ "origin": host, "query": { "method": "eth_signTypedData_v4", "params": [addr, td] } });
        with_pending_request(env, body, |r| {
            let v = r.value.as_ref().unwrap();
            let s = &v["typedDataSummary"];
            assert_eq!(s["protocol"], "permit2_permit_single", "{v}");
            assert_eq!(s["tokens"][0]["symbol"], "USDC");
            assert_eq!(s["tokens"][0]["unlimited"], true);
            assert_eq!(s["spenderLabel"], "Uniswap: Universal Router");
            let codes: Vec<&str> = v["warnings"].as_array().unwrap().iter().map(|w| w["code"].as_str().unwrap()).collect();
            assert!(codes.contains(&"eip712_unlimited_amount"), "{codes:?}");
        });
    }

    #[test]
    fn revoke_requires_an_object_param() {
        let (env, host, _addr) = connected_env();
        let err = request(&env, &json!({
            "origin": host, "query": { "method": "wallet_revokePermissions", "params": [] },
        })).unwrap_err();
        assert_eq!(err.code, 400);
    }
}

/// The webview provider shim, with the config placeholder the Go side rewrites.
const PROVIDER_JS: &str = include_str!("../web3/provider.js");
const CONFIG_PLACEHOLDER: &str = "__LIBWALLET_CONFIG__";

/// `Web3:injectionScript` {Name, Rdns, Uuid, Icon?, Bridge, Host?} — build the
/// JS blob the host runs inside a webview to expose libwallet as an EIP-6963 /
/// window.solana / window.mpurse provider. Substitutes `__LIBWALLET_CONFIG__`
/// with the per-install config, pre-seeding `initialChainId` from the current
/// EVM network so the provider can answer `eth_chainId` on first paint.
pub fn injection_script(env: &Env, params: &Value) -> ApiResult {
    let req = |k: &str| -> Result<String, ApiError> {
        params
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| ApiError::new(400, format!("{k} is required")))
    };
    let name = req("Name")?;
    let rdns = req("Rdns")?;
    let uuid = req("Uuid")?;
    let bridge = req("Bridge")?;
    let icon = params.get("Icon").and_then(Value::as_str).unwrap_or("");

    let mut cfg = json!({
        "name": name,
        "rdns": rdns,
        "uuid": uuid,
        "icon": icon,
        "bridge": bridge,
    });

    // Initial state — lets the provider answer eth_chainId synchronously on
    // first paint. Best-effort: on any failure we omit it (Go does the same).
    if let Ok(Some(n)) = crate::models::network::fetch(env, "@") {
        if n.kind == "evm" {
            if let Ok(chain) = n.chain_id.parse::<u128>() {
                cfg["initialChainId"] = json!(format!("0x{chain:x}"));
                cfg["initialNetworkVersion"] = json!(n.chain_id);
            }
        }
    }

    // provider.js stays out of non-secure contexts unless the host opted in to
    // insecure origins (which Web3:request then accepts too).
    if crate::origin::allow_insecure(env) {
        cfg["allowInsecureOrigins"] = json!(true);
    }

    // `Host`/`initialAccounts` pre-seeding depends on the connected-site
    // permission store (Web3:request), ported alongside that endpoint.

    let cfg_json = serde_json::to_string(&cfg).map_err(ApiError::internal)?;
    let script = PROVIDER_JS.replace(CONFIG_PLACEHOLDER, &cfg_json);
    Ok(json!({ "script": script }))
}

/// `Web3:checkOrigin {Origin}` — classify an origin (or URL) without a
/// request: `origin`, `originUnicode`, `host`, `hostUnicode`, `classification`
/// (`trusted` / `unknown` / `lookalike` / `phishing`), `knownName`,
/// `lookalikeOf`, `phishing {type, match}`, `secureContext`, `warnings`. For a
/// host to check a page before loading it.
pub fn check_origin(env: &Env, params: &Value) -> ApiResult {
    let raw = params.get("Origin").or_else(|| params.get("origin")).and_then(Value::as_str).unwrap_or("");
    let mut a = crate::origin::analyze(env, raw).ok_or_else(|| ApiError::new(400, "Origin must be scheme://host[:port] or a URL"))?;
    if let Some(o) = crate::origin::Origin::parse(raw) {
        a["allowed"] = json!(crate::origin::insecure_refusal(env, &o).is_none() && a["classification"] != "phishing");
    }
    Ok(a)
}

/// `Web3:setPhishingList {List}` — load or replace the phishing denylist with
/// a MetaMask `eth-phishing-detect` config (`blacklist`, `whitelist`,
/// `fuzzylist`, `tolerance`, `version`); `List: null` clears it. Persisted.
/// Returns the list's status (entry counts).
pub fn set_phishing_list(env: &Env, params: &Value) -> ApiResult {
    let list = params.get("List").ok_or_else(|| ApiError::new(400, "List is required (an eth-phishing-detect config object, or null)"))?;
    crate::origin::set_phishing_list(env, list).map_err(|e| ApiError::new(400, e))
}

/// `Web3:phishingListStatus` — `{loaded, version, blocklist, allowlist,
/// fuzzylist, tolerance, skippedPathEntries}`.
pub fn phishing_list_status(env: &Env) -> ApiResult {
    Ok(crate::origin::phishing_status(env))
}

fn trusted_json(list: &[crate::origin::TrustedDapp]) -> Value {
    Value::Array(list.iter().map(|t| json!({ "origin": t.origin, "name": t.name })).collect())
}

/// `Web3:setTrustedOrigins {Origins: [{Origin, Name}], Replace?}` — extend
/// (default) or replace the embedded trusted-dApp list. Origins must be
/// https and are matched exactly. `Origins: []` without `Replace` restores the
/// embedded list. Returns the effective list.
pub fn set_trusted_origins(env: &Env, params: &Value) -> ApiResult {
    let origins = params.get("Origins").ok_or_else(|| ApiError::new(400, "Origins is required"))?;
    let replace = params.get("Replace").and_then(Value::as_bool).unwrap_or(false);
    let list = crate::origin::set_trusted(env, origins, replace).map_err(|e| ApiError::new(400, e))?;
    Ok(trusted_json(&list))
}

/// `Web3:trustedOrigins` — the effective trusted list `[{origin, name}]`.
pub fn trusted_origins(env: &Env) -> ApiResult {
    Ok(trusted_json(&crate::origin::trusted_list(env)))
}

/// `Web3:setConfig {AllowInsecureOrigins?}` / `Web3:getConfig` — provider
/// settings. `AllowInsecureOrigins` (default false) lets non-loopback
/// `http://` origins use the provider (LAN development); it also makes the
/// next `Web3:injectionScript` install in non-secure contexts.
pub fn set_config(env: &Env, params: &Value) -> ApiResult {
    if let Some(v) = params.get("AllowInsecureOrigins") {
        let on = v.as_bool().ok_or_else(|| ApiError::new(400, "AllowInsecureOrigins must be a boolean"))?;
        crate::origin::set_allow_insecure(env, on).map_err(ApiError::internal)?;
    }
    get_config(env)
}

pub fn get_config(env: &Env) -> ApiResult {
    Ok(json!({ "AllowInsecureOrigins": crate::origin::allow_insecure(env) }))
}
