//! WalletConnect FFI endpoints (wltwc api). The relay connection lives in the
//! Env (persistent across requests); these endpoints drive the [`WcManager`]
//! stored there.

use std::sync::Arc;

use serde_json::Value;

use crate::Env;

use super::{ApiError, ApiResult};

/// `WalletConnect:start` {ProjectId?, RelayUrl?, RotateClientId?,
/// PingIntervalSecs?, PingTimeoutSecs?} — connect to
/// the relay and start the reader thread. Errors if already started. When the
/// relay drops the connection it is re-established (fresh auth token, topics
/// resubscribed) with backoff until `WalletConnect:stop`; `wc:connection`
/// events report it (see [`crate::Env::wc_start_with_dialer`]).
///
/// - `ProjectId` (WalletConnect Cloud project id; `ProjectID` also accepted):
///   the connection authenticates as the relay requires — `projectId` plus an
///   `auth` JWT signed by the wallet's persistent relay client key.
/// - `RelayUrl` (`RelayURL` also accepted): `wss://` (TLS, certificate and
///   host verified) or `ws://` (local and test relays). Defaults to the
///   public relay, which needs a `ProjectId`. Without a `ProjectId` the URL is
///   dialled bare, for relays that do not authenticate.
/// - `RotateClientId`: replace the relay client key first, so the relay sees
///   a new client id (see [`crate::wcmanager::relay_client_key`]).
/// - `PingIntervalSecs` (default 30): send a WebSocket ping this often; 0
///   turns keepalive and idle detection off. At most 3600.
/// - `PingTimeoutSecs` (default twice the interval): a connection that
///   receives nothing at all (no pong, no frame) for this long is treated
///   as dropped and reconnected, which catches a half-open connection that
///   never reports an error. Must be above the interval, at most 7200.
///
/// Returns `{started, relayUrl, clientId}`; `clientId` (the relay `did:key`)
/// is null for an unauthenticated connection.
pub fn start(env: &Arc<Env>, params: &Value) -> ApiResult {
    let str_param = |a: &str, b: &str| -> Result<Option<&str>, ApiError> {
        match params.get(a).or_else(|| params.get(b)) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.is_empty() => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(ApiError::new(400, format!("{a} must be a string"))),
        }
    };
    let project_id = str_param("ProjectId", "ProjectID")?;
    let relay_url = str_param("RelayUrl", "RelayURL")?;
    let rotate = params.get("RotateClientId").and_then(Value::as_bool).unwrap_or(false);
    let keepalive = keepalive_param(params)?;
    if relay_url.is_none() && project_id.is_none() {
        return Err(ApiError::new(400, "ProjectId required for the public relay (or give a RelayUrl)"));
    }
    let base = relay_url.unwrap_or(crate::walletconnect::DEFAULT_RELAY_URL);
    crate::walletconnect::parse_relay_url(base).map_err(|e| ApiError::new(400, e.to_string()))?;
    if env.wc_manager().is_some() {
        return Err(ApiError::new(400, "walletconnect already started"));
    }
    let auth = match project_id {
        Some(pid) => {
            crate::walletconnect::validate_project_id(pid).map_err(|e| ApiError::new(400, e.to_string()))?;
            let key = if rotate {
                crate::wcmanager::rotate_relay_client_key(env)
            } else {
                crate::wcmanager::relay_client_key(env)
            }
            .map_err(ApiError::internal)?;
            // Checked now, so a bad URL is a 400 rather than a failed dial.
            crate::walletconnect::authenticated_relay_url(base, pid, &key)
                .map_err(|e| ApiError::new(400, e.to_string()))?;
            Some((pid.to_owned(), key))
        }
        None => {
            if rotate {
                crate::wcmanager::rotate_relay_client_key(env).map_err(ApiError::internal)?;
            }
            None
        }
    };
    let client_id = auth.as_ref().map(|(_, key)| crate::walletconnect::relay_client_id(key));
    // The same dialer opens this connection and every reconnection, each with
    // a freshly signed auth token.
    let dialer = crate::walletconnect::relay_dialer(base, auth, None);
    let transport = dialer().map_err(ApiError::internal)?;
    // Sessions that expired while the app was closed lose their connection.
    crate::wcmanager::prune_wc_connections(env).map_err(ApiError::internal)?;
    env.wc_start_with_keepalive(transport, Some(dialer), keepalive).map_err(ApiError::internal)?;
    // Sessions approved earlier (before a restart, or on a previous
    // connection) need their topics subscribed on this connection.
    let resubscribed = match env.wc_manager() {
        Some(mgr) => mgr.lock().unwrap().resubscribe_active(env),
        None => Ok(0),
    };
    if let Err(e) = resubscribed {
        env.wc_stop();
        return Err(ApiError::internal(e));
    }
    Ok(serde_json::json!({ "started": true, "relayUrl": base, "clientId": client_id }))
}

/// Longest accepted `PingIntervalSecs`.
const MAX_PING_INTERVAL_SECS: u64 = 3600;

/// `PingIntervalSecs` / `PingTimeoutSecs` of `WalletConnect:start`.
fn keepalive_param(params: &Value) -> Result<crate::walletconnect::KeepaliveConfig, ApiError> {
    use crate::walletconnect::{KeepaliveConfig, DEFAULT_PING_INTERVAL};
    let secs = |name: &str| -> Result<Option<u64>, ApiError> {
        match params.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| ApiError::new(400, format!("{name} must be a non-negative integer"))),
        }
    };
    let interval = secs("PingIntervalSecs")?.unwrap_or(DEFAULT_PING_INTERVAL.as_secs());
    let timeout = secs("PingTimeoutSecs")?;
    if interval == 0 {
        return Ok(KeepaliveConfig::disabled());
    }
    if interval > MAX_PING_INTERVAL_SECS {
        return Err(ApiError::new(400, format!("PingIntervalSecs must be at most {MAX_PING_INTERVAL_SECS}")));
    }
    if let Some(t) = timeout {
        if t <= interval || t > 2 * MAX_PING_INTERVAL_SECS {
            return Err(ApiError::new(
                400,
                format!("PingTimeoutSecs must be above PingIntervalSecs and at most {}", 2 * MAX_PING_INTERVAL_SECS),
            ));
        }
    }
    let d = std::time::Duration::from_secs;
    Ok(KeepaliveConfig::new(d(interval), timeout.map(d)))
}

/// `WalletConnect:stop` — disconnect the relay and stop the reader, cancelling
/// any reconnection in progress.
pub fn stop(env: &Env) -> ApiResult {
    env.wc_stop();
    Ok(serde_json::json!({ "stopped": true }))
}

fn manager(env: &Env) -> Result<std::sync::Arc<std::sync::Mutex<crate::wcmanager::WcManager<Box<dyn crate::walletconnect::RelayTransport + Send>>>>, ApiError> {
    env.wc_manager().ok_or_else(|| ApiError::new(400, "walletconnect not started"))
}

/// `WalletConnect:pair` {Uri} — pair with a dApp from its `wc:` URI.
pub fn pair(env: &Env, params: &Value) -> ApiResult {
    let uri = params.get("Uri").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Uri required"))?;
    let mgr = manager(env)?;
    let topic = mgr.lock().unwrap().pair(env, uri).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "pairingTopic": topic }))
}

/// `WalletConnect:approveSession` {PairingTopic, ProposalId, Proposal, Accounts,
/// Methods?, Events?} — settle a pending proposal.
pub fn approve_session(env: &Env, params: &Value) -> ApiResult {
    let pairing = params.get("PairingTopic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "PairingTopic required"))?;
    let id = params.get("ProposalId").and_then(Value::as_i64).ok_or_else(|| ApiError::new(400, "ProposalId required"))?;
    let proposal = params.get("Proposal").ok_or_else(|| ApiError::new(400, "Proposal required"))?;
    let strs = |k: &str| -> Vec<String> {
        params.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    };
    let mgr = manager(env)?;
    let topic = mgr
        .lock()
        .unwrap()
        .approve(env, pairing, id, proposal, &strs("Accounts"), &strs("Methods"), &strs("Events"))
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "sessionTopic": topic }))
}

/// `WalletConnect:respond` {Topic, Id, Result} — publish a JSON-RPC result for a
/// session request.
pub fn respond(env: &Env, params: &Value) -> ApiResult {
    let topic = params.get("Topic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Topic required"))?;
    let id = params.get("Id").and_then(Value::as_i64).ok_or_else(|| ApiError::new(400, "Id required"))?;
    let result = params.get("Result").cloned().unwrap_or(Value::Null);
    let mgr = manager(env)?;
    mgr.lock().unwrap().respond(env, topic, id, result).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "responded": true }))
}

/// `WalletConnect:rejectSession` {PairingTopic, Code?, Message?} — reject a
/// pending proposal.
pub fn reject_session(env: &Env, params: &Value) -> ApiResult {
    let pairing = params.get("PairingTopic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "PairingTopic required"))?;
    let code = params.get("Code").and_then(Value::as_i64).unwrap_or(0);
    let message = params.get("Message").and_then(Value::as_str).unwrap_or("");
    let mgr = manager(env)?;
    mgr.lock().unwrap().reject(env, pairing, code, message).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "rejected": true }))
}

/// `WalletConnect:respondError` {Topic, Id, Code?, Message?} — publish a JSON-RPC
/// error for a session request.
pub fn respond_error(env: &Env, params: &Value) -> ApiResult {
    // Match Go's `wcRespondError` (wltwc/api.go): all fields are deserialized
    // case-insensitively and NONE is validated in the handler. The topic is
    // checked first by the manager (RespondSessionError -> session lookup),
    // which yields "unknown topic" for an inactive session. So the Id must not
    // be rejected before the topic is looked up — Go defaults a missing ID to 0.
    // (The Dart client sends the key as "ID", not "Id".)
    let topic = params.get("Topic").and_then(Value::as_str)
        .or_else(|| params.get("topic").and_then(Value::as_str))
        .unwrap_or("");
    let id = params.get("ID").or_else(|| params.get("Id")).or_else(|| params.get("id"))
        .and_then(Value::as_i64).unwrap_or(0);
    let code = params.get("Code").and_then(Value::as_i64).unwrap_or(0);
    let message = params.get("Message").and_then(Value::as_str).unwrap_or("");
    // Validate the topic against the session store first — this works even when
    // WalletConnect hasn't been started (no live relay), matching Go's
    // RespondSessionError, which yields "unknown topic" for an unknown/inactive
    // session regardless of connection state. Without this, an unknown topic on
    // a not-started client would surface "walletconnect not started" instead.
    if crate::models::wc_session::fetch_by_topic(env, topic)
        .map_err(ApiError::internal)?
        .is_none()
    {
        return Err(ApiError::new(400, "unknown topic"));
    }
    let mgr = manager(env)?;
    mgr.lock().unwrap().respond_error(env, topic, id, code, message).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "responded": true }))
}

/// `WalletConnect:emitEvent` {Topic, Name, Data?, ChainID?} — push a
/// `wc_sessionEvent` (chainChanged / accountsChanged).
pub fn emit_event(env: &Env, params: &Value) -> ApiResult {
    let topic = params.get("Topic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Topic required"))?;
    let name = params.get("Name").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Name required"))?;
    let data = params.get("Data").cloned().unwrap_or(Value::Null);
    let chain = params.get("ChainID").and_then(Value::as_str).unwrap_or("");
    let mgr = manager(env)?;
    mgr.lock().unwrap().emit_event(env, topic, name, data, chain).map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "emitted": true }))
}

/// `WalletConnect:disconnect` {Topic} — tear down a session (sends
/// `wc_sessionDelete`, marks it disconnected locally, deletes its `wc:<topic>`
/// connection and rejects any prompt still open for it). This is the user's
/// revoke: it works even when the relay is not started (the peer is then not
/// told, but the wallet stops answering the session).
pub fn disconnect(env: &Env, params: &Value) -> ApiResult {
    let topic = params.get("Topic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Topic required"))?;
    match env.wc_manager() {
        Some(mgr) => mgr.lock().unwrap().disconnect(env, topic).map_err(ApiError::internal)?,
        None => {
            let s = crate::models::wc_session::fetch_by_topic(env, topic)
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(400, "unknown topic"))?;
            crate::models::wc_session::set_state(env, &s.id, "disconnected").map_err(ApiError::internal)?;
            crate::wcmanager::revoke_wc_connections(env, topic).map_err(ApiError::internal)?;
        }
    }
    Ok(serde_json::json!({ "disconnected": true }))
}

/// `WalletConnect:handle` {Topic, Id} — answer a `wc_sessionRequest` (as
/// announced by a `wc_session_request` event) through the SAME approval
/// pipeline as `Web3:request`, with the synthetic origin `wc:<Topic>`:
///
/// - the request is the one libwallet received and queued (the host names it
///   by topic + id; it cannot supply the method or params);
/// - the session must be active and unexpired, and its `wc:<Topic>` connection
///   must still exist (deleting it through `Web3/Connection` is a revoke: the
///   peer gets 4100 and the session is disconnected);
/// - every privileged method raises the usual `request` prompt, and methods
///   `Web3:request` refuses (`eth_sign`, node-management, …) are refused here;
/// - the result or error is published to the peer before this returns.
///
/// Blocks while the user decides, like `Web3:request`. Returns
/// `{responded: true, result}`; a refusal returns the error (the peer has
/// already been answered with it).
pub fn handle(env: &Env, params: &Value) -> ApiResult {
    let topic = params.get("Topic").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Topic required"))?;
    let id = params
        .get("Id")
        .or_else(|| params.get("ID"))
        .and_then(Value::as_i64)
        .ok_or_else(|| ApiError::new(400, "Id required"))?;
    let mgr = manager(env)?;
    handle_with(env, &mgr, topic, id)
}

/// Connect-type methods: over WalletConnect the accounts are granted by
/// approving the session, so a request cannot widen them.
const WC_CONNECT_METHODS: &[&str] = &["wallet_requestPermissions", "solana_connect", "solana_requestAccounts"];

/// [`handle`] over any relay transport (the endpoint uses the Env's manager;
/// tests use a mock relay). The manager lock is NOT held while the user
/// decides.
pub(crate) fn handle_with<T: crate::walletconnect::RelayTransport>(
    env: &Env,
    mgr: &std::sync::Mutex<crate::wcmanager::WcManager<T>>,
    topic: &str,
    id: i64,
) -> ApiResult {
    let origin = crate::wcmanager::wc_origin(topic);
    let (session, req) = {
        let mut m = mgr.lock().unwrap();
        let session = m
            .live_session(env, topic)
            .map_err(|e| ApiError::new(4100, format!("WalletConnect session not active: {e}")))?;
        let req = m
            .take_request(topic, id)
            .ok_or_else(|| ApiError::new(400, "no such pending WalletConnect request on this session"))?;
        let connected = crate::models::connected_site::for_host(env, &origin).map_err(ApiError::internal)?;
        if connected.is_empty() {
            // The user revoked the connection (or the session approved no
            // account the wallet holds): refuse, and end the session.
            let msg = "Unauthorized: this WalletConnect session has no connected account (revoked)";
            let _ = m.respond_error(env, topic, id, 4100, msg);
            let _ = m.disconnect(env, topic);
            return Err(ApiError::new(4100, msg));
        }
        (session, req)
    };

    let outcome = route(env, &origin, &session, &req);

    let mut m = mgr.lock().unwrap();
    match outcome {
        Ok(result) => {
            m.respond(env, topic, id, result.clone()).map_err(ApiError::internal)?;
            Ok(serde_json::json!({ "responded": true, "result": result }))
        }
        Err(e) => {
            let (code, message) = peer_error(&e);
            // The session may have been revoked while the prompt was open; the
            // peer then cannot be answered, which is fine.
            let _ = m.respond_error(env, topic, id, code, &message);
            Err(e)
        }
    }
}

/// Run one queued WalletConnect request through `Web3:request`'s pipeline.
fn route(
    env: &Env,
    origin: &str,
    session: &crate::models::wc_session::WcSession,
    req: &crate::wcmanager::PendingWcRequest,
) -> ApiResult {
    use crate::walletconnect as wc;
    // The queue only holds requests that passed these at receipt; re-check
    // against the stored session in case it changed since.
    if let Some((code, msg)) = wc::request_violation(&session.namespaces, &req.chain_id, &req.method)
        .or_else(|| wc::request_account_violation(&session.namespaces, &req.chain_id, &req.method, &req.params))
    {
        return Err(ApiError::new(code, msg));
    }
    let method = match req.method.as_str() {
        // The session already granted its accounts: answer with them.
        "eth_requestAccounts" => "eth_accounts",
        m if WC_CONNECT_METHODS.contains(&m) => {
            return Err(ApiError::new(
                4200,
                format!("{m} is not supported over WalletConnect: accounts are granted by approving the session"),
            ))
        }
        m => m,
    };
    // `Web3:request` acts on the wallet's current network; an EVM request for
    // another chain must not be signed, sent or answered against it.
    if let Some(reference) = req.chain_id.strip_prefix("eip155:") {
        let net = crate::models::network::fetch(env, "@")
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(400, "no current network"))?;
        if net.kind != "evm" || net.chain_id != reference {
            return Err(ApiError::new(
                4901,
                format!(
                    "The request is for {} but the wallet's current network is {}; switch networks and retry",
                    req.chain_id, net.name
                ),
            ));
        }
    }
    super::web3::request_for_key(
        env,
        origin,
        &serde_json::json!({ "query": { "method": method, "params": req.params } }),
    )
}

/// The JSON-RPC error the peer gets for a refused request: EIP-1193 user
/// rejection becomes WalletConnect's USER_REJECTED (5000); provider and
/// JSON-RPC codes pass through; the wallet's HTTP-style codes are mapped to
/// JSON-RPC ones.
fn peer_error(e: &ApiError) -> (i64, String) {
    match e.code {
        4001 => (5000, "User rejected.".into()),
        4100 | 4200 | 4900 | 4901 | 4902 | -32700..=-32000 | 5000..=5999 => (e.code, e.message.clone()),
        400 | 404 => (-32602, e.message.clone()),
        _ => (-32603, e.message.clone()),
    }
}

#[cfg(test)]
pub(super) fn peer_error_for_test(e: &ApiError) -> (i64, String) {
    peer_error(e)
}

/// Approval-queue hook: a request raised for a `wc:<topic>` origin gets the
/// dApp's self-reported metadata as `Value.claimedPeer`
/// (`{name, url, icons, verified: false, note}`), for the prompt to show as
/// "claims to be …(unverified)". The request's `Host` stays `wc:<topic>`.
pub(super) fn annotate_request(env: &Env, req: &mut crate::models::request::Request) {
    let Some(peer) = crate::wcmanager::claimed_peer(env, &req.host) else { return };
    match &mut req.value {
        Some(Value::Object(m)) => {
            m.insert("claimedPeer".into(), peer);
        }
        None => req.value = Some(serde_json::json!({ "claimedPeer": peer })),
        // Every Web3 arm builds an object; never reshape anything else.
        Some(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlValue;
    use crate::models::{connected_site, request as request_model, wc_session};
    use crate::walletconnect as wc;
    use crate::wcmanager::{wc_origin, WcManager};
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const ADDR: &str = "0x1111111111111111111111111111111111111111";
    const CLAIMED_URL: &str = "https://app.uniswap.org";

    /// A thread-safe in-memory relay: records what the manager publishes and
    /// feeds it queued inbound frames.
    #[derive(Clone, Default)]
    struct Relay(Arc<Mutex<(Vec<Value>, VecDeque<String>)>>);
    impl Relay {
        fn deliver_rpc(&self, topic: &str, sym: &[u8; 32], rpc: Value) {
            let frame = json!({
                "id": 1, "method": "irn_subscription",
                "params": { "data": { "topic": topic, "message": wc::seal_type0(sym, rpc.to_string().as_bytes()), "tag": 1108 } },
            });
            self.0.lock().unwrap().1.push_back(frame.to_string());
        }
        /// Every message published on `topic`, decrypted under `sym`.
        fn published(&self, topic: &str, sym: &[u8; 32]) -> Vec<Value> {
            self.0
                .lock()
                .unwrap()
                .0
                .iter()
                .filter(|m| m["method"] == "irn_publish" && m["params"]["topic"] == topic)
                .filter_map(|m| wc::open_envelope(Some(sym), None, m["params"]["message"].as_str()?).ok())
                .map(|(pt, _)| serde_json::from_slice(&pt).unwrap())
                .collect()
        }
        /// The reply the peer got for request `id`, if any.
        fn reply(&self, topic: &str, sym: &[u8; 32], id: i64) -> Option<Value> {
            self.published(topic, sym).into_iter().find(|m| m["id"] == id && m.get("method").is_none())
        }
    }
    impl wc::RelayTransport for Relay {
        fn send_text(&mut self, text: &str) -> crate::Result<()> {
            self.0.lock().unwrap().0.push(serde_json::from_str(text).unwrap());
            Ok(())
        }
        fn recv_text(&mut self) -> crate::Result<Option<String>> {
            Ok(self.0.lock().unwrap().1.pop_front())
        }
    }

    struct Fx {
        env: Arc<Env>,
        relay: Relay,
        mgr: Arc<Mutex<WcManager<Relay>>>,
        /// Session topic + symKey.
        topic: String,
        sym: [u8; 32],
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// An env holding one EVM account (current network Ethereum), and an
    /// active WalletConnect session approved for that account on eip155:1 and
    /// eip155:137. The dApp claims to be app.uniswap.org.
    fn fixture(seed: u8) -> Fx {
        let env = Env::init_memory().unwrap();
        super::super::init_models(&env).unwrap();
        env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap();
        env.exec(
            r#"INSERT INTO "Network" ("Id","Type","ChainId","Name","RPC","CurrencySymbol","CurrencyDecimals","BlockExplorer","TestNet","Priority","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#,
            vec![
                SqlValue::Text("evm.1".into()), SqlValue::Text("evm".into()), SqlValue::Text("1".into()),
                SqlValue::Text("Ethereum".into()), SqlValue::Text("http://127.0.0.1:1".into()),
                SqlValue::Text("ETH".into()), SqlValue::Int(18), SqlValue::Text("".into()),
                SqlValue::Int(0), SqlValue::Int(0), SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339()),
            ],
        )
        .unwrap();
        env.set_current("network", "evm.1").unwrap();
        env.exec(
            r#"INSERT INTO "Account" ("Id","Wallet","Name","Index","Type","Curve","Path","Address","URI","Pubkey","Chaincode","IL","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#,
            vec![
                SqlValue::Text("acct-1".into()), SqlValue::Text("wlt-1".into()), SqlValue::Text("A".into()),
                SqlValue::Int(0), SqlValue::Text("ethereum".into()), SqlValue::Text("secp256k1".into()),
                SqlValue::Text("m".into()), SqlValue::Text(ADDR.into()), SqlValue::Text("".into()),
                SqlValue::Text("".into()), SqlValue::Text("".into()), SqlValue::Text("".into()),
                SqlValue::Text(crate::now_rfc3339()), SqlValue::Text(crate::now_rfc3339()),
            ],
        )
        .unwrap();
        let env = Arc::new(env);

        let relay = Relay::default();
        let mut mgr = WcManager::new(relay.clone());
        let pair_sym: [u8; 32] = (0..32).map(|i| seed.wrapping_add(i)).collect::<Vec<u8>>().try_into().unwrap();
        let pair_topic = wc::derive_topic(&pair_sym);
        mgr.pair(&env, &format!("wc:{pair_topic}@2?relay-protocol=irn&symKey={}", hex(&pair_sym))).unwrap();
        let (_dapp_priv, dapp_pub) = wc::new_x25519_keypair();
        relay.deliver_rpc(&pair_topic, &pair_sym, json!({
            "id": 100, "jsonrpc": "2.0", "method": "wc_sessionPropose",
            "params": {
                "proposer": { "publicKey": hex(&dapp_pub), "metadata": {
                    "name": "Uniswap", "url": CLAIMED_URL,
                    "icons": ["https://app.uniswap.org/icon.png", "http://insecure.example/i.png"],
                }},
                "requiredNamespaces": { "eip155": {
                    "chains": ["eip155:1", "eip155:137"],
                    "methods": ["personal_sign", "eth_sendTransaction", "eth_requestAccounts", "eth_sign"],
                    "events": ["chainChanged"],
                }},
            },
        }));
        let (_, inbound) = mgr.pump(&env).unwrap().unwrap();
        let wc::WcInbound::Propose { id, params } = inbound else { panic!("expected a proposal") };
        let accounts = [format!("eip155:1:{ADDR}"), format!("eip155:137:{ADDR}")];
        let topic = mgr.approve(&env, &pair_topic, id, &params, &accounts, &[], &[]).unwrap();
        let row = wc_session::fetch_by_topic(&env, &topic).unwrap().unwrap();
        let sym: [u8; 32] = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &row.sym_key)
            .unwrap()
            .try_into()
            .unwrap();
        Fx { env, relay, mgr: Arc::new(Mutex::new(mgr)), topic, sym }
    }

    impl Fx {
        /// Deliver a `wc_sessionRequest` and let the manager receive it.
        /// Returns whether it was queued for `WalletConnect:handle` (false when
        /// the manager answered or dropped it itself).
        fn receive(&self, id: i64, chain: &str, method: &str, params: Value) -> bool {
            self.relay.deliver_rpc(&self.topic, &self.sym, json!({
                "id": id, "jsonrpc": "2.0", "method": "wc_sessionRequest",
                "params": { "request": { "method": method, "params": params }, "chainId": chain },
            }));
            matches!(self.mgr.lock().unwrap().pump(&self.env), Ok(Some(_)))
        }

        fn handle(&self, id: i64) -> ApiResult {
            handle_with(&self.env, &self.mgr, &self.topic, id)
        }

        /// Run `handle(id)` on another thread (it blocks on the prompt).
        fn handle_async(&self, id: i64) -> std::thread::JoinHandle<ApiResult> {
            let (env, mgr, topic) = (self.env.clone(), self.mgr.clone(), self.topic.clone());
            std::thread::spawn(move || handle_with(&env, &mgr, &topic, id))
        }

        /// Wait for the approval prompt raised for this session.
        fn wait_prompt(&self) -> crate::models::request::Request {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let ids = request_model::pending_ids_for_host(&self.env, &wc_origin(&self.topic)).unwrap();
                if let Some(id) = ids.into_iter().find(|id| self.env.request_pending(id)) {
                    return request_model::fetch(&self.env, &id).unwrap().unwrap();
                }
                assert!(Instant::now() < deadline, "no approval prompt was raised");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn connected(&self) -> Vec<connected_site::ConnectedSite> {
            connected_site::for_host(&self.env, &wc_origin(&self.topic)).unwrap()
        }

        fn error_code(&self, id: i64) -> Option<i64> {
            self.relay.reply(&self.topic, &self.sym, id).and_then(|r| r["error"]["code"].as_i64())
        }
    }

    fn sign_params() -> Value {
        json!(["0x68656c6c6f", ADDR])
    }

    /// Approval records `wc:<topic>` for the approved account, and a request on
    /// the session reaches the approval queue under that origin, carrying the
    /// claimed metadata as unverified display fields.
    #[test]
    fn approved_session_is_a_wc_origin_connection_and_requests_reach_the_queue() {
        let fx = fixture(1);
        let conn = fx.connected();
        assert_eq!(conn.len(), 1);
        assert_eq!(conn[0].account, "acct-1");
        assert_eq!(conn[0].host, format!("wc:{}", fx.topic));

        assert!(fx.receive(7, "eip155:1", "personal_sign", sign_params()));
        let waiter = fx.handle_async(7);
        let prompt = fx.wait_prompt();
        assert_eq!(prompt.kind, "message_sign");
        assert_eq!(prompt.host, wc_origin(&fx.topic), "the prompt's origin is the session, not the claimed URL");
        let value = prompt.value.unwrap();
        assert_eq!(value["origin"], wc_origin(&fx.topic));
        let peer = &value["claimedPeer"];
        assert_eq!(peer["url"], CLAIMED_URL);
        assert_eq!(peer["name"], "Uniswap");
        assert_eq!(peer["verified"], false);
        assert_eq!(peer["icons"], json!(["https://app.uniswap.org/icon.png"]), "non-https icons dropped");

        super::super::request::reject(&fx.env, &json!({ "Id": prompt.id })).unwrap();
        let err = waiter.join().unwrap().unwrap_err();
        assert_eq!(err.code, 4001);
        assert_eq!(fx.error_code(7), Some(5000), "the peer is told the user rejected");

        // Each request is handled once.
        assert_eq!(fx.handle(7).unwrap_err().code, 400);
    }

    /// A request for a topic that is not an active session, or whose session
    /// expired, is refused and never prompts.
    #[test]
    fn unknown_or_expired_topic_is_refused() {
        let fx = fixture(2);
        let err = handle_with(&fx.env, &fx.mgr, &"ab".repeat(32), 1).unwrap_err();
        assert_eq!(err.code, 4100);
        // An id that was never received on the live session.
        assert_eq!(fx.handle(424242).unwrap_err().code, 400);

        assert!(fx.receive(8, "eip155:1", "personal_sign", sign_params()));
        fx.env
            .exec(
                r#"UPDATE "WalletConnect" SET "Expiry" = ?1 WHERE "Topic" = ?2"#,
                vec![SqlValue::Text("2000-01-01T00:00:00Z".into()), SqlValue::Text(fx.topic.clone())],
            )
            .unwrap();
        assert_eq!(fx.handle(8).unwrap_err().code, 4100);
        assert!(fx.connected().is_empty(), "an expired session keeps no connection");
        assert_eq!(wc_session::fetch_by_topic(&fx.env, &fx.topic).unwrap().unwrap().state, "disconnected");
        assert!(request_model::pending_ids_for_host(&fx.env, &wc_origin(&fx.topic)).unwrap().is_empty());
    }

    /// The user's disconnect deletes the connection, rejects an open prompt,
    /// and later requests are refused.
    #[test]
    fn disconnect_deletes_connection_and_refuses_later_requests() {
        let fx = fixture(3);
        assert!(fx.receive(9, "eip155:1", "personal_sign", sign_params()));
        let waiter = fx.handle_async(9);
        let _prompt = fx.wait_prompt();

        disconnect_via(&fx);
        assert!(fx.connected().is_empty());
        assert_eq!(waiter.join().unwrap().unwrap_err().code, 4001, "the open prompt was rejected by the revoke");

        // Later traffic on the session is not even received, and a stale id
        // cannot be handled.
        assert!(!fx.receive(10, "eip155:1", "personal_sign", sign_params()));
        assert_eq!(fx.handle(10).unwrap_err().code, 4100);
    }

    fn disconnect_via(fx: &Fx) {
        fx.mgr.lock().unwrap().disconnect(&fx.env, &fx.topic).unwrap();
    }

    /// Revoking from the connected-sites screen (`Web3/Connection` DELETE) is
    /// also a revoke: the next request is refused with 4100 and the session
    /// is ended.
    #[test]
    fn connection_delete_revokes_the_session() {
        let fx = fixture(4);
        for c in fx.connected() {
            super::super::web3::connection_route(&fx.env, "DELETE", Some(&c.id), &Value::Null).unwrap();
        }
        assert!(fx.receive(11, "eip155:1", "personal_sign", sign_params()));
        assert_eq!(fx.handle(11).unwrap_err().code, 4100);
        assert_eq!(fx.error_code(11), Some(4100));
        assert_eq!(wc_session::fetch_by_topic(&fx.env, &fx.topic).unwrap().unwrap().state, "disconnected");
        assert!(request_model::pending_ids_for_host(&fx.env, &wc_origin(&fx.topic)).unwrap().is_empty());
    }

    /// The dApp's claimed URL never becomes an origin: it has no connection,
    /// and a WebView origin can never reach the `wc:` key.
    #[test]
    fn claimed_url_is_never_the_origin() {
        let fx = fixture(5);
        let accounts = |origin: &str| {
            super::super::web3::request(&fx.env, &json!({ "origin": origin, "query": { "method": "eth_accounts" } }))
        };
        assert_eq!(accounts(CLAIMED_URL).unwrap(), json!([]));
        assert_eq!(accounts(&format!("wc://{}", fx.topic)).unwrap(), json!([]));
        assert_eq!(accounts(&wc_origin(&fx.topic)).unwrap_err().code, 400, "a wc: origin is not a frame origin");
        assert!(connected_site::for_host(&fx.env, CLAIMED_URL).unwrap().is_empty());

        // Over the session itself, eth_requestAccounts answers the session's
        // account without a new connect prompt.
        assert!(fx.receive(12, "eip155:1", "eth_requestAccounts", json!([])));
        assert_eq!(fx.handle(12).unwrap()["result"], json!([ADDR]));
    }

    /// eth_sign is refused over WalletConnect, whether the manager answers it
    /// (method not approved) or it reaches the Web3 pipeline (4200).
    #[test]
    fn eth_sign_over_walletconnect_is_refused() {
        let fx = fixture(6);
        let queued = fx.receive(13, "eip155:1", "eth_sign", json!([ADDR, "0xdeadbeef"]));
        if queued {
            assert_eq!(fx.handle(13).unwrap_err().code, 4200);
        }
        let reply = fx.relay.reply(&fx.topic, &fx.sym, 13).expect("the peer got an answer");
        assert!(reply.get("result").is_none(), "eth_sign produced a result: {reply}");
        assert!(reply["error"]["code"].is_i64());
        assert!(request_model::pending_ids_for_host(&fx.env, &wc_origin(&fx.topic)).unwrap().is_empty());
    }

    /// A request for an approved chain that is not the wallet's current network
    /// is refused rather than run against the current one.
    #[test]
    fn request_for_a_chain_other_than_the_current_one_is_refused() {
        let fx = fixture(7);
        assert!(fx.receive(14, "eip155:137", "personal_sign", sign_params()));
        assert_eq!(fx.handle(14).unwrap_err().code, 4901);
        assert_eq!(fx.error_code(14), Some(4901));
    }

    /// The queue of unhandled requests is bounded: the oldest is dropped and
    /// its peer answered.
    #[test]
    fn pending_request_queue_is_bounded() {
        let fx = fixture(9);
        for id in 1..=33 {
            assert!(fx.receive(id, "eip155:1", "personal_sign", sign_params()));
        }
        assert_eq!(fx.error_code(1), Some(-32005));
        assert_eq!(fx.handle(1).unwrap_err().code, 400, "a dropped request cannot be handled");
        assert_eq!(fx.error_code(2), None);
    }

    /// Connections left for sessions that are gone are pruned.
    #[test]
    fn prune_drops_connections_of_dead_sessions() {
        let fx = fixture(8);
        crate::models::connected_site::connect(&fx.env, "wc:stale", "acct-1").unwrap();
        crate::wcmanager::prune_wc_connections(&fx.env).unwrap();
        assert!(connected_site::for_host(&fx.env, "wc:stale").unwrap().is_empty());
        assert_eq!(fx.connected().len(), 1, "the live session keeps its connection");
    }

    /// A loopback `ws://` relay that accepts any number of connections and
    /// reports each upgrade request's URI.
    fn uri_recording_relay() -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let ws = tungstenite::accept_hdr(stream, |req: &tungstenite::handshake::server::Request, resp| {
                        let _ = tx.send(req.uri().to_string());
                        Ok(resp)
                    });
                    if let Ok(mut ws) = ws {
                        while let Ok(msg) = ws.read() {
                            if let Ok(t) = msg.into_text() {
                                let _ = tx.send(format!("frame:{t}"));
                            }
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}"), rx)
    }

    fn auth_iss(uri: &str) -> String {
        use base64::Engine;
        let auth = uri.split_once('?').unwrap().1.split('&').find_map(|kv| kv.strip_prefix("auth=")).expect("auth");
        let payload = auth.split('.').nth(1).unwrap();
        let claims: Value =
            serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        claims["iss"].as_str().unwrap().to_owned()
    }

    #[test]
    fn start_authenticates_with_a_stable_rotatable_client_id() {
        let env = Arc::new(Env::init_memory().unwrap());
        super::super::init_models(&env).unwrap();
        let (relay, uris) = uri_recording_relay();
        // The next upgrade URI the relay saw (frames in between are skipped).
        let wait = || loop {
            let m = uris.recv_timeout(Duration::from_secs(10)).expect("relay saw a connection");
            if !m.starts_with("frame:") {
                break m;
            }
        };

        // Neither a project id nor a relay URL: the public relay needs one.
        assert_eq!(start(&env, &json!({})).unwrap_err().code, 400);
        // Malformed inputs are refused before any connection.
        assert_eq!(start(&env, &json!({ "RelayUrl": "https://x" })).unwrap_err().code, 400);
        assert_eq!(start(&env, &json!({ "RelayUrl": relay, "ProjectId": "a b" })).unwrap_err().code, 400);

        // ProjectId (Dart sends `ProjectID`): projectId + auth JWT on the URL.
        let r = start(&env, &json!({ "RelayUrl": relay, "ProjectID": "proj1" })).unwrap();
        let id1 = r["clientId"].as_str().unwrap().to_owned();
        assert!(id1.starts_with("did:key:z6Mk"), "{id1}");
        assert_eq!(r["relayUrl"], relay);
        let uri = wait();
        assert!(uri.contains("projectId=proj1&auth="), "{uri}");
        assert_eq!(auth_iss(&uri), id1);
        assert_eq!(start(&env, &json!({ "RelayUrl": relay, "ProjectId": "proj1" })).unwrap_err().code, 400, "already started");
        env.wc_stop();

        // The client key persists: the same id on the next connection.
        let r = start(&env, &json!({ "RelayUrl": relay, "ProjectId": "proj1" })).unwrap();
        assert_eq!(r["clientId"], id1.as_str());
        assert_eq!(auth_iss(&wait()), id1);
        env.wc_stop();

        // Rotation gives a new id, which then persists in turn.
        let r = start(&env, &json!({ "RelayUrl": relay, "ProjectId": "proj1", "RotateClientId": true })).unwrap();
        let id2 = r["clientId"].as_str().unwrap().to_owned();
        assert_ne!(id2, id1);
        assert_eq!(auth_iss(&wait()), id2);
        env.wc_stop();
        assert_eq!(crate::walletconnect::relay_client_id(&crate::wcmanager::relay_client_key(&env).unwrap()), id2);

        // A stored active session is resubscribed on start; expired and
        // non-active rows are not.
        let topic = "ab".repeat(32);
        let far = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        wc_session::create_active(&env, &topic, "p", "", "", "", "", "", "{}", &far).unwrap();
        wc_session::create_active(&env, &"cd".repeat(32), "p", "", "", "", "", "", "{}", &past).unwrap();
        start(&env, &json!({ "RelayUrl": relay })).unwrap();
        wait();
        let sub = uris.recv_timeout(Duration::from_secs(10)).expect("a subscribe frame");
        assert!(sub.contains("irn_subscribe") && sub.contains(&topic), "{sub}");
        env.wc_stop();
        while let Ok(m) = uris.recv_timeout(Duration::from_millis(200)) {
            assert!(!m.contains(&"cd".repeat(32)), "expired session resubscribed: {m}");
        }

        // No project id: the URL is dialled bare (local/test relays), no client id.
        let r = start(&env, &json!({ "RelayUrl": relay })).unwrap();
        assert!(r["clientId"].is_null());
        let uri = wait();
        assert!(!uri.contains("auth=") && !uri.contains("projectId="), "{uri}");
        env.wc_stop();
    }
}
