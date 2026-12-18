//! Request parsing + dispatch. Replaces the apirouter/pobj reflection layer
//! with a plain match on the path string (see `handlers::route`).

use std::cell::RefCell;

use serde::Deserialize;
use serde_json::Value;

use crate::handle::Handle;
use crate::handlers;
use crate::response;

thread_local! {
    /// Per-request progress sink. Each request runs on its own worker thread
    /// (see `LibwalletRequest`), so this thread-local is naturally scoped to a
    /// single in-flight request and never shared. Installed by
    /// [`with_progress_sink`]; consumed by [`emit_progress`]. `None` when the
    /// caller drives a handler directly (unit tests) or the request came in
    /// without a way to stream (in which case progress is silently dropped).
    static PROGRESS_SINK: RefCell<Option<Box<dyn Fn(f64)>>> = const { RefCell::new(None) };
}

/// Install `sink` as the current thread's progress sink for the duration of
/// `f`, restoring the previous value afterwards. `f` (and anything it calls,
/// e.g. a handler) can emit intermediate progress via [`emit_progress`]. The
/// FFI worker wraps `handle_request` with this so `emit_progress` forwards to
/// the request's response callback as `{"result":"progress",...}` envelopes.
pub fn with_progress_sink<R>(sink: Box<dyn Fn(f64)>, f: impl FnOnce() -> R) -> R {
    PROGRESS_SINK.with(|c| *c.borrow_mut() = Some(sink));
    let r = f();
    PROGRESS_SINK.with(|c| *c.borrow_mut() = None);
    r
}

/// Emit a progress update in `[0.0, 1.0]` on the current request's response
/// stream, if a sink is installed for this thread. A no-op otherwise, so
/// handlers and model code can call it unconditionally.
pub fn emit_progress(fraction: f64) {
    PROGRESS_SINK.with(|c| {
        if let Some(sink) = c.borrow().as_ref() {
            sink(fraction);
        }
    });
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    path: String,
    #[serde(default)]
    verb: String,
    #[serde(default)]
    params: Value,
}

/// Parse a raw request JSON string, route it, and return the response JSON
/// string ready to hand back over the callback. Never panics; all error paths
/// produce a well-formed error envelope.
pub fn handle_request(handle: &Handle, raw: &str) -> String {
    let mut req: Request = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => return response::error(&e.to_string(), 400),
    };
    let out = route_parsed(handle, &mut req);
    crate::vault::session::wipe_value(&mut req.params);
    out
}

/// Bind the request's vault references (see [`crate::vault::session`]),
/// route it, and revoke them once it is answered.
fn route_parsed(handle: &Handle, req: &mut Request) -> String {
    let _lease = match crate::vault::session::bind_params(&handle.env, &mut req.params) {
        Ok(l) => l,
        Err(e) => return response::error(&e.to_string(), 400),
    };
    route_bound(handle, req)
}

/// Route a request whose vault references are already bound.
fn route_bound(handle: &Handle, req: &Request) -> String {
    let verb = if req.verb.is_empty() { "GET" } else { req.verb.as_str() };
    match handlers::route(handle, &req.path, verb, &req.params) {
        Ok(data) => response::success(data),
        Err(e) => response::error_with(&e.message, e.code, e.details.as_ref()),
    }
}

/// wasm async entry: mirrors [`handle_request`] but is `async` so browser
/// handlers that must `.await` network I/O (rsurl fetch, spot ceremonies)
/// can be dispatched from the Promise-returning `libwallet_request`. For now
/// it intercepts the create routes (whose RemoteKey uploads must `.await` the
/// browser Fetch API) and delegates everything else to the synchronous router.
#[cfg(target_arch = "wasm32")]
pub async fn handle_request_async(handle: &Handle, raw: &str) -> String {
    let mut req: Request = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => return response::error(&e.to_string(), 400),
    };
    let out = handle_parsed_async(handle, &mut req).await;
    crate::vault::session::wipe_value(&mut req.params);
    out
}

#[cfg(target_arch = "wasm32")]
async fn handle_parsed_async(handle: &Handle, req: &mut Request) -> String {
    // Async routes are matched before handlers::route parses object IDs.
    // Normalize Account actions in place so hardware and software accounts
    // both reach the async handlers, without making a copy of the keys.
    if let Some((id, action)) = req.path.strip_prefix("Account/").and_then(|p| p.split_once(':')) {
        if !id.is_empty() && !id.contains('/') && !action.is_empty() {
            if req.params.is_null() {
                req.params = serde_json::json!({});
            }
            if let Some(params) = req.params.as_object_mut() {
                params.entry("Id").or_insert_with(|| Value::String(id.to_owned()));
            }
            req.path = format!("Account:{action}");
        }
    }
    let _lease = match crate::vault::session::bind_params(&handle.env, &mut req.params) {
        Ok(l) => l,
        Err(e) => return response::error(&e.to_string(), 400),
    };
    let verb = if req.verb.is_empty() { "GET" } else { req.verb.as_str() };
    let out = match (req.path.as_str(), verb) {
        ("Wallet", "POST") => crate::handlers::wallet::create_async(&handle.env, &req.params).await,
        ("Wallet:multiCreate", _) => crate::handlers::wallet::multi_create_async(&handle.env, &req.params).await,
        ("RemoteKey:new", _) => crate::handlers::remotekey::new_async(&handle.env, &req.params).await,
        ("RemoteKey:reshare", _) => crate::handlers::remotekey::reshare_async(&handle.env, &req.params).await,
        ("RemoteKey:validate", _) => crate::handlers::remotekey::validate_async(&handle.env, &req.params).await,
        // Browser passkey enroll/auth dance — thin passthroughs to
        // Crypto/WalletSign:passkey* (WebAuthn is orchestrated in JS).
        ("RemoteKey:passkeyRegisterBegin", _) => crate::handlers::remotekey::wallet_sign_proxy(&handle.env, "passkeyRegisterBegin", &req.params).await,
        ("RemoteKey:passkeyRegisterFinish", _) => crate::handlers::remotekey::wallet_sign_proxy(&handle.env, "passkeyRegisterFinish", &req.params).await,
        // The discoverable passkey authorization: the passkey names the
        // wallet, and the operation (create / sign / reshare) is bound into
        // the challenge. Finish answers what `RemoteKey:validate` does.
        ("RemoteKey:passkeyBegin", _) => crate::handlers::remotekey::wallet_sign_proxy(&handle.env, "passkeyBegin", &req.params).await,
        ("RemoteKey:passkeyFinish", _) => crate::handlers::remotekey::wallet_sign_proxy(&handle.env, "passkeyFinish", &req.params).await,
        ("Wallet:initiateKeygen", _) => crate::handlers::spot_wasm::initiate_keygen_async(&handle.env, &req.params).await,
        ("Wallet:joinSign", _) => crate::handlers::spot_wasm::join_sign_async(&handle.env, &req.params).await,
        // Addressed as `Wallet:reshare` {WalletId} or `Wallet/<id>:reshare`.
        (p, _) if p == "Wallet:reshare" || (p.starts_with("Wallet/") && p.ends_with(":reshare")) => {
            crate::handlers::spot_wasm::wallet_reshare_async(&handle.env, p, &req.params).await
        }
        (p, _) if p == "Wallet:repairRemoteKey" || (p.starts_with("Wallet/") && p.ends_with(":repairRemoteKey")) => {
            crate::handlers::spot_wasm::repair_remote_key_async(&handle.env, p, &req.params).await
        }
        // Chain reads/broadcast run in Rust over rpc::call_async (browser Fetch),
        // resolving endpoints via the Network model — the JS never names a URL.
        ("Account:balance", _) => crate::handlers::account::balance_impl(&handle.env, &req.params).await,
        ("Account:signAndSendTransaction", _) => crate::handlers::account::sign_and_send_impl(&handle.env, &req.params).await,
        // Bitcoin-family coin control: list the coins, plan a transfer to
        // show the user, then sign that plan (signTransaction / signAndSend).
        ("Account:prepareTransaction", _) => crate::handlers::account::prepare_transaction_impl(&handle.env, &req.params).await,
        ("Account:listUTXOs", _) | ("Account:utxos", _) => crate::handlers::account::utxos_impl(&handle.env, &req.params).await,
        // Swaps between chains (THORChain). Same-chain swaps are native-only.
        ("Swap:quote", _) => crate::handlers::crosschain::quote_impl(&handle.env, &req.params).await,
        ("Swap:quotes", _) => crate::handlers::crosschain::quotes_impl(&handle.env, &req.params).await,
        ("Swap:execute", _) => crate::handlers::crosschain::execute_impl(&handle.env, &req.params).await,
        ("Swap:orderStatus", _) => crate::handlers::crosschain::status_impl(&handle.env, &req.params).await,
        ("Swap:crossChainAssets", _) => crate::handlers::crosschain::assets_impl(&handle.env, &req.params).await,
        ("Recovery:scan", _) => crate::handlers::recovery::scan(&req.params).await,
        ("Recovery:prepareSweep", _) => crate::handlers::recovery::prepare_sweep(&handle.env, &req.params).await,
        ("Recovery:broadcast", _) => crate::handlers::recovery::broadcast(&req.params).await,
        ("Bitfi:balances", _) => crate::handlers::bitfi::balances(&req.params).await,
        ("Bitfi:prepareSend", _) => crate::handlers::bitfi::prepare_send(&req.params).await,
        ("Bitfi:broadcast", _) => crate::handlers::bitfi::broadcast(&req.params).await,
        // Signing for a hardware wallet's account waits on the device.
        ("Account:signTransaction", _) | ("Account:signMessage", _) | ("Account:signTypedData", _) if crate::handlers::signer::hardware_account(&handle.env, &req.params).is_some() => {
            use crate::handlers::signer::{self, Message};
            let (account, protocol) = signer::hardware_account(&handle.env, &req.params).expect("checked above");
            match req.path.as_str() {
                "Account:signTransaction" => signer::sign_transaction(&handle.env, &account, &protocol, &req.params, false).await,
                "Account:signTypedData" => match signer::typed_data_param(&req.params) {
                    Ok(typed) => signer::sign_message(&handle.env, &account, &protocol, &req.params, Message::TypedData(&typed)).await,
                    Err(e) => Err(e),
                },
                _ => {
                    use base64::Engine;
                    match req.params.get("Message").and_then(serde_json::Value::as_str).map(|m| base64::engine::general_purpose::STANDARD.decode(m)) {
                        Some(Ok(msg)) => signer::sign_message(&handle.env, &account, &protocol, &req.params, Message::Plain(&msg)).await,
                        _ => Err(crate::handlers::ApiError::new(400, "Message (base64) required")),
                    }
                }
            }
        }
        // Air-gapped signers: the node is consulted async (browser Fetch).
        ("Airgap:signRequest", _) => crate::handlers::airgap::sign_request_impl(&handle.env, &req.params).await,
        ("Airgap:submitSignature", _) => crate::handlers::airgap::submit_signature_impl(&handle.env, &req.params).await,
        // Ledger devices over WebHID (or a host-relayed APDU bridge).
        (p, _) if p.starts_with("Ledger:") => crate::handlers::ledger::route(&handle.env, &p["Ledger:".len()..], &req.params).await,
        // CatCard devices over WebHID (or a host-relayed packet bridge).
        (p, _) if p.starts_with("CatCard:") => crate::handlers::catcard::route(&handle.env, &p["CatCard:".len()..], &req.params).await,
        (p, _) if p.starts_with("KeyTool:") => crate::handlers::keytool::route(&p["KeyTool:".len()..], &req.params).await,
        ("Transaction:simulate", _) => crate::handlers::simulate::simulate_impl(&handle.env, &req.params).await,
        ("Token:allowances", _) => crate::handlers::allowance::allowances(&handle.env, &req.params).await,
        _ => return route_bound(handle, req),
    };
    match out {
        Ok(d) => response::success(d),
        Err(e) => response::error_with(&e.message, e.code, e.details.as_ref()),
    }
}
