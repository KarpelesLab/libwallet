//! Endpoint routing. Each Go `pobj.RegisterStatic("Path:action", fn)` and
//! object CRUD registration becomes an arm here. As packages are ported their
//! handlers are added and this match grows toward the ~107 Go endpoints.

// pub(crate): the wasm async dispatcher (dispatch::handle_request_async) calls
// account::balance_impl / sign_and_send_impl directly, not through route().
pub(crate) mod account;
pub(crate) mod airgap;
// Token:allowances / Token:buildRevoke (approval listing and revoke, G8).
pub(crate) mod allowance;
pub(crate) mod ledger;
pub(crate) mod signer;
pub(crate) mod catcard;
#[cfg(not(target_arch = "wasm32"))]
mod asset;
#[cfg(not(target_arch = "wasm32"))]
mod coininfo;
mod contact;
#[cfg(not(target_arch = "wasm32"))]
mod contract;
pub(crate) mod crosschain;
mod crash;
mod info;
mod lifecycle;
mod monero;
#[cfg(not(target_arch = "wasm32"))]
mod names;
mod network;
// Recipient:check / denylist (local DB only; also feeds simulate warnings).
pub(crate) mod recipient;
#[cfg(not(target_arch = "wasm32"))]
mod request;
// Transaction:simulate — the async simulate_impl is shared (browser preview);
// the sync `simulate` wrapper + tests are native-only.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) mod simulate;
// Unsigned Solana build shared by signAndSend / validate / simulate (browser too).
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) mod solana_build;
#[cfg(not(target_arch = "wasm32"))]
mod spot;
#[cfg(target_arch = "wasm32")]
pub(crate) mod spot_wasm;
mod nft;
#[cfg(not(target_arch = "wasm32"))]
mod quote;
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) mod remotekey;
pub(crate) mod bitfi;
pub(crate) mod recovery;
pub(crate) mod keytool;
pub(crate) mod keytool_btc;
pub(crate) mod keytool_evm;
pub(crate) mod keytool_sol;
mod storekey;
mod vault;
#[cfg(not(target_arch = "wasm32"))]
mod swap;
mod token;
#[cfg(not(target_arch = "wasm32"))]
mod transaction;
pub(crate) mod wallet;
mod wallet_key;
#[cfg(not(target_arch = "wasm32"))]
mod wc;
#[cfg(not(target_arch = "wasm32"))]
mod web3;
#[cfg(not(target_arch = "wasm32"))]
mod web3_enrich;

use serde_json::Value;

use crate::handle::Handle;
use crate::Env;

/// Create all model tables on a fresh env (mirrors the Go per-package InitEnv).
pub fn init_models(env: &Env) -> crate::Result<()> {
    crate::models::contact::init(env)?;
    crate::models::crash::init(env)?;
    crate::models::wallet::init(env)?;
    crate::models::account::init(env)?;
    #[cfg(not(target_arch = "wasm32"))]
    crate::models::asset::init(env)?;
    crate::models::network::init(env)?;
    crate::models::token::init(env)?;
    crate::models::nft::init(env)?;
    #[cfg(not(target_arch = "wasm32"))]
    crate::models::transaction::init(env)?;
    crate::models::wc_session::init(env)?;
    crate::models::request::init(env)?;
    crate::models::connected_site::init(env)?;
    crate::vault::init(env)?;
    // Data migrations: never fatal (the data stays as it was).
    if let Err(e) = crate::airgap::import::migrate_chain_display(env) {
        #[cfg(not(target_arch = "wasm32"))]
        eprintln!("libwallet: account display-address migration: {e}");
        #[cfg(target_arch = "wasm32")]
        let _ = e;
    }
    Ok(())
}

/// Error returned by an endpoint handler. `code` mirrors the numeric HTTP-ish
/// codes the Go side used (400/404/500/503...).
#[derive(Debug)]
pub struct ApiError {
    pub message: String,
    pub code: i64,
    /// Technical details for a support report, sent as the response's
    /// `details`. Public data only: never key material.
    pub details: Option<Value>,
}

impl ApiError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        ApiError { message: message.into(), code, details: None }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn not_found(path: &str) -> Self {
        ApiError::new(404, format!("unknown endpoint: {path}"))
    }
}

pub type ApiResult = Result<Value, ApiError>;

/// The fiat currency a read asked to be priced in: `Currency`, or `_convert`
/// (the Go-era name the Dart client still sends).
pub(crate) fn fiat_currency(params: &Value) -> Option<&str> {
    params
        .get("Currency")
        .or_else(|| params.get("_convert"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Resolve the node RPC URL for a network `kind` ("evm"/"solana"/"bitcoin"/"tron"): the
/// `RPC` param wins; else the network [`network_for_kind`] picks. An `RPC`
/// override passes the same guard as a stored `Network.RPC`
/// ([`validate_rpc_url`](crate::models::network::validate_rpc_url): https, or
/// http on localhost/loopback, never an internal address); otherwise the
/// endpoint comes from `Network::resolved_rpc`.
/// Shared by the account send/balance and simulate paths so the browser
/// (multi-chain, no single `@`) resolves the same way as native.
pub(crate) fn resolve_rpc_for_kind(env: &Env, params: &Value, kind: &str) -> Result<String, ApiError> {
    if let Some(url) = params.get("RPC").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        crate::models::network::validate_rpc_url(url).map_err(|e| ApiError::new(400, e.to_string()))?;
        return Ok(url.to_owned());
    }
    network_for_kind(env, params, kind)?.resolved_rpc().map_err(ApiError::internal)
}

/// The Bitcoin-family network a request on the bitcoin `account` runs on:
///
/// - the `Network` param when given (a network id or `bitcoin.<chainId>`);
/// - else `chain`, a transaction's `ChainId`;
/// - else the account's own chain, for an account whose keys are for one
///   chain only ([`Account::bitcoin_chain`](crate::models::account::Account::bitcoin_chain):
///   a signer's Litecoin or Dogecoin account);
/// - else `fallback` (the current / default network, as the caller reads it).
///
/// A `Network` and a `chain` that disagree, or either naming another chain
/// than the account's own, are refused: the lookup would otherwise ask one
/// chain's node about another chain's coins.
pub(crate) fn bitcoin_network_for(
    env: &Env,
    params: &Value,
    account: &crate::models::account::Account,
    chain: Option<&str>,
    fallback: impl FnOnce() -> Result<crate::models::network::Network, ApiError>,
) -> Result<crate::models::network::Network, ApiError> {
    let chain = chain.filter(|c| !c.is_empty());
    let own = account.bitcoin_chain(env);
    let net = match params.get("Network").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(id) => {
            let net = crate::models::network::fetch(env, &network_ref(env, id))
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(404, format!("network {id} not found")))?;
            if net.kind != "bitcoin" {
                return Err(ApiError::new(400, format!("requested network is {}, not bitcoin ({id})", net.kind)));
            }
            if let Some(c) = chain.filter(|c| *c != net.chain_id) {
                return Err(ApiError::new(400, format!("Transaction.ChainId {c} is not the network's chain ({})", net.chain_id)));
            }
            net
        }
        None => match chain.or(own.map(|(id, _)| id)) {
            Some(c) => crate::models::network::fetch(env, &network_ref(env, &format!("bitcoin.{c}")))
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(400, format!("no network for the bitcoin-family chain {c}")))?,
            None => fallback()?,
        },
    };
    if let Some((id, name)) = own.filter(|(id, _)| *id != net.chain_id) {
        return Err(ApiError::new(
            400,
            format!("account {} holds the signer's {name} key ({}): it has no coins on {}, only on {id}", account.id, account.path, net.chain_id),
        ));
    }
    Ok(net)
}

/// The node for a Bitcoin-family `net`: the `RPC` param (checked like a
/// stored one), else the network's own ([`Network::resolved_rpc`](crate::models::network::Network::resolved_rpc)),
/// which refuses a chain no node serves.
pub(crate) fn bitcoin_rpc_for(params: &Value, net: &crate::models::network::Network) -> Result<String, ApiError> {
    if let Some(url) = params.get("RPC").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        crate::models::network::validate_rpc_url(url).map_err(|e| ApiError::new(400, e.to_string()))?;
        return Ok(url.to_owned());
    }
    net.resolved_rpc().map_err(|e| ApiError::new(400, e.to_string()))
}

/// Canonicalise a client network reference: a "<type>.<chainId>" key whose
/// deterministic `net-…` row is stored maps to that row (so its configured RPC
/// applies); anything else (a `net-…` id, an unstored key) passes through.
pub(crate) fn network_ref(env: &Env, reference: &str) -> String {
    if let Some((kind, chain)) = reference.split_once('.') {
        let id = crate::models::network::network_id_for(kind, chain);
        if crate::models::network::by_id_opt(env, &id) {
            return id;
        }
    }
    reference.to_string()
}

/// The network of `kind` a per-account read runs on: the `Network` param (a
/// network id) when given, else the current network `@` when it matches, else
/// the seeded DEFAULT network for that chain (evm→1, solana→mainnet, bitcoin→
/// bitcoin, tron→mainnet) — so an account is readable whichever chain is
/// currently selected.
pub(crate) fn network_for_kind(env: &Env, params: &Value, kind: &str) -> Result<crate::models::network::Network, ApiError> {
    if let Some(id) = params.get("Network").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let net = crate::models::network::fetch(env, id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, format!("network {id} not found")))?;
        if net.kind != kind {
            return Err(ApiError::new(400, format!("network {id} is {}, not {kind}", net.kind)));
        }
        return Ok(net);
    }
    if let Some(n) = crate::models::network::fetch(env, "@").map_err(ApiError::internal)?.filter(|n| n.kind == kind) {
        return Ok(n);
    }
    let default_chain = match kind {
        "evm" => "1",
        "solana" => "mainnet",
        "bitcoin" => "bitcoin",
        "tron" => "mainnet",
        other => return Err(ApiError::new(400, format!("no default network for {other}"))),
    };
    crate::models::network::fetch(env, &format!("{kind}.{default_chain}"))
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(400, format!("no seeded network for {kind}")))
}

/// Object names whose registered path is itself two segments (`A/B`); their id,
/// when present, is the *third* segment (`A/B/<id>`). Every other object is a
/// single segment with the id in the second (`A/<id>`).
const COMPOUND_OBJECTS: [&str; 2] = ["Wallet/Key", "Web3/Connection"];

/// Split a request path into `(object, id, action)`.
///
/// The Go apirouter/pobj layer addressed objects positionally: `Account/<id>`,
/// `Account/<id>:setCurrent`, `Wallet/Key/<id>:recrypt`, `Web3/Connection/<id>`.
/// The Rust handlers instead read the object id from `params["Id"]`, so we parse
/// the id out of the path here (see [`route`], which injects it into params).
/// `action` is `""` for the bare object form.
fn parse_path(path: &str) -> (&str, Option<&str>, &str) {
    let (left, action) = path.split_once(':').unwrap_or((path, ""));
    for obj in COMPOUND_OBJECTS {
        if left == obj {
            return (obj, None, action);
        }
        if let Some(rest) = left.strip_prefix(obj).and_then(|r| r.strip_prefix('/')) {
            return (obj, Some(rest), action);
        }
    }
    match left.split_once('/') {
        Some((obj, id)) => (obj, Some(id), action),
        None => (left, None, action),
    }
}

/// Return `params` with `Id` set to the path-derived object id. An explicit
/// `params["Id"]` (should never coexist with a path id) is left untouched.
fn with_path_id(params: &Value, id: &str) -> Value {
    match params {
        Value::Object(m) => {
            let mut m = m.clone();
            m.entry("Id".to_string()).or_insert_with(|| Value::String(id.to_string()));
            Value::Object(m)
        }
        Value::Null => serde_json::json!({ "Id": id }),
        other => other.clone(),
    }
}

/// The params copy [`with_path_id`] makes. It carries whatever secrets the
/// request does (Keys, Password, Mnemonic…) and the dispatcher only wipes the
/// original, so it is wiped when dropped, on every return path of [`route`].
struct InjectedParams(Value);

impl Drop for InjectedParams {
    fn drop(&mut self) {
        crate::vault::session::wipe_value(&mut self.0);
    }
}

/// Route a request to its handler. Object-scoped paths (`Object/<id>[:action]`,
/// the wire form the Dart client and the Go pobj router use) are parsed into
/// `(object, id, action)`; the id is injected into `params` so the flat match
/// below — keyed on the canonical `Object[:action]` — reaches the same handlers
/// whether the caller addressed the object by path or by an `Id` param.
pub fn route(handle: &Handle, path: &str, verb: &str, params: &Value) -> ApiResult {
    let env = &handle.env;
    let (object, id, action) = parse_path(path);

    // Expose the path id to handlers that read `params["Id"]`.
    let injected;
    let params: &Value = match id {
        Some(id) => {
            injected = InjectedParams(with_path_id(params, id));
            &injected.0
        }
        None => params,
    };

    // Compound-name objects and the wallet actions that take the id positionally
    // are dispatched before the flat match (which is keyed on a rebuilt
    // `Object[:action]` string and cannot express the `A/B` object names).
    match object {
        "Wallet/Key" => {
            return match (id, action) {
                (None, "") => wallet_key::list(env),
                (id, action) => wallet_key::route(env, verb, id.unwrap_or(""), action, params),
            };
        }
        #[cfg(not(target_arch = "wasm32"))]
        "Web3/Connection" => return web3::connection_route(env, verb, id, params),
        "Vault" => return vault::route(env, verb, action, params),
        "Wallet" if id.is_some() => {
            let wid = id.unwrap();
            match action {
                #[cfg(not(target_arch = "wasm32"))]
                "probeActivity" => return wallet::probe_activity(env, wid, params),
                "promoteMnemonic" => return wallet::promote_mnemonic(env, wid, params),
                #[cfg(not(target_arch = "wasm32"))]
                "exportToDevice" => return spot::export_to_device(env, wid, params),
                #[cfg(not(target_arch = "wasm32"))]
                "reshare" => return spot::wallet_reshare(env, wid, params),
                #[cfg(not(target_arch = "wasm32"))]
                "promote" => return spot::wallet_promote(env, wid, params),
                _ => {}
            }
        }
        _ => {}
    }

    // Canonical `Object` / `Object:action` key for the flat match.
    let canon: std::borrow::Cow<str> = if action.is_empty() {
        std::borrow::Cow::Borrowed(object)
    } else {
        std::borrow::Cow::Owned(format!("{object}:{action}"))
    };

    match canon.as_ref() {
        "Info:ping" => info::ping(),
        "Info:version" => info::version(),
        "Info:paths" => info::paths(&handle.env),
        "Info:onboarding" => info::onboarding(&handle.env),
        "Info:first_run" => info::first_run(&handle.env),
        "Info:setWalletInfo" => info::set_wallet_info(&handle.env, params),
        "Info:getWalletInfo" => info::get_wallet_info(&handle.env),
        "Contact" => contact::route(&handle.env, verb, params),
        "Crash" => crash::route(&handle.env, verb, params),
        "Wallet" => wallet::route(&handle.env, verb, params),
        "Recovery:open" => recovery::open(params),
        "Recovery:addresses" => recovery::addresses(params),
        "Recovery:export" => recovery::export(params),
        "Recovery:close" => recovery::close(params),
        #[cfg(not(target_arch = "wasm32"))]
        "Recovery:scan" => crate::rt::block_on(recovery::scan(params)),
        #[cfg(not(target_arch = "wasm32"))]
        "Recovery:prepareSweep" => crate::rt::block_on(recovery::prepare_sweep(&handle.env, params)),
        #[cfg(not(target_arch = "wasm32"))]
        "Recovery:broadcast" => crate::rt::block_on(recovery::broadcast(params)),
        "Bitfi:open" => bitfi::open(params),
        "Bitfi:addresses" => bitfi::addresses(params),
        "Bitfi:export" => bitfi::export(params),
        "Bitfi:close" => bitfi::close(params),
        #[cfg(not(target_arch = "wasm32"))]
        "Bitfi:balances" => crate::rt::block_on(bitfi::balances(params)),
        #[cfg(not(target_arch = "wasm32"))]
        "Bitfi:prepareSend" => crate::rt::block_on(bitfi::prepare_send(params)),
        #[cfg(not(target_arch = "wasm32"))]
        "Bitfi:broadcast" => crate::rt::block_on(bitfi::broadcast(params)),
        "Wallet:importPrivateKey" => wallet::import_private_key(&handle.env, params),
        "Wallet:inspectPrivateKey" => wallet::inspect_private_key(params),
        "Wallet:importMnemonic" => wallet::import_mnemonic(&handle.env, params),
        "Wallet:generateMnemonic" => wallet::generate_mnemonic(params),
        "Wallet:validateMnemonic" => wallet::validate_mnemonic(params),
        "Wallet:exportSecret" => wallet::export_secret(&handle.env, params),
        "Wallet:multiCreate" => wallet::multi_create(&handle.env, params),
        "Wallet:backup" => wallet::backup(&handle.env, params),
        "Wallet:restore" => wallet::restore(&handle.env, params),
        "Account" => account::route(&handle.env, verb, params),
        "Account:signMessage" => account::sign_message(&handle.env, params),
        "Account:signTypedData" => account::sign_typed_data(&handle.env, params),
        "Account:exportPrivateKey" => account::export_private_key(&handle.env, params),
        "Account:signTransaction" => account::sign_transaction(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:signAndSendTransaction" => account::sign_and_send_transaction(&handle.env, params),
        // Canonical Go names are plural; keep the singular as a compat alias.
        #[cfg(not(target_arch = "wasm32"))]
        "Names:resolve" | "Name:resolve" => names::resolve(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Names:reverse" | "Name:reverse" => names::reverse(&handle.env, params),
        "Recipient:check" => recipient::check(&handle.env, params),
        "Recipient:setDenylist" => recipient::set_denylist(&handle.env, params),
        "Recipient:denylist" => recipient::denylist(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Contracts:lookup" | "Contract:lookup" => contract::lookup(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Quote:get" => quote::get(&handle.env, params),
        "StoreKey:create" => storekey::create(&handle.env, params),
        "StoreKey:derivePassword" => storekey::derive_password(&handle.env, params),
        "Password:check" => crate::password_policy::request(params).map_err(|e| ApiError::new(400, e)),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:start" => wc::start(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:stop" => wc::stop(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:pair" => wc::pair(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:approveSession" => wc::approve_session(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:respond" => wc::respond(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:rejectSession" => wc::reject_session(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:respondError" => wc::respond_error(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:emitEvent" => wc::emit_event(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:disconnect" => wc::disconnect(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "WalletConnect:handle" => wc::handle(&handle.env, params),
        "Wc:listSessions" | "WalletConnect:sessions" => {
            let list = crate::models::wc_session::list_by_state(&handle.env, "active")
                .map_err(ApiError::internal)?;
            Ok(serde_json::to_value(list).unwrap())
        }
        #[cfg(not(target_arch = "wasm32"))]
        "Coin:info" => coininfo::info(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:crossChainAssets" => crate::rt::block_on(crosschain::assets_impl(&handle.env, params)),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:quote" => swap::quote(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:execute" => swap::execute(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:quotes" => swap::quotes(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:maxSpendable" => swap::max_spendable(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:buildApprovalData" => swap::build_approval_data(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:buildApproval" => swap::build_approval(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:availability" => swap::availability(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:countryAvailability" => swap::country_availability(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Swap:orderStatus" => swap::order_status(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:balance" => account::balance(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:tokenBalance" => account::token_balance(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:maxSendable" | "Transaction:maxSendable" => account::max_sendable(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:nativeAsset" => account::native_asset(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:prepareTransaction" => account::prepare_transaction(&handle.env, params),
        "Account:xpub" => account::xpub(&handle.env, params),
        "Account:createView" => account::create_view(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:nextAddress" => account::next_address(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:listUTXOs" | "Account:utxos" => account::utxos(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Account:allAddresses" => account::all_addresses(&handle.env, params),
        "Account:addressFormats" => account::address_formats(&handle.env, params),
        "Account:moneroKeys" => monero::keys(&handle.env, params),
        "Account:moneroKeyImages" => monero::key_images(&handle.env, params),
        "Account:moneroDescribeTransfer" => monero::describe_transfer(&handle.env, params),
        "Account:moneroSignTransfer" => monero::sign_transfer(&handle.env, params),
        // Ledger hardware wallets (see handlers/ledger.rs). The browser awaits
        // the same router from dispatch::handle_parsed_async.
        #[cfg(not(target_arch = "wasm32"))]
        p if p.starts_with("Ledger:") => crate::rt::block_on(ledger::route(&handle.env, &p["Ledger:".len()..], params)),
        // CatCard hardware wallets (see handlers/catcard.rs), likewise.
        #[cfg(not(target_arch = "wasm32"))]
        p if p.starts_with("CatCard:") => crate::rt::block_on(catcard::route(&handle.env, &p["CatCard:".len()..], params)),
        // KeyTool: memory-only keys (see handlers/keytool.rs). The browser
        // awaits the same router from dispatch::handle_parsed_async.
        #[cfg(not(target_arch = "wasm32"))]
        p if p.starts_with("KeyTool:") => crate::rt::block_on(keytool::route(&p["KeyTool:".len()..], params)),
        // Air-gapped signer interop (QR payload strings; see handlers/airgap.rs).
        "Airgap:decoderNew" => airgap::decoder_new(&handle.env, params),
        "Airgap:decoderFeed" => airgap::decoder_feed(&handle.env, params),
        "Airgap:decoderStatus" => airgap::decoder_status(&handle.env, params),
        "Airgap:decoderDelete" => airgap::decoder_delete(&handle.env, params),
        "Airgap:decode" => airgap::decode(&handle.env, params),
        "Airgap:encode" => airgap::encode(&handle.env, params),
        "Airgap:parseKeys" => airgap::parse_keys(&handle.env, params),
        "Airgap:importKeys" => airgap::import_keys(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Airgap:signRequest" => airgap::sign_request(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Airgap:submitSignature" => airgap::submit_signature(&handle.env, params),
        "Airgap:pending" => airgap::pending(&handle.env, params),
        "Airgap:cancelSign" => signer::cancel_sign(&handle.env, params),
        "Airgap:qr" => airgap::qr(&handle.env, params),
        "Airgap:scanFrame" => airgap::scan_frame(&handle.env, params),
        "Account:setCurrent" => account::set_current(&handle.env, params),
        "Address:validate" => simulate::address_validate(params),
        #[cfg(not(target_arch = "wasm32"))]
        "Network:testRPC" => network::test_rpc(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Network:resolveRPC" => network::resolve_rpc(&handle.env, params),
        "Network:setCurrent" => network::set_current(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Asset" => asset::route(&handle.env, verb, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Asset:invalidateCache" => {
            // Drop the cached quote table so the next Asset conversion refetches.
            handle.env.cache_delete(&[crate::quote::CACHE_KEY]).map_err(ApiError::internal)?;
            Ok(serde_json::json!({ "invalidated": true }))
        }
        "Network" => network::route(&handle.env, verb, params),
        "Token" => token::route(&handle.env, verb, params),
        "Token:listCurated" => token::list_curated(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Token:discoverToken" => token::discover_token(&handle.env, params),
        // The browser awaits allowance::allowances from dispatch::handle_parsed_async.
        #[cfg(not(target_arch = "wasm32"))]
        "Token:allowances" => crate::rt::block_on(Box::pin(allowance::allowances(&handle.env, params))),
        "Token:buildRevoke" => allowance::build_revoke(&handle.env, params),
        "Nft" => nft::route(&handle.env, verb, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Transaction" => transaction::route(&handle.env, verb, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Transaction:validate" => transaction::validate(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Transaction:signAndSend" => transaction::sign_and_send(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Transaction:backfill" => transaction::backfill(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Transaction:simulate" => simulate::simulate(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:injectionScript" => web3::injection_script(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:request" => web3::request(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:checkOrigin" => web3::check_origin(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:setPhishingList" => web3::set_phishing_list(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:phishingListStatus" => web3::phishing_list_status(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:setTrustedOrigins" => web3::set_trusted_origins(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:trustedOrigins" => web3::trusted_origins(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:setConfig" => web3::set_config(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:getConfig" => web3::get_config(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Web3:setSimulationTimeout" => web3_enrich::set_simulation_timeout(&handle.env, params),
        "Lifecycle:update" => lifecycle::update(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Spot:status" => spot::status(&handle.env),
        // Browser: the Spot client + its status are fully sync on wasm
        // (spot_start/connection_count/target_id), so this rides the sync router.
        #[cfg(target_arch = "wasm32")]
        "Spot:status" => spot_wasm::status(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:exportToDevice" => spot::export_to_device(&handle.env, "", params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:exportToDeviceConfirm" => spot::export_confirm(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:exportToDeviceCancel" => spot::export_cancel(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:importFromDevice" => spot::import_from_device(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:reshare" => spot::wallet_reshare(&handle.env, "", params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:promote" => spot::wallet_promote(&handle.env, "", params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:initiateKeygen" => spot::initiate_keygen(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:joinSign" => spot::join_sign(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:buildNewAgentBody" => spot::build_new_agent_body(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "ClawdWallet:pair" => spot::clawd_pair(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Wallet:repairRemoteKey" => spot::repair_remote_key(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "RemoteKey:new" => remotekey::new(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "RemoteKey:reshare" => remotekey::reshare(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "RemoteKey:validate" => remotekey::validate(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Request" => request::route(&handle.env, verb, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Request:test" => request::test(&handle.env),
        #[cfg(not(target_arch = "wasm32"))]
        "Request:approve" => request::approve(&handle.env, params),
        #[cfg(not(target_arch = "wasm32"))]
        "Request:reject" => request::reject(&handle.env, params),
        _ => Err(ApiError::not_found(path)),
    }
}

impl ApiError {
    /// Wrap a wltbase error as a 500.
    pub fn internal(e: impl std::fmt::Display) -> Self {
        ApiError::new(500, e.to_string())
    }
}

#[cfg(test)]
mod rpc_override_tests {
    use super::*;
    use serde_json::json;

    /// An `RPC` override goes through the stored-RPC guard (audit F3).
    #[test]
    fn rpc_override_is_validated() {
        let env = Env::init_memory().unwrap();
        for bad in ["https://10.0.0.1/rpc", "http://example.com/rpc", "https://[::ffff:192.168.1.1]/", "file:///etc/passwd"] {
            let err = resolve_rpc_for_kind(&env, &json!({ "RPC": bad }), "evm").unwrap_err();
            assert_eq!(err.code, 400, "{bad}: {}", err.message);
        }
        for good in ["http://127.0.0.1:8545", "http://localhost:8545/x", "https://rpc.example/eth"] {
            assert_eq!(resolve_rpc_for_kind(&env, &json!({ "RPC": good }), "evm").unwrap(), good);
        }
    }
}
