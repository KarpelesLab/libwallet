//! Cross-chain swaps through THORChain: move value from one of the wallet's
//! chains to another (BTC → ETH, DOGE → USDT, ETH → LTC, …). The requests are
//! the `Swap:*` ones a same-chain swap uses, told apart by `networkOut`:
//!
//! - `Swap:quote` `{network, tokenIn, amountIn, networkOut, tokenOut, to?,
//!   from?, slippageBps?}` → what the swap pays, its minimum, its fees, where
//!   it pays, how long it takes — and a `quoteId`. Nothing is signed.
//! - `Swap:execute` `{quoteId, Keys}` → sends the deposit: one ordinary
//!   transfer on the source chain, to the THORChain vault, with the swap memo.
//! - `Swap:orderStatus` `{orderId, provider: "thorchain"}` → where the swap
//!   stands, until the payout (or a refund) is sent on the other chain.
//! - `Swap:crossChainAssets` → the assets that can be swapped.
//!
//! One async implementation for native (`block_on`) and the browser. The
//! protocol, and the checks a quote must pass, are in [`crate::thorchain`].

use num_bigint::BigInt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::models::account::Account;
use crate::models::network::Network;
use crate::thorchain::{self, Chain, Terms};
use crate::Env;

use super::{ApiError, ApiResult};

/// Prefix of the quote ids issued here (how `Swap:execute` tells them apart).
pub const QUOTE_PREFIX: &str = "thor-";

/// How long a quote stays executable at most; THORChain's own expiry applies
/// when it is sooner.
const QUOTE_TTL_SECS: i64 = 10 * 60;

/// A deposit is not sent with less than this left before the quote expires.
const EXPIRY_MARGIN_SECS: i64 = 60;

/// How long an ERC-20 approval is waited for before giving up.
const APPROVAL_WAIT_SECS: u32 = 180;

const ZERO: [u8; 20] = [0u8; 20];

/// What `Swap:execute` needs from an issued quote.
#[derive(Serialize, Deserialize)]
struct Cached {
    /// The quote as the host was shown it.
    quote: Value,
    account: String,
    /// The source network: its id, type, chain id and THORChain code.
    network: String,
    kind: String,
    chain_id: String,
    code: String,
    /// The token deposited (an EVM contract), empty for the native coin.
    token: String,
    /// The deposit, in the source asset's base units.
    amount: String,
    vault: String,
    router: String,
    memo: String,
    /// Unix seconds.
    expiry: i64,
    /// THORChain's recommended fee rate for the deposit (sat/vB on UTXO chains).
    gas_rate: u64,
    nodes: Vec<String>,
}

fn cache_key(quote_id: &str) -> String {
    format!("swap:thor:{quote_id}")
}

/// A typed failure: the stable code prefixes the message, as `Swap:*` does.
fn swap_err(status: i64, code: &str, msg: impl std::fmt::Display) -> ApiError {
    ApiError::new(status, format!("{code}: {msg}"))
}

fn invalid(msg: impl std::fmt::Display) -> ApiError {
    swap_err(400, "invalid_request", msg)
}

/// Map a [`crate::thorchain`] failure onto its code.
fn thor_error(e: crate::Error) -> ApiError {
    let msg = e.to_string();
    let msg = msg.strip_prefix("env error: ").unwrap_or(&msg);
    let (status, code) = error_code(msg);
    swap_err(status, code, msg)
}

fn error_code(msg: &str) -> (i64, &'static str) {
    if msg.contains("no route") {
        (400, "no_liquidity")
    } else if msg.contains("amount too small") || msg.contains("not enough") || msg.contains("less than") {
        (400, "amount_too_small")
    } else if msg.contains("quote refused") {
        (502, "quote_refused")
    } else if msg.contains("thornode unreachable") || msg.contains("no THORNode") {
        (502, "provider_unavailable")
    } else if msg.contains("halted") || msg.contains("paused") {
        (503, "trading_halted")
    } else {
        (400, "invalid_request")
    }
}

fn param<'a>(params: &'a Value, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|n| params.get(*n)).filter(|v| !v.is_null())
}

fn str_param<'a>(params: &'a Value, names: &[&str]) -> Option<&'a str> {
    param(params, names).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

/// Whether a `Swap:quote` / `Swap:quotes` request is a cross-chain one.
pub fn is_cross(params: &Value) -> bool {
    str_param(params, &["networkOut", "NetworkOut"]).is_some() || str_param(params, &["provider", "Provider"]) == Some(thorchain::PROVIDER)
}

/// Whether a `Swap:execute` request runs a quote issued here.
pub fn is_cross_quote(params: &Value) -> bool {
    str_param(params, &["quoteId", "QuoteId"]).is_some_and(|id| id.starts_with(QUOTE_PREFIX))
}

/// The THORNodes to ask: the `thornode` param (a URL or a list of them), else
/// the built-in ones.
fn nodes(params: &Value) -> Result<Vec<String>, ApiError> {
    let given: Vec<String> = match param(params, &["thornode", "Thornode"]) {
        None => Vec::new(),
        Some(Value::String(s)) => vec![s.trim().to_owned()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(|s| s.trim().to_owned()).collect(),
        Some(_) => return Err(invalid("thornode is a URL or a list of URLs")),
    };
    if given.is_empty() {
        return Ok(thorchain::DEFAULT_NODES.iter().map(|s| (*s).to_owned()).collect());
    }
    for url in &given {
        crate::models::network::validate_rpc_url(url).map_err(|e| invalid(format!("thornode: {e}")))?;
    }
    Ok(given)
}

fn fetch_network(env: &Env, id: &str) -> Result<Network, ApiError> {
    crate::models::network::fetch(env, id).map_err(ApiError::internal)?.ok_or_else(|| invalid(format!("network {id} not found")))
}

/// How a network is named again later: its stored id, else `type.chainId`
/// (a built-in network that was never stored has no id).
fn net_ref(net: &Network) -> String {
    if net.id.is_empty() {
        format!("{}.{}", net.kind, net.chain_id)
    } else {
        net.id.clone()
    }
}

fn thor_chain(net: &Network) -> Result<&'static Chain, ApiError> {
    thorchain::chain_for(&net.kind, &net.chain_id)
        .ok_or_else(|| swap_err(400, "unsupported_chain", format!("THORChain does not connect {}.{}", net.kind, net.chain_id)))
}

/// Account type that signs on a network type (evm → ethereum).
fn account_kind(net_kind: &str) -> &str {
    match net_kind {
        "evm" => "ethereum",
        other => other,
    }
}

/// The account that pays: `from` (id or address), else the current account
/// when it is of the source chain, else that chain's account in the current
/// account's wallet, else any.
fn source_account(env: &Env, params: &Value, net_kind: &str) -> Result<Account, ApiError> {
    let want = account_kind(net_kind);
    if let Some(from) = str_param(params, &["from", "From", "Account"]) {
        let a = crate::models::account::find(env, from).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, format!("account {from} not found")))?;
        if a.kind != want {
            return Err(invalid(format!("account {from} is a {} account; this swap starts from a {want} one", a.kind)));
        }
        return Ok(a);
    }
    let current = crate::models::account::current(env).map_err(ApiError::internal)?;
    if let Some(cur) = &current {
        if cur.kind == want {
            return Ok(cur.clone());
        }
        if let Some(a) = crate::models::account::for_wallet(env, &cur.wallet).map_err(ApiError::internal)?.into_iter().find(|a| a.kind == want) {
            return Ok(a);
        }
    }
    crate::models::account::list(env)
        .map_err(ApiError::internal)?
        .into_iter()
        .find(|a| a.kind == want)
        .ok_or_else(|| invalid(format!("no {want} account to swap from (pass from)")))
}

/// The address `account` receives at on `chain`: its own address, or for a
/// Bitcoin-family chain its first receive address there.
fn receive_address(account: &Account, chain: &Chain) -> Result<String, ApiError> {
    if chain.kind != "bitcoin" {
        return Ok(account.address.clone());
    }
    let (public, chain_code) = crate::bitcoin::account_keys(account).map_err(ApiError::internal)?;
    let (child, _) = crate::hdderive::derive_pub_tweak(&public, &chain_code, &[0, 0]).map_err(|e| ApiError::internal(e.to_string()))?;
    crate::bitcoin::hd_address(&child, chain.chain_id).map_err(ApiError::internal)
}

/// Where the swap pays: `to`, else the destination chain's account of the
/// paying account's wallet.
fn destination(env: &Env, params: &Value, source: &Account, chain: &Chain) -> Result<String, ApiError> {
    let address = match str_param(params, &["to", "To", "recipient"]) {
        Some(to) => to.to_owned(),
        None => {
            let want = account_kind(chain.kind);
            let own = crate::models::account::for_wallet(env, &source.wallet).map_err(ApiError::internal)?.into_iter().find(|a| a.kind == want);
            let own = own.ok_or_else(|| invalid(format!("the wallet has no {want} account to receive on {}; pass to", chain.code)))?;
            receive_address(&own, chain)?
        }
    };
    check_address(chain, &address)?;
    // A cashaddr goes without its prefix, as THORChain writes them.
    Ok(address.strip_prefix("bitcoincash:").map(str::to_owned).unwrap_or(address))
}

/// Refuse a destination that is not an address of `chain`: THORChain would
/// refund, or worse, pay something nobody holds.
fn check_address(chain: &Chain, address: &str) -> Result<(), ApiError> {
    let ok = match chain.kind {
        "bitcoin" => crate::bitcoin::is_address_of(chain.chain_id, address),
        "evm" => evm_address(address).is_some(),
        "solana" => bs58::decode(address).into_vec().is_ok_and(|b| b.len() == 32),
        "tron" => crate::tron::parse_address(address).is_ok(),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("{address:?} is not a {} address", chain.code)))
    }
}

/// A `0x` + 40 hex address as its 20 bytes.
fn evm_address(s: &str) -> Option<[u8; 20]> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if h.len() != 40 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A token reference `{address, symbol?, decimals?}`.
struct Token {
    /// Empty for the native coin, else the bare contract.
    address: String,
    symbol: String,
    decimals: Option<i64>,
}

fn token(params: &Value, names: &[&str]) -> Result<Token, ApiError> {
    let v = param(params, names).ok_or_else(|| invalid(format!("{} is required", names[0])))?;
    // A bare string is the address.
    let field = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k));
    let address = match v {
        Value::String(s) => s.trim().to_owned(),
        _ => field(&["address", "Address"]).and_then(Value::as_str).unwrap_or("").trim().to_owned(),
    };
    let address = address.rsplit('.').next().unwrap_or("").to_owned();
    Ok(Token {
        address: if thorchain::is_native(&address) { String::new() } else { address },
        symbol: field(&["symbol", "Symbol"]).and_then(Value::as_str).unwrap_or("").to_owned(),
        decimals: field(&["decimals", "Decimals"]).and_then(Value::as_i64).filter(|d| (0..=36).contains(d)),
    })
}

/// The decimals of the asset received: the chain's for its native coin, else
/// the caller's, else the pool's (which only lists them for some tokens).
fn decimals_out(chain: &Chain, token: &Token, pool: &thorchain::Pool) -> Result<i64, ApiError> {
    if token.address.is_empty() {
        return Ok(chain.decimals);
    }
    token.decimals.or(pool.decimals.filter(|d| *d > 0)).ok_or_else(|| invalid("tokenOut.decimals is required for this token"))
}

/// The decimals of the asset deposited: the chain's for its native coin, and
/// for a token what its contract says — the amount signed depends on them, so
/// they are not taken on anyone's word.
async fn decimals_in(chain: &Chain, token: &Token, rpc: impl FnOnce() -> Result<String, ApiError>) -> Result<i64, ApiError> {
    if token.address.is_empty() {
        return Ok(chain.decimals);
    }
    let out = crate::rpc::call_async(&rpc()?, "eth_call", json!([{ "to": token.address, "data": "0x313ce567" }, "latest"]))
        .await
        .map_err(|e| swap_err(502, "provider_unavailable", format!("token decimals: {e}")))?;
    let h = out.as_str().unwrap_or("").trim_start_matches("0x");
    let decimals = u64::from_str_radix(h.trim_start_matches('0'), 16).ok().filter(|d| *d <= 36).map(|d| d as i64);
    let decimals = if h.is_empty() { None } else if h.bytes().all(|b| b == b'0') { Some(0) } else { decimals };
    let decimals = decimals.ok_or_else(|| invalid("tokenIn.address does not answer decimals() like a token"))?;
    if token.decimals.is_some_and(|d| d != decimals) {
        return Err(invalid(format!("tokenIn.decimals is {} but the token contract says {decimals}", token.decimals.unwrap_or(0))));
    }
    Ok(decimals)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn rfc3339(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

async fn sleep_ms(ms: u32) {
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    #[cfg(target_arch = "wasm32")]
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

/// The node RPC of the source network: the `RPC` param, else the network's.
fn source_rpc(params: &Value, net: &Network) -> Result<String, ApiError> {
    if let Some(url) = str_param(params, &["RPC", "rpc"]) {
        crate::models::network::validate_rpc_url(url).map_err(|e| invalid(e.to_string()))?;
        return Ok(url.to_owned());
    }
    net.resolved_rpc().map_err(|e| invalid(e.to_string()))
}

/// `allowance(owner, spender)` of an ERC-20.
async fn allowance(rpc: &str, token: &str, owner: &[u8; 20], spender: &[u8; 20]) -> Result<BigInt, ApiError> {
    let data = format!("0xdd62ed3e{:0>64}{:0>64}", hex(owner), hex(spender));
    let out = crate::rpc::call_async(rpc, "eth_call", json!([{ "to": token, "data": data }, "latest"]))
        .await
        .map_err(|e| swap_err(502, "provider_unavailable", format!("allowance: {e}")))?;
    let h = out.as_str().unwrap_or("").trim_start_matches("0x");
    if h.is_empty() {
        return Ok(BigInt::from(0));
    }
    BigInt::parse_bytes(h.as_bytes(), 16).ok_or_else(|| swap_err(502, "provider_unavailable", "allowance: the node's answer is not a number"))
}

/// `Swap:quote` for a cross-chain swap — see the module docs. Returns the
/// `Swap:quote` shape (`quoteId`, `amountIn`, `amountOut`, `minAmountOut`,
/// `expiresAt`, approval fields, …) plus what is particular to a swap between
/// chains: `network` / `networkOut`, `recipient`, `memo`, `inboundAddress`,
/// `router`, `fees`, `estimatedSeconds`.
pub async fn quote_impl(env: &Env, params: &Value) -> ApiResult {
    let nodes = nodes(params)?;
    let net_in = match str_param(params, &["network", "Network"]) {
        Some(id) => fetch_network(env, id)?,
        None => fetch_network(env, "@")?,
    };
    let net_out = fetch_network(env, str_param(params, &["networkOut", "NetworkOut"]).ok_or_else(|| invalid("networkOut is required"))?)?;
    let chain_in = thor_chain(&net_in)?;
    let chain_out = thor_chain(&net_out)?;
    if !thorchain::can_send_from(chain_in.kind) {
        return Err(swap_err(400, "unsupported_chain", format!("swaps cannot start from {} yet (it can be swapped to)", chain_in.code)));
    }
    let token_in = token(params, &["tokenIn", "TokenIn"])?;
    let token_out = token(params, &["tokenOut", "TokenOut"])?;
    if chain_in.kind == "bitcoin" && !token_in.address.is_empty() {
        return Err(invalid(format!("{} has no tokens to swap from", chain_in.code)));
    }
    if !token_in.address.is_empty() && evm_address(&token_in.address).is_none() {
        return Err(invalid("tokenIn.address is not a token contract"));
    }
    let account = source_account(env, params, &net_in.kind)?;
    let recipient = destination(env, params, &account, chain_out)?;

    let pools = thorchain::pools(&nodes).await.map_err(thor_error)?;
    let pool_in = thorchain::pool_for(chain_in, &token_in.address, &pools).map_err(thor_error)?;
    let pool_out = thorchain::pool_for(chain_out, &token_out.address, &pools).map_err(thor_error)?;
    if pool_in.asset == pool_out.asset {
        return Err(invalid("tokenIn and tokenOut are the same asset"));
    }
    let decimals_in = decimals_in(chain_in, &token_in, || source_rpc(params, &net_in)).await?;
    let decimals_out = decimals_out(chain_out, &token_out, pool_out)?;

    // The amount, in base units — rounded down to what THORChain can count
    // (1e-8), so what is quoted is exactly what is deposited.
    let amount = str_param(params, &["amountIn", "AmountIn"]).ok_or_else(|| invalid("amountIn (base units) is required"))?;
    let amount = BigInt::parse_bytes(amount.as_bytes(), 10)
        .filter(|v| *v > BigInt::from(0))
        .ok_or_else(|| invalid(format!("amountIn {amount:?} is not a positive base-unit integer")))?;
    let thor_amount = thorchain::to_thor(&amount, decimals_in);
    let amount = thorchain::from_thor(&thor_amount, decimals_in);
    if thor_amount <= BigInt::from(0) {
        return Err(swap_err(400, "amount_too_small", "amountIn is below what THORChain can count"));
    }

    let slippage = thorchain::normalize_slippage(param(params, &["slippageBps", "SlippageBps"]).and_then(Value::as_u64).unwrap_or(0));
    let affiliate = match str_param(params, &["affiliate", "Affiliate"]) {
        None => None,
        Some(name) => {
            let bps = param(params, &["affiliateBps", "AffiliateBps"]).and_then(Value::as_u64).filter(|b| *b <= 1000);
            let ok_name = name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'));
            match bps {
                Some(bps) if ok_name => Some((name.to_owned(), bps as u16)),
                _ => return Err(invalid("affiliate is a THORName, with affiliateBps (0 to 1000)")),
            }
        }
    };
    let streaming = match param(params, &["streamingInterval", "StreamingInterval"]).and_then(Value::as_u64) {
        Some(interval) if interval > 0 => Some((interval, param(params, &["streamingQuantity", "StreamingQuantity"]).and_then(Value::as_u64).unwrap_or(0))),
        _ => None,
    };
    let terms = Terms {
        from_asset: pool_in.asset.clone(),
        to_asset: pool_out.asset.clone(),
        amount: thor_amount,
        destination: recipient.clone(),
        slippage_bps: slippage,
        affiliate,
        streaming,
    };

    let reply = thorchain::quote(&nodes, &terms).await.map_err(thor_error)?;
    let utxo = chain_in.kind == "bitcoin";
    let checked = thorchain::check_quote(&reply, &terms, &pools, now(), utxo).map_err(thor_error)?;

    // Where the deposit goes: an address of the source chain, and (EVM) the
    // router contract — both an active vault's, by every node's account.
    let vault = reply.inbound_address.clone();
    let router = reply.router.clone().filter(|r| !r.is_empty());
    let vault_ok = match chain_in.kind {
        "evm" => evm_address(&vault).is_some() && router.as_deref().is_some_and(|r| evm_address(r).is_some()),
        _ => crate::bitcoin::is_address_of(chain_in.chain_id, &vault) && router.is_none(),
    };
    if !vault_ok {
        return Err(swap_err(502, "quote_refused", format!("THORChain quote refused: {vault:?} is not a {} vault address", chain_in.code)));
    }
    thorchain::verify_inbound(&nodes, chain_in.code, &vault, router.as_deref()).await.map_err(thor_error)?;

    // An ERC-20 deposit is pulled by the router: it needs an allowance.
    let mut approval = json!({ "requiresApproval": false });
    if !token_in.address.is_empty() {
        let rpc = source_rpc(params, &net_in)?;
        let owner = evm_address(&account.address).ok_or_else(|| ApiError::new(500, "the account has no EVM address"))?;
        let spender = router.as_deref().and_then(evm_address).unwrap_or(ZERO);
        let current = allowance(&rpc, &token_in.address, &owner, &spender).await?;
        approval = json!({
            "requiresApproval": current < amount,
            "approvalSpender": router,
            "currentAllowance": crate::Amount::new_raw(current, decimals_in),
            "neededAllowance": crate::Amount::new_raw(amount.clone(), decimals_in),
        });
    }

    let thor_out = |s: &str| BigInt::parse_bytes(s.as_bytes(), 10).map(|v| crate::Amount::new_raw(thorchain::from_thor(&v, decimals_out), decimals_out));
    let expiry = reply.expiry.min(now() + QUOTE_TTL_SECS);
    let quote_id = format!("{QUOTE_PREFIX}{}", uuid::Uuid::new_v4().simple());
    let symbol = |t: &Token, pool: &thorchain::Pool| if t.symbol.is_empty() { pool.parts().map(|p| p.1.to_owned()).unwrap_or_default() } else { t.symbol.clone() };
    let token_json = |t: &Token, pool: &thorchain::Pool, decimals: i64| {
        json!({ "address": if t.address.is_empty() { "NATIVE" } else { t.address.as_str() }, "symbol": symbol(t, pool), "decimals": decimals })
    };
    let mut quote = json!({
        "quoteId": quote_id,
        "provider": thorchain::PROVIDER,
        "providerLabel": thorchain::PROVIDER_LABEL,
        "chain": net_in.kind,
        "network": net_ref(&net_in),
        "networkOut": net_ref(&net_out),
        "tokenIn": token_json(&token_in, pool_in, decimals_in),
        "tokenOut": token_json(&token_out, pool_out, decimals_out),
        "amountIn": crate::Amount::new_raw(amount.clone(), decimals_in),
        "amountOut": crate::Amount::new_raw(thorchain::from_thor(&checked.expected_out, decimals_out), decimals_out),
        "minAmountOut": crate::Amount::new_raw(thorchain::from_thor(&checked.min_out, decimals_out), decimals_out),
        "priceImpact": reply.fees.slippage_bps as f64 / 10_000.0,
        "feeBps": reply.fees.total_bps,
        "slippageBps": slippage,
        "route": [{ "venue": thorchain::PROVIDER_LABEL, "inSymbol": symbol(&token_in, pool_in), "outSymbol": symbol(&token_out, pool_out), "share": 1.0 }],
        "expiresAt": rfc3339(expiry),
        "from": account.address,
        "recipient": recipient,
        "memo": reply.memo,
        "inboundAddress": vault,
        "router": router,
        "fees": {
            "total": thor_out(&reply.fees.total),
            "outbound": thor_out(&reply.fees.outbound),
            "liquidity": thor_out(&reply.fees.liquidity),
            "affiliate": thor_out(&reply.fees.affiliate),
        },
        "estimatedSeconds": reply.total_swap_seconds,
    });
    for (k, v) in approval.as_object().into_iter().flatten() {
        quote[k] = v.clone();
    }

    let entry = Cached {
        quote: quote.clone(),
        account: account.id.clone(),
        network: net_ref(&net_in),
        kind: net_in.kind.clone(),
        chain_id: net_in.chain_id.clone(),
        code: chain_in.code.to_owned(),
        token: token_in.address.clone(),
        amount: amount.to_string(),
        vault,
        router: router.unwrap_or_default(),
        memo: reply.memo.clone(),
        expiry,
        gas_rate: reply.recommended_gas_rate.parse().unwrap_or(0),
        nodes,
    };
    let bytes = serde_json::to_vec(&entry).map_err(ApiError::internal)?;
    env.cache_store(&cache_key(&quote_id), &bytes, std::time::Duration::from_secs(30 * 60)).map_err(ApiError::internal)?;
    Ok(quote)
}

/// `Swap:quotes` for a cross-chain swap: the single THORChain attempt, a
/// refusal becoming the attempt's error rather than the request's.
pub async fn quotes_impl(env: &Env, params: &Value) -> ApiResult {
    let mut attempt = json!({ "provider": thorchain::PROVIDER, "providerLabel": thorchain::PROVIDER_LABEL });
    match quote_impl(env, params).await {
        Ok(q) => attempt["quote"] = q,
        Err(e) => {
            let (code, message) = e.message.split_once(": ").unwrap_or(("invalid_request", e.message.as_str()));
            attempt["error"] = json!({ "code": code, "message": message });
        }
    }
    Ok(json!({ "attempts": [attempt] }))
}

/// `params` with the account, the network and `tx` set — what
/// `Account:signAndSendTransaction` takes. The caller's `Keys` (or its
/// hardware-wallet link) pass through.
fn send_params(params: &Value, entry: &Cached, tx: Value) -> Value {
    let mut p = if params.is_object() { params.clone() } else { json!({}) };
    p["Id"] = json!(entry.account);
    p["Network"] = json!(entry.network);
    p["Transaction"] = tx;
    if let Some(keys) = param(params, &["Keys", "keys"]) {
        p["Keys"] = keys.clone();
    }
    p
}

/// The hash a send answered with (`hash` on EVM, `txid` on Bitcoin).
fn sent_hash(out: &Value) -> Option<String> {
    ["hash", "txid"].iter().find_map(|k| out.get(*k)).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// Wait for an EVM transaction to be mined, and succeed.
async fn wait_mined(rpc: &str, hash: &str) -> Result<(), ApiError> {
    for _ in 0..APPROVAL_WAIT_SECS / 3 {
        if let Ok(receipt) = crate::rpc::call_async(rpc, "eth_getTransactionReceipt", json!([hash])).await {
            match receipt.get("status").and_then(Value::as_str) {
                Some("0x1") => return Ok(()),
                Some(_) => return Err(swap_err(409, "approval_failed", format!("the approval {hash} was reverted"))),
                None => {}
            }
        }
        sleep_ms(3000).await;
    }
    Err(swap_err(504, "approval_pending", format!("the approval {hash} is not mined yet; execute again once it is")))
}

/// Send one `approve(router, value)` and wait for it to be mined.
/// (The signing futures below are boxed: nested inline they outgrow a
/// worker's stack.)
async fn send_approval(env: &Env, params: &Value, entry: &Cached, rpc: &str, router: &[u8; 20], value: &BigInt) -> Result<String, ApiError> {
    let call = json!({ "to": entry.token, "value": "0", "data": format!("0x095ea7b3{:0>64}{:0>64}", hex(router), value.to_str_radix(16)) });
    let out = Box::pin(super::account::sign_and_send_impl(env, &send_params(params, entry, call))).await?;
    let hash = sent_hash(&out).ok_or_else(|| swap_err(409, "approval_required", "the approval was signed but not sent; send it, then execute again"))?;
    wait_mined(rpc, &hash).await?;
    Ok(hash)
}

/// Give the router the allowance the deposit needs: an `approve` for exactly
/// the amount, waited for. A token that refuses to change a non-zero
/// allowance (USDT) gets it reset to zero first. Returns the hashes sent.
async fn approve(env: &Env, params: &Value, entry: &Cached, rpc: &str, router: &[u8; 20], amount: &BigInt, current: &BigInt) -> Result<Vec<String>, ApiError> {
    match Box::pin(send_approval(env, params, entry, rpc, router, amount)).await {
        Ok(hash) => Ok(vec![hash]),
        Err(e) if *current > BigInt::from(0) && e.message.contains("estimate gas") => {
            let reset = Box::pin(send_approval(env, params, entry, rpc, router, &BigInt::from(0))).await?;
            let set = Box::pin(send_approval(env, params, entry, rpc, router, amount)).await?;
            Ok(vec![reset, set])
        }
        Err(e) => Err(e),
    }
}

/// `Swap:execute` `{quoteId, Keys, FeeRate?, approve?}` for a quote issued
/// here: send the deposit that starts the swap. A software wallet needs its
/// `Keys`; a hardware wallet's account confirms on the device.
///
/// - Bitcoin family: one transaction paying the vault, the change back to the
///   sender and the memo in an `OP_RETURN` — planned by
///   `Account:prepareTransaction`, so `Inputs` / `Exclude` / `ConfirmedOnly`
///   apply. The fee rate is the higher of the node's estimate and THORChain's
///   recommendation, unless `FeeRate` says otherwise; an implausible rate is
///   refused rather than paid ([`deposit_fee_rate`]).
/// - EVM: a call of the THORChain router's `depositWithExpiry`, which reverts
///   if mined after the quote's expiry. A token needs an allowance first: it
///   is approved for exactly the amount here (`approve: false` refuses
///   instead, with `approval_required`).
///
/// Returns `{quoteId, provider, chain, network, hash, raw, url, orderId,
/// quote, approvalHashes?}`; `orderId` (the deposit's hash) is what
/// `Swap:orderStatus` follows.
pub async fn execute_impl(env: &Env, params: &Value) -> ApiResult {
    let quote_id = str_param(params, &["quoteId", "QuoteId"]).ok_or_else(|| invalid("quoteId is required"))?;
    let raw = env
        .cache_load(&cache_key(quote_id))
        .map_err(ApiError::internal)?
        .filter(|raw| !raw.is_empty())
        .ok_or_else(|| swap_err(404, "quote_not_found", "quote not found, expired or already executed; re-quote"))?;
    let entry: Cached = serde_json::from_slice(&raw).map_err(ApiError::internal)?;
    let expired = || swap_err(410, "quote_expired", "quote expired; re-quote");
    if now() + EXPIRY_MARGIN_SECS >= entry.expiry {
        return Err(expired());
    }
    let net = fetch_network(env, &entry.network)?;
    let amount = BigInt::parse_bytes(entry.amount.as_bytes(), 10).ok_or_else(|| ApiError::new(500, "bad cached amount"))?;
    let router = Some(entry.router.as_str()).filter(|r| !r.is_empty());
    // The vault may have been retired since the quote.
    thorchain::verify_inbound(&entry.nodes, &entry.code, &entry.vault, router).await.map_err(thor_error)?;

    let mut approval_hashes: Vec<String> = Vec::new();
    let tx = match entry.kind.as_str() {
        "bitcoin" => {
            let sats: u64 = entry.amount.parse().map_err(|_| ApiError::new(500, "bad cached amount"))?;
            let mut plan = json!({
                "ChainId": entry.chain_id,
                "Outputs": [{ "address": entry.vault, "amount": sats }],
                "Memo": entry.memo,
                "ChangeToSender": true,
            });
            for key in ["Inputs", "Exclude", "ConfirmedOnly"] {
                if let Some(v) = param(params, &[key]) {
                    plan[key] = v.clone();
                }
            }
            plan["FeeRate"] = match param(params, &["FeeRate", "feeRate"]).and_then(Value::as_u64).filter(|r| *r > 0) {
                Some(rate) => json!(rate),
                None => {
                    let rpc = source_rpc(params, &net)?;
                    let estimate = crate::recovery::sweep::fee_rate_for(&rpc, 2).await.unwrap_or(0);
                    json!(deposit_fee_rate(&entry.code, estimate, entry.gas_rate)?)
                }
            };
            let prepared = Box::pin(super::account::prepare_transaction_impl(env, &send_params(params, &entry, plan))).await?;
            let tx = prepared.get("Transaction").cloned().unwrap_or(Value::Null);
            // THORChain reads a deposit as: the vault first, at most one other
            // paying output (the change), and the memo.
            let outs = tx.get("Outputs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            let to_vault = outs.first().is_some_and(|o| o["address"] == json!(entry.vault) && o["amount"] == json!(sats));
            if !to_vault || outs.len() > 2 || tx["Memo"] != json!(entry.memo) {
                return Err(ApiError::new(500, "the planned deposit is not the one quoted"));
            }
            tx
        }
        "evm" => {
            let vault = evm_address(&entry.vault).ok_or_else(|| ApiError::new(500, "bad cached vault"))?;
            let router_bytes = router.and_then(evm_address).ok_or_else(|| ApiError::new(500, "bad cached router"))?;
            let expiry = entry.expiry.max(0) as u64;
            if entry.token.is_empty() {
                let data = thorchain::deposit_calldata(&vault, &ZERO, &amount, &entry.memo, expiry).map_err(ApiError::internal)?;
                json!({ "to": entry.router, "value": amount.to_string(), "data": format!("0x{}", hex(&data)) })
            } else {
                let token = evm_address(&entry.token).ok_or_else(|| ApiError::new(500, "bad cached token"))?;
                let account = crate::models::account::fetch(env, &entry.account).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "account not found"))?;
                let owner = evm_address(&account.address).ok_or_else(|| ApiError::new(500, "the account has no EVM address"))?;
                let rpc = source_rpc(params, &net)?;
                let current = allowance(&rpc, &entry.token, &owner, &router_bytes).await?;
                if current < amount {
                    if param(params, &["approve", "Approve"]).and_then(Value::as_bool) == Some(false) {
                        return Err(swap_err(409, "approval_required", format!("the THORChain router {} needs an allowance of {amount} on {}", entry.router, entry.token)));
                    }
                    approval_hashes = Box::pin(approve(env, params, &entry, &rpc, &router_bytes, &amount, &current)).await?;
                    if now() + EXPIRY_MARGIN_SECS >= entry.expiry {
                        return Err(swap_err(410, "quote_expired", "the approval went through but the quote expired meanwhile; re-quote (no new approval will be needed)"));
                    }
                }
                let data = thorchain::deposit_calldata(&vault, &token, &amount, &entry.memo, expiry).map_err(ApiError::internal)?;
                json!({ "to": entry.router, "value": "0", "data": format!("0x{}", hex(&data)) })
            }
        }
        other => return Err(swap_err(400, "unsupported_chain", format!("swaps cannot start from {other} networks yet"))),
    };

    let sent = Box::pin(super::account::sign_and_send_impl(env, &send_params(params, &entry, tx))).await?;
    let mut out = json!({
        "quoteId": quote_id,
        "provider": thorchain::PROVIDER,
        "chain": entry.kind,
        "network": entry.network,
        "quote": entry.quote,
    });
    if !approval_hashes.is_empty() {
        out["approvalHashes"] = json!(approval_hashes);
    }
    match sent_hash(&sent) {
        Some(hash) => {
            out["raw"] = sent.get("raw").cloned().unwrap_or(Value::Null);
            out["url"] = json!(net.transaction_url(&hash));
            out["orderId"] = json!(hash);
            out["hash"] = json!(hash);
            // One deposit per quote.
            let _ = env.cache_store(&cache_key(quote_id), b"", std::time::Duration::from_secs(1));
        }
        // An air-gapped signer: the deposit is waiting to be signed and
        // submitted; its hash will be the order id.
        None => out["signing"] = sent,
    }
    Ok(out)
}

/// [`execute_impl`] driven to completion on a thread of its own (native).
/// Threshold signing is deep: an unoptimized build needs nearly all of a
/// request worker's default stack for it alone, and a swap adds its own
/// frames on top (an approval, then the deposit).
#[cfg(not(target_arch = "wasm32"))]
pub fn execute(env: &Env, params: &Value) -> ApiResult {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("libwallet-swap".into())
            .stack_size(8 << 20)
            .spawn_scoped(scope, || crate::rt::block_on(Box::pin(execute_impl(env, params))))
            .map_err(ApiError::internal)?
            .join()
            .unwrap_or_else(|_| Err(ApiError::new(500, "the swap failed unexpectedly")))
    })
}

/// `Swap:orderStatus` `{orderId, provider: "thorchain"}` — where a swap
/// stands. `orderId` is the deposit's hash. Returns `{orderId, provider,
/// status, stage, txHash, failReason, refunded, remainingSeconds}`: `status`
/// is `pending` until THORChain has sent the payout (`success`, `txHash` being
/// it) or a refund (`failed`, `refunded: true`); `stage` says what is being
/// waited for (`inbound`, `confirming`, `swapping`, `outbound`, `done`).
pub async fn status_impl(_env: &Env, params: &Value) -> ApiResult {
    let order_id = str_param(params, &["orderId", "OrderId"]).ok_or_else(|| invalid("orderId is required"))?;
    let st = thorchain::status(&nodes(params)?, order_id).await.map_err(thor_error)?;
    let refunded = st.status == "refunded";
    Ok(json!({
        "orderId": order_id,
        "provider": thorchain::PROVIDER,
        "chain": "",
        "status": if refunded { "failed" } else { st.status },
        "stage": st.stage,
        "txHash": st.out_hash,
        "failReason": if refunded { "THORChain refunded the deposit: the swap could not pay the minimum" } else { "" },
        "refunded": refunded,
        "remainingSeconds": st.remaining_seconds,
    }))
}

/// Whether a `Swap:orderStatus` request follows a THORChain swap.
pub fn is_cross_status(params: &Value) -> bool {
    str_param(params, &["provider", "Provider"]) == Some(thorchain::PROVIDER)
}

/// `Swap:crossChainAssets` — the assets THORChain trades on the chains this
/// wallet has: `{assets: [{network, chain, asset, symbol, address, decimals,
/// canSend}]}`. `address` is `NATIVE` or the token contract; `canSend` is
/// false for an asset that can be swapped to but not from yet.
pub async fn assets_impl(_env: &Env, params: &Value) -> ApiResult {
    let pools = thorchain::pools(&nodes(params)?).await.map_err(thor_error)?;
    let mut assets = Vec::new();
    for pool in pools.iter().filter(|p| p.available()) {
        let Some((code, symbol, contract)) = pool.parts() else { continue };
        let Some(chain) = thorchain::CHAINS.iter().find(|c| c.code == code) else { continue };
        let native = contract.is_empty();
        if native && pool.asset != chain.native_asset() {
            continue;
        }
        assets.push(json!({
            "network": chain.network(),
            "chain": chain.code,
            "asset": pool.asset,
            "symbol": symbol,
            "address": if native { "NATIVE".to_owned() } else if chain.kind == "evm" { contract.to_ascii_lowercase() } else { contract.to_owned() },
            "decimals": if native { Some(chain.decimals) } else { pool.decimals.filter(|d| *d > 0) },
            "canSend": thorchain::can_send_from(chain.kind) && (native || chain.kind == "evm"),
        }));
    }
    Ok(json!({ "provider": thorchain::PROVIDER, "assets": assets }))
}

/// How far above the node's own estimate THORChain's recommended deposit fee
/// rate may sit. THORChain pads its rate so deposits confirm promptly; beyond
/// this the node answer (`recommended_gas_rate`) is treated as bogus.
const GAS_RATE_ESTIMATE_MULTIPLE: u64 = 3;

/// The highest fee rate (sat/vB) a deposit is sent at without the caller's own
/// `FeeRate`. Deliberately generous for real congestion, while stopping a
/// tampered recommendation from turning the deposit into a fee burn:
/// - DOGE: its relay floor is 0.01 DOGE/kB (1000 sat/vB); 50× that.
/// - BTC / LTC / BCH: 1000 sat/vB, above Bitcoin's worst congestion spikes
///   (hundreds of sat/vB); LTC and BCH normally sit at a few.
fn deposit_fee_rate_ceiling(code: &str) -> u64 {
    match code {
        "DOGE" => 50_000,
        _ => 1_000,
    }
}

/// The fee rate of a UTXO-chain deposit when the caller sets none: the higher
/// of the node's `estimate` and THORChain's `recommended` rate, refused (fail
/// closed, the caller can still pass `FeeRate`) when the recommendation is
/// over [`GAS_RATE_ESTIMATE_MULTIPLE`]× the estimate or the rate is over the
/// chain's [`deposit_fee_rate_ceiling`].
fn deposit_fee_rate(code: &str, estimate: u64, recommended: u64) -> Result<u64, ApiError> {
    if estimate > 0 && recommended > estimate.saturating_mul(GAS_RATE_ESTIMATE_MULTIPLE) {
        return Err(swap_err(
            502,
            "provider_unavailable",
            format!(
                "THORChain's recommended fee rate {recommended} sat/vB is over {GAS_RATE_ESTIMATE_MULTIPLE}x the node's estimate {estimate}; pass FeeRate"
            ),
        ));
    }
    let rate = estimate.max(recommended);
    let ceiling = deposit_fee_rate_ceiling(code);
    if rate > ceiling {
        return Err(swap_err(
            502,
            "provider_unavailable",
            format!("fee rate {rate} sat/vB is over the {ceiling} sat/vB ceiling for {code}; pass FeeRate"),
        ));
    }
    if rate == 0 {
        return Err(swap_err(502, "provider_unavailable", "no fee estimate; pass FeeRate"));
    }
    Ok(rate)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::sign::KeyDescription;

    #[test]
    fn deposit_fee_rate_is_bounded() {
        // The higher of the two while they agree.
        assert_eq!(deposit_fee_rate("BTC", 2, 3).unwrap(), 3);
        assert_eq!(deposit_fee_rate("BTC", 5, 3).unwrap(), 5);
        // No estimate: the recommendation, under the ceiling.
        assert_eq!(deposit_fee_rate("BTC", 0, 40).unwrap(), 40);
        assert_eq!(deposit_fee_rate("DOGE", 0, 2_000).unwrap(), 2_000);
        // A recommendation far above the node's estimate is refused.
        assert!(deposit_fee_rate("BTC", 2, 7).unwrap_err().message.contains("pass FeeRate"));
        assert!(deposit_fee_rate("BTC", 1, u64::MAX).is_err());
        // Above the chain's ceiling, from either side.
        assert!(deposit_fee_rate("BTC", 0, 5_000).is_err());
        assert!(deposit_fee_rate("LTC", 2_000, 2_000).is_err());
        assert!(deposit_fee_rate("BTC", 0, 0).is_err());
    }
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Routes = Arc<Mutex<Vec<(String, String)>>>;

    /// A mock THORNode *and* chain node on one port: the first route whose
    /// needle the request contains answers — a GET with its body as is, a
    /// JSON-RPC POST with it as the `result`. Every request is recorded.
    fn mock(routes: Vec<(&str, String)>) -> (String, Routes, Arc<Mutex<Vec<String>>>) {
        let routes: Routes = Arc::new(Mutex::new(routes.into_iter().map(|(n, b)| (n.to_owned(), b)).collect()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (r, log) = (routes.clone(), seen.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let found = r.lock().unwrap().iter().find(|(needle, _)| req.contains(needle.as_str())).map(|(_, b)| b.clone());
                let body = match (req.starts_with("GET "), found) {
                    (true, Some(b)) => b,
                    (true, None) => r#"{"code":5,"message":"not found"}"#.to_owned(),
                    (false, b) => format!(r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#, b.unwrap_or_else(|| "null".into())),
                };
                log.lock().unwrap().push(req);
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes());
            }
        });
        (format!("http://{addr}"), routes, seen)
    }

    fn set(routes: &Routes, needle: &str, body: String) {
        let mut r = routes.lock().unwrap();
        match r.iter_mut().find(|(n, _)| n == needle) {
            Some(entry) => entry.1 = body,
            None => r.insert(0, (needle.to_owned(), body)),
        }
    }

    const BTC_VAULT: &str = "bc1q0y356csjsefu3gtqe505he6p40a8dm7kd6ayht";
    const ETH_VAULT: &str = "0xf5f4ef1edc78d91ba7ddb8be70435e3735d3a26e";
    const ROUTER: &str = "0xD37BbE5744D730a1d98d8DC97c42F0Ca46aD7146";
    const USDT: &str = "0xdac17f958d2ee523a2206206994597c13d831ec7";

    fn pools() -> String {
        json!([
            { "asset": "BTC.BTC", "short_code": "b", "status": "Available", "balance_rune": "900" },
            { "asset": "ETH.ETH", "short_code": "e", "status": "Available", "balance_rune": "800" },
            { "asset": "ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7", "status": "Available", "decimals": 6, "balance_rune": "500" },
            { "asset": "SOL.SOL", "short_code": "o", "status": "Available", "decimals": 9, "balance_rune": "300" },
        ])
        .to_string()
    }

    fn vaults() -> String {
        json!([{ "status": "ActiveVault",
            "addresses": [{ "chain": "BTC", "address": BTC_VAULT }, { "chain": "ETH", "address": ETH_VAULT }],
            "routers": [{ "chain": "ETH", "router": ROUTER }] }])
        .to_string()
    }

    fn quote_reply(vault: &str, router: Option<&str>, memo: &str, out: &str) -> String {
        json!({
            "inbound_address": vault, "router": router, "expiry": now() + 900, "memo": memo,
            "expected_amount_out": out, "dust_threshold": "1000", "recommended_min_amount_in": "6000",
            "recommended_gas_rate": "3", "total_swap_seconds": 606,
            "fees": { "asset": "X", "affiliate": "0", "outbound": "14785", "liquidity": "71660", "total": "86445", "slippage_bps": 19, "total_bps": 24 },
        })
        .to_string()
    }

    struct Fixture {
        env: Env,
        btc: Account,
        eth: Account,
        keys: Vec<Value>,
    }

    fn fixture() -> Fixture {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        let pw = |p: &str| KeyDescription { kind: "Password".into(), key: p.into(), id: String::new() };
        let w = crate::models::wallet::create(&env, "W", "secp256k1", &[pw("passwordone"), pw("passwordtwo"), pw("passwordthree")]).unwrap();
        let btc = crate::models::account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let eth = crate::models::account::create(&env, &w.id, "", "ethereum", 0).unwrap();
        let keys = w.keys.iter().zip(["passwordone", "passwordtwo", "passwordthree"]).map(|(k, p)| json!({ "Type": "Password", "Id": k.id, "Key": p })).collect();
        Fixture { env, btc, eth, keys }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        crate::rt::block_on(f)
    }

    #[test]
    fn bitcoin_to_ether_quotes_checks_and_deposits_with_the_memo() {
        let f = fixture();
        let memo = format!("=:e:{}:35395306", f.eth.address);
        let (url, routes, _) = mock(vec![
            ("/thorchain/pools", pools()),
            ("/thorchain/vaults/asgard", vaults()),
            ("/thorchain/quote/swap", quote_reply(BTC_VAULT, None, &memo, "35752835")),
            (
                "modchain_assets",
                r#"{"assets":[{"asset":"NATIVE","txo":[
                    {"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"0.02000000","path":"m/0/7","script":"p2wpkh","height":5},
                    {"txo":"2222222222222222222222222222222222222222222222222222222222222222:1","amt":"0.00050000","path":"m/1/2","script":"p2wpkh","height":6}
                ]}]}"#
                    .to_owned(),
            ),
            ("estimatesmartfee", r#"{"feerate":0.00002}"#.to_owned()),
            ("sendrawtransaction", r#""ab12""#.to_owned()),
        ]);
        let ask = json!({
            "network": "bitcoin.bitcoin", "tokenIn": { "address": "NATIVE" }, "amountIn": "1000000",
            "networkOut": "evm.1", "tokenOut": { "address": "NATIVE" },
            "from": f.btc.id, "thornode": url, "RPC": url,
        });
        assert!(is_cross(&ask));

        // The destination defaults to the wallet's own account on the other chain.
        let q = run(quote_impl(&f.env, &ask)).unwrap();
        assert_eq!(q["provider"], "thorchain");
        assert_eq!(q["recipient"], json!(f.eth.address));
        assert_eq!(q["inboundAddress"], BTC_VAULT);
        assert_eq!(q["memo"], json!(memo));
        assert_eq!(q["amountIn"]["v"], "1000000", "{q}");
        // 1e-8 units of ETH → wei.
        assert_eq!(q["amountOut"]["v"], "357528350000000000");
        assert_eq!(q["minAmountOut"]["v"], "353953060000000000");
        assert_eq!(q["requiresApproval"], false);
        assert_eq!(q["estimatedSeconds"], 606);
        let quote_id = q["quoteId"].as_str().unwrap().to_owned();
        assert!(is_cross_quote(&json!({ "quoteId": quote_id })));

        // A node that points the swap elsewhere is refused before any quote is
        // issued: another destination, a lower minimum, a vault that is not one.
        let refused = |f: &Fixture| run(quote_impl(&f.env, &ask)).unwrap_err().message;
        set(&routes, "/thorchain/quote/swap", quote_reply(BTC_VAULT, None, "=:e:0x000000000000000000000000000000000000dEaD:35395306", "35752835"));
        assert!(refused(&f).starts_with("quote_refused: "), "{}", refused(&f));
        set(&routes, "/thorchain/quote/swap", quote_reply(BTC_VAULT, None, &format!("=:e:{}:1000", f.eth.address), "35752835"));
        assert!(refused(&f).contains("below"), "{}", refused(&f));
        set(&routes, "/thorchain/quote/swap", quote_reply("bc1qleccj86rxr9r0mp8v8pqkf7dqfjptmn96kxxs9", None, &memo, "35752835"));
        assert!(refused(&f).contains("not an active BTC vault"), "{}", refused(&f));
        set(&routes, "/thorchain/quote/swap", quote_reply(BTC_VAULT, None, &memo, "35752835"));

        // Execute: one transaction — the vault, the change back to the first
        // input's address, the memo.
        let out = execute(&f.env, &json!({ "quoteId": quote_id, "Keys": f.keys, "RPC": url })).unwrap();
        assert_eq!(out["hash"], "ab12", "{out}");
        assert_eq!(out["orderId"], "ab12");
        let raw = out["raw"].as_str().unwrap().trim_start_matches("0x");
        let raw: Vec<u8> = (0..raw.len() / 2).map(|i| u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).unwrap()).collect();
        let tx = outscript::btctx::BtcTx::from_bytes(&raw).unwrap();
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 3);
        let mut want = outscript::btctx::BtcTx::default();
        want.add_net_output("bitcoin", BTC_VAULT, 1_000_000).unwrap();
        assert_eq!(tx.outputs[0].script, want.outputs[0].script);
        assert_eq!(tx.outputs[0].amount.0, 1_000_000);
        // Change: to m/0/7, where the input came from.
        let (public, cc) = crate::bitcoin::account_keys(&f.btc).unwrap();
        let (child, _) = crate::hdderive::derive_pub_tweak(&public, &cc, &[0, 7]).unwrap();
        let mut back = outscript::btctx::BtcTx::default();
        back.add_net_output("bitcoin", &crate::bitcoin::hd_address(&child, "bitcoin").unwrap(), 1).unwrap();
        assert_eq!(tx.outputs[1].script, back.outputs[0].script);
        // Fee: the higher of the node's 2 sat/vB and THORChain's 3.
        let fee = 2_000_000 - 1_000_000 - tx.outputs[1].amount.0;
        assert_eq!(fee, (11 + 62 + 68 + 9 + 2 + memo.len() as u64) * 3);
        assert_eq!(tx.outputs[2].amount.0, 0);
        assert_eq!(tx.outputs[2].script, crate::bitcoin::memo_script(&memo).unwrap());

        // One deposit per quote.
        let again = execute(&f.env, &json!({ "quoteId": quote_id, "Keys": f.keys, "RPC": url })).unwrap_err();
        assert!(again.message.starts_with("quote_not_found"), "{}", again.message);
    }

    #[test]
    fn a_swap_needs_a_route_a_valid_destination_and_enough_to_cover_fees() {
        let f = fixture();
        let memo = format!("=:e:{}:35395306", f.eth.address);
        let (url, _, _) = mock(vec![
            ("/thorchain/pools", pools()),
            ("/thorchain/vaults/asgard", vaults()),
            ("/thorchain/quote/swap", quote_reply(BTC_VAULT, None, &memo, "35752835")),
        ]);
        let base = json!({
            "network": "bitcoin.bitcoin", "tokenIn": { "address": "NATIVE" }, "amountIn": "1000000",
            "networkOut": "evm.1", "tokenOut": { "address": "NATIVE" }, "from": f.btc.id, "thornode": url, "RPC": url,
        });
        let fail = |change: Value| {
            let mut p = base.clone();
            for (k, v) in change.as_object().unwrap() {
                p[k] = v.clone();
            }
            run(quote_impl(&f.env, &p)).unwrap_err().message
        };
        assert!(fail(json!({ "to": "bc1qnotanethaddress" })).contains("not a ETH address"));
        assert!(fail(json!({ "amountIn": "5000" })).starts_with("amount_too_small"));
        assert!(fail(json!({ "tokenOut": { "address": "0x1111111111111111111111111111111111111111", "decimals": 18 } })).starts_with("no_liquidity"));
        assert!(fail(json!({ "networkOut": "evm.137" })).starts_with("unsupported_chain"));
        assert!(fail(json!({ "network": "solana.mainnet", "networkOut": "bitcoin.bitcoin" })).starts_with("unsupported_chain"));
        assert!(fail(json!({ "networkOut": "bitcoin.bitcoin" })).contains("same asset"));
        // Solana is a destination: it needs an address to pay.
        assert!(fail(json!({ "networkOut": "solana.mainnet" })).contains("pass to"));

        let q = run(quotes_impl(&f.env, &{
            let mut p = base.clone();
            p["amountIn"] = json!("5000");
            p
        }))
        .unwrap();
        assert_eq!(q["attempts"][0]["error"]["code"], "amount_too_small");
    }

    #[test]
    fn ether_and_tokens_deposit_through_the_router() {
        let f = fixture();
        let btc_dest = receive_address(&f.btc, thorchain::chain_for("bitcoin", "bitcoin").unwrap()).unwrap();
        let memo = format!("=:b:{btc_dest}:161939");
        let (url, routes, seen) = mock(vec![
            ("/thorchain/pools", pools()),
            ("/thorchain/vaults/asgard", vaults()),
            ("/thorchain/quote/swap", quote_reply(ETH_VAULT, Some(ROUTER), &memo, "163575")),
            ("313ce567", r#""0x0000000000000000000000000000000000000000000000000000000000000006""#.to_owned()),
            ("dd62ed3e", r#""0x0000000000000000000000000000000000000000000000000000000000000000""#.to_owned()),
            ("eth_getTransactionCount", r#""0x5""#.to_owned()),
            ("eth_estimateGas", r#""0x186a0""#.to_owned()),
            ("eth_gasPrice", r#""0x3b9aca00""#.to_owned()),
            ("eth_sendRawTransaction", r#""0xfeed""#.to_owned()),
            ("eth_getTransactionReceipt", r#"{"status":"0x1"}"#.to_owned()),
        ]);
        let sent = |seen: &Arc<Mutex<Vec<String>>>| -> Vec<outscript::evmtx::EvmTx> {
            let log = seen.lock().unwrap();
            log.iter()
                .filter(|r| r.contains("eth_sendRawTransaction"))
                .map(|r| {
                    let h = r.split("\"params\":[\"0x").nth(1).unwrap().split('"').next().unwrap();
                    let bytes: Vec<u8> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect();
                    outscript::evmtx::EvmTx::from_bytes(&bytes).unwrap()
                })
                .collect()
        };

        // Native ETH: 0.05 ETH, rounded to THORChain's 1e-8.
        let ask = json!({
            "network": "evm.1", "tokenIn": { "address": "NATIVE" }, "amountIn": "50000000000000001",
            "networkOut": "bitcoin.bitcoin", "tokenOut": { "address": "NATIVE" }, "from": f.eth.id, "thornode": url, "RPC": url,
        });
        let q = run(quote_impl(&f.env, &ask)).unwrap();
        assert_eq!(q["amountIn"]["v"], "50000000000000000", "{q}");
        assert_eq!(q["amountOut"]["v"], "163575");
        assert_eq!(q["router"], ROUTER);
        assert_eq!(q["recipient"], json!(btc_dest));
        let out = execute(&f.env, &json!({ "quoteId": q["quoteId"], "Keys": f.keys, "RPC": url })).unwrap();
        assert_eq!(out["hash"], "0xfeed", "{out}");
        let txs = sent(&seen);
        assert_eq!(txs.len(), 1);
        assert!(txs[0].to.eq_ignore_ascii_case(ROUTER));
        assert_eq!(txs[0].value, outscript::U256::from(50_000_000_000_000_000u64));
        assert_eq!(txs[0].chain_id, 1);
        let expiry = chrono::DateTime::parse_from_rfc3339(q["expiresAt"].as_str().unwrap()).unwrap().timestamp() as u64;
        let vault = evm_address(ETH_VAULT).unwrap();
        assert_eq!(txs[0].data, thorchain::deposit_calldata(&vault, &ZERO, &BigInt::from(50_000_000_000_000_000u64), &memo, expiry).unwrap());

        // A router the vaults do not list is refused.
        set(&routes, "/thorchain/quote/swap", quote_reply(ETH_VAULT, Some("0x0000000000000000000000000000000000000bad"), &memo, "163575"));
        assert!(run(quote_impl(&f.env, &ask)).unwrap_err().message.starts_with("quote_refused"));
        set(&routes, "/thorchain/quote/swap", quote_reply(ETH_VAULT, Some(ROUTER), &memo, "163575"));

        // USDT: the router has no allowance, so the quote says so and execute
        // approves exactly the amount, waits, then deposits.
        seen.lock().unwrap().clear();
        let ask = json!({
            "network": "evm.1", "tokenIn": { "address": USDT, "symbol": "USDT" }, "amountIn": "100000000",
            "networkOut": "bitcoin.bitcoin", "tokenOut": { "address": "NATIVE" }, "from": f.eth.id, "thornode": url, "RPC": url,
        });
        let q = run(quote_impl(&f.env, &ask)).unwrap();
        assert_eq!(q["requiresApproval"], true, "{q}");
        assert_eq!(q["approvalSpender"], ROUTER);
        assert_eq!(q["tokenIn"]["decimals"], 6);
        assert!(seen.lock().unwrap().iter().any(|r| r.contains("amount=10000000000")), "100 USDT is 1e10 in THORChain units");
        let refused = execute(&f.env, &json!({ "quoteId": q["quoteId"], "Keys": f.keys, "RPC": url, "approve": false })).unwrap_err();
        assert!(refused.message.starts_with("approval_required"), "{}", refused.message);
        assert!(sent(&seen).is_empty());
        let out = execute(&f.env, &json!({ "quoteId": q["quoteId"], "Keys": f.keys, "RPC": url })).unwrap();
        assert_eq!(out["approvalHashes"], json!(["0xfeed"]));
        let txs = sent(&seen);
        assert_eq!(txs.len(), 2);
        assert!(txs[0].to.eq_ignore_ascii_case(USDT));
        let router_hex = ROUTER.trim_start_matches("0x").to_lowercase();
        assert_eq!(hex(&txs[0].data), format!("095ea7b3{router_hex:0>64}{:064x}", 100_000_000));
        assert!(txs[1].to.eq_ignore_ascii_case(ROUTER));
        assert_eq!(txs[1].value, outscript::U256::ZERO);
        let token = evm_address(USDT).unwrap();
        let expiry = chrono::DateTime::parse_from_rfc3339(q["expiresAt"].as_str().unwrap()).unwrap().timestamp() as u64;
        assert_eq!(txs[1].data, thorchain::deposit_calldata(&vault, &token, &BigInt::from(100_000_000), &memo, expiry).unwrap());

        // A wrong tokenIn.decimals is caught against the contract.
        let mut wrong = ask.clone();
        wrong["tokenIn"]["decimals"] = json!(18);
        assert!(run(quote_impl(&f.env, &wrong)).unwrap_err().message.contains("contract says 6"));
    }

    #[test]
    fn status_and_assets_come_from_the_node() {
        let f = fixture();
        let (url, _, _) = mock(vec![
            ("/thorchain/pools", pools()),
            (
                "/thorchain/tx/status/AB12",
                json!({ "stages": {
                    "inbound_observed": { "completed": true }, "inbound_confirmation_counted": { "completed": true },
                    "inbound_finalised": { "completed": true }, "swap_status": { "pending": false },
                    "swap_finalised": { "completed": true }, "outbound_signed": { "completed": true } },
                    "planned_out_txs": [{ "refund": true }], "out_txs": [{ "id": "C0FFEE" }] })
                .to_string(),
            ),
        ]);
        let st = run(status_impl(&f.env, &json!({ "orderId": "0xab12", "provider": "thorchain", "thornode": url }))).unwrap();
        assert_eq!((st["status"].as_str(), st["refunded"].as_bool(), st["txHash"].as_str()), (Some("failed"), Some(true), Some("C0FFEE")));
        assert!(run(status_impl(&f.env, &json!({ "orderId": "not a hash", "thornode": url }))).is_err());

        let a = run(assets_impl(&f.env, &json!({ "thornode": url }))).unwrap();
        let assets = a["assets"].as_array().unwrap();
        assert_eq!(assets.len(), 4);
        let usdt = assets.iter().find(|x| x["symbol"] == "USDT").unwrap();
        assert_eq!((usdt["network"].as_str(), usdt["address"].as_str(), usdt["decimals"].as_i64(), usdt["canSend"].as_bool()), (Some("evm.1"), Some(USDT), Some(6), Some(true)));
        let sol = assets.iter().find(|x| x["symbol"] == "SOL").unwrap();
        assert_eq!((sol["address"].as_str(), sol["canSend"].as_bool()), (Some("NATIVE"), Some(false)));
    }

    /// Against the real network (`THOR_LIVE=1`): quotes only, nothing is sent.
    #[test]
    #[ignore]
    fn live_quotes() {
        if std::env::var("THOR_LIVE").is_err() {
            return;
        }
        let f = fixture();
        let assets = run(assets_impl(&f.env, &json!({}))).unwrap();
        let assets = assets["assets"].as_array().unwrap();
        println!("{} assets: {}", assets.len(), assets.iter().map(|a| a["asset"].as_str().unwrap().split('-').next().unwrap().to_owned()).collect::<Vec<_>>().join(" "));
        assert!(assets.iter().any(|a| a["asset"] == "BTC.BTC"));
        let sol = "3agMW8sxRa98zAnfUBsMiwhA7YUBLZjJDpgq5WFZDmRE";
        let usdt = json!({ "address": USDT, "decimals": 6 });
        let native = json!({ "address": "NATIVE" });
        for (net_in, amount, net_out, token_out, to) in [
            ("bitcoin.bitcoin", "1000000", "evm.1", &native, None),
            ("bitcoin.bitcoin", "1000000", "evm.1", &usdt, None),
            ("bitcoin.dogecoin", "200000000000", "bitcoin.litecoin", &native, None),
            ("bitcoin.bitcoin-cash", "100000000", "bitcoin.bitcoin", &native, None),
            ("bitcoin.litecoin", "500000000", "solana.mainnet", &native, Some(sol)),
            ("evm.1", "100000000000000000", "bitcoin.bitcoin", &native, None),
            ("evm.1", "100000000000000000", "bitcoin.bitcoin-cash", &native, None),
        ] {
            let mut ask = json!({ "network": net_in, "tokenIn": native, "amountIn": amount, "networkOut": net_out, "tokenOut": token_out });
            if let Some(to) = to {
                ask["to"] = json!(to);
            }
            let q = run(quote_impl(&f.env, &ask)).unwrap_or_else(|e| panic!("{net_in} -> {net_out}: {}", e.message));
            println!(
                "{net_in} {} -> {net_out} {} (min {}) to {} via {} memo {:?} ~{}s",
                q["amountIn"]["v"], q["amountOut"]["v"], q["minAmountOut"]["v"], q["recipient"], q["inboundAddress"], q["memo"], q["estimatedSeconds"]
            );
        }
    }
}
