//! THORChain: native cross-chain swaps (BTC ↔ ETH ↔ LTC ↔ DOGE ↔ BCH ↔ …).
//!
//! A swap is an ordinary transfer on the source chain: the coins go to one of
//! THORChain's vaults with a *memo* naming what to swap to and where to send
//! it (`=:<asset>:<destination>:<minimum>`). THORChain then pays the
//! destination from its vault on the other chain, or refunds the sender when
//! the minimum cannot be met.
//!
//! This module is the protocol side, shared by native and wasm: the chains and
//! assets, the THORNode calls (quote, vaults, pools, status) and — because the
//! vault address and the memo come from a node the wallet does not run — the
//! checks made on a quote before anything is signed:
//!
//! - the memo is read back and must name the asset, the destination and at
//!   least the minimum the user was shown, and nothing else ([`check_memo`]);
//! - the address to pay (and, on EVM chains, the router contract) must belong
//!   to an *active* vault according to every configured node
//!   ([`verify_inbound`]);
//! - the quote must not be expired, and the amount must clear the dust
//!   threshold and the recommended minimum.
//!
//! Building and signing the deposit lives in `handlers::crosschain`.

use std::collections::BTreeMap;
use std::time::Duration;

use num_bigint::BigInt;
use serde::Deserialize;
use serde_json::Value;

use crate::{Error, Result};

/// The provider name quotes carry.
pub const PROVIDER: &str = "thorchain";
/// Its display label.
pub const PROVIDER_LABEL: &str = "THORChain";

/// THORNode API bases asked when the host configures none. Every node in the
/// list must agree on the vault a quote names (see [`verify_inbound`]).
pub const DEFAULT_NODES: &[&str] = &["https://gateway.liquify.com/chain/thorchain_api"];

/// Slippage tolerance when the caller gives none: 1%. A swap that would pay
/// less than the minimum is refunded by THORChain (less its fees).
pub const DEFAULT_SLIPPAGE_BPS: u16 = 100;
/// The widest tolerance accepted.
pub const MAX_SLIPPAGE_BPS: u16 = 5000;

/// THORChain counts every asset in 1e-8 units, whatever its own decimals.
const THOR_DECIMALS: i64 = 8;

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn err(msg: impl Into<String>) -> Error {
    Error::Env(msg.into())
}

/// A chain THORChain connects that this wallet also has.
#[derive(Debug, PartialEq, Eq)]
pub struct Chain {
    /// THORChain's name for it (`BTC`, `ETH`, `BSC`, …).
    pub code: &'static str,
    /// The wallet's network type and chain id.
    pub kind: &'static str,
    pub chain_id: &'static str,
    /// The native coin: symbol and decimals.
    pub symbol: &'static str,
    pub decimals: i64,
}

impl Chain {
    /// The native coin's asset name (`BTC.BTC`, `BSC.BNB`).
    pub fn native_asset(&self) -> String {
        format!("{}.{}", self.code, self.symbol)
    }
    /// The wallet's `type.chainId` key for this network.
    pub fn network(&self) -> String {
        format!("{}.{}", self.kind, self.chain_id)
    }
}

/// The chains swaps can start from or arrive on.
pub const CHAINS: &[Chain] = &[
    Chain { code: "BTC", kind: "bitcoin", chain_id: "bitcoin", symbol: "BTC", decimals: 8 },
    Chain { code: "LTC", kind: "bitcoin", chain_id: "litecoin", symbol: "LTC", decimals: 8 },
    Chain { code: "DOGE", kind: "bitcoin", chain_id: "dogecoin", symbol: "DOGE", decimals: 8 },
    Chain { code: "BCH", kind: "bitcoin", chain_id: "bitcoin-cash", symbol: "BCH", decimals: 8 },
    Chain { code: "ETH", kind: "evm", chain_id: "1", symbol: "ETH", decimals: 18 },
    Chain { code: "BSC", kind: "evm", chain_id: "56", symbol: "BNB", decimals: 18 },
    Chain { code: "AVAX", kind: "evm", chain_id: "43114", symbol: "AVAX", decimals: 18 },
    Chain { code: "BASE", kind: "evm", chain_id: "8453", symbol: "ETH", decimals: 18 },
    Chain { code: "SOL", kind: "solana", chain_id: "mainnet", symbol: "SOL", decimals: 9 },
    Chain { code: "TRON", kind: "tron", chain_id: "mainnet", symbol: "TRX", decimals: 6 },
];

/// The THORChain chain for a wallet network, if it is one.
pub fn chain_for(kind: &str, chain_id: &str) -> Option<&'static Chain> {
    CHAINS.iter().find(|c| c.kind == kind && c.chain_id == chain_id)
}

/// Whether a swap can be *sent* from this kind of network. Solana and Tron
/// are destinations only for now: their transfers cannot carry a memo yet.
pub fn can_send_from(kind: &str) -> bool {
    matches!(kind, "bitcoin" | "evm")
}

/// A liquidity pool, as `/thorchain/pools` lists it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Pool {
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub short_code: String,
    #[serde(default)]
    pub status: String,
    /// The asset's own decimals when they are not 8 (absent otherwise).
    #[serde(default)]
    pub decimals: Option<i64>,
    #[serde(default)]
    pub balance_rune: String,
    #[serde(default)]
    pub trading_halted: bool,
}

impl Pool {
    pub fn available(&self) -> bool {
        self.status == "Available" && !self.trading_halted
    }
    fn depth(&self) -> BigInt {
        BigInt::parse_bytes(self.balance_rune.as_bytes(), 10).unwrap_or_default()
    }
    /// `(chain, symbol, contract)` of the asset name.
    pub fn parts(&self) -> Option<(&str, &str, &str)> {
        let (chain, rest) = self.asset.split_once('.')?;
        let (symbol, contract) = rest.split_once('-').unwrap_or((rest, ""));
        Some((chain, symbol, contract))
    }
}

/// Whether a token reference means the chain's native coin.
pub fn is_native(address: &str) -> bool {
    let a = address.trim();
    a.is_empty() || a.eq_ignore_ascii_case("NATIVE")
}

/// The pool of the asset `token` names on `chain`: the native coin, or the
/// token whose contract it is. Refused when THORChain has no tradable pool
/// for it.
pub fn pool_for<'a>(chain: &Chain, token: &str, pools: &'a [Pool]) -> Result<&'a Pool> {
    // An `Asset:list` key (`evm.1.0xdac1…`) reduces to the bare contract.
    let token = token.trim().rsplit('.').next().unwrap_or("");
    let native = chain.native_asset();
    let pool = pools.iter().find(|p| {
        if is_native(token) {
            p.asset == native
        } else {
            p.parts().is_some_and(|(c, _, contract)| c == chain.code && !contract.is_empty() && contract.eq_ignore_ascii_case(token))
        }
    });
    match pool {
        Some(p) if p.available() => Ok(p),
        Some(p) => Err(err(format!("no route: THORChain's {} pool is not trading", p.asset))),
        None => Err(err(format!("no route: THORChain has no pool for {token} on {}", chain.code))),
    }
}

/// Base units of an asset with `decimals` → THORChain's 1e-8 units (rounded
/// down).
pub fn to_thor(amount: &BigInt, decimals: i64) -> BigInt {
    scale(amount, decimals, THOR_DECIMALS)
}

/// THORChain's 1e-8 units → base units of an asset with `decimals`.
pub fn from_thor(amount: &BigInt, decimals: i64) -> BigInt {
    scale(amount, THOR_DECIMALS, decimals)
}

fn scale(amount: &BigInt, from: i64, to: i64) -> BigInt {
    let pow = |n: i64| BigInt::from(10u32).pow(n.clamp(0, 77) as u32);
    if to >= from {
        amount * pow(to - from)
    } else {
        amount / pow(from - to)
    }
}

/// The slippage tolerance to ask for: the caller's, 1% when none, capped.
pub fn normalize_slippage(bps: u64) -> u16 {
    match bps {
        0 => DEFAULT_SLIPPAGE_BPS,
        b => b.min(MAX_SLIPPAGE_BPS as u64) as u16,
    }
}

/// What a swap asks for; turned into the quote request and checked against
/// the memo the node answers with.
#[derive(Debug, Clone)]
pub struct Terms {
    pub from_asset: String,
    pub to_asset: String,
    /// In THORChain's 1e-8 units.
    pub amount: BigInt,
    pub destination: String,
    pub slippage_bps: u16,
    /// A THORName (or address) taking an affiliate fee, and its basis points.
    pub affiliate: Option<(String, u16)>,
    /// A streaming swap: `(interval in blocks, quantity; 0 = the most)`.
    pub streaming: Option<(u64, u64)>,
}

impl Terms {
    /// The `/thorchain/quote/swap` query string.
    pub fn query(&self) -> String {
        let mut q: BTreeMap<String, String> = BTreeMap::new();
        q.insert("from_asset".into(), self.from_asset.clone());
        q.insert("to_asset".into(), self.to_asset.clone());
        q.insert("amount".into(), self.amount.to_string());
        q.insert("destination".into(), self.destination.clone());
        q.insert("liquidity_tolerance_bps".into(), self.slippage_bps.to_string());
        if let Some((name, bps)) = &self.affiliate {
            q.insert("affiliate".into(), name.clone());
            q.insert("affiliate_bps".into(), bps.to_string());
        }
        if let Some((interval, quantity)) = self.streaming {
            q.insert("streaming_interval".into(), interval.to_string());
            q.insert("streaming_quantity".into(), quantity.to_string());
        }
        crate::rest::encode_query(&q)
    }
}

/// The fees of a quote, in the destination asset (1e-8 units).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuoteFees {
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub affiliate: String,
    #[serde(default)]
    pub outbound: String,
    #[serde(default)]
    pub liquidity: String,
    #[serde(default)]
    pub total: String,
    #[serde(default)]
    pub slippage_bps: i64,
    #[serde(default)]
    pub total_bps: i64,
}

/// A `/thorchain/quote/swap` answer.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuoteReply {
    #[serde(default)]
    pub inbound_address: String,
    #[serde(default)]
    pub router: Option<String>,
    /// Unix seconds; nothing may be sent after it.
    #[serde(default)]
    pub expiry: i64,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub expected_amount_out: String,
    #[serde(default)]
    pub fees: QuoteFees,
    #[serde(default)]
    pub dust_threshold: String,
    #[serde(default)]
    pub recommended_min_amount_in: String,
    #[serde(default)]
    pub recommended_gas_rate: String,
    #[serde(default)]
    pub inbound_confirmation_seconds: Option<u64>,
    #[serde(default)]
    pub outbound_delay_seconds: Option<u64>,
    #[serde(default)]
    pub total_swap_seconds: Option<u64>,
}

/// A quote that passed [`check_quote`].
#[derive(Debug, Clone)]
pub struct Checked {
    /// What THORChain expects to pay, and the least it may (1e-8 units).
    pub expected_out: BigInt,
    pub min_out: BigInt,
}

fn digits(s: &str) -> Option<BigInt> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| BigInt::parse_bytes(s.as_bytes(), 10)).flatten()
}

/// A memo's limit: plain digits, or THORChain's shortened `<digits>e<zeros>`.
fn parse_limit(s: &str) -> Option<BigInt> {
    match s.split_once(['e', 'E']) {
        None => digits(s),
        Some((mantissa, exp)) => {
            let exp: u32 = exp.parse().ok().filter(|e| *e <= 30)?;
            Some(digits(mantissa)? * BigInt::from(10u32).pow(exp))
        }
    }
}

/// Whether the asset a memo names (`e`, `ETH.USDT`, `ETH.USDT-EC7`, or in
/// full) is `to_asset` — resolved the way THORChain resolves it: a short code,
/// else the deepest pool matching the abbreviation.
fn memo_names_asset(field: &str, to_asset: &str, pools: &[Pool]) -> bool {
    let field = field.to_ascii_uppercase();
    if field == to_asset.to_ascii_uppercase() {
        return true;
    }
    if let Some(p) = pools.iter().find(|p| !p.short_code.is_empty() && p.short_code.eq_ignore_ascii_case(&field)) {
        return p.asset.eq_ignore_ascii_case(to_asset);
    }
    // `CHAIN.SYMBOL` or `CHAIN.SYMBOL-<address suffix>`.
    let (head, suffix) = field.split_once('-').unwrap_or((field.as_str(), ""));
    if !head.contains('.') {
        return false;
    }
    let prefix = format!("{head}-");
    let deepest = pools
        .iter()
        .filter(|p| {
            let a = p.asset.to_ascii_uppercase();
            a.starts_with(&prefix) && a.ends_with(suffix)
        })
        .max_by_key(|p| p.depth());
    deepest.is_some_and(|p| p.asset.eq_ignore_ascii_case(to_asset))
}

/// Destination addresses compare exactly, except where the chain's own form
/// is case-insensitive (EVM hex) or optionally prefixed (BCH cashaddr).
fn same_address(a: &str, b: &str) -> bool {
    let strip = |s: &str| s.strip_prefix("bitcoincash:").map(str::to_owned).unwrap_or_else(|| s.to_owned());
    let (a, b) = (strip(a), strip(b));
    if a.starts_with("0x") || a.starts_with("0X") {
        return a.eq_ignore_ascii_case(&b);
    }
    a == b
}

/// Read a swap memo back and check it says what was asked — and only that:
/// `=:<to_asset>:<destination>:<limit>[/<interval>/<quantity>][:<affiliate>:<bps>]`.
/// Returns the limit (the least THORChain may pay, 1e-8 units).
pub fn check_memo(memo: &str, terms: &Terms, pools: &[Pool]) -> Result<BigInt> {
    let bad = |why: &str| err(format!("THORChain quote refused: its memo {memo:?} {why}"));
    let parts: Vec<&str> = memo.split(':').collect();
    if !matches!(parts.first().map(|f| f.to_ascii_lowercase()).as_deref(), Some("=" | "s" | "swap")) {
        return Err(bad("is not a swap"));
    }
    if parts.len() < 4 || parts.len() > 6 {
        return Err(bad("does not have the fields of a plain swap"));
    }
    if !memo_names_asset(parts[1], &terms.to_asset, pools) {
        return Err(bad(&format!("does not swap to {}", terms.to_asset)));
    }
    if !same_address(parts[2], &terms.destination) {
        return Err(bad("pays another address"));
    }
    let mut limit_parts = parts[3].split('/');
    let limit = limit_parts.next().and_then(parse_limit).filter(|l| *l > BigInt::from(0)).ok_or_else(|| bad("sets no minimum"))?;
    let stream: Vec<&str> = limit_parts.collect();
    // `/<interval>/<quantity>` splits the swap into parts for a better price;
    // the limit still holds for the whole. The node adds it on its own for a
    // swap large against the pool, so it is accepted unasked — but when asked
    // for it must be what was asked.
    let numeric = |v: &str| v.parse::<u64>().ok();
    match (terms.streaming, stream.as_slice()) {
        (None, []) => {}
        (None, [i, q]) if numeric(i).is_some() && numeric(q).is_some() => {}
        (Some((interval, quantity)), [i, q]) if numeric(i) == Some(interval) && numeric(q) == Some(quantity) => {}
        _ => return Err(bad("does not stream the swap as asked")),
    }
    let affiliate = (parts.get(4).copied().unwrap_or(""), parts.get(5).copied().unwrap_or(""));
    match (&terms.affiliate, affiliate) {
        (None, ("", "" | "0")) => {}
        (Some((name, bps)), (n, b)) if n == name && b.parse() == Ok(*bps) => {}
        _ => return Err(bad("names an affiliate that was not asked for")),
    }
    Ok(limit)
}

/// Check a quote against what was asked, at `now` (unix seconds): not
/// expired, the amount above the dust threshold and the recommended minimum,
/// the memo saying exactly what was asked, and its limit no lower than the
/// tolerance allows. `utxo` adds the 80-byte `OP_RETURN` limit.
pub fn check_quote(reply: &QuoteReply, terms: &Terms, pools: &[Pool], now: i64, utxo: bool) -> Result<Checked> {
    if reply.inbound_address.is_empty() || reply.memo.is_empty() {
        return Err(err("THORChain quote refused: no vault address or memo in it"));
    }
    if reply.expiry <= now + 30 {
        return Err(err("THORChain quote refused: it is already expired"));
    }
    let expected = digits(&reply.expected_amount_out).filter(|v| *v > BigInt::from(0)).ok_or_else(|| err("no route: THORChain expects to pay nothing for this amount"))?;
    if let Some(min) = digits(&reply.recommended_min_amount_in) {
        if terms.amount < min {
            return Err(err(format!("amount too small: THORChain's fees need at least {min} (1e-8 units) of {}", terms.from_asset)));
        }
    }
    if let Some(dust) = digits(&reply.dust_threshold) {
        if terms.amount <= dust {
            return Err(err(format!("amount too small: at or below the dust threshold {dust} of {}", terms.from_asset)));
        }
    }
    if utxo && reply.memo.len() > crate::bitcoin::MAX_MEMO_BYTES {
        return Err(err(format!("THORChain quote refused: its memo is {} bytes, over the {} an OP_RETURN carries", reply.memo.len(), crate::bitcoin::MAX_MEMO_BYTES)));
    }
    let limit = check_memo(&reply.memo, terms, pools)?;
    // The limit must honour the tolerance: expected × (1 − slippage), give or
    // take the node's rounding. A lower one would let the swap settle for less
    // than the user was told.
    let floor = &expected * BigInt::from(10_000 - terms.slippage_bps as i64) / BigInt::from(10_000);
    if &limit * BigInt::from(1000) < &floor * BigInt::from(999) {
        return Err(err(format!("THORChain quote refused: its minimum {limit} is below the {floor} the tolerance allows")));
    }
    if limit > expected {
        return Err(err("THORChain quote refused: its minimum is above what it expects to pay"));
    }
    Ok(Checked { expected_out: expected, min_out: limit })
}

/// Whether `address` (and `router`, on a chain that has one) belongs to an
/// **active** vault for `chain` in a `/thorchain/vaults/asgard` answer.
pub fn vault_lists(vaults: &Value, chain: &str, address: &str, router: Option<&str>) -> bool {
    let Some(list) = vaults.as_array() else { return false };
    list.iter().filter(|v| v.get("status").and_then(Value::as_str) == Some("ActiveVault")).any(|v| {
        let field = |entry: &Value, key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("").to_owned();
        let has_address = v.get("addresses").and_then(Value::as_array).is_some_and(|a| {
            a.iter().any(|e| field(e, "chain") == chain && same_address(&field(e, "address"), address))
        });
        let has_router = match router {
            None => true,
            Some(r) => v.get("routers").and_then(Value::as_array).is_some_and(|a| {
                a.iter().any(|e| field(e, "chain") == chain && field(e, "router").eq_ignore_ascii_case(r))
            }),
        };
        has_address && has_router
    })
}

/// GET `path` from the THORNode at `base`. A node-side refusal (`{code,
/// message}`) comes back as its message.
pub async fn get(base: &str, path: &str) -> Result<Value> {
    let url = format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/'));
    let req = rsurl::aio::Request::new("GET", &url).header("Accept", "application/json").timeout(HTTP_TIMEOUT);
    let resp = crate::rpc::aio_send(&req).await.map_err(|e| err(format!("thornode unreachable: {e}")))?;
    let body: Value = serde_json::from_slice(&resp.body).map_err(|e| err(format!("thornode unreachable: bad answer (HTTP {}): {e}", resp.status)))?;
    let refusal = body.get("message").or_else(|| body.get("error")).and_then(Value::as_str);
    match refusal {
        Some(msg) if resp.status >= 400 || body.get("code").is_some() => Err(err(format!("thornode: {msg}"))),
        _ if resp.status >= 400 => Err(err(format!("thornode unreachable: HTTP {}", resp.status))),
        _ => Ok(body),
    }
}

/// GET `path` from the first node that answers.
pub async fn get_any(nodes: &[String], path: &str) -> Result<Value> {
    let mut last = err("no THORNode configured");
    for node in nodes {
        match get(node, path).await {
            Ok(v) => return Ok(v),
            // A refusal is the answer; only an unreachable node is skipped.
            Err(e) if !e.to_string().contains("thornode unreachable") => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The pools (tradable assets).
pub async fn pools(nodes: &[String]) -> Result<Vec<Pool>> {
    let v = get_any(nodes, "thorchain/pools").await?;
    serde_json::from_value(v).map_err(|e| err(format!("thornode unreachable: bad pools answer: {e}")))
}

/// Ask for a swap quote.
pub async fn quote(nodes: &[String], terms: &Terms) -> Result<QuoteReply> {
    let v = get_any(nodes, &format!("thorchain/quote/swap?{}", terms.query())).await?;
    serde_json::from_value(v).map_err(|e| err(format!("thornode unreachable: bad quote answer: {e}")))
}

/// Check that the address a quote says to pay — and its router — is an active
/// vault's, according to **every** configured node (each must answer and
/// agree). With independent nodes configured, one lying node cannot redirect
/// a deposit.
pub async fn verify_inbound(nodes: &[String], chain: &str, address: &str, router: Option<&str>) -> Result<()> {
    if nodes.is_empty() {
        return Err(err("no THORNode configured"));
    }
    for node in nodes {
        let vaults = get(node, "thorchain/vaults/asgard").await?;
        if !vault_lists(&vaults, chain, address, router) {
            return Err(err(format!("THORChain quote refused: {address} is not an active {chain} vault according to {node}")));
        }
    }
    Ok(())
}

/// Where a swap stands, from `/thorchain/tx/status/<hash>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `pending`, `success` or `refunded`.
    pub status: &'static str,
    /// What is being waited for: `inbound` (the deposit to be seen),
    /// `confirming` (its confirmations), `swapping`, `outbound` (the payout to
    /// be signed and sent), or `done`.
    pub stage: &'static str,
    /// The payout (or refund) transaction on the other chain, once sent.
    pub out_hash: String,
    /// Seconds the current stage is expected to still take, when known.
    pub remaining_seconds: Option<u64>,
}

/// Read a `/thorchain/tx/status/<hash>` answer.
pub fn parse_status(v: &Value) -> Status {
    let stage = |name: &str| v.pointer(&format!("/stages/{name}"));
    let completed = |name: &str| stage(name).and_then(|s| s.get("completed")).and_then(Value::as_bool);
    let seconds = |name: &str, key: &str| stage(name).and_then(|s| s.get(key)).and_then(Value::as_u64).filter(|s| *s > 0);
    let pending = |stage, remaining_seconds| Status { status: "pending", stage, out_hash: String::new(), remaining_seconds };

    if completed("inbound_observed") != Some(true) {
        return pending("inbound", None);
    }
    if completed("inbound_confirmation_counted") == Some(false) {
        return pending("confirming", seconds("inbound_confirmation_counted", "remaining_confirmation_seconds"));
    }
    if completed("inbound_finalised") != Some(true) {
        return pending("confirming", None);
    }
    if stage("swap_status").and_then(|s| s.get("pending")).and_then(Value::as_bool) == Some(true) || completed("swap_finalised") == Some(false) {
        return pending("swapping", None);
    }
    if completed("outbound_delay") == Some(false) {
        return pending("outbound", seconds("outbound_delay", "remaining_delay_seconds"));
    }
    if completed("outbound_signed") == Some(false) {
        return pending("outbound", None);
    }
    // Sent: the payout's hash is the first real one among the out txs.
    let out_hash = v
        .get("out_txs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("id").and_then(Value::as_str))
        .find(|id| !id.is_empty() && id.bytes().any(|b| b != b'0'))
        .unwrap_or("")
        .to_owned();
    let planned = v.get("planned_out_txs").and_then(Value::as_array);
    if planned.is_none_or(|p| p.is_empty()) && v.get("out_txs").and_then(Value::as_array).is_none_or(|o| o.is_empty()) {
        return pending("outbound", None);
    }
    let refunded = planned.is_some_and(|p| p.iter().any(|t| t.get("refund").and_then(Value::as_bool) == Some(true)));
    Status { status: if refunded { "refunded" } else { "success" }, stage: "done", out_hash, remaining_seconds: None }
}

/// The status of the swap whose deposit is `hash` (as the source chain names
/// it; a `0x` prefix is dropped).
pub async fn status(nodes: &[String], hash: &str) -> Result<Status> {
    let id = hash.trim().trim_start_matches("0x").to_ascii_uppercase();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err("orderId is the deposit's transaction hash"));
    }
    Ok(parse_status(&get_any(nodes, &format!("thorchain/tx/status/{id}")).await?))
}

/// ABI-encoded `depositWithExpiry(vault, asset, amount, memo, expiry)` — the
/// THORChain router call that deposits on an EVM chain. `asset` is the zero
/// address for the native coin (sent as the call's value).
pub fn deposit_calldata(vault: &[u8; 20], asset: &[u8; 20], amount: &BigInt, memo: &str, expiry: u64) -> Result<Vec<u8>> {
    let word = |v: &BigInt| -> Result<[u8; 32]> {
        let (sign, bytes) = v.to_bytes_be();
        if sign == num_bigint::Sign::Minus || bytes.len() > 32 {
            return Err(err("amount does not fit a uint256"));
        }
        let mut w = [0u8; 32];
        w[32 - bytes.len()..].copy_from_slice(&bytes);
        Ok(w)
    };
    let address = |a: &[u8; 20]| {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a);
        w
    };
    let mut out = outscript::evmabi::function_selector("depositWithExpiry(address,address,uint256,string,uint256)").to_vec();
    out.extend_from_slice(&address(vault));
    out.extend_from_slice(&address(asset));
    out.extend_from_slice(&word(amount)?);
    out.extend_from_slice(&word(&BigInt::from(160))?); // offset of the memo
    out.extend_from_slice(&word(&BigInt::from(expiry))?);
    out.extend_from_slice(&word(&BigInt::from(memo.len()))?);
    out.extend_from_slice(memo.as_bytes());
    out.resize(out.len() + (32 - memo.len() % 32) % 32, 0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pools() -> Vec<Pool> {
        serde_json::from_value(json!([
            { "asset": "BTC.BTC", "short_code": "b", "status": "Available", "balance_rune": "900" },
            { "asset": "ETH.ETH", "short_code": "e", "status": "Available", "balance_rune": "800" },
            { "asset": "ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7", "status": "Available", "decimals": 6, "balance_rune": "500" },
            { "asset": "ETH.USDT-0X00000000000000000000000000000000DEADBEEF", "status": "Available", "decimals": 6, "balance_rune": "5" },
            { "asset": "BSC.USDT-0X55D398326F99059FF775485246999027B3197955", "status": "Staged", "balance_rune": "50" },
            { "asset": "BCH.BCH", "short_code": "c", "status": "Available", "balance_rune": "100" },
        ]))
        .unwrap()
    }

    const DEST: &str = "0x8c479a5882246ee5dd6937f128712e7f30eeb3a5";

    fn terms(to_asset: &str) -> Terms {
        Terms {
            from_asset: "BTC.BTC".into(),
            to_asset: to_asset.into(),
            amount: BigInt::from(1_000_000),
            destination: DEST.into(),
            slippage_bps: 100,
            affiliate: None,
            streaming: None,
        }
    }

    fn reply(memo: &str) -> QuoteReply {
        QuoteReply {
            inbound_address: "bc1q0y356csjsefu3gtqe505he6p40a8dm7kd6ayht".into(),
            expiry: 2_000,
            memo: memo.into(),
            expected_amount_out: "35752835".into(),
            dust_threshold: "1000".into(),
            recommended_min_amount_in: "6084".into(),
            ..Default::default()
        }
    }

    #[test]
    fn chains_and_assets_resolve() {
        let eth = chain_for("evm", "1").unwrap();
        assert_eq!(eth.native_asset(), "ETH.ETH");
        assert_eq!(chain_for("bitcoin", "bitcoin-cash").unwrap().code, "BCH");
        assert!(chain_for("evm", "137").is_none());
        let p = pools();
        assert_eq!(pool_for(eth, "NATIVE", &p).unwrap().asset, "ETH.ETH");
        assert_eq!(pool_for(eth, "0xdac17f958d2ee523a2206206994597c13d831ec7", &p).unwrap().decimals, Some(6));
        assert_eq!(pool_for(eth, "evm.1.0xdAC17F958D2ee523a2206206994597C13D831ec7", &p).unwrap().short_code, "");
        assert!(pool_for(eth, "0x1111111111111111111111111111111111111111", &p).unwrap_err().to_string().contains("no route"));
        // A pool that is not trading is no route.
        assert!(pool_for(chain_for("evm", "56").unwrap(), "0x55d398326f99059ff775485246999027b3197955", &p).is_err());
    }

    #[test]
    fn amounts_scale_to_and_from_thorchain_units() {
        let wei = BigInt::parse_bytes(b"1234567890123456789", 10).unwrap();
        assert_eq!(to_thor(&wei, 18), BigInt::from(123_456_789));
        assert_eq!(from_thor(&BigInt::from(123_456_789), 18), BigInt::parse_bytes(b"1234567890000000000", 10).unwrap());
        assert_eq!(to_thor(&BigInt::from(1_500_000), 6), BigInt::from(150_000_000));
        assert_eq!(from_thor(&BigInt::from(150_000_000), 6), BigInt::from(1_500_000));
        assert_eq!(to_thor(&BigInt::from(42), 8), BigInt::from(42));
    }

    #[test]
    fn a_memo_must_say_what_was_asked_and_nothing_else() {
        let p = pools();
        let t = terms("ETH.ETH");
        assert_eq!(check_memo(&format!("=:e:{DEST}:35395306"), &t, &p).unwrap(), BigInt::from(35_395_306));
        assert_eq!(check_memo(&format!("SWAP:ETH.ETH:{}:353953e2", DEST.to_uppercase().replace("0X", "0x")), &t, &p).unwrap(), BigInt::from(35_395_300));
        // Another asset, another destination, no minimum, extra fields.
        assert!(check_memo(&format!("=:b:{DEST}:35395306"), &t, &p).is_err());
        assert!(check_memo("=:e:0x0000000000000000000000000000000000000001:35395306", &t, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}"), &t, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}:0"), &t, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}:35395306:thief:500"), &t, &p).is_err());
        // The node may stream a large swap unasked; garbage there is refused.
        assert!(check_memo(&format!("=:e:{DEST}:35395306/0/4"), &t, &p).is_ok());
        assert!(check_memo(&format!("=:e:{DEST}:35395306/x/4"), &t, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}:35395306/1"), &t, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}:35395306::0:aggregator:0xdead"), &t, &p).is_err());
        assert!(check_memo(&format!("+:e:{DEST}:35395306"), &t, &p).is_err());

        // An affiliate and a streaming swap pass only when asked for.
        let mut with = t.clone();
        with.affiliate = Some(("wl".into(), 30));
        with.streaming = Some((1, 0));
        assert!(check_memo(&format!("=:e:{DEST}:35395306/1/0:wl:30"), &with, &p).is_ok());
        assert!(check_memo(&format!("=:e:{DEST}:35395306/1/0:wl:300"), &with, &p).is_err());
        assert!(check_memo(&format!("=:e:{DEST}:35395306:wl:30"), &with, &p).is_err());
    }

    #[test]
    fn an_abbreviated_asset_is_the_deepest_matching_pool() {
        let p = pools();
        let usdt = terms("ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7");
        assert!(check_memo(&format!("=:ETH.USDT:{DEST}:1"), &usdt, &p).is_ok());
        assert!(check_memo(&format!("=:ETH.USDT-EC7:{DEST}:1"), &usdt, &p).is_ok());
        // The shallow namesake is not what `ETH.USDT` resolves to.
        let fake = terms("ETH.USDT-0X00000000000000000000000000000000DEADBEEF");
        assert!(check_memo(&format!("=:ETH.USDT:{DEST}:1"), &fake, &p).is_err());
        assert!(check_memo(&format!("=:ETH.USDT-BEEF:{DEST}:1"), &fake, &p).is_ok());
        assert!(check_memo(&format!("=:ETH.USDT-BEEF:{DEST}:1"), &usdt, &p).is_err());
    }

    #[test]
    fn a_quote_is_checked_before_it_is_offered() {
        let p = pools();
        let t = terms("ETH.ETH");
        let good = reply(&format!("=:e:{DEST}:35395306"));
        let c = check_quote(&good, &t, &p, 1_000, true).unwrap();
        assert_eq!((c.expected_out, c.min_out), (BigInt::from(35_752_835), BigInt::from(35_395_306)));

        // Expired.
        assert!(check_quote(&good, &t, &p, 1_990, true).unwrap_err().to_string().contains("expired"));
        // A minimum far below the tolerance, or above the expected amount.
        assert!(check_quote(&reply(&format!("=:e:{DEST}:1")), &t, &p, 1_000, true).unwrap_err().to_string().contains("below"));
        assert!(check_quote(&reply(&format!("=:e:{DEST}:99999999")), &t, &p, 1_000, true).is_err());
        // Too small: under the recommended minimum, or dust.
        let mut small = t.clone();
        small.amount = BigInt::from(5_000);
        assert!(check_quote(&good, &small, &p, 1_000, true).unwrap_err().to_string().contains("amount too small"));
        // A memo too long for an OP_RETURN — fine on a chain without one.
        let long = terms("ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7");
        let memo = format!("=:ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7:{DEST}:35395306");
        assert!(check_quote(&reply(&memo), &long, &p, 1_000, true).unwrap_err().to_string().contains("OP_RETURN"));
        assert!(check_quote(&reply(&memo), &long, &p, 1_000, false).is_ok());
        // Nothing to pay.
        let mut none = good.clone();
        none.expected_amount_out = "0".into();
        assert!(check_quote(&none, &t, &p, 1_000, true).unwrap_err().to_string().contains("no route"));
    }

    #[test]
    fn only_an_active_vault_is_paid() {
        let vaults = json!([
            { "status": "InactiveVault", "addresses": [{ "chain": "BTC", "address": "bc1qold" }], "routers": [{ "chain": "ETH", "router": "0xD37BbE5744D730a1d98d8DC97c42F0Ca46aD7146" }] },
            { "status": "ActiveVault",
              "addresses": [{ "chain": "BTC", "address": "bc1qnew" }, { "chain": "ETH", "address": "0xF5F4ef1edc78d91ba7ddb8be70435e3735d3a26e" }, { "chain": "BCH", "address": "qpujxntzz2r98j9pvrx37jl8gx4l5ah06c8z6zuy22" }],
              "routers": [{ "chain": "ETH", "router": "0xD37BbE5744D730a1d98d8DC97c42F0Ca46aD7146" }] },
        ]);
        assert!(vault_lists(&vaults, "BTC", "bc1qnew", None));
        assert!(!vault_lists(&vaults, "BTC", "bc1qold", None));
        assert!(!vault_lists(&vaults, "LTC", "bc1qnew", None));
        assert!(vault_lists(&vaults, "BCH", "bitcoincash:qpujxntzz2r98j9pvrx37jl8gx4l5ah06c8z6zuy22", None));
        let eth = "0xf5f4ef1edc78d91ba7ddb8be70435e3735d3a26e";
        assert!(vault_lists(&vaults, "ETH", eth, Some("0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146")));
        assert!(!vault_lists(&vaults, "ETH", eth, Some("0x0000000000000000000000000000000000000bad")));
        assert!(!vault_lists(&json!({}), "BTC", "bc1qnew", None));
    }

    #[test]
    fn a_status_names_the_stage_and_the_payout() {
        let unseen = json!({ "stages": { "inbound_observed": { "completed": false } } });
        assert_eq!(parse_status(&unseen).stage, "inbound");
        let confirming = json!({ "stages": {
            "inbound_observed": { "completed": true },
            "inbound_confirmation_counted": { "remaining_confirmation_seconds": 540, "completed": false },
            "inbound_finalised": { "completed": false },
        } });
        let s = parse_status(&confirming);
        assert_eq!((s.status, s.stage, s.remaining_seconds), ("pending", "confirming", Some(540)));
        let done_stages = json!({
            "inbound_observed": { "completed": true },
            "inbound_confirmation_counted": { "completed": true },
            "inbound_finalised": { "completed": true },
            "swap_status": { "pending": false },
            "swap_finalised": { "completed": true },
            "outbound_signed": { "completed": true },
        });
        let mut waiting = done_stages.clone();
        waiting["outbound_signed"]["completed"] = json!(false);
        assert_eq!(parse_status(&json!({ "stages": waiting })).stage, "outbound");
        let paid = json!({ "stages": done_stages, "planned_out_txs": [{ "refund": false }], "out_txs": [{ "id": "0000" }, { "id": "ABCD" }] });
        assert_eq!(parse_status(&paid), Status { status: "success", stage: "done", out_hash: "ABCD".into(), remaining_seconds: None });
        let refunded = json!({ "stages": done_stages, "planned_out_txs": [{ "refund": true }], "out_txs": [{ "id": "FEED" }] });
        assert_eq!(parse_status(&refunded).status, "refunded");
    }

    #[test]
    fn the_router_deposit_call_is_abi_encoded() {
        let vault = [0x11u8; 20];
        let data = deposit_calldata(&vault, &[0u8; 20], &BigInt::from(1_000_000u64), "=:b:bc1qxyz:123", 1_700_000_000).unwrap();
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(&hex[..8], "44bc937b");
        assert_eq!(data.len(), 4 + 32 * 7);
        assert_eq!(&hex[8..72], "0000000000000000000000001111111111111111111111111111111111111111");
        assert_eq!(&hex[8 + 64 * 2..8 + 64 * 3], format!("{:064x}", 1_000_000));
        assert_eq!(&hex[8 + 64 * 3..8 + 64 * 4], format!("{:064x}", 160));
        assert_eq!(&hex[8 + 64 * 4..8 + 64 * 5], format!("{:064x}", 1_700_000_000u64));
        assert_eq!(&hex[8 + 64 * 5..8 + 64 * 6], format!("{:064x}", 15));
        assert!(hex[8 + 64 * 6..].starts_with(&"=:b:bc1qxyz:123".bytes().map(|b| format!("{b:02x}")).collect::<String>()));
    }
}
