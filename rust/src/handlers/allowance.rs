//! Token approval management (WSR-PERM-005, gap G8): list the approvals an
//! EVM owner has granted, and build the transactions that revoke them.
//!
//! `Token:allowances` finds candidate (token, spender) pairs in the owner's
//! `Approval` / `ApprovalForAll` logs (and Uniswap Permit2's own `Approval` /
//! `Permit` events), then reads every pair LIVE (`allowance`,
//! `isApprovedForAll`, Permit2 `allowance`) so only approvals still in force
//! are reported. The log scan is chunked, shrinks its block range when the
//! node refuses one, and stops after `MaxBlocks`. Where it stopped is kept per
//! (chain, owner) in the config store, with the pairs found so far, so the
//! next call only scans the new blocks and still re-checks every known pair.
//!
//! Privacy: `eth_getLogs` filtered on the owner tells the RPC node which
//! address the user holds (and every token it touched). Hosts that care should
//! point `RPC` at a node they trust.
//!
//! `Token:buildRevoke` returns an unsigned EVM call (`approve(spender, 0)`,
//! `setApprovalForAll(operator, false)` or Permit2 `approve(token, spender, 0,
//! 0)`) in the `Transaction` shape `Transaction:signAndSend` and
//! `Account:signAndSendTransaction` take. It signs nothing.
//!
//! Async over [`crate::rpc::call_async`], so the same code runs natively
//! (`rt::block_on` from the router) and in the browser (awaited by the wasm
//! dispatcher).

use std::collections::{BTreeSet, HashMap};

use num_bigint::{BigInt, Sign};
use serde_json::{json, Value};

use super::{ApiError, ApiResult};
use crate::models::network::Network;
use crate::Env;

/// Uniswap Permit2, deployed at the same address on most EVM chains. A chain
/// where it lives elsewhere (zkSync) takes a `Permit2` param.
pub(crate) const PERMIT2: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";

/// Blocks one call scans at most, unless `MaxBlocks` says otherwise. With no
/// stored cursor and no `FromBlock`, the scan covers the latest this many
/// blocks; older history needs an explicit `FromBlock` (and `nextFromBlock`
/// to continue).
pub(crate) const DEFAULT_MAX_BLOCKS: u64 = 2_000_000;
/// First `eth_getLogs` range, in blocks (`ChunkSize`). Halved on every refusal,
/// doubled back (up to this) after each success.
pub(crate) const DEFAULT_CHUNK: u64 = 50_000;
/// `eth_getLogs` calls one scan may make, refused ones included.
const MAX_LOG_CALLS: usize = 400;
/// Consecutive refusals of the smallest range before the scan gives up.
const MAX_FAILS_AT_MIN: u32 = 3;
/// Candidate pairs read live per call.
const MAX_PAIRS: usize = 2_000;
/// Pairs kept in the stored cursor.
const MAX_STORED_PAIRS: usize = 5_000;

const SEL_ALLOWANCE: &str = "dd62ed3e"; // allowance(address,address)
const SEL_IS_APPROVED_FOR_ALL: &str = "e985e9c5"; // isApprovedForAll(address,address)
const SEL_PERMIT2_ALLOWANCE: &str = "927da105"; // allowance(address,address,address)
const SEL_SUPPORTS_INTERFACE: &str = "01ffc9a7"; // supportsInterface(bytes4)
const SEL_SYMBOL: &str = "95d89b41";
const SEL_DECIMALS: &str = "313ce567";
const SEL_APPROVE: &str = "095ea7b3"; // approve(address,uint256)
const SEL_SET_APPROVAL_FOR_ALL: &str = "a22cb465"; // setApprovalForAll(address,bool)
const SEL_PERMIT2_APPROVE: &str = "87517c45"; // approve(address,address,uint160,uint48)
const IFACE_ERC1155: &str = "d9b67a26";

fn keccak_hex(sig: &str) -> String {
    hex(&purecrypto::hash::keccak256(sig.as_bytes()))
}

/// The event topics the scan matches (topic0).
struct Topics {
    approval: String,
    approval_for_all: String,
    permit2_approval: String,
    permit2_permit: String,
}

fn topics() -> Topics {
    Topics {
        approval: format!("0x{}", keccak_hex("Approval(address,address,uint256)")),
        approval_for_all: format!("0x{}", keccak_hex("ApprovalForAll(address,address,bool)")),
        permit2_approval: format!("0x{}", keccak_hex("Approval(address,address,address,uint160,uint48)")),
        permit2_permit: format!("0x{}", keccak_hex("Permit(address,address,address,uint160,uint48,uint48)")),
    }
}

/// What a candidate pair is checked as. `ForAll` becomes the ERC-721 or
/// ERC-1155 kind once the contract is asked (ERC-165).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Erc20,
    ForAll,
    Permit2,
}

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Erc20 => "erc20",
            Kind::ForAll => "forall",
            Kind::Permit2 => "permit2",
        }
    }
    fn from_tag(s: &str) -> Option<Kind> {
        match s {
            "erc20" => Some(Kind::Erc20),
            "forall" => Some(Kind::ForAll),
            "permit2" => Some(Kind::Permit2),
            _ => None,
        }
    }
}

/// (kind, token, spender), addresses lowercase `0x…`.
type Pair = (Kind, String, String);

// ---------------------------------------------------------------------------
// small helpers

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::new(400, msg)
}

/// A `0x` + 40-hex address, lowercased; anything else is `None`.
fn norm_addr(s: &str) -> Option<String> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    (h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{}", h.to_ascii_lowercase()))
}

fn addr_param(params: &Value, key: &str) -> Result<String, ApiError> {
    let s = params.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| bad(format!("{key} required")))?;
    norm_addr(s).ok_or_else(|| bad(format!("{key} is not a 0x address")))
}

/// EIP-55 mixed-case form of a lowercase `0x` address.
pub(crate) fn checksum(addr: &str) -> String {
    let lower = addr.trim_start_matches("0x").to_ascii_lowercase();
    let h = purecrypto::hash::keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nib = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0xf;
        out.push(if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

/// A 32-byte ABI word holding `addr` (lowercase, no `0x`).
fn word_addr(addr: &str) -> String {
    format!("{:0>64}", addr.trim_start_matches("0x"))
}

fn word_u(n: u64) -> String {
    format!("{n:064x}")
}

/// The address in an indexed-address topic; `None` if the top 12 bytes are not
/// zero (not an address).
fn topic_addr(t: &str) -> Option<String> {
    let h = t.strip_prefix("0x")?;
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) || h[..24].bytes().any(|b| b != b'0') {
        return None;
    }
    Some(format!("0x{}", h[24..].to_ascii_lowercase()))
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn quantity(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    let h = s.strip_prefix("0x")?;
    if h.is_empty() || h.len() > 16 {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// A block number param: a JSON number, a decimal or `0x` string, or
/// `"earliest"` (0).
fn block_param(v: &Value) -> Result<u64, ApiError> {
    match v {
        Value::Number(n) => n.as_u64().ok_or_else(|| bad("FromBlock must be a non-negative integer")),
        Value::String(s) if s == "earliest" => Ok(0),
        Value::String(s) => match s.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).map_err(|_| bad("FromBlock: bad hex")),
            None => s.parse().map_err(|_| bad("FromBlock: bad number")),
        },
        _ => Err(bad("FromBlock must be a number")),
    }
}

fn u64_param(params: &Value, key: &str, default: u64) -> Result<u64, ApiError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => block_param(v).map_err(|_| bad(format!("{key} must be a positive integer"))).and_then(|n| {
            if n == 0 {
                Err(bad(format!("{key} must be a positive integer")))
            } else {
                Ok(n)
            }
        }),
    }
}

/// The network an allowance request runs on: `Network` (an id or
/// `<type>.<chainId>`), else `ChainId` (EVM), else the current EVM network or
/// the default one.
fn resolve_network(env: &Env, params: &Value) -> Result<Network, ApiError> {
    let reference = match (params.get("Network").and_then(Value::as_str).filter(|s| !s.is_empty()), params.get("ChainId")) {
        (Some(n), _) => Some(n.to_owned()),
        (None, Some(c)) if !c.is_null() => Some(format!("evm.{}", super::account::evm_chain_id(c)?)),
        _ => None,
    };
    let net = match reference {
        Some(r) => crate::models::network::fetch(env, &super::network_ref(env, &r))
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, format!("network {r} not found")))?,
        None => super::network_for_kind(env, &json!({}), "evm")?,
    };
    if net.kind != "evm" {
        return Err(bad(format!("network {} is {}, not evm", net.id, net.kind)));
    }
    Ok(net)
}

fn chain_id_u64(net: &Network) -> Result<u64, ApiError> {
    net.chain_id.parse().ok().filter(|id| *id != 0).ok_or_else(|| bad("non-numeric EVM chain id"))
}

/// The node URL: a validated `RPC` override, else the network's.
fn resolve_rpc(params: &Value, net: &Network) -> Result<String, ApiError> {
    if let Some(url) = params.get("RPC").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        crate::models::network::validate_rpc_url(url).map_err(|e| bad(e.to_string()))?;
        return Ok(url.to_owned());
    }
    net.resolved_rpc().map_err(|e| bad(e.to_string()))
}

/// The EVM account named by `Account` (id or address), if any.
fn evm_account(env: &Env, params: &Value) -> Result<Option<crate::models::account::Account>, ApiError> {
    let Some(id) = params.get("Account").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let a = crate::models::account::find(env, id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if a.kind != "ethereum" {
        return Err(bad("token approvals are EVM-only: Account is not an EVM account"));
    }
    Ok(Some(a))
}

fn permit2_param(params: &Value) -> Result<String, ApiError> {
    match params.get("Permit2") {
        None | Some(Value::Null) => Ok(PERMIT2.to_owned()),
        Some(_) => addr_param(params, "Permit2"),
    }
}

/// A label for a spender: the curated contract registry (native builds), else
/// a curated token of that address, else Permit2's own name.
fn spender_label(chain_key: &str, spender: &str, permit2: &str, curated: &HashMap<String, (String, i64)>) -> String {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(c) = crate::contract::lookup(chain_key, spender) {
        return c.label;
    }
    let _ = chain_key;
    if let Some((sym, _)) = curated.get(spender) {
        return format!("{sym} token");
    }
    if spender == permit2 {
        return "Uniswap: Permit2".to_owned();
    }
    String::new()
}

// ---------------------------------------------------------------------------
// RPC

async fn eth_call(rpc: &str, to: &str, data: &str) -> Result<Vec<u8>, String> {
    let out = crate::rpc::call_async(rpc, "eth_call", json!([{ "to": to, "data": format!("0x{data}") }, "latest"]))
        .await
        .map_err(|e| e.to_string())?;
    out.as_str().and_then(hex_bytes).ok_or_else(|| "eth_call: reply is not hex".to_owned())
}

fn word_uint(raw: &[u8], i: usize) -> Option<BigInt> {
    raw.get(i * 32..i * 32 + 32).map(|w| BigInt::from_bytes_be(Sign::Plus, w))
}

async fn sleep_ms(ms: u32) {
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    #[cfg(target_arch = "wasm32")]
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

/// Whether a node's `eth_getLogs` error reads as a range / result-size limit
/// (retry at once with a smaller range) rather than a rate limit or outage
/// (also retried smaller, but after a pause).
fn is_range_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["range", "too large", "too many", "limit exceeded", "exceed", "10000", "max results", "response size", "-32005", "-32602", "query timeout"]
        .iter()
        .any(|k| m.contains(k))
}

/// Outcome of one log scan.
struct Scan {
    /// Pairs the logs named (the logs themselves are not kept).
    pairs: BTreeSet<Pair>,
    /// Last block scanned, when any was.
    to: Option<u64>,
    calls: usize,
    error: Option<String>,
}

/// `eth_getLogs` over `[from, to]` in chunks, topic-filtered on the owner. A
/// refused range is halved and retried (after a pause unless the node said it
/// was a range limit); after a success the chunk grows back. Stops at the first
/// range it cannot get, reporting where.
async fn scan_logs(rpc: &str, owner: &str, permit2: &str, from: u64, to: u64, chunk: u64) -> Scan {
    let t = topics();
    let owner_topic = format!("0x{}", word_addr(owner));
    let topic0 = [&t.approval, &t.approval_for_all, &t.permit2_approval, &t.permit2_permit];
    let mut out = Scan { pairs: BTreeSet::new(), to: None, calls: 0, error: None };
    let mut size = chunk.max(1);
    let mut start = from;
    let mut fails_at_min = 0u32;
    let mut pauses = 0u32;
    while start <= to {
        if out.calls >= MAX_LOG_CALLS {
            out.error = Some(format!("stopped after {MAX_LOG_CALLS} eth_getLogs calls"));
            break;
        }
        let end = to.min(start.saturating_add(size - 1));
        out.calls += 1;
        let filter = json!({
            "fromBlock": format!("0x{start:x}"),
            "toBlock": format!("0x{end:x}"),
            "topics": [topic0, owner_topic],
        });
        match crate::rpc::call_async(rpc, "eth_getLogs", json!([filter])).await {
            Ok(Value::Array(logs)) => {
                out.pairs.extend(logs.iter().filter_map(|l| pair_from_log(l, owner, &t, permit2)));
                out.to = Some(end);
                if end == u64::MAX {
                    break;
                }
                start = end + 1;
                size = size.saturating_mul(2).min(chunk.max(1));
                fails_at_min = 0;
                pauses = 0;
            }
            Ok(other) => {
                out.error = Some(format!("eth_getLogs: unexpected reply {other}"));
                break;
            }
            Err(e) => {
                let msg = e.to_string();
                if size == 1 {
                    fails_at_min += 1;
                    if fails_at_min >= MAX_FAILS_AT_MIN {
                        out.error = Some(msg);
                        break;
                    }
                }
                if !is_range_error(&msg) {
                    // Rate limit or a flaky node: back off, then retry smaller.
                    sleep_ms(250u32 << pauses.min(3)).await;
                    pauses += 1;
                }
                size = (size / 2).max(1);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// stored cursor

fn cursor_key(chain_key: &str, owner: &str) -> String {
    format!("allowance.scan.{chain_key}.{owner}")
}

struct Cursor {
    to_block: Option<u64>,
    pairs: BTreeSet<Pair>,
}

fn load_cursor(env: &Env, key: &str) -> Cursor {
    let mut c = Cursor { to_block: None, pairs: BTreeSet::new() };
    let Some(v) = env.config_get(key).ok().flatten().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
        return c;
    };
    c.to_block = v.get("toBlock").and_then(Value::as_u64);
    for p in v.get("pairs").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(k), Some(t), Some(s)) = (
            p.get(0).and_then(Value::as_str).and_then(Kind::from_tag),
            p.get(1).and_then(Value::as_str).and_then(norm_addr),
            p.get(2).and_then(Value::as_str).and_then(norm_addr),
        ) {
            c.pairs.insert((k, t, s));
        }
    }
    c
}

fn store_cursor(env: &Env, key: &str, c: &Cursor) {
    let pairs: Vec<Value> = c.pairs.iter().take(MAX_STORED_PAIRS).map(|(k, t, s)| json!([k.tag(), t, s])).collect();
    let v = json!({ "toBlock": c.to_block, "pairs": pairs });
    // Best effort: a failed write only means the next call rescans.
    let _ = env.config_set(key, v.to_string().as_bytes());
}

// ---------------------------------------------------------------------------
// Token:allowances

/// The (kind, token, spender) a log names for `owner`, or `None` for logs the
/// scan does not track (ERC-721 single-token approvals, foreign shapes).
fn pair_from_log(log: &Value, owner: &str, t: &Topics, permit2: &str) -> Option<Pair> {
    let topics: Vec<&str> = log.get("topics")?.as_array()?.iter().filter_map(Value::as_str).collect();
    let address = norm_addr(log.get("address")?.as_str()?)?;
    let t0 = topics.first()?.to_ascii_lowercase();
    if topic_addr(topics.get(1)?)? != owner {
        return None;
    }
    if t0 == t.approval && topics.len() == 3 {
        // ERC-20 Approval(owner, spender, value). The ERC-721 Approval has a
        // fourth (tokenId) topic: one token, not a standing allowance.
        return Some((Kind::Erc20, address, topic_addr(topics[2])?));
    }
    if t0 == t.approval_for_all && topics.len() == 3 {
        return Some((Kind::ForAll, address, topic_addr(topics[2])?));
    }
    if (t0 == t.permit2_approval || t0 == t.permit2_permit) && topics.len() == 4 && address == permit2 {
        return Some((Kind::Permit2, topic_addr(topics[2])?, topic_addr(topics[3])?));
    }
    None
}

/// Token metadata: the curated list, else `symbol()` / `decimals()` on chain.
async fn token_meta(rpc: &str, token: &str, want_decimals: bool, curated: &HashMap<String, (String, i64)>) -> (String, i64) {
    if let Some(m) = curated.get(token) {
        return m.clone();
    }
    let symbol = match eth_call(rpc, token, SEL_SYMBOL).await {
        Ok(raw) if !raw.is_empty() => crate::models::token::sanitize_token_text(
            &super::token::decode_abi_string(&raw),
            crate::models::token::MAX_TOKEN_SYMBOL_LEN,
        ),
        _ => String::new(),
    };
    let mut decimals = 0;
    if want_decimals {
        if let Ok(raw) = eth_call(rpc, token, SEL_DECIMALS).await {
            if let Some(d) = word_uint(&raw, 0).and_then(|d| i64::try_from(d).ok()) {
                if (0..=crate::models::token::MAX_TOKEN_DECIMALS).contains(&d) {
                    decimals = d;
                }
            }
        }
    }
    (symbol, decimals)
}

fn curated_index(chain_key: &str) -> HashMap<String, (String, i64)> {
    crate::curated::for_chain(chain_key)
        .into_iter()
        .filter_map(|t| {
            let a = norm_addr(t.get("address")?.as_str()?)?;
            let sym = t.get("symbol").and_then(Value::as_str).unwrap_or("").to_owned();
            let dec = t.get("decimals").and_then(Value::as_i64).unwrap_or(0);
            Some((a, (sym, dec)))
        })
        .collect()
}

/// An ERC-20 allowance reads as unlimited from 2^255 up (the top bit set:
/// `type(uint256).max` and the "infinite" values wallets write).
fn is_unlimited(v: &BigInt) -> bool {
    *v >= BigInt::from(1) << 255
}

/// Decimal-scaled form of `raw` at `decimals`, trailing zeros trimmed.
fn scaled(raw: &BigInt, decimals: i64) -> String {
    let s = crate::Amount::new_raw(raw.clone(), decimals).to_display_string();
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

/// `Token:allowances` {Account | Address, Network | ChainId, FromBlock?,
/// MaxBlocks?, ChunkSize?, Spenders?, Permit2?, RPC?}.
///
/// Returns `{owner, network, chainId, approvals: [...], scan: {...}}`; each
/// approval is `{token, symbol, decimals, spender, spenderLabel, kind,
/// allowance (raw decimal; "" for approvalForAll), allowanceFormatted
/// (decimal-scaled, or "unlimited" / "all"), unlimited, expiration (Permit2
/// unix seconds)}`.
pub async fn allowances(env: &Env, params: &Value) -> ApiResult {
    let account = evm_account(env, params)?;
    let owner = match &account {
        Some(a) => norm_addr(&a.address).ok_or_else(|| ApiError::internal("account address is not an EVM address"))?,
        None => addr_param(params, "Address").map_err(|_| bad("Account (an EVM account) or Address required"))?,
    };
    let net = resolve_network(env, params)?;
    let chain_key = format!("evm.{}", net.chain_id);
    let rpc = resolve_rpc(params, &net)?;
    let permit2 = permit2_param(params)?;
    let max_blocks = u64_param(params, "MaxBlocks", DEFAULT_MAX_BLOCKS)?;
    let chunk = u64_param(params, "ChunkSize", DEFAULT_CHUNK)?;
    let mut extra_spenders = Vec::new();
    if let Some(list) = params.get("Spenders").filter(|v| !v.is_null()) {
        for s in list.as_array().ok_or_else(|| bad("Spenders must be a list of addresses"))? {
            extra_spenders.push(s.as_str().and_then(norm_addr).ok_or_else(|| bad("Spenders: not a 0x address"))?);
        }
    }

    // The chain head: where the scan ends, and "now" for Permit2 expirations
    // (the node's clock, not the device's).
    let head = crate::rpc::call_async(&rpc, "eth_getBlockByNumber", json!(["latest", false]))
        .await
        .map_err(|e| ApiError::new(502, e.to_string()))?;
    let head_block = head.get("number").and_then(quantity).ok_or_else(|| ApiError::new(502, "eth_getBlockByNumber: no block number"))?;
    let head_time = head.get("timestamp").and_then(quantity).unwrap_or(0);

    let key = cursor_key(&chain_key, &owner);
    let mut cursor = load_cursor(env, &key);
    let explicit_from = match params.get("FromBlock") {
        None | Some(Value::Null) => None,
        Some(v) => Some(block_param(v)?),
    };
    let from = match (explicit_from, cursor.to_block) {
        (Some(f), _) => f,
        (None, Some(c)) => c.saturating_add(1),
        (None, None) => (head_block + 1).saturating_sub(max_blocks),
    };
    let to = head_block.min(from.saturating_add(max_blocks - 1));

    let scan = if from <= to {
        scan_logs(&rpc, &owner, &permit2, from, to, chunk).await
    } else {
        Scan { pairs: BTreeSet::new(), to: None, calls: 0, error: None }
    };

    let mut candidates: BTreeSet<Pair> = cursor.pairs.union(&scan.pairs).cloned().collect();
    // A token with a Permit2 sub-allowance is checked for its approval of
    // Permit2 itself (the sub-allowance only counts while that one stands).
    let permit2_tokens: BTreeSet<String> = candidates.iter().filter(|p| p.0 == Kind::Permit2).map(|p| p.1.clone()).collect();
    for tok in &permit2_tokens {
        candidates.insert((Kind::Erc20, tok.clone(), permit2.clone()));
    }
    // Spenders the host asks about, on every token seen with that kind.
    let tokens_by_kind: BTreeSet<(Kind, String)> = candidates.iter().map(|p| (p.0, p.1.clone())).collect();
    for (k, tok) in &tokens_by_kind {
        for s in &extra_spenders {
            candidates.insert((*k, tok.clone(), s.clone()));
        }
    }

    // Live re-check. ERC-20 first, so Permit2 pairs know whether the token
    // still approves Permit2.
    let curated = curated_index(&chain_key);
    let mut meta: HashMap<String, (String, i64)> = HashMap::new();
    let mut forall_kind: HashMap<String, &'static str> = HashMap::new();
    let mut approves_permit2: HashMap<String, bool> = HashMap::new();
    let mut found: Vec<(Pair, Value)> = Vec::new();
    let mut revoked: Vec<Pair> = Vec::new();
    let mut unreadable = 0usize;
    let ordered: Vec<Pair> = {
        let mut v: Vec<Pair> = candidates.iter().cloned().collect();
        v.sort_by_key(|p| (p.0 == Kind::Permit2, p.clone()));
        v.truncate(MAX_PAIRS);
        v
    };
    let skipped = candidates.len().saturating_sub(ordered.len());
    for pair in &ordered {
        let (kind, token, spender) = pair;
        let entry = match kind {
            Kind::Erc20 => {
                let data = format!("{SEL_ALLOWANCE}{}{}", word_addr(&owner), word_addr(spender));
                let Some(v) = eth_call(&rpc, token, &data).await.ok().and_then(|r| word_uint(&r, 0)) else {
                    unreadable += 1;
                    continue;
                };
                if *spender == permit2 {
                    approves_permit2.insert(token.clone(), v > BigInt::from(0));
                }
                if v == BigInt::from(0) {
                    revoked.push(pair.clone());
                    continue;
                }
                if !meta.contains_key(token) {
                    let m = token_meta(&rpc, token, true, &curated).await;
                    meta.insert(token.clone(), m);
                }
                let (_, dec) = &meta[token];
                let unlimited = is_unlimited(&v);
                json!({
                    "kind": "erc20",
                    "allowance": v.to_string(),
                    "allowanceFormatted": if unlimited { "unlimited".to_owned() } else { scaled(&v, *dec) },
                    "unlimited": unlimited,
                })
            }
            Kind::ForAll => {
                let data = format!("{SEL_IS_APPROVED_FOR_ALL}{}{}", word_addr(&owner), word_addr(spender));
                let Some(v) = eth_call(&rpc, token, &data).await.ok().and_then(|r| word_uint(&r, 0)) else {
                    unreadable += 1;
                    continue;
                };
                if v == BigInt::from(0) {
                    revoked.push(pair.clone());
                    continue;
                }
                if !forall_kind.contains_key(token) {
                    let data = format!("{SEL_SUPPORTS_INTERFACE}{IFACE_ERC1155}{}", "0".repeat(56));
                    let is1155 = matches!(eth_call(&rpc, token, &data).await.ok().and_then(|r| word_uint(&r, 0)), Some(b) if b == BigInt::from(1));
                    forall_kind.insert(token.clone(), if is1155 { "erc1155-approvalForAll" } else { "erc721-approvalForAll" });
                }
                if !meta.contains_key(token) {
                    let m = token_meta(&rpc, token, false, &curated).await;
                    meta.insert(token.clone(), m);
                }
                json!({
                    "kind": forall_kind[token],
                    "allowance": "",
                    "allowanceFormatted": "all",
                    "unlimited": true,
                })
            }
            Kind::Permit2 => {
                if !approves_permit2.get(token).copied().unwrap_or(false) {
                    // Dormant while the token does not approve Permit2: kept
                    // in the cursor, not reported.
                    continue;
                }
                let data = format!("{SEL_PERMIT2_ALLOWANCE}{}{}{}", word_addr(&owner), word_addr(token), word_addr(spender));
                let Some(raw) = eth_call(&rpc, &permit2, &data).await.ok().filter(|r| r.len() >= 96) else {
                    unreadable += 1;
                    continue;
                };
                let amount = word_uint(&raw, 0).unwrap_or_default();
                let expiration = word_uint(&raw, 1).and_then(|e| u64::try_from(e).ok()).unwrap_or(0);
                // Permit2 refuses a transfer once block.timestamp > expiration.
                if amount == BigInt::from(0) || expiration < head_time {
                    revoked.push(pair.clone());
                    continue;
                }
                if !meta.contains_key(token) {
                    let m = token_meta(&rpc, token, true, &curated).await;
                    meta.insert(token.clone(), m);
                }
                let (_, dec) = &meta[token];
                let unlimited = amount == (BigInt::from(1) << 160) - 1;
                json!({
                    "kind": "permit2",
                    "allowance": amount.to_string(),
                    "allowanceFormatted": if unlimited { "unlimited".to_owned() } else { scaled(&amount, *dec) },
                    "unlimited": unlimited,
                    "expiration": expiration,
                })
            }
        };
        found.push((pair.clone(), entry));
    }

    let mut approvals = Vec::with_capacity(found.len());
    for ((_, token, spender), mut e) in found {
        let (symbol, decimals) = meta.get(&token).cloned().unwrap_or_default();
        let m = e.as_object_mut().unwrap();
        m.insert("token".into(), json!(checksum(&token)));
        m.insert("symbol".into(), json!(symbol));
        m.insert("decimals".into(), json!(decimals));
        m.insert("spender".into(), json!(checksum(&spender)));
        m.insert("spenderLabel".into(), json!(spender_label(&chain_key, &spender, &permit2, &curated)));
        approvals.push(e);
    }

    // Update the cursor: pairs found, minus those read as revoked (a new grant
    // emits a new log). Only a scan that reached the head moves `toBlock`, and
    // only when it joined up with the previous one.
    // Pairs that exist only because the host listed the spender are not
    // remembered unless a log names them too.
    let host_only: BTreeSet<Pair> = candidates
        .iter()
        .filter(|p| extra_spenders.contains(&p.2) && !cursor.pairs.contains(p) && !scan.pairs.contains(p))
        .cloned()
        .collect();
    cursor.pairs = candidates.into_iter().filter(|p| !host_only.contains(p)).collect();
    for p in &revoked {
        cursor.pairs.remove(p);
    }
    let complete = from > to || (scan.error.is_none() && scan.to == Some(to) && to == head_block);
    // With no cursor yet, any scan that reached the head starts one.
    let joins = match cursor.to_block {
        None => true,
        Some(c) => from <= c.saturating_add(1),
    };
    if complete && joins {
        cursor.to_block = Some(head_block.max(cursor.to_block.unwrap_or(0)));
    }
    store_cursor(env, &key, &cursor);

    let next_from = match scan.to {
        Some(end) if end < head_block => Some(end + 1),
        Some(_) => None,
        None if from <= to => Some(from),
        None => None,
    };
    Ok(json!({
        "owner": checksum(&owner),
        "network": net.id,
        "chainId": net.chain_id,
        "approvals": approvals,
        "scan": {
            "fromBlock": from,
            "toBlock": scan.to,
            "headBlock": head_block,
            "complete": complete,
            "nextFromBlock": next_from,
            "logCalls": scan.calls,
            "error": scan.error,
            "pairsChecked": ordered.len(),
            "pairsSkipped": skipped,
            "unreadable": unreadable,
        },
    }))
}

// ---------------------------------------------------------------------------
// Token:buildRevoke

/// The revoke call for one approval: (contract to call, calldata hex with 0x).
fn revoke_call(kind: &str, token: &str, spender: &str, permit2: &str) -> Result<(String, String), ApiError> {
    Ok(match kind {
        "erc20" => (token.to_owned(), format!("0x{SEL_APPROVE}{}{}", word_addr(spender), word_u(0))),
        "erc721-approvalForAll" | "erc1155-approvalForAll" | "approvalForAll" => {
            (token.to_owned(), format!("0x{SEL_SET_APPROVAL_FOR_ALL}{}{}", word_addr(spender), word_u(0)))
        }
        "permit2" => (
            permit2.to_owned(),
            format!("0x{SEL_PERMIT2_APPROVE}{}{}{}{}", word_addr(token), word_addr(spender), word_u(0), word_u(0)),
        ),
        other => return Err(bad(format!("unknown Kind {other:?} (erc20, erc721-approvalForAll, erc1155-approvalForAll, permit2)"))),
    })
}

/// `Token:buildRevoke` {Account, Token, Spender, Kind, Network | ChainId,
/// Permit2?} — the unsigned transaction that revokes one approval. The
/// `transaction` object goes as `Transaction` to `Transaction:signAndSend`
/// (or `Account:signAndSendTransaction` with `Id` = the account); nonce, gas
/// and fees are filled there. Nothing is signed or sent here.
pub fn build_revoke(env: &Env, params: &Value) -> ApiResult {
    let account = evm_account(env, params)?.ok_or_else(|| bad("Account (an EVM account) required"))?;
    let token = addr_param(params, "Token")?;
    let spender = addr_param(params, "Spender")?;
    let kind = params.get("Kind").and_then(Value::as_str).unwrap_or("erc20");
    let permit2 = permit2_param(params)?;
    let net = resolve_network(env, params)?;
    let chain_id = chain_id_u64(&net)?;
    let (to, data) = revoke_call(kind, &token, &spender, &permit2)?;
    let curated = curated_index(&format!("evm.{}", net.chain_id));
    let to = checksum(&to);
    Ok(json!({
        "kind": kind,
        "token": checksum(&token),
        "spender": checksum(&spender),
        "spenderLabel": spender_label(&format!("evm.{}", net.chain_id), &spender, &permit2, &curated),
        "account": account.id,
        "from": account.address,
        "network": net.id,
        "chainId": chain_id,
        "to": to,
        "data": data,
        "transaction": {
            "type": "evm",
            "from": account.id,
            "to": to,
            "value": "0",
            "data": data,
            "network": net.id,
            "chainId": chain_id,
        },
    }))
}

#[cfg(test)]
mod tests;
