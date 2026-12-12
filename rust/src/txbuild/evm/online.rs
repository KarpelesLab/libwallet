//! The EVM engine's network side: every function here makes JSON-RPC calls
//! (over [`crate::rpc::call_async`], so the same code runs natively and in
//! the browser) and nothing else in the engine does. Offline use simply
//! never calls these.
//!
//! The RPC endpoint is always the caller's choice: an explicit URL, or
//! [`default_rpc`] (a public endpoint from the chain registry) if they opt
//! into it. Note the privacy cost of either: the node sees the sender
//! address (nonce, balance, gas estimate) and the caller's IP.

use outscript::evmtx::EvmTx;
use outscript::U256;
use serde::Serialize;
use serde_json::{json, Value};

use super::{hex_encode, units, CallSpec, EvmTxSpec, Int, KeySource, Quantity, TxKind};

/// Gas estimate margin, in percent added on top of `eth_estimateGas`.
pub(crate) const GAS_MARGIN_PERCENT: u64 = 20;
/// Blocks of history the fee suggestion looks at.
const FEE_HISTORY_BLOCKS: u64 = 10;

/// A public RPC endpoint for `chain_id` from the chain registry: the first
/// `https` URL that needs no API key. `None` if the chain is unknown or
/// lists none.
pub(crate) fn default_rpc(chain_id: u64) -> Option<String> {
    ethrpc_rs::chains::get(chain_id)?
        .rpc
        .iter()
        .find(|u| u.starts_with("https://") && !u.contains("${") && !u.contains('{'))
        .cloned()
}

/// `rpc` if given (non-empty), else [`default_rpc`].
pub(crate) fn rpc_url(chain_id: u64, rpc: Option<&str>) -> Result<String, String> {
    match rpc {
        Some(u) if !u.is_empty() => Ok(u.to_owned()),
        _ => default_rpc(chain_id).ok_or_else(|| format!("no RPC endpoint known for chain {chain_id}: give one")),
    }
}

async fn call(rpc: &str, method: &str, params: Value) -> Result<Value, String> {
    crate::rpc::call_async(rpc, method, params).await.map_err(|e| e.to_string())
}

fn quantity(v: &Value, what: &str) -> Result<U256, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: expected a hex quantity, got {v}"))?;
    if !s.starts_with("0x") {
        return Err(format!("{what}: expected a hex quantity, got {s:?}"));
    }
    units::parse_quantity(s).map_err(|e| format!("{what}: {e}"))
}

fn quantity_u64(v: &Value, what: &str) -> Result<u64, String> {
    quantity(v, what)?.to_u64().ok_or_else(|| format!("{what}: out of range"))
}

/// The node's chain id (`eth_chainId`).
pub(crate) async fn chain_id(rpc: &str) -> Result<u64, String> {
    quantity_u64(&call(rpc, "eth_chainId", json!([])).await?, "eth_chainId")
}

/// Refuse a node for another chain than `expected`.
pub(crate) async fn check_chain(rpc: &str, expected: u64) -> Result<(), String> {
    let got = chain_id(rpc).await?;
    if got != expected {
        return Err(format!("the RPC endpoint is for chain {got}, not {expected}"));
    }
    Ok(())
}

/// The next nonce of `address`, counting pending transactions.
pub(crate) async fn pending_nonce(rpc: &str, address: &str) -> Result<u64, String> {
    quantity_u64(&call(rpc, "eth_getTransactionCount", json!([address, "pending"])).await?, "eth_getTransactionCount")
}

/// The native balance of `address` (wei) at the latest block.
pub(crate) async fn balance(rpc: &str, address: &str) -> Result<U256, String> {
    quantity(&call(rpc, "eth_getBalance", json!([address, "latest"])).await?, "eth_getBalance")
}

/// ERC-20 `decimals()` of `token`.
pub(crate) async fn erc20_decimals(rpc: &str, token: &str) -> Result<u8, String> {
    let out = call(rpc, "eth_call", json!([{ "to": token, "data": "0x313ce567" }, "latest"])).await?;
    let v = quantity(&out, "decimals()")?;
    v.to_u64().and_then(|d| u8::try_from(d).ok()).ok_or_else(|| format!("decimals() of {token} is out of range: {v}"))
}

/// `eth_estimateGas` for `tx` from `from` (no fee fields, so the node does not
/// check the balance against a fee it would invent). The raw estimate.
pub(crate) async fn estimate_gas(rpc: &str, from: &str, tx: &EvmTx) -> Result<u64, String> {
    let mut obj = json!({
        "from": from,
        "value": format!("{:#x}", tx.value),
        "data": hex_encode(&tx.data),
    });
    if tx.to != "0x" {
        obj["to"] = json!(tx.to);
    }
    if !tx.access_list.is_empty() {
        let preview = super::preview_tx(tx, &Default::default())?;
        obj["accessList"] = serde_json::to_value(&preview.access_list).map_err(|e| e.to_string())?;
    }
    if !tx.authorization_list.is_empty() {
        // as nodes take it: the intrinsic gas counts each one, signed or not
        let list: Vec<Value> = tx
            .authorization_list
            .iter()
            .map(|a| {
                json!({
                    "chainId": format!("{:#x}", a.chain_id),
                    "address": hex_encode(&a.address),
                    "nonce": format!("{:#x}", a.nonce),
                    "yParity": format!("{:#x}", a.y_parity),
                    "r": format!("{:#x}", U256::from_be_bytes(&a.r).unwrap_or(U256::ZERO)),
                    "s": format!("{:#x}", U256::from_be_bytes(&a.s).unwrap_or(U256::ZERO)),
                })
            })
            .collect();
        obj["authorizationList"] = json!(list);
    }
    quantity_u64(&call(rpc, "eth_estimateGas", json!([obj])).await?, "eth_estimateGas")
}

/// `estimate` plus [`GAS_MARGIN_PERCENT`], except a plain 21000 transfer,
/// which costs exactly that.
pub(crate) fn with_margin(estimate: u64, plain_transfer: bool) -> u64 {
    if plain_transfer && estimate == 21_000 {
        return estimate;
    }
    estimate.saturating_add(estimate.saturating_mul(GAS_MARGIN_PERCENT).div_ceil(100))
}

/// Suggested fees.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FeeSuggestion {
    /// Whether the chain has an EIP-1559 base fee.
    pub eip1559: bool,
    /// `eth_gasPrice` (always present).
    pub gas_price: Quantity,
    /// The next block's base fee (EIP-1559 chains).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_fee_per_gas: Option<Quantity>,
    /// `2 × base fee + tip`: room for six full blocks of base fee increase.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas: Option<Quantity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas: Option<Quantity>,
}

fn median(mut v: Vec<U256>) -> Option<U256> {
    if v.is_empty() {
        return None;
    }
    v.sort();
    Some(v[v.len() / 2])
}

/// Fee suggestion from `eth_feeHistory` (the next block's base fee and the
/// median of recent blocks' median tips), `eth_maxPriorityFeePerGas` when the
/// history has no tips, and `eth_gasPrice`. A chain without a base fee gets
/// the legacy gas price only.
pub(crate) async fn suggest_fees(rpc: &str) -> Result<FeeSuggestion, String> {
    let gas_price = quantity(&call(rpc, "eth_gasPrice", json!([])).await?, "eth_gasPrice")?;
    let hist = call(rpc, "eth_feeHistory", json!([format!("{FEE_HISTORY_BLOCKS:#x}"), "latest", [50]])).await.ok();
    let base = hist
        .as_ref()
        .and_then(|h| h.get("baseFeePerGas"))
        .and_then(Value::as_array)
        .and_then(|a| a.last())
        .and_then(|b| quantity(b, "baseFeePerGas").ok());
    let Some(base) = base else {
        return Ok(FeeSuggestion { eip1559: false, gas_price: Quantity(gas_price), base_fee_per_gas: None, max_fee_per_gas: None, max_priority_fee_per_gas: None });
    };
    let rewards: Vec<U256> = hist
        .as_ref()
        .and_then(|h| h.get("reward"))
        .and_then(Value::as_array)
        .map(|blocks| blocks.iter().filter_map(|b| b.get(0)).filter_map(|r| quantity(r, "reward").ok()).collect())
        .unwrap_or_default();
    let tip = match median(rewards) {
        Some(t) => t,
        None => quantity(&call(rpc, "eth_maxPriorityFeePerGas", json!([])).await?, "eth_maxPriorityFeePerGas")?,
    };
    let max = base.checked_mul(U256::from(2u8)).and_then(|b| b.checked_add(tip)).ok_or("fee overflow")?;
    Ok(FeeSuggestion {
        eip1559: true,
        gas_price: Quantity(gas_price),
        base_fee_per_gas: Some(Quantity(base)),
        max_fee_per_gas: Some(Quantity(max)),
        max_priority_fee_per_gas: Some(Quantity(tip)),
    })
}

/// A spec completed from the node.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FilledSpec {
    pub spec: EvmTxSpec,
    /// The key's address (the sender).
    pub from: String,
    /// The sender's balance (wei).
    pub balance: Quantity,
    /// The fields the node supplied (the others were the caller's).
    pub filled: Vec<&'static str>,
}

/// Complete `spec` from the node at `rpc`, never overriding what the caller
/// set: check `eth_chainId` against the spec, then fill the nonce
/// (pending), ERC-20 decimals of a `call`, the fees (EIP-1559 where the chain
/// has a base fee, unless the spec says legacy/eip2930), and the gas limit
/// (estimate + margin). Also reads the balance, for the preview.
pub(crate) async fn fill(keys: &dyn KeySource, spec: &EvmTxSpec, rpc: &str) -> Result<FilledSpec, String> {
    let from = super::key_address(keys, &spec.key)?;
    fill_from(&from, spec, rpc).await
}

/// [`fill`] for the sender `from` (the key's EIP-55 address), without a
/// [`KeySource`]: for callers that must not hold their key store across the
/// network calls (the KeyTool session lock).
///
/// Each stage is its own boxed future, so this one stays a few hundred bytes
/// whatever the stages await (`fill_stays_small_on_a_small_stack` guards it:
/// a debug build polls futures on the thread's stack).
pub(crate) async fn fill_from(from: &str, spec: &EvmTxSpec, rpc: &str) -> Result<FilledSpec, String> {
    let mut spec = spec.clone();
    let mut filled = Vec::new();
    let from = from.to_owned();
    if let Some(f) = &spec.from {
        if !f.eq_ignore_ascii_case(&from) {
            return Err(format!("key {:?} is {from}, not the expected sender {f}", spec.key));
        }
    }
    Box::pin(check_chain(rpc, spec.chain_id.0)).await?;
    Box::pin(fill_nonce_and_decimals(rpc, &from, &mut spec, &mut filled)).await?;
    Box::pin(fill_fees(rpc, &mut spec, &mut filled)).await?;
    Box::pin(fill_authorization_nonces(rpc, &from, &mut spec, &mut filled)).await?;
    Box::pin(fill_gas(rpc, &from, &mut spec, &mut filled)).await?;
    let bal = Box::pin(balance(rpc, &from)).await?;
    Ok(FilledSpec { spec, from, balance: Quantity(bal), filled })
}

/// [`fill_from`]: the pending nonce, and the decimals of an ERC-20 call's token.
async fn fill_nonce_and_decimals(rpc: &str, from: &str, spec: &mut EvmTxSpec, filled: &mut Vec<&'static str>) -> Result<(), String> {
    if spec.nonce.is_none() {
        spec.nonce = Some(Int(pending_nonce(rpc, from).await?));
        filled.push("nonce");
    }
    if let Some(CallSpec::Erc20Transfer { decimals, amount, .. } | CallSpec::Erc20Approve { decimals, amount, .. }) = &mut spec.call {
        if decimals.is_none() && !matches!(amount.as_str(), "max" | "unlimited") {
            let token = spec.to.as_deref().filter(|t| !t.is_empty() && *t != "0x").ok_or("an ERC-20 call needs the token as `to`")?;
            *decimals = Some(erc20_decimals(rpc, token).await?);
            filled.push("decimals");
        }
    }
    Ok(())
}

/// [`fill_from`]: the fees (EIP-1559 where the chain has a base fee, unless
/// the spec says legacy/eip2930) and a blob transaction's blob fee.
async fn fill_fees(rpc: &str, spec: &mut EvmTxSpec, filled: &mut Vec<&'static str>) -> Result<(), String> {
    let have_fees = spec.gas_price.is_some() || spec.max_fee_per_gas.is_some() || spec.max_priority_fee_per_gas.is_some();
    let complete_1559 = spec.max_fee_per_gas.is_some() && spec.max_priority_fee_per_gas.is_some();
    let legacy_kind = spec.kind().is_some_and(|k| !k.dynamic_fee());
    if !have_fees || (spec.kind().is_some_and(TxKind::dynamic_fee) && !complete_1559) || (legacy_kind && spec.gas_price.is_none()) {
        let fees = suggest_fees(rpc).await?;
        let want_1559 = match spec.kind() {
            Some(k) => k.dynamic_fee(),
            None => fees.eip1559,
        };
        if want_1559 {
            if !fees.eip1559 {
                return Err(format!("chain {} has no EIP-1559 base fee: use a legacy transaction", spec.chain_id.0));
            }
            let base = fees.base_fee_per_gas.unwrap_or_default().0;
            match (spec.max_fee_per_gas, spec.max_priority_fee_per_gas) {
                (Some(max), None) => {
                    let tip = fees.max_priority_fee_per_gas.unwrap_or_default().0.min(max.0);
                    spec.max_priority_fee_per_gas = Some(Quantity(tip));
                    filled.push("maxPriorityFeePerGas");
                }
                (None, Some(tip)) => {
                    let max = base.checked_mul(U256::from(2u8)).and_then(|b| b.checked_add(tip.0)).ok_or("fee overflow")?;
                    spec.max_fee_per_gas = Some(Quantity(max));
                    filled.push("maxFeePerGas");
                }
                _ => {
                    spec.max_fee_per_gas = fees.max_fee_per_gas;
                    spec.max_priority_fee_per_gas = fees.max_priority_fee_per_gas;
                    filled.extend(["maxFeePerGas", "maxPriorityFeePerGas"]);
                }
            }
            // eip1559, or the blob / set-code type the fields call for
            let kind = spec.kind().filter(|k| k.dynamic_fee()).unwrap_or(TxKind::Eip1559);
            spec.tx_type.get_or_insert(kind);
        } else {
            spec.gas_price = Some(fees.gas_price);
            filled.push("gasPrice");
        }
    }
    if spec.kind() == Some(TxKind::Eip4844) && spec.max_fee_per_blob_gas.is_none() {
        // twice the current blob base fee: room for several full blocks
        let base = quantity(&call(rpc, "eth_blobBaseFee", json!([])).await?, "eth_blobBaseFee")?;
        let max = base.checked_mul(U256::from(2u8)).ok_or("fee overflow")?.max(U256::ONE);
        spec.max_fee_per_blob_gas = Some(Quantity(max));
        filled.push("maxFeePerBlobGas");
    }
    Ok(())
}

/// [`fill_from`]: the nonce of each EIP-7702 authorization still to be
/// signed (the sender's own counts the transaction's first).
async fn fill_authorization_nonces(rpc: &str, from: &str, spec: &mut EvmTxSpec, filled: &mut Vec<&'static str>) -> Result<(), String> {
    let tx_nonce = spec.nonce.map(|n| n.0).unwrap_or_default();
    let mut auth_nonces = false;
    for a in spec.authorization_list.iter_mut().filter(|a| !a.is_signed() && a.nonce.is_none()) {
        let Some(authority) = a.authority.clone() else { continue };
        a.nonce = Some(Int(if authority.eq_ignore_ascii_case(from) {
            // the sender's nonce is counted before the list is
            tx_nonce.checked_add(1).ok_or("nonce out of range")?
        } else {
            pending_nonce(rpc, &authority).await?
        }));
        auth_nonces = true;
    }
    if auth_nonces {
        filled.push("authorizationList.nonce");
    }
    Ok(())
}

/// [`fill_from`]: the gas limit, the node's estimate plus a margin.
async fn fill_gas(rpc: &str, from: &str, spec: &mut EvmTxSpec, filled: &mut Vec<&'static str>) -> Result<(), String> {
    if spec.gas.is_some() {
        return Ok(());
    }
    // A call into an account whose delegation is not signed yet would
    // be estimated against the account without its code.
    let to = spec.to.as_deref().unwrap_or("");
    if spec.authorization_list.iter().any(|a| !a.is_signed() && a.authority.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(to))) {
        return Err("gas: the transaction calls an account whose delegation is still to be signed, which the node cannot estimate: set the gas limit".into());
    }
    // build with a placeholder limit to estimate the real one
    let mut probe = spec.clone();
    probe.gas = Some(Int(super::MIN_GAS));
    probe.from = Some(from.to_owned());
    let tx = probe.build_unsigned_authorizations()?;
    let est = estimate_gas(rpc, from, &tx).await?;
    let plain = tx.data.is_empty() && tx.to != "0x";
    spec.gas = Some(Int(with_margin(est, plain)));
    filled.push("gas");
    Ok(())
}

/// A transaction as `eth_sendRawTransaction` takes it: a blob transaction
/// in its network form, with its sidecar.
pub(crate) fn parse_for_broadcast(raw: &[u8]) -> Result<EvmTx, String> {
    EvmTx::parse_network_transaction(raw).map_err(|e| {
        if raw.first() == Some(&3) && EvmTx::from_bytes(raw).is_ok() {
            "a blob transaction is broadcast in its network form, with its blobs, commitments and proofs (sign it with a BlobSidecar); this is its canonical form".to_string()
        } else {
            format!("not an EVM transaction: {e}")
        }
    })
}

/// Broadcast a signed transaction (`eth_sendRawTransaction`). Returns the
/// hash, which must be the one computed from the bytes: a node answering
/// another hash is not trusted with what it claims.
pub(crate) async fn broadcast(rpc: &str, raw_hex: &str) -> Result<String, String> {
    let raw = super::hex_decode(raw_hex)?;
    let tx = parse_for_broadcast(&raw)?;
    if !tx.signed {
        return Err("the transaction is not signed".into());
    }
    // a blob transaction's hash is that of its canonical form
    let ours = hex_encode(&tx.hash().map_err(|e| e.to_string())?);
    let out = call(rpc, "eth_sendRawTransaction", json!([hex_encode(&raw)])).await?;
    let theirs = out.as_str().ok_or_else(|| format!("eth_sendRawTransaction: unexpected answer {out}"))?;
    if !theirs.eq_ignore_ascii_case(&ours) {
        return Err(format!("the node answered hash {theirs}, but the transaction's hash is {ours}"));
    }
    Ok(ours)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::txbuild::MapKeys;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A JSON-RPC mock answering by method, for as many connections as come.
    /// Records the methods called.
    pub(crate) fn mock(routes: Vec<(&'static str, Value)>) -> (String, Arc<Mutex<Vec<Value>>>) {
        let routes: HashMap<&str, Value> = routes.into_iter().collect();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // read headers + body (Content-Length)
                let body = loop {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text[..i]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break Some(buf[i + 4..i + 4 + len].to_vec());
                        }
                    }
                };
                let Some(body) = body else { continue };
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                seen2.lock().unwrap().push(req.clone());
                let method = req["method"].as_str().unwrap_or("");
                let resp = match routes.get(method) {
                    Some(r) => json!({"jsonrpc":"2.0","id":1,"result":r}),
                    None => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such method"}}),
                };
                let b = resp.to_string();
                let _ = s.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes(),
                );
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn keys() -> MapKeys {
        let mut k = MapKeys::new();
        k.add_secp256k1("k", [0x46; 32]);
        k
    }

    #[test]
    fn margin() {
        assert_eq!(with_margin(21_000, true), 21_000);
        assert_eq!(with_margin(21_000, false), 25_200);
        assert_eq!(with_margin(50_001, false), 60_002);
    }

    #[test]
    fn default_rpc_needs_no_key() {
        if let Some(u) = default_rpc(1) {
            assert!(u.starts_with("https://") && !u.contains('{'));
        }
        assert!(default_rpc(0xdead_beef_cafe).is_none());
        assert_eq!(rpc_url(1, Some("http://x")).unwrap(), "http://x");
    }

    #[tokio::test]
    async fn fill_completes_an_eip1559_erc20_transfer() {
        let (url, seen) = mock(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x9")),
            ("eth_call", json!("0x0000000000000000000000000000000000000000000000000000000000000006")),
            ("eth_gasPrice", json!("0x3b9aca00")),
            (
                "eth_feeHistory",
                json!({"baseFeePerGas": ["0x1", "0x2", "0x3b9aca00"], "reward": [["0x5"], ["0x7"], ["0x6"]]}),
            ),
            ("eth_estimateGas", json!("0xc350")),
            ("eth_getBalance", json!("0xde0b6b3a7640000")),
        ]);
        let spec: EvmTxSpec = serde_json::from_value(json!({
            "key": "k", "chainId": 1, "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
            "call": {"kind": "erc20Transfer", "to": "0x3535353535353535353535353535353535353535", "amount": "1.5"}
        }))
        .unwrap();
        let f = fill(&keys(), &spec, &url).await.unwrap();
        assert_eq!(f.from, "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F");
        assert_eq!(f.spec.nonce, Some(Int(9)));
        assert_eq!(f.spec.tx_type, Some(TxKind::Eip1559));
        assert_eq!(f.spec.max_priority_fee_per_gas, Some(Quantity(U256::from(6u8))));
        assert_eq!(f.spec.max_fee_per_gas, Some(Quantity(U256::from(2_000_000_006u64))));
        assert_eq!(f.spec.gas, Some(Int(60_000)));
        assert_eq!(f.balance.0, U256::from(1_000_000_000_000_000_000u64));
        assert!(f.filled.contains(&"decimals"));
        let signed = super::super::sign(&keys(), &f.spec).unwrap();
        let p = super::super::preview_raw(&signed.raw, &Default::default()).unwrap();
        assert_eq!(p.call.unwrap().args.unwrap()[1].value, json!("1500000"));
        // the estimate was asked without fee fields
        let est = seen.lock().unwrap().iter().find(|r| r["method"] == "eth_estimateGas").cloned().unwrap();
        assert!(est["params"][0].get("maxFeePerGas").is_none() && est["params"][0].get("gasPrice").is_none());
    }

    #[tokio::test]
    async fn fill_keeps_caller_fields_and_checks_the_chain() {
        let (url, seen) = mock(vec![("eth_chainId", json!("0x38")), ("eth_getBalance", json!("0x0"))]);
        let spec: EvmTxSpec = serde_json::from_value(json!({
            "key": "k", "chainId": 56, "nonce": 3, "gas": 21000, "gasPrice": "5000000000",
            "to": "0x3535353535353535353535353535353535353535", "value": "1"
        }))
        .unwrap();
        let f = fill(&keys(), &spec, &url).await.unwrap();
        assert!(f.filled.is_empty());
        let methods: Vec<String> = seen.lock().unwrap().iter().map(|r| r["method"].as_str().unwrap().to_owned()).collect();
        assert_eq!(methods, ["eth_chainId", "eth_getBalance"]);

        let mut wrong = spec.clone();
        wrong.chain_id = Int(1);
        assert!(fill(&keys(), &wrong, &url).await.unwrap_err().contains("chain 56"));
    }

    #[tokio::test]
    async fn legacy_chain_gets_a_gas_price() {
        let (url, _) = mock(vec![
            ("eth_chainId", json!("0x7a69")),
            ("eth_getTransactionCount", json!("0x0")),
            ("eth_gasPrice", json!("0x10")),
            ("eth_feeHistory", json!({"oldestBlock": "0x1"})),
            ("eth_estimateGas", json!("0x5208")),
            ("eth_getBalance", json!("0x1")),
        ]);
        let spec: EvmTxSpec =
            serde_json::from_value(json!({"key": "k", "chainId": 31337, "to": "0x3535353535353535353535353535353535353535", "value": "0x10"})).unwrap();
        let f = fill(&keys(), &spec, &url).await.unwrap();
        assert_eq!(f.spec.gas_price, Some(Quantity(U256::from(16u8))));
        assert_eq!(f.spec.kind(), Some(TxKind::Legacy));
        assert_eq!(f.spec.gas, Some(Int(21_000)));
        // balance 1 wei: the preview warns
        let signed = super::super::sign(&keys(), &f.spec).unwrap();
        let p = super::super::preview_raw(&signed.raw, &super::super::PreviewOptions { balance: Some(f.balance), ..Default::default() }).unwrap();
        assert!(p.warnings.iter().any(|w| w.code == "insufficientBalance"));
        assert!(p.warnings.iter().any(|w| w.code == "unknownChain") || ethrpc_rs::chains::get(31337).is_some());
    }

    /// Run `f` to completion on a fresh thread with a `kib` KiB stack and its
    /// own current-thread runtime, so the future is polled on that stack.
    pub(crate) fn on_small_stack<T: Send + 'static>(kib: usize, f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new().name("small-stack".into()).stack_size(kib * 1024).spawn(f).unwrap().join().expect("the small-stack thread panicked (stack overflow aborts instead)")
    }

    /// Guard: Fill awaits many RPC calls. With rsurl's request future
    /// (~35 KiB in a debug build) inlined into every caller's, `fill_from`'s
    /// was ~37 KiB and polling it needed over 1 MiB of stack in a debug build
    /// (test threads have 2 MiB; it overflowed once EIP-7702/4844 added
    /// awaits). Boxed in `rpc::aio_send` and split into boxed stages, it now
    /// needs about 350 KiB, most of it one rsurl request's own polling
    /// (~300 KiB alone, outside this crate). Every stage runs here on a
    /// 512 KiB stack, and the top future must stay small.
    #[test]
    fn fill_stays_small_on_a_small_stack() {
        let spec: EvmTxSpec = serde_json::from_value(json!({ "key": "k", "chainId": 1 })).unwrap();
        let size = std::mem::size_of_val(&fill_from("0x", &spec, "http://x"));
        assert!(size < 8 * 1024, "fill_from's future is {size} bytes: box the stage that grew it");

        let (url, _) = mock(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x9")),
            ("eth_call", json!("0x0000000000000000000000000000000000000000000000000000000000000006")),
            ("eth_gasPrice", json!("0x3b9aca00")),
            ("eth_feeHistory", json!({"baseFeePerGas": ["0x3b9aca00"], "reward": [["0x5"]]})),
            ("eth_estimateGas", json!("0xc350")),
            ("eth_getBalance", json!("0xde0b6b3a7640000")),
            ("eth_blobBaseFee", json!("0x10")),
        ]);
        let filled = on_small_stack(512, move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let erc20: EvmTxSpec = serde_json::from_value(json!({
                "key": "k", "chainId": 1, "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                "accessList": [{ "address": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "storageKeys": [] }],
                "call": {"kind": "erc20Transfer", "to": "0x3535353535353535353535353535353535353535", "amount": "1.5"}
            }))
            .unwrap();
            let blob: EvmTxSpec = serde_json::from_value(json!({
                "key": "k", "chainId": 1, "to": "0x3535353535353535353535353535353535353535",
                "blobVersionedHashes": ["0x012a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c"]
            }))
            .unwrap();
            [erc20, blob].map(|s| rt.block_on(fill(&keys(), &s, &url)).map(|f| f.filled))
        });
        let [erc20, blob] = filled;
        assert_eq!(erc20.unwrap(), ["nonce", "decimals", "maxFeePerGas", "maxPriorityFeePerGas", "gas"]);
        assert!(blob.unwrap().contains(&"maxFeePerBlobGas"));
    }

    #[tokio::test]
    async fn broadcast_checks_the_hash() {
        // the EIP-155 example transaction
        let raw = "0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
        let hash = hex_encode(&purecrypto::hash::keccak256(&super::super::hex_decode(raw).unwrap()));
        let (url, _) = mock(vec![("eth_sendRawTransaction", json!(hash.to_uppercase().replace("0X", "0x")))]);
        assert_eq!(broadcast(&url, raw).await.unwrap(), hash);
        let (url, _) = mock(vec![("eth_sendRawTransaction", json!("0x00"))]);
        assert!(broadcast(&url, raw).await.is_err());
    }
}
