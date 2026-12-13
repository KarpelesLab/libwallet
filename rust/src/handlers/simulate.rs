//! `Transaction:simulate` — preview a transaction without signing (port of the
//! EVM path of wlttx/simulate.go). Decodes the top-level call, then simulates
//! against the node: prefer `debug_traceCall` (callTracer for the full effect
//! tree + revert, prestateTracer for native balance changes), falling back to
//! `eth_call` + `eth_estimateGas`. Non-blocking approval warnings
//! (recipient-is-contract, unlimited-approve) are appended best-effort.
//!
//! Solana: a tx carrying built `raw` bytes is simulated as-is; otherwise the
//! unsigned transfer is built server-side from the high-level fields
//! (`from`/`to`/`amount`/`asset`, SOL or SPL — the same builder signAndSend
//! signs) and run through `simulateTransaction`. Bitcoin decodes `raw`.

use num_bigint::BigInt;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::Env;

use super::{ApiError, ApiResult};

// keccak256("Transfer(address,address,uint256)") / ("Approval(...)").
const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const APPROVAL_TOPIC: &str = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
// keccak256("ApprovalForAll(address,address,bool)") — ERC-721 and ERC-1155.
const APPROVAL_FOR_ALL_TOPIC: &str = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
// keccak256("TransferSingle(address,address,address,uint256,uint256)").
const TRANSFER_SINGLE_TOPIC: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
// keccak256("TransferBatch(address,address,address,uint256[],uint256[])").
const TRANSFER_BATCH_TOPIC: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb";
// 4-byte selectors, matched against the decoded calldata.
const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)
const ERC20_INCREASE_ALLOWANCE_SELECTOR: [u8; 4] = [0x39, 0x50, 0x93, 0x51]; // increaseAllowance(address,uint256)
const SET_APPROVAL_FOR_ALL_SELECTOR: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65]; // setApprovalForAll(address,bool)
const ERC721_SAFE_TRANSFER_SELECTOR: [u8; 4] = [0x42, 0x84, 0x2e, 0x0e]; // safeTransferFrom(address,address,uint256)
const ERC721_SAFE_TRANSFER_DATA_SELECTOR: [u8; 4] = [0xb8, 0x8d, 0x4f, 0xde]; // safeTransferFrom(address,address,uint256,bytes)
const ERC1155_SAFE_TRANSFER_SELECTOR: [u8; 4] = [0xf2, 0x42, 0x43, 0x2a]; // safeTransferFrom(address,address,uint256,uint256,bytes)
const ERC1155_SAFE_BATCH_TRANSFER_SELECTOR: [u8; 4] = [0x2e, 0xb2, 0xc2, 0xd6]; // safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)
/// An approval at or above 2^this is treated as unlimited: no real allowance
/// is that large, and drainers use values just under 2^256 or 2^255 to dodge a
/// top-bit check.
const UNLIMITED_APPROVAL_BITS: u32 = 128;

/// `Transaction:simulate` {tx fields, RPC?}. One async implementation shared by
/// native (`crate::rt::block_on`) and the browser (awaited in
/// `handle_request_async`); chain I/O runs over `rpc::call_async`. The target
/// chain comes from the tx (see [`tx_chain`]), and the endpoint from the Network
/// model — the client never names a URL.
pub async fn simulate_impl(env: &Env, params: &Value) -> ApiResult {
    let mut out = Box::pin(simulate_chain(env, params)).await?;
    // Recipient checks (first time / lookalike / denylisted) for the payee.
    super::recipient::add_simulate_warnings(env, params, &mut out);
    Ok(out)
}

async fn simulate_chain(env: &Env, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").unwrap_or(params);
    let TxContext { params: np, net, account } = tx_context(env, params, tx)?;
    // Each chain on the heap: simulate runs on worker threads (and in
    // device flows), and an inline match is as large as its largest arm.
    match net.kind.as_str() {
        "bitcoin" => Box::pin(simulate_bitcoin(env, &np, tx)).await,
        "evm" => {
            let rpc = super::resolve_rpc_for_kind(env, &np, "evm")?;
            let mut call_tx = evm_asset_tx(env, &net, tx)?;
            if let Some(a) = account {
                call_tx.to_mut()["from"] = json!(a.address);
            }
            if is_max_amount(tx.get("amount")) {
                Box::pin(resolve_evm_max(&rpc, call_tx.to_mut(), net.native_decimals())).await?;
            }
            let mut out = Box::pin(simulate_evm(&rpc, &call_tx, net.native_decimals())).await;
            add_no_checksum_warning(&mut out, tx);
            Ok(out)
        }
        "solana" => Box::pin(simulate_solana(env, &np, tx)).await,
        "tron" => Box::pin(simulate_tron(env, &np, tx)).await,
        other => Err(ApiError::new(400, format!("Transaction:simulate is not supported for {other}"))),
    }
}

/// Native `Transaction:simulate`: drive the shared async impl on the worker.
#[cfg(not(target_arch = "wasm32"))]
pub fn simulate(env: &Env, params: &Value) -> ApiResult {
    crate::rt::block_on(simulate_impl(env, params))
}

/// `params` with the tx's camelCase `network` (what the Dart
/// `UnsignedTransaction` sends) promoted to the `Network` param the network
/// resolvers read, unless the caller already set one.
pub(crate) fn with_tx_network(env: &Env, params: &Value, tx: &Value) -> Value {
    let mut p = match params {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    let has = p.get("Network").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
    if let (false, Some(n)) = (has, tx.get("network").and_then(Value::as_str).filter(|s| !s.is_empty())) {
        p.insert("Network".into(), json!(super::network_ref(env, n)));
    }
    Value::Object(p)
}

/// Validation, simulation and signing must agree on the chain. Pin it for
/// downstream calls even when it came from the current network.
pub(crate) struct TxContext {
    pub params: Value,
    pub net: crate::models::network::Network,
    pub account: Option<crate::models::account::Account>,
}

pub(crate) fn tx_context(env: &Env, params: &Value, tx: &Value) -> Result<TxContext, ApiError> {
    let mut np = with_tx_network(env, params, tx);
    for field in [params.get("Network"), tx.get("network"), tx.get("asset")].into_iter().flatten() {
        if !field.is_null() && !field.is_string() {
            return Err(ApiError::new(400, "network and asset must be strings"));
        }
    }
    if let Some(id) = np.get("Network").and_then(Value::as_str).filter(|id| !id.is_empty()) {
        np["Network"] = json!(super::network_ref(env, id));
    }
    let kind = tx_chain(env, &np, tx)?;
    let account = match tx.get("from").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(from) => crate::models::account::find(env, from).map_err(ApiError::internal)?,
        // Decoding raw Bitcoin bytes does not require a wallet database.
        None if kind == "bitcoin" && tx.get("raw").and_then(Value::as_str).unwrap_or("").is_empty() => {
            crate::models::account::current(env).map_err(ApiError::internal)?
        }
        None => None,
    };
    if let Some(a) = &account {
        let expected = if a.kind == "ethereum" { "evm" } else { &a.kind };
        if kind != expected {
            return Err(ApiError::new(400, format!("from account is {}, not {kind}", a.kind)));
        }
    }
    let default = || super::network_for_kind(env, &np, kind);
    let net = match &account {
        Some(a) if kind == "bitcoin" => super::bitcoin_network_for(env, &np, a, None, default)?,
        _ => default()?,
    };
    if let Some(id) = tx.get("network").and_then(Value::as_str).filter(|id| !id.is_empty() && *id != "@") {
        if id != net.id && id != net.key_prefix() {
            return Err(ApiError::new(400, "network and Network disagree"));
        }
    }
    if kind == "evm" {
        if let Some(id) = tx.get("chainId") {
            if super::account::evm_chain_id(id)?.to_string() != net.chain_id {
                return Err(ApiError::new(400, "chainId and network disagree"));
            }
        }
        if tx.get("nonce").is_some_and(|v| !v.is_u64()) {
            return Err(ApiError::new(400, "nonce must be an unsigned integer"));
        }
    }
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    if kind == "bitcoin" && !super::solana_build::is_native_asset(asset) {
        return Err(ApiError::new(400, "bitcoin-family chains only support native transfers"));
    }
    check_asset_network(env, &net, asset)?;
    np["Network"] = if net.id.is_empty() { json!(net.key_prefix()) } else { json!(net.id) };
    Ok(TxContext { params: np, net, account })
}

/// Canonical asset keys carry an explicit chain. Token IDs carry it on the
/// stored row. A bare mint or NATIVE has no network information of its own.
pub(crate) fn check_asset_network(env: &Env, net: &crate::models::network::Network, asset: &str) -> Result<(), ApiError> {
    let matches = if xuid::Xuid::parse_prefix(asset, "tok").is_ok() {
        let token = crate::models::token::fetch(env, asset)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(400, format!("token {asset} not found")))?;
        (!net.id.is_empty() && token.network == net.id)
            || token.network == crate::models::network::network_id_for(&net.kind, &net.chain_id)
    } else if let Some((prefix, suffix)) = asset.rsplit_once('.') {
        prefix == net.key_prefix() && !suffix.is_empty()
    } else {
        true
    };
    if !matches {
        return Err(ApiError::new(400, format!("asset {asset:?} does not belong to {}", net.key_prefix())));
    }
    Ok(())
}

/// The chain a tx targets: "evm" / "solana" / "bitcoin" / "tron". A
/// chain-specific tx `type` (solana_*/bitcoin_*/evm/erc20_*) decides it
/// directly — what the browser relies on (multi-chain, no single current
/// network). A generic `transfer` (or no type) follows the explicit `Network`,
/// then the `from` account's chain, then the current `@` network, defaulting to
/// EVM — so a Solana account's `transfer` never lands on the EVM path.
pub(crate) fn tx_chain(env: &Env, params: &Value, tx: &Value) -> Result<&'static str, ApiError> {
    let chain = |kind: &str| match kind {
        "solana" => "solana",
        "bitcoin" => "bitcoin",
        "tron" => "tron",
        _ => "evm",
    };
    match tx.get("type").and_then(Value::as_str).unwrap_or("") {
        "solana_transfer" | "solana_spl_transfer" => return Ok("solana"),
        "bitcoin_transfer" => return Ok("bitcoin"),
        "tron_transfer" | "trc20_transfer" => return Ok("tron"),
        "evm" | "erc20_transfer" | "erc20_approve" => return Ok("evm"),
        _ => {}
    }
    if let Some(id) = params.get("Network").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let net = crate::models::network::fetch(env, id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, format!("network {id} not found")))?;
        return Ok(chain(&net.kind));
    }
    if let Some(from) = tx.get("from").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        if let Some(a) = crate::models::account::find(env, from).map_err(ApiError::internal)? {
            return Ok(chain(&a.kind));
        }
    }
    Ok(match crate::models::network::fetch(env, "@").map_err(ApiError::internal)? {
        Some(n) => chain(&n.kind),
        None => "evm",
    })
}

/// The account a tx spends from: `from` (an account id or address), else the
/// current account.
pub(crate) fn tx_account(env: &Env, tx: &Value) -> Result<crate::models::account::Account, ApiError> {
    match tx.get("from").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(from) => crate::models::account::find(env, from)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, format!("from account {from} not found"))),
        None => crate::models::account::current(env)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(400, "from is required (no current account)")),
    }
}

/// Bitcoin-family simulate (bitcoin, litecoin, bitcoin-cash, dogecoin,
/// monacoin: the chain is the network's).
///
/// Without `raw`, a dry run of the transfer `to`/`amount` describes: the
/// account's UTXOs are selected, priced and given change by the same planner
/// `Transaction:signAndSend` signs with, at the same fee rate (`bitcoinFeeRate`,
/// else the node's estimate for `priorityLevel`). Returns the planned inputs
/// and outputs, `bitcoinFee`/`bitcoinChange`/`bitcoinVSize`/`bitcoinFeeRate`,
/// and `fee` as an Amount. A spend the wallet can't fund comes back with
/// `willRevert` and the reason.
///
/// With `raw`, only what is read from the bytes is reported — nothing ties them
/// to `to`/`amount`, and echoing those as `decodedMethod: native_transfer` would
/// label whatever the raw tx does as that benign transfer. The fee is the
/// inputs' value (looked up among the `from` account's UTXOs) less the
/// outputs', when every input is found there; else the caller's `fee`.
async fn simulate_bitcoin(env: &Env, params: &Value, tx: &Value) -> ApiResult {
    let mut out = json!({ "chain": "bitcoin" });
    let Some(raw) = tx.get("raw").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        let to = tx.get("to").and_then(Value::as_str).unwrap_or("");
        let Some(amt) = amount_bigint(tx.get("amount"), BTC_DECIMALS)?.filter(|_| !to.is_empty()) else {
            return Ok(out);
        };
        out["decodedMethod"] = json!("native_transfer");
        out["decodedArgs"] = json!({ "to": to, "amount": amount_string(tx.get("amount"), &amt) });
        bitcoin_dry_run(env, params, tx, to, &amt, &mut out).await?;
        return Ok(out);
    };
    let Some(raw) = decode_tx_bytes(raw) else {
        out["willRevert"] = json!(true);
        out["revertReason"] = json!("bitcoin tx raw is not base64 or 0x-hex");
        return Ok(out);
    };

    let btx = match outscript::btctx::BtcTx::from_bytes(&raw) {
        Ok(btx) => btx,
        Err(e) => {
            out["willRevert"] = json!(true);
            out["revertReason"] = json!(format!("decode btc tx: {e}"));
            return Ok(out);
        }
    };
    let outputs: Vec<Value> = btx.outputs.iter().map(|o| json!({ "amount": o.amount.0, "script": hex_lower(&o.script) })).collect();
    let inputs: Vec<Value> = btx.inputs.iter().map(|i| json!({ "txid": hex_lower(&i.txid), "vout": i.vout })).collect();
    if !outputs.is_empty() {
        out["bitcoinOutputs"] = json!(outputs);
    }
    if !inputs.is_empty() {
        out["bitcoinInputs"] = json!(inputs);
    }
    out["bitcoinVSize"] = json!(raw.len());
    let looked_up = match raw_bitcoin_inputs_value(env, params, tx, &btx).await {
        Some(total_in) => {
            let total_out = btx.outputs.iter().try_fold(0u64, |acc, o| acc.checked_add(o.amount.0));
            total_out.and_then(|o| total_in.checked_sub(o))
        }
        None => None,
    };
    let fee = looked_up.or_else(|| amount_bigint(tx.get("fee"), BTC_DECIMALS).ok().flatten().and_then(|f| u64::try_from(&f).ok()));
    if let Some(fee) = fee {
        out["bitcoinFee"] = json!(fee);
        out["fee"] = json!(crate::Amount::new_raw(BigInt::from(fee), BTC_DECIMALS));
    }
    Ok(out)
}

/// Every Bitcoin-family coin libwallet sends has 8 decimals.
const BTC_DECIMALS: i64 = 8;

/// The account, network, RPC and spendable UTXOs a Bitcoin-family preview
/// works from.
async fn bitcoin_utxos(
    env: &Env,
    params: &Value,
    tx: &Value,
) -> Result<(crate::models::account::Account, crate::models::network::Network, String, Result<Vec<crate::bitcoin::DiscoveredUtxo>, String>), ApiError> {
    let account = tx_account(env, tx)?;
    if account.kind != "bitcoin" {
        return Err(ApiError::new(400, format!("from account is {}, not bitcoin", account.kind)));
    }
    // The account's own chain for a signer's Litecoin/Dogecoin/… account, and
    // that chain's node.
    let net = super::bitcoin_network_for(env, params, &account, None, || super::network_for_kind(env, params, "bitcoin"))?;
    let rpc = super::bitcoin_rpc_for(params, &net)?;
    if account.is_single_key() {
        // The coins at the key's own addresses.
        let utxos = crate::bitcoin::list_account_utxos_async(&rpc, &account, &net.chain_id)
            .await
            .map_err(|e| format!("cannot list the account's coins: {e}"));
        return Ok((account, net, rpc, utxos));
    }
    let xpub = account.xpub().map_err(ApiError::internal)?;
    let utxos = match crate::rpc::call_async(&rpc, "modchain_assets", json!([xpub])).await {
        Ok(raw) => crate::bitcoin::parse_native_utxos(&raw).map_err(|e| e.to_string()),
        Err(e) => Err(format!("cannot list the account's coins: {e}")),
    };
    Ok((account, net, rpc, utxos))
}

/// The dry run of a Bitcoin-family transfer of `amount` satoshi to `to`.
async fn bitcoin_dry_run(env: &Env, params: &Value, tx: &Value, to: &str, amount: &BigInt, out: &mut Value) -> Result<(), ApiError> {
    let (account, net, rpc, utxos) = bitcoin_utxos(env, params, tx).await?;
    let chain = net.chain_id.as_str();
    let fail = |out: &mut Value, reason: String| {
        out["willRevert"] = json!(true);
        out["revertReason"] = json!(reason);
    };
    // The recipient must be an address of this chain, as the signer requires.
    let mut probe = outscript::btctx::BtcTx::default();
    if let Err(e) = crate::bitcoin::add_chain_output(&mut probe, chain, to, 0) {
        fail(out, e.to_string());
        return Ok(());
    }
    let Ok(want) = u64::try_from(amount) else {
        fail(out, "amount exceeds representable u64 satoshis".into());
        return Ok(());
    };
    let utxos = match utxos {
        Ok(u) => u,
        Err(e) => {
            fail(out, e);
            return Ok(());
        }
    };
    let fee_rate = bitcoin_fee_rate(&rpc, tx).await;
    out["bitcoinFeeRate"] = json!(fee_rate);
    // The plan Transaction:signAndSend signs: the same outputs, coin control
    // and fee rate.
    let spend = crate::bitcoin::Spend::Outputs(vec![(to.to_owned(), want)]);
    let plan = match crate::bitcoin::plan_transfer(&account, chain, None, &spend, fee_rate, &utxos, &coin_control(tx)) {
        Ok(p) => p,
        Err(e) => {
            fail(out, e.to_string());
            return Ok(());
        }
    };
    let inputs: Vec<Value> = plan
        .inputs
        .iter()
        .map(|i| {
            let (txid, vout) = i.utxo.txo.rsplit_once(':').map(|(t, v)| (t, v.parse::<u32>().unwrap_or(0))).unwrap_or((i.utxo.txo.as_str(), 0));
            json!({ "txid": txid, "vout": vout, "amount": i.utxo.amount_sats, "path": i.utxo.path, "address": i.address })
        })
        .collect();
    let outputs: Vec<Value> = plan
        .outputs
        .iter()
        .map(|o| match &o.path {
            Some(path) => json!({ "address": o.address, "amount": o.amount, "path": path }),
            None => json!({ "address": o.address, "amount": o.amount }),
        })
        .collect();
    out["willRevert"] = json!(false);
    out["bitcoinInputs"] = json!(inputs);
    out["bitcoinOutputs"] = json!(outputs);
    out["bitcoinFee"] = json!(plan.fee);
    out["bitcoinChange"] = json!(plan.change());
    out["bitcoinVSize"] = json!(plan.vsize);
    out["fee"] = json!(crate::Amount::new_raw(BigInt::from(plan.fee), BTC_DECIMALS));
    Ok(())
}

/// The coin control a Bitcoin-family `Transaction` asks for: `utxos` names
/// the outputs to spend (all of them, and no other), `excludeUtxos` the ones
/// to leave alone. Shared with `Transaction:signAndSend`.
pub(crate) fn coin_control(tx: &Value) -> crate::bitcoin::CoinControl {
    let refs = |key: &str| -> Vec<String> {
        tx.get(key)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default()
    };
    crate::bitcoin::CoinControl { inputs: refs("utxos"), exclude: refs("excludeUtxos"), confirmed_only: false }
}

/// The total value of a raw tx's inputs, when every one is a UTXO of the
/// `from` account (None otherwise, or when there's no account to look in).
async fn raw_bitcoin_inputs_value(env: &Env, params: &Value, tx: &Value, btx: &outscript::btctx::BtcTx) -> Option<u64> {
    if btx.inputs.is_empty() {
        return None;
    }
    let (_, _, _, utxos) = bitcoin_utxos(env, params, tx).await.ok()?;
    let utxos = utxos.ok()?;
    btx.inputs.iter().try_fold(0u64, |acc, i| {
        let u = utxos.iter().find(|u| crate::bitcoin::parse_txo_ref(&u.txo).ok() == Some((i.txid, i.vout)))?;
        acc.checked_add(u.amount_sats)
    })
}

/// The fee rate a Bitcoin-family send pays, in sat/vB (shared with
/// `Transaction:signAndSend`): the caller's `bitcoinFeeRate` when > 0, else the
/// node's `estimatesmartfee` for the `priorityLevel`'s confirmation target
/// (`high` 2 blocks, `medium` or unset 6, `low` / `none` 144), else 10 sat/vB.
pub(crate) async fn bitcoin_fee_rate(rpc: &str, tx: &Value) -> u64 {
    if let Some(r) = tx.get("bitcoinFeeRate").and_then(Value::as_u64).filter(|r| *r > 0) {
        return r;
    }
    let target = match tx.get("priorityLevel").and_then(Value::as_str).unwrap_or("") {
        "high" => 2,
        "low" | "none" => 144,
        _ => 6,
    };
    if let Ok(v) = crate::rpc::call_async(rpc, "estimatesmartfee", json!([target])).await {
        // feerate is in coin/kvB: sat/vB = feerate × 1e8 / 1000.
        if let Some(fr) = v.get("feerate").and_then(Value::as_f64) {
            let sat_vb = (fr * 100_000.0).ceil() as u64;
            if sat_vb > 0 {
                return sat_vb;
            }
        }
    }
    10
}

/// The gas price an EVM send signs with (shared with `Transaction:signAndSend`).
#[derive(Debug)]
pub(crate) struct EvmFees {
    /// Wei per gas, decimal: `maxFeePerGas` (EIP-1559) or `gasPrice` (legacy).
    pub max_fee: String,
    /// The EIP-1559 tip, decimal wei ("0" for legacy).
    pub max_priority: String,
    pub eip1559: bool,
}

impl EvmFees {
    pub(crate) fn apply(&self, tx: &mut Value) {
        if self.eip1559 {
            tx.as_object_mut().unwrap().remove("gasPrice");
            tx["maxFeePerGas"] = json!(self.max_fee);
            tx["maxPriorityFeePerGas"] = json!(self.max_priority);
        } else {
            tx["gasPrice"] = json!(self.max_fee);
        }
    }
}

/// The fee the caller set, filled in from the node where they didn't.
///
/// EIP-1559 when `format` is `eip1559` or either EIP-1559 field is set; legacy
/// otherwise. Legacy: `gasPrice`, else `eth_gasPrice`. EIP-1559: the tip is
/// `maxPriorityFeePerGas`, else `eth_maxPriorityFeePerGas` (1.5 gwei when the
/// node can't say); the max fee is `maxFeePerGas` (or a `gasPrice` given with
/// `format: eip1559`), else `eth_gasPrice` — plus the tip when the caller chose
/// the tip, so the tip they asked for can actually be paid. A tip above the
/// max fee is invalid: the caller's own is refused, the node's is capped.
pub(crate) async fn evm_fees(rpc: &str, tx: &Value) -> Result<EvmFees, ApiError> {
    let pinned = |k: &str| -> Result<Option<BigInt>, ApiError> {
        match tx.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.is_empty() => Ok(None),
            Some(Value::String(s)) => {
                let n = match s.strip_prefix("0x") {
                    Some(h) => BigInt::parse_bytes(h.as_bytes(), 16),
                    None => BigInt::parse_bytes(s.as_bytes(), 10),
                };
                n.filter(|n| n.sign() != num_bigint::Sign::Minus).map(Some).ok_or_else(|| ApiError::new(400, format!("{k} must be a wei amount")))
            }
            Some(Value::Number(n)) => n.as_u64().map(|n| Some(BigInt::from(n))).ok_or_else(|| ApiError::new(400, format!("{k} must be a wei amount"))),
            Some(_) => Err(ApiError::new(400, format!("{k} must be a wei amount"))),
        }
    };
    let gas_price = pinned("gasPrice")?;
    let max_fee = pinned("maxFeePerGas")?;
    let tip = pinned("maxPriorityFeePerGas")?;
    let eip1559 = tx.get("format").and_then(Value::as_str) == Some("eip1559") || max_fee.is_some() || tip.is_some();
    if !eip1559 {
        let max_fee = match gas_price {
            Some(p) => p.to_string(),
            None => rpc_hex_dec(rpc, "eth_gasPrice").await?,
        };
        return Ok(EvmFees { max_fee, max_priority: "0".into(), eip1559 });
    }
    let node_price = || async { rpc_hex_dec(rpc, "eth_gasPrice").await.map(|p| BigInt::parse_bytes(p.as_bytes(), 10).unwrap_or_default()) };
    let (max_fee, tip) = match (max_fee.or(gas_price), tip) {
        (Some(max), Some(tip)) => (max, tip),
        (Some(max), None) => {
            let node_tip = rpc_hex_dec(rpc, "eth_maxPriorityFeePerGas").await.ok().and_then(|t| BigInt::parse_bytes(t.as_bytes(), 10)).unwrap_or_else(|| BigInt::from(1_500_000_000u64));
            let tip = node_tip.min(max.clone());
            (max, tip)
        }
        (None, Some(tip)) => (node_price().await? + &tip, tip),
        (None, None) => {
            let max = node_price().await?;
            let node_tip = rpc_hex_dec(rpc, "eth_maxPriorityFeePerGas").await.ok().and_then(|t| BigInt::parse_bytes(t.as_bytes(), 10)).unwrap_or_else(|| BigInt::from(1_500_000_000u64));
            let tip = node_tip.min(max.clone());
            (max, tip)
        }
    };
    if tip > max_fee {
        return Err(ApiError::new(400, format!("maxPriorityFeePerGas ({tip}) is above maxFeePerGas ({max_fee})")));
    }
    Ok(EvmFees { max_fee: max_fee.to_string(), max_priority: tip.to_string(), eip1559 })
}

pub(crate) fn is_max_amount(v: Option<&Value>) -> bool {
    v.is_some_and(|a| a.get("v").unwrap_or(a).as_str() == Some("MAX")
        && serde_json::from_value::<crate::Amount>(a.clone()).is_ok_and(|a| a.is_max()))
}

/// Resolve a native MAX transfer once per preview or send. Pin both the
/// gas limit and its price so the signer cannot spend the fee reserve.
pub(crate) async fn resolve_evm_max(rpc: &str, tx: &mut Value, decimals: i64) -> Result<(), ApiError> {
    if tx.get("type").and_then(Value::as_str).unwrap_or("transfer") != "transfer"
        || !super::solana_build::is_native_asset(tx.get("asset").and_then(Value::as_str).unwrap_or(""))
        || tx.get("value").is_some()
    {
        return Err(ApiError::new(400, "MAX requires a native transfer without a separate value"));
    }
    let from = tx.get("from").and_then(Value::as_str).unwrap_or("");
    let to = tx.get("to").and_then(Value::as_str).unwrap_or("");
    crate::evm::check_address_str(from).map_err(|e| ApiError::new(400, format!("from: {e}")))?;
    crate::evm::check_address_str(to).map_err(|e| ApiError::new(400, format!("to: {e}")))?;
    let mut call = json!({"from":from,"to":to,"data":"0x"});
    if let Some(data) = tx.get("data") {
        let hex = data.as_str().unwrap_or("");
        if !hex.is_empty() {
            hex_bytes_strict(hex.strip_prefix("0x").ok_or_else(|| ApiError::new(400, "data must be 0x-prefixed"))?)?;
            call["data"] = data.clone();
        }
    }
    let list = super::account::evm_access_list(tx)?;
    if !list.is_empty() {
        call["accessList"] = crate::evm::access_list_json(&list);
    }
    let fees = evm_fees(rpc, tx).await?;
    let price = fees.max_fee.parse::<BigInt>().ok().filter(|n| n.sign() != num_bigint::Sign::Minus && n.bits() <= 256)
        .ok_or_else(|| ApiError::new(502, "invalid gas price"))?;
    let reply = crate::rpc::call_async(rpc, "eth_getBalance", json!([from, "pending"])).await.map_err(ApiError::internal)?;
    let balance = reply.as_str().and_then(|s| s.strip_prefix("0x"))
        .filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|s| BigInt::parse_bytes(s.as_bytes(), 16))
        .ok_or_else(|| ApiError::new(502, "eth_getBalance: invalid balance"))?;
    let pinned = tx.get("gas").and_then(Value::as_u64).filter(|g| *g > 0);
    let mut gas = pinned.unwrap_or(21_000);
    // A contract can use different gas depending on msg.value. Re-estimate
    // the adjusted call and refuse if its cost does not settle.
    for _ in 0..3 {
        let amount = &balance - &price * gas;
        if amount.sign() != num_bigint::Sign::Plus {
            return Err(ApiError::new(400, "balance does not cover the transfer fee"));
        }
        if pinned.is_none() {
            call["value"] = json!(format!("0x{amount:x}"));
            let reply = crate::rpc::call_async(rpc, "eth_estimateGas", json!([call])).await
                .map_err(|e| ApiError::new(400, format!("estimate gas: {e}")))?;
            let estimate = reply.as_str().and_then(hex_u64).filter(|g| *g >= 21_000)
                .ok_or_else(|| ApiError::new(502, "eth_estimateGas: invalid gas limit"))?;
            if estimate != gas {
                gas = estimate;
                continue;
            }
        }
        tx["amount"] = json!(crate::Amount::new_raw(amount, decimals));
        tx["gas"] = json!(gas);
        fees.apply(tx);
        return Ok(());
    }
    Err(ApiError::new(400, "gas estimate for MAX did not stabilize"))
}

/// A no-argument RPC returning a 0x-hex quantity, as a decimal string.
async fn rpc_hex_dec(rpc: &str, method: &str) -> Result<String, ApiError> {
    let out = crate::rpc::call_async(rpc, method, json!([])).await.map_err(ApiError::internal)?;
    let hex = out.as_str().ok_or_else(|| ApiError::new(502, format!("{method}: not a string")))?;
    hex_bigint(hex).map(|n| n.to_string()).ok_or_else(|| ApiError::new(502, format!("{method}: bad hex {hex}")))
}

/// Tron simulate: the TRX or TRC-20 transfer `Transaction:signAndSend` would
/// make (same asset resolution), priced without signing. TRX: the bandwidth
/// fee when the account has no free bandwidth left, plus the account-creation
/// fee when the recipient has never been seen. TRC-20: the call is run with
/// `triggerconstantcontract`, its energy beyond the account's own priced at the
/// chain's `getEnergyFee`, plus bandwidth. `fee` is that estimate; `maxFee` is
/// what the transaction may burn at most (TRC-20: its `feeLimit` plus
/// bandwidth). When the node can't run the call, `fee` is `maxFee`.
async fn simulate_tron(env: &Env, params: &Value, tx: &Value) -> ApiResult {
    use crate::tron;
    let rpc = super::resolve_rpc_for_kind(env, params, "tron")?;
    let net = super::network_for_kind(env, params, "tron")?;
    let account = tx_account(env, tx)?;
    let mut out = json!({ "chain": "tron", "willRevert": false });
    let to = tx.get("to").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| ApiError::new(400, "to is required"))?;
    let to = match tron::normalize_address(to) {
        Ok(t) => t,
        Err(e) => {
            out["willRevert"] = json!(true);
            out["revertReason"] = json!(e.to_string());
            return Ok(out);
        }
    };
    let post = |method: &'static str, body: Value| {
        let rpc = rpc.clone();
        async move { tron::post_async(&rpc, method, &body).await }
    };
    let resource = post("getaccountresource", tron::account_body(&account.address)).await.unwrap_or(Value::Null);
    let params_reply = post("getchainparameters", json!({})).await.unwrap_or(Value::Null);
    let per_byte = tron::chain_parameter(&params_reply, "getTransactionFee").unwrap_or(tron::BANDWIDTH_SUN_PER_BYTE);
    let sun = |n: u64| crate::Amount::new_raw(BigInt::from(n), tron::TRX_DECIMALS);

    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    match resolve_token_asset(env, &net, asset)? {
        None => {
            let is_max = tx.get("amount").and_then(|v| serde_json::from_value::<crate::Amount>(v.clone()).ok()).is_some_and(|a| a.is_max());
            let amount = if is_max { None } else { Some(amount_bigint(tx.get("amount"), tron::TRX_DECIMALS)?.ok_or_else(|| ApiError::new(400, "amount is required"))?) };
            let mut fee = 0;
            if tron::free_bandwidth(&resource) < 300 {
                fee += tron::TRANSFER_BANDWIDTH_SUN;
            }
            let exists = post("getaccount", tron::account_body(&to)).await.map(|v| tron::account_exists(&v)).unwrap_or(true);
            if !exists {
                fee += tron::NEW_ACCOUNT_SUN;
                out["warnings"] = json!([{
                    "code": "recipient_new_account",
                    "severity": "info",
                    "message": "The recipient account does not exist yet; this transfer activates it, which costs an extra 1 TRX.",
                    "field": "to",
                }]);
            }
            out["fee"] = json!(sun(fee));
            out["maxFee"] = json!(sun(fee));
            let balance = post("getaccount", tron::account_body(&account.address)).await.ok().map(|a| tron::parse_balance(&a));
            // MAX sends the balance less the fee, as the signer resolves it.
            let amount = match (amount, balance) {
                (Some(a), _) => a,
                (None, Some(b)) => BigInt::from(b.saturating_sub(fee)),
                (None, None) => {
                    out["willRevert"] = json!(true);
                    out["revertReason"] = json!("cannot resolve MAX amount: the account balance is unavailable");
                    return Ok(out);
                }
            };
            if balance.is_some_and(|b| amount.sign() != num_bigint::Sign::Plus || amount.clone() + BigInt::from(fee) > BigInt::from(b)) {
                out["willRevert"] = json!(true);
                out["revertReason"] = json!("insufficient TRX balance for the amount plus the network fee");
            }
            let shown = if is_max { crate::Amount::new_raw(amount.clone(), tron::TRX_DECIMALS).to_string() } else { amount_string(tx.get("amount"), &amount) };
            out["decodedMethod"] = json!("native_transfer");
            out["decodedArgs"] = json!({ "to": to, "amount": shown });
            out["effects"] = json!([{ "type": "native_transfer", "from": account.address, "to": to, "amount": amount.to_string() }]);
        }
        Some(token) => {
            if token.kind != "trc20" {
                return Err(ApiError::new(400, format!("token type {} cannot be sent on tron", token.kind)));
            }
            let units = amount_bigint(tx.get("amount"), token.decimals)?.ok_or_else(|| ApiError::new(400, "amount is required"))?;
            let amount = u128::try_from(&units).map_err(|_| ApiError::new(400, "amount out of range"))?;
            let fee_limit = tx.get("feeLimit").and_then(Value::as_u64).filter(|l| *l > 0).unwrap_or(tron::DEFAULT_TRC20_FEE_LIMIT);
            let bandwidth = if tron::free_bandwidth(&resource) < tron::TRC20_TRANSFER_BYTES { tron::TRC20_TRANSFER_BYTES * per_byte } else { 0 };
            let contract = token.address.clone();
            out["decodedMethod"] = json!("trc20_transfer");
            out["decodedArgs"] = json!({ "token": contract, "to": to, "amount": units.to_string() });
            out["effects"] = json!([{ "type": "trc20_transfer", "token": contract, "from": account.address, "to": to, "amount": units.to_string() }]);
            out["feeLimit"] = json!(fee_limit);
            let max_fee = fee_limit.saturating_add(bandwidth);
            out["maxFee"] = json!(sun(max_fee));
            let param = tron::trc20_transfer_param(&to, amount).map_err(|e| ApiError::new(400, e.to_string()))?;
            let body = tron::constant_call_body(&account.address, &contract, "transfer(address,uint256)", &param);
            let estimate = match post("triggerconstantcontract", body).await {
                Ok(reply) => match tron::parse_constant_result(&reply) {
                    Ok(_) => reply.get("energy_used").and_then(Value::as_u64),
                    Err(e) => {
                        out["willRevert"] = json!(true);
                        out["revertReason"] = json!(e.to_string());
                        None
                    }
                },
                Err(_) => None,
            };
            let energy_fee = tron::chain_parameter(&params_reply, "getEnergyFee");
            match (estimate, energy_fee) {
                (Some(energy), Some(price)) => {
                    out["energyEstimate"] = json!(energy);
                    let burn = energy.saturating_sub(tron::free_energy(&resource)).saturating_mul(price);
                    out["fee"] = json!(sun(burn.min(fee_limit).saturating_add(bandwidth)));
                    if burn > fee_limit {
                        out["willRevert"] = json!(true);
                        out["revertReason"] = json!(format!("the transfer needs about {burn} sun of energy, above its feeLimit of {fee_limit}"));
                    }
                }
                _ => out["fee"] = json!(sun(max_fee)),
            }
        }
    }
    Ok(out)
}

/// Resolve `asset` against the local Token table for a Tron send (port of Go
/// `resolveTokenAsset`). Returns `None` for a native asset (empty / NATIVE /
/// "*.NATIVE"); the token row for a `tok-…` XUID or a canonical
/// "<type>.<chainId>.<contract>" key; and a 400 error when the asset is
/// non-native but not resolvable (a caller mistake we surface at send time).
pub(crate) fn resolve_token_asset(
    env: &Env,
    net: &crate::models::network::Network,
    asset: &str,
) -> Result<Option<crate::models::token::Token>, ApiError> {
    if super::solana_build::is_native_asset(asset) {
        return Ok(None);
    }
    // XUID shape ("tok-…") — look up by id.
    if xuid::Xuid::parse_prefix(asset, "tok").is_ok() {
        return crate::models::token::fetch(env, asset)
            .map_err(ApiError::internal)?
            .map(Some)
            .ok_or_else(|| ApiError::new(400, format!("token {asset} not found")));
    }
    // Canonical "<type>.<chainId>.<addr>" — the part after the second dot is the
    // on-chain contract address.
    let parts: Vec<&str> = asset.splitn(3, '.').collect();
    if parts.len() != 3 || parts[2].is_empty() {
        return Err(ApiError::new(
            400,
            format!("asset {asset:?} is not a recognised key (expected a tok-… XUID or \"<type>.<chainId>.<addr>\")"),
        ));
    }
    // The stored id, or the deterministic id of the "<type>.<chainId>" an
    // ephemeral (default) network carries; an EVM address in any letter case
    // (tokens are stored EIP-55 checksummed).
    for id in [net.id.clone(), crate::models::network::network_id_for(&net.kind, &net.chain_id)] {
        if id.is_empty() {
            continue;
        }
        if let Some(t) = crate::models::token::lookup_by_mint(env, &id, parts[2]).map_err(ApiError::internal)? {
            return Ok(Some(t));
        }
        if parts[2].starts_with("0x") {
            let tokens = crate::models::token::tokens_by_network(env, &id).map_err(ApiError::internal)?;
            if let Some(t) = tokens.into_iter().find(|t| t.address.eq_ignore_ascii_case(parts[2])) {
                return Ok(Some(t));
            }
        }
    }
    Err(ApiError::new(400, format!("token {} not registered on network {}", parts[2], net.id)))
}

/// Solana simulate (Go `simulateSolana`). A tx carrying built `raw` bytes is
/// simulated as-is; otherwise the unsigned transfer is built from the tx fields
/// with the shared builder — native SOL or SPL (ATA-create included) — and
/// simulated with `sigVerify: false` + `replaceRecentBlockhash`. Surfaces logs,
/// unitsConsumed and revert status, plus for a built transfer the EVM-shaped
/// preview: `fee`, `effects`, `decodedMethod`/`decodedArgs` and `warnings`.
async fn simulate_solana(env: &Env, params: &Value, tx: &Value) -> ApiResult {
    let rpc = super::resolve_rpc_for_kind(env, params, "solana")?;
    if let Some(raw) = tx.get("raw").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let raw = decode_tx_bytes(raw).ok_or_else(|| ApiError::new(400, "solana tx raw is not base64 or 0x-hex"))?;
        // No decodedMethod/decodedArgs here: the caller's `to`/`amount` are not
        // derived from these bytes, and echoing them would label whatever the
        // raw transaction does as a benign native transfer. The node's
        // simulation of the bytes themselves (logs, units, revert) is the result.
        return Ok(run_solana_simulation(&rpc, &raw, false).await);
    }

    let account = tx_account(env, tx)?;
    let net = super::network_for_kind(env, params, "solana")?;
    let built = super::solana_build::build_unsigned(env, &account, &net, &rpc, tx).await?;
    let mut out = run_solana_simulation(&rpc, &built.unsigned_tx(), true).await;
    out["fee"] = json!(crate::Amount::new_raw(BigInt::from(built.fee_lamports), 9));

    let amount = built.amount.to_string();
    let mut warnings = Vec::new();
    match &built.token {
        None => {
            out["decodedMethod"] = json!("native_transfer");
            out["decodedArgs"] = json!({ "to": built.to, "amount": amount });
            out["effects"] = json!([{
                "type": "native_transfer", "from": account.address, "to": built.to, "amount": amount,
            }]);
            if super::solana_build::account_exists(&rpc, &built.to).await == Some(false) {
                warnings.push(json!({
                    "code": "recipient_new_account",
                    "severity": "info",
                    "message": "The recipient account does not exist yet; this transfer creates it and must cover its rent-exempt minimum.",
                    "field": "to",
                }));
            }
        }
        Some(token) => {
            out["decodedMethod"] = json!("spl_transfer");
            out["decodedArgs"] = json!({ "token": token.mint_b58, "to": built.to, "amount": amount });
            out["effects"] = json!([{
                "type": "spl_transfer", "token": token.mint_b58, "from": account.address, "to": built.to, "amount": amount,
            }]);
            let ata = built.recipient_ata.map(|a| bs58::encode(a).into_string()).unwrap_or_default();
            if super::solana_build::account_exists(&rpc, &ata).await == Some(false) {
                warnings.push(json!({
                    "code": "recipient_new_account",
                    "severity": "info",
                    "message": "The recipient has no token account for this mint yet; this transfer creates it, paying its rent from your SOL.",
                    "field": "to",
                }));
            }
        }
    }
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    Ok(out)
}

/// `simulateTransaction` on wire bytes (signatures unchecked). With
/// `replace_blockhash` the node swaps in its latest blockhash, so a preview
/// never fails on an expired anchor.
async fn run_solana_simulation(rpc: &str, raw: &[u8], replace_blockhash: bool) -> Value {
    let mut cfg = json!({ "sigVerify": false, "encoding": "base64", "commitment": "processed" });
    if replace_blockhash {
        cfg["replaceRecentBlockhash"] = json!(true);
    }
    let mut out = json!({ "chain": "solana" });
    match crate::rpc::call_async(rpc, "simulateTransaction", json!([base64_std(raw), cfg])).await {
        Err(e) => {
            out["willRevert"] = json!(true);
            out["revertReason"] = json!(e.to_string());
        }
        Ok(resp) => {
            let value = resp.get("value");
            if let Some(logs) = value.and_then(|v| v.get("logs")).filter(|v| v.is_array()) {
                out["logs"] = logs.clone();
            }
            if let Some(units) = value.and_then(|v| v.get("unitsConsumed")).and_then(Value::as_u64) {
                out["unitsConsumed"] = json!(units);
            }
            let err = value.and_then(|v| v.get("err")).filter(|v| !v.is_null());
            if let Some(err) = err {
                out["willRevert"] = json!(true);
                out["revertReason"] = json!(err.to_string());
            } else {
                out["willRevert"] = json!(false);
            }
        }
    }
    out
}

/// Decode a tx `raw` field as base64 (standard) or 0x-hex.
fn decode_tx_bytes(s: &str) -> Option<Vec<u8>> {
    if let Some(h) = s.strip_prefix("0x") {
        return hex_bytes(h);
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

async fn simulate_evm(rpc: &str, tx: &Value, decimals: i64) -> Value {
    // (to, value, data) exactly as Transaction:signAndSend derives them — the
    // preview must be of the call that would be signed. A tx the signer would
    // refuse is reported as failing, with the signer's reason.
    let evm_call = match evm_call(tx, decimals) {
        Ok(c) => c,
        Err(e) => return json!({ "chain": "evm", "willRevert": true, "revertReason": e.message }),
    };
    let (mut decoded_method, mut decoded_args) = decode_evm_call(&evm_call);

    let to = evm_call.to.as_str();
    let from = tx.get("from").and_then(Value::as_str).unwrap_or("");
    let data_hex = hex_lower(&evm_call.data);

    let mut call = json!({ "to": to, "data": format!("0x{data_hex}") });
    if !from.is_empty() {
        call["from"] = json!(from);
    }
    if evm_call.value.sign() == num_bigint::Sign::Plus {
        call["value"] = json!(format!("0x{:x}", evm_call.value));
    }
    if let Some(g) = tx.get("gas").and_then(Value::as_u64).filter(|g| *g > 0) {
        call["gas"] = json!(format!("0x{g:x}"));
    }
    // An access list is part of what is signed and changes the gas used:
    // every trace / call / estimate below carries it.
    match crate::evm::parse_access_list(tx.get("accessList")) {
        Ok(al) if al.is_empty() => {}
        Ok(al) => call["accessList"] = crate::evm::access_list_json(&al),
        Err(e) => return json!({ "chain": "evm", "willRevert": true, "revertReason": e }),
    }

    let mut will_revert = false;
    let mut revert_reason = String::new();
    let mut gas_estimate: u64 = 0;
    // What eth_estimateGas answered: the gas limit the signer would use.
    let mut gas_limit_estimate: Option<u64> = None;
    let mut effects: Vec<Value> = Vec::new();

    // Prefer callTracer for the full effect tree + revert.
    let call_tracer = json!({ "tracer": "callTracer", "tracerConfig": { "withLog": true } });
    let traced = crate::rpc::call_async(rpc, "debug_traceCall", json!([call, "latest", call_tracer])).await;
    if let Ok(raw) = traced {
        if let Ok(frame) = serde_json::from_value::<CallFrame>(raw) {
            if !frame.error.is_empty() {
                will_revert = true;
                revert_reason = decode_revert_hex(&frame.revert_reason);
                if revert_reason.is_empty() {
                    revert_reason = frame.error.clone();
                }
            }
            effects = extract_effects(&frame);
            if let Some(g) = hex_u64(&frame.gas_used) {
                gas_estimate = g;
            }
        }
    } else {
        // Fall back to eth_call + eth_estimateGas.
        match crate::rpc::call_async(rpc, "eth_call", json!([call, "latest"])).await {
            Ok(_) => {
                if let Ok(g) = crate::rpc::call_async(rpc, "eth_estimateGas", json!([call])).await {
                    if let Some(g) = g.as_str().and_then(hex_u64) {
                        gas_estimate = g;
                        gas_limit_estimate = Some(g);
                    }
                }
                if let Some(eff) = effect_from_decoded(from, &decoded_method, &decoded_args) {
                    effects.push(eff);
                }
            }
            Err(e) => {
                will_revert = true;
                revert_reason = decode_evm_revert(&e.to_string());
            }
        }
    }

    // Second pass: native-balance diff via prestateTracer (best-effort).
    let mut balance_changes: Vec<Value> = Vec::new();
    let pre_cfg = json!({ "tracer": "prestateTracer", "tracerConfig": { "diffMode": true } });
    if let Ok(raw) = crate::rpc::call_async(rpc, "debug_traceCall", json!([call, "latest", pre_cfg])).await {
        balance_changes = extract_balance_changes(&raw);
    }

    // `approve(address,uint256)` is the same call on ERC-20 and ERC-721; the
    // trace's Approval log tells them apart (ERC-721 indexes the token id).
    let nft_approve = decoded_method == "erc20_approve"
        && effects.iter().any(|e| e["type"] == "nft_approve" && e["token"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(to)));
    if nft_approve {
        decoded_method = "nft_approve".into();
        decoded_args = json!({ "token": to, "spender": decoded_args["spender"], "tokenId": decoded_args["amount"] });
    }

    let warnings = evm_warnings(rpc, tx, &evm_call, &data_hex, nft_approve).await;

    // The fee: the gas limit the signer would set (the pinned `gas`, else
    // eth_estimateGas) at the gas price it would sign with. EIP-1559 txs pay
    // at most this (base fee + tip ≤ maxFeePerGas); legacy pay it per gas used.
    let pinned_gas = tx.get("gas").and_then(Value::as_u64).filter(|g| *g > 0);
    let gas_limit = match pinned_gas.or(gas_limit_estimate) {
        Some(g) => Some(g),
        None if will_revert => None,
        None => {
            let mut est = json!({ "to": to, "data": format!("0x{data_hex}") });
            for k in ["from", "value", "accessList"] {
                if let Some(v) = call.get(k) {
                    est[k] = v.clone();
                }
            }
            match crate::rpc::call_async(rpc, "eth_estimateGas", json!([est])).await {
                Ok(g) => g.as_str().and_then(hex_u64),
                Err(_) => (gas_estimate > 0).then_some(gas_estimate),
            }
        }
    };
    let mut fee_fields = serde_json::Map::new();
    if let Some(limit) = gas_limit {
        if let Ok(fees) = Box::pin(evm_fees(rpc, tx)).await {
            if let Some(price) = BigInt::parse_bytes(fees.max_fee.as_bytes(), 10) {
                fee_fields.insert("gasLimit".into(), json!(limit));
                fee_fields.insert("gasPrice".into(), json!(fees.max_fee));
                if fees.eip1559 {
                    fee_fields.insert("maxPriorityFeePerGas".into(), json!(fees.max_priority));
                }
                fee_fields.insert("fee".into(), json!(crate::Amount::new_raw(price * BigInt::from(limit), 18)));
            }
        }
    }

    // Assemble the SimulationResult with Go's omitempty semantics.
    let mut out = json!({ "chain": "evm", "willRevert": will_revert });
    if !revert_reason.is_empty() {
        out["revertReason"] = json!(revert_reason);
    }
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    if !decoded_method.is_empty() {
        out["decodedMethod"] = json!(decoded_method);
    }
    if !decoded_args.is_null() {
        out["decodedArgs"] = decoded_args;
    }
    if !effects.is_empty() {
        out["effects"] = json!(effects);
    }
    if !balance_changes.is_empty() {
        out["balanceChanges"] = json!(balance_changes);
    }
    if gas_estimate > 0 {
        out["gasEstimate"] = json!(gas_estimate);
    }
    for (k, v) in fee_fields {
        out[k] = v;
    }
    out
}

#[derive(Deserialize, Default)]
struct CallFrame {
    #[serde(rename = "type", default)]
    typ: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    value: String,
    #[serde(rename = "gasUsed", default)]
    gas_used: String,
    #[serde(default)]
    error: String,
    #[serde(rename = "revertReason", default)]
    revert_reason: String,
    #[serde(default)]
    logs: Vec<CallLog>,
    #[serde(default)]
    calls: Vec<CallFrame>,
}

#[derive(Deserialize, Default)]
struct CallLog {
    #[serde(default)]
    address: String,
    #[serde(default)]
    topics: Vec<String>,
    #[serde(default)]
    data: String,
}

/// Walk a callTracer frame tree, pulling out every value-carrying CALL/CREATE
/// and every ERC-20 Transfer/Approval log as an Effect.
fn extract_effects(root: &CallFrame) -> Vec<Value> {
    let mut out = Vec::new();
    walk_frame(root, &mut out);
    out
}

fn walk_frame(f: &CallFrame, out: &mut Vec<Value>) {
    if (f.typ == "CALL" || f.typ == "CREATE" || f.typ == "CREATE2")
        && !f.value.is_empty()
        && f.value != "0x"
        && f.value != "0x0"
    {
        if let Some(v) = hex_bigint(&f.value) {
            if v.sign() == num_bigint::Sign::Plus {
                out.push(json!({
                    "type": "native_transfer",
                    "from": f.from.to_lowercase(),
                    "to": f.to.to_lowercase(),
                    "amount": v.to_string(),
                }));
            }
        }
    }
    for lg in &f.logs {
        out.extend(decode_log(lg));
    }
    for c in &f.calls {
        walk_frame(c, out);
    }
}

/// Decode a token event log into Effects (none for an unrecognised log):
///   - ERC-20 `Transfer` / `Approval` (3 topics, amount in data) →
///     `erc20_transfer` / `erc20_approve` {token, from, to, amount};
///   - ERC-721 `Transfer` / `Approval` (4 topics, token id indexed, empty
///     data) → `nft_transfer` (amount "1") / `nft_approve`, with `tokenId`;
///   - ERC-1155 `TransferSingle` / `TransferBatch` → one `nft_transfer` per id
///     {token, from, to, tokenId, amount, operator};
///   - `ApprovalForAll` → `nft_approval_for_all` {token, from: owner, to:
///     operator, approved}.
fn decode_log(lg: &CallLog) -> Vec<Value> {
    let Some(topic0) = lg.topics.first() else { return Vec::new() };
    let is = |t: &str| topic0.eq_ignore_ascii_case(t);
    let addr = |i: usize| format!("0x{}", topic_to_address(&lg.topics[i]));
    let token = lg.address.to_lowercase();
    let n = lg.topics.len();
    if is(TRANSFER_TOPIC) || is(APPROVAL_TOPIC) {
        let transfer = is(TRANSFER_TOPIC);
        if n == 3 {
            let Some(amt) = hex_bigint(&lg.data) else { return Vec::new() };
            let kind = if transfer { "erc20_transfer" } else { "erc20_approve" };
            return vec![json!({ "type": kind, "token": token, "from": addr(1), "to": addr(2), "amount": amt.to_string() })];
        }
        if n == 4 {
            let Some(id) = hex_bigint(&lg.topics[3]) else { return Vec::new() };
            let mut eff = json!({ "token": token, "from": addr(1), "to": addr(2), "tokenId": id.to_string() });
            if transfer {
                eff["type"] = json!("nft_transfer");
                eff["amount"] = json!("1");
            } else {
                eff["type"] = json!("nft_approve");
            }
            return vec![eff];
        }
        return Vec::new();
    }
    if is(APPROVAL_FOR_ALL_TOPIC) && n == 3 {
        let Some(approved) = hex_bigint(&lg.data) else { return Vec::new() };
        return vec![json!({
            "type": "nft_approval_for_all",
            "token": token,
            "from": addr(1),
            "to": addr(2),
            "approved": approved.sign() == num_bigint::Sign::Plus,
        })];
    }
    if (is(TRANSFER_SINGLE_TOPIC) || is(TRANSFER_BATCH_TOPIC)) && n == 4 {
        let Some(data) = hex_bytes(lg.data.strip_prefix("0x").unwrap_or(&lg.data)) else { return Vec::new() };
        let pairs: Vec<(BigInt, BigInt)> = if is(TRANSFER_SINGLE_TOPIC) {
            match (abi_word(&data, 0), abi_word(&data, 1)) {
                (Some(id), Some(v)) => vec![(id, v)],
                _ => return Vec::new(),
            }
        } else {
            match (abi_uint_array(&data, 0), abi_uint_array(&data, 1)) {
                (Some(ids), Some(vals)) if ids.len() == vals.len() => ids.into_iter().zip(vals).collect(),
                _ => return Vec::new(),
            }
        };
        let (operator, from, to) = (addr(1), addr(2), addr(3));
        return pairs
            .into_iter()
            .map(|(id, v)| {
                json!({
                    "type": "nft_transfer",
                    "token": token,
                    "from": from,
                    "to": to,
                    "operator": operator,
                    "tokenId": id.to_string(),
                    "amount": v.to_string(),
                })
            })
            .collect();
    }
    Vec::new()
}

/// The `i`-th 32-byte ABI word of `data`, as an unsigned integer.
fn abi_word(data: &[u8], i: usize) -> Option<BigInt> {
    let start = i.checked_mul(32)?;
    Some(BigInt::from_bytes_be(num_bigint::Sign::Plus, data.get(start..start.checked_add(32)?)?))
}

/// The dynamic `uint256[]` whose offset is the `i`-th head word of `data`.
/// Offsets and lengths are the node's (or dApp's) claim, so they are
/// bounds-checked against what is actually there before anything is read.
fn abi_uint_array(data: &[u8], i: usize) -> Option<Vec<BigInt>> {
    let off = usize::try_from(&abi_word(data, i)?).ok()?;
    let len = usize::try_from(&abi_word(data.get(off..)?, 0)?).ok()?;
    let body = data.get(off.checked_add(32)?..)?;
    if len > body.len() / 32 {
        return None;
    }
    (0..len).map(|k| abi_word(body, k)).collect()
}

/// The address in the `i`-th 32-byte ABI word of `data`, as lowercase 0x-hex.
fn abi_address(data: &[u8], i: usize) -> Option<String> {
    let start = i.checked_mul(32)?;
    Some(format!("0x{}", hex_lower(data.get(start + 12..start + 32)?)))
}

fn topic_to_address(topic: &str) -> String {
    let t = topic.strip_prefix("0x").unwrap_or(topic);
    // `get` rather than an index: a node can put anything in a topic, and a
    // multi-byte character straddling the cut would panic a plain slice.
    match t.len().checked_sub(40).and_then(|start| t.get(start..)) {
        Some(tail) => tail.to_lowercase(),
        None => t.to_lowercase(),
    }
}

/// Synthesize a single Effect from the top-level decode when no tracer tree is
/// available.
fn effect_from_decoded(from: &str, method: &str, args: &Value) -> Option<Value> {
    let from = from.to_lowercase();
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    match method {
        "native_transfer" => Some(json!({ "type": "native_transfer", "from": from, "to": s("to").to_lowercase(), "amount": s("amount") })),
        "erc20_transfer" => Some(json!({ "type": "erc20_transfer", "token": s("token").to_lowercase(), "from": from, "to": s("to").to_lowercase(), "amount": s("amount") })),
        "erc20_approve" => Some(json!({ "type": "erc20_approve", "token": s("token").to_lowercase(), "from": from, "to": s("spender").to_lowercase(), "amount": s("amount") })),
        _ => None,
    }
}

/// Recognize the ERC-20 transfer/approve shape and a plain native transfer.
/// Returns (decodedMethod, decodedArgs).
///
/// The selector is matched on the decoded calldata bytes — the same bytes the
/// signer signs — so the spelling of the hex (`0x095EA7B3…`) cannot hide a call.
fn decode_evm_call(call: &EvmCall<'_>) -> (String, Value) {
    let data = call.data.as_slice();
    let to = call.to.as_str();
    if data.is_empty() {
        // The amount shown is the value the call carries (tx.value, else
        // tx.amount — whichever the signer uses), never the other field.
        if call.value.sign() == num_bigint::Sign::Plus {
            return ("native_transfer".into(), json!({ "to": to, "amount": amount_string(call.value_field, &call.value) }));
        }
        return (String::new(), Value::Null);
    }
    let Some((selector, args)) = data.split_first_chunk::<4>() else {
        return ("unknown".into(), json!({ "selector": format!("0x{}", hex_lower(data)) }));
    };
    if *selector == ERC20_TRANSFER_SELECTOR {
        if let Some((addr, amt)) = decode_erc20_args(args) {
            return ("erc20_transfer".into(), json!({ "token": to, "to": addr, "amount": amt.to_string() }));
        }
    } else if *selector == ERC20_APPROVE_SELECTOR {
        // Also ERC-721 `approve(to, tokenId)`: simulate_evm relabels it as
        // `nft_approve` when the trace shows an ERC-721 Approval.
        if let Some((addr, amt)) = decode_erc20_args(args) {
            return ("erc20_approve".into(), json!({ "token": to, "spender": addr, "amount": amt.to_string() }));
        }
    } else if *selector == SET_APPROVAL_FOR_ALL_SELECTOR {
        if let Some((operator, approved)) = decode_erc20_args(args) {
            let approved = approved.sign() == num_bigint::Sign::Plus;
            return ("nft_approval_for_all".into(), json!({ "token": to, "operator": operator, "approved": approved }));
        }
    } else if [ERC721_SAFE_TRANSFER_SELECTOR, ERC721_SAFE_TRANSFER_DATA_SELECTOR, ERC1155_SAFE_TRANSFER_SELECTOR].contains(selector) {
        let amount = if *selector == ERC1155_SAFE_TRANSFER_SELECTOR { abi_word(args, 3) } else { Some(BigInt::from(1)) };
        if let (Some(from), Some(dest), Some(id), Some(amount)) = (abi_address(args, 0), abi_address(args, 1), abi_word(args, 2), amount) {
            return (
                "nft_transfer".into(),
                json!({ "token": to, "from": from, "to": dest, "tokenId": id.to_string(), "amount": amount.to_string() }),
            );
        }
    } else if *selector == ERC1155_SAFE_BATCH_TRANSFER_SELECTOR {
        if let (Some(from), Some(dest), Some(ids), Some(vals)) =
            (abi_address(args, 0), abi_address(args, 1), abi_uint_array(args, 2), abi_uint_array(args, 3))
        {
            if ids.len() == vals.len() {
                let dec = |v: Vec<BigInt>| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
                return (
                    "nft_batch_transfer".into(),
                    json!({ "token": to, "from": from, "to": dest, "tokenIds": dec(ids), "amounts": dec(vals) }),
                );
            }
        }
    }
    ("unknown".into(), json!({ "selector": format!("0x{}", hex_lower(selector)), "data": format!("0x{}", hex_lower(data)) }))
}

/// The call an EVM `Transaction` makes: recipient, native value (wei) and
/// calldata. `value_field` is the tx field the value was read from.
/// Lives here rather than in `transaction` (native-only) because simulate is
/// also built for the browser.
pub(crate) struct EvmCall<'a> {
    pub to: String,
    pub value: BigInt,
    pub value_field: Option<&'a Value>,
    pub data: Vec<u8>,
}

/// Derive the `(to, value, data)` an EVM `Transaction` executes. The one place
/// this is decided, shared by `Transaction:signAndSend` (what is signed) and
/// `Transaction:simulate` (what is previewed) so the two cannot disagree:
///   - value (wei) = `value`, else `amount`, as base units of the native
///     coin's `decimals` (see [`amount_bigint`]), else 0; an
///     `erc20_transfer` always carries 0 (its amount is in the calldata);
///   - data = the `0x`-prefixed hex `data`, required for an `erc20_transfer`.
pub(crate) fn evm_call(tx: &Value, decimals: i64) -> Result<EvmCall<'_>, ApiError> {
    let is_erc20 = tx.get("type").and_then(Value::as_str) == Some("erc20_transfer");
    let mut found = None;
    if !is_erc20 {
        if let Some(f) = tx.get("value").or_else(|| tx.get("amount")) {
            let v = amount_bigint(Some(f), decimals)?.ok_or_else(|| ApiError::new(400, "invalid or unresolved EVM amount"))?;
            found = Some((v, f));
        }
    }
    let (value, value_field) = match found {
        Some((v, f)) => (v, Some(f)),
        None => (BigInt::from(0), None),
    };
    if value.sign() == num_bigint::Sign::Minus || value.bits() > 256 {
        return Err(ApiError::new(400, "value must be an unsigned 256-bit integer"));
    }
    if tx.get("type").and_then(Value::as_str) == Some("transfer") {
        if value.sign() != num_bigint::Sign::Plus {
            return Err(ApiError::new(400, "transfer amount must be positive"));
        }
        if tx.get("value").is_some() && tx.get("amount").is_some() && amount_bigint(tx.get("amount"), decimals)?.as_ref() != Some(&value) {
            return Err(ApiError::new(400, "transfer amount and value disagree"));
        }
    }
    let data = match tx.get("data").and_then(Value::as_str) {
        Some(h) if !h.is_empty() => {
            let h = h.strip_prefix("0x").ok_or_else(|| ApiError::new(400, "data must be 0x-prefixed"))?;
            hex_bytes_strict(h)?
        }
        _ => Vec::new(),
    };
    if is_erc20 && data.is_empty() {
        return Err(ApiError::new(400, "erc20_transfer requires encoded Data (0x transfer calldata)"));
    }
    let to = tx.get("to").and_then(Value::as_str).unwrap_or("").to_string();
    // The EIP-55 rule every EVM signer applies, up front: a preview, a
    // validation and every signing path refuse a bad checksum the same way.
    if !to.is_empty() && to != "0x" {
        crate::evm::check_address_str(&to).map_err(|e| ApiError::new(400, format!("to: {e}")))?;
    }
    Ok(EvmCall { to, value, value_field, data })
}

/// The EVM tx a generic `transfer` of `asset` makes (Go `Validate`'s ERC-20
/// routing), for [`evm_call`] to derive the call from — so signAndSend and
/// simulate route the asset the same way. A native asset leaves the tx as is;
/// a registered ERC-20 becomes an `erc20_transfer` to the token contract with
/// `transfer(to, amount)` calldata (amount at the token's decimals) and no
/// value; any other token type, MAX, or an asset that doesn't resolve is
/// refused — never sent as the native coin.
pub(crate) fn evm_asset_tx<'a>(
    env: &Env,
    net: &crate::models::network::Network,
    tx: &'a Value,
) -> Result<std::borrow::Cow<'a, Value>, ApiError> {
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("");
    // Dart's erc20Transfer supplies the recipient and asset. A low-level
    // erc20_transfer with calldata already targets the contract.
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    let build_erc20 = typ == "erc20_transfer" && !asset.is_empty() && tx.get("data").is_none();
    if !matches!(typ, "" | "transfer") && !build_erc20 {
        return Ok(std::borrow::Cow::Borrowed(tx));
    }
    let Some(token) = resolve_token_asset(env, net, asset)? else {
        if build_erc20 {
            return Err(ApiError::new(400, "erc20_transfer requires a token asset"));
        }
        return Ok(std::borrow::Cow::Borrowed(tx));
    };
    if token.kind != "erc20" {
        return Err(ApiError::new(400, format!("token {asset:?} has type {}; only erc20 is supported on EVM networks", token.kind)));
    }
    if tx.get("amount").and_then(|v| serde_json::from_value::<crate::Amount>(v.clone()).ok()).is_some_and(|a| a.is_max()) {
        return Err(ApiError::new(400, "MAX amount is not supported for ERC-20 sends; compute it with Transaction:maxSendable"));
    }
    let units = amount_bigint(tx.get("amount"), token.decimals)?.ok_or_else(|| ApiError::new(400, "amount is required"))?;
    if units.sign() != num_bigint::Sign::Plus || units.bits() > 256 {
        return Err(ApiError::new(400, "amount out of range"));
    }
    // The recipient only survives as calldata bytes, where its case (the
    // EIP-55 checksum) is gone: check it here, before it is encoded.
    let to = tx.get("to").and_then(Value::as_str).unwrap_or("");
    let addr = crate::evm::check_address_str(to).map_err(|e| ApiError::new(400, format!("erc20 recipient: {e}")))?;
    let data = format!("0x{}{:0>64}{:0>64}", hex_lower(&ERC20_TRANSFER_SELECTOR), hex_lower(&addr.bytes), units.to_str_radix(16));
    let mut out = tx.clone();
    out["type"] = json!("erc20_transfer");
    out["to"] = json!(token.address);
    out["data"] = json!(data);
    if let Some(m) = out.as_object_mut() {
        m.remove("value");
    }
    Ok(std::borrow::Cow::Owned(out))
}

/// `Address:validate {Address, Chain?}` — check an EVM address with the rule
/// every EVM signer applies ([`crate::evm::check_address`]), for a send form to
/// refuse a bad checksum before anything is built. `Chain` defaults to `evm`
/// (the only one supported). Returns `{valid, checksummed, warning}`:
/// `checksummed` is the EIP-55 spelling (null when invalid), `warning` the
/// `recipient_no_checksum` warning for an all-lowercase / all-uppercase
/// address (else null), and `error` the reason when `valid` is false.
pub(crate) fn address_validate(params: &Value) -> Result<Value, ApiError> {
    let addr = params
        .get("Address")
        .or_else(|| params.get("address"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Address is required"))?
        .trim();
    match params.get("Chain").and_then(Value::as_str).unwrap_or("evm") {
        "evm" | "ethereum" => {}
        other => return Err(ApiError::new(400, format!("Address:validate does not support chain {other:?}"))),
    }
    Ok(match crate::evm::check_address_str(addr) {
        Ok(c) => json!({
            "valid": true,
            "checksummed": c.checksummed,
            "warning": crate::evm::no_checksum_warning(addr, "to"),
        }),
        Err(e) => json!({ "valid": false, "checksummed": null, "warning": null, "error": e }),
    })
}

/// Add the `recipient_no_checksum` warning to a preview `out` when the `to` of
/// the caller's `tx` (the recipient they typed: before an ERC-20 send is routed
/// to the token contract) is written without an EIP-55 checksum.
pub(crate) fn add_no_checksum_warning(out: &mut Value, tx: &Value) {
    let Some(w) = tx.get("to").and_then(Value::as_str).and_then(|to| crate::evm::no_checksum_warning(to, "to")) else { return };
    match out.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(list) => list.push(w),
        None => out["warnings"] = json!([w]),
    }
}

/// Strict hex decode (no prefix): hex digits only, which also keeps the
/// two-byte slices on character boundaries.
pub(crate) fn hex_bytes_strict(s: &str) -> Result<Vec<u8>, ApiError> {
    if s.len() % 2 != 0 {
        return Err(ApiError::new(400, "odd-length hex"));
    }
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::new(400, "bad hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ApiError::new(400, "bad hex")))
        .collect()
}

/// Parse a 64-byte ABI-encoded (address, uint256): the address as lowercase
/// `0x`-hex, the second word as an unsigned integer.
fn decode_erc20_args(args: &[u8]) -> Option<(String, BigInt)> {
    let addr = args.get(12..32)?;
    let amt = BigInt::from_bytes_be(num_bigint::Sign::Plus, args.get(32..64)?);
    Some((format!("0x{}", hex_lower(addr)), amt))
}

/// Decode a callTracer revertReason blob (`Error(string)` = 0x08c379a0).
fn decode_revert_hex(s: &str) -> String {
    let raw = match hex_bytes(s.strip_prefix("0x").unwrap_or(s)) {
        Some(r) if r.len() >= 4 + 64 => r,
        _ => return s.to_owned(),
    };
    error_string(&raw).unwrap_or_else(|| s.to_owned())
}

/// The message of an ABI-encoded `Error(string)` (selector 0x08c379a0, offset
/// word, length word, bytes). The length is the node's claim: it is bounds-
/// checked against what is actually there, without arithmetic that can
/// overflow (a length near 2^63 used to slip past the check and panic).
fn error_string(raw: &[u8]) -> Option<String> {
    if raw.get(..4)? != [0x08, 0xc3, 0x79, 0xa0] {
        return None;
    }
    let length = BigInt::from_bytes_be(num_bigint::Sign::Plus, raw.get(4 + 32..4 + 64)?);
    let length = usize::try_from(&length).ok().filter(|l| *l > 0)?;
    let text = raw.get(4 + 64..(4usize + 64).checked_add(length)?)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

/// Pull a human reason out of an eth_call error string (`Error(string)`).
fn decode_evm_revert(msg: &str) -> String {
    let Some(idx) = msg.find("0x") else { return msg.to_owned() };
    let hex_part = &msg[idx..];
    let mut end = hex_part.len();
    for (i, c) in hex_part.char_indices().skip(2) {
        if !c.is_ascii_hexdigit() {
            end = i;
            break;
        }
    }
    let payload = &hex_part[..end];
    let raw = match hex_bytes(payload.strip_prefix("0x").unwrap_or(payload)) {
        Some(r) if r.len() >= 4 => r,
        _ => return msg.to_owned(),
    };
    error_string(&raw).unwrap_or_else(|| msg.to_owned())
}

/// prestateTracer diff → per-address native-balance deltas.
fn extract_balance_changes(raw: &Value) -> Vec<Value> {
    #[derive(Deserialize)]
    struct Diff {
        #[serde(default)]
        pre: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Value>>,
        #[serde(default)]
        post: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Value>>,
    }
    let Ok(diff) = serde_json::from_value::<Diff>(raw.clone()) else { return Vec::new() };
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (addr, pre) in &diff.pre {
        seen.insert(addr.clone());
        let pre_bal = pre.get("balance").and_then(hex_bigint_val);
        let post_bal = diff.post.get(addr).and_then(|p| p.get("balance")).and_then(hex_bigint_val);
        if pre_bal.is_none() && post_bal.is_none() {
            continue;
        }
        let delta = post_bal.unwrap_or_else(|| BigInt::from(0)) - pre_bal.unwrap_or_else(|| BigInt::from(0));
        if delta.sign() != num_bigint::Sign::NoSign {
            out.push(json!({ "address": addr.to_lowercase(), "delta": delta.to_string() }));
        }
    }
    for (addr, post) in &diff.post {
        if seen.contains(addr) {
            continue;
        }
        if let Some(bal) = post.get("balance").and_then(hex_bigint_val).filter(|b| b.sign() == num_bigint::Sign::Plus) {
            out.push(json!({ "address": addr.to_lowercase(), "delta": bal.to_string() }));
        }
    }
    out
}

/// Non-blocking EVM approval warnings (recipient-is-contract, unlimited-approve).
/// `nft_approve` marks an `approve` the trace showed to be ERC-721: its word is
/// a token id, not an allowance, so it is never "unlimited".
async fn evm_warnings(rpc: &str, tx: &Value, call: &EvmCall<'_>, data_hex: &str, nft_approve: bool) -> Vec<Value> {
    let mut out = Vec::new();
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("");
    let to = call.to.as_str();
    let has_value = call.value.sign() == num_bigint::Sign::Plus;

    if (typ == "transfer" || typ == "evm") && !to.is_empty() && has_value && data_hex.is_empty() && is_contract(rpc, to).await {
        out.push(json!({
            "code": "recipient_is_contract",
            "severity": "warn",
            "message": format!("recipient {to} is a contract — plain transfers to contracts without a payable fallback are permanently lost"),
            "field": "to",
        }));
    }

    // Approval-shaped calls, matched on the calldata bytes. `(address, word)`:
    // approve / increaseAllowance carry an amount, setApprovalForAll a bool.
    let unlimited = json!({
        "code": "erc20_approve_unlimited",
        "severity": "warn",
        "message": "this transaction grants an unlimited allowance to the spender — a compromised or malicious spender contract can drain the entire token balance at any time",
        "field": "amount",
    });
    if let Some((selector, args)) = call.data.split_first_chunk::<4>() {
        if let Some((_, word)) = decode_erc20_args(args) {
            let is_unlimited = word >= (BigInt::from(1) << UNLIMITED_APPROVAL_BITS);
            let grants = (*selector == ERC20_APPROVE_SELECTOR && !nft_approve) || *selector == ERC20_INCREASE_ALLOWANCE_SELECTOR;
            if grants && is_unlimited {
                out.push(unlimited);
            } else if *selector == ERC20_INCREASE_ALLOWANCE_SELECTOR {
                out.push(json!({
                    "code": "erc20_increase_allowance",
                    "severity": "warn",
                    "message": "this transaction raises the allowance of the spender — it can move that many more of your tokens at any time",
                    "field": "amount",
                }));
            } else if *selector == SET_APPROVAL_FOR_ALL_SELECTOR && word.sign() == num_bigint::Sign::Plus {
                out.push(json!({
                    "code": "set_approval_for_all",
                    "severity": "warn",
                    "message": "this transaction lets the operator move every token of this collection you hold, now and in the future — a compromised or malicious operator can take them all at any time",
                    "field": "data",
                }));
            }
        }
    }
    out
}

async fn is_contract(rpc: &str, addr: &str) -> bool {
    let Ok(v) = crate::rpc::call_async(rpc, "eth_getCode", json!([addr, "latest"])).await else { return false };
    let code = v.as_str().unwrap_or("");
    strip_hex(code).chars().any(|c| c != '0')
}

// ── small helpers ──────────────────────────────────────────────────────────

fn strip_hex(s: &str) -> String {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s).to_owned()
}

fn hex_u64(s: &str) -> Option<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn hex_bigint(s: &str) -> Option<BigInt> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    BigInt::parse_bytes(s.as_bytes(), 16)
}

fn hex_bigint_val(v: &Value) -> Option<BigInt> {
    hex_bigint(v.as_str()?)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    // Hex digits only — which also keeps the two-byte slices below on
    // character boundaries (a non-ASCII string would panic there).
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parse the wire significand and exponent even when token metadata
/// (and hence the final number of decimals) is not yet available.
pub(crate) fn amount_parts(v: Option<&Value>) -> Result<Option<(BigInt, i64)>, ApiError> {
    let Some(v) = v else { return Ok(None) };
    let Some(s) = v.get("v").unwrap_or(v).as_str() else {
        return Ok(None);
    };
    if s.len() > 128 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let Some(value) = BigInt::parse_bytes(s.as_bytes(), 10) else { return Ok(None) };
    let e = match v.get("e") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| ApiError::new(400, "amount exponent is not an integer"))?,
        Some(Value::String(s)) => s.parse().map_err(|_| ApiError::new(400, "amount exponent is not an integer"))?,
        Some(_) => return Err(ApiError::new(400, "amount exponent is not an integer")),
    };
    if !(0..=255).contains(&e) {
        return Err(ApiError::new(400, format!("amount exponent {e} out of range")));
    }
    Ok(Some((value, e)))
}

/// An Amount-shaped JSON value as base units of an asset with `decimals`
/// decimals. `{v,e}` means v × 10^-e: it is rescaled to `decimals` exactly
/// (`e` equal to `decimals` is the base-unit significand as is), and refused
/// when that would drop non-zero digits. `e` 0 (or absent), and a bare
/// decimal string, are base units already — the form callers have always
/// sent. `None` when there is no amount (absent, MAX, not an integer).
pub(crate) fn amount_bigint(v: Option<&Value>, decimals: i64) -> Result<Option<BigInt>, ApiError> {
    let Some((value, e)) = amount_parts(v)? else { return Ok(None) };
    if !(0..=255).contains(&decimals) {
        return Err(ApiError::new(400, format!("asset decimals {decimals} out of range")));
    }
    if e == 0 || e == decimals {
        return Ok(Some(value));
    }
    if e < decimals {
        return Ok(Some(value * BigInt::from(10u32).pow((decimals - e) as u32)));
    }
    let scale = BigInt::from(10u32).pow((e - decimals) as u32);
    if (&value % &scale).sign() != num_bigint::Sign::NoSign {
        return Err(ApiError::new(400, format!("amount has more than the asset's {decimals} decimals")));
    }
    Ok(Some(value / scale))
}

/// The decimal-point string of an Amount (Go `Amount.String`), used for the
/// native_transfer decodedArgs amount. Falls back to the significand.
fn amount_string(v: Option<&Value>, significand: &BigInt) -> String {
    if let Some(a) = v.and_then(|x| serde_json::from_value::<crate::Amount>(x.clone()).ok()) {
        return a.to_string();
    }
    significand.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlValue;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn mock_rpc(result_json: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    /// A node answering every call with `result_json`, recording the requests.
    fn mock_rpc_log(result_json: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), seen)
    }

    // Audit M5: the simulated call carries the value the signer would send —
    // tx.value, else the tx.amount significand, and 0 for an erc20_transfer.
    #[test]
    fn simulate_evm_previews_the_value_that_gets_signed() {
        let env = Env::init_memory().unwrap();
        let to = "0x00000000000000000000000000000000000000bb";
        let sim = |tx: Value| {
            let (rpc, seen) = mock_rpc_log(r#""0x""#);
            let mut p = tx;
            p["RPC"] = json!(rpc);
            let out = simulate(&env, &p).unwrap();
            let reqs = seen.lock().unwrap().clone();
            (out, reqs)
        };

        // amount only: the signer sends it as the value, so the preview must too.
        let (out, reqs) = sim(json!({ "type": "evm", "to": to, "amount": { "v": "1000", "e": 0 } }));
        assert!(reqs.iter().any(|r| r.contains("debug_traceCall") && r.contains(r#""value":"0x3e8""#)), "{reqs:?}");
        assert_eq!(out["decodedMethod"], "native_transfer");
        assert_eq!(out["decodedArgs"]["amount"], "1000");

        // value wins over amount, in the call and in the decode.
        let (out, reqs) = sim(json!({ "type": "evm", "to": to, "value": "7", "amount": "1000" }));
        assert!(reqs.iter().any(|r| r.contains(r#""value":"0x7""#)), "{reqs:?}");
        assert!(!reqs.iter().any(|r| r.contains("0x3e8")), "{reqs:?}");
        assert_eq!(out["decodedArgs"]["amount"], "7");

        // erc20_transfer: the amount is in the calldata; no native value.
        let data = format!("0xa9059cbb{:0>64}{:0>64}", "aa", "3e8");
        let (out, reqs) = sim(json!({ "type": "erc20_transfer", "to": to, "amount": "1000", "data": data }));
        assert!(!reqs.iter().any(|r| r.contains(r#""value""#)), "{reqs:?}");
        assert_eq!(out["decodedMethod"], "erc20_transfer");

        // What the signer refuses is not previewed as something else.
        let (out, reqs) = sim(json!({ "type": "erc20_transfer", "to": to, "amount": "1000" }));
        assert!(reqs.is_empty(), "{reqs:?}");
        assert_eq!(out["willRevert"], true);
        assert!(out["revertReason"].as_str().unwrap().contains("erc20_transfer requires"), "{out}");
    }

    // Audit M6: selectors are matched on the calldata bytes, so uppercase hex
    // (which the signer accepts) decodes and warns like lowercase; and the
    // other approval-shaped calls warn too.
    #[test]
    fn simulate_evm_matches_selectors_on_bytes_and_warns_on_approvals() {
        let env = Env::init_memory().unwrap();
        // Digits only: no EIP-55 case to carry, so no recipient_no_checksum warning.
        let to = "0x0000000000000000000000000000000000000099";
        let sim = |data: String| {
            let (rpc, _) = mock_rpc_log(r#""0x""#);
            simulate(&env, &json!({ "type": "evm", "to": to, "data": data, "RPC": rpc })).unwrap()
        };
        let codes = |out: &Value| -> Vec<String> {
            out["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].as_str().unwrap().to_owned()).collect()).unwrap_or_default()
        };
        let spender = format!("{:0>64}", "aa");
        let max = "f".repeat(64);
        let word = |hex: &str| format!("{hex:0>64}");

        for approve in ["0x095ea7b3", "0x095EA7B3"] {
            let out = sim(format!("{approve}{spender}{}", max.to_uppercase()));
            assert_eq!(out["decodedMethod"], "erc20_approve", "{out}");
            assert_eq!(out["decodedArgs"]["spender"], "0x00000000000000000000000000000000000000aa");
            assert_eq!(codes(&out), ["erc20_approve_unlimited"], "{out}");
        }
        let out = sim(format!("0xA9059CBB{spender}{}", word("3E8")));
        assert_eq!(out["decodedMethod"], "erc20_transfer", "{out}");
        assert_eq!(out["decodedArgs"]["amount"], "1000");

        // A bounded approve doesn't warn; increaseAllowance always does.
        assert!(codes(&sim(format!("0x095ea7b3{spender}{}", word("3e8")))).is_empty());
        assert_eq!(codes(&sim(format!("0x39509351{spender}{}", word("3e8")))), ["erc20_increase_allowance"]);
        assert_eq!(codes(&sim(format!("0x39509351{spender}{max}"))), ["erc20_approve_unlimited"]);
        // setApprovalForAll(operator, true) warns; revoking (false) doesn't.
        assert_eq!(codes(&sim(format!("0xA22CB465{spender}{}", word("1")))), ["set_approval_for_all"]);
        assert!(codes(&sim(format!("0xa22cb465{spender}{}", word("0")))).is_empty());

        // Short / unknown calldata is "unknown", in canonical lowercase.
        let out = sim("0xDEAD".into());
        assert_eq!(out["decodedMethod"], "unknown");
        assert_eq!(out["decodedArgs"]["selector"], "0xdead");
        let out = sim("0xDEADBEEF00".into());
        assert_eq!(out["decodedArgs"]["selector"], "0xdeadbeef");
        assert_eq!(out["decodedArgs"]["data"], "0xdeadbeef00");
    }

    fn topic_hash(sig: &str) -> String {
        format!("0x{}", hex_lower(&purecrypto::hash::keccak256(sig.as_bytes())))
    }

    fn word_hex(v: u64) -> String {
        format!("{v:064x}")
    }

    fn addr_topic(byte: &str) -> String {
        format!("0x{:0>64}", byte.repeat(20))
    }

    /// The event topic constants are the keccak of their signatures.
    #[test]
    fn event_topics_match_their_signatures() {
        assert_eq!(TRANSFER_TOPIC, topic_hash("Transfer(address,address,uint256)"));
        assert_eq!(APPROVAL_TOPIC, topic_hash("Approval(address,address,uint256)"));
        assert_eq!(APPROVAL_FOR_ALL_TOPIC, topic_hash("ApprovalForAll(address,address,bool)"));
        assert_eq!(TRANSFER_SINGLE_TOPIC, topic_hash("TransferSingle(address,address,address,uint256,uint256)"));
        assert_eq!(TRANSFER_BATCH_TOPIC, topic_hash("TransferBatch(address,address,address,uint256[],uint256[])"));
        for (sel, sig) in [
            (ERC721_SAFE_TRANSFER_SELECTOR, "safeTransferFrom(address,address,uint256)"),
            (ERC721_SAFE_TRANSFER_DATA_SELECTOR, "safeTransferFrom(address,address,uint256,bytes)"),
            (ERC1155_SAFE_TRANSFER_SELECTOR, "safeTransferFrom(address,address,uint256,uint256,bytes)"),
            (ERC1155_SAFE_BATCH_TRANSFER_SELECTOR, "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"),
            (SET_APPROVAL_FOR_ALL_SELECTOR, "setApprovalForAll(address,bool)"),
        ] {
            assert_eq!(sel, purecrypto::hash::keccak256(sig.as_bytes())[..4], "{sig}");
        }
    }

    /// ERC-721 Transfer/Approval (token id in topics[3], empty data) and the
    /// ERC-1155 / ApprovalForAll events become effects; ERC-20 keeps its shape.
    #[test]
    fn decode_log_covers_nft_events() {
        let log = |topics: Vec<String>, data: String| CallLog { address: "0xC0FFEE".into(), topics, data };
        let (a, b, op) = (addr_topic("aa"), addr_topic("bb"), addr_topic("cc"));

        let erc20 = decode_log(&log(vec![TRANSFER_TOPIC.into(), a.clone(), b.clone()], format!("0x{}", word_hex(1000))));
        assert_eq!(erc20, [json!({ "type": "erc20_transfer", "token": "0xc0ffee", "from": format!("0x{}", "aa".repeat(20)), "to": format!("0x{}", "bb".repeat(20)), "amount": "1000" })]);

        let nft = decode_log(&log(vec![TRANSFER_TOPIC.into(), a.clone(), b.clone(), format!("0x{}", word_hex(42))], "0x".into()));
        assert_eq!(nft.len(), 1);
        assert_eq!(nft[0]["type"], "nft_transfer");
        assert_eq!(nft[0]["tokenId"], "42");
        assert_eq!(nft[0]["amount"], "1");
        let appr = decode_log(&log(vec![APPROVAL_TOPIC.to_uppercase().replace("0X", "0x"), a.clone(), b.clone(), format!("0x{}", word_hex(7))], "0x".into()));
        assert_eq!(appr[0]["type"], "nft_approve");
        assert_eq!(appr[0]["tokenId"], "7");
        assert_eq!(appr[0]["to"], format!("0x{}", "bb".repeat(20)));

        let all = decode_log(&log(vec![APPROVAL_FOR_ALL_TOPIC.into(), a.clone(), op.clone()], format!("0x{}", word_hex(1))));
        assert_eq!(all[0]["type"], "nft_approval_for_all");
        assert_eq!(all[0]["approved"], true);
        assert_eq!(all[0]["to"], format!("0x{}", "cc".repeat(20)));

        let single = decode_log(&log(
            vec![TRANSFER_SINGLE_TOPIC.into(), op.clone(), a.clone(), b.clone()],
            format!("0x{}{}", word_hex(5), word_hex(3)),
        ));
        assert_eq!(single[0]["type"], "nft_transfer");
        assert_eq!((single[0]["tokenId"].as_str(), single[0]["amount"].as_str()), (Some("5"), Some("3")));
        assert_eq!(single[0]["operator"], format!("0x{}", "cc".repeat(20)));

        // TransferBatch: ids [1, 2], values [10, 20].
        let batch_data = format!(
            "0x{}{}{}{}{}{}{}{}",
            word_hex(64), word_hex(160),
            word_hex(2), word_hex(1), word_hex(2),
            word_hex(2), word_hex(10), word_hex(20),
        );
        let batch = decode_log(&log(vec![TRANSFER_BATCH_TOPIC.into(), op.clone(), a.clone(), b.clone()], batch_data));
        let pairs: Vec<(&str, &str)> = batch.iter().map(|e| (e["tokenId"].as_str().unwrap(), e["amount"].as_str().unwrap())).collect();
        assert_eq!(pairs, [("1", "10"), ("2", "20")]);
        // A batch whose claimed length overruns the data decodes to nothing (no panic).
        let lying = format!("0x{}{}{}", word_hex(64), word_hex(64), word_hex(u64::MAX));
        assert!(decode_log(&log(vec![TRANSFER_BATCH_TOPIC.into(), op, a, b], lying)).is_empty());
    }

    /// NFT calldata decodes as NFT methods, an ERC-721 `approve` the trace
    /// identifies is labelled `nft_approve` (and never "unlimited"), and the
    /// unlimited-approval warning fires from 2^128.
    #[test]
    fn simulate_evm_decodes_nft_calls_and_flags_large_approvals() {
        let env = Env::init_memory().unwrap();
        let to = "0x0000000000000000000000000000000000000099"; // digits only: no checksum warning
        let codes = |out: &Value| -> Vec<String> {
            out["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].as_str().unwrap().to_owned()).collect()).unwrap_or_default()
        };
        let sim = |data: String| {
            let (rpc, _) = mock_rpc_log(r#""0x""#);
            simulate(&env, &json!({ "type": "evm", "to": to, "data": data, "RPC": rpc })).unwrap()
        };
        let spender = format!("{:0>64}", "aa");
        let from = format!("{:0>64}", "11");

        // 2^128 is unlimited; just below is not.
        let two_128 = format!("{:0>64}", format!("1{}", "0".repeat(32)));
        assert_eq!(codes(&sim(format!("0x095ea7b3{spender}{two_128}"))), ["erc20_approve_unlimited"]);
        let below = format!("{:0>64}", "f".repeat(32));
        assert!(codes(&sim(format!("0x095ea7b3{spender}{below}"))).is_empty());

        let out = sim(format!("0xa22cb465{spender}{}", word_hex(1)));
        assert_eq!(out["decodedMethod"], "nft_approval_for_all", "{out}");
        assert_eq!(out["decodedArgs"]["approved"], true);
        assert_eq!(codes(&out), ["set_approval_for_all"]);

        let out = sim(format!("0x42842e0e{from}{spender}{}", word_hex(9)));
        assert_eq!(out["decodedMethod"], "nft_transfer", "{out}");
        assert_eq!((out["decodedArgs"]["tokenId"].as_str(), out["decodedArgs"]["amount"].as_str()), (Some("9"), Some("1")));
        let out = sim(format!("0xf242432a{from}{spender}{}{}{}{}", word_hex(9), word_hex(4), word_hex(160), word_hex(0)));
        assert_eq!(out["decodedMethod"], "nft_transfer", "{out}");
        assert_eq!(out["decodedArgs"]["amount"], "4");
        let out = sim(format!(
            "0x2eb2c2d6{from}{spender}{}{}{}{}{}{}{}{}",
            word_hex(160), word_hex(224), word_hex(288),
            word_hex(1), word_hex(9), word_hex(1), word_hex(4), word_hex(0),
        ));
        assert_eq!(out["decodedMethod"], "nft_batch_transfer", "{out}");
        assert_eq!(out["decodedArgs"]["tokenIds"], json!(["9"]));
        assert_eq!(out["decodedArgs"]["amounts"], json!(["4"]));

        // ERC-721 approve with a huge (hash-like) token id: the trace's
        // 4-topic Approval relabels it, and it is not an unlimited allowance.
        let token_id = "f".repeat(64);
        let trace = format!(
            r#"{{"type":"CALL","from":"0x{}","to":"{to}","value":"0x0","gasUsed":"0x5208","logs":[{{"address":"{to}","topics":["{APPROVAL_TOPIC}","{}","{}","0x{token_id}"],"data":"0x"}}]}}"#,
            "11".repeat(20), addr_topic("11"), addr_topic("aa"),
        );
        let rpc = mock_routes(vec![("debug_traceCall", trace), ("eth_estimateGas", r#""0x5208""#.into()), ("eth_gasPrice", r#""0x1""#.into())]);
        let out = simulate(&env, &json!({ "type": "evm", "to": to, "data": format!("0x095ea7b3{spender}{token_id}"), "RPC": rpc })).unwrap();
        assert_eq!(out["decodedMethod"], "nft_approve", "{out}");
        assert_eq!(out["decodedArgs"]["spender"], "0x00000000000000000000000000000000000000aa");
        assert!(codes(&out).is_empty(), "{out}");
        assert_eq!(out["effects"][0]["type"], "nft_approve", "{out}");
    }

    // Audit L1: strings from the node or the dApp are never byte-sliced blind —
    // non-ASCII input, and lengths the node merely claims, don't panic.
    #[test]
    fn untrusted_strings_do_not_panic() {
        // 39 ASCII bytes + a 2-byte char: the 40-byte cut lands mid-character.
        let topic = format!("0x{}\u{e9}{}", "0".repeat(24), "a".repeat(39));
        let _ = topic_to_address(&topic);
        assert_eq!(topic_to_address(&format!("0x{}{}", "0".repeat(24), "AB".repeat(20))), "ab".repeat(20));
        assert_eq!(topic_to_address("0xAB"), "ab");

        assert_eq!(hex_bytes("\u{e9}\u{e9}"), None);
        assert_eq!(hex_bytes("a\u{e9}b"), None);
        assert_eq!(hex_bytes("+f"), None);
        assert_eq!(hex_bytes("0aFF"), Some(vec![0x0a, 0xff]));

        // Error(string) whose length word claims i64::MAX bytes.
        let huge = format!("0x08c379a0{:0>64}{:0>64}{}", "20", "7fffffffffffffff", "41".repeat(32));
        assert_eq!(decode_revert_hex(&huge), huge);
        assert_eq!(decode_evm_revert(&format!("execution reverted: {huge}")), format!("execution reverted: {huge}"));
        let ok = format!("0x08c379a0{:0>64}{:0>64}{}", "20", "3", "6e6f7065");
        assert_eq!(decode_revert_hex(&ok), "nop");
        assert_eq!(decode_evm_revert(&format!("reverted {ok} \u{e9}")), "nop");
        assert_eq!(decode_revert_hex("0x\u{e9}\u{e9}"), "0x\u{e9}\u{e9}");

        let env = Env::init_memory().unwrap();
        let out = simulate(&env, &json!({ "type": "evm", "to": "0xbb", "data": "0x\u{e9}\u{e9}\u{e9}\u{e9}", "RPC": "http://127.0.0.1:1" })).unwrap();
        assert_eq!(out["willRevert"], true, "{out}");
    }

    // G4 / VERI-001: a bad EIP-55 checksum in `to` is what the signer refuses,
    // so the preview reports it as failing, without calling the node; an
    // address without a checksum previews with a warning.
    #[test]
    fn simulate_evm_checks_the_recipient_checksum() {
        let env = Env::init_memory().unwrap();
        let codes = |out: &Value| -> Vec<String> {
            out["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].as_str().unwrap().to_owned()).collect()).unwrap_or_default()
        };
        let (rpc, seen) = mock_rpc_log(r#""0x""#);
        let out = simulate(&env, &json!({ "type": "evm", "to": "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "value": "1", "RPC": rpc })).unwrap();
        assert_eq!(out["willRevert"], true, "{out}");
        assert!(out["revertReason"].as_str().unwrap().contains("bad EIP-55 checksum"), "{out}");
        assert!(seen.lock().unwrap().is_empty());
        assert!(evm_call(&json!({ "to": "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" }), 18).is_err());

        let (rpc, _) = mock_rpc_log(r#""0x""#);
        let out = simulate(&env, &json!({ "type": "evm", "to": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "value": "1", "RPC": rpc })).unwrap();
        assert!(!codes(&out).contains(&"recipient_no_checksum".to_string()), "{out}");
        let (rpc, _) = mock_rpc_log(r#""0x""#);
        let out = simulate(&env, &json!({ "type": "evm", "to": "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", "value": "1", "RPC": rpc })).unwrap();
        assert_eq!(out["willRevert"], false, "{out}");
        assert!(codes(&out).contains(&"recipient_no_checksum".to_string()), "{out}");
    }

    #[test]
    fn address_validate_applies_the_signers_rule() {
        let v = |a: &str| address_validate(&json!({ "Address": a })).unwrap();
        let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(v(good), json!({ "valid": true, "checksummed": good, "warning": null }));
        let low = v(&good.to_lowercase());
        assert_eq!(low["valid"], true);
        assert_eq!(low["checksummed"], good);
        assert_eq!(low["warning"]["code"], "recipient_no_checksum");
        let bad = v("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        assert_eq!(bad["valid"], false);
        assert!(bad["error"].as_str().unwrap().contains("bad EIP-55 checksum"), "{bad}");
        assert_eq!(v("0x1234")["valid"], false);
        assert_eq!(v(&format!("  {good} "))["valid"], true, "surrounding spaces are not the address");
        assert!(address_validate(&json!({})).is_err());
        assert!(address_validate(&json!({ "Address": good, "Chain": "solana" })).is_err());
    }

    #[test]
    fn simulate_solana_reports_logs_and_units() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap(); // drop seeded built-ins; this test controls its own networks
        let rpc = mock_rpc(r#"{"value":{"err":null,"logs":["Program log: ok"],"unitsConsumed":1234}}"#);
        env.exec(
            r#"INSERT INTO "Network" ("Id","Type","ChainId","Name","RPC","CurrencySymbol","CurrencyDecimals","BlockExplorer","TestNet","Priority","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#,
            vec![
                SqlValue::Text("net-sol".into()),
                SqlValue::Text("solana".into()),
                SqlValue::Text("mainnet".into()),
                SqlValue::Text("Solana".into()),
                SqlValue::Text(rpc.clone()),
                SqlValue::Text("SOL".into()),
                SqlValue::Int(9),
                SqlValue::Text("".into()),
                SqlValue::Int(0),
                SqlValue::Int(0),
                SqlValue::Text(crate::now_rfc3339()),
                SqlValue::Text(crate::now_rfc3339()),
            ],
        )
        .unwrap();
        env.set_current("network", "net-sol").unwrap();

        // A dummy raw tx (bytes don't matter — the mock ignores them).
        let raw_b64 = base64_std(&[1u8, 2, 3, 4]);
        let params = json!({
            "to": "So11111111111111111111111111111111111111112",
            "amount": { "v": "1000", "e": 0 },
            "raw": raw_b64,
        });
        let out = simulate(&env, &params).unwrap();
        assert_eq!(out["chain"], "solana");
        assert_eq!(out["willRevert"], false);
        assert_eq!(out["unitsConsumed"], 1234);
        assert_eq!(out["logs"][0], "Program log: ok");
        // Audit L4: the caller's to/amount are not read from `raw`, so they
        // are not presented as its decode.
        assert!(out.get("decodedMethod").is_none(), "{out}");
        assert!(out.get("decodedArgs").is_none(), "{out}");
    }

    fn insert_network(env: &Env, kind: &str, chain: &str) {
        env.exec(
            r#"INSERT INTO "Network" ("Id","Type","ChainId","Name","RPC","CurrencySymbol","CurrencyDecimals","BlockExplorer","TestNet","Priority","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#,
            vec![
                SqlValue::Text(format!("net-{kind}")),
                SqlValue::Text(kind.into()),
                SqlValue::Text(chain.into()),
                SqlValue::Text(kind.into()),
                SqlValue::Text("https://unused.example".into()),
                SqlValue::Text("X".into()),
                SqlValue::Int(8),
                SqlValue::Text("".into()),
                SqlValue::Int(0),
                SqlValue::Int(0),
                SqlValue::Text(crate::now_rfc3339()),
                SqlValue::Text(crate::now_rfc3339()),
            ],
        )
        .unwrap();
        env.set_current("network", &format!("net-{kind}")).unwrap();
    }

    #[test]
    fn simulate_bitcoin_decodes_raw_tx() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap(); // drop seeded built-ins; this test controls its own networks
        insert_network(&env, "bitcoin", "bitcoin");

        // version | 1 input (txid=32×0x11, vout 0, empty scriptsig, seq) |
        // 1 output (1 BTC = 0x05F5E100 sats LE, empty script) | locktime.
        let raw = "0x01000000\
            01\
            1111111111111111111111111111111111111111111111111111111111111111\
            00000000\
            00ffffffff\
            01\
            00e1f50500000000\
            00\
            00000000";
        let params = json!({
            "to": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            "amount": { "v": "100000000", "e": 0 },
            "fee": { "v": "1234", "e": 0 },
            "raw": raw,
        });
        let out = simulate(&env, &params).unwrap();
        assert_eq!(out["chain"], "bitcoin");
        // Audit L4: with `raw`, only what the bytes say is reported — the
        // caller's to/amount are not echoed as a native_transfer decode.
        assert!(out.get("decodedMethod").is_none(), "{out}");
        assert!(out.get("decodedArgs").is_none(), "{out}");
        assert_eq!(out["bitcoinOutputs"][0]["amount"], 100000000u64);
        assert_eq!(out["bitcoinInputs"][0]["txid"], "1111111111111111111111111111111111111111111111111111111111111111");
        assert_eq!(out["bitcoinInputs"][0]["vout"], 0);
        assert_eq!(out["bitcoinFee"], 1234);
        assert_eq!(out["bitcoinVSize"], 60);

        // Without `raw` the transfer is dry-run from an account: none here.
        crate::models::account::init(&env).unwrap();
        let err = simulate(&env, &json!({ "to": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "amount": { "v": "100000000", "e": 0 } })).unwrap_err();
        assert_eq!(err.code, 400);
        // A `raw` that can't be read is a failure, not a fallback to the fields.
        let out = simulate(&env, &json!({ "to": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "amount": "1", "raw": "0xzz" })).unwrap();
        assert!(out.get("decodedMethod").is_none(), "{out}");
        assert_eq!(out["willRevert"], true);
    }

    #[test]
    fn simulate_solana_without_raw_or_account_errors() {
        // No raw bytes and no from / current account: nothing to build from.
        let env = Env::init_memory().unwrap();
        crate::models::account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap(); // drop seeded built-ins; this test controls its own networks
        env.exec(
            r#"INSERT INTO "Network" ("Id","Type","ChainId","Name","RPC","CurrencySymbol","CurrencyDecimals","BlockExplorer","TestNet","Priority","Created","Updated") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#,
            vec![
                SqlValue::Text("net-sol".into()),
                SqlValue::Text("solana".into()),
                SqlValue::Text("mainnet".into()),
                SqlValue::Text("Solana".into()),
                SqlValue::Text("https://unused.example".into()),
                SqlValue::Text("SOL".into()),
                SqlValue::Int(9),
                SqlValue::Text("".into()),
                SqlValue::Int(0),
                SqlValue::Int(0),
                SqlValue::Text(crate::now_rfc3339()),
                SqlValue::Text(crate::now_rfc3339()),
            ],
        )
        .unwrap();
        env.set_current("network", "net-sol").unwrap();
        let err = simulate(&env, &json!({ "to": "x", "amount": { "v": "1", "e": 0 } })).unwrap_err();
        assert_eq!(err.code, 400);
    }

    /// A node answering by route: JSON-RPC methods (`"method":"<m>"` in the
    /// body; the reply wraps `result`) or Tron REST paths (`/wallet/<m> `, the
    /// reply is the body as-is). Unrouted calls get a JSON-RPC error.
    fn mock_routes(routes: Vec<(&'static str, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut req = Vec::new();
                let mut buf = [0u8; 8192];
                // Read the head and the whole body (Content-Length).
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&req).into_owned();
                    if let Some(head_end) = text.find("\r\n\r\n") {
                        let len = text[..head_end]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if req.len() >= head_end + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&req).into_owned();
                let body = routes
                    .iter()
                    .find_map(|(m, reply)| {
                        if text.contains(&format!("/wallet/{m} ")) {
                            Some(reply.clone())
                        } else if text.contains(&format!(r#""method":"{m}""#)) {
                            Some(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{reply}}}"#))
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no route"}}"#.to_owned());
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    // The fee is the gas limit the signer would set at the price it would sign
    // with: eth_estimateGas × eth_gasPrice (or the pinned fields), in ETH.
    #[test]
    fn simulate_evm_reports_the_fee() {
        let env = Env::init_memory().unwrap();
        let to = "0x00000000000000000000000000000000000000bb";
        let rpc = mock_routes(vec![
            ("eth_call", r#""0x""#.into()),
            ("eth_estimateGas", r#""0x5208""#.into()),
            ("eth_gasPrice", r#""0x4a817c800""#.into()), // 20 gwei
        ]);
        let out = simulate(&env, &json!({ "type": "evm", "to": to, "value": "1", "RPC": rpc })).unwrap();
        assert_eq!(out["willRevert"], false, "{out}");
        assert_eq!(out["gasLimit"], 21000);
        assert_eq!(out["gasPrice"], "20000000000");
        assert_eq!((&out["fee"]["v"], &out["fee"]["e"]), (&json!("420000000000000"), &json!(18)), "{out}");

        // Pinned gas and EIP-1559 fields are what gets signed, so what's priced.
        let out = simulate(&env, &json!({ "type": "evm", "to": to, "value": "1", "gas": 30000, "maxFeePerGas": "1000000000", "maxPriorityFeePerGas": "1", "RPC": rpc })).unwrap();
        assert_eq!(out["gasLimit"], 30000);
        assert_eq!(out["gasPrice"], "1000000000");
        assert_eq!(out["maxPriorityFeePerGas"], "1");
        assert_eq!((&out["fee"]["v"], &out["fee"]["e"]), (&json!("30000000000000"), &json!(18)), "{out}");
    }

    fn bitcoin_account(env: &Env) -> crate::models::account::Account {
        crate::models::account::init(env).unwrap();
        let g: [u8; 33] = hex_bytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap().try_into().unwrap();
        let xpub = crate::bitcoin::build_xpub(&g, &[7u8; 32]);
        let a = crate::models::account::create_view_xpub(env, "btc", "bitcoin", &xpub).unwrap();
        env.set_current("account", &a.id).unwrap();
        a
    }

    // An unsigned Bitcoin-family transfer is dry-run with the signer's own
    // planner: inputs, recipient + change outputs, fee and change.
    #[test]
    fn simulate_bitcoin_dry_run_plans_the_spend() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        bitcoin_account(&env);
        let big = format!("{}:0", "ab".repeat(32));
        let small = format!("{}:3", "cd".repeat(32));
        let assets = format!(
            r#"{{"assets":[{{"asset":"NATIVE","txo":[
                {{"txo":"{big}","amt":"0.0005","path":"m/0/0","script":"p2wpkh"}},
                {{"txo":"{small}","amt":"0.0003","path":"m/1/2","script":"p2wpkh"}}]}}]}}"#
        );
        let rpc = mock_routes(vec![("modchain_assets", assets), ("estimatesmartfee", r#"{"feerate":0.00002}"#.into())]);
        let to = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let sim = |amount: &str| simulate(&env, &json!({ "type": "bitcoin_transfer", "to": to, "amount": { "v": amount, "e": 0 }, "RPC": rpc })).unwrap();

        let out = sim("60000");
        assert_eq!(out["willRevert"], false, "{out}");
        assert_eq!(out["decodedMethod"], "native_transfer");
        assert_eq!(out["bitcoinFeeRate"], 2);
        // Both coins (largest first): 11 + 2×31 + 2×68 = 209 vB at 2 sat/vB.
        assert_eq!(out["bitcoinVSize"], 209);
        assert_eq!(out["bitcoinFee"], 418);
        assert_eq!(out["bitcoinChange"], 80_000 - 60_000 - 418);
        assert_eq!((&out["fee"]["v"], &out["fee"]["e"]), (&json!("418"), &json!(8)), "{out}");
        assert_eq!(out["bitcoinInputs"][0]["txid"], "ab".repeat(32));
        assert_eq!(out["bitcoinInputs"][0]["amount"], 50_000);
        assert_eq!(out["bitcoinInputs"][1]["path"], "m/1/2");
        assert!(out["bitcoinInputs"][0]["address"].as_str().unwrap().starts_with("bc1q"), "{out}");
        assert_eq!(out["bitcoinOutputs"][0]["address"], to);
        assert_eq!(out["bitcoinOutputs"][0]["amount"], 60_000);
        // Change goes to the next unused change index.
        assert_eq!(out["bitcoinOutputs"][1]["path"], "m/1/3");
        assert_eq!(out["bitcoinOutputs"][1]["amount"], 19_582);

        // Change at or below dust is the miner's: one output, a bigger fee.
        let out = sim("79300");
        assert_eq!(out["bitcoinChange"], 0, "{out}");
        assert_eq!(out["bitcoinFee"], 700);
        assert_eq!(out["bitcoinOutputs"].as_array().unwrap().len(), 1);

        // Coin control is honoured as the signer honours it.
        let pinned = simulate(&env, &json!({ "type": "bitcoin_transfer", "to": to, "amount": "20000", "utxos": [small], "RPC": rpc })).unwrap();
        assert_eq!(pinned["bitcoinInputs"].as_array().unwrap().len(), 1, "{pinned}");
        assert_eq!(pinned["bitcoinInputs"][0]["txid"], "cd".repeat(32));
        let excluded = simulate(&env, &json!({ "type": "bitcoin_transfer", "to": to, "amount": "20000", "excludeUtxos": [big], "RPC": rpc })).unwrap();
        assert_eq!(excluded["bitcoinInputs"][0]["txid"], "cd".repeat(32), "{excluded}");

        // What can't be funded, or goes to another chain's address, fails.
        let out = sim("100000000");
        assert_eq!(out["willRevert"], true);
        assert!(out["revertReason"].as_str().unwrap().contains("insufficient funds"), "{out}");
        let out = simulate(&env, &json!({ "type": "bitcoin_transfer", "to": "ltc1qg42tkwuuxefutzxezdkdel39gfstuap288mfea", "amount": "1000", "RPC": rpc })).unwrap();
        assert_eq!(out["willRevert"], true, "{out}");
        assert!(out.get("fee").is_none());
    }

    // A built raw tx's fee is its inputs (the account's coins) less its outputs.
    #[test]
    fn simulate_bitcoin_raw_fee_from_the_accounts_coins() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        bitcoin_account(&env);
        let mut txid = [0u8; 32];
        txid[0] = 0x12;
        txid[31] = 0x34;
        let txid_hex = hex_lower(&txid);
        let assets = format!(r#"{{"assets":[{{"asset":"NATIVE","txo":[{{"txo":"{txid_hex}:1","amt":"0.001","path":"m/0/0","script":"p2wpkh"}}]}}]}}"#);
        let rpc = mock_routes(vec![("modchain_assets", assets)]);
        let mut btx = outscript::btctx::BtcTx { version: 2, ..Default::default() };
        btx.inputs.push(outscript::btctx::BtcTxInput { txid, vout: 1, sequence: 0xffff_fffd, ..Default::default() });
        btx.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(99_000), n: 0, script: vec![0x51] });
        let raw = format!("0x{}", hex_lower(&btx.to_bytes()));
        let out = simulate(&env, &json!({ "type": "bitcoin_transfer", "raw": raw, "RPC": rpc })).unwrap();
        assert_eq!(out["bitcoinInputs"][0]["txid"], txid_hex, "{out}");
        assert_eq!(out["bitcoinFee"], 1_000, "{out}");

        // An input that isn't the account's: no fee rather than a wrong one.
        btx.inputs[0].vout = 0;
        let raw = format!("0x{}", hex_lower(&btx.to_bytes()));
        let out = simulate(&env, &json!({ "type": "bitcoin_transfer", "raw": raw, "RPC": rpc })).unwrap();
        assert!(out.get("bitcoinFee").is_none() && out.get("fee").is_none(), "{out}");
    }

    fn tron_account(env: &Env) -> crate::models::account::Account {
        crate::models::account::init(env).unwrap();
        let a = crate::models::account::create_view(env, "trx", "tron", "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW").unwrap();
        env.set_current("account", &a.id).unwrap();
        a
    }

    // Tron: TRX pays bandwidth (none free) and the activation of a new
    // recipient; TRC-20 pays the energy the call needs beyond the account's.
    #[test]
    fn simulate_tron_reports_the_fee() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        crate::models::token::init(&env).unwrap();
        tron_account(&env);
        let to = crate::tron::normalize_address(&format!("41{}", "11".repeat(20))).unwrap();
        let to = to.as_str();
        let usdt = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
        let net = crate::models::network::network_id_for("tron", "mainnet");
        env.exec(
            r#"INSERT INTO "Token" ("Id","Name","Symbol","Address","Decimals","Type","Network","Logo","Memo","Created","Updated") VALUES ('tok-usdt','Tether','USDT',?1,6,'trc20',?2,'','','','')"#,
            vec![SqlValue::Text(usdt.into()), SqlValue::Text(net)],
        )
        .unwrap();
        let routes = |recipient: &str| {
            mock_routes(vec![
                ("getaccountresource", r#"{"freeNetLimit":600,"freeNetUsed":600,"EnergyLimit":10000,"EnergyUsed":0}"#.into()),
                ("getchainparameters", r#"{"chainParameter":[{"key":"getTransactionFee","value":1000},{"key":"getEnergyFee","value":100}]}"#.into()),
                ("triggerconstantcontract", r#"{"result":{"result":true},"energy_used":65000,"constant_result":["0000000000000000000000000000000000000000000000000000000000000001"]}"#.into()),
                // Both the sender (balance) and the recipient read through getaccount.
                ("getaccount", recipient.to_owned()),
            ])
        };
        let sun = |v: &Value| {
            assert_eq!(v["e"], 6, "fee {v}");
            v["v"].as_str().unwrap_or_default().to_owned()
        };

        // An unseen recipient (`{}`): 0.3 TRX bandwidth + 1.1 TRX activation.
        let rpc = routes("{}");
        let out = simulate(&env, &json!({ "type": "tron_transfer", "network": "tron.mainnet", "to": to, "amount": "1000000", "RPC": rpc })).unwrap();
        assert_eq!(out["chain"], "tron", "{out}");
        assert!(out["fee"].is_object(), "{out}");
        assert_eq!(sun(&out["fee"]), "1400000", "{out}");
        assert_eq!(out["warnings"][0]["code"], "recipient_new_account");
        // The sender's balance read the same `{}`: zero, so it can't be paid.
        assert_eq!(out["willRevert"], true);

        let rpc = routes(r#"{"address":"x","balance":5000000}"#);
        let out = simulate(&env, &json!({ "type": "tron_transfer", "network": "tron.mainnet", "to": to, "amount": "1000000", "RPC": rpc })).unwrap();
        assert_eq!(sun(&out["fee"]), "300000", "{out}");
        assert_eq!(out["willRevert"], false);

        // USDT: (65000 − 10000 own energy) × 100 sun + 350 bytes × 1000 sun.
        let out = simulate(&env, &json!({ "type": "trc20_transfer", "network": "tron.mainnet", "asset": format!("tron.mainnet.{usdt}"), "to": to, "amount": "1000000", "RPC": rpc })).unwrap();
        assert_eq!(out["decodedMethod"], "trc20_transfer", "{out}");
        assert_eq!(out["energyEstimate"], 65000);
        assert_eq!(sun(&out["fee"]), "5850000", "{out}");
        assert_eq!(sun(&out["maxFee"]), "100350000");
        assert_eq!(out["willRevert"], false);
    }

    // The fee fields a caller sets are signed as given; the node fills only
    // what is missing (Transaction:signAndSend and simulate share this).
    #[test]
    fn evm_fees_keep_what_the_caller_set() {
        let rpc = mock_routes(vec![
            ("eth_gasPrice", r#""0x4a817c800""#.into()),           // 20 gwei
            ("eth_maxPriorityFeePerGas", r#""0x77359400""#.into()), // 2 gwei
        ]);
        let fees = |tx: Value| crate::rt::block_on(evm_fees(&rpc, &tx));
        let got = |tx: Value| {
            let f = fees(tx).unwrap();
            (f.max_fee, f.max_priority, f.eip1559)
        };
        // Nothing set: legacy at the node's price, as before.
        assert_eq!(got(json!({})), ("20000000000".into(), "0".into(), false));
        // A legacy price is signed as given.
        assert_eq!(got(json!({ "gasPrice": "7" })), ("7".into(), "0".into(), false));
        // Both EIP-1559 fields: as given.
        assert_eq!(got(json!({ "maxFeePerGas": "30", "maxPriorityFeePerGas": "3" })), ("30".into(), "3".into(), true));
        // A tip alone is EIP-1559, and the max fee leaves room to pay it.
        assert_eq!(got(json!({ "maxPriorityFeePerGas": "5000000000" })), ("25000000000".into(), "5000000000".into(), true));
        // A max fee alone takes the node's tip, capped at that max.
        assert_eq!(got(json!({ "maxFeePerGas": "30000000000" })), ("30000000000".into(), "2000000000".into(), true));
        assert_eq!(got(json!({ "maxFeePerGas": "1000000000" })), ("1000000000".into(), "1000000000".into(), true));
        // gasPrice with format eip1559 is the max fee.
        assert_eq!(got(json!({ "format": "eip1559", "gasPrice": "40000000000" })), ("40000000000".into(), "2000000000".into(), true));
        // Numbers and 0x-hex are read too.
        assert_eq!(got(json!({ "maxFeePerGas": 30, "maxPriorityFeePerGas": "0x3" })), ("30".into(), "3".into(), true));
        // The caller's own tip above their max fee is refused, not adjusted.
        assert_eq!(fees(json!({ "maxFeePerGas": "3", "maxPriorityFeePerGas": "30" })).unwrap_err().code, 400);
        assert_eq!(fees(json!({ "gasPrice": "lots" })).unwrap_err().code, 400);
    }

    // Account:signAndSendTransaction's filler keeps the caller's fee fields.
    #[test]
    fn evm_fill_keeps_the_callers_fee() {
        let rpc = mock_routes(vec![
            ("eth_getBlockByNumber", r#"{"baseFeePerGas":"0x3b9aca00"}"#.into()), // 1 gwei
            ("eth_maxPriorityFeePerGas", r#""0x77359400""#.into()),               // 2 gwei
            ("eth_gasPrice", r#""0x4a817c800""#.into()),
        ]);
        let fill = |fields: Value| {
            let mut tx = json!({ "to": "0x00000000000000000000000000000000000000bb", "nonce": 1, "gas": 21000 });
            for (k, v) in fields.as_object().unwrap() {
                tx[k] = v.clone();
            }
            crate::rt::block_on(super::super::account::evm_fill("0x00000000000000000000000000000000000000aa", &rpc, &json!({ "Transaction": tx })))
        };
        let t = fill(json!({})).unwrap()["Transaction"].clone();
        assert_eq!((t["maxFeePerGas"].as_str(), t["maxPriorityFeePerGas"].as_str()), (Some("4000000000"), Some("2000000000")));
        // A tip alone stays, with a max fee that can pay it.
        let t = fill(json!({ "maxPriorityFeePerGas": "5000000000" })).unwrap()["Transaction"].clone();
        assert_eq!((t["maxFeePerGas"].as_str(), t["maxPriorityFeePerGas"].as_str()), (Some("7000000000"), Some("5000000000")));
        // A max fee alone gets the node's tip, capped at it.
        let t = fill(json!({ "maxFeePerGas": "1500000000" })).unwrap()["Transaction"].clone();
        assert_eq!((t["maxFeePerGas"].as_str(), t["maxPriorityFeePerGas"].as_str()), (Some("1500000000"), Some("1500000000")));
        // A legacy price stays legacy.
        let t = fill(json!({ "gasPrice": "9" })).unwrap()["Transaction"].clone();
        assert_eq!(t["gasPrice"], "9");
        assert!(t.get("maxFeePerGas").is_none());
        assert_eq!(fill(json!({ "maxFeePerGas": "1", "maxPriorityFeePerGas": "2" })).unwrap_err().code, 400);
    }

    // priorityLevel picks a percentile of recent priority fees; a set
    // computeUnitPrice wins; unset / none adds none.
    #[test]
    fn solana_priority_level_prices_from_recent_fees() {
        let rpc = mock_routes(vec![(
            "getRecentPrioritizationFees",
            r#"[{"slot":1,"prioritizationFee":0},{"slot":2,"prioritizationFee":100},{"slot":3,"prioritizationFee":200},{"slot":4,"prioritizationFee":5000}]"#.into(),
        )]);
        let price = |tx: Value| crate::rt::block_on(super::super::solana_build::priority_price(&rpc, &tx, &[[1u8; 32]]));
        assert_eq!(price(json!({})), 0);
        assert_eq!(price(json!({ "priorityLevel": "none" })), 0);
        assert_eq!(price(json!({ "priorityLevel": "low" })), 0);
        assert_eq!(price(json!({ "priorityLevel": "medium" })), 100);
        assert_eq!(price(json!({ "priorityLevel": "high" })), 200);
        assert_eq!(price(json!({ "priorityLevel": "high", "computeUnitPrice": 7 })), 7);
    }
}
