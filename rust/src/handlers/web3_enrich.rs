//! Pending-request enrichment (WSF gap G1). The Web3 value builders in
//! `web3.rs` put on a request what its approve arm needs to sign or apply;
//! this module adds what the approval sheet needs to show, just before the
//! request is queued:
//!
//! - `message_sign`: `from`, the EIP-712 `structuredData` /
//!   `structuredPrimaryType` / `structuredDomain`, `verifyingContractLabel`,
//!   and a `message_not_text` warning for a message that is not readable text;
//! - `transaction_sign`: `from`, `network` / `networkId` / `networkName`,
//!   `sizeBytes`, `evmTransaction` (and, when it carries an access list,
//!   `accessListAddresses` / `accessListStorageKeys`), the recipient checks of `Recipient:check`
//!   as warnings, and a best-effort simulation (decoded call, `effects`,
//!   `balanceChanges`, `willRevert`, fee, warnings) bounded in time; when it
//!   fails or runs out of time, `effectsUnavailable` says why;
//! - `chain_switch`: `currentNetwork` / `targetNetwork` as Network objects,
//!   `isNewNetwork`, `candidateAccounts`;
//! - `add_network`: `isKnown` / `knownName` / `alreadyExists`.
//!
//! Enrichment only ever ADDS display fields. It never writes the fields the
//! approve arms read (see [`protected`]) and never touches the request's
//! `Transaction` or `Account`, so what is signed is the same with or without it.
//! Every warning lands in the one `warnings` list, each once.

use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::models::network::Network;
use crate::models::request::Request;
use crate::Env;

use super::{ApiError, ApiResult};

/// Config key of the simulation time bound, in milliseconds.
const SIM_TIMEOUT_KEY: &str = "web3:simulationTimeoutMs";
/// How long a prompt waits for its simulation by default.
pub(crate) const DEFAULT_SIM_TIMEOUT_MS: u64 = 2500;
/// The longest bound a host may set: the dApp is waiting meanwhile.
const MAX_SIM_TIMEOUT_MS: u64 = 10_000;

/// Severity-`warn` code added when a transaction could not be simulated.
pub(crate) const SIMULATION_UNAVAILABLE: &str = "simulation_unavailable";
/// Severity-`warn` code for a message that is not printable text.
pub(crate) const MESSAGE_NOT_TEXT: &str = "message_not_text";
/// Severity-`warn` code for a proposed network whose currency symbol is not
/// the one the chain registry has for that chain id.
pub(crate) const NETWORK_SYMBOL_MISMATCH: &str = "network_symbol_mismatch";

/// The simulation time bound for transaction prompts (0 = no simulation).
pub(crate) fn simulation_timeout(env: &Env) -> Duration {
    let ms = env
        .config_get(SIM_TIMEOUT_KEY)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SIM_TIMEOUT_MS);
    Duration::from_millis(ms.min(MAX_SIM_TIMEOUT_MS))
}

/// `Web3:setSimulationTimeout {Ms}` — how long a `transaction_sign` prompt
/// waits for its simulation before it is shown without one (default 2500,
/// at most 10000; 0 turns simulation off). Returns `{ms}`, the value now in
/// force.
pub fn set_simulation_timeout(env: &Env, params: &Value) -> ApiResult {
    let ms = params
        .get("Ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| ApiError::new(400, "Ms (a non-negative integer, milliseconds) is required"))?;
    if ms > MAX_SIM_TIMEOUT_MS {
        return Err(ApiError::new(400, format!("Ms must be at most {MAX_SIM_TIMEOUT_MS}")));
    }
    env.config_set(SIM_TIMEOUT_KEY, ms.to_string().as_bytes()).map_err(ApiError::internal)?;
    Ok(json!({ "ms": ms }))
}

/// The `value` fields an approve arm reads for `kind`: enrichment never
/// writes them.
fn protected(kind: &str) -> &'static [&'static str] {
    match kind {
        "message_sign" => &["method", "chain", "chainId", "account", "origin", "messageBytes", "typedData"],
        "transaction_sign" => &["method", "chain", "raw"],
        "chain_switch" => &["method", "chainId", "targetNetworkId"],
        "add_network" => &["method", "network"],
        _ => &[],
    }
}

/// Add the display fields for `req` to its `value`. Best-effort: whatever
/// cannot be worked out is left out (or, for a simulation, explained in
/// `effectsUnavailable`), and the request is raised regardless.
pub(crate) fn enrich(env: &Env, req: &mut Request) {
    let (fields, warnings) = match req.kind.as_str() {
        "message_sign" => message_sign(env, req),
        "transaction_sign" => transaction_sign(env, req),
        "chain_switch" => chain_switch(env, req),
        "add_network" => add_network(env, req),
        _ => return,
    };
    let kind = req.kind.clone();
    let value = req.value.get_or_insert_with(|| json!({}));
    merge(value, protected(&kind), fields, warnings);
}

/// Merge `fields` into `value`, skipping the protected keys, and append
/// `warnings` to `value.warnings`, each once.
fn merge(value: &mut Value, protected: &[&str], fields: Map<String, Value>, warnings: Vec<Value>) {
    let Some(obj) = value.as_object_mut() else { return };
    for (k, v) in fields {
        if k == "warnings" || protected.contains(&k.as_str()) {
            continue;
        }
        obj.insert(k, v);
    }
    if warnings.is_empty() {
        return;
    }
    let list = obj.entry("warnings").or_insert_with(|| json!([]));
    if !list.is_array() {
        *list = json!([]);
    }
    let Some(list) = list.as_array_mut() else { return };
    for w in warnings {
        // The same check can report twice (the builder and the simulation
        // both flag a missing checksum; recipient checks run in both).
        if !list.contains(&w) {
            list.push(w);
        }
    }
}

fn warning(code: &str, severity: &str, message: &str, field: &str) -> Value {
    json!({ "code": code, "severity": severity, "message": message, "field": field })
}

fn value_str<'a>(req: &'a Request, key: &str) -> Option<&'a str> {
    req.value.as_ref().and_then(|v| v.get(key)).and_then(Value::as_str)
}

/// The signing account's address: the value's `account` (an address), else
/// the request's account id resolved.
fn signer_address(env: &Env, req: &Request) -> Option<String> {
    if let Some(a) = value_str(req, "account").filter(|s| !s.is_empty()) {
        return Some(a.to_owned());
    }
    let id = req.account.as_deref()?;
    crate::models::account::find(env, id).ok().flatten().map(|a| a.address)
}

// ── message_sign ─────────────────────────────────────────────────────────

fn message_sign(env: &Env, req: &Request) -> (Map<String, Value>, Vec<Value>) {
    let mut out = Map::new();
    let mut warnings = Vec::new();
    if let Some(from) = signer_address(env, req) {
        out.insert("from".into(), json!(from));
    }
    let method = value_str(req, "method").unwrap_or("");
    if matches!(method, "eth_signTypedData" | "eth_signTypedData_v3" | "eth_signTypedData_v4") {
        // `typedData` is already the declared-only document (what is hashed);
        // the structured view is that document, parsed.
        if let Some(doc) = value_str(req, "typedData").and_then(|s| serde_json::from_str::<Value>(s).ok()) {
            if let Some(pt) = doc.get("primaryType").and_then(Value::as_str) {
                out.insert("structuredPrimaryType".into(), json!(pt));
            }
            let domain = doc.get("domain").cloned().filter(Value::is_object);
            if let Some(label) = domain.as_ref().and_then(|d| verifying_contract_label(env, d)) {
                out.insert("verifyingContractLabel".into(), json!(label));
            }
            if let Some(d) = domain {
                out.insert("structuredDomain".into(), d);
            }
            out.insert("structuredData".into(), doc);
        }
    } else if req.value.as_ref().and_then(|v| v.get("messageText")).is_none() {
        // Binary data (often a 32-byte hash): the user cannot read it, and a
        // hash may be a transaction or a permit in disguise.
        warnings.push(warning(
            MESSAGE_NOT_TEXT,
            "warn",
            "This message is not readable text. You cannot see what you are signing; only sign it if you trust this site.",
            "message",
        ));
    }
    (out, warnings)
}

/// The curated label of an EIP-712 domain's `verifyingContract`, on the
/// domain's chain (else the active EVM chain).
fn verifying_contract_label(env: &Env, domain: &Value) -> Option<String> {
    let addr = domain.get("verifyingContract").and_then(Value::as_str)?;
    let chain = match domain.get("chainId").filter(|c| !c.is_null()) {
        Some(Value::Number(n)) => n.as_u64().map(|n| n.to_string()),
        Some(Value::String(s)) => chain_dec(s),
        Some(_) => None,
        None => super::network_for_kind(env, &json!({}), "evm").ok().map(|n| n.chain_id),
    }?;
    crate::contract::lookup(&format!("evm.{chain}"), addr).map(|c| c.label)
}

/// A chain id given as decimal or 0x-hex, in decimal.
fn chain_dec(s: &str) -> Option<String> {
    let s = s.trim();
    let n = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => num_bigint::BigInt::parse_bytes(h.as_bytes(), 16)?,
        None => num_bigint::BigInt::parse_bytes(s.as_bytes(), 10)?,
    };
    Some(n.to_string())
}

// ── transaction_sign ─────────────────────────────────────────────────────

fn transaction_sign(env: &Env, req: &Request) -> (Map<String, Value>, Vec<Value>) {
    let mut out = Map::new();
    let mut warnings = Vec::new();
    let chain = value_str(req, "chain").unwrap_or("");
    let method = value_str(req, "method").unwrap_or("");
    let evm = chain == "evm" || method == "eth_sendTransaction";
    let tx = req.transaction.clone().unwrap_or(Value::Null);

    // Who signs, and on which network.
    let from = if evm { tx.get("from").and_then(Value::as_str).map(str::to_owned) } else { None };
    if let Some(from) = from.or_else(|| signer_address(env, req)) {
        out.insert("from".into(), json!(from));
    }
    let net = if evm {
        tx.get("network").and_then(Value::as_str).and_then(|id| crate::models::network::fetch(env, id).ok().flatten())
    } else if chain == "solana" {
        super::network_for_kind(env, &json!({}), "solana").ok()
    } else {
        // mpurse: the approve arm signs against the current network.
        crate::models::network::fetch(env, "@").ok().flatten()
    };
    if let Some(n) = &net {
        let nj = network_json(n);
        out.insert("networkId".into(), nj["Id"].clone());
        out.insert("networkName".into(), nj["Name"].clone());
        out.insert("network".into(), nj);
    }

    // What is signed, as the developer view shows it.
    let raw = value_str(req, "raw").unwrap_or("");
    if !raw.is_empty() {
        if let Some(n) = raw_len(raw, chain) {
            out.insert("sizeBytes".into(), json!(n));
        }
    }
    if evm && tx.is_object() {
        out.insert("evmTransaction".into(), tx.clone());
        // The access list (EIP-2930) is signed as given: its size is on the
        // summary, the entries themselves in `evmTransaction.accessList`.
        if let Ok(al) = crate::evm::parse_access_list(tx.get("accessList")) {
            if !al.is_empty() {
                out.insert("accessListAddresses".into(), json!(al.len()));
                out.insert("accessListStorageKeys".into(), json!(crate::evm::access_list_key_count(&al)));
            }
        }
    }

    // The simulation: best-effort and bounded in time.
    let params = simulation_params(req, net.as_ref(), evm, raw);
    // Recipient checks (first time, lookalike, denylisted) are local lookups:
    // they run whether or not the simulation does, so a slow node never hides
    // a denylisted payee. The simulation repeats them; the merge keeps one.
    if let Ok(p) = &params {
        warnings.extend(recipient_warnings(env, p));
    }
    let sim = match params {
        Err(reason) => Err(reason),
        Ok(params) => simulate_bounded(env, &params, simulation_timeout(env)),
    };
    match sim {
        Ok(sim) => {
            out.insert("simulated".into(), json!(true));
            absorb_simulation(&mut out, &mut warnings, &sim, net.as_ref());
        }
        Err(reason) => {
            warnings.push(warning(
                SIMULATION_UNAVAILABLE,
                "warn",
                "This transaction could not be simulated, so its effects are not shown. Check it carefully before approving.",
                "",
            ));
            out.insert("effectsUnavailable".into(), json!(reason));
        }
    }
    (out, warnings)
}

/// The `Recipient:check` warnings (`recipient_first_time`,
/// `recipient_lookalike`, `recipient_denylisted`) for the payee of the
/// transaction described by the simulation `params`.
fn recipient_warnings(env: &Env, params: &Value) -> Vec<Value> {
    let mut out = json!({});
    super::recipient::add_simulate_warnings(env, params, &mut out);
    match out.get_mut("warnings").map(Value::take) {
        Some(Value::Array(list)) => list,
        _ => Vec::new(),
    }
}

/// Byte length of the raw transaction (hex for bitcoin, base64 for solana).
fn raw_len(raw: &str, chain: &str) -> Option<usize> {
    use base64::Engine as _;
    let hex = raw.strip_prefix("0x").unwrap_or(raw);
    if chain == "bitcoin" || raw.starts_with("0x") {
        return (hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex.len() / 2);
    }
    base64::engine::general_purpose::STANDARD.decode(raw).ok().map(|b| b.len())
}

/// The `Transaction:simulate` params for the request, or why it cannot be
/// simulated.
fn simulation_params(req: &Request, net: Option<&Network>, evm: bool, raw: &str) -> Result<Value, String> {
    if evm {
        let tx = req.transaction.clone().filter(Value::is_object).ok_or("the request carries no transaction")?;
        // A recipient the signer would refuse is refused before the prompt;
        // there is nothing to simulate.
        if let Some(to) = tx.get("to").and_then(Value::as_str).filter(|t| !t.is_empty() && *t != "0x") {
            crate::evm::check_address_str(to)?;
        }
        return Ok(json!({ "Transaction": tx }));
    }
    if raw.is_empty() {
        return Err("the request carries no raw transaction".into());
    }
    let net = net.ok_or("no network to simulate on")?;
    let net_id = if net.id.is_empty() { format!("{}.{}", net.kind, net.chain_id) } else { net.id.clone() };
    // Simulate reads hex only with a 0x prefix; mpurse sends bare hex.
    let raw = if net.kind == "solana" || raw.starts_with("0x") { raw.to_owned() } else { format!("0x{raw}") };
    let mut tx = json!({ "raw": raw });
    if let Some(a) = req.account.as_deref() {
        tx["from"] = json!(a);
    }
    Ok(json!({ "Transaction": tx, "Network": net_id }))
}

/// Run `Transaction:simulate` on `params`, giving up after `limit`.
fn simulate_bounded(env: &Env, params: &Value, limit: Duration) -> Result<Value, String> {
    if limit.is_zero() {
        return Err("simulation is turned off (Web3:setSimulationTimeout)".into());
    }
    crate::rt::block_on(async {
        match tokio::time::timeout(limit, super::simulate::simulate_impl(env, params)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(e.message),
            Err(_) => Err(format!("simulation timed out after {} ms", limit.as_millis())),
        }
    })
}

/// Copy a simulation result into the request's display fields.
fn absorb_simulation(out: &mut Map<String, Value>, warnings: &mut Vec<Value>, sim: &Value, net: Option<&Network>) {
    for k in ["decodedMethod", "decodedArgs", "effects", "balanceChanges", "willRevert", "revertReason", "gasLimit", "gasPrice", "maxPriorityFeePerGas"] {
        if let Some(v) = sim.get(k).filter(|v| !v.is_null()) {
            out.insert(k.into(), v.clone());
        }
    }
    for (from, to) in [("unitsConsumed", "solanaUnitsConsumed"), ("logs", "solanaLogs"), ("bitcoinInputs", "bitcoinInputs"), ("bitcoinOutputs", "bitcoinOutputs"), ("bitcoinFee", "bitcoinFeeSats")] {
        if let Some(v) = sim.get(from).filter(|v| !v.is_null()) {
            out.insert(to.into(), v.clone());
        }
    }
    if let Some(fee) = sim.get("fee").and_then(|f| serde_json::from_value::<crate::Amount>(f.clone()).ok()) {
        if let Some(v) = fee.value() {
            out.insert("feeAmount".into(), json!(v.to_string()));
            out.insert("feeDecimals".into(), json!(fee.exp()));
            if let Some(sym) = net.and_then(|n| n.native_symbol().ok()).filter(|s| !s.is_empty()) {
                out.insert("feeSymbol".into(), json!(sym));
            }
        }
    }
    if let Some(list) = sim.get("warnings").and_then(Value::as_array) {
        warnings.extend(list.iter().cloned());
    }
}

// ── chain_switch / add_network ───────────────────────────────────────────

fn chain_switch(env: &Env, req: &Request) -> (Map<String, Value>, Vec<Value>) {
    let mut out = Map::new();
    out.insert("requestedFamily".into(), json!(value_str(req, "chain").unwrap_or("evm")));
    out.insert("requestedMethod".into(), json!(value_str(req, "method").unwrap_or("")));
    if let Ok(Some(cur)) = crate::models::network::fetch(env, "@") {
        out.insert("currentNetwork".into(), network_json(&cur));
    }
    let target = value_str(req, "targetNetworkId").or_else(|| value_str(req, "targetNetwork")).unwrap_or("");
    if let Some(chain) = target.strip_prefix("evm.") {
        let stored_id = crate::models::network::network_id_for("evm", chain);
        let stored = crate::models::network::fetch(env, &stored_id).ok().flatten();
        let legacy = stored.is_none() && crate::models::network::by_id_opt(env, target);
        out.insert("isNewNetwork".into(), json!(stored.is_none() && !legacy));
        let net = match stored {
            Some(n) => Some(n),
            None => crate::models::network::fetch(env, target).ok().flatten(),
        };
        if let Some(n) = net {
            out.insert("targetNetwork".into(), network_json(&n));
        }
    }
    let accounts: Vec<Value> = crate::models::account::list(env)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.curve == "secp256k1")
        .filter_map(|a| serde_json::to_value(a).ok())
        .collect();
    out.insert("candidateAccounts".into(), json!(accounts));
    (out, Vec::new())
}

fn add_network(env: &Env, req: &Request) -> (Map<String, Value>, Vec<Value>) {
    let mut out = Map::new();
    let mut warnings = Vec::new();
    let proposal = req.value.as_ref().and_then(|v| v.get("network")).cloned().unwrap_or(Value::Null);
    let chain = proposal.get("ChainId").and_then(Value::as_str).unwrap_or("");
    let info = chain.parse::<u64>().ok().and_then(ethrpc_rs::chains::get);
    out.insert("isKnown".into(), json!(info.is_some()));
    if let Some(info) = info {
        out.insert("knownName".into(), json!(info.name));
        let proposed = proposal.get("CurrencySymbol").and_then(Value::as_str).unwrap_or("");
        if let Some(nc) = &info.native_currency {
            // Polygon's registry entry may still say MATIC; POL is its successor.
            let same = proposed.eq_ignore_ascii_case(&nc.symbol)
                || (chain == "137" && ["MATIC", "POL"].iter().any(|s| proposed.eq_ignore_ascii_case(s)));
            if !proposed.is_empty() && !same {
                warnings.push(warning(
                    NETWORK_SYMBOL_MISMATCH,
                    "warn",
                    &format!("Chain {chain} is {}, whose currency is {}, but this site calls it {proposed}.", info.name, nc.symbol),
                    "network.CurrencySymbol",
                ));
            }
        }
    }
    let exists = !chain.is_empty()
        && (crate::models::network::by_id_opt(env, &crate::models::network::network_id_for("evm", chain))
            || crate::models::network::by_id_opt(env, &format!("evm.{chain}")));
    out.insert("alreadyExists".into(), json!(exists));
    (out, warnings)
}

/// A Network as the Dart `Network.fromJson` reads it: an id for a registry
/// (unsaved) network, its registry name and currency filled in, timestamps,
/// and `CurrencyDecimals`.
pub(crate) fn network_json(n: &Network) -> Value {
    let mut n = n.clone();
    if n.id.is_empty() {
        n.id = format!("{}.{}", n.kind, n.chain_id);
    }
    if n.name.is_empty() || n.currency_symbol.is_empty() {
        // Fills name / symbol / explorer from the chain registry; the clone
        // is only for display, so a refusal changes nothing.
        let mut filled = n.clone();
        if filled.check().is_ok() {
            n = Network { id: n.id, ..filled };
        }
    }
    if n.created.is_empty() {
        n.created = crate::now_rfc3339();
    }
    if n.updated.is_empty() {
        n.updated = n.created.clone();
    }
    let mut v = n.to_json();
    v["CurrencyDecimals"] = json!(n.native_decimals());
    v
}

#[cfg(test)]
mod tests;
