//! Transaction object endpoints — read surface (fetch/list) plus the EVM
//! `Transaction:signAndSend` path (build → RPC-backfill nonce/gas/fee → DKLs
//! sign → broadcast → persist), plus the Solana, Bitcoin and Tron paths, which
//! reuse the same chain modules `Account:signAndSendTransaction` does.

use base64::Engine as _;
use num_bigint::BigInt;
use serde_json::{json, Value};

use crate::sign::KeyDescription;
use crate::Env;

#[cfg(test)]
use super::simulate::hex_bytes_strict as decode_hex;
use super::simulate::{amount_bigint, evm_call, resolve_token_asset, EvmCall};
use super::{ApiError, ApiResult};

pub fn route(env: &Env, verb: &str, params: &Value) -> ApiResult {
    use crate::models::transaction::{self, Transaction};

    let filter = |key: &str| -> Result<Option<&str>, ApiError> {
        match params.get(key) {
            None => Ok(None),
            Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
            _ => Err(ApiError::new(400, format!("invalid {key}"))),
        }
    };
    let currency = super::fiat_currency(params);
    let render = |mut t: Transaction| {
        if verb == "GET" {
            if let Some(cur) = currency {
                let _ = t.convert_to(env, cur);
            }
        }
        // Keep nanoseconds intact even on platforms whose DateTime truncates
        // to microseconds. The id breaks ties, including undated rows.
        let cursor = format!("{}|{}", t.created, t.id);
        let mut row = json!(t);
        row["cursor"] = json!(cursor);
        if row.get("raw").is_some() {
            row["rawEncoding"] = json!("base64");
        }
        row
    };
    match verb {
        "GET" => match filter("Id")? {
            Some(id) => match transaction::fetch(env, id).map_err(ApiError::internal)? {
                Some(t) => Ok(render(t)),
                None => Err(ApiError::new(404, "transaction not found")),
            },
            None => {
                let limit = match params.get("limit") {
                    None => 50,
                    Some(v) => v.as_u64().filter(|&n| n > 0)
                        .ok_or_else(|| ApiError::new(400, "limit must be a positive integer"))?,
                };
                let before = filter("before")?.map(transaction::parse_cursor)
                    .transpose().map_err(|e| ApiError::new(400, e))?;
                let list = transaction::list_page(env, filter("From")?, filter("Network")?, before, limit)
                    .map_err(ApiError::internal)?;
                Ok(Value::Array(list.into_iter().map(render).collect()))
            }
        },
        // POST on the bare Transaction collection is the pobj `Create` action.
        // The Go registration (wlttx/api.go) wires only Fetch/List/Clear — no
        // Create — so apirouter returns 405 Method Not Allowed here. Building a
        // transaction goes through the `Transaction:signAndSend` static method
        // (and `Transaction:validate`), not a POST create. Matching Go exactly.
        "POST" => Err(ApiError::new(405, "Transaction has no create action; use Transaction:signAndSend")),
        // DELETE with an Id deletes one row and returns it (Go loads the object
        // via Fetch, then calls ApiDelete, and responds with the object). DELETE
        // without an Id is the collection Clear (Go apiClearTransaction), honouring
        // the optional From/Network filters; it responds with null.
        "DELETE" => match filter("Id")? {
            Some(id) => {
                let t = crate::models::transaction::fetch(env, id)
                    .map_err(ApiError::internal)?
                    .ok_or_else(|| ApiError::new(404, "transaction not found"))?;
                crate::models::transaction::delete_one(env, id).map_err(ApiError::internal)?;
                Ok(render(t))
            }
            None => {
                let from = filter("From")?;
                let network = filter("Network")?;
                crate::models::transaction::clear(env, from, network).map_err(ApiError::internal)?;
                Ok(Value::Null)
            }
        },
        other => Err(ApiError::new(405, format!("unsupported verb {other} for Transaction"))),
    }
}

/// `Transaction:validate` — the structural validation of a Transaction (Go
/// `Transaction.Validate`, the type/required-field checks). A positive amount is
/// required for value transfers; erc20/bitcoin also need a recipient; erc20 also
/// an asset. Nonce/gas population needs a live node and is left to signAndSend.
///
/// A Solana transfer (by type, `network`, or the `from` account's chain) is
/// also *built*: the unsigned SOL / SPL transfer the shared builder produces
/// comes back Transaction-shaped — resolved `amount`, `fee`, the recent
/// blockhash, and `raw` (base64 wire tx with an empty signature slot).
pub fn validate(env: &Env, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").unwrap_or(params);
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("");
    let super::simulate::TxContext { params: np, net, .. } = super::simulate::tx_context(env, params, tx)?;
    let solana = matches!(typ, "transfer" | "solana_transfer" | "solana_spl_transfer") && net.kind == "solana";
    let s = |k: &str| tx.get(k).and_then(Value::as_str).unwrap_or("");
    match typ {
        "transfer" if s("asset").is_empty() && !solana => return Err(ApiError::new(400, "asset is required")),
        "erc20_transfer" | "trc20_transfer" if s("asset").is_empty() => {
            return Err(ApiError::new(400, format!("asset is required for {typ}")));
        }
        "erc20_transfer" | "trc20_transfer" | "bitcoin_transfer" if s("to").is_empty() => {
            return Err(ApiError::new(400, format!("recipient (To) is required for {typ}")));
        }
        "evm" | "transfer" | "solana_transfer" | "solana_spl_transfer" | "tron_transfer"
        | "erc20_transfer" | "trc20_transfer" | "bitcoin_transfer" => {}
        other => return Err(ApiError::new(400, format!("unsupported transaction type {other}"))),
    }
    if typ != "evm" {
        let native = super::solana_build::is_native_asset(s("asset"));
        if super::simulate::is_max_amount(tx.get("amount")) {
            if !native || net.kind == "bitcoin" || !matches!(typ, "transfer" | "solana_transfer" | "tron_transfer") || tx.get("value").is_some() {
                return Err(ApiError::new(400, "MAX requires a supported native transfer"));
            }
        } else {
            // Parse with the signer's rules. For tokens the chain builder
            // checks the final precision once the token has been resolved.
            let decimals = net.native_decimals();
            let amount = if native {
                amount_bigint(tx.get("amount"), decimals)?
            } else {
                super::simulate::amount_parts(tx.get("amount"))?.map(|(v, _)| v)
            }
                .filter(|n| n.sign() == num_bigint::Sign::Plus)
                .ok_or_else(|| ApiError::new(400, "invalid amount"))?;
            if native && net.kind == "evm" {
                if amount.bits() > 256 {
                    return Err(ApiError::new(400, "amount exceeds 256 bits"));
                }
                if tx.get("value").is_some() && amount_bigint(tx.get("value"), decimals)?.as_ref() != Some(&amount) {
                    return Err(ApiError::new(400, "transfer amount and value disagree"));
                }
            }
        }
    }
    if solana {
        return validate_solana(env, &np, tx, typ);
    }
    let mut out = serde_json::json!({ "valid": true, "type": typ });
    // EVM recipients: a bad EIP-55 checksum is refused (as every EVM signer
    // would), one written without a checksum comes back with a warning.
    if matches!(typ, "transfer" | "evm" | "erc20_transfer") && net.kind == "evm" {
        // (Only the checksum: a malformed `to` stays the signer's to refuse,
        // as validation is structural.)
        let to = s("to");
        if to.strip_prefix("0x").is_some_and(|d| d.len() == 40 && d.bytes().all(|b| b.is_ascii_hexdigit())) {
            crate::evm::check_address_str(to).map_err(|e| ApiError::new(400, format!("to: {e}")))?;
        }
        super::simulate::add_no_checksum_warning(&mut out, tx);
    }
    Ok(out)
}

/// Build the unsigned Solana transfer for `Transaction:validate`.
fn validate_solana(env: &Env, params: &Value, tx: &Value, typ: &str) -> ApiResult {
    let account = super::simulate::tx_account(env, tx)?;
    let net = super::network_for_kind(env, params, "solana")?;
    let rpc = super::resolve_rpc_for_kind(env, params, "solana")?;
    let built = crate::rt::block_on(super::solana_build::build_unsigned(env, &account, &net, &rpc, tx))?;
    let network = if net.id.is_empty() { format!("{}.{}", net.kind, net.chain_id) } else { net.id.clone() };
    let mut out = json!({
        "valid": true,
        "type": typ,
        "asset": tx.get("asset").and_then(Value::as_str).unwrap_or(""),
        "from": account.address,
        "to": built.to,
        "network": network,
        "amount": crate::Amount::new_raw(BigInt::from(built.amount), built.decimals),
        "fee": crate::Amount::new_raw(BigInt::from(built.fee_lamports), 9),
        "recentBlockhash": built.blockhash,
        "rawEncoding": "base64",
        "raw": base64::engine::general_purpose::STANDARD.encode(built.unsigned_tx()),
    });
    built.add_spl_fields(&mut out);
    Ok(out)
}

/// `Transaction:backfill` — sweep the current account+network's tx-history
/// provider and upsert the results (Go `apiTransactionBackfill`): EVM and the
/// Bitcoin family via modchain_historyByAddress, Solana via
/// getSignaturesForAddress. Runs synchronously on the worker thread and
/// emits `tx:history_updated`. Returns `{started, provider, count}`. `RPC` in
/// params overrides the network's resolved RPC (tests / explicit routing).
pub fn backfill(env: &Env, params: &Value) -> ApiResult {
    let account_id = env
        .get_current("account")
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(400, "no current account"))?;
    let account = crate::models::account::fetch(env, &account_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "current account not found"))?;
    let net = crate::models::network::fetch(env, "@")
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(400, "no current network"))?;

    let provider = net.tx_history_provider();
    if net.kind == "bitcoin" && account.kind != "bitcoin" {
        return Ok(json!({ "started": false, "provider": provider, "reason": format!("current account is {}, not bitcoin", account.kind) }));
    }
    if provider.is_empty() {
        return Ok(json!({ "started": false, "provider": provider, "reason": format!("no tx-history provider ported for {}", net.kind) }));
    }
    // A signer's Litecoin/Dogecoin/… account has no history on another chain:
    // its xpub is not asked of that chain's node.
    if let Some((own, name)) = account.bitcoin_chain(env).filter(|(own, _)| net.kind == "bitcoin" && *own != net.chain_id) {
        return Ok(json!({ "started": false, "provider": provider, "reason": format!("current account is a {name} account ({own}), not {}", net.chain_id) }));
    }
    let rpc = match params.get("RPC").and_then(Value::as_str) {
        Some(u) if !u.is_empty() => u.to_string(),
        _ => net.resolved_rpc().map_err(|e| ApiError::new(400, e.to_string()))?,
    };
    let count = match net.kind.as_str() {
        "solana" => crate::txhistory::backfill_solana_signatures(env, &account.address, &net, &rpc),
        "bitcoin" => crate::txhistory::backfill_bitcoin_modchain(env, &account, &net, &rpc),
        _ => crate::txhistory::backfill_evm_modchain(env, &account.address, &net, &rpc),
    }
    .map_err(ApiError::internal)?;
    if count > 0 {
        env.broadcast(&crate::response::event("tx:history_updated", json!({ "account": account.id, "network": net.id, "count": count })));
    }
    Ok(json!({ "started": true, "provider": provider, "count": count }))
}

/// `Transaction:signAndSend` — build, sign, broadcast, and persist a
/// transaction (Go `Transaction.SignAndSend`). This ports the EVM path: resolve
/// the `From` account + network, RPC-backfill nonce/gas/fee where absent, sign
/// with the account's DKLs shares, broadcast via `eth_sendRawTransaction`, and
/// save the resulting Transaction row.
pub fn sign_and_send(env: &Env, params: &Value) -> ApiResult {
    let tx = params.get("Transaction").unwrap_or(params);
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("transfer");

    if tx.get("from").and_then(Value::as_str).unwrap_or("").is_empty() {
        return Err(ApiError::new(400, "from is required"));
    }
    let super::simulate::TxContext { net, account, .. } = super::simulate::tx_context(env, params, tx)?;
    let account = account.ok_or_else(|| ApiError::new(404, "from account not found"))?;
    let rpc = match params.get("RPC").and_then(Value::as_str) {
        Some(u) if !u.is_empty() => {
            crate::models::network::validate_rpc_url(u).map_err(|e| ApiError::new(400, e.to_string()))?;
            u.to_string()
        }
        _ => net.resolved_rpc().map_err(|e| ApiError::new(400, e.to_string()))?,
    };

    // An EVM access list (EIP-2930) is carried into what is signed, never
    // dropped: checked here, before any node or key is touched.
    let access_list = super::account::evm_access_list(tx)?;
    if !access_list.is_empty() && net.kind != "evm" {
        return Err(ApiError::new(400, format!("accessList is an EVM field; a {} transaction has none", net.kind)));
    }

    let hardware = super::signer::hardware_protocol(env, &account);
    if hardware.is_some() && !access_list.is_empty() {
        return Err(ApiError::new(4200, HARDWARE_ACCESS_LIST_REFUSED));
    }
    // Resolve MAX before choosing a signer. The gas and fee fields used
    // for the reserve must also be the fields sent to the device or MPC.
    let mut resolved;
    let tx = if net.kind == "evm" && super::simulate::is_max_amount(tx.get("amount")) {
        resolved = tx.clone();
        resolved["from"] = json!(account.address);
        crate::rt::block_on(super::simulate::resolve_evm_max(&rpc, &mut resolved, net.native_decimals()))?;
        &resolved
    } else {
        tx
    };
    if let Some(protocol) = hardware {
        return sign_and_send_hardware(env, tx, params, &account, &protocol, &net, &rpc);
    }

    // Chain dispatch (Go `SignAndSend` branches on n.Type). EVM falls through to
    // the inline path below; Solana/Bitcoin build+sign+broadcast in their own
    // helpers by reusing the same crate modules Account:signAndSendTransaction uses.
    match net.kind.as_str() {
        "evm" => {}
        "solana" => return sign_and_send_solana(env, tx, params, &account, &net, &rpc),
        "bitcoin" => return sign_and_send_bitcoin(env, tx, params, &account, &net, &rpc),
        "tron" => return sign_and_send_tron(env, tx, params, &account, &net, &rpc),
        other => {
            return Err(ApiError::new(
                501,
                format!("Transaction:signAndSend for {other} is not ported — use Account:signAndSendTransaction"),
            ))
        }
    }
    let chain_id: u64 = net.chain_id.parse().map_err(|_| ApiError::new(400, "non-numeric EVM chain id"))?;

    // (to, value, data) — derived by the same helpers Transaction:simulate
    // previews, so what is simulated is what gets signed. A `transfer` of an
    // ERC-20 asset is routed to the token contract's transfer().
    let decimals = net.native_decimals();
    let call_tx = super::simulate::evm_asset_tx(env, &net, tx)?;
    let is_token = call_tx.get("type").and_then(Value::as_str) == Some("erc20_transfer");
    let EvmCall { to, value, data, .. } = evm_call(&call_tx, decimals)?;

    // Backfill nonce / gas / fee from the node when the caller didn't pin them.
    let nonce = match tx.get("nonce").and_then(Value::as_u64) {
        Some(n) => n,
        _ => rpc_hex_u64(&rpc, "eth_getTransactionCount", json!([account.address, "pending"]))?,
    };

    // The same fee resolution Transaction:simulate prices its preview with.
    let super::simulate::EvmFees { max_fee, max_priority, eip1559 } =
        crate::rt::block_on(super::simulate::evm_fees(&rpc, tx))?;
    // A legacy transaction cannot carry an access list: it becomes EIP-2930
    // (same gas price) instead (see crate::evm::build_unsigned_with_access_list).
    let format = match (eip1559, access_list.is_empty()) {
        (true, _) => "eip1559",
        (false, true) => "legacy",
        (false, false) => "eip2930",
    };

    let value_hex = format!("0x{:x}", value);
    let data_hex = format!("0x{}", data.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let gas = match tx.get("gas").and_then(Value::as_u64) {
        Some(g) if g > 0 => g,
        _ => {
            let mut call = json!({ "from": account.address, "to": to, "value": value_hex, "data": data_hex });
            if !access_list.is_empty() {
                // The list changes the gas the transaction uses.
                call["accessList"] = crate::evm::access_list_json(&access_list);
            }
            rpc_hex_u64(&rpc, "eth_estimateGas", json!([call]))?
        }
    };

    // Unlock creds from the Keys descriptors (Password/StoreKey).
    let keys: Vec<KeyDescription> = params
        .get("Keys")
        .and_then(|k| serde_json::from_value(k.clone()).ok())
        .unwrap_or_default();
    let unlock: Vec<(String, String)> = keys
        .iter()
        .filter(|k| matches!(k.kind.as_str(), "Password" | "StoreKey" | "Plain"))
        .map(|k| (k.id.clone(), k.key.clone()))
        .collect();
    if unlock.is_empty() {
        return Err(ApiError::new(400, "Keys are required to sign"));
    }

    let req = crate::evm::EvmTxRequest {
        nonce,
        gas,
        max_fee: max_fee.clone(),
        max_priority: max_priority.clone(),
        to: to.clone(),
        value: value.to_string(),
        data: data.clone(),
        chain_id,
        eip1559,
    };
    let raw = crate::evm::sign_tx_with_access_list(env, &account.id, &unlock, &req, &access_list).map_err(|e| ApiError::new(400, e.to_string()))?;
    let raw_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let hash = crate::rpc::eth_send_raw_transaction(&rpc, &format!("0x{raw_hex}")).map_err(ApiError::internal)?;

    // Persist the broadcast transaction and return it.
    let fee_wei = &value_fee(gas, &max_fee);
    let record = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: typ.to_string(),
        asset: tx.get("asset").and_then(Value::as_str).unwrap_or("").to_string(),
        from: account.address.clone(),
        to,
        gas,
        gas_price: if eip1559 { String::new() } else { max_fee.clone() },
        max_fee_per_gas: if eip1559 { max_fee.clone() } else { String::new() },
        max_priority_fee_per_gas: if eip1559 { max_priority } else { String::new() },
        fee: fee_wei.clone(),
        nonce,
        format: format.to_string(),
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        hash: hash.clone(),
        url: net.transaction_url(&hash),
        network: if net.id.is_empty() { net.key_prefix() } else { net.id.clone() },
        // A token amount is in the token's decimals: kept as the caller sent it.
        amount: match amount_bigint(tx.get("amount"), decimals) {
            Ok(Some(v)) if !is_token => Some(crate::Amount::new_raw(v, decimals)),
            _ => tx_amount_field(tx.get("amount")),
        },
        value: Some(crate::Amount::new_raw(value, 0)),
        data: data_hex,
        created: crate::now_rfc3339(),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    };
    Ok(broadcast_receipt(env, &record, Some(format!("0x{raw_hex}"))))
}

/// The node has accepted the transaction. Retry only the idempotent local
/// history write. Never lose the receipt or ask the caller to broadcast again.
pub(super) fn record_after_broadcast<E>(mut receipt: Value, mut write: impl FnMut(&Value) -> Result<(), E>) -> Value {
    if write(&receipt).is_err() && write(&receipt).is_err() {
        // Do not include the database error: it can contain local paths or SQL.
        receipt["persistenceWarning"] = json!("Broadcast succeeded, but local history could not be saved. Keep the transaction ID and do not resend.");
    }
    receipt
}

fn broadcast_receipt(env: &Env, record: &crate::models::transaction::Transaction, hex_raw: Option<String>) -> Value {
    let mut out = serde_json::to_value(record).unwrap_or_else(|_| json!({"hash": record.hash, "network": record.network}));
    if let Some(raw) = hex_raw {
        out["raw"] = Value::String(raw);
        out["rawEncoding"] = json!("hex");
    } else if out.get("raw").is_some() {
        out["rawEncoding"] = json!("base64");
    }
    record_after_broadcast(out, |_| crate::models::transaction::persist(env, record))
}

/// Why an access list is refused for a hardware wallet's account: its
/// signing routes build transactions without one.
pub(crate) const HARDWARE_ACCESS_LIST_REFUSED: &str =
    "an EVM access list (accessList) cannot be signed by a hardware wallet account here; send the transaction without one";

/// `Transaction:signAndSend` for a hardware wallet's account: the same
/// high-level tx, turned into what the device signs — the EVM call
/// [`evm_call`] derives, the Solana message the shared builder produces, a
/// Bitcoin `{To, Amount}` spend, a Tron transfer — then signed on the device, broadcast, and
/// persisted as a Transaction row like any other send.
fn sign_and_send_hardware(
    env: &Env,
    tx: &Value,
    params: &Value,
    account: &crate::models::account::Account,
    protocol: &str,
    net: &crate::models::network::Network,
    rpc: &str,
) -> ApiResult {
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("transfer");
    let mut to = tx.get("to").and_then(Value::as_str).unwrap_or("").to_string();
    let mut value = None;
    let mut data_hex = String::new();
    let mut solana = None;
    let device_tx = match net.kind.as_str() {
        "evm" => {
            let call_tx = super::simulate::evm_asset_tx(env, net, tx)?;
            let call = evm_call(&call_tx, net.native_decimals())?;
            data_hex = format!("0x{}", call.data.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let mut t = json!({ "to": call.to, "value": call.value.to_string() });
            if !call.data.is_empty() {
                t["data"] = json!(data_hex);
            }
            // Keep the requested format even when the node offers a
            // different fee model. A pinned nonce may be zero.
            crate::rt::block_on(super::simulate::evm_fees(rpc, tx))?.apply(&mut t);
            if let Some(nonce) = tx.get("nonce").and_then(Value::as_u64) {
                t["nonce"] = json!(nonce);
            }
            if let Some(gas) = tx.get("gas").and_then(Value::as_u64).filter(|g| *g > 0) {
                t["gas"] = json!(gas);
            }
            to = call.to;
            value = Some(crate::Amount::new_raw(call.value, 0));
            t
        }
        "solana" => {
            let built = crate::rt::block_on(super::solana_build::build_unsigned(env, account, net, rpc, tx))?;
            built.require_reviewed_fee(tx)?;
            let message = bs58::encode(&built.message).into_string();
            solana = Some(built);
            json!({ "message": message })
        }
        "bitcoin" => {
            if to.is_empty() {
                return Err(ApiError::new(400, "recipient (to) is required for bitcoin_transfer"));
            }
            let sats = amount_bigint(tx.get("amount"), net.native_decimals())?.and_then(|b| bigint_to_u64(&b)).ok_or_else(|| ApiError::new(400, "amount (satoshi) is required"))?;
            let control = super::account::coin_control(tx)?;
            json!({
                "To": to, "Amount": sats, "FeeRate": bitcoin_fee_rate(rpc, tx), "ChainId": net.chain_id,
                "Inputs": control.inputs, "Exclude": control.exclude, "ConfirmedOnly": control.confirmed_only,
            })
        }
        "tron" => {
            let (transfer, amount) = tron_transfer_of(env, tx, account, net, rpc)?;
            value = Some(amount);
            match transfer {
                crate::tron::Transfer::Trx { to, amount } => json!({ "to": to, "value": amount.to_string() }),
                crate::tron::Transfer::Trc20 { contract, to, amount, fee_limit } => json!({ "to": to, "value": amount.to_string(), "token": contract, "feeLimit": fee_limit }),
            }
        }
        other => return Err(ApiError::new(501, format!("{other} accounts cannot be signed for on a hardware wallet"))),
    };

    // The device routes resolve the node from the network (or the RPC override).
    let mut p = params.clone();
    if !p.is_object() {
        p = json!({});
    }
    p["Id"] = json!(account.id);
    p["Transaction"] = device_tx;
    if p.get("RPC").and_then(Value::as_str).is_some_and(|u| !u.is_empty()) {
        if net.kind == "evm" {
            p["Transaction"]["chainId"] = json!(net.chain_id.parse::<u64>().map_err(|_| ApiError::new(400, "non-numeric EVM chain id"))?);
        }
    } else {
        p["Network"] = if net.id.is_empty() { json!(net.key_prefix()) } else { json!(net.id) };
    }
    let out = crate::rt::block_on(super::signer::sign_transaction(env, account, protocol, &p, true))?;

    let hash = ["hash", "txid", "signature"].iter().find_map(|k| out.get(*k).and_then(Value::as_str)).unwrap_or_default().to_string();
    // The signed transaction as bytes: 0x-hex (EVM, Bitcoin), bare hex
    // (Tron) or base58 (Solana).
    let raw_str = out.get("raw").and_then(Value::as_str).unwrap_or_default();
    let raw = match raw_str.strip_prefix("0x") {
        Some(h) => super::simulate::hex_bytes_strict(h).unwrap_or_default(),
        None if net.kind == "tron" => super::simulate::hex_bytes_strict(raw_str).unwrap_or_default(),
        None => bs58::decode(raw_str).into_vec().unwrap_or_default(),
    };
    let filled = out.get("transaction");
    let u = |k: &str| filled.and_then(|t| t.get(k)).and_then(Value::as_u64).unwrap_or(0);
    let st = |k: &str| filled.and_then(|t| t.get(k)).and_then(Value::as_str).unwrap_or("").to_string();
    let record = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: typ.to_string(),
        asset: tx.get("asset").and_then(Value::as_str).unwrap_or("").to_string(),
        from: account.address.clone(),
        to,
        gas: u("gas"),
        gas_price: st("gasPrice"),
        max_fee_per_gas: st("maxFeePerGas"),
        max_priority_fee_per_gas: st("maxPriorityFeePerGas"),
        fee: solana.as_ref().map(|s| crate::Amount::new_raw(s.fee_lamports.into(), 9)),
        nonce: u("nonce"),
        format: if net.kind != "evm" { String::new() } else if st("maxFeePerGas").is_empty() { "legacy".into() } else { "eip1559".into() },
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        hash: hash.clone(),
        url: net.transaction_url(&hash),
        network: if net.id.is_empty() { net.key_prefix() } else { net.id.clone() },
        amount: match &solana {
            Some(s) => Some(crate::Amount::new_raw(s.amount.into(), s.decimals)),
            None => tx_amount_field(tx.get("amount")),
        },
        value,
        data: data_hex,
        created: crate::now_rfc3339(),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    };
    let mut receipt = broadcast_receipt(env, &record, None);
    if let Some(built) = solana {
        built.add_spl_fields(&mut receipt);
    }
    Ok(receipt)
}

/// Solana `Transaction:signAndSend` (Go `signAndSendSolana`): build the unsigned
/// transfer with the shared builder (`solana_build` — the same one validate and
/// simulate use: SystemProgram transfer for SOL, ATA-provisioning
/// TransferChecked for an SPL `asset`, MAX resolved on native), FROST-sign it
/// with the account's shares, broadcast via `sendTransaction`, persist, and
/// return the Transaction row.
///
/// Both signing paths require approval of a nonzero Token-2022 transfer fee.
fn sign_and_send_solana(
    env: &Env,
    tx: &Value,
    params: &Value,
    account: &crate::models::account::Account,
    net: &crate::models::network::Network,
    rpc: &str,
) -> ApiResult {
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("transfer");
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    let built = crate::rt::block_on(super::solana_build::build_unsigned(env, account, net, rpc, tx))?;
    built.require_reviewed_fee(tx)?;

    let unlock = unlock_from_params(params)?;
    let sig = crate::models::wallet::sign_ed25519_for_account(env, account, &unlock, &built.message)
        .map_err(ApiError::internal)?;
    let raw = crate::solana::assemble_tx(&built.message, &sig);
    let tx_b58 = bs58::encode(&raw).into_string();
    let hash = crate::rpc::call(rpc, "sendTransaction", json!([tx_b58, { "encoding": "base58" }]))
        .map_err(ApiError::internal)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| ApiError::new(502, "sendTransaction did not return a signature"))?;

    let record = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: typ.to_string(),
        asset: asset.to_string(),
        from: account.address.clone(),
        to: built.to.clone(),
        gas: 0,
        gas_price: String::new(),
        max_fee_per_gas: String::new(),
        max_priority_fee_per_gas: String::new(),
        fee: Some(crate::Amount::new_raw(BigInt::from(built.fee_lamports), 9)),
        nonce: 0,
        format: String::new(),
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        hash: hash.clone(),
        url: net.transaction_url(&hash),
        network: if net.id.is_empty() { net.key_prefix() } else { net.id.clone() },
        // SPL amounts persist in the token's own base units/decimals; on MAX the
        // resolved concrete lamports (Go rewrites tx.Amount in place) rather
        // than the {"v":"MAX"} sentinel; otherwise the caller's amount verbatim.
        amount: if built.token.is_some() || built.amount_was_max {
            Some(crate::Amount::new_raw(BigInt::from(built.amount), built.decimals))
        } else {
            tx_amount_field(tx.get("amount"))
        },
        value: None,
        data: String::new(),
        created: crate::now_rfc3339(),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    };
    let mut receipt = broadcast_receipt(env, &record, None);
    built.add_spl_fields(&mut receipt);
    Ok(receipt)
}

/// Bitcoin `Transaction:signAndSend` (Go `buildBitcoinTx` + `broadcastBitcoinTx`,
/// native transfer): auto-discover + select UTXOs for the account xpub, build and
/// DKLs-sign each input, broadcast via `sendrawtransaction`, persist, and return
/// the Transaction row. Reuses `crate::bitcoin::build_and_sign_auto` (the same
/// builder `Account:signAndSendTransaction` uses). Fee rate comes from
/// `bitcoinFeeRate` when pinned, else `estimatesmartfee` against a target derived
/// from `priorityLevel`.
fn sign_and_send_bitcoin(
    env: &Env,
    tx: &Value,
    params: &Value,
    account: &crate::models::account::Account,
    net: &crate::models::network::Network,
    rpc: &str,
) -> ApiResult {
    let to = tx
        .get("to")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, "recipient (to) is required for bitcoin_transfer"))?;
    let sats_bi = amount_bigint(tx.get("amount"), net.native_decimals())?
        .ok_or_else(|| ApiError::new(400, "amount is required"))?;
    let sats = bigint_to_u64(&sats_bi)
        .ok_or_else(|| ApiError::new(400, "amount exceeds representable u64 satoshis"))?;
    let zcash = net.chain_id == crate::zcash::CHAIN_ID;
    // Zcash pays ZIP-317's fee, which no rate enters.
    let fee_rate = if zcash { 0 } else { bitcoin_fee_rate(rpc, tx) };

    let unlock = unlock_from_params(params)?;
    let control = super::account::coin_control(tx)?;
    let bad = |e: crate::Error| ApiError::new(400, e.to_string());
    let all = crate::bitcoin::list_account_utxos(rpc, account, &net.chain_id).map_err(bad)?;
    let raw = if zcash {
        let info = crate::rpc::call(rpc, "getblockchaininfo", json!([])).map_err(|e| ApiError::new(502, e.to_string()))?;
        let zparams = crate::zcash::ZcashParams::from_chain_info(&info).map_err(|e| ApiError::new(502, e.to_string()))?;
        crate::bitcoin::build_and_sign_zcash(env, &account.id, &unlock, to, sats, &all, &control, zparams).map_err(bad)?.0
    } else {
        crate::bitcoin::build_and_sign_controlled_rpc(
            env, &account.id, &unlock, &net.chain_id, to, sats, fee_rate, rpc, &all, &control,
        )
        .map_err(bad)?
    };
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let hash = crate::rpc::call(rpc, "sendrawtransaction", json!([hex]))
        .map_err(ApiError::internal)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| ApiError::new(502, "sendrawtransaction did not return a txid"))?;

    let record = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: tx.get("type").and_then(Value::as_str).unwrap_or("bitcoin_transfer").to_string(),
        asset: tx.get("asset").and_then(Value::as_str).unwrap_or("").to_string(),
        from: account.address.clone(),
        to: to.to_string(),
        gas: 0,
        gas_price: String::new(),
        max_fee_per_gas: String::new(),
        max_priority_fee_per_gas: String::new(),
        // buildBitcoinTx computes the exact fee from coin selection; the auto
        // builder doesn't surface it, so leave it unset rather than guess.
        fee: None,
        nonce: 0,
        format: String::new(),
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        hash: hash.clone(),
        url: net.transaction_url(&hash),
        network: if net.id.is_empty() { net.key_prefix() } else { net.id.clone() },
        amount: tx_amount_field(tx.get("amount")),
        value: None,
        data: String::new(),
        created: crate::now_rfc3339(),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    };
    Ok(broadcast_receipt(env, &record, None))
}

/// The transfer a Tron `Transaction:signAndSend` describes, and its amount:
/// TRX, or TRC-20 when the asset resolves to a registered token. MAX resolves
/// for TRX to the balance less the bandwidth and new-account fees.
fn tron_transfer_of(
    env: &Env,
    tx: &Value,
    account: &crate::models::account::Account,
    net: &crate::models::network::Network,
    rpc: &str,
) -> Result<(crate::tron::Transfer, crate::Amount), ApiError> {
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    let to = tx
        .get("to")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, "to is required"))?;
    let amount_is_max = tx
        .get("amount")
        .and_then(|v| serde_json::from_value::<crate::Amount>(v.clone()).ok())
        .map(|a| a.is_max())
        .unwrap_or(false);

    let token = resolve_token_asset(env, net, asset)?;
    let (transfer, amount) = match &token {
        Some(token) => {
            if token.kind != "trc20" {
                return Err(ApiError::new(400, format!("token type {} cannot be sent on tron", token.kind)));
            }
            if amount_is_max {
                return Err(ApiError::new(400, "MAX amount is not supported for TRC-20 sends"));
            }
            let units = amount_bigint(tx.get("amount"), token.decimals)?.ok_or_else(|| ApiError::new(400, "amount is required"))?;
            let amount: u128 = units.to_string().parse().map_err(|_| ApiError::new(400, "amount out of range"))?;
            let fee_limit = tx.get("feeLimit").and_then(Value::as_u64).filter(|l| *l > 0).unwrap_or(crate::tron::DEFAULT_TRC20_FEE_LIMIT);
            let transfer = crate::tron::Transfer::Trc20 { contract: token.address.clone(), to: to.to_owned(), amount, fee_limit };
            (transfer, crate::Amount::new_raw(units, token.decimals))
        }
        None => {
            let sun = if amount_is_max {
                let (_, _, max) = crate::tron::max_sendable(rpc, &account.address, to)
                    .map_err(|e| ApiError::new(400, format!("cannot resolve MAX amount: {e}")))?;
                if max == 0 {
                    return Err(ApiError::new(400, "balance does not cover the transfer fees"));
                }
                max
            } else {
                let units = amount_bigint(tx.get("amount"), crate::tron::TRX_DECIMALS)?.ok_or_else(|| ApiError::new(400, "amount is required"))?;
                bigint_to_u64(&units).ok_or_else(|| ApiError::new(400, "amount exceeds representable u64 sun"))?
            };
            let transfer = crate::tron::Transfer::Trx { to: to.to_owned(), amount: sun };
            (transfer, crate::Amount::new_raw(BigInt::from(sun), crate::tron::TRX_DECIMALS))
        }
    };
    Ok((transfer, amount))
}

/// Tron `Transaction:signAndSend`: a TRX transfer, or a TRC-20 transfer when
/// the asset resolves to a registered token (the same resolution as Solana's
/// SPL routing). The amount is in base units (sun / token units); MAX resolves
/// for TRX to the balance less the bandwidth and new-account fees. `feeLimit`
/// (sun) caps a TRC-20 transfer's energy burn. Built and signed locally,
/// anchored on the node's current block, broadcast via `broadcasthex`.
fn sign_and_send_tron(
    env: &Env,
    tx: &Value,
    params: &Value,
    account: &crate::models::account::Account,
    net: &crate::models::network::Network,
    rpc: &str,
) -> ApiResult {
    let typ = tx.get("type").and_then(Value::as_str).unwrap_or("transfer");
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    let (transfer, amount) = tron_transfer_of(env, tx, account, net, rpc)?;
    let to = match &transfer {
        crate::tron::Transfer::Trx { to, .. } | crate::tron::Transfer::Trc20 { to, .. } => to.as_str(),
    };

    let unlock = unlock_from_params(params)?;
    let (hash, raw) = crate::tron::send(env, account, &unlock, rpc, &transfer).map_err(|e| ApiError::new(400, e.to_string()))?;

    let record = crate::models::transaction::Transaction {
        id: xuid::Xuid::new("tx").to_string(),
        kind: typ.to_string(),
        asset: asset.to_string(),
        from: account.address.clone(),
        to: to.to_string(),
        gas: 0,
        gas_price: String::new(),
        max_fee_per_gas: String::new(),
        max_priority_fee_per_gas: String::new(),
        // Bandwidth/energy are settled by the network after the fact; the
        // receipt (gettransactioninfobyid) carries the real fee.
        fee: None,
        nonce: 0,
        format: String::new(),
        raw: base64::engine::general_purpose::STANDARD.encode(&raw),
        hash: hash.clone(),
        url: net.transaction_url(&hash),
        network: if net.id.is_empty() { net.key_prefix() } else { net.id.clone() },
        amount: Some(amount),
        value: None,
        data: String::new(),
        created: crate::now_rfc3339(),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    };
    Ok(broadcast_receipt(env, &record, None))
}

/// The unlock credentials (id, key) from the request `Keys` descriptors, keeping
/// the Password/StoreKey/Plain kinds the signers understand. Errors when none
/// are usable — every sign path needs at least one.
fn unlock_from_params(params: &Value) -> Result<Vec<(String, String)>, ApiError> {
    let keys: Vec<KeyDescription> = params
        .get("Keys")
        .and_then(|k| serde_json::from_value(k.clone()).ok())
        .unwrap_or_default();
    let unlock: Vec<(String, String)> = keys
        .iter()
        .filter(|k| matches!(k.kind.as_str(), "Password" | "StoreKey" | "Plain"))
        .map(|k| (k.id.clone(), k.key.clone()))
        .collect();
    if unlock.is_empty() {
        return Err(ApiError::new(400, "Keys are required to sign"));
    }
    Ok(unlock)
}

/// The persisted `amount` field: the caller's Amount object verbatim when it
/// deserializes ({v,e,f}), else the significand at 0 decimals (matching the EVM
/// path's fallback for a bare decimal string).
fn tx_amount_field(v: Option<&Value>) -> Option<crate::Amount> {
    let v = v?;
    if let Ok(a) = serde_json::from_value::<crate::Amount>(v.clone()) {
        return Some(a);
    }
    amount_bigint(Some(v), 0).ok().flatten().map(|b| crate::Amount::new_raw(b, 0))
}

/// The bitcoin fee rate in sat/vB (see [`super::simulate::bitcoin_fee_rate`]).
fn bitcoin_fee_rate(rpc: &str, tx: &Value) -> u64 {
    crate::rt::block_on(super::simulate::bitcoin_fee_rate(rpc, tx))
}

/// Parse a `BigInt` into `u64`, `None` when negative or out of range.
fn bigint_to_u64(b: &BigInt) -> Option<u64> {
    b.to_string().parse::<u64>().ok()
}

/// The gas fee (gas × price) as a wei Amount, best-effort.
fn value_fee(gas: u64, price_dec: &str) -> Option<crate::Amount> {
    let price = BigInt::parse_bytes(price_dec.as_bytes(), 10)?;
    Some(crate::Amount::new_raw(BigInt::from(gas) * price, 0))
}

/// Call an RPC returning a 0x-hex quantity and parse it as u64.
fn rpc_hex_u64(rpc: &str, method: &str, params: Value) -> Result<u64, ApiError> {
    let out = crate::rpc::call(rpc, method, params).map_err(ApiError::internal)?;
    let hex = out.as_str().ok_or_else(|| ApiError::new(502, format!("{method}: not a string")))?;
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    u64::from_str_radix(hex, 16).map_err(|_| ApiError::new(502, format!("{method}: bad hex {hex}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_only_the_history_write() {
        let mut attempts = 0;
        let receipt = json!({"hash":"0xabc"});
        let saved = record_after_broadcast(receipt.clone(), |_| {
            attempts += 1;
            if attempts == 1 { Err(()) } else { Ok(()) }
        });
        assert_eq!(attempts, 2);
        assert_eq!(saved, receipt);
        let failed = record_after_broadcast(receipt, |_| {
            attempts += 1;
            Err("private database error")
        });
        assert_eq!(attempts, 4);
        assert_eq!(failed["hash"], "0xabc");
        assert!(failed["persistenceWarning"].is_string());
        assert!(!failed.to_string().contains("private database error"));
    }

    // Audit M5: one derivation of (to, value, data) for signing and simulation.
    #[test]
    fn evm_call_value_and_data_rules() {
        let v = |tx: Value| evm_call(&tx, 18).map(|c| (c.value.to_string(), c.data.clone()));
        assert_eq!(v(json!({ "amount": { "v": "1000", "e": 0 } })).unwrap().0, "1000");
        assert_eq!(v(json!({ "value": "7", "amount": "1000" })).unwrap().0, "7");
        assert_eq!(v(json!({ "value": { "v": "0" }, "amount": "1000" })).unwrap().0, "0");
        assert_eq!(v(json!({})).unwrap().0, "0");
        // erc20_transfer: value 0 whatever amount says, and calldata is required.
        let data = "0xA9059CBB00";
        assert_eq!(
            v(json!({ "type": "erc20_transfer", "amount": "1000", "value": "5", "data": data })).unwrap(),
            ("0".to_string(), vec![0xa9, 0x05, 0x9c, 0xbb, 0x00])
        );
        assert!(v(json!({ "type": "erc20_transfer", "amount": "1000" })).is_err());
        assert!(v(json!({ "data": "a9059cbb" })).is_err(), "data needs its 0x prefix");
        assert!(v(json!({ "value": "-1" })).is_err());
    }

    // Audit L1: calldata that isn't hex is an error, not a slicing panic.
    #[test]
    fn decode_hex_refuses_non_hex() {
        assert_eq!(decode_hex("0aFF").ok(), Some(vec![0x0a, 0xff]));
        for bad in ["\u{e9}\u{e9}", "a\u{e9}b", "+f", "zz", "abc"] {
            assert!(decode_hex(bad).is_err(), "{bad:?}");
        }
        assert!(evm_call(&json!({ "data": "0x\u{e9}\u{e9}" }), 18).is_err());
    }

    // An Amount {v,e} is v × 10^-e: what is signed is that value in base
    // units of the asset, never the bare significand (1 ETH at e=21 must not
    // be signed as 1000 ETH). e 0 / a bare string stay base units.
    #[test]
    fn amounts_are_rescaled_to_the_asset_decimals() {
        let wei = |amount: Value| evm_call(&json!({ "amount": amount }), 18).map(|c| c.value.to_string());
        let eth = "1000000000000000000";
        assert_eq!(wei(json!({ "v": "1000000000000000000000", "e": 21 })).unwrap(), eth);
        assert_eq!(wei(json!({ "v": eth, "e": 18 })).unwrap(), eth);
        assert_eq!(wei(json!({ "v": "15", "e": 1 })).unwrap(), "1500000000000000000");
        assert_eq!(wei(json!({ "v": "1000", "e": 0 })).unwrap(), "1000");
        assert_eq!(wei(json!("1000")).unwrap(), "1000");
        // Digits below 1 wei cannot be signed: refused, not rounded.
        assert!(wei(json!({ "v": "1000000000000000000001", "e": 21 })).is_err());
        assert!(wei(json!({ "v": "1", "e": 256 })).is_err());
        // value, as well as amount.
        let v = evm_call(&json!({ "value": { "v": "2", "e": 1 } }), 18).unwrap().value;
        assert_eq!(v.to_string(), "200000000000000000");
        // Other decimals (tokens, BTC, SOL...).
        assert_eq!(amount_bigint(Some(&json!({ "v": "150", "e": 2 })), 8).unwrap().unwrap().to_string(), "150000000");
        assert_eq!(amount_bigint(Some(&json!({ "v": "1500000", "e": 6 })), 6).unwrap().unwrap().to_string(), "1500000");
        assert_eq!(amount_bigint(Some(&json!({ "v": "MAX", "e": 9 })), 9).unwrap(), None);
    }
}
