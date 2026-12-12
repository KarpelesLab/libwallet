//! The online half: coins, previous transactions and fee estimates asked of
//! a node, and the broadcast. Async over `crate::rpc::call_async`, the same
//! transport `Account:utxos` uses, so it runs natively and in the browser.
//! The node URL is the caller's (the network's resolved RPC endpoint).
//!
//! Offline, the caller supplies all of this instead: the coins as
//! `PlanRequest.UTXOs`, the previous transactions as `PrevTxs`, a `FeeRate`.
//!
//! Each address is looked up on its own (`modchain_assets [address]`), so
//! the node sees which addresses are asked about together, in one session:
//! the privacy cost of any online wallet. Ask through a node you trust.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::plan::{Coin, Plan};
use super::{chain, err, hex, parse_txo, ScriptType};
use crate::bitcoin::PrevTxs;
use crate::Result;

/// An address of a held key to list the coins of. `script` is how the key
/// locks it (found from the address at planning time when left out).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Watch {
    pub address: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptType>,
}

/// The unspent coins of `watch`'s addresses, as `PlanRequest.UTXOs` entries
/// (each with its key and address), largest first.
pub(crate) async fn list_utxos(url: &str, chain_id: &str, watch: &[Watch]) -> Result<Vec<Coin>> {
    let chain = chain(chain_id)?;
    let mut coins: Vec<Coin> = Vec::new();
    for w in watch {
        chain.output_script(&w.address)?;
        let raw = crate::rpc::call_async(url, "modchain_assets", json!([w.address.trim()])).await?;
        for u in crate::bitcoin::parse_native_utxos(&raw)? {
            let id = parse_txo(&u.txo)?;
            if coins.iter().any(|c| parse_txo(&c.txo).ok() == Some(id)) {
                continue;
            }
            coins.push(Coin {
                txo: u.txo,
                amount_sats: u.amount_sats,
                key: w.key.clone(),
                script: w.script,
                address: Some(w.address.trim().to_owned()),
                script_pubkey: None,
                height: Some(u.height),
                confirmations: None,
                confirmed: None,
                sequence: None,
                sighash: None,
                tap_merkle_root: None,
                prev_tx: None,
                bip32: None,
            });
        }
    }
    coins.sort_by_key(|c| std::cmp::Reverse(c.amount_sats));
    Ok(coins)
}

/// The raw previous transactions `txids` (display hex), from the node. They
/// are checked against their txids where used, never trusted as given.
pub(crate) async fn fetch_prev_txs(url: &str, txids: &[String]) -> Result<PrevTxs> {
    crate::bitcoin::fetch_prev_txs_async(url, txids).await
}

/// Fill in `plan.PrevTxs` for the inputs that need it to be signed (legacy
/// inputs), or with `all`, for every input (a PSBT then carries each input's
/// whole previous transaction, which lets a signer check every amount).
pub(crate) async fn complete_prev_txs(url: &str, plan: &mut Plan, all: bool) -> Result<()> {
    let r = plan.resolve()?;
    let mut missing: Vec<String> = Vec::new();
    for i in &r.inputs {
        let id = hex(&i.txid);
        if (all || r.chain.needs_prev_tx(i.script)) && !plan.prev_txs.contains_key(&id) && !missing.contains(&id) {
            missing.push(id);
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let fetched = fetch_prev_txs(url, &missing).await?;
    for (txid, raw) in &fetched {
        plan.prev_txs.insert(txid.clone(), hex(raw));
    }
    // Refuse at once a node that answers with the wrong transaction.
    for i in &r.inputs {
        if fetched.contains_key(&hex(&i.txid)) {
            crate::bitcoin::check_prev_output(&fetched, &i.txid, i.vout, i.amount, &i.script_pubkey)?;
        }
    }
    Ok(())
}

/// The confirmation target (blocks) of a priority, as the account sends use:
/// `low` 144, `medium` 6 (the default), `high` 2.
pub(crate) fn target_blocks(priority: Option<&str>) -> u32 {
    match priority.map(|p| p.trim().to_ascii_lowercase()).as_deref() {
        Some("low") => 144,
        Some("high") => 2,
        _ => 6,
    }
}

/// The node's fee estimate for confirmation within `target` blocks, in
/// sat/vB (to the thousandth, at least 1): `estimatesmartfee`, falling back
/// to `estimatefee`.
pub(crate) async fn estimate_fee_rate(url: &str, target: u32) -> Result<f64> {
    let per_kvb = match crate::rpc::call_async(url, "estimatesmartfee", json!([target])).await {
        Ok(reply) => reply.get("feerate").cloned().unwrap_or(serde_json::Value::Null),
        Err(_) => crate::rpc::call_async(url, "estimatefee", json!([])).await?,
    };
    fee_rate_from_reply(&per_kvb)
}

/// sat/vB from a BTC/kvB estimate.
pub(crate) fn fee_rate_from_reply(per_kvb: &serde_json::Value) -> Result<f64> {
    let sats_per_kvb = crate::bitcoin::parse_btc_amount(per_kvb).ok().filter(|r| *r > 0).ok_or_else(|| err("the node has no fee estimate; give a FeeRate"))?;
    Ok(((sats_per_kvb as f64) / 1000.0).max(1.0))
}

/// Broadcast a signed transaction; returns the txid the node reports.
pub(crate) async fn broadcast(url: &str, raw: &[u8]) -> Result<String> {
    let reply = crate::rpc::call_async(url, "sendrawtransaction", json!([hex(raw)])).await?;
    reply.as_str().map(str::to_owned).ok_or_else(|| err("sendrawtransaction: no txid in the reply"))
}
