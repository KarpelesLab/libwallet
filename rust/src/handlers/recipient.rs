//! Recipient checks (see `crate::recipient`):
//!
//! - `Recipient:check` {Address, Chain? | Network?, Account?} → contact /
//!   own account / past sends / first time / lookalikes / denylisted, plus the
//!   same `warnings` `Transaction:simulate` reports.
//! - `Recipient:setDenylist` {Addresses: [address | {Address, Label}], Append?}
//!   → {count}: replace (or extend) the host's list of known-malicious
//!   addresses, stored in the DB config table.
//! - `Recipient:denylist` → {count}.
//!
//! The chain is `Chain` (evm/ethereum, bitcoin, solana, tron), else the kind of
//! `Network`, else the kind of `Account`, else guessed from the address.

use serde_json::{json, Value};

use crate::recipient::{self, Chain};
use crate::Env;

use super::{ApiError, ApiResult};

fn str_param<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

pub fn check(env: &Env, params: &Value) -> ApiResult {
    let address = str_param(params, "Address").ok_or_else(|| ApiError::new(400, "Address required"))?;
    let account = match str_param(params, "Account") {
        Some(a) => Some(
            crate::models::account::find(env, a)
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(404, format!("account {a} not found")))?,
        ),
        None => None,
    };
    let chain = if let Some(c) = str_param(params, "Chain") {
        Chain::parse(c).ok_or_else(|| ApiError::new(400, format!("unsupported chain {c:?}")))?
    } else if let Some(n) = str_param(params, "Network") {
        let id = super::network_ref(env, n);
        let net = crate::models::network::fetch(env, &id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::new(404, format!("network {n} not found")))?;
        Chain::parse(&net.kind).ok_or_else(|| ApiError::new(400, format!("recipient checks do not support {} networks", net.kind)))?
    } else if let Some(a) = &account {
        Chain::parse(&a.kind).ok_or_else(|| ApiError::new(400, format!("recipient checks do not support {} accounts", a.kind)))?
    } else {
        Chain::detect(address).ok_or_else(|| ApiError::new(400, "cannot tell the chain of this address; pass Chain"))?
    };
    if let Some(a) = &account {
        if a.kind != chain.account_kind() {
            return Err(ApiError::new(400, format!("account {} is {}, not {}", a.id, a.kind, chain.as_str())));
        }
    }
    let input = recipient::CheckInput { chain, address, account: account.as_ref() };
    recipient::check(env, &input).map_err(|e| match e {
        crate::Error::Env(m) => ApiError::new(400, m),
        other => ApiError::internal(other),
    })
}

pub fn set_denylist(env: &Env, params: &Value) -> ApiResult {
    let items = params
        .get("Addresses")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::new(400, "Addresses (array) required"))?;
    let append = params.get("Append").and_then(Value::as_bool).unwrap_or(false);
    let count = recipient::set_denylist(env, items, append).map_err(|e| ApiError::new(400, e.to_string()))?;
    Ok(json!({ "count": count }))
}

pub fn denylist(env: &Env) -> ApiResult {
    Ok(json!({ "count": recipient::denylist_len(env).map_err(ApiError::internal)? }))
}

/// `Transaction:simulate` hook: append the recipient warnings for the tx's
/// payee to `out["warnings"]`. Best-effort — a tx without a recognisable
/// payee, or any lookup error, adds nothing and never fails the simulation.
pub(crate) fn add_simulate_warnings(env: &Env, params: &Value, out: &mut Value) {
    let tx = params.get("Transaction").unwrap_or(params);
    let np = super::simulate::with_tx_network(env, params, tx);
    let Some(chain) = super::simulate::tx_chain(env, &np, tx).ok().and_then(Chain::parse) else { return };
    let to = tx.get("to").and_then(Value::as_str).unwrap_or("");
    let data = tx.get("data").and_then(Value::as_str).unwrap_or("");
    let Some(payee) = recipient::tx_recipient(chain, to, data) else { return };
    let account = tx
        .get("from")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .and_then(|f| crate::models::account::find(env, f).ok().flatten())
        .filter(|a| a.kind == chain.account_kind());
    let input = recipient::CheckInput { chain, address: &payee, account: account.as_ref() };
    let Ok(result) = recipient::check(env, &input) else { return };
    let new = recipient::warnings(&result);
    if new.is_empty() || !out.is_object() {
        return;
    }
    match out.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(w) => w.extend(new),
        None => out["warnings"] = json!(new),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = "0x1a2b3c4d5e6f708192a3b4c5d6e7f80912ab9f8e";
    // Same first 4 / last 4 of the body, different middle.
    const FAKE: &str = "0x1a2b00000000000000000000000000000000f8e9";
    const FAKE44: &str = "0x1a2b000000000000000000000000000000009f8e";

    fn contact(env: &Env, name: &str, addr: &str, kind: &str) {
        crate::models::contact::create(
            env,
            crate::models::contact::Contact {
                id: String::new(),
                name: name.into(),
                address: addr.into(),
                kind: kind.into(),
                flags: vec![],
                memo: String::new(),
                created: String::new(),
                updated: String::new(),
            },
        )
        .unwrap();
    }

    fn test_env() -> Env {
        let env = Env::init_memory().unwrap();
        super::super::init_models(&env).unwrap();
        env
    }

    fn codes(v: &Value) -> Vec<String> {
        v["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].as_str().unwrap().to_owned()).collect()).unwrap_or_default()
    }

    #[test]
    fn contact_lookalike_and_first_time() {
        let env = test_env();
        contact(&env, "Alice", "0x1A2B3C4D5E6F708192A3B4C5D6E7F80912AB9F8E", "ethereum");

        // The contact itself (any case): known, not first time, no lookalike.
        let out = check(&env, &json!({ "Address": REAL, "Chain": "evm" })).unwrap();
        assert_eq!(out["isContact"], true);
        assert_eq!(out["contact"]["name"], "Alice");
        assert_eq!(out["firstTime"], false);
        assert_eq!(out["lookalikes"], json!([]));
        assert!(codes(&out).is_empty());

        // A 4+4 lookalike of the contact: flagged, and first time.
        let out = check(&env, &json!({ "Address": FAKE44 })).unwrap();
        assert_eq!(out["chain"], "evm");
        assert_eq!(out["isContact"], false);
        assert_eq!(out["firstTime"], true);
        assert_eq!(out["lookalikes"][0]["source"], "contact");
        assert_eq!(out["lookalikes"][0]["name"], "Alice");
        assert_eq!(out["lookalikes"][0]["prefixMatch"], 4);
        assert_eq!(out["lookalikes"][0]["suffixMatch"], 4);
        assert_eq!(codes(&out), ["recipient_lookalike", "recipient_first_time"]);

        // Last 4 shifted by one: only a 4+0 match — not flagged.
        let out = check(&env, &json!({ "Address": FAKE, "Chain": "ethereum" })).unwrap();
        assert_eq!(out["lookalikes"], json!([]));
        assert_eq!(codes(&out), ["recipient_first_time"]);

        // A Solana contact never matches an EVM check.
        let out = check(&env, &json!({ "Address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM" })).unwrap();
        assert_eq!(out["chain"], "solana");
        assert_eq!(out["firstTime"], true);
    }

    #[test]
    fn past_sends_count_and_lookalike() {
        let env = test_env();
        let acct = crate::models::account::create_view(&env, "Main", "ethereum", "0x00000000000000000000000000000000000000aa").unwrap();
        let net = super::super::network_for_kind(&env, &json!({}), "evm").unwrap();
        let tx = |to: &str, data: &str, from: &str| crate::models::transaction::Transaction {
            id: xuid::Xuid::new("tx").to_string(),
            kind: "transfer".into(),
            from: from.into(),
            to: to.into(),
            data: data.into(),
            network: net.id.clone(),
            created: crate::now_rfc3339(),
            ..Default::default()
        };
        crate::models::transaction::persist(&env, &tx(REAL, "", &acct.address)).unwrap();
        // An ERC-20 transfer: the payee is in the calldata, not `to`.
        let data = format!("0xa9059cbb000000000000000000000000{}{}", &REAL[2..], "0".repeat(63) + "1");
        crate::models::transaction::persist(&env, &tx("0xdac17f958d2ee523a2206206994597c13d831ec7", &data, &acct.address)).unwrap();
        // Incoming from the poisoner: not a send of ours, so FAKE stays unknown.
        crate::models::transaction::persist(&env, &tx(&acct.address, "", FAKE44)).unwrap();

        let out = check(&env, &json!({ "Address": REAL, "Account": acct.id })).unwrap();
        assert_eq!(out["sentCount"], 2);
        assert_eq!(out["sentBefore"], true);
        assert_eq!(out["firstTime"], false);
        assert!(out["lastSent"].is_string());

        let out = check(&env, &json!({ "Address": FAKE44, "Chain": "evm" })).unwrap();
        assert_eq!(out["sentCount"], 0);
        assert_eq!(out["firstTime"], true);
        assert_eq!(out["lookalikes"][0]["source"], "sent");
        assert_eq!(out["lookalikes"][0]["address"], REAL);

        // Our own account counts as known; a lookalike of it is flagged.
        let own = check(&env, &json!({ "Address": acct.address, "Chain": "evm" })).unwrap();
        assert_eq!(own["isOwnAccount"], true);
        assert_eq!(own["firstTime"], false);

        // Account of another chain: refused.
        let sol = crate::models::account::create_view(&env, "S", "solana", "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM").unwrap();
        assert_eq!(check(&env, &json!({ "Address": REAL, "Chain": "evm", "Account": sol.id })).unwrap_err().code, 400);
    }

    #[test]
    fn denylist_replace_append_and_match() {
        let env = test_env();
        assert_eq!(denylist(&env).unwrap()["count"], 0);
        let r = set_denylist(&env, &json!({ "Addresses": [REAL.to_ascii_uppercase().replacen("0X", "0x", 1), { "Address": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "Label": "drainer" }] })).unwrap();
        assert_eq!(r["count"], 2);

        let out = check(&env, &json!({ "Address": REAL })).unwrap();
        assert_eq!(out["denylisted"], true);
        assert_eq!(codes(&out)[0], "recipient_denylisted");
        assert_eq!(out["warnings"][0]["severity"], "block");
        let out = check(&env, &json!({ "Address": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "Chain": "tron" })).unwrap();
        assert_eq!(out["denylisted"], true);
        assert_eq!(out["denylistLabel"], "drainer");
        assert_eq!(check(&env, &json!({ "Address": FAKE44 })).unwrap()["denylisted"], false);

        // Append keeps the old entries; a plain set replaces them.
        assert_eq!(set_denylist(&env, &json!({ "Addresses": [FAKE44], "Append": true })).unwrap()["count"], 3);
        assert_eq!(set_denylist(&env, &json!({ "Addresses": [FAKE44] })).unwrap()["count"], 1);
        assert_eq!(check(&env, &json!({ "Address": REAL })).unwrap()["denylisted"], false);
        assert_eq!(set_denylist(&env, &json!({ "Addresses": [] })).unwrap()["count"], 0);
        assert_eq!(set_denylist(&env, &json!({ "Addresses": [1] })).unwrap_err().code, 400);
        assert_eq!(set_denylist(&env, &json!({})).unwrap_err().code, 400);
    }

    #[test]
    fn bad_input_is_refused() {
        let env = test_env();
        assert_eq!(check(&env, &json!({})).unwrap_err().code, 400);
        assert_eq!(check(&env, &json!({ "Address": "nope" })).unwrap_err().code, 400);
        assert_eq!(check(&env, &json!({ "Address": "0x12", "Chain": "evm" })).unwrap_err().code, 400);
        assert_eq!(check(&env, &json!({ "Address": REAL, "Chain": "dogeverse" })).unwrap_err().code, 400);
        assert_eq!(check(&env, &json!({ "Address": REAL, "Account": "acct-missing" })).unwrap_err().code, 404);
    }

    #[test]
    fn simulate_hook_appends_recipient_warnings() {
        let env = test_env();
        contact(&env, "Alice", REAL, "ethereum");
        set_denylist(&env, &json!({ "Addresses": [FAKE44] })).unwrap();
        let params = json!({ "Transaction": { "type": "evm", "to": FAKE44, "value": "1" } });
        let mut out = json!({ "warnings": [{ "code": "recipient_is_contract", "severity": "warn" }] });
        add_simulate_warnings(&env, &params, &mut out);
        assert_eq!(
            codes(&out),
            ["recipient_is_contract", "recipient_denylisted", "recipient_lookalike", "recipient_first_time"]
        );
        // A known recipient adds nothing; no `warnings` key is created.
        let mut out = json!({ "chain": "evm" });
        add_simulate_warnings(&env, &json!({ "Transaction": { "type": "evm", "to": REAL } }), &mut out);
        assert!(out.get("warnings").is_none());
        // A contract call that is not a transfer has no payee to check.
        let mut out = json!({});
        add_simulate_warnings(&env, &json!({ "Transaction": { "type": "evm", "to": FAKE44, "data": "0x095ea7b3" } }), &mut out);
        assert!(out.get("warnings").is_none());
    }
}
