//! Counterparty asset-transfer composition (`create_send`) for the Mpurse
//! (Monacoin) web3 provider.
//!
//! NOT WIRED UP: `mpurse_sendAsset` refuses with 4200 before calling this (see
//! `handlers::web3::mpurse_send_asset`), as Go's build answered "not
//! implemented". The unsigned transaction a Counterparty server returns
//! carries the asset, quantity and recipient in an ARC4-obfuscated OP_RETURN
//! the wallet does not decode, so it could not show the user what they would
//! be signing. The helper stays as a public building block.
//!
//! CAVEAT: the endpoint and its exact request/response contract are NOT
//! exercised against a live Counterparty node anywhere in this repo. `create_send`
//! targets the standard counterparty-lib API shape and MUST be validated against
//! the target server (endpoint, auth, quantity/divisibility semantics) before
//! production use. The endpoint is configurable per call.

use serde_json::{json, Value};

use crate::{Error, Result};

/// Default Monacoin Counterparty (Monaparty) compose endpoint used when the
/// caller does not pass an explicit `CounterpartyRPC` override. Documented, not
/// verified — see the module caveat.
pub const DEFAULT_MONACOIN_COUNTERPARTY_URL: &str = "https://wallet.monaparty.me/_api";

/// Convert a display amount into the integer quantity used by [`create_send`].
/// Use the decimal text as entered and the asset's verified divisibility.
/// For example, `display_quantity("114.114", true)` returns 11,411,400,000.
/// Monaparty stores quantities in signed 64-bit integers.
pub fn display_quantity(amount: &str, divisible: bool) -> Result<u64> {
    let invalid = || Error::Env("expected a positive display amount with at most eight decimal places".into());
    let (whole, fraction) = match amount.split_once('.') {
        Some((_, "")) => return Err(invalid()),
        Some(parts) => parts,
        None => (amount, ""),
    };
    if whole.is_empty() || fraction.len() > 8 || !whole.bytes().chain(fraction.bytes()).all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    if !divisible && !fraction.bytes().all(|b| b == b'0') {
        return Err(Error::Env("an indivisible asset requires a whole amount".into()));
    }
    let overflow = || Error::Env("quantity exceeds the Monaparty limit".into());
    let mut quantity = whole.parse::<u64>().map_err(|_| overflow())?;
    if divisible {
        // Both parts have already been checked as plain decimal digits.
        let units = fraction.bytes().fold(0u64, |sum, digit| 10 * sum + u64::from(digit - b'0'));
        let units = units * 10u64.pow(8 - fraction.len() as u32);
        quantity = quantity.checked_mul(100_000_000).and_then(|q| q.checked_add(units)).ok_or_else(overflow)?;
    }
    if quantity == 0 {
        return Err(invalid());
    }
    if quantity > i64::MAX as u64 {
        return Err(overflow());
    }
    Ok(quantity)
}

/// Compose an unsigned Counterparty `send` transaction, returning its raw hex.
///
/// `quantity` is the asset's integer base units — Counterparty quantities are
/// integers, and divisible assets carry 8 implied decimals, so the caller is
/// responsible for scaling a human amount with [`display_quantity`]. `memo` is optional;
/// `memo_is_hex` selects hex vs. text interpretation of the memo.
pub fn create_send(
    api_url: &str,
    source: &str,
    destination: &str,
    asset: &str,
    quantity: u64,
    memo: Option<&str>,
    memo_is_hex: bool,
) -> Result<String> {
    if quantity == 0 || quantity > i64::MAX as u64 {
        return Err(Error::Env("create_send: quantity must be between 1 and 2^63 - 1".into()));
    }
    let mut params = json!({
        "source": source,
        "destination": destination,
        "asset": asset,
        "quantity": quantity,
        // Spend unconfirmed change so a rapid second send from the same address
        // doesn't fail for lack of confirmed inputs (Counterparty default off).
        "allow_unconfirmed_inputs": true,
    });
    if let Some(m) = memo.filter(|s| !s.is_empty()) {
        params["memo"] = Value::String(m.to_owned());
        params["memo_is_hex"] = Value::Bool(memo_is_hex);
    }

    let result = crate::rpc::call(api_url, "create_send", params)?;
    extract_tx_hex(&result)
}

/// Pull the unsigned tx hex out of a `create_send` result. counterparty-lib
/// returns the hex string directly; some deployments wrap it in an object under
/// `tx_hex` / `rawtransaction` / `raw_transaction`.
fn extract_tx_hex(result: &Value) -> Result<String> {
    match result {
        Value::String(s) if !s.is_empty() => Ok(s.clone()),
        Value::Object(_) => result
            .get("tx_hex")
            .or_else(|| result.get("rawtransaction"))
            .or_else(|| result.get("raw_transaction"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| Error::Env(format!("create_send: no tx hex in result {result}"))),
        _ => Err(Error::Env(format!(
            "create_send: unexpected result {result}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_hex_from_string() {
        assert_eq!(extract_tx_hex(&json!("0100abcd")).unwrap(), "0100abcd");
    }

    #[test]
    fn extract_hex_from_object_variants() {
        assert_eq!(extract_tx_hex(&json!({ "tx_hex": "aa" })).unwrap(), "aa");
        assert_eq!(
            extract_tx_hex(&json!({ "rawtransaction": "bb" })).unwrap(),
            "bb"
        );
        assert_eq!(
            extract_tx_hex(&json!({ "raw_transaction": "cc" })).unwrap(),
            "cc"
        );
    }

    #[test]
    fn extract_hex_rejects_empty_and_missing() {
        assert!(extract_tx_hex(&json!("")).is_err());
        assert!(extract_tx_hex(&json!({ "nope": 1 })).is_err());
        assert!(extract_tx_hex(&json!(42)).is_err());
    }
}
