//! Exact amount handling: wei quantities and decimal token amounts, as
//! [`U256`] integers. No floating point anywhere: `"1.5"` at 6 decimals is
//! exactly `1500000`, and an amount with more fractional digits than the
//! token has is refused rather than rounded.

use outscript::U256;
use serde_json::Value;

/// A wei (base-unit) quantity: decimal digits, or `0x`-prefixed hex (the
/// JSON-RPC form). Leading zeros are fine; a sign, spaces, a fraction or an
/// exponent are not.
pub(crate) fn parse_quantity(s: &str) -> Result<U256, String> {
    let bad = || format!("{s:?} is not a wei amount (decimal digits or 0x hex)");
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        return U256::from_hex_str(h).map_err(|_| format!("{s:?} does not fit 256 bits"));
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    s.parse::<U256>().map_err(|_| format!("{s:?} does not fit 256 bits"))
}

/// A wei quantity given as JSON: a non-negative integer number, or a string
/// for [`parse_quantity`]. Numbers above 2^53 lose precision in most JSON
/// producers, so large amounts should be strings; a fractional or negative
/// number is refused.
pub(crate) fn quantity_from_json(v: &Value) -> Result<U256, String> {
    match v {
        Value::String(s) => parse_quantity(s),
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| format!("{n} is not a non-negative integer amount")),
        _ => Err(format!("expected an amount, got {v}")),
    }
}

/// A `u64` given as JSON: a number, or a decimal / `0x` hex string.
pub(crate) fn u64_from_json(v: &Value) -> Result<u64, String> {
    match v {
        Value::Number(n) => n.as_u64().ok_or_else(|| format!("{n} is not a non-negative integer")),
        Value::String(s) => parse_quantity(s)?.to_u64().ok_or_else(|| format!("{s:?} does not fit 64 bits")),
        _ => Err(format!("expected an integer, got {v}")),
    }
}

/// `amount` (a decimal like `"1.5"`, `"0.000001"` or `"42"`) scaled by
/// `10^decimals` into base units, exactly. Refused: an empty part (`".5"`,
/// `"1."`), a sign, exponent or separator, more significant fractional
/// digits than `decimals` (trailing zeros beyond them are fine), and a result
/// of 2^256 or more.
pub(crate) fn parse_units(amount: &str, decimals: u8) -> Result<U256, String> {
    let bad = || format!("{amount:?} is not a decimal amount");
    let (int, frac) = match amount.split_once('.') {
        Some((i, f)) => (i, f),
        None => (amount, ""),
    };
    let digits_only = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if int.is_empty() || !digits_only(int) || !digits_only(frac) || (amount.contains('.') && frac.is_empty()) {
        return Err(bad());
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() > decimals as usize {
        return Err(format!("{amount:?} has more than {decimals} decimal places"));
    }
    let overflow = || format!("{amount:?} at {decimals} decimals does not fit 256 bits");
    let ten = U256::from(10u8);
    let mut v = U256::ZERO;
    let pad = decimals as usize - frac.len();
    for d in int.bytes().chain(frac.bytes()).chain(std::iter::repeat_n(b'0', pad)) {
        v = v.checked_mul(ten).and_then(|v| v.checked_add(U256::from(d - b'0'))).ok_or_else(overflow)?;
    }
    Ok(v)
}

/// `v` base units as a decimal amount at `decimals`, without trailing zeros
/// (`1500000` at 6 is `"1.5"`, `0` is `"0"`). Exact; inverse of [`parse_units`].
pub(crate) fn format_units(v: U256, decimals: u8) -> String {
    let digits = v.to_string();
    let d = decimals as usize;
    if d == 0 {
        return digits;
    }
    let (int, frac) = if digits.len() > d {
        let (i, f) = digits.split_at(digits.len() - d);
        (i.to_owned(), f.to_owned())
    } else {
        ("0".to_owned(), format!("{}{digits}", "0".repeat(d - digits.len())))
    };
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        int
    } else {
        format!("{int}.{frac}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> U256 {
        s.parse().unwrap()
    }

    #[test]
    fn parse_units_is_exact() {
        assert_eq!(parse_units("1.5", 6).unwrap(), u("1500000"));
        assert_eq!(parse_units("1", 18).unwrap(), u("1000000000000000000"));
        assert_eq!(parse_units("0.000000000000000001", 18).unwrap(), U256::ONE);
        assert_eq!(parse_units("0", 18).unwrap(), U256::ZERO);
        assert_eq!(parse_units("42", 0).unwrap(), u("42"));
        assert_eq!(parse_units("007.10", 2).unwrap(), u("710"));
        // trailing zeros past the precision are not a loss
        assert_eq!(parse_units("1.500000000", 6).unwrap(), u("1500000"));
        assert_eq!(parse_units("2.0", 0).unwrap(), u("2"));
        // the classic float trap: 0.1 + 0.2 style values stay exact
        assert_eq!(parse_units("0.3", 18).unwrap(), u("300000000000000000"));
        assert_eq!(parse_units("123456789.123456789123456789", 18).unwrap(), u("123456789123456789123456789"));
    }

    #[test]
    fn parse_units_refuses_rounding_and_junk() {
        assert!(parse_units("0.0000001", 6).unwrap_err().contains("decimal places"));
        assert!(parse_units("1.5", 0).is_err());
        for bad in ["", ".", ".5", "5.", "-1", "+1", "1e18", "1,5", " 1", "1 ", "0x10", "1.2.3", "１"] {
            assert!(parse_units(bad, 18).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn parse_units_bounds() {
        // 2^256 - 1 at 0 decimals fits, one more does not
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(parse_units(max, 0).unwrap(), U256::MAX);
        assert!(parse_units("115792089237316195423570985008687907853269984665640564039457584007913129639936", 0).is_err());
        // 10^77 fits 256 bits, 10^78 does not
        assert!(parse_units("1", 77).is_ok());
        assert!(parse_units("1", 78).unwrap_err().contains("256 bits"));
        // zero fits at any precision
        assert_eq!(parse_units("0.0", 255).unwrap(), U256::ZERO);
    }

    #[test]
    fn format_units_round_trips() {
        assert_eq!(format_units(u("1500000"), 6), "1.5");
        assert_eq!(format_units(U256::ZERO, 18), "0");
        assert_eq!(format_units(U256::ONE, 18), "0.000000000000000001");
        assert_eq!(format_units(u("1000000000000000000"), 18), "1");
        assert_eq!(format_units(u("42"), 0), "42");
        for (s, d) in [("1.5", 6u8), ("0.000001", 6), ("123456.789", 9), ("7", 2)] {
            assert_eq!(format_units(parse_units(s, d).unwrap(), d), s);
        }
    }

    #[test]
    fn quantities() {
        assert_eq!(parse_quantity("0x00c0f6").unwrap(), u("49398"));
        assert_eq!(parse_quantity("1000").unwrap(), u("1000"));
        for bad in ["", "0x", "-1", "+1", "1.0", "0xg", " 1"] {
            assert!(parse_quantity(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(quantity_from_json(&serde_json::json!(21000)).unwrap(), u("21000"));
        assert!(quantity_from_json(&serde_json::json!(1.5)).is_err());
        assert!(quantity_from_json(&serde_json::json!(-1)).is_err());
        assert_eq!(u64_from_json(&serde_json::json!("0x5208")).unwrap(), 21000);
        assert!(u64_from_json(&serde_json::json!("0x10000000000000000")).is_err());
    }
}
