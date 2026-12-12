//! Human-readable summaries of well-known EIP-712 messages, for the
//! `eth_signTypedData*` prompt.
//!
//! An off-chain signature can move funds as surely as a transaction: an
//! ERC-2612 `Permit` or a Permit2 allowance lets the spender pull tokens, and
//! a Seaport order sells whatever it offers for whatever it asks. Shown as raw
//! JSON, a user cannot tell a swap approval from a drainer. This module
//! recognises those messages by their struct definitions (not by name alone),
//! and returns a summary (token, spender, amount, deadline) plus warnings:
//! unlimited amounts, far-future or absent deadlines, and a
//! `verifyingContract` that is not the contract the message claims to be for.
//!
//! The summary is computed from the typed data reduced to its declared
//! fields ([`crate::eip712::TypedData::declared_only`]), so it describes
//! exactly what is signed. Recognised:
//!
//! - ERC-2612 `Permit(owner, spender, value, nonce, deadline)`
//! - DAI `Permit(holder, spender, nonce, expiry, allowed)`
//! - Uniswap Permit2: `PermitSingle`, `PermitBatch` (AllowanceTransfer),
//!   `PermitTransferFrom`, `PermitBatchTransferFrom` and their `Witness`
//!   variants (SignatureTransfer)
//! - Seaport `OrderComponents` (1.1 to 1.6)

use num_bigint::BigInt;
use num_traits::{One, Zero};
use serde_json::{json, Map, Value};

use crate::eip712::TypedData;

/// Deadlines further away than this are "far future".
pub const FAR_FUTURE_SECS: i64 = 365 * 24 * 3600;

/// Uniswap Permit2, deployed at the same address on every chain except
/// zkSync Era.
pub const PERMIT2: &str = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
/// Permit2 on zkSync Era (chain 324).
pub const PERMIT2_ZKSYNC: &str = "0x0000000000225e31D15943971F47aD3022F714Fa";

/// Seaport releases (`domain.version`) and their canonical cross-chain
/// deployments (github.com/ProjectOpenSea/seaport#deployments).
pub const SEAPORT: &[(&str, &str)] = &[
    ("1.1", "0x00000000006c3852cbEf3e08E8dF289169EdE581"),
    ("1.2", "0x00000000000006c7676171937C444f6BDe3D6282"),
    ("1.3", "0x0000000000000aD24e80fd803C6ac37206a45f15"),
    ("1.4", "0x00000000000001ad428e4906aE43D8F9852d0dD6"),
    ("1.5", "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC"),
    ("1.6", "0x0000000000000068F116a894984e2DB1123eB395"),
];

/// What the summary is checked against.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// Canonical chain key of the active chain (`evm.1`), for token and
    /// contract labels. `None` disables both.
    pub chain_key: Option<String>,
    /// Native currency symbol of the active chain (Seaport native items).
    pub native_symbol: Option<String>,
    /// The current time, Unix seconds.
    pub now: i64,
}

/// A summary and the warnings that go with it.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    /// The `typedDataSummary` object of the prompt.
    pub summary: Value,
    /// `{code, severity, message, field}` warnings (Dart `TxSignWarning`).
    pub warnings: Vec<Value>,
}

/// Summarise `td` when it is one of the recognised protocols.
pub fn summarize(td: &TypedData, ctx: &Context) -> Option<Summary> {
    let mut s = Summarizer { td, ctx, tokens: None, warnings: Vec::new() };
    let summary = if td.primary_type == "Permit" && s.has("Permit", ERC2612_PERMIT) {
        s.erc2612()
    } else if td.primary_type == "Permit" && s.has("Permit", DAI_PERMIT) {
        s.dai()
    } else if domain_str(td, "name") == Some("Permit2") {
        s.permit2()?
    } else if domain_str(td, "name") == Some("Seaport") && td.primary_type == "OrderComponents" {
        s.seaport()?
    } else {
        return None;
    };
    Some(Summary { summary, warnings: s.warnings })
}

const ERC2612_PERMIT: &[(&str, &str)] = &[
    ("owner", "address"),
    ("spender", "address"),
    ("value", "uint256"),
    ("nonce", "uint256"),
    ("deadline", "uint256"),
];
const DAI_PERMIT: &[(&str, &str)] = &[
    ("holder", "address"),
    ("spender", "address"),
    ("nonce", "uint256"),
    ("expiry", "uint256"),
    ("allowed", "bool"),
];
const PERMIT_DETAILS: &[(&str, &str)] =
    &[("token", "address"), ("amount", "uint160"), ("expiration", "uint48"), ("nonce", "uint48")];
const TOKEN_PERMISSIONS: &[(&str, &str)] = &[("token", "address"), ("amount", "uint256")];
const OFFER_ITEM: &[(&str, &str)] = &[
    ("itemType", "uint8"),
    ("token", "address"),
    ("identifierOrCriteria", "uint256"),
    ("startAmount", "uint256"),
    ("endAmount", "uint256"),
];

fn domain_str<'a>(td: &'a TypedData, k: &str) -> Option<&'a str> {
    td.domain.get(k).and_then(Value::as_str)
}

fn warning(code: &str, severity: &str, field: &str, message: String) -> Value {
    json!({ "code": code, "severity": severity, "message": message, "field": field })
}

struct Summarizer<'a> {
    td: &'a TypedData,
    ctx: &'a Context,
    /// The curated token list of the active chain, loaded on first use.
    tokens: Option<Vec<Value>>,
    warnings: Vec<Value>,
}

impl Summarizer<'_> {
    /// Whether struct `typ` declares every `(name, type)` of `fields`.
    fn has(&self, typ: &str, fields: &[(&str, &str)]) -> bool {
        let Some(decl) = self.td.types.get(typ) else { return false };
        fields.iter().all(|(n, t)| decl.iter().any(|f| f.name == *n && f.typ == *t))
    }

    fn warn(&mut self, code: &str, field: &str, message: String) {
        self.warnings.push(warning(code, "warn", field, message));
    }

    fn info(&mut self, code: &str, field: &str, message: String) {
        self.warnings.push(warning(code, "info", field, message));
    }

    fn curated(&mut self) -> &[Value] {
        let key = self.ctx.chain_key.as_deref();
        self.tokens.get_or_insert_with(|| key.map(crate::curated::for_chain).unwrap_or_default())
    }

    /// `(symbol, decimals)` of a curated token on the active chain.
    fn token(&mut self, addr: &str) -> Option<(String, u32)> {
        let t = self.curated().iter().find(|t| t["address"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(addr)))?;
        Some((t["symbol"].as_str()?.to_owned(), u32::try_from(t["decimals"].as_u64()?).ok()?))
    }

    /// A curated token on the active chain whose name or symbol is `name`
    /// (compared without case or spaces), as `(address, symbol)`.
    fn token_named(&mut self, name: &str) -> Option<(String, String)> {
        let norm = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
        let want = norm(name);
        if want.is_empty() {
            return None;
        }
        let t = self.curated().iter().find(|t| {
            t["name"].as_str().is_some_and(|n| norm(n) == want) || t["symbol"].as_str().is_some_and(|s| norm(s) == want)
        })?;
        Some((t["address"].as_str()?.to_owned(), t["symbol"].as_str().unwrap_or("").to_owned()))
    }

    /// The curated contract label of `addr` on the active chain.
    #[cfg(not(target_arch = "wasm32"))]
    fn label(&self, addr: &str) -> Option<String> {
        crate::contract::lookup(self.ctx.chain_key.as_deref()?, addr).map(|c| c.label)
    }
    #[cfg(target_arch = "wasm32")]
    fn label(&self, _addr: &str) -> Option<String> {
        None
    }

    /// `addr`, or `Label (addr)` when it has a curated label.
    fn named(&self, addr: &str) -> String {
        match self.label(addr) {
            Some(l) => format!("{l} ({addr})"),
            None => addr.to_owned(),
        }
    }

    /// Set `<key>` and, when known, `<key>Label` on `out`.
    fn put_addr(&self, out: &mut Map<String, Value>, key: &str, addr: &str) {
        out.insert(key.into(), json!(addr));
        if let Some(l) = self.label(addr) {
            out.insert(format!("{key}Label"), json!(l));
        }
    }

    fn verifying_contract(&self) -> &str {
        domain_str(self.td, "verifyingContract").unwrap_or("")
    }

    /// Warn when the verifying contract is not `expected` (any of them).
    fn expect_contract(&mut self, what: &str, expected: &[&str]) {
        let vc = self.verifying_contract().to_owned();
        if !expected.iter().any(|e| e.eq_ignore_ascii_case(&vc)) {
            let shown = if vc.is_empty() { "no contract".to_owned() } else { vc };
            self.warn(
                "eip712_unexpected_verifying_contract",
                "verifyingContract",
                format!("This {what} message is for {shown}, not the official contract {}", expected[0]),
            );
        }
    }

    /// The base fields every summary carries.
    fn base(&self, protocol: &str) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("protocol".into(), json!(protocol));
        out.insert("primaryType".into(), json!(self.td.primary_type));
        let vc = self.verifying_contract().to_owned();
        if !vc.is_empty() {
            self.put_addr(&mut out, "verifyingContract", &vc);
        }
        out
    }

    /// One token amount: `{token, amount, unlimited, symbol?, decimals?,
    /// amountFormatted?}`, warning when unlimited.
    fn amount_entry(&mut self, token: &str, amount: &BigInt, bits: u32, field: &str) -> Value {
        let unlimited = is_unlimited(amount, bits);
        let mut e = json!({ "token": token, "amount": amount.to_string(), "unlimited": unlimited });
        let known = self.token(token);
        if let Some((sym, dec)) = &known {
            e["symbol"] = json!(sym);
            e["decimals"] = json!(dec);
            e["amountFormatted"] = json!(format_units(amount, *dec));
        }
        if let Some(l) = self.label(token) {
            e["tokenLabel"] = json!(l);
        }
        if unlimited {
            let what = known.map(|(s, _)| s).unwrap_or_else(|| token.to_owned());
            self.warn("eip712_unlimited_amount", field, format!("Grants an unlimited amount of {what}"));
        }
        e
    }

    /// Check a deadline / expiry and add it to `out` as `deadline` (decimal),
    /// `deadlineTime` (RFC 3339, when representable) and `deadlineField`.
    /// `zero_means_none`: a zero value is "no deadline" (DAI `expiry`).
    fn deadline(&mut self, out: &mut Map<String, Value>, field: &str, v: &BigInt, bits: u32, zero_means_none: bool) {
        out.insert("deadline".into(), json!(v.to_string()));
        out.insert("deadlineField".into(), json!(field));
        if zero_means_none && v.is_zero() {
            self.warn("eip712_no_deadline", field, "The signature never expires".into());
            return;
        }
        if let Some(t) = rfc3339(v) {
            out.insert("deadlineTime".into(), json!(t));
        }
        self.check_time(field, v, bits);
    }

    /// The far-future / passed checks shared by deadlines and expirations.
    fn check_time(&mut self, field: &str, v: &BigInt, bits: u32) {
        let now = BigInt::from(self.ctx.now);
        if is_max(v, bits) {
            self.warn("eip712_deadline_far_future", field, format!("{field} is the maximum value: it never expires"));
        } else if *v > &now + FAR_FUTURE_SECS {
            let when = rfc3339(v).unwrap_or_else(|| v.to_string());
            self.warn("eip712_deadline_far_future", field, format!("{field} is more than a year away ({when})"));
        } else if *v < now {
            let when = rfc3339(v).unwrap_or_else(|| v.to_string());
            self.warn("eip712_deadline_passed", field, format!("{field} has already passed ({when})"));
        }
    }

    fn uint(&self, obj: &Value, k: &str) -> BigInt {
        obj.get(k).and_then(crate::eip712::bigint_from_val).unwrap_or_default()
    }

    fn addr<'v>(&self, obj: &'v Value, k: &str) -> &'v str {
        obj.get(k).and_then(Value::as_str).unwrap_or("")
    }

    /// ERC-2612 `Permit`: the token is the verifying contract.
    fn erc2612(&mut self) -> Value {
        let m = Value::Object(self.td.message.clone());
        let token = self.verifying_contract().to_owned();
        let mut out = self.base("erc2612_permit");
        let (owner, spender) = (self.addr(&m, "owner").to_owned(), self.addr(&m, "spender").to_owned());
        out.insert("owner".into(), json!(owner));
        self.put_addr(&mut out, "spender", &spender);
        let value = self.uint(&m, "value");
        let entry = self.amount_entry(&token, &value, 256, "value");
        let deadline = self.uint(&m, "deadline");
        self.deadline(&mut out, "deadline", &deadline, 256, false);
        out.insert("nonce".into(), json!(self.uint(&m, "nonce").to_string()));
        self.check_permit_token(&token);
        out.insert("title".into(), json!(format!("Permit {} to spend {}", self.named(&spender), amount_text(&entry))));
        out.insert("tokens".into(), json!([entry]));
        Value::Object(out)
    }

    /// DAI-style `Permit`: `allowed` grants an unlimited allowance (or revokes
    /// it), `expiry` 0 never expires.
    fn dai(&mut self) -> Value {
        let m = Value::Object(self.td.message.clone());
        let token = self.verifying_contract().to_owned();
        let mut out = self.base("dai_permit");
        let (holder, spender) = (self.addr(&m, "holder").to_owned(), self.addr(&m, "spender").to_owned());
        out.insert("owner".into(), json!(holder));
        self.put_addr(&mut out, "spender", &spender);
        let allowed = m.get("allowed").and_then(Value::as_bool).unwrap_or(false);
        out.insert("allowed".into(), json!(allowed));
        let amount = if allowed { max_uint(256) } else { BigInt::zero() };
        let entry = self.amount_entry(&token, &amount, 256, "allowed");
        let expiry = self.uint(&m, "expiry");
        self.deadline(&mut out, "expiry", &expiry, 256, true);
        out.insert("nonce".into(), json!(self.uint(&m, "nonce").to_string()));
        self.check_permit_token(&token);
        let title = if allowed {
            format!("Permit {} to spend {}", self.named(&spender), amount_text(&entry))
        } else {
            format!("Revoke the allowance of {} on {}", self.named(&spender), token_text(&entry))
        };
        out.insert("title".into(), json!(title));
        out.insert("tokens".into(), json!([entry]));
        Value::Object(out)
    }

    /// A permit's token is its verifying contract. When that contract is not
    /// a curated token but the domain names one ("USD Coin"), the message
    /// claims to be for a token it is not for.
    fn check_permit_token(&mut self, token: &str) {
        if self.token(token).is_some() {
            return;
        }
        let name = domain_str(self.td, "name").unwrap_or("").to_owned();
        if let Some((addr, sym)) = self.token_named(&name) {
            if !addr.eq_ignore_ascii_case(token) {
                self.warn(
                    "eip712_unexpected_verifying_contract",
                    "verifyingContract",
                    format!("The message names {name:?}, but {token} is not the known {sym} contract {addr}"),
                );
            }
        }
    }

    fn permit2(&mut self) -> Option<Value> {
        let pt = self.td.primary_type.clone();
        let m = Value::Object(self.td.message.clone());
        let mut out;
        let mut entries = Vec::new();
        match pt.as_str() {
            "PermitSingle" | "PermitBatch" => {
                let batch = pt == "PermitBatch";
                let details_type = if batch { "PermitDetails[]" } else { "PermitDetails" };
                if !self.has(&pt, &[("details", details_type), ("spender", "address"), ("sigDeadline", "uint256")])
                    || !self.has("PermitDetails", PERMIT_DETAILS)
                {
                    return None;
                }
                out = self.base(if batch { "permit2_permit_batch" } else { "permit2_permit_single" });
                let details: Vec<Value> = match m.get("details") {
                    Some(Value::Array(a)) if batch => a.clone(),
                    Some(d @ Value::Object(_)) if !batch => vec![d.clone()],
                    _ => Vec::new(),
                };
                for d in &details {
                    let token = self.addr(d, "token").to_owned();
                    let amount = self.uint(d, "amount");
                    let mut e = self.amount_entry(&token, &amount, 160, "amount");
                    let exp = self.uint(d, "expiration");
                    e["expiration"] = json!(exp.to_string());
                    // Permit2 reads expiration 0 as "the current block".
                    if !exp.is_zero() {
                        if let Some(t) = rfc3339(&exp) {
                            e["expirationTime"] = json!(t);
                        }
                        self.check_time("expiration", &exp, 48);
                    }
                    e["nonce"] = json!(self.uint(d, "nonce").to_string());
                    entries.push(e);
                }
                let spender = self.addr(&m, "spender").to_owned();
                self.put_addr(&mut out, "spender", &spender);
                let dl = self.uint(&m, "sigDeadline");
                self.deadline(&mut out, "sigDeadline", &dl, 256, false);
                let what: Vec<String> = entries.iter().map(amount_text).collect();
                out.insert(
                    "title".into(),
                    json!(format!("Permit2: allow {} to spend {}", self.named(&spender), what.join(", "))),
                );
            }
            "PermitTransferFrom" | "PermitBatchTransferFrom" | "PermitWitnessTransferFrom" | "PermitBatchWitnessTransferFrom" => {
                let batch = pt.contains("Batch");
                let perm_type = if batch { "TokenPermissions[]" } else { "TokenPermissions" };
                if !self.has(&pt, &[("permitted", perm_type), ("spender", "address"), ("nonce", "uint256"), ("deadline", "uint256")])
                    || !self.has("TokenPermissions", TOKEN_PERMISSIONS)
                {
                    return None;
                }
                out = self.base(if batch { "permit2_batch_transfer_from" } else { "permit2_transfer_from" });
                let permitted: Vec<Value> = match m.get("permitted") {
                    Some(Value::Array(a)) if batch => a.clone(),
                    Some(p @ Value::Object(_)) if !batch => vec![p.clone()],
                    _ => Vec::new(),
                };
                for p in &permitted {
                    let token = self.addr(p, "token").to_owned();
                    let amount = self.uint(p, "amount");
                    entries.push(self.amount_entry(&token, &amount, 256, "amount"));
                }
                let spender = self.addr(&m, "spender").to_owned();
                self.put_addr(&mut out, "spender", &spender);
                let dl = self.uint(&m, "deadline");
                self.deadline(&mut out, "deadline", &dl, 256, false);
                out.insert("nonce".into(), json!(self.uint(&m, "nonce").to_string()));
                if let Some(w) = self.td.types.get(&pt).and_then(|f| f.iter().find(|f| f.name == "witness")) {
                    out.insert("witnessType".into(), json!(w.typ));
                }
                let what: Vec<String> = entries.iter().map(amount_text).collect();
                out.insert(
                    "title".into(),
                    json!(format!("Permit2: allow {} to transfer {} once", self.named(&spender), what.join(", "))),
                );
            }
            _ => return None,
        }
        out.insert("tokens".into(), json!(entries));
        let expected: &[&str] = if self.ctx.chain_key.as_deref() == Some("evm.324") { &[PERMIT2_ZKSYNC] } else { &[PERMIT2] };
        self.expect_contract("Permit2", expected);
        Some(Value::Object(out))
    }

    /// Seaport `OrderComponents`: what the offerer gives (`offer`) and what
    /// is paid to whom (`consideration`).
    fn seaport(&mut self) -> Option<Value> {
        let consideration_item: Vec<(&str, &str)> = OFFER_ITEM.iter().copied().chain([("recipient", "address")]).collect();
        if !self.has(
            "OrderComponents",
            &[
                ("offerer", "address"),
                ("offer", "OfferItem[]"),
                ("consideration", "ConsiderationItem[]"),
                ("startTime", "uint256"),
                ("endTime", "uint256"),
            ],
        ) || !self.has("OfferItem", OFFER_ITEM)
            || !self.has("ConsiderationItem", &consideration_item)
        {
            return None;
        }
        let m = Value::Object(self.td.message.clone());
        let mut out = self.base("seaport_order");
        let offerer = self.addr(&m, "offerer").to_owned();
        out.insert("offerer".into(), json!(offerer));
        let items = |k: &str| m.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
        let offer: Vec<Value> = items("offer").iter().map(|i| self.seaport_item(i, false)).collect();
        let consideration: Vec<Value> = items("consideration").iter().map(|i| self.seaport_item(i, true)).collect();

        let to_offerer = consideration.iter().any(|c| c["recipient"].as_str().is_some_and(|r| r.eq_ignore_ascii_case(&offerer)));
        if !offer.is_empty() && !to_offerer {
            self.warn(
                "seaport_offerer_receives_nothing",
                "consideration",
                format!("{offerer} gives away {} and receives nothing in return", list_text(&offer)),
            );
        }
        let mut third: Vec<String> = Vec::new();
        for c in &consideration {
            let r = c["recipient"].as_str().unwrap_or("");
            if !r.eq_ignore_ascii_case(&offerer) && !third.iter().any(|t| t.eq_ignore_ascii_case(r)) {
                third.push(r.to_owned());
            }
        }
        if !third.is_empty() {
            let named: Vec<String> = third.iter().map(|r| self.named(r)).collect();
            self.info(
                "seaport_third_party_recipient",
                "consideration",
                format!("Part of the payment goes to {}", named.join(", ")),
            );
        }
        if let Some(t) = rfc3339(&self.uint(&m, "startTime")) {
            out.insert("startTime".into(), json!(t));
        }
        let end = self.uint(&m, "endTime");
        self.deadline(&mut out, "endTime", &end, 256, false);
        if let Some(z) = m.get("zone").and_then(Value::as_str) {
            out.insert("zone".into(), json!(z));
        }
        let received: Vec<Value> = consideration
            .iter()
            .filter(|c| c["recipient"].as_str().is_some_and(|r| r.eq_ignore_ascii_case(&offerer)))
            .cloned()
            .collect();
        let title = format!(
            "Seaport order: give {} for {}",
            list_text(&offer),
            if received.is_empty() { "nothing".to_owned() } else { list_text(&received) }
        );
        out.insert("title".into(), json!(title));
        out.insert("offer".into(), json!(offer));
        out.insert("consideration".into(), json!(consideration));

        let version = domain_str(self.td, "version").unwrap_or("");
        if self.ctx.chain_key.as_deref() != Some("evm.324") {
            let expected: Vec<&str> = match SEAPORT.iter().find(|(v, _)| *v == version) {
                Some((_, a)) => vec![a],
                None => SEAPORT.iter().rev().map(|(_, a)| *a).collect(),
            };
            self.expect_contract("Seaport", &expected);
        }
        Some(Value::Object(out))
    }

    /// One Seaport item: `{itemType, token, identifier, startAmount,
    /// endAmount, symbol?, amountFormatted?, recipient?}`.
    fn seaport_item(&mut self, i: &Value, with_recipient: bool) -> Value {
        let kind = self.uint(i, "itemType");
        let kind_name = match kind.to_string().as_str() {
            "0" => "native",
            "1" => "erc20",
            "2" => "erc721",
            "3" => "erc1155",
            "4" => "erc721_criteria",
            "5" => "erc1155_criteria",
            _ => "unknown",
        };
        let token = self.addr(i, "token").to_owned();
        let (start, end) = (self.uint(i, "startAmount"), self.uint(i, "endAmount"));
        let mut e = json!({
            "itemType": kind_name,
            "token": token,
            "identifier": self.uint(i, "identifierOrCriteria").to_string(),
            "startAmount": start.to_string(),
            "endAmount": end.to_string(),
        });
        let known = match kind_name {
            "native" => self.ctx.native_symbol.clone().map(|s| (s, 18)),
            "erc20" => self.token(&token),
            _ => None,
        };
        if let Some((sym, dec)) = known {
            e["symbol"] = json!(sym);
            e["decimals"] = json!(dec);
            e["amountFormatted"] = json!(format_units(&start, dec));
            if end != start {
                e["endAmountFormatted"] = json!(format_units(&end, dec));
            }
        }
        if let Some(l) = self.label(&token) {
            e["tokenLabel"] = json!(l);
        }
        if with_recipient {
            e["recipient"] = json!(self.addr(i, "recipient"));
        }
        e
    }
}

fn max_uint(bits: u32) -> BigInt {
    (BigInt::one() << bits) - 1
}

fn is_max(v: &BigInt, bits: u32) -> bool {
    *v == max_uint(bits)
}

/// The maximum of the type, or anything from 2^128 up (no token supply comes
/// near; dApps use such values as "infinite").
fn is_unlimited(v: &BigInt, bits: u32) -> bool {
    is_max(v, bits) || *v >= (BigInt::one() << 128)
}

/// `v` base units at `decimals` places as a plain decimal string, trailing
/// zeros trimmed (`1500000`, 6 → `1.5`).
pub fn format_units(v: &BigInt, decimals: u32) -> String {
    let s = v.magnitude().to_string();
    let neg = if v.sign() == num_bigint::Sign::Minus { "-" } else { "" };
    let d = decimals as usize;
    if d == 0 {
        return format!("{neg}{s}");
    }
    let padded = if s.len() <= d { format!("{}{s}", "0".repeat(d + 1 - s.len())) } else { s };
    let (int, frac) = padded.split_at(padded.len() - d);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{neg}{int}")
    } else {
        format!("{neg}{int}.{frac}")
    }
}

/// Unix seconds as an RFC 3339 UTC time, when it is a real date.
fn rfc3339(v: &BigInt) -> Option<String> {
    let secs = i64::try_from(v).ok()?;
    let t = chrono::DateTime::from_timestamp(secs, 0)?;
    Some(t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// "1.5 USDC", "unlimited USDC", or the raw amount and token address.
fn amount_text(e: &Value) -> String {
    let token = token_text(e);
    if e["unlimited"] == true {
        return format!("unlimited {token}");
    }
    match e["amountFormatted"].as_str() {
        Some(a) => format!("{a} {token}"),
        None => format!("{} base units of {token}", e["amount"].as_str().unwrap_or("0")),
    }
}

fn token_text(e: &Value) -> String {
    match e["symbol"].as_str() {
        Some(s) => s.to_owned(),
        None => e["token"].as_str().unwrap_or("").to_owned(),
    }
}

/// A Seaport item list as text: "1 WETH", "ERC-721 #1234 of 0x…".
fn list_text(items: &[Value]) -> String {
    if items.is_empty() {
        return "nothing".into();
    }
    let parts: Vec<String> = items
        .iter()
        .map(|i| {
            let token = i["tokenLabel"].as_str().or(i["token"].as_str()).unwrap_or("");
            let id = i["identifier"].as_str().unwrap_or("");
            match i["itemType"].as_str().unwrap_or("") {
                "native" | "erc20" => match (i["amountFormatted"].as_str(), i["symbol"].as_str()) {
                    (Some(a), Some(s)) => format!("{a} {s}"),
                    _ => format!("{} base units of {token}", i["startAmount"].as_str().unwrap_or("0")),
                },
                "erc721" => format!("ERC-721 #{id} of {token}"),
                "erc1155" => format!("{} x ERC-1155 #{id} of {token}", i["startAmount"].as_str().unwrap_or("0")),
                "erc721_criteria" => format!("any ERC-721 of {token}"),
                "erc1155_criteria" => format!("any ERC-1155 of {token}"),
                _ => format!("unknown item of {token}"),
            }
        })
        .collect();
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-01-01T00:00:00Z.
    const NOW: i64 = 1_704_067_200;

    fn ctx() -> Context {
        Context { chain_key: Some("evm.1".into()), native_symbol: Some("ETH".into()), now: NOW }
    }

    fn summarize_json(v: Value) -> Option<Summary> {
        let td = crate::eip712::parse(&v.to_string()).unwrap();
        td.hash().expect("example must hash");
        summarize(&td, &ctx())
    }

    fn codes(s: &Summary) -> Vec<&str> {
        s.warnings.iter().map(|w| w["code"].as_str().unwrap()).collect()
    }

    const DOMAIN_TYPE: &str = r#"[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}]"#;
    const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
    const DAI: &str = "0x6B175474E89094C44Da98b954EedeAC495271d0F";
    const UNIVERSAL_ROUTER: &str = "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD";
    const OWNER: &str = "0x1111111111111111111111111111111111111111";
    const MAX256: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    const MAX160: &str = "1461501637330902918203684832716283019655932542975";

    /// ERC-2612 Permit as specified by EIP-2612 (types and domain layout,
    /// https://eips.ethereum.org/EIPS/eip-2612) against mainnet USDC, whose
    /// EIP-712 domain is {name "USD Coin", version "2"} (FiatTokenV2).
    fn usdc_permit(value: &str, deadline: u64, contract: &str) -> Value {
        json!({
            "types": {
                "EIP712Domain": serde_json::from_str::<Value>(DOMAIN_TYPE).unwrap(),
                "Permit": [
                    {"name":"owner","type":"address"},{"name":"spender","type":"address"},
                    {"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},
                    {"name":"deadline","type":"uint256"}
                ]
            },
            "primaryType": "Permit",
            "domain": {"name":"USD Coin","version":"2","chainId":1,"verifyingContract":contract},
            "message": {"owner":OWNER,"spender":UNIVERSAL_ROUTER,"value":value,"nonce":0,"deadline":deadline}
        })
    }

    #[test]
    fn erc2612_permit_is_summarised() {
        let s = summarize_json(usdc_permit("1500000", NOW as u64 + 1800, USDC)).unwrap();
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(
            s.summary,
            json!({
                "protocol": "erc2612_permit",
                "primaryType": "Permit",
                "verifyingContract": USDC,
                "owner": OWNER,
                "spender": UNIVERSAL_ROUTER,
                "spenderLabel": "Uniswap: Universal Router",
                "deadline": "1704069000",
                "deadlineField": "deadline",
                "deadlineTime": "2024-01-01T00:30:00Z",
                "nonce": "0",
                "title": "Permit Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to spend 1.5 USDC",
                "tokens": [{
                    "token": USDC, "amount": "1500000", "unlimited": false,
                    "symbol": "USDC", "decimals": 6, "amountFormatted": "1.5"
                }]
            })
        );
    }

    #[test]
    fn erc2612_unlimited_far_future_and_fake_token() {
        let s = summarize_json(usdc_permit(MAX256, u64::MAX, USDC)).unwrap();
        assert_eq!(codes(&s), ["eip712_unlimited_amount", "eip712_deadline_far_future"]);
        assert_eq!(s.summary["title"], "Permit Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to spend unlimited USDC");
        // A contract calling itself "USD Coin" that is not USDC.
        let fake = "0x2222222222222222222222222222222222222222";
        let s = summarize_json(usdc_permit("1", NOW as u64 + 60, fake)).unwrap();
        assert_eq!(codes(&s), ["eip712_unexpected_verifying_contract"]);
        assert!(s.warnings[0]["message"].as_str().unwrap().contains(USDC));
        assert_eq!(s.summary["tokens"][0]["amount"], "1");
        assert!(s.summary["tokens"][0].get("symbol").is_none());
        // An expired one.
        let s = summarize_json(usdc_permit("1", NOW as u64 - 60, USDC)).unwrap();
        assert_eq!(codes(&s), ["eip712_deadline_passed"]);
    }

    /// DAI's permit (MakerDAO dss `dai.sol`: PERMIT_TYPEHASH = keccak256(
    /// "Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)"),
    /// domain {name "Dai Stablecoin", version "1"}).
    fn dai_permit(allowed: bool, expiry: u64) -> Value {
        json!({
            "types": {
                "EIP712Domain": serde_json::from_str::<Value>(DOMAIN_TYPE).unwrap(),
                "Permit": [
                    {"name":"holder","type":"address"},{"name":"spender","type":"address"},
                    {"name":"nonce","type":"uint256"},{"name":"expiry","type":"uint256"},
                    {"name":"allowed","type":"bool"}
                ]
            },
            "primaryType": "Permit",
            "domain": {"name":"Dai Stablecoin","version":"1","chainId":1,"verifyingContract":DAI},
            "message": {"holder":OWNER,"spender":UNIVERSAL_ROUTER,"nonce":3,"expiry":expiry,"allowed":allowed}
        })
    }

    #[test]
    fn dai_permit_is_summarised() {
        let s = summarize_json(dai_permit(true, 0)).unwrap();
        assert_eq!(codes(&s), ["eip712_unlimited_amount", "eip712_no_deadline"]);
        assert_eq!(s.summary["protocol"], "dai_permit");
        assert_eq!(s.summary["title"], "Permit Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to spend unlimited DAI");
        assert_eq!(s.summary["deadline"], "0");
        assert!(s.summary.get("deadlineTime").is_none());
        assert_eq!(s.summary["tokens"][0]["amount"], MAX256);

        let s = summarize_json(dai_permit(false, NOW as u64 + 600)).unwrap();
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert_eq!(s.summary["title"], "Revoke the allowance of Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) on DAI");
    }

    /// Permit2 AllowanceTransfer `PermitSingle`, as built by Uniswap's
    /// permit2-sdk (`AllowanceTransfer.getPermitData`, types `PermitSingle` /
    /// `PermitDetails`) for a Universal Router swap: max uint160 amount, 30-day
    /// expiration, 30-minute signature deadline (the Uniswap interface defaults).
    fn permit_single(amount: &str, contract: &str) -> Value {
        json!({
            "types": {
                "EIP712Domain": [{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "PermitSingle": [{"name":"details","type":"PermitDetails"},{"name":"spender","type":"address"},{"name":"sigDeadline","type":"uint256"}],
                "PermitDetails": [{"name":"token","type":"address"},{"name":"amount","type":"uint160"},{"name":"expiration","type":"uint48"},{"name":"nonce","type":"uint48"}]
            },
            "primaryType": "PermitSingle",
            "domain": {"name":"Permit2","chainId":1,"verifyingContract":contract},
            "message": {
                "details": {"token":USDC,"amount":amount,"expiration":NOW + 30*86400,"nonce":0},
                "spender": UNIVERSAL_ROUTER,
                "sigDeadline": NOW + 1800
            }
        })
    }

    #[test]
    fn permit2_permit_single_is_summarised() {
        let s = summarize_json(permit_single(MAX160, PERMIT2)).unwrap();
        assert_eq!(codes(&s), ["eip712_unlimited_amount"]);
        assert_eq!(
            s.summary,
            json!({
                "protocol": "permit2_permit_single",
                "primaryType": "PermitSingle",
                "verifyingContract": PERMIT2,
                "verifyingContractLabel": "Uniswap: Permit2",
                "spender": UNIVERSAL_ROUTER,
                "spenderLabel": "Uniswap: Universal Router",
                "deadline": "1704069000",
                "deadlineField": "sigDeadline",
                "deadlineTime": "2024-01-01T00:30:00Z",
                "title": "Permit2: allow Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to spend unlimited USDC",
                "tokens": [{
                    "token": USDC, "amount": MAX160, "unlimited": true,
                    "symbol": "USDC", "decimals": 6, "amountFormatted": "1461501637330902918203684832716283019655932.542975",
                    "expiration": "1706659200", "expirationTime": "2024-01-31T00:00:00Z", "nonce": "0"
                }]
            })
        );
        // The same message for an impostor "Permit2" contract.
        let s = summarize_json(permit_single("1000000", "0x3333333333333333333333333333333333333333")).unwrap();
        assert_eq!(codes(&s), ["eip712_unexpected_verifying_contract"]);
        assert_eq!(s.summary["tokens"][0]["amountFormatted"], "1");
    }

    /// Permit2 `PermitBatch` (permit2-sdk AllowanceTransfer batch form).
    #[test]
    fn permit2_permit_batch_is_summarised() {
        let mut v = permit_single("1", PERMIT2);
        v["types"]["PermitBatch"] = json!([{"name":"details","type":"PermitDetails[]"},{"name":"spender","type":"address"},{"name":"sigDeadline","type":"uint256"}]);
        v["types"].as_object_mut().unwrap().remove("PermitSingle");
        v["primaryType"] = json!("PermitBatch");
        v["message"]["details"] = json!([
            {"token":USDC,"amount":"2500000","expiration":NOW + 86400,"nonce":1},
            {"token":DAI,"amount":"1000000000000000000","expiration":u64::from(u32::MAX) * 65536 + 65535,"nonce":0}
        ]);
        let s = summarize_json(v).unwrap();
        assert_eq!(s.summary["protocol"], "permit2_permit_batch");
        assert_eq!(s.summary["title"], "Permit2: allow Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to spend 2.5 USDC, 1 DAI");
        // DAI's expiration is the uint48 maximum: never.
        assert_eq!(codes(&s), ["eip712_deadline_far_future"]);
        assert_eq!(s.warnings[0]["field"], "expiration");
    }

    /// Permit2 SignatureTransfer `PermitTransferFrom` (permit2-sdk
    /// `SignatureTransfer.getPermitData`, types `PermitTransferFrom` /
    /// `TokenPermissions`).
    #[test]
    fn permit2_transfer_from_is_summarised() {
        let v = json!({
            "types": {
                "EIP712Domain": [{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "PermitTransferFrom": [{"name":"permitted","type":"TokenPermissions"},{"name":"spender","type":"address"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}],
                "TokenPermissions": [{"name":"token","type":"address"},{"name":"amount","type":"uint256"}]
            },
            "primaryType": "PermitTransferFrom",
            "domain": {"name":"Permit2","chainId":1,"verifyingContract":PERMIT2},
            "message": {"permitted":{"token":DAI,"amount":"250000000000000000000"},"spender":UNIVERSAL_ROUTER,"nonce":"7","deadline":NOW + 3*365*86400}
        });
        let s = summarize_json(v).unwrap();
        assert_eq!(s.summary["protocol"], "permit2_transfer_from");
        assert_eq!(s.summary["title"], "Permit2: allow Uniswap: Universal Router (0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD) to transfer 250 DAI once");
        assert_eq!(s.summary["nonce"], "7");
        assert_eq!(codes(&s), ["eip712_deadline_far_future"]);
    }

    const SEAPORT_TYPES: &str = r#"{
        "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
        "OrderComponents": [
            {"name":"offerer","type":"address"},{"name":"zone","type":"address"},
            {"name":"offer","type":"OfferItem[]"},{"name":"consideration","type":"ConsiderationItem[]"},
            {"name":"orderType","type":"uint8"},{"name":"startTime","type":"uint256"},
            {"name":"endTime","type":"uint256"},{"name":"zoneHash","type":"bytes32"},
            {"name":"salt","type":"uint256"},{"name":"conduitKey","type":"bytes32"},
            {"name":"counter","type":"uint256"}
        ],
        "OfferItem": [
            {"name":"itemType","type":"uint8"},{"name":"token","type":"address"},
            {"name":"identifierOrCriteria","type":"uint256"},{"name":"startAmount","type":"uint256"},
            {"name":"endAmount","type":"uint256"}
        ],
        "ConsiderationItem": [
            {"name":"itemType","type":"uint8"},{"name":"token","type":"address"},
            {"name":"identifierOrCriteria","type":"uint256"},{"name":"startAmount","type":"uint256"},
            {"name":"endAmount","type":"uint256"},{"name":"recipient","type":"address"}
        ]
    }"#;
    const BAYC: &str = "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D";
    const OPENSEA_FEE: &str = "0x0000a26b00c1F0DF003000390027140000fAa719";
    const ZERO: &str = "0x0000000000000000000000000000000000000000";
    const ZERO32: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

    /// A Seaport 1.5 listing with the EIP-712 types of seaport-js
    /// (`EIP_712_ORDER_TYPE`, src/constants.ts): one BAYC token offered for
    /// 9.75 ETH to the seller plus the 0.25 ETH OpenSea fee.
    fn seaport_listing(consideration: Value, contract: &str) -> Value {
        json!({
            "types": serde_json::from_str::<Value>(SEAPORT_TYPES).unwrap(),
            "primaryType": "OrderComponents",
            "domain": {"name":"Seaport","version":"1.5","chainId":1,"verifyingContract":contract},
            "message": {
                "offerer": OWNER, "zone": ZERO,
                "offer": [{"itemType":2,"token":BAYC,"identifierOrCriteria":"1234","startAmount":"1","endAmount":"1"}],
                "consideration": consideration,
                "orderType": 0, "startTime": NOW, "endTime": NOW + 30*86400,
                "zoneHash": ZERO32, "salt": "24446860302761739304752683030156737591518664810215442929818227897836383814680",
                "conduitKey": "0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000", "counter": "0"
            }
        })
    }

    fn eth_item(wei: &str, to: &str) -> Value {
        json!({"itemType":0,"token":ZERO,"identifierOrCriteria":"0","startAmount":wei,"endAmount":wei,"recipient":to})
    }

    #[test]
    fn seaport_listing_is_summarised() {
        let cons = json!([eth_item("9750000000000000000", OWNER), eth_item("250000000000000000", OPENSEA_FEE)]);
        let s = summarize_json(seaport_listing(cons, SEAPORT[4].1)).unwrap();
        assert_eq!(codes(&s), ["seaport_third_party_recipient"]);
        assert_eq!(s.warnings[0]["severity"], "info");
        assert_eq!(s.warnings[0]["message"], format!("Part of the payment goes to {OPENSEA_FEE}"));
        assert_eq!(s.summary["protocol"], "seaport_order");
        assert_eq!(s.summary["verifyingContractLabel"], "OpenSea: Seaport 1.5");
        assert_eq!(s.summary["title"], format!("Seaport order: give ERC-721 #1234 of {BAYC} for 9.75 ETH"));
        assert_eq!(s.summary["deadlineTime"], "2024-01-31T00:00:00Z");
        assert_eq!(s.summary["startTime"], "2024-01-01T00:00:00Z");
        assert_eq!(s.summary["offer"][0]["itemType"], "erc721");
        assert_eq!(s.summary["consideration"][1]["amountFormatted"], "0.25");
        assert_eq!(s.summary["consideration"][1]["recipient"], OPENSEA_FEE);
    }

    /// The "free listing" drainer: the NFT is sold for nothing to the seller.
    #[test]
    fn seaport_order_paying_only_a_third_party_warns() {
        let thief = "0x4444444444444444444444444444444444444444";
        let s = summarize_json(seaport_listing(json!([eth_item("1", thief)]), SEAPORT[4].1)).unwrap();
        assert_eq!(codes(&s), ["seaport_offerer_receives_nothing", "seaport_third_party_recipient"]);
        assert_eq!(s.summary["title"], format!("Seaport order: give ERC-721 #1234 of {BAYC} for nothing"));
        // Same order for the 1.6 address while claiming version 1.5.
        let s = summarize_json(seaport_listing(json!([eth_item("1", OWNER)]), SEAPORT[5].1)).unwrap();
        assert_eq!(codes(&s), ["eip712_unexpected_verifying_contract"]);
    }

    #[test]
    fn unrelated_typed_data_has_no_summary() {
        // Same primary type name, different struct: not a permit.
        let v = json!({
            "types": {"EIP712Domain": [{"name":"name","type":"string"}], "Permit": [{"name":"contents","type":"string"}]},
            "primaryType": "Permit", "domain": {"name":"Test"}, "message": {"contents":"hi"}
        });
        assert!(summarize_json(v).is_none());
        let v = json!({
            "types": {"EIP712Domain": [{"name":"name","type":"string"}], "Mail": [{"name":"contents","type":"string"}]},
            "primaryType": "Mail", "domain": {"name":"Permit2"}, "message": {"contents":"hi"}
        });
        assert!(summarize_json(v).is_none());
    }

    #[test]
    fn format_units_scales() {
        let f = |v: u64, d| format_units(&BigInt::from(v), d);
        assert_eq!(f(1_500_000, 6), "1.5");
        assert_eq!(f(1, 6), "0.000001");
        assert_eq!(f(0, 18), "0");
        assert_eq!(f(1_000_000, 6), "1");
        assert_eq!(f(42, 0), "42");
    }
}
