//! Recipient checks (WSR-THRE-002 / THRE-005, WSC 4.5–4.7): before a send, is
//! the destination a saved contact, an address this wallet has sent to, one of
//! its own accounts, a first-time recipient, a lookalike of a known recipient
//! (address poisoning) or on the host's denylist?
//!
//! Everything here is local: contacts, accounts and the stored `Transaction`
//! rows, plus a host-managed denylist kept in the DB config table. No network
//! I/O, so it runs the same on native and in the browser.
//!
//! # Lookalikes (address poisoning)
//!
//! A poisoner grinds a vanity address whose ends match one the victim uses,
//! then plants it in the victim's history (a zero-value or dust transfer) in
//! the hope that it gets copied from there. Wallets and explorers abbreviate
//! addresses to their ends (`0x1a2b…9f8e`), so the ends are what get matched.
//!
//! Addresses are compared on their *meaningful body*, case-insensitively:
//! the part a fixed prefix does not decide (`0x` for EVM, the `T` every Tron
//! address starts with, a bech32 `hrp1` plus witness version, a CashAddr type
//! character, a base58 version character; Solana addresses are all body).
//! Two different addresses are lookalikes when their bodies share at least 3
//! leading AND at least 3 trailing characters, and at least 7 in total. That
//! covers the classic first-4 + last-4 match and its common variants (first
//! 3 + last 4 or 5, first 4 or 5 + last 3, 5 + 5, …); 3 + 3, or any match at
//! one end only, is not flagged. Requiring both ends keeps vanity contracts
//! (`0x000000…` routers, which share long prefixes) from tripping it; the
//! chance that two random hex addresses share 7 end characters this way is
//! about 1 in 10^8, lower still for base58. Two base58 addresses differing
//! only in letter case are always flagged.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::{Env, Error, Result};

/// DB config key holding the host-managed denylist (a JSON object).
const DENYLIST_KEY: &str = "recipient.denylist";

/// Minimum characters matched at each end of the body for a lookalike.
pub const LOOKALIKE_MIN_END: usize = 3;
/// Minimum characters matched at both ends together for a lookalike.
pub const LOOKALIKE_MIN_TOTAL: usize = 7;

/// The address families recipient checks understand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chain {
    Evm,
    Bitcoin,
    Solana,
    Tron,
}

impl Chain {
    /// From a chain or network kind name (`evm`/`ethereum`, `bitcoin` and the
    /// Bitcoin-family coin names, `solana`, `tron`).
    pub fn parse(s: &str) -> Option<Chain> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "evm" | "ethereum" | "eth" => Chain::Evm,
            "bitcoin" | "btc" | "litecoin" | "ltc" | "dogecoin" | "doge" | "bitcoin-cash" | "bitcoincash" | "bch" | "monacoin" | "mona" => {
                Chain::Bitcoin
            }
            "solana" | "sol" => Chain::Solana,
            "tron" | "trx" => Chain::Tron,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Chain::Evm => "evm",
            Chain::Bitcoin => "bitcoin",
            Chain::Solana => "solana",
            Chain::Tron => "tron",
        }
    }

    /// The `Network.Type` of this family.
    pub fn network_kind(self) -> &'static str {
        self.as_str()
    }

    /// The `Contact.Type` / `Account.Type` of this family.
    pub fn account_kind(self) -> &'static str {
        match self {
            Chain::Evm => "ethereum",
            other => other.as_str(),
        }
    }

    /// Guess the family from the address shape alone.
    pub fn detect(address: &str) -> Option<Chain> {
        let a = address.trim();
        if is_evm(a) {
            return Some(Chain::Evm);
        }
        if (a.len() == 42 && a.is_ascii() && a[..2].eq_ignore_ascii_case("41")) || (a.len() == 34 && a.starts_with('T')) {
            if crate::tron::parse_address(a).is_ok() {
                return Some(Chain::Tron);
            }
        }
        if bitcoin_shape(a) {
            return Some(Chain::Bitcoin);
        }
        if base58_len(a) == Some(32) {
            return Some(Chain::Solana);
        }
        None
    }
}

fn is_evm(a: &str) -> bool {
    a.len() == 42 && (a.starts_with("0x") || a.starts_with("0X")) && a[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn base58_len(a: &str) -> Option<usize> {
    if a.is_empty() || a.len() > 64 {
        return None;
    }
    bs58::decode(a).into_vec().ok().map(|v| v.len())
}

/// Bitcoin-family human-readable parts (segwit / taproot) this wallet knows.
const BECH32_HRPS: &[&str] = &["bc", "tb", "bcrt", "ltc", "tltc", "rltc"];

/// `hrp1data` with a known Bitcoin-family hrp, in one letter case.
fn bech32_split(a: &str) -> Option<(&str, &str)> {
    let (hrp, data) = a.rsplit_once('1')?;
    let one_case = a == a.to_ascii_lowercase() || a == a.to_ascii_uppercase();
    (one_case
        && BECH32_HRPS.iter().any(|h| hrp.eq_ignore_ascii_case(h))
        && data.len() >= 8
        && data.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some((hrp, data))
}

/// A CashAddr body (no `bitcoincash:` prefix), lowercased.
fn cashaddr_body(a: &str) -> Option<String> {
    let lower = a.to_ascii_lowercase();
    let body = lower.strip_prefix("bitcoincash:").or_else(|| lower.strip_prefix("bchtest:")).unwrap_or(&lower);
    let one_case = a == a.to_ascii_lowercase() || a == a.to_ascii_uppercase();
    (one_case && body.len() == 42 && (body.starts_with('q') || body.starts_with('p')) && body.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| body.to_owned())
}

fn bitcoin_shape(a: &str) -> bool {
    bech32_split(a).is_some() || cashaddr_body(a).is_some() || base58_len(a) == Some(25)
}

/// The canonical identity of `address` on `chain`: lowercase for EVM, bech32
/// and CashAddr (prefix dropped); `T…` base58 for Tron (hex form accepted);
/// base58 as written otherwise. Errors when the address is not of that family.
pub fn canonical(chain: Chain, address: &str) -> Result<String> {
    let a = address.trim();
    let bad = || Error::Env(format!("not a {} address: {a:?}", chain.as_str()));
    match chain {
        Chain::Evm => is_evm(a).then(|| a.to_ascii_lowercase()).ok_or_else(bad),
        Chain::Tron => crate::tron::normalize_address(a).map_err(|_| bad()),
        Chain::Solana => (base58_len(a) == Some(32)).then(|| a.to_owned()).ok_or_else(bad),
        Chain::Bitcoin => {
            if bech32_split(a).is_some() {
                Ok(a.to_ascii_lowercase())
            } else if let Some(body) = cashaddr_body(a) {
                Ok(body)
            } else if base58_len(a) == Some(25) {
                Ok(a.to_owned())
            } else {
                Err(bad())
            }
        }
    }
}

/// The canonical form of an address of any family (its detected one), else
/// the trimmed input — used to key denylist entries.
pub fn canonical_any(address: &str) -> String {
    Chain::detect(address).and_then(|c| canonical(c, address).ok()).unwrap_or_else(|| address.trim().to_owned())
}

/// The meaningful body of a canonical address, lowercased (see module docs).
pub fn body(chain: Chain, canon: &str) -> String {
    let b: &str = match chain {
        Chain::Evm => &canon[2.min(canon.len())..],
        Chain::Tron => canon.strip_prefix('T').unwrap_or(canon),
        Chain::Solana => canon,
        Chain::Bitcoin => match bech32_split(canon) {
            // Skip the witness-version character after the separator.
            Some((_, data)) => data.get(1..).unwrap_or(data),
            // CashAddr type char, or the base58 version character.
            None => canon.get(1..).unwrap_or(canon),
        },
    };
    b.to_ascii_lowercase()
}

/// How many characters two bodies share at the start and the end, the two
/// runs never overlapping.
fn common_ends(a: &str, b: &str) -> (usize, usize) {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let room = a.len().min(b.len()) - prefix;
    let suffix = a.iter().rev().zip(b.iter().rev()).take(room).take_while(|(x, y)| x == y).count();
    (prefix, suffix)
}

/// Whether two *different* canonical addresses on `chain` are lookalikes;
/// `Some((prefix, suffix))` with the matched lengths when they are.
pub fn lookalike(chain: Chain, a: &str, b: &str) -> Option<(usize, usize)> {
    if a == b {
        return None;
    }
    let (ba, bb) = (body(chain, a), body(chain, b));
    if ba == bb {
        // Same body, different address: base58 case variants, or the same
        // payload under another prefix. Always suspicious.
        return Some((ba.len(), 0));
    }
    let (p, s) = common_ends(&ba, &bb);
    (p >= LOOKALIKE_MIN_END && s >= LOOKALIKE_MIN_END && p + s >= LOOKALIKE_MIN_TOTAL).then_some((p, s))
}

// --- denylist ---------------------------------------------------------------

/// One denylist entry as stored: the canonical address and an optional label
/// (why it is listed, for the UI).
fn load_denylist(env: &Env) -> Result<HashMap<String, String>> {
    let Some(raw) = env.config_get(DENYLIST_KEY)? else { return Ok(HashMap::new()) };
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let mut out = HashMap::new();
    for e in v.get("entries").and_then(Value::as_array).into_iter().flatten() {
        if let Some(a) = e.get("a").and_then(Value::as_str) {
            out.insert(a.to_owned(), e.get("l").and_then(Value::as_str).unwrap_or("").to_owned());
        }
    }
    Ok(out)
}

/// Replace (or, with `append`, extend) the denylist. Each item is an address
/// string or `{Address, Label?}`. Returns the number of entries now listed.
pub fn set_denylist(env: &Env, items: &[Value], append: bool) -> Result<usize> {
    let mut list = if append { load_denylist(env)? } else { HashMap::new() };
    for it in items {
        let (addr, label) = match it {
            Value::String(s) => (s.as_str(), ""),
            Value::Object(o) => (
                o.get("Address").or_else(|| o.get("address")).and_then(Value::as_str).unwrap_or(""),
                o.get("Label").or_else(|| o.get("label")).and_then(Value::as_str).unwrap_or(""),
            ),
            _ => return Err(Error::Env("denylist entries are address strings or {Address, Label}".into())),
        };
        if addr.trim().is_empty() {
            continue;
        }
        list.insert(canonical_any(addr), label.to_owned());
    }
    let mut entries: Vec<_> = list.iter().map(|(a, l)| json!({ "a": a, "l": l })).collect();
    entries.sort_by(|x, y| x["a"].as_str().cmp(&y["a"].as_str()));
    env.config_set(DENYLIST_KEY, serde_json::to_vec(&json!({ "entries": entries })).unwrap_or_default().as_slice())?;
    Ok(list.len())
}

/// Number of entries on the denylist.
pub fn denylist_len(env: &Env) -> Result<usize> {
    Ok(load_denylist(env)?.len())
}

// --- known recipients ---------------------------------------------------------

/// Where a known address comes from.
#[derive(Clone, Debug)]
struct Known {
    canon: String,
    source: &'static str, // "contact" | "sent" | "account"
    id: String,
    name: String,
}

/// The mint of a Solana SPL history row: `Transaction:backfill` stores an SPL
/// transfer as type `spl-token`, asset `<network>.<mint>`, with the source and
/// destination TOKEN accounts as `from` / `to`, not the wallets owning them.
#[cfg(not(target_arch = "wasm32"))]
fn spl_mint(tx: &crate::models::transaction::Transaction) -> Option<[u8; 32]> {
    if tx.kind != "spl-token" {
        return None;
    }
    let mint = tx.asset.rsplit_once('.').map_or(tx.asset.as_str(), |(_, m)| m);
    bs58::decode(mint).into_vec().ok()?.try_into().ok()
}

/// Matches the token accounts of SPL rows to wallets, locally: a token
/// account is the wallet's when it is the wallet's associated token account
/// for the row's mint (Token or Token-2022 program). Derivations are cached.
/// A token account that is not an associated one (rare for wallets) stays
/// unmatched.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct SplOwners {
    atas: HashMap<(String, [u8; 32]), Vec<String>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SplOwners {
    /// Whether `token_account` is `owner`'s associated token account for `mint`.
    fn owns(&mut self, owner: &str, mint: &[u8; 32], token_account: &str) -> bool {
        self.atas
            .entry((owner.to_owned(), *mint))
            .or_insert_with(|| {
                let Some(owner) = bs58::decode(owner).into_vec().ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
                    return Vec::new();
                };
                [crate::solana_spl::SPL_TOKEN_PROGRAM_B58, crate::solana_spl::TOKEN_2022_PROGRAM_B58]
                    .iter()
                    .filter_map(|p| crate::solana_spl::derive_ata(&owner, mint, &crate::solana_spl::program_id(p)))
                    .map(|a| bs58::encode(a).into_string())
                    .collect()
            })
            .iter()
            .any(|a| a == token_account)
    }
}

/// Past sends of `chain`: canonical recipient → (count, last time), counting
/// only rows whose `from` is one of `ours`. `owners` are the wallets a Solana
/// SPL row's destination token account is matched to (see [`SplOwners`]): the
/// row then counts as a send to that wallet. Native only: the browser build
/// has no `Transaction` table.
#[cfg(not(target_arch = "wasm32"))]
fn past_sends(env: &Env, chain: Chain, ours: &HashSet<String>, owners: &[String]) -> Result<HashMap<String, (u64, String)>> {
    let mut kinds: HashMap<String, Option<String>> = HashMap::new();
    let mut out: HashMap<String, (u64, String)> = HashMap::new();
    let mut spl = SplOwners::default();
    for tx in crate::models::transaction::list(env)? {
        let kind = kinds
            .entry(tx.network.clone())
            .or_insert_with(|| crate::models::network::fetch(env, &tx.network).ok().flatten().map(|n| n.kind).filter(|k| !k.is_empty()));
        // A row on a known network of another family is skipped. Rows whose
        // network is not stored (an ephemeral `type.chainId` network leaves
        // it empty) are kept: `from` must still be one of our accounts of
        // this family, which only an address of this family can be.
        if kind.as_deref().is_some_and(|k| k != chain.network_kind()) {
            continue;
        }
        let Ok(from) = canonical(chain, &tx.from) else { continue };
        let mint = if chain == Chain::Solana { spl_mint(&tx) } else { None };
        if !ours.contains(&from) && !mint.is_some_and(|m| ours.iter().any(|o| spl.owns(o, &m, &from))) {
            continue;
        }
        let Some(mut to) = tx_recipient(chain, &tx.to, &tx.data).and_then(|t| canonical(chain, &t).ok()) else { continue };
        if let Some(m) = mint {
            if let Some(owner) = owners.iter().find(|o| spl.owns(o, &m, &to)) {
                to = owner.clone();
            }
        }
        let e = out.entry(to).or_insert((0, String::new()));
        e.0 += 1;
        if tx.created > e.1 {
            e.1 = tx.created.clone();
        }
    }
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
fn past_sends(_env: &Env, _chain: Chain, _ours: &HashSet<String>, _owners: &[String]) -> Result<HashMap<String, (u64, String)>> {
    Ok(HashMap::new())
}

/// Whether past sends are looked up on this build.
pub const HISTORY_COVERED: bool = cfg!(not(target_arch = "wasm32"));

/// The real recipient of a send: for an EVM ERC-20 `transfer(address,uint256)`
/// the address argument (the `to` of the row is the token contract), else `to`.
pub fn tx_recipient(chain: Chain, to: &str, data_hex: &str) -> Option<String> {
    if chain == Chain::Evm {
        let d = data_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
        if d.len() >= 8 + 64 && d.is_ascii() && d[..8].eq_ignore_ascii_case("a9059cbb") {
            let word = &d[8..8 + 64];
            return word[..24].bytes().all(|b| b == b'0').then(|| format!("0x{}", word[24..].to_ascii_lowercase()));
        }
        if !d.is_empty() && !d.bytes().all(|b| b == b'0') {
            // Some other contract call: `to` is the contract, not a payee.
            return None;
        }
    }
    (!to.trim().is_empty()).then(|| to.trim().to_owned())
}

/// Parameters of a recipient check.
pub struct CheckInput<'a> {
    pub chain: Chain,
    pub address: &'a str,
    /// Restrict `sentCount` to this account's sends (all accounts otherwise).
    pub account: Option<&'a crate::models::account::Account>,
}

/// Run every check; the reply is the `Recipient:check` result (see
/// `docs/wallet-security-framework.md`, G5).
pub fn check(env: &Env, input: &CheckInput<'_>) -> Result<Value> {
    let chain = input.chain;
    let canon = canonical(chain, input.address)?;

    let mut known: Vec<Known> = Vec::new();

    let accounts: Vec<_> =
        crate::models::account::list(env)?.into_iter().filter(|a| a.kind == chain.account_kind()).collect();
    let mut ours = HashSet::new();
    for a in &accounts {
        if let Ok(c) = canonical(chain, &a.address) {
            ours.insert(c.clone());
            known.push(Known { canon: c, source: "account", id: a.id.clone(), name: a.name.clone() });
        }
    }
    for c in crate::models::contact::list(env)? {
        if c.kind != chain.account_kind() {
            continue;
        }
        if let Ok(cc) = canonical(chain, &c.address) {
            known.push(Known { canon: cc, source: "contact", id: c.id, name: c.name });
        }
    }
    // Wallets an SPL row's token account may belong to: the one checked, and
    // every account and contact (whose lookalikes are looked for below).
    let owners: Vec<String> = std::iter::once(canon.clone()).chain(known.iter().map(|k| k.canon.clone())).collect();
    let sends = past_sends(env, chain, &ours, &owners)?;
    for to in sends.keys() {
        known.push(Known { canon: to.clone(), source: "sent", id: String::new(), name: String::new() });
    }
    // Sends of the selected account only, for the count.
    let (sent_count, last_sent) = match input.account {
        Some(acct) => {
            let mine: HashSet<String> = canonical(chain, &acct.address).into_iter().collect();
            past_sends(env, chain, &mine, &owners)?.remove(&canon).unwrap_or_default()
        }
        None => sends.get(&canon).cloned().unwrap_or_default(),
    };

    let contact = known.iter().find(|k| k.source == "contact" && k.canon == canon);
    let own = known.iter().find(|k| k.source == "account" && k.canon == canon);

    let mut lookalikes: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    for k in &known {
        if let Some((prefix, suffix)) = lookalike(chain, &canon, &k.canon) {
            if !seen.insert((k.canon.clone(), k.source)) {
                continue;
            }
            let mut v = json!({ "address": k.canon, "source": k.source, "prefixMatch": prefix, "suffixMatch": suffix });
            if !k.id.is_empty() {
                v["id"] = json!(k.id);
            }
            if !k.name.is_empty() {
                v["name"] = json!(k.name);
            }
            lookalikes.push(v);
        }
    }

    let denylist = load_denylist(env)?;
    let deny_label = denylist.get(&canon);
    // Any of our accounts having sent here makes it known, whichever account
    // is sending now.
    let ever_sent = sends.contains_key(&canon);
    let first_time = contact.is_none() && own.is_none() && !ever_sent;

    let mut out = json!({
        "address": canon,
        "chain": chain.as_str(),
        "isContact": contact.is_some(),
        "isOwnAccount": own.is_some(),
        "sentCount": sent_count,
        "sentBefore": ever_sent,
        "firstTime": first_time,
        "lookalikes": lookalikes,
        "denylisted": deny_label.is_some(),
        "historyCovered": HISTORY_COVERED,
    });
    if let Some(c) = contact {
        out["contact"] = json!({ "id": c.id, "name": c.name });
    }
    if let Some(a) = own {
        out["account"] = json!({ "id": a.id, "name": a.name });
    }
    if !last_sent.is_empty() {
        out["lastSent"] = json!(last_sent);
    }
    if let Some(l) = deny_label.filter(|l| !l.is_empty()) {
        out["denylistLabel"] = json!(l);
    }
    out["warnings"] = json!(warnings(&out));
    Ok(out)
}

/// The `Transaction:simulate`-style warnings for a check result:
/// `recipient_denylisted` (block), `recipient_lookalike` (warn) and
/// `recipient_first_time` (info).
pub fn warnings(result: &Value) -> Vec<Value> {
    let addr = result["address"].as_str().unwrap_or("");
    let mut out = Vec::new();
    if result["denylisted"].as_bool() == Some(true) {
        let why = result["denylistLabel"].as_str().map(|l| format!(" ({l})")).unwrap_or_default();
        out.push(json!({
            "code": "recipient_denylisted",
            "severity": "block",
            "message": format!("recipient {addr} is on the list of known malicious addresses{why} — do not send"),
            "field": "to",
        }));
    }
    for l in result["lookalikes"].as_array().into_iter().flatten() {
        let other = l["address"].as_str().unwrap_or("");
        let what = match l["source"].as_str() {
            Some("contact") => format!("your contact {}", l["name"].as_str().unwrap_or("")).trim_end().to_owned(),
            Some("account") => "one of your own accounts".to_owned(),
            _ => "an address you sent to before".to_owned(),
        };
        out.push(json!({
            "code": "recipient_lookalike",
            "severity": "warn",
            "message": format!("recipient {addr} looks like {what} ({other}) but is a different address — possible address poisoning; compare every character"),
            "field": "to",
            "lookalike": l,
        }));
    }
    if result["firstTime"].as_bool() == Some(true) {
        out.push(json!({
            "code": "recipient_first_time",
            "severity": "info",
            "message": format!("you have not sent to {addr} before and it is not a saved contact"),
            "field": "to",
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // `Transaction:backfill` stores an SPL transfer between token accounts;
    // the send counts for the wallet owning the destination's associated
    // token account (Token or Token-2022), and only when the source is ours.
    #[test]
    fn spl_history_rows_match_the_owning_wallets() {
        let env = Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let ours = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
        let payee = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
        let stranger = "DRpbCBMxVnDK7maPM5tGv6MvB3v1sRMC86PZ8okm21hy";
        let mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let acct = crate::models::account::create_view(&env, "Main", "solana", ours).unwrap();
        let net = crate::handlers::network_for_kind(&env, &json!({}), "solana").unwrap();
        let b = |s: &str| <[u8; 32]>::try_from(bs58::decode(s).into_vec().unwrap()).unwrap();
        let ata = |owner: &str, program: &str| {
            bs58::encode(crate::solana_spl::derive_ata(&b(owner), &b(mint), &crate::solana_spl::program_id(program)).unwrap()).into_string()
        };
        let row = |from: String, to: String| crate::models::transaction::Transaction {
            id: xuid::Xuid::new("tx").to_string(),
            kind: "spl-token".into(),
            asset: format!("{}.{mint}", net.key_prefix()),
            from,
            to,
            network: net.id.clone(),
            created: crate::now_rfc3339(),
            ..Default::default()
        };
        let (token, token22) = (crate::solana_spl::SPL_TOKEN_PROGRAM_B58, crate::solana_spl::TOKEN_2022_PROGRAM_B58);
        crate::models::transaction::persist(&env, &row(ata(ours, token), ata(payee, token))).unwrap();
        crate::models::transaction::persist(&env, &row(ata(ours, token22), ata(payee, token22))).unwrap();
        // Incoming: the payee's token account sent to ours. Not a send of ours.
        crate::models::transaction::persist(&env, &row(ata(payee, token), ata(ours, token))).unwrap();

        let out = check(&env, &CheckInput { chain: Chain::Solana, address: payee, account: Some(&acct) }).unwrap();
        assert_eq!(out["sentCount"], 2, "{out}");
        assert_eq!(out["sentBefore"], true);
        assert_eq!(out["firstTime"], false);
        let out = check(&env, &CheckInput { chain: Chain::Solana, address: stranger, account: None }).unwrap();
        assert_eq!(out["sentCount"], 0);
        assert_eq!(out["firstTime"], true);
        // The owner of an incoming transfer's source is no past recipient.
        assert_eq!(check(&env, &CheckInput { chain: Chain::Solana, address: ours, account: None }).unwrap()["sentBefore"], false);
    }

    const A: &str = "0x1a2b3c4d5e6f708192a3b4c5d6e7f80912ab9f8e";

    fn evm(s: &str) -> String {
        canonical(Chain::Evm, s).unwrap()
    }

    #[test]
    fn detects_families() {
        assert_eq!(Chain::detect(A), Some(Chain::Evm));
        assert_eq!(Chain::detect("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), Some(Chain::Tron));
        assert_eq!(Chain::detect("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), Some(Chain::Bitcoin));
        assert_eq!(Chain::detect("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), Some(Chain::Bitcoin));
        assert_eq!(Chain::detect("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"), Some(Chain::Bitcoin));
        assert_eq!(Chain::detect("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"), Some(Chain::Solana));
        assert_eq!(Chain::detect("hello"), None);
    }

    #[test]
    fn canonical_forms() {
        assert_eq!(evm(&A.to_ascii_uppercase().replacen("0X", "0x", 1)), A);
        assert_eq!(canonical(Chain::Bitcoin, "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ").unwrap(), "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        assert_eq!(
            canonical(Chain::Bitcoin, "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a").unwrap(),
            "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
        );
        assert!(canonical(Chain::Evm, "0x123").is_err());
        assert!(canonical(Chain::Solana, A).is_err());
        assert_eq!(canonical_any(&A.to_ascii_uppercase().replacen("0X", "0x", 1)), A);
    }

    /// Replace the middle of `a`'s body (keeping `keep_head` / `keep_tail`
    /// characters of it) with characters that differ from the original.
    fn poison(a: &str, keep_head: usize, keep_tail: usize) -> String {
        let body = &a[2..];
        let n = body.len();
        let mid: String = body[keep_head..n - keep_tail]
            .chars()
            .map(|c| if c == '0' { '1' } else { '0' })
            .collect();
        format!("0x{}{}{}", &body[..keep_head], mid, &body[n - keep_tail..])
    }

    #[test]
    fn lookalike_true_positives() {
        for (h, t) in [(4, 4), (3, 4), (3, 5), (4, 3), (5, 5), (6, 6), (10, 10)] {
            let p = poison(A, h, t);
            assert_eq!(lookalike(Chain::Evm, A, &p), Some((h, t)), "{h}+{t}: {p}");
        }
        // Mixed case is the same EVM address once canonical, not a lookalike.
        assert_eq!(lookalike(Chain::Evm, A, &evm(&A.to_ascii_uppercase().replacen("0X", "0x", 1))), None);
        // Base58 differing only in case: always a lookalike.
        let sol = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
        let sol_case = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWwM";
        assert!(lookalike(Chain::Solana, sol, sol_case).is_some());
    }

    #[test]
    fn lookalike_near_misses_are_not_flagged() {
        for (h, t) in [(3, 3), (2, 6), (6, 2), (0, 8), (8, 0), (2, 2), (0, 0)] {
            let p = poison(A, h, t);
            assert_eq!(lookalike(Chain::Evm, A, &p), None, "{h}+{t}: {p}");
        }
        assert_eq!(lookalike(Chain::Evm, A, A), None);
        // Vanity contracts sharing a long zero prefix only.
        assert_eq!(
            lookalike(Chain::Evm, "0x00000000000c2e074ec69a0dfb2997ba6c7d2e1e", "0x000000000022d473030f116ddee9f6b43ac78ba3"),
            None
        );
    }

    #[test]
    fn bodies_skip_fixed_prefixes() {
        // Tron: the leading T is not part of the match.
        assert_eq!(body(Chain::Tron, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), "r7nhqjekqxgtci8q8zy4pl8otszgjlj6t");
        // bech32: hrp, separator and witness version dropped.
        assert_eq!(body(Chain::Bitcoin, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), "ar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        assert_eq!(body(Chain::Bitcoin, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), "bvbmseystwetqtfn5au4m4gfg7xjanvn2");
        assert_eq!(body(Chain::Evm, A), &A[2..]);
    }

    #[test]
    fn erc20_transfer_recipient_is_decoded() {
        let data = format!("0xa9059cbb000000000000000000000000{}{}", &A[2..], "0".repeat(63) + "1");
        assert_eq!(tx_recipient(Chain::Evm, "0xdac17f958d2ee523a2206206994597c13d831ec7", &data).as_deref(), Some(A));
        assert_eq!(tx_recipient(Chain::Evm, A, "0x").as_deref(), Some(A));
        assert_eq!(tx_recipient(Chain::Evm, A, "0x095ea7b3").as_deref(), None);
        assert_eq!(tx_recipient(Chain::Solana, "x", "").as_deref(), Some("x"));
    }
}
