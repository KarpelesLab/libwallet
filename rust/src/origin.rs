//! dApp origin checks for the injected provider (`Web3:request`).
//!
//! Everything here works on the origin the host passes with each request (the
//! requesting frame's `scheme://host[:port]`):
//!
//! - [`Origin::parse`] normalises it: lowercase scheme and host, default port
//!   dropped, a Unicode host encoded to its punycode (`xn--`) form, and the
//!   reverse, a punycode host decoded for display ([`Origin::unicode`]).
//! - [`analyze`] classifies it as `trusted` (an exact origin of the curated
//!   list), `lookalike` (resembles a trusted origin without being it),
//!   `phishing` (on the host-loaded denylist) or `unknown`, with warnings for
//!   punycode, mixed-script and whole-script-confusable labels.
//! - The phishing denylist is loaded by the host (`Web3:setPhishingList`) in
//!   MetaMask's `eth-phishing-detect` config format and matched the way that
//!   project's detector (`@metamask/phishing-controller` `PhishingDetector`)
//!   does: allowlist first, then blocklist, then fuzzy (Levenshtein) matching.
//!   A listed origin is refused before any prompt, on every method.
//! - Secure-context gating: a non-loopback `http://` origin is refused unless
//!   the host opted in (`Web3:setConfig {AllowInsecureOrigins: true}`).
//!
//! The trusted list is embedded (`origin_data/trusted_dapps.json`); hosts can
//! extend or replace it with `Web3:setTrustedOrigins`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};

use crate::Env;

/// Config keys (the `config` table) for the host-set state.
const CFG_PHISHING: &str = "web3:phishingList";
const CFG_TRUSTED: &str = "web3:trustedOrigins";
const CFG_INSECURE: &str = "web3:allowInsecureOrigins";

/// The curated trusted-dApp list shipped with libwallet.
const TRUSTED_DAPPS_JSON: &str = include_str!("origin_data/trusted_dapps.json");

/// What connecting grants, for the connect prompt (WSC 4.2 / THRE-004).
pub const CONNECT_DISCLOSURE: &str = "This site will be able to see the addresses you select, and through them your balances and on-chain activity. It will be able to ask you to approve transactions and sign messages; nothing is signed or sent without your approval.";

// --- Origin parsing / normalisation ----------------------------------------

/// A normalised origin: lowercase scheme, lowercase ASCII (punycode) host with
/// no trailing dot, and the port when it is not the scheme's default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    /// ASCII host; an IPv6 literal without its brackets.
    pub host: String,
    pub port: Option<String>,
    /// The raw authority carried a `user@` part (never the case for an origin
    /// taken from a webview's frame API; flagged when present).
    pub had_userinfo: bool,
}

impl Origin {
    /// Parse an origin or a full URL (path, query and fragment are dropped).
    /// None when there is no `scheme://host`.
    pub fn parse(raw: &str) -> Option<Origin> {
        let (scheme, rest) = raw.trim().split_once("://")?;
        if scheme.is_empty() {
            return None;
        }
        let scheme = scheme.to_ascii_lowercase();
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let mut authority = &rest[..end];
        let mut had_userinfo = false;
        if let Some((_, h)) = authority.rsplit_once('@') {
            authority = h;
            had_userinfo = true;
        }
        let (host, port) = if let Some(after) = authority.strip_prefix('[') {
            let close = after.find(']')?;
            let port = after[close + 1..].strip_prefix(':').map(str::to_owned);
            (after[..close].to_ascii_lowercase(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p.to_owned())),
                None => (authority.to_owned(), None),
            }
        };
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return None;
        }
        let host = host_to_ascii(host);
        let port = port.filter(|p| !p.is_empty()).filter(|p| {
            !matches!((scheme.as_str(), p.as_str()), ("https", "443") | ("http", "80") | ("wss", "443") | ("ws", "80"))
        });
        Some(Origin { scheme, host, port, had_userinfo })
    }

    fn host_for_url(host: &str) -> String {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    }

    /// The full ASCII origin, `scheme://host[:port]`.
    pub fn ascii(&self) -> String {
        let mut s = format!("{}://{}", self.scheme, Self::host_for_url(&self.host));
        if let Some(p) = &self.port {
            s.push(':');
            s.push_str(p);
        }
        s
    }

    /// The host with every `xn--` label decoded (labels that fail to decode
    /// are kept as they are).
    pub fn host_unicode(&self) -> String {
        self.host
            .split('.')
            .map(|l| decode_label(l).unwrap_or_else(|| l.to_owned()))
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The full origin with the host decoded, for display next to [`ascii`].
    ///
    /// [`ascii`]: Origin::ascii
    pub fn unicode(&self) -> String {
        let mut s = format!("{}://{}", self.scheme, Self::host_for_url(&self.host_unicode()));
        if let Some(p) = &self.port {
            s.push(':');
            s.push_str(p);
        }
        s
    }

    /// Whether the host is a loopback name or address (`localhost`,
    /// `*.localhost`, `127.0.0.0/8`, `::1`).
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }

    /// Whether a browser would treat a page at this origin as a secure
    /// context: https (or wss), or a loopback host.
    pub fn is_secure(&self) -> bool {
        matches!(self.scheme.as_str(), "https" | "wss") || self.is_loopback()
    }
}

/// Whether `host` (lowercase, no brackets) is loopback: `localhost`,
/// `*.localhost`, an address in `127.0.0.0/8`, or `::1`.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Lowercase a host and encode its non-ASCII labels to punycode.
fn host_to_ascii(host: &str) -> String {
    if host.is_ascii() {
        return host.to_ascii_lowercase();
    }
    use unicode_normalization::UnicodeNormalization;
    let folded: String = host.nfc().collect::<String>().to_lowercase();
    folded
        .split('.')
        .map(|l| if l.is_ascii() { l.to_owned() } else { format!("xn--{}", punycode_encode(l)) })
        .collect::<Vec<_>>()
        .join(".")
}

/// Decode one `xn--` label. None for a label without the prefix or one that
/// does not decode (or does not re-encode to itself).
fn decode_label(label: &str) -> Option<String> {
    let body = label.get(..4).filter(|p| p.eq_ignore_ascii_case("xn--")).map(|_| &label[4..])?;
    let out = punycode_decode(&body.to_ascii_lowercase())?;
    (punycode_encode(&out) == body.to_ascii_lowercase()).then_some(out)
}

// --- RFC 3492 punycode -------------------------------------------------------

const PC_BASE: u32 = 36;
const PC_TMIN: u32 = 1;
const PC_TMAX: u32 = 26;
const PC_SKEW: u32 = 38;
const PC_DAMP: u32 = 700;
const PC_BIAS: u32 = 72;
const PC_N: u32 = 128;

fn pc_adapt(mut delta: u32, numpoints: u32, first: bool) -> u32 {
    delta = if first { delta / PC_DAMP } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((PC_BASE - PC_TMIN) * PC_TMAX) / 2 {
        delta /= PC_BASE - PC_TMIN;
        k += PC_BASE;
    }
    k + (PC_BASE - PC_TMIN + 1) * delta / (delta + PC_SKEW)
}

fn pc_threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        PC_TMIN
    } else if k >= bias + PC_TMAX {
        PC_TMAX
    } else {
        k - bias
    }
}

fn pc_digit(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

/// Decode a punycode string (without the `xn--` prefix).
pub fn punycode_decode(input: &str) -> Option<String> {
    let (basic, ext) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (PC_N, 0u32, PC_BIAS);
    let bytes = ext.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = PC_BASE;
        loop {
            let b = *bytes.get(pos)?;
            pos += 1;
            let digit = match b {
                b'a'..=b'z' => u32::from(b - b'a'),
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'0'..=b'9' => u32::from(b - b'0') + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = pc_threshold(k, bias);
            if digit < t {
                break;
            }
            w = w.checked_mul(PC_BASE - t)?;
            k += PC_BASE;
        }
        let len = out.len() as u32 + 1;
        bias = pc_adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

/// Encode a string to punycode (without the `xn--` prefix).
pub fn punycode_encode(input: &str) -> String {
    let chars: Vec<u32> = input.chars().map(u32::from).collect();
    let mut out: String = input.chars().filter(char::is_ascii).collect();
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (PC_N, 0u32, PC_BIAS);
    while (h as usize) < chars.len() {
        let Some(m) = chars.iter().copied().filter(|&c| c >= n).min() else { break };
        delta = delta.saturating_add((m - n).saturating_mul(h + 1));
        n = m;
        for &c in &chars {
            if c < n {
                delta = delta.saturating_add(1);
            }
            if c == n {
                let mut q = delta;
                let mut k = PC_BASE;
                loop {
                    let t = pc_threshold(k, bias);
                    if q < t {
                        break;
                    }
                    out.push(pc_digit(t + (q - t) % (PC_BASE - t)));
                    q = (q - t) / (PC_BASE - t);
                    k += PC_BASE;
                }
                out.push(pc_digit(q));
                bias = pc_adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.saturating_add(1);
        n += 1;
    }
    out
}

// --- Homograph helpers -------------------------------------------------------

/// Map a character to the Latin letter (or digit-lookalike) it is commonly
/// confused with; diacritics are stripped by the caller (NFD).
fn confusable_latin(c: char) -> Option<char> {
    Some(match c {
        // Cyrillic
        'а' => 'a', 'в' => 'b', 'е' | 'ё' | 'є' => 'e', 'һ' => 'h', 'і' | 'ї' => 'i', 'ј' => 'j', 'к' => 'k',
        'ӏ' => 'l', 'м' => 'm', 'н' => 'h', 'о' => 'o', 'р' => 'p', 'ԛ' => 'q', 'с' => 'c', 'ѕ' => 's',
        'т' => 't', 'у' => 'y', 'ԝ' => 'w', 'х' => 'x', 'ԁ' => 'd', 'ь' => 'b', 'п' => 'n', 'г' => 'r',
        // Greek
        'α' => 'a', 'β' => 'b', 'ε' => 'e', 'η' => 'n', 'ι' => 'i', 'κ' => 'k', 'ν' => 'v', 'ο' => 'o',
        'ρ' => 'p', 'τ' => 't', 'υ' => 'u', 'χ' => 'x', 'γ' => 'y', 'ω' => 'w',
        // Latin lookalikes outside a-z
        'ı' => 'i', 'ɩ' => 'i', 'ℓ' => 'l', 'ɡ' => 'g', 'ß' => 'b',
        _ => return None,
    })
}

/// A comparison skeleton: NFD with combining marks dropped, confusables mapped
/// to Latin, then `0`→`o`, `1`/`i`-like→`l`, `rn`→`m`, `vv`→`w`.
fn skeleton(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let mapped: String = s
        .nfd()
        .filter(|c| !unicode_normalization::char::is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .map(|c| confusable_latin(c).unwrap_or(c))
        .map(|c| match c {
            '0' => 'o',
            '1' | '|' => 'l',
            _ => c,
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

/// A label made only of non-Latin letters that all have a Latin lookalike
/// (`аррӏе` in Cyrillic): it reads as an ASCII word it is not.
fn whole_script_confusable(label: &str) -> bool {
    let mut any_non_ascii = false;
    for c in label.chars() {
        if c.is_ascii_digit() || c == '-' {
            continue;
        }
        if c.is_ascii() {
            return false;
        }
        any_non_ascii = true;
        if confusable_latin(c).is_none() {
            return false;
        }
    }
    any_non_ascii
}

/// Levenshtein distance over chars.
pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

// --- Trusted list ------------------------------------------------------------

/// One trusted dApp: an exact origin and a display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedDapp {
    /// Normalised (ASCII) origin.
    pub origin: String,
    pub name: String,
}

fn parse_trusted(list: &Value) -> Result<Vec<TrustedDapp>, String> {
    let arr = list.as_array().ok_or("trusted origins must be an array of {Origin, Name}")?;
    let mut out = Vec::with_capacity(arr.len());
    for e in arr {
        let get = |k: &str, alt: &str| e.get(k).or_else(|| e.get(alt)).and_then(Value::as_str).unwrap_or("");
        let raw = get("origin", "Origin");
        let o = Origin::parse(raw).ok_or_else(|| format!("invalid trusted origin {raw:?}"))?;
        if o.scheme != "https" {
            return Err(format!("trusted origin {raw:?} must be https"));
        }
        let name = get("name", "Name");
        out.push(TrustedDapp { origin: o.ascii(), name: if name.is_empty() { o.host.clone() } else { name.to_owned() } });
    }
    Ok(out)
}

/// The embedded curated list.
pub fn builtin_trusted() -> Vec<TrustedDapp> {
    let v: Value = serde_json::from_str(TRUSTED_DAPPS_JSON).expect("origin_data/trusted_dapps.json is valid JSON");
    parse_trusted(&v).expect("origin_data/trusted_dapps.json entries are valid")
}

/// The effective trusted list: the embedded one, extended or replaced by the
/// host's `Web3:setTrustedOrigins`.
pub fn trusted_list(env: &Env) -> Vec<TrustedDapp> {
    let stored = env
        .config_get(CFG_TRUSTED)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let Some(stored) = stored else { return builtin_trusted() };
    let extra = stored.get("origins").map(parse_trusted).and_then(Result::ok).unwrap_or_default();
    if stored.get("replace").and_then(Value::as_bool).unwrap_or(false) {
        return extra;
    }
    let mut all = builtin_trusted();
    for e in extra {
        match all.iter_mut().find(|t| t.origin == e.origin) {
            Some(t) => t.name = e.name,
            None => all.push(e),
        }
    }
    all
}

/// Store the host's trusted origins: `replace` false adds them to the
/// embedded list (a same-origin entry renames it), true uses them instead.
/// An empty list with `replace` false restores the embedded list.
pub fn set_trusted(env: &Env, origins: &Value, replace: bool) -> Result<Vec<TrustedDapp>, String> {
    let parsed = parse_trusted(origins)?;
    let stored = json!({
        "replace": replace,
        "origins": parsed.iter().map(|t| json!({ "origin": t.origin, "name": t.name })).collect::<Vec<_>>(),
    });
    env.config_set(CFG_TRUSTED, stored.to_string().as_bytes()).map_err(|e| e.to_string())?;
    Ok(trusted_list(env))
}

/// The last two labels of a host: a stand-in for its registrable domain
/// (enough for the curated list, whose entries are all directly under a TLD).
fn site_of(host: &str) -> &str {
    let mut dots = host.rmatch_indices('.');
    dots.next();
    match dots.next() {
        Some((i, _)) => &host[i + 1..],
        None => host,
    }
}

/// Whether `host` (ASCII) is a lookalike of the trusted `t_host`: same
/// skeleton, one edit away, the trusted host embedded in it, or the trusted
/// brand used as a word on another site. A host on the trusted site itself
/// (same last two labels) is never a lookalike.
fn lookalike_of(host: &str, host_unicode: &str, t_host: &str) -> bool {
    if host == t_host {
        return false;
    }
    let t_site = site_of(t_host);
    if host == t_site || host.ends_with(&format!(".{t_site}")) {
        return false;
    }
    let (sh, st) = (skeleton(host_unicode), skeleton(t_host));
    if sh == st {
        return true;
    }
    if st.chars().count() >= 6 && levenshtein(&sh, &st) <= 1 {
        return true;
    }
    // The trusted host as a run of labels inside this one
    // (`app.uniswap.org.evil.example`, `app.uniswap.org-claim.example`).
    if sh.contains(&format!("{st}.")) || sh.contains(&format!("{st}-")) {
        return true;
    }
    // The brand (first label of the trusted site) as a whole word on another
    // site: `uniswap-airdrop.example`, `uniswap.co`, `unlswap.example`.
    let brand = skeleton(t_site.split('.').next().unwrap_or(""));
    if brand.chars().count() < 5 {
        return false;
    }
    let labels: Vec<&str> = sh.split('.').collect();
    let words = labels[..labels.len().saturating_sub(1)].iter().flat_map(|l| l.split('-'));
    for w in words {
        if w == brand || (brand.chars().count() >= 7 && levenshtein(w, &brand) == 1) {
            return true;
        }
    }
    false
}

// --- Phishing list (eth-phishing-detect) -------------------------------------

/// MetaMask's `DEFAULT_TOLERANCE` (phishing-controller `utils.ts`), used when
/// the config carries a `fuzzylist` but no `tolerance`.
const DEFAULT_TOLERANCE: usize = 3;

/// A parsed `eth-phishing-detect` config.
#[derive(Debug, Default)]
pub struct PhishingList {
    allow: HashSet<String>,
    block: HashSet<String>,
    /// (domain, fuzzy form: the domain without its last label).
    fuzzy: Vec<(String, String)>,
    tolerance: usize,
    version: Value,
    /// Blocklist entries with a path, which an origin cannot match.
    skipped_paths: usize,
}

/// The outcome of a denylist check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhishingVerdict {
    /// Matched nothing.
    None,
    /// On the allowlist (an exact domain or a parent of it): never blocked.
    Allow(String),
    /// On the blocklist (domain or parent), or an IPFS CID label listed.
    Block(String),
    /// Within `tolerance` edits of a fuzzylist entry.
    Fuzzy(String),
}

/// The domain parts, TLD first (MetaMask `domainToParts`).
fn domain_parts(d: &str) -> Vec<&str> {
    d.split('.').rev().collect()
}

/// MetaMask `domainPartsToFuzzyForm`: every label but the TLD.
fn fuzzy_form(domain: &str) -> String {
    let parts = domain_parts(domain);
    parts[1..].iter().rev().copied().collect::<Vec<_>>().join(".")
}

/// Whether a label looks like an IPFS CID (MetaMask's CID regex; only the
/// lowercase base32 `b…` form can appear in a hostname).
fn is_cid_label(l: &str) -> bool {
    l.len() >= 59 && l.starts_with('b') && l[1..].bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
}

impl PhishingList {
    /// Parse a config: `blacklist` / `whitelist` / `fuzzylist` / `tolerance` /
    /// `version` (the legacy keys of `src/config.json`), or the same lists
    /// under `blocklist` / `allowlist`. Non-string entries are skipped, as
    /// MetaMask does; entries with a path are skipped too (an origin has no
    /// path to match them against).
    pub fn parse(v: &Value) -> Result<PhishingList, String> {
        let obj = v.as_object().ok_or("phishing list must be a JSON object")?;
        let list = |a: &str, b: &str| -> Option<&Vec<Value>> { obj.get(a).or_else(|| obj.get(b)).and_then(Value::as_array) };
        let (block, allow, fuzzy) = (list("blacklist", "blocklist"), list("whitelist", "allowlist"), list("fuzzylist", "fuzzylist"));
        if block.is_none() && allow.is_none() && fuzzy.is_none() {
            return Err("phishing list has none of blacklist / whitelist / fuzzylist".into());
        }
        let mut out = PhishingList { version: obj.get("version").cloned().unwrap_or(Value::Null), ..Default::default() };
        let norm = |e: &Value, skipped: &mut usize| -> Option<String> {
            let s = e.as_str()?.trim().trim_end_matches('.').to_ascii_lowercase();
            if s.contains('/') {
                *skipped += 1;
                return None;
            }
            (!s.is_empty()).then_some(s)
        };
        let mut skipped = 0;
        for e in block.into_iter().flatten() {
            if let Some(d) = norm(e, &mut skipped) {
                out.block.insert(d);
            }
        }
        let mut ignored = 0;
        for e in allow.into_iter().flatten() {
            if let Some(d) = norm(e, &mut ignored) {
                out.allow.insert(d);
            }
        }
        for e in fuzzy.into_iter().flatten() {
            if let Some(d) = norm(e, &mut ignored) {
                let f = fuzzy_form(&d);
                out.fuzzy.push((d, f));
            }
        }
        out.skipped_paths = skipped;
        out.tolerance = match obj.get("tolerance") {
            None | Some(Value::Null) => DEFAULT_TOLERANCE,
            Some(t) => t.as_u64().ok_or("tolerance must be a non-negative integer")? as usize,
        };
        Ok(out)
    }

    /// The first parent-or-self of `host` found in `set` (MetaMask
    /// `matchPartsAgainstList`: the entry's labels equal the host's last labels).
    fn suffix_in(set: &HashSet<String>, host: &str) -> Option<String> {
        let mut h = host;
        loop {
            if set.contains(h) {
                return Some(h.to_owned());
            }
            h = h.split_once('.')?.1;
        }
    }

    /// Check an ASCII hostname, in MetaMask's order: a listed IPFS CID, then
    /// the allowlist, then the blocklist, then fuzzy matching (www. stripped).
    pub fn check(&self, host: &str) -> PhishingVerdict {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(cid) = host.split('.').find(|l| is_cid_label(l) && self.block.contains(*l)) {
            return PhishingVerdict::Block(cid.to_owned());
        }
        if let Some(m) = Self::suffix_in(&self.allow, &host) {
            return PhishingVerdict::Allow(m);
        }
        if let Some(m) = Self::suffix_in(&self.block, &host) {
            return PhishingVerdict::Block(m);
        }
        if self.tolerance > 0 {
            let f = fuzzy_form(&host);
            let f = f.strip_prefix("www.").unwrap_or(&f);
            if let Some((d, _)) = self.fuzzy.iter().find(|(_, t)| levenshtein(f, t) <= self.tolerance) {
                return PhishingVerdict::Fuzzy(d.clone());
            }
        }
        PhishingVerdict::None
    }

    /// Sizes, for `Web3:setPhishingList` / `Web3:phishingListStatus`.
    pub fn status(&self) -> Value {
        json!({
            "loaded": true,
            "version": self.version,
            "blocklist": self.block.len(),
            "allowlist": self.allow.len(),
            "fuzzylist": self.fuzzy.len(),
            "tolerance": self.tolerance,
            "skippedPathEntries": self.skipped_paths,
        })
    }
}

/// Parsed phishing lists, per Env (by `vault_scope`), so a 100k-entry list is
/// parsed once rather than on every request. `None` caches "no list stored".
fn phishing_cache() -> &'static Mutex<HashMap<u64, Option<Arc<PhishingList>>>> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Option<Arc<PhishingList>>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The host-loaded phishing list, if any (read from the config table on first
/// use, so a list loaded before a restart keeps protecting).
pub fn phishing_list(env: &Env) -> Option<Arc<PhishingList>> {
    let scope = env.vault_scope();
    if let Some(cached) = phishing_cache().lock().unwrap_or_else(|e| e.into_inner()).get(&scope) {
        return cached.clone();
    }
    let loaded = env
        .config_get(CFG_PHISHING)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| PhishingList::parse(&v).ok())
        .map(Arc::new);
    phishing_cache().lock().unwrap_or_else(|e| e.into_inner()).insert(scope, loaded.clone());
    loaded
}

/// Load (replace) the phishing list, or clear it with `null`. Returns the
/// list's status.
pub fn set_phishing_list(env: &Env, list: &Value) -> Result<Value, String> {
    let scope = env.vault_scope();
    if list.is_null() {
        env.config_set(CFG_PHISHING, b"").map_err(|e| e.to_string())?;
        phishing_cache().lock().unwrap_or_else(|e| e.into_inner()).insert(scope, None);
        return Ok(json!({ "loaded": false }));
    }
    let parsed = PhishingList::parse(list)?;
    let status = parsed.status();
    env.config_set(CFG_PHISHING, list.to_string().as_bytes()).map_err(|e| e.to_string())?;
    phishing_cache().lock().unwrap_or_else(|e| e.into_inner()).insert(scope, Some(Arc::new(parsed)));
    Ok(status)
}

/// The current list's status (`{"loaded": false}` when none).
pub fn phishing_status(env: &Env) -> Value {
    phishing_list(env).map(|l| l.status()).unwrap_or_else(|| json!({ "loaded": false }))
}

/// A phishing hit for `origin`, as `(type, match)`: `("blocklist", d)` or
/// `("fuzzy", d)`.
pub fn phishing_match(env: &Env, origin: &Origin) -> Option<(&'static str, String)> {
    match phishing_list(env)?.check(&origin.host) {
        PhishingVerdict::Block(m) => Some(("blocklist", m)),
        PhishingVerdict::Fuzzy(m) => Some(("fuzzy", m)),
        _ => None,
    }
}

// --- Insecure-origin opt-in --------------------------------------------------

/// Whether the host opted in to non-loopback `http://` origins.
pub fn allow_insecure(env: &Env) -> bool {
    env.config_get(CFG_INSECURE).ok().flatten().is_some_and(|v| v == b"1")
}

pub fn set_allow_insecure(env: &Env, on: bool) -> crate::Result<()> {
    env.config_set(CFG_INSECURE, if on { b"1" } else { b"0" })
}

/// The secure-context rule for `Web3:request`: an `http`/`ws` origin is
/// refused unless its host is loopback or the host opted in. Other schemes are
/// not judged here. Returns the refusal message.
pub fn insecure_refusal(env: &Env, origin: &Origin) -> Option<String> {
    if !matches!(origin.scheme.as_str(), "http" | "ws") || origin.is_loopback() || allow_insecure(env) {
        return None;
    }
    Some(format!(
        "Insecure origin {}: the wallet is only available to https pages (http is allowed for localhost / loopback, or when the app enables AllowInsecureOrigins).",
        origin.ascii()
    ))
}

// --- Analysis ----------------------------------------------------------------

fn warning(code: &str, severity: &str, message: String) -> Value {
    json!({ "code": code, "severity": severity, "message": message })
}

/// Classify `raw` and collect its warnings. None when it is not an origin.
pub fn analyze(env: &Env, raw: &str) -> Option<Value> {
    let o = Origin::parse(raw)?;
    let trusted = trusted_list(env);
    let phishing = phishing_list(env).map(|l| l.check(&o.host)).unwrap_or(PhishingVerdict::None);
    Some(analyze_with(&o, &trusted, &phishing))
}

/// [`analyze`] against a given trusted list and denylist verdict.
pub fn analyze_with(o: &Origin, trusted: &[TrustedDapp], phishing: &PhishingVerdict) -> Value {
    let ascii = o.ascii();
    let host_unicode = o.host_unicode();
    let mut warnings = Vec::new();

    if o.had_userinfo {
        warnings.push(warning("origin_userinfo", "warn", "The address carries a user name before '@'; the real site is the part after it.".into()));
    }
    let labels: Vec<&str> = o.host.split('.').collect();
    let puny = labels.iter().any(|l| l.len() >= 4 && l[..4].eq_ignore_ascii_case("xn--"));
    if puny {
        if host_unicode == o.host {
            warnings.push(warning("invalid_punycode", "warn", format!("The host {} has an xn-- label that does not decode.", o.host)));
        } else {
            warnings.push(warning("punycode", "warn", format!("The host {} is an internationalised name; it displays as {host_unicode}.", o.host)));
        }
    }
    for label in host_unicode.split('.') {
        if crate::names::label_mixes_scripts(label) {
            warnings.push(warning("mixed_script", "warn", format!("The label {label:?} mixes Latin, Greek or Cyrillic letters, a common way to imitate another site.")));
        } else if whole_script_confusable(label) {
            warnings.push(warning("confusable_script", "warn", format!("The label {label:?} is written in non-Latin letters that look like {:?}.", skeleton(label))));
        }
    }
    if o.host.parse::<std::net::IpAddr>().is_ok() && !o.is_loopback() {
        warnings.push(warning("ip_address", "info", "The site is a bare IP address, not a domain name.".into()));
    }
    if !o.is_secure() {
        warnings.push(warning("insecure_origin", "warn", "The connection to this site is not encrypted (http).".into()));
    } else if o.scheme == "http" {
        warnings.push(warning("loopback_origin", "info", "The site runs on this device (localhost).".into()));
    }

    let exact = trusted.iter().find(|t| t.origin == ascii);
    let same_host = exact.is_none().then(|| trusted.iter().find(|t| Origin::parse(&t.origin).is_some_and(|to| to.host == o.host))).flatten();
    if let Some(t) = same_host {
        warnings.push(warning("trusted_host_other_origin", "warn", format!("{} is trusted only at {}; this is {ascii}.", t.name, t.origin)));
    }
    let lookalike = if exact.is_some() || same_host.is_some() {
        None
    } else {
        trusted.iter().find(|t| Origin::parse(&t.origin).is_some_and(|to| lookalike_of(&o.host, &host_unicode, &to.host)))
    };
    if let Some(t) = lookalike {
        warnings.push(warning("lookalike", "warn", format!("This site resembles {} ({}) but is not it.", t.name, t.origin)));
    }

    let mut out = json!({
        "origin": ascii,
        "originUnicode": o.unicode(),
        "scheme": o.scheme,
        "host": o.host,
        "hostUnicode": host_unicode,
        "secureContext": o.is_secure(),
        "loopback": o.is_loopback(),
    });
    if let Some(p) = &o.port {
        out["port"] = json!(p);
    }
    let classification = match phishing {
        PhishingVerdict::Block(m) | PhishingVerdict::Fuzzy(m) => {
            let kind = if matches!(phishing, PhishingVerdict::Block(_)) { "blocklist" } else { "fuzzy" };
            out["phishing"] = json!({ "type": kind, "match": m });
            warnings.insert(0, warning("phishing", "block", format!("This site is on the phishing denylist ({kind} match: {m}).")));
            "phishing"
        }
        _ if exact.is_some() => "trusted",
        _ if lookalike.is_some() => "lookalike",
        _ => "unknown",
    };
    if let PhishingVerdict::Allow(m) = phishing {
        out["denylistAllowlisted"] = json!(m);
    }
    out["classification"] = json!(classification);
    out["trusted"] = json!(classification == "trusted");
    if let (Some(t), "trusted") = (exact, classification) {
        out["knownName"] = json!(t.name);
    }
    if let Some(t) = lookalike {
        out["lookalikeOf"] = json!({ "origin": t.origin, "name": t.name });
    }
    out["warnings"] = Value::Array(warnings);
    out
}

/// Add the origin fields and the disclosure to a `connect` request value:
/// `origin`, `originUnicode`, `originClassification`, `originTrusted`,
/// `knownName`, `lookalikeOf`, `originWarnings`, `disclosure`.
pub fn annotate_connect(env: &Env, host_key: &str, v: &mut Value) {
    if let Some(a) = analyze(env, host_key) {
        v["origin"] = a["origin"].clone();
        v["originUnicode"] = a["originUnicode"].clone();
        v["originClassification"] = a["classification"].clone();
        v["originTrusted"] = a["trusted"].clone();
        if let Some(n) = a.get("knownName") {
            v["knownName"] = n.clone();
        }
        if let Some(l) = a.get("lookalikeOf") {
            v["lookalikeOf"] = l.clone();
        }
        v["originWarnings"] = a["warnings"].clone();
    }
    v["disclosure"] = json!({
        "accountRead": true,
        "requestSignatures": true,
        "requestTransactions": true,
        "text": CONNECT_DISCLOSURE,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(s: &str) -> Origin {
        Origin::parse(s).unwrap()
    }

    fn classify(s: &str) -> Value {
        analyze_with(&o(s), &builtin_trusted(), &PhishingVerdict::None)
    }

    fn codes(a: &Value) -> Vec<String> {
        a["warnings"].as_array().unwrap().iter().map(|w| w["code"].as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn origin_parse_normalises() {
        let x = o("HTTPS://App.Uniswap.ORG.:443/swap?x=1#y");
        assert_eq!(x.ascii(), "https://app.uniswap.org");
        assert_eq!(o("http://localhost:8080").ascii(), "http://localhost:8080");
        assert_eq!(o("http://[::1]:3000/").ascii(), "http://[::1]:3000");
        assert!(o("http://[::1]:3000/").is_loopback());
        assert!(o("https://evil.example@app.uniswap.org").had_userinfo);
        assert_eq!(o("https://evil.example@app.uniswap.org").host, "app.uniswap.org");
        assert!(Origin::parse("app.uniswap.org").is_none());
        assert!(Origin::parse("https://").is_none());
    }

    #[test]
    fn punycode_round_trips_rfc_vectors() {
        for (u, p) in [("bücher", "bcher-kva"), ("münchen", "mnchen-3ya"), ("аррӏе", "80ak6aa92e"), ("例え", "r8jz45g")] {
            assert_eq!(punycode_encode(u), p, "{u}");
            assert_eq!(punycode_decode(p).as_deref(), Some(u), "{p}");
        }
        assert_eq!(punycode_decode("99999999999999999999"), None);
        // A Unicode host is keyed by its punycode form, and displayed decoded.
        let x = o("https://аррӏе.com");
        assert_eq!(x.ascii(), "https://xn--80ak6aa92e.com");
        assert_eq!(x.unicode(), "https://аррӏе.com");
    }

    #[test]
    fn punycode_and_homograph_warnings() {
        // Whole-script Cyrillic "apple".
        let a = classify("https://xn--80ak6aa92e.com");
        assert_eq!(a["hostUnicode"], "аррӏе.com");
        assert!(codes(&a).contains(&"punycode".into()));
        assert!(codes(&a).contains(&"confusable_script".into()), "{a}");
        // Latin with one Cyrillic "а": mixed script.
        let mixed = format!("https://xn--{}.org", punycode_encode("uniswаp"));
        let a = classify(&mixed);
        assert!(codes(&a).contains(&"mixed_script".into()), "{a}");
        // ...and a lookalike of the trusted app.uniswap.org? No: a different
        // site name, but its brand word matches Uniswap's.
        assert_eq!(a["classification"], "lookalike", "{a}");
        // A legitimate IDN in one script gets the punycode notice only.
        let a = classify("https://xn--mnchen-3ya.de");
        assert_eq!(codes(&a), vec!["punycode".to_string()]);
        assert_eq!(a["classification"], "unknown");
        // Plain ASCII: no warnings.
        assert!(codes(&classify("https://example.com")).is_empty());
    }

    #[test]
    fn trusted_classification_is_exact_origin() {
        let a = classify("https://app.uniswap.org/#/swap");
        assert_eq!(a["classification"], "trusted");
        assert_eq!(a["trusted"], true);
        assert_eq!(a["knownName"], "Uniswap");
        // Another port, scheme or subdomain is not the trusted origin.
        for other in ["https://app.uniswap.org:8443", "https://beta.app.uniswap.org", "https://uniswap.org"] {
            let a = classify(other);
            assert_eq!(a["classification"], "unknown", "{other}");
            assert!(a.get("knownName").is_none());
        }
        assert!(codes(&classify("https://app.uniswap.org:8443")).contains(&"trusted_host_other_origin".into()));
    }

    #[test]
    fn lookalikes_of_trusted_origins() {
        for (host, of) in [
            ("https://app.unlswap.org", "Uniswap"),          // one edit
            ("https://app-uniswap.org", "Uniswap"),          // one edit
            ("https://app.uniswap.org.claim.example", "Uniswap"), // embedded
            ("https://uniswap-airdrop.example", "Uniswap"),  // brand word
            ("https://app.uniswap.co", "Uniswap"),           // other TLD
            ("https://0pensea.io", "OpenSea"),               // digit for letter
            ("https://revoke.cash.example", "Revoke.cash"),
        ] {
            let a = classify(host);
            assert_eq!(a["classification"], "lookalike", "{host}: {a}");
            assert_eq!(a["lookalikeOf"]["name"], of, "{host}");
            assert!(codes(&a).contains(&"lookalike".into()));
        }
        // blür.io: the same skeleton as blur.io.
        let a = classify(&format!("https://xn--{}.io", punycode_encode("blür")));
        assert_eq!(a["lookalikeOf"]["name"], "Blur", "{a}");
        // Not lookalikes: unrelated sites, the trusted site's own subdomains,
        // and words that merely contain a brand.
        for host in ["https://example.com", "https://docs.uniswap.org", "https://opensearch.org", "https://blurry.io", "https://lido.example"] {
            assert_eq!(classify(host)["classification"], "unknown", "{host}");
        }
    }

    #[test]
    fn insecure_and_ip_warnings() {
        assert!(codes(&classify("http://dapp.example")).contains(&"insecure_origin".into()));
        let a = classify("http://127.0.0.1:8545");
        assert_eq!(a["secureContext"], true);
        assert!(codes(&a).contains(&"loopback_origin".into()));
        assert!(codes(&classify("https://203.0.113.7")).contains(&"ip_address".into()));
    }

    /// The fixture: the entries of MetaMask's live `src/config.json` that the
    /// eth-phishing-detect test suite (`test/test-config.ts`) exercises, with
    /// the live config's `tolerance` (1) and `version` (2).
    fn mm_fixture() -> PhishingList {
        PhishingList::parse(&json!({
            "version": 2,
            "tolerance": 1,
            "fuzzylist": ["cryptokitties.co", "etherscan.io", "launchpad.ethereum.org", "makerfoundation.com",
                          "metamask.io", "myetherwallet.com", "opensea.io", "satoshilabs.com"],
            "whitelist": ["metamask.io", "metamask.com", "etherscan.io", "myetherwallet.com", "opensea.io",
                          "cryptokitties.co", "launchpad.ethereum.org", "makerfoundation.com", "satoshilabs.com"],
            "blacklist": ["tornadoeth.cash", "test.metamask-phishing.io", "tornado.cash", "sites.google.com/view/scam"],
        }))
        .unwrap()
    }

    /// eth-phishing-detect's own cases (`test/test-config.ts`, "legacy config").
    #[test]
    fn phishing_list_matches_eth_phishing_detect_test_cases() {
        let l = mm_fixture();
        // testBlocklist (blacklist hit; "metamask.money" is the fuzzylist case)
        for d in ["tornadoeth.cash", "tornadoeth.cash.", "test.metamask-phishing.io", "tornado.cash"] {
            assert!(matches!(l.check(d), PhishingVerdict::Block(_)), "{d}");
        }
        assert_eq!(l.check("metamask.money"), PhishingVerdict::Fuzzy("metamask.io".into()));
        // testAllowlist (and subdomains)
        for d in ["metamask.io", "metamask.com", "etherscan.io", "www.metamask.io", "portfolio.metamask.com",
                  "faucet.metamask.io", "zero.metamask.io", "zero-faucet.metamask.io", "www.myetherwallet.com"] {
            assert!(matches!(l.check(d), PhishingVerdict::Allow(_)), "{d}");
        }
        // testFuzzylist
        for d in ["metmask.io", "myetherwallet.cx", "myetherwallet.aaa", "myetherwallet.za", "myetherwallet.z"] {
            assert!(matches!(l.check(d), PhishingVerdict::Fuzzy(_)), "{d}: {:?}", l.check(d));
        }
        // testAnyType(false, …): not phishing
        for d in ["localhost", "http", "https", "127.0.0.1", "example.com", "ethereum.org", "etherid.org", "ether.cards",
                  "easyeth.com", "etherdomain.com", "ethnews.com", "cryptocompare.com", "kraken.com",
                  "myetherwallet.groovehq.com", "dether.io", "ethermine.org", "slaask.com", "ethereumdev.io",
                  "ethereumdev.kr", "etherplan.com", "etherplay.io", "ethtrade.org", "ethereumpool.co", "estream.to",
                  "ethereum.os.tc", "theethereum.wiki", "taas.fund", "tether.to", "ether.direct", "themem.io",
                  "metajack.im", "mestatalsl.biz", "thregg.com", "steem.io", "ethereum1.cz", "metalab.co",
                  "originprotocol.com"] {
            assert!(matches!(l.check(d), PhishingVerdict::None | PhishingVerdict::Allow(_)), "{d}: {:?}", l.check(d));
        }
        // testNoMatch
        assert_eq!(l.check("MetaMask"), PhishingVerdict::None);
        assert_eq!(l.check("bancor"), PhishingVerdict::None);
        assert_eq!(l.status()["skippedPathEntries"], 1);
    }

    /// The same cases against MetaMask's full live list. Download
    /// https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json
    /// and run with `EPD_CONFIG=/path/to/config.json cargo test --lib -- --ignored live_eth_phishing_detect`.
    #[test]
    #[ignore]
    fn live_eth_phishing_detect_config() {
        let path = std::env::var("EPD_CONFIG").expect("EPD_CONFIG");
        let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let t = std::time::Instant::now();
        let l = PhishingList::parse(&v).unwrap();
        eprintln!("parsed {} in {:?}", l.status(), t.elapsed());
        for d in ["metamask.money", "tornadoeth.cash", "tornadoeth.cash.", "test.metamask-phishing.io", "tornado.cash"] {
            assert!(matches!(l.check(d), PhishingVerdict::Block(_) | PhishingVerdict::Fuzzy(_)), "{d}");
        }
        for d in ["metamask.io", "metamask.com", "etherscan.io", "www.metamask.io", "portfolio.metamask.com", "www.myetherwallet.com"] {
            assert!(matches!(l.check(d), PhishingVerdict::Allow(_)), "{d}");
        }
        for d in ["metmask.io", "myetherwallet.cx", "myetherwallet.aaa", "myetherwallet.za", "myetherwallet.z"] {
            assert!(matches!(l.check(d), PhishingVerdict::Fuzzy(_) | PhishingVerdict::Block(_)), "{d}");
        }
        for d in ["localhost", "127.0.0.1", "example.com", "ethereum.org", "kraken.com", "metajack.im", "originprotocol.com"] {
            assert!(matches!(l.check(d), PhishingVerdict::None | PhishingVerdict::Allow(_)), "{d}: {:?}", l.check(d));
        }
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            let _ = l.check("some.random.subdomain.example.com");
        }
        eprintln!("1000 checks in {:?}", t.elapsed());
    }

    #[test]
    fn phishing_whitelist_overrides_blacklist_and_fuzzy() {
        let l = PhishingList::parse(&json!({
            "blacklist": ["evil.example", "good.evil.example"],
            "whitelist": ["good.evil.example", "metamesk.io"],
            "fuzzylist": ["metamask.io"],
            "tolerance": 2,
        }))
        .unwrap();
        assert_eq!(l.check("evil.example"), PhishingVerdict::Block("evil.example".into()));
        assert_eq!(l.check("deep.sub.evil.example"), PhishingVerdict::Block("evil.example".into()));
        assert_eq!(l.check("good.evil.example"), PhishingVerdict::Allow("good.evil.example".into()));
        assert_eq!(l.check("x.good.evil.example"), PhishingVerdict::Allow("good.evil.example".into()));
        assert_eq!(l.check("metamesk.io"), PhishingVerdict::Allow("metamesk.io".into()));
        assert_eq!(l.check("www.metamasq.io"), PhishingVerdict::Fuzzy("metamask.io".into()));
        // Default tolerance (3) when absent; 0 turns fuzzy matching off.
        let d = PhishingList::parse(&json!({ "fuzzylist": ["metamask.io"] })).unwrap();
        assert_eq!(d.status()["tolerance"], 3);
        let off = PhishingList::parse(&json!({ "fuzzylist": ["metamask.io"], "tolerance": 0 })).unwrap();
        assert_eq!(off.check("metamask.money"), PhishingVerdict::None);
        // External key names are accepted too.
        let ext = PhishingList::parse(&json!({ "blocklist": ["bad.example"], "allowlist": [] })).unwrap();
        assert!(matches!(ext.check("bad.example"), PhishingVerdict::Block(_)));
        assert!(PhishingList::parse(&json!({ "foo": [] })).is_err());
        assert!(PhishingList::parse(&json!([])).is_err());
    }

    #[test]
    fn phishing_list_is_persisted_and_cached_per_env() {
        let env = Env::init_memory().unwrap();
        assert_eq!(phishing_status(&env)["loaded"], false);
        let st = set_phishing_list(&env, &json!({ "blacklist": ["evil.example"], "version": 7 })).unwrap();
        assert_eq!(st["blocklist"], 1);
        assert_eq!(phishing_match(&env, &o("https://login.evil.example")), Some(("blocklist", "evil.example".into())));
        // A fresh cache entry reloads from the config table.
        phishing_cache().lock().unwrap().remove(&env.vault_scope());
        assert_eq!(phishing_status(&env)["version"], 7);
        set_phishing_list(&env, &Value::Null).unwrap();
        assert_eq!(phishing_match(&env, &o("https://evil.example")), None);
        phishing_cache().lock().unwrap().remove(&env.vault_scope());
        assert_eq!(phishing_status(&env)["loaded"], false);
    }

    #[test]
    fn trusted_list_extend_and_replace() {
        let env = Env::init_memory().unwrap();
        let n = builtin_trusted().len();
        assert!(n >= 10);
        let l = set_trusted(&env, &json!([{ "Origin": "https://dapp.example/", "Name": "My dApp" }]), false).unwrap();
        assert_eq!(l.len(), n + 1);
        assert_eq!(analyze(&env, "https://dapp.example").unwrap()["knownName"], "My dApp");
        let l = set_trusted(&env, &json!([{ "origin": "https://dapp.example", "name": "Only" }]), true).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(analyze(&env, "https://app.uniswap.org").unwrap()["classification"], "unknown");
        assert!(set_trusted(&env, &json!([{ "origin": "http://dapp.example" }]), false).is_err());
        set_trusted(&env, &json!([]), false).unwrap();
        assert_eq!(trusted_list(&env).len(), n);
    }

    #[test]
    fn insecure_origins_need_opt_in() {
        let env = Env::init_memory().unwrap();
        assert!(insecure_refusal(&env, &o("http://192.168.1.10:3000")).is_some());
        assert!(insecure_refusal(&env, &o("http://dapp.example")).is_some());
        for ok in ["http://localhost:3000", "http://127.0.0.1", "http://[::1]:8080", "http://app.localhost", "https://dapp.example"] {
            assert!(insecure_refusal(&env, &o(ok)).is_none(), "{ok}");
        }
        set_allow_insecure(&env, true).unwrap();
        assert!(insecure_refusal(&env, &o("http://192.168.1.10:3000")).is_none());
        set_allow_insecure(&env, false).unwrap();
        assert!(insecure_refusal(&env, &o("http://192.168.1.10:3000")).is_some());
    }
}
