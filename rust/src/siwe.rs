//! Sign-In With Ethereum (EIP-4361) and Sign-In With Solana message parsing,
//! and the checks a wallet runs before prompting for one.
//!
//! A sign-in message names the site it logs into (`domain`, and a `URI`). A
//! phishing page can ask the user to sign a message for a *different* site,
//! then replay the signature there. The requesting origin is known to the
//! wallet (it comes from the webview's per-frame API), so a mismatch is
//! refused before any prompt ([`Analysis::blocking`]); softer problems (wrong
//! address, wrong chain, expired) become warnings the prompt shows.
//!
//! The message format is the EIP-4361 ABNF:
//!
//! ```text
//! [scheme "://"] domain " wants you to sign in with your Ethereum account:" LF
//! address LF
//! LF
//! [statement LF]
//! LF
//! "URI: " uri LF
//! "Version: " version LF
//! "Chain ID: " chain-id LF
//! "Nonce: " nonce LF
//! "Issued At: " issued-at
//! [LF "Expiration Time: " expiration-time]
//! [LF "Not Before: " not-before]
//! [LF "Request ID: " request-id]
//! [LF "Resources:" *(LF "- " uri)]
//! ```
//!
//! Sign-In With Solana (the Wallet Standard `solana:signIn` message) uses the
//! same layout with "Solana account" in the header and a base58 address.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// Which sign-in flavour a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// EIP-4361, "… sign in with your Ethereum account:".
    Ethereum,
    /// Sign-In With Solana, "… sign in with your Solana account:".
    Solana,
}

impl Family {
    fn header_suffix(self) -> &'static str {
        match self {
            Family::Ethereum => " wants you to sign in with your Ethereum account:",
            Family::Solana => " wants you to sign in with your Solana account:",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Family::Ethereum => "Sign-In With Ethereum",
            Family::Solana => "Sign-In With Solana",
        }
    }
}

/// A parsed sign-in message. Only the header (`domain`) is guaranteed: the
/// rest is filled as far as the message follows the format, and `malformed`
/// says what was missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// The optional `scheme://` before the domain (EIP-4361 allows it).
    pub scheme: Option<String>,
    /// RFC 3986 authority: `[userinfo@]host[:port]`.
    pub domain: String,
    pub address: String,
    pub statement: Option<String>,
    pub uri: Option<String>,
    pub version: Option<String>,
    pub chain_id: Option<String>,
    pub nonce: Option<String>,
    pub issued_at: Option<String>,
    pub expiration_time: Option<String>,
    pub not_before: Option<String>,
    pub request_id: Option<String>,
    pub resources: Vec<String>,
    /// Why the message does not follow the format (empty when it does).
    pub malformed: Vec<String>,
}

impl Message {
    /// The fields under the lowercase, space-less keys the Dart
    /// `MessageSignRequest.siweFields` documents (`domain`, `address`, `uri`,
    /// `version`, `chainid`, `nonce`, `issuedat`, `expirationtime`,
    /// `notbefore`, `requestid`, `resources`), plus `scheme` and `statement`
    /// when present. `resources` is newline-separated.
    pub fn fields(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        let mut put = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                m.insert(k.to_owned(), v.clone());
            }
        };
        put("scheme", &self.scheme);
        put("domain", &Some(self.domain.clone()));
        put("address", &(!self.address.is_empty()).then(|| self.address.clone()));
        put("statement", &self.statement);
        put("uri", &self.uri);
        put("version", &self.version);
        put("chainid", &self.chain_id);
        put("nonce", &self.nonce);
        put("issuedat", &self.issued_at);
        put("expirationtime", &self.expiration_time);
        put("notbefore", &self.not_before);
        put("requestid", &self.request_id);
        if !self.resources.is_empty() {
            m.insert("resources".into(), self.resources.join("\n"));
        }
        m
    }
}

/// Parse `text` as a sign-in message of `family`. `None` when the first line
/// is not the sign-in header: such a message is a plain message, not a
/// sign-in. A message with the header but a broken body is still returned
/// (with [`Message::malformed`] set), so its domain is checked all the same.
pub fn parse(text: &str, family: Family) -> Option<Message> {
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let header = lines.next()?;
    let authority_part = header.strip_suffix(family.header_suffix())?;
    if authority_part.is_empty() || authority_part.chars().any(char::is_whitespace) {
        return None;
    }
    let mut msg = Message::default();
    match authority_part.split_once("://") {
        Some((scheme, domain)) => {
            msg.scheme = Some(scheme.to_owned());
            msg.domain = domain.to_owned();
        }
        None => msg.domain = authority_part.to_owned(),
    }
    if msg.domain.is_empty() {
        return None;
    }

    let rest: Vec<&str> = lines.collect();
    let mut i = 0;
    match rest.first() {
        Some(a) if !a.is_empty() && !a.contains(": ") => {
            msg.address = (*a).to_owned();
            i = 1;
        }
        _ => msg.malformed.push("missing address line".into()),
    }
    // Everything up to the first field line is the (optional) statement,
    // surrounded by blank lines.
    let is_field = |l: &str| l == "Resources:" || FIELDS.iter().any(|k| l.strip_prefix(k).is_some_and(|r| r.starts_with(": ")));
    let start = rest.iter().skip(i).position(|l| is_field(l)).map_or(rest.len(), |p| p + i);
    let statement: Vec<&str> = rest[i.min(start)..start].iter().copied().filter(|l| !l.is_empty()).collect();
    if !statement.is_empty() {
        msg.statement = Some(statement.join("\n"));
    }

    let mut in_resources = false;
    for line in &rest[start..] {
        if in_resources {
            if let Some(r) = line.strip_prefix("- ") {
                msg.resources.push(r.to_owned());
                continue;
            }
            in_resources = false;
        }
        if *line == "Resources:" {
            in_resources = true;
            continue;
        }
        let Some((key, val)) = line.split_once(": ") else {
            if !line.is_empty() {
                msg.malformed.push(format!("unexpected line {line:?}"));
            }
            continue;
        };
        let slot = match key {
            "URI" => &mut msg.uri,
            "Version" => &mut msg.version,
            "Chain ID" => &mut msg.chain_id,
            "Nonce" => &mut msg.nonce,
            "Issued At" => &mut msg.issued_at,
            "Expiration Time" => &mut msg.expiration_time,
            "Not Before" => &mut msg.not_before,
            "Request ID" => &mut msg.request_id,
            _ => {
                msg.malformed.push(format!("unknown field {key:?}"));
                continue;
            }
        };
        if slot.is_some() {
            msg.malformed.push(format!("duplicate field {key:?}"));
            continue;
        }
        *slot = Some(val.to_owned());
    }
    // EIP-4361 requires these; the Solana variant makes them optional.
    if family == Family::Ethereum {
        for (name, v) in [
            ("URI", &msg.uri),
            ("Version", &msg.version),
            ("Chain ID", &msg.chain_id),
            ("Nonce", &msg.nonce),
            ("Issued At", &msg.issued_at),
        ] {
            if v.is_none() {
                msg.malformed.push(format!("missing {name}"));
            }
        }
    }
    Some(msg)
}

/// The `Key: value` fields of the message body, in order.
const FIELDS: &[&str] =
    &["URI", "Version", "Chain ID", "Nonce", "Issued At", "Expiration Time", "Not Before", "Request ID"];

/// The context a sign-in message is checked against.
pub struct Context<'a> {
    /// The requesting frame's `scheme://host[:port]` (the permission key).
    pub origin: &'a str,
    /// The address that will sign.
    pub signer: &'a str,
    /// The active chain: an EVM chain id in decimal, or a Solana cluster name
    /// (`mainnet`, `devnet`, `testnet`). `None` skips the chain check.
    pub chain_id: Option<&'a str>,
    /// The current time, Unix seconds.
    pub now: i64,
}

/// What a wallet does with a sign-in message: the parsed message, the
/// warnings to show, and the reason to refuse it outright, if any.
pub struct Analysis {
    pub family: Family,
    pub message: Message,
    /// `{code, severity, message, field}` objects (the Dart `TxSignWarning`
    /// shape). Blocking ones (severity `block`) are listed too.
    pub warnings: Vec<Value>,
    /// Set when the message must be refused before any prompt: its domain or
    /// URI names another site than the requesting origin.
    pub blocking: Option<String>,
}

fn warning(code: &str, severity: &str, field: &str, message: String) -> Value {
    json!({ "code": code, "severity": severity, "message": message, "field": field })
}

/// Parse `text` and check it against `ctx`. `None` for a message that is not
/// a sign-in message.
pub fn analyze(text: &str, family: Family, ctx: &Context) -> Option<Analysis> {
    let message = parse(text, family)?;
    let mut warnings = Vec::new();
    let mut blocking = None;
    let name = family.name();
    let origin = Authority::from_origin(ctx.origin);

    // Domain: must be the requesting origin's host and port, and its scheme
    // when the message names one.
    let domain_ok = match (&origin, Authority::parse(message.scheme.as_deref(), &message.domain)) {
        (Some(o), Some(d)) => {
            o.host == d.host
                && o.port == d.port_or(message.scheme.as_deref().unwrap_or(&o.scheme))
                && message.scheme.as_deref().is_none_or(|s| s.eq_ignore_ascii_case(&o.scheme))
        }
        _ => false,
    };
    if !domain_ok {
        let shown = match &message.scheme {
            Some(s) => format!("{s}://{}", message.domain),
            None => message.domain.clone(),
        };
        let m = format!("{name} message is for {shown}, but it was requested by {}", ctx.origin);
        warnings.push(warning("siwe_domain_mismatch", "block", "domain", m.clone()));
        blocking = Some(m);
    }

    // URI: when it is a URL with an authority, it must be on the requesting
    // origin too. A URI without one (`did:`, `urn:`) cannot be compared.
    if let Some(uri) = &message.uri {
        match (url_authority(uri), &origin) {
            (Some((scheme, auth)), Some(o)) => {
                let ok = Authority::parse(Some(&scheme), &auth)
                    .is_some_and(|u| u.host == o.host && u.port_or(&scheme) == o.port && scheme.eq_ignore_ascii_case(&o.scheme));
                if !ok {
                    let m = format!("{name} message URI {uri} is not on the requesting origin {}", ctx.origin);
                    warnings.push(warning("siwe_uri_mismatch", "block", "uri", m.clone()));
                    blocking.get_or_insert(m);
                }
            }
            _ => warnings.push(warning(
                "siwe_uri_unverifiable",
                "warn",
                "uri",
                format!("{name} message URI {uri} is not a web address; it cannot be checked against {}", ctx.origin),
            )),
        }
    }

    if !message.address.is_empty() {
        let same = match family {
            Family::Ethereum => message.address.eq_ignore_ascii_case(ctx.signer),
            Family::Solana => message.address == ctx.signer,
        };
        if !same {
            warnings.push(warning(
                "siwe_address_mismatch",
                "warn",
                "address",
                format!("{name} message is for address {}, but {} will sign it", message.address, ctx.signer),
            ));
        }
    }

    if let (Some(want), Some(active)) = (&message.chain_id, ctx.chain_id) {
        let same = match family {
            Family::Ethereum => want.trim() == active,
            Family::Solana => want.trim().strip_prefix("solana:").unwrap_or(want.trim()) == active,
        };
        if !same {
            warnings.push(warning(
                "siwe_chain_mismatch",
                "warn",
                "chainid",
                format!("{name} message is for chain {want}, but the active chain is {active}"),
            ));
        }
    }

    if let Some(t) = &message.expiration_time {
        match unix(t) {
            Some(exp) if exp <= ctx.now => warnings.push(warning(
                "siwe_expired",
                "warn",
                "expirationtime",
                format!("{name} message expired at {t}"),
            )),
            Some(_) => {}
            None => message_bad_time(&mut warnings, name, "expirationtime", t),
        }
    }
    if let Some(t) = &message.not_before {
        match unix(t) {
            Some(nb) if nb > ctx.now => warnings.push(warning(
                "siwe_not_yet_valid",
                "warn",
                "notbefore",
                format!("{name} message is not valid before {t}"),
            )),
            Some(_) => {}
            None => message_bad_time(&mut warnings, name, "notbefore", t),
        }
    }
    if let Some(t) = &message.issued_at {
        if unix(t).is_none() {
            message_bad_time(&mut warnings, name, "issuedat", t);
        }
    }
    if !message.malformed.is_empty() {
        warnings.push(warning(
            "siwe_malformed",
            "warn",
            "",
            format!("{name} message does not follow the standard format: {}", message.malformed.join("; ")),
        ));
    }

    Some(Analysis { family, message, warnings, blocking })
}

fn message_bad_time(warnings: &mut Vec<Value>, name: &str, field: &str, t: &str) {
    warnings.push(warning(
        "siwe_malformed",
        "warn",
        field,
        format!("{name} message has an invalid timestamp {t:?}"),
    ));
}

/// RFC 3339 timestamp → Unix seconds.
fn unix(t: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(t.trim()).ok().map(|d| d.timestamp())
}

/// `scheme://authority` of an absolute URL, or `None` when it has no
/// authority component.
fn url_authority(uri: &str) -> Option<(String, String)> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    let auth: String = rest.chars().take_while(|&c| c != '/' && c != '?' && c != '#').collect();
    (!auth.is_empty()).then(|| (scheme.to_owned(), auth))
}

/// A host and effective port, compared case-insensitively on the host.
struct Authority {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl Authority {
    /// `[userinfo@]host[:port]` (IPv6 hosts in brackets). The userinfo is
    /// dropped: `dapp.example@evil.example` is the host `evil.example`.
    fn parse(scheme: Option<&str>, auth: &str) -> Option<Authority> {
        let hostport = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
        let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
            let (h, after) = rest.split_once(']')?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':')?.parse::<u16>().ok()?),
            };
            (format!("[{}]", h.to_ascii_lowercase()), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_ascii_lowercase(), Some(p.parse::<u16>().ok()?)),
                None => (hostport.to_ascii_lowercase(), None),
            }
        };
        if host.is_empty() {
            return None;
        }
        Some(Authority { scheme: scheme.unwrap_or("").to_ascii_lowercase(), host, port })
    }

    /// The requesting origin (`scheme://host[:port]`), with its effective port.
    fn from_origin(origin: &str) -> Option<Authority> {
        let (scheme, auth) = url_authority(origin)?;
        let mut a = Authority::parse(Some(&scheme), &auth)?;
        a.port = a.port_or(&scheme);
        Some(a)
    }

    /// The port, or the default port of `scheme` when none is given.
    fn port_or(&self, scheme: &str) -> Option<u16> {
        self.port.or(match scheme.to_ascii_lowercase().as_str() {
            "https" | "wss" => Some(443),
            "http" | "ws" => Some(80),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example message of EIP-4361 ("Example message to be signed",
    /// https://eips.ethereum.org/EIPS/eip-4361).
    const EIP4361_EXAMPLE: &str = "example.com wants you to sign in with your Ethereum account:
0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2

I accept the ExampleOrg Terms of Service: https://example.com/tos

URI: https://example.com/login
Version: 1
Chain ID: 1
Nonce: 32891756
Issued At: 2021-09-30T16:25:24Z
Resources:
- ipfs://bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq/
- https://example.com/my-web2-claim.json";

    /// EIP-4361 "Example message with scheme, domain and port".
    const EIP4361_SCHEME_PORT: &str = "https://example.com:3388 wants you to sign in with your Ethereum account:
0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2

I accept the ExampleOrg Terms of Service: https://example.com/tos

URI: https://example.com:3388/login
Version: 1
Chain ID: 1
Nonce: 32891756
Issued At: 2021-09-30T16:25:24Z
Resources:
- ipfs://bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq/
- https://example.com/my-web2-claim.json";

    const SIGNER: &str = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
    /// 2021-09-30T17:00:00Z, shortly after the examples' Issued At.
    const NOW: i64 = 1_633_021_200;

    fn ctx(origin: &str) -> Context<'_> {
        Context { origin, signer: SIGNER, chain_id: Some("1"), now: NOW }
    }

    fn codes(a: &Analysis) -> Vec<&str> {
        a.warnings.iter().map(|w| w["code"].as_str().unwrap()).collect()
    }

    #[test]
    fn parses_the_eip4361_example() {
        let m = parse(EIP4361_EXAMPLE, Family::Ethereum).unwrap();
        assert_eq!(m.scheme, None);
        assert_eq!(m.domain, "example.com");
        assert_eq!(m.address, "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
        assert_eq!(m.statement.as_deref(), Some("I accept the ExampleOrg Terms of Service: https://example.com/tos"));
        assert_eq!(m.uri.as_deref(), Some("https://example.com/login"));
        assert_eq!(m.version.as_deref(), Some("1"));
        assert_eq!(m.chain_id.as_deref(), Some("1"));
        assert_eq!(m.nonce.as_deref(), Some("32891756"));
        assert_eq!(m.issued_at.as_deref(), Some("2021-09-30T16:25:24Z"));
        assert_eq!(m.resources.len(), 2);
        assert!(m.malformed.is_empty(), "{:?}", m.malformed);
        let f = m.fields();
        assert_eq!(f["chainid"], "1");
        assert_eq!(f["issuedat"], "2021-09-30T16:25:24Z");
        assert_eq!(
            f["resources"],
            "ipfs://bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq/\nhttps://example.com/my-web2-claim.json"
        );

        let a = analyze(EIP4361_EXAMPLE, Family::Ethereum, &ctx("https://example.com")).unwrap();
        assert!(a.blocking.is_none());
        assert!(a.warnings.is_empty(), "{:?}", a.warnings);
    }

    #[test]
    fn parses_the_scheme_and_port_example() {
        let m = parse(EIP4361_SCHEME_PORT, Family::Ethereum).unwrap();
        assert_eq!(m.scheme.as_deref(), Some("https"));
        assert_eq!(m.domain, "example.com:3388");
        let a = analyze(EIP4361_SCHEME_PORT, Family::Ethereum, &ctx("https://example.com:3388")).unwrap();
        assert!(a.blocking.is_none() && a.warnings.is_empty(), "{:?}", a.warnings);
        // The port is part of the origin.
        for other in ["https://example.com", "https://example.com:3389", "http://example.com:3388"] {
            let a = analyze(EIP4361_SCHEME_PORT, Family::Ethereum, &ctx(other)).unwrap();
            assert!(a.blocking.is_some(), "{other}");
        }
    }

    #[test]
    fn no_statement_and_optional_fields() {
        let text = "example.com wants you to sign in with your Ethereum account:\n0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\n\n\nURI: https://example.com\nVersion: 1\nChain ID: 1\nNonce: abc12345\nIssued At: 2021-09-30T16:25:24.000Z\nExpiration Time: 2021-09-30T16:30:24Z\nNot Before: 2021-09-30T16:25:24Z\nRequest ID: 42";
        let m = parse(text, Family::Ethereum).unwrap();
        assert_eq!(m.statement, None);
        assert_eq!(m.request_id.as_deref(), Some("42"));
        assert!(m.malformed.is_empty(), "{:?}", m.malformed);
    }

    #[test]
    fn domain_mismatch_is_blocking() {
        let a = analyze(EIP4361_EXAMPLE, Family::Ethereum, &ctx("https://evil.example")).unwrap();
        assert!(a.blocking.as_deref().unwrap().contains("example.com"));
        assert!(codes(&a).contains(&"siwe_domain_mismatch"));
        // A subdomain is another origin, and so is a parent domain.
        for origin in ["https://app.example.com", "https://com", "https://example.com.evil.example"] {
            assert!(analyze(EIP4361_EXAMPLE, Family::Ethereum, &ctx(origin)).unwrap().blocking.is_some(), "{origin}");
        }
        // userinfo does not change the host: "example.com@evil.example" is evil.example.
        let spoof = EIP4361_EXAMPLE.replacen("example.com wants", "example.com@evil.example wants", 1);
        assert!(analyze(&spoof, Family::Ethereum, &ctx("https://example.com")).unwrap().blocking.is_some());
        // Case of the host does not matter; the default port may be explicit.
        let upper = EIP4361_EXAMPLE.replacen("example.com wants", "EXAMPLE.com:443 wants", 1);
        assert!(analyze(&upper, Family::Ethereum, &ctx("https://example.com")).unwrap().blocking.is_none());
    }

    #[test]
    fn uri_mismatch_is_blocking() {
        let text = EIP4361_EXAMPLE.replace("URI: https://example.com/login", "URI: https://evil.example/login");
        let a = analyze(&text, Family::Ethereum, &ctx("https://example.com")).unwrap();
        assert!(a.blocking.as_deref().unwrap().contains("evil.example"));
        assert_eq!(codes(&a), ["siwe_uri_mismatch"]);
        // A non-URL URI cannot be compared: warned, not refused.
        let did = EIP4361_EXAMPLE.replace("URI: https://example.com/login", "URI: did:key:z6Mk");
        let a = analyze(&did, Family::Ethereum, &ctx("https://example.com")).unwrap();
        assert!(a.blocking.is_none());
        assert_eq!(codes(&a), ["siwe_uri_unverifiable"]);
    }

    #[test]
    fn address_and_chain_mismatch_warn() {
        let c = Context { origin: "https://example.com", signer: "0x1111111111111111111111111111111111111111", chain_id: Some("137"), now: NOW };
        let a = analyze(EIP4361_EXAMPLE, Family::Ethereum, &c).unwrap();
        assert!(a.blocking.is_none());
        assert_eq!(codes(&a), ["siwe_address_mismatch", "siwe_chain_mismatch"]);
        assert!(a.warnings.iter().all(|w| w["severity"] == "warn"));
    }

    #[test]
    fn expired_and_not_yet_valid_warn() {
        let text = EIP4361_EXAMPLE.replace(
            "Issued At: 2021-09-30T16:25:24Z",
            "Issued At: 2021-09-30T16:25:24Z\nExpiration Time: 2021-09-30T16:30:00Z\nNot Before: 2021-10-01T00:00:00+02:00",
        );
        let a = analyze(&text, Family::Ethereum, &ctx("https://example.com")).unwrap();
        assert!(a.blocking.is_none());
        assert_eq!(codes(&a), ["siwe_expired", "siwe_not_yet_valid"]);
        // Still valid an hour earlier.
        let a = analyze(&text, Family::Ethereum, &Context { now: NOW - 3600, ..ctx("https://example.com") }).unwrap();
        assert_eq!(codes(&a), ["siwe_not_yet_valid"]);
    }

    #[test]
    fn plain_messages_are_not_sign_in() {
        for text in [
            "Hello world",
            "",
            "Welcome! Sign this message to log in.\nexample.com wants you to sign in with your Ethereum account:",
            " wants you to sign in with your Ethereum account:\n0x00",
            "example.com wants you to sign in with your Solana account:\nabc",
        ] {
            assert!(parse(text, Family::Ethereum).is_none(), "{text:?}");
        }
    }

    #[test]
    fn a_broken_body_still_checks_the_domain() {
        let text = "evil.example wants you to sign in with your Ethereum account:\n0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\n";
        let a = analyze(text, Family::Ethereum, &ctx("https://example.com")).unwrap();
        assert!(a.blocking.is_some());
        assert!(codes(&a).contains(&"siwe_malformed"));
    }

    /// The Sign-In With Solana message as Phantom's reference implementation
    /// builds it (github.com/phantom/sign-in-with-solana, `createSignInMessageText`).
    #[test]
    fn sign_in_with_solana() {
        let text = "example.com wants you to sign in with your Solana account:
2VAgP3dtMDvxkRtVTyB1R5wQ7mkCzVbdMS6ZNY7tLMbP

Clicking Sign or Approve only means you have proved this wallet is owned by you.

URI: https://example.com
Version: 1
Chain ID: mainnet
Nonce: 32891756
Issued At: 2021-09-30T16:25:24Z";
        assert!(parse(text, Family::Ethereum).is_none());
        let signer = "2VAgP3dtMDvxkRtVTyB1R5wQ7mkCzVbdMS6ZNY7tLMbP";
        let c = Context { origin: "https://example.com", signer, chain_id: Some("mainnet"), now: NOW };
        let a = analyze(text, Family::Solana, &c).unwrap();
        assert!(a.blocking.is_none() && a.warnings.is_empty(), "{:?}", a.warnings);
        assert_eq!(a.message.fields()["chainid"], "mainnet");
        let c = Context { chain_id: Some("devnet"), signer: "Other1111111111111111111111111111111111111", ..c };
        let a = analyze(text, Family::Solana, &c).unwrap();
        assert_eq!(codes(&a), ["siwe_address_mismatch", "siwe_chain_mismatch"]);
        let c = Context { origin: "https://evil.example", ..c };
        assert!(analyze(text, Family::Solana, &c).unwrap().blocking.is_some());
        // The Solana flavour needs only the header and address.
        let minimal = "example.com wants you to sign in with your Solana account:\n2VAgP3dtMDvxkRtVTyB1R5wQ7mkCzVbdMS6ZNY7tLMbP";
        let c = Context { origin: "https://example.com", signer, chain_id: Some("mainnet"), now: NOW };
        let a = analyze(minimal, Family::Solana, &c).unwrap();
        assert!(a.blocking.is_none() && a.warnings.is_empty(), "{:?}", a.warnings);
    }
}
