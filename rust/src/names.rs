//! Name resolution (port of wltnames). ENS (Ethereum) resolves a name to an
//! address via two eth_call hops: registry.resolver(namehash) then
//! resolver.addr(namehash). Uses the blocking RPC client.

use purecrypto::hash::keccak256;
use serde_json::json;

use crate::{Error, Result};

/// The canonical ENS registry on Ethereum mainnet.
const ENS_REGISTRY: &str = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e";
/// `resolver(bytes32)` selector.
const SEL_RESOLVER: [u8; 4] = [0x01, 0x78, 0xb8, 0xbf];
/// `addr(bytes32)` selector.
const SEL_ADDR: [u8; 4] = [0x3b, 0x3b, 0x57, 0xde];

/// Unicode format characters (general category Cf) and variation selectors:
/// invisible, so a name carrying one renders like another name while hashing
/// to a different node. Listed by hand — no category tables in this crate.
fn is_invisible_format_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD                  // soft hyphen
        | 0x034F                // combining grapheme joiner
        | 0x0600..=0x0605
        | 0x061C                // arabic letter mark
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x115F..=0x1160       // hangul fillers
        | 0x17B4..=0x17B5
        | 0x180B..=0x180F       // mongolian selectors / vowel separator
        | 0x200B..=0x200F       // zero width space/joiners, LRM/RLM
        | 0x202A..=0x202E       // bidi embeddings/overrides
        | 0x2060..=0x206F       // word joiner, invisible operators, bidi isolates
        | 0x3164                // hangul filler
        | 0xFE00..=0xFE0F       // variation selectors
        | 0xFEFF                // BOM / zero width no-break space
        | 0xFFA0                // halfwidth hangul filler
        | 0xFFF9..=0xFFFB       // interlinear annotation
        | 0x110BD
        | 0x110CD
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF     // tags, variation selectors supplement
    )
}

/// Normalize an ENS name before hashing — a conservative interim for ENSIP-15,
/// whose full mapping/validity tables this crate does not carry.
///
/// The name is trimmed, NFC-normalized and lowercased. It is then REFUSED
/// (rather than hashed as typed) when a label is empty or holds whitespace, a
/// control character, an invisible format character or variation selector
/// (zero-width joiners, bidi controls, BOM…), a character that is still
/// uppercase after case folding, or a compatibility form (fullwidth letters,
/// ligatures, alternative full stops — anything NFKC would rewrite). Those are
/// exactly the inputs where hashing the raw string yields a different node
/// than the name the user reads, i.e. somebody else's registration.
///
/// A label mixing Latin, Greek and Cyrillic letters is refused too: that is
/// how a homograph (a Cyrillic "о" in an otherwise Latin name) passes for the
/// name the user meant ([`label_mixes_scripts`]).
///
/// What comes back is the string that gets hashed. Plain ASCII and ordinary
/// Unicode names pass unchanged apart from case; some names valid under
/// ENSIP-15 (emoji sequences that need a ZWJ or U+FE0F) are refused.
pub fn normalize_ens_name(name: &str) -> Result<String> {
    normalize_name("ENS", name)
}

/// The script of a letter, for the confusable scripts the mixed-script check
/// covers (0 Latin, 1 Greek, 2 Cyrillic); `None` for anything else (digits,
/// `-`, `_`, combining marks, other scripts, emoji).
fn confusable_script(c: char) -> Option<u8> {
    match u32::from(c) {
        0x41..=0x5A | 0x61..=0x7A | 0xC0..=0xD6 | 0xD8..=0xF6 | 0xF8..=0x24F | 0x1E00..=0x1EFF
        | 0x2C60..=0x2C7F | 0xA720..=0xA7FF | 0xAB30..=0xAB6F => Some(0),
        0x370..=0x3FF | 0x1F00..=0x1FFF => Some(1),
        0x400..=0x52F | 0x1C80..=0x1C8F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Some(2),
        _ => None,
    }
}

/// Whether a label holds letters of more than one of Latin, Greek and
/// Cyrillic — a conservative stand-in for the ENSIP-15 / UTS #39 confusable
/// checks, whose tables this crate does not carry.
pub fn label_mixes_scripts(label: &str) -> bool {
    let mut seen: Option<u8> = None;
    for s in label.chars().filter_map(confusable_script) {
        match seen {
            Some(prev) if prev != s => return true,
            _ => seen = Some(s),
        }
    }
    false
}

/// [`normalize_ens_name`] for a name of the `kind` naming system (the kind
/// only words the error).
fn normalize_name(kind: &str, name: &str) -> Result<String> {
    use unicode_normalization::UnicodeNormalization;
    let bad = |why: &str| Error::Env(format!("unsupported {kind} name {name:?}: {why}"));

    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(bad("empty name"));
    }
    let folded: String = trimmed.nfc().collect::<String>().to_lowercase().nfc().collect();
    // Folding must be a fixed point, or the hash would depend on how many
    // times the name went through it.
    if folded.to_lowercase().nfc().collect::<String>() != folded {
        return Err(bad("unstable under case folding"));
    }
    if !folded.nfkc().eq(folded.chars()) {
        return Err(bad("contains a compatibility character (fullwidth, ligature or similar)"));
    }
    for label in folded.split('.') {
        if label.is_empty() {
            return Err(bad("empty label"));
        }
        for c in label.chars() {
            if c.is_whitespace() {
                return Err(bad("contains whitespace"));
            }
            if c.is_control() {
                return Err(bad("contains a control character"));
            }
            if is_invisible_format_char(c) {
                return Err(bad("contains an invisible format character"));
            }
            if c.is_uppercase() {
                return Err(bad("contains a character with no lowercase form"));
            }
            // Full stops other than '.' (ideographic and its variants).
            if matches!(c, '\u{3002}' | '\u{FF0E}' | '\u{FF61}' | '\u{2024}') {
                return Err(bad("contains an alternative full stop"));
            }
        }
        if label_mixes_scripts(label) {
            return Err(bad("mixes Latin, Greek or Cyrillic letters in one label"));
        }
    }
    Ok(folded)
}

/// Normalize a Solana `.sol` name the way [`normalize_ens_name`] does an ENS
/// one (invisible, bidi, compatibility and mixed-script names refused), and
/// require a single label under `.sol`.
pub fn normalize_sns_name(name: &str) -> Result<String> {
    let name = normalize_name("SNS", name)?;
    let label = name.strip_suffix(".sol").ok_or_else(|| Error::Env("SNS names must end with .sol".into()))?;
    if label.is_empty() || label.contains('.') {
        return Err(Error::Env("SNS supports single-label .sol names only".into()));
    }
    Ok(name)
}

/// EIP-137 namehash of a domain, hashing `name` exactly as given: callers
/// normalize first ([`normalize_ens_name`]; [`resolve_ens`] does).
pub fn namehash(name: &str) -> [u8; 32] {
    let mut node = [0u8; 32];
    if !name.is_empty() {
        for label in name.split('.').rev() {
            let label_hash = keccak256(label.as_bytes());
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&node);
            buf[32..].copy_from_slice(&label_hash);
            node = keccak256(&buf);
        }
    }
    node
}

/// Resolve an ENS name to a lowercase 0x-address, or an error if unregistered.
/// The name is normalized first ([`normalize_ens_name`]) and refused when that
/// fails, so the node looked up is always the one for the name as displayed.
pub fn resolve_ens(rpc_url: &str, name: &str) -> Result<String> {
    let name = &normalize_ens_name(name)?;
    let node = namehash(name);

    // registry.resolver(node) -> resolver address (last 20 bytes of the return).
    let resolver_ret = eth_call(rpc_url, ENS_REGISTRY, &SEL_RESOLVER, &node)?;
    let resolver = addr_from_word(&resolver_ret)?;
    if resolver.iter().all(|&b| b == 0) {
        return Err(Error::Env(format!("no resolver for {name}")));
    }
    let resolver_hex = format!("0x{}", hex(&resolver));

    // resolver.addr(node) -> the resolved address.
    let addr_ret = eth_call(rpc_url, &resolver_hex, &SEL_ADDR, &node)?;
    let addr = addr_from_word(&addr_ret)?;
    if addr.iter().all(|&b| b == 0) {
        return Err(Error::Env(format!("{name} has no address record")));
    }
    Ok(format!("0x{}", hex(&addr)))
}

/// `name(bytes32)` selector (the ENS reverse resolver's name record).
const SEL_NAME: [u8; 4] = [0x69, 0x1f, 0x34, 0x31];

/// The outcome of a reverse lookup: the primary name, only once it was
/// verified by resolving it forward to the same address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reverse {
    /// A primary name that resolves back to the address.
    Verified(String),
    /// No primary name is set.
    None,
    /// A primary name is set but does not resolve back to the address (or
    /// cannot be resolved, or is not a name we would hash as displayed): it
    /// is not returned, since anyone can claim any name in a reverse record.
    Unverified,
}

/// ENS primary name of `address` (0x-hex): the reverse record
/// `<addr>.addr.reverse` → `name(node)`, then that name forward-resolved with
/// [`resolve_ens`] — only a name that resolves back to `address` is returned
/// ([`Reverse::Verified`]). Anybody can write any name into their own
/// reverse record; the forward check is what ties the name to the address.
pub fn reverse_ens(rpc_url: &str, address: &str) -> Result<Reverse> {
    let a = address.trim();
    let hex_part = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")).unwrap_or("");
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Env(format!("not an EVM address: {a:?}")));
    }
    let addr = format!("0x{}", hex_part.to_ascii_lowercase());
    let node = namehash(&format!("{}.addr.reverse", &addr[2..]));

    let resolver_ret = eth_call(rpc_url, ENS_REGISTRY, &SEL_RESOLVER, &node)?;
    let resolver = addr_from_word(&resolver_ret)?;
    if resolver.iter().all(|&b| b == 0) {
        return Ok(Reverse::None);
    }
    let name_ret = eth_call(rpc_url, &format!("0x{}", hex(&resolver)), &SEL_NAME, &node)?;
    let name = match abi_string(&name_ret) {
        Some(n) if !n.is_empty() => n,
        Some(_) => return Ok(Reverse::None),
        None => return Ok(Reverse::Unverified),
    };
    let Ok(name) = normalize_ens_name(&name) else { return Ok(Reverse::Unverified) };
    match resolve_ens(rpc_url, &name) {
        Ok(fwd) if fwd.eq_ignore_ascii_case(&addr) => Ok(Reverse::Verified(name)),
        _ => Ok(Reverse::Unverified),
    }
}

/// Decode an ABI-encoded `string` return value (offset, length, bytes);
/// None when malformed or not UTF-8.
fn abi_string(ret: &[u8]) -> Option<String> {
    let word = |i: usize| -> Option<usize> {
        let w = ret.get(i..i + 32)?;
        if w[..24].iter().any(|&b| b != 0) {
            return None;
        }
        Some(u64::from_be_bytes(w[24..].try_into().ok()?) as usize)
    };
    let off = word(0)?;
    let len = word(off)?;
    let start = off.checked_add(32)?;
    let bytes = ret.get(start..start.checked_add(len)?)?;
    String::from_utf8(bytes.to_vec()).ok()
}

fn eth_call(url: &str, to: &str, selector: &[u8; 4], node: &[u8; 32]) -> Result<Vec<u8>> {
    let mut data = selector.to_vec();
    data.extend_from_slice(node);
    let res = crate::rpc::call(url, "eth_call", json!([{ "to": to, "data": format!("0x{}", hex(&data)) }, "latest"]))?;
    let s = res.as_str().ok_or_else(|| Error::Env("eth_call result not a string".into()))?;
    hex_decode(s.strip_prefix("0x").unwrap_or(s))
}

/// The 20-byte address in the low bytes of a 32-byte ABI word.
fn addr_from_word(word: &[u8]) -> Result<[u8; 20]> {
    if word.len() < 32 {
        return Err(Error::Env("ABI word shorter than 32 bytes".into()));
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&word[12..32]);
    Ok(a)
}

// --- SNS (Solana Name Service) --------------------------------------------

const SNS_PROGRAM: &str = "namesLPneVptA9Z5rqUDD9tMTWEJwofgaYwp8cawRkX";
const SNS_PARENT: &str = "58PwtjSDuFHuUkYjH9BYnnQKHfwo9reZhC2zMJv9JPkx";
const SNS_PREFIX: &str = "SPL Name Service";

fn sha256(data: &[u8]) -> [u8; 32] {
    purecrypto::hash::sha256(data)
}

/// True if `bytes` decompresses to a valid Ed25519 point (i.e. is on-curve, so
/// not a valid PDA).
fn is_on_curve(bytes: &[u8; 32]) -> bool {
    purecrypto::ec::edwards25519::hazmat::EdwardsPoint::decompress(bytes).is_some()
}

fn b58_32(s: &str) -> Result<[u8; 32]> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Env(format!("bad base58 32-byte value: {s}")))
}

/// Solana findProgramAddress over seeds `[name_hash, class(0), parent]`: try
/// bumps 255..0, returning the first off-curve candidate (matching Go
/// createProgramAddress).
fn create_program_address(name_hash: &[u8; 32], parent: &[u8; 32], program: &[u8; 32]) -> Result<[u8; 32]> {
    let class = [0u8; 32];
    let mut seed = Vec::with_capacity(96);
    seed.extend_from_slice(name_hash);
    seed.extend_from_slice(&class);
    seed.extend_from_slice(parent);
    for bump in (0u16..=255).rev() {
        let mut h = seed.clone();
        h.push(bump as u8);
        h.extend_from_slice(program);
        h.extend_from_slice(b"ProgramDerivedAddress");
        let pda = sha256(&h);
        if !is_on_curve(&pda) {
            return Ok(pda);
        }
    }
    Err(Error::Env("unable to derive PDA".into()))
}

/// Resolve a Solana `.sol` name to its owner address (base58), via the SNS
/// domain PDA + getAccountInfo. Port of Go ResolveSNS. The name is normalized
/// first ([`normalize_sns_name`]) and refused when that fails.
pub fn resolve_sns(rpc_url: &str, name: &str) -> Result<String> {
    let name = normalize_sns_name(name)?;
    let label = name.strip_suffix(".sol").unwrap_or(&name);

    let name_hash = sha256(format!("{SNS_PREFIX}{label}").as_bytes());
    let parent = b58_32(SNS_PARENT)?;
    let program = b58_32(SNS_PROGRAM)?;
    let domain = create_program_address(&name_hash, &parent, &program)?;
    let domain_b58 = bs58::encode(&domain).into_string();

    let res = crate::rpc::call(
        rpc_url,
        "getAccountInfo",
        json!([domain_b58, { "encoding": "base64" }]),
    )?;
    // The account at the domain address must belong to the name program: any
    // other program can write whatever "owner" it likes into its own data.
    if let Some(program_owner) = res.get("value").and_then(|v| v.get("owner")).filter(|o| !o.is_null()) {
        if program_owner.as_str() != Some(SNS_PROGRAM) {
            return Err(Error::Env("SNS domain account is not owned by the name service program".into()));
        }
    }
    let data_b64 = res
        .get("value")
        .and_then(|v| v.get("data"))
        .and_then(|d| d.get(0))
        .and_then(|s| s.as_str())
        .ok_or_else(|| Error::Env("SNS domain not found".into()))?;
    let data = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|e| Error::Env(format!("bad account data: {e}")))?
    };
    if data.len() < 96 {
        return Err(Error::Env(format!("SNS record too short ({} bytes)", data.len())));
    }
    // NameRecordHeader: parent(32) | owner(32) | class(32) | data.
    if data[0..32] != parent {
        return Err(Error::Env("SNS record parent mismatch".into()));
    }
    let owner: [u8; 32] = data[32..64].try_into().map_err(|_| Error::Env("SNS record too short".into()))?;
    if owner.iter().all(|&b| b == 0) {
        return Err(Error::Env("SNS name resolves to zero owner".into()));
    }
    // An off-curve owner is a program-derived account (a tokenized domain is
    // held by the NFT program's PDA, not by its holder): nobody has a key for
    // it, so funds sent there would not reach whoever the name stands for.
    if !is_on_curve(&owner) {
        return Err(Error::Env(
            "SNS name is owned by a program account (e.g. a tokenized domain), not a wallet; cannot resolve it to an address".into(),
        ));
    }
    Ok(bs58::encode(owner).into_string())
}

/// The program holding wallets' SNS primary ("favourite") domain choice.
const SNS_NAME_OFFERS: &str = "85iDfUvr3HJyLM2zcq5BXSiDvUWfw6cSE1FfNBo8Ap29";
/// The class of SNS reverse-lookup records (domain account → name).
const SNS_REVERSE_CLASS: &str = "33m47vH6Eav6jr5Ry86XjhRft2jRBLDnDgPSHoquXi2Z";

/// Solana findProgramAddress over arbitrary seeds: bumps 255..0, the first
/// off-curve candidate.
fn find_pda(seeds: &[&[u8]], program: &[u8; 32]) -> Result<[u8; 32]> {
    for bump in (0u16..=255).rev() {
        let mut h = Vec::with_capacity(160);
        for s in seeds {
            h.extend_from_slice(s);
        }
        h.push(bump as u8);
        h.extend_from_slice(program);
        h.extend_from_slice(b"ProgramDerivedAddress");
        let pda = sha256(&h);
        if !is_on_curve(&pda) {
            return Ok(pda);
        }
    }
    Err(Error::Env("unable to derive PDA".into()))
}

/// An account's data, None when the account does not exist. When the node
/// names the owning program it must be `program` (another program could write
/// anything into its own accounts).
fn sns_account_data(rpc_url: &str, key: &[u8; 32], program: &str) -> Result<Option<Vec<u8>>> {
    let res = crate::rpc::call(rpc_url, "getAccountInfo", json!([bs58::encode(key).into_string(), { "encoding": "base64" }]))?;
    let Some(value) = res.get("value").filter(|v| !v.is_null()) else { return Ok(None) };
    if let Some(owner) = value.get("owner").filter(|o| !o.is_null()) {
        if owner.as_str() != Some(program) {
            return Err(Error::Env("SNS account is not owned by the expected program".into()));
        }
    }
    let Some(data_b64) = value.get("data").and_then(|d| d.get(0)).and_then(|s| s.as_str()) else { return Ok(None) };
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .map(Some)
        .map_err(|e| Error::Env(format!("bad account data: {e}")))
}

/// SNS primary domain of a Solana wallet (as the SNS SDK's `getPrimaryDomain`
/// finds it): the name-offers program's `["favourite_domain", owner]` account
/// names a domain account, whose reverse-lookup record holds the label. The
/// resulting `label.sol` is then forward-resolved with [`resolve_sns`] and
/// returned only when it resolves to `address` — which also drops a stale
/// primary (the domain has changed hands since) and a tokenized domain.
/// Sub-domains are not supported (as in [`resolve_sns`]).
pub fn reverse_sns(rpc_url: &str, address: &str) -> Result<Reverse> {
    let owner = b58_32(address.trim()).map_err(|_| Error::Env(format!("not a Solana address: {address:?}")))?;
    let offers = b58_32(SNS_NAME_OFFERS)?;
    let fav = find_pda(&[b"favourite_domain", &owner], &offers)?;
    let Some(fav_data) = sns_account_data(rpc_url, &fav, SNS_NAME_OFFERS)? else { return Ok(Reverse::None) };
    // PrimaryDomain: tag u8 | nameAccount [32].
    let Some(domain) = fav_data.get(1..33) else { return Ok(Reverse::Unverified) };

    let program = b58_32(SNS_PROGRAM)?;
    let class = b58_32(SNS_REVERSE_CLASS)?;
    let hashed = sha256(format!("{SNS_PREFIX}{}", bs58::encode(domain).into_string()).as_bytes());
    let reverse_key = find_pda(&[&hashed, &class, &[0u8; 32]], &program)?;
    let Some(rev) = sns_account_data(rpc_url, &reverse_key, SNS_PROGRAM)? else { return Ok(Reverse::Unverified) };
    // NameRecordHeader (96 bytes), then a borsh string: u32 LE length + bytes.
    let label = rev
        .get(96..100)
        .and_then(|l| l.try_into().ok())
        .map(|l: [u8; 4]| u32::from_le_bytes(l) as usize)
        .and_then(|len| rev.get(100..100usize.checked_add(len)?))
        .and_then(|b| std::str::from_utf8(b).ok());
    let Some(label) = label.filter(|l| !l.is_empty()) else { return Ok(Reverse::Unverified) };
    let Ok(name) = normalize_sns_name(&format!("{label}.sol")) else { return Ok(Reverse::Unverified) };
    match resolve_sns(rpc_url, &name) {
        Ok(fwd) if fwd == address.trim() => Ok(Reverse::Verified(name)),
        _ => Ok(Reverse::Unverified),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod sns_tests {
    use super::*;
    use base64::Engine;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn program_address_is_deterministic_and_off_curve() {
        let nh = sha256(b"SPL Name Servicebonfida");
        let parent = b58_32(SNS_PARENT).unwrap();
        let program = b58_32(SNS_PROGRAM).unwrap();
        let a = create_program_address(&nh, &parent, &program).unwrap();
        let b = create_program_address(&nh, &parent, &program).unwrap();
        assert_eq!(a, b);
        assert!(!is_on_curve(&a), "PDA must be off-curve");
    }

    fn mock(body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}/")
    }

    /// A mock node answering getAccountInfo with a name record held by `owner`,
    /// the account itself owned by `program` (omitted from the reply if None).
    fn mock_record(owner: &[u8; 32], program: Option<&str>) -> String {
        let parent = b58_32(SNS_PARENT).unwrap();
        // NameRecordHeader: parent | owner | class(0).
        let mut record = Vec::new();
        record.extend_from_slice(&parent);
        record.extend_from_slice(owner);
        record.extend_from_slice(&[0u8; 32]);
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(&record);
        let program = program.map(|p| format!(r#","owner":"{p}""#)).unwrap_or_default();
        mock(format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"data":["{data_b64}","base64"]{program}}}}}}}"#
        ))
    }

    /// The first `sha256(counter)` that is / is not a valid Ed25519 point.
    fn key_with_curve(on_curve: bool) -> [u8; 32] {
        (0u8..=255).map(|i| sha256(&[i])).find(|k| is_on_curve(k) == on_curve).unwrap()
    }

    #[test]
    fn resolve_sns_returns_owner() {
        let owner = key_with_curve(true);
        let got = resolve_sns(&mock_record(&owner, Some(SNS_PROGRAM)), "example.sol").unwrap();
        assert_eq!(got, bs58::encode(&owner).into_string());
        // A reply without the owning program still resolves (nothing to check).
        let got = resolve_sns(&mock_record(&owner, None), "example.sol").unwrap();
        assert_eq!(got, bs58::encode(&owner).into_string());
    }

    #[test]
    fn resolve_sns_rejects_program_owned_names() {
        // Tokenized domain: the registry owner is a PDA nobody can sign for.
        let pda = key_with_curve(false);
        let err = resolve_sns(&mock_record(&pda, Some(SNS_PROGRAM)), "example.sol").unwrap_err();
        assert!(err.to_string().contains("program account"), "{err}");
        assert!(resolve_sns(&mock_record(&pda, None), "example.sol").is_err());
    }

    #[test]
    fn resolve_sns_rejects_account_of_another_program() {
        let owner = key_with_curve(true);
        let system = "11111111111111111111111111111111";
        let err = resolve_sns(&mock_record(&owner, Some(system)), "example.sol").unwrap_err();
        assert!(err.to_string().contains("name service program"), "{err}");
        let token = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
        assert!(resolve_sns(&mock_record(&owner, Some(token)), "example.sol").is_err());
    }

    #[test]
    fn hex_decode_rejects_non_ascii_without_panicking() {
        assert_eq!(hex_decode("00ff").unwrap(), vec![0x00, 0xff]);
        assert_eq!(hex_decode("AbCd").unwrap(), vec![0xab, 0xcd]);
        assert!(hex_decode("aé1").is_err()); // 4 bytes, char boundary inside a pair
        assert!(hex_decode("éé").is_err());
        assert!(hex_decode("+1").is_err());
        assert!(hex_decode("abc").is_err());
    }

    /// A mock node answering one request per reply, in order.
    fn mock_seq(bodies: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for body in bodies {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 8192];
                    let _ = s.read(&mut buf);
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });
        format!("http://{addr}/")
    }

    fn account_reply(data: &[u8], program: &str) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"data":["{b64}","base64"],"owner":"{program}"}}}}}}"#)
    }

    fn sns_reverse_replies(wallet: &[u8; 32], label: &str, forward_owner: &[u8; 32]) -> Vec<String> {
        let domain = [7u8; 32];
        let mut fav = vec![1u8];
        fav.extend_from_slice(&domain);
        let mut rev = vec![0u8; 96];
        rev.extend_from_slice(&(label.len() as u32).to_le_bytes());
        rev.extend_from_slice(label.as_bytes());
        let mut fwd = b58_32(SNS_PARENT).unwrap().to_vec();
        fwd.extend_from_slice(forward_owner);
        fwd.extend_from_slice(&[0u8; 32]);
        let _ = wallet;
        vec![account_reply(&fav, SNS_NAME_OFFERS), account_reply(&rev, SNS_PROGRAM), account_reply(&fwd, SNS_PROGRAM)]
    }

    #[test]
    fn reverse_sns_returns_a_forward_verified_primary() {
        let wallet = key_with_curve(true);
        let addr = bs58::encode(wallet).into_string();
        let url = mock_seq(sns_reverse_replies(&wallet, "Bonfida", &wallet));
        assert_eq!(reverse_sns(&url, &addr).unwrap(), Reverse::Verified("bonfida.sol".into()));
    }

    #[test]
    fn reverse_sns_rejects_a_stale_or_spoofed_primary() {
        let wallet = key_with_curve(true);
        let other = (0u8..=255).map(|i| sha256(&[i, 1])).find(|k| is_on_curve(k)).unwrap();
        let addr = bs58::encode(wallet).into_string();
        // The domain resolves to someone else now.
        let url = mock_seq(sns_reverse_replies(&wallet, "bonfida", &other));
        assert_eq!(reverse_sns(&url, &addr).unwrap(), Reverse::Unverified);
        // A favourite-domain account written by another program is refused.
        let url = mock_seq(vec![account_reply(&[1u8; 33], "11111111111111111111111111111111")]);
        assert!(reverse_sns(&url, &addr).is_err());
        // No favourite domain set.
        let url = mock_seq(vec![r#"{"jsonrpc":"2.0","id":1,"result":{"value":null}}"#.to_owned()]);
        assert_eq!(reverse_sns(&url, &addr).unwrap(), Reverse::None);
        assert!(reverse_sns("http://127.0.0.1:1/", "0xdead").is_err());
    }

    #[test]
    fn ens_reverse_helpers() {
        assert_eq!(keccak256(b"name(bytes32)")[..4], SEL_NAME);
        let mut ret = vec![0u8; 31];
        ret.push(32);
        ret.extend_from_slice(&[0u8; 31]);
        ret.push(3);
        ret.extend_from_slice(b"abc");
        ret.resize(96, 0);
        assert_eq!(abi_string(&ret).as_deref(), Some("abc"));
        assert_eq!(abi_string(&ret[..64]), None); // truncated
        let mut huge = ret.clone();
        huge[40] = 1; // length word with high bytes set
        assert_eq!(abi_string(&huge), None);
        assert_eq!(abi_string(&[]), None);
    }

    #[test]
    fn resolve_sns_rejects_non_sol() {
        assert!(resolve_sns("http://unused", "foo.eth").is_err());
    }

    #[test]
    fn sns_names_are_normalized_like_ens() {
        assert_eq!(normalize_sns_name("  Bonfida.SOL ").unwrap(), "bonfida.sol");
        assert_eq!(normalize_sns_name("банк.sol").unwrap(), "банк.sol");
        for bad in [
            "bon\u{200b}fida.sol", // zero width space
            "\u{202e}adifnob.sol", // bidi override
            "bonfida\u{feff}.sol", // BOM
            "bon\u{ad}fida.sol",   // soft hyphen
            "\u{ff42}onfida.sol",  // fullwidth b
            "b\u{43e}nfida.sol",   // Cyrillic o among Latin letters
            "a.b.sol",
            ".sol",
        ] {
            assert!(normalize_sns_name(bad).is_err(), "{bad:?} must be refused");
            // Refused before any RPC (an unroutable endpoint proves it).
            assert!(resolve_sns("http://127.0.0.1:1/", bad).unwrap_err().to_string().contains("SNS"), "{bad:?}");
        }
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    // `s` is a node reply: check it is hex digits before slicing by byte offset
    // (a multi-byte character would panic on a char boundary).
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err(Error::Env("odd-length hex".into()));
    }
    if !b.iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::Env("invalid hex".into()));
    }
    Ok(b.chunks_exact(2)
        .map(|pair| {
            let nibble = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            nibble(pair[0]) << 4 | nibble(pair[1])
        })
        .collect())
}
