//! Reading keys into a session: raw private keys (every format
//! [`crate::privkey`] reads), BIP-39 mnemonics with explicit or standard
//! derivation paths, BIP-32 extended private keys, and fresh random keys;
//! and watch-only keys (no secret): an address, a public key, or the public
//! children of an extended public key.
//!
//! Nothing here guesses: an input with several readings left after the
//! request's Curve / Encoding / Format narrow it down is answered with the
//! readings ([`Outcome::Ambiguous`]) and imports nothing.

use purecrypto::zeroize::Zeroizing;
use serde_json::{json, Value};

use super::addr::{ScriptKind, BTC_NETWORKS};
use super::{Curve, HeldKey, Origin, PublicKey, Secret, Source, WatchAddress};
use crate::privkey::{self, DecodedKey};

/// The most derivation paths one import may ask for.
pub const MAX_PATHS: usize = 100;

/// What an import of a raw private key came to.
pub enum Outcome {
    Keys(Vec<HeldKey>),
    /// An encrypted keystore was given without its password.
    NeedsPassword { claimed_address: Option<String> },
    /// More than one reading fits: `{Curve, Format, Encoding, KeyType,
    /// Addresses}` each. Nothing was imported.
    Ambiguous(Vec<Value>),
}

fn chain_of_wif(version: u8) -> &'static str {
    match version {
        0xef => "bitcoin-testnet",
        0xb0 => "litecoin",
        0x9e => "dogecoin",
        _ => "bitcoin",
    }
}

/// A raw private key in any format privkey.rs reads. `curve`, `encoding`,
/// `kind` (`seed` / `scalar`, ed25519) and `format` (the input format, as an
/// [`Outcome::Ambiguous`] candidate's `Format` says) narrow the readings
/// when not empty; exactly one must be left.
pub fn private_key(input: &str, curve: &str, encoding: &str, kind: &str, format: &str, password: Option<&str>, label: &str) -> Result<Outcome, String> {
    let p = privkey::parse(input, password)?;
    if p.needs_password {
        return Ok(Outcome::NeedsPassword { claimed_address: p.claimed_address });
    }
    let fits: Vec<&privkey::Candidate> =
        p.candidates.iter().filter(|c| privkey::matches(c, curve, encoding, kind) && (format.is_empty() || c.format == format)).collect();
    let c = match fits.len() {
        0 => return Err(privkey::select(&p, curve, encoding, kind).err().unwrap_or_else(|| "no reading of this key fits the request".into())),
        1 => fits[0],
        _ => {
            let list = fits
                .iter()
                .map(|c| Ok(json!({ "Curve": c.curve, "Format": c.format, "Encoding": c.encoding, "KeyType": c.key.kind(), "Addresses": privkey::addresses(c)? })))
                .collect::<Result<Vec<_>, String>>()?;
            return Ok(Outcome::Ambiguous(list));
        }
    };
    let secret = match (&c.key, c.curve) {
        (DecodedKey::Scalar(b), "secp256k1") => Secret::Secp(Zeroizing::new(b.as_slice().try_into().map_err(|_| "secp256k1 key must be 32 bytes")?)),
        (DecodedKey::Scalar(b), _) => Secret::Ed25519Scalar(Zeroizing::new(b.as_slice().try_into().map_err(|_| "ed25519 key must be 32 bytes")?)),
        (DecodedKey::Ed25519Seed(s), _) => Secret::Ed25519Seed(Zeroizing::new(*s)),
    };
    let hint = c.script.map(|s| {
        let kind = if s == "p2wpkh-p2sh" { "p2sh:p2wpkh" } else { s };
        format!("{}:{kind}", chain_of_wif(c.wif_version.unwrap_or(0x80)))
    });
    let source = Source { kind: "privateKey", format: c.format.into(), encoding: c.encoding.into(), path: None, hint, wif_version: c.wif_version, origin: None };
    Ok(Outcome::Keys(vec![HeldKey::new(secret, c.compressed, source, label.into())?]))
}

/// One derivation path to import.
#[derive(Debug, Clone)]
pub struct PathSpec {
    pub path: String,
    pub curve: Curve,
    pub label: String,
    /// The address this path is meant for (`chain:kind`), if standard.
    pub hint: Option<String>,
}

impl PathSpec {
    /// `path` with its curve: as given, else ed25519 for Solana's coin type
    /// (`m/44'/501'/…`), secp256k1 otherwise.
    pub fn new(path: &str, curve: Option<Curve>, label: &str) -> Result<PathSpec, String> {
        let path = path.trim();
        crate::hdderive::parse_bip32_path(path).map_err(|e| format!("bad derivation path {path:?}: {e}"))?;
        if !path.starts_with('m') {
            return Err(format!("a derivation path starts with m/ (got {path:?})"));
        }
        let curve = curve.unwrap_or(if path.starts_with("m/44'/501'") || path.starts_with("m/44h/501h") { Curve::Ed25519 } else { Curve::Secp256k1 });
        Ok(PathSpec { path: path.into(), curve, label: label.into(), hint: None })
    }
}

/// The standard path set (one key each), at address / account `index`:
/// Bitcoin BIP-84, BIP-86, BIP-49 and BIP-44; EVM (MetaMask); Tron; Solana
/// (Phantom).
pub fn standard_paths(index: u32) -> Result<Vec<PathSpec>, String> {
    if index >= 0x8000_0000 {
        return Err("Index out of range".into());
    }
    let s = |path: String, curve: Curve, label: &str, hint: &str| PathSpec { label: format!("{label} {path}"), path, curve, hint: Some(hint.into()) };
    Ok(vec![
        s(format!("m/84'/0'/0'/0/{index}"), Curve::Secp256k1, "Bitcoin native SegWit (BIP-84)", "bitcoin:p2wpkh"),
        s(format!("m/86'/0'/0'/0/{index}"), Curve::Secp256k1, "Bitcoin Taproot (BIP-86)", "bitcoin:p2tr"),
        s(format!("m/49'/0'/0'/0/{index}"), Curve::Secp256k1, "Bitcoin nested SegWit (BIP-49)", "bitcoin:p2sh:p2wpkh"),
        s(format!("m/44'/0'/0'/0/{index}"), Curve::Secp256k1, "Bitcoin legacy (BIP-44)", "bitcoin:p2pkh"),
        s(format!("m/44'/60'/0'/0/{index}"), Curve::Secp256k1, "EVM (MetaMask)", "evm:evm"),
        s(format!("m/44'/195'/0'/0/{index}"), Curve::Secp256k1, "Tron", "tron:tron"),
        s(format!("m/44'/501'/{index}'/0'"), Curve::Ed25519, "Solana (Phantom)", "solana:solana"),
    ])
}

/// Keys from a BIP-39 mnemonic (checksum checked) and passphrase, one per
/// path. secp256k1 paths derive per BIP-32, ed25519 per SLIP-10 (every
/// component hardened).
pub fn mnemonic(phrase: &str, passphrase: &str, paths: &[PathSpec]) -> Result<Vec<HeldKey>, String> {
    if paths.is_empty() || paths.len() > MAX_PATHS {
        return Err(format!("ask for 1 to {MAX_PATHS} derivation paths"));
    }
    let seed = crate::recovery::mnemonic_seed(phrase, passphrase)?;
    let master_fp = outscript::bip32::ExtendedPrivKey::from_seed(&seed[..]).map_err(|e| e.to_string())?.fingerprint();
    paths
        .iter()
        .map(|p| {
            let (secret, compressed) = match p.curve {
                // outscript's BIP-32 wipes every intermediate node.
                Curve::Secp256k1 => {
                    use outscript::bip32::{DerivationPath, ExtendedPrivKey, XPRV};
                    let master = ExtendedPrivKey::from_seed(&seed[..]).map_err(|e| e.to_string())?;
                    let parsed = DerivationPath::parse(&p.path).map_err(|e| format!("bad derivation path {:?}: {e}", p.path))?;
                    let child = master.derive_path(parsed).map_err(|e| format!("{}: {e}", p.path))?;
                    (Secret::Secp(node_key(&child.to_bytes(XPRV))), Some(true))
                }
                Curve::Ed25519 => {
                    let key = Zeroizing::new(crate::hdderive::derive_privkey_from_seed(&seed[..], "ed25519", &p.path).map_err(|e| format!("{}: {e}", p.path))?);
                    (Secret::Ed25519Seed(key), None)
                }
            };
            let origin = (p.curve == Curve::Secp256k1).then(|| Origin { fingerprint: master_fp, path: p.path.clone() });
            let source = Source { kind: "mnemonic", format: "bip39".into(), encoding: String::new(), path: Some(p.path.clone()), hint: p.hint.clone(), wif_version: None, origin };
            HeldKey::new(secret, compressed, source, p.label.clone())
        })
        .collect()
}

/// The private key of a serialized BIP-32 node (`0x00 ‖ key` at 45..78).
fn node_key(payload: &[u8; outscript::bip32::PAYLOAD_LEN]) -> Zeroizing<[u8; 32]> {
    let mut d = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&payload[46..78]);
    d
}

fn xkey_prefix(version: u32) -> (&'static str, Option<&'static str>) {
    use outscript::bip32::*;
    match version {
        XPRV => ("xprv", None),
        TPRV => ("tprv", Some("bitcoin-testnet")),
        YPRV => ("yprv", Some("bitcoin:p2sh:p2wpkh")),
        ZPRV => ("zprv", Some("bitcoin:p2wpkh")),
        UPRV => ("uprv", Some("bitcoin-testnet:p2sh:p2wpkh")),
        VPRV => ("vprv", Some("bitcoin-testnet:p2wpkh")),
        _ => ("xprv", None),
    }
}

/// Keys below a BIP-32 extended private key (`xprv`, `tprv`, and the
/// SLIP-132 `yprv` / `zprv` / `uprv` / `vprv`), one per path. Paths are
/// relative to the given key: `m` (or empty) is the key itself, `m/0/5` and
/// `0/5` its child 0/5.
pub fn xprv(input: &str, paths: &[String], label: &str) -> Result<Vec<HeldKey>, String> {
    use outscript::bip32::{DerivationPath, ExtendedKey};
    if paths.len() > MAX_PATHS {
        return Err(format!("ask for at most {MAX_PATHS} derivation paths"));
    }
    let (given_origin, input) = split_origin(input)?;
    let (version, key) = ExtendedKey::decode(input.trim()).map_err(|e| format!("not an extended private key: {e}"))?;
    let ExtendedKey::Private(root) = key else {
        return Err("that is an extended PUBLIC key: it can't sign (import it as Type \"watch\" to watch its addresses)".into());
    };
    let base = origin_base(given_origin, root.depth(), root.fingerprint())?;
    let (prefix, hint) = xkey_prefix(version);
    let default = [String::from("m")];
    let paths = if paths.is_empty() { &default[..] } else { paths };
    paths
        .iter()
        .map(|path| {
            let path = path.trim();
            let path = if path.is_empty() { "m" } else { path };
            let parsed = DerivationPath::parse(path).map_err(|e| format!("bad derivation path {path:?}: {e}"))?;
            let child = root.derive_path(parsed).map_err(|e| format!("{path}: {e}"))?;
            let d = node_key(&child.to_bytes(version));
            let shown = if path == "m" || path.starts_with("m/") { path.to_string() } else { format!("m/{path}") };
            let origin = Some(below(&base, &shown));
            let source = Source { kind: "xprv", format: prefix.into(), encoding: "base58".into(), path: Some(shown.clone()), hint: hint.map(Into::into), wif_version: None, origin };
            let label = if label.is_empty() { format!("{prefix} {shown}") } else if paths.len() > 1 { format!("{label} {shown}") } else { label.to_string() };
            HeldKey::new(Secret::Secp(d), Some(true), source, label)
        })
        .collect()
}

/// A fresh key from the OS RNG.
pub fn generate(curve: Curve, label: &str) -> Result<HeldKey, String> {
    use purecrypto::rng::{OsRng, RngCore};
    let source = Source { kind: "generated", format: "random".into(), ..Default::default() };
    loop {
        let mut b = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut b[..]);
        let secret = match curve {
            Curve::Secp256k1 if !privkey::valid_secp(&b[..]) => continue,
            Curve::Secp256k1 => Secret::Secp(b),
            Curve::Ed25519 => Secret::Ed25519Seed(b),
        };
        let compressed = (curve == Curve::Secp256k1).then_some(true);
        return HeldKey::new(secret, compressed, source, label.into());
    }
}

// ── watch-only keys ────────────────────────────────────────────────────────

/// A key origin `[fingerprint/path]` in front of an extended key, as
/// descriptors and wallet exports write it: `(origin, the key)`.
fn split_origin(input: &str) -> Result<(Option<Origin>, &str), String> {
    let input = input.trim();
    let Some(rest) = input.strip_prefix('[') else { return Ok((None, input)) };
    let (inside, key) = rest.split_once(']').ok_or("a key origin is [fingerprint/path]: missing ]")?;
    Ok((Some(parse_origin(inside)?), key.trim()))
}

/// `fingerprint/path` (or `[…]`, or the fingerprint alone): 8 hex digits,
/// then the path from that key (`84'/0'/0'`, `m/84h/0h/0h`).
pub fn parse_origin(text: &str) -> Result<Origin, String> {
    let text = text.trim().trim_start_matches('[').trim_end_matches(']');
    let (fp, path) = text.split_once('/').unwrap_or((text, ""));
    let fp = fp.trim();
    if fp.len() != 8 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("a key origin starts with the 8-hex-digit fingerprint (got {fp:?})"));
    }
    let mut fingerprint = [0u8; 4];
    for (i, b) in fingerprint.iter_mut().enumerate() {
        *b = u8::from_str_radix(&fp[2 * i..2 * i + 2], 16).expect("hex");
    }
    let path = path.trim().trim_start_matches("m/").trim_start_matches('m');
    let parsed = outscript::bip32::DerivationPath::parse(path).map_err(|e| format!("bad key origin path {path:?}: {e}"))?;
    let steps: Vec<String> = parsed.iter().map(step_text).collect();
    Ok(Origin { fingerprint, path: if steps.is_empty() { "m".into() } else { format!("m/{}", steps.join("/")) } })
}

fn step_text(n: u32) -> String {
    if n >= 0x8000_0000 { format!("{}'", n - 0x8000_0000) } else { n.to_string() }
}

/// The origin of an extended key at `depth` with fingerprint `own`: the one
/// given (its path must be `depth` steps long), else the key itself.
fn origin_base(given: Option<Origin>, depth: u8, own: [u8; 4]) -> Result<Origin, String> {
    match given {
        Some(o) => {
            let steps = if o.path == "m" { 0 } else { o.path.matches('/').count() };
            if steps != depth as usize {
                return Err(format!("the key origin's path {} has {steps} steps, but the extended key is at depth {depth}", o.path));
            }
            Ok(o)
        }
        None => Ok(Origin { fingerprint: own, path: "m".into() }),
    }
}

/// `base`'s origin extended by `rel` (`m`, `m/0/5`).
fn below(base: &Origin, rel: &str) -> Origin {
    let rel = rel.trim_start_matches('m').trim_start_matches('/');
    let path = match (base.path.as_str(), rel) {
        (p, "") => p.to_string(),
        ("m", r) => format!("m/{r}"),
        (p, r) => format!("{p}/{r}"),
    };
    Origin { fingerprint: base.fingerprint, path }
}

fn xpub_prefix(version: u32) -> (&'static str, Option<&'static str>) {
    use outscript::bip32::*;
    match version {
        XPUB => ("xpub", None),
        TPUB => ("tpub", Some("bitcoin-testnet")),
        YPUB => ("ypub", Some("bitcoin:p2sh:p2wpkh")),
        ZPUB => ("zpub", Some("bitcoin:p2wpkh")),
        UPUB => ("upub", Some("bitcoin-testnet:p2sh:p2wpkh")),
        VPUB => ("vpub", Some("bitcoin-testnet:p2wpkh")),
        _ => ("xpub", None),
    }
}

/// Watch-only keys below an extended public key (`xpub`, `tpub`, `ypub`,
/// `zpub`, `upub`, `vpub`; a key origin `[fingerprint/path]` may precede it,
/// or come as `origin`), one per path (non-hardened steps only; default:
/// the key itself). Each key's origin is recorded for PSBTs.
pub fn watch_xpub(input: &str, origin: Option<&str>, paths: &[String], label: &str) -> Result<Vec<HeldKey>, String> {
    use outscript::bip32::{DerivationPath, ExtendedKey};
    if paths.len() > MAX_PATHS {
        return Err(format!("ask for at most {MAX_PATHS} derivation paths"));
    }
    let (mut given, input) = split_origin(input)?;
    if let Some(o) = origin.filter(|o| !o.trim().is_empty()) {
        if given.is_some() {
            return Err("give the key origin once: in front of the key or as Origin".into());
        }
        given = Some(parse_origin(o)?);
    }
    let (version, key) = ExtendedKey::decode(input).map_err(|e| format!("not an extended public key: {e}"))?;
    let root = match key {
        ExtendedKey::Public(k) => k,
        ExtendedKey::Private(_) => return Err("that is an extended PRIVATE key: import it as Type \"xprv\" (or import its xpub to watch it)".into()),
    };
    let base = origin_base(given, root.depth(), root.fingerprint())?;
    let (prefix, hint) = xpub_prefix(version);
    let default = [String::from("m")];
    let paths = if paths.is_empty() { &default[..] } else { paths };
    paths
        .iter()
        .map(|path| {
            let path = path.trim();
            let path = if path.is_empty() { "m" } else { path };
            let parsed = DerivationPath::parse(path).map_err(|e| format!("bad derivation path {path:?}: {e}"))?;
            if parsed.iter().any(|n| n >= 0x8000_0000) {
                return Err(format!("{path}: an extended public key derives no hardened child"));
            }
            let child = root.derive_path(parsed).map_err(|e| format!("{path}: {e}"))?;
            let shown = if path == "m" || path.starts_with("m/") { path.to_string() } else { format!("m/{path}") };
            let source = Source {
                kind: "watch",
                format: prefix.into(),
                encoding: "base58".into(),
                path: Some(shown.clone()),
                hint: hint.map(Into::into),
                wif_version: None,
                origin: Some(below(&base, &shown)),
            };
            let label = if label.is_empty() { format!("{prefix} {shown}") } else if paths.len() > 1 { format!("{label} {shown}") } else { label.to_string() };
            Ok(secp_watch(&child.public_key().serialize_compressed(), Some(true), false, source, label))
        })
        .collect()
}

fn secp_watch(compressed: &[u8; 33], known_compressed: Option<bool>, xonly: bool, source: Source, label: String) -> HeldKey {
    let pk = outscript::crypto::secp256k1::SecpPublicKey::from_sec1(compressed).expect("valid key");
    let public = PublicKey::Secp { compressed: *compressed, uncompressed: pk.serialize_uncompressed() };
    HeldKey::watch(public, known_compressed, xonly, source, label)
}

fn watch_source(format: &str) -> Source {
    Source { kind: "watch", format: format.into(), ..Default::default() }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect())
}

/// A watch-only public key: hex secp256k1 (33-byte compressed, 65-byte
/// uncompressed, or 32-byte x-only with `curve` secp256k1) or ed25519 (32
/// bytes hex with `curve` ed25519, or base58 — a Solana address).
pub fn watch_pubkey(input: &str, curve: Option<Curve>, label: &str) -> Result<HeldKey, String> {
    use outscript::crypto::secp256k1::SecpPublicKey;
    let input = input.trim();
    let bytes = match unhex(input) {
        Some(b) => b,
        None => {
            let b = bs58::decode(input).into_vec().map_err(|_| "a public key in hex (or an ed25519 key in base58) expected")?;
            if b.len() != 32 || curve == Some(Curve::Secp256k1) {
                return Err("a base58 public key is a 32-byte ed25519 key (a Solana address)".into());
            }
            return ed25519_watch(&b, "solana-address", label);
        }
    };
    match (bytes.len(), curve) {
        (33, None | Some(Curve::Secp256k1)) => {
            let pk = SecpPublicKey::from_sec1(&bytes).map_err(|_| "not a valid compressed secp256k1 public key")?;
            Ok(secp_watch(&pk.serialize_compressed(), Some(true), false, watch_source("pubkey"), label.into()))
        }
        (65, None | Some(Curve::Secp256k1)) => {
            let pk = SecpPublicKey::from_sec1(&bytes).map_err(|_| "not a valid uncompressed secp256k1 public key")?;
            Ok(secp_watch(&pk.serialize_compressed(), Some(false), false, watch_source("pubkey"), label.into()))
        }
        (32, Some(Curve::Secp256k1)) => {
            let mut c = [0x02u8; 33];
            c[1..].copy_from_slice(&bytes);
            SecpPublicKey::from_sec1(&c).map_err(|_| "not a valid x-only secp256k1 public key")?;
            Ok(secp_watch(&c, None, true, watch_source("xonly"), label.into()))
        }
        (32, Some(Curve::Ed25519)) => ed25519_watch(&bytes, "pubkey", label),
        (32, None) => Err("a 32-byte public key is an x-only secp256k1 key (taproot) or an ed25519 key: say which with Curve".into()),
        (n, Some(c)) => Err(format!("a {} public key is not {n} bytes", c.name())),
        (n, None) => Err(format!("a public key is 33 (compressed), 65 (uncompressed) or 32 (x-only, ed25519) bytes, not {n}")),
    }
}

fn ed25519_watch(bytes: &[u8], format: &str, label: &str) -> Result<HeldKey, String> {
    let p: [u8; 32] = bytes.try_into().map_err(|_| "an ed25519 public key is 32 bytes")?;
    purecrypto::ec::edwards25519::hazmat::EdwardsPoint::decompress(&p).ok_or("not a valid ed25519 public key")?;
    Ok(HeldKey::watch(PublicKey::Ed25519(p), None, false, watch_source(format), label.into()))
}

/// The single-key script kind of a Bitcoin-family scriptPubKey.
fn script_kind(script: &[u8]) -> Option<ScriptKind> {
    match script {
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] if script.len() == 25 => Some(ScriptKind::P2pkh),
        [0x00, 0x14, ..] if script.len() == 22 => Some(ScriptKind::P2wpkh),
        [0xa9, 0x14, .., 0x87] if script.len() == 23 => Some(ScriptKind::P2shP2wpkh),
        [0x51, 0x20, ..] if script.len() == 34 => Some(ScriptKind::P2tr),
        _ => None,
    }
}

/// A watch-only address: Bitcoin-family (any network KeyTool lists; the
/// first that reads it unless `chain` says which), EVM, Tron, or Solana
/// (which is its ed25519 public key, so it is watched as that).
pub fn watch_address(input: &str, chain: Option<&str>, label: &str) -> Result<HeldKey, String> {
    let a = input.trim();
    let want = |c: &str| chain.is_none_or(|w| w.eq_ignore_ascii_case(c) || (w == "testnet" && c == "bitcoin-testnet"));
    let watch = |chain: &'static str, kind: ScriptKind, address: String, script: Option<Vec<u8>>| {
        HeldKey::watch(PublicKey::Address(WatchAddress { chain, kind, address, script }), None, false, watch_source("address"), label.into())
    };
    if let Some(h) = a.strip_prefix("0x").filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())) {
        if !want("evm") {
            return Err(format!("{a} is an EVM address, not {}", chain.unwrap_or_default()));
        }
        let checksummed = crate::handlers::allowance::checksum(h);
        let mixed = h.bytes().any(|b| b.is_ascii_lowercase()) && h.bytes().any(|b| b.is_ascii_uppercase());
        if mixed && checksummed != a {
            return Err(format!("{a}: its EIP-55 checksum (letter case) is wrong"));
        }
        return Ok(watch("evm", ScriptKind::Evm, checksummed, None));
    }
    if a.starts_with('T') && want("tron") {
        if let Ok(b) = bs58::decode(a).into_vec() {
            let check = |body: &[u8]| purecrypto::hash::sha256(&purecrypto::hash::sha256(body));
            if b.len() == 25 && b[0] == 0x41 && check(&b[..21])[..4] == b[21..] {
                return Ok(watch("tron", ScriptKind::Tron, a.to_string(), None));
            }
        }
    }
    for net in BTC_NETWORKS.iter().filter(|n| want(n.chain)) {
        let Ok(out) = outscript::address::parse_bitcoin_based_address(net.tag, a) else { continue };
        let script = out.bytes().to_vec();
        let kind = script_kind(&script).ok_or_else(|| format!("{a} is not a single-key address (P2PKH, P2WPKH, P2SH, P2TR)"))?;
        if !net.kinds.contains(&kind) {
            continue;
        }
        let address = out.address(&[net.tag]).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| a.to_string());
        return Ok(watch(net.chain, kind, address, Some(script)));
    }
    if want("solana") {
        if let Ok(b) = bs58::decode(a).into_vec() {
            if b.len() == 32 {
                return ed25519_watch(&b, "solana-address", label);
            }
        }
    }
    Err(match chain {
        Some(c) => format!("{a:?} is not a {c} address"),
        None => format!("{a:?} is not an address KeyTool knows (Bitcoin-family, EVM, Tron, Solana)"),
    })
}

/// Whether `input` looks like an extended key (with or without an origin).
pub fn is_extended_key(input: &str) -> bool {
    let input = input.trim();
    if input.starts_with('[') {
        return true;
    }
    outscript::bip32::ExtendedKey::decode(input).is_ok()
}
