//! Reading keys into a session: raw private keys (every format
//! [`crate::privkey`] reads), BIP-39 mnemonics with explicit or standard
//! derivation paths, BIP-32 extended private keys, and fresh random keys.
//!
//! Nothing here guesses: an input with several readings left after the
//! request's Curve / Encoding / Format narrow it down is answered with the
//! readings ([`Outcome::Ambiguous`]) and imports nothing.

use purecrypto::zeroize::Zeroizing;
use serde_json::{json, Value};

use super::{Curve, HeldKey, Secret, Source};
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
    let source = Source { kind: "privateKey", format: c.format.into(), encoding: c.encoding.into(), path: None, hint, wif_version: c.wif_version };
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
            let source = Source { kind: "mnemonic", format: "bip39".into(), encoding: String::new(), path: Some(p.path.clone()), hint: p.hint.clone(), wif_version: None };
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
    let (version, key) = ExtendedKey::decode(input.trim()).map_err(|e| format!("not an extended private key: {e}"))?;
    let ExtendedKey::Private(root) = key else {
        return Err("that is an extended PUBLIC key: it can't sign (watch-only keys are not supported)".into());
    };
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
            let source = Source { kind: "xprv", format: prefix.into(), encoding: "base58".into(), path: Some(shown.clone()), hint: hint.map(Into::into), wif_version: None };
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
