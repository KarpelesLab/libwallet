//! Raw private keys as other wallets export them: what an input can be, and
//! the addresses each reading of it leads to.
//!
//! One input often has several valid readings. 64 hex characters are a
//! secp256k1 key (MetaMask) but also an Ed25519 scalar or seed; a 43-character
//! string can be base58 and base64 at once. [`parse`] lists every reading that
//! decodes to the right length and passes validation (a [`Candidate`] each), in
//! a fixed preference order, and [`select`] picks the one a request asks for —
//! so `Wallet:importPrivateKey` and `Wallet:inspectPrivateKey` always agree.
//!
//! Accepted:
//! - secp256k1: 32 bytes as hex (`0x` optional), base64 / base64url (padded or
//!   not) or a JSON byte array; a WIF (compressed or not), optionally with an
//!   Electrum script prefix (`p2pkh:`, `p2wpkh:`, `p2wpkh-p2sh:`); an Ethereum
//!   v3 keystore (JSON) with its password.
//! - ed25519: a 64-byte keypair `seed ‖ pubkey` (base58, JSON array, hex or
//!   base64; the public half must match); 32 bytes as base58, JSON array,
//!   base64 or hex — a seed or a raw scalar.
//!
//! A secp256k1 key of 0 or ≥ n is not a candidate.

use base64::Engine;
use purecrypto::ec::secp256k1::{ProjectivePoint, Scalar};
use serde_json::{json, Map, Value};

/// A decoded private key: a big-endian scalar, or an Ed25519 seed (kept so the
/// wallet can export it back in the standard Solana form).
pub(crate) enum DecodedKey {
    Scalar(Vec<u8>),
    Ed25519Seed([u8; 32]),
}

impl Clone for DecodedKey {
    fn clone(&self) -> Self {
        match self {
            DecodedKey::Scalar(b) => DecodedKey::Scalar(b.clone()),
            DecodedKey::Ed25519Seed(s) => DecodedKey::Ed25519Seed(*s),
        }
    }
}

impl Drop for DecodedKey {
    fn drop(&mut self) {
        use purecrypto::zeroize::Zeroize;
        match self {
            DecodedKey::Scalar(b) => b.zeroize(),
            DecodedKey::Ed25519Seed(s) => s.zeroize(),
        }
    }
}

impl DecodedKey {
    fn bytes(&self) -> &[u8] {
        match self {
            DecodedKey::Scalar(b) => b,
            DecodedKey::Ed25519Seed(s) => s,
        }
    }
    /// `"scalar"` or `"seed"`.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            DecodedKey::Scalar(_) => "scalar",
            DecodedKey::Ed25519Seed(_) => "seed",
        }
    }
}

/// One way to read the input.
#[derive(Clone)]
pub(crate) struct Candidate {
    pub curve: &'static str,
    /// What the input looked like: `hex`, `wif`, `keystore`, `json-array`,
    /// `base64`, `base58`, `solana-keypair`.
    pub format: &'static str,
    /// How the bytes were encoded: `hex`, `base58`, `base64`, `json`, `wif`,
    /// `keystore`.
    pub encoding: &'static str,
    pub key: DecodedKey,
    /// WIF only: whether it was marked compressed.
    pub compressed: Option<bool>,
    /// Electrum script prefix of a WIF (`p2pkh`, `p2wpkh`, `p2wpkh-p2sh`).
    pub script: Option<&'static str>,
    /// WIF only: its version byte (0x80 Bitcoin mainnet, 0xef testnet, …).
    pub wif_version: Option<u8>,
    rank: u8,
}

impl std::fmt::Debug for Candidate {
    /// Never prints the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Candidate({} {} {} {})", self.curve, self.format, self.encoding, self.key.kind())
    }
}

/// Everything [`parse`] found.
pub(crate) struct Parsed {
    pub candidates: Vec<Candidate>,
    /// A keystore was given without a password: nothing decoded yet.
    pub needs_password: bool,
    /// The address a keystore file claims (unauthenticated until decrypted).
    pub claimed_address: Option<String>,
    /// Why readings were refused (shown when nothing else fits).
    pub errors: Vec<String>,
}

const ELECTRUM_PREFIXES: [&str; 3] = ["p2pkh", "p2wpkh", "p2wpkh-p2sh"];

/// Every valid reading of `input`. `password` decrypts a keystore. Errors only
/// for a keystore that can't be opened (wrong password, malformed file) —
/// anything else unrecognised comes back with no candidates and `errors`.
pub(crate) fn parse(input: &str, password: Option<&str>) -> Result<Parsed, String> {
    let input = input.trim();
    let mut p = Parsed { candidates: Vec::new(), needs_password: false, claimed_address: None, errors: Vec::new() };
    if input.is_empty() {
        p.errors.push("private key is empty".into());
        return Ok(p);
    }

    if input.starts_with('{') {
        let v: Value = serde_json::from_str(input).map_err(|e| format!("not valid JSON: {e}"))?;
        let obj = v.as_object().ok_or("not a JSON object")?;
        if obj.get("crypto").or_else(|| obj.get("Crypto")).is_none() {
            return Err("JSON that isn't an Ethereum keystore (no \"crypto\" section)".into());
        }
        p.claimed_address = obj.get("address").and_then(Value::as_str).and_then(|s| {
            let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
            (h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{}", h.to_ascii_lowercase()))
        });
        let Some(pw) = password else {
            p.needs_password = true;
            return Ok(p);
        };
        let (key, _) = crate::recovery::keystore::decrypt_v3(input, pw.as_bytes())?;
        p.candidates.push(Candidate {
            curve: "secp256k1",
            format: "keystore",
            encoding: "keystore",
            key: DecodedKey::Scalar(key.to_vec()),
            compressed: None,
            script: None,
            wif_version: None,
            rank: 0,
        });
        return Ok(p);
    }

    if input.starts_with('[') {
        match serde_json::from_str::<Vec<u8>>(input) {
            Ok(b) => add_raw(&mut p, &b, "json-array", "json", false),
            Err(e) => p.errors.push(format!("bad JSON key array: {e}")),
        }
        return Ok(p);
    }

    // Electrum's script-typed WIF: "p2wpkh:K…".
    if let Some((prefix, rest)) = input.split_once(':') {
        let Some(script) = ELECTRUM_PREFIXES.iter().find(|s| prefix.eq_ignore_ascii_case(s)) else {
            p.errors.push(format!("unknown script prefix {prefix:?} (expected p2pkh, p2wpkh or p2wpkh-p2sh)"));
            return Ok(p);
        };
        match decode_wif(rest.trim()) {
            Ok(w) => push_wif(&mut p, w, Some(script)),
            Err(e) => p.errors.push(e),
        }
        return Ok(p);
    }

    // Hex.
    let hex_body = input.strip_prefix("0x").or_else(|| input.strip_prefix("0X")).unwrap_or(input);
    if hex_body.len() % 2 == 0 && !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        let b: Vec<u8> = (0..hex_body.len()).step_by(2).map(|i| u8::from_str_radix(&hex_body[i..i + 2], 16).unwrap()).collect();
        if b.len() == 32 || b.len() == 64 {
            add_raw(&mut p, &b, "hex", "hex", true);
            return Ok(p);
        }
        p.errors.push(format!("hex private key must be 64 chars, got {}", hex_body.len()));
    }

    // WIF (base58check), else plain base58.
    match decode_wif(input) {
        Ok(w) => {
            push_wif(&mut p, w, None);
            return Ok(p);
        }
        Err(e) if e != NOT_WIF => p.errors.push(e),
        Err(_) => {}
    }
    if let Ok(b) = bs58::decode(input).into_vec() {
        if b.len() == 32 || b.len() == 64 {
            add_raw(&mut p, &b, "base58", "base58", false);
        }
    }

    // base64 / base64url, padded or not.
    if let Some(b) = decode_base64(input) {
        if b.len() == 32 || b.len() == 64 {
            add_raw(&mut p, &b, "base64", "base64", false);
        }
    }

    p.candidates.sort_by_key(|c| c.rank);
    if p.candidates.is_empty() && p.errors.is_empty() {
        p.errors.push("not a private key format libwallet recognises (hex, WIF, base58, base64, JSON array or keystore)".into());
    }
    Ok(p)
}

/// The candidate a request means: `curve`, `encoding` and `kind` (`seed` /
/// `scalar`, ed25519 only) narrow the list when non-empty; the first left wins.
pub(crate) fn select<'a>(p: &'a Parsed, curve: &str, encoding: &str, kind: &str) -> Result<&'a Candidate, String> {
    if p.needs_password {
        return Err("this is an encrypted keystore: its Password is required".into());
    }
    let found = p.candidates.iter().find(|c| matches(c, curve, encoding, kind));
    if let Some(c) = found {
        return Ok(c);
    }
    if let Some(e) = p.errors.first() {
        return Err(e.clone());
    }
    let mut what = String::new();
    if !encoding.is_empty() {
        what.push_str(&format!(" {encoding}"));
    }
    if !kind.is_empty() && curve == "ed25519" {
        what.push_str(&format!(" {kind}"));
    }
    Err(match (curve, p.candidates.first()) {
        ("ed25519", Some(c)) if c.format == "solana-keypair" && kind == "scalar" => "a 64-byte keypair carries a seed, not a scalar".into(),
        ("secp256k1", Some(_)) => "not a valid secp256k1 private key (a raw key must be 32 bytes, 0 < key < n)".into(),
        (_, Some(_)) => format!("this key can't be read as an{what} {curve} key"),
        (_, None) => "not a private key libwallet recognises".into(),
    })
}

/// Whether candidate `c` fits the request's `curve`, `encoding` and `kind`
/// (each ignored when empty), as [`select`] filters.
pub(crate) fn matches(c: &Candidate, curve: &str, encoding: &str, kind: &str) -> bool {
    (curve.is_empty() || c.curve == curve)
        && (encoding.is_empty() || c.encoding == encoding || c.format == encoding)
        && (kind.is_empty() || c.curve != "ed25519" || c.key.kind() == kind)
}

/// Validate a 32-byte secp256k1 scalar: non-zero and below the group order.
pub(crate) fn valid_secp(b: &[u8]) -> bool {
    let Ok(arr) = <&[u8; 32]>::try_from(b) else { return false };
    Scalar::from_bytes_be(arr).ok().and_then(|d| ProjectivePoint::mul_generator(&d).to_affine()).is_some()
}

const NOT_WIF: &str = "not WIF";

struct Wif {
    key: [u8; 32],
    compressed: bool,
    version: u8,
}

fn push_wif(p: &mut Parsed, w: Wif, script: Option<&'static str>) {
    if !valid_secp(&w.key) {
        p.errors.push("WIF key is out of range (zero or not below the curve order)".into());
        return;
    }
    if script.is_some() && !w.compressed {
        p.errors.push("an Electrum script-typed WIF must be compressed".into());
        return;
    }
    p.candidates.push(Candidate {
        curve: "secp256k1",
        format: "wif",
        encoding: "wif",
        key: DecodedKey::Scalar(w.key.to_vec()),
        compressed: Some(w.compressed),
        script,
        wif_version: Some(w.version),
        rank: 0,
    });
}

/// WIF: base58check of `version ‖ key ‖ [0x01]`. [`NOT_WIF`] when the input
/// simply isn't one; any other error is a damaged WIF.
fn decode_wif(input: &str) -> Result<Wif, String> {
    let raw = bs58::decode(input).into_vec().map_err(|_| NOT_WIF.to_string())?;
    if raw.len() != 37 && raw.len() != 38 {
        return Err(NOT_WIF.into());
    }
    let (body, check) = raw.split_at(raw.len() - 4);
    if purecrypto::hash::sha256(&purecrypto::hash::sha256(body))[..4] != *check {
        return Err("WIF checksum mismatch".into());
    }
    if body.len() == 34 && body[33] != 0x01 {
        return Err("bad WIF compression flag".into());
    }
    Ok(Wif { key: body[1..33].try_into().unwrap(), compressed: body.len() == 34, version: body[0] })
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(s).ok())
}

/// Add the readings of raw bytes. Preference (lower rank first): secp256k1;
/// then an ed25519 keypair; then a 32-byte ed25519 key as a seed — except
/// that hex is a scalar first, as it always was — base58 before base64.
fn add_raw(p: &mut Parsed, b: &[u8], format: &'static str, encoding: &'static str, hex: bool) {
    let enc_rank = match encoding {
        "hex" | "json" => 0,
        "base58" => 1,
        _ => 2,
    };
    let push = |p: &mut Parsed, curve: &'static str, format: &'static str, key: DecodedKey, rank: u8| {
        if p.candidates.iter().any(|c| c.curve == curve && c.key.kind() == key.kind() && c.key.bytes() == key.bytes()) {
            return;
        }
        p.candidates.push(Candidate { curve, format, encoding, key, compressed: None, script: None, wif_version: None, rank });
    };
    match b.len() {
        32 => {
            if valid_secp(b) {
                push(p, "secp256k1", format, DecodedKey::Scalar(b.to_vec()), 10 + enc_rank);
            } else {
                p.errors.push("secp256k1 private key is out of range (zero or not below the curve order n)".into());
            }
            let seed: [u8; 32] = b.try_into().unwrap();
            let scalar_ok = tsslib::frost::scalar_from_be_mod_l(b).to_bytes() != [0u8; 32];
            let (seed_rank, scalar_rank) = if hex { (40, 30) } else { (30 + enc_rank, 40 + enc_rank) };
            push(p, "ed25519", format, DecodedKey::Ed25519Seed(seed), seed_rank);
            if scalar_ok {
                push(p, "ed25519", format, DecodedKey::Scalar(b.to_vec()), scalar_rank);
            }
        }
        64 => {
            let seed: [u8; 32] = b[..32].try_into().unwrap();
            let derived = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(seed).public_key().to_bytes();
            if derived[..] != b[32..] {
                p.errors.push("keypair public key does not match its secret key".into());
                return;
            }
            push(p, "ed25519", "solana-keypair", DecodedKey::Ed25519Seed(seed), 20 + enc_rank);
        }
        n => p.errors.push(format!("a raw private key must be 32 or 64 bytes, got {n}")),
    }
    p.candidates.sort_by_key(|c| c.rank);
}

/// The compressed and uncompressed public key of a valid secp256k1 scalar.
fn secp_pubkeys(key: &[u8]) -> Result<([u8; 33], [u8; 65]), String> {
    let d = Scalar::from_bytes_be(key.try_into().map_err(|_| "secp256k1 key must be 32 bytes")?)
        .map_err(|_| "secp256k1 key out of range".to_string())?;
    let p = ProjectivePoint::mul_generator(&d).to_affine().ok_or("secp256k1 key is zero")?;
    Ok((p.to_sec1_compressed(), p.to_sec1_uncompressed()))
}

/// The Ed25519 public key of a seed or raw scalar.
pub(crate) fn ed25519_pubkey(key: &DecodedKey) -> [u8; 32] {
    match key {
        DecodedKey::Ed25519Seed(seed) => purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(*seed).public_key().to_bytes(),
        DecodedKey::Scalar(b) => {
            let s = tsslib::frost::scalar_from_be_mod_l(b);
            purecrypto::ec::edwards25519::hazmat::EdwardsPoint::mul_base(&s).compress()
        }
    }
}

/// The addresses importing `c` produces (and, for Bitcoin, the ones its key
/// may hold funds at).
pub(crate) fn addresses(c: &Candidate) -> Result<Value, String> {
    let mut a = Map::new();
    if c.curve == "secp256k1" {
        let (pc, pu) = secp_pubkeys(c.key.bytes())?;
        a.insert("EVM".into(), crate::hdderive::evm_address(&pc).map_err(|e| e.to_string())?.into());
        let btc = |kind: &str| crate::bitcoin::address_for(&pc, kind, "bitcoin").map_err(|e| e.to_string());
        a.insert("BitcoinP2WPKH".into(), btc("p2wpkh")?.into());
        a.insert("BitcoinP2SHP2WPKH".into(), btc("p2sh:p2wpkh")?.into());
        a.insert("BitcoinP2PKH".into(), btc("p2pkh")?.into());
        if c.compressed == Some(false) {
            let addr = outscript::address::encode_base58_addr(0x00, &outscript::hash::hash160(&pu));
            a.insert("BitcoinP2PKHUncompressed".into(), addr.into());
        }
    } else {
        a.insert("Solana".into(), bs58::encode(ed25519_pubkey(&c.key)).into_string().into());
    }
    Ok(Value::Object(a))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `Wallet:inspectPrivateKey` reply for `input` (see the handler).
pub(crate) fn inspect(input: &str, curve: &str, encoding: &str, kind: &str, password: Option<&str>, return_key: bool) -> Result<Value, String> {
    let p = parse(input, password)?;
    if p.needs_password {
        return Ok(json!({
            "Format": "keystore", "Encoding": "keystore", "Curve": "secp256k1", "Curves": ["secp256k1"],
            "Ambiguous": false, "NeedsPassword": true, "ClaimedAddress": p.claimed_address,
            "Addresses": {}, "Candidates": [],
        }));
    }
    let sel = select(&p, curve, encoding, kind)?;
    let mut curves: Vec<&str> = Vec::new();
    for c in &p.candidates {
        if !curves.contains(&c.curve) {
            curves.push(c.curve);
        }
    }
    let candidates = p
        .candidates
        .iter()
        .map(|c| {
            Ok(json!({
                "Curve": c.curve, "Format": c.format, "Encoding": c.encoding, "KeyType": c.key.kind(),
                "Addresses": addresses(c)?,
            }))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut out = json!({
        "Format": sel.format,
        "Encoding": sel.encoding,
        "Curve": sel.curve,
        "KeyType": sel.key.kind(),
        "Curves": curves,
        "Ambiguous": p.candidates.len() > 1,
        "NeedsPassword": false,
        "Compressed": sel.compressed,
        "ScriptType": sel.script,
        "WifVersion": sel.wif_version,
        "ClaimedAddress": p.claimed_address,
        "Addresses": addresses(sel)?,
        "Candidates": candidates,
    });
    if return_key {
        out["Key"] = hex(sel.key.bytes()).into();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    const WIF_U: &str = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    const WIF_C: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn insp(input: &str) -> Value {
        inspect(input, "", "", "", None, true).unwrap()
    }

    #[test]
    fn hex_is_ambiguous_secp_first() {
        let v = insp(KEY);
        assert_eq!(v["Format"], "hex");
        assert_eq!(v["Curve"], "secp256k1");
        assert_eq!(v["Ambiguous"], true);
        assert_eq!(v["Curves"], json!(["secp256k1", "ed25519"]));
        assert_eq!(v["Key"], KEY);
        // Known-answer: the classic WIF test key.
        assert_eq!(v["Addresses"]["BitcoinP2PKH"], "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK");
        assert_eq!(v["Candidates"].as_array().unwrap().len(), 3);
        // ed25519 hex defaults to the scalar (back-compat); the seed is asked for.
        let s = inspect(KEY, "ed25519", "", "", None, false).unwrap();
        assert_eq!(s["KeyType"], "scalar");
        let seed = inspect(KEY, "ed25519", "", "seed", None, false).unwrap();
        assert_eq!(seed["KeyType"], "seed");
        let pk = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(unhex(KEY).try_into().unwrap()).public_key().to_bytes();
        assert_eq!(seed["Addresses"]["Solana"], bs58::encode(pk).into_string());
        assert_ne!(s["Addresses"]["Solana"], seed["Addresses"]["Solana"]);
        assert!(insp(&format!("0x{KEY}"))["Format"] == "hex");
    }

    #[test]
    fn evm_known_answer() {
        // MetaMask's "abandon … about" account 0.
        let v = insp("0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727");
        assert_eq!(v["Addresses"]["EVM"], "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    }

    #[test]
    fn wif_compressed_and_uncompressed() {
        let c = insp(WIF_C);
        assert_eq!((c["Format"].as_str(), c["Compressed"].as_bool(), c["Ambiguous"].as_bool()), (Some("wif"), Some(true), Some(false)));
        assert_eq!(c["Key"], KEY);
        assert_eq!(c["WifVersion"], 0x80);
        assert_eq!(c["Addresses"]["BitcoinP2PKH"], "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK");
        assert!(c["Addresses"].get("BitcoinP2PKHUncompressed").is_none());
        let u = insp(WIF_U);
        assert_eq!(u["Compressed"], false);
        assert_eq!(u["Key"], KEY);
        assert_eq!(u["Addresses"]["BitcoinP2PKHUncompressed"], "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S");
        assert_eq!(u["Addresses"]["EVM"], c["Addresses"]["EVM"]);
        // Bad checksum.
        let e = inspect("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK", "", "", "", None, false).unwrap_err();
        assert!(e.contains("checksum"), "{e}");
    }

    #[test]
    fn electrum_prefixes() {
        for (prefix, addr_key) in [("p2pkh", "BitcoinP2PKH"), ("p2wpkh", "BitcoinP2WPKH"), ("p2wpkh-p2sh", "BitcoinP2SHP2WPKH")] {
            let v = insp(&format!("{prefix}:{WIF_C}"));
            assert_eq!(v["ScriptType"], prefix);
            assert_eq!(v["Key"], KEY);
            assert!(v["Addresses"][addr_key].is_string());
        }
        assert!(insp(&format!("p2wpkh:{WIF_C}"))["Addresses"]["BitcoinP2WPKH"].as_str().unwrap().starts_with("bc1q"));
        assert!(inspect(&format!("p2tr:{WIF_C}"), "", "", "", None, false).unwrap_err().contains("prefix"));
        assert!(inspect(&format!("p2wpkh:{WIF_U}"), "", "", "", None, false).unwrap_err().contains("compressed"));
    }

    #[test]
    fn base64_and_json_arrays() {
        let b = unhex(KEY);
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        for s in [STANDARD.encode(&b), URL_SAFE_NO_PAD.encode(&b), serde_json::to_string(&b).unwrap()] {
            let v = insp(&s);
            assert_eq!(v["Curve"], "secp256k1", "{s}");
            assert_eq!(v["Key"], KEY, "{s}");
            assert_eq!(v["Ambiguous"], true);
            // Solana side defaults to the seed for these encodings.
            assert_eq!(inspect(&s, "ed25519", "", "", None, false).unwrap()["KeyType"], "seed");
        }
        // A key with '/' / '_' characters exercises both alphabets.
        let b = [0xffu8; 32];
        assert!(!valid_secp(&b));
        let v = insp(&STANDARD.encode(b));
        assert_eq!(v["Curve"], "ed25519");
        assert_eq!(insp(&URL_SAFE_NO_PAD.encode(b))["Format"], "base64");
    }

    #[test]
    fn base58_and_base64_both_valid_is_ambiguous() {
        // Find a 32-byte value whose base58 form is also 32-byte base64.
        let mut found = None;
        for i in 0u32..20000 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            b[4] = 1;
            let s = bs58::encode(b).into_string();
            if decode_base64(&s).map(|d| d.len() == 32).unwrap_or(false) {
                found = Some((b, s));
                break;
            }
        }
        let (b, s) = found.expect("a base58/base64 collision");
        let p = parse(&s, None).unwrap();
        let encs: Vec<_> = p.candidates.iter().map(|c| c.encoding).collect();
        assert!(encs.contains(&"base58") && encs.contains(&"base64"), "{encs:?}");
        // The default stays the base58 seed (what Solana tools mean).
        let ed = select(&p, "ed25519", "", "").unwrap();
        assert_eq!((ed.encoding, ed.key.kind(), ed.key.bytes()), ("base58", "seed", &b[..]));
        // ...and base64 is still reachable on request.
        assert_eq!(select(&p, "ed25519", "base64", "").unwrap().encoding, "base64");
        assert_eq!(insp(&s)["Ambiguous"], true);
    }

    #[test]
    fn solana_keypair_formats() {
        let seed = [7u8; 32];
        let pk = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(seed).public_key().to_bytes();
        let mut kp = seed.to_vec();
        kp.extend_from_slice(&pk);
        use base64::engine::general_purpose::STANDARD;
        for s in [bs58::encode(&kp).into_string(), serde_json::to_string(&kp).unwrap(), hex(&kp), STANDARD.encode(&kp)] {
            let v = insp(&s);
            assert_eq!((v["Format"].as_str(), v["Curve"].as_str(), v["Ambiguous"].as_bool()), (Some("solana-keypair"), Some("ed25519"), Some(false)), "{s}");
            assert_eq!(v["Addresses"]["Solana"], bs58::encode(pk).into_string());
            assert_eq!(v["Key"], hex(&seed));
        }
        kp[63] ^= 1;
        assert!(inspect(&bs58::encode(&kp).into_string(), "", "", "", None, false).unwrap_err().contains("does not match"));
        // A keypair is a seed; asking for a scalar is refused.
        kp[63] ^= 1;
        let p = parse(&bs58::encode(&kp).into_string(), None).unwrap();
        assert!(select(&p, "ed25519", "", "scalar").unwrap_err().contains("seed, not a scalar"));
        assert!(select(&p, "secp256k1", "", "").is_err());
    }

    #[test]
    fn secp_range_checked() {
        let zero = "00".repeat(32);
        let p = parse(&zero, None).unwrap();
        assert!(select(&p, "secp256k1", "", "").unwrap_err().contains("range"));
        let n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
        let p = parse(n, None).unwrap();
        assert!(select(&p, "secp256k1", "", "").unwrap_err().contains("range"));
        // ...but it is still a fine Ed25519 seed.
        assert_eq!(select(&p, "", "", "").unwrap().curve, "ed25519");
        let nm1 = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
        assert_eq!(select(&parse(nm1, None).unwrap(), "secp256k1", "", "").unwrap().curve, "secp256k1");
    }

    #[test]
    fn malformed_inputs() {
        for bad in ["", "hello world", "0x1234", "[1,2,3]", "[1,2,", "zz", "{", "{\"a\":1}", "p2wpkh:", "p2wpkh:abc"] {
            let r = inspect(bad, "", "", "", None, false);
            assert!(r.is_err(), "{bad:?} -> {r:?}");
        }
    }

    // Web3 Secret Storage test vector (pbkdf2), see recovery::keystore.
    const PBKDF2_VECTOR: &str = r#"{"crypto":{"cipher":"aes-128-ctr","cipherparams":{"iv":"6087dab2f9fdbbfaddc31a909735c1e6"},"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","kdf":"pbkdf2","kdfparams":{"c":262144,"dklen":32,"prf":"hmac-sha256","salt":"ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd"},"mac":"517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"},"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3,"address":"008aeeda4d805471df9b2a5b0f38a0c3bcba786b"}"#;
    // Same, scrypt (n=262144, r=1, p=8).
    const SCRYPT_VECTOR: &str = r#"{"crypto":{"cipher":"aes-128-ctr","cipherparams":{"iv":"83dbcc02d8ccb40e466191a123791e0e"},"ciphertext":"d172bf743a674da9cdad04534d56926ef8358534d458fffccd4e6ad2fbde479c","kdf":"scrypt","kdfparams":{"dklen":32,"n":262144,"r":1,"p":8,"salt":"ab0c7876052600dd703518d6fc3fe8984592145b591fc8fb5c6d43190334ba19"},"mac":"2103ac29920d71da29f15d75b4a16dbe95cfd7ff8faea1056c33131d846e3097"},"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3}"#;
    const VECTOR_KEY: &str = "7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d";

    #[test]
    fn keystore_needs_password_then_decrypts() {
        let v = insp(PBKDF2_VECTOR);
        assert_eq!(v["NeedsPassword"], true);
        assert_eq!(v["Format"], "keystore");
        assert_eq!(v["ClaimedAddress"], "0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b");
        let v = inspect(PBKDF2_VECTOR, "", "", "", Some("testpassword"), true).unwrap();
        assert_eq!((v["Format"].as_str(), v["NeedsPassword"].as_bool()), (Some("keystore"), Some(false)));
        assert_eq!(v["Key"], VECTOR_KEY);
        assert_eq!(v["Addresses"]["EVM"].as_str().unwrap().to_ascii_lowercase(), "0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b");
        let e = inspect(PBKDF2_VECTOR, "", "", "", Some("wrong"), false).unwrap_err();
        assert!(e.contains("wrong password"), "{e}");
        // Tampered ciphertext → MAC mismatch.
        let bad = PBKDF2_VECTOR.replace("5318b4d5", "6318b4d5");
        assert!(inspect(&bad, "", "", "", Some("testpassword"), false).unwrap_err().contains("MAC"));
        // Selecting needs the password.
        assert!(select(&parse(PBKDF2_VECTOR, None).unwrap(), "secp256k1", "", "").unwrap_err().contains("Password"));
    }

    #[test]
    fn keystore_scrypt_vector() {
        let v = inspect(SCRYPT_VECTOR, "", "", "", Some("testpassword"), true).unwrap();
        assert_eq!(v["Key"], VECTOR_KEY);
    }
}
