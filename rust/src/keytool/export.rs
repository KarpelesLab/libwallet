//! Exporting a held key in the formats other wallets import. This is the only
//! place a session's secret leaves it, and only on an explicit request.
//!
//! - `hex`: the 32-byte secret (a secp256k1 scalar, an Ed25519 seed, or an
//!   imported raw Ed25519 scalar).
//! - `wif` (secp256k1): compressed or not, for any Bitcoin-family network's
//!   version byte, optionally with an Electrum script prefix (`p2wpkh:…`).
//! - `solana` / `solana-json` (an Ed25519 seed): the 64-byte `seed ‖ pubkey`
//!   keypair as base58 (Phantom) or a JSON byte array (solana-keygen).
//! - `keystore` (secp256k1): an Ethereum v3 keystore encrypted with a
//!   password: scrypt (Geth's standard `n = 2^18, r = 8, p = 1` unless asked
//!   for a lighter `n`), AES-128-CTR, keccak MAC.

use purecrypto::cipher::{Aes128, Ctr};
use purecrypto::hash::keccak256;
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::zeroize::Zeroizing;
use serde_json::{json, Value};

use super::{hex, HeldKey, Secret};

/// What to export.
#[derive(Debug, Default, Clone)]
pub struct ExportRequest<'a> {
    /// `hex`, `wif`, `solana` (alias `solana-base58`), `solana-json` or
    /// `keystore`.
    pub format: &'a str,
    /// WIF: compressed (default: as imported, else compressed).
    pub compressed: Option<bool>,
    /// WIF: the network whose version byte to use (`bitcoin` default,
    /// `bitcoin-testnet`, `litecoin`, `dogecoin`, …).
    pub chain: Option<&'a str>,
    /// WIF: an explicit version byte (overrides `chain`).
    pub wif_version: Option<u8>,
    /// WIF: an Electrum script prefix: `p2pkh`, `p2wpkh` or `p2wpkh-p2sh`.
    pub script: Option<&'a str>,
    /// Keystore: the password to encrypt with.
    pub password: Option<&'a str>,
    /// Keystore: log2 of scrypt's `n`, 12..=18 (default 18).
    pub scrypt_log_n: Option<u8>,
}

/// Default scrypt cost: Geth's "standard" `n = 2^18`.
pub const KEYSTORE_LOG_N: u8 = 18;

/// Export `key` as asked. Returns `{Format, Key, …}`.
pub fn export(key: &HeldKey, req: &ExportRequest) -> Result<Value, String> {
    if key.is_watch() {
        return Err(key.watch_error());
    }
    match (req.format, key.secret()) {
        ("hex", Secret::Secp(b) | Secret::Ed25519Seed(b) | Secret::Ed25519Scalar(b)) => {
            Ok(json!({ "Format": "hex", "Curve": key.curve().name(), "KeyType": key.key_type(), "Key": hex(&b[..]) }))
        }
        ("wif", Secret::Secp(d)) => {
            let version = match (req.wif_version, req.chain) {
                (Some(v), _) => v,
                (None, None) => 0x80,
                (None, Some(c)) => super::addr::btc_network(c).ok_or_else(|| format!("unknown Bitcoin-family chain {c:?}"))?.wif,
            };
            let compressed = req.compressed.or(key.compressed()).unwrap_or(true);
            let prefix = match req.script.filter(|s| !s.is_empty()) {
                None => None,
                Some("p2pkh") => Some("p2pkh"),
                Some("p2wpkh") => Some("p2wpkh"),
                Some("p2wpkh-p2sh" | "p2sh:p2wpkh" | "p2sh-p2wpkh") => Some("p2wpkh-p2sh"),
                Some(other) => return Err(format!("unknown Electrum script prefix {other:?} (p2pkh, p2wpkh, p2wpkh-p2sh)")),
            };
            if prefix.is_some() && !compressed {
                return Err("an Electrum script-typed WIF must be compressed".into());
            }
            let wif = encode_wif(d, version, compressed);
            let text = match prefix {
                Some(p) => format!("{p}:{}", &*wif),
                None => wif.to_string(),
            };
            Ok(json!({ "Format": "wif", "Key": text, "Compressed": compressed, "WifVersion": version, "ScriptType": prefix }))
        }
        ("solana" | "solana-base58" | "solana-json", Secret::Ed25519Seed(seed)) => {
            let mut pair = Zeroizing::new([0u8; 64]);
            pair[..32].copy_from_slice(&seed[..]);
            pair[32..].copy_from_slice(&key.ed25519_public().expect("ed25519"));
            let text = if req.format == "solana-json" { serde_json::to_string(&pair[..]).map_err(|e| e.to_string())? } else { bs58::encode(&pair[..]).into_string() };
            Ok(json!({ "Format": if req.format == "solana-json" { "solana-json" } else { "solana" }, "Key": text }))
        }
        ("solana" | "solana-base58" | "solana-json", Secret::Ed25519Scalar(_)) => {
            Err("this ed25519 key is a raw scalar, not a seed: Solana keypair files need the seed (export it as hex)".into())
        }
        ("keystore", Secret::Secp(d)) => {
            let password = req.password.filter(|p| !p.is_empty()).ok_or("a keystore export needs a Password")?;
            let log_n = req.scrypt_log_n.unwrap_or(KEYSTORE_LOG_N);
            if !(12..=18).contains(&log_n) {
                return Err("ScryptN must be a power of two from 2^12 to 2^18".into());
            }
            let address = crate::hdderive::evm_address(&key.secp_public().expect("secp"))
                .map_err(|e| e.to_string())?
                .trim_start_matches("0x")
                .to_ascii_lowercase();
            Ok(json!({ "Format": "keystore", "Key": keystore_v3(d, &address, password.as_bytes(), log_n)? }))
        }
        ("wif" | "solana" | "solana-base58" | "solana-json" | "keystore", _) => {
            Err(format!("a {} key can't be exported as {}", key.curve().name(), req.format))
        }
        (other, _) => Err(format!("unknown export Format {other:?} (hex, wif, solana, solana-json, keystore)")),
    }
}

/// WIF: base58check of `version ‖ key ‖ [0x01 if compressed]`.
pub fn encode_wif(key: &[u8; 32], version: u8, compressed: bool) -> Zeroizing<String> {
    let mut body = Zeroizing::new(Vec::with_capacity(38));
    body.push(version);
    body.extend_from_slice(key);
    if compressed {
        body.push(0x01);
    }
    let check = purecrypto::hash::sha256(&purecrypto::hash::sha256(&body));
    body.extend_from_slice(&check[..4]);
    Zeroizing::new(bs58::encode(&body[..]).into_string())
}

/// An Ethereum v3 keystore (Web3 Secret Storage) of `key`: scrypt
/// (`n = 2^log_n, r = 8, p = 1`), AES-128-CTR, MAC `keccak256(dk[16..32] ‖
/// ciphertext)`. `address` is lowercase hex without `0x`.
pub fn keystore_v3(key: &[u8; 32], address: &str, password: &[u8], log_n: u8) -> Result<String, String> {
    let (r, p) = (8u32, 1u32);
    let mut salt = [0u8; 32];
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let mut dk = Zeroizing::new([0u8; 32]);
    purecrypto::kdf::scrypt::scrypt(password, &salt, log_n, r, p, &mut dk[..]).map_err(|e| format!("scrypt: {e}"))?;
    let mut ciphertext = Zeroizing::new(*key);
    {
        let mut aes_key = Zeroizing::new([0u8; 16]);
        aes_key.copy_from_slice(&dk[..16]);
        Ctr::new(Aes128::new(&aes_key), &iv).apply_keystream(&mut ciphertext[..]);
    }
    let mut mac_in = Zeroizing::new([0u8; 48]);
    mac_in[..16].copy_from_slice(&dk[16..32]);
    mac_in[16..].copy_from_slice(&ciphertext[..]);
    let mac = keccak256(&mac_in[..]);
    let doc = json!({
        "address": address,
        "crypto": {
            "cipher": "aes-128-ctr",
            "cipherparams": { "iv": hex(&iv) },
            "ciphertext": hex(&ciphertext[..]),
            "kdf": "scrypt",
            "kdfparams": { "dklen": 32, "n": 1u64 << log_n, "r": r, "p": p, "salt": hex(&salt) },
            "mac": hex(&mac),
        },
        "id": uuid::Uuid::new_v4().to_string(),
        "version": 3,
    });
    serde_json::to_string(&doc).map_err(|e| e.to_string())
}
