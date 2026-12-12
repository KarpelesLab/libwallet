//! Importing an external signer's public keys.
//!
//! One air-gapped transmission can carry many keys for many chains (a
//! Keystone `crypto-multi-accounts` has BTC xpubs, ETH and SOL leaf keys…).
//! [`parse`] turns whatever the host scanned into a flat list of
//! [`DiscoveredKey`]s, from any of:
//!
//! - UR `crypto-multi-accounts` (Keystone), `crypto-account` (BlockchainCommons
//!   / Keystone BTC, Passport, SeedSigner…), `crypto-hdkey` (a single xpub);
//! - a BBQr `J` file or raw JSON in the Coldcard / Sparrow "generic wallet
//!   export" shape (`{"xfp": …, "bip84": {"xpub"/"_pub", "deriv", "name"}}`);
//! - a SLIP-132 extended key (`xpub`/`ypub`/`zpub`, testnet and LTC/DOGE
//!   prefixes), optionally with a key origin `[xfp/84'/0'/0']zpub…`;
//! - an output descriptor `wpkh([xfp/84h/0h/0h]xpub…/0/*)` (also `pkh`,
//!   `sh(wpkh(…))`, `tr`).
//!
//! [`import`] persists them: one Wallet (protocol `airgap`) per transmission,
//! and one Account per usable key — bitcoin xpubs become HD (xpub-scanned)
//! accounts, ethereum xpubs become leaf accounts at `…/0/i`, ethereum/solana
//! leaf keys become one account each. The signer's master fingerprint and each
//! account's full origin path are kept in config so sign requests can name the
//! key the device must use (PSBT `bip32_derivation`, `derivation-path` in
//! eth/sol requests).

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::decoder::Payload;
use super::registry::{self, CryptoAccount, HdKey, KeyPath, MultiAccounts, HARDENED};
use crate::{Env, Error, Result};

/// One public key found in a signer export, normalized.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredKey {
    /// `bitcoin` | `ethereum` | `solana` | `unsupported`.
    pub chain: String,
    /// `secp256k1` | `ed25519`.
    pub curve: String,
    /// SLIP-44 coin type, when known.
    pub coin_type: Option<u32>,
    /// Full derivation path from the signer's master (`m/84'/0'/0'`).
    pub path: String,
    /// Signer master fingerprint, hex (8 chars), when known.
    pub master_fingerprint: Option<String>,
    /// Key bytes, hex: 33-byte compressed secp256k1 or 32-byte ed25519.
    pub pubkey: String,
    /// Chain code hex when this is an extended key (further derivation
    /// possible); absent for leaf keys.
    pub chain_code: Option<String>,
    /// Bitcoin script kind (`p2wpkh`, `p2sh:p2wpkh`, `p2pkh`, `p2tr`); for
    /// other chains empty.
    pub script: String,
    /// The address this key maps to (bitcoin: first receive address m/0/0 for
    /// an xpub; ethereum/solana leaf: its address; ethereum xpub: …/0/0).
    pub address: String,
    /// Device-provided label/note, if any.
    pub name: Option<String>,
    pub note: Option<String>,
    /// Why `chain` is `unsupported`, when it is.
    pub reason: Option<String>,
}

/// A parsed export: device identity + keys.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Export {
    /// `crypto-multi-accounts` | `crypto-account` | `crypto-hdkey` | `json` |
    /// `xpub` | `descriptor`.
    pub format: String,
    pub master_fingerprint: Option<String>,
    pub device: Option<String>,
    pub device_id: Option<String>,
    pub version: Option<String>,
    pub keys: Vec<DiscoveredKey>,
}

fn fp_hex(fp: u32) -> String {
    format!("{fp:08x}")
}

fn parse_fp(s: &str) -> Option<u32> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() != 8 {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

/// Script kind implied by a BIP-43 purpose.
fn script_for_purpose(purpose: u32) -> &'static str {
    match purpose {
        44 => "p2pkh",
        49 => "p2sh:p2wpkh",
        86 => "p2tr",
        _ => "p2wpkh",
    }
}

/// Chain for a SLIP-44 coin type.
fn chain_for_coin(coin: u32) -> &'static str {
    match coin {
        0 | 1 | 2 | 3 | 145 => "bitcoin", // btc, testnet, ltc, doge, bch share the bitcoin account model
        60 => "ethereum",
        195 => "tron",
        501 => "solana",
        _ => "unsupported",
    }
}

/// Whether `pk` is a point on secp256k1. A 02/03 prefix alone proves nothing
/// (about half of all x coordinates have no point), and nobody can sign for a
/// key that is not one.
fn is_secp_point(pk: &[u8; 33]) -> bool {
    purecrypto::ec::secp256k1::AffinePoint::from_sec1(pk).is_ok()
}

/// Longest device/label string kept from a scanned export.
const MAX_LABEL_CHARS: usize = 64;

/// A scanned, device-supplied display string (device name, key name/note…)
/// made safe to show and store: no control or bidi/invisible formatting
/// characters, bounded length. `None` when nothing is left.
fn clean_label(s: Option<&str>) -> Option<String> {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let out: String = s?.chars().filter(|c| !hidden(*c)).take(MAX_LABEL_CHARS).collect();
    let out = out.trim();
    if out.is_empty() {
        None
    } else {
        Some(out.to_owned())
    }
}

/// The outscript address network of a Bitcoin-family SLIP-44 coin type: the
/// chain the signer's account at that coin type is for (Litecoin for 2,
/// Dogecoin for 3, …). No coin type is Bitcoin's.
fn bitcoin_address_network(coin: Option<u32>) -> std::result::Result<&'static str, String> {
    match coin.map(|c| crate::models::account::bitcoin_chain_of_coin(c).map(|(id, _)| id)) {
        None => Ok("bitcoin"),
        Some(Some("bitcoin-cash")) => Ok("bitcoincash"),
        Some(Some(id)) => Ok(id),
        Some(None) => Err(format!("coin type {} is not a Bitcoin-family chain", coin.unwrap_or_default())),
    }
}

/// The first receive address (m/0/0) of an account xpub, in the address
/// format of the chain its coin type names: a Litecoin (coin type 2) account
/// shows its `ltc1…`/`M…` address, a Dogecoin (3) one its `D…`, never a
/// Bitcoin one — whatever network is current. Fails — rather than falling
/// back to some other key, script or chain — when the child cannot be
/// derived or the script cannot be encoded on that chain: an address shown
/// for a key the signer does not hold is worse than no account.
fn bitcoin_display_address(coin: Option<u32>, root: &[u8; 33], cc: &[u8; 32], script: &str) -> std::result::Result<String, String> {
    let child = crate::hdderive::derive_pub(root, cc, &[0, 0]).map_err(|e| e.to_string())?;
    let network = bitcoin_address_network(coin)?;
    crate::bitcoin::address_for(&child, script, network).map_err(|e| e.to_string())
}

/// Normalize one hdkey (+ optional script wrapper) into a DiscoveredKey.
fn key_from_hdkey(k: &HdKey, script_hint: Option<&str>, xfp: Option<u32>) -> DiscoveredKey {
    let origin = k.origin.clone().unwrap_or_default();
    let xfp = k.master_fingerprint().or(xfp);
    let coin = k.coin_type();
    let purpose = origin.components.first().map(|c| c & !HARDENED);
    let mut dk = DiscoveredKey {
        chain: coin.map(chain_for_coin).unwrap_or("unsupported").to_owned(),
        curve: if k.is_ed25519() { "ed25519" } else { "secp256k1" }.to_owned(),
        coin_type: coin,
        path: origin.to_string(),
        master_fingerprint: xfp.map(fp_hex),
        pubkey: super::hex(&k.key_data),
        chain_code: k.chain_code.map(|c| super::hex(&c)),
        script: String::new(),
        address: String::new(),
        name: clean_label(k.name.as_deref()),
        note: clean_label(k.note.as_deref()),
        reason: None,
    };
    match dk.chain.as_str() {
        "bitcoin" => {
            let Some(root) = k.secp_key().filter(is_secp_point) else {
                dk.chain = "unsupported".into();
                dk.reason = Some("bitcoin key is not a valid compressed secp256k1 key".into());
                return dk;
            };
            let Some(cc) = k.chain_code else {
                dk.chain = "unsupported".into();
                dk.reason = Some("bitcoin key has no chain code (need an xpub)".into());
                return dk;
            };
            dk.script = script_hint.map(str::to_owned).unwrap_or_else(|| script_for_purpose(purpose.unwrap_or(84)).to_owned());
            if dk.script == "multi" || dk.script == "pk" || dk.script == "combo" || dk.script == "addr" {
                dk.chain = "unsupported".into();
                dk.reason = Some(format!("{} descriptors are not supported", dk.script));
                return dk;
            }
            match bitcoin_display_address(coin, &root, &cc, &dk.script) {
                Ok(a) => dk.address = a,
                Err(e) => {
                    dk.chain = "unsupported".into();
                    dk.reason = Some(format!("cannot derive the bitcoin address: {e}"));
                    return dk;
                }
            }
        }
        "ethereum" | "tron" => {
            let chain = dk.chain.clone();
            let Some(pk) = k.secp_key().filter(is_secp_point) else {
                dk.chain = "unsupported".into();
                dk.reason = Some(format!("{chain} key is not a valid compressed secp256k1 key"));
                return dk;
            };
            // An account-level xpub (chain code present, depth 3) addresses …/0/0;
            // a leaf key is its own address. No fallback to the parent key or an
            // empty address when that fails.
            let leaf = match k.chain_code {
                Some(cc) if origin.components.len() <= 3 => crate::hdderive::derive_pub(&pk, &cc, &[0, 0]).map_err(|e| e.to_string()),
                _ => Ok(pk),
            };
            let address = |l: [u8; 33]| if chain == "tron" { crate::hdderive::tron_address(&l) } else { crate::hdderive::evm_address(&l) }.map_err(|e| e.to_string());
            match leaf.and_then(address) {
                Ok(a) => dk.address = a,
                Err(e) => {
                    dk.chain = "unsupported".into();
                    dk.reason = Some(format!("cannot derive the {chain} address: {e}"));
                    return dk;
                }
            }
        }
        "solana" => {
            let Some(pk) = k.ed25519_key() else {
                dk.chain = "unsupported".into();
                dk.reason = Some("solana key is not a 32-byte ed25519 key".into());
                return dk;
            };
            dk.pubkey = super::hex(&pk);
            dk.chain_code = None;
            dk.address = bs58::encode(pk).into_string();
        }
        _ => {
            dk.reason = Some(match coin {
                Some(c) => format!("coin type {c} is not supported by libwallet accounts"),
                None => "key has no coin type / recognizable path".into(),
            });
        }
    }
    dk
}

// ── SLIP-132 extended keys ───────────────────────────────────────────────────

/// Decoded SLIP-132 extended public key.
pub struct Slip132 {
    pub pubkey: [u8; 33],
    pub chain_code: [u8; 32],
    pub depth: u8,
    pub parent_fingerprint: u32,
    pub child_number: u32,
    /// Script kind the version bytes imply (`xpub` → p2pkh-or-unknown).
    pub script: &'static str,
    /// Coin: 0 bitcoin, 1 testnet, 2 litecoin, 3 dogecoin.
    pub coin_type: u32,
}

/// Parse an `xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`/`Ltub`/`Mtub`/`dgub`
/// (and the multisig `Ypub`/`Zpub`) string.
pub fn parse_slip132(s: &str) -> Result<Slip132> {
    let data = bs58::decode(s.trim()).into_vec().map_err(|e| Error::Env(format!("extended key: {e}")))?;
    if data.len() != 82 {
        return Err(Error::Env(format!("extended key: expected 82 bytes, got {}", data.len())));
    }
    let (payload, checksum) = data.split_at(78);
    let h = purecrypto::hash::sha256(&purecrypto::hash::sha256(payload));
    if h[..4] != *checksum {
        return Err(Error::Env("extended key: bad checksum".into()));
    }
    let version = u32::from_be_bytes(payload[..4].try_into().unwrap());
    let (script, coin_type) = match version {
        0x0488_b21e => ("", 0),           // xpub (script from the path/descriptor)
        0x049d_7cb2 => ("p2sh:p2wpkh", 0), // ypub
        0x04b2_4746 => ("p2wpkh", 0),      // zpub
        0x0295_b43f => ("multi", 0),       // Ypub (sh(wsh(multi)))
        0x02aa_7ed3 => ("multi", 0),       // Zpub (wsh(multi))
        0x0435_87cf => ("", 1),            // tpub
        0x044a_5262 => ("p2sh:p2wpkh", 1), // upub
        0x045f_1cf6 => ("p2wpkh", 1),      // vpub
        0x019d_a462 => ("p2pkh", 2),       // Ltub
        0x01b2_6ef6 => ("p2sh:p2wpkh", 2), // Mtub
        0x02fa_cafd => ("p2pkh", 3),       // dgub
        v => return Err(Error::Env(format!("extended key: unknown version 0x{v:08x} (private key or unsupported coin?)"))),
    };
    let pubkey: [u8; 33] = payload[45..78].try_into().unwrap();
    if !matches!(pubkey[0], 2 | 3) {
        return Err(Error::Env("extended key: not a public key".into()));
    }
    if !is_secp_point(&pubkey) {
        return Err(Error::Env("extended key: public key is not a point on secp256k1".into()));
    }
    Ok(Slip132 {
        pubkey,
        chain_code: payload[13..45].try_into().unwrap(),
        depth: payload[4],
        parent_fingerprint: u32::from_be_bytes(payload[5..9].try_into().unwrap()),
        child_number: u32::from_be_bytes(payload[9..13].try_into().unwrap()),
        script,
        coin_type,
    })
}

fn is_extended_key(s: &str) -> bool {
    let s = s.trim();
    s.len() > 100 && s.len() < 120 && s.chars().all(|c| c.is_ascii_alphanumeric()) && bs58::decode(s).into_vec().map(|v| v.len() == 82).unwrap_or(false)
}

/// Key origin `[xfp/84'/0'/0']` → (fingerprint, path).
fn parse_origin(s: &str) -> Result<(Option<u32>, KeyPath)> {
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']');
    let (fp, path) = inner.split_once('/').unwrap_or((inner, ""));
    let fp = parse_fp(fp);
    let path = KeyPath::parse(&path.replace('h', "'").replace('H', "'"))?;
    Ok((fp, path))
}

/// `[origin]xpub…` or bare `xpub…` → a bitcoin/ethereum hdkey-shaped key.
pub(crate) fn key_from_extended(_env: &Env, text: &str, script_hint: Option<&str>) -> Result<DiscoveredKey> {
    let t = text.trim();
    let (origin, key_str) = match t.strip_prefix('[') {
        Some(rest) => {
            let end = rest.find(']').ok_or_else(|| Error::Env("unterminated key origin".into()))?;
            (Some(parse_origin(&rest[..end])?), rest[end + 1..].trim())
        }
        None => (None, t),
    };
    // A descriptor key may end with /0/* or /<0;1>/* — strip the children.
    let key_str = key_str.split('/').next().unwrap_or(key_str);
    let x = parse_slip132(key_str)?;
    let (fp, mut path) = match origin {
        Some((fp, p)) => (fp, p),
        None => (None, KeyPath::default()),
    };
    // Without an origin, guess the standard account path from the version bytes
    // and depth so the device can still be told which key to use.
    if path.is_empty() && x.depth == 3 {
        let purpose = match x.script {
            "p2wpkh" => 84,
            "p2sh:p2wpkh" => 49,
            "p2tr" => 86,
            _ => 44,
        };
        path = KeyPath { components: vec![purpose | HARDENED, x.coin_type | HARDENED, (x.child_number & !HARDENED) | HARDENED], source_fingerprint: None, depth: Some(3) };
    }
    path.source_fingerprint = fp;
    let script = script_hint.map(str::to_owned).or_else(|| if x.script.is_empty() { None } else { Some(x.script.to_owned()) });
    let coin = if path.components.len() >= 2 { path.components[1] & !HARDENED } else { x.coin_type };
    let hd = HdKey {
        key_data: x.pubkey.to_vec(),
        chain_code: Some(x.chain_code),
        use_info: Some(registry::CoinInfo { coin_type: coin, network: if x.coin_type == 1 { 1 } else { 0 } }),
        origin: Some(path),
        parent_fingerprint: Some(x.parent_fingerprint),
        ..Default::default()
    };
    Ok(key_from_hdkey(&hd, script.as_deref(), fp))
}

/// `wpkh([xfp/84h/0h/0h]zpub…/0/*)` and friends.
fn parse_descriptor(env: &Env, text: &str) -> Result<Option<DiscoveredKey>> {
    let t = text.trim();
    // Strip a `#checksum`.
    let t = t.split('#').next().unwrap_or(t).trim();
    let (script, inner) = if let Some(i) = t.strip_prefix("sh(wpkh(").and_then(|s| s.strip_suffix("))")) {
        ("p2sh:p2wpkh", i)
    } else if let Some(i) = t.strip_prefix("wpkh(").and_then(|s| s.strip_suffix(')')) {
        ("p2wpkh", i)
    } else if let Some(i) = t.strip_prefix("pkh(").and_then(|s| s.strip_suffix(')')) {
        ("p2pkh", i)
    } else if let Some(i) = t.strip_prefix("tr(").and_then(|s| s.strip_suffix(')')) {
        ("p2tr", i)
    } else {
        return Ok(None);
    };
    Ok(Some(key_from_extended(env, inner, Some(script))?))
}

/// Coldcard / Sparrow "generic JSON" export.
fn parse_coldcard_json(env: &Env, j: &Json) -> Result<Option<Export>> {
    let obj = match j.as_object() {
        Some(o) => o,
        None => return Ok(None),
    };
    let xfp = obj.get("xfp").and_then(Json::as_str).and_then(parse_fp);
    let mut keys = Vec::new();
    let mut saw_any = false;
    for (k, v) in obj {
        let Some(entry) = v.as_object() else { continue };
        let script = match k.as_str() {
            "bip44" => "p2pkh",
            "bip49" => "p2sh:p2wpkh",
            "bip84" => "p2wpkh",
            "bip86" => "p2tr",
            // Multisig entries (bip45/bip48_*) are not single-key accounts.
            _ => continue,
        };
        saw_any = true;
        let xpub = entry.get("xpub").or_else(|| entry.get("_pub")).and_then(Json::as_str);
        let Some(xpub) = xpub else { continue };
        let deriv = entry.get("deriv").and_then(Json::as_str).unwrap_or("");
        let origin = match (xfp, deriv) {
            (Some(fp), d) if !d.is_empty() => format!("[{}/{}]", fp_hex(fp), d.trim_start_matches("m/")),
            _ => String::new(),
        };
        let mut dk = key_from_extended(env, &format!("{origin}{xpub}"), Some(script))?;
        if let Some(name) = clean_label(entry.get("name").and_then(Json::as_str)) {
            dk.note = Some(name);
        }
        keys.push(dk);
    }
    if !saw_any && xfp.is_none() {
        return Ok(None);
    }
    Ok(Some(Export {
        format: "json".into(),
        master_fingerprint: xfp.map(fp_hex),
        device: obj.get("chain").and_then(Json::as_str).map(|_| "Coldcard".to_owned()),
        device_id: None,
        version: None,
        keys,
    }))
}

/// A signer export carries public keys only. An hdkey flagged `is-private`
/// holds secret key material: refuse the whole export rather than echo that
/// material back to the host as a "pubkey" or import around it.
fn refuse_private<'a>(keys: impl IntoIterator<Item = &'a HdKey>) -> Result<()> {
    if keys.into_iter().any(|k| k.is_private) {
        return Err(Error::Env("export contains a PRIVATE key (hdkey is-private): refusing to import — a signer must only ever show public keys".into()));
    }
    Ok(())
}

/// Parse a complete payload into an [`Export`].
pub fn parse(env: &Env, payload: &Payload) -> Result<Export> {
    match payload {
        Payload::Ur { ur_type, cbor } => {
            let v = super::cbor::from_bytes(cbor)?;
            match ur_type.as_str() {
                registry::UR_MULTI_ACCOUNTS => {
                    let m = MultiAccounts::from_cbor(&v)?;
                    refuse_private(&m.keys)?;
                    Ok(Export {
                        format: registry::UR_MULTI_ACCOUNTS.into(),
                        master_fingerprint: Some(fp_hex(m.master_fingerprint)),
                        device: clean_label(m.device.as_deref()),
                        device_id: clean_label(m.device_id.as_deref()),
                        version: clean_label(m.version.as_deref()),
                        keys: m.keys.iter().map(|k| key_from_hdkey(k, None, Some(m.master_fingerprint))).collect(),
                    })
                }
                registry::UR_ACCOUNT => {
                    let a = CryptoAccount::from_cbor(&v)?;
                    refuse_private(a.outputs.iter().map(|o| &o.key))?;
                    Ok(Export {
                        format: registry::UR_ACCOUNT.into(),
                        master_fingerprint: Some(fp_hex(a.master_fingerprint)),
                        keys: a.outputs.iter().map(|o| key_from_hdkey(&o.key, Some(&o.script), Some(a.master_fingerprint))).collect(),
                        ..Default::default()
                    })
                }
                registry::UR_HDKEY => {
                    let k = HdKey::from_cbor(&v)?;
                    refuse_private([&k])?;
                    Ok(Export {
                        format: registry::UR_HDKEY.into(),
                        master_fingerprint: k.master_fingerprint().map(fp_hex),
                        keys: vec![key_from_hdkey(&k, None, None)],
                        ..Default::default()
                    })
                }
                registry::UR_BYTES => {
                    let b = outscript::bcur::cbor_to_bytes(cbor).map_err(|e| Error::Env(format!("bytes: {e}")))?;
                    let text = std::str::from_utf8(b).map_err(|_| Error::Env("ur:bytes payload is not text".into()))?;
                    parse_text(env, text)
                }
                other => Err(Error::Env(format!("UR type {other} does not carry public keys"))),
            }
        }
        Payload::Bbqr { file_type, data } => match file_type {
            'J' | 'U' => parse_text(env, std::str::from_utf8(data).map_err(|_| Error::Env("BBQr text is not UTF-8".into()))?),
            other => Err(Error::Env(format!("BBQr file type {other} does not carry public keys (expected J)"))),
        },
        Payload::Raw(text) => parse_text(env, text),
    }
}

/// JSON export, descriptor, or extended key as text.
pub fn parse_text(env: &Env, text: &str) -> Result<Export> {
    let t = text.trim();
    if t.starts_with('{') {
        let j: Json = serde_json::from_str(t).map_err(|e| Error::Env(format!("json: {e}")))?;
        if let Some(e) = parse_coldcard_json(env, &j)? {
            return Ok(e);
        }
        return Err(Error::Env("JSON is not a recognized wallet export (expected Coldcard/Sparrow xfp + bipNN entries)".into()));
    }
    if let Some(dk) = parse_descriptor(env, t)? {
        return Ok(Export { format: "descriptor".into(), master_fingerprint: dk.master_fingerprint.clone(), keys: vec![dk], ..Default::default() });
    }
    // One or more extended keys, possibly with [origin] prefixes, one per line.
    let mut keys = Vec::new();
    for line in t.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let bare = line.split(']').next_back().unwrap_or(line);
        if line.starts_with('[') || is_extended_key(bare) {
            keys.push(key_from_extended(env, line, None)?);
        } else {
            // By characters: a byte-offset slice can land inside a multi-byte one.
            return Err(Error::Env(format!("unrecognized key payload: {}…", line.chars().take(24).collect::<String>())));
        }
    }
    if keys.is_empty() {
        return Err(Error::Env("empty payload".into()));
    }
    Ok(Export { format: "xpub".into(), master_fingerprint: keys[0].master_fingerprint.clone(), keys, ..Default::default() })
}

// ── Persistence ─────────────────────────────────────────────────────────────

/// Signer identity kept per airgap wallet (config `airgap:wallet:<id>`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignerInfo {
    pub master_fingerprint: Option<String>,
    pub device: Option<String>,
    pub device_id: Option<String>,
    pub version: Option<String>,
    pub format: String,
}

/// Key provenance kept per airgap account (config `airgap:account:<id>`): what
/// a sign request must tell the device.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountKeyInfo {
    pub master_fingerprint: Option<String>,
    /// Full path of the account key (bitcoin: the xpub root; eth/sol: the leaf).
    pub path: String,
    pub script: String,
    pub curve: String,
}

pub fn wallet_signer(env: &Env, wallet_id: &str) -> Result<Option<SignerInfo>> {
    Ok(env.config_get(&format!("airgap:wallet:{wallet_id}"))?.and_then(|b| serde_json::from_slice(&b).ok()))
}

pub fn account_key_info(env: &Env, account_id: &str) -> Result<Option<AccountKeyInfo>> {
    Ok(env.config_get(&format!("airgap:account:{account_id}"))?.and_then(|b| serde_json::from_slice(&b).ok()))
}

/// Most leaf accounts [`import`] creates per ethereum / tron xpub.
pub const MAX_ETH_ACCOUNTS: u32 = 100;

/// Options for [`import`].
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Wallet name; defaults to the device name or "Air-gapped signer".
    pub name: Option<String>,
    /// How many leaf accounts (…/0/i) to create per ethereum xpub (default 1,
    /// at most [`MAX_ETH_ACCOUNTS`]).
    pub eth_accounts: Option<u32>,
    /// Only import keys whose `path` is in this list (default: all usable).
    pub select_paths: Option<Vec<String>>,
    /// The signer wallet's protocol: `airgap` (default), `ledger` or `catcard`.
    pub protocol: Option<String>,
    /// Add the accounts to this existing signer wallet (same protocol) instead
    /// of creating one — a device exports one app's keys at a time. Keys the
    /// wallet already holds are left alone.
    pub wallet: Option<String>,
}

/// Whether `protocol` names a wallet whose keys live on an external signer
/// (watch-only accounts + the key provenance in `airgap:account:<id>`).
pub fn is_signer_protocol(protocol: &str) -> bool {
    matches!(protocol, "airgap" | "ledger" | "catcard")
}

/// Result of [`import`].
#[derive(Debug, Clone, Serialize)]
pub struct Imported {
    pub wallet: crate::models::wallet::Wallet,
    pub accounts: Vec<crate::models::account::Account>,
    /// Keys that were not imported, with the reason.
    pub skipped: Vec<DiscoveredKey>,
    /// Accounts the wallet already held for keys of this export (a re-import
    /// into the same `Wallet`): left as they are, not created again. Matched
    /// by the key itself (public key, chain code, path, script), not by the
    /// address string, so an account whose address was shown in another
    /// chain's format is still recognised.
    pub existing: Vec<crate::models::account::Account>,
}

/// Persist an export as a signer wallet with one account per usable key.
pub fn import(env: &Env, export: &Export, opts: &ImportOptions) -> Result<Imported> {
    use crate::models::account::Account;
    use crate::models::wallet::Wallet;
    use xuid::Xuid;

    if opts.eth_accounts.is_some_and(|n| !(1..=MAX_ETH_ACCOUNTS).contains(&n)) {
        return Err(Error::Env(format!("EthAccounts must be 1 to {MAX_ETH_ACCOUNTS}")));
    }
    let usable: Vec<&DiscoveredKey> = export
        .keys
        .iter()
        .filter(|k| k.chain != "unsupported")
        .filter(|k| opts.select_paths.as_ref().map_or(true, |sel| sel.iter().any(|p| p == &k.path)))
        .collect();
    if usable.is_empty() {
        return Err(Error::Env("export contains no importable keys".into()));
    }
    let skipped: Vec<DiscoveredKey> = export.keys.iter().filter(|k| k.chain == "unsupported").cloned().collect();
    // The keys may come from the host (`Ledger:import`, `CatCard:import` take
    // them as parameters) rather than from `parse` here: an account is never
    // created at an address its key does not derive.
    for k in &usable {
        check_key_address(k)?;
    }

    let now = crate::now_rfc3339();
    let protocol = opts.protocol.as_deref().unwrap_or("airgap");
    if !is_signer_protocol(protocol) {
        return Err(Error::Env(format!("{protocol} is not an external-signer wallet protocol")));
    }
    let default_name = match protocol {
        "ledger" => "Ledger",
        "catcard" => "CatCard",
        _ => "Air-gapped signer",
    };
    // Existing accounts of the wallet being extended: their key identities
    // (see [`key_identity`]) and (kind, address) pairs to skip, and how many
    // accounts each chain already has (for index / naming).
    let mut existing: std::collections::HashSet<(String, String)> = Default::default();
    let mut existing_ids: std::collections::HashMap<String, Account> = Default::default();
    let mut already: Vec<Account> = Vec::new();
    let mut index_for: std::collections::HashMap<String, i64> = Default::default();
    let (wallet, signer) = match opts.wallet.as_deref().filter(|w| !w.is_empty()) {
        Some(wid) => {
            let wallet = crate::models::wallet::fetch(env, wid)?.ok_or_else(|| Error::Env(format!("wallet {wid} not found")))?;
            if wallet.protocol != protocol {
                return Err(Error::Env(format!("wallet {wid} is a {} wallet, not {protocol}", wallet.protocol)));
            }
            for a in crate::models::account::list(env)?.into_iter().filter(|a| a.wallet == wid) {
                let idx = index_for.entry(a.kind.clone()).or_insert(0);
                *idx = (*idx).max(a.index + 1);
                let script = account_key_info(env, &a.id)?.map(|i| i.script).unwrap_or_default();
                existing_ids.insert(key_identity(&a.kind, &a.pubkey, &a.chaincode, &a.path, &script), a.clone());
                existing.insert((a.kind.clone(), a.address.clone()));
            }
            let signer = wallet_signer(env, wid)?.unwrap_or_default();
            (wallet, signer)
        }
        None => {
            let name = opts
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| export.device.clone())
                .unwrap_or_else(|| default_name.into());
            let wallet = Wallet {
                id: Xuid::new("wlt").to_string(),
                name,
                curve: String::new(), // mixed: each account records its own curve
                protocol: protocol.into(),
                threshold: 0,
                generation: 0,
                pubkey: String::new(),
                chaincode: String::new(),
                created: now.clone(),
                modified: now.clone(),
                keys: Vec::new(),
            };
            crate::models::wallet::persist(env, &wallet)?;
            let signer = SignerInfo {
                master_fingerprint: export.master_fingerprint.clone().or_else(|| usable.iter().find_map(|k| k.master_fingerprint.clone())),
                device: export.device.clone(),
                device_id: export.device_id.clone(),
                version: export.version.clone(),
                format: export.format.clone(),
            };
            env.config_set(&format!("airgap:wallet:{}", wallet.id), &serde_json::to_vec(&signer).map_err(|e| Error::Env(e.to_string()))?)?;
            (wallet, signer)
        }
    };

    let mut accounts = Vec::new();
    let mut push = |env: &Env, chain: &str, curve: &str, path: String, pubkey: &[u8], chaincode: Option<&[u8]>, address: String, script: &str, k: &DiscoveredKey, label: Option<&str>| -> Result<()> {
        // Already in the wallet: the same key (whatever format its address
        // was stored in), or the same address.
        let id = key_identity(chain, &b64url(pubkey), &chaincode.map(b64url).unwrap_or_default(), &path, script);
        if let Some(a) = existing_ids.get(&id) {
            if !already.iter().any(|x| x.id == a.id) {
                already.push(a.clone());
            }
            return Ok(());
        }
        if !existing.insert((chain.to_owned(), address.clone())) {
            return Ok(());
        }
        let idx = index_for.entry(chain.to_owned()).or_insert(0);
        let index = *idx;
        *idx += 1;
        let uri = account_uri(chain, k.coin_type, &address);
        let a = Account {
            id: Xuid::new("acct").to_string(),
            wallet: wallet.id.clone(),
            name: label.map(str::to_owned).unwrap_or_else(|| format!("{} {}", signer.device.clone().unwrap_or_else(|| "Signer".into()), index + 1)),
            index,
            kind: chain.to_owned(),
            curve: curve.to_owned(),
            path: path.clone(),
            address: address.clone(),
            uri,
            pubkey: b64url(pubkey),
            chaincode: chaincode.map(b64url).unwrap_or_default(),
            il: Json::Null,
            created: now.clone(),
            updated: now.clone(),
        };
        crate::models::account::persist(env, &a)?;
        let info = AccountKeyInfo { master_fingerprint: k.master_fingerprint.clone(), path, script: script.to_owned(), curve: curve.to_owned() };
        env.config_set(&format!("airgap:account:{}", a.id), &serde_json::to_vec(&info).map_err(|e| Error::Env(e.to_string()))?)?;
        accounts.push(a);
        Ok(())
    };

    for k in &usable {
        let pk = super::unhex(&k.pubkey)?;
        let cc = k.chain_code.as_deref().map(super::unhex).transpose()?;
        match k.chain.as_str() {
            "bitcoin" => {
                // Shown in its own chain's format (a host-supplied key may name
                // its address in another's: check_key_address took any).
                let root: [u8; 33] = pk.as_slice().try_into().map_err(|_| Error::Env("bitcoin key is not 33 bytes".into()))?;
                let ccb: [u8; 32] = cc.as_deref().and_then(|c| c.try_into().ok()).ok_or_else(|| Error::Env("bitcoin key has no 32-byte chain code".into()))?;
                let address = bitcoin_display_address(k.coin_type, &root, &ccb, &k.script).map_err(|e| Error::Env(format!("key {}: {e}", k.path)))?;
                push(env, "bitcoin", "secp256k1", k.path.clone(), &pk, cc.as_deref(), address, &k.script, k, None)?;
            }
            chain @ ("ethereum" | "tron") => {
                let address = |l: &[u8]| if chain == "tron" { crate::hdderive::tron_address(l) } else { crate::hdderive::evm_address(l) }.map_err(|e| Error::Env(e.to_string()));
                match (&cc, k.path.matches('/').count()) {
                    // Account-level xpub → leaf accounts …/0/i.
                    (Some(cc), depth) if depth <= 3 => {
                        let root: [u8; 33] = pk.as_slice().try_into().map_err(|_| Error::Env(format!("{chain} xpub key is not 33 bytes")))?;
                        let ccb: [u8; 32] = cc.as_slice().try_into().map_err(|_| Error::Env("chain code is not 32 bytes".into()))?;
                        let origin = KeyPath::parse(&k.path)?;
                        for i in 0..opts.eth_accounts.unwrap_or(1).max(1) {
                            let leaf = crate::hdderive::derive_pub(&root, &ccb, &[0, i]).map_err(|e| Error::Env(e.to_string()))?;
                            push(env, chain, "secp256k1", origin.child(&[0, i]).to_string(), &leaf, None, address(&leaf)?, "", k, None)?;
                        }
                    }
                    _ => {
                        push(env, chain, "secp256k1", k.path.clone(), &pk, None, address(&pk)?, "", k, None)?;
                    }
                }
            }
            "solana" => {
                push(env, "solana", "ed25519", k.path.clone(), &pk, None, k.address.clone(), "", k, None)?;
            }
            _ => {}
        }
    }
    if opts.wallet.is_none() {
        if let Some(first) = accounts.first() {
            env.set_current("account", &first.id)?;
        }
    }
    Ok(Imported { wallet, accounts, skipped, existing: already })
}

/// What two signer accounts are the same key by, whatever chain format their
/// display address is in: the kind, public key, chain code (an xpub's), the
/// origin path (normalised: `h` and `'` alike) — whose coin type names the
/// chain — and the script.
fn key_identity(kind: &str, pubkey_b64: &str, chaincode_b64: &str, path: &str, script: &str) -> String {
    let path = KeyPath::parse(path).map(|p| p.to_string()).unwrap_or_else(|_| path.to_owned());
    let script = crate::bitcoin::canonical_script(script);
    format!("{kind}|{pubkey_b64}|{chaincode_b64}|{path}|{script}")
}

/// The URI of an account's display address. A Bitcoin-family address's URI
/// names its own chain (BIP-21 style: `litecoin:`, `dogecoin:`); a cashaddr
/// carries its `bitcoincash:`.
pub(crate) fn account_uri(kind: &str, coin: Option<u32>, address: &str) -> String {
    match (kind, coin.and_then(crate::models::account::bitcoin_chain_of_coin)) {
        ("bitcoin", Some(("bitcoin-cash", _))) if address.contains(':') => address.to_owned(),
        ("bitcoin", Some(("bitcoin-cash", _))) => format!("bitcoincash:{address}"),
        ("bitcoin", Some((id @ ("litecoin" | "dogecoin" | "monacoin" | "zcash"), _))) => format!("{id}:{address}"),
        _ => format!("{kind}:{address}"),
    }
}

/// KvConfig key of [`migrate_chain_display`]'s report.
pub const CHAIN_DISPLAY_MIGRATION: &str = "migrate:account-chain-display";

/// One account [`migrate_chain_display`] re-encoded (the values it had are
/// kept here) or left alone.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DisplayMigration {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain: String,
    /// The stored address and URI before.
    pub address: String,
    pub uri: String,
    /// Re-encoded: the address and URI now stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_uri: Option<String>,
    /// Left alone: why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The report kept under [`CHAIN_DISPLAY_MIGRATION`]: every account ever
/// re-encoded (with its old address and URI), and those that currently can't
/// be.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DisplayMigrationReport {
    #[serde(default)]
    pub migrated: Vec<DisplayMigration>,
    #[serde(default)]
    pub skipped: Vec<DisplayMigration>,
}

/// The script an account's stored address was encoded with: the signer's
/// recorded script, else the one whose m/0/0 address (on any Bitcoin-family
/// network) is the stored address.
fn stored_script(env: &Env, a: &crate::models::account::Account, child: &[u8; 33]) -> Option<String> {
    if let Some(info) = account_key_info(env, &a.id).ok().flatten().filter(|i| !i.script.is_empty()) {
        return Some(info.script);
    }
    ["p2wpkh", "p2sh:p2wpkh", "p2pkh", "p2tr"]
        .into_iter()
        .find(|script| BITCOIN_NETWORKS.iter().any(|n| crate::bitcoin::address_for(child, script, n).is_ok_and(|x| x == a.address)))
        .map(str::to_owned)
}

/// The display address and URI `a` should have on its own chain, or why it
/// is left alone. `Ok(None)`: not a chain-pinned account, or already right.
fn chain_display(env: &Env, a: &crate::models::account::Account) -> std::result::Result<Option<(&'static str, String, String)>, (&'static str, String)> {
    let Some((chain, _)) = a.bitcoin_chain(env) else { return Ok(None) };
    if chain == "bitcoin" {
        return Ok(None); // Bitcoin's format is what older versions stored
    }
    let coin = crate::models::account::path_coin_type(&a.path);
    let (root, cc) = crate::bitcoin::account_keys(a).map_err(|e| (chain, e.to_string()))?;
    let child = crate::hdderive::derive_pub(&root, &cc, &[0, 0]).map_err(|e| (chain, e.to_string()))?;
    let script = stored_script(env, a, &child).ok_or((chain, "the stored address is not this key's first receive address in any known format".to_string()))?;
    let address = bitcoin_display_address(coin, &root, &cc, &script).map_err(|e| (chain, e))?;
    let uri = account_uri("bitcoin", coin, &address);
    if address == a.address && uri == a.uri {
        return Ok(None);
    }
    // Only an address of this very key and script is re-encoded: anything
    // else is not ours to rewrite.
    let same_key = address == a.address || BITCOIN_NETWORKS.iter().any(|n| crate::bitcoin::address_for(&child, &script, n).is_ok_and(|x| x == a.address));
    if !same_key {
        return Err((chain, format!("the stored address is not this key's {script} first receive address")));
    }
    Ok(Some((chain, address, uri)))
}

/// Re-encode the stored display address and URI of each Bitcoin-family
/// account pinned to one chain (a signer's Litecoin/Dogecoin/BCH… account,
/// by the coin type of its path) into that chain's format. Accounts
/// imported before display addresses were per chain kept a Bitcoin-format
/// `bc1…`/`1…` address and a `bitcoin:` URI.
///
/// Only `Address` and `URI` change: the Id, key, chain code, path and the
/// signer's key record — everything signing reads — are untouched. Safe to
/// run any number of times (an account already in its chain's format is left
/// as it is); an account whose address can't be re-encoded (no address of
/// its script on its chain, or a stored address that is not its key's) is
/// left untouched and reported. The report — with every re-encoded account's
/// old address and URI, so nothing is lost — is kept under
/// [`CHAIN_DISPLAY_MIGRATION`].
pub fn migrate_chain_display(env: &Env) -> Result<DisplayMigrationReport> {
    use crate::models::account::Account;
    let prev: DisplayMigrationReport = env.config_get(CHAIN_DISPLAY_MIGRATION)?.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut report = DisplayMigrationReport { migrated: prev.migrated.clone(), skipped: Vec::new() };
    let mut changed = false;
    for a in crate::models::account::list(env)?.into_iter().filter(|a: &Account| a.kind == "bitcoin") {
        let entry = |chain: &str| DisplayMigration { id: a.id.clone(), chain: chain.to_owned(), address: a.address.clone(), uri: a.uri.clone(), ..Default::default() };
        match chain_display(env, &a) {
            Ok(None) => {}
            Ok(Some((chain, address, uri))) => {
                // Only the row as read: a concurrent change wins.
                let n = env.exec(
                    r#"UPDATE "Account" SET "Address"=?1, "URI"=?2 WHERE "Id"=?3 AND "Address"=?4 AND "URI"=?5"#,
                    vec![
                        crate::SqlValue::Text(address.clone()),
                        crate::SqlValue::Text(uri.clone()),
                        crate::SqlValue::Text(a.id.clone()),
                        crate::SqlValue::Text(a.address.clone()),
                        crate::SqlValue::Text(a.uri.clone()),
                    ],
                )?;
                if n > 0 {
                    report.migrated.push(DisplayMigration { new_address: Some(address), new_uri: Some(uri), ..entry(chain) });
                    changed = true;
                }
            }
            Err((chain, reason)) => report.skipped.push(DisplayMigration { reason: Some(reason), ..entry(chain) }),
        }
    }
    for s in report.skipped.iter().filter(|s| !prev.skipped.contains(s)) {
        // A new account left alone: said once (and kept in the report).
        log_migration(&format!("account {} ({}): display address {} left as it is: {}", s.id, s.chain, s.address, s.reason.as_deref().unwrap_or("")));
    }
    if changed || report.skipped != prev.skipped {
        env.config_set(CHAIN_DISPLAY_MIGRATION, &serde_json::to_vec(&report).map_err(|e| Error::Env(e.to_string()))?)?;
    }
    Ok(report)
}

fn log_migration(msg: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("libwallet: {msg}");
    #[cfg(target_arch = "wasm32")]
    let _ = msg;
}

/// Bitcoin-family address networks a bitcoin key's address may be encoded for.
const BITCOIN_NETWORKS: &[&str] = &["bitcoin", "litecoin", "monacoin", "dogecoin", "bitcoincash"];

/// Refuse a key whose `address` is not the one its `pubkey` derives (see
/// [`DiscoveredKey::address`] for which address that is per chain).
fn check_key_address(k: &DiscoveredKey) -> Result<()> {
    let bad = |why: &str| Error::Env(format!("key {} ({}): {why}", k.path, k.chain));
    let mismatch = |expected: &str| bad(&format!("address {} does not match its public key ({expected})", k.address));
    let pk = super::unhex(&k.pubkey)?;
    let cc = k.chain_code.as_deref().map(super::unhex).transpose()?;
    let secp = || -> Result<[u8; 33]> { pk.as_slice().try_into().ok().filter(is_secp_point).ok_or_else(|| bad("not a valid compressed secp256k1 key")) };
    let cc32 = |cc: &[u8]| -> Result<[u8; 32]> { cc.try_into().map_err(|_| bad("chain code is not 32 bytes")) };
    match k.chain.as_str() {
        "bitcoin" => {
            let root = secp()?;
            let cc = cc32(cc.as_deref().ok_or_else(|| bad("no chain code (need an account extended key)"))?)?;
            let child = crate::hdderive::derive_pub(&root, &cc, &[0, 0]).map_err(|e| bad(&e.to_string()))?;
            let current = bitcoin_display_address(k.coin_type, &root, &cc, &k.script).ok();
            let matches = current.as_deref() == Some(k.address.as_str())
                || BITCOIN_NETWORKS.iter().any(|n| crate::bitcoin::address_for(&child, &k.script, n).is_ok_and(|a| a == k.address));
            if !matches {
                return Err(mismatch(current.as_deref().unwrap_or("none for this script")));
            }
        }
        chain @ ("ethereum" | "tron") => {
            let key = secp()?;
            let leaf = match &cc {
                Some(cc) if k.path.matches('/').count() <= 3 => crate::hdderive::derive_pub(&key, &cc32(cc)?, &[0, 0]).map_err(|e| bad(&e.to_string()))?,
                _ => key,
            };
            let expected = if chain == "tron" { crate::hdderive::tron_address(&leaf) } else { crate::hdderive::evm_address(&leaf) }.map_err(|e| bad(&e.to_string()))?;
            let ok = if chain == "tron" { expected == k.address } else { expected.eq_ignore_ascii_case(&k.address) };
            if !ok {
                return Err(mismatch(&expected));
            }
        }
        "solana" => {
            if pk.len() != 32 {
                return Err(bad("not a 32-byte ed25519 key"));
            }
            let expected = bs58::encode(&pk).into_string();
            if expected != k.address {
                return Err(mismatch(&expected));
            }
        }
        _ => {}
    }
    Ok(())
}

fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        let env = Env::init_memory().unwrap();
        crate::models::wallet::init(&env).unwrap();
        crate::models::account::init(&env).unwrap();
        env
    }

    // BIP-84 test vector for "abandon … about": account xpub at m/84'/0'/0'.
    const ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    const XPUB84: &str = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
    const BIP84_FIRST: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

    #[test]
    fn zpub_and_xpub_import_to_the_same_bip84_account() {
        let env = env();
        let e = parse_text(&env, ZPUB).unwrap();
        assert_eq!(e.format, "xpub");
        let k = &e.keys[0];
        assert_eq!((k.chain.as_str(), k.script.as_str(), k.path.as_str()), ("bitcoin", "p2wpkh", "m/84'/0'/0'"));
        assert_eq!(k.address, BIP84_FIRST);

        let e2 = parse_text(&env, &format!("[73c5da0a/84h/0h/0h]{XPUB84}")).unwrap();
        let k2 = &e2.keys[0];
        assert_eq!(k2.pubkey, k.pubkey);
        assert_eq!(k2.master_fingerprint.as_deref(), Some("73c5da0a"));
        assert_eq!(k2.address, BIP84_FIRST, "an xpub with origin derives the same BIP-84 address");

        let e3 = parse_text(&env, &format!("wpkh([73c5da0a/84h/0h/0h]{XPUB84}/0/*)#abcdefgh")).unwrap();
        assert_eq!(e3.format, "descriptor");
        assert_eq!(e3.keys[0].address, BIP84_FIRST);
        assert_eq!(e3.keys[0].script, "p2wpkh");
    }

    #[test]
    fn coldcard_json_export_parses_and_imports() {
        let env = env();
        let json = format!(
            r#"{{"chain":"BTC","xfp":"73C5DA0A","account":0,"bip84":{{"name":"p2wpkh","xfp":"...","deriv":"m/84'/0'/0'","xpub":"{XPUB84}","_pub":"{ZPUB}","first":"{BIP84_FIRST}"}},"bip48_2":{{"name":"p2wsh","xpub":"{XPUB84}"}}}}"#
        );
        let e = parse_text(&env, &json).unwrap();
        assert_eq!(e.format, "json");
        assert_eq!(e.master_fingerprint.as_deref(), Some("73c5da0a"));
        assert_eq!(e.keys.len(), 1, "multisig entries are skipped");
        assert_eq!(e.keys[0].address, BIP84_FIRST);
        assert_eq!(e.keys[0].master_fingerprint.as_deref(), Some("73c5da0a"));

        let imported = import(&env, &e, &ImportOptions { name: Some("My Coldcard".into()), ..Default::default() }).unwrap();
        assert_eq!(imported.wallet.protocol, "airgap");
        assert_eq!(imported.accounts.len(), 1);
        let a = &imported.accounts[0];
        assert_eq!(a.kind, "bitcoin");
        assert_eq!(a.path, "m/84'/0'/0'");
        assert_eq!(a.address, BIP84_FIRST);
        // The stored node IS the BIP-84 account key (Account::xpub re-serializes
        // it at depth 0, so compare key material, not the string).
        let stored = parse_slip132(&a.xpub().unwrap()).unwrap();
        let want = parse_slip132(XPUB84).unwrap();
        assert_eq!((stored.pubkey, stored.chain_code), (want.pubkey, want.chain_code));
        let info = account_key_info(&env, &a.id).unwrap().unwrap();
        assert_eq!((info.master_fingerprint.as_deref(), info.script.as_str()), (Some("73c5da0a"), "p2wpkh"));
        assert_eq!(wallet_signer(&env, &imported.wallet.id).unwrap().unwrap().format, "json");
    }

    #[test]
    fn unrecognized_non_ascii_payload_is_an_error_not_a_panic() {
        let env = env();
        // 12 three-byte characters: byte 24 is a boundary, byte 24 of the
        // shifted one below is not (AG-05).
        for t in ["\u{20ac}".repeat(12), format!("a{}", "\u{20ac}".repeat(12)), "\u{1f600}".repeat(9), "x".into()] {
            let e = parse_text(&env, &t).unwrap_err().to_string();
            assert!(e.contains("unrecognized key payload"), "{e}");
            assert!(parse(&env, &Payload::Raw(t.clone())).is_err());
        }
    }

    #[test]
    fn private_and_invalid_keys_are_not_imported() {
        let env = env();
        let x = parse_slip132(XPUB84).unwrap();
        let good = |coin: u32| HdKey {
            key_data: x.pubkey.to_vec(),
            chain_code: Some(x.chain_code),
            origin: Some(KeyPath { components: vec![44 | HARDENED, coin | HARDENED, HARDENED], source_fingerprint: Some(1), depth: Some(3) }),
            ..Default::default()
        };
        let ur = |t: &str, v: ciborium::value::Value| Payload::Ur { ur_type: t.into(), cbor: super::super::cbor::to_bytes(&v).unwrap() };

        // is-private anywhere in the export refuses all of it, in every UR type.
        let private = HdKey { is_private: true, ..good(0) };
        let m = MultiAccounts { master_fingerprint: 1, keys: vec![good(0), private.clone()], ..Default::default() };
        let acct = CryptoAccount { master_fingerprint: 1, outputs: vec![registry::OutputDescriptor { script: "p2wpkh".into(), key: private.clone() }] };
        for p in [ur(registry::UR_MULTI_ACCOUNTS, m.to_cbor()), ur(registry::UR_ACCOUNT, acct.to_cbor()), ur(registry::UR_HDKEY, private.to_cbor())] {
            let e = parse(&env, &p).unwrap_err().to_string();
            assert!(e.contains("PRIVATE"), "{e}");
        }

        // 02 || x with no point on the curve: unsupported, no address — for
        // bitcoin and ethereum alike (it used to get a plausible address).
        let mut off = [0u8; 33];
        off[0] = 2;
        let off = (0u8..=255).map(|b| { let mut k = off; k[32] = b; k }).find(|k| !is_secp_point(k)).expect("an x with no point");
        assert!(is_secp_point(&x.pubkey));
        let bad = |coin: u32| HdKey { key_data: off.to_vec(), ..good(coin) };
        let m = MultiAccounts { master_fingerprint: 1, keys: vec![bad(0), bad(60), HdKey { chain_code: None, ..bad(60) }, good(0), good(60)], ..Default::default() };
        let e = parse(&env, &ur(registry::UR_MULTI_ACCOUNTS, m.to_cbor())).unwrap();
        for k in &e.keys[..3] {
            assert_eq!((k.chain.as_str(), k.address.as_str()), ("unsupported", ""), "{k:?}");
            assert!(k.reason.as_deref().unwrap().contains("not a valid compressed secp256k1 key"));
        }
        assert_eq!((e.keys[3].chain.as_str(), e.keys[4].chain.as_str()), ("bitcoin", "ethereum"));
        assert!(!e.keys[3].address.is_empty() && e.keys[4].address.starts_with("0x"));
        let imported = import(&env, &e, &ImportOptions::default()).unwrap();
        assert_eq!((imported.accounts.len(), imported.skipped.len()), (2, 3));

        // The same key as an xpub string: rejected by parse_slip132.
        let mut payload = bs58::decode(XPUB84).into_vec().unwrap();
        payload.truncate(78);
        payload[45..78].copy_from_slice(&off);
        let ck = purecrypto::hash::sha256(&purecrypto::hash::sha256(&payload));
        payload.extend_from_slice(&ck[..4]);
        let forged = bs58::encode(&payload).into_string();
        assert!(parse_slip132(&forged).err().unwrap().to_string().contains("not a point"));
        assert!(parse_text(&env, &forged).is_err());
    }

    #[test]
    fn every_supported_script_still_gets_its_own_address() {
        // The display address no longer falls back to p2pkh when a script
        // fails to encode, so each supported script must encode.
        let env = env();
        for (desc, prefix) in [("wpkh", "bc1q"), ("pkh", "1"), ("tr", "bc1p")] {
            let e = parse_text(&env, &format!("{desc}([73c5da0a/84h/0h/0h]{XPUB84}/0/*)")).unwrap();
            assert_eq!(e.keys[0].chain, "bitcoin", "{desc}: {:?}", e.keys[0].reason);
            assert!(e.keys[0].address.starts_with(prefix), "{desc}: {}", e.keys[0].address);
        }
        let e = parse_text(&env, &format!("sh(wpkh([73c5da0a/49h/0h/0h]{XPUB84}/0/*))")).unwrap();
        assert!(e.keys[0].chain == "bitcoin" && e.keys[0].address.starts_with('3'), "{:?}", e.keys[0]);
    }

    #[test]
    fn scanned_labels_are_sanitized() {
        let env = env();
        assert_eq!(clean_label(Some(" Key\u{202e}stone\n\x1b[31m 3\0 ")).as_deref(), Some("Keystone[31m 3"));
        assert_eq!(clean_label(Some("\n\t\u{200b}")), None);
        assert_eq!(clean_label(None), None);
        assert_eq!(clean_label(Some(&"\u{20ac}".repeat(500))).unwrap().chars().count(), MAX_LABEL_CHARS);

        let x = parse_slip132(XPUB84).unwrap();
        let k = HdKey {
            key_data: x.pubkey.to_vec(),
            chain_code: Some(x.chain_code),
            origin: Some(KeyPath::parse("m/84'/0'/0'").unwrap()),
            name: Some("evil\r\nname".into()),
            note: Some("n".repeat(1000)),
            ..Default::default()
        };
        let m = MultiAccounts { master_fingerprint: 1, keys: vec![k], device: Some("Dev\u{7}ice\n".into()), device_id: Some("\0".into()), version: Some("1.0\t".into()) };
        let cbor = super::super::cbor::to_bytes(&m.to_cbor()).unwrap();
        let e = parse(&env, &Payload::Ur { ur_type: registry::UR_MULTI_ACCOUNTS.into(), cbor }).unwrap();
        assert_eq!((e.device.as_deref(), e.device_id.as_deref(), e.version.as_deref()), (Some("Device"), None, Some("1.0")));
        assert_eq!(e.keys[0].name.as_deref(), Some("evilname"));
        assert_eq!(e.keys[0].note.as_deref().map(str::len), Some(MAX_LABEL_CHARS));
        let imported = import(&env, &e, &ImportOptions::default()).unwrap();
        assert_eq!(imported.wallet.name, "Device");
    }

    #[test]
    fn keystone_multi_accounts_imports_btc_eth_sol() {
        let env = env();
        // Build a Keystone-style export from the abandon…about seed.
        let seed = crate::bip39::mnemonic_to_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
        let (btc_root, btc_cc) = {
            let (_, cc) = crate::hdderive::derive_secp_privkey_and_chaincode(&seed, "m/84'/0'/0'").unwrap();
            (crate::hdderive::derive_pubkey_for_path(&seed, "secp256k1", "m/84'/0'/0'").unwrap(), cc)
        };
        let (eth_root, eth_cc) = {
            let (_, cc) = crate::hdderive::derive_secp_privkey_and_chaincode(&seed, "m/44'/60'/0'").unwrap();
            (crate::hdderive::derive_pubkey_for_path(&seed, "secp256k1", "m/44'/60'/0'").unwrap(), cc)
        };
        let sol_leaf = crate::hdderive::derive_pubkey_for_path(&seed, "ed25519", "m/44'/501'/0'/0'").unwrap();
        let xfp = 0x73c5_da0au32;
        let m = MultiAccounts {
            master_fingerprint: xfp,
            keys: vec![
                HdKey { key_data: btc_root, chain_code: Some(btc_cc), origin: Some(KeyPath { components: KeyPath::parse("m/84'/0'/0'").unwrap().components, source_fingerprint: Some(xfp), depth: Some(3) }), ..Default::default() },
                HdKey { key_data: eth_root, chain_code: Some(eth_cc), origin: Some(KeyPath { components: KeyPath::parse("m/44'/60'/0'").unwrap().components, source_fingerprint: Some(xfp), depth: Some(3) }), children: Some(KeyPath::parse("0/*").ok().unwrap_or_default()), note: Some("account.standard".into()), ..Default::default() },
                HdKey { key_data: sol_leaf.clone(), origin: Some(KeyPath { components: KeyPath::parse("m/44'/501'/0'/0'").unwrap().components, source_fingerprint: Some(xfp), depth: None }), note: Some("account.standard".into()), ..Default::default() },
                // A key of a chain libwallet has no accounts for: reported, not importable.
                HdKey { key_data: vec![2; 33], chain_code: Some([0; 32]), origin: Some(KeyPath::parse("m/44'/118'/0'").unwrap()), ..Default::default() },
            ],
            device: Some("Keystone 3 Pro".into()),
            device_id: Some("K3P-1".into()),
            version: Some("1.2".into()),
        };
        let cbor = super::super::cbor::to_bytes(&m.to_cbor()).unwrap();
        let export = parse(&env, &Payload::Ur { ur_type: registry::UR_MULTI_ACCOUNTS.into(), cbor }).unwrap();
        assert_eq!(export.device.as_deref(), Some("Keystone 3 Pro"));
        assert_eq!(export.keys.len(), 4);
        assert_eq!(export.keys[0].address, BIP84_FIRST);
        assert_eq!(export.keys[1].address, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94", "eth xpub → …/0/0 = MetaMask vector");
        assert_eq!(export.keys[2].chain, "solana");
        assert_eq!(export.keys[3].chain, "unsupported");
        assert!(export.keys[3].reason.as_deref().unwrap().contains("118"));

        // Out-of-range leaf counts are refused before anything is stored.
        for n in [0, MAX_ETH_ACCOUNTS + 1, u32::MAX] {
            let e = import(&env, &export, &ImportOptions { eth_accounts: Some(n), ..Default::default() }).unwrap_err().to_string();
            assert!(e.contains("EthAccounts"), "{e}");
        }
        assert!(crate::models::wallet::list(&env).unwrap().is_empty());
        let imported = import(&env, &export, &ImportOptions { eth_accounts: Some(2), ..Default::default() }).unwrap();
        assert_eq!(imported.wallet.name, "Keystone 3 Pro");
        assert_eq!(imported.skipped.len(), 1);
        let kinds: Vec<(&str, &str)> = imported.accounts.iter().map(|a| (a.kind.as_str(), a.path.as_str())).collect();
        assert_eq!(kinds, vec![("bitcoin", "m/84'/0'/0'"), ("ethereum", "m/44'/60'/0'/0/0"), ("ethereum", "m/44'/60'/0'/0/1"), ("solana", "m/44'/501'/0'/0'")]);
        assert_eq!(imported.accounts[1].address, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
        assert_ne!(imported.accounts[2].address, imported.accounts[1].address);
        assert_eq!(imported.accounts[3].address, bs58::encode(&sol_leaf).into_string());
        // Per-type indexes start at 0 each.
        assert_eq!(imported.accounts.iter().map(|a| a.index).collect::<Vec<_>>(), vec![0, 0, 1, 0]);
        assert_eq!(crate::models::account::for_wallet(&env, &imported.wallet.id).unwrap().len(), 4);
    }

    #[test]
    fn import_refuses_a_key_whose_address_is_not_its_own() {
        // Ledger:import / CatCard:import take the keys from the host: an
        // address that the pubkey does not derive must not become an account.
        let seed = crate::bip39::mnemonic_to_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
        let eth_pk = crate::hdderive::derive_pubkey_for_path(&seed, "secp256k1", "m/44'/60'/0'/0/0").unwrap();
        let sol_pk = crate::hdderive::derive_pubkey_for_path(&seed, "ed25519", "m/44'/501'/0'/0'").unwrap();
        let eth_addr = crate::hdderive::evm_address(&eth_pk).unwrap();
        let tron_addr = crate::hdderive::tron_address(&eth_pk).unwrap();
        let leaf = |chain: &str, curve: &str, path: &str, pk: &[u8], address: &str| DiscoveredKey {
            chain: chain.into(),
            curve: curve.into(),
            coin_type: None,
            path: path.into(),
            master_fingerprint: Some("73c5da0a".into()),
            pubkey: super::super::hex(pk),
            chain_code: None,
            script: String::new(),
            address: address.into(),
            name: None,
            note: None,
            reason: None,
        };
        let btc = parse_text(&env(), &format!("[73c5da0a/84'/0'/0']{ZPUB}")).unwrap().keys.remove(0);
        let bad_keys: Vec<DiscoveredKey> = [
            leaf("ethereum", "secp256k1", "m/44'/60'/0'/0/0", &eth_pk, "0x000000000000000000000000000000000000dEaD"),
            leaf("tron", "secp256k1", "m/44'/195'/0'/0/0", &eth_pk, "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy"),
            leaf("solana", "ed25519", "m/44'/501'/0'/0'", &sol_pk, &bs58::encode([7u8; 32]).into_string()),
            // m/84'/0'/0'/0/1: an address of the same account, not the key's m/0/0.
            DiscoveredKey { address: "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g".into(), ..btc.clone() },
        ]
        .into_iter()
        .collect();
        for k in bad_keys {
            let env = env();
            let export = Export { format: "ledger".into(), keys: vec![k.clone()], ..Default::default() };
            let err = import(&env, &export, &ImportOptions { protocol: Some("ledger".into()), ..Default::default() }).unwrap_err();
            assert!(err.to_string().contains("does not match its public key"), "{}: {err}", k.chain);
            assert!(crate::models::wallet::list(&env).unwrap().is_empty(), "{}: no wallet is created", k.chain);
        }
        // The same keys with their own addresses import (eth in lowercase is
        // accepted and stored checksummed).
        let env = env();
        let good = vec![
            leaf("ethereum", "secp256k1", "m/44'/60'/0'/0/0", &eth_pk, &eth_addr.to_lowercase()),
            leaf("tron", "secp256k1", "m/44'/195'/0'/0/0", &eth_pk, &tron_addr),
            leaf("solana", "ed25519", "m/44'/501'/0'/0'", &sol_pk, &bs58::encode(&sol_pk).into_string()),
            btc,
        ];
        let imported = import(&env, &Export { format: "catcard".into(), keys: good, ..Default::default() }, &ImportOptions { protocol: Some("catcard".into()), ..Default::default() }).unwrap();
        assert_eq!(imported.accounts.len(), 4);
        assert_eq!(imported.accounts[0].address, eth_addr);
    }

    // ── per-chain display addresses: migration and re-import ────────────────

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// A signer's account key at `path` (from the test mnemonic), its
    /// address given in `network`'s format.
    fn signer_key(path: &str, script: &str, network: &str) -> DiscoveredKey {
        let seed = crate::bip39::mnemonic_to_seed(MNEMONIC, "");
        let (_, cc) = crate::hdderive::derive_secp_privkey_and_chaincode(&seed, path).unwrap();
        let pk: [u8; 33] = crate::hdderive::derive_pubkey_for_path(&seed, "secp256k1", path).unwrap().try_into().unwrap();
        let child = crate::hdderive::derive_pub(&pk, &cc, &[0, 0]).unwrap();
        DiscoveredKey {
            chain: "bitcoin".into(),
            curve: "secp256k1".into(),
            coin_type: crate::models::account::path_coin_type(path),
            path: path.into(),
            master_fingerprint: Some("73c5da0a".into()),
            pubkey: super::super::hex(&pk),
            chain_code: Some(super::super::hex(&cc)),
            script: script.into(),
            address: crate::bitcoin::address_for(&child, script, network).unwrap(),
            name: None,
            note: None,
            reason: None,
        }
    }

    fn first_address(k: &DiscoveredKey, network: &str) -> String {
        let pk: [u8; 33] = super::super::unhex(&k.pubkey).unwrap().try_into().unwrap();
        let cc = super::super::unhex(k.chain_code.as_deref().unwrap()).unwrap();
        crate::bitcoin::address_for(&crate::hdderive::derive_pub(&pk, &cc, &[0, 0]).unwrap(), &k.script, network).unwrap()
    }

    fn ledger_import(env: &Env, keys: Vec<DiscoveredKey>, wallet: Option<&str>) -> Imported {
        let export = Export { format: "ledger".into(), keys, ..Default::default() };
        import(env, &export, &ImportOptions { protocol: Some("ledger".into()), wallet: wallet.map(str::to_owned), ..Default::default() }).unwrap()
    }

    /// Rewrite a row as a version before per-chain display addresses stored
    /// it: the key's m/0/0 in Bitcoin's format, under a `bitcoin:` URI.
    fn make_old_format(env: &Env, id: &str, address: &str) {
        let n = env
            .exec(
                r#"UPDATE "Account" SET "Address"=?1, "URI"=?2 WHERE "Id"=?3"#,
                vec![crate::SqlValue::Text(address.into()), crate::SqlValue::Text(format!("bitcoin:{address}")), crate::SqlValue::Text(id.into())],
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn old_bitcoin_format_rows_of_chain_pinned_accounts_are_re_encoded() {
        let env = env();
        let ltc = signer_key("m/84'/2'/0'", "p2wpkh", "litecoin");
        let ltc49 = signer_key("m/49'/2'/0'", "p2sh:p2wpkh", "litecoin");
        let doge = signer_key("m/44'/3'/0'", "p2pkh", "dogecoin");
        let btc = signer_key("m/84'/0'/0'", "p2wpkh", "bitcoin");
        let imported = ledger_import(&env, vec![ltc.clone(), ltc49.clone(), doge.clone(), btc.clone()], None);
        assert_eq!(imported.accounts.len(), 4);
        let id = |n: usize| imported.accounts[n].id.clone();
        let before: Vec<_> = imported.accounts.clone();
        assert!(before[0].address.starts_with("ltc1") && before[0].uri.starts_with("litecoin:"), "{:?}", before[0]);

        // The fixture: rows as older versions stored them.
        for (n, k) in [(0, &ltc), (1, &ltc49), (2, &doge)] {
            make_old_format(&env, &id(n), &first_address(k, "bitcoin"));
        }
        let old = crate::models::account::fetch(&env, &id(0)).unwrap().unwrap();
        assert!(old.address.starts_with("bc1q") && old.uri.starts_with("bitcoin:bc1q"), "{old:?}");
        // A Dogecoin account at a P2WPKH script (no Dogecoin address): kept.
        let doge_wpkh = signer_key("m/84'/3'/0'", "p2wpkh", "bitcoin");
        let odd = ledger_import(&env, vec![signer_key("m/84'/0'/1'", "p2wpkh", "bitcoin")], Some(&imported.wallet.id)).accounts.remove(0);
        // ... made into one by hand: its key record says coin type 3, p2wpkh.
        env.exec(
            r#"UPDATE "Account" SET "Path"=?1, "Pubkey"=?2, "Chaincode"=?3 WHERE "Id"=?4"#,
            vec![
                crate::SqlValue::Text(doge_wpkh.path.clone()),
                crate::SqlValue::Text(b64url(&super::super::unhex(&doge_wpkh.pubkey).unwrap())),
                crate::SqlValue::Text(b64url(&super::super::unhex(doge_wpkh.chain_code.as_deref().unwrap()).unwrap())),
                crate::SqlValue::Text(odd.id.clone()),
            ],
        )
        .unwrap();
        make_old_format(&env, &odd.id, &doge_wpkh.address);
        // A Litecoin row whose address is another key's: not rewritten.
        let other = signer_key("m/84'/2'/1'", "p2wpkh", "litecoin");
        let stray = ledger_import(&env, vec![other], Some(&imported.wallet.id)).accounts.remove(0);
        make_old_format(&env, &stray.id, &first_address(&ltc, "bitcoin"));

        let report = migrate_chain_display(&env).unwrap();
        let now = |id: &str| crate::models::account::fetch(&env, id).unwrap().unwrap();
        for (n, k, network, scheme) in [(0, &ltc, "litecoin", "litecoin:"), (1, &ltc49, "litecoin", "litecoin:"), (2, &doge, "dogecoin", "dogecoin:")] {
            let a = now(&id(n));
            assert_eq!(a.address, first_address(k, network));
            assert_eq!(a.uri, format!("{scheme}{}", a.address));
            // Nothing else changed: the same row as imported.
            assert_eq!(a, before[n], "account {n}");
        }
        assert!(now(&id(0)).address.starts_with("ltc1") && now(&id(1)).address.starts_with('M') && now(&id(2)).address.starts_with('D'));
        assert_eq!(now(&id(3)), before[3], "a Bitcoin account is left alone");
        assert_eq!(now(&odd.id).address, doge_wpkh.address, "no Dogecoin P2WPKH address: left as it was");
        assert_eq!(now(&stray.id).address, first_address(&ltc, "bitcoin"), "another key's address is not rewritten");
        assert_eq!(report.migrated.len(), 3);
        assert_eq!(report.migrated[0].address, first_address(&ltc, "bitcoin"), "the old address is kept in the report");
        assert_eq!(report.migrated[0].uri, format!("bitcoin:{}", first_address(&ltc, "bitcoin")));
        let mut skipped: Vec<&str> = report.skipped.iter().map(|s| s.id.as_str()).collect();
        skipped.sort();
        let mut want = vec![odd.id.as_str(), stray.id.as_str()];
        want.sort();
        assert_eq!(skipped, want, "{:?}", report.skipped);
        let stored: DisplayMigrationReport = serde_json::from_slice(&env.config_get(CHAIN_DISPLAY_MIGRATION).unwrap().unwrap()).unwrap();
        assert_eq!(stored, report);

        // Idempotent: a second run changes nothing.
        let rows = crate::models::account::list(&env).unwrap();
        assert_eq!(migrate_chain_display(&env).unwrap(), report);
        assert_eq!(crate::models::account::list(&env).unwrap(), rows);
    }

    #[test]
    fn init_models_runs_the_migration() {
        let env = Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let ltc = signer_key("m/84'/2'/0'", "p2wpkh", "litecoin");
        let a = ledger_import(&env, vec![ltc.clone()], None).accounts.remove(0);
        make_old_format(&env, &a.id, &first_address(&ltc, "bitcoin"));
        crate::handlers::init_models(&env).unwrap();
        assert_eq!(crate::models::account::fetch(&env, &a.id).unwrap().unwrap(), a);
    }

    #[test]
    fn a_re_import_is_recognised_by_its_key_not_its_address() {
        let env = env();
        let ltc = signer_key("m/84'/2'/0'", "p2wpkh", "litecoin");
        let first = ledger_import(&env, vec![ltc.clone()], None);
        let wallet = first.wallet.id.clone();
        let a = first.accounts[0].clone();
        assert!(first.existing.is_empty());
        let count = || crate::models::account::list(&env).unwrap().into_iter().filter(|x| x.wallet == wallet).count();

        // The same key again (its address given in Bitcoin's or Litecoin's
        // format, its path with `h`): the existing account, nothing new.
        let h_path = DiscoveredKey { path: "m/84h/2h/0h".into(), address: first_address(&ltc, "bitcoin"), ..ltc.clone() };
        for k in [ltc.clone(), h_path] {
            let again = ledger_import(&env, vec![k], Some(&wallet));
            assert!(again.accounts.is_empty(), "{:?}", again.accounts);
            assert_eq!(again.existing, vec![a.clone()]);
            assert_eq!(count(), 1);
        }
        // Before the migration (an old Bitcoin-format row): still recognised.
        make_old_format(&env, &a.id, &first_address(&ltc, "bitcoin"));
        let again = ledger_import(&env, vec![ltc.clone()], Some(&wallet));
        assert!(again.accounts.is_empty());
        assert_eq!(again.existing.len(), 1);
        assert_eq!(again.existing[0].id, a.id);
        assert_eq!(count(), 1);
        // ... and after it.
        migrate_chain_display(&env).unwrap();
        let again = ledger_import(&env, vec![ltc.clone()], Some(&wallet));
        assert!(again.accounts.is_empty());
        assert_eq!(again.existing, vec![a.clone()]);
        // Another script or account of the same signer is a new account.
        let more = ledger_import(&env, vec![ltc.clone(), signer_key("m/84'/2'/1'", "p2wpkh", "litecoin")], Some(&wallet));
        assert_eq!(more.accounts.len(), 1);
        assert_eq!(more.accounts[0].path, "m/84'/2'/1'");
        assert_eq!(more.existing, vec![a]);
        assert_eq!(count(), 2);
    }
}
