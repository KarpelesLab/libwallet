//! Signing and verifying messages with held keys.
//!
//! - `evm`: EIP-191 `personal_sign` (`"\x19Ethereum Signed Message:\n" ‖
//!   len ‖ message`, keccak), a 65-byte `r ‖ s ‖ v` signature (`v` 27/28) as
//!   0x-hex.
//! - `bitcoin`: the legacy `signmessage` scheme with BIP-137 headers, base64,
//!   under the chain's magic (`Bitcoin Signed Message:\n`, Litecoin's,
//!   Dogecoin's, Monacoin's, `Zcash Signed Message:\n`: see
//!   [`crate::bitcoin::message_prefix`]). P2PKH (compressed or not), P2WPKH
//!   and P2SH-P2WPKH addresses; Zcash transparent `t1…`. Verifying with no
//!   chain tries every chain the address is valid on (an `M…` address is
//!   Monacoin P2PKH or Litecoin P2SH).
//! - `bip322`: BIP-322 "simple" signatures (the virtual `to_spend` /
//!   `to_sign` transactions, the witness as base64) for P2WPKH and Taproot
//!   P2TR addresses. Verification runs the full script interpreter, so any
//!   witness-only address (P2WPKH, P2TR, P2WSH) verifies. The "full" and
//!   "legacy" BIP-322 forms (P2PKH, P2SH-P2WPKH) are not supported.
//! - `eip712`: EIP-712 typed data (`eth_signTypedData_v4`): the message is
//!   the typed-data JSON document; same signature form as `evm`.
//! - `solana`: a raw Ed25519 signature over the message bytes, base58 (what
//!   Phantom's `signMessage` returns).

use base64::Engine;
use outscript::btcmessage::{self, KeyKind, MessageSignature};
use outscript::btcraw::{PrevOut, RawTx, RawTxIn, RawTxOut};
use outscript::btctx::{BtcTx, BtcTxInput, BtcTxOutput, BtcTxSign};
use serde_json::{json, Value};

use super::addr::{self, btc_network, BtcNetwork, ScriptKind};
use super::{hex, Curve, HeldKey};

/// A message signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Evm,
    Eip712,
    Bitcoin,
    Bip322,
    Solana,
}

impl Scheme {
    pub fn parse(s: &str) -> Option<Scheme> {
        Some(match s.to_ascii_lowercase().as_str() {
            "evm" | "eip191" | "personal_sign" | "ethereum" => Scheme::Evm,
            "eip712" | "typeddata" | "eth_signtypeddata_v4" => Scheme::Eip712,
            "bitcoin" | "bip137" | "legacy" => Scheme::Bitcoin,
            "bip322" | "bip322-simple" => Scheme::Bip322,
            "solana" | "ed25519" => Scheme::Solana,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Scheme::Evm => "evm",
            Scheme::Eip712 => "eip712",
            Scheme::Bitcoin => "bitcoin",
            Scheme::Bip322 => "bip322",
            Scheme::Solana => "solana",
        }
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// The magic string (without its length byte) of a network's signed messages.
fn magic(net: &BtcNetwork) -> Result<Vec<u8>, String> {
    let prefix = crate::bitcoin::message_prefix(net.message_chain).ok_or_else(|| format!("no signed-message prefix for {}", net.chain))?;
    Ok(prefix[1..].to_vec())
}

fn network(chain: Option<&str>) -> Result<&'static BtcNetwork, String> {
    let chain = chain.filter(|c| !c.is_empty()).unwrap_or("bitcoin");
    btc_network(chain).ok_or_else(|| format!("unknown Bitcoin-family chain {chain:?}"))
}

fn address_of(key: &HeldKey, net: &BtcNetwork, kind: ScriptKind) -> Result<String, String> {
    addr::addresses(key)
        .into_iter()
        .find(|e| e.chain == net.chain && e.kind == kind)
        .map(|e| e.address)
        .ok_or_else(|| format!("{} has no {} address on {}", key.id(), kind.name(), net.chain))
}

/// Sign `message` with `key`. Bitcoin-family schemes take the chain (default
/// `bitcoin`) and the address type (`kind`; default P2PKH — P2PKH of the
/// uncompressed key for an uncompressed WIF — for `bitcoin`, P2WPKH for
/// `bip322`). Returns `{Scheme, Signature, Address, …}`.
pub fn sign(key: &HeldKey, scheme: Scheme, message: &[u8], chain: Option<&str>, kind: Option<ScriptKind>) -> Result<Value, String> {
    if key.is_watch() {
        return Err(key.watch_error());
    }
    let want_curve = if scheme == Scheme::Solana { Curve::Ed25519 } else { Curve::Secp256k1 };
    if key.curve() != want_curve {
        return Err(format!("{} signs with a {} key; {} is {}", scheme.name(), want_curve.name(), key.id(), key.curve().name()));
    }
    match scheme {
        Scheme::Evm => {
            let sig = key.sign_ecdsa(&crate::evm::personal_sign_digest(message))?;
            let address = crate::hdderive::evm_address(&key.secp_public().expect("secp")).map_err(|e| e.to_string())?;
            Ok(json!({ "Scheme": "evm", "Signature": format!("0x{}", hex(&sig.to_rsv(27))), "Address": address }))
        }
        Scheme::Eip712 => {
            let (digest, domain, msg) = typed_data_hashes(message)?;
            let sig = key.sign_ecdsa(&digest)?;
            let address = crate::hdderive::evm_address(&key.secp_public().expect("secp")).map_err(|e| e.to_string())?;
            Ok(json!({
                "Scheme": "eip712", "Signature": format!("0x{}", hex(&sig.to_rsv(27))), "Address": address,
                "Digest": format!("0x{}", hex(&digest)), "DomainHash": format!("0x{}", hex(&domain)), "MessageHash": format!("0x{}", hex(&msg)),
            }))
        }
        Scheme::Bitcoin => {
            let net = network(chain)?;
            let kind = kind.unwrap_or(if key.compressed() == Some(false) { ScriptKind::P2pukh } else { ScriptKind::P2pkh });
            let kk = match kind {
                ScriptKind::P2pkh => KeyKind::P2pkhCompressed,
                ScriptKind::P2pukh => KeyKind::P2pkhUncompressed,
                ScriptKind::P2wpkh => KeyKind::P2wpkh,
                ScriptKind::P2shP2wpkh => KeyKind::P2shP2wpkh,
                ScriptKind::P2tr => return Err("a Taproot address signs messages with BIP-322 (Scheme bip322)".into()),
                _ => return Err(format!("{} is not a Bitcoin address type", kind.name())),
            };
            let address = if kind == ScriptKind::P2pukh {
                crate::bitcoin::address_for(&key.secp_public().expect("secp"), "p2pukh", net.tag).map_err(|e| e.to_string())?
            } else {
                address_of(key, net, kind)?
            };
            let magic = magic(net)?;
            let sig = key.with_secp(|k| btcmessage::sign_message_with_magic(k, &magic, message, kk))?;
            Ok(json!({ "Scheme": "bitcoin", "Signature": sig.to_base64(), "Address": address, "Chain": net.chain, "Kind": kind.name() }))
        }
        Scheme::Bip322 => {
            let net = network(chain)?;
            let kind = kind.unwrap_or(ScriptKind::P2wpkh);
            if !matches!(kind, ScriptKind::P2wpkh | ScriptKind::P2tr) {
                return Err("BIP-322 simple signatures are for P2WPKH and P2TR addresses (use Scheme bitcoin for the others)".into());
            }
            let address = address_of(key, net, kind)?;
            let script = addr::script_for(key, kind).ok_or("no script")?;
            let witness = bip322_sign(key, &script, kind, message)?;
            Ok(json!({ "Scheme": "bip322", "Signature": b64().encode(encode_witness(&witness)), "Address": address, "Chain": net.chain, "Kind": kind.name() }))
        }
        Scheme::Solana => {
            let sig = key.sign_ed25519(message)?;
            let address = bs58::encode(key.ed25519_public().expect("ed25519")).into_string();
            Ok(json!({ "Scheme": "solana", "Signature": bs58::encode(sig).into_string(), "Address": address }))
        }
    }
}

/// Check a signature over `message` by `address`. Returns `{Scheme, Valid,
/// Address, Signer?}` (`Signer`: the EVM address the signature recovers to).
/// A malformed signature or address is an error; a well-formed signature by
/// another key or over another message is `Valid: false`.
pub fn verify(scheme: Scheme, message: &[u8], signature: &str, address: &str, chain: Option<&str>) -> Result<Value, String> {
    let address = address.trim();
    let signature = signature.trim();
    match scheme {
        Scheme::Evm => {
            let h = signature.strip_prefix("0x").unwrap_or(signature);
            let sig = unhex(h).ok_or("Signature must be 65 bytes of hex")?;
            if sig.len() != 65 {
                return Err("Signature must be 65 bytes of hex".into());
            }
            let signer = crate::evm::personal_ec_recover(message, &sig).map_err(|e| e.to_string())?;
            Ok(json!({ "Scheme": "evm", "Valid": signer.eq_ignore_ascii_case(address), "Address": address, "Signer": signer }))
        }
        Scheme::Eip712 => {
            let h = signature.strip_prefix("0x").unwrap_or(signature);
            let sig = unhex(h).filter(|s| s.len() == 65).ok_or("Signature must be 65 bytes of hex")?;
            let (digest, _, _) = typed_data_hashes(message)?;
            let signer = crate::evm::recover_digest_address(&digest, &sig).map_err(|e| e.to_string())?;
            Ok(json!({ "Scheme": "eip712", "Valid": signer.eq_ignore_ascii_case(address), "Address": address, "Signer": signer }))
        }
        Scheme::Bitcoin => {
            let sig = MessageSignature::from_base64(signature).map_err(|e| format!("bad signature: {e}"))?;
            let readings = match chain.filter(|c| !c.is_empty()) {
                Some(c) => {
                    let net = network(Some(c))?;
                    vec![(net, address_script(net, address)?)]
                }
                None => address_readings(address)?,
            };
            // Every reading is tried: an address can be valid on several
            // chains (Monacoin P2PKH and Litecoin P2SH share version 0x32;
            // Bitcoin and Bitcoin Cash share their legacy versions), each
            // with its own script and magic.
            let mut matched = Vec::new();
            let mut first_err = None;
            let mut checked = false;
            for (net, script) in &readings {
                match btcmessage::verify_script(script, &sig, &magic(net)?, message) {
                    Ok(ok) => {
                        checked = true;
                        if ok {
                            matched.push(net.chain);
                        }
                    }
                    Err(e) => {
                        first_err.get_or_insert_with(|| format!("can't verify: {e}"));
                    }
                }
            }
            if !checked {
                return Err(first_err.unwrap_or_else(|| "can't verify".into()));
            }
            let chain = matched.first().copied().unwrap_or(readings[0].0.chain);
            Ok(json!({ "Scheme": "bitcoin", "Valid": !matched.is_empty(), "Address": address, "Chain": chain, "Chains": matched }))
        }
        Scheme::Bip322 => {
            // BIP-322 has no per-chain magic: the first reading names the chain.
            let (net, script) = match chain.filter(|c| !c.is_empty()) {
                Some(c) => {
                    let net = network(Some(c))?;
                    (net, address_script(net, address)?)
                }
                None => address_readings(address)?.swap_remove(0),
            };
            let raw = b64().decode(signature).map_err(|_| "Signature must be base64")?;
            let witness = decode_witness(&raw).ok_or("not a BIP-322 simple signature (a serialized witness)")?;
            Ok(json!({ "Scheme": "bip322", "Valid": bip322_verify(&script, message, &witness), "Address": address, "Chain": net.chain }))
        }
        Scheme::Solana => {
            let public: [u8; 32] = bs58::decode(address).into_vec().ok().and_then(|v| v.try_into().ok()).ok_or("Address must be a Solana (base58, 32-byte) address")?;
            let sig: [u8; 64] = bs58::decode(signature)
                .into_vec()
                .ok()
                .or_else(|| unhex(signature.strip_prefix("0x").unwrap_or(signature)))
                .or_else(|| b64().decode(signature).ok())
                .and_then(|v| v.try_into().ok())
                .ok_or("Signature must be 64 bytes (base58, hex or base64)")?;
            let pk = purecrypto::ec::ed25519::Ed25519PublicKey::from_bytes(public);
            let ok = pk.verify(message, &purecrypto::ec::ed25519::Ed25519Signature::from_bytes(sig)).is_ok();
            Ok(json!({ "Scheme": "solana", "Valid": ok, "Address": address }))
        }
    }
}

/// An EIP-712 digest, domain separator and struct hash.
type TypedDataHashes = ([u8; 32], [u8; 32], [u8; 32]);

/// The EIP-712 digest, domain separator and struct hash of a typed-data JSON
/// document.
fn typed_data_hashes(message: &[u8]) -> Result<TypedDataHashes, String> {
    let text = std::str::from_utf8(message).map_err(|_| "eip712: the message must be the typed-data JSON document")?;
    let td = crate::eip712::parse(text)?;
    let (domain, msg) = td.hashes()?;
    Ok((td.hash()?, domain, msg))
}

/// The network an address belongs to, when the request doesn't say.
fn infer_network(address: &str) -> Result<&'static BtcNetwork, String> {
    let decoded = outscript::address::decode_bitcoin_based_address("auto", address).map_err(|e| format!("not a Bitcoin-family address: {e}"))?;
    for n in decoded.networks {
        let chain = match *n {
            "bitcoin-cash" | "bitcoincash" => "bitcoin-cash",
            "bitcoin-regtest" => "bitcoin-testnet",
            other => other,
        };
        if let Some(net) = btc_network(chain) {
            return Ok(net);
        }
    }
    Ok(network(None)?)
}

/// The scriptPubKey of `address` read as an address of `net` only (Zcash
/// transparent addresses have a two-byte version; Bitcoin's testnet also
/// takes regtest's `bcrt1…`).
fn decode_on(net: &BtcNetwork, address: &str) -> Result<Vec<u8>, outscript::address::Error> {
    use outscript::address::decode_bitcoin_based_address as decode;
    let decoded = match net.chain {
        "zcash" => outscript::zcash::decode_zcash_address("zcash", address)?,
        "bitcoin-cash" => decode("bitcoin-cash", address)?,
        "bitcoin-testnet" => decode("bitcoin-testnet", address).or_else(|_| decode("bitcoin-regtest", address))?,
        _ => decode(net.tag, address)?,
    };
    Ok(decoded.script.to_vec())
}

/// The scriptPubKey of `address` on `net`, which must be one of its
/// addresses.
fn address_script(net: &BtcNetwork, address: &str) -> Result<Vec<u8>, String> {
    decode_on(net, address).map_err(|e| format!("not a {} address: {e}", net.chain))
}

/// Every chain `address` is a valid address of, with its script there, in
/// [`addr::BTC_NETWORKS`] order. A base58 version byte can be shared:
/// `0x32` is Monacoin P2PKH and Litecoin P2SH, `0x00` / `0x05` are Bitcoin's
/// and Bitcoin Cash's legacy P2PKH / P2SH. An address of a network KeyTool
/// doesn't list (regtest `bcrt1…`, Namecoin, Dash) is read by outscript's
/// network detection and checked under Bitcoin's magic, as before.
fn address_readings(address: &str) -> Result<Vec<(&'static BtcNetwork, Vec<u8>)>, String> {
    let found: Vec<_> = addr::BTC_NETWORKS.iter().filter_map(|net| decode_on(net, address).ok().map(|s| (net, s))).collect();
    if !found.is_empty() {
        return Ok(found);
    }
    let net = infer_network(address)?;
    let script = outscript::address::decode_bitcoin_based_address("auto", address).map_err(|e| format!("not a Bitcoin-family address: {e}"))?.script.to_vec();
    Ok(vec![(net, script)])
}

// ── BIP-322 ───────────────────────────────────────────────────────────────

/// `tagged_hash("BIP0322-signed-message", message)`.
pub fn bip322_message_hash(message: &[u8]) -> [u8; 32] {
    outscript::crypto::secp256k1::tagged_hash("BIP0322-signed-message", &[message])
}

/// The txid (display order) of BIP-322's virtual `to_spend` transaction.
pub fn bip322_to_spend_txid(script_pubkey: &[u8], message: &[u8]) -> [u8; 32] {
    let mut script_sig = vec![0x00, 0x20];
    script_sig.extend_from_slice(&bip322_message_hash(message));
    let inputs = [RawTxIn { txid: [0u8; 32], vout: 0xffff_ffff, script_sig: &script_sig, sequence: 0, witness: &[] }];
    let outputs = [RawTxOut { amount: 0, script: script_pubkey }];
    RawTx { version: 0, inputs: &inputs, outputs: &outputs, locktime: 0 }.txid()
}

/// The unsigned `to_sign` transaction.
fn bip322_to_sign(script_pubkey: &[u8], message: &[u8]) -> BtcTx {
    BtcTx {
        version: 0,
        inputs: vec![BtcTxInput { txid: bip322_to_spend_txid(script_pubkey, message), vout: 0, script: Vec::new(), sequence: 0, witnesses: Vec::new() }],
        outputs: vec![BtcTxOutput { amount: outscript::BtcAmount(0), n: 0, script: vec![0x6a] }],
        locktime: 0,
    }
}

/// The witness of a BIP-322 simple signature by `key` for its `kind` script.
fn bip322_sign(key: &HeldKey, script_pubkey: &[u8], kind: ScriptKind, message: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut tx = bip322_to_sign(script_pubkey, message);
    key.with_secp(|k| {
        let sign = BtcTxSign::new(k, kind.name()).amount(0).prev_script(script_pubkey.to_vec());
        tx.sign(&[sign])
    })?
    .map_err(|e| format!("BIP-322 signing failed: {e}"))?;
    Ok(std::mem::take(&mut tx.inputs[0].witnesses))
}

/// Whether `witness` spends `script_pubkey` in the `to_sign` transaction of
/// `message` (Bitcoin Core's standard script rules).
pub fn bip322_verify(script_pubkey: &[u8], message: &[u8], witness: &[Vec<u8>]) -> bool {
    let to_spend = bip322_to_spend_txid(script_pubkey, message);
    let items: Vec<&[u8]> = witness.iter().map(Vec::as_slice).collect();
    let inputs = [RawTxIn { txid: to_spend, vout: 0, script_sig: &[], sequence: 0, witness: &items }];
    let outputs = [RawTxOut { amount: 0, script: &[0x6a] }];
    let tx = RawTx { version: 0, inputs: &inputs, outputs: &outputs, locktime: 0 };
    let prevouts = [PrevOut { amount: 0, script: script_pubkey }];
    outscript::btcscript::verify_input(&tx, 0, &prevouts, outscript::btcscript::STANDARD_SCRIPT_VERIFY_FLAGS).is_ok()
}

fn push_varint(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    *pos += 1;
    let width = match first {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        n => return Some(n as u64),
    };
    let bytes = b.get(*pos..*pos + width)?;
    *pos += width;
    let mut v = [0u8; 8];
    v[..width].copy_from_slice(bytes);
    Some(u64::from_le_bytes(v))
}

/// A witness stack as Bitcoin serializes it (BIP-322's simple signature).
pub fn encode_witness(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint(&mut out, items.len() as u64);
    for it in items {
        push_varint(&mut out, it.len() as u64);
        out.extend_from_slice(it);
    }
    out
}

/// The inverse of [`encode_witness`]; `None` unless it consumes every byte.
pub fn decode_witness(b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut pos = 0;
    let n = read_varint(b, &mut pos)?;
    if n > 1000 {
        return None;
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let len = usize::try_from(read_varint(b, &mut pos)?).ok()?;
        let end = pos.checked_add(len)?;
        out.push(b.get(pos..end)?.to_vec());
        pos = end;
    }
    (pos == b.len()).then_some(out)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect())
}
