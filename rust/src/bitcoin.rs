//! Bitcoin transaction building + threshold signing (port of the wlttx Bitcoin
//! path). Builds a legacy P2PKH spend, computes each input's sighash via
//! outscript, and signs it with the wallet's DKLs shares under the account's HD
//! tweak. Each signature is self-verified as valid ECDSA under the derived key.

use std::cell::RefCell;

use num_bigint::{BigInt, Sign};
use outscript::btctx::{BtcTx, BtcTxInput, BtcTxSign, Signer};
use outscript::crypto::SignerError;
use outscript::crypto::secp256k1::{DerSignature, SecpPublicKey};

use crate::{Env, Error, Result};

/// outscript 0.2 reports a structured `outscript::Error` where it used to hand
/// back a `String`, so the conversion into our own error needs a step.
fn oserr(e: outscript::Error) -> Error {
    Error::Env(e.to_string())
}

/// Serialize a BIP-32 extended **public** key (`xpub…`) from a compressed
/// secp256k1 pubkey + 32-byte chain code, as Go `Account.Xpub` does via
/// `ecckd.FromPublicKey`: mainnet version, depth 0, zero parent fingerprint and
/// child number, base58check (double-SHA256 checksum). The account uses the
/// wallet chain code (matching Go), so this reproduces the exact xpub string.
pub fn build_xpub(pubkey_compressed: &[u8; 33], chaincode: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(78 + 4);
    data.extend_from_slice(&[0x04, 0x88, 0xb2, 0x1e]); // BitcoinMainnetPublic
    data.push(0x00); // depth
    data.extend_from_slice(&[0, 0, 0, 0]); // parent fingerprint
    data.extend_from_slice(&[0, 0, 0, 0]); // child number
    data.extend_from_slice(chaincode);
    data.extend_from_slice(pubkey_compressed);
    let h1 = purecrypto::hash::sha256(&data);
    let h2 = purecrypto::hash::sha256(&h1);
    data.extend_from_slice(&h2[..4]);
    bs58::encode(&data).into_string()
}

/// Decode a BIP-32 extended **public** key (`xpub…`) into its compressed
/// secp256k1 pubkey + 32-byte chain code — the inverse of [`build_xpub`], and
/// the Rust equivalent of Go `ecckd.FromString` restricted to public keys.
/// Rejects a malformed base58check payload, a bad checksum, a non-public
/// version, or a private (`xprv…`) key.
pub fn parse_xpub(xpub: &str) -> Result<([u8; 33], [u8; 32])> {
    let data = bs58::decode(xpub)
        .into_vec()
        .map_err(|e| Error::Env(format!("parse xpub: {e}")))?;
    if data.len() != 82 {
        return Err(Error::Env(format!("parse xpub: expected 82 bytes, got {}", data.len())));
    }
    // base58check trailer: first 4 bytes of double-SHA256 over the first 78.
    let (payload, checksum) = data.split_at(78);
    let h1 = purecrypto::hash::sha256(payload);
    let h2 = purecrypto::hash::sha256(&h1);
    if h2[..4] != *checksum {
        return Err(Error::Env("parse xpub: bad checksum".into()));
    }
    // BitcoinMainnetPublic version (0x0488B21E). Private keys carry the pubkey
    // slot as 0x00‖<32-byte scalar>; reject them (Go disallows xpriv here).
    if payload[..4] != [0x04, 0x88, 0xb2, 0x1e] {
        return Err(Error::Env("parse xpub: not a bitcoin mainnet public key".into()));
    }
    let mut chaincode = [0u8; 32];
    chaincode.copy_from_slice(&payload[13..45]);
    let mut pubkey = [0u8; 33];
    pubkey.copy_from_slice(&payload[45..78]);
    if !matches!(pubkey[0], 0x02 | 0x03) {
        return Err(Error::Env("parse xpub: not a compressed public key (expected xpub, not xprv)".into()));
    }
    Ok((pubkey, chaincode))
}

/// Parse a modchain `balance` value (outscript BtcAmount JSON) into satoshi.
/// Mirrors Go `BtcAmount.UnmarshalText`: a JSON number/string, where a value
/// without a decimal point is whole BTC (×1e8), a decimal value is scaled to
/// 8 places (max 8 decimals), and a `0x`-prefixed string is raw satoshi hex.
pub fn parse_btc_amount(v: &serde_json::Value) -> Result<u64> {
    // Numbers keep their literal form via to_string (no float rounding).
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        other => return Err(Error::Env(format!("bad btc amount {other}"))),
    };
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).map_err(|e| Error::Env(format!("btc hex: {e}")));
    }
    match s.split_once('.') {
        None => {
            let v: u64 = s.parse().map_err(|e| Error::Env(format!("btc int: {e}")))?;
            v.checked_mul(100_000_000).ok_or_else(|| Error::Env("btc overflow".into()))
        }
        Some((int_part, frac)) => {
            if frac.len() > 8 {
                return Err(Error::Env("cannot parse amount with more than 8 decimals".into()));
            }
            let digits = format!("{int_part}{frac}");
            let mut v: u64 = digits.parse().map_err(|e| Error::Env(format!("btc dec: {e}")))?;
            for _ in frac.len()..8 {
                v = v.checked_mul(10).ok_or_else(|| Error::Env("btc overflow".into()))?;
            }
            Ok(v)
        }
    }
}

/// The receive/change address type + address-network name for a Bitcoin-family
/// chain (Go `Account.bitcoinAddress`): segwit P2WPKH (bech32) for
/// bitcoin/litecoin/monacoin, P2PKH for bitcoin-cash (cashaddr), dogecoin and
/// zcash (transparent `t1…`).
pub(crate) fn hd_address_kind(chain_id: &str) -> Result<(&'static str, &'static str)> {
    match chain_id {
        "bitcoin" => Ok(("p2wpkh", "bitcoin")),
        "litecoin" => Ok(("p2wpkh", "litecoin")),
        "monacoin" => Ok(("p2wpkh", "monacoin")),
        "bitcoin-cash" => Ok(("p2pkh", "bitcoincash")),
        "dogecoin" => Ok(("p2pkh", "dogecoin")),
        crate::zcash::CHAIN_ID => Ok(("p2pkh", "zcash")),
        other => Err(Error::Env(format!("unsupported bitcoin-family chainId: {other}"))),
    }
}

/// The outscript network tag an OUTPUT address must parse under when spending
/// on `chain_id`. outscript's plain `add_output` auto-detects the network from
/// the address, so an `ltc1q…`/`tb1…`/Dogecoin address would be accepted on a
/// BTC send (and vice versa) and the coins would go to the same hash on the
/// wrong chain. Every Bitcoin-family chain the wallet supports has a tag, so an
/// unknown chain is refused rather than falling back to auto-detection.
/// (`bitcoin-cash` accepts cashaddr with or without its prefix and the legacy
/// base58 form, which shares Bitcoin's version bytes.)
pub(crate) fn output_network(chain_id: &str) -> Result<&'static str> {
    match chain_id {
        "bitcoin" => Ok("bitcoin"),
        "litecoin" => Ok("litecoin"),
        "monacoin" => Ok("monacoin"),
        "dogecoin" => Ok("dogecoin"),
        "bitcoin-cash" | "bitcoincash" => Ok("bitcoin-cash"),
        crate::zcash::CHAIN_ID => Ok("zcash"),
        other => Err(Error::Env(format!("unsupported bitcoin-family chainId: {other}"))),
    }
}

/// Add an output paying `address`, which must be an address of `chain_id`.
/// (Zcash only lends its outputs to a `BtcTx` for checking: its transactions
/// are built by [`crate::zcash`].)
pub(crate) fn add_chain_output(tx: &mut BtcTx, chain_id: &str, address: &str, sats: u64) -> Result<()> {
    let network = output_network(chain_id)?;
    if network == "zcash" {
        let script = crate::zcash::output_script(address)?;
        let n = tx.outputs.len();
        tx.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(sats), n, script });
        return Ok(());
    }
    tx.add_net_output(network, address, sats)
        .map_err(|e| Error::Env(format!("invalid {chain_id} address {address:?}: {e}")))
}

/// Whether `address` is an address of the Bitcoin-family chain `chain_id`.
pub(crate) fn is_address_of(chain_id: &str, address: &str) -> bool {
    add_chain_output(&mut BtcTx::default(), chain_id, address, 1000).is_ok()
}

/// Encode a compressed secp256k1 pubkey as the HD receive/change address for
/// `chain_id`, via outscript (P2WPKH/P2PKH per [`hd_address_kind`]).
pub fn hd_address(pubkey_compressed: &[u8; 33], chain_id: &str) -> Result<String> {
    let (script_type, network) = hd_address_kind(chain_id)?;
    address_for(pubkey_compressed, script_type, network)
}

/// Encode `pubkey` as the address of a given `script_type` (e.g. "p2wpkh",
/// "p2sh:p2wpkh", "p2pkh") on the outscript `network` tag.
pub(crate) fn address_for(pubkey_compressed: &[u8; 33], script_type: &str, network: &str) -> Result<String> {
    let pk = SecpPublicKey::from_sec1(pubkey_compressed)
        .map_err(|e| Error::Env(format!("bad pubkey: {e:?}")))?;
    outscript::script::Script::new(pk)
        .address(script_type, &[network])
        .map_err(|e| Error::Env(format!("address encode: {e}")))
}

/// One receive-address format (Go `AddressFormat`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AddressFormat {
    pub kind: String,
    pub name: String,
    pub address: String,
    pub path: String,
    #[serde(rename = "default")]
    pub is_default: bool,
}

/// The address-format catalog per chain (Go `bitcoinFormatCatalog`), ordered by
/// display preference (modern first). The first entry is the account's default.
fn format_catalog(chain_id: &str) -> Option<&'static [(&'static str, &'static str)]> {
    match chain_id {
        "bitcoin" | "litecoin" => Some(&[
            ("p2wpkh", "Native SegWit"),
            ("p2sh:p2wpkh", "SegWit (legacy-compatible)"),
            ("p2pkh", "Legacy"),
        ]),
        "monacoin" => Some(&[("p2wpkh", "Native SegWit"), ("p2pkh", "Legacy")]),
        "bitcoin-cash" => Some(&[("p2pkh", "CashAddr")]),
        "dogecoin" => Some(&[("p2pkh", "Standard")]),
        crate::zcash::CHAIN_ID => Some(&[("p2pkh", "Transparent")]),
        _ => None,
    }
}

/// Every receive-address format available for this account on `chain_id` (Go
/// `Account.AddressFormats`), all derived from `m/0/0` below the account xpub.
/// Formats a pubkey can't render are skipped rather than failing the list.
pub fn address_formats(
    account_pubkey: &[u8; 33],
    account_chaincode: &[u8; 32],
    chain_id: &str,
) -> Result<Vec<AddressFormat>> {
    let catalog = format_catalog(chain_id)
        .ok_or_else(|| Error::Env(format!("unsupported bitcoin-family chainId: {chain_id}")))?;
    let tag = if chain_id == "bitcoin-cash" { "bitcoincash" } else { chain_id };
    let child = crate::hdderive::derive_pub(account_pubkey, account_chaincode, &[0, 0])
        .map_err(|e| Error::Env(e.to_string()))?;

    let mut out = Vec::with_capacity(catalog.len());
    for (i, (kind, name)) in catalog.iter().enumerate() {
        if let Ok(address) = address_for(&child, kind, tag) {
            out.push(AddressFormat {
                kind: (*kind).to_owned(),
                name: (*name).to_owned(),
                address,
                path: "m/0/0".to_owned(),
                is_default: i == 0,
            });
        }
    }
    Ok(out)
}

/// One derived HD address on a receive/change chain (Go `scanChain` entry).
#[derive(Debug, Clone, serde::Serialize)]
pub struct HdAddress {
    pub index: u32,
    pub address: String,
    pub path: String,
    /// True for the first unused (clean) index past the highest used one.
    pub clean: bool,
}

/// The highest HD child index the wallet accepts from a node, for both the
/// `lastI` of `modchain_lookupTxoBIP32` and the index in a UTXO's `path`. The
/// node is untrusted: an unbounded `lastI` would have [`scan_chain`] derive
/// billions of addresses, or hand out a receive/change address at an index no
/// later scan reaches. Far above any real wallet's usage, far below 2^31.
pub const MAX_HD_INDEX: u32 = 100_000;

/// The `lastI` (highest used index, -1 for an unused chain) of a
/// `modchain_lookupTxoBIP32` reply. Absent means unused; anything that is not
/// an integer in `-1..=MAX_HD_INDEX` is refused.
fn parse_last_index(raw: &serde_json::Value) -> Result<i64> {
    match raw.get("lastI") {
        None | Some(serde_json::Value::Null) => Ok(-1),
        Some(v) => v
            .as_i64()
            .filter(|i| (-1..=i64::from(MAX_HD_INDEX)).contains(i))
            .ok_or_else(|| Error::Env(format!("modchain_lookupTxoBIP32: lastI {v} out of range (-1..={MAX_HD_INDEX})"))),
    }
}

/// Parse an account-relative HD path `m/<chain>/<index>` as modchain reports it
/// for a UTXO: `chain` must be 0 (receive) or 1 (change) and `index` at most
/// [`MAX_HD_INDEX`], both plain decimal.
fn parse_hd_path(path: &str) -> Result<(u32, u32)> {
    let bad = || Error::Env(format!("invalid UTXO path {path:?} (want m/<0|1>/<index up to {MAX_HD_INDEX}>)"));
    let mut parts = path.split('/');
    let (Some("m"), Some(chain), Some(index), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    let chain: u32 = match chain {
        "0" => 0,
        "1" => 1,
        _ => return Err(bad()),
    };
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let index: u32 = index.parse().ok().filter(|i| *i <= MAX_HD_INDEX).ok_or_else(bad)?;
    Ok((chain, index))
}

/// Derive addresses `0..=lastI+1` on the receive (`change=false`) or change
/// chain (Go `scanChain`): `modchain_lookupTxoBIP32` gives `lastI` (the highest
/// used index, bounded by [`MAX_HD_INDEX`]), and each index is derived +
/// encoded, the last marked `clean`.
#[cfg(not(target_arch = "wasm32"))]
pub fn scan_chain(
    rpc: &str,
    xpub: &str,
    account_pubkey: &[u8; 33],
    account_chaincode: &[u8; 32],
    chain_id: &str,
    change: bool,
) -> Result<Vec<HdAddress>> {
    let chain: u32 = if change { 1 } else { 0 };
    let base_path = format!("m/{chain}");
    let raw = crate::rpc::call(rpc, "modchain_lookupTxoBIP32", serde_json::json!([xpub, base_path, false]))?;
    let last_i = parse_last_index(&raw)?;
    let mut out = Vec::new();
    for i in 0..=(last_i + 1) {
        let index = i as u32;
        let child = crate::hdderive::derive_pub(account_pubkey, account_chaincode, &[chain, index])
            .map_err(|e| Error::Env(e.to_string()))?;
        out.push(HdAddress {
            index,
            address: hd_address(&child, chain_id)?,
            path: format!("{base_path}/{index}"),
            clean: i > last_i,
        });
    }
    Ok(out)
}

/// The next unused HD address on the receive (`change=false`) or change chain,
/// found via `modchain_lookupTxoBIP32` (returns the highest used index `lastI`)
/// and derived at `m/<chain>/<lastI+1>` below the account xpub. Port of Go
/// `accountNextAddress`. Returns `(address, index, path)`.
#[cfg(not(target_arch = "wasm32"))]
pub fn next_address(
    rpc: &str,
    xpub: &str,
    account_pubkey: &[u8; 33],
    account_chaincode: &[u8; 32],
    chain_id: &str,
    change: bool,
) -> Result<(String, u32, String)> {
    let chain: u32 = if change { 1 } else { 0 };
    let base_path = format!("m/{chain}");
    let raw = crate::rpc::call(rpc, "modchain_lookupTxoBIP32", serde_json::json!([xpub, base_path, true]))?;
    // lastI = highest used index, -1 when the chain is entirely unused.
    let last_i = parse_last_index(&raw)?;
    let next_index = (last_i + 1) as u32; // 0..=MAX_HD_INDEX+1
    let child = crate::hdderive::derive_pub(account_pubkey, account_chaincode, &[chain, next_index])
        .map_err(|e| Error::Env(e.to_string()))?;
    let address = hd_address(&child, chain_id)?;
    Ok((address, next_index, format!("{base_path}/{next_index}")))
}

/// A spendable output discovered via `modchain_assets` (Go `bitcoinTxo`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DiscoveredUtxo {
    /// `"<txid>:<vout>"`.
    pub txo: String,
    /// Value in satoshi.
    pub amount_sats: u64,
    /// Block height (0 when unconfirmed).
    pub height: i64,
    /// Full HD path (`"m/0/0"`) — how the spending key is derived.
    pub path: String,
    /// Script flavor (`p2pkh`, `p2wpkh`, …).
    pub script: String,
}

/// Parse spendable NATIVE UTXOs from a decoded `modchain_assets` response
/// (RPC-free half of [`list_utxos`], shared with the async browser path). Skips
/// entries modchain marked spent; amounts decode via the BtcAmount rules.
pub fn parse_native_utxos(raw: &serde_json::Value) -> Result<Vec<DiscoveredUtxo>> {
    let assets = raw
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| Error::Env("modchain_assets: no assets array".into()))?;
    let mut out = Vec::new();
    for a in assets {
        if a.get("asset").and_then(|s| s.as_str()) != Some("NATIVE") {
            continue;
        }
        let txos = match a.get("txo").and_then(|t| t.as_array()) {
            Some(t) => t,
            None => continue,
        };
        for t in txos {
            // Spent when the "spent" field is present and non-null.
            let spent = t.get("spent").map(|s| !s.is_null()).unwrap_or(false);
            if spent {
                continue;
            }
            let txo = t.get("txo").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            if txo.is_empty() {
                continue;
            }
            let amount_sats = t.get("amt").map(parse_btc_amount).transpose()?.unwrap_or(0);
            // The path drives key derivation and the next change index, and it
            // comes from the node: refuse one that isn't m/<0|1>/<bounded index>
            // (a single-address lookup carries none).
            let path = t.get("path").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            if !path.is_empty() {
                parse_hd_path(&path).map_err(|e| Error::Env(format!("modchain_assets: {txo}: {e}")))?;
            }
            out.push(DiscoveredUtxo {
                txo,
                amount_sats,
                height: t.get("height").and_then(|v| v.as_i64()).unwrap_or(0),
                path,
                script: t.get("script").and_then(|v| v.as_str()).unwrap_or("").to_owned(),
            });
        }
    }
    Ok(out)
}

/// List the account's spendable NATIVE UTXOs from `modchain_assets(xpub)` (Go
/// `fetchBitcoinUTXOs`). Does not apply the in-memory just-spent tracker (that
/// lands with the auto-input tx builder).
#[cfg(not(target_arch = "wasm32"))]
pub fn list_utxos(rpc: &str, xpub: &str) -> Result<Vec<DiscoveredUtxo>> {
    let raw = crate::rpc::call(rpc, "modchain_assets", serde_json::json!([xpub]))?;
    parse_native_utxos(&raw)
}

/// The maximum sendable satoshi for `xpub`: sum all UTXOs and subtract the fee
/// to spend them all into a single output (Go `maxSendableBitcoin`, one output,
/// no change). Returns `(total, fee, max, inputs)` in satoshi, `inputs` being
/// the `"<txid>:<vout>"` refs spent — what a pinned max send passes back.
#[cfg(not(target_arch = "wasm32"))]
pub fn max_sendable_sats(rpc: &str, xpub: &str, fee_rate: u64) -> Result<(u64, u64, u64, Vec<String>)> {
    max_sendable_of(list_utxos(rpc, xpub)?, fee_rate)
}

/// [`max_sendable_sats`] of the coins `utxos`.
pub fn max_sendable_of(utxos: Vec<DiscoveredUtxo>, fee_rate: u64) -> Result<(u64, u64, u64, Vec<String>)> {
    max_sendable_on("bitcoin", "", utxos, fee_rate)
}

/// The same one-output spend as `Spend::Max`. Without a recipient the
/// estimate assumes a payment to the chain's default address type.
pub(crate) fn max_sendable_on(chain_id: &str, to: &str, utxos: Vec<DiscoveredUtxo>, fee_rate: u64) -> Result<(u64, u64, u64, Vec<String>)> {
    let output_bytes = if to.is_empty() { script_output_size(hd_address_kind(chain_id)?.0) } else { recipient_size(chain_id, to)? };
    let (total, fee, max) = max_spend(chain_id, &utxos, fee_rate, output_bytes)?;
    Ok((total, fee, max, utxos.into_iter().map(|u| u.txo).collect()))
}

fn max_spend(chain_id: &str, utxos: &[DiscoveredUtxo], fee_rate: u64, output_bytes: u64) -> Result<(u64, u64, u64)> {
    let total = utxos
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sats))
        .ok_or_else(|| Error::Env("utxo total overflows".into()))?;
    let fee = transfer_fee(chain_id, utxos, output_bytes, fee_rate)?;
    let max = total.checked_sub(fee).filter(|a| *a > change_floor(chain_id)).unwrap_or(0);
    Ok((total, fee, max))
}

/// Sum the NATIVE unspent balance (satoshi) from a decoded `modchain_assets`
/// response. RPC-free half of [`native_balance_satoshi`], shared with the async
/// (browser) balance path which fetches `raw` via `rpc::call_async`.
pub fn parse_native_balance(raw: &serde_json::Value) -> Result<u64> {
    let assets = raw
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| Error::Env("modchain_assets: no assets array".into()))?;
    let mut total: u64 = 0;
    for a in assets {
        if a.get("asset").and_then(|s| s.as_str()) != Some("NATIVE") {
            continue;
        }
        if let Some(bal) = a.get("balance") {
            total = total
                .checked_add(parse_btc_amount(bal)?)
                .ok_or_else(|| Error::Env("btc balance overflow".into()))?;
        }
    }
    Ok(total)
}

/// Sum the NATIVE unspent balance (in satoshi) reported by `modchain_assets`
/// for `lookup` (an address or xpub). Port of Go `Network.bitcoinBalance`.
#[cfg(not(target_arch = "wasm32"))]
pub fn native_balance_satoshi(rpc: &str, lookup: &str) -> Result<u64> {
    let raw = crate::rpc::call(rpc, "modchain_assets", serde_json::json!([lookup]))?;
    parse_native_balance(&raw)
}

impl DiscoveredUtxo {
    /// The `(chain, index)` this UTXO's key is derived at below the account
    /// xpub. A UTXO without a path (single-address lookup) is the account's
    /// first receive address `m/0/0`; a path that isn't `m/<0|1>/<index up to
    /// MAX_HD_INDEX>` is an error.
    pub(crate) fn hd_path(&self) -> Result<(u32, u32)> {
        if self.path.is_empty() {
            return Ok((0, 0));
        }
        parse_hd_path(&self.path)
    }
    /// The HD chain (0=receive, 1=change) from the UTXO's path. An invalid
    /// path reads as `m/0/0` — [`parse_native_utxos`] never yields one; code
    /// that must not guess uses [`Self::hd_path`].
    pub(crate) fn chain(&self) -> u32 {
        self.hd_path().map(|(chain, _)| chain).unwrap_or(0)
    }
    /// The HD child index from the UTXO's path (last segment); see
    /// [`Self::chain`] for an invalid path.
    pub(crate) fn child_index(&self) -> u32 {
        self.hd_path().map(|(_, index)| index).unwrap_or(0)
    }
    /// Per-input virtual size (Go `bitcoinTxo.vsize`) for fee estimation.
    fn vsize(&self) -> u64 {
        match self.script.as_str() {
            "p2wpkh" | "p2wsh" => 68,
            "p2sh:p2wpkh" | "p2sh-p2wpkh" => 91,
            _ => 148, // p2pkh and unknown (over-estimate rather than under-pay)
        }
    }
}

/// Serialized output sizes for change and for estimates without a recipient.
fn script_output_size(kind: &str) -> u64 {
    match kind {
        "p2pkh" => 34,
        "p2sh:p2wpkh" | "p2sh-p2wpkh" => 32,
        "p2tr" | "p2wsh" => 43,
        _ => 31, // P2WPKH
    }
}

/// Validate a recipient on the chosen chain and measure its output. Standard
/// address scripts take one length byte, following the eight-byte value.
fn recipient_size(chain_id: &str, address: &str) -> Result<u64> {
    let mut tx = BtcTx::default();
    add_chain_output(&mut tx, chain_id, address, 0)?;
    Ok(9 + tx.outputs[0].script.len() as u64)
}

fn estimate_vsize(ins: &[DiscoveredUtxo], output_bytes: u64) -> u64 {
    ins.iter().fold(output_bytes.saturating_add(11), |acc, u| acc.saturating_add(u.vsize()))
}

/// ZIP-317 counts logical actions on Zcash. Other chains charge per vbyte.
fn transfer_fee(chain_id: &str, ins: &[DiscoveredUtxo], output_bytes: u64, fee_rate: u64) -> Result<u64> {
    if chain_id == crate::zcash::CHAIN_ID {
        return Ok(crate::zcash::zip317_fee(ins.len() as u64, output_bytes));
    }
    estimate_vsize(ins, output_bytes)
        .checked_mul(fee_rate)
        .ok_or_else(|| Error::Env(format!("fee overflows at {fee_rate} sat/vB")))
}

/// The next change (m/1) index (Go `nextChangeIndex`): highest used m/1 index +1.
pub(crate) fn next_change_index(all: &[DiscoveredUtxo]) -> u32 {
    // Only a valid m/1/<index ≤ MAX_HD_INDEX> path counts, so a node cannot
    // push the change address to an index the wallet won't rediscover.
    let mut max: i64 = -1;
    for u in all {
        if let Ok((1, index)) = u.hd_path() {
            max = max.max(i64::from(index));
        }
    }
    (max + 1) as u32
}

/// Outputs below this many satoshi are dust: a change this small is left to
/// the fee instead of being made an output. Bitcoin Core's dust threshold of
/// a P2PKH output (the highest of the standard kinds) at its default 3000
/// sat/kvB `DUST_RELAY_TX_FEE`; also Bitcoin Cash Node's and Monacoin's.
/// Chains whose nodes draw the line higher: see [`change_floor`].
pub(crate) const DUST_SATS: u64 = 546;

/// Litecoin Core (v0.21.5.8 `src/policy/policy.h`) relays dust at
/// `DUST_RELAY_TX_FEE = 30'000` sat/kvB, ten times Bitcoin's: a P2PKH output
/// (34 bytes, spent by a 148-byte input) is dust below 182 × 30 = 5460
/// litoshi, the highest of the wallet's address kinds (P2WPKH: 2940).
pub(crate) const LITECOIN_DUST_SATS: u64 = 5_460;

/// Dogecoin Core (v1.14.9 `src/policy/policy.h`): `DEFAULT_DUST_LIMIT =
/// RECOMMENDED_MIN_TX_FEE = COIN / 100`, 0.01 DOGE whatever the script.
/// Below it an output costs 0.01 DOGE more fee (`GetDogecoinDustFee`), below
/// a tenth of it (`DEFAULT_HARD_DUST_LIMIT`) it is not relayed; its wallet
/// discards change under 0.01 DOGE (`DEFAULT_DISCARD_THRESHOLD`).
pub(crate) const DOGECOIN_DUST_SATS: u64 = 1_000_000;

/// The smallest change (or "max" output) a send on `chain_id` makes an
/// output: more than this, or it is left to the fee. [`DUST_SATS`] except
/// where the chain's nodes draw the dust line higher (Litecoin, Dogecoin),
/// so a send never makes an output its nodes would refuse to relay.
pub(crate) fn change_floor(chain_id: &str) -> u64 {
    match chain_id {
        "litecoin" => LITECOIN_DUST_SATS,
        "dogecoin" => DOGECOIN_DUST_SATS,
        _ => DUST_SATS,
    }
}

/// Largest-first coin selection until the total covers `want_sats` and the
/// fee `fee_of` the selection so far.
fn select_utxos_with(all: &[DiscoveredUtxo], want_sats: u64, fee_of: impl Fn(&[DiscoveredUtxo]) -> Result<u64>) -> Result<(Vec<DiscoveredUtxo>, u64)> {
    let mut sorted = all.to_vec();
    sorted.sort_by_key(|u| std::cmp::Reverse(u.amount_sats)); // largest first (stable)
    let mut total: u64 = 0;
    let mut out: Vec<DiscoveredUtxo> = Vec::new();
    for u in sorted {
        total = total.checked_add(u.amount_sats).ok_or_else(|| Error::Env("utxo total overflows".into()))?;
        out.push(u);
        let fee = fee_of(&out)?;
        let need = want_sats.checked_add(fee).ok_or_else(|| Error::Env("amount + fee overflows".into()))?;
        if total >= need {
            return Ok((out, total));
        }
    }
    Err(Error::Env(format!("insufficient funds: have {total} sats across {} utxos", out.len())))
}

/// The most data an `OP_RETURN` output may carry and still be relayed.
pub const MAX_MEMO_BYTES: usize = 80;

/// The `OP_RETURN` script carrying `memo` (at most [`MAX_MEMO_BYTES`]).
pub(crate) fn memo_script(memo: &str) -> Result<Vec<u8>> {
    let data = memo.as_bytes();
    if data.is_empty() || data.len() > MAX_MEMO_BYTES {
        return Err(Error::Env(format!("a memo is 1 to {MAX_MEMO_BYTES} bytes, not {}", data.len())));
    }
    let mut script = vec![0x6a]; // OP_RETURN
    if data.len() > 75 {
        script.push(0x4c); // OP_PUSHDATA1
    }
    script.push(data.len() as u8);
    script.extend_from_slice(data);
    Ok(script)
}

/// The size a memo's output adds to a transaction: value, script length, script.
fn memo_vsize(memo: Option<&str>) -> Result<u64> {
    match memo {
        Some(m) => Ok(9 + memo_script(m)?.len() as u64),
        None => Ok(0),
    }
}

/// Append the zero-value `OP_RETURN` output carrying `memo`.
pub(crate) fn add_memo_output(tx: &mut BtcTx, memo: &str) -> Result<()> {
    let n = tx.outputs.len();
    tx.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(0), n, script: memo_script(memo)? });
    Ok(())
}

/// What a plan carries beyond its payments.
#[derive(Debug, Default, Clone)]
pub struct PlanOptions {
    /// Text for a zero-value `OP_RETURN` output, placed last.
    pub memo: Option<String>,
    /// Send the change back to the address of the first input instead of a
    /// fresh change address — what a protocol that takes the first input as
    /// "the sender" (THORChain) asks for.
    pub change_to_sender: bool,
}

/// What a planned transfer pays.
pub enum Spend {
    /// These `(address, satoshi)` outputs; what is left comes back as change.
    Outputs(Vec<(String, u64)>),
    /// Everything the inputs hold, less the fee, to this address (no change).
    Max(String),
}

/// The caller's say over which coins a transfer spends ("coin control").
#[derive(Debug, Default, Clone)]
pub struct CoinControl {
    /// Spend exactly these `"<txid>:<vout>"` outputs — all of them, and no
    /// other. Empty: inputs are selected (largest first).
    pub inputs: Vec<String>,
    /// Never select these `"<txid>:<vout>"` outputs.
    pub exclude: Vec<String>,
    /// Never select an unconfirmed output.
    pub confirmed_only: bool,
}

/// An input of a [`TransferPlan`]: the output it spends (its `script` and
/// `path` always filled in) and the address that output is locked to.
#[derive(Debug, Clone)]
pub struct PlannedInput {
    pub utxo: DiscoveredUtxo,
    pub address: String,
}

/// An output of a [`TransferPlan`]. `path` (`"m/1/<index>"`) marks the change
/// coming back to the account.
#[derive(Debug, Clone)]
pub struct PlannedOutput {
    pub address: String,
    pub amount: u64,
    pub path: Option<String>,
}

/// An unsigned transfer, complete: the inputs it spends, the outputs it
/// creates and the fee left between them. Built by [`plan_transfer`], shown to
/// the user, then signed as it stands by [`sign_planned`] (or a hardware
/// wallet, which takes the same `{UTXOs, Outputs}`).
#[derive(Debug, Clone)]
pub struct TransferPlan {
    pub chain_id: String,
    pub inputs: Vec<PlannedInput>,
    pub outputs: Vec<PlannedOutput>,
    /// Inputs less outputs, in satoshi.
    pub fee: u64,
    /// The rate the plan was made at (sat/vB).
    pub fee_rate: u64,
    /// Estimated virtual size of the signed transaction.
    pub vsize: u64,
    /// Text of the `OP_RETURN` output that follows `outputs`, when there is one.
    pub memo: Option<String>,
}

impl TransferPlan {
    /// Total of the inputs, in satoshi.
    pub fn total_in(&self) -> u64 {
        self.inputs.iter().fold(0u64, |sum, i| sum.saturating_add(i.utxo.amount_sats))
    }
    /// What goes to someone else: every output that is not change.
    pub fn amount(&self) -> u64 {
        self.outputs.iter().filter(|o| o.path.is_none()).fold(0u64, |sum, o| sum.saturating_add(o.amount))
    }
    /// What comes back to the account.
    pub fn change(&self) -> u64 {
        self.outputs.iter().filter(|o| o.path.is_some()).fold(0u64, |sum, o| sum.saturating_add(o.amount))
    }
    /// The plan as the `Transaction` object the signing requests take
    /// (`Account:signTransaction`, `Account:signAndSendTransaction`): the
    /// explicit `{ChainId, UTXOs, Outputs}` shape, with the `Fee` it leaves.
    pub fn to_json(&self) -> serde_json::Value {
        let mut tx = serde_json::json!({
            "ChainId": self.chain_id,
            "UTXOs": self.inputs.iter().map(|i| serde_json::json!({
                "txo": i.utxo.txo, "amount_sats": i.utxo.amount_sats, "height": i.utxo.height,
                "path": i.utxo.path, "script": i.utxo.script, "address": i.address,
            })).collect::<Vec<_>>(),
            "Outputs": self.outputs.iter().map(|o| match &o.path {
                Some(path) => serde_json::json!({ "address": o.address, "amount": o.amount, "path": path, "change": true }),
                None => serde_json::json!({ "address": o.address, "amount": o.amount }),
            }).collect::<Vec<_>>(),
            "Fee": self.fee,
            "FeeRate": self.fee_rate,
            "VSize": self.vsize,
        });
        if let Some(memo) = &self.memo {
            tx["Memo"] = serde_json::json!(memo);
        }
        tx
    }
}

/// The account's compressed public key and chain code (its xpub, decoded).
pub(crate) fn account_keys(acct: &crate::models::account::Account) -> Result<([u8; 33], [u8; 32])> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let public: [u8; 33] = b64
        .decode(&acct.pubkey)
        .map_err(|e| Error::Env(format!("bad account pubkey: {e}")))?
        .try_into()
        .map_err(|_| Error::Env("account pubkey not 33 bytes".into()))?;
    let chain_code: [u8; 32] = b64
        .decode(&acct.chaincode)
        .map_err(|e| Error::Env(format!("bad chaincode: {e}")))?
        .try_into()
        .map_err(|_| Error::Env("chaincode not 32 bytes".into()))?;
    Ok((public, chain_code))
}

// ---------------------------------------------------------------------------
// Single-key accounts
// ---------------------------------------------------------------------------
//
// The Bitcoin account of a wallet imported from one private key (see
// `Account::is_single_key`) is that key and nothing below it: its coins sit
// at the key's own addresses — P2WPKH, P2SH-P2WPKH and P2PKH where the chain
// has them — and its change goes back to the key's primary address. There is
// no chain code, so no HD derivation: every input is signed by the key itself.

/// The `path` a single-key account's coins and change carry: the key itself.
pub const SINGLE_KEY_PATH: &str = "m";

/// The chains a single-key address may have been rendered for, to recognise
/// which script kind an account's display address is.
const SINGLE_KEY_CHAINS: [&str; 6] = ["bitcoin", "litecoin", "monacoin", "bitcoin-cash", "dogecoin", crate::zcash::CHAIN_ID];

/// The canonical name of a script kind (`p2sh-p2wpkh` and Electrum's
/// `p2wpkh-p2sh` are `p2sh:p2wpkh`).
pub(crate) fn canonical_script(kind: &str) -> &str {
    match kind {
        "p2sh-p2wpkh" | "p2wpkh-p2sh" => "p2sh:p2wpkh",
        other => other,
    }
}

/// The script kinds a single key's coins are looked for under on `chain_id`
/// (its address catalog: P2WPKH, P2SH-P2WPKH, P2PKH for Bitcoin).
pub fn single_key_kinds(chain_id: &str) -> Result<&'static [(&'static str, &'static str)]> {
    format_catalog(chain_id).ok_or_else(|| Error::Env(format!("unsupported bitcoin-family chainId: {chain_id}")))
}

/// The address network tag of `chain_id` (as [`hd_address_kind`] names it).
fn address_network(chain_id: &str) -> Result<&'static str> {
    hd_address_kind(chain_id).map(|(_, network)| network)
}

/// The kind a single key's primary address takes on `chain_id`: `primary`
/// when the chain has it, else the chain's own kind (P2PKH on Dogecoin).
pub fn single_key_kind_on(chain_id: &str, primary: &str) -> Result<&'static str> {
    let primary = canonical_script(primary);
    let kinds = single_key_kinds(chain_id)?;
    match kinds.iter().find(|(k, _)| *k == primary) {
        Some((k, _)) => Ok(*k),
        None => hd_address_kind(chain_id).map(|(k, _)| k),
    }
}

/// The address of the single key `pubkey` for its `primary` kind on `chain_id`.
pub fn single_key_address(pubkey: &[u8; 33], chain_id: &str, primary: &str) -> Result<String> {
    address_for(pubkey, single_key_kind_on(chain_id, primary)?, address_network(chain_id)?)
}

/// Which kind `address` is of the single key `pubkey` (on any chain the
/// wallet knows), or `None` when it is no address of that key.
pub fn single_key_kind_of(pubkey: &[u8; 33], address: &str) -> Option<&'static str> {
    for chain in SINGLE_KEY_CHAINS {
        let (Ok(kinds), Ok(network)) = (single_key_kinds(chain), address_network(chain)) else { continue };
        for (kind, _) in kinds {
            if address_for(pubkey, kind, network).is_ok_and(|a| a == address) {
                return Some(*kind);
            }
        }
    }
    None
}

/// The key of a single-key account, refusing any other account.
pub(crate) fn single_key_pubkey(acct: &crate::models::account::Account) -> Result<[u8; 33]> {
    use base64::Engine;
    if !acct.is_single_key() {
        return Err(Error::Env("not a single-key account".into()));
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&acct.pubkey)
        .map_err(|e| Error::Env(format!("bad account pubkey: {e}")))?
        .try_into()
        .map_err(|_| Error::Env("account pubkey not 33 bytes".into()))
}

/// The primary kind of a single-key account: the kind of the address it
/// displays (P2WPKH unless it was set up otherwise).
pub fn single_key_primary(acct: &crate::models::account::Account) -> Result<&'static str> {
    let pubkey = single_key_pubkey(acct)?;
    Ok(single_key_kind_of(&pubkey, &acct.address).unwrap_or("p2wpkh"))
}

/// Every address of a single-key account on `chain_id` as `(kind, address)`,
/// its primary one first: what its coins are looked for at.
pub fn single_key_addresses(acct: &crate::models::account::Account, chain_id: &str) -> Result<Vec<(&'static str, String)>> {
    let pubkey = single_key_pubkey(acct)?;
    let primary = single_key_kind_on(chain_id, single_key_primary(acct)?)?;
    let network = address_network(chain_id)?;
    let mut out = vec![(primary, address_for(&pubkey, primary, network)?)];
    for (kind, _) in single_key_kinds(chain_id)? {
        if *kind != primary {
            out.push((*kind, address_for(&pubkey, kind, network)?));
        }
    }
    Ok(out)
}

/// The receive-address formats of a single-key account on `chain_id`: the
/// key's own addresses (path `m`), its primary one the default.
pub fn single_key_address_formats(acct: &crate::models::account::Account, chain_id: &str) -> Result<Vec<AddressFormat>> {
    let pubkey = single_key_pubkey(acct)?;
    let primary = single_key_kind_on(chain_id, single_key_primary(acct)?)?;
    let network = address_network(chain_id)?;
    Ok(single_key_kinds(chain_id)?
        .iter()
        .filter_map(|(kind, name)| {
            let address = address_for(&pubkey, kind, network).ok()?;
            Some(AddressFormat {
                kind: (*kind).to_owned(),
                name: (*name).to_owned(),
                address,
                path: SINGLE_KEY_PATH.to_owned(),
                is_default: *kind == primary,
            })
        })
        .collect())
}

/// The coins of one single-key address from its `modchain_assets` reply:
/// each locked with `kind`, at the key itself.
fn single_key_utxos_of(raw: &serde_json::Value, kind: &str, out: &mut Vec<DiscoveredUtxo>) -> Result<()> {
    for mut u in parse_native_utxos(raw)? {
        if out.iter().any(|o| o.txo == u.txo) {
            continue;
        }
        u.script = kind.to_owned();
        u.path = SINGLE_KEY_PATH.to_owned();
        out.push(u);
    }
    Ok(())
}

/// The account's spendable coins on `chain_id`, from the node `rpc`: below
/// its xpub ([`list_utxos`]), or at a single-key account's own addresses.
#[cfg(not(target_arch = "wasm32"))]
pub fn list_account_utxos(rpc: &str, acct: &crate::models::account::Account, chain_id: &str) -> Result<Vec<DiscoveredUtxo>> {
    if !acct.is_single_key() {
        return list_utxos(rpc, &acct.xpub()?);
    }
    let mut out = Vec::new();
    for (kind, address) in single_key_addresses(acct, chain_id)? {
        let raw = crate::rpc::call(rpc, "modchain_assets", serde_json::json!([address]))?;
        single_key_utxos_of(&raw, kind, &mut out)?;
    }
    Ok(out)
}

/// [`list_account_utxos`] over `rpc::call_async` (native and browser).
pub async fn list_account_utxos_async(url: &str, acct: &crate::models::account::Account, chain_id: &str) -> Result<Vec<DiscoveredUtxo>> {
    if !acct.is_single_key() {
        let raw = crate::rpc::call_async(url, "modchain_assets", serde_json::json!([acct.xpub()?])).await?;
        return parse_native_utxos(&raw);
    }
    let mut out = Vec::new();
    for (kind, address) in single_key_addresses(acct, chain_id)? {
        let raw = crate::rpc::call_async(url, "modchain_assets", serde_json::json!([address])).await?;
        single_key_utxos_of(&raw, kind, &mut out)?;
    }
    Ok(out)
}

/// A single-key account's NATIVE balance on `chain_id` (satoshi): the sum
/// over its addresses.
pub async fn single_key_balance_async(url: &str, acct: &crate::models::account::Account, chain_id: &str) -> Result<u64> {
    let mut total: u64 = 0;
    for (_, address) in single_key_addresses(acct, chain_id)? {
        let raw = crate::rpc::call_async(url, "modchain_assets", serde_json::json!([address])).await?;
        total = total.checked_add(parse_native_balance(&raw)?).ok_or_else(|| Error::Env("btc balance overflow".into()))?;
    }
    Ok(total)
}

/// One coin of a single-key account as a host writes it (see
/// [`utxo_from_json`]): its `path` is absent, empty or `m` (an HD path is
/// refused: this account has none), its `script` one of the key's kinds on
/// `chain_id`, `primary` when absent.
pub fn single_key_utxo_from_json(u: &serde_json::Value, chain_id: &str, primary: &str) -> Result<DiscoveredUtxo> {
    use serde_json::Value;
    let bad = |m: String| Error::Env(m);
    let txo = u.get("txo").and_then(Value::as_str).ok_or_else(|| bad("UTXO txo (\"<txid>:<vout>\") required".into()))?;
    parse_txo_ref(txo)?;
    let amount_sats = match u.get("amount_sats").or_else(|| u.get("amount")) {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        Some(v) => v.as_u64(),
        None => None,
    }
    .ok_or_else(|| bad(format!("{txo}: amount_sats required")))?;
    match u.get("path").and_then(Value::as_str) {
        None | Some("") | Some(SINGLE_KEY_PATH) => {}
        Some(p) => return Err(bad(format!("{txo}: path {p:?} — this account is a single key, its coins are at \"m\""))),
    }
    let script = canonical_script(u.get("script").and_then(Value::as_str).filter(|k| !k.is_empty()).unwrap_or(primary));
    let script = single_key_kinds(chain_id)?
        .iter()
        .map(|(k, _)| *k)
        .find(|k| *k == script)
        .ok_or_else(|| bad(format!("{txo}: script kind {script:?} is not one of this key's on {chain_id}")))?;
    Ok(DiscoveredUtxo {
        txo: txo.to_owned(),
        amount_sats,
        height: u.get("height").and_then(Value::as_i64).unwrap_or(0),
        path: SINGLE_KEY_PATH.to_owned(),
        script: script.to_owned(),
    })
}

/// [`describe_utxos`] for a single-key account: every coin at the key itself
/// (`path` `m`, an HD path refused), locked with one of the key's kinds on
/// `chain_id` (the primary one when it says none), with its address.
fn describe_single_key_utxos(acct: &crate::models::account::Account, chain_id: &str, all: &[DiscoveredUtxo]) -> Result<Vec<PlannedInput>> {
    let pubkey = single_key_pubkey(acct)?;
    let primary = single_key_kind_on(chain_id, single_key_primary(acct)?)?;
    let network = address_network(chain_id)?;
    let kinds = single_key_kinds(chain_id)?;
    all.iter()
        .map(|u| {
            if !(u.path.is_empty() || u.path == SINGLE_KEY_PATH) {
                return Err(Error::Env(format!("{}: path {:?} — this account is a single key, its coins are at \"m\"", u.txo, u.path)));
            }
            let script = if u.script.is_empty() { primary } else { canonical_script(&u.script) };
            let kind = kinds
                .iter()
                .map(|(k, _)| *k)
                .find(|k| *k == script)
                .ok_or_else(|| Error::Env(format!("{}: script kind {script:?} is not one of this key's on {chain_id}", u.txo)))?;
            let mut utxo = u.clone();
            utxo.script = kind.to_owned();
            utxo.path = SINGLE_KEY_PATH.to_owned();
            let address = address_for(&pubkey, kind, network)?;
            Ok(PlannedInput { utxo, address })
        })
        .collect()
}

/// The script kinds an input of this wallet can be locked with.
fn known_script(kind: &str) -> bool {
    matches!(kind, "p2pkh" | "p2wpkh" | "p2sh:p2wpkh" | "p2sh-p2wpkh" | "p2tr")
}

/// `all` with every UTXO's `script` and `path` filled in (an empty script is
/// the account's own kind, `own_script` or else the chain's; an empty path is
/// `m/0/0`), paired with the address each is locked to.
pub fn describe_utxos(
    acct: &crate::models::account::Account,
    chain_id: &str,
    own_script: Option<&str>,
    all: &[DiscoveredUtxo],
) -> Result<Vec<PlannedInput>> {
    if acct.is_single_key() {
        return describe_single_key_utxos(acct, chain_id, all);
    }
    let (default_script, network) = hd_address_kind(chain_id)?;
    let own_script = own_script.filter(|s| !s.is_empty()).unwrap_or(default_script);
    let (account_pub, account_cc) = account_keys(acct)?;
    all.iter()
        .map(|u| {
            let (chain, index) = u.hd_path()?;
            let mut utxo = u.clone();
            if utxo.script.is_empty() {
                utxo.script = own_script.to_owned();
            }
            utxo.path = format!("m/{chain}/{index}");
            let (child, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[chain, index])
                .map_err(|e| Error::Env(e.to_string()))?;
            let kind = if utxo.script == "p2sh-p2wpkh" { "p2sh:p2wpkh" } else { utxo.script.as_str() };
            // An address the wallet can't render is left empty, not guessed.
            let address = address_for(&child, kind, network).unwrap_or_default();
            Ok(PlannedInput { utxo, address })
        })
        .collect()
}

/// Plan a transfer without signing anything: choose the inputs (or take the
/// caller's, see [`CoinControl`]), work out the fee at `fee_rate` sat/vB and
/// send what is left back to the account's next change address. `all` is the
/// account's spendable outputs (`modchain_assets`); `own_script` is the
/// account's address kind when it isn't the chain's usual one (a hardware
/// wallet's). The plan is deterministic for given arguments.
///
/// A change of [`change_floor`] or less (546 satoshi; Litecoin 5460,
/// Dogecoin 0.01 DOGE) is not made an output: it is left to the fee, which
/// is then a little above the rate.
pub fn plan_transfer(
    acct: &crate::models::account::Account,
    chain_id: &str,
    own_script: Option<&str>,
    spend: &Spend,
    fee_rate: u64,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
) -> Result<TransferPlan> {
    plan_transfer_with(acct, chain_id, own_script, spend, fee_rate, all, control, &PlanOptions::default())
}

/// [`plan_transfer`] with a memo and / or the change sent back to the sender
/// (see [`PlanOptions`]). The memo's bytes are paid for in the fee.
#[allow(clippy::too_many_arguments)]
pub fn plan_transfer_with(
    acct: &crate::models::account::Account,
    chain_id: &str,
    own_script: Option<&str>,
    spend: &Spend,
    fee_rate: u64,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
    options: &PlanOptions,
) -> Result<TransferPlan> {
    let memo = options.memo.as_deref().filter(|m| !m.is_empty());
    let memo_size = memo_vsize(memo)?;
    if acct.kind != "bitcoin" {
        return Err(Error::Env("account is not bitcoin".into()));
    }
    if all.is_empty() {
        return Err(Error::Env("no spendable UTXOs".into()));
    }
    let (default_script, network) = hd_address_kind(chain_id)?;
    let floor = change_floor(chain_id);
    // A single-key account's change goes back to the key's primary address.
    let single = acct.is_single_key();
    let own_script = if single {
        single_key_kind_on(chain_id, single_key_primary(acct)?)?
    } else {
        own_script.filter(|s| !s.is_empty()).unwrap_or(default_script)
    };
    let known = describe_utxos(acct, chain_id, Some(own_script), all)?;

    // The coins this transfer may (or, pinned, must) spend.
    let pinned = !control.inputs.is_empty();
    let pool: Vec<PlannedInput> = if pinned {
        let mut pool: Vec<PlannedInput> = Vec::with_capacity(control.inputs.len());
        for wanted in &control.inputs {
            let wanted = wanted.trim();
            if control.exclude.iter().any(|x| x.trim().eq_ignore_ascii_case(wanted)) {
                return Err(Error::Env(format!("{wanted} is both chosen and excluded")));
            }
            if pool.iter().any(|i| i.utxo.txo.eq_ignore_ascii_case(wanted)) {
                return Err(Error::Env(format!("{wanted} is chosen twice")));
            }
            let found = known
                .iter()
                .find(|i| i.utxo.txo.eq_ignore_ascii_case(wanted))
                .ok_or_else(|| Error::Env(format!("{wanted} is not a spendable output of this account")))?;
            if control.confirmed_only && found.utxo.height <= 0 {
                return Err(Error::Env(format!("{wanted} is unconfirmed")));
            }
            pool.push(found.clone());
        }
        pool
    } else {
        known
            .iter()
            .filter(|i| !control.exclude.iter().any(|x| x.trim().eq_ignore_ascii_case(&i.utxo.txo)))
            .filter(|i| !control.confirmed_only || i.utxo.height > 0)
            .cloned()
            .collect()
    };
    if pool.is_empty() {
        return Err(Error::Env("no spendable UTXOs left to choose from".into()));
    }
    let utxos_of = |ins: &[PlannedInput]| ins.iter().map(|i| i.utxo.clone()).collect::<Vec<_>>();
    let total_of = |ins: &[DiscoveredUtxo]| {
        ins.iter()
            .try_fold(0u64, |sum, u| sum.checked_add(u.amount_sats))
            .ok_or_else(|| Error::Env("utxo total overflows".into()))
    };

    let mut output_bytes = memo_size;
    let (selected, mut outputs): (Vec<DiscoveredUtxo>, Vec<PlannedOutput>) = match spend {
        Spend::Max(to) => {
            output_bytes += recipient_size(chain_id, to)?;
            let selected = utxos_of(&pool);
            let (_, _, amount) = max_spend(chain_id, &selected, fee_rate, output_bytes)?;
            if amount == 0 {
                return Err(Error::Env("the balance does not cover the network fee and minimum output".into()));
            }
            (selected, vec![PlannedOutput { address: to.clone(), amount, path: None }])
        }
        Spend::Outputs(outs) => {
            if outs.is_empty() {
                return Err(Error::Env("no output to pay".into()));
            }
            let want = outs
                .iter()
                .try_fold(0u64, |sum, (_, amount)| sum.checked_add(*amount))
                .ok_or_else(|| Error::Env("output total overflows".into()))?;
            for (address, _) in outs {
                output_bytes += recipient_size(chain_id, address)?;
            }
            let (selected, total) = if pinned {
                let selected = utxos_of(&pool);
                let total = total_of(&selected)?;
                (selected, total)
            } else {
                // A spend can fit exactly without a change output.
                select_utxos_with(&utxos_of(&pool), want, |ins| transfer_fee(chain_id, ins, output_bytes, fee_rate))?
            };
            let mut outputs: Vec<PlannedOutput> =
                outs.iter().map(|(address, amount)| PlannedOutput { address: address.clone(), amount: *amount, path: None }).collect();
            // With a change output if what is left is worth one; else the
            // remainder goes to the fee, which must still cover the rate.
            let change_script = if options.change_to_sender {
                selected.first().map(|u| u.script.as_str()).unwrap_or(own_script)
            } else {
                own_script
            };
            let change_bytes = script_output_size(change_script);
            let with_change = transfer_fee(chain_id, &selected, output_bytes + change_bytes, fee_rate)?;
            let change = want.checked_add(with_change).and_then(|need| total.checked_sub(need)).filter(|c| *c > floor);
            if change.is_some() {
                output_bytes += change_bytes;
            }
            match change {
                Some(amount) if options.change_to_sender => {
                    // Back to the first input's own address.
                    let first = selected.first().and_then(|u| pool.iter().find(|i| i.utxo.txo == u.txo));
                    let first = first.filter(|i| !i.address.is_empty() && (single || i.utxo.script == own_script));
                    let first = first.ok_or_else(|| Error::Env("the first input has no address the change can return to".into()))?;
                    outputs.push(PlannedOutput { address: first.address.clone(), amount, path: Some(first.utxo.path.clone()) });
                }
                Some(amount) if single => {
                    // Back to the key itself: it has no change addresses.
                    let address = address_for(&single_key_pubkey(acct)?, own_script, network)?;
                    outputs.push(PlannedOutput { address, amount, path: Some(SINGLE_KEY_PATH.to_owned()) });
                }
                Some(amount) => {
                    let index = next_change_index(all);
                    let (account_pub, account_cc) = account_keys(acct)?;
                    let (child, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[1, index])
                        .map_err(|e| Error::Env(e.to_string()))?;
                    let address = address_for(&child, own_script, network)?;
                    outputs.push(PlannedOutput { address, amount, path: Some(format!("m/1/{index}")) });
                }
                None => {
                    let fee = transfer_fee(chain_id, &selected, output_bytes, fee_rate)?;
                    if want.checked_add(fee).is_none_or(|need| total < need) {
                        return Err(Error::Env(format!("insufficient funds: {total} < {want} + fee {fee}")));
                    }
                }
            }
            (selected, outputs)
        }
    };

    let total_in = total_of(&selected)?;
    let total_out = outputs
        .iter()
        .try_fold(0u64, |sum, o| sum.checked_add(o.amount))
        .ok_or_else(|| Error::Env("output total overflows".into()))?;
    let fee = total_in.checked_sub(total_out).ok_or_else(|| Error::Env(format!("insufficient funds: {total_in} < {total_out}")))?;
    let vsize = estimate_vsize(&selected, output_bytes);
    // Keep the caller's order for pinned inputs, the selection's otherwise.
    let inputs = selected
        .iter()
        .map(|u| pool.iter().find(|i| i.utxo.txo == u.txo).cloned().ok_or_else(|| Error::Env("selected input vanished".into())))
        .collect::<Result<Vec<_>>>()?;
    outputs.shrink_to_fit();
    Ok(TransferPlan { chain_id: chain_id.to_owned(), inputs, outputs, fee, fee_rate, vsize, memo: memo.map(str::to_owned) })
}

/// One spendable output as a host writes it: `{txo, amount_sats (or amount),
/// path?, script?, height?}` — the shape `Account:utxos` lists. A missing path
/// is `m/0/0` and a missing script kind is `own_script`.
pub fn utxo_from_json(u: &serde_json::Value, own_script: &str) -> Result<DiscoveredUtxo> {
    use serde_json::Value;
    let bad = |m: String| Error::Env(m);
    let txo = u.get("txo").and_then(Value::as_str).ok_or_else(|| bad("UTXO txo (\"<txid>:<vout>\") required".into()))?;
    parse_txo_ref(txo)?;
    let amount_sats = match u.get("amount_sats").or_else(|| u.get("amount")) {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        Some(v) => v.as_u64(),
        None => None,
    }
    .ok_or_else(|| bad(format!("{txo}: amount_sats required")))?;
    let path = u.get("path").and_then(Value::as_str).filter(|p| !p.is_empty()).unwrap_or("m/0/0");
    parse_hd_path(path).map_err(|e| bad(format!("{txo}: {e}")))?;
    let script = u.get("script").and_then(Value::as_str).filter(|k| !k.is_empty()).unwrap_or(own_script);
    if !known_script(script) {
        return Err(bad(format!("{txo}: unknown script kind {script:?}")));
    }
    Ok(DiscoveredUtxo {
        txo: txo.to_owned(),
        amount_sats,
        height: u.get("height").and_then(Value::as_i64).unwrap_or(0),
        path: path.to_owned(),
        script: script.to_owned(),
    })
}

/// A planned transfer read back: `(chain id, inputs, outputs, memo)`.
pub type Planned = (String, Vec<DiscoveredUtxo>, Vec<(String, u64)>, Option<String>);

/// Read back a planned transfer — the `{ChainId, UTXOs, Outputs, Fee}` object
/// [`TransferPlan::to_json`] writes, or one a host assembled itself — and
/// check it before it is signed:
///
/// - every input is a `"<txid>:<vout>"` with an amount, a valid `m/<0|1>/<n>`
///   path and a known script kind, and none is listed twice;
/// - an output carrying a `path` really is this account's address there;
/// - `Fee` is stated and is exactly the inputs less the outputs, so an amount
///   edited after the user saw the plan is refused rather than signed.
///
/// A `Memo` (text for an `OP_RETURN` output placed after the others) is read
/// back too and must fit [`MAX_MEMO_BYTES`].
///
/// Returns `(chain id, inputs, outputs, memo)` for [`sign_planned`].
pub fn parse_planned(
    acct: &crate::models::account::Account,
    tx: &serde_json::Value,
    own_script: Option<&str>,
) -> Result<Planned> {
    use serde_json::Value;
    let bad = |m: String| Error::Env(m);
    let chain_id = tx
        .get("ChainId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("Transaction.ChainId required".into()))?;
    let (default_script, network) = hd_address_kind(chain_id)?;
    // A single-key account: no HD keys, its coins and change at the key itself.
    let single = if acct.is_single_key() {
        let primary = single_key_kind_on(chain_id, single_key_primary(acct)?)?;
        Some((primary, single_key_addresses(acct, chain_id)?))
    } else {
        None
    };
    let own_script = own_script.filter(|s| !s.is_empty()).unwrap_or(default_script);
    let hd_keys = match single {
        Some(_) => None,
        None => Some(account_keys(acct)?),
    };

    let mut inputs: Vec<DiscoveredUtxo> = Vec::new();
    for u in tx.get("UTXOs").and_then(Value::as_array).ok_or_else(|| bad("Transaction.UTXOs required".into()))? {
        let utxo = match &single {
            Some((primary, _)) => single_key_utxo_from_json(u, chain_id, primary)?,
            None => utxo_from_json(u, own_script)?,
        };
        if inputs.iter().any(|i| i.txo == utxo.txo) {
            return Err(bad(format!("{} is spent twice", utxo.txo)));
        }
        inputs.push(utxo);
    }
    if inputs.is_empty() {
        return Err(bad("Transaction.UTXOs is empty".into()));
    }

    let mut outputs: Vec<(String, u64)> = Vec::new();
    let mut scratch = BtcTx::default();
    for o in tx.get("Outputs").and_then(Value::as_array).ok_or_else(|| bad("Transaction.Outputs required".into()))? {
        let address = o.get("address").and_then(Value::as_str).ok_or_else(|| bad("output address required".into()))?;
        let amount = o.get("amount").and_then(Value::as_u64).ok_or_else(|| bad(format!("output {address}: amount (satoshi) required")))?;
        add_chain_output(&mut scratch, chain_id, address, amount)?;
        let path = o.get("path").and_then(Value::as_str).filter(|p| !p.is_empty());
        if let (Some(path), Some((_, own))) = (path, &single) {
            // Change of a single-key account: the key's own address.
            if path != SINGLE_KEY_PATH || !own.iter().any(|(_, a)| a == address) {
                return Err(bad(format!("output {address} is not this account's address at {path}")));
            }
        } else if let (Some(path), Some((account_pub, account_cc))) = (path, &hd_keys) {
            let (chain, index) = parse_hd_path(path).map_err(|e| bad(format!("output {address}: {e}")))?;
            let (child, _) = crate::hdderive::derive_pub_tweak(account_pub, account_cc, &[chain, index])
                .map_err(|e| Error::Env(e.to_string()))?;
            if address_for(&child, own_script, network)? != address {
                return Err(bad(format!("output {address} is not this account's address at {path}")));
            }
        }
        outputs.push((address.to_owned(), amount));
    }
    if outputs.is_empty() {
        return Err(bad("Transaction.Outputs is empty".into()));
    }

    let total_in = inputs.iter().try_fold(0u64, |sum, u| sum.checked_add(u.amount_sats)).ok_or_else(|| bad("utxo total overflows".into()))?;
    let total_out = outputs.iter().try_fold(0u64, |sum, o| sum.checked_add(o.1)).ok_or_else(|| bad("output total overflows".into()))?;
    let left = total_in.checked_sub(total_out).ok_or_else(|| bad(format!("insufficient funds: inputs {total_in} < outputs {total_out}")))?;
    let fee = tx.get("Fee").and_then(Value::as_u64).ok_or_else(|| bad("Transaction.Fee required (the inputs less the outputs, in satoshi)".into()))?;
    if fee != left {
        return Err(bad(format!("Transaction.Fee is {fee} but the inputs less the outputs leave {left}")));
    }
    let memo = match tx.get("Memo") {
        None | Some(Value::Null) => None,
        Some(Value::String(m)) if m.is_empty() => None,
        Some(Value::String(m)) => {
            memo_script(m)?;
            Some(m.clone())
        }
        Some(_) => return Err(bad("Transaction.Memo must be text".into())),
    };
    Ok((chain_id.to_owned(), inputs, outputs, memo))
}

/// A UTXO to spend.
pub struct Utxo {
    pub txid: [u8; 32], // display (big-endian) order
    pub vout: u32,
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

/// The known Bitcoin-family signed-message prefix `[len][magic]` for a chain,
/// or None for an unrecognized chain (Go `BitcoinMessagePrefix` + allow-list).
pub fn message_prefix(chain_id: &str) -> Option<Vec<u8>> {
    let magic = match chain_id {
        "bitcoin" | "bitcoin-cash" | "bitcoincash" => "Bitcoin Signed Message:\n",
        "litecoin" => "Litecoin Signed Message:\n",
        "dogecoin" => "Dogecoin Signed Message:\n",
        "monacoin" => "Monacoin Signed Message:\n",
        crate::zcash::CHAIN_ID => "Zcash Signed Message:\n",
        _ => return None,
    };
    let mut buf = Vec::with_capacity(1 + magic.len());
    buf.push(magic.len() as u8);
    buf.extend_from_slice(magic.as_bytes());
    Some(buf)
}

/// The digest a Bitcoin-family signed message is made over:
/// `double_sha256(prefix || varint(len(message)) || message)`. None for a chain
/// with no known prefix.
pub(crate) fn message_digest(chain_id: &str, message: &[u8]) -> Option<[u8; 32]> {
    let mut full = message_prefix(chain_id)?;
    append_varint(&mut full, message.len() as u64);
    full.extend_from_slice(message);
    Some(outscript::hash::dsha256(&full))
}

/// Sign a Bitcoin-family message (Go `Account.SignBitcoinMessage`): the digest
/// is `double_sha256(prefix || varint(len(message)) || message)`, DKLs-signed;
/// the recovery id is brute-forced against the account's pubkey and the result
/// packed as the 65-byte compact form `[31+recid][r][s]` (compressed-address
/// header offset).
pub fn sign_message(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    message: &[u8],
) -> Result<Vec<u8>> {
    let digest = message_digest(chain_id, message)
        .ok_or_else(|| Error::Env("unknown Bitcoin-family message prefix (chain not in allow-list)".into()))?;

    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    let pub_bytes = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&acct.pubkey).map_err(|e| Error::Env(format!("bad account pubkey: {e}")))?
    };
    let tweak = il_to_tweak(&acct.il)?;
    let (r, s, _v) = crate::models::wallet::dkls_sign_digest_at(env, &acct.wallet, unlock, &acct.path, &tweak, &digest)?;
    let r32 = pad32(&r);
    let s32 = pad32(&s);

    // Brute-force the recovery id (the TSS→DER path drops it): pick the recid
    // whose recovered pubkey matches the account's compressed key.
    let recid = (0u8..4)
        .find(|&rid| recover_compressed(&digest, &r32, &s32, rid).map(|c| c[..] == pub_bytes[..]).unwrap_or(false))
        .ok_or_else(|| Error::Env("could not determine signature recovery code".into()))?;

    let mut compact = Vec::with_capacity(65);
    compact.push(31 + recid);
    compact.extend_from_slice(&r32);
    compact.extend_from_slice(&s32);
    Ok(compact)
}

/// Whether `sig` — a 65-byte compact (BIP-137) signature, `[header][r][s]` —
/// is `pubkey`'s (33-byte compressed) over `message` on `chain_id`. The
/// header's address-type bits are ignored: only the key matters.
pub fn verify_message_compact(chain_id: &str, message: &[u8], sig: &[u8], pubkey: &[u8]) -> bool {
    let (Some(digest), true) = (message_digest(chain_id, message), sig.len() == 65 && (27..=42).contains(&sig[0])) else { return false };
    let recid = (sig[0] - 27) & 3;
    let (Ok(r), Ok(s)) = (<[u8; 32]>::try_from(&sig[1..33]), <[u8; 32]>::try_from(&sig[33..65])) else { return false };
    recover_compressed(&digest, &r, &s, recid).is_some_and(|c| c[..] == pubkey[..])
}

/// Recover the compressed signer pubkey from `(r, s, recid)` over `digest`.
fn recover_compressed(digest: &[u8; 32], r32: &[u8; 32], s32: &[u8; 32], recid: u8) -> Option<[u8; 33]> {
    use purecrypto::bignum::BoxedUint;
    use purecrypto::ec::boxed::BoxedEcdsaSignature;
    use purecrypto::ec::CurveId;
    let sig = BoxedEcdsaSignature::from_components(BoxedUint::from_be_bytes(r32), BoxedUint::from_be_bytes(s32));
    let pk = sig.recover_prehash(CurveId::Secp256k1, digest, recid).ok()?;
    purecrypto::ec::secp256k1::AffinePoint::from_sec1(&pk.to_sec1()).ok().map(|p| p.to_sec1_compressed())
}

/// Append a Bitcoin-style variable-length integer.
fn append_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

/// A signer that routes ECDSA signing to the wallet's DKLs shares under a fixed
/// derivation tweak, verifying each signature under the derived public key.
struct TssSigner<'a> {
    pubkey: SecpPublicKey,
    sign_digest: Box<dyn Fn(&[u8; 32]) -> std::result::Result<(Vec<u8>, Vec<u8>), String> + 'a>,
    /// Why this signer last refused. outscript's `SignerError` is a unit struct
    /// carrying no message, so without this a threshold-verification failure
    /// would reach the caller as a bare "signer failed" — see [`sign_failed`].
    last_error: RefCell<Option<String>>,
}

impl<'a> TssSigner<'a> {
    /// Record `msg` and refuse.
    fn fail(&self, msg: String) -> SignerError {
        *self.last_error.borrow_mut() = Some(msg);
        SignerError
    }
}

impl<'a> Signer for TssSigner<'a> {
    fn ecdsa_public_key(&self) -> Option<SecpPublicKey> {
        SecpPublicKey::from_sec1(&self.pubkey.serialize_compressed()).ok()
    }

    fn sign_ecdsa_der(&self, digest: &[u8; 32]) -> std::result::Result<DerSignature, SignerError> {
        let (r, s) = (self.sign_digest)(digest).map_err(|e| self.fail(e))?;
        let r32 = pad32(&r);
        let s32 = pad32(&s);
        if !self.pubkey.verify(digest, &r32, &s32) {
            return Err(self.fail("threshold signature failed to verify under the derived key".into()));
        }
        // outscript owns the DER encoding as of 0.2.5 (`der_encode` here was its
        // twin). The trait's contract is a low-S signature; tsslib normalizes it
        // for both DKLs and GG18 and every sign_digest closure re-applies
        // normalize_low_s, so the low-S step is a no-op — it just keeps the
        // guarantee enforced at the boundary rather than assumed.
        DerSignature::from_rs_low_s(&r32, &s32).map_err(|e| self.fail(format!("DER encode: {e}")))
    }
}

/// Turn a `BtcTx::sign` failure back into the signer's own diagnosis: outscript
/// reports every refusal as `Error::Signer`, so recover the message the
/// [`TssSigner`] recorded and fall back to the generic mapping otherwise.
fn sign_failed(signers: &[TssSigner], e: outscript::Error) -> Error {
    for s in signers {
        if let Some(msg) = s.last_error.borrow().clone() {
            return Error::Env(msg);
        }
    }
    oserr(e)
}

/// Build and DKLs-sign a transaction spending `utxos` to `outputs` (each
/// `(address, sats)`). `unlock` provides the Password creds for all wallet
/// shares. Returns the raw signed transaction bytes.
///
/// Each UTXO's spend flavor follows its `script_pubkey`: a supplied script is
/// spent as legacy P2PKH, which needs its previous transaction to check the
/// amount (see [`sign_transfer_with_prev`]; refused here); an EMPTY script
/// means "a self-spend of the account's own coins", so we derive the account's
/// native-SegWit (P2WPKH) scriptPubKey from its key — this is the offline path
/// the browser drives with only `{txid, vout, amount}` (no RPC, no script
/// lookup), matching how `build_and_sign_auto` treats the account's own UTXOs.
///
/// This entry point has no chain context, so output addresses are parsed with
/// outscript's network auto-detection: an address of ANOTHER Bitcoin-family
/// chain is accepted. Callers that know the chain being spent must use
/// [`sign_transfer_on_chain`], which refuses such an address.
pub fn sign_transfer(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    utxos: &[Utxo],
    outputs: &[(String, u64)],
) -> Result<Vec<u8>> {
    sign_transfer_inner(env, account_id, unlock, None, utxos, outputs, &PrevTxs::new())
}

/// [`sign_transfer`] for a known chain: every output address must be an address
/// of `chain_id` (`bitcoin`, `litecoin`, `dogecoin`, `monacoin`,
/// `bitcoin-cash`), so a send cannot be pointed at another chain's address.
pub fn sign_transfer_on_chain(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    utxos: &[Utxo],
    outputs: &[(String, u64)],
) -> Result<Vec<u8>> {
    sign_transfer_inner(env, account_id, unlock, Some(chain_id), utxos, outputs, &PrevTxs::new())
}

/// [`sign_transfer`] (or, with a `chain_id`, [`sign_transfer_on_chain`]) with
/// the previous transactions of its legacy inputs: an input with a supplied
/// `script_pubkey` is signed only once `prev_txs` shows that output holding
/// exactly `amount` under that script (a legacy signature does not commit to
/// the amount, so a wrong one would silently become fee).
pub fn sign_transfer_with_prev(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: Option<&str>,
    utxos: &[Utxo],
    outputs: &[(String, u64)],
    prev_txs: &PrevTxs,
) -> Result<Vec<u8>> {
    sign_transfer_inner(env, account_id, unlock, chain_id, utxos, outputs, prev_txs)
}

fn sign_transfer_inner(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: Option<&str>,
    utxos: &[Utxo],
    outputs: &[(String, u64)],
    prev_txs: &PrevTxs,
) -> Result<Vec<u8>> {
    if chain_id == Some(crate::zcash::CHAIN_ID) {
        return Err(Error::Env("a Zcash transfer needs a prepared transaction (Account:prepareTransaction)".into()));
    }
    // A legacy input's amount is not covered by its signature: take it only
    // from its (txid-checked) previous transaction.
    for u in utxos.iter().filter(|u| !u.script_pubkey.is_empty()) {
        check_prev_output(prev_txs, &u.txid, u.vout, u.amount, &u.script_pubkey)?;
    }
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    let pub_bytes = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&acct.pubkey)
            .map_err(|e| Error::Env(format!("bad account pubkey: {e}")))?
    };
    let pubkey = SecpPublicKey::from_sec1(&pub_bytes).map_err(|e| Error::Env(format!("{e:?}")))?;
    let tweak = il_to_tweak(&acct.il)?;
    let wallet_id = acct.wallet.clone();
    let key_path = acct.path.clone(); // mnemonic wallets derive the account node here

    let signer = TssSigner {
        pubkey,
        last_error: RefCell::new(None),
        sign_digest: Box::new(move |digest: &[u8; 32]| {
            let (r, s, v) = crate::models::wallet::dkls_sign_digest_at(env, &wallet_id, unlock, &key_path, &tweak, digest)
                .map_err(|e| e.to_string())?;
            let (s, _) = normalize_low_s(s, v);
            Ok((r, s))
        }),
    };

    let mut tx = BtcTx { version: 2, locktime: 0, ..BtcTx::default() };
    for u in utxos {
        tx.inputs.push(BtcTxInput {
            txid: u.txid,
            vout: u.vout,
            script: Vec::new(),
            sequence: 0xffff_ffff,
            witnesses: Vec::new(),
        });
    }
    for (address, sats) in outputs {
        match chain_id {
            Some(chain_id) => add_chain_output(&mut tx, chain_id, address, *sats)?,
            None => tx.add_output(address, *sats).map_err(oserr)?,
        }
    }

    // The account's own P2WPKH scriptPubKey, derived once for self-spend inputs
    // (UTXOs with an empty script). Same construction as build_and_sign_auto.
    let p2wpkh_script = {
        let pk = SecpPublicKey::from_sec1(&pub_bytes).map_err(|e| Error::Env(format!("{e:?}")))?;
        outscript::script::Script::new(pk).out("p2wpkh").map_err(oserr)?.bytes().to_vec()
    };
    let signs: Vec<BtcTxSign> = utxos
        .iter()
        .map(|u| {
            if u.script_pubkey.is_empty() {
                BtcTxSign::new(&signer, "p2wpkh").amount(u.amount).prev_script(p2wpkh_script.clone())
            } else {
                BtcTxSign::new(&signer, "p2pkh").amount(u.amount).prev_script(u.script_pubkey.clone())
            }
        })
        .collect();
    tx.sign(&signs).map_err(|e| sign_failed(std::slice::from_ref(&signer), e))?;
    Ok(tx.to_bytes())
}

/// Parse a `"<txid>:<vout>"` ref into (32-byte big-endian display txid, vout).
/// outscript reverses to wire order itself, so we keep display order here.
pub(crate) fn parse_txo_ref(ref_: &str) -> Result<([u8; 32], u32)> {
    let (txid_hex, vout_s) = ref_
        .split_once(':')
        .ok_or_else(|| Error::Env(format!("invalid txo ref {ref_}")))?;
    let bytes = (0..txid_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(txid_hex.get(i..i + 2).unwrap_or(""), 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|e| Error::Env(format!("bad txid hex: {e}")))?;
    let txid: [u8; 32] = bytes.try_into().map_err(|_| Error::Env("txid must be 32 bytes".into()))?;
    let vout: u32 = vout_s.parse().map_err(|_| Error::Env("bad vout".into()))?;
    Ok((txid, vout))
}

/// Raw previous transactions, by txid (lowercase display hex) — what a legacy
/// input's amount is checked against. As JSON, `Transaction.PrevTxs`
/// (`{txid: raw hex}`).
pub type PrevTxs = std::collections::HashMap<String, Vec<u8>>;

/// Whether an input of `scheme` on `chain_id` is signed without its signature
/// committing to the amount it spends: a legacy (non-witness) input, unless
/// Bitcoin Cash's SIGHASH_FORKID covers the amount (Zcash's ZIP-244 digests
/// always do). Such an input's amount
/// must come from its previous transaction, not from what a node (or host)
/// claims: an under-stated amount would silently go to the miners as fee.
pub fn amount_unsigned(chain_id: &str, scheme: &str) -> bool {
    !matches!(scheme, "p2wpkh" | "p2sh:p2wpkh" | "p2sh-p2wpkh" | "p2tr")
        && chain_id != "bitcoin-cash"
        && chain_id != crate::zcash::CHAIN_ID
}

/// The txids (display hex) whose previous transaction must be known to sign
/// `inputs` on `chain_id`: those of inputs [`amount_unsigned`] (an input
/// without a script kind being the chain's own kind), each listed once.
pub fn legacy_txids(chain_id: &str, inputs: &[DiscoveredUtxo]) -> Vec<String> {
    let default_script = hd_address_kind(chain_id).map(|(s, _)| s).unwrap_or("p2pkh");
    let mut out: Vec<String> = Vec::new();
    for u in inputs {
        let scheme = if u.script.is_empty() { default_script } else { u.script.as_str() };
        if !amount_unsigned(chain_id, scheme) {
            continue;
        }
        let txid = u.txo.split_once(':').map_or(u.txo.as_str(), |(t, _)| t).to_ascii_lowercase();
        if !out.contains(&txid) {
            out.push(txid);
        }
    }
    out
}

fn txid_hex(txid: &[u8; 32]) -> String {
    txid.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Read `Transaction.PrevTxs` (`{txid: raw hex}`); absent is empty. Nothing is
/// trusted here: [`prev_output`] checks each against its txid when it is used.
pub fn prev_txs_from_json(v: Option<&serde_json::Value>) -> Result<PrevTxs> {
    let mut out = PrevTxs::new();
    match v {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(m)) => {
            for (txid, raw) in m {
                let raw = raw.as_str().and_then(unhex).ok_or_else(|| Error::Env(format!("PrevTxs.{txid}: raw transaction hex expected")))?;
                out.insert(txid.to_ascii_lowercase(), raw);
            }
        }
        Some(_) => return Err(Error::Env("Transaction.PrevTxs must be an object {txid: raw hex}".into())),
    }
    Ok(out)
}

/// `prev` as `Transaction.PrevTxs` JSON.
pub fn prev_txs_to_json(prev: &PrevTxs) -> serde_json::Value {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    serde_json::Value::Object(prev.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(hex(v)))).collect())
}

/// The output `vout` of transaction `txid` (display order) as `(amount,
/// scriptPubKey)`, read from `prev` — and only once the transaction found
/// there hashes to `txid`, so nothing in it can be made up.
pub fn prev_output(prev: &PrevTxs, txid: &[u8; 32], vout: u32) -> Result<(u64, Vec<u8>)> {
    let id = txid_hex(txid);
    let raw = prev
        .get(&id)
        .ok_or_else(|| Error::Env(format!("input {id}:{vout} is a legacy input: its previous transaction is needed to check its amount")))?;
    let tx = BtcTx::from_bytes(raw).map_err(|e| Error::Env(format!("previous transaction {id}: {e}")))?;
    if tx.hash() != *txid {
        return Err(Error::Env(format!("the previous transaction given for {id} is another transaction")));
    }
    let out = tx
        .outputs
        .get(vout as usize)
        .ok_or_else(|| Error::Env(format!("previous transaction {id} has no output {vout}")))?;
    Ok((out.amount.into(), out.script.clone()))
}

/// Refuse to sign a legacy input whose stated `amount` or `script` is not what
/// its previous transaction (in `prev`, checked against the txid) says.
pub(crate) fn check_prev_output(prev: &PrevTxs, txid: &[u8; 32], vout: u32, amount: u64, script: &[u8]) -> Result<()> {
    let (real, real_script) = prev_output(prev, txid, vout)?;
    let id = txid_hex(txid);
    if real != amount {
        return Err(Error::Env(format!("input {id}:{vout} is said to hold {amount} satoshi but its transaction gives it {real}: refusing to sign")));
    }
    if real_script != script {
        return Err(Error::Env(format!("input {id}:{vout} is not locked to the key signing it: refusing to sign")));
    }
    Ok(())
}

/// Ask the node `rpc` for the previous transactions `txids`
/// (`getrawtransaction`). Every one must be had: a legacy input is not signed
/// on an amount the node merely claims.
#[cfg(not(target_arch = "wasm32"))]
pub fn fetch_prev_txs(rpc: &str, txids: &[String]) -> Result<PrevTxs> {
    let mut out = PrevTxs::new();
    for txid in txids {
        let raw = crate::rpc::call(rpc, "getrawtransaction", serde_json::json!([txid]))?;
        out.insert(txid.clone(), raw_tx_reply(txid, &raw)?);
    }
    Ok(out)
}

/// [`fetch_prev_txs`] over `rpc::call_async` (native and browser).
pub async fn fetch_prev_txs_async(url: &str, txids: &[String]) -> Result<PrevTxs> {
    let mut out = PrevTxs::new();
    for txid in txids {
        let raw = crate::rpc::call_async(url, "getrawtransaction", serde_json::json!([txid])).await?;
        out.insert(txid.clone(), raw_tx_reply(txid, &raw)?);
    }
    Ok(out)
}

fn raw_tx_reply(txid: &str, raw: &serde_json::Value) -> Result<Vec<u8>> {
    raw.as_str()
        .and_then(unhex)
        .ok_or_else(|| Error::Env(format!("getrawtransaction {txid}: no raw transaction in the reply")))
}

/// Reduce (account_il + child_tweak) mod n into a 32-byte tweak — the total
/// derivation from the wallet root to an input's key (Go `finalIL`).
fn combine_tweak(account_il: &BigInt, child_tweak: &[u8; 32]) -> [u8; 32] {
    let child = BigInt::from_bytes_be(Sign::Plus, child_tweak);
    let sum = ((account_il + child) % secp_n() + secp_n()) % secp_n();
    pad32(&sum.to_bytes_be().1)
}

/// Discover UTXOs, select inputs, build change/fee, and DKLs-sign a full Bitcoin
/// transaction to `recipient` for `want_sats` (Go `wlttx` bitcoin send path).
/// Each input is signed under its own HD-derived key (m/chain/index below the
/// account xpub) with the combined wallet-root tweak; TssSigner self-verifies
/// every signature. `fee_rate_sat_vb` is the pinned rate (or a caller default).
/// Returns the raw signed transaction bytes.
/// Native auto-input path: discover the account's UTXOs via modchain, then hand
/// off to the offline core. The browser drives the same core over call_async
/// (see [`build_and_sign_from_utxos`]).
#[allow(clippy::too_many_arguments)]
#[cfg(not(target_arch = "wasm32"))]
pub fn build_and_sign_auto(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    rpc: &str,
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
) -> Result<Vec<u8>> {
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    let xpub = acct.xpub()?;
    let all = list_utxos(rpc, &xpub)?;
    build_and_sign_controlled_rpc(env, account_id, unlock, chain_id, recipient, want_sats, fee_rate_sat_vb, rpc, &all, &CoinControl::default())
}

/// Offline core of the auto-input send: given the account's discovered UTXOs
/// `all`, select inputs, add change/fee, derive each input's HD key, DKLs-sign
/// (TssSigner self-verifies), and return the raw signed tx. NO RPC — the browser
/// fetches `all` via `modchain_assets`/`call_async` and calls this, so native
/// and wasm share one Bitcoin builder. `fee_rate_sat_vb` is the pinned rate.
/// Legacy inputs are refused here (see [`sign_planned`]): coins from a node go
/// through [`build_and_sign_controlled_async`] / [`build_and_sign_controlled_rpc`].
/// It is [`plan_transfer`] followed by [`sign_planned`]; a caller that wants
/// to show the transaction before it is signed runs the two itself.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_from_utxos(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
    all: &[DiscoveredUtxo],
) -> Result<Vec<u8>> {
    build_and_sign_controlled(env, account_id, unlock, chain_id, recipient, want_sats, fee_rate_sat_vb, all, &CoinControl::default())
}

/// [`build_and_sign_from_utxos`] with the caller's coin control applied.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_controlled(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
) -> Result<Vec<u8>> {
    let (inputs, outputs) = plan_controlled(env, account_id, chain_id, recipient, want_sats, fee_rate_sat_vb, all, control)?;
    sign_planned(env, account_id, unlock, chain_id, &inputs, &outputs, None)
}

/// [`build_and_sign_controlled`] for coins listed by the node `rpc`: the
/// previous transactions of the legacy inputs chosen are fetched from it, so
/// their amounts are checked rather than taken on the node's word.
#[allow(clippy::too_many_arguments)]
#[cfg(not(target_arch = "wasm32"))]
pub fn build_and_sign_controlled_rpc(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
    rpc: &str,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
) -> Result<Vec<u8>> {
    let (inputs, outputs) = plan_controlled(env, account_id, chain_id, recipient, want_sats, fee_rate_sat_vb, all, control)?;
    let prev = fetch_prev_txs(rpc, &legacy_txids(chain_id, &inputs))?;
    sign_planned_with(env, account_id, unlock, chain_id, &inputs, &outputs, None, &prev)
}

/// [`build_and_sign_controlled_rpc`] over `rpc::call_async` (native and
/// browser).
#[allow(clippy::too_many_arguments)]
pub async fn build_and_sign_controlled_async(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
    url: &str,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
) -> Result<Vec<u8>> {
    let (inputs, outputs) = plan_controlled(env, account_id, chain_id, recipient, want_sats, fee_rate_sat_vb, all, control)?;
    let prev = fetch_prev_txs_async(url, &legacy_txids(chain_id, &inputs)).await?;
    sign_planned_with(env, account_id, unlock, chain_id, &inputs, &outputs, None, &prev)
}

/// The inputs and outputs [`plan_transfer`] picks for paying `want_sats` to
/// `recipient`.
#[allow(clippy::too_many_arguments)]
fn plan_controlled(
    env: &Env,
    account_id: &str,
    chain_id: &str,
    recipient: &str,
    want_sats: u64,
    fee_rate_sat_vb: u64,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
) -> Result<(Vec<DiscoveredUtxo>, Vec<(String, u64)>)> {
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    let spend = Spend::Outputs(vec![(recipient.to_owned(), want_sats)]);
    let plan = plan_transfer(&acct, chain_id, None, &spend, fee_rate_sat_vb, all, control)?;
    let inputs: Vec<DiscoveredUtxo> = plan.inputs.iter().map(|i| i.utxo.clone()).collect();
    let outputs: Vec<(String, u64)> = plan.outputs.iter().map(|o| (o.address.clone(), o.amount)).collect();
    Ok((inputs, outputs))
}

/// DKLs-sign a planned transfer: spend exactly `inputs` (each under its own
/// HD-derived key, `m/<chain>/<index>` below the account) into exactly
/// `outputs`, whatever is left over being the fee. Every output must be an
/// address of `chain_id`. Nothing is selected or added here — this is what
/// signs a transaction the user was shown (see [`plan_transfer`]). `memo`
/// becomes a zero-value `OP_RETURN` output after the others.
///
/// A legacy input (see [`amount_unsigned`]) needs its previous transaction to
/// check its amount, which this offline entry point doesn't have: such a
/// transfer is refused here and signed by [`sign_planned_with`].
pub fn sign_planned(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    selected: &[DiscoveredUtxo],
    outputs: &[(String, u64)],
    memo: Option<&str>,
) -> Result<Vec<u8>> {
    sign_planned_with(env, account_id, unlock, chain_id, selected, outputs, memo, &PrevTxs::new())
}

/// [`sign_planned`] with the previous transactions `prev_txs` of its legacy
/// inputs: each such input is signed only once its (txid-checked) previous
/// transaction shows the output holding exactly the stated amount, locked to
/// the key that signs it. Segwit and Bitcoin Cash inputs, whose signatures
/// commit to the amount, need none.
#[allow(clippy::too_many_arguments)]
pub fn sign_planned_with(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    chain_id: &str,
    selected: &[DiscoveredUtxo],
    outputs: &[(String, u64)],
    memo: Option<&str>,
    prev_txs: &PrevTxs,
) -> Result<Vec<u8>> {
    if chain_id == crate::zcash::CHAIN_ID {
        return Err(Error::Env("a Zcash transfer is signed with its branch id and expiry height (sign_planned_zcash)".into()));
    }
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "bitcoin" {
        return Err(Error::Env("account is not bitcoin".into()));
    }
    if selected.is_empty() || outputs.is_empty() {
        return Err(Error::Env("a transfer needs at least one input and one output".into()));
    }
    let (default_script, _) = hd_address_kind(chain_id)?;
    let plans = input_plans(&acct, selected, default_script)?;
    for p in &plans {
        if amount_unsigned(chain_id, &p.scheme) {
            check_prev_output(prev_txs, &p.txid, p.vout, p.amount, &p.prev_script)?;
        }
    }

    // bitcoin-cash requires SIGHASH_FORKID.
    let sighash: u32 = if chain_id == "bitcoin-cash" { 0x41 } else { 0 };

    // Build the signers (self-verifying) and their prev scripts.
    let signers = input_signers(env, &acct, unlock, &plans)?;

    // 4. Assemble the tx.
    let mut tx = BtcTx { version: 2, locktime: 0, ..BtcTx::default() };
    for p in &plans {
        tx.inputs.push(BtcTxInput {
            txid: p.txid,
            vout: p.vout,
            script: Vec::new(),
            sequence: 0xffff_fffd, // RBF
            witnesses: Vec::new(),
        });
    }
    // Every output must be an address of the chain being spent (not merely a
    // parseable Bitcoin-family address).
    for (address, sats) in outputs {
        add_chain_output(&mut tx, chain_id, address, *sats)?;
    }
    if let Some(memo) = memo {
        add_memo_output(&mut tx, memo)?;
    }

    // 5. Sign every input under its own key + scheme.
    let signs: Vec<BtcTxSign> = plans
        .iter()
        .zip(&signers)
        .map(|(p, signer)| {
            let mut s = BtcTxSign::new(signer, &p.scheme).amount(p.amount).prev_script(p.prev_script.clone());
            s.sighash = sighash;
            s
        })
        .collect();
    tx.sign(&signs).map_err(|e| sign_failed(&signers, e))?;
    Ok(tx.to_bytes())
}

/// An input about to be signed: the output it spends and the key it is
/// locked to, with the wallet-root tweak of that key.
struct InputPlan {
    txid: [u8; 32],
    vout: u32,
    amount: u64,
    scheme: String,
    child_pub: [u8; 33],
    tweak: [u8; 32],
    /// The script of the output it spends.
    prev_script: Vec<u8>,
}

/// Derive each of `selected`'s keys (`m/<chain>/<index>` below the account)
/// and its combined tweak; an input without a script kind is `default_script`.
fn input_plans(acct: &crate::models::account::Account, selected: &[DiscoveredUtxo], default_script: &str) -> Result<Vec<InputPlan>> {
    if acct.is_single_key() {
        return single_key_input_plans(acct, selected, default_script);
    }
    let (account_pub, account_cc) = account_keys(acct)?;
    let account_il = {
        let s = acct.il.as_str().unwrap_or("0");
        BigInt::parse_bytes(s.as_bytes(), 10).unwrap_or_else(|| BigInt::from(0))
    };
    selected
        .iter()
        .map(|u| {
            let (txid, vout) = parse_txo_ref(&u.txo)?;
            let (chain, index) = u.hd_path()?;
            let (child_pub, child_tweak) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[chain, index])
                .map_err(|e| Error::Env(e.to_string()))?;
            let scheme = if u.script.is_empty() { default_script.to_owned() } else { u.script.clone() };
            let prev_script = outscript::script::Script::new(
                SecpPublicKey::from_sec1(&child_pub).map_err(|e| Error::Env(format!("{e:?}")))?,
            )
            .out(&scheme)
            .map_err(oserr)?
            .bytes()
            .to_vec();
            let tweak = combine_tweak(&account_il, &child_tweak);
            Ok(InputPlan { txid, vout, amount: u.amount_sats, scheme, child_pub, tweak, prev_script })
        })
        .collect()
}

/// [`input_plans`] for a single-key account: every input is the key itself
/// (path `m`, no child tweak), locked with its own script kind (`p2wpkh`,
/// `p2sh:p2wpkh`, `p2pkh`; `default_script` when it names none).
fn single_key_input_plans(acct: &crate::models::account::Account, selected: &[DiscoveredUtxo], default_script: &str) -> Result<Vec<InputPlan>> {
    let pubkey = single_key_pubkey(acct)?;
    let tweak = il_to_tweak(&acct.il)?;
    let key = SecpPublicKey::from_sec1(&pubkey).map_err(|e| Error::Env(format!("{e:?}")))?;
    selected
        .iter()
        .map(|u| {
            if !(u.path.is_empty() || u.path == SINGLE_KEY_PATH) {
                return Err(Error::Env(format!("{}: path {:?} — this account is a single key, its coins are at \"m\"", u.txo, u.path)));
            }
            let (txid, vout) = parse_txo_ref(&u.txo)?;
            let scheme = canonical_script(if u.script.is_empty() { default_script } else { u.script.as_str() }).to_owned();
            if !matches!(scheme.as_str(), "p2wpkh" | "p2sh:p2wpkh" | "p2pkh") {
                return Err(Error::Env(format!("{}: a single key spends p2wpkh, p2sh:p2wpkh or p2pkh, not {scheme}", u.txo)));
            }
            let prev_script = outscript::script::Script::new(key.clone()).out(&scheme).map_err(oserr)?.bytes().to_vec();
            Ok(InputPlan { txid, vout, amount: u.amount_sats, scheme, child_pub: pubkey, tweak, prev_script })
        })
        .collect()
}

/// One self-verifying threshold signer per input, each under its own key.
fn input_signers<'a>(
    env: &'a Env,
    acct: &crate::models::account::Account,
    unlock: &'a [(String, String)],
    plans: &[InputPlan],
) -> Result<Vec<TssSigner<'a>>> {
    plans
        .iter()
        .map(|p| {
            let pubkey = SecpPublicKey::from_sec1(&p.child_pub)
                .map_err(|e| Error::Env(format!("bad child pubkey: {e:?}")))?;
            let wid = acct.wallet.clone();
            let kpath = acct.path.clone(); // mnemonic wallets derive the account node here
            let tweak = p.tweak;
            Ok(TssSigner {
                pubkey,
                last_error: RefCell::new(None),
                sign_digest: Box::new(move |digest: &[u8; 32]| {
                    let (r, s, v) = crate::models::wallet::dkls_sign_digest_at(env, &wid, unlock, &kpath, &tweak, digest)
                        .map_err(|e| e.to_string())?;
                    let (s, _) = normalize_low_s(s, v);
                    Ok((r, s))
                }),
            })
        })
        .collect()
}

/// [`sign_planned`] for Zcash: spend exactly `selected` (transparent P2PKH
/// outputs of the account) into exactly `outputs` (`t1…`/`t3…` addresses)
/// and the `memo`, as a v5 transaction for the upgrade and expiry `params`
/// name (read from the node when the transfer was prepared). Returns the raw
/// transaction and its id (display order).
pub fn sign_planned_zcash(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    selected: &[DiscoveredUtxo],
    outputs: &[(String, u64)],
    memo: Option<&str>,
    params: crate::zcash::ZcashParams,
) -> Result<(Vec<u8>, [u8; 32])> {
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "bitcoin" {
        return Err(Error::Env("account is not bitcoin".into()));
    }
    if selected.is_empty() || outputs.is_empty() {
        return Err(Error::Env("a transfer needs at least one input and one output".into()));
    }
    let plans = input_plans(&acct, selected, "p2pkh")?;
    if let Some(p) = plans.iter().find(|p| p.scheme != "p2pkh") {
        return Err(Error::Env(format!("a Zcash input is P2PKH, not {}", p.scheme)));
    }
    let signers = input_signers(env, &acct, unlock, &plans)?;
    let mut outs: Vec<(Vec<u8>, u64)> = outputs
        .iter()
        .map(|(address, amount)| Ok((crate::zcash::output_script(address)?, *amount)))
        .collect::<Result<_>>()?;
    if let Some(memo) = memo {
        outs.push((memo_script(memo)?, 0));
    }
    let inputs: Vec<crate::zcash::SpendInput> = plans
        .iter()
        .map(|p| crate::zcash::SpendInput { txid: p.txid, vout: p.vout, amount: p.amount, pubkey: p.child_pub })
        .collect();
    crate::zcash::sign_v5(params, &inputs, &outs, |index, digest| {
        signers[index]
            .sign_ecdsa_der(digest)
            .map(|der| der.as_bytes().to_vec())
            .map_err(|_| sign_failed(&signers, outscript::Error::Signer))
    })
}

/// [`build_and_sign_controlled`] for Zcash: plan a payment of `want` zatoshi
/// to `recipient` (ZIP-317 fee, change to the next change address) and sign
/// it for `params`. Returns the raw transaction and its id.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_zcash(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    recipient: &str,
    want: u64,
    all: &[DiscoveredUtxo],
    control: &CoinControl,
    params: crate::zcash::ZcashParams,
) -> Result<(Vec<u8>, [u8; 32])> {
    let (inputs, outputs) = plan_controlled(env, account_id, crate::zcash::CHAIN_ID, recipient, want, 0, all, control)?;
    sign_planned_zcash(env, account_id, unlock, &inputs, &outputs, None, params)
}

/// Sign a caller-provided raw Bitcoin transaction (Go `SignRawBitcoinTx`, behind
/// mpurse_signRawTransaction): parse it, fetch the account's UTXOs to resolve
/// each input's derivation path + amount + script, sign every input under its
/// own derived key, and return the signed raw bytes. Every input must be a UTXO
/// owned by `account_id`.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_raw_tx(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    rpc: &str,
    chain_id: &str,
    raw_tx: &[u8],
) -> Result<Vec<u8>> {
    use base64::Engine;
    if chain_id == crate::zcash::CHAIN_ID {
        return Err(Error::Env("signing a raw Zcash transaction is not supported".into()));
    }
    let mut btx = BtcTx::from_bytes(raw_tx).map_err(oserr)?;
    if btx.inputs.is_empty() {
        return Err(Error::Env("tx has no inputs".into()));
    }
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "bitcoin" {
        return Err(Error::Env("account is not bitcoin".into()));
    }
    let account_pub: [u8; 33] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&acct.pubkey).map_err(|e| Error::Env(format!("bad account pubkey: {e}")))?
        .try_into().map_err(|_| Error::Env("account pubkey not 33 bytes".into()))?;
    let account_cc: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&acct.chaincode).map_err(|e| Error::Env(format!("bad chaincode: {e}")))?
        .try_into().map_err(|_| Error::Env("chaincode not 32 bytes".into()))?;
    let account_il = BigInt::parse_bytes(acct.il.as_str().unwrap_or("0").as_bytes(), 10).unwrap_or_else(|| BigInt::from(0));
    let wallet_id = acct.wallet.clone();
    let key_path = acct.path.clone(); // mnemonic wallets derive the account node here

    // UTXO set → txo ref → derivation/amount/script.
    let xpub = build_xpub(&account_pub, &account_cc);
    let utxos = list_utxos(rpc, &xpub)?;
    let owned: std::collections::HashMap<String, &DiscoveredUtxo> = utxos.iter().map(|u| (u.txo.clone(), u)).collect();
    let sighash: u32 = if chain_id == "bitcoin-cash" { 0x41 } else { 0 };

    struct Plan {
        child_pub: [u8; 33],
        tweak: [u8; 32],
        amount: u64,
        scheme: String,
        prev_script: Vec<u8>,
    }
    let mut plans = Vec::with_capacity(btx.inputs.len());
    for inp in &btx.inputs {
        let txid_hex: String = inp.txid.iter().map(|b| format!("{b:02x}")).collect();
        let reference = format!("{txid_hex}:{}", inp.vout);
        let u = owned.get(&reference).ok_or_else(|| Error::Env(format!("input {reference} is not owned by this account")))?;
        let (chain, index) = u.hd_path()?;
        let (child_pub, child_tweak) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[chain, index])
            .map_err(|e| Error::Env(e.to_string()))?;
        let scheme = if u.script.is_empty() { "p2wpkh".to_owned() } else { u.script.clone() };
        let prev_script = outscript::script::Script::new(SecpPublicKey::from_sec1(&child_pub).map_err(|e| Error::Env(format!("{e:?}")))?)
            .out(&scheme).map_err(oserr)?.bytes().to_vec();
        plans.push(Plan { child_pub, tweak: combine_tweak(&account_il, &child_tweak), amount: u.amount_sats, scheme, prev_script });
    }

    // The node's amounts are not taken on its word for a legacy input, whose
    // signature does not commit to it: check each against its previous tx.
    let mut legacy: Vec<String> = Vec::new();
    for (inp, p) in btx.inputs.iter().zip(&plans) {
        let id = txid_hex(&inp.txid);
        if amount_unsigned(chain_id, &p.scheme) && !legacy.contains(&id) {
            legacy.push(id);
        }
    }
    let prev = fetch_prev_txs(rpc, &legacy)?;
    for (inp, p) in btx.inputs.iter().zip(&plans) {
        if amount_unsigned(chain_id, &p.scheme) {
            check_prev_output(&prev, &inp.txid, inp.vout, p.amount, &p.prev_script)?;
        }
    }

    let signers: Vec<TssSigner> = plans
        .iter()
        .map(|p| {
            let pubkey = SecpPublicKey::from_sec1(&p.child_pub).map_err(|e| Error::Env(format!("bad child pubkey: {e:?}")))?;
            let wid = wallet_id.clone();
            let kpath = key_path.clone();
            let tweak = p.tweak;
            Ok(TssSigner {
                pubkey,
                last_error: RefCell::new(None),
                sign_digest: Box::new(move |digest: &[u8; 32]| {
                    let (r, s, v) = crate::models::wallet::dkls_sign_digest_at(env, &wid, unlock, &kpath, &tweak, digest).map_err(|e| e.to_string())?;
                    let (s, _) = normalize_low_s(s, v);
                    Ok((r, s))
                }),
            })
        })
        .collect::<Result<_>>()?;

    let signs: Vec<BtcTxSign> = plans
        .iter()
        .zip(&signers)
        .map(|(p, signer)| {
            let mut s = BtcTxSign::new(signer, &p.scheme).amount(p.amount).prev_script(p.prev_script.clone());
            s.sighash = sighash;
            s
        })
        .collect();
    btx.sign(&signs).map_err(|e| sign_failed(&signers, e))?;
    Ok(btx.to_bytes())
}

fn il_to_tweak(il: &serde_json::Value) -> Result<[u8; 32]> {
    // Null/absent IL = null derivation: the account IS the group key, so the
    // tweak is zero (child at tweak 0 == the group key).
    let Some(dec) = il.as_str() else { return Ok([0u8; 32]) };
    let n = BigInt::parse_bytes(dec.as_bytes(), 10).ok_or_else(|| Error::Env("bad IL".into()))?;
    Ok(pad32(&n.to_bytes_be().1))
}

fn pad32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = b.len().min(32);
    out[32 - n..].copy_from_slice(&b[b.len() - n..]);
    out
}

fn secp_n() -> BigInt {
    BigInt::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).unwrap()
}

fn normalize_low_s(s: Vec<u8>, v: u8) -> (Vec<u8>, u8) {
    let n = secp_n();
    let half = &n >> 1;
    let sv = BigInt::from_bytes_be(Sign::Plus, &s);
    if sv > half {
        (pad32(&(&n - &sv).to_bytes_be().1).to_vec(), v ^ 1)
    } else {
        (s, v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{account, wallet};
    use crate::sign::KeyDescription;
    use crate::Env;
    use base64::Engine;

    fn pw(p: &str) -> KeyDescription {
        KeyDescription { kind: "Password".into(), key: p.into(), id: String::new() }
    }

    /// A transaction paying `outputs` (`(amount, scriptPubKey)`), and its txid.
    fn prev_tx(outputs: &[(u64, Vec<u8>)]) -> (Vec<u8>, [u8; 32]) {
        let mut tx = BtcTx { version: 1, ..BtcTx::default() };
        tx.inputs.push(BtcTxInput { txid: [0x99; 32], vout: 0, script: vec![0x51], sequence: 0xffff_ffff, witnesses: Vec::new() });
        for (n, (amount, script)) in outputs.iter().enumerate() {
            tx.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(*amount), n, script: script.clone() });
        }
        (tx.to_bytes(), tx.hash())
    }

    #[test]
    fn a_previous_output_is_read_only_from_the_transaction_with_that_txid() {
        let (raw, txid) = prev_tx(&[(1_000, vec![0x51]), (70_000, vec![0x52])]);
        let prev = PrevTxs::from([(txid_hex(&txid), raw.clone())]);
        assert_eq!(prev_output(&prev, &txid, 1).unwrap(), (70_000, vec![0x52]));
        assert!(prev_output(&prev, &txid, 2).is_err());
        check_prev_output(&prev, &txid, 1, 70_000, &[0x52]).unwrap();
        // An under-stated amount (the rest would go to the miners), another
        // script, a missing or a substituted transaction: all refused.
        assert!(check_prev_output(&prev, &txid, 1, 60_000, &[0x52]).unwrap_err().to_string().contains("refusing"));
        assert!(check_prev_output(&prev, &txid, 1, 70_000, &[0x51]).is_err());
        assert!(check_prev_output(&PrevTxs::new(), &txid, 1, 70_000, &[0x52]).is_err());
        let (forged, _) = prev_tx(&[(1_000, vec![0x51]), (60_000, vec![0x52])]);
        let substituted = PrevTxs::from([(txid_hex(&txid), forged)]);
        assert!(prev_output(&substituted, &txid, 1).unwrap_err().to_string().contains("another transaction"));
        // Read back from JSON as a node or host writes it.
        let json = prev_txs_to_json(&prev);
        assert_eq!(prev_txs_from_json(Some(&json)).unwrap(), prev);
        assert!(prev_txs_from_json(Some(&serde_json::json!({ "aa": "zz" }))).is_err());
        assert!(prev_txs_from_json(None).unwrap().is_empty());

        // Only inputs whose signature doesn't commit to the amount need one.
        assert!(amount_unsigned("dogecoin", "p2pkh") && amount_unsigned("bitcoin", "p2pkh") && amount_unsigned("bitcoin", "p2pukh"));
        assert!(!amount_unsigned("bitcoin-cash", "p2pkh") && !amount_unsigned("bitcoin", "p2wpkh") && !amount_unsigned("litecoin", "p2sh:p2wpkh"));
        let coins = [coin(1, 5, "m/0/0", 1), coin(1, 5, "m/0/1", 1), coin(2, 5, "m/0/2", 1)];
        let mut legacy = coins.clone();
        legacy.iter_mut().for_each(|u| u.script = String::new());
        assert_eq!(legacy_txids("dogecoin", &legacy), vec!["01".repeat(32), "02".repeat(32)]);
        assert!(legacy_txids("bitcoin-cash", &legacy).is_empty());
        assert!(legacy_txids("dogecoin", &coins).is_empty()); // p2wpkh coins
    }

    #[test]
    fn btc_transfer_signs_and_self_verifies() {
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();

        // The UTXO we spend pays to the account's own P2PKH scriptPubKey.
        let pub_bytes =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&a.pubkey).unwrap();
        let h160 = outscript::hash::hash160(&pub_bytes);
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&h160);
        script.extend_from_slice(&[0x88, 0xac]);

        let (prev_raw, txid) = prev_tx(&[(5_000, vec![0x51]), (100_000, script.clone())]);
        let prev = PrevTxs::from([(txid_hex(&txid), prev_raw)]);
        let utxos = vec![Utxo { txid, vout: 1, amount: 100_000, script_pubkey: script.clone() }];
        let outputs = vec![(a.address.clone(), 90_000u64)]; // to self, 10k fee

        let unlock: Vec<(String, String)> = vec![
            (w.keys[0].id.clone(), "passwordone".to_string()),
            (w.keys[1].id.clone(), "passwordtwo".to_string()),
            (w.keys[2].id.clone(), "passwordthree".to_string()),
        ];

        // A legacy input is not signed on its stated amount alone, nor on an
        // amount its previous transaction doesn't give it.
        let err = sign_transfer(&env, &a.id, &unlock, &utxos, &outputs).unwrap_err().to_string();
        assert!(err.contains("previous transaction"), "{err}");
        let short = vec![Utxo { txid, vout: 1, amount: 60_000, script_pubkey: script.clone() }];
        let err = sign_transfer_with_prev(&env, &a.id, &unlock, None, &short, &[(a.address.clone(), 50_000)], &prev).unwrap_err().to_string();
        assert!(err.contains("refusing to sign"), "{err}");
        let other = vec![Utxo { txid, vout: 0, amount: 5_000, script_pubkey: script.clone() }];
        assert!(sign_transfer_with_prev(&env, &a.id, &unlock, None, &other, &[(a.address.clone(), 1_000)], &prev).is_err());

        // If the DKLs signature didn't verify as valid ECDSA under the derived
        // key, the signer errors and sign_transfer fails.
        let raw = sign_transfer_with_prev(&env, &a.id, &unlock, None, &utxos, &outputs, &prev).expect("sign+self-verify");
        assert!(!raw.is_empty());

        let parsed = BtcTx::from_bytes(&raw).expect("valid tx");
        assert_eq!(parsed.inputs.len(), 1);
        assert!(!parsed.inputs[0].script.is_empty(), "input scriptSig populated");
    }

    #[test]
    fn btc_transfer_p2wpkh_self_spend_signs() {
        // A UTXO with an EMPTY prevout script is a self-spend of the account's
        // own coins: sign_transfer derives the account's P2WPKH scriptPubKey from
        // its key (the offline path the browser drives with only txid/vout/amount).
        // The signed input carries a SegWit witness, not a scriptSig.
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();

        let utxos = vec![Utxo { txid: [0x22; 32], vout: 0, amount: 100_000, script_pubkey: Vec::new() }];
        let outputs = vec![(a.address.clone(), 90_000u64)]; // to self, 10k fee
        let unlock: Vec<(String, String)> = vec![
            (w.keys[0].id.clone(), "passwordone".to_string()),
            (w.keys[1].id.clone(), "passwordtwo".to_string()),
            (w.keys[2].id.clone(), "passwordthree".to_string()),
        ];

        let raw = sign_transfer(&env, &a.id, &unlock, &utxos, &outputs).expect("p2wpkh sign+self-verify");
        let parsed = BtcTx::from_bytes(&raw).expect("valid tx");
        assert_eq!(parsed.inputs.len(), 1);
        assert!(parsed.inputs[0].script.is_empty(), "p2wpkh input has empty scriptSig");
        assert!(!parsed.inputs[0].witnesses.is_empty(), "p2wpkh input carries a witness");
    }

    /// One-shot mock serving a single JSON-RPC result.
    fn mock_rpc(result_json: &str) -> String {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);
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

    #[test]
    fn btc_auto_build_signs_all_inputs_and_self_verifies() {
        // Full auto-input path: discover UTXOs at their HD paths, select, build
        // change, and sign each input under its own derived key. Each TssSigner
        // self-verifies, so success proves the per-input combined-tweak signing.
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        crate::models::network::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();

        // Two UTXOs on different HD paths (receive m/0/0 and change m/1/2), so
        // both the multi-path key derivation and change-index logic are used.
        let rpc = mock_rpc(
            r#"{"assets":[{"asset":"NATIVE","txo":[
                {"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"0.00080000","path":"m/0/0","script":"p2wpkh"},
                {"txo":"2222222222222222222222222222222222222222222222222222222222222222:1","amt":"0.00050000","path":"m/1/2","script":"p2wpkh"}
            ]}]}"#,
        );

        let unlock: Vec<(String, String)> = vec![
            (w.keys[0].id.clone(), "passwordone".to_string()),
            (w.keys[1].id.clone(), "passwordtwo".to_string()),
            (w.keys[2].id.clone(), "passwordthree".to_string()),
        ];

        // Send 0.001 BTC to the account's own address; forces both UTXOs in.
        let raw = build_and_sign_auto(&env, &a.id, &unlock, &rpc, "bitcoin", &a.address, 100_000, 5)
            .expect("auto build + sign + self-verify");
        assert!(!raw.is_empty());

        let parsed = BtcTx::from_bytes(&raw).expect("valid tx");
        assert_eq!(parsed.inputs.len(), 2, "both UTXOs selected");
        // recipient + change outputs.
        assert_eq!(parsed.outputs.len(), 2, "recipient + change");
        // Every input got a witness (p2wpkh) — signed successfully.
        assert!(parsed.inputs.iter().all(|i| !i.witnesses.is_empty()), "witnesses populated");
    }

    /// A valid compressed pubkey to encode addresses of every chain from.
    fn any_pubkey() -> [u8; 33] {
        crate::hdderive::derive_pubkey_for_path(&[7u8; 64], "secp256k1", "m/44'/0'/0'/0/0")
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn outputs_must_be_addresses_of_the_chain_being_spent() {
        // (chain id, an address of that chain) for every supported chain, in
        // each address format the wallet hands out, plus a testnet address.
        let pk = any_pubkey();
        let own: Vec<(&str, String)> = vec![
            ("bitcoin", address_for(&pk, "p2wpkh", "bitcoin").unwrap()),
            ("bitcoin", address_for(&pk, "p2sh:p2wpkh", "bitcoin").unwrap()),
            ("bitcoin", address_for(&pk, "p2pkh", "bitcoin").unwrap()),
            ("litecoin", address_for(&pk, "p2wpkh", "litecoin").unwrap()),
            ("litecoin", address_for(&pk, "p2pkh", "litecoin").unwrap()),
            ("monacoin", address_for(&pk, "p2wpkh", "monacoin").unwrap()),
            ("dogecoin", address_for(&pk, "p2pkh", "dogecoin").unwrap()),
            ("bitcoin-cash", address_for(&pk, "p2pkh", "bitcoincash").unwrap()),
            ("zcash", address_for(&pk, "p2pkh", "zcash").unwrap()),
        ];
        for (chain, addr) in &own {
            let mut tx = BtcTx::default();
            add_chain_output(&mut tx, chain, addr, 1000).unwrap_or_else(|e| panic!("{chain} {addr}: {e}"));
            // The HD address the wallet derives for a chain is always spendable to.
            let hd = hd_address(&pk, chain).unwrap();
            add_chain_output(&mut tx, chain, &hd, 1000).unwrap_or_else(|e| panic!("{chain} {hd}: {e}"));
            assert_eq!(tx.outputs.len(), 2);
        }
        // An address of another chain is refused, whatever its script type.
        // (bitcoin-cash legitimately shares Bitcoin's legacy base58 addresses.)
        for (chain, _) in &own {
            for (other, addr) in &own {
                let shared_legacy = *chain == "bitcoin-cash" && *other == "bitcoin" && !addr.starts_with("bc1");
                if chain == other || shared_legacy {
                    continue;
                }
                let mut tx = BtcTx::default();
                assert!(add_chain_output(&mut tx, chain, addr, 1000).is_err(), "{chain} send accepted {other} address {addr}");
                assert!(tx.outputs.is_empty());
            }
        }
        let testnet = address_for(&pk, "p2wpkh", "bitcoin-testnet").unwrap();
        assert!(testnet.starts_with("tb1"));
        for chain in ["bitcoin", "litecoin", "monacoin", "dogecoin", "bitcoin-cash", "zcash"] {
            assert!(add_chain_output(&mut BtcTx::default(), chain, &testnet, 1000).is_err(), "{chain} accepted {testnet}");
        }
        // No silent fallback to auto-detection for a chain we don't know.
        let btc = &own[0].1;
        assert!(add_chain_output(&mut BtcTx::default(), "bitcoin-testnet", btc, 1000).is_err());
        assert!(add_chain_output(&mut BtcTx::default(), "", btc, 1000).is_err());
    }

    #[test]
    fn btc_send_refuses_another_chains_recipient() {
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let unlock: Vec<(String, String)> = vec![
            (w.keys[0].id.clone(), "passwordone".to_string()),
            (w.keys[1].id.clone(), "passwordtwo".to_string()),
            (w.keys[2].id.clone(), "passwordthree".to_string()),
        ];
        let all = vec![DiscoveredUtxo {
            txo: format!("{}:0", "11".repeat(32)),
            amount_sats: 100_000,
            height: 1,
            path: "m/0/0".into(),
            script: "p2wpkh".into(),
        }];
        let ltc = address_for(&any_pubkey(), "p2wpkh", "litecoin").unwrap();
        assert!(ltc.starts_with("ltc1"));

        // Auto-input path: an LTC address on a BTC send (and a BTC one on LTC).
        let err = build_and_sign_from_utxos(&env, &a.id, &unlock, "bitcoin", &ltc, 50_000, 5, &all).unwrap_err();
        assert!(err.to_string().contains("invalid bitcoin address"), "{err}");
        assert!(build_and_sign_from_utxos(&env, &a.id, &unlock, "litecoin", &a.address, 50_000, 5, &all).is_err());
        build_and_sign_from_utxos(&env, &a.id, &unlock, "bitcoin", &a.address, 50_000, 5, &all).expect("own-chain send");

        // Explicit-UTXO path with a chain.
        let utxos = vec![Utxo { txid: [0x22; 32], vout: 0, amount: 100_000, script_pubkey: Vec::new() }];
        assert!(sign_transfer_on_chain(&env, &a.id, &unlock, "bitcoin", &utxos, &[(ltc.clone(), 90_000)]).is_err());
        assert!(sign_transfer_on_chain(&env, &a.id, &unlock, "nonsense", &utxos, &[(a.address.clone(), 90_000)]).is_err());
        sign_transfer_on_chain(&env, &a.id, &unlock, "bitcoin", &utxos, &[(a.address.clone(), 90_000)]).expect("own-chain send");
    }

    #[test]
    fn node_supplied_hd_indexes_are_bounded() {
        let j = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        // lastI: absent/null = unused chain; otherwise an integer in -1..=MAX.
        assert_eq!(parse_last_index(&j("{}")).unwrap(), -1);
        assert_eq!(parse_last_index(&j(r#"{"lastI":null}"#)).unwrap(), -1);
        assert_eq!(parse_last_index(&j(r#"{"lastI":-1}"#)).unwrap(), -1);
        assert_eq!(parse_last_index(&j(r#"{"lastI":4}"#)).unwrap(), 4);
        assert_eq!(parse_last_index(&j(r#"{"lastI":100000}"#)).unwrap(), 100_000);
        for bad in ["100001", "3000000000", "-2", "18446744073709551615", "1.5", "\"7\"", "[1]"] {
            assert!(parse_last_index(&j(&format!(r#"{{"lastI":{bad}}}"#))).is_err(), "lastI {bad}");
        }

        // UTXO paths: m/<0|1>/<index ≤ MAX>, nothing else.
        assert_eq!(parse_hd_path("m/0/0").unwrap(), (0, 0));
        assert_eq!(parse_hd_path("m/1/100000").unwrap(), (1, 100_000));
        for bad in [
            "m/1/100001", "m/1/2000000000", "m/1/4294967296", "m/2/0", "m/2147483648/0", "m/0'/0", "m/0/0'",
            "m/0", "m/0/0/0", "0/0", "m//0", "m/0/", "m/0/+1", "m/0/ 1", "m/0/-1", "M/0/0", "m/0/é", "",
        ] {
            assert!(parse_hd_path(bad).is_err(), "path {bad:?}");
        }

        // A hostile path fails the whole modchain_assets reply rather than
        // steering key derivation or the change index.
        let assets = |path: &str| {
            j(&format!(r#"{{"assets":[{{"asset":"NATIVE","txo":[{{"txo":"aa:0","amt":"0.001","path":"{path}","script":"p2wpkh"}}]}}]}}"#))
        };
        assert_eq!(parse_native_utxos(&assets("m/1/7")).unwrap()[0].hd_path().unwrap(), (1, 7));
        assert!(parse_native_utxos(&assets("m/1/2000000000")).is_err());
        assert!(parse_native_utxos(&assets("m/5/1")).is_err());
        // No path at all (single-address lookup) is still the account's m/0/0.
        let no_path = parse_native_utxos(&assets("")).unwrap();
        assert_eq!(no_path[0].hd_path().unwrap(), (0, 0));

        // A hand-built UTXO with a bad path never moves the change index, and
        // the accessors don't hand its numbers out.
        let utxo = |path: &str| DiscoveredUtxo { txo: "aa:0".into(), amount_sats: 1, height: 0, path: path.into(), script: String::new() };
        assert_eq!(next_change_index(&[utxo("m/1/2"), utxo("m/0/9")]), 3);
        assert_eq!(next_change_index(&[utxo("m/1/2"), utxo("m/1/2000000000"), utxo("m/1/4294967295")]), 3);
        assert_eq!(next_change_index(&[]), 0);
        let hostile = utxo("m/1/2000000000");
        assert!(hostile.hd_path().is_err());
        assert_eq!((hostile.chain(), hostile.child_index()), (0, 0));
    }

    #[test]
    fn scan_and_next_address_refuse_an_absurd_last_index() {
        let pk = any_pubkey();
        let cc = [9u8; 32];
        // Would otherwise loop over three billion derivations.
        let rpc = mock_rpc(r#"{"lastI":3000000000}"#);
        assert!(scan_chain(&rpc, "xpub", &pk, &cc, "bitcoin", false).is_err());
        let rpc = mock_rpc(r#"{"lastI":3000000000}"#);
        assert!(next_address(&rpc, "xpub", &pk, &cc, "bitcoin", false).is_err());
        let rpc = mock_rpc(r#"{"lastI":100001}"#);
        assert!(next_address(&rpc, "xpub", &pk, &cc, "bitcoin", true).is_err());
        // In range still works.
        let rpc = mock_rpc(r#"{"lastI":2}"#);
        let (_, index, path) = next_address(&rpc, "xpub", &pk, &cc, "bitcoin", true).unwrap();
        assert_eq!((index, path.as_str()), (3, "m/1/3"));
        let rpc = mock_rpc(r#"{"lastI":1}"#);
        assert_eq!(scan_chain(&rpc, "xpub", &pk, &cc, "bitcoin", false).unwrap().len(), 3);
    }

    #[test]
    fn fee_and_amount_arithmetic_does_not_wrap() {
        let utxo = |sats: u64| DiscoveredUtxo { txo: format!("{}:0", "11".repeat(32)), amount_sats: sats, height: 1, path: "m/0/0".into(), script: "p2wpkh".into() };
        let select_utxos = |all: &[DiscoveredUtxo], want, rate| select_utxos_with(all, want, |ins| transfer_fee("bitcoin", ins, 62, rate));
        // A fee rate whose product with the vsize wraps u64 to something small.
        assert!(transfer_fee("bitcoin", &[utxo(1)], 62, u64::MAX / 2).is_err());
        assert_eq!(transfer_fee("bitcoin", &[utxo(1)], 62, 5).unwrap(), (11 + 62 + 68) * 5);
        assert!(select_utxos(&[utxo(100_000)], 1_000, u64::MAX / 2).is_err());
        // want + fee wrapping past zero must not look affordable.
        assert!(select_utxos(&[utxo(100_000)], u64::MAX - 10, 5).is_err());
        // Node-reported amounts whose sum wraps.
        assert!(select_utxos(&[utxo(u64::MAX - 5), utxo(100)], u64::MAX - 1, 0).is_err());
        // The ordinary case is unchanged.
        let (sel, total) = select_utxos(&[utxo(100_000), utxo(5_000)], 50_000, 5).unwrap();
        assert_eq!((sel.len(), total), (1, 100_000));
        assert_eq!(estimate_vsize(&[], u64::MAX), u64::MAX);
    }

    #[test]
    fn btc_auto_build_insufficient_funds_errors() {
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let rpc = mock_rpc(
            r#"{"assets":[{"asset":"NATIVE","txo":[
                {"txo":"1111111111111111111111111111111111111111111111111111111111111111:0","amt":"0.00001000","path":"m/0/0","script":"p2wpkh"}
            ]}]}"#,
        );
        let unlock: Vec<(String, String)> =
            vec![(w.keys[0].id.clone(), "passwordone".to_string())];
        // Want more than the single tiny UTXO holds.
        let err = build_and_sign_auto(&env, &a.id, &unlock, &rpc, "bitcoin", &a.address, 100_000, 5);
        assert!(err.is_err(), "insufficient funds must error");
    }
    // ── Planning a transfer (coin control) ───────────────────────────────────

    fn plan_account() -> (Env, account::Account, Vec<(String, String)>) {
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let kds = vec![pw("passwordone"), pw("passwordtwo"), pw("passwordthree")];
        let w = wallet::create(&env, "BTC", "secp256k1", &kds).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let unlock = w.keys.iter().zip(["passwordone", "passwordtwo", "passwordthree"]).map(|(k, p)| (k.id.clone(), p.to_string())).collect();
        (env, a, unlock)
    }

    fn coin(n: u8, sats: u64, path: &str, height: i64) -> DiscoveredUtxo {
        DiscoveredUtxo { txo: format!("{}:0", format!("{n:02x}").repeat(32)), amount_sats: sats, height, path: path.into(), script: "p2wpkh".into() }
    }

    #[test]
    fn a_plan_names_its_inputs_change_and_fee_and_reads_back_unchanged() {
        let (_env, a, _) = plan_account();
        let all = vec![coin(1, 40_000, "m/1/2", 7), coin(2, 100_000, "m/0/0", 9), coin(3, 5_000, "m/0/4", 0)];
        let spend = Spend::Outputs(vec![(a.address.clone(), 50_000)]);
        let plan = plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &CoinControl::default()).unwrap();

        // Largest first: the 100k coin alone covers it.
        assert_eq!(plan.inputs.len(), 1);
        assert_eq!(plan.inputs[0].utxo.txo, all[1].txo);
        let (account_pub, account_cc) = account_keys(&a).unwrap();
        let (first, _) = crate::hdderive::derive_pub_tweak(&account_pub, &account_cc, &[0, 0]).unwrap();
        assert_eq!(plan.inputs[0].address, hd_address(&first, "bitcoin").unwrap(), "the address at m/0/0");
        // The account address is P2PKH (34 bytes), change is P2WPKH (31).
        let fee = (11 + 34 + 31 + 68) * 5;
        assert_eq!((plan.fee, plan.vsize, plan.fee_rate), (fee, 144, 5));
        assert_eq!((plan.amount(), plan.change(), plan.total_in()), (50_000, 100_000 - 50_000 - fee, 100_000));
        // The change goes to the next unused m/1 index.
        assert_eq!(plan.outputs[1].path.as_deref(), Some("m/1/3"));
        assert!(plan.outputs[1].address.starts_with("bc1"));

        // Same arguments, same plan.
        let again = plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &CoinControl::default()).unwrap();
        assert_eq!(again.to_json(), plan.to_json());

        // The JSON reads back as the same inputs and outputs.
        let json = plan.to_json();
        let (chain, inputs, outputs, _) = parse_planned(&a, &json, None).unwrap();
        assert_eq!(chain, "bitcoin");
        assert_eq!(inputs.iter().map(|u| (u.txo.clone(), u.amount_sats, u.path.clone())).collect::<Vec<_>>(), vec![(all[1].txo.clone(), 100_000, "m/0/0".to_string())]);
        assert_eq!(outputs, vec![(a.address.clone(), 50_000), (plan.outputs[1].address.clone(), plan.change())]);

        // An amount edited after the fact no longer matches the stated fee.
        let mut edited = json.clone();
        edited["Outputs"][0]["amount"] = serde_json::json!(50_001);
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("Transaction.Fee"));
        let mut edited = json.clone();
        edited["UTXOs"][0]["amount_sats"] = serde_json::json!(900_000);
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("Transaction.Fee"));
        // A "change" that is not the account's address there is refused.
        let mut edited = json.clone();
        edited["Outputs"][1]["path"] = serde_json::json!("m/1/4");
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("not this account's address"));
        // An address of another chain, a missing fee, a doubled input.
        let mut edited = json.clone();
        edited["Outputs"][0]["address"] = serde_json::json!(address_for(&any_pubkey(), "p2wpkh", "litecoin").unwrap());
        assert!(parse_planned(&a, &edited, None).is_err());
        let mut edited = json.clone();
        edited.as_object_mut().unwrap().remove("Fee");
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("Fee required"));
        let mut edited = json.clone();
        let dup = edited["UTXOs"][0].clone();
        edited["UTXOs"].as_array_mut().unwrap().push(dup);
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("spent twice"));
    }

    #[test]
    fn coin_control_pins_excludes_and_skips_unconfirmed_coins() {
        let (_env, a, _) = plan_account();
        let all = vec![coin(1, 40_000, "m/1/2", 7), coin(2, 100_000, "m/0/0", 9), coin(3, 5_000, "m/0/4", 0)];
        let spend = Spend::Outputs(vec![(a.address.clone(), 30_000)]);
        let refs = |plan: &TransferPlan| plan.inputs.iter().map(|i| i.utxo.txo.clone()).collect::<Vec<_>>();

        // Pinned: exactly those coins, in the caller's order, even though one
        // of them would have been enough.
        let pinned = CoinControl { inputs: vec![all[2].txo.clone(), all[0].txo.clone()], ..Default::default() };
        let plan = plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &pinned).unwrap();
        assert_eq!(refs(&plan), vec![all[2].txo.clone(), all[0].txo.clone()]);
        assert_eq!(plan.total_in(), 45_000);
        assert_eq!(plan.fee, (11 + 34 + 31 + 2 * 68) * 5);
        assert_eq!(plan.change(), 45_000 - 30_000 - plan.fee);

        // Pinned coins that don't cover the amount: refused, nothing added.
        let short = CoinControl { inputs: vec![all[2].txo.clone()], ..Default::default() };
        assert!(plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &short).unwrap_err().to_string().contains("insufficient funds"));

        // Excluded: the largest coin is left alone.
        let exclude = CoinControl { exclude: vec![all[1].txo.clone()], ..Default::default() };
        assert_eq!(refs(&plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &exclude).unwrap()), vec![all[0].txo.clone()]);

        // Confirmed only: the height-0 coin is never picked.
        let confirmed = CoinControl { exclude: vec![all[0].txo.clone(), all[1].txo.clone()], confirmed_only: true, ..Default::default() };
        assert!(plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &confirmed).unwrap_err().to_string().contains("left to choose from"));

        // A coin that isn't the account's, one named twice, one both chosen
        // and excluded.
        let foreign = CoinControl { inputs: vec![format!("{}:5", "ab".repeat(32))], ..Default::default() };
        assert!(plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &foreign).unwrap_err().to_string().contains("not a spendable output"));
        let twice = CoinControl { inputs: vec![all[0].txo.clone(), all[0].txo.clone()], ..Default::default() };
        assert!(plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &twice).unwrap_err().to_string().contains("twice"));
        let both = CoinControl { inputs: vec![all[0].txo.clone()], exclude: vec![all[0].txo.clone()], ..Default::default() };
        assert!(plan_transfer(&a, "bitcoin", None, &spend, 5, &all, &both).unwrap_err().to_string().contains("both chosen and excluded"));
    }

    #[test]
    fn a_memo_is_an_op_return_paid_for_in_the_fee_and_signed() {
        let (env, a, unlock) = plan_account();
        let all = vec![coin(1, 40_000, "m/1/2", 7), coin(2, 100_000, "m/0/5", 9)];
        let memo = "=:e:0x8c479a5882246ee5dd6937f128712e7f30eeb3a5:35395306";
        let spend = Spend::Outputs(vec![(a.address.clone(), 30_000)]);
        let options = PlanOptions { memo: Some(memo.into()), change_to_sender: true };
        let plan = plan_transfer_with(&a, "bitcoin", None, &spend, 4, &all, &CoinControl::default(), &options).unwrap();

        // The memo's output (value, script length, OP_RETURN, push, text) is paid for.
        let memo_size = 9 + 2 + memo.len() as u64;
        assert_eq!(plan.fee, (11 + 34 + 31 + 68 + memo_size) * 4);
        assert_eq!(plan.vsize, 11 + 34 + 31 + 68 + memo_size);
        // The change returns to the address the first input came from.
        assert_eq!(plan.inputs[0].utxo.path, "m/0/5");
        assert_eq!(plan.outputs[1].address, plan.inputs[0].address);
        assert_eq!(plan.outputs[1].path.as_deref(), Some("m/0/5"));

        let json = plan.to_json();
        assert_eq!(json["Memo"], memo);
        let (chain, inputs, outputs, read) = parse_planned(&a, &json, None).unwrap();
        assert_eq!(read.as_deref(), Some(memo));
        let raw = sign_planned(&env, &a.id, &unlock, &chain, &inputs, &outputs, read.as_deref()).unwrap();
        let tx = BtcTx::from_bytes(&raw).unwrap();
        assert_eq!(tx.outputs.len(), 3);
        assert_eq!(tx.outputs[2].amount.0, 0);
        let mut script = vec![0x6a, memo.len() as u8];
        script.extend_from_slice(memo.as_bytes());
        assert_eq!(tx.outputs[2].script, script);

        // 76 to 80 bytes take OP_PUSHDATA1; more is refused, as is a non-text Memo.
        assert_eq!(memo_script(&"x".repeat(80)).unwrap()[..3], [0x6a, 0x4c, 80]);
        let long = PlanOptions { memo: Some("x".repeat(81)), ..Default::default() };
        assert!(plan_transfer_with(&a, "bitcoin", None, &spend, 4, &all, &CoinControl::default(), &long).is_err());
        let mut edited = json.clone();
        edited["Memo"] = serde_json::json!("y".repeat(81));
        assert!(parse_planned(&a, &edited, None).is_err());
        edited["Memo"] = serde_json::json!(7);
        assert!(parse_planned(&a, &edited, None).is_err());
        // No memo: the plan is what it was before.
        let plain = plan_transfer(&a, "bitcoin", None, &spend, 4, &all, &CoinControl::default()).unwrap();
        assert_eq!((plain.fee, plain.memo.is_none(), plain.to_json().get("Memo").is_none()), ((11 + 34 + 31 + 68) * 4, true, true));
    }

    #[test]
    fn bitcoin_maximum_prices_the_actual_recipient_script() {
        use serde_json::json;

        let (env, a, _) = plan_account();
        crate::models::network::init(&env).unwrap();
        let coin = coin(1, 100_000, "m/0/0", 9);
        let assets = json!({"assets":[{"asset":"NATIVE","txo":[
            {"txo":coin.txo, "amt":"0.00100000", "path":"m/0/0"}
        ]}]});
        for (kind, bytes) in [("p2wpkh", 31u64), ("p2pkh", 34), ("p2sh:p2wpkh", 32), ("p2tr", 43)] {
            let to = address_for(&any_pubkey(), kind, "bitcoin").unwrap();
            let quote = crate::handlers::account::max_sendable(&env, &json!({
                "Id":a.id, "Network":"bitcoin.bitcoin", "RPC":mock_rpc(&assets.to_string()), "FeeRate":3, "To":to
            })).unwrap();
            let fee = (11 + 68 + bytes) * 3;
            let amount = coin.amount_sats - fee;
            assert_eq!(quote["fee"]["v"], fee.to_string(), "{kind}");
            assert_eq!(quote["max"]["v"], amount.to_string());
            for spend in [Spend::Max(to.clone()), Spend::Outputs(vec![(to, amount)])] {
                let plan = plan_transfer(&a, "bitcoin", None, &spend, 3, std::slice::from_ref(&coin), &CoinControl::default()).unwrap();
                assert_eq!((plan.fee, plan.amount(), plan.change()), (fee, amount, 0));
                assert_eq!(plan.vsize, 11 + 68 + bytes);
            }
        }
    }

    #[test]
    fn zcash_maximum_prepares_with_the_quoted_inputs_and_fee() {
        use crate::handlers::account::{max_sendable, prepare_transaction};
        use serde_json::json;

        let (env, a, _) = plan_account();
        crate::models::network::init(&env).unwrap();
        let to = hd_address(&account_keys(&a).unwrap().0, "zcash").unwrap();
        let txo = format!("{}:0", "42".repeat(32));
        let assets = json!({"assets":[{"asset":"NATIVE","txo":[
            {"txo":txo, "amt":"0.00100000", "path":"m/0/0", "script":"p2pkh"}
        ]}]});
        for options in [json!({"FeeRate":1}), json!({"priority":"high"})] {
            // The one-shot node only serves the coins. ZIP-317 needs no fee estimate.
            let mut params = options;
            params["from"] = json!(a.address);
            params["asset"] = json!("bitcoin.zcash.NATIVE");
            params["RPC"] = json!(mock_rpc(&assets.to_string()));
            let quote = max_sendable(&env, &params).unwrap();
            assert_eq!(quote["fee"]["v"], "10000");
            assert_eq!(quote["max"]["v"], "90000");
            assert_eq!(quote["bitcoinFeeRate"], 0);
            assert_eq!(quote["bitcoinUtxos"], json!([txo]));

            let rpc = mock_rpc(r#"{"blocks":3100000,"consensus":{"nextblock":"c8e71055"}}"#);
            let plan = prepare_transaction(&env, &json!({
                "Id":a.id, "Network":"bitcoin.zcash", "RPC":rpc, "Transaction":{
                    "To":to, "Amount":quote["max"]["v"], "FeeRate":quote["bitcoinFeeRate"], "Inputs":quote["bitcoinUtxos"],
                    "UTXOs":[{"txo":txo, "amount_sats":100_000, "path":"m/0/0", "script":"p2pkh"}]
                }
            })).unwrap();
            assert_eq!(plan["Amount"], 90_000);
            assert_eq!(plan["Fee"], 10_000);
            assert_eq!(plan["Change"], 0);
        }
    }

    #[test]
    fn a_max_plan_and_a_dust_change() {
        let (_env, a, _) = plan_account();
        let all = vec![coin(1, 40_000, "m/1/2", 7), coin(2, 100_000, "m/0/0", 9)];

        // Max: every coin, one output, no change.
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Max(a.address.clone()), 5, &all, &CoinControl::default()).unwrap();
        let fee = (11 + 34 + 2 * 68) * 5;
        assert_eq!((plan.inputs.len(), plan.outputs.len(), plan.fee), (2, 1, fee));
        assert_eq!((plan.amount(), plan.change()), (140_000 - fee, 0));
        // Max of chosen coins only.
        let one = CoinControl { inputs: vec![all[0].txo.clone()], ..Default::default() };
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Max(a.address.clone()), 5, &all, &one).unwrap();
        assert_eq!(plan.amount(), 40_000 - (11 + 34 + 68) * 5);
        // Coins worth less than their own fee.
        let poor = vec![coin(4, 600, "m/0/1", 3)];
        assert!(plan_transfer(&a, "bitcoin", None, &Spend::Max(a.address.clone()), 5, &poor, &CoinControl::default()).unwrap_err().to_string().contains("does not cover"));

        // A change of dust is left to the fee instead of being an output.
        let with_change = (11 + 34 + 31 + 68) * 5;
        let want = 40_000 - with_change - 500;
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Outputs(vec![(a.address.clone(), want)]), 5, &all, &one).unwrap();
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(plan.fee, with_change + 500);
        parse_planned(&a, &plan.to_json(), None).unwrap();
    }

    // The change floor per chain: 546 where the chain's nodes use Bitcoin's
    // dust line (Bitcoin unchanged), higher where theirs is (Litecoin Core's
    // 30 000 sat/kvB dust relay fee, Dogecoin Core's flat 0.01 DOGE), and
    // never below the KeyTool engine's own per-script dust threshold.
    #[test]
    fn the_change_floor_follows_each_chains_dust_limit() {
        for id in ["bitcoin", "bitcoin-cash", "monacoin", crate::zcash::CHAIN_ID] {
            assert_eq!(change_floor(id), 546, "{id}");
        }
        assert_eq!(change_floor("litecoin"), 5_460);
        assert_eq!(change_floor("dogecoin"), 1_000_000);
        let pk = any_pubkey();
        for id in ["bitcoin", "litecoin", "monacoin", "dogecoin", "bitcoin-cash"] {
            let chain = crate::txbuild::bitcoin::chain(id).unwrap();
            for t in crate::txbuild::bitcoin::ALL_SCRIPT_TYPES.into_iter().filter(|t| chain.allows(*t)) {
                let spk = t.script_pubkey(&pk, None).unwrap();
                assert!(change_floor(id) >= chain.dust_threshold(&spk), "{id} {t:?}");
            }
        }
        // Bitcoin Core's own numbers (policy.cpp comments): P2PKH 546, P2WPKH 294.
        let btc = crate::txbuild::bitcoin::chain("bitcoin").unwrap();
        assert_eq!(btc.dust_threshold(&crate::txbuild::bitcoin::ScriptType::P2pkh.script_pubkey(&pk, None).unwrap()), 546);
        assert_eq!(btc.dust_threshold(&crate::txbuild::bitcoin::ScriptType::P2wpkh.script_pubkey(&pk, None).unwrap()), 294);
    }

    #[test]
    fn a_litecoin_or_dogecoin_change_under_the_chains_dust_limit_is_left_to_the_fee() {
        let (_env, a, _) = plan_account();
        let pk = any_pubkey();
        // (chain, address kind, a change the floor drops, one it keeps)
        for (chain, kind, net, dropped, kept) in [
            ("litecoin", "p2wpkh", "litecoin", 5_000u64, 5_461u64),
            ("dogecoin", "p2pkh", "dogecoin", 999_999, 1_000_001),
            // Bitcoin as before: anything over 546 is change.
            ("bitcoin", "p2wpkh", "bitcoin", 546, 547),
        ] {
            let to = address_for(&pk, kind, net).unwrap();
            let mut c = coin(1, 50_000_000, "m/0/0", 9);
            c.script = kind.into();
            let all = vec![c];
            let with_change = transfer_fee(chain, &all, 2 * script_output_size(kind), 5).unwrap();
            for (left, change) in [(dropped, false), (kept, true)] {
                let want = 50_000_000 - with_change - left;
                let plan = plan_transfer(&a, chain, None, &Spend::Outputs(vec![(to.clone(), want)]), 5, &all, &CoinControl::default()).unwrap();
                assert_eq!(plan.outputs.len(), if change { 2 } else { 1 }, "{chain} left {left}");
                if change {
                    assert_eq!(plan.change(), left, "{chain}");
                } else {
                    assert_eq!(plan.fee, with_change + left, "{chain}");
                }
            }
        }
        // Max: a Dogecoin balance that would leave an output under 0.01 DOGE is refused.
        let mut c = coin(2, 1_000_000, "m/0/0", 9);
        c.script = "p2pkh".into();
        let to = address_for(&pk, "p2pkh", "dogecoin").unwrap();
        assert!(plan_transfer(&a, "dogecoin", None, &Spend::Max(to), 1, &[c], &CoinControl::default()).unwrap_err().to_string().contains("does not cover"));
    }

    // A Zcash plan pays ZIP-317's fee and sends change to a t1 address; it is
    // signed as a v5 transaction (each input under its own derived key, each
    // signature verified by the signer), never as a Bitcoin one.
    #[test]
    fn a_zcash_plan_signs_as_a_v5_transaction() {
        use outscript::zcashtx::{ZcashTx, ZcashTxIn, ZcashTxOut};
        let (env, a, unlock) = plan_account();
        let (account_pub, account_cc) = account_keys(&a).unwrap();
        let mut all = vec![coin(1, 40_000_000, "m/1/2", 7), coin(2, 100_000_000, "m/0/3", 9), coin(3, 5_000_000, "m/0/1", 9)];
        all.iter_mut().for_each(|u| u.script = "p2pkh".into());
        let to = address_for(&any_pubkey(), "p2pkh", "zcash").unwrap();
        let control = CoinControl { inputs: vec![all[0].txo.clone(), all[1].txo.clone()], ..Default::default() };
        // The rate is ignored: two inputs, two outputs, the grace actions.
        let plan = plan_transfer(&a, "zcash", None, &Spend::Outputs(vec![(to.clone(), 90_000_000)]), 50, &all, &control).unwrap();
        assert_eq!(plan.fee, 10_000);
        assert_eq!(plan.outputs.len(), 2);
        let change = &plan.outputs[1];
        assert!(change.address.starts_with("t1") && change.path.is_some(), "{change:?}");
        assert_eq!(plan.inputs[0].address, address_for(&crate::hdderive::derive_pub(&account_pub, &account_cc, &[1, 2]).unwrap(), "p2pkh", "zcash").unwrap());

        let mut json = plan.to_json();
        let params = crate::zcash::ZcashParams { branch_id: outscript::zcashtx::branch::NU6_1, expiry_height: 3_200_041 };
        params.write_json(&mut json);
        let (chain_id, inputs, outputs, memo) = parse_planned(&a, &json, None).unwrap();
        assert_eq!(chain_id, "zcash");
        // Not as a Bitcoin transaction, on any of the Bitcoin-format paths.
        assert!(sign_planned(&env, &a.id, &unlock, &chain_id, &inputs, &outputs, None).is_err());
        let utxo = Utxo { txid: [1; 32], vout: 0, amount: 40_000_000, script_pubkey: Vec::new() };
        assert!(sign_transfer_on_chain(&env, &a.id, &unlock, "zcash", &[utxo], &[(to.clone(), 1_000)]).is_err());

        let read = crate::zcash::ZcashParams::from_json(&json).unwrap();
        let (raw, txid) = sign_planned_zcash(&env, &a.id, &unlock, &inputs, &outputs, memo.as_deref(), read).unwrap();
        let mut ins = [ZcashTxIn::default(); 2];
        let mut outs = [ZcashTxOut::default(); 2];
        let tx = ZcashTx::parse_into(&raw, &mut ins, &mut outs).unwrap();
        assert_eq!(tx.txid().unwrap(), txid);
        assert_eq!((tx.consensus_branch_id, tx.expiry_height), (params.branch_id, params.expiry_height));
        assert_eq!(tx.inputs[0].txid, [1u8; 32]);
        assert_eq!(tx.outputs[0].amount, 90_000_000);
        assert_eq!(tx.outputs[0].script, crate::zcash::output_script(&to).unwrap().as_slice());
        // Each scriptSig carries the key of the address its input is locked to.
        for (input, path) in tx.inputs.iter().zip([[1, 2], [0, 3]]) {
            let key = crate::hdderive::derive_pub(&account_pub, &account_cc, &path).unwrap();
            assert!(input.script_sig.ends_with(&key), "{path:?}");
        }

        // A memo is an OP_RETURN output, and its bytes enter the fee.
        let options = PlanOptions { memo: Some("=:ETH.ETH:0x0000000000000000000000000000000000000000".into()), ..Default::default() };
        let plan = plan_transfer_with(&a, "zcash", None, &Spend::Outputs(vec![(to.clone(), 90_000_000)]), 0, &all, &control, &options).unwrap();
        // 34 + 34 + 63 output bytes: four actions.
        assert_eq!(plan.fee, 20_000);
        let outputs: Vec<(String, u64)> = plan.outputs.iter().map(|o| (o.address.clone(), o.amount)).collect();
        let (raw, _) = sign_planned_zcash(&env, &a.id, &unlock, &inputs, &outputs, plan.memo.as_deref(), params).unwrap();
        let mut outs = [ZcashTxOut::default(); 3];
        let tx = ZcashTx::parse_into(&raw, &mut ins, &mut outs).unwrap();
        assert_eq!(tx.outputs[2].amount, 0);
        assert_eq!(tx.outputs[2].script[0], 0x6a);

        // Without the chain parameters, or with a SegWit input, nothing is signed.
        assert!(crate::zcash::ZcashParams::from_json(&plan.to_json()).is_err());
        let mut segwit = inputs.clone();
        segwit[0].script = "p2wpkh".into();
        assert!(sign_planned_zcash(&env, &a.id, &unlock, &segwit, &outputs, None, params).is_err());
    }

    // Each chain's plan signs: every input under its own derived key, BCH with
    // its fork id, the legacy chains with a scriptSig.
    #[test]
    fn a_plan_signs_on_every_utxo_chain() {
        let (env, a, unlock) = plan_account();
        let (account_pub, _) = account_keys(&a).unwrap();
        for (chain, script) in [("bitcoin", "p2wpkh"), ("litecoin", "p2wpkh"), ("dogecoin", "p2pkh"), ("bitcoin-cash", "p2pkh")] {
            let mut all = vec![coin(1, 40_000_000, "m/1/2", 7), coin(2, 100_000_000, "m/0/3", 9)];
            all.iter_mut().for_each(|u| u.script = script.into());
            // Dogecoin's legacy inputs are signed against their previous
            // transactions, which must be the ones the coins name.
            let mut prev = PrevTxs::new();
            if amount_unsigned(chain, script) {
                for u in &mut all {
                    let (_, cc) = account_keys(&a).unwrap();
                    let (c, i) = u.hd_path().unwrap();
                    let (child, _) = crate::hdderive::derive_pub_tweak(&account_pub, &cc, &[c, i]).unwrap();
                    let own = outscript::script::Script::new(SecpPublicKey::from_sec1(&child).unwrap()).out(script).unwrap().bytes().to_vec();
                    let (raw, txid) = prev_tx(&[(u.amount_sats, own)]);
                    u.txo = format!("{}:0", txid_hex(&txid));
                    prev.insert(txid_hex(&txid), raw);
                }
            }
            let first = parse_txo_ref(&all[0].txo).unwrap().0;
            let to = hd_address(&account_pub, chain).unwrap();
            let control = CoinControl { inputs: vec![all[0].txo.clone(), all[1].txo.clone()], ..Default::default() };
            let plan = plan_transfer(&a, chain, None, &Spend::Outputs(vec![(to, 90_000_000)]), 3, &all, &control).unwrap();
            assert_eq!(plan.outputs.len(), 2, "{chain}");
            let (chain_id, inputs, outputs, _) = parse_planned(&a, &plan.to_json(), None).unwrap();
            if !prev.is_empty() {
                assert!(sign_planned(&env, &a.id, &unlock, &chain_id, &inputs, &outputs, None).is_err(), "{chain}: signed without its previous transactions");
                // A node that under-states a coin is caught.
                let mut short = inputs.clone();
                short[1].amount_sats -= 1_000_000;
                let err = sign_planned_with(&env, &a.id, &unlock, &chain_id, &short, &outputs, None, &prev).unwrap_err().to_string();
                assert!(err.contains("refusing to sign"), "{chain}: {err}");
            }
            let raw = sign_planned_with(&env, &a.id, &unlock, &chain_id, &inputs, &outputs, None, &prev).unwrap_or_else(|e| panic!("{chain}: {e}"));
            let parsed = BtcTx::from_bytes(&raw).expect("valid tx");
            assert_eq!(parsed.inputs.len(), 2, "{chain}");
            assert_eq!(parsed.outputs.len(), 2, "{chain}");
            assert_eq!(parsed.inputs[0].txid, first, "{chain}");
            if script == "p2wpkh" {
                assert!(parsed.inputs.iter().all(|i| !i.witnesses.is_empty()), "{chain}");
            } else {
                assert!(parsed.inputs.iter().all(|i| !i.script.is_empty()), "{chain}");
            }
        }
    }


    // --- Single-key accounts -------------------------------------------------

    /// The private key of Bitcoin's WIF test vector, whose P2PKH address is
    /// 1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK.
    const SK_KEY: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    const SK_P2PKH: &str = "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK";

    fn unhex32(h: &str) -> [u8; 32] {
        unhex(h).unwrap().try_into().unwrap()
    }

    /// A wallet imported from `SK_KEY`, its Bitcoin account and its unlock.
    fn single_key_account() -> (Env, wallet::Wallet, account::Account, Vec<(String, String)>) {
        let env = Env::init_memory().unwrap();
        wallet::init(&env).unwrap();
        account::init(&env).unwrap();
        let w = wallet::import_private_key(&env, "k", "secp256k1", &unhex32(SK_KEY), &pw("passwordone")).unwrap();
        let a = account::create(&env, &w.id, "", "bitcoin", 0).unwrap();
        let unlock = vec![(w.keys[0].id.clone(), "passwordone".to_string())];
        (env, w, a, unlock)
    }

    fn key_of(a: &account::Account) -> [u8; 33] {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&a.pubkey).unwrap().try_into().unwrap()
    }

    fn script_of(pubkey: &[u8; 33], kind: &str) -> Vec<u8> {
        outscript::script::Script::new(SecpPublicKey::from_sec1(pubkey).unwrap()).out(kind).unwrap().bytes().to_vec()
    }

    /// A node answering `modchain_assets` for each address with its own
    /// coins (an address it doesn't know has none), any number of times.
    fn mock_node_by_address(routes: Vec<(String, String)>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { break };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let result = routes
                    .iter()
                    .find(|(address, _)| req.contains(&format!("\"{address}\"")))
                    .map_or(r#"{"assets":[]}"#.to_string(), |(_, r)| r.clone());
                let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn assets(txos: &[(&str, &str)]) -> String {
        let txo: Vec<serde_json::Value> = txos.iter().map(|(txo, amt)| serde_json::json!({ "txo": txo, "amt": amt, "height": 7 })).collect();
        serde_json::json!({ "assets": [{ "asset": "NATIVE", "balance": "0", "txo": txo }] }).to_string()
    }

    #[test]
    fn an_imported_key_has_a_single_key_bitcoin_account_at_its_own_addresses() {
        let (env, w, a, _) = single_key_account();
        assert!(a.is_single_key());
        assert!(a.chaincode.is_empty() && a.path.is_empty() && a.il.is_null());
        // No HD below it: the xpub (and so every HD path) is refused.
        assert!(a.xpub().is_err());
        assert!(account_keys(&a).is_err());

        // The address shown is the key's P2WPKH one, as inspectPrivateKey says.
        let info = crate::privkey::inspect(SK_KEY, "secp256k1", "", "", None, false).unwrap();
        assert_eq!(a.address, info["Addresses"]["BitcoinP2WPKH"].as_str().unwrap());
        assert_eq!(single_key_primary(&a).unwrap(), "p2wpkh");
        let addrs = single_key_addresses(&a, "bitcoin").unwrap();
        assert_eq!(
            addrs,
            vec![
                ("p2wpkh", a.address.clone()),
                ("p2sh:p2wpkh", info["Addresses"]["BitcoinP2SHP2WPKH"].as_str().unwrap().to_owned()),
                ("p2pkh", SK_P2PKH.to_owned()),
            ]
        );
        // Dogecoin has P2PKH only.
        assert_eq!(single_key_addresses(&a, "dogecoin").unwrap().len(), 1);
        let formats = single_key_address_formats(&a, "bitcoin").unwrap();
        assert_eq!(formats.iter().filter(|f| f.is_default).map(|f| f.address.clone()).collect::<Vec<_>>(), vec![a.address.clone()]);
        assert!(formats.iter().all(|f| f.path == "m"));

        // An Electrum `p2pkh:` WIF's account shows (and takes change at) P2PKH.
        let w2 = wallet::import_private_key(&env, "k2", "secp256k1", &unhex32(SK_KEY), &pw("passwordone")).unwrap();
        let legacy = account::create_with_unlock_script(&env, &w2.id, "", "bitcoin", 0, &[], Some("p2pkh")).unwrap();
        assert!(legacy.is_single_key());
        assert_eq!(legacy.address, SK_P2PKH);
        assert_eq!(single_key_primary(&legacy).unwrap(), "p2pkh");
        assert_eq!(single_key_addresses(&legacy, "bitcoin").unwrap()[0], ("p2pkh", SK_P2PKH.to_owned()));
        let w3 = wallet::import_private_key(&env, "k3", "secp256k1", &unhex32(SK_KEY), &pw("passwordone")).unwrap();
        let wrapped = account::create_with_unlock_script(&env, &w3.id, "", "bitcoin", 0, &[], Some("p2wpkh-p2sh")).unwrap();
        assert_eq!(wrapped.address, info["Addresses"]["BitcoinP2SHP2WPKH"].as_str().unwrap());
        assert!(account::create_with_unlock_script(&env, &w3.id, "", "bitcoin", 0, &[], Some("p2tr")).is_err());

        // Other accounts are untouched: a further Bitcoin account of the same
        // wallet is HD, as is every account of an MPC wallet, and a script is
        // refused for them.
        let hd = account::create(&env, &w.id, "", "bitcoin", 1).unwrap();
        assert!(!hd.is_single_key() && hd.xpub().is_ok());
        assert!(account::create_with_unlock_script(&env, &w.id, "", "bitcoin", 1, &[], Some("p2pkh")).is_err());
        let (env2, mpc, _) = plan_account();
        assert!(!mpc.is_single_key() && mpc.xpub().is_ok());
        let mpc_wallet = wallet::fetch(&env2, &mpc.wallet).unwrap().unwrap();
        assert!(account::create_with_unlock_script(&env2, &mpc_wallet.id, "", "bitcoin", 0, &[], Some("p2pkh")).is_err());
    }

    #[test]
    fn a_single_key_account_lists_its_coins_at_its_own_p2wpkh_and_p2pkh_addresses() {
        let (_env, _w, a, _) = single_key_account();
        let addrs = single_key_addresses(&a, "bitcoin").unwrap();
        let (segwit, legacy) = (&addrs[0].1, &addrs[2].1);
        let node = mock_node_by_address(vec![
            (segwit.clone(), assets(&[(&format!("{}:0", "aa".repeat(32)), "0.0005")])),
            (legacy.clone(), assets(&[(&format!("{}:3", "bb".repeat(32)), "0.0007")])),
        ]);
        let coins = list_account_utxos(&node, &a, "bitcoin").unwrap();
        let summary: Vec<(String, u64, String, String)> = coins.iter().map(|u| (u.txo.clone(), u.amount_sats, u.script.clone(), u.path.clone())).collect();
        assert_eq!(
            summary,
            vec![
                (format!("{}:0", "aa".repeat(32)), 50_000, "p2wpkh".into(), "m".into()),
                (format!("{}:3", "bb".repeat(32)), 70_000, "p2pkh".into(), "m".into()),
            ]
        );
        // Each is described with the address it is locked to.
        let described = describe_utxos(&a, "bitcoin", None, &coins).unwrap();
        assert_eq!(described.iter().map(|i| i.address.clone()).collect::<Vec<_>>(), vec![segwit.clone(), legacy.clone()]);

        // Offline, as a host supplies them: a path other than the key's own,
        // or a script kind the key has no address of, is refused.
        let u = single_key_utxo_from_json(&serde_json::json!({ "txo": format!("{}:1", "cc".repeat(32)), "amount_sats": 1000 }), "bitcoin", "p2wpkh").unwrap();
        assert_eq!((u.path.as_str(), u.script.as_str()), ("m", "p2wpkh"));
        let u = single_key_utxo_from_json(&serde_json::json!({ "txo": format!("{}:1", "cc".repeat(32)), "amount_sats": 1000, "script": "p2pkh", "path": "m" }), "bitcoin", "p2wpkh").unwrap();
        assert_eq!(u.script, "p2pkh");
        assert!(single_key_utxo_from_json(&serde_json::json!({ "txo": format!("{}:1", "cc".repeat(32)), "amount_sats": 1000, "path": "m/0/1" }), "bitcoin", "p2wpkh").is_err());
        assert!(single_key_utxo_from_json(&serde_json::json!({ "txo": format!("{}:1", "cc".repeat(32)), "amount_sats": 1000, "script": "p2wpkh" }), "dogecoin", "p2pkh").is_err());
        let mut hd_coin = coins[0].clone();
        hd_coin.path = "m/0/1".into();
        assert!(describe_utxos(&a, "bitcoin", None, &[hd_coin]).is_err());
    }

    #[test]
    fn a_single_key_account_spends_p2pkh_and_p2wpkh_coins_of_its_key_with_change_back_to_it() {
        use outscript::btctxparse::extract_btc_input_sig;
        let (env, _w, a, unlock) = single_key_account();
        let key = key_of(&a);
        let (p2pkh, p2wpkh) = (script_of(&key, "p2pkh"), script_of(&key, "p2wpkh"));
        // A P2PKH coin, whose previous transaction proves its amount, and a P2WPKH one.
        let (prev_raw, prev_id) = prev_tx(&[(1_000, vec![0x51]), (70_000, p2pkh.clone())]);
        let prev = PrevTxs::from([(txid_hex(&prev_id), prev_raw)]);
        let legacy_txo = format!("{}:1", txid_hex(&prev_id));
        let segwit_txo = format!("{}:0", "22".repeat(32));
        let all = vec![
            DiscoveredUtxo { txo: legacy_txo.clone(), amount_sats: 70_000, height: 3, path: "m".into(), script: "p2pkh".into() },
            DiscoveredUtxo { txo: segwit_txo.clone(), amount_sats: 50_000, height: 4, path: "m".into(), script: "p2wpkh".into() },
        ];
        let to = address_for(&any_pubkey(), "p2wpkh", "bitcoin").unwrap();
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Outputs(vec![(to.clone(), 100_000)]), 2, &all, &CoinControl::default()).unwrap();

        // Both coins, the change back to the key's own (primary) address.
        assert_eq!(plan.inputs.iter().map(|i| i.utxo.txo.clone()).collect::<Vec<_>>(), vec![legacy_txo.clone(), segwit_txo.clone()]);
        let fee = (11 + 2 * 31 + 148 + 68) * 2;
        assert_eq!(plan.fee, fee);
        assert_eq!(plan.outputs.len(), 2);
        assert_eq!((plan.outputs[1].address.as_str(), plan.outputs[1].path.as_deref()), (a.address.as_str(), Some("m")));
        assert_eq!(plan.change(), 120_000 - 100_000 - fee);

        // The prepared JSON reads back, and is checked like any other.
        let json = plan.to_json();
        let (chain, inputs, outputs, memo) = parse_planned(&a, &json, None).unwrap();
        assert_eq!(chain, "bitcoin");
        assert_eq!(inputs.iter().map(|u| u.script.as_str()).collect::<Vec<_>>(), vec!["p2pkh", "p2wpkh"]);
        let mut edited = json.clone();
        edited["Outputs"][1]["path"] = serde_json::json!("m/1/0");
        assert!(parse_planned(&a, &edited, None).is_err());
        let mut edited = json.clone();
        edited["Outputs"][1]["address"] = serde_json::json!(address_for(&any_pubkey(), "p2pkh", "bitcoin").unwrap());
        assert!(parse_planned(&a, &edited, None).unwrap_err().to_string().contains("not this account's address"));

        // The P2PKH input's amount must be proven by its previous transaction.
        let err = sign_planned(&env, &a.id, &unlock, &chain, &inputs, &outputs, memo.as_deref()).unwrap_err().to_string();
        assert!(err.contains("previous transaction"), "{err}");
        let mut short = inputs.clone();
        short[0].amount_sats = 60_000;
        let err = sign_planned_with(&env, &a.id, &unlock, &chain, &short, &[(to.clone(), 50_000)], None, &prev).unwrap_err().to_string();
        assert!(err.contains("refusing to sign"), "{err}");
        let raw = sign_planned_with(&env, &a.id, &unlock, &chain, &inputs, &outputs, memo.as_deref(), &prev).unwrap();

        // Every signature verifies, independently, under the key itself, for
        // the output it spends.
        let tx = BtcTx::from_bytes(&raw).unwrap();
        assert_eq!(tx.inputs.len(), 2);
        let pk = SecpPublicKey::from_sec1(&key).unwrap();
        for (n, (script, amount, scheme)) in [(p2pkh.clone(), 70_000u64, "p2pkh"), (p2wpkh.clone(), 50_000, "p2wpkh")].into_iter().enumerate() {
            let input = &tx.inputs[n];
            let sigs = extract_btc_input_sig(&input.script, &input.witnesses).unwrap();
            assert_eq!(sigs.len(), 1, "input {n}");
            assert_eq!(sigs[0].scheme, scheme);
            assert_eq!(sigs[0].pubkey, key.to_vec(), "signed by the key itself");
            let digest = tx.input_sighash(n, &sigs[0], &script, outscript::BtcAmount(amount)).unwrap();
            let (r, s): ([u8; 32], [u8; 32]) = (sigs[0].r[..].try_into().unwrap(), sigs[0].s[..].try_into().unwrap());
            assert!(pk.verify(&digest, &r, &s), "input {n} signature");
        }
        // Paid to the recipient, the change to the key's P2WPKH script.
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(u64::from(tx.outputs[0].amount), 100_000);
        assert_eq!(tx.outputs[1].script, p2wpkh);
        assert_eq!(u64::from(tx.outputs[1].amount), 120_000 - 100_000 - fee);

        // A P2SH-P2WPKH coin of the key is spent alongside them too.
        let wrapped_txo = format!("{}:2", "33".repeat(32));
        let mut more = all.clone();
        more.push(DiscoveredUtxo { txo: wrapped_txo.clone(), amount_sats: 30_000, height: 5, path: "m".into(), script: "p2sh:p2wpkh".into() });
        let pinned = CoinControl { inputs: vec![wrapped_txo, segwit_txo.clone(), legacy_txo.clone()], ..Default::default() };
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Outputs(vec![(to.clone(), 140_000)]), 2, &more, &pinned).unwrap();
        let (chain, inputs, outputs, _) = parse_planned(&a, &plan.to_json(), None).unwrap();
        let raw = sign_planned_with(&env, &a.id, &unlock, &chain, &inputs, &outputs, None, &prev).unwrap();
        let tx = BtcTx::from_bytes(&raw).unwrap();
        assert_eq!(tx.inputs.len(), 3);
        assert!(!tx.inputs[0].script.is_empty() && !tx.inputs[0].witnesses.is_empty(), "p2sh-p2wpkh: redeem script and witness");

        // An HD-pathed coin is not the key's: refused before anything is signed.
        let mut hd = inputs.clone();
        hd[1].path = "m/0/0".into();
        assert!(sign_planned_with(&env, &a.id, &unlock, &chain, &hd, &outputs, None, &prev).is_err());
    }

    #[test]
    fn a_single_key_account_survives_promotion_and_backup() {
        let (env, w, a, _) = single_key_account();
        // Backed up and restored elsewhere, it is the same single-key account.
        let data = wallet::backup_entry(&env, &w).unwrap()["data"].as_str().unwrap().to_owned();
        let dst = Env::init_memory().unwrap();
        wallet::init(&dst).unwrap();
        account::init(&dst).unwrap();
        wallet::restore_entry(&dst, &data).unwrap();
        let back = account::fetch(&dst, &a.id).unwrap().unwrap();
        assert!(back.is_single_key());
        assert_eq!((back.address.as_str(), back.pubkey.as_str()), (a.address.as_str(), a.pubkey.as_str()));

        // Promoted to a 2-of-3 committee, it still spends the key's own coins.
        let (env, _, a, unlock) = single_key_account();
        let new_keys = vec![pw("passwordtwo"), pw("passwordthree"), pw("passwordfour")];
        let promoted = wallet::promote(&env, &a.wallet, &unlock, &new_keys, 1).unwrap();
        let a = account::fetch(&env, &a.id).unwrap().unwrap();
        assert!(a.is_single_key());
        let committee: Vec<(String, String)> = promoted.keys.iter().zip(["passwordtwo", "passwordthree"]).map(|(k, p)| (k.id.clone(), p.to_string())).collect();
        let coins = vec![DiscoveredUtxo { txo: format!("{}:0", "44".repeat(32)), amount_sats: 60_000, height: 1, path: "m".into(), script: "p2wpkh".into() }];
        let plan = plan_transfer(&a, "bitcoin", None, &Spend::Max(address_for(&any_pubkey(), "p2wpkh", "bitcoin").unwrap()), 2, &coins, &CoinControl::default()).unwrap();
        let (chain, inputs, outputs, _) = parse_planned(&a, &plan.to_json(), None).unwrap();
        assert!(sign_planned(&env, &a.id, &committee, &chain, &inputs, &outputs, None).is_ok());
    }
}
