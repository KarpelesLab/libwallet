//! EVM transaction engine for the KeyTool: build, sign, serialise and
//! preview transactions for any EVM chain from a key held in memory.
//!
//! Everything here is offline: nothing contacts the network. The online
//! helpers (nonce, gas, fees, chain id check, balance, broadcast) are in
//! [`online`] and run only when called.
//!
//! # The transaction spec (JSON)
//!
//! [`EvmTxSpec`], camelCase, unknown fields refused:
//!
//! ```json
//! {
//!   "key": "k1",                        // KeySource handle of the sender
//!   "from": "0x…",                      // optional: must equal the key's address
//!   "chainId": 1,                       // any chain id, number or "0x1"/"1"
//!   "type": "eip1559",                  // "legacy" | "eip2930" | "eip1559" (or 0/1/2);
//!                                       //   omitted: inferred from the fee fields
//!   "nonce": 7,
//!   "gas": 21000,                       // alias "gasLimit"
//!   "gasPrice": "20000000000",          // legacy / eip2930 (wei, decimal or 0x hex)
//!   "maxFeePerGas": "30000000000",      // eip1559
//!   "maxPriorityFeePerGas": "1000000000",
//!   "to": "0x…",                        // omitted, "" or "0x": contract creation
//!   "value": "1000000000000000000",     // wei, decimal or 0x hex (default 0)
//!   "data": "0x…",                      // raw calldata / init code, or:
//!   "call": { "kind": "abi", "signature": "transfer(address,uint256)", "args": ["0x…", "5"] },
//!   "accessList": [{ "address": "0x…", "storageKeys": ["0x…32 bytes"] }]
//! }
//! ```
//!
//! `call` builds the calldata instead of `data` (one or the other):
//! - `{"kind":"abi","signature":…,"args":[…]}` — see [`abi`] for the
//!   argument forms (arrays, tuples, bytes, string, intN/uintN, bool, bytesN);
//! - `{"kind":"erc20Transfer","to":…,"amount":"1.5","decimals":6}` and
//!   `{"kind":"erc20Approve","spender":…,"amount":"1.5"|"max","decimals":6}`:
//!   the tx `to` is the token, `amount` is scaled by `decimals` exactly
//!   ([`units::parse_units`]); `decimals` may be left out offline only if
//!   [`online::fill`] is to look it up;
//! - `{"kind":"raw","data":"0x…"}`.
//!
//! 4844 (blob) and 7702 (set-code) transactions are not supported: outscript
//! does not encode them.

// The KeyTool:* requests that call this engine are wired separately.
#![allow(dead_code)]

pub(crate) mod abi;
pub(crate) mod online;
pub(crate) mod units;

use outscript::evmtx::{EvmTx, EvmTxType};
use outscript::rlp::{self, RlpItem};
use outscript::U256;
use purecrypto::ec::secp256k1::ecdsa::Secp256k1EcdsaPrivateKey;
use purecrypto::hash::{keccak256, Sha256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::KeySource;

// --- small shared helpers ---

/// `0x`-prefixed lowercase hex.
pub(crate) fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 + b.len() * 2);
    s.push_str("0x");
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

/// Hex with an optional `0x` prefix, an even number of digits.
pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if !h.len().is_multiple_of(2) {
        return Err(format!("odd-length hex {s:?}"));
    }
    let nib = |c: u8| -> Result<u8, String> {
        (c as char).to_digit(16).map(|d| d as u8).ok_or_else(|| format!("bad hex {s:?}"))
    };
    h.as_bytes().chunks(2).map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?)).collect()
}

/// A `0x` + 40-hex-digit address. Mixed case must be a valid EIP-55
/// checksum (all-lowercase / all-uppercase carry none): the same rule as
/// every other EVM signing path ([`crate::evm::check_address`]).
pub(crate) fn parse_address(s: &str) -> Result<[u8; 20], String> {
    crate::evm::check_address_str(s).map(|c| c.bytes)
}

fn checksum(a: &[u8]) -> String {
    outscript::address::eip55(a)
}

fn oserr(e: outscript::Error) -> String {
    e.to_string()
}

// --- the spec ---

/// A wei amount: deserialises from a JSON integer or a decimal / `0x` hex
/// string, serialises as a decimal string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Quantity(pub U256);

impl Serialize for Quantity {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}
impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        units::quantity_from_json(&v).map(Quantity).map_err(serde::de::Error::custom)
    }
}

/// A u64 that may be written as a JSON number or a decimal / hex string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Int(pub u64);

impl Serialize for Int {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
impl<'de> Deserialize<'de> for Int {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        units::u64_from_json(&v).map(Int).map_err(serde::de::Error::custom)
    }
}

/// Transaction type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxKind {
    /// Type 0, signed with EIP-155 replay protection.
    Legacy,
    /// Type 1 (access list).
    Eip2930,
    /// Type 2 (dynamic fee).
    Eip1559,
}

impl TxKind {
    fn name(self) -> &'static str {
        match self {
            TxKind::Legacy => "legacy",
            TxKind::Eip2930 => "eip2930",
            TxKind::Eip1559 => "eip1559",
        }
    }
    fn of(t: EvmTxType) -> Option<TxKind> {
        match t {
            EvmTxType::Legacy => Some(TxKind::Legacy),
            EvmTxType::Eip2930 => Some(TxKind::Eip2930),
            EvmTxType::Eip1559 => Some(TxKind::Eip1559),
            _ => None,
        }
    }
    fn os(self) -> EvmTxType {
        match self {
            TxKind::Legacy => EvmTxType::Legacy,
            TxKind::Eip2930 => EvmTxType::Eip2930,
            TxKind::Eip1559 => EvmTxType::Eip1559,
        }
    }
}

impl Serialize for TxKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}
impl<'de> Deserialize<'de> for TxKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        let k = match &v {
            Value::Number(n) => n.as_u64().map(|n| n.to_string()),
            Value::String(s) => Some(s.to_ascii_lowercase()),
            _ => None,
        };
        match k.as_deref() {
            Some("legacy" | "eip155" | "0" | "0x0") => Ok(TxKind::Legacy),
            Some("eip2930" | "accesslist" | "1" | "0x1") => Ok(TxKind::Eip2930),
            Some("eip1559" | "2" | "0x2") => Ok(TxKind::Eip1559),
            _ => Err(serde::de::Error::custom(format!("unsupported transaction type {v} (legacy, eip2930 or eip1559)"))),
        }
    }
}

/// One access-list entry.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AccessListEntry {
    pub address: String,
    #[serde(default)]
    pub storage_keys: Vec<String>,
}

/// Calldata built from a description rather than given as hex.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum CallSpec {
    /// A call from a human signature and JSON arguments (see [`abi`]).
    Abi {
        signature: String,
        #[serde(default)]
        args: Vec<Value>,
    },
    /// ERC-20 `transfer(to, amount × 10^decimals)`.
    #[serde(rename_all = "camelCase")]
    Erc20Transfer {
        to: String,
        amount: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
    },
    /// ERC-20 `approve(spender, amount × 10^decimals)`; `"max"` is 2^256-1.
    #[serde(rename_all = "camelCase")]
    Erc20Approve {
        spender: String,
        amount: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
    },
    /// Raw calldata.
    Raw { data: String },
}

impl CallSpec {
    /// The calldata. ERC-20 amounts need their `decimals`.
    pub(crate) fn calldata(&self) -> Result<Vec<u8>, String> {
        let need = |d: &Option<u8>| d.ok_or_else(|| "the token's decimals are required (or let the online fill look them up)".to_string());
        match self {
            CallSpec::Abi { signature, args } => abi::Function::parse(signature)?.encode_call(args),
            CallSpec::Erc20Transfer { to, amount, decimals } => erc20_transfer_data(to, amount, need(decimals)?),
            CallSpec::Erc20Approve { spender, amount, decimals } => {
                // "max" needs no scaling, so no decimals either
                let d = if matches!(amount.as_str(), "max" | "unlimited") { 0 } else { need(decimals)? };
                erc20_approve_data(spender, amount, d)
            }
            CallSpec::Raw { data } => hex_decode(data),
        }
    }

    fn is_erc20(&self) -> bool {
        matches!(self, CallSpec::Erc20Transfer { .. } | CallSpec::Erc20Approve { .. })
    }
}

/// ERC-20 `transfer(address,uint256)` calldata for `amount` (a decimal
/// string) of a token with `decimals`.
pub(crate) fn erc20_transfer_data(to: &str, amount: &str, decimals: u8) -> Result<Vec<u8>, String> {
    let a = parse_address(to)?;
    let v = units::parse_units(amount, decimals)?;
    Ok(erc20_call("transfer(address,uint256)", &a, v))
}

/// ERC-20 `approve(address,uint256)` calldata; `amount` `"max"` (or
/// `"unlimited"`) approves 2^256-1.
pub(crate) fn erc20_approve_data(spender: &str, amount: &str, decimals: u8) -> Result<Vec<u8>, String> {
    let a = parse_address(spender)?;
    let v = match amount {
        "max" | "unlimited" => U256::MAX,
        _ => units::parse_units(amount, decimals)?,
    };
    Ok(erc20_call("approve(address,uint256)", &a, v))
}

fn erc20_call(sig: &str, addr: &[u8; 20], v: U256) -> Vec<u8> {
    let mut out = outscript::evmabi::function_selector(sig).to_vec();
    out.extend_from_slice(&outscript::evmabi::address_word(addr));
    out.extend_from_slice(&v.to_be_bytes());
    out
}

/// An EVM transaction to build (see the module docs for the JSON).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EvmTxSpec {
    /// The KeySource handle of the signing key.
    pub key: String,
    /// Optional: the sender address the caller expects the key to have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub chain_id: Int,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub tx_type: Option<TxKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Int>,
    #[serde(default, alias = "gasLimit", skip_serializing_if = "Option::is_none")]
    pub gas: Option<Int>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_price: Option<Quantity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas: Option<Quantity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas: Option<Quantity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Quantity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_list: Vec<AccessListEntry>,
}

/// The largest chain id whose legacy `v` (`chain_id*2 + 35 + parity`) fits a u64.
const MAX_CHAIN_ID: u64 = (u64::MAX - 36) / 2;
/// The intrinsic gas of the cheapest transaction.
const MIN_GAS: u64 = 21_000;

impl EvmTxSpec {
    /// The type the spec asks for, or infers from its fee fields.
    pub(crate) fn kind(&self) -> Option<TxKind> {
        self.tx_type.or(if self.max_fee_per_gas.is_some() || self.max_priority_fee_per_gas.is_some() {
            Some(TxKind::Eip1559)
        } else if self.gas_price.is_some() {
            Some(if self.access_list.is_empty() { TxKind::Legacy } else { TxKind::Eip2930 })
        } else {
            None
        })
    }

    /// `to`, normalised: `"0x"` for contract creation.
    fn to_field(&self) -> String {
        match self.to.as_deref() {
            None | Some("") | Some("0x") => "0x".into(),
            Some(t) => t.to_owned(),
        }
    }

    /// The calldata: `data`, or what `call` builds.
    pub(crate) fn calldata(&self) -> Result<Vec<u8>, String> {
        let data = match self.data.as_deref() {
            None | Some("") | Some("0x") => None,
            Some(d) => Some(hex_decode(d).map_err(|e| format!("data: {e}"))?),
        };
        match (&self.call, data) {
            (Some(_), Some(_)) => Err("give either data or call, not both".into()),
            (Some(c), None) => c.calldata(),
            (None, d) => Ok(d.unwrap_or_default()),
        }
    }

    fn access_list_items(&self) -> Result<Vec<RlpItem>, String> {
        self.access_list
            .iter()
            .map(|e| {
                let a = parse_address(&e.address).map_err(|err| format!("accessList: {err}"))?;
                let keys = e
                    .storage_keys
                    .iter()
                    .map(|k| match hex_decode(k) {
                        Ok(b) if b.len() == 32 && k.starts_with("0x") => Ok(RlpItem::Bytes(b)),
                        _ => Err(format!("accessList: storage key {k:?} must be 0x + 32 bytes")),
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Ok(RlpItem::List(vec![RlpItem::Bytes(a.to_vec()), RlpItem::List(keys)]))
            })
            .collect()
    }

    /// The unsigned transaction. Every field must be present (see
    /// [`online::fill`] to complete a spec from a node); the combination is
    /// checked so that what is signed is what was meant.
    pub(crate) fn build(&self) -> Result<EvmTx, String> {
        let chain_id = self.chain_id.0;
        if chain_id == 0 {
            return Err("chainId is required (0 would sign a transaction replayable on every chain)".into());
        }
        if chain_id > MAX_CHAIN_ID {
            return Err(format!("chainId {chain_id} is out of range"));
        }
        let kind = self.kind().ok_or("the fee is missing: gasPrice (legacy/eip2930) or maxFeePerGas + maxPriorityFeePerGas (eip1559)")?;
        let nonce = self.nonce.ok_or("nonce is missing")?.0;
        let gas = self.gas.ok_or("gas is missing")?.0;
        if gas < MIN_GAS {
            return Err(format!("gas {gas} is below the {MIN_GAS} every transaction needs"));
        }
        let (fee_cap, tip) = match kind {
            TxKind::Legacy | TxKind::Eip2930 => {
                if self.max_fee_per_gas.is_some() || self.max_priority_fee_per_gas.is_some() {
                    return Err(format!("a {} transaction takes gasPrice, not maxFeePerGas/maxPriorityFeePerGas", kind.name()));
                }
                (self.gas_price.ok_or("gasPrice is missing")?.0, U256::ZERO)
            }
            TxKind::Eip1559 => {
                if self.gas_price.is_some() {
                    return Err("an eip1559 transaction takes maxFeePerGas/maxPriorityFeePerGas, not gasPrice".into());
                }
                let max = self.max_fee_per_gas.ok_or("maxFeePerGas is missing")?.0;
                let tip = self.max_priority_fee_per_gas.ok_or("maxPriorityFeePerGas is missing")?.0;
                if tip > max {
                    return Err(format!("maxPriorityFeePerGas ({tip}) is above maxFeePerGas ({max})"));
                }
                (max, tip)
            }
        };
        if kind == TxKind::Legacy && !self.access_list.is_empty() {
            return Err("a legacy transaction has no access list (use eip2930 or eip1559)".into());
        }
        let data = self.calldata()?;
        let to = self.to_field();
        if to == "0x" {
            if data.is_empty() {
                return Err("`to` is missing (contract creation needs init code in data)".into());
            }
            if self.call.as_ref().is_some_and(|c| !matches!(c, CallSpec::Raw { .. })) {
                return Err("a call needs a `to` (the contract to call)".into());
            }
        } else {
            parse_address(&to).map_err(|e| format!("to: {e}"))?;
        }
        let value = self.value.unwrap_or_default().0;
        if self.call.as_ref().is_some_and(CallSpec::is_erc20) && !value.is_zero() {
            return Err("an ERC-20 call carries no ether: value must be 0 (the token amount is in the call)".into());
        }
        let mut tx = EvmTx::default();
        tx.tx_type = kind.os();
        tx.chain_id = chain_id;
        tx.nonce = nonce;
        tx.gas = gas;
        tx.gas_fee_cap = fee_cap;
        tx.gas_tip_cap = tip;
        tx.to = to.to_ascii_lowercase();
        tx.value = value;
        tx.data = data;
        tx.access_list = self.access_list_items()?;
        // the encoding checks the rest (and must work before anything is signed)
        tx.sign_bytes().map_err(oserr)?;
        Ok(tx)
    }
}

// --- unsigned / signed outputs ---

/// What an external or offline signer needs: the unsigned encoding and the
/// hash to sign.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnsignedEvmTx {
    #[serde(rename = "type")]
    pub tx_type: &'static str,
    pub chain_id: u64,
    /// The signing preimage: for legacy the EIP-155 RLP (with chainId, 0, 0),
    /// for typed transactions `type || rlp(fields)`.
    pub unsigned: String,
    /// keccak256 of `unsigned`: the digest the secp256k1 key signs.
    pub signing_hash: String,
}

/// A signed transaction, ready to broadcast.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignedEvmTx {
    #[serde(rename = "type")]
    pub tx_type: &'static str,
    pub chain_id: u64,
    /// EIP-55 sender, recovered from the signed bytes.
    pub from: String,
    /// The signed transaction (`eth_sendRawTransaction` input).
    pub raw: String,
    /// Its hash (the transaction id).
    pub hash: String,
    pub unsigned: String,
    pub signing_hash: String,
}

fn unsigned_of(tx: &EvmTx) -> Result<(Vec<u8>, [u8; 32]), String> {
    let pre = tx.sign_bytes().map_err(oserr)?;
    let h = keccak256(&pre);
    Ok((pre, h))
}

/// The unsigned encoding and signing hash of `spec`, for an external signer.
pub(crate) fn prepare(spec: &EvmTxSpec) -> Result<UnsignedEvmTx, String> {
    let tx = spec.build()?;
    let (pre, h) = unsigned_of(&tx)?;
    Ok(UnsignedEvmTx {
        tx_type: kind_name(&tx),
        chain_id: tx.chain_id,
        unsigned: hex_encode(&pre),
        signing_hash: hex_encode(&h),
    })
}

fn kind_name(tx: &EvmTx) -> &'static str {
    TxKind::of(tx.tx_type).map(TxKind::name).unwrap_or("unknown")
}

/// `(r, s, recovery id 0/1, signer address)`.
pub(crate) type DigestSignature = ([u8; 32], [u8; 32], u8, [u8; 20]);

/// Sign `digest` with the key `key`. The secret only lives inside the
/// KeySource closure.
pub(crate) fn sign_digest(keys: &dyn KeySource, key: &str, digest: &[u8; 32]) -> Result<DigestSignature, String> {
    let mut out = None;
    keys.with_secp256k1(key, &mut |secret| {
        let sk = Secp256k1EcdsaPrivateKey::from_bytes(secret).map_err(|_| "not a valid secp256k1 private key".to_string())?;
        // RFC 6979 deterministic nonce, low-s
        let (sig, recid) = sk.sign_prehash_recoverable::<Sha256>(digest).map_err(|e| format!("signing failed: {e:?}"))?;
        if recid > 1 {
            // R.x overflowed the group order: no EVM v can carry it (~2^-128)
            return Err("signature not representable in Ethereum's v; cannot sign this digest".into());
        }
        let addr = outscript::hash::ether_hash(&sk.public_key().to_sec1());
        out = Some((sig.r_bytes(), sig.s_bytes(), recid, addr));
        Ok(())
    })?;
    out.ok_or_else(|| "the key source did not run the signer".into())
}

/// The EIP-55 address of the secp256k1 key `key`.
pub(crate) fn key_address(keys: &dyn KeySource, key: &str) -> Result<String, String> {
    let mut out = None;
    keys.with_secp256k1(key, &mut |secret| {
        let sk = Secp256k1EcdsaPrivateKey::from_bytes(secret).map_err(|_| "not a valid secp256k1 private key".to_string())?;
        out = Some(outscript::hash::ether_hash(&sk.public_key().to_sec1()));
        Ok(())
    })?;
    out.map(|a| checksum(&a)).ok_or_else(|| "the key source did not run".into())
}

/// Put `(r, s, parity)` on `tx` with the right `v` for its type.
fn with_signature(mut tx: EvmTx, r: &[u8; 32], s: &[u8; 32], parity: u8) -> Result<EvmTx, String> {
    tx.signed = true;
    tx.r = U256::from_be_bytes(r).map_err(oserr)?;
    tx.s = U256::from_be_bytes(s).map_err(oserr)?;
    tx.y = if tx.tx_type == EvmTxType::Legacy {
        U256::from(tx.chain_id.checked_mul(2).and_then(|v| v.checked_add(35 + parity as u64)).ok_or("chain id out of range")?)
    } else {
        U256::from(parity)
    };
    Ok(tx)
}

/// Serialise the signed `tx`, re-parse it, and check that it recovers to
/// `expect` (the address of the key that signed it).
fn finish(tx: &EvmTx, expect: &str) -> Result<SignedEvmTx, String> {
    let raw = tx.to_bytes().map_err(oserr)?;
    let parsed = EvmTx::from_bytes(&raw).map_err(|e| format!("the signed transaction does not parse back: {e}"))?;
    let from = parsed.sender_address().map_err(|e| format!("sender recovery failed: {e}"))?;
    if !from.eq_ignore_ascii_case(expect) {
        return Err(format!("the signed transaction recovers to {from}, not {expect}"));
    }
    let (pre, h) = unsigned_of(tx)?;
    Ok(SignedEvmTx {
        tx_type: kind_name(tx),
        chain_id: tx.chain_id,
        from,
        hash: hex_encode(&keccak256(&raw)),
        raw: hex_encode(&raw),
        unsigned: hex_encode(&pre),
        signing_hash: hex_encode(&h),
    })
}

/// Build and sign `spec` with its key. The result is verified: the raw
/// transaction is parsed back and its recovered sender must be the key's
/// address (and `spec.from`, if given).
pub(crate) fn sign(keys: &dyn KeySource, spec: &EvmTxSpec) -> Result<SignedEvmTx, String> {
    let tx = spec.build()?;
    let (_, digest) = unsigned_of(&tx)?;
    let (r, s, parity, addr) = sign_digest(keys, &spec.key, &digest)?;
    let addr = checksum(&addr);
    if let Some(from) = &spec.from {
        if !from.eq_ignore_ascii_case(&addr) {
            return Err(format!("key {:?} is {addr}, not the expected sender {from}", spec.key));
        }
    }
    finish(&with_signature(tx, &r, &s, parity)?, &addr)
}

/// Attach an external signer's 64/65-byte `r || s [|| v]` signature to
/// `spec`'s transaction. `v` may be 0/1, 27/28 or an EIP-155 value; it is a
/// hint only: the parity that recovers to `expected_from` (or `spec.from`) is
/// used, and with neither the hinted parity is taken as is.
pub(crate) fn attach_signature(spec: &EvmTxSpec, signature: &[u8], expected_from: Option<&str>) -> Result<SignedEvmTx, String> {
    if signature.len() != 64 && signature.len() != 65 {
        return Err(format!("signature must be 64 or 65 bytes, got {}", signature.len()));
    }
    let tx = spec.build()?;
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..64]);
    let hint = match signature.get(64).copied() {
        Some(v) if v >= 35 => ((v as u64 - 35) % 2) as u8,
        Some(v) if v >= 27 => (v - 27) & 1,
        Some(v) => v & 1,
        None => 0,
    };
    let expect = expected_from.or(spec.from.as_deref());
    let mut last_err = String::new();
    for parity in [hint, 1 - hint] {
        let signed = with_signature(tx.clone(), &r, &s, parity)?;
        let raw = signed.to_bytes().map_err(oserr)?;
        let from = match EvmTx::from_bytes(&raw).and_then(|t| t.sender_address()) {
            Ok(f) => f,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        match expect {
            Some(want) if !from.eq_ignore_ascii_case(want) => last_err = format!("the signature is not from {want}"),
            _ => return finish(&signed, &from),
        }
    }
    Err(if last_err.is_empty() { "bad signature".into() } else { last_err })
}

// --- message signing ---

/// A message signature (EIP-191 personal_sign or EIP-712 typed data).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MessageSignature {
    pub address: String,
    /// The 32-byte digest that was signed.
    pub digest: String,
    /// `r || s || v`, 65 bytes, v ∈ {27, 28}.
    pub signature: String,
    /// EIP-712 only: the domain separator and the message's struct hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_hash: Option<String>,
}

fn sign_message_digest(keys: &dyn KeySource, key: &str, digest: &[u8; 32]) -> Result<MessageSignature, String> {
    let (r, s, parity, addr) = sign_digest(keys, key, digest)?;
    let mut sig = Vec::with_capacity(65);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&s);
    sig.push(27 + parity);
    let address = checksum(&addr);
    let rec = crate::evm::recover_digest_address(digest, &sig).map_err(|e| e.to_string())?;
    if !rec.eq_ignore_ascii_case(&address) {
        return Err(format!("the signature recovers to {rec}, not {address}"));
    }
    Ok(MessageSignature { address, digest: hex_encode(digest), signature: hex_encode(&sig), domain_hash: None, message_hash: None })
}

/// EIP-191 `personal_sign` of `message` (the raw bytes; the
/// `"\x19Ethereum Signed Message:\n<len>"` prefix is added here).
pub(crate) fn personal_sign(keys: &dyn KeySource, key: &str, message: &[u8]) -> Result<MessageSignature, String> {
    sign_message_digest(keys, key, &crate::evm::personal_sign_digest(message))
}

/// EIP-712 `eth_signTypedData_v4` of the typed-data JSON document.
pub(crate) fn sign_typed_data(keys: &dyn KeySource, key: &str, typed_data_json: &str) -> Result<MessageSignature, String> {
    let td = crate::eip712::parse(typed_data_json)?;
    let (domain, msg) = td.hashes()?;
    let digest = td.hash()?;
    let mut out = sign_message_digest(keys, key, &digest)?;
    out.domain_hash = Some(hex_encode(&domain));
    out.message_hash = Some(hex_encode(&msg));
    Ok(out)
}

// --- calldata decoding ---

/// Signatures recognised without being told: token transfers and approvals
/// (ERC-20/721/1155), permit, WETH, multicall.
const KNOWN_SIGNATURES: &[&str] = &[
    "transfer(address to, uint256 amount)",
    "approve(address spender, uint256 amount)",
    "transferFrom(address from, address to, uint256 amount)",
    "increaseAllowance(address spender, uint256 addedValue)",
    "decreaseAllowance(address spender, uint256 subtractedValue)",
    "setApprovalForAll(address operator, bool approved)",
    "safeTransferFrom(address from, address to, uint256 tokenId)",
    "safeTransferFrom(address from, address to, uint256 tokenId, bytes data)",
    "safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data)",
    "safeBatchTransferFrom(address from, address to, uint256[] ids, uint256[] amounts, bytes data)",
    "permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)",
    "deposit()",
    "withdraw(uint256 amount)",
    "multicall(bytes[] data)",
    "multicall(uint256 deadline, bytes[] data)",
];

/// Calldata, decoded for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecodedCall {
    /// The 4-byte selector (or the whole calldata if shorter).
    pub selector: String,
    /// The canonical signature that decoded it, if any did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<abi::DecodedArg>>,
}

/// Decode `data` against the caller's `signatures` first, then the built-in
/// list. The first signature whose selector matches and whose arguments
/// decode (strictly) wins; none → selector only. `None` for empty calldata.
pub(crate) fn decode_calldata(data: &[u8], signatures: &[String]) -> Option<DecodedCall> {
    if data.is_empty() {
        return None;
    }
    let Some((sel, args)) = data.split_first_chunk::<4>() else {
        return Some(DecodedCall { selector: hex_encode(data), signature: None, args: None });
    };
    let candidates = signatures.iter().map(String::as_str).chain(KNOWN_SIGNATURES.iter().copied());
    for sig in candidates {
        let Ok(f) = abi::Function::parse(sig) else { continue };
        if f.selector() != *sel {
            continue;
        }
        if let Ok(decoded) = f.decode_args(args) {
            return Some(DecodedCall { selector: hex_encode(sel), signature: Some(f.canonical()), args: Some(decoded) });
        }
    }
    Some(DecodedCall { selector: hex_encode(sel), signature: None, args: None })
}

// --- preview ---

/// What the preview may be told beyond the transaction itself.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PreviewOptions {
    /// The sender's native balance (wei), if known: enables the balance check.
    #[serde(default)]
    pub balance: Option<Quantity>,
    /// Extra function signatures to decode the calldata with.
    #[serde(default)]
    pub signatures: Vec<String>,
}

/// A warning about a transaction: a stable `code` for the UI and a message.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Warning {
    pub code: &'static str,
    pub message: String,
}

/// A transaction, explained.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxPreview {
    #[serde(rename = "type")]
    pub tx_type: &'static str,
    /// 0 for a pre-EIP-155 (unprotected) legacy transaction.
    pub chain_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_symbol: Option<String>,
    /// Decimals of the native coin (18 when the chain is unknown).
    pub native_decimals: u8,
    pub signed: bool,
    /// The recovered sender (signed transactions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The transaction hash (signed transactions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explorer_url: Option<String>,
    pub signing_hash: String,
    pub nonce: u64,
    pub gas: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_price: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas: Option<String>,
    /// The recipient; absent for a contract creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// The address a contract creation deploys to (needs the sender).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    /// Wei.
    pub value: String,
    /// `value` in the native coin.
    pub value_formatted: String,
    pub data: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access_list: Vec<AccessListEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<DecodedCall>,
    /// gas × gasPrice / maxFeePerGas: the most the fee can be (wei).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_fee_cost: Option<String>,
    /// value + max fee (wei).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_total_cost: Option<String>,
    pub warnings: Vec<Warning>,
}

/// Preview a raw transaction (`0x` hex): signed, or an unsigned encoding
/// (including the EIP-155 legacy preimage that carries `chainId, 0, 0`).
pub(crate) fn preview_raw(raw_hex: &str, opts: &PreviewOptions) -> Result<TxPreview, String> {
    let raw = hex_decode(raw_hex)?;
    if let Some(&t) = raw.first() {
        if t < 0x80 && t > 2 {
            return Err(format!("transaction type {t} is not supported (legacy, 1 and 2 are)"));
        }
    }
    let mut tx = EvmTx::from_bytes(&raw).map_err(|e| format!("not an EVM transaction: {e}"))?;
    // An EIP-155 signing preimage parses as a "signed" legacy tx whose v is
    // the chain id and r = s = 0.
    if tx.signed && tx.tx_type == EvmTxType::Legacy && tx.r.is_zero() && tx.s.is_zero() {
        tx.chain_id = tx.y.to_u64().ok_or("bad chain id")?;
        tx.signed = false;
        tx.y = U256::ZERO;
    }
    preview_tx(&tx, opts)
}

/// Preview what `spec` builds (unsigned; the sender is the spec's `from`, if
/// given, for the balance and contract-address lines).
pub(crate) fn preview_spec(spec: &EvmTxSpec, opts: &PreviewOptions) -> Result<TxPreview, String> {
    let tx = spec.build()?;
    let mut p = preview_tx(&tx, opts)?;
    // The addresses as typed (the built tx only has bytes): one without an
    // EIP-55 checksum was accepted, but a typo in it would have gone unseen.
    let call = match &spec.call {
        Some(CallSpec::Erc20Transfer { to, .. }) => ("call.to", Some(to.as_str())),
        Some(CallSpec::Erc20Approve { spender, .. }) => ("call.spender", Some(spender.as_str())),
        _ => ("call", None),
    };
    let typed = [("to", spec.to.as_deref()), call];
    for (field, addr) in typed {
        if let Some(a) = addr.filter(|a| crate::evm::no_checksum_warning(a, field).is_some()) {
            p.warnings.push(Warning {
                code: "noChecksum",
                message: format!("{field} {a} carries no EIP-55 checksum, so a typo in it cannot be detected"),
            });
        }
    }
    if let Some(from) = &spec.from {
        let a = parse_address(from)?;
        p.from = Some(checksum(&a));
        if p.to.is_none() {
            p.contract_address = Some(create_address(&a, tx.nonce));
        }
    }
    Ok(p)
}

/// The CREATE address: `keccak256(rlp([sender, nonce]))[12..]`.
pub(crate) fn create_address(sender: &[u8; 20], nonce: u64) -> String {
    let enc = rlp::encode_list(&[RlpItem::Bytes(sender.to_vec()), RlpItem::uint(nonce)]);
    checksum(&keccak256(&enc)[12..])
}

/// Approvals above this are as good as unlimited.
fn unlimited_threshold() -> U256 {
    U256::from(u128::MAX)
}

/// secp256k1 n / 2: an `s` above it is malleable and nodes refuse it.
const HALF_N: &str = "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";

fn preview_tx(tx: &EvmTx, opts: &PreviewOptions) -> Result<TxPreview, String> {
    let mut warnings = Vec::new();
    let mut warn = |code: &'static str, message: String| warnings.push(Warning { code, message });
    let kind = TxKind::of(tx.tx_type).ok_or("unsupported transaction type")?;
    let (pre, signing_hash) = unsigned_of(tx)?;
    let _ = pre;

    let chain = ethrpc_rs::chains::get(tx.chain_id);
    if tx.chain_id == 0 {
        warn("unprotected", "no chain id: a pre-EIP-155 transaction, valid on every chain that accepts it".into());
    } else if chain.is_none() {
        warn("unknownChain", format!("chain {} is not in the chain registry: check you mean it", tx.chain_id));
    }
    let native_decimals = chain.and_then(|c| c.native_currency.as_ref()).and_then(|c| u8::try_from(c.decimals).ok()).unwrap_or(18);

    let (mut from, mut hash, mut from_bytes) = (None, None, None);
    if tx.signed {
        let raw = tx.to_bytes().map_err(oserr)?;
        let h = hex_encode(&keccak256(&raw));
        match tx.sender_address() {
            Ok(a) => {
                from_bytes = parse_address(&a).ok();
                from = Some(a);
            }
            Err(e) => warn("badSignature", format!("the signature does not recover a sender: {e}")),
        }
        if tx.s > U256::from_hex_str(HALF_N).unwrap_or(U256::MAX) {
            warn("highS", "the signature has a high s value: nodes refuse it (EIP-2)".into());
        }
        hash = Some(h);
    }

    let creation = tx.to == "0x";
    if creation {
        warn("contractCreation", "this transaction deploys a contract".into());
    }
    let contract_address = match (creation, from_bytes) {
        (true, Some(f)) => Some(create_address(&f, tx.nonce)),
        _ => None,
    };

    let (gas_price, max_fee, max_tip) = match kind {
        TxKind::Eip1559 => (None, Some(tx.gas_fee_cap.to_string()), Some(tx.gas_tip_cap.to_string())),
        _ => (Some(tx.gas_fee_cap.to_string()), None, None),
    };
    if kind == TxKind::Eip1559 && tx.gas_tip_cap > tx.gas_fee_cap {
        warn("tipAboveMaxFee", "maxPriorityFeePerGas is above maxFeePerGas: nodes refuse this".into());
    }
    let fee = tx.gas_fee_cap.checked_mul(U256::from(tx.gas));
    let total = fee.and_then(|f| f.checked_add(tx.value));
    if total.is_none() {
        warn("costOverflow", "value plus the maximum fee does not fit 256 bits".into());
    }
    if let (Some(bal), Some(total)) = (opts.balance, total) {
        if total > bal.0 {
            warn(
                "insufficientBalance",
                format!("value + max fee ({}) is above the balance ({})", units::format_units(total, native_decimals), units::format_units(bal.0, native_decimals)),
            );
        }
    }

    let call = if creation { None } else { decode_calldata(&tx.data, &opts.signatures) };
    if let Some(c) = &call {
        let arg = |i: usize| c.args.as_ref().and_then(|a| a.get(i)).map(|a| &a.value);
        match c.signature.as_deref() {
            Some("approve(address,uint256)" | "increaseAllowance(address,uint256)") => {
                let amount = arg(1).and_then(Value::as_str).and_then(|s| s.parse::<U256>().ok());
                if amount.is_some_and(|a| a >= unlimited_threshold()) {
                    warn(
                        "unlimitedApproval",
                        format!("approves {} to spend an unlimited amount of the token at {}", arg(0).and_then(Value::as_str).unwrap_or("?"), tx.to),
                    );
                }
            }
            Some("setApprovalForAll(address,bool)") if arg(1) == Some(&Value::Bool(true)) => {
                warn("approvalForAll", format!("lets {} move ALL your tokens of the collection at {}", arg(0).and_then(Value::as_str).unwrap_or("?"), tx.to));
            }
            _ => {}
        }
    }

    let access_list = tx
        .access_list
        .iter()
        .filter_map(|e| match e.as_list() {
            Some([RlpItem::Bytes(a), RlpItem::List(keys)]) => Some(AccessListEntry {
                address: checksum(a),
                storage_keys: keys.iter().filter_map(|k| k.as_bytes().map(hex_encode)).collect(),
            }),
            _ => None,
        })
        .collect();

    let explorer_url = match (&hash, chain) {
        (Some(h), Some(c)) => c.transaction_url(h),
        _ => None,
    };
    Ok(TxPreview {
        tx_type: kind.name(),
        chain_id: tx.chain_id,
        chain_name: chain.map(|c| c.name.clone()),
        native_symbol: chain.and_then(|c| c.native_currency.as_ref()).map(|c| c.symbol.clone()),
        native_decimals,
        signed: tx.signed,
        from,
        hash,
        explorer_url,
        signing_hash: hex_encode(&signing_hash),
        nonce: tx.nonce,
        gas: tx.gas,
        gas_price,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_tip,
        to: if creation { None } else { parse_address(&tx.to).ok().map(|a| checksum(&a)) },
        contract_address,
        value: tx.value.to_string(),
        value_formatted: units::format_units(tx.value, native_decimals),
        data: hex_encode(&tx.data),
        access_list,
        call,
        max_fee_cost: fee.map(|f| f.to_string()),
        max_total_cost: total.map(|t| t.to_string()),
        warnings,
    })
}

#[cfg(test)]
mod tests;
