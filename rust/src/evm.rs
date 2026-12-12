//! EVM transaction building + threshold signing (port of the wlttx EVM path).
//!
//! Builds a legacy EIP-155 transaction, signs its keccak digest with the
//! wallet's DKLs shares under the account's HD tweak (so the recovered signer
//! is the account address), and serializes the signed tx. Verified end-to-end
//! via [`recover_sender`] (outscript's ecrecover) — a DKLs-signed tx must
//! recover to the account's own address.
//!
//! EIP-1559 and Bitcoin/Solana tx building follow the same shape.

use num_bigint::{BigInt, Sign};
use outscript::evmtx::{EvmTx, EvmTxType};
use outscript::U256;
use purecrypto::hash::keccak256;

use crate::models::{account, wallet};
use crate::{Env, Error, Result};

/// outscript 0.2 reports a structured `outscript::Error` where it used to hand
/// back a `String`, so the conversion into our own error needs a step.
fn oserr(e: outscript::Error) -> Error {
    Error::Env(e.to_string())
}

/// An EVM transaction request (amounts as decimal-wei strings so the public API
/// stays free of BigInt). `eip1559` selects the type-2 dynamic-fee format;
/// otherwise a legacy EIP-155 tx is built. For legacy, `max_fee` is the gas
/// price and `max_priority` is ignored.
pub struct EvmTxRequest {
    pub nonce: u64,
    pub gas: u64,
    pub max_fee: String,
    pub max_priority: String,
    pub to: String,
    pub value: String,
    pub data: Vec<u8>,
    pub chain_id: u64,
    pub eip1559: bool,
}

/// Build, DKLs-sign, and serialize an EVM transaction (legacy or EIP-1559) for
/// `account_id`. `unlock` provides the creds for at least threshold+1 of the
/// wallet's shares (any 2 of a 2-of-3). Returns the raw signed tx bytes.
pub fn sign_tx(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    req: &EvmTxRequest,
) -> Result<Vec<u8>> {
    sign_tx_with_access_list(env, account_id, unlock, req, &[])
}

/// [`sign_tx`] with an EIP-2930 access list: a non-empty `access_list` makes
/// an EIP-1559 request a type-2 transaction carrying it, and a legacy one an
/// EIP-2930 (type-1) transaction at the same gas price; it is never dropped.
pub(crate) fn sign_tx_with_access_list(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    req: &EvmTxRequest,
    access_list: &[AccessListItem],
) -> Result<Vec<u8>> {
    let acct = account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "ethereum" {
        return Err(Error::Env("EVM transaction signing is ethereum-account-only".into()));
    }
    // (build_unsigned checks the recipient; an empty `to` is refused here,
    // as it always was on this path.)
    validate_to(&req.to, &req.data)?;
    let tweak = il_to_tweak(&acct.il)?;

    let tx = build_unsigned_with_access_list(req, access_list)?;
    let sign_bytes = tx.sign_bytes().map_err(oserr)?;
    let digest = keccak256(&sign_bytes);
    let (r, s, v) = wallet::dkls_sign_digest_at(env, &acct.wallet, unlock, &acct.path, &tweak, &digest)?;
    let (s, v) = normalize_low_s(s, v);
    let raw = attach_signature(tx, &r, &s, v)?;
    // Never hand back a transaction the account didn't sign: the serialized tx
    // must recover to the account's own address.
    let sender = recover_sender(&raw)?;
    if !sender.eq_ignore_ascii_case(&acct.address) {
        return Err(Error::Env(format!(
            "signed transaction recovers to {sender}, not the account address {}",
            acct.address
        )));
    }
    Ok(raw)
}

/// An EVM address that passed [`check_address`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedAddress {
    /// The 20 address bytes.
    pub bytes: [u8; 20],
    /// The EIP-55 checksummed spelling.
    pub checksummed: String,
    /// Whether the input carried an EIP-55 checksum (mixed case). An
    /// all-lowercase or all-uppercase address is accepted, but nothing about
    /// it was verified: a mistyped digit goes unnoticed.
    pub has_checksum: bool,
}

/// The warning code for an address written without an EIP-55 checksum.
pub const NO_CHECKSUM_WARNING: &str = "recipient_no_checksum";

/// The one EIP-55 rule every EVM signing path applies: `s` must be `0x` + 40
/// hex digits; a mixed-case spelling must be the exact EIP-55 checksum of
/// those bytes (else it is refused: a typo or a tampered address); an
/// all-lowercase or all-uppercase spelling carries no checksum and is
/// accepted with `has_checksum == false`, for callers to warn about.
pub fn check_address(s: &str) -> Result<CheckedAddress> {
    check_address_str(s).map_err(Error::Env)
}

/// [`check_address`] with the reason as a plain string (for callers with
/// their own error types).
pub fn check_address_str(s: &str) -> std::result::Result<CheckedAddress, String> {
    let digits = s.strip_prefix("0x").ok_or_else(|| format!("address {s:?} must be 0x-prefixed"))?;
    if digits.len() != 40 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("address {s:?} is not a 20-byte hex address"));
    }
    let mut bytes = [0u8; 20];
    for (i, pair) in digits.as_bytes().chunks(2).enumerate() {
        // Both are ASCII hex digits (checked above).
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        bytes[i] = (hi << 4) | lo;
    }
    let checksummed = outscript::address::eip55(&bytes);
    let has_upper = digits.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = digits.bytes().any(|b| b.is_ascii_lowercase());
    let has_checksum = has_upper && has_lower;
    if has_checksum && checksummed != s {
        return Err(format!("address {s:?} has a bad EIP-55 checksum (mistyped or altered); check it against the source"));
    }
    Ok(CheckedAddress { bytes, checksummed, has_checksum })
}

/// The `recipient_no_checksum` warning for `s`, when it is a valid address
/// written without a checksum (all-lowercase or all-uppercase), as the
/// `{code, severity, message, field}` object previews carry. `None` for a
/// checksummed address, and for anything [`check_address`] refuses (that is
/// an error, not a warning).
pub fn no_checksum_warning(s: &str, field: &str) -> Option<serde_json::Value> {
    let c = check_address_str(s).ok().filter(|c| !c.has_checksum)?;
    // Letters only matter when there are some: an address of digits only has
    // no case to carry a checksum, so there is nothing to warn about.
    if !s[2..].bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(serde_json::json!({
        "code": NO_CHECKSUM_WARNING,
        "severity": "info",
        "message": format!("{s} carries no EIP-55 checksum, so a typo in it cannot be detected; double-check it (checksummed: {})", c.checksummed),
        "field": field,
    }))
}

/// Check a transaction's `to` with [`check_address`]. A bare `0x` — contract
/// creation — is only accepted together with init code in `data`; without it
/// the transaction would send its value to nobody.
pub fn validate_to(to: &str, data: &[u8]) -> Result<()> {
    if to == "0x" {
        if data.is_empty() {
            return Err(Error::Env("transaction `to` is required (contract creation needs data)".into()));
        }
        return Ok(());
    }
    if !to.starts_with("0x") {
        return Err(Error::Env("transaction `to` must be a 0x-prefixed address".into()));
    }
    check_address_str(to).map_err(|e| Error::Env(format!("transaction `to`: {e}")))?;
    Ok(())
}

/// The unsigned transaction for `req` (legacy EIP-155 or EIP-1559). Its
/// `sign_bytes()` is the signing preimage: for legacy the EIP-155 RLP, for
/// type-2 `0x02 || rlp(...)` — exactly what an external signer's
/// `eth-sign-request` carries as sign-data.
///
/// A zero chain id is refused: a legacy tx signed with it carries a pre-EIP-155
/// signature, valid on every chain. So is one too large for the legacy
/// `v = chain_id*2 + 35 + parity` to fit a u64.
///
/// Every EVM signer (MPC, Ledger, air-gap, CatCard, Bitfi) builds through
/// here, so the recipient is checked here too ([`validate_to`]: a bad EIP-55
/// checksum is refused). An empty `to` counts as contract creation (`0x`).
pub fn build_unsigned(req: &EvmTxRequest) -> Result<EvmTx> {
    build_unsigned_with_access_list(req, &[])
}

/// [`build_unsigned`] carrying an EIP-2930 access list. With a non-empty
/// list, an EIP-1559 request stays type 2 and a legacy one becomes EIP-2930
/// (type 1, `max_fee` as its gas price): a legacy transaction cannot carry
/// the list, and dropping it would sign a different transaction.
pub(crate) fn build_unsigned_with_access_list(req: &EvmTxRequest, access_list: &[AccessListItem]) -> Result<EvmTx> {
    check_chain_id(req.chain_id)?;
    validate_to(if req.to.is_empty() { "0x" } else { &req.to }, &req.data)?;
    // EvmTx is #[non_exhaustive]: start from the default and set the fields.
    let mut tx = EvmTx::default();
    tx.nonce = req.nonce;
    tx.gas = req.gas;
    tx.gas_fee_cap = parse_dec(&req.max_fee)?;
    tx.gas_tip_cap = if req.eip1559 { parse_dec(&req.max_priority)? } else { U256::ZERO };
    tx.to = req.to.clone();
    tx.value = parse_dec(&req.value)?;
    tx.data = req.data.clone();
    tx.chain_id = req.chain_id;
    tx.tx_type = match (req.eip1559, access_list.is_empty()) {
        (true, _) => EvmTxType::Eip1559,
        (false, true) => EvmTxType::Legacy,
        (false, false) => EvmTxType::Eip2930,
    };
    tx.access_list = access_list_rlp(access_list);
    Ok(tx)
}

/// The most addresses an access list may name ([`parse_access_list`]).
/// Each costs 2400 gas, so 256 is already ~600k gas of warming alone.
pub(crate) const MAX_ACCESS_LIST_ADDRESSES: usize = 256;
/// The most storage keys an access list may carry, all entries together
/// (1900 gas each: 2048 is ~3.9M gas).
pub(crate) const MAX_ACCESS_LIST_STORAGE_KEYS: usize = 2048;

/// One EIP-2930 access-list entry: a contract address and the storage slots
/// of it the transaction pre-declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccessListItem {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

/// Parse and check a JSON-RPC `accessList`: `null` / absent is empty;
/// otherwise an array of `{address, storageKeys}` objects (no other field),
/// each address a 0x-hex 20-byte address (a mixed-case one must carry a
/// valid EIP-55 checksum), each storage key `0x` + 64 hex digits; at most
/// [`MAX_ACCESS_LIST_ADDRESSES`] entries and
/// [`MAX_ACCESS_LIST_STORAGE_KEYS`] keys in all. A missing `storageKeys`
/// is an empty list.
pub(crate) fn parse_access_list(v: Option<&serde_json::Value>) -> std::result::Result<Vec<AccessListItem>, String> {
    use serde_json::Value;
    let list = match v {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("accessList must be an array of {address, storageKeys}".into()),
    };
    if list.len() > MAX_ACCESS_LIST_ADDRESSES {
        return Err(format!("accessList names {} addresses (at most {MAX_ACCESS_LIST_ADDRESSES})", list.len()));
    }
    let mut total_keys = 0usize;
    let mut out = Vec::with_capacity(list.len());
    for (i, e) in list.iter().enumerate() {
        let obj = e.as_object().ok_or_else(|| format!("accessList[{i}] must be an object {{address, storageKeys}}"))?;
        if let Some(k) = obj.keys().find(|k| !matches!(k.as_str(), "address" | "storageKeys")) {
            return Err(format!("accessList[{i}]: unknown field {k:?}"));
        }
        let addr = obj.get("address").and_then(Value::as_str).ok_or_else(|| format!("accessList[{i}].address is required"))?;
        let address = check_address_str(addr).map_err(|e| format!("accessList[{i}].address: {e}"))?.bytes;
        let keys = match obj.get("storageKeys") {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(k)) => k.as_slice(),
            Some(_) => return Err(format!("accessList[{i}].storageKeys must be an array")),
        };
        total_keys += keys.len();
        if total_keys > MAX_ACCESS_LIST_STORAGE_KEYS {
            return Err(format!("accessList carries more than {MAX_ACCESS_LIST_STORAGE_KEYS} storage keys"));
        }
        let storage_keys = keys
            .iter()
            .enumerate()
            .map(|(j, k)| {
                let bad = || format!("accessList[{i}].storageKeys[{j}] must be 0x + 32 bytes (64 hex digits)");
                let h = k
                    .as_str()
                    .and_then(|s| s.strip_prefix("0x"))
                    .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(bad)?;
                let mut key = [0u8; 32];
                for (n, pair) in h.as_bytes().chunks(2).enumerate() {
                    // ASCII hex digits (checked above).
                    let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                    key[n] = (digit(pair[0]) << 4) | digit(pair[1]);
                }
                Ok(key)
            })
            .collect::<std::result::Result<Vec<_>, String>>()?;
        out.push(AccessListItem { address, storage_keys });
    }
    Ok(out)
}

/// An access list in its canonical JSON-RPC form: `[{address, storageKeys}]`,
/// addresses EIP-55 checksummed, keys lower-case 0x-hex.
pub(crate) fn access_list_json(list: &[AccessListItem]) -> serde_json::Value {
    let hex = |b: &[u8]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    serde_json::Value::Array(
        list.iter()
            .map(|e| {
                serde_json::json!({
                    "address": outscript::address::eip55(&e.address),
                    "storageKeys": e.storage_keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

/// Total storage keys of an access list.
pub(crate) fn access_list_key_count(list: &[AccessListItem]) -> usize {
    list.iter().map(|e| e.storage_keys.len()).sum()
}

fn access_list_rlp(list: &[AccessListItem]) -> Vec<outscript::rlp::RlpItem> {
    use outscript::rlp::RlpItem;
    list.iter()
        .map(|e| {
            let keys = e.storage_keys.iter().map(|k| RlpItem::Bytes(k.to_vec())).collect();
            RlpItem::List(vec![RlpItem::Bytes(e.address.to_vec()), RlpItem::List(keys)])
        })
        .collect()
}

/// The largest chain id whose legacy `v` (`chain_id*2 + 35 + parity`) fits a u64.
const MAX_CHAIN_ID: u64 = (u64::MAX - 36) / 2;

fn check_chain_id(chain_id: u64) -> Result<()> {
    if chain_id == 0 {
        return Err(Error::Env("chain id is required (0 would sign a transaction replayable on every chain)".into()));
    }
    if chain_id > MAX_CHAIN_ID {
        return Err(Error::Env(format!("chain id {chain_id} is out of range")));
    }
    Ok(())
}

/// Attach an ECDSA signature (`r`, low-`s`, recovery `parity` 0/1) to an
/// unsigned tx and serialize it. Legacy EIP-155: v = chain_id*2 + 35 + parity;
/// typed transactions (EIP-2930, EIP-1559): v = yParity (0/1).
pub fn attach_signature(mut tx: EvmTx, r: &[u8], s: &[u8], parity: u8) -> Result<Vec<u8>> {
    if parity > 1 {
        return Err(Error::Env(format!("bad signature parity {parity}")));
    }
    check_chain_id(tx.chain_id)?;
    tx.signed = true;
    tx.r = U256::from_be_bytes(r).map_err(oserr)?;
    tx.s = U256::from_be_bytes(s).map_err(oserr)?;
    tx.y = if tx.tx_type == EvmTxType::Legacy {
        U256::from(tx.chain_id * 2 + 35 + parity as u64)
    } else {
        U256::from(parity)
    };
    tx.to_bytes().map_err(oserr)
}

/// EIP-191 `personal_sign`: sign `message` under the EVM prefix
/// `"\x19Ethereum Signed Message:\n<len>" + message`, keccak-hashed, with the
/// account's DKLs key. Returns the 65-byte `R ‖ S ‖ V` signature (V ∈ {27, 28},
/// low-S normalized) that off-chain verifiers / ecrecover expect.
pub fn personal_sign(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    message: &[u8],
) -> Result<Vec<u8>> {
    let acct = account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "ethereum" {
        return Err(Error::Env("personal_sign is EVM-only".into()));
    }
    let tweak = il_to_tweak(&acct.il)?;

    let mut full = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    full.extend_from_slice(message);
    let digest = keccak256(&full);
    sign_digest_rsv(env, &acct, &tweak, unlock, &digest)
}

/// DKLs-sign a pre-computed 32-byte Ethereum digest for `account_id`, returning
/// the 65-byte `R || S || V` (V ∈ {27, 28}) signature off-chain verifiers
/// expect. Used by `personal_sign` and `eth_signTypedData` (the digest is the
/// EIP-712 hash). `account_id` must be an ethereum account.
pub fn sign_eth_digest(
    env: &Env,
    account_id: &str,
    unlock: &[(String, String)],
    digest: &[u8; 32],
) -> Result<Vec<u8>> {
    let acct = account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "ethereum" {
        return Err(Error::Env("eth digest signing is EVM-only".into()));
    }
    let tweak = il_to_tweak(&acct.il)?;
    sign_digest_rsv(env, &acct, &tweak, unlock, digest)
}

/// Shared tail: DKLs-sign `digest`, low-S normalize, and pack R || S || V.
fn sign_digest_rsv(
    env: &Env,
    acct: &account::Account,
    tweak: &[u8; 32],
    unlock: &[(String, String)],
    digest: &[u8; 32],
) -> Result<Vec<u8>> {
    let (r, s, v) = wallet::dkls_sign_digest_at(env, &acct.wallet, unlock, &acct.path, tweak, digest)?;
    let (s, v) = normalize_low_s(s, v);
    let mut sig = Vec::with_capacity(65);
    sig.extend_from_slice(&pad32(&r));
    sig.extend_from_slice(&pad32(&s));
    sig.push(27 + v);
    Ok(sig)
}

/// DKLs-sign a 32-byte `digest` with `acct`'s secp256k1 key (its HD path and IL
/// tweak applied) into the 65-byte recoverable `r || s || v` form, low-S, with
/// `v` the raw recovery id (0/1). The chain-neutral core that Tron signs its
/// transaction ids with; EVM callers add their own `v` offset.
pub fn sign_digest_recoverable(
    env: &Env,
    acct: &account::Account,
    unlock: &[(String, String)],
    digest: &[u8; 32],
) -> Result<[u8; 65]> {
    let tweak = il_to_tweak(&acct.il)?;
    let (r, s, v) = wallet::dkls_sign_digest_at(env, &acct.wallet, unlock, &acct.path, &tweak, digest)?;
    let (s, v) = normalize_low_s(s, v);
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&pad32(&r));
    sig[32..64].copy_from_slice(&pad32(&s));
    sig[64] = v;
    Ok(sig)
}

/// The EIP-191 keccak digest for `message` — the hash `personal_sign` signs and
/// ecrecover uses to recover the signer.
pub fn personal_sign_digest(message: &[u8]) -> [u8; 32] {
    let mut full = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    full.extend_from_slice(message);
    keccak256(&full)
}

/// Recover the 0x-address that signed a serialized EVM transaction.
pub fn recover_sender(raw: &[u8]) -> Result<String> {
    let tx = EvmTx::from_bytes(raw).map_err(oserr)?;
    tx.sender_address().map_err(oserr)
}

/// Recover the EIP-55 signer address from an EIP-191 personal-sign `message`
/// and its 65-byte `R || S || V` signature (`web3_provider` / `personal_ecRecover`).
pub fn personal_ec_recover(message: &[u8], signature: &[u8]) -> Result<String> {
    recover_digest_address(&personal_sign_digest(message), signature).map_err(|e| Error::Env(format!("personal_ecRecover: {e}")))
}

/// The EIP-55 address whose key made the 65-byte `R || S || V` signature over
/// `digest`. V is 27/28 or a raw 0/1 recovery id.
pub fn recover_digest_address(digest: &[u8; 32], signature: &[u8]) -> Result<String> {
    use purecrypto::bignum::BoxedUint;
    use purecrypto::ec::boxed::BoxedEcdsaSignature;
    use purecrypto::ec::CurveId;
    if signature.len() != 65 {
        return Err(Error::Env("signature must be 65 bytes".into()));
    }
    let r = BoxedUint::from_be_bytes(&signature[0..32]);
    let s = BoxedUint::from_be_bytes(&signature[32..64]);
    let recid = if signature[64] >= 27 { signature[64] - 27 } else { signature[64] };
    let sig = BoxedEcdsaSignature::from_components(r, s);
    let pk = sig.recover_prehash(CurveId::Secp256k1, digest, recid).map_err(|e| Error::Env(format!("{e:?}")))?;
    let addr = outscript::hash::ether_hash(&pk.to_sec1()); // strips the 0x04 prefix
    Ok(outscript::address::eip55(&addr))
}

/// A device's 64/65-byte signature over `digest`, as `R || S || V` with V
/// 27/28 — accepted only if it recovers to `address` (an EVM `0x…` address).
/// The V the device reported is tried first, then the other parity: what
/// decides is the recovered signer.
pub fn rsv_for_address(digest: &[u8; 32], signature: &[u8], address: &str) -> Result<[u8; 65]> {
    if signature.len() != 64 && signature.len() != 65 {
        return Err(Error::Env(format!("signature must be 64/65 bytes, got {}", signature.len())));
    }
    let hint = match signature.get(64).copied() {
        Some(v) if v >= 35 => ((v as u64 - 35) % 2) as u8,
        Some(v) if v >= 27 => (v - 27) & 1,
        Some(v) => v & 1,
        None => 0,
    };
    let mut rsv = [0u8; 65];
    rsv[..64].copy_from_slice(&signature[..64]);
    for parity in [hint, 1 - hint] {
        rsv[64] = 27 + parity;
        if recover_digest_address(digest, &rsv).is_ok_and(|from| from.eq_ignore_ascii_case(address)) {
            return Ok(rsv);
        }
    }
    Err(Error::Env(format!("the signature is not from {address}")))
}

fn parse_dec(s: &str) -> Result<U256> {
    if s.is_empty() {
        return Ok(U256::ZERO);
    }
    s.parse::<U256>().map_err(|e| Error::Env(format!("bad decimal amount {s:?}: {e}")))
}

/// The account IL (stored as a decimal JSON string) as a 32-byte tweak. A
/// Null/absent IL means the account uses null derivation — it IS the group key
/// — so the tweak is the zero tweak (child at tweak 0 == the group key), and
/// signing verifies under `evm_address(group_pub)`.
fn il_to_tweak(il: &serde_json::Value) -> Result<[u8; 32]> {
    let Some(dec) = il.as_str() else { return Ok([0u8; 32]) };
    let n = BigInt::parse_bytes(dec.as_bytes(), 10).ok_or_else(|| Error::Env("bad IL".into()))?;
    let (_, mut b) = n.to_bytes_be();
    while b.len() < 32 {
        b.insert(0, 0);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[b.len() - 32..]);
    Ok(out)
}

fn secp_n() -> BigInt {
    BigInt::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).unwrap()
}

/// Right-align `b` into a 32-byte big-endian buffer.
fn pad32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = b.len().min(32);
    out[32 - n..].copy_from_slice(&b[b.len() - n..]);
    out
}

/// Enforce EIP-2 low-s: if s > n/2, replace with n-s and flip the parity.
fn normalize_low_s(s: Vec<u8>, v: u8) -> (Vec<u8>, u8) {
    let n = secp_n();
    let half = &n >> 1;
    let sv = BigInt::from_bytes_be(Sign::Plus, &s);
    if sv > half {
        let (_, mut b) = (&n - &sv).to_bytes_be();
        while b.len() < 32 {
            b.insert(0, 0);
        }
        (b, v ^ 1)
    } else {
        (s, v)
    }
}

#[cfg(test)]
mod attach_signature_tests {
    use super::*;

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    fn base(kind: EvmTxType) -> EvmTx {
        let mut tx = EvmTx::default();
        tx.tx_type = kind;
        tx
    }

    // go-ethereum core/types/transaction_test.go: emptyEip2718Tx signed as
    // signedEip2718Tx. A typed transaction carries yParity, not an EIP-155 v.
    #[test]
    fn eip2930_gets_y_parity() {
        let mut tx = base(EvmTxType::Eip2930);
        tx.chain_id = 1;
        tx.nonce = 3;
        tx.to = "0xb94f5374fce5edbc8e2a8697c15331677e6ebf0b".into();
        tx.value = U256::from(10u8);
        tx.gas = 25000;
        tx.gas_fee_cap = U256::from(1u8);
        tx.data = unhex("5544");
        let r = unhex("c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b2660");
        let s = unhex("32f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d37521");
        let raw = attach_signature(tx, &r, &s, 1).unwrap();
        assert_eq!(
            raw,
            unhex("01f8630103018261a894b94f5374fce5edbc8e2a8697c15331677e6ebf0b0a825544c001a0c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b2660a032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d37521")
        );
    }

    // Legacy keeps the EIP-155 v: the EIP-155 specification's example.
    #[test]
    fn legacy_keeps_eip155_v() {
        let mut tx = base(EvmTxType::Legacy);
        tx.chain_id = 1;
        tx.nonce = 9;
        tx.to = "0x3535353535353535353535353535353535353535".into();
        tx.value = U256::from(1_000_000_000_000_000_000u64);
        tx.gas = 21000;
        tx.gas_fee_cap = U256::from(20_000_000_000u64);
        let r = unhex("28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276");
        let s = unhex("67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
        let raw = attach_signature(tx, &r, &s, 0).unwrap();
        assert_eq!(
            raw,
            unhex("f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83")
        );
    }

    // EIP-1559 keeps yParity.
    #[test]
    fn eip1559_keeps_y_parity() {
        let mut tx = base(EvmTxType::Eip1559);
        tx.chain_id = 137;
        tx.gas = 21000;
        tx.gas_fee_cap = U256::from(100u8);
        tx.gas_tip_cap = U256::from(2u8);
        tx.to = "0x3535353535353535353535353535353535353535".into();
        let raw = attach_signature(tx, &[1; 32], &[2; 32], 1).unwrap();
        let back = EvmTx::from_bytes(&raw).unwrap();
        assert_eq!(back.y, U256::from(1u8));
    }
}

#[cfg(test)]
mod eip55_tests {
    use super::*;

    // The EIP-55 specification's test vectors.
    const VECTORS: [&str; 8] = [
        // all caps
        "0x52908400098527886E0F7030069857D2E4169EE7",
        "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
        // all lower
        "0xde709f2102306220921060314715629080e2fb77",
        "0x27b1fdb04752bbc536007a920d24acb045561c26",
        // normal
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];

    #[test]
    fn spec_vectors_are_their_own_checksum() {
        for v in VECTORS {
            let c = check_address(v).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(c.checksummed, v, "{v}");
            assert_eq!(c.checksummed, outscript::address::eip55(&c.bytes));
        }
    }

    #[test]
    fn every_single_case_flip_is_refused() {
        for v in &VECTORS[4..] {
            for (i, ch) in v.char_indices().skip(2).filter(|(_, c)| c.is_ascii_alphabetic()) {
                let flipped: char = if ch.is_ascii_uppercase() { ch.to_ascii_lowercase() } else { ch.to_ascii_uppercase() };
                let mut bad = v.to_string();
                bad.replace_range(i..i + 1, &flipped.to_string());
                if bad[2..].bytes().any(|b| b.is_ascii_uppercase()) && bad[2..].bytes().any(|b| b.is_ascii_lowercase()) {
                    let err = check_address(&bad).unwrap_err().to_string();
                    assert!(err.contains("bad EIP-55 checksum"), "{bad}: {err}");
                    assert!(validate_to(&bad, &[]).is_err(), "{bad}");
                }
            }
        }
    }

    #[test]
    fn lowercase_and_uppercase_pass_with_a_warning() {
        let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let lower = good.to_lowercase();
        let upper = format!("0x{}", good[2..].to_uppercase());
        for s in [&lower, &upper] {
            let c = check_address(s).unwrap();
            assert!(!c.has_checksum);
            assert_eq!(c.checksummed, good);
            let w = no_checksum_warning(s, "to").expect("warning");
            assert_eq!(w["code"], NO_CHECKSUM_WARNING);
            assert_eq!(w["field"], "to");
        }
        assert!(check_address(good).unwrap().has_checksum);
        assert!(no_checksum_warning(good, "to").is_none());
        // Digits only: no letters, so nothing a checksum could have carried.
        assert!(no_checksum_warning("0x0000000000000000000000000000000000000001", "to").is_none());
        // Refused addresses are errors, not warnings.
        assert!(no_checksum_warning("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "to").is_none());
    }

    fn req(to: &str, data: Vec<u8>) -> EvmTxRequest {
        EvmTxRequest {
            nonce: 0,
            gas: 21000,
            max_fee: "1".into(),
            max_priority: "0".into(),
            to: to.into(),
            value: "1".into(),
            data,
            chain_id: 1,
            eip1559: false,
        }
    }

    /// `build_unsigned` is what the hardware, air-gap and Bitfi signers build
    /// with: it refuses a bad checksum itself.
    #[test]
    fn build_unsigned_checks_the_recipient() {
        let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert!(build_unsigned(&req(good, vec![])).is_ok());
        assert!(build_unsigned(&req(&good.to_lowercase(), vec![])).is_ok());
        let err = build_unsigned(&req("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", vec![])).unwrap_err().to_string();
        assert!(err.contains("bad EIP-55 checksum"), "{err}");
        assert!(build_unsigned(&req("0x1234", vec![])).is_err());
        // Contract creation: `0x` or empty, with init code only.
        assert!(build_unsigned(&req("0x", vec![0x60])).is_ok());
        assert!(build_unsigned(&req("", vec![0x60])).is_ok());
        assert!(build_unsigned(&req("", vec![])).is_err());
        assert!(build_unsigned(&req("0x", vec![])).is_err());
    }

    /// The access-list shape is checked, and canonicalised on the way out.
    #[test]
    fn parse_access_list_checks_the_shape() {
        use serde_json::json;
        let key = format!("0x{}", "Ab".repeat(32));
        let ok = json!([{ "address": "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", "storageKeys": [key] },
                        { "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" }]);
        let list = parse_access_list(Some(&ok)).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].storage_keys, vec![[0xab; 32]]);
        assert!(list[1].storage_keys.is_empty());
        assert_eq!(access_list_key_count(&list), 1);
        assert_eq!(
            access_list_json(&list),
            json!([{ "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "storageKeys": [key.to_lowercase()] },
                   { "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "storageKeys": [] }])
        );
        assert!(parse_access_list(None).unwrap().is_empty());
        assert!(parse_access_list(Some(&json!(null))).unwrap().is_empty());
        assert!(parse_access_list(Some(&json!([]))).unwrap().is_empty());

        let a = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        for (bad, why) in [
            (json!({ "address": a }), "must be an array"),
            (json!([a]), "must be an object"),
            (json!([{ "storageKeys": [] }]), "address is required"),
            (json!([{ "address": "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" }]), "checksum"),
            (json!([{ "address": "0x1234" }]), "20-byte"),
            (json!([{ "address": a, "storageKeys": ["0x01"] }]), "32 bytes"),
            (json!([{ "address": a, "storageKeys": [format!("0x{}", "zz".repeat(32))] }]), "32 bytes"),
            (json!([{ "address": a, "storageKeys": ["ab".repeat(32)] }]), "32 bytes"),
            (json!([{ "address": a, "storageKeys": [1] }]), "32 bytes"),
            (json!([{ "address": a, "storageKeys": "0x" }]), "must be an array"),
            (json!([{ "address": a, "slots": [] }]), "unknown field"),
        ] {
            let err = parse_access_list(Some(&bad)).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
        // The caps.
        let many: Vec<_> = (0..=MAX_ACCESS_LIST_ADDRESSES).map(|_| json!({ "address": a })).collect();
        assert!(parse_access_list(Some(&json!(many))).unwrap_err().contains("addresses"));
        let keys: Vec<_> = (0..MAX_ACCESS_LIST_STORAGE_KEYS / 2 + 1).map(|_| key.clone()).collect();
        let two = json!([{ "address": a, "storageKeys": keys }, { "address": a, "storageKeys": keys }]);
        assert!(parse_access_list(Some(&two)).unwrap_err().contains("storage keys"));
    }

    /// A non-empty access list upgrades a legacy request to EIP-2930 and
    /// rides along on an EIP-1559 one; it is in the signed preimage either way.
    #[test]
    fn build_unsigned_carries_the_access_list() {
        let to = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let al = vec![AccessListItem { address: [0x11; 20], storage_keys: vec![[0x22; 32]] }];
        let legacy = build_unsigned_with_access_list(&req(to, vec![]), &al).unwrap();
        assert_eq!(legacy.tx_type, EvmTxType::Eip2930);
        assert_eq!(legacy.gas_fee_cap, U256::from(1u64));
        let pre = legacy.sign_bytes().unwrap();
        assert_eq!(pre[0], 0x01);
        assert!(pre.windows(32).any(|w| w == [0x22; 32]));
        let mut r = req(to, vec![]);
        r.eip1559 = true;
        let dynamic = build_unsigned_with_access_list(&r, &al).unwrap();
        assert_eq!(dynamic.tx_type, EvmTxType::Eip1559);
        let pre = dynamic.sign_bytes().unwrap();
        assert_eq!(pre[0], 0x02);
        assert!(pre.windows(20).any(|w| w == [0x11; 20]));
        // Without a list nothing changes.
        assert_eq!(build_unsigned_with_access_list(&req(to, vec![]), &[]).unwrap().tx_type, EvmTxType::Legacy);
    }
}
