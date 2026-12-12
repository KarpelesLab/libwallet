//! `KeyTool:*` — a memory-only key workbench: import keys in many formats,
//! list the addresses they control, export them, sign and verify messages,
//! and build / sign Bitcoin-family, EVM and Solana transactions with them
//! ([`super::keytool_btc`], [`super::keytool_evm`], [`super::keytool_sol`]). See [`crate::keytool`]
//! and `docs/keytool.md`.
//!
//! Nothing here touches the database: keys live in process memory under the
//! session `open` returns, until `close`, `remove` or the process ends. Only
//! `export` returns secret material, and only when asked. Only the requests
//! documented as online (`btcUtxos`, `btcTipHeight`, `evmFill`,
//! `evmBlockNumber`, `solPrepare`, `solSlot`, …, or an
//! `Online` / `Fill` / `Prepare` / `Simulate` / `Send` / `Broadcast` flag) touch the
//! network, and never while the session lock is held.

use base64::Engine;
use serde_json::{json, Map, Value};

use super::{ApiError, ApiResult};
use crate::keytool::{self, addr, export, import, message, Curve, HeldKey, ScriptKind, Session};

/// Route `KeyTool:<action>`. Async so that actions needing the network (fee
/// estimates, UTXO lookups, broadcasts) can be added as one line each; the
/// native router drives it with `rt::block_on`, the browser awaits it.
///
/// Each async arm is boxed: their futures (RPC calls nested several deep)
/// would otherwise all be laid out inline in this one.
pub async fn route(action: &str, params: &Value) -> ApiResult {
    match action {
        "open" => open(),
        "close" => close(params),
        "import" => import_keys(params),
        "generate" => generate(params),
        "list" => list(params),
        "addresses" => addresses(params),
        "setLabel" => set_label(params),
        "remove" => remove(params),
        "lookup" => lookup(params),
        "export" => export_key(params),
        "signMessage" => sign_message(params),
        "verifyMessage" => verify_message(params),
        "evmSign" => Box::pin(super::keytool_evm::sign(params)).await,
        "evmPrepare" => Box::pin(super::keytool_evm::prepare(params)).await,
        "evmAttachSignature" => super::keytool_evm::attach_signature(params),
        "evmSignAuthorization" => super::keytool_evm::sign_authorization(params),
        "evmPreview" => super::keytool_evm::preview(params),
        "evmFill" => Box::pin(super::keytool_evm::fill(params)).await,
        "evmBroadcast" => Box::pin(super::keytool_evm::broadcast(params)).await,
        "evmBalance" => Box::pin(super::keytool_evm::balance(params)).await,
        "evmBlockNumber" => Box::pin(super::keytool_evm::block_number(params)).await,
        "evmDefaultRpc" => super::keytool_evm::default_rpcs(params),
        "solBuild" => Box::pin(super::keytool_sol::build(params)).await,
        "solSign" => super::keytool_sol::sign(params),
        "solAddSignatures" => super::keytool_sol::add_signatures(params),
        "solInspect" => super::keytool_sol::inspect(params),
        "solPrepare" => Box::pin(super::keytool_sol::prepare(params)).await,
        "solSimulate" => Box::pin(super::keytool_sol::simulate(params)).await,
        "solSend" => Box::pin(super::keytool_sol::send(params)).await,
        "solSlot" => Box::pin(super::keytool_sol::slot(params)).await,
        "solLookupTable" => Box::pin(super::keytool_sol::lookup_table(params)).await,
        "btcPlan" => Box::pin(super::keytool_btc::plan(params)).await,
        "btcSign" => Box::pin(super::keytool_btc::sign(params)).await,
        "btcPsbt" => Box::pin(super::keytool_btc::psbt_export(params)).await,
        "btcPsbtSign" => super::keytool_btc::psbt_sign(params),
        "btcPsbtCombine" => super::keytool_btc::psbt_combine(params),
        "btcPsbtFinalize" => super::keytool_btc::psbt_finalize(params),
        "btcPsbtExtract" => super::keytool_btc::psbt_extract(params),
        "btcPreview" => super::keytool_btc::preview(params),
        "btcTxid" => super::keytool_btc::txid(params),
        "btcTipHeight" => Box::pin(super::keytool_btc::tip_height_request(params)).await,
        "btcUtxos" => Box::pin(super::keytool_btc::utxos(params)).await,
        "btcFeeRate" => Box::pin(super::keytool_btc::fee_rate(params)).await,
        "btcBroadcast" => Box::pin(super::keytool_btc::broadcast(params)).await,
        _ => Err(ApiError::not_found(&format!("KeyTool:{action}"))),
    }
}

pub(super) fn text<'a>(params: &'a Value, name: &str) -> Result<&'a str, ApiError> {
    params.get(name).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| ApiError::new(400, format!("{name} required")))
}

pub(super) fn opt<'a>(params: &'a Value, name: &str) -> Option<&'a str> {
    params.get(name).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub(super) fn bad(e: impl Into<String>) -> ApiError {
    ApiError::new(400, e)
}

pub(super) fn not_open() -> ApiError {
    ApiError::new(404, "KeyTool session not found (closed, or the app restarted): open a new one")
}

pub(super) fn session<T>(params: &Value, f: impl FnOnce(&Session) -> Result<T, ApiError>) -> Result<T, ApiError> {
    keytool::with_session(text(params, "Session")?, f).ok_or_else(not_open)?
}

fn session_mut<T>(params: &Value, f: impl FnOnce(&mut Session) -> Result<T, ApiError>) -> Result<T, ApiError> {
    keytool::with_session_mut(text(params, "Session")?, f).ok_or_else(not_open)?
}

fn held<'a>(s: &'a Session, params: &Value) -> Result<&'a HeldKey, ApiError> {
    let id = text(params, "Key")?;
    s.key(id).ok_or_else(|| ApiError::new(404, format!("no key {id:?} in this session")))
}

fn curve_param(params: &Value) -> Result<Option<Curve>, ApiError> {
    match opt(params, "Curve") {
        None => Ok(None),
        Some(c) => Curve::parse(c).map(Some).ok_or_else(|| bad(format!("unsupported Curve {c:?} (secp256k1 or ed25519)"))),
    }
}

fn address_json(e: &addr::AddressEntry) -> Value {
    let mut v = json!({ "Chain": e.chain, "Kind": e.kind.name(), "Label": e.kind.label(), "Address": e.address });
    if let Some(s) = &e.script {
        v["Script"] = keytool::hex(s).into();
    }
    v
}

/// The public description of a held key (never the secret).
fn key_json(k: &HeldKey) -> Value {
    let src = k.source();
    let mut summary = Map::new();
    for e in addr::addresses(k) {
        if k.watch_address().is_some() && e.kind.is_bitcoin() {
            summary.insert(format!("{}:{}", e.chain, e.kind.name()), e.address.into());
        } else if matches!(e.chain, "bitcoin" | "evm" | "tron" | "solana") {
            let name = if e.kind.is_bitcoin() { format!("bitcoin:{}", e.kind.name()) } else { e.chain.to_string() };
            summary.insert(name, e.address.into());
        }
    }
    let public = k.public_hex();
    json!({
        "Id": k.id(),
        "Label": k.label(),
        "Curve": k.curve().name(),
        "KeyType": k.key_type(),
        "Watch": k.is_watch(),
        "PublicKey": if public.is_empty() { Value::Null } else { public.into() },
        "XOnly": k.is_xonly(),
        "Compressed": k.compressed(),
        "Source": {
            "Type": src.kind, "Format": src.format, "Encoding": src.encoding,
            "Path": src.path, "Hint": src.hint, "WifVersion": src.wif_version,
            "Bip32": src.origin.as_ref().map(|o| json!({ "Fingerprint": keytool::hex(&o.fingerprint), "Path": o.path })),
        },
        "Addresses": summary,
    })
}

/// `KeyTool:open` {} — a new empty session. Returns `{Session, MaxKeys}`.
fn open() -> ApiResult {
    let id = keytool::open().map_err(|e| ApiError::new(429, e))?;
    Ok(json!({ "Session": id, "MaxKeys": keytool::MAX_KEYS }))
}

/// `KeyTool:close` {Session} — forget the session and wipe its keys.
fn close(params: &Value) -> ApiResult {
    Ok(json!({ "Closed": keytool::close(text(params, "Session")?) }))
}

/// Paths from `Path` (one) or `Paths` (strings, or `{Path, Curve?, Label?}`).
fn path_specs(params: &Value, default_curve: Option<Curve>) -> Result<Vec<import::PathSpec>, ApiError> {
    let mut out = Vec::new();
    if let Some(p) = opt(params, "Path") {
        out.push(import::PathSpec::new(p, default_curve, "").map_err(bad)?);
    }
    match params.get("Paths") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for item in list {
                let spec = match item {
                    Value::String(p) => import::PathSpec::new(p, default_curve, ""),
                    Value::Object(o) => {
                        let p = o.get("Path").and_then(Value::as_str).ok_or_else(|| bad("each Paths entry needs a Path"))?;
                        let c = match o.get("Curve").and_then(Value::as_str) {
                            Some(c) => Some(Curve::parse(c).ok_or_else(|| bad(format!("unsupported Curve {c:?}")))?),
                            None => default_curve,
                        };
                        import::PathSpec::new(p, c, o.get("Label").and_then(Value::as_str).unwrap_or(""))
                    }
                    _ => return Err(bad("Paths must be strings or {Path, Curve?, Label?}")),
                }
                .map_err(bad)?;
                out.push(spec);
            }
        }
        Some(_) => return Err(bad("Paths must be a list")),
    }
    Ok(out)
}

/// A private-key import's key type (`seed` / `scalar`) and input format:
/// `KeyType` is the key type; `Format` is too when it says `seed` or
/// `scalar` (the older name), otherwise — next to a `KeyType`, as in an
/// Ambiguous reply's candidate — the input format (`hex`, `base58`, …).
fn import_key_type(params: &Value) -> Result<(&str, &str), ApiError> {
    let format = opt(params, "Format").unwrap_or("");
    let key_type = opt(params, "KeyType").unwrap_or("");
    if !matches!(key_type, "" | "seed" | "scalar") {
        return Err(bad(format!("unsupported KeyType {key_type:?} (seed or scalar)")));
    }
    match (format, key_type) {
        ("" | "seed" | "scalar", "") => Ok((format, "")),
        ("", _) => Ok((key_type, "")),
        ("seed" | "scalar", _) if format == key_type => Ok((key_type, "")),
        ("seed" | "scalar", _) => Err(bad(format!("Format {format:?} and KeyType {key_type:?} disagree"))),
        (_, "") => Err(bad(format!("unsupported Format {format:?} (seed or scalar; KeyType is its alias)"))),
        (_, _) => Ok((key_type, format)),
    }
}

/// `KeyTool:import` {Session, Type?, Label?, …} — add keys to the session.
/// `Type`:
/// - `privateKey` (default) {Key, Curve?, Encoding?, Format? | KeyType?
///   (`seed` / `scalar`, ed25519), Password? (keystore)}: any format
///   `Wallet:inspectPrivateKey` reads. When several readings remain after
///   Curve / Encoding / KeyType, nothing is imported and the reply is
///   `{Keys: [], Ambiguous: true, Candidates: [{Curve, Format, Encoding,
///   KeyType, Addresses}]}` (a candidate's `Format` is the INPUT format,
///   `hex`, `base58`, …; with `KeyType` given, such a `Format` narrows to
///   that input format, so a candidate's fields can be sent back as they
///   are); a keystore without its password gives `{Keys: [],
///   NeedsPassword: true, ClaimedAddress}`.
/// - `mnemonic` {Mnemonic, Passphrase?, Path? | Paths?, Curve?, Index?}: one
///   key per path; with no path, the standard set (BIP-84/86/49/44 Bitcoin,
///   EVM, Tron, Solana) at address `Index` (default 0).
/// - `xprv` {Key, Path? | Paths?}: an xprv / tprv / yprv / zprv / uprv /
///   vprv (a key origin `[fingerprint/path]` may precede it), one key per
///   path below it (default: the key itself).
/// - `watch` {Key | Address | PublicKey, Chain?, Curve?, Origin?, Path? |
///   Paths? | Range?}: watch-only keys, held with no secret (`Watch: true`):
///   an address (Bitcoin-family, EVM, Tron, Solana; `Chain` picks the
///   network when several read it), a public key (hex: 33-byte compressed,
///   65-byte uncompressed, 32-byte x-only with `Curve` secp256k1 or ed25519
///   with `Curve` ed25519; or base58 ed25519), or an xpub / tpub / ypub /
///   zpub / upub / vpub with the public children at `Paths` (non-hardened)
///   or `Range` {Branch? ("0"), Start? (0), Count}: `m/Branch/Start` …
///   (default: the key itself). An extended key's origin
///   (`[fingerprint/path]xpub…`, or `Origin`) goes into exported PSBTs'
///   BIP-32 records so its wallet recognises its inputs; without it they
///   name the xpub itself. `Key` is told apart by its form.
///
/// Returns `{Keys: [key], Added: [ids], Existing: [ids]}`: a key the session
/// already held keeps its id and is listed under `Existing`.
fn import_keys(params: &Value) -> ApiResult {
    let label = opt(params, "Label").unwrap_or("");
    let keys = match opt(params, "Type").unwrap_or("privateKey") {
        "privateKey" => {
            let (kind, input_format) = import_key_type(params)?;
            let curve = curve_param(params)?.map(Curve::name).unwrap_or("");
            match import::private_key(text(params, "Key")?, curve, opt(params, "Encoding").unwrap_or(""), kind, input_format, opt(params, "Password"), label).map_err(bad)? {
                import::Outcome::Keys(k) => k,
                import::Outcome::NeedsPassword { claimed_address } => {
                    return Ok(json!({ "Keys": [], "NeedsPassword": true, "ClaimedAddress": claimed_address }));
                }
                import::Outcome::Ambiguous(candidates) => {
                    return Ok(json!({ "Keys": [], "Ambiguous": true, "Candidates": candidates }));
                }
            }
        }
        "mnemonic" => {
            let mut specs = path_specs(params, curve_param(params)?)?;
            if specs.is_empty() {
                let index = match params.get("Index") {
                    None | Some(Value::Null) => 0,
                    Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| bad("Index must be a non-negative integer"))?,
                };
                specs = import::standard_paths(index).map_err(bad)?;
            }
            if !label.is_empty() {
                let one = specs.len() == 1;
                for s in specs.iter_mut() {
                    s.label = if one { label.to_string() } else { format!("{label} {}", s.path) };
                }
            }
            import::mnemonic(text(params, "Mnemonic")?, opt(params, "Passphrase").unwrap_or(""), &specs).map_err(bad)?
        }
        "xprv" => import::xprv(text(params, "Key")?, &string_paths(params)?, label).map_err(bad)?,
        "watch" => watch_keys(params, label)?,
        other => return Err(bad(format!("unknown import Type {other:?} (privateKey, mnemonic, xprv, watch)"))),
    };
    session_mut(params, |s| add_all(s, keys))
}

/// `Path` and `Paths` as plain strings.
fn string_paths(params: &Value) -> Result<Vec<String>, ApiError> {
    let mut paths: Vec<String> = opt(params, "Path").map(|p| vec![p.to_string()]).unwrap_or_default();
    match params.get("Paths") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for p in list {
                paths.push(p.as_str().ok_or_else(|| bad("Paths must be strings"))?.to_string());
            }
        }
        Some(_) => return Err(bad("Paths must be a list")),
    }
    Ok(paths)
}

/// `Range` {Branch? ("0"), Start? (0), Count}: `m/Branch/Start` … as paths.
fn range_paths(range: &Value) -> Result<Vec<String>, ApiError> {
    let num = |name: &str, default: u64| -> Result<u64, ApiError> {
        match range.get(name) {
            None | Some(Value::Null) => Ok(default),
            Some(v) => v.as_u64().ok_or_else(|| bad(format!("Range.{name} must be a non-negative integer"))),
        }
    };
    let branch = match range.get("Branch") {
        None | Some(Value::Null) => "0".to_string(),
        Some(Value::String(b)) => b.trim().trim_start_matches("m/").trim_start_matches('m').trim_matches('/').to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err(bad("Range.Branch is a path like \"0\" (receive) or \"1\" (change)")),
    };
    let (start, count) = (num("Start", 0)?, num("Count", 0)?);
    if count == 0 || count > import::MAX_PATHS as u64 {
        return Err(bad(format!("Range.Count: 1 to {}", import::MAX_PATHS)));
    }
    if start + count > 0x8000_0000 {
        return Err(bad("Range: indexes must stay below 2^31"));
    }
    Ok((start..start + count).map(|i| if branch.is_empty() { format!("m/{i}") } else { format!("m/{branch}/{i}") }).collect())
}

/// `KeyTool:import` `Type: "watch"`: see [`import_keys`].
fn watch_keys(params: &Value, label: &str) -> Result<Vec<HeldKey>, ApiError> {
    let curve = curve_param(params)?;
    let chain = opt(params, "Chain");
    if let Some(a) = opt(params, "Address") {
        return Ok(vec![import::watch_address(a, chain, label).map_err(bad)?]);
    }
    if let Some(p) = opt(params, "PublicKey") {
        return Ok(vec![import::watch_pubkey(p, curve, label).map_err(bad)?]);
    }
    let key = opt(params, "Key").or_else(|| opt(params, "Xpub")).ok_or_else(|| bad("Key required (an address, a public key or an xpub)"))?;
    if import::is_extended_key(key) {
        let mut paths = string_paths(params)?;
        if let Some(r) = params.get("Range").filter(|r| !r.is_null()) {
            paths.extend(range_paths(r)?);
        }
        if paths.len() > import::MAX_PATHS {
            return Err(bad(format!("ask for at most {} derivation paths", import::MAX_PATHS)));
        }
        return import::watch_xpub(key, opt(params, "Origin"), &paths, label).map_err(bad);
    }
    let hexlike = key.strip_prefix("0x").unwrap_or(key);
    let is_pubkey_hex = matches!(hexlike.len(), 64 | 66 | 130) && hexlike.bytes().all(|b| b.is_ascii_hexdigit());
    if is_pubkey_hex {
        return Ok(vec![import::watch_pubkey(key, curve, label).map_err(bad)?]);
    }
    if curve == Some(Curve::Ed25519) && chain.is_none() {
        return Ok(vec![import::watch_pubkey(key, curve, label).map_err(bad)?]);
    }
    Ok(vec![import::watch_address(key, chain, label).map_err(bad)?])
}

fn add_all(s: &mut Session, keys: Vec<HeldKey>) -> ApiResult {
    let new = keys.iter().filter(|k| !s.keys().any(|h| h.identity() == k.identity())).count();
    if s.len() + new > keytool::MAX_KEYS {
        return Err(bad(format!("a KeyTool session holds at most {} keys", keytool::MAX_KEYS)));
    }
    let (mut added, mut existing) = (Vec::new(), Vec::new());
    for k in keys {
        let (id, dup) = s.add(k).map_err(bad)?;
        if dup { existing.push(id) } else { added.push(id) }
    }
    let mut ids: Vec<&String> = added.iter().chain(existing.iter()).collect();
    ids.dedup();
    let listed: Vec<Value> = s.keys().filter(|k| ids.iter().any(|i| *i == k.id())).map(key_json).collect();
    Ok(json!({ "Keys": listed, "Added": added, "Existing": existing }))
}

/// `KeyTool:generate` {Session, Curve, Label?} — a fresh key from the OS RNG.
/// Returns `{Key: key}`. Export it if it is to outlive the session.
fn generate(params: &Value) -> ApiResult {
    let curve = curve_param(params)?.ok_or_else(|| bad("Curve required (secp256k1 or ed25519)"))?;
    let key = import::generate(curve, opt(params, "Label").unwrap_or("")).map_err(ApiError::internal)?;
    session_mut(params, |s| {
        let (id, _) = s.add(key).map_err(bad)?;
        Ok(json!({ "Key": key_json(s.key(&id).expect("just added")) }))
    })
}

/// `KeyTool:list` {Session} — `{Keys: [{Id, Label, Curve, KeyType (`watch`
/// for a watch-only key), Watch, PublicKey (null for a watch-only address),
/// XOnly, Compressed, Source: {Type, Format, Encoding, Path, Hint,
/// WifVersion, Bip32: {Fingerprint, Path}?}, Addresses: {evm, tron,
/// bitcoin:p2wpkh, bitcoin:p2tr, …} | {solana}}]}`.
fn list(params: &Value) -> ApiResult {
    session(params, |s| Ok(json!({ "Keys": s.keys().map(key_json).collect::<Vec<_>>() })))
}

/// `KeyTool:addresses` {Session, Key?, Chains?} — every address of each key
/// (or of `Key`): `{Keys: [{Id, Addresses: [{Chain, Kind, Label, Address,
/// Script?}]}]}`. `Chains` keeps only those chains (`bitcoin`,
/// `bitcoin-testnet`, `litecoin`, `dogecoin`, `bitcoin-cash`, `monacoin`,
/// `zcash`, `evm`, `tron`, `solana`).
fn addresses(params: &Value) -> ApiResult {
    let chains: Vec<String> = match params.get("Chains") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(c)) => vec![c.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|c| c.as_str().map(str::to_owned)).collect(),
        Some(_) => return Err(bad("Chains must be a list")),
    };
    session(params, |s| {
        let keys: Vec<&HeldKey> = if opt(params, "Key").is_some() { vec![held(s, params)?] } else { s.keys().collect() };
        let out: Vec<Value> = keys
            .iter()
            .map(|k| {
                let list: Vec<Value> = addr::addresses(k).iter().filter(|e| chains.is_empty() || chains.iter().any(|c| c == e.chain)).map(address_json).collect();
                json!({ "Id": k.id(), "Label": k.label(), "Addresses": list })
            })
            .collect();
        Ok(json!({ "Keys": out }))
    })
}

/// `KeyTool:setLabel` {Session, Key, Label}.
fn set_label(params: &Value) -> ApiResult {
    let id = text(params, "Key")?;
    let label = params.get("Label").and_then(Value::as_str).unwrap_or("");
    session_mut(params, |s| {
        if !s.set_label(id, label) {
            return Err(ApiError::new(404, format!("no key {id:?} in this session")));
        }
        Ok(key_json(s.key(id).expect("exists")))
    })
}

/// `KeyTool:remove` {Session, Key} — forget one key (its secret is wiped).
fn remove(params: &Value) -> ApiResult {
    let id = text(params, "Key")?;
    session_mut(params, |s| Ok(json!({ "Removed": s.remove(id) })))
}

/// `KeyTool:lookup` {Session, Address | Script (hex scriptPubKey) | PublicKey
/// (hex)} — which held key owns it: `{Found, Key?, Chain?, Kind?}`.
fn lookup(params: &Value) -> ApiResult {
    session(params, |s| {
        if let Some(a) = opt(params, "Address") {
            return Ok(match s.key_by_address(a) {
                Some((k, r)) => json!({ "Found": true, "Key": k.id(), "Chain": r.chain, "Kind": r.kind.name() }),
                None => json!({ "Found": false }),
            });
        }
        let raw = |name: &str| -> Result<Option<Vec<u8>>, ApiError> {
            match opt(params, name) {
                None => Ok(None),
                Some(h) => unhex(h.strip_prefix("0x").unwrap_or(h)).map(Some).ok_or_else(|| bad(format!("{name} must be hex"))),
            }
        };
        if let Some(script) = raw("Script")? {
            return Ok(match s.key_by_script(&script) {
                Some((k, kind)) => json!({ "Found": true, "Key": k.id(), "Kind": kind.name() }),
                None => json!({ "Found": false }),
            });
        }
        if let Some(pk) = raw("PublicKey")? {
            return Ok(match s.key_by_pubkey(&pk, curve_param(params)?) {
                Some(k) => json!({ "Found": true, "Key": k.id(), "Curve": k.curve().name() }),
                None => json!({ "Found": false }),
            });
        }
        Err(bad("Address, Script or PublicKey required"))
    })
}

/// `KeyTool:export` {Session, Key, Format, …} — the key's secret, in
/// `Format`: `hex`; `wif` {Compressed?, Chain? | WifVersion?, ScriptType?
/// (Electrum prefix: p2pkh, p2wpkh, p2wpkh-p2sh)}; `solana` (base58
/// keypair) or `solana-json`; `keystore` {Password, ScryptN? (2^12..2^18,
/// default 2^18)}. Returns `{Format, Key, …}`. Treat it like the key itself.
fn export_key(params: &Value) -> ApiResult {
    let scrypt_log_n = match params.get("ScryptN") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v.as_u64().filter(|n| n.is_power_of_two()).ok_or_else(|| bad("ScryptN must be a power of two"))?;
            Some(n.trailing_zeros() as u8)
        }
    };
    let wif_version = match params.get("WifVersion") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or_else(|| bad("WifVersion must be a byte"))?),
    };
    let req = export::ExportRequest {
        format: text(params, "Format")?,
        compressed: params.get("Compressed").and_then(Value::as_bool),
        chain: opt(params, "Chain"),
        wif_version,
        script: opt(params, "ScriptType"),
        password: opt(params, "Password"),
        scrypt_log_n,
    };
    session(params, |s| {
        let k = held(s, params)?;
        let mut out = export::export(k, &req).map_err(bad)?;
        out["Id"] = k.id().into();
        Ok(out)
    })
}

/// `Message` decoded per `MessageEncoding`: `utf8` (default), `hex` or
/// `base64`.
pub(super) fn message_bytes(params: &Value) -> Result<Vec<u8>, ApiError> {
    let m = params.get("Message").and_then(Value::as_str).ok_or_else(|| bad("Message required"))?;
    match opt(params, "MessageEncoding").unwrap_or("utf8") {
        "utf8" | "text" => Ok(m.as_bytes().to_vec()),
        "hex" => unhex(m.strip_prefix("0x").unwrap_or(m)).ok_or_else(|| bad("Message is not hex")),
        "base64" => base64::engine::general_purpose::STANDARD.decode(m).map_err(|_| bad("Message is not base64")),
        other => Err(bad(format!("unknown MessageEncoding {other:?} (utf8, hex, base64)"))),
    }
}

fn scheme(params: &Value) -> Result<message::Scheme, ApiError> {
    let s = text(params, "Scheme")?;
    message::Scheme::parse(s).ok_or_else(|| bad(format!("unknown Scheme {s:?} (evm, eip712, bitcoin, bip322, solana)")))
}

/// `KeyTool:signMessage` {Session, Key | Address, Scheme, Message,
/// MessageEncoding?, Chain?, Kind?} — sign with a held key, named by `Key`
/// or by one of its addresses (which also sets Chain and Kind). `Scheme`:
/// `evm` (EIP-191 personal_sign), `eip712` (typed data: Message is the
/// JSON document), `bitcoin` (legacy signed message,
/// BIP-137 header), `bip322` (BIP-322 simple; P2WPKH / P2TR), `solana`
/// (ed25519 over the bytes). Returns `{Scheme, Signature, Address, …}`.
fn sign_message(params: &Value) -> ApiResult {
    let scheme = scheme(params)?;
    let msg = message_bytes(params)?;
    session(params, |s| {
        let (key, mut chain, mut kind) = match (opt(params, "Key"), opt(params, "Address")) {
            (Some(_), _) => (held(s, params)?, None, None),
            (None, Some(a)) => {
                let (k, r) = s.key_by_address(a).ok_or_else(|| ApiError::new(404, format!("no key in this session controls {a}")))?;
                let bitcoin = r.kind.is_bitcoin();
                (k, bitcoin.then_some(r.chain), bitcoin.then_some(r.kind))
            }
            (None, None) => return Err(bad("Key or Address required")),
        };
        if let Some(c) = opt(params, "Chain") {
            chain = Some(c);
        }
        if let Some(k) = opt(params, "Kind") {
            kind = Some(ScriptKind::parse(k).ok_or_else(|| bad(format!("unknown Kind {k:?}")))?);
        }
        let mut out = message::sign(key, scheme, &msg, chain, kind).map_err(bad)?;
        out["Key"] = key.id().into();
        Ok(out)
    })
}

/// `KeyTool:verifyMessage` {Scheme, Message, MessageEncoding?, Signature,
/// Address, Chain?} — no session needed. Returns `{Scheme, Valid, Address,
/// Signer? (evm), Chain?, Chains? (bitcoin: the chains whose reading of the
/// address verified; with no Chain every chain the address is valid on is
/// tried)}`.
fn verify_message(params: &Value) -> ApiResult {
    let scheme = scheme(params)?;
    let msg = message_bytes(params)?;
    message::verify(scheme, &msg, text(params, "Signature")?, text(params, "Address")?, opt(params, "Chain")).map_err(bad)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect())
}
