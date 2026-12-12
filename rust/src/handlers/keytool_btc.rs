//! `KeyTool:btc*` — Bitcoin-family transactions from KeyTool keys
//! (`docs/keytool.md`), over the engine in [`crate::txbuild::bitcoin`]: one
//! transaction may spend coins of several held keys.
//!
//! Offline unless asked: `btcPlan`, `btcSign`, `btcPsbt*`, `btcPreview` and
//! `btcTxid` never touch the network without an `Online` / `Broadcast` flag;
//! `btcUtxos`, `btcFeeRate`, `btcTipHeight` and `btcBroadcast` do, at the
//! caller's `Rpc` or the chain's default (modchain) endpoint.
//!
//! The request layer adds privacy defaults the engine leaves to its caller:
//! change never silently goes back to an input's address (`Change` is
//! required), outputs (and unpinned inputs) are shuffled with the OS RNG
//! unless `Order` says otherwise, and the locktime is set against fee
//! sniping when the height is known.
//!
//! The KeyTool lock is never held across a network call: names are resolved
//! under it, the network work runs without it, and it is taken again for
//! planning (public keys) and signing.
//!
//! Watch-only keys (a public key or an xpub's child, no secret) take part
//! like held keys — their coins are listed, planned and exported — but their
//! inputs are left for their owner to sign: `btcSign` then returns a PSBT
//! with the held keys' inputs signed, `btcPsbtSign` skips them, and an
//! input of an xpub's child carries its BIP-32 origin into the PSBT so the
//! owner's wallet recognises it. A watch-only bare address's coins are
//! planned from their script when its type says how large the spend is
//! (P2WPKH, P2PKH of a compressed key, P2TR key path; never P2SH): its PSBT
//! inputs then carry the previous output but no key or BIP-32 origin.

use serde_json::{json, Value};

use super::keytool::{bad, opt, session, text};
use super::{ApiError, ApiResult};
use crate::keytool::{addr, HeldKey, Session};
use crate::txbuild::bitcoin::{
    self as engine,
    online::{self, Watch},
    plan::{self, Order, Plan, PlanRequest},
    preview, psbt, sign as signing, ScriptType, Sighash,
};

fn net(e: impl ToString) -> ApiError {
    ApiError::new(502, e.to_string())
}

fn eng(e: crate::Error) -> ApiError {
    bad(e.to_string())
}

fn flag(params: &Value, name: &str) -> bool {
    params.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(ApiError::internal)
}

fn chain_param(params: &Value, from: Option<&Value>) -> Result<engine::Chain, ApiError> {
    let id = opt(params, "ChainId").or_else(|| from.and_then(|v| v.get("ChainId")).and_then(Value::as_str)).ok_or_else(|| bad("ChainId required"))?;
    engine::chain(id).map_err(eng)
}

/// The caller's `Rpc` (checked), else the chain's modchain endpoint.
fn rpc(params: &Value, chain: &engine::Chain) -> Result<String, ApiError> {
    match opt(params, "Rpc") {
        Some(u) => {
            crate::models::network::validate_rpc_url(u).map_err(|e| bad(e.to_string()))?;
            Ok(u.to_owned())
        }
        None => Ok(crate::models::network::modchain_rpc(chain.id)),
    }
}

/// A held secp256k1 key by id or by one of its addresses.
fn held_key<'a>(s: &'a Session, name: &str) -> Result<&'a HeldKey, ApiError> {
    held_key_or_address(s, name, false)
}

/// [`held_key`], or with `address_ok` also a watch-only Bitcoin-family
/// address (its coins are planned from their script: see
/// `plan::address_only_type`).
fn held_key_or_address<'a>(s: &'a Session, name: &str, address_ok: bool) -> Result<&'a HeldKey, ApiError> {
    let key = s
        .key(name)
        .or_else(|| s.key_by_address(name).map(|(k, _)| k))
        .ok_or_else(|| ApiError::new(404, format!("no key {name:?} in this session (a key id or one of its addresses)")))?;
    if let Some(w) = key.watch_address() {
        if address_ok && w.script.is_some() {
            return Ok(key);
        }
        return Err(bad(format!(
            "key {} is a watch-only address: its public key isn't known, and this needs it (import its public key or xpub instead)",
            key.id()
        )));
    }
    if key.secp_public().is_none() {
        return Err(bad(format!("key {} is an ed25519 key: Bitcoin needs secp256k1", key.id())));
    }
    Ok(key)
}

/// Name every coin's and the change's key by its KeyTool id: a coin's `key`
/// may be an id or an address, or be left out when its `address` /
/// `script_pubkey` is a held key's.
fn resolve_names(s: &Session, tx: &mut Value) -> Result<(), ApiError> {
    if let Some(coins) = tx.get_mut("UTXOs").and_then(Value::as_array_mut) {
        for (n, c) in coins.iter_mut().enumerate() {
            let id = if let Some(k) = c.get("key").and_then(Value::as_str) {
                held_key_or_address(s, k, true)?.id().to_owned()
            } else if let Some(a) = c.get("address").and_then(Value::as_str) {
                held_key_or_address(s, a, true).map_err(|_| ApiError::new(404, format!("UTXOs[{n}]: no key in this session controls {a}")))?.id().to_owned()
            } else if let Some(h) = c.get("script_pubkey").and_then(Value::as_str) {
                let script = engine::unhex(h).map_err(|_| bad(format!("UTXOs[{n}].script_pubkey: hex expected")))?;
                s.key_by_script(&script).map(|(k, _)| k.id().to_owned()).ok_or_else(|| ApiError::new(404, format!("UTXOs[{n}]: no key in this session owns that script")))?
            } else {
                return Err(bad(format!("UTXOs[{n}]: name its key (id or address), or give its address / script_pubkey")));
            };
            let k = s.key(&id).expect("resolved");
            if k.is_xonly() && c.get("script").and_then(Value::as_str).is_some_and(|t| t != "p2tr") {
                return Err(bad(format!("UTXOs[{n}]: key {id} is an x-only key: it spends p2tr coins only")));
            }
            // a watch-only key's origin, for its owner's wallet (PSBT)
            if let (true, Some(o), true) = (k.is_watch(), &k.source().origin, c.get("bip32").is_none_or(Value::is_null)) {
                c["bip32"] = json!({ "fingerprint": crate::keytool::hex(&o.fingerprint), "path": o.path });
            }
            c["key"] = json!(id);
        }
    }
    if let Some(k) = tx.get("Change").and_then(|c| c.get("key")).and_then(Value::as_str) {
        let id = held_key(s, k)?.id().to_owned();
        tx["Change"]["key"] = json!(id);
    }
    Ok(())
}

/// The addresses to list coins of: each `From` entry is a key id (every
/// address of the key on the chain) or an address of a held key.
fn watch_list(s: &Session, chain: &engine::Chain, from: &[String]) -> Result<Vec<Watch>, ApiError> {
    let mut out: Vec<Watch> = Vec::new();
    let mut push = |w: Watch| {
        if !out.iter().any(|o| o.address == w.address) {
            out.push(w);
        }
    };
    for name in from {
        if let Some(k) = s.key(name) {
            if k.secp_public().is_none() && k.watch_address().is_none() {
                held_key(s, name)?;
            }
            for e in addr::addresses(k).into_iter().filter(|e| e.chain == chain.id) {
                if let Ok(script) = ScriptType::parse(e.kind.name()) {
                    if chain.allows(script) {
                        push(Watch { address: e.address, key: k.id().to_owned(), script: Some(script) });
                    }
                }
            }
        } else {
            let (k, r) = s.key_by_address(name).ok_or_else(|| ApiError::new(404, format!("no key {name:?} in this session")))?;
            if r.chain != chain.id {
                return Err(bad(format!("{name} is a {} address, not {}", r.chain, chain.id)));
            }
            push(Watch { address: name.trim().to_owned(), key: k.id().to_owned(), script: ScriptType::parse(r.kind.name()).ok() });
        }
    }
    if out.is_empty() {
        return Err(bad(format!("no {} address to list coins of", chain.id)));
    }
    Ok(out)
}

fn names(params: &Value, name: &str) -> Result<Vec<String>, ApiError> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(a)) => a.iter().map(|v| v.as_str().map(str::to_owned).ok_or_else(|| bad(format!("{name} must be strings")))).collect(),
        Some(_) => Err(bad(format!("{name} must be a list"))),
    }
}

async fn sleep_ms(ms: u32) {
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    #[cfg(target_arch = "wasm32")]
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    purecrypto::rng::RngCore::fill_bytes(&mut purecrypto::rng::OsRng, &mut b);
    u64::from_le_bytes(b)
}

/// The most `SpacingMs` may ask for between two address queries.
const MAX_SPACING_MS: u64 = 600_000;

/// List the coins of `watch`. With `spacing_ms`, each address is asked on
/// its own, in a random order, a random 0..2×spacing apart: the node still
/// sees one IP, but not one burst of linked addresses.
async fn list_coins(url: &str, chain: &engine::Chain, watch: &[Watch], spacing_ms: u64) -> Result<Vec<plan::Coin>, ApiError> {
    if spacing_ms == 0 {
        return online::list_utxos(url, chain.id, watch).await.map_err(net);
    }
    let mut order: Vec<&Watch> = watch.iter().collect();
    for i in (1..order.len()).rev() {
        order.swap(i, (random_u64() % (i as u64 + 1)) as usize);
    }
    let mut coins: Vec<plan::Coin> = Vec::new();
    for (n, w) in order.into_iter().enumerate() {
        if n > 0 {
            sleep_ms((random_u64() % (2 * spacing_ms + 1)) as u32).await;
        }
        for c in online::list_utxos(url, chain.id, std::slice::from_ref(w)).await.map_err(net)? {
            if !coins.iter().any(|x| x.txo == c.txo) {
                coins.push(c);
            }
        }
    }
    coins.sort_by_key(|c| std::cmp::Reverse(c.amount_sats));
    Ok(coins)
}

fn spacing(params: &Value) -> Result<u64, ApiError> {
    match params.get("SpacingMs") {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v.as_u64().filter(|n| *n <= MAX_SPACING_MS).ok_or_else(|| bad(format!("SpacingMs: 0 to {MAX_SPACING_MS}"))),
    }
}

/// The chain tip's height (`getblockchaininfo`).
async fn tip_height(url: &str) -> Result<u32, ApiError> {
    let info = crate::rpc::call_async(url, "getblockchaininfo", json!([])).await.map_err(net)?;
    info.get("blocks").and_then(Value::as_u64).and_then(|h| u32::try_from(h).ok()).ok_or_else(|| net("getblockchaininfo: no block height"))
}

/// Anti-fee-sniping locktime for a tip at `height`, as Bitcoin Core sets it:
/// the height, and one time in ten up to 99 blocks earlier (so that
/// transactions that were delayed do not stand out).
fn anti_fee_sniping_locktime(height: u32) -> Result<u32, ApiError> {
    if height >= 500_000_000 {
        return Err(bad(format!("height {height} is not a block height")));
    }
    let r = random_u64();
    Ok(if r.is_multiple_of(10) { height.saturating_sub(((r >> 8) % 100) as u32) } else { height })
}

/// The held secp256k1 keys, and the watch-only Bitcoin-family addresses (by
/// their scriptPubKey), to recognise their scripts in a raw tx / PSBT.
fn held_all(s: &Session) -> Vec<preview::HeldKey> {
    s.keys()
        .filter_map(|k| match (k.secp_public(), k.watch_address().and_then(|w| w.script.clone())) {
            (Some(pubkey), _) => Some(preview::HeldKey::key(k.id().to_owned(), pubkey, k.is_watch())),
            // A watch-only address: known by its scriptPubKey alone.
            (None, Some(script)) => Some(preview::HeldKey::address(k.id().to_owned(), script)),
            (None, None) => None,
        })
        .collect()
}

/// `KeyTool:btcPlan` {Session, Tx: PlanRequest, Order?, AntiFeeSniping?,
/// Height?, Online?, From?, Priority?, SpacingMs?, Rpc?} — choose the coins,
/// lay out the outputs and the fee; nothing is signed. Coins' `key` is a key
/// id or address (or left out: found from the coin's address /
/// script_pubkey). `Change` is required (a held key `{key, script}`, an
/// address, or `"none"`) unless an output takes the `"max"`. `Online` lists
/// the coins of `From` (key ids / addresses) when `UTXOs` is empty, asks a
/// fee rate when neither `FeeRate` nor `Fee` is set, reads the tip height
/// for anti-fee-sniping, and fetches legacy inputs' previous transactions.
/// Returns `{Plan, Preview, Height?, Rpc?}`.
pub(super) async fn plan(params: &Value) -> ApiResult {
    let mut tx = params.get("Tx").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("Tx required (the plan request)"))?;
    let chain = chain_param(params, Some(&tx))?;
    tx["ChainId"] = json!(chain.id);
    let max_output = tx.get("Outputs").and_then(Value::as_array).is_some_and(|o| o.iter().any(|o| o.get("amount").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("max"))));
    if tx.get("Change").is_none() && !max_output {
        return Err(bad(
            "Change required: a held key's address {\"key\": id, \"script\": \"p2wpkh\"|\"p2tr\"|…}, an address, or \"none\" \
             (KeyTool never sends change back to an input's address on its own)",
        ));
    }
    let order = match opt(params, "Order") {
        Some(o) => Order::parse(o).map_err(eng)?,
        None => Order::Random,
    };
    let online_mode = flag(params, "Online");
    let anti_sniping = params.get("AntiFeeSniping").and_then(Value::as_bool);
    let need_coins = tx.get("UTXOs").and_then(Value::as_array).is_none_or(|a| a.is_empty());

    // 1. names, under the lock
    let from = names(params, "From")?;
    let watch = session(params, |s| {
        resolve_names(s, &mut tx)?;
        if online_mode && need_coins {
            if from.is_empty() {
                return Err(bad("From required: the keys (ids) or addresses whose coins to list"));
            }
            return watch_list(s, &chain, &from).map(Some);
        }
        Ok(None)
    })?;

    // 2. the network, without it
    let mut out = json!({});
    let mut height = match params.get("Height") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().and_then(|h| u32::try_from(h).ok()).ok_or_else(|| bad("Height must be a block height"))?),
    };
    let url = if online_mode { Some(rpc(params, &chain)?) } else { None };
    if let Some(url) = &url {
        if let Some(watch) = &watch {
            tx["UTXOs"] = to_json(&list_coins(url, &chain, watch, spacing(params)?).await?)?;
        }
        if tx.get("FeeRate").is_none_or(Value::is_null) && tx.get("Fee").is_none_or(Value::is_null) {
            let rate = online::estimate_fee_rate(url, online::target_blocks(opt(params, "Priority"))).await.map_err(net)?;
            tx["FeeRate"] = json!(rate);
        }
        if height.is_none() && anti_sniping != Some(false) && tx.get("Locktime").is_none_or(Value::is_null) {
            height = Some(tip_height(url).await?);
        }
        out["Rpc"] = json!(url);
    } else if need_coins {
        return Err(bad("Tx.UTXOs required offline (or Online with From)"));
    }
    if tx.get("Locktime").is_none_or(Value::is_null) && anti_sniping != Some(false) {
        match height {
            Some(h) => {
                tx["Locktime"] = json!(anti_fee_sniping_locktime(h)?);
                out["Height"] = json!(h);
            }
            None if anti_sniping == Some(true) => return Err(bad("AntiFeeSniping needs the tip height: give Height, or use Online")),
            None => {}
        }
    }
    let req: PlanRequest = serde_json::from_value(tx).map_err(|e| bad(format!("Tx: {e}")))?;

    // 3. plan (public keys only), under the lock
    let mut p = session(params, |s| plan::plan(&req, s).map_err(eng))?;
    plan::reorder(&mut p, order, !req.inputs.is_empty()).map_err(eng)?;
    if let Some(url) = &url {
        online::complete_prev_txs(url, &mut p, false).await.map_err(net)?;
    }
    let pv = session(params, |s| preview::preview_plan(&p, s).map_err(eng))?;
    out["Plan"] = to_json(&p)?;
    out["Preview"] = to_json(&pv)?;
    Ok(out)
}

fn plan_param(params: &Value) -> Result<Plan, ApiError> {
    let v = params.get("Plan").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("Plan required"))?;
    serde_json::from_value(v).map_err(|e| bad(format!("Plan: {e}")))
}

/// `KeyTool:btcSign` {Session, Plan, Online?, Broadcast?, Rpc?} — sign the
/// plan as it stands, every input by the held key it names. `Online` first
/// fetches legacy inputs' previous transactions; `Broadcast` sends the
/// result. Returns `{Signed: {Raw, Txid, Wtxid, VSize, Weight, Fee,
/// FeeRate}, Preview, Plan, Txid?, Rpc?}`.
///
/// When some inputs are a watch-only key's (someone else signs them), the
/// transaction can't be finished here: the reply is instead `{Partial: true,
/// Psbt, PsbtHex, SignedInputs: [{input, key}], UnsignedInputs: [{input,
/// key, signer}], Preview, Plan}` — the plan as a PSBT with every input a
/// held key can sign signed, for the co-signer (`Online` then fetches every
/// input's previous transaction; `Broadcast` is refused).
pub(super) async fn sign(params: &Value) -> ApiResult {
    let mut p = plan_param(params)?;
    let chain = engine::chain(&p.chain_id).map_err(eng)?;
    let mut out = json!({});
    let partial = session(params, |s| Ok(p.inputs.iter().any(|i| s.key(&i.key).is_some_and(HeldKey::is_watch))))?;
    if partial && flag(params, "Broadcast") {
        return Err(bad("some inputs are a watch-only key's: someone else signs them, so there is nothing to broadcast yet (sign without Broadcast for the PSBT)"));
    }
    let url = if flag(params, "Online") || flag(params, "Broadcast") { Some(rpc(params, &chain)?) } else { None };
    if let (Some(url), true) = (&url, flag(params, "Online")) {
        online::complete_prev_txs(url, &mut p, partial).await.map_err(net)?;
    }
    if partial {
        return sign_partial(params, p, url);
    }
    let (signed, pv) = session(params, |s| {
        let signed = signing::sign_plan(&p, s).map_err(eng)?;
        // the plan's preview names each input's key, which the raw
        // transaction alone cannot (its outputs are in other transactions)
        let pv = preview::preview_plan(&p, s).map_err(eng)?;
        Ok((signed, pv))
    })?;
    if let (Some(url), true) = (&url, flag(params, "Broadcast")) {
        out["Txid"] = json!(broadcast_checked(url, &signed).await?);
    }
    if let Some(url) = url {
        out["Rpc"] = json!(url);
    }
    out["Signed"] = signed.to_json();
    out["Preview"] = to_json(&pv)?;
    out["Plan"] = to_json(&p)?;
    Ok(out)
}

/// [`sign`] of a plan with watch-only inputs: a PSBT signed by the held keys.
fn sign_partial(params: &Value, p: Plan, url: Option<String>) -> ApiResult {
    let unsigned = psbt::from_plan(&p).map_err(eng)?;
    let (signed, pv, watch) = session(params, |s| {
        let r = p.resolve().map_err(eng)?;
        let watch = signing::watch_only_inputs(&r, s);
        let mut handles: Vec<String> = Vec::new();
        for i in &r.inputs {
            if !s.key(&i.key).is_some_and(HeldKey::is_watch) && !handles.contains(&i.key) {
                handles.push(i.key.clone());
            }
        }
        let signed = psbt::sign(&unsigned, s, &handles, &[], signing::AuxRand::Random).map_err(eng)?;
        let pv = preview::preview_psbt(r.chain.id, &signed.psbt, &held_all(s)).map_err(eng)?;
        let watch: Vec<Value> = watch.iter().map(|n| json!({ "input": n, "key": r.inputs[*n].key, "signer": preview::WATCH_SIGNER })).collect();
        Ok((signed, pv, watch))
    })?;
    let mut out = psbt::encode(&signed.psbt);
    out["Partial"] = json!(true);
    out["SignedInputs"] = signed.signed.iter().map(|(n, k)| json!({ "input": n, "key": k })).collect();
    out["UnsignedInputs"] = json!(watch);
    out["Preview"] = to_json(&pv)?;
    out["Plan"] = to_json(&p)?;
    if let Some(url) = url {
        out["Rpc"] = json!(url);
    }
    Ok(out)
}

/// Broadcast; the node must report the transaction's own txid.
async fn broadcast_checked(url: &str, signed: &signing::Signed) -> Result<String, ApiError> {
    let ours = engine::hex(&signed.txid);
    let theirs = online::broadcast(url, &signed.raw).await.map_err(net)?;
    if !theirs.eq_ignore_ascii_case(&ours) {
        return Err(net(format!("the node answered txid {theirs}, but the transaction's is {ours}")));
    }
    Ok(ours)
}

/// `KeyTool:btcPsbt` {Plan, Online?, Rpc?} — the plan as an unsigned
/// BIP-174 PSBT (`Online`: with every input's previous transaction).
/// Returns `{Psbt (base64), PsbtHex}`.
pub(super) async fn psbt_export(params: &Value) -> ApiResult {
    let mut p = plan_param(params)?;
    if flag(params, "Online") {
        let chain = engine::chain(&p.chain_id).map_err(eng)?;
        let url = rpc(params, &chain)?;
        online::complete_prev_txs(&url, &mut p, true).await.map_err(net)?;
    }
    Ok(psbt::encode(&psbt::from_plan(&p).map_err(eng)?))
}

fn psbt_param(params: &Value, name: &str) -> Result<Vec<u8>, ApiError> {
    psbt::decode(text(params, name)?).map_err(eng)
}

/// `KeyTool:btcPsbtSign` {Session, Psbt, Keys?, AllowSighash?, ChainId?} —
/// sign every input of any PSBT that a held key can (`Keys`: ids or
/// addresses; default every held secp256k1 key; a watch-only key is
/// skipped by default and refused when named: it can't sign). Only sighash types that
/// commit to the whole transaction unless `AllowSighash` (names) adds some.
/// Returns `{Psbt, PsbtHex, Signed: [{input, key}], Preview?}` (`Preview`
/// with `ChainId`).
pub(super) fn psbt_sign(params: &Value) -> ApiResult {
    let raw = psbt_param(params, "Psbt")?;
    let allow = names(params, "AllowSighash")?.iter().map(|s| Sighash::parse(s).map(|h| h.0)).collect::<crate::Result<Vec<u8>>>().map_err(eng)?;
    let listed = names(params, "Keys")?;
    let chain = opt(params, "ChainId").map(|c| engine::chain(c).map_err(eng)).transpose()?;
    session(params, |s| {
        let handles: Vec<String> = if listed.is_empty() {
            held_all(s).into_iter().map(|k| k.handle).collect()
        } else {
            let mut out = Vec::new();
            for n in &listed {
                let k = held_key(s, n)?;
                if k.is_watch() {
                    return Err(bad(k.watch_error()));
                }
                out.push(k.id().to_owned());
            }
            out
        };
        let signed = psbt::sign(&raw, s, &handles, &allow, signing::AuxRand::Random).map_err(eng)?;
        let mut out = signed.to_json();
        if let Some(c) = chain {
            out["Preview"] = to_json(&preview::preview_psbt(c.id, &signed.psbt, &held_all(s)).map_err(eng)?)?;
        }
        Ok(out)
    })
}

/// `KeyTool:btcPsbtCombine` {Psbts: [..]} — the union of PSBTs of one
/// transaction. Returns `{Psbt, PsbtHex}`.
pub(super) fn psbt_combine(params: &Value) -> ApiResult {
    let list = params.get("Psbts").and_then(Value::as_array).ok_or_else(|| bad("Psbts required"))?;
    let all = list.iter().map(|v| v.as_str().ok_or_else(|| bad("Psbts must be strings")).and_then(|s| psbt::decode(s).map_err(eng))).collect::<Result<Vec<_>, _>>()?;
    Ok(psbt::encode(&psbt::combine(&all).map_err(eng)?))
}

/// `KeyTool:btcPsbtFinalize` {Psbt, Extract?} — finalize every input that
/// has its signatures. Returns `{Psbt, PsbtHex, Finalized, Signed?}`
/// (`Extract`: the network transaction, once every input is final).
pub(super) fn psbt_finalize(params: &Value) -> ApiResult {
    let (fin, n) = psbt::finalize(&psbt_param(params, "Psbt")?).map_err(eng)?;
    let mut out = psbt::encode(&fin);
    out["Finalized"] = json!(n);
    if flag(params, "Extract") {
        out["Signed"] = psbt::extract(&fin).map_err(eng)?.to_json();
    }
    Ok(out)
}

/// `KeyTool:btcPsbtExtract` {Psbt} — the network transaction of a finalized
/// PSBT, checked by the script interpreter. Returns `{Signed}`.
pub(super) fn psbt_extract(params: &Value) -> ApiResult {
    Ok(json!({ "Signed": psbt::extract(&psbt_param(params, "Psbt")?).map_err(eng)?.to_json() }))
}

/// `KeyTool:btcPreview` {ChainId, Plan | Raw | Psbt, Session?, PrevTxs?} —
/// what a plan (needs the Session), raw transaction or PSBT does: inputs
/// with the held key that signs each, outputs, fee, warnings. Returns
/// `{Preview}`.
pub(super) fn preview(params: &Value) -> ApiResult {
    let with_session = opt(params, "Session").is_some();
    let held = |params: &Value| -> Result<Vec<preview::HeldKey>, ApiError> { if with_session { session(params, |s| Ok(held_all(s))) } else { Ok(Vec::new()) } };
    let pv = if params.get("Plan").is_some() {
        let p = plan_param(params)?;
        session(params, |s| preview::preview_plan(&p, s).map_err(eng))?
    } else if let Some(raw) = opt(params, "Raw") {
        let chain = chain_param(params, None)?;
        let prev: std::collections::BTreeMap<String, String> = match params.get("PrevTxs") {
            None | Some(Value::Null) => Default::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| bad("PrevTxs: {txid: raw hex}"))?,
        };
        let raw = engine::unhex(raw).map_err(|_| bad("Raw: hex expected"))?;
        preview::preview_tx(chain.id, &raw, &plan::prev_txs_of(&prev).map_err(eng)?, &held(params)?).map_err(eng)?
    } else {
        let chain = chain_param(params, None)?;
        preview::preview_psbt(chain.id, &psbt_param(params, "Psbt").map_err(|_| bad("Plan, Raw or Psbt required"))?, &held(params)?).map_err(eng)?
    };
    Ok(json!({ "Preview": to_json(&pv)? }))
}

/// `KeyTool:btcUtxos` {Session, ChainId, From, SpacingMs?, Rpc?} — online:
/// the unspent coins of `From` (key ids: every address of the key on the
/// chain; or held addresses), as `Tx.UTXOs` entries. One node sees all the
/// addresses asked about together; `SpacingMs` asks each on its own, in a
/// random order, spaced out. Returns `{UTXOs, Rpc}`.
pub(super) async fn utxos(params: &Value) -> ApiResult {
    let chain = chain_param(params, None)?;
    let from = names(params, "From")?;
    if from.is_empty() {
        return Err(bad("From required: key ids or addresses"));
    }
    let watch = session(params, |s| watch_list(s, &chain, &from))?;
    let url = rpc(params, &chain)?;
    let coins = list_coins(&url, &chain, &watch, spacing(params)?).await?;
    Ok(json!({ "UTXOs": to_json(&coins)?, "Rpc": url }))
}

/// `KeyTool:btcFeeRate` {ChainId, Priority? (low, medium, high), Rpc?} —
/// online: the node's estimate in sat/vB. Returns `{FeeRate, Target, Rpc}`.
pub(super) async fn fee_rate(params: &Value) -> ApiResult {
    let chain = chain_param(params, None)?;
    let url = rpc(params, &chain)?;
    let target = online::target_blocks(opt(params, "Priority"));
    let rate = online::estimate_fee_rate(&url, target).await.map_err(net)?;
    Ok(json!({ "FeeRate": rate, "Target": target, "Rpc": url }))
}

/// `KeyTool:btcTipHeight` {ChainId, Rpc?} — online: the height of the
/// node's best block (`getblockchaininfo`), for anti-fee-sniping (`btcPlan`
/// `Height`) and for working out confirmations. Returns `{ChainId, Height,
/// Rpc}`.
pub(super) async fn tip_height_request(params: &Value) -> ApiResult {
    let chain = chain_param(params, None)?;
    let url = rpc(params, &chain)?;
    let height = tip_height(&url).await?;
    Ok(json!({ "ChainId": chain.id, "Height": height, "Rpc": url }))
}

/// `KeyTool:btcTxid` {Raw, ChainId?} — offline: the txid and wtxid of a
/// raw transaction, signed or not (what `PrevTxs` is keyed by). The txid
/// hashes the transaction without its witnesses, so signing a native segwit
/// or taproot input leaves it unchanged, but signing a legacy or nested
/// segwit input (listed in `UnsignedInputs`, with any other input that has
/// neither a scriptSig nor a witness) changes it. `ChainId`, when given,
/// must be a Bitcoin-family chain of this engine (Zcash's format is not
/// read). Returns `{Txid, Wtxid, Size, VSize, Weight, Segwit, Inputs,
/// Outputs, UnsignedInputs}`.
pub(super) fn txid(params: &Value) -> ApiResult {
    if let Some(c) = opt(params, "ChainId") {
        engine::chain(c).map_err(eng)?;
    }
    let raw = engine::unhex(text(params, "Raw")?).map_err(|_| bad("Raw: hex expected"))?;
    let tx = outscript::btctx::BtcTx::from_bytes(&raw).map_err(|e| bad(format!("not a transaction: {e}")))?;
    // Only what re-encodes to the same bytes: trailing data, a non-minimal
    // length or a transaction of no input (read as a segwit marker) would
    // otherwise give the id of other bytes than the ones given.
    if tx.to_bytes() != raw {
        return Err(bad("not a transaction in its standard encoding (trailing bytes, a non-minimal length, or no input)"));
    }
    let done = signing::finish(&tx, 0);
    let unsigned: Vec<usize> = tx.inputs.iter().enumerate().filter(|(_, i)| i.script.is_empty() && i.witnesses.is_empty()).map(|(n, _)| n).collect();
    Ok(json!({
        "Txid": engine::hex(&done.txid),
        "Wtxid": engine::hex(&done.wtxid),
        "Size": raw.len(),
        "VSize": done.vsize,
        "Weight": done.weight,
        "Segwit": tx.inputs.iter().any(|i| !i.witnesses.is_empty()),
        "Inputs": tx.inputs.len(),
        "Outputs": tx.outputs.len(),
        "UnsignedInputs": unsigned,
    }))
}

/// `KeyTool:btcBroadcast` {ChainId, Raw, Rpc?} — online: send a signed
/// transaction; the node must report its txid. Returns `{Txid, Rpc}`.
pub(super) async fn broadcast(params: &Value) -> ApiResult {
    let chain = chain_param(params, None)?;
    let raw = engine::unhex(text(params, "Raw")?).map_err(|_| bad("Raw: hex expected"))?;
    let tx = outscript::btctx::BtcTx::from_bytes(&raw).map_err(|e| bad(format!("not a transaction: {e}")))?;
    let signed = signing::finish(&tx, 0);
    let url = rpc(params, &chain)?;
    Ok(json!({ "Txid": broadcast_checked(&url, &signed).await?, "Rpc": url }))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use crate::txbuild::bitcoin::{self as engine, plan, psbt, sign as signing, ScriptType};
    use crate::txbuild::MapKeys;

    const PAYEE: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

    fn call(action: &str, params: Value) -> Result<Value, String> {
        crate::rt::block_on(crate::handlers::keytool::route(action, &params)).map_err(|e| e.message)
    }

    fn ok(action: &str, params: Value) -> Value {
        call(action, params.clone()).unwrap_or_else(|e| panic!("KeyTool:{action} {params}: {e}"))
    }

    /// A session with two secp256k1 keys, scalars [0x11; 32] and [0x22; 32]:
    /// (session, k1 id, k2 id).
    fn session_two() -> (String, String, String) {
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let imp = |b: u8| ok("import", json!({ "Session": s, "Key": crate::keytool::hex(&[b; 32]), "Curve": "secp256k1" }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let (a, b) = (imp(0x11), imp(0x22));
        (s, a, b)
    }

    fn address(s: &str, key: &str, kind: &str) -> String {
        let a = ok("addresses", json!({ "Session": s, "Key": key, "Chains": ["bitcoin"] }));
        a["Keys"][0]["Addresses"].as_array().unwrap().iter().find(|e| e["Kind"] == kind).unwrap()["Address"].as_str().unwrap().to_owned()
    }

    fn txo(n: u8) -> String {
        format!("{}:{n}", format!("{n:02x}").repeat(32))
    }

    /// Coins of two keys: k1's P2WPKH named by key id, k2's P2TR named only
    /// by its address.
    fn two_key_tx(s: &str, k1: &str, k2: &str) -> Value {
        json!({
            "ChainId": "bitcoin",
            "UTXOs": [
                { "txo": txo(1), "amount_sats": 60_000, "key": k1, "script": "p2wpkh", "height": 100 },
                { "txo": txo(2), "amount_sats": 70_000, "address": address(s, k2, "p2tr"), "height": 100 },
            ],
            "Outputs": [{ "address": PAYEE, "amount": 100_000 }],
            "FeeRate": 2,
        })
    }

    #[test]
    fn plan_and_sign_inputs_of_two_held_keys() {
        let (s, k1, k2) = session_two();
        let mut tx = two_key_tx(&s, &k1, &k2);
        // change must be named
        let e = call("btcPlan", json!({ "Session": s, "Tx": tx })).unwrap_err();
        assert!(e.contains("Change required"), "{e}");
        let change = address(&s, &k1, "p2wpkh");
        tx["Change"] = json!({ "key": change, "script": "p2wpkh" });
        let out = ok("btcPlan", json!({ "Session": s, "Tx": tx, "Order": "as-given" }));
        let p = &out["Plan"];
        let keys: Vec<&str> = p["Inputs"].as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap()).collect();
        assert_eq!(keys, [k2.as_str(), k1.as_str()], "largest first, k2's coin found from its address");
        assert_eq!(p["Outputs"][1]["kind"], "change");
        assert_eq!(p["Outputs"][1]["address"], change);
        assert_eq!(p["Locktime"], 0, "offline, no height: no anti-fee-sniping");
        assert!(out.get("Rpc").is_none(), "offline");

        // the engine with the same keys and handles plans the same, and its
        // signed transaction has the same txid (taproot aux randomness only
        // changes the witness)
        let mut mk = MapKeys::new();
        mk.add_secp256k1(&k1, [0x11; 32]);
        mk.add_secp256k1(&k2, [0x22; 32]);
        let mut req_json = tx.clone();
        req_json["UTXOs"][1]["key"] = json!(k2);
        req_json["Change"] = json!({ "key": k1, "script": "p2wpkh" });
        let direct = plan::plan(&serde_json::from_value(req_json).unwrap(), &mk).unwrap();
        assert_eq!(serde_json::to_value(&direct).unwrap(), *p);
        let direct_signed = signing::sign_plan(&direct, &mk).unwrap();

        let signed = ok("btcSign", json!({ "Session": s, "Plan": p }));
        assert_eq!(signed["Signed"]["Txid"], engine::hex(&direct_signed.txid));
        assert_eq!(signed["Signed"]["Fee"], p["Fee"]);
        let sk: Vec<&str> = signed["Preview"]["Inputs"].as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap()).collect();
        assert_eq!(sk, [k2.as_str(), k1.as_str()]);
        let pv = ok("btcPreview", json!({ "Session": s, "ChainId": "bitcoin", "Raw": signed["Signed"]["Raw"] }));
        assert_eq!(pv["Preview"]["Txid"], signed["Signed"]["Txid"]);
        assert!(pv["Preview"]["Inputs"].as_array().unwrap().iter().all(|i| i["signed"] == true));
        // the change output is recognised as a held key's
        assert!(pv["Preview"]["Outputs"].as_array().unwrap().iter().any(|o| o["key"] == json!(k1)));

        // the same through a PSBT: export, sign with each key, combine, finalize
        let unsigned = ok("btcPsbt", json!({ "Plan": p }));
        let a = ok("btcPsbtSign", json!({ "Session": s, "Psbt": unsigned["Psbt"], "Keys": [k1] }));
        let b = ok("btcPsbtSign", json!({ "Session": s, "Psbt": unsigned["PsbtHex"], "Keys": [address(&s, &k2, "p2tr")], "ChainId": "bitcoin" }));
        assert_eq!(b["Signed"], json!([{ "input": 0, "key": k2 }]));
        assert!(b["Preview"].is_object());
        assert!(call("btcPsbtExtract", json!({ "Psbt": a["Psbt"] })).unwrap_err().contains("not finalized"));
        let both = ok("btcPsbtCombine", json!({ "Psbts": [a["Psbt"], b["Psbt"]] }));
        let fin = ok("btcPsbtFinalize", json!({ "Psbt": both["Psbt"], "Extract": true }));
        assert_eq!(fin["Finalized"], 2);
        assert_eq!(fin["Signed"]["Txid"], signed["Signed"]["Txid"]);
        // default Keys: every held key that can sign
        let all = ok("btcPsbtSign", json!({ "Session": s, "Psbt": unsigned["Psbt"] }));
        assert_eq!(all["Signed"].as_array().unwrap().len(), 2);

        // errors name keys, never secrets
        let mut bad = tx.clone();
        bad["UTXOs"][0]["key"] = json!("k99");
        assert!(call("btcPlan", json!({ "Session": s, "Tx": bad })).unwrap_err().contains("no key"));
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn order_and_anti_fee_sniping() {
        let (s, k1, k2) = session_two();
        let mut tx = two_key_tx(&s, &k1, &k2);
        tx["Outputs"] = json!([{ "address": PAYEE, "amount": 50_000 }, { "address": address(&s, &k2, "p2wpkh"), "amount": 20_000 }]);
        tx["Change"] = json!({ "key": k1, "script": "p2tr" });

        // offline with a height: locktime at (or up to 99 below) it, and a
        // sequence that enables it (RBF on bitcoin)
        for _ in 0..20 {
            let p = &ok("btcPlan", json!({ "Session": s, "Tx": tx, "Height": 800_000 }))["Plan"];
            let lt = p["Locktime"].as_u64().unwrap();
            assert!((799_901..=800_000).contains(&lt), "{lt}");
            assert!(p["Inputs"].as_array().unwrap().iter().all(|i| i["sequence"] == 0xffff_fffdu64));
        }
        let mut explicit = tx.clone();
        explicit["Locktime"] = json!(5);
        assert_eq!(ok("btcPlan", json!({ "Session": s, "Tx": explicit, "Height": 800_000 }))["Plan"]["Locktime"], 5, "explicit wins");
        assert_eq!(ok("btcPlan", json!({ "Session": s, "Tx": tx, "Height": 800_000, "AntiFeeSniping": false }))["Plan"]["Locktime"], 0);
        assert!(call("btcPlan", json!({ "Session": s, "Tx": tx, "AntiFeeSniping": true })).unwrap_err().contains("Height"));

        // outputs are shuffled by default, never by as-given
        let kinds = |v: &Value| v["Plan"]["Outputs"].as_array().unwrap().iter().map(|o| o["amount"].as_u64().unwrap()).collect::<Vec<_>>();
        let given = kinds(&ok("btcPlan", json!({ "Session": s, "Tx": tx, "Order": "as-given" })));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..30 {
            seen.insert(kinds(&ok("btcPlan", json!({ "Session": s, "Tx": tx }))));
        }
        assert!(seen.len() > 1);
        let bip69 = kinds(&ok("btcPlan", json!({ "Session": s, "Tx": tx, "Order": "bip69" })));
        let mut sorted = given.clone();
        sorted.sort();
        assert_eq!(bip69, sorted);
        assert!(call("btcPlan", json!({ "Session": s, "Tx": tx, "Order": "sorted" })).is_err());
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn online_plan_sign_and_broadcast_against_a_mock_node() {
        use crate::txbuild::evm::online::tests::mock;
        let (s, k1, _) = session_two();
        let a1 = address(&s, &k1, "p2wpkh");
        let assets = json!({ "assets": [{ "asset": "NATIVE", "balance": "0.0009", "txo": [{ "txo": txo(7), "amt": "0.0009", "height": 812000 }] }] });
        let (url, seen) = mock(vec![
            ("modchain_assets", assets),
            ("estimatesmartfee", json!({ "feerate": 0.00003, "blocks": 6 })),
            ("getblockchaininfo", json!({ "blocks": 812_345 })),
        ]);
        let tx = json!({ "ChainId": "bitcoin", "Outputs": [{ "address": PAYEE, "amount": 30_000 }], "Change": { "key": k1, "script": "p2tr" } });
        assert!(call("btcPlan", json!({ "Session": s, "Tx": tx })).unwrap_err().contains("UTXOs required"), "offline needs coins");
        assert!(seen.lock().unwrap().is_empty());
        let out = ok("btcPlan", json!({ "Session": s, "Tx": tx, "Online": true, "From": [a1], "Rpc": url }));
        let p = &out["Plan"];
        assert_eq!(p["Inputs"][0]["txo"], txo(7));
        assert_eq!(p["Inputs"][0]["key"], k1);
        assert_eq!(out["Height"], 812_345);
        assert!((812_246..=812_345).contains(&p["Locktime"].as_u64().unwrap()));
        assert_eq!(p["FeeRate"].as_f64().map(|r| r >= 3.0), Some(true));

        let u = ok("btcUtxos", json!({ "Session": s, "ChainId": "bitcoin", "From": [a1], "Rpc": url, "SpacingMs": 1 }));
        assert_eq!(u["UTXOs"][0]["amount_sats"], 90_000);
        assert_eq!(ok("btcFeeRate", json!({ "ChainId": "bitcoin", "Rpc": url }))["FeeRate"], 3.0);

        let signed = ok("btcSign", json!({ "Session": s, "Plan": p }));
        let txid = signed["Signed"]["Txid"].clone();
        let (url2, _) = mock(vec![("sendrawtransaction", txid.clone())]);
        assert_eq!(ok("btcBroadcast", json!({ "ChainId": "bitcoin", "Raw": signed["Signed"]["Raw"], "Rpc": url2 }))["Txid"], txid);
        let (url3, _) = mock(vec![("sendrawtransaction", json!("00".repeat(32)))]);
        assert!(call("btcBroadcast", json!({ "ChainId": "bitcoin", "Raw": signed["Signed"]["Raw"], "Rpc": url3 })).unwrap_err().contains("answered txid"));
        let _ = ScriptType::P2wpkh;

        // the tip height on its own; the node is asked nothing else
        let (url4, seen4) = mock(vec![("getblockchaininfo", json!({ "blocks": 900_001 }))]);
        let tip = ok("btcTipHeight", json!({ "ChainId": "litecoin", "Rpc": url4 }));
        assert_eq!((tip["Height"].clone(), tip["ChainId"].clone(), tip["Rpc"].clone()), (json!(900_001), json!("litecoin"), json!(url4)));
        assert_eq!(seen4.lock().unwrap().len(), 1);
        assert!(call("btcTipHeight", json!({ "ChainId": "zcash", "Rpc": url4 })).unwrap_err().contains("unsupported chain"));
        ok("close", json!({ "Session": s }));
    }

    /// One held key (Alice's) and two watch-only children of Bob's xpubs
    /// (BIP-84 and BIP-86, with their key origin): the plan and PSBT carry
    /// Bob's BIP-32 records, Alice's session signs only her input, and a
    /// session holding Bob's keys completes the transaction.
    #[test]
    fn two_party_plan_with_a_watch_only_xpub() {
        use outscript::bip32::{DerivationPath, ExtendedPrivKey, XPUB, ZPUB};
        use outscript::psbt::{input, Psbt};
        const ALICE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const BOB: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let bob_seed = crate::recovery::mnemonic_seed(BOB, "").unwrap();
        let bob = ExtendedPrivKey::from_seed(&bob_seed[..]).unwrap();
        let fp = bob.fingerprint();
        let at = |path: &str| bob.derive_path(DerivationPath::parse(path).unwrap()).unwrap();
        let first = |v: &Value| v["Keys"][0]["Id"].as_str().unwrap().to_owned();

        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let alice = first(&ok("import", json!({ "Session": s, "Type": "mnemonic", "Mnemonic": ALICE, "Path": "m/84'/0'/0'/0/0" })));
        let zpub = format!("[{}/84'/0'/0']{}", crate::keytool::hex(&fp), at("m/84'/0'/0'").neuter().encode(ZPUB));
        let w84 = first(&ok("import", json!({ "Session": s, "Type": "watch", "Key": zpub, "Range": { "Count": 1 }, "Label": "Bob" })));
        let xpub = at("m/86'/0'/0'").neuter().encode(XPUB);
        let w86 = first(&ok("import", json!({ "Session": s, "Type": "watch", "Key": xpub, "Origin": format!("{}/86h/0h/0h", crate::keytool::hex(&fp)), "Path": "0/0" })));

        let tx = json!({
            "ChainId": "bitcoin",
            "UTXOs": [
                { "txo": txo(1), "amount_sats": 40_000, "key": alice, "script": "p2wpkh", "height": 100 },
                { "txo": txo(2), "amount_sats": 50_000, "key": w84, "script": "p2wpkh", "height": 100 },
                { "txo": txo(3), "amount_sats": 60_000, "address": address(&s, &w86, "p2tr"), "height": 100 },
            ],
            "Outputs": [{ "address": PAYEE, "amount": 140_000 }],
            "Change": { "key": alice, "script": "p2wpkh" },
            "FeeRate": 2,
        });
        let out = ok("btcPlan", json!({ "Session": s, "Tx": tx }));
        let p = &out["Plan"];
        let inputs = p["Inputs"].as_array().unwrap();
        assert_eq!(inputs.len(), 3);
        let idx = |k: &str| inputs.iter().position(|i| i["key"] == k).unwrap();
        let (ia, i84, i86) = (idx(&alice), idx(&w84), idx(&w86));
        assert_eq!(inputs[i84]["bip32"], json!({ "fingerprint": crate::keytool::hex(&fp), "path": "m/84'/0'/0'/0/0" }));
        assert_eq!(inputs[i86]["bip32"], json!({ "fingerprint": crate::keytool::hex(&fp), "path": "m/86'/0'/0'/0/0" }));
        assert!(inputs[ia].get("bip32").is_none(), "only a watch-only key's origin is written");
        let pv = &out["Preview"];
        for (n, watch) in [(ia, false), (i84, true), (i86, true)] {
            assert_eq!(pv["Inputs"][n]["watch_only"].as_bool().unwrap_or(false), watch);
            if watch {
                assert_eq!(pv["Inputs"][n]["signer"], "watch-only (someone else signs)");
            }
        }
        assert!(pv["Warnings"].as_array().unwrap().iter().any(|w| w["code"] == "watch_only_inputs"));

        // the PSBT names Bob's keys with their origin
        let unsigned = ok("btcPsbt", json!({ "Plan": p }));
        let raw = psbt::decode(unsigned["Psbt"].as_str().unwrap()).unwrap();
        let parsed = Psbt::parse(&raw).unwrap();
        let ins: Vec<_> = parsed.inputs().collect();
        let path_le = |steps: &[u32]| steps.iter().flat_map(|s| s.to_le_bytes()).collect::<Vec<u8>>();
        let h = 0x8000_0000u32;
        let r84: Vec<_> = ins[i84].map().records_of(input::BIP32_DERIVATION).collect();
        assert_eq!(r84.len(), 1);
        assert_eq!(r84[0].key_data(), at("m/84'/0'/0'/0/0").public_key().serialize_compressed());
        assert_eq!(r84[0].value, [fp.to_vec(), path_le(&[84 | h, h, h, 0, 0])].concat());
        let r86: Vec<_> = ins[i86].map().records_of(input::TAP_BIP32_DERIVATION).collect();
        assert_eq!(r86.len(), 1);
        assert_eq!(r86[0].key_data(), at("m/86'/0'/0'/0/0").public_key().x_only());
        assert_eq!(r86[0].value, [vec![0u8], fp.to_vec(), path_le(&[86 | h, h, h, 0, 0])].concat());
        assert_eq!(ins[ia].map().records_of(input::BIP32_DERIVATION).count(), 0);

        // Alice's session: btcSign signs her input and hands back a PSBT
        let e = call("btcSign", json!({ "Session": s, "Plan": p, "Broadcast": true })).unwrap_err();
        assert!(e.contains("watch-only"), "{e}");
        let part = ok("btcSign", json!({ "Session": s, "Plan": p }));
        assert_eq!(part["Partial"], true);
        assert!(part.get("Signed").is_none());
        assert_eq!(part["SignedInputs"], json!([{ "input": ia, "key": alice }]));
        let unsigned_inputs: Vec<u64> = part["UnsignedInputs"].as_array().unwrap().iter().map(|u| u["input"].as_u64().unwrap()).collect();
        assert_eq!(unsigned_inputs, { let mut v = vec![i84 as u64, i86 as u64]; v.sort(); v });
        assert_eq!(part["UnsignedInputs"][0]["signer"], "watch-only (someone else signs)");
        assert_eq!(part["Preview"]["Inputs"][i84]["watch_only"], true);
        assert!(call("btcPsbtFinalize", json!({ "Psbt": part["Psbt"], "Extract": true })).is_err(), "Bob hasn't signed");
        // btcPsbtSign skips watch keys, and refuses one named
        let e = call("btcPsbtSign", json!({ "Session": s, "Psbt": unsigned["Psbt"], "Keys": [w84] })).unwrap_err();
        assert!(e.contains("watch-only"), "{e}");
        let a_signed = ok("btcPsbtSign", json!({ "Session": s, "Psbt": unsigned["Psbt"], "ChainId": "bitcoin" }));
        assert_eq!(a_signed["Signed"], json!([{ "input": ia, "key": alice }]));
        assert_eq!(a_signed["Preview"]["Inputs"][i86]["signer"], "watch-only (someone else signs)");

        // Bob's session holds his keys: it completes Alice's PSBT
        let b = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        ok("import", json!({ "Session": b, "Type": "mnemonic", "Mnemonic": BOB, "Paths": ["m/84'/0'/0'/0/0", "m/86'/0'/0'/0/0"] }));
        let done = ok("btcPsbtSign", json!({ "Session": b, "Psbt": part["Psbt"] }));
        assert_eq!(done["Signed"].as_array().unwrap().len(), 2);
        let fin = ok("btcPsbtFinalize", json!({ "Psbt": done["Psbt"], "Extract": true }));
        assert_eq!(fin["Finalized"], 3);
        assert_eq!(fin["Signed"]["Fee"], p["Fee"]);
        // or each signs the unsigned PSBT on its own: combine, finalize
        let b_signed = ok("btcPsbtSign", json!({ "Session": b, "Psbt": unsigned["Psbt"] }));
        let both = ok("btcPsbtCombine", json!({ "Psbts": [a_signed["Psbt"], b_signed["Psbt"]] }));
        let fin2 = ok("btcPsbtFinalize", json!({ "Psbt": both["Psbt"], "Extract": true }));
        assert_eq!(fin2["Signed"]["Txid"], fin["Signed"]["Txid"]);
        assert_eq!(fin["Signed"]["Txid"], out["Preview"]["Txid"], "segwit inputs: the txid was known from the plan");

        // a watch-only P2SH address can't be spent: its script is unknown
        let addr_only = first(&ok("import", json!({ "Session": s, "Type": "watch", "Address": "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy" })));
        let mut bad = tx.clone();
        bad["UTXOs"][0]["key"] = json!(addr_only);
        let e = call("btcPlan", json!({ "Session": s, "Tx": bad })).unwrap_err();
        assert!(e.contains("P2SH"), "{e}");
        for x in [s, b] {
            ok("close", json!({ "Session": x }));
        }
    }

    /// Bob's P2WPKH and P2TR addresses watched by Alice (no public key): the
    /// plan sizes their inputs as Bob's own session would, the PSBT carries
    /// the previous outputs but no key, and Bob's session completes it.
    #[test]
    fn plan_with_watch_only_addresses() {
        let (b, _, bob) = session_two();
        let (bob_wpkh, bob_tr, bob_pkh) = (address(&b, &bob, "p2wpkh"), address(&b, &bob, "p2tr"), address(&b, &bob, "p2pkh"));
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let first = |v: &Value| v["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let alice = first(&ok("import", json!({ "Session": s, "Key": crate::keytool::hex(&[0x33; 32]), "Curve": "secp256k1" })));
        let w_wpkh = first(&ok("import", json!({ "Session": s, "Type": "watch", "Address": bob_wpkh })));
        let w_tr = first(&ok("import", json!({ "Session": s, "Type": "watch", "Address": bob_tr })));
        let w_pkh = first(&ok("import", json!({ "Session": s, "Type": "watch", "Address": bob_pkh })));
        let tx = |me: &str, a: &str| {
            json!({
                "ChainId": "bitcoin",
                "UTXOs": [
                    { "txo": txo(1), "amount_sats": 40_000, "key": a, "script": "p2wpkh", "height": 100 },
                    { "txo": txo(2), "amount_sats": 50_000, "key": me, "script": "p2wpkh", "height": 100 },
                    { "txo": txo(3), "amount_sats": 60_000, "address": bob_tr, "height": 100 },
                ],
                "Outputs": [{ "address": PAYEE, "amount": 140_000 }],
                "Change": { "key": a, "script": "p2wpkh" },
                "FeeRate": 2,
            })
        };
        let out = ok("btcPlan", json!({ "Session": s, "Tx": tx(&w_wpkh, &alice), "Order": "as-given" }));
        let p = &out["Plan"];
        let inputs = p["Inputs"].as_array().unwrap();
        let at = |n: u8| inputs.iter().position(|i| i["txo"] == txo(n)).unwrap();
        let (ia, iw, it) = (at(1), at(2), at(3));
        assert_eq!(inputs[iw]["pubkey"], "", "a watch-only address has no key");
        assert_eq!(inputs[iw]["script"], "p2wpkh");
        assert_eq!(inputs[it]["script"], "p2tr", "found from the address alone");
        assert!(inputs[it].get("bip32").is_none());
        assert_eq!(out["Preview"]["Inputs"][iw]["watch_only"], true);
        // the same coins planned with Bob's key known: the same size and fee
        let mut mk = MapKeys::new();
        mk.add_secp256k1("a", [0x33; 32]);
        mk.add_secp256k1("b", [0x22; 32]);
        let req = json!({
            "ChainId": "bitcoin",
            "UTXOs": [
                { "txo": txo(1), "amount_sats": 40_000, "key": "a", "script": "p2wpkh", "height": 100 },
                { "txo": txo(2), "amount_sats": 50_000, "key": "b", "script": "p2wpkh", "height": 100 },
                { "txo": txo(3), "amount_sats": 60_000, "key": "b", "script": "p2tr", "height": 100 },
            ],
            "Outputs": [{ "address": PAYEE, "amount": 140_000 }],
            "Change": { "key": "a", "script": "p2wpkh" },
            "FeeRate": 2,
        });
        let direct = plan::plan(&serde_json::from_value(req).unwrap(), &mk).unwrap();
        assert_eq!(json!(direct.weight), p["Weight"]);
        assert_eq!(json!(direct.fee), p["Fee"]);

        // Alice signs hers; the PSBT carries Bob's previous outputs, no key
        let part = ok("btcSign", json!({ "Session": s, "Plan": p }));
        assert_eq!(part["Partial"], true);
        assert_eq!(part["SignedInputs"], json!([{ "input": ia, "key": alice }]));
        assert_eq!(part["UnsignedInputs"].as_array().unwrap().len(), 2);
        let raw = psbt::decode(part["Psbt"].as_str().unwrap()).unwrap();
        let parsed = outscript::psbt::Psbt::parse(&raw).unwrap();
        for (n, inp) in parsed.inputs().enumerate().filter(|(n, _)| *n != ia) {
            assert!(parsed.utxo(n).is_ok(), "input {n}: witness_utxo");
            assert_eq!(inp.map().records_of(outscript::psbt::input::BIP32_DERIVATION).count(), 0);
            assert!(inp.tap_internal_key().is_none());
        }
        assert!(call("btcSign", json!({ "Session": s, "Plan": p, "Broadcast": true })).unwrap_err().contains("watch-only"));
        // The PSBT's preview (after signing, and read back as any PSBT) tags
        // the inputs of the watch-only addresses by their scriptPubKey, though
        // no public key of theirs is known.
        let read = ok("btcPreview", json!({ "Session": s, "ChainId": "bitcoin", "Psbt": part["Psbt"] }));
        for pv in [&part["Preview"], &read["Preview"]] {
            let ins = &pv["Inputs"];
            assert_eq!(ins[ia]["key"], json!(alice), "{pv}");
            assert!(ins[ia].get("watch_only").is_none());
            for (n, key, script) in [(iw, &w_wpkh, "p2wpkh"), (it, &w_tr, "p2tr")] {
                assert_eq!(ins[n]["key"], json!(key), "input {n}: {pv}");
                assert_eq!(ins[n]["watch_only"], true, "input {n}");
                assert_eq!(ins[n]["signer"], crate::txbuild::bitcoin::preview::WATCH_SIGNER);
                assert_eq!(ins[n]["script"], script);
            }
            let codes: Vec<&str> = pv["Warnings"].as_array().unwrap().iter().filter_map(|w| w["code"].as_str()).collect();
            assert!(codes.contains(&"watch_only_inputs") && !codes.contains(&"foreign_inputs"), "{codes:?}");
        }
        // Without the session, nothing is recognised.
        let bare = ok("btcPreview", json!({ "ChainId": "bitcoin", "Psbt": part["Psbt"] }));
        assert!(bare["Preview"]["Inputs"][iw].get("key").is_none() && bare["Preview"]["Inputs"][iw].get("watch_only").is_none());
        // Bob completes it
        let done = ok("btcPsbtSign", json!({ "Session": b, "Psbt": part["Psbt"] }));
        assert_eq!(done["Signed"].as_array().unwrap().len(), 2, "{done}");
        let fin = ok("btcPsbtFinalize", json!({ "Psbt": done["Psbt"], "Extract": true }));
        assert_eq!(fin["Finalized"], 3);
        assert_eq!(fin["Signed"]["Txid"], out["Preview"]["Txid"]);
        assert!(fin["Signed"]["Weight"].as_u64().unwrap() <= p["Weight"].as_u64().unwrap(), "never larger than planned");

        // P2PKH: planned as a compressed key's (p2pkh-uncompressed on request)
        let mut legacy = tx(&w_pkh, &alice);
        legacy["UTXOs"].as_array_mut().unwrap().truncate(2);
        legacy["UTXOs"][1]["script"] = json!("p2pkh");
        legacy["Outputs"][0]["amount"] = json!(80_000);
        let lp = ok("btcPlan", json!({ "Session": s, "Tx": legacy, "Order": "as-given" }));
        legacy["UTXOs"][1]["script"] = json!("p2pkh-uncompressed");
        let lu = ok("btcPlan", json!({ "Session": s, "Tx": legacy, "Order": "as-given" }));
        assert_eq!(lu["Plan"]["Weight"].as_u64().unwrap(), lp["Plan"]["Weight"].as_u64().unwrap() + 4 * 32);
        // a P2WPKH address isn't spent as P2TR
        legacy["UTXOs"][1] = json!({ "txo": txo(2), "amount_sats": 50_000, "key": w_wpkh, "script": "p2tr" });
        assert!(call("btcPlan", json!({ "Session": s, "Tx": legacy })).unwrap_err().contains("not spent as p2tr"));
        for x in [s, b] {
            ok("close", json!({ "Session": x }));
        }
    }

    /// btcTxid: offline, signed or not; the txid of an unsigned transaction
    /// is that of the transaction as it stands, and stays once its native
    /// segwit inputs are signed.
    #[test]
    fn txid_of_signed_and_unsigned_transactions() {
        // Bitcoin's genesis coinbase: a well-known txid, no witness.
        const GENESIS: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";
        let g = ok("btcTxid", json!({ "Raw": GENESIS }));
        assert_eq!(g["Txid"], "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        assert_eq!((g["Wtxid"].clone(), g["Segwit"].clone(), g["Inputs"].clone(), g["UnsignedInputs"].clone()), (g["Txid"].clone(), json!(false), json!(1), json!([])));
        assert_eq!(g["Size"], GENESIS.len() / 2);
        assert_eq!(g["Weight"], json!(GENESIS.len() / 2 * 4));

        // an unsigned plan of native segwit / taproot inputs: its txid is the
        // signed transaction's, its wtxid not
        let (s, k1, k2) = session_two();
        let mut tx = two_key_tx(&s, &k1, &k2);
        tx["Change"] = json!({ "key": k1, "script": "p2wpkh" });
        let p = ok("btcPlan", json!({ "Session": s, "Tx": tx }))["Plan"].clone();
        let plan: plan::Plan = serde_json::from_value(p.clone()).unwrap();
        let r = plan.resolve().unwrap();
        let mut utx = outscript::btctx::BtcTx { version: r.version, locktime: r.locktime, ..Default::default() };
        for i in &r.inputs {
            utx.inputs.push(outscript::btctx::BtcTxInput { txid: i.txid, vout: i.vout, script: vec![], sequence: i.sequence, witnesses: vec![] });
        }
        for (n, o) in r.outputs.iter().enumerate() {
            utx.outputs.push(outscript::btctx::BtcTxOutput { amount: outscript::BtcAmount(o.amount), n, script: o.script_pubkey.clone() });
        }
        let unsigned_raw = engine::hex(&utx.to_bytes());
        let u = ok("btcTxid", json!({ "Raw": unsigned_raw, "ChainId": "bitcoin" }));
        assert_eq!(u["UnsignedInputs"], json!([0, 1]));
        assert_eq!(u["Segwit"], false);
        let signed = ok("btcSign", json!({ "Session": s, "Plan": p }));
        assert_eq!(u["Txid"], signed["Signed"]["Txid"]);
        let sg = ok("btcTxid", json!({ "Raw": signed["Signed"]["Raw"] }));
        assert_eq!((sg["Txid"].clone(), sg["Wtxid"].clone(), sg["Segwit"].clone(), sg["UnsignedInputs"].clone()), (signed["Signed"]["Txid"].clone(), signed["Signed"]["Wtxid"].clone(), json!(true), json!([])));
        assert_ne!(sg["Wtxid"], sg["Txid"]);

        // refused: not hex, trailing bytes, another chain's format
        assert!(call("btcTxid", json!({ "Raw": "zz" })).unwrap_err().contains("hex"));
        assert!(call("btcTxid", json!({ "Raw": format!("{GENESIS}00") })).unwrap_err().contains("transaction"));
        assert!(call("btcTxid", json!({ "Raw": GENESIS, "ChainId": "zcash" })).is_err());
        ok("close", json!({ "Session": s }));
    }
}
