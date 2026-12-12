//! `KeyTool:sol*` — Solana transactions from KeyTool keys
//! (`docs/keytool.md`), over the engine in [`crate::txbuild::solana`].
//!
//! Offline unless asked: `solBuild`, `solSign`, `solAddSignatures` and
//! `solInspect` never touch the network; `solPrepare`, `solSimulate`,
//! `solSend`, `solSlot`, `solLookupTable` and `solBuild`'s `Prepare` /
//! `Simulate` / `Send` flags do, at the caller's `Rpc` or the default Solana
//! mainnet endpoint. The KeyTool
//! lock is held for compiling and signing only, never across a network call.

use serde_json::{json, Value};

use super::keytool::{bad, opt, session, text};
use super::{ApiError, ApiResult};
use crate::keytool::Session;
use crate::txbuild::solana::{self as engine, online, sign as signing, Compiled, ExternalSignature, MessageSpec, TableContents, Transaction};

fn net(e: String) -> ApiError {
    ApiError::new(502, e)
}

fn flag(params: &Value, name: &str) -> bool {
    params.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn rpc(params: &Value) -> Result<String, ApiError> {
    online::rpc_url(opt(params, "Rpc")).map_err(bad)
}

fn strings(v: &Value, what: &str) -> Result<Vec<String>, ApiError> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) => a.iter().map(|s| s.as_str().map(str::to_owned).ok_or_else(|| bad(format!("{what} must be strings")))).collect(),
        _ => Err(bad(format!("{what} must be a list of key ids or addresses"))),
    }
}

/// The signers the caller names: `Signers` and (for a spec) its `signers`.
/// `None` when neither is given: then every held key the message needs signs.
fn listed_signers(params: &Value, spec: Option<&mut Value>) -> Result<Option<Vec<String>>, ApiError> {
    let mut out: Option<Vec<String>> = None;
    if let Some(list) = spec.and_then(|v| v.as_object_mut()).and_then(|o| o.remove("signers")) {
        out.get_or_insert_with(Vec::new).extend(strings(&list, "Tx.signers")?);
    }
    if let Some(list) = params.get("Signers") {
        out.get_or_insert_with(Vec::new).extend(strings(list, "Signers")?);
    }
    Ok(out)
}

/// Held ed25519 keys by KeyTool id or Solana address → their ids.
fn resolve(s: &Session, names: &[String]) -> Result<Vec<String>, ApiError> {
    let mut ids: Vec<String> = Vec::new();
    for name in names {
        let key = s
            .key(name)
            .or_else(|| s.key_by_address(name).map(|(k, _)| k))
            .ok_or_else(|| ApiError::new(404, format!("no key {name:?} in this session (a key id or its Solana address)")))?;
        if key.ed25519_public().is_none() {
            return Err(bad(format!("key {} is a secp256k1 key: Solana signs with ed25519", key.id())));
        }
        if !ids.iter().any(|i| i == key.id()) {
            ids.push(key.id().to_owned());
        }
    }
    Ok(ids)
}

/// The held keys `tx` needs a signature from.
fn required_held(s: &Session, tx: &Transaction) -> Vec<String> {
    let signers = tx.message.signers();
    s.keys().filter(|k| k.ed25519_public().is_some_and(|p| signers.contains(&p))).map(|k| k.id().to_owned()).collect()
}

/// Sign `tx` with the listed keys (or every held key it needs), under the
/// session lock.
fn sign_in_session(s: &Session, tx: &mut Transaction, listed: &Option<Vec<String>>) -> Result<signing::Signed, ApiError> {
    let handles = match listed {
        Some(l) => resolve(s, l)?,
        None => required_held(s, tx),
    };
    signing::sign_tx(tx, s, &handles).map_err(bad)
}

/// `Tx`, the engine's JSON message spec, and the signers it names.
fn spec_param(params: &Value) -> Result<(MessageSpec, Option<Vec<String>>), ApiError> {
    let mut v = params.get("Tx").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("Tx required (the message spec)"))?;
    let listed = listed_signers(params, Some(&mut v))?;
    Ok((MessageSpec::from_json(&v).map_err(|e| bad(format!("Tx: {e}")))?, listed))
}

/// `AddressLookupTables` [{account, addresses}] (optional): table contents
/// that resolve a v0 message's lookups in the preview.
fn tables_param(params: &Value) -> Result<Vec<TableContents>, ApiError> {
    engine::spec::tables_from_json(params.get("AddressLookupTables").unwrap_or(&Value::Null)).map_err(bad)
}

fn decode(params: &Value) -> Result<Transaction, ApiError> {
    engine::decode_input(text(params, "Transaction")?).map_err(|e| bad(format!("Transaction: {e}")))
}

/// `KeyTool:solBuild` {Tx, Session?, Signers?, Prepare?, Simulate?, Send?,
/// Rpc?} — compile the spec and sign it with the held keys it names
/// (`Tx.signers` / `Signers`: key ids or Solana addresses; neither: every
/// held key the message needs; `[]`: none). `Prepare` first completes the
/// spec online (blockhash, nonce value, rent, token decimals), `Simulate`
/// runs it on the node, `Send` broadcasts it (it must be complete). Returns
/// `{Transaction: output, Tx, Notes?, Simulation?, Signature?, Rpc?}`.
///
/// A watch-only signer (a Solana address or ed25519 public key held without
/// its secret) signs nothing: its slot is left empty and listed in
/// `Transaction.watchOnly`; its owner signs `Transaction.message` and the
/// signature is added with `solAddSignatures`.
pub(super) async fn build(params: &Value) -> ApiResult {
    let (mut spec, listed) = spec_param(params)?;
    let mut out = json!({});
    let online_flags = ["Prepare", "Simulate", "Send"].iter().any(|f| flag(params, f));
    let url = if online_flags { Some(rpc(params)?) } else { None };
    if flag(params, "Prepare") {
        let notes = online::prepare(url.as_deref().expect("set"), &mut spec).await.map_err(net)?;
        out["Notes"] = json!(notes);
    }
    let compile = |spec: &MessageSpec| engine::compile(spec).map_err(bad);
    let (tx, built) = if opt(params, "Session").is_some() {
        session(params, |s| {
            let Compiled { mut tx, warnings, tables } = compile(&spec)?;
            let signed = sign_in_session(s, &mut tx, &listed)?;
            let built = engine::output(&tx, &signed, warnings, &tables);
            Ok((tx, built))
        })?
    } else {
        if listed.as_ref().is_some_and(|l| !l.is_empty()) {
            return Err(bad("Session required to sign"));
        }
        let Compiled { tx, warnings, tables } = compile(&spec)?;
        let built = engine::output(&tx, &signing::Signed::default(), warnings, &tables);
        (tx, built)
    };
    if let Some(url) = &url {
        if flag(params, "Simulate") {
            let verify = built["complete"] == true;
            out["Simulation"] = online::simulate(url, &tx, verify).await.map_err(net)?;
        }
        if flag(params, "Send") {
            out["Signature"] = json!(online::send(url, &tx).await.map_err(net)?);
        }
        out["Rpc"] = json!(url);
    }
    out["Transaction"] = built;
    out["Tx"] = serde_json::to_value(&spec).map_err(ApiError::internal)?;
    Ok(out)
}

/// `KeyTool:solSign` {Session, Transaction, Signers?, AddressLookupTables?}
/// — sign an existing transaction or bare message (base64 or base58) with
/// held keys: those listed (key ids or addresses), or every held key it
/// needs. Other slots keep what they had. `AddressLookupTables`
/// ([{account, addresses}]) resolve a v0 message's lookups in the preview.
/// Returns `{Transaction: output}`.
pub(super) fn sign(params: &Value) -> ApiResult {
    let listed = listed_signers(params, None)?;
    let tables = tables_param(params)?;
    let mut tx = decode(params)?;
    let built = session(params, |s| {
        let signed = sign_in_session(s, &mut tx, &listed)?;
        Ok(engine::output(&tx, &signed, unverified(&tables), &tables))
    })?;
    Ok(json!({ "Transaction": built }))
}

/// `KeyTool:solAddSignatures` {Transaction, Signatures: [{Pubkey,
/// Signature}], AddressLookupTables?} — splice in signatures made elsewhere
/// (base58, base64 or hex); each must verify over the message. Returns
/// `{Transaction: output}`.
pub(super) fn add_signatures(params: &Value) -> ApiResult {
    let list = params.get("Signatures").and_then(Value::as_array).ok_or_else(|| bad("Signatures required: [{Pubkey, Signature}]"))?;
    let field = |v: &Value, a: &str, b: &str| v.get(a).or_else(|| v.get(b)).and_then(Value::as_str).map(str::to_owned);
    let sigs = list
        .iter()
        .map(|v| match (field(v, "Pubkey", "pubkey"), field(v, "Signature", "signature")) {
            (Some(pubkey), Some(signature)) => Ok(ExternalSignature { pubkey, signature }),
            _ => Err(bad("each Signatures entry needs Pubkey and Signature")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let tables = tables_param(params)?;
    let mut built = engine::add_signatures(text(params, "Transaction")?, &sigs, &tables).map_err(bad)?;
    note_unverified(&mut built, &tables);
    Ok(json!({ "Transaction": built }))
}

/// The warning for lookup-table contents taken on the caller's word.
fn unverified(tables: &[TableContents]) -> Vec<String> {
    if tables.is_empty() {
        return vec![];
    }
    vec!["looked-up accounts are resolved from the lookup table contents given, not checked against the chain".into()]
}

fn note_unverified(built: &mut Value, tables: &[TableContents]) {
    if let Some(w) = built["warnings"].as_array_mut() {
        w.extend(unverified(tables).into_iter().map(Value::String));
    }
}

/// `KeyTool:solInspect` {Transaction, AddressLookupTables?} — decode a
/// transaction or message for review; `AddressLookupTables` ([{account,
/// addresses}], e.g. from `solLookupTable`) resolve a v0 message's lookups.
/// Returns `{Transaction: output}`.
pub(super) fn inspect(params: &Value) -> ApiResult {
    let tables = tables_param(params)?;
    let mut built = engine::inspect(text(params, "Transaction")?, &tables).map_err(bad)?;
    note_unverified(&mut built, &tables);
    Ok(json!({ "Transaction": built }))
}

/// `KeyTool:solLookupTable` {Account, Rpc?} — online: fetch an address
/// lookup table. Returns `{Table: {account, addresses, authority, active,
/// deactivationSlot, lastExtendedSlot, lastExtendedSlotStartIndex}, Rpc}`.
pub(super) async fn lookup_table(params: &Value) -> ApiResult {
    let account = text(params, "Account")?.trim().to_owned();
    engine::spec::b58_32(&account, "Account").map_err(bad)?;
    let url = rpc(params)?;
    let st = online::lookup_table(&url, &account).await.map_err(net)?;
    Ok(json!({ "Table": online::lookup_table_json(&account, &st), "Rpc": url }))
}

/// `KeyTool:solPrepare` {Tx, Rpc?} — online: fill in what an offline spec
/// leaves out (blockhash, nonce value with its authority checked, rent of
/// new accounts, token decimals / program, the addresses of v0 lookup
/// tables), refusing a token recipient that
/// is a token account. Returns `{Tx, Notes, Rpc}`.
pub(super) async fn prepare(params: &Value) -> ApiResult {
    let mut v = params.get("Tx").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("Tx required (the message spec)"))?;
    // signers are names here (key ids / addresses), kept as given
    let signers = v.as_object_mut().and_then(|o| o.remove("signers"));
    let mut spec = MessageSpec::from_json(&v).map_err(|e| bad(format!("Tx: {e}")))?;
    let url = rpc(params)?;
    let notes = online::prepare(&url, &mut spec).await.map_err(net)?;
    let mut tx = serde_json::to_value(&spec).map_err(ApiError::internal)?;
    if let Some(s) = signers {
        tx["signers"] = s;
    }
    Ok(json!({ "Tx": tx, "Notes": notes, "Rpc": url }))
}

/// `KeyTool:solSimulate` {Transaction, SigVerify?, Rpc?} — online:
/// `simulateTransaction` (without `SigVerify` an unsigned or partly signed
/// transaction simulates too) and the fee the network charges. Returns
/// `{Simulation: {ok, err, logs, unitsConsumed}, Fee (lamports or null),
/// Rpc}`.
pub(super) async fn simulate(params: &Value) -> ApiResult {
    let tx = decode(params)?;
    let url = rpc(params)?;
    let sim = online::simulate(&url, &tx, flag(params, "SigVerify")).await.map_err(net)?;
    let fee = online::fee_for_message(&url, &tx.message_bytes).await.map_err(net)?;
    Ok(json!({ "Simulation": sim, "Fee": fee, "Rpc": url }))
}

/// `KeyTool:solSend` {Transaction, Rpc?} — online: `sendTransaction`, only
/// when every signature is present and valid. Returns `{Signature, Rpc}`.
pub(super) async fn send(params: &Value) -> ApiResult {
    let tx = decode(params)?;
    let url = rpc(params)?;
    Ok(json!({ "Signature": online::send(&url, &tx).await.map_err(net)?, "Rpc": url }))
}

/// `KeyTool:solSlot` {Rpc?, Commitment? (processed, confirmed, finalized;
/// the node's default otherwise)} — online: the node's current slot
/// (`getSlot`). Returns `{Slot, Commitment?, Rpc}`.
pub(super) async fn slot(params: &Value) -> ApiResult {
    let commitment = opt(params, "Commitment");
    if let Some(c) = commitment {
        if !matches!(c, "processed" | "confirmed" | "finalized") {
            return Err(bad(format!("unknown Commitment {c:?} (processed, confirmed, finalized)")));
        }
    }
    let url = rpc(params)?;
    let args = match commitment {
        Some(c) => json!([{ "commitment": c }]),
        None => json!([]),
    };
    let v = Box::pin(crate::rpc::call_async(&url, "getSlot", args)).await.map_err(|e| net(e.to_string()))?;
    let slot = v.as_u64().ok_or_else(|| net(format!("getSlot: expected a slot number, got {v}")))?;
    let mut out = json!({ "Slot": slot, "Rpc": url });
    if let Some(c) = commitment {
        out["Commitment"] = json!(c);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use serde_json::{json, Value};

    use crate::txbuild::solana::tests::{mock_rpc, node, ALT_TX, FEE_PAYER_TX, TRANSFER_TX};

    fn call(action: &str, params: Value) -> Result<Value, String> {
        crate::rt::block_on(crate::handlers::keytool::route(action, &params)).map_err(|e| e.message)
    }

    fn ok(action: &str, params: Value) -> Value {
        call(action, params.clone()).unwrap_or_else(|e| panic!("KeyTool:{action} {params}: {e}"))
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn b58(b: &[u8]) -> String {
        bs58::encode(b).into_string()
    }

    fn tx_bytes(out: &Value) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD.decode(out["Transaction"]["transaction"].as_str().unwrap()).unwrap()
    }

    /// A session with the vectors' keys A = seed [1; 32] and B = seed [2; 32]:
    /// (session, (id, address) of A, of B).
    fn session_ab() -> (String, (String, String), (String, String)) {
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let imp = |b: u8| {
            let r = ok("import", json!({ "Session": s, "Key": crate::keytool::hex(&[b; 32]), "Curve": "ed25519", "Format": "seed" }));
            let k = &r["Keys"][0];
            (k["Id"].as_str().unwrap().to_owned(), k["Addresses"]["solana"].as_str().unwrap().to_owned())
        };
        let a = imp(1);
        let b = imp(2);
        (s, a, b)
    }

    // FEE_PAYER_TX: transfer A → T (42 lamports), fee payer B, signed by both
    // (@solana/web3.js vector, txbuild/solana/tests.rs).
    fn fee_payer_spec(a: &str, b: &str) -> Value {
        json!({
            "feePayer": b, "recentBlockhash": b58(&[7; 32]),
            "instructions": [{ "type": "transfer", "from": a, "to": b58(&[0x33; 32]), "lamports": 42 }],
        })
    }

    #[test]
    fn build_with_a_separate_fee_payer() {
        let (s, (a_id, a), (b_id, b)) = session_ab();
        // named by id and by address
        let mut spec = fee_payer_spec(&a, &b);
        spec["signers"] = json!([a_id, b]);
        let out = ok("solBuild", json!({ "Session": s, "Tx": spec }));
        assert_eq!(tx_bytes(&out), unhex(FEE_PAYER_TX));
        assert_eq!(out["Transaction"]["complete"], true);
        let by: Vec<&str> = out["Transaction"]["signedBy"].as_array().unwrap().iter().map(|v| v["key"].as_str().unwrap()).collect();
        assert_eq!(by, [a_id.as_str(), b_id.as_str()]);
        assert!(out.get("Rpc").is_none(), "offline");
        // no signers named: every held key the message needs signs
        let out = ok("solBuild", json!({ "Session": s, "Tx": fee_payer_spec(&a, &b) }));
        assert_eq!(tx_bytes(&out), unhex(FEE_PAYER_TX));

        // partial: A only, then B through solSign
        let part = ok("solBuild", json!({ "Session": s, "Tx": fee_payer_spec(&a, &b), "Signers": [a_id] }));
        assert_eq!(part["Transaction"]["complete"], false);
        assert_eq!(part["Transaction"]["missingSigners"], json!([b]));
        let done = ok("solSign", json!({ "Session": s, "Transaction": part["Transaction"]["transaction"], "Signers": [b_id] }));
        assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));

        // unsigned, without a session; B's signature made with signMessage
        // over the message bytes and spliced in, then A signs
        let unsigned = ok("solBuild", json!({ "Tx": fee_payer_spec(&a, &b) }));
        assert_eq!(unsigned["Transaction"]["missingSigners"].as_array().unwrap().len(), 2);
        let msg = unsigned["Transaction"]["message"].as_str().unwrap();
        let sig = ok("signMessage", json!({ "Session": s, "Key": b_id, "Scheme": "solana", "Message": msg, "MessageEncoding": "base64" }));
        let with_b = ok(
            "solAddSignatures",
            json!({ "Transaction": unsigned["Transaction"]["transaction"], "Signatures": [{ "Pubkey": b, "Signature": sig["Signature"] }] }),
        );
        assert_eq!(with_b["Transaction"]["missingSigners"], json!([a]));
        let done = ok("solSign", json!({ "Session": s, "Transaction": with_b["Transaction"]["transactionBase58"] }));
        assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));
        let seen = ok("solInspect", json!({ "Transaction": done["Transaction"]["transaction"] }));
        assert_eq!(seen["Transaction"]["complete"], true);
        assert_eq!(seen["Transaction"]["signature"], done["Transaction"]["signature"]);

        // a forged signature is refused; signers must be held ed25519 keys
        let bad = json!([{ "Pubkey": b, "Signature": b58(&[1; 64]) }]);
        assert!(call("solAddSignatures", json!({ "Transaction": msg, "Signatures": bad })).unwrap_err().contains("does not verify"));
        assert!(call("solBuild", json!({ "Session": s, "Tx": fee_payer_spec(&a, &b), "Signers": ["k99"] })).unwrap_err().contains("no key"));
        let secp = ok("generate", json!({ "Session": s, "Curve": "secp256k1" }))["Key"]["Id"].as_str().unwrap().to_owned();
        assert!(call("solSign", json!({ "Session": s, "Transaction": msg, "Signers": [secp] })).unwrap_err().contains("ed25519"));
        assert!(call("solBuild", json!({ "Tx": fee_payer_spec(&a, &b), "Signers": [a] })).unwrap_err().contains("Session"));
        ok("close", json!({ "Session": s }));
    }

    /// The fee payer B is watch-only here: A signs, B's slot is left empty
    /// and listed, B's owner signs the message elsewhere and the signature
    /// is spliced in (legacy and v0 messages).
    #[test]
    fn build_with_a_watch_only_signer() {
        let (owner, (_, a), (b_id, b)) = session_ab();
        let s = ok("open", json!({}))["Session"].as_str().unwrap().to_owned();
        let a_id = ok("import", json!({ "Session": s, "Key": crate::keytool::hex(&[1; 32]), "Curve": "ed25519", "Format": "seed" }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        let w = ok("import", json!({ "Session": s, "Type": "watch", "Address": b }))["Keys"][0]["Id"].as_str().unwrap().to_owned();
        for v0 in [false, true] {
            let mut spec = fee_payer_spec(&a, &b);
            if v0 {
                spec["version"] = json!("v0");
            }
            for listed in [None, Some(json!([a_id, w]))] {
                let mut params = json!({ "Session": s, "Tx": spec });
                if let Some(l) = &listed {
                    params["Signers"] = l.clone();
                }
                let part = ok("solBuild", params);
                let t = &part["Transaction"];
                assert_eq!(t["complete"], false);
                assert_eq!(t["missingSigners"], json!([b]));
                assert_eq!(t["watchOnly"], json!([{ "pubkey": b, "key": w }]));
                assert_eq!(t["signedBy"], json!([{ "pubkey": a, "key": a_id }]));
                assert!(t["signature"].is_null(), "the fee payer's slot is empty");
                // B's owner signs the message bytes
                let sig = ok("signMessage", json!({ "Session": owner, "Key": b_id, "Scheme": "solana", "Message": t["message"], "MessageEncoding": "base64" }));
                let done = ok("solAddSignatures", json!({ "Transaction": t["transaction"], "Signatures": [{ "Pubkey": b, "Signature": sig["Signature"] }] }));
                assert_eq!(done["Transaction"]["complete"], true);
                if !v0 {
                    assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));
                }
                // a signature by A in B's slot does not verify
                let wrong = ok("signMessage", json!({ "Session": s, "Key": a_id, "Scheme": "solana", "Message": t["message"], "MessageEncoding": "base64" }));
                let e = call("solAddSignatures", json!({ "Transaction": t["transaction"], "Signatures": [{ "Pubkey": b, "Signature": wrong["Signature"] }] })).unwrap_err();
                assert!(e.contains("does not verify"), "{e}");
            }
        }
        // solSign of the unsigned message: the same
        let unsigned = ok("solBuild", json!({ "Tx": fee_payer_spec(&a, &b) }));
        let signed = ok("solSign", json!({ "Session": s, "Transaction": unsigned["Transaction"]["message"] }));
        assert_eq!(signed["Transaction"]["watchOnly"][0]["key"], w);
        for x in [s, owner] {
            ok("close", json!({ "Session": x }));
        }
    }

    #[test]
    fn prepare_simulate_send_against_a_mock_node() {
        let rpc = mock_rpc(node);
        let (s, (_, a), _) = session_ab();
        // TRANSFER_TX: A → T, 1000000 lamports, blockhash [7; 32] from the node
        let spec = json!({ "feePayer": a, "instructions": [{ "type": "transfer", "from": a, "to": b58(&[0x33; 32]), "lamports": 1_000_000 }] });
        assert!(call("solBuild", json!({ "Session": s, "Tx": spec })).unwrap_err().contains("blockhash"), "offline needs a blockhash");
        let out = ok("solBuild", json!({ "Session": s, "Tx": spec, "Prepare": true, "Simulate": true, "Send": true, "Rpc": rpc }));
        assert_eq!(tx_bytes(&out), unhex(TRANSFER_TX));
        assert_eq!(out["Simulation"]["ok"], true);
        assert_eq!(out["Signature"], out["Transaction"]["signature"]);
        assert!(out["Notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("blockhash")));

        let prepared = ok("solPrepare", json!({ "Tx": spec, "Rpc": rpc }));
        assert_eq!(prepared["Tx"]["recentBlockhash"], b58(&[7; 32]));
        let built = ok("solBuild", json!({ "Session": s, "Tx": prepared["Tx"] }));
        assert_eq!(tx_bytes(&built), unhex(TRANSFER_TX));
        let tx = built["Transaction"]["transaction"].clone();
        let sim = ok("solSimulate", json!({ "Transaction": tx, "Rpc": rpc }));
        assert_eq!(sim["Simulation"]["unitsConsumed"], 300);
        assert_eq!(sim["Fee"], 10_000);
        let sent = ok("solSend", json!({ "Transaction": tx, "Rpc": rpc }));
        assert_eq!(sent["Signature"], built["Transaction"]["signature"]);
        let unsigned = ok("solBuild", json!({ "Tx": prepared["Tx"] }));
        assert!(call("solSend", json!({ "Transaction": unsigned["Transaction"]["transaction"], "Rpc": rpc })).unwrap_err().contains("not fully signed"));
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn v0_with_a_lookup_table_fetched_from_a_mock_node() {
        let rpc = mock_rpc(node);
        let (s, (_, a), (_, b)) = session_ab();
        let table = b58(&[0x99; 32]);
        // ALT_TX: transfer A → T + SPL transfer, payer B, one table (vector
        // in txbuild/solana/tests.rs); its addresses come from the node.
        let spec = json!({
            "feePayer": b, "recentBlockhash": b58(&[7; 32]), "version": "v0",
            "addressLookupTables": [{ "account": table }],
            "instructions": [
                { "type": "transfer", "from": a, "to": b58(&[0x33; 32]), "lamports": 1_000_000 },
                { "type": "tokenTransfer", "owner": a, "to": b58(&[0x55; 32]), "mint": b58(&[0x44; 32]), "amount": "1.5", "decimals": 6, "tokenProgram": "spl-token" },
            ],
        });
        assert!(call("solBuild", json!({ "Session": s, "Tx": spec })).unwrap_err().contains("addresses is required offline"));
        let prepared = ok("solPrepare", json!({ "Tx": spec, "Rpc": rpc }));
        assert_eq!(prepared["Tx"]["addressLookupTables"][0]["addresses"].as_array().unwrap().len(), 9);
        let built = ok("solBuild", json!({ "Session": s, "Tx": prepared["Tx"] }));
        assert_eq!(tx_bytes(&built), unhex(ALT_TX));
        let same = ok("solBuild", json!({ "Session": s, "Tx": spec, "Prepare": true, "Rpc": rpc }));
        assert_eq!(tx_bytes(&same), unhex(ALT_TX));

        let fetched = ok("solLookupTable", json!({ "Account": table, "Rpc": rpc }));
        assert_eq!(fetched["Table"]["addresses"], prepared["Tx"]["addressLookupTables"][0]["addresses"]);
        assert_eq!(fetched["Table"]["authority"], a);
        assert_eq!(fetched["Table"]["active"], true);
        assert!(call("solLookupTable", json!({ "Account": "nope", "Rpc": rpc })).unwrap_err().contains("Account"));

        let msg = built["Transaction"]["message"].clone();
        let bare = ok("solInspect", json!({ "Transaction": msg }));
        assert!(bare["Transaction"]["warnings"].to_string().contains("not resolved"));
        let resolved = ok("solInspect", json!({ "Transaction": msg, "AddressLookupTables": [fetched["Table"]] }));
        assert_eq!(resolved["Transaction"]["preview"]["instructions"][0]["info"]["to"], b58(&[0x33; 32]));
        assert!(resolved["Transaction"]["warnings"].to_string().contains("not checked against the chain"));
        assert!(call("solInspect", json!({ "Transaction": msg, "AddressLookupTables": [{ "account": table }] })).unwrap_err().contains("addresses"));
        ok("close", json!({ "Session": s }));
    }

    #[test]
    fn slot_against_a_mock_node() {
        fn slots(method: &str, params: &Value) -> Value {
            match (method, params[0]["commitment"].as_str()) {
                ("getSlot", Some("finalized")) => json!(300_000_000u64),
                ("getSlot", None) => json!(300_000_032u64),
                _ => json!(null),
            }
        }
        let rpc = mock_rpc(slots);
        let out = ok("solSlot", json!({ "Rpc": rpc }));
        assert_eq!((out["Slot"].clone(), out["Rpc"].clone(), out.get("Commitment").is_none()), (json!(300_000_032u64), json!(rpc), true));
        let fin = ok("solSlot", json!({ "Rpc": rpc, "Commitment": "finalized" }));
        assert_eq!((fin["Slot"].clone(), fin["Commitment"].clone()), (json!(300_000_000u64), json!("finalized")));
        assert!(call("solSlot", json!({ "Rpc": rpc, "Commitment": "max" })).unwrap_err().contains("Commitment"));
        assert!(call("solSlot", json!({ "Rpc": rpc, "Commitment": "confirmed" })).unwrap_err().contains("getSlot"), "a null reply is refused");
    }
}
