use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crate::models::request as request_model;

const PW: &str = "enrich-test-password";
const HOST: &str = "https://dapp.example";

/// A fresh env: models, and Ethereum mainnet stored (under its deterministic
/// id, so its RPC is the one used) with `rpc`, selected as current.
fn env_with(rpc: &str) -> Arc<Env> {
    let env = Env::init_memory().unwrap();
    crate::handlers::init_models(&env).unwrap();
    env.exec(r#"DELETE FROM "Network""#, vec![]).unwrap();
    let net = Network {
        id: crate::models::network::network_id_for("evm", "1"),
        kind: "evm".into(),
        chain_id: "1".into(),
        name: "Ethereum".into(),
        rpc: rpc.into(),
        currency_symbol: "ETH".into(),
        currency_decimals: 18,
        created: crate::now_rfc3339(),
        updated: crate::now_rfc3339(),
        ..Default::default()
    };
    crate::models::network::save(&env, &net).unwrap();
    env.set_current("network", &net.id).unwrap();
    Arc::new(env)
}

/// An imported 1-of-1 secp256k1 key with one EVM account connected to HOST:
/// (account id, address, Keys param for an approval).
fn connected_account(env: &Env) -> (String, String, Value) {
    let kd = crate::sign::KeyDescription { kind: "Password".into(), key: PW.into(), id: String::new() };
    let w = crate::models::wallet::import_private_key(env, "eth", "secp256k1", &[0x43u8; 32], &kd).unwrap();
    let a = crate::models::account::create(env, &w.id, "", "ethereum", 0).unwrap();
    crate::models::connected_site::connect(env, HOST, &a.id).unwrap();
    let keys = json!([{ "Type": "Password", "Key": PW, "Id": w.keys[0].id }]);
    (a.id, a.address, keys)
}

/// A node answering by method: a callTracer frame moving 1 wei, gas 21000,
/// a 1 gwei gas price, `0x` for anything else.
fn mock_node() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { break };
            let mut buf = [0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let result = if req.contains("callTracer") {
                r#"{"type":"CALL","from":"0xaa","to":"0x2222222222222222222222222222222222222222","value":"0x1","gasUsed":"0x5208"}"#
            } else if req.contains("prestateTracer") {
                r#"{"pre":{},"post":{}}"#
            } else if req.contains("eth_estimateGas") {
                r#""0x5208""#
            } else if req.contains("eth_gasPrice") {
                r#""0x3b9aca00""#
            } else {
                r#""0x""#
            };
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

/// A node that accepts connections and never answers.
fn silent_node() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming() {
            match conn {
                Ok(s) => held.push(s),
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

/// Run a `Web3:request` that parks on an approval; hand its pending row to
/// `inspect`, then reject it so the call returns.
fn with_pending(env: &Arc<Env>, body: Value, inspect: impl FnOnce(&Request)) {
    let parked = {
        let env = env.clone();
        std::thread::spawn(move || super::super::web3::request(&env, &body))
    };
    let mut pending = None;
    for _ in 0..2000 {
        pending = request_model::list(env).unwrap().into_iter().find(|r| env.request_pending(&r.id));
        if pending.is_some() || parked.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let Some(pending) = pending else {
        panic!("no approval was raised: {:?}", parked.join().unwrap().map_err(|e| e.message));
    };
    inspect(&pending);
    super::super::request::reject(env, &json!({ "Id": pending.id })).unwrap();
    let _ = parked.join().unwrap();
}

fn codes(v: &Value) -> Vec<String> {
    v["warnings"].as_array().map(|l| l.iter().map(|w| w["code"].as_str().unwrap_or("").to_owned()).collect()).unwrap_or_default()
}

fn permit2_typed_data() -> Value {
    json!({
        "types": {
            "EIP712Domain": [{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
            "PermitSingle": [{"name":"details","type":"PermitDetails"},{"name":"spender","type":"address"},{"name":"sigDeadline","type":"uint256"}],
            "PermitDetails": [{"name":"token","type":"address"},{"name":"amount","type":"uint160"},{"name":"expiration","type":"uint48"},{"name":"nonce","type":"uint48"}]
        },
        "primaryType": "PermitSingle",
        "domain": {"name":"Permit2","chainId":1,"verifyingContract":crate::eip712_summary::PERMIT2},
        "message": {
            "details": {"token":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","amount":"1000","expiration":"4102444800","nonce":0},
            "spender": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
            "sigDeadline": "4102444800",
            "undeclared": "dropped before the prompt"
        }
    })
}

#[test]
fn typed_data_prompt_carries_the_structured_view() {
    let env = env_with("https://rpc.invalid");
    let (_, addr, _) = connected_account(&env);
    let body = json!({ "origin": HOST, "query": { "method": "eth_signTypedData_v4", "params": [addr, permit2_typed_data()] } });
    with_pending(&env, body, |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["from"], addr.as_str(), "{v}");
        assert_eq!(v["structuredPrimaryType"], "PermitSingle");
        assert_eq!(v["structuredDomain"]["name"], "Permit2");
        assert_eq!(v["structuredDomain"]["chainId"], 1);
        assert_eq!(v["structuredData"]["message"]["spender"], "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD");
        // The structured view is what is signed: undeclared keys are gone.
        assert!(v["structuredData"]["message"].get("undeclared").is_none(), "{v}");
        assert_eq!(v["verifyingContractLabel"], "Uniswap: Permit2");
        assert!(!codes(v).contains(&MESSAGE_NOT_TEXT.to_owned()));
    });
}

#[test]
fn binary_personal_sign_is_flagged_and_text_is_not() {
    let env = env_with("https://rpc.invalid");
    let (_, addr, _) = connected_account(&env);
    let hash = format!("0x{}", "ab".repeat(32));
    with_pending(&env, json!({ "origin": HOST, "query": { "method": "personal_sign", "params": [hash, addr] } }), |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["from"], addr.as_str());
        assert_eq!(codes(v), [MESSAGE_NOT_TEXT]);
    });
    let text = format!("0x{}", "Hello".bytes().map(|b| format!("{b:02x}")).collect::<String>());
    with_pending(&env, json!({ "origin": HOST, "query": { "method": "personal_sign", "params": [text, addr] } }), |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["from"], addr.as_str());
        assert!(v.get("warnings").is_none(), "{v}");
    });
}

#[test]
fn transaction_prompt_carries_the_simulation() {
    let env = env_with(&mock_node());
    let (_, addr, _) = connected_account(&env);
    let body = json!({ "origin": HOST, "query": { "method": "eth_sendTransaction", "params": [{
        "from": addr, "to": "0x2222222222222222222222222222222222222222", "value": "0x1",
    }] } });
    with_pending(&env, body, |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["from"], addr.as_str(), "{v}");
        assert_eq!(v["networkId"], crate::models::network::network_id_for("evm", "1"));
        assert_eq!(v["networkName"], "Ethereum");
        assert_eq!(v["network"]["ChainId"], "1");
        assert_eq!(v["network"]["CurrencyDecimals"], 18);
        assert!(v["network"]["Created"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(v["simulated"], true, "{v}");
        assert!(v.get("effectsUnavailable").is_none(), "{v}");
        assert_eq!(v["decodedMethod"], "native_transfer");
        assert_eq!(v["decodedArgs"]["amount"], "1");
        assert_eq!(v["effects"][0]["type"], "native_transfer");
        assert_eq!(v["effects"][0]["amount"], "1");
        assert_eq!(v["willRevert"], false);
        // 21000 gas at 1 gwei.
        assert_eq!(v["feeAmount"], "21000000000000");
        assert_eq!(v["feeDecimals"], 18);
        assert_eq!(v["feeSymbol"], "ETH");
        assert_eq!(v["evmTransaction"], *r.transaction.as_ref().unwrap());
        // The approval inputs are untouched.
        assert_eq!(v["method"], "eth_sendTransaction");
        assert_eq!(r.transaction.as_ref().unwrap()["value"], "1");
    });
}

#[test]
fn simulation_timeout_yields_effects_unavailable() {
    let env = env_with(&silent_node());
    set_simulation_timeout(&env, &json!({ "Ms": 300 })).unwrap();
    let (_, addr, _) = connected_account(&env);
    let body = json!({ "origin": HOST, "query": { "method": "eth_sendTransaction", "params": [{
        "from": addr, "to": "0x2222222222222222222222222222222222222222", "value": "0x1",
    }] } });
    let started = std::time::Instant::now();
    with_pending(&env, body, |r| {
        assert!(started.elapsed() < Duration::from_secs(5), "the prompt waited {:?}", started.elapsed());
        let v = r.value.as_ref().unwrap();
        assert!(v["effectsUnavailable"].as_str().unwrap().contains("timed out"), "{v}");
        assert!(v.get("simulated").is_none() && v.get("effects").is_none(), "{v}");
        assert!(codes(v).contains(&SIMULATION_UNAVAILABLE.to_owned()), "{v}");
        // Display fields that need no node are still there.
        assert_eq!(v["from"], addr.as_str());
        assert_eq!(v["networkName"], "Ethereum");
    });
    // 0 turns simulation off; the bound is capped.
    set_simulation_timeout(&env, &json!({ "Ms": 0 })).unwrap();
    assert!(simulation_timeout(&env).is_zero());
    assert_eq!(set_simulation_timeout(&env, &json!({ "Ms": 60_000 })).unwrap_err().code, 400);
    assert_eq!(set_simulation_timeout(&env, &json!({})).unwrap_err().code, 400);
}

/// Recipient checks are local: a denylisted payee is flagged even when the
/// node never answers, and reported once when the simulation runs too.
#[test]
fn recipient_checks_do_not_depend_on_the_simulation() {
    let payee = "0x2222222222222222222222222222222222222222";
    for (rpc, timeout) in [(silent_node(), 200), (mock_node(), 5000)] {
        let env = env_with(&rpc);
        set_simulation_timeout(&env, &json!({ "Ms": timeout })).unwrap();
        super::super::recipient::set_denylist(&env, &json!({ "Addresses": [payee] })).unwrap();
        let (_, addr, _) = connected_account(&env);
        let body = json!({ "origin": HOST, "query": { "method": "eth_sendTransaction", "params": [{ "from": addr, "to": payee, "value": "0x1" }] } });
        with_pending(&env, body, |r| {
            let v = r.value.as_ref().unwrap();
            let c = codes(v);
            assert_eq!(c.iter().filter(|c| *c == "recipient_denylisted").count(), 1, "{rpc}: {v}");
            assert_eq!(v.get("simulated").is_some(), timeout == 5000, "{v}");
        });
    }
}

#[test]
fn chain_switch_prompt_carries_network_objects_and_still_switches() {
    let env = env_with("https://rpc.invalid");
    let (account_id, _, _) = connected_account(&env);
    // Gnosis (100): in the chain registry, not stored.
    let body = json!({ "origin": HOST, "query": { "method": "wallet_switchEthereumChain", "params": [{ "chainId": "0x64" }] } });
    let parked = {
        let env = env.clone();
        std::thread::spawn(move || super::super::web3::request(&env, &body))
    };
    let mut pending = None;
    for _ in 0..2000 {
        pending = request_model::list(&env).unwrap().into_iter().find(|r| env.request_pending(&r.id));
        if pending.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let r = pending.expect("chain_switch raised");
    let v = r.value.as_ref().unwrap();
    assert_eq!(v["targetNetworkId"], "evm.100", "{v}");
    assert_eq!(v["targetNetwork"]["Id"], "evm.100");
    assert_eq!(v["targetNetwork"]["ChainId"], "100");
    assert!(!v["targetNetwork"]["Name"].as_str().unwrap_or("").is_empty(), "{v}");
    assert_eq!(v["currentNetwork"]["ChainId"], "1");
    assert_eq!(v["isNewNetwork"], true);
    assert_eq!(v["requestedFamily"], "evm");
    assert_eq!(v["requestedMethod"], "wallet_switchEthereumChain");
    let ids: Vec<&str> = v["candidateAccounts"].as_array().unwrap().iter().map(|a| a["Id"].as_str().unwrap()).collect();
    assert_eq!(ids, [account_id.as_str()]);

    // The approval still applies `targetNetworkId`.
    super::super::request::approve(&env, &json!({ "Id": r.id })).unwrap();
    parked.join().unwrap().unwrap();
    assert_eq!(crate::models::network::fetch(&env, "@").unwrap().unwrap().chain_id, "100");
}

#[test]
fn add_network_prompt_says_what_the_registry_knows() {
    let env = env_with("https://rpc.invalid");
    let add = |chain: &str, name: &str, symbol: &str| {
        json!({ "origin": HOST, "query": { "method": "wallet_addEthereumChain", "params": [{
            "chainId": chain, "chainName": name, "nativeCurrency": { "symbol": symbol, "decimals": 18 },
            "rpcUrls": ["https://rpc.example"],
        }] } })
    };
    with_pending(&env, add("0x64", "Gnosis", "BNB"), |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["isKnown"], true, "{v}");
        assert!(!v["knownName"].as_str().unwrap().is_empty());
        assert_eq!(v["alreadyExists"], false);
        assert_eq!(codes(v), [NETWORK_SYMBOL_MISMATCH]);
        // The proposal the approval saves is the dApp's, unchanged.
        assert_eq!(v["network"]["CurrencySymbol"], "BNB");
        assert_eq!(v["network"]["Name"], "Gnosis");
    });
    with_pending(&env, add("0x5eadbeef1", "Nowhere", "NOW"), |r| {
        let v = r.value.as_ref().unwrap();
        assert_eq!(v["isKnown"], false, "{v}");
        assert!(v.get("knownName").is_none());
        assert!(v.get("warnings").is_none(), "{v}");
    });
}

/// Persist `req` as a pending row with a waiter, approve it with `keys`, and
/// return the result (the signature).
fn approve_row(env: &Env, mut req: Request, id: &str, keys: &Value) -> Value {
    req.id = id.into();
    req.status = "pending".into();
    request_model::save(env, &req).unwrap();
    let _rx = env.request_register(id);
    let out = super::super::request::approve(env, &json!({ "Id": id, "Keys": keys })).unwrap();
    out["Result"].clone()
}

/// Enrichment never changes what is signed: the same request approved with
/// and without it gives the same signature, and the fields the approve arms
/// read are byte-for-byte the same.
#[test]
fn signed_bytes_are_identical_with_and_without_enrichment() {
    use base64::Engine as _;
    let env = env_with(&mock_node());
    let (account_id, addr, keys) = connected_account(&env);
    let declared = crate::eip712::parse(&permit2_typed_data().to_string()).unwrap().declared_only().to_string();
    let message = |method: &str, extra: Value| {
        let mut v = json!({ "method": method, "chain": "evm", "account": addr, "origin": HOST });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        Request { kind: "message_sign".into(), host: HOST.into(), account: Some(account_id.clone()), value: Some(v), ..Default::default() }
    };
    let cases = [
        message("personal_sign", json!({ "messageBytes": base64::engine::general_purpose::STANDARD.encode([0xabu8; 32]) })),
        message("personal_sign", json!({ "messageBytes": base64::engine::general_purpose::STANDARD.encode(b"Hello"), "messageText": "Hello" })),
        message("eth_signTypedData_v4", json!({ "typedData": declared })),
    ];
    for (i, plain) in cases.into_iter().enumerate() {
        let mut enriched = plain.clone();
        enrich(&env, &mut enriched);
        assert_ne!(enriched.value, plain.value, "case {i}: enrichment added nothing");
        for k in protected("message_sign") {
            assert_eq!(enriched.value.as_ref().unwrap().get(*k), plain.value.as_ref().unwrap().get(*k), "case {i}: {k}");
        }
        // What the plain request signs: its digest.
        let v = plain.value.clone().unwrap();
        let digest: [u8; 32] = match v["method"].as_str().unwrap() {
            "personal_sign" => {
                let msg = base64::engine::general_purpose::STANDARD.decode(v["messageBytes"].as_str().unwrap()).unwrap();
                crate::evm::personal_sign_digest(&msg)
            }
            _ => crate::eip712::parse(v["typedData"].as_str().unwrap()).unwrap().hash().unwrap(),
        };
        // ECDSA signatures are randomised: both must be by the account over
        // that same digest.
        for (which, req) in [("plain", plain), ("enriched", enriched)] {
            let sig = approve_row(&env, req, &format!("req-{which}-{i}"), &keys);
            let hex = sig.as_str().unwrap().trim_start_matches("0x");
            let sig: Vec<u8> = (0..hex.len()).step_by(2).map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap()).collect();
            let signer = crate::evm::recover_digest_address(&digest, &sig).unwrap();
            assert_eq!(signer.to_lowercase(), addr.to_lowercase(), "case {i}: the {which} request signed something else");
        }
    }

    // A transaction: the Transaction and the approval fields are untouched.
    let tx = json!({ "type": "evm", "from": addr, "to": "0x2222222222222222222222222222222222222222", "value": "1",
        "network": crate::models::network::network_id_for("evm", "1") });
    let plain = Request {
        kind: "transaction_sign".into(),
        host: HOST.into(),
        account: Some(addr.clone()),
        transaction: Some(tx),
        value: Some(json!({ "method": "eth_sendTransaction", "chain": "evm" })),
        ..Default::default()
    };
    let mut enriched = plain.clone();
    enrich(&env, &mut enriched);
    assert_eq!(enriched.value.as_ref().unwrap()["simulated"], true);
    assert_eq!(enriched.transaction, plain.transaction);
    assert_eq!(enriched.account, plain.account);
    for k in protected("transaction_sign") {
        assert_eq!(enriched.value.as_ref().unwrap().get(*k), plain.value.as_ref().unwrap().get(*k), "{k}");
    }
}

/// Enrichment can't overwrite an approval field even if a computed field had
/// the same name, and warnings are merged without duplicates.
#[test]
fn merge_skips_protected_fields_and_dedups_warnings() {
    let mut v = json!({ "method": "personal_sign", "warnings": [{ "code": "a", "field": "to" }] });
    let mut fields = Map::new();
    fields.insert("method".into(), json!("eth_sign"));
    fields.insert("from".into(), json!("0x1"));
    let other_a = json!({ "code": "a", "field": "to", "lookalike": "0x2" });
    merge(&mut v, protected("message_sign"), fields, vec![json!({ "code": "a", "field": "to" }), json!({ "code": "b", "field": "" }), other_a.clone(), other_a]);
    assert_eq!(v["method"], "personal_sign");
    assert_eq!(v["from"], "0x1");
    let codes: Vec<&str> = v["warnings"].as_array().unwrap().iter().map(|w| w["code"].as_str().unwrap()).collect();
    // Exact repeats go; two different findings with one code both stay.
    assert_eq!(codes, ["a", "b", "a"]);
}

// ── provider events (G11) ────────────────────────────────────────────────

/// Collect the host events `env` broadcasts.
fn capture(env: &Env) -> Arc<Mutex<Vec<Value>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    env.set_event_sink(Some(Box::new(move |e: &str| {
        if let Ok(v) = serde_json::from_str::<Value>(e) {
            sink.lock().unwrap().push(v);
        }
    })));
    seen
}

/// `(host, data)` of every `name` event seen so far, sorted by host.
fn events(seen: &Arc<Mutex<Vec<Value>>>, name: &str) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == name)
        .map(|e| (e["data"]["host"].as_str().unwrap_or("").to_owned(), e["data"].clone()))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn hosts(list: &[(String, Value)]) -> Vec<&str> {
    list.iter().map(|(h, _)| h.as_str()).collect()
}

#[test]
fn chain_changed_goes_to_connected_origins_only() {
    let env = env_with("https://rpc.invalid");
    let (account_id, _, _) = connected_account(&env);
    crate::models::connected_site::connect(&env, "https://other.example", &account_id).unwrap();
    let seen = capture(&env);
    let set = |id: &str| super::super::network::set_current(&env, &json!({ "Id": id })).unwrap();

    set("evm.137");
    let got = events(&seen, "js:chainChanged");
    assert_eq!(hosts(&got), ["https://dapp.example", "https://other.example"], "{got:?}");
    assert!(got.iter().all(|(_, d)| d["chainId"] == "0x89"), "{got:?}");

    // The same chain again, or a non-EVM network: nothing for the pages.
    seen.lock().unwrap().clear();
    set(&crate::models::network::network_id_for("evm", "137"));
    set("solana.mainnet");
    assert!(events(&seen, "js:chainChanged").is_empty());

    // Back to an EVM chain from Solana: the pages see the change.
    set("evm.1");
    assert_eq!(hosts(&events(&seen, "js:chainChanged")), ["https://dapp.example", "https://other.example"]);

    // No connection at all: no event.
    for c in crate::models::connected_site::list(&env, None).unwrap() {
        crate::models::connected_site::delete(&env, &c.id).unwrap();
    }
    seen.lock().unwrap().clear();
    set("evm.10");
    assert!(events(&seen, "js:chainChanged").is_empty());
}

#[test]
fn approved_chain_switch_tells_the_requester_and_connected_origins() {
    let env = env_with("https://rpc.invalid");
    connected_account(&env);
    let seen = capture(&env);
    let req = Request {
        id: "req-switch".into(),
        kind: "chain_switch".into(),
        host: "https://asker.example".into(),
        status: "pending".into(),
        value: Some(json!({ "method": "wallet_switchEthereumChain", "targetNetworkId": "evm.137", "targetNetwork": { "Id": "evm.10" } })),
        ..Default::default()
    };
    request_model::save(&env, &req).unwrap();
    let _rx = env.request_register(&req.id);
    super::super::request::approve(&env, &json!({ "Id": req.id })).unwrap();
    // targetNetworkId decides, never the display object.
    assert_eq!(crate::models::network::fetch(&env, "@").unwrap().unwrap().chain_id, "137");
    let got = events(&seen, "js:chainChanged");
    assert_eq!(hosts(&got), ["https://asker.example", "https://dapp.example"], "{got:?}");
    assert!(got.iter().all(|(_, d)| d["chainId"] == "0x89"));
}

#[test]
fn revoking_a_connection_empties_that_origins_accounts() {
    let env = env_with("https://rpc.invalid");
    let (account_id, addr, _) = connected_account(&env);
    crate::models::connected_site::connect(&env, "https://other.example", &account_id).unwrap();
    let seen = capture(&env);
    let web3 = |origin: &str, method: &str, params: Value| {
        super::super::web3::request(&env, &json!({ "origin": origin, "query": { "method": method, "params": params } }))
    };

    web3(HOST, "wallet_revokePermissions", json!([{ "eth_accounts": {} }])).unwrap();
    let got = events(&seen, "js:accountsChanged");
    assert_eq!(hosts(&got), [HOST], "{got:?}");
    assert_eq!(got[0].1["accounts"], json!([]));
    // A second revoke has nothing to revoke: no event.
    seen.lock().unwrap().clear();
    web3(HOST, "wallet_revokePermissions", json!([{ "eth_accounts": {} }])).unwrap();
    assert!(events(&seen, "js:accountsChanged").is_empty());

    // Deleting one of an origin's connections through Web3/Connection: that
    // origin gets what eth_accounts now answers there.
    let kd = crate::sign::KeyDescription { kind: "Password".into(), key: PW.into(), id: String::new() };
    let w2 = crate::models::wallet::import_private_key(&env, "eth2", "secp256k1", &[0x44u8; 32], &kd).unwrap();
    let second = crate::models::account::create(&env, &w2.id, "", "ethereum", 0).unwrap();
    crate::models::connected_site::connect(&env, "https://other.example", &second.id).unwrap();
    let row = crate::models::connected_site::for_host(&env, "https://other.example").unwrap().into_iter().find(|c| c.account == account_id).unwrap();
    super::super::web3::connection_route(&env, "DELETE", Some(&row.id), &json!({})).unwrap();
    let got = events(&seen, "js:accountsChanged");
    assert_eq!(hosts(&got), ["https://other.example"], "{got:?}");
    assert_eq!(got[0].1["accounts"], json!([second.address]));
    assert_ne!(second.address, addr);

    // solana_disconnect drops every connection of the origin.
    seen.lock().unwrap().clear();
    web3("https://other.example", "solana_disconnect", json!([])).unwrap();
    let got = events(&seen, "js:accountsChanged");
    assert_eq!(hosts(&got), ["https://other.example"]);
    assert_eq!(got[0].1["accounts"], json!([]));
}

/// provider.js drops an event tagged for another origin and applies its own
/// (run under node when it is installed).
#[test]
fn provider_js_only_takes_events_for_its_own_origin() {
    let script = super::super::web3::injection_script(
        &Env::init_memory().unwrap(),
        &json!({ "Name": "W", "Rdns": "com.example.w", "Uuid": "u", "Bridge": "bridge" }),
    )
    .unwrap()["script"]
        .as_str()
        .unwrap()
        .to_owned();
    let harness = format!(
        r#"
var window = {{ location: {{ origin: 'https://dapp.example', protocol: 'https:', hostname: 'dapp.example' }}, isSecureContext: true, bridge: {{ postMessage: function () {{}} }},
  addEventListener: function () {{}}, dispatchEvent: function () {{}} }};
window.top = window; window.self = window;
var CustomEvent = function (n, d) {{ this.type = n; this.detail = d && d.detail; }};
var console = {{ warn: function () {{}}, error: function (e) {{ throw e; }}, log: function () {{}} }};
{script}
var eth = window.ethereum, seen = [];
eth.on('chainChanged', function (c) {{ seen.push('chain:' + c); }});
eth.on('accountsChanged', function (a) {{ seen.push('accounts:' + JSON.stringify(a)); }});
window.__libwalletEvent('chainChanged', {{ host: 'https://evil.example', chainId: '0x38' }});
window.__libwalletEvent('accountsChanged', {{ host: 'https://evil.example', accounts: ['0xbad'] }});
window.__libwalletEvent('chainChanged', {{ host: 'https://dapp.example', chainId: '0x89' }});
window.__libwalletEvent('accountsChanged', {{ host: 'https://dapp.example', accounts: [] }});
process.stdout.write(JSON.stringify({{ seen: seen, chainId: eth.chainId, networkVersion: eth.networkVersion }}));
"#
    );
    let dir = std::env::temp_dir().join(format!("libwallet-provider-js-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("harness.js");
    std::fs::write(&path, harness).unwrap();
    let out = match std::process::Command::new("node").arg(&path).output() {
        Ok(o) => o,
        Err(_) => {
            eprintln!("node not installed: provider.js event test skipped");
            return;
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["seen"], json!(["chain:0x89", "accounts:[]"]), "{v}");
    assert_eq!(v["chainId"], "0x89");
    assert_eq!(v["networkVersion"], "137");
}
