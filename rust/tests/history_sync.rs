//! History pagination against local JSON-RPC servers. Each step checks the
//! exact provider key used by the wallet, including after an interruption.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

use base64::Engine;
use libwallet::models::{account::Account, network, transaction::{self, Transaction}};
use libwallet::txhistory::{backfill_bitcoin_modchain, backfill_evm_modchain, backfill_solana_signatures};
use libwallet::Env;
use serde_json::{json, Value};

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    transaction::init(&env).unwrap();
    env
}

/// Expected method, parameters and reply. None simulates a provider error.
type Step = (&'static str, Value, Option<Value>);

fn serve(steps: Vec<Step>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (method, params, reply) in steps {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut size = 0;
            for line in reader.by_ref().lines() {
                let line = line.unwrap();
                if line.is_empty() { break; }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    size = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(req["method"], method);
            assert_eq!(req["params"], params);
            let mut out = json!({"jsonrpc":"2.0", "id":req["id"]});
            if let Some(result) = reply {
                out["result"] = result;
            } else {
                out["error"] = json!({"code":-32000, "message":"interrupted"});
            }
            let body = out.to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    url
}

fn page(address: &str, cursor: &str, result: Option<Value>) -> Step {
    ("modchain_historyByAddress", json!([address, cursor]), result)
}

fn evm_page(n: usize, next: &str) -> Option<Value> {
    Some(json!({"results":[{"tx":format!("0x{n:064x}"),
        "data":{"from":"0xSender","to":"0xRecipient","value":"10","timestamp":"1610612736"}}],
        "continueKey":next}))
}

#[test]
fn evm_known_send_does_not_hide_older_rows_and_retry_resumes_after_it() {
    let env = env();
    let net = network::fetch(&env, "evm.1").unwrap().unwrap();
    transaction::persist(&env, &Transaction {
        id: "local".into(), asset: "evm.1.NATIVE".into(), hash: format!("0x{:064X}", 255), ..Default::default()
    }).unwrap();
    let rpc = serve(vec![
        page("0xsender", "", evm_page(255, "older")),
        page("0xsender", "older", None),
        page("0xsender", "older", evm_page(1, "")),
        page("0xsender", "", evm_page(255, "older")),
        page("0xsender", "older", evm_page(1, "")),
    ]);
    let run = || backfill_evm_modchain(&env, "0xSender", &net, &rpc);
    assert!(run().is_err());
    assert_eq!(run().unwrap(), 1);
    assert_eq!(run().unwrap(), 0);
    let rows = transaction::list(&env).unwrap();
    assert_eq!(rows.len(), 2);
    let old = rows.iter().find(|t| t.id != "local").unwrap();
    assert_eq!(old.created, "2021-01-14T08:25:36.000000000Z");
    assert_eq!(old.amount.as_ref().unwrap().value().unwrap().to_string(), "10");
    assert_eq!(old.network, "evm.1");
}

#[test]
fn capped_sweep_resumes_and_delete_invalidates_the_checkpoint() {
    let env = env();
    let net = network::fetch(&env, "evm.1").unwrap().unwrap();
    let mut steps = vec![page("alice", "", evm_page(1, "1"))];
    for n in 1..=40 {
        steps.push(page("alice", &n.to_string(), evm_page(n + 1, &(n + 1).to_string())));
    }
    steps.extend([
        page("alice", "41", None),
        page("alice", "", evm_page(1, "retry")),
        page("alice", "retry", None),
        page("alice", "", evm_page(1, "")),
    ]);
    let rpc = serve(steps);
    let run = || backfill_evm_modchain(&env, "alice", &net, &rpc);
    assert_eq!(run().unwrap(), 40);
    assert!(run().is_err());
    let rows = transaction::list(&env).unwrap();
    assert_eq!(rows.len(), 41);
    transaction::delete_one(&env, &rows[0].id).unwrap();
    assert!(run().is_err());
    transaction::clear(&env, None, Some("evm.1")).unwrap();
    assert_eq!(run().unwrap(), 1);
    assert_eq!(transaction::list(&env).unwrap().len(), 1);
}

#[test]
fn imported_bitcoin_key_resumes_and_merges_its_concrete_addresses() {
    let env = env();
    let net = network::fetch(&env, "bitcoin.bitcoin").unwrap().unwrap();
    let key = [2u8; 33];
    let primary = libwallet::bitcoin::single_key_address(&key, "bitcoin", "p2wpkh").unwrap();
    let account: Account = serde_json::from_value(json!({
        "Wallet":"wallet-test", "Type":"bitcoin", "Address":primary,
        "Pubkey":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
    })).unwrap();
    assert!(account.is_single_key());
    let addresses = libwallet::bitcoin::single_key_addresses(&account, "bitcoin").unwrap();
    assert_eq!(addresses.len(), 3);
    let nested = &addresses[1].1;
    let legacy = &addresses[2].1;
    let deposit = |n: u8, addr: &str| json!({
        "tx":format!("{n:064x}"),
        "data":{"confirmations":2,"blocktime":1610612736,"vout":[
            {"n":0,"value":"0.001","scriptPubKey":{"address":addr}}
        ]}
    });
    let first = deposit(1, &primary);
    let second = deposit(2, legacy);
    let rpc = serve(vec![
        page(&primary, "", Some(json!({"results":[first],"continueKey":"older"}))),
        page(&primary, "older", None),
        page(&primary, "older", Some(json!({"results":[first, second]}))),
        page(nested, "", Some(json!({"results":[second]}))),
        page(legacy, "", Some(json!({"results":[second]}))),
    ]);
    let run = || backfill_bitcoin_modchain(&env, &account, &net, &rpc);
    assert!(run().is_err());
    assert_eq!(transaction::list(&env).unwrap().len(), 1);
    assert_eq!(run().unwrap(), 1);
    let rows = transaction::list(&env).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|tx| tx.to == primary && tx.network == "bitcoin.bitcoin"));
}

#[test]
fn solana_detail_failure_retries_the_incomplete_page() {
    let env = env();
    let net = network::fetch(&env, "solana.mainnet").unwrap().unwrap();
    let first = bs58::encode([1u8; 64]).into_string();
    let second = bs58::encode([2u8; 64]).into_string();
    let signatures = |before: Option<&str>, result: Value| {
        let mut opts = json!({"limit":100});
        if let Some(b) = before { opts["before"] = json!(b); }
        ("getSignaturesForAddress", json!(["owner", opts]), Some(result))
    };
    let detail = |sig: &str, ok: bool| {
        ("getTransaction", json!([sig, {"encoding":"jsonParsed","maxSupportedTransactionVersion":1}]),
            ok.then(|| json!({"transaction":{"message":{"instructions":[
                {"program":"system","parsed":{"type":"transfer",
                    "info":{"source":"owner","destination":"other","lamports":42}}}
            ]}}})))
    };
    let rpc = serve(vec![
        signatures(None, json!([{"signature":first}])),
        detail(&first, true),
        signatures(Some(&first), json!([{"signature":second}])),
        detail(&second, false),
        signatures(Some(&first), json!([{"signature":second}])),
        detail(&second, true),
        signatures(Some(&second), json!([])),
        // A completed refresh scans past an already stored signature.
        signatures(None, json!([{"signature":first}])),
        signatures(Some(&first), json!([{"signature":second}])),
        signatures(Some(&second), json!([])),
    ]);
    let run = || backfill_solana_signatures(&env, "owner", &net, &rpc);
    assert!(run().is_err());
    assert_eq!(transaction::list(&env).unwrap().len(), 1);
    assert_eq!(run().unwrap(), 1);
    assert_eq!(run().unwrap(), 0);
    assert_eq!(transaction::list(&env).unwrap().len(), 2);
}
