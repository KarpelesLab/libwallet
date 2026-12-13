//! `Transaction:signAndSend` / `Transaction:simulate` for a generic
//! `type: "transfer"`: the `asset` decides what is sent (an ERC-20 asset is a
//! token transfer, never the native coin; Bitcoin refuses tokens), and the
//! Amount `{v,e}` is v × 10^-e of that asset — never its bare significand.
//! Driven through the C-ABI against a mock node that records every request.

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libwallet::{LibwalletDestroy, LibwalletFree, LibwalletInit, LibwalletRequest, ResponseCallback};
use serde_json::{json, Value};

extern "C" fn capture(resp: *const c_char, user_data: usize) {
    let json = unsafe { CStr::from_ptr(resp) }.to_str().unwrap().to_owned();
    LibwalletFree(resp as *mut c_char);
    let tx = unsafe { &*(user_data as *const Sender<String>) };
    tx.send(json).unwrap();
}

fn request(h: usize, body: &Value) -> Value {
    let (tx, rx) = channel::<String>();
    let ud = Box::into_raw(Box::new(tx)) as usize;
    let req = CString::new(body.to_string()).unwrap();
    let cb: ResponseCallback = capture;
    LibwalletRequest(h, req.as_ptr(), Some(cb), ud);
    let value = loop {
        let json = rx.recv_timeout(Duration::from_secs(30)).expect("callback fired");
        let v: Value = serde_json::from_str(&json).unwrap();
        if v["result"] != "progress" {
            break v;
        }
    };
    drop(unsafe { Box::from_raw(ud as *mut Sender<String>) });
    value
}

static SEQ: AtomicU64 = AtomicU64::new(0);

fn new_env() -> usize {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("libwallet-transfer-asset-{}-{}", std::process::id(), n));
    std::fs::create_dir_all(&dir).unwrap();
    let c_dir = CString::new(dir.to_str().unwrap()).unwrap();
    let h = LibwalletInit(c_dir.as_ptr());
    assert!(h > 0);
    h
}

/// A wallet of `curve` with one `kind` account: (address, signing Keys).
fn account(h: usize, curve: &str, kind: &str) -> (String, Value) {
    let w = request(
        h,
        &json!({"path":"Wallet","verb":"POST","params":{"Name":"W","Curve":curve,"Keys":[
            {"Type":"Password","Key":"passwordone"},
            {"Type":"Password","Key":"passwordtwo"},
            {"Type":"Password","Key":"passwordthree"}]}}),
    );
    let wallet_id = w["data"]["Id"].as_str().expect("wallet created").to_string();
    let keys: Vec<Value> = ["passwordone", "passwordtwo", "passwordthree"]
        .iter()
        .enumerate()
        .map(|(i, pw)| json!({"Type":"Password","Id":w["data"]["Keys"][i]["Id"],"Key":pw}))
        .collect();
    let a = request(h, &json!({"path":"Account","verb":"POST","params":{"Wallet":wallet_id,"Type":kind,"Index":0}}));
    (a["data"]["Address"].as_str().unwrap().to_string(), Value::Array(keys))
}

/// Mock EVM node: nonce 5, 20 gwei, 65000 gas; records every request body.
fn mock_node() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let log = log2.clone();
            std::thread::spawn(move || {
                let mut acc = Vec::new();
                let mut buf = [0u8; 8192];
                let body = loop {
                    let n = match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    acc.extend_from_slice(&buf[..n]);
                    let txt = String::from_utf8_lossy(&acc).to_string();
                    if let Some(end) = txt.find("\r\n\r\n") {
                        let len = txt[..end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if acc.len() >= end + 4 + len {
                            break serde_json::from_slice::<Value>(&acc[end + 4..end + 4 + len]).unwrap_or(Value::Null);
                        }
                    }
                };
                log.lock().unwrap().push(body.clone());
                let result = match body["method"].as_str().unwrap_or("") {
                    "eth_getTransactionCount" => json!("0x5"),
                    "eth_getBalance" => json!("0xde0b6b3a7640000"), // 1 ETH
                    "eth_gasPrice" => json!("0x4a817c800"),
                    "eth_estimateGas" => json!("0xfde8"),
                    "eth_sendRawTransaction" => json!("0xdeadbeef"),
                    "eth_call" => json!("0x"),
                    // Solana: the USDC mint (6 decimals) and a USDC token
                    // account; every other account is new.
                    "getAccountInfo" if body["params"][0] == MINT => spl_account(6),
                    "getAccountInfo" if body["params"][0] == TOKEN_ACCOUNT => spl_account(0),
                    "getAccountInfo" => json!({"context":{"slot":1},"value":null}),
                    "getLatestBlockhash" => json!({"context":{"slot":1},"value":{
                        "blockhash": bs58::encode([5u8; 32]).into_string(), "lastValidBlockHeight": 100}}),
                    _ => Value::Null,
                };
                let out = json!({"jsonrpc":"2.0","id":body["id"].clone(),"result":result}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            });
        }
    });
    (format!("http://{addr}/"), log)
}

const MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"; // USDC
const TOKEN_ACCOUNT: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// An account owned by the SPL Token program (a mint when `decimals` > 0).
fn spl_account(decimals: u8) -> Value {
    use base64::Engine as _;
    let mut data = vec![0u8; if decimals > 0 { 82 } else { 165 }];
    data[44] = decimals;
    data[45] = 1;
    json!({"context":{"slot":1},"value":{
        "lamports":1, "owner": libwallet::solana_spl::SPL_TOKEN_PROGRAM_B58,
        "data":[base64::engine::general_purpose::STANDARD.encode(data), "base64"]}})
}

fn calls(log: &Arc<Mutex<Vec<Value>>>, method: &str) -> Vec<Value> {
    log.lock().unwrap().iter().filter(|r| r["method"] == method).cloned().collect()
}

const TOKEN: &str = "0x00000000000000000000000000000000000000aa";
const TO: &str = "0x000000000000000000000000000000000000dead";

fn register_token(h: usize) -> String {
    let t = request(
        h,
        &json!({"path":"Token","verb":"POST","params":{
            "Name":"Test USD","Symbol":"TUSD","Address":TOKEN,"Decimals":6,"Type":"erc20","Network":"evm.1"}}),
    );
    assert_eq!(t["result"], "success", "{t}");
    t["data"]["Id"].as_str().unwrap().to_owned()
}

#[test]
fn wrong_network_assets_never_reach_the_node() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let token_id = register_token(h);
    let (rpc, log) = mock_node();
    let base = json!({"type":"transfer","from":from,"to":TO,"amount":{"v":"1234","e":6},
        "network":"evm.1","asset":"evm.1.NATIVE","RPC":rpc,"Keys":keys});
    for extra in [
        json!({"asset":"evm.137.NATIVE"}),
        json!({"asset":format!("evm.137.{TOKEN}")}),
        json!({"asset":token_id,"network":"evm.137"}),
        json!({"Network":"evm.137"}),
        json!({"chainId":137}),
        json!({"network":"solana.mainnet","asset":"solana.mainnet.NATIVE"}),
        json!({"asset":"solana.mainnet.NATIVE","type":"evm"}),
        json!({"asset":123}),
    ] {
        let mut p = base.clone();
        p.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        for path in ["Transaction:validate", "Transaction:simulate", "Transaction:signAndSend"] {
            let r = request(h, &json!({"path":path,"params":p}));
            assert_eq!(r["code"], 400, "{path} {extra}: {r}");
        }
    }
    assert!(log.lock().unwrap().is_empty());

    // A change of the current network between preview and send cannot
    // redirect an asset whose canonical key names Ethereum.
    let mut p = base;
    p.as_object_mut().unwrap().remove("network");
    let sim = request(h, &json!({"path":"Transaction:simulate","params":p}));
    assert_eq!(sim["result"], "success", "{sim}");
    let switched = request(h, &json!({"path":"Network:setCurrent","params":{"Id":"evm.137"}}));
    assert_eq!(switched["result"], "success", "{switched}");
    let r = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(r["code"], 400, "{r}");
    assert!(calls(&log, "eth_sendRawTransaction").is_empty());
    LibwalletDestroy(h);
}

#[test]
fn account_estimate_signature_and_history_agree_on_access_list() {
    let h = new_env();
    let (_, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let id = request(h, &json!({"path":"Account","verb":"GET"}))["data"][0]["Id"].clone();
    let list = json!([{"address":"0x0000000000000000000000000000000000000001","storageKeys":[]}]);
    let sent = request(h, &json!({"path":"Account:signAndSendTransaction","verb":"POST","params":{
        "Id":id,"Keys":keys,"RPC":rpc,"Network":"evm.1",
        "Transaction":{"to":TO,"nonce":0,"value":1234,"gasPrice":"5000000000","accessList":list}
    }}));
    assert_eq!(sent["result"], "success", "{sent}");
    let estimate = &calls(&log, "eth_estimateGas")[0]["params"][0];
    assert_eq!(estimate["accessList"], list);
    assert_eq!(estimate["value"], "0x4d2");
    let signed = outscript::evmtx::EvmTx::from_bytes(&hex_decode(sent["data"]["raw"].as_str().unwrap())).unwrap();
    assert_eq!(signed.tx_type, outscript::evmtx::EvmTxType::Eip2930);
    assert_eq!(signed.access_list.len(), 1);
    assert_eq!(signed.value.to_string(), "1234");
    let rows = request(h, &json!({"path":"Transaction","verb":"GET"}));
    assert_eq!(rows["data"][0]["format"], "eip2930");
    LibwalletDestroy(h);
}

#[test]
fn evm_max_reserves_the_signed_fee_and_preserves_nonce_zero() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let id = request(h, &json!({"path":"Account","verb":"GET"}))["data"][0]["Id"].clone();
    let mut tx = json!({"type":"transfer","from":id,"to":TO,"network":"evm.1","asset":"evm.1.NATIVE",
        "amount":{"v":"MAX","e":18},"nonce":0,"RPC":rpc});
    let sim = request(h, &json!({"path":"Transaction:simulate","params":tx}));
    assert_eq!(sim["data"]["decodedArgs"]["amount"], "0.998700000000000000", "{sim}");
    assert_eq!(sim["data"]["fee"]["v"], "1300000000000000");
    assert!(calls(&log, "eth_estimateGas").iter().all(|c| c["params"][0]["from"] == from));
    tx["Keys"] = keys;
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":tx}));
    assert_eq!(sent["result"], "success", "{sent}");
    let signed = outscript::evmtx::EvmTx::from_bytes(&hex_decode(sent["data"]["raw"].as_str().unwrap())).unwrap();
    assert_eq!(signed.nonce, 0);
    assert_eq!(signed.gas, 65000);
    assert_eq!(signed.value.to_string(), "998700000000000000");
    assert_eq!(sent["data"]["amount"]["v"], signed.value.to_string());
    let row = request(h, &json!({"path":format!("Transaction/{}", sent["data"]["id"].as_str().unwrap())}));
    assert_eq!(row["data"]["amount"], sent["data"]["amount"], "{row}");
    assert!(calls(&log, "eth_getTransactionCount").is_empty());
    assert_eq!(calls(&log, "eth_getBalance").len(), 2);

    // Pinned EIP-1559 gas and fee cap determine the maximum debit.
    tx["gas"] = json!(21000);
    tx["maxFeePerGas"] = json!("30000000000");
    tx["maxPriorityFeePerGas"] = json!("1000000000");
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":tx}));
    assert_eq!(sent["data"]["amount"]["v"], "999370000000000000", "{sent}");
    assert_eq!(sent["data"]["format"], "eip1559");
    tx["maxFeePerGas"] = json!("1000000000000000000");
    let refused = request(h, &json!({"path":"Transaction:signAndSend","params":tx}));
    assert_eq!(refused["code"], 400, "{refused}");
    assert_eq!(calls(&log, "eth_sendRawTransaction").len(), 2);
    LibwalletDestroy(h);
}

#[test]
fn invalid_transfers_are_not_signed_as_zero() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let mut tx = json!({"type":"transfer","from":from,"to":TO,"asset":"evm.1.NATIVE","RPC":rpc,"Keys":keys});
    for amount in [Value::Null, json!({"v":"-1"}), json!({"v":"00"}), json!({"v":"bad"}), json!({"v":"1","e":19}), json!("1_2"), json!(false)] {
        tx["amount"] = amount;
        for path in ["Transaction:validate", "Transaction:signAndSend"] {
            let r = request(h, &json!({"path":path,"params":tx}));
            assert_eq!(r["code"], 400, "{path} {}: {r}", tx["amount"]);
        }
    }
    tx["amount"] = json!({"v":"MAX","e":18});
    tx["value"] = json!("0");
    assert_eq!(request(h, &json!({"path":"Transaction:signAndSend","params":tx}))["code"], 400);
    assert!(log.lock().unwrap().is_empty());
    LibwalletDestroy(h);
}

#[test]
fn offline_sol_signs_exact_lamports_or_refuses() {
    let h = new_env();
    let (from, keys) = account(h, "ed25519", "solana");
    let id = request(h, &json!({"path":"Account","verb":"GET"}))["data"][0]["Id"].clone();
    let sign = |tx: Value| request(h, &json!({"path":"Account:signTransaction","verb":"POST",
        "params":{"Id":id,"Keys":keys,"Transaction":tx}}));
    let mut tx = json!({"to":from,"recentBlockhash":"1".repeat(32)});
    assert_eq!(sign(tx.clone())["code"], 400);
    for value in [json!("bad"), json!("18446744073709551616"), json!(-1), json!(1.5), json!(0), Value::Null] {
        tx["value"] = value;
        assert_eq!(sign(tx.clone())["code"], 400, "{tx}");
    }
    for value in [json!(1234), json!("1234")] {
        tx["value"] = value;
        let r = sign(tx.clone());
        assert_eq!(r["result"], "success", "{r}");
        let raw = bs58::decode(r["data"]["raw"].as_str().unwrap()).into_vec().unwrap();
        assert_eq!(raw[raw.len()-8..], 1234u64.to_le_bytes());
    }
    LibwalletDestroy(h);
}

// A `transfer` of an ERC-20 asset is a transfer() on the token contract with
// no native value — in what is signed and in what simulate previews.
#[test]
fn evm_transfer_of_erc20_asset_sends_the_token() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    register_token(h);
    let (rpc, log) = mock_node();
    let tx = json!({"type":"transfer","from":from,"to":TO,"asset":format!("evm.1.{TOKEN}"),
        "amount":{"v":"1500000","e":6}});
    let calldata = format!("0xa9059cbb{:0>64}{:0>64}", &TO[2..], "16e360"); // 1500000

    let mut p = tx.clone();
    p["RPC"] = json!(rpc);
    let sim = request(h, &json!({"path":"Transaction:simulate","params":p}));
    assert_eq!(sim["result"], "success", "{sim}");
    assert_eq!(sim["data"]["decodedMethod"], "erc20_transfer", "{sim}");
    assert_eq!(sim["data"]["decodedArgs"]["token"].as_str().unwrap().to_lowercase(), TOKEN);
    assert_eq!(sim["data"]["decodedArgs"]["to"], TO);
    assert_eq!(sim["data"]["decodedArgs"]["amount"], "1500000");

    p["Keys"] = keys;
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(sent["result"], "success", "{sent}");
    assert_eq!(sent["data"]["to"].as_str().unwrap().to_lowercase(), TOKEN);
    assert_eq!(sent["data"]["data"], calldata);
    assert_eq!(sent["data"]["value"]["v"], "0");
    let est = calls(&log, "eth_estimateGas");
    let last = &est.last().expect("gas estimated")["params"][0];
    assert_eq!(last["to"].as_str().unwrap().to_lowercase(), TOKEN);
    assert_eq!(last["data"], calldata);
    assert_eq!(last["value"], "0x0");
    // The Dart erc20Transfer factory supplies the same fields with this
    // explicit type and leaves calldata construction to the backend.
    p["type"] = json!("erc20_transfer");
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(sent["result"], "success", "{sent}");
    assert_eq!(sent["data"]["data"], calldata);
    assert_eq!(sent["data"]["to"].as_str().unwrap().to_lowercase(), TOKEN);
    LibwalletDestroy(h);
}

// An asset that resolves to no registered token is refused, not sent as ETH.
#[test]
fn evm_transfer_of_unknown_asset_is_refused() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let p = json!({"type":"transfer","from":from,"to":TO,"asset":"evm.1.0x00000000000000000000000000000000000000cc",
        "amount":{"v":"1000","e":0},"RPC":rpc,"Keys":keys});
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_ne!(sent["result"], "success", "{sent}");
    assert!(calls(&log, "eth_sendRawTransaction").is_empty());
    let sim = request(h, &json!({"path":"Transaction:simulate","params":p}));
    assert_ne!(sim["result"], "success", "{sim}");
    LibwalletDestroy(h);
}

// Bitcoin has no tokens: a non-native asset is refused before anything is built.
#[test]
fn bitcoin_transfer_of_a_token_is_refused() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "bitcoin");
    let (rpc, log) = mock_node();
    let sent = request(
        h,
        &json!({"path":"Transaction:signAndSend","params":{"type":"transfer","from":from,
            "to":"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq","asset":format!("evm.1.{TOKEN}"),
            "amount":{"v":"1000","e":0},"RPC":rpc,"Keys":keys}}),
    );
    assert_ne!(sent["result"], "success", "{sent}");
    assert!(sent.to_string().contains("only support native transfers"), "{sent}");
    assert!(log.lock().unwrap().is_empty(), "nothing was asked of the node");
    LibwalletDestroy(h);
}

// {v,e} is v × 10^-e: 1 ETH written at e=21 is signed as 1 ETH (not 1000),
// matching the amount the preview shows.
#[test]
fn evm_amount_exponent_is_applied() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let one_eth = "0xde0b6b3a7640000";
    let mut p = json!({"type":"transfer","from":from,"to":TO,"asset":"evm.1.NATIVE",
        "amount":{"v":"1000000000000000000000","e":21},"RPC":rpc});

    let sim = request(h, &json!({"path":"Transaction:simulate","params":p}));
    assert_eq!(sim["result"], "success", "{sim}");
    assert_eq!(sim["data"]["decodedMethod"], "native_transfer");
    assert_eq!(sim["data"]["decodedArgs"]["amount"], "1.000000000000000000000");

    p["Keys"] = keys.clone();
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(sent["result"], "success", "{sent}");
    assert_eq!(sent["data"]["value"]["v"], "1000000000000000000");
    assert_eq!(sent["data"]["amount"]["v"], "1000000000000000000");
    assert_eq!(sent["data"]["amount"]["e"], 18);
    let est = calls(&log, "eth_estimateGas");
    assert_eq!(est.last().unwrap()["params"][0]["value"], one_eth);

    // Precision below 1 wei can't be signed: refused, not rounded.
    let p = json!({"type":"transfer","from":from,"to":TO,"asset":"evm.1.NATIVE",
        "amount":{"v":"1000000000000000000001","e":21},"RPC":rpc,"Keys":keys});
    let before = calls(&log, "eth_sendRawTransaction").len();
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_ne!(sent["result"], "success", "{sent}");
    assert_eq!(calls(&log, "eth_sendRawTransaction").len(), before);
    LibwalletDestroy(h);
}

// G4 / VERI-001: the ERC-20 recipient only survives as calldata (where its
// case is gone), so its EIP-55 checksum is checked before it is encoded. A bad
// one is refused by validate, simulate and signAndSend, before any node call
// that signs; a lowercase one goes through with a warning.
#[test]
fn erc20_recipient_checksum_is_checked() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    register_token(h);
    let (rpc, log) = mock_node();
    let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let tx = |to: &str| {
        json!({"type":"transfer","from":from,"to":to,"asset":format!("evm.1.{TOKEN}"),
            "amount":{"v":"1500000","e":6},"RPC":rpc})
    };
    let codes = |r: &Value| -> Vec<String> {
        r["data"]["warnings"].as_array().map(|w| w.iter().map(|x| x["code"].as_str().unwrap().to_owned()).collect()).unwrap_or_default()
    };

    let r = request(h, &json!({"path":"Transaction:validate","params":tx(bad)}));
    assert_ne!(r["result"], "success", "{r}");
    assert!(r.to_string().contains("bad EIP-55 checksum"), "{r}");
    let r = request(h, &json!({"path":"Transaction:simulate","params":tx(bad)}));
    assert_ne!(r["result"], "success", "{r}");
    assert!(r.to_string().contains("bad EIP-55 checksum"), "{r}");
    let mut p = tx(bad);
    p["Keys"] = keys.clone();
    let r = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_ne!(r["result"], "success", "{r}");
    assert!(r.to_string().contains("bad EIP-55 checksum"), "{r}");
    assert!(calls(&log, "eth_sendRawTransaction").is_empty());

    // Checksummed: no warning. Lowercase: accepted, flagged.
    let r = request(h, &json!({"path":"Transaction:validate","params":tx(good)}));
    assert_eq!(r["result"], "success", "{r}");
    assert!(!codes(&r).contains(&"recipient_no_checksum".to_string()), "{r}");
    let lower = good.to_lowercase();
    for path in ["Transaction:validate", "Transaction:simulate"] {
        let r = request(h, &json!({"path":path,"params":tx(&lower)}));
        assert_eq!(r["result"], "success", "{path}: {r}");
        assert!(codes(&r).contains(&"recipient_no_checksum".to_string()), "{path}: {r}");
    }
    let mut p = tx(&lower);
    p["Keys"] = keys;
    let r = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(r["result"], "success", "{r}");
    assert_eq!(r["data"]["data"], format!("0xa9059cbb{:0>64}{:0>64}", &lower[2..], "16e360"));
    LibwalletDestroy(h);
}

// An SPL `to` is the recipient owner; a token account given there would get
// an ATA nobody can spend from. Refused, in the build every path shares.
#[test]
fn spl_transfer_to_a_token_account_is_refused() {
    let h = new_env();
    let (from, _) = account(h, "ed25519", "solana");
    let (rpc, _log) = mock_node();
    let p = json!({"type":"transfer","from":from,"to":TOKEN_ACCOUNT,"asset":format!("solana.mainnet.{MINT}"),
        "amount":{"v":"1500000","e":6},"RPC":rpc});
    let r = request(h, &json!({"path":"Transaction:validate","params":p}));
    assert_ne!(r["result"], "success", "{r}");
    assert!(r.to_string().contains("is a token account"), "{r}");
    LibwalletDestroy(h);
}

// An EVM access list (EIP-2930) is signed as given, never dropped: a
// legacy-priced transaction becomes type 1, a dynamic-fee one stays type 2
// with the list, and the gas estimate (signAndSend and simulate) carries it.
#[test]
fn evm_access_list_is_signed_and_estimated() {
    let h = new_env();
    let (from, keys) = account(h, "secp256k1", "ethereum");
    let (rpc, log) = mock_node();
    let slot = format!("0x{}", "ab".repeat(32));
    let al = json!([{"address":"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed","storageKeys":[slot]}]);
    let tx = json!({"type":"transfer","from":from,"to":TO,"asset":"evm.1.NATIVE",
        "amount":{"v":"1000","e":18},"accessList":al,"RPC":rpc});

    let sim = request(h, &json!({"path":"Transaction:simulate","params":tx}));
    assert_eq!(sim["result"], "success", "{sim}");
    assert!(calls(&log, "eth_estimateGas").iter().all(|c| c["params"][0]["accessList"] == al), "{:?}", calls(&log, "eth_estimateGas"));

    // Legacy pricing (gasPrice only): EIP-2930.
    let mut p = tx.clone();
    p["Keys"] = keys.clone();
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(sent["result"], "success", "{sent}");
    assert_eq!(sent["data"]["format"], "eip2930", "{sent}");
    let raw = sent["data"]["raw"].as_str().unwrap().to_lowercase();
    assert!(raw.starts_with("0x01"), "{raw}");
    assert!(raw.contains(&slot[2..]) && raw.contains("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "{raw}");
    assert_eq!(calls(&log, "eth_estimateGas").last().unwrap()["params"][0]["accessList"], al);
    assert_eq!(libwallet::evm::recover_sender(&hex_decode(&raw)).unwrap().to_lowercase(), from.to_lowercase());

    // Dynamic fees: type 2, list included.
    let mut p = tx.clone();
    p["Keys"] = keys.clone();
    p["maxFeePerGas"] = json!("30000000000");
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_eq!(sent["result"], "success", "{sent}");
    assert_eq!(sent["data"]["format"], "eip1559");
    let raw = sent["data"]["raw"].as_str().unwrap().to_lowercase();
    assert!(raw.starts_with("0x02") && raw.contains(&slot[2..]), "{raw}");

    // A malformed list is refused before anything is signed.
    let sends = calls(&log, "eth_sendRawTransaction").len();
    let mut p = tx.clone();
    p["Keys"] = keys;
    p["accessList"] = json!([{"address":"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed","storageKeys":["0x01"]}]);
    let sent = request(h, &json!({"path":"Transaction:signAndSend","params":p}));
    assert_ne!(sent["result"], "success", "{sent}");
    assert!(sent.to_string().contains("32 bytes"), "{sent}");
    assert_eq!(calls(&log, "eth_sendRawTransaction").len(), sends);
    LibwalletDestroy(h);
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
