//! Token:allowances / Token:buildRevoke against a scripted JSON-RPC node.

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Reply = Result<Value, (i64, String)>;
type Script = dyn Fn(&str, &Value) -> Reply + Send + Sync;

/// A JSON-RPC node answering every request with `script(method, params)`,
/// recording each (method, params). One `Connection: close` exchange per call,
/// like the other mock nodes in the crate; the body is read by Content-Length.
fn mock_node(script: Arc<Script>) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { break };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let body = loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                    .unwrap_or(0);
                if buf.len() >= pos + 4 + len {
                    break Some(buf[pos + 4..pos + 4 + len].to_vec());
                }
            };
            let Some(body) = body else { continue };
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let method = req["method"].as_str().unwrap_or("").to_owned();
            let params = req["params"].clone();
            log2.lock().unwrap().push((method.clone(), params.clone()));
            let out = match script(&method, &params) {
                Ok(r) => json!({ "jsonrpc": "2.0", "id": 1, "result": r }),
                Err((code, message)) => json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": message } }),
            };
            let body = out.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), log)
}

const OWNER: &str = "0x1111111111111111111111111111111111111111";
const TOKA: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKB: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NFT721: &str = "0xcccccccccccccccccccccccccccccccccccccccc";
const NFT1155: &str = "0xdddddddddddddddddddddddddddddddddddddddd";
const S1: &str = "0x5151515151515151515151515151515151515151";
const S2: &str = "0x5252525252525252525252525252525252525252";
const OP: &str = "0x0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";
const ROUTER: &str = "0x6666666666666666666666666666666666666666";
const STALE: &str = "0x7777777777777777777777777777777777777777";
const NOW: u64 = 1_700_000_000;

fn topic(a: &str) -> String {
    format!("0x{}", word_addr(a))
}

fn log(address: &str, topics: Vec<String>) -> Value {
    json!({ "address": address, "topics": topics, "data": "0x", "blockNumber": "0x10" })
}

fn uint_word(v: &BigInt) -> String {
    let (_, b) = v.to_bytes_be();
    format!("0x{:0>64}", hex(&b))
}

fn max256() -> BigInt {
    (BigInt::from(1) << 256) - 1
}

/// The owner's history: ERC-20 approvals (one since revoked), an unlimited one,
/// an approval of Permit2 and two Permit2 sub-allowances (one expired), two
/// ApprovalForAll grants, and an ERC-721 single-token approval (ignored).
fn history() -> Vec<Value> {
    let t = topics();
    vec![
        log(TOKA, vec![t.approval.clone(), topic(OWNER), topic(S1)]),
        log(TOKA, vec![t.approval.clone(), topic(OWNER), topic(S2)]),
        log(TOKB, vec![t.approval.clone(), topic(OWNER), topic(S1)]),
        log(TOKB, vec![t.approval.clone(), topic(OWNER), topic(PERMIT2)]),
        log(NFT721, vec![t.approval_for_all.clone(), topic(OWNER), topic(OP)]),
        log(NFT1155, vec![t.approval_for_all.clone(), topic(OWNER), topic(OP)]),
        log(NFT721, vec![t.approval.clone(), topic(OWNER), topic(S2), format!("0x{}", word_u(7))]),
        log(PERMIT2, vec![t.permit2_approval.clone(), topic(OWNER), topic(TOKB), topic(ROUTER)]),
        log(PERMIT2, vec![t.permit2_permit.clone(), topic(OWNER), topic(TOKB), topic(STALE)]),
    ]
}

/// Live state of the chain the history above left. `revoke_s1` flips TOKA→S1
/// to zero (a revoke landed between two scans).
fn chain(head: u64, revoke_s1: Arc<Mutex<bool>>) -> Arc<Script> {
    Arc::new(move |method: &str, params: &Value| -> Reply {
        match method {
            "eth_getBlockByNumber" => Ok(json!({ "number": format!("0x{head:x}"), "timestamp": format!("0x{NOW:x}") })),
            "eth_getLogs" => Ok(Value::Array(history())),
            "eth_call" => {
                let to = params[0]["to"].as_str().unwrap().to_owned();
                let data = params[0]["data"].as_str().unwrap().trim_start_matches("0x").to_owned();
                let (sel, args) = data.split_at(8);
                let arg = |i: usize| format!("0x{}", &args[i * 64 + 24..i * 64 + 64]);
                let zero = uint_word(&BigInt::from(0));
                let one = uint_word(&BigInt::from(1));
                let r = match (to.as_str(), sel) {
                    (_, SEL_ALLOWANCE) => {
                        assert_eq!(arg(0), OWNER);
                        match (to.as_str(), arg(1).as_str()) {
                            (TOKA, S1) if *revoke_s1.lock().unwrap() => zero,
                            (TOKA, S1) => uint_word(&BigInt::from(1_500_000_000_000_000_000u64)),
                            (TOKB, S1) => uint_word(&max256()),
                            (TOKB, PERMIT2) => uint_word(&max256()),
                            _ => zero,
                        }
                    }
                    (_, SEL_IS_APPROVED_FOR_ALL) => one,
                    (NFT1155, SEL_SUPPORTS_INTERFACE) => one,
                    (NFT721, SEL_SUPPORTS_INTERFACE) => zero,
                    (PERMIT2, SEL_PERMIT2_ALLOWANCE) => {
                        assert_eq!((arg(0).as_str(), arg(1).as_str()), (OWNER, TOKB));
                        let (amount, exp) = match arg(2).as_str() {
                            ROUTER => (BigInt::from(1000u64), NOW + 3600),
                            STALE => (BigInt::from(5u64), NOW - 1),
                            _ => (BigInt::from(0), 0),
                        };
                        format!("{}{}{}", uint_word(&amount), word_u(exp), word_u(3))
                    }
                    (TOKA, SEL_SYMBOL) => abi_string("TKA"),
                    (TOKB, SEL_SYMBOL) => abi_string("TKB"),
                    (TOKA, SEL_DECIMALS) => uint_word(&BigInt::from(18)),
                    (TOKB, SEL_DECIMALS) => uint_word(&BigInt::from(6)),
                    (_, SEL_SYMBOL) => abi_string("NFT"),
                    _ => return Err((3, "execution reverted".into())),
                };
                Ok(json!(r))
            }
            other => Err((-32601, format!("method {other} not mocked"))),
        }
    })
}

fn abi_string(s: &str) -> String {
    format!("0x{}{}{:0<64}", word_u(32), word_u(s.len() as u64), hex(s.as_bytes()))
}

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    crate::handlers::init_models(&env).unwrap();
    env
}

fn find<'a>(out: &'a Value, token: &str, spender: &str, kind: &str) -> Option<&'a Value> {
    out["approvals"].as_array().unwrap().iter().find(|a| {
        a["token"].as_str().unwrap().eq_ignore_ascii_case(token)
            && a["spender"].as_str().unwrap().eq_ignore_ascii_case(spender)
            && a["kind"] == kind
    })
}

fn run(env: &Env, params: Value) -> Value {
    crate::rt::block_on(allowances(env, &params)).unwrap()
}

#[test]
fn selectors_and_topics_match_their_signatures() {
    assert_eq!(keccak_hex("allowance(address,address)")[..8], *SEL_ALLOWANCE);
    assert_eq!(keccak_hex("isApprovedForAll(address,address)")[..8], *SEL_IS_APPROVED_FOR_ALL);
    assert_eq!(keccak_hex("allowance(address,address,address)")[..8], *SEL_PERMIT2_ALLOWANCE);
    assert_eq!(keccak_hex("supportsInterface(bytes4)")[..8], *SEL_SUPPORTS_INTERFACE);
    assert_eq!(keccak_hex("approve(address,uint256)")[..8], *SEL_APPROVE);
    assert_eq!(keccak_hex("setApprovalForAll(address,bool)")[..8], *SEL_SET_APPROVAL_FOR_ALL);
    assert_eq!(keccak_hex("approve(address,address,uint160,uint48)")[..8], *SEL_PERMIT2_APPROVE);
    let t = topics();
    assert_eq!(t.approval, "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925");
    assert_eq!(t.approval_for_all, "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31");
    assert_eq!(checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
}

#[test]
fn discovers_from_logs_and_reports_only_live_approvals() {
    let env = env();
    let revoke = Arc::new(Mutex::new(false));
    let (url, calls) = mock_node(chain(100, revoke.clone()));
    let out = run(&env, json!({ "Address": OWNER, "Network": "evm.1", "RPC": url }));

    // ERC-20, decimal-scaled.
    let a = find(&out, TOKA, S1, "erc20").expect("TOKA→S1");
    assert_eq!(a["allowance"], "1500000000000000000");
    assert_eq!(a["allowanceFormatted"], "1.5");
    assert_eq!(a["unlimited"], false);
    assert_eq!((a["symbol"].as_str(), a["decimals"].as_i64()), (Some("TKA"), Some(18)));
    assert_eq!(a["token"], checksum(TOKA));
    // Revoked since (live allowance 0): dropped. The ERC-721 single-token
    // approval (four topics) is not a standing allowance: ignored.
    assert!(find(&out, TOKA, S2, "erc20").is_none());
    assert!(out["approvals"].as_array().unwrap().iter().all(|a| !a["spender"].as_str().unwrap().eq_ignore_ascii_case(S2)));
    // Unlimited.
    let b = find(&out, TOKB, S1, "erc20").unwrap();
    assert_eq!((b["unlimited"].as_bool(), b["allowanceFormatted"].as_str()), (Some(true), Some("unlimited")));
    assert_eq!(b["allowance"], max256().to_string());
    let p = find(&out, TOKB, PERMIT2, "erc20").unwrap();
    assert_eq!(p["spenderLabel"], "Uniswap: Permit2");
    // approvalForAll, told apart by ERC-165.
    assert_eq!(find(&out, NFT721, OP, "erc721-approvalForAll").unwrap()["allowanceFormatted"], "all");
    assert!(find(&out, NFT1155, OP, "erc1155-approvalForAll").is_some());
    // Permit2: the live sub-allowance, scaled at the token's decimals; the
    // expired one is dropped.
    let r = find(&out, TOKB, ROUTER, "permit2").expect("permit2 router");
    assert_eq!((r["allowance"].as_str(), r["allowanceFormatted"].as_str()), (Some("1000"), Some("0.001")));
    assert_eq!(r["expiration"], NOW + 3600);
    assert!(find(&out, TOKB, STALE, "permit2").is_none());
    assert_eq!(out["approvals"].as_array().unwrap().len(), 6, "{out:#}");
    assert_eq!(out["scan"]["complete"], true);
    assert_eq!(out["scan"]["fromBlock"], 0);
    // One log query over the whole range, filtered on the owner.
    let logs: Vec<Value> = calls.lock().unwrap().iter().filter(|(m, _)| m == "eth_getLogs").map(|(_, p)| p.clone()).collect();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0][0]["topics"][1], topic(OWNER));
    assert_eq!(logs[0][0]["toBlock"], "0x64");

    // Next call: the cursor skips the scanned blocks (nothing new: no log
    // query at all) and re-checks the stored pairs; the revoke that landed in
    // between is seen.
    *revoke.lock().unwrap() = true;
    calls.lock().unwrap().clear();
    let out = run(&env, json!({ "Address": OWNER, "Network": "evm.1", "RPC": url }));
    assert!(calls.lock().unwrap().iter().all(|(m, _)| m != "eth_getLogs"));
    assert!(find(&out, TOKA, S1, "erc20").is_none());
    assert!(find(&out, TOKB, ROUTER, "permit2").is_some());
    assert_eq!(out["approvals"].as_array().unwrap().len(), 5);
    assert_eq!(out["scan"]["fromBlock"], 101);
    assert_eq!(out["scan"]["complete"], true);
    // Revoked and expired pairs are no longer stored.
    let cur = load_cursor(&env, &cursor_key("evm.1", OWNER));
    assert_eq!(cur.to_block, Some(100));
    assert!(!cur.pairs.iter().any(|p| p.2 == S2 || p.2 == STALE || (p.1 == TOKA && p.2 == S1)));
}

#[test]
fn permit2_sub_allowance_is_dormant_without_the_token_approval() {
    // The same history, but TOKB no longer approves Permit2: its Permit2
    // allowances cannot be spent, so none is reported.
    let env = env();
    let base = chain(100, Arc::new(Mutex::new(false)));
    let script: Arc<Script> = Arc::new(move |m: &str, p: &Value| {
        if m == "eth_call" && p[0]["to"] == TOKB && p[0]["data"].as_str().unwrap().contains(&word_addr(PERMIT2)) {
            return Ok(json!(uint_word(&BigInt::from(0))));
        }
        base(m, p)
    });
    let (url, _) = mock_node(script);
    let out = run(&env, json!({ "Address": OWNER, "ChainId": 1, "RPC": url }));
    assert!(out["approvals"].as_array().unwrap().iter().all(|a| a["kind"] != "permit2" && !a["spender"].as_str().unwrap().eq_ignore_ascii_case(PERMIT2)));
}

#[test]
fn log_ranges_shrink_after_a_range_error_and_resume() {
    let env = env();
    let base = chain(1000, Arc::new(Mutex::new(false)));
    let script: Arc<Script> = Arc::new(move |m: &str, p: &Value| {
        if m == "eth_getLogs" {
            let from = quantity(&p[0]["fromBlock"]).unwrap();
            let to = quantity(&p[0]["toBlock"]).unwrap();
            if to - from + 1 > 300 {
                return Err((-32005, "query exceeds max block range 300".into()));
            }
            // The history sits in block 600.
            return Ok(if (from..=to).contains(&600) { Value::Array(history()) } else { json!([]) });
        }
        base(m, p)
    });
    let (url, calls) = mock_node(script);
    let out = run(&env, json!({ "Address": OWNER, "Network": "evm.1", "RPC": url, "ChunkSize": 1000 }));
    let ranges: Vec<(u64, u64, bool)> = {
        let c = calls.lock().unwrap();
        c.iter()
            .filter(|(m, _)| m == "eth_getLogs")
            .map(|(_, p)| {
                let (f, t) = (quantity(&p[0]["fromBlock"]).unwrap(), quantity(&p[0]["toBlock"]).unwrap());
                (f, t, t - f + 1 <= 300)
            })
            .collect()
    };
    assert_eq!(&ranges[..3], &[(0, 999, false), (0, 499, false), (0, 249, true)]);
    // The accepted ranges cover 0..=1000 exactly, in order.
    let ok: Vec<(u64, u64)> = ranges.iter().filter(|r| r.2).map(|r| (r.0, r.1)).collect();
    assert_eq!(ok.first().unwrap().0, 0);
    assert_eq!(ok.last().unwrap().1, 1000);
    assert!(ok.windows(2).all(|w| w[1].0 == w[0].1 + 1));
    assert_eq!(out["scan"]["complete"], true);
    assert!(find(&out, TOKA, S1, "erc20").is_some());
    assert_eq!(load_cursor(&env, &cursor_key("evm.1", OWNER)).to_block, Some(1000));

    // The max scan: an explicit old FromBlock with MaxBlocks 400 stops at
    // block 399 and says where to continue.
    let env = Env::init_memory().unwrap();
    crate::handlers::init_models(&env).unwrap();
    let out = run(&env, json!({ "Address": OWNER, "Network": "evm.1", "RPC": url, "FromBlock": 0, "MaxBlocks": 400, "ChunkSize": 200 }));
    assert_eq!(out["scan"]["toBlock"], 399);
    assert_eq!(out["scan"]["complete"], false);
    assert_eq!(out["scan"]["nextFromBlock"], 400);
    // A partial scan of old blocks does not set the cursor.
    assert_eq!(load_cursor(&env, &cursor_key("evm.1", OWNER)).to_block, None);
}

#[test]
fn a_node_that_refuses_every_range_ends_the_scan_with_an_error() {
    let env = env();
    let base = chain(50, Arc::new(Mutex::new(false)));
    let script: Arc<Script> = Arc::new(move |m: &str, p: &Value| {
        if m == "eth_getLogs" {
            return Err((-32005, "block range too large".into()));
        }
        base(m, p)
    });
    let (url, _) = mock_node(script);
    let out = run(&env, json!({ "Address": OWNER, "Network": "evm.1", "RPC": url, "ChunkSize": 8 }));
    assert_eq!(out["scan"]["complete"], false);
    assert!(out["scan"]["error"].as_str().unwrap().contains("too large"));
    assert_eq!(out["scan"]["nextFromBlock"], 0);
    assert_eq!(load_cursor(&env, &cursor_key("evm.1", OWNER)).to_block, None);
}

#[test]
fn build_revoke_calldata() {
    let env = env();
    let acct = crate::models::account::create_view(&env, "watch", "ethereum", OWNER).unwrap();
    let rev = |kind: &str| build_revoke(&env, &json!({ "Account": acct.id, "Token": TOKA, "Spender": S1, "Kind": kind, "ChainId": 137 }));

    let erc20 = rev("erc20").unwrap();
    assert_eq!(
        erc20["data"],
        "0x095ea7b3\
         0000000000000000000000005151515151515151515151515151515151515151\
         0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(erc20["to"], checksum(TOKA));

    for kind in ["erc721-approvalForAll", "erc1155-approvalForAll"] {
        let nft = rev(kind).unwrap();
        assert_eq!(
            nft["data"],
            "0xa22cb465\
             0000000000000000000000005151515151515151515151515151515151515151\
             0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(nft["to"], checksum(TOKA));
    }

    let p2 = rev("permit2").unwrap();
    assert_eq!(
        p2["data"],
        "0x87517c45\
         000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
         0000000000000000000000005151515151515151515151515151515151515151\
         0000000000000000000000000000000000000000000000000000000000000000\
         0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(p2["to"], "0x000000000022D473030F116dDEE9F6B43aC78BA3");
    assert_eq!(p2["transaction"]["chainId"], 137);
    assert_eq!(p2["transaction"]["from"], acct.id.as_str());
    assert_eq!(p2["transaction"]["type"], "evm");
    assert_eq!(p2["transaction"]["value"], "0");

    // The signing path reads it as the same call, on the network's chain.
    let req = crate::handlers::account::evm_request_from_tx(&p2["transaction"]).unwrap();
    assert_eq!(req.chain_id, 137);
    assert_eq!(req.to, "0x000000000022D473030F116dDEE9F6B43aC78BA3");
    assert_eq!(format!("0x{}", hex(&req.data)), p2["data"].as_str().unwrap());
    assert_eq!(req.value, "0");

    assert_eq!(rev("erc777").unwrap_err().code, 400);
    assert_eq!(build_revoke(&env, &json!({ "Account": acct.id, "Token": "0x12", "Spender": S1 })).unwrap_err().code, 400);
    assert_eq!(build_revoke(&env, &json!({ "Token": TOKA, "Spender": S1 })).unwrap_err().code, 400);
}

#[test]
fn unlimited_threshold() {
    assert!(is_unlimited(&max256()));
    assert!(is_unlimited(&(BigInt::from(1) << 255)));
    assert!(!is_unlimited(&((BigInt::from(1) << 255) - 1)));
    assert_eq!(scaled(&BigInt::from(1_000_000u64), 6), "1");
    assert_eq!(scaled(&BigInt::from(1_234_500u64), 6), "1.2345");
}
