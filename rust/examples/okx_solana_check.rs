//! Run a raw OKX Solana swap transaction through the signing policy, as
//! `execute_solana_guarded` does before signing, and optionally simulate it.
//!
//! ```text
//! cargo run --example okx_solana_check -- <wallet b58> <tx b58 | @file> [rpc url]
//! ```
//!
//! The transaction is OKX's unsigned `tx.data` (base58 wire format: the
//! signature count, zeroed signatures, then the message). With an RPC URL the
//! same transaction is also sent to `simulateTransaction` with signature
//! verification off, so the check's reading of it can be compared with what
//! the runtime does.

use serde_json::{json, Value};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (wallet, tx, rpc) = match args.as_slice() {
        [w, t] => (w, t, None),
        [w, t, r] => (w, t, Some(r)),
        _ => {
            eprintln!("usage: okx_solana_check <wallet b58> <tx b58 | @file> [rpc url]");
            std::process::exit(2);
        }
    };
    let tx = match tx.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).expect("read tx file").trim().to_owned(),
        None => tx.clone(),
    };
    let user: [u8; 32] = bs58::decode(wallet).into_vec().expect("wallet b58").try_into().expect("wallet is 32 bytes");
    let raw = bs58::decode(&tx).into_vec().expect("tx b58");
    let (nsig, c) = libwallet::solana::read_compact_u16(&raw).expect("tx: signature count");
    let message = &raw[c + nsig as usize * 64..];
    println!("tx: {} bytes, {nsig} signature slot(s), message {} bytes", raw.len(), message.len());
    print_instructions(message);

    match libwallet::swap::okx_check_solana_message(message, &user) {
        Ok(()) => println!("\ncheck: PASS"),
        Err(e) => {
            println!("\ncheck: REFUSED\n{e}\n{e:#?}");
        }
    }

    if let Some(rpc) = rpc {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "simulateTransaction",
            "params": [tx, {"encoding": "base58", "sigVerify": false, "replaceRecentBlockhash": true, "commitment": "processed"}],
        });
        let resp: Value = rsurl::Request::new("POST", rpc)
            .expect("rpc url")
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .send()
            .expect("simulateTransaction request")
            .json()
            .expect("simulateTransaction json");
        let value = &resp["result"]["value"];
        println!("\nsimulation: err = {}", value["err"]);
        println!("units consumed: {}", value["unitsConsumed"]);
        if let Some(logs) = value["logs"].as_array() {
            for l in logs {
                println!("  {}", l.as_str().unwrap_or_default());
            }
        }
        if value.is_null() {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        }
    }
}

/// Print each top-level instruction: program, account keys, data.
fn print_instructions(message: &[u8]) {
    use libwallet::solana::read_compact_u16;
    let mut pos = 0usize;
    if message[0] & 0x80 != 0 {
        println!("version: v{}", message[0] & 0x7f);
        pos = 1;
    } else {
        println!("version: legacy");
    }
    pos += 3;
    let (nkeys, c) = read_compact_u16(&message[pos..]).unwrap();
    pos += c;
    let keys: Vec<String> = (0..nkeys as usize).map(|i| bs58::encode(&message[pos + i * 32..pos + i * 32 + 32]).into_string()).collect();
    pos += nkeys as usize * 32 + 32;
    println!("static keys ({nkeys}):");
    for (i, k) in keys.iter().enumerate() {
        println!("  {i:2} {k}");
    }
    let (nix, c) = read_compact_u16(&message[pos..]).unwrap();
    pos += c;
    println!("instructions ({nix}):");
    for i in 0..nix {
        let prog = message[pos] as usize;
        pos += 1;
        let (na, c) = read_compact_u16(&message[pos..]).unwrap();
        pos += c;
        let accts = &message[pos..pos + na as usize];
        pos += na as usize;
        let (nd, c) = read_compact_u16(&message[pos..]).unwrap();
        pos += c;
        let data = &message[pos..pos + nd as usize];
        pos += nd as usize;
        let name = |k: usize| keys.get(k).cloned().unwrap_or_else(|| format!("lut#{}", k - keys.len()));
        println!("  {i}: program {}", name(prog));
        println!("     accounts {:?}", accts.iter().map(|&a| a as usize).collect::<Vec<_>>());
        println!("     data ({} bytes) {}", data.len(), data.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
}
