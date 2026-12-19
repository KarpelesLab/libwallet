//! Run a raw OKX Solana swap transaction through the signing policy, as
//! `execute_solana_guarded` does before signing, and optionally simulate it.
//!
//! ```text
//! cargo run --example okx_solana_check -- <wallet b58> <tx b58 | @file> [rpc url]
//! ```
//!
//! The transaction is OKX's unsigned `tx.data` (base58 wire format: legacy /
//! v0 `[signature count][zeroed signatures][message]`, or a v1
//! `[message][signatures]`). With an RPC URL the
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
    let (sigs_start, sigs_end) = libwallet::solana::tx_sig_layout(&raw).expect("tx: signature layout");
    let message = libwallet::solana::tx_message(&raw).expect("tx: message");
    println!("tx: {} bytes, {} signature slot(s), message {} bytes", raw.len(), (sigs_end - sigs_start) / 64, message.len());
    print_instructions(message);

    match libwallet::swap::okx_check_solana_message(message, &user) {
        Ok(()) => println!("\ncheck: PASS"),
        Err(e) => {
            println!("\ncheck: REFUSED\n{e}\n{e:#?}");
        }
    }

    if let Some(rpc) = rpc {
        // base64: base58 is capped at 1232 bytes, under a v1 transaction's 4096.
        use base64::Engine as _;
        let tx_b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "simulateTransaction",
            "params": [tx_b64, {"encoding": "base64", "sigVerify": false, "replaceRecentBlockhash": true, "commitment": "processed"}],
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
    let version = libwallet::solana::message_version(message);
    match version {
        None => println!("version: legacy"),
        Some(v) => println!("version: v{v}"),
    }
    let mut pos = if version.is_some() { 1 } else { 0 } + 3;
    // (program index, account indexes, data) per instruction.
    let mut ixs: Vec<(usize, &[u8], &[u8])> = Vec::new();
    let keys: Vec<String>;
    if version == Some(1) {
        let mask = u32::from_le_bytes(message[pos..pos + 4].try_into().unwrap());
        pos += 4 + 32;
        let (nix, nkeys) = (message[pos] as usize, message[pos + 1] as usize);
        pos += 2;
        keys = (0..nkeys).map(|i| bs58::encode(&message[pos + i * 32..pos + i * 32 + 32]).into_string()).collect();
        pos += nkeys * 32;
        println!("config mask {mask:#b}: {} value bytes", 4 * mask.count_ones());
        pos += 4 * mask.count_ones() as usize;
        let headers = &message[pos..pos + nix * 4];
        pos += nix * 4;
        for h in headers.chunks_exact(4) {
            let (na, nd) = (h[1] as usize, u16::from_le_bytes([h[2], h[3]]) as usize);
            ixs.push((h[0] as usize, &message[pos..pos + na], &message[pos + na..pos + na + nd]));
            pos += na + nd;
        }
    } else {
        let (nkeys, c) = read_compact_u16(&message[pos..]).unwrap();
        pos += c;
        keys = (0..nkeys as usize).map(|i| bs58::encode(&message[pos + i * 32..pos + i * 32 + 32]).into_string()).collect();
        pos += nkeys as usize * 32 + 32;
        let (nix, c) = read_compact_u16(&message[pos..]).unwrap();
        pos += c;
        for _ in 0..nix {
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
            ixs.push((prog, accts, data));
        }
    }
    println!("static keys ({}):", keys.len());
    for (i, k) in keys.iter().enumerate() {
        println!("  {i:2} {k}");
    }
    println!("instructions ({}):", ixs.len());
    let name = |k: usize| keys.get(k).cloned().unwrap_or_else(|| format!("lut#{}", k - keys.len()));
    for (i, (prog, accts, data)) in ixs.iter().enumerate() {
        println!("  {i}: program {}", name(*prog));
        println!("     accounts {:?}", accts.iter().map(|&a| a as usize).collect::<Vec<_>>());
        println!("     data ({} bytes) {}", data.len(), data.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
}
