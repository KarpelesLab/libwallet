//! Name resolution endpoints (ENS / SNS).
//!
//! - `Names:resolve` (alias `Name:resolve`) {Name, RPC?} -> {name, address}:
//!   ENS for `.eth` and other names, SNS for `.sol`. Without `RPC` the stored
//!   `evm.1` (ENS) / `solana.mainnet` (SNS) network is used, as for
//!   `Names:reverse`.
//! - `Names:reverse` {Address, Chain?, RPC?} -> {address, chain, name, status}:
//!   the primary name of an address, VERIFIED by resolving it forward to the
//!   same address. `status` is `verified` (then `name` is set), `none` (no
//!   primary name) or `unverified` (a reverse record exists but does not
//!   resolve back: `name` is null, the claimed name is not returned). ENS for
//!   EVM addresses (Ethereum mainnet registry), SNS primary domain for Solana.
//!   Without `RPC` the stored `evm.1` / `solana.mainnet` network is used.

use serde_json::Value;

use crate::Env;

use super::{ApiError, ApiResult};

pub fn resolve(env: &Env, params: &Value) -> ApiResult {
    let name = params
        .get("Name")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "Name required"))?;
    let sns = name.trim().to_lowercase().ends_with(".sol");
    // `name` in the reply is the name as it was actually resolved (trimmed,
    // lowercased and normalized), so the UI shows what was looked up. It is
    // normalized before any endpoint is resolved or contacted.
    let name = if sns { crate::names::normalize_sns_name(name) } else { crate::names::normalize_ens_name(name) }
        .map_err(|e| ApiError::new(400, e.to_string()))?;
    let rpc = match params.get("RPC") {
        // The endpoint is a request parameter: hold it to the same rules as a
        // stored network RPC (https, or http for localhost only; no internal
        // hosts). An explicit but empty or non-string `RPC` is refused too.
        Some(v) => {
            let url = v.as_str().ok_or_else(|| ApiError::new(400, "RPC must be a URL"))?;
            crate::models::network::validate_rpc_url(url).map_err(|e| ApiError::new(400, e.to_string()))?;
            url.to_owned()
        }
        // ENS lives on Ethereum mainnet and SNS on Solana mainnet, whatever
        // network is current: the stored network's RPC, as `Names:reverse`.
        None => {
            let (kind, network) = if sns { ("solana", "solana.mainnet") } else { ("evm", "evm.1") };
            super::resolve_rpc_for_kind(env, &serde_json::json!({ "Network": super::network_ref(env, network) }), kind)?
        }
    };
    let address = if sns { crate::names::resolve_sns(&rpc, &name) } else { crate::names::resolve_ens(&rpc, &name) }
        .map_err(ApiError::internal)?;
    Ok(serde_json::json!({ "name": name, "address": address }))
}

pub fn reverse(env: &Env, params: &Value) -> ApiResult {
    let address = params
        .get("Address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, "Address required"))?;
    let chain = match params.get("Chain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(c) => crate::recipient::Chain::parse(c).ok_or_else(|| ApiError::new(400, format!("unsupported chain {c:?}")))?,
        None => crate::recipient::Chain::detect(address).ok_or_else(|| ApiError::new(400, "cannot tell the chain of this address; pass Chain"))?,
    };
    let (kind, network) = match chain {
        crate::recipient::Chain::Evm => ("evm", "evm.1"),
        crate::recipient::Chain::Solana => ("solana", "solana.mainnet"),
        other => return Err(ApiError::new(400, format!("reverse name lookup is not supported for {}", other.as_str()))),
    };
    let rpc = match params.get("RPC").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(url) => {
            crate::models::network::validate_rpc_url(url).map_err(|e| ApiError::new(400, e.to_string()))?;
            url.to_owned()
        }
        // ENS lives on Ethereum mainnet and SNS on Solana mainnet, whatever
        // network is current.
        None => super::resolve_rpc_for_kind(env, &serde_json::json!({ "Network": super::network_ref(env, network) }), kind)?,
    };
    let result = match chain {
        crate::recipient::Chain::Evm => crate::names::reverse_ens(&rpc, address),
        _ => crate::names::reverse_sns(&rpc, address),
    }
    .map_err(|e| match e {
        crate::Error::Env(m) if m.starts_with("not ") => ApiError::new(400, m),
        other => ApiError::internal(other),
    })?;
    let (name, status) = match result {
        crate::names::Reverse::Verified(n) => (Value::String(n), "verified"),
        crate::names::Reverse::None => (Value::Null, "none"),
        crate::names::Reverse::Unverified => (Value::Null, "unverified"),
    };
    let address = if chain == crate::recipient::Chain::Evm { address.to_ascii_lowercase() } else { address.to_owned() };
    Ok(serde_json::json!({ "address": address, "chain": kind, "name": name, "status": status }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Mock node serving `responses` in order (one request each).
    fn mock_multi(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for body in responses {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 8192];
                    let _ = s.read(&mut buf);
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });
        format!("http://{addr}/")
    }

    #[test]
    fn reply_carries_the_name_as_resolved() {
        let env = Env::init_memory().unwrap();
        let word = |tail: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}{tail}"}}"#, "0".repeat(24));
        let url = mock_multi(vec![word(&"1".repeat(40)), word("000000000000000000000000000000000000dead")]);
        let out = resolve(&env, &json!({ "Name": "  Foo.ETH ", "RPC": url })).unwrap();
        assert_eq!(out["name"], "foo.eth");
        assert_eq!(out["address"], "0x000000000000000000000000000000000000dead");
    }

    #[test]
    fn refuses_unnormalizable_names_and_bad_rpc_urls() {
        let env = Env::init_memory().unwrap();
        // Zero-width space inside the name: refused before any request.
        let err = resolve(&env, &json!({ "Name": "vita\u{200b}lik.eth", "RPC": "http://127.0.0.1:1/" })).unwrap_err();
        assert_eq!(err.code, 400, "{}", err.message);
        // The RPC override is held to the network RPC rules.
        for rpc in ["http://example.com/rpc", "https://192.168.1.1/", "https://node.local/", "file:///etc/passwd", "ftp://example.com", ""] {
            let err = resolve(&env, &json!({ "Name": "foo.eth", "RPC": rpc })).unwrap_err();
            assert_eq!(err.code, 400, "{rpc}: {}", err.message);
        }
    }

    #[test]
    fn resolve_without_rpc_uses_the_stored_mainnet_network() {
        let env = Env::init_memory().unwrap();
        crate::models::network::init(&env).unwrap();
        let word = |tail: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}{tail}"}}"#, "0".repeat(24));
        let url = mock_multi(vec![word(&"1".repeat(40)), word("000000000000000000000000000000000000dead")]);
        // Ethereum mainnet's RPC is the mock; the current network (Polygon
        // here) does not matter, ENS lives on mainnet.
        crate::models::network::update(&env, &crate::models::network::network_id_for("evm", "1"), &json!({ "RPC": url })).unwrap();
        env.set_current("network", &crate::models::network::network_id_for("evm", "137")).unwrap();
        let out = resolve(&env, &json!({ "Name": "foo.eth" })).unwrap();
        assert_eq!(out["name"], "foo.eth");
        assert_eq!(out["address"], "0x000000000000000000000000000000000000dead");

        // An explicit RPC still wins over the stored one.
        let other = mock_multi(vec![word(&"1".repeat(40)), word("000000000000000000000000000000000000beef")]);
        let out = resolve(&env, &json!({ "Name": "foo.eth", "RPC": other })).unwrap();
        assert_eq!(out["address"], "0x000000000000000000000000000000000000beef");
        // An explicit RPC that is not a string is refused, not ignored.
        assert_eq!(resolve(&env, &json!({ "Name": "foo.eth", "RPC": 5 })).unwrap_err().code, 400);
    }

    /// ABI `string` return value.
    fn abi_str(s: &str) -> String {
        let hexs: String = s.bytes().map(|b| format!("{b:02x}")).collect();
        let padded = format!("{hexs:0<width$}", width = s.len().div_ceil(32).max(1) * 64);
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}{:064x}{padded}"}}"#, 32, s.len())
    }

    fn word(tail: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}{tail}"}}"#, "0".repeat(24))
    }

    const ADDR: &str = "000000000000000000000000000000000000dead";

    #[test]
    fn reverse_ens_returns_a_forward_verified_name() {
        let env = Env::init_memory().unwrap();
        let resolver = "1".repeat(40);
        // resolver(reverse) | name(reverse) | resolver(forward) | addr(forward)
        let url = mock_multi(vec![word(&resolver), abi_str("Dead.eth"), word(&resolver), word(ADDR)]);
        let out = reverse(&env, &json!({ "Address": format!("0x{}", ADDR.to_uppercase()), "RPC": url })).unwrap();
        assert_eq!(out["status"], "verified");
        assert_eq!(out["name"], "dead.eth");
        assert_eq!(out["address"], format!("0x{ADDR}"));
        assert_eq!(out["chain"], "evm");
    }

    #[test]
    fn reverse_ens_rejects_a_spoofed_reverse_record() {
        let env = Env::init_memory().unwrap();
        let resolver = "1".repeat(40);
        // The reverse record claims vitalik.eth, which resolves elsewhere.
        let url = mock_multi(vec![
            word(&resolver),
            abi_str("vitalik.eth"),
            word(&resolver),
            word("d8da6bf26964af9d7eed9e03e53415d37aa96045"),
        ]);
        let out = reverse(&env, &json!({ "Address": format!("0x{ADDR}"), "RPC": url })).unwrap();
        assert_eq!(out["status"], "unverified");
        assert!(out["name"].is_null());

        // A forward name with no resolver: unverified too.
        let url = mock_multi(vec![word(&resolver), abi_str("vitalik.eth"), word(&"0".repeat(40))]);
        let out = reverse(&env, &json!({ "Address": format!("0x{ADDR}"), "RPC": url })).unwrap();
        assert_eq!(out["status"], "unverified");

        // A homograph claimed in the reverse record is never looked up forward.
        let url = mock_multi(vec![word(&resolver), abi_str("vit\u{0430}lik.eth")]);
        let out = reverse(&env, &json!({ "Address": format!("0x{ADDR}"), "RPC": url })).unwrap();
        assert_eq!(out["status"], "unverified");
    }

    #[test]
    fn reverse_ens_without_a_primary_name() {
        let env = Env::init_memory().unwrap();
        let url = mock_multi(vec![word(&"0".repeat(40))]);
        let out = reverse(&env, &json!({ "Address": format!("0x{ADDR}"), "RPC": url })).unwrap();
        assert_eq!(out["status"], "none");
        assert!(out["name"].is_null());
        let url = mock_multi(vec![word(&"1".repeat(40)), abi_str("")]);
        assert_eq!(reverse(&env, &json!({ "Address": format!("0x{ADDR}"), "RPC": url })).unwrap()["status"], "none");
    }

    #[test]
    fn reverse_refuses_bad_input() {
        let env = Env::init_memory().unwrap();
        for p in [
            json!({}),
            json!({ "Address": "nope", "RPC": "http://127.0.0.1:1/" }),
            json!({ "Address": "0x12", "Chain": "evm", "RPC": "http://127.0.0.1:1/" }),
            json!({ "Address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "RPC": "http://127.0.0.1:1/" }),
            json!({ "Address": format!("0x{ADDR}"), "RPC": "http://example.com/" }),
        ] {
            assert_eq!(reverse(&env, &p).unwrap_err().code, 400, "{p}");
        }
    }
}
