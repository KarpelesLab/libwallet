//! WalletConnect v2 envelope crypto + pairing URI. The Type-0 envelope and
//! topic vectors come from a Go reference (golang.org/x/crypto/chacha20poly1305
//! + crypto/sha256) over the same fixed symKey/nonce, proving byte-compat.

use libwallet::walletconnect as wc;

fn seq(base: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| base.wrapping_add(i as u8)).collect()
}

#[test]
fn topic_and_type0_match_go_reference() {
    let sym: [u8; 32] = seq(0, 32).try_into().unwrap();
    let nonce: [u8; 12] = seq(100, 12).try_into().unwrap();

    // topic = hex(sha256(symKey)).
    assert_eq!(
        wc::derive_topic(&sym),
        "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
    );

    // Type-0 envelope byte-identical to Go's chacha20poly1305 seal.
    let env = wc::seal_type0_with_nonce(&sym, &nonce, br#"{"id":1,"jsonrpc":"2.0"}"#);
    assert_eq!(env, "AGRlZmdoaWprbG1ub08z0q66n0d+2bRmEJz7qPBS/LAGsWDJ0J2V2HTNN6XyPgpTkFagC/w=");

    // Round-trips back to the plaintext.
    let (pt, sender) = wc::open_envelope(Some(&sym), None, &env).unwrap();
    assert_eq!(pt, br#"{"id":1,"jsonrpc":"2.0"}"#);
    assert!(sender.is_none());

    // A tampered envelope fails authentication.
    let mut bad = env.clone();
    bad.replace_range(20..21, "A");
    assert!(wc::open_envelope(Some(&sym), None, &bad).is_err());
}

#[test]
fn type1_asymmetric_roundtrip() {
    // Recipient (wallet proposal keypair) + sender (dapp ephemeral).
    let recipient_priv: [u8; 32] = seq(1, 32).try_into().unwrap();
    let recipient_pub = wc::x25519_public(&recipient_priv);
    let sender_priv: [u8; 32] = seq(200, 32).try_into().unwrap();
    let nonce: [u8; 12] = seq(7, 12).try_into().unwrap();

    let (env, sender_pub) =
        wc::seal_type1_with_nonce(&recipient_pub, &sender_priv, &nonce, b"session propose").unwrap();
    assert_eq!(sender_pub, wc::x25519_public(&sender_priv));

    // Recipient decrypts with its private key and recovers the sender's pubkey.
    let (pt, got_sender) = wc::open_envelope(None, Some(&recipient_priv), &env).unwrap();
    assert_eq!(pt, b"session propose");
    assert_eq!(got_sender, Some(sender_pub));

    // Both sides derive the same per-message symKey (ECDH symmetry).
    assert_eq!(
        wc::derive_sym_key(&sender_priv, &recipient_pub).unwrap(),
        wc::derive_sym_key(&recipient_priv, &sender_pub).unwrap()
    );
}

/// In-memory transport for the client-logic test.
struct MockTransport {
    sent: std::collections::VecDeque<String>,
    inbox: std::collections::VecDeque<String>,
}
impl wc::RelayTransport for MockTransport {
    fn send_text(&mut self, text: &str) -> libwallet::Result<()> {
        self.sent.push_back(text.to_owned());
        Ok(())
    }
    fn recv_text(&mut self) -> libwallet::Result<Option<String>> {
        Ok(self.inbox.pop_front())
    }
}

#[test]
fn relay_client_subscribe_publish_and_dispatch() {
    let mut client = wc::RelayClient::new(MockTransport {
        sent: Default::default(),
        inbox: Default::default(),
    });

    // subscribe + publish assign incrementing ids and emit the right frames.
    let sub_id = client.subscribe("topichex").unwrap();
    let pub_id = client.publish("topichex", "ENV", wc::TAG_SESSION_RESPONSE, 0).unwrap();
    assert_eq!((sub_id, pub_id), (1, 2));

    // A pre-seeded inbox tests poll + auto-ack deterministically.
    let mut inbox = std::collections::VecDeque::new();
    inbox.push_back(
        r#"{"id":9,"method":"irn_subscription","params":{"data":{"topic":"t","message":"m","tag":1108}}}"#.to_string(),
    );
    let mut client = wc::RelayClient::new(MockTransport { sent: Default::default(), inbox });
    let frame = client.poll().unwrap().unwrap();
    assert_eq!(frame, wc::RelayFrame::Subscription { ack_id: 9, topic: "t".into(), message: "m".into(), tag: 1108 });
    // The client auto-acked id 9.
    let t = client.into_transport();
    assert_eq!(t.sent.len(), 1);
    assert_eq!(t.sent[0], wc::build_ack(9).to_string());
}

#[test]
fn relay_client_over_real_websocket_loopback() {
    use std::net::{TcpListener, TcpStream};
    // A local WS server: accepts one connection, echoes the wallet's subscribe
    // as a fact, then pushes an irn_subscription and reads the ack.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        // Read the subscribe frame the client sends.
        let msg = ws.read().unwrap();
        let text = msg.into_text().unwrap();
        assert!(text.contains("irn_subscribe"), "got {text}");
        assert!(text.contains("mytopic"));
        // Push an inbound subscription event to the wallet.
        ws.send(tungstenite::Message::Text(
            r#"{"id":42,"method":"irn_subscription","params":{"data":{"topic":"mytopic","message":"CIPHER","tag":1108}}}"#.into(),
        ))
        .unwrap();
        // Read the wallet's ack.
        let ack = ws.read().unwrap().into_text().unwrap();
        assert!(ack.contains("\"id\":42"), "ack: {ack}");
        assert!(ack.contains("\"result\":true"));
    });

    let stream = TcpStream::connect(addr).unwrap();
    let (socket, _resp) = tungstenite::client(format!("ws://{addr}/"), stream).unwrap();
    let mut client = wc::RelayClient::new(wc::WsTransport::new(socket));

    client.subscribe("mytopic").unwrap();
    // Poll for the server's pushed subscription (real bytes over the socket).
    let frame = loop {
        if let Some(f) = client.poll().unwrap() {
            break f;
        }
    };
    assert_eq!(
        frame,
        wc::RelayFrame::Subscription { ack_id: 42, topic: "mytopic".into(), message: "CIPHER".into(), tag: 1108 }
    );
    server.join().unwrap();
}

#[test]
fn process_inbound_classifies_and_guards() {
    let sym: [u8; 32] = seq(0, 32).try_into().unwrap();
    let nonce: [u8; 12] = seq(60, 12).try_into().unwrap();

    // A wc_sessionRequest carrying personal_sign.
    let req = br#"{"id":11,"jsonrpc":"2.0","method":"wc_sessionRequest","params":{"request":{"method":"personal_sign","params":["0xdeadbeef","0xacct"]},"chainId":"eip155:1"}}"#;
    let env = wc::seal_type0_with_nonce(&sym, &nonce, req);
    let got = wc::process_inbound(&sym, None, true, &env).unwrap();
    assert_eq!(
        got,
        wc::WcInbound::Request {
            id: 11,
            method: "personal_sign".into(),
            chain_id: "eip155:1".into(),
            params: serde_json::json!(["0xdeadbeef", "0xacct"]),
        }
    );

    // wc_sessionDelete and a reply classify correctly.
    let del = wc::seal_type0_with_nonce(&sym, &nonce, br#"{"id":12,"method":"wc_sessionDelete","params":{}}"#);
    assert_eq!(wc::process_inbound(&sym, None, true, &del).unwrap(), wc::WcInbound::Delete { id: 12 });
    let reply = wc::seal_type0_with_nonce(&sym, &nonce, br#"{"id":13,"jsonrpc":"2.0","result":true}"#);
    assert_eq!(
        wc::process_inbound(&sym, None, true, &reply).unwrap(),
        wc::WcInbound::Response { id: 13, error: None }
    );

    // Envelope type-confusion guard: an active session (self_priv withheld)
    // must reject a Type-1 (asymmetric) envelope.
    let recipient_priv: [u8; 32] = seq(1, 32).try_into().unwrap();
    let recipient_pub = wc::x25519_public(&recipient_priv);
    let sender_priv: [u8; 32] = seq(200, 32).try_into().unwrap();
    let (type1, _) = wc::seal_type1_with_nonce(&recipient_pub, &sender_priv, &nonce, req).unwrap();
    // Active: no private key -> rejected.
    assert!(wc::process_inbound(&sym, Some(&recipient_priv), true, &type1).is_err());
    // Pre-settle: private key supplied -> opens (it's a propose-time path).
    assert!(wc::process_inbound(&sym, Some(&recipient_priv), false, &type1).is_ok());
}

#[test]
fn jsonrpc_response_builders() {
    assert_eq!(
        wc::build_jsonrpc_result(5, serde_json::json!("0xsig")),
        serde_json::json!({"id":5,"jsonrpc":"2.0","result":"0xsig"})
    );
    assert_eq!(
        wc::build_jsonrpc_error(6, 5000, "user rejected"),
        serde_json::json!({"id":6,"jsonrpc":"2.0","error":{"code":5000,"message":"user rejected"}})
    );
}

#[test]
fn relay_message_builders() {
    // irn_subscribe.
    let sub = wc::build_subscribe(1, "topichex");
    assert_eq!(sub["method"], "irn_subscribe");
    assert_eq!(sub["jsonrpc"], "2.0");
    assert_eq!(sub["params"]["topic"], "topichex");

    // irn_publish: default TTL, prompt=true for sessionRequest.
    let pub_req = wc::build_publish(2, "t", "envelopeb64", wc::TAG_SESSION_REQUEST, 0);
    assert_eq!(pub_req["method"], "irn_publish");
    assert_eq!(pub_req["params"]["ttl"], wc::IRN_DEFAULT_TTL);
    assert_eq!(pub_req["params"]["tag"], wc::TAG_SESSION_REQUEST);
    assert_eq!(pub_req["params"]["prompt"], true);
    // A settle publish does not prompt, and honors an explicit ttl.
    let settle = wc::build_publish(3, "t", "e", wc::TAG_SESSION_SETTLE, 60);
    assert_eq!(settle["params"]["prompt"], false);
    assert_eq!(settle["params"]["ttl"], 60);

    // ack shape.
    let ack = wc::build_ack(42);
    assert_eq!(ack, serde_json::json!({"id":42,"jsonrpc":"2.0","result":true}));
}

#[test]
fn parse_relay_frames() {
    // A relay reply.
    let resp = wc::parse_relay_frame(br#"{"id":7,"jsonrpc":"2.0","result":"subid"}"#).unwrap();
    assert_eq!(resp, wc::RelayFrame::Response { id: 7, error: None });
    // An error reply.
    let err = wc::parse_relay_frame(br#"{"id":8,"error":{"code":-1,"message":"boom"}}"#).unwrap();
    assert_eq!(err, wc::RelayFrame::Response { id: 8, error: Some("boom".into()) });
    // An inbound subscription.
    let note = wc::parse_relay_frame(
        br#"{"id":9,"method":"irn_subscription","params":{"id":"sub","data":{"topic":"abc","message":"ENV","tag":1108}}}"#,
    )
    .unwrap();
    assert_eq!(
        note,
        wc::RelayFrame::Subscription { ack_id: 9, topic: "abc".into(), message: "ENV".into(), tag: 1108 }
    );
}

#[test]
fn end_to_end_frame_to_plaintext() {
    // A dapp seals a request to the pairing symKey and the relay wraps it in an
    // irn_subscription frame; the wallet parses the frame and decrypts it.
    let sym: [u8; 32] = seq(0, 32).try_into().unwrap();
    let nonce: [u8; 12] = seq(50, 12).try_into().unwrap();
    let payload = br#"{"id":1,"jsonrpc":"2.0","method":"personal_sign","params":[]}"#;
    let envelope = wc::seal_type0_with_nonce(&sym, &nonce, payload);
    let topic = wc::derive_topic(&sym);

    let frame = format!(
        r#"{{"id":5,"method":"irn_subscription","params":{{"id":"s","data":{{"topic":"{topic}","message":"{envelope}","tag":1108}}}}}}"#
    );
    let parsed = wc::parse_relay_frame(frame.as_bytes()).unwrap();
    match parsed {
        wc::RelayFrame::Subscription { ack_id, message, tag, .. } => {
            assert_eq!(ack_id, 5);
            assert_eq!(tag, wc::TAG_SESSION_REQUEST);
            let (pt, _) = wc::open_envelope(Some(&sym), None, &message).unwrap();
            assert_eq!(pt, payload);
        }
        other => panic!("expected subscription, got {other:?}"),
    }
}

#[test]
fn build_namespaces_filters_and_intersects() {
    let proposal = serde_json::json!({
        "requiredNamespaces": {
            "eip155": {
                "chains": ["eip155:1", "eip155:137"],
                "methods": ["eth_sendTransaction", "personal_sign", "eth_secretMethod"],
                "events": ["chainChanged", "accountsChanged"]
            }
        },
        "optionalNamespaces": {
            "solana": {
                "chains": ["solana:mainnet"],
                "methods": ["solana_signTransaction"],
                "events": []
            }
        }
    });
    let accounts = vec![
        "eip155:1:0xabc".to_string(),
        "eip155:137:0xabc".to_string(),
        "solana:mainnet:SoLaddr".to_string(),
    ];
    // Wallet allows a subset of methods; empty events allow-list echoes all.
    let methods = vec!["eth_sendTransaction".to_string(), "personal_sign".to_string(), "solana_signTransaction".to_string()];
    let events: Vec<String> = vec![];

    let ns = libwallet::walletconnect::build_namespaces(&proposal, &accounts, &methods, &events);

    // eip155: accounts filtered to eip155:*, methods intersected (secretMethod
    // dropped), events echoed (empty allow-list).
    let eip = &ns["eip155"];
    assert_eq!(eip["accounts"], serde_json::json!(["eip155:1:0xabc", "eip155:137:0xabc"]));
    assert_eq!(eip["methods"], serde_json::json!(["eth_sendTransaction", "personal_sign"]));
    assert_eq!(eip["events"], serde_json::json!(["chainChanged", "accountsChanged"]));
    assert_eq!(eip["chains"], serde_json::json!(["eip155:1", "eip155:137"]));

    // solana from optionalNamespaces: only its account, its method.
    let sol = &ns["solana"];
    assert_eq!(sol["accounts"], serde_json::json!(["solana:mainnet:SoLaddr"]));
    assert_eq!(sol["methods"], serde_json::json!(["solana_signTransaction"]));
}

/// G12: refused methods (eth_sign, eth_decrypt, …) are never advertised, and
/// with no host allow-list the session offers only what Web3:request
/// implements instead of echoing the dApp's list.
#[test]
fn build_namespaces_never_advertises_refused_methods() {
    let proposal = serde_json::json!({
        "requiredNamespaces": {
            "eip155": {
                "chains": ["eip155:1"],
                "methods": [
                    "eth_sendTransaction", "personal_sign", "eth_sign", "eth_signTransaction",
                    "eth_signTypedData", "eth_signTypedData_v4", "eth_decrypt", "eth_getEncryptionPublicKey",
                    "personal_unlockAccount", "wallet_watchAsset", "eth_coinbase"
                ],
                "events": ["chainChanged", "accountsChanged"]
            }
        }
    });
    let accounts = vec!["eip155:1:0xabc".to_string()];
    let ns = libwallet::walletconnect::build_namespaces(&proposal, &accounts, &[], &[]);
    assert_eq!(
        ns["eip155"]["methods"],
        serde_json::json!(["eth_sendTransaction", "personal_sign", "eth_signTypedData", "eth_signTypedData_v4"])
    );
    // An explicit allow-list cannot re-enable a refused method; other host
    // choices are kept.
    let allow: Vec<String> =
        ["eth_sign", "eth_decrypt", "personal_sign", "wallet_watchAsset"].iter().map(|s| s.to_string()).collect();
    let ns = libwallet::walletconnect::build_namespaces(&proposal, &accounts, &allow, &[]);
    assert_eq!(ns["eip155"]["methods"], serde_json::json!(["personal_sign", "wallet_watchAsset"]));
    assert!(libwallet::walletconnect::is_refused_method("ETH_SIGN"));
    assert!(!libwallet::walletconnect::is_refused_method("personal_sign"));
}

#[test]
fn parse_pairing_uri_validates() {
    let sym: [u8; 32] = seq(0, 32).try_into().unwrap();
    let topic = wc::derive_topic(&sym);
    let sym_hex: String = sym.iter().map(|b| format!("{b:02x}")).collect();
    let uri = format!("wc:{topic}@2?relay-protocol=irn&symKey={sym_hex}");

    let p = wc::parse_pairing_uri(&uri).unwrap();
    assert_eq!(p.topic, topic);
    assert_eq!(p.version, "2");
    assert_eq!(p.protocol, "irn");
    assert_eq!(p.sym_key, sym);

    // Rejections: wrong scheme, v1, topic/symKey mismatch, missing symKey.
    assert!(wc::parse_pairing_uri("https://example.com").is_err());
    assert!(wc::parse_pairing_uri(&format!("wc:{topic}@1?symKey={sym_hex}")).is_err());
    assert!(wc::parse_pairing_uri(&format!("wc:deadbeef@2?symKey={sym_hex}")).is_err());
    assert!(wc::parse_pairing_uri(&format!("wc:{topic}@2?relay-protocol=irn")).is_err());
}

/// Audit F1: a small-order peer point makes X25519 return all-zero for ANY
/// private key, so the HKDF'd envelope key would be a public constant. Such
/// points must be rejected rather than keyed on.
#[test]
fn small_order_peer_points_are_rejected() {
    let wallet_priv: [u8; 32] = seq(1, 32).try_into().unwrap();
    let nonce: [u8; 12] = seq(7, 12).try_into().unwrap();

    // The canonical small-order encodings: 0, 1, and the two order-8 points.
    let mut one = [0u8; 32];
    one[0] = 1;
    let order8_a: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
        0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ];
    let order8_b: [u8; 32] = [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
        0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ];
    for low in [[0u8; 32], one, order8_a, order8_b] {
        assert!(wc::derive_sym_key(&wallet_priv, &low).is_err(), "accepted low-order point {low:02x?}");
        assert!(wc::seal_type1_with_nonce(&low, &wallet_priv, &nonce, b"x").is_err());
    }

    // The attack: a Type-1 envelope whose senderPub is the zero point, sealed
    // under the constant HKDF(0^32) key anyone can compute. It authenticated
    // before the fix; it must now be refused before any decryption happens.
    let mut forged_key = [0u8; 32];
    purecrypto::kdf::hkdf::<purecrypto::hash::Sha256>(&[], &[0u8; 32], &[], &mut forged_key);
    let aead = purecrypto::cipher::ChaCha20Poly1305::new(&forged_key);
    let mut ct = br#"{"id":1,"jsonrpc":"2.0","method":"wc_sessionPropose","params":{}}"#.to_vec();
    let tag = aead.encrypt(&nonce, &[], &mut ct);
    let mut raw = vec![0x01];
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&ct);
    raw.extend_from_slice(&tag);
    let forged = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
    let err = wc::open_envelope(None, Some(&wallet_priv), &forged).unwrap_err();
    assert!(format!("{err}").contains("small-order"), "got: {err}");
}

/// Audit F4: a session request is checked against the approved namespaces.
#[test]
fn request_violation_enforces_approved_namespaces() {
    let ns = r#"{"eip155":{"accounts":["eip155:1:0xabc","eip155:137:0xabc"],"methods":["personal_sign"],"events":[],"chains":["eip155:1"]}}"#;
    // Approved chain (via `chains`, or via an approved account) + method.
    assert_eq!(wc::request_violation(ns, "eip155:1", "personal_sign"), None);
    assert_eq!(wc::request_violation(ns, "eip155:137", "personal_sign"), None);
    // Chain not approved: other chain, other namespace, a prefix look-alike, none.
    let bad_chain = Some((wc::ERR_UNSUPPORTED_CHAINS, "Unsupported chains"));
    assert_eq!(wc::request_violation(ns, "eip155:56", "personal_sign"), bad_chain);
    assert_eq!(wc::request_violation(ns, "solana:mainnet", "personal_sign"), bad_chain);
    assert_eq!(wc::request_violation(ns, "eip155:13", "personal_sign"), bad_chain);
    assert_eq!(wc::request_violation(ns, "", "personal_sign"), bad_chain);
    // A bare namespace or a half-empty CAIP-2 id is not a chain: it must not
    // match the namespace key and skip the chain check.
    for not_caip2 in ["eip155", "eip155:", ":1", ":"] {
        assert_eq!(wc::request_violation(ns, not_caip2, "personal_sign"), bad_chain, "{not_caip2:?}");
    }
    // Method not approved.
    assert_eq!(
        wc::request_violation(ns, "eip155:1", "eth_sendTransaction"),
        Some((wc::ERR_UNSUPPORTED_METHODS, "Unsupported methods"))
    );
    // A namespace keyed by the CAIP-2 chain itself.
    let keyed = r#"{"eip155:1":{"accounts":["eip155:1:0xabc"],"methods":["personal_sign"],"events":[]}}"#;
    assert_eq!(wc::request_violation(keyed, "eip155:1", "personal_sign"), None);
    assert_eq!(wc::request_violation(keyed, "eip155:137", "personal_sign"), bad_chain);
    // Legacy rows (nothing recorded / unparseable) are not enforced.
    for legacy in ["", "{}", "null", "not json", "[]"] {
        assert_eq!(wc::request_violation(legacy, "eip155:56", "eth_sendTransaction"), None, "{legacy:?}");
    }
}

/// The account a request acts as must be one the session approved on that chain.
#[test]
fn request_account_violation_enforces_approved_accounts() {
    use serde_json::json;
    let ns = r#"{"eip155":{"accounts":["eip155:1:0xAbC","eip155:137:0xdef"],"methods":[],"events":[]},"solana":{"accounts":["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:So1Key"],"methods":[],"events":[]}}"#;
    let bad = Some((wc::ERR_UNSUPPORTED_ACCOUNTS, "Unsupported accounts"));
    let v = |chain: &str, method: &str, params: serde_json::Value| wc::request_account_violation(ns, chain, method, &params);

    // Approved account on its chain (EVM casing ignored).
    assert_eq!(v("eip155:1", "personal_sign", json!(["0x00", "0xabc"])), None);
    assert_eq!(v("eip155:1", "eth_sendTransaction", json!([{ "from": "0xABC" }])), None);
    assert_eq!(v("eip155:1", "eth_signTypedData_v4", json!(["0xabc", "{}"])), None);
    // Another account, an account approved only on another chain, or none at all.
    assert_eq!(v("eip155:1", "personal_sign", json!(["0x00", "0xdef"])), bad);
    assert_eq!(v("eip155:1", "eth_sendTransaction", json!([{ "from": "0xdef" }])), bad);
    assert_eq!(v("eip155:1", "eth_sendTransaction", json!([{ "to": "0xdef" }])), bad);
    assert_eq!(v("eip155:1", "eth_sign", json!(["0xabcd", "0x00"])), bad);
    assert_eq!(v("eip155:1", "eth_signTypedData", json!([])), bad);
    // Methods that name no account are not affected.
    assert_eq!(v("eip155:1", "wallet_switchEthereumChain", json!([{ "chainId": "0x1" }])), None);
    // Solana: an optional pubkey, checked exactly when present.
    let sol = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    assert_eq!(v(sol, "solana_signMessage", json!({ "message": "x", "pubkey": "So1Key" })), None);
    assert_eq!(v(sol, "solana_signMessage", json!({ "message": "x", "pubkey": "so1key" })), bad);
    assert_eq!(v(sol, "solana_signTransaction", json!({ "transaction": "x" })), None);
    // Legacy rows / entries without an accounts list are not enforced.
    for legacy in ["", "{}", "not json", r#"{"eip155":{"methods":[]}}"#] {
        assert_eq!(wc::request_account_violation(legacy, "eip155:1", "personal_sign", &json!(["0x", "0xdef"])), None, "{legacy:?}");
    }
}

// ── Relay client auth (did-jwt) and relay URLs ──────────────────────────────

/// The did-jwt test vector of the WalletConnect specs ("Crypto
/// Authentication", docs/specs/clients/core/crypto/crypto-authentication.md):
/// a fixed Ed25519 seed, sub, aud and iat give this exact token. Ed25519
/// signatures are deterministic, so the whole string must match byte for byte.
#[test]
fn relay_jwt_matches_walletconnect_spec_vector() {
    let seed: [u8; 32] = hex32("58e0254c211b858ef7896b00e3f36beeb13d568d47c6031c4218b87718061295");
    let key = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(seed);
    assert_eq!(
        wc::hex_lower(&key.public_key().to_bytes()),
        "884ab67f787b69e534bfdba8d5beb4e719700e90ac06317ed177d49e5a33be5a"
    );
    assert_eq!(wc::relay_client_id(&key), "did:key:z6MkodHZwneVRShtaLf8JKYkxpDGp1vGZnpGmdBpX8M2exxH");
    let jwt = wc::sign_relay_jwt(
        &key,
        "c479fe5dc464e771e78b193d239a65b58d278cad1c34bfb0b5716e5bb514928e",
        "wss://relay.walletconnect.com",
        1656910097,
        86400,
    );
    assert_eq!(
        jwt,
        "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtvZEhad25lVlJTaHRhTGY4SktZa3hwREdwMXZHWm5wR21kQnBYOE0yZXh4SCIsInN1YiI6ImM0NzlmZTVkYzQ2NGU3NzFlNzhiMTkzZDIzOWE2NWI1OGQyNzhjYWQxYzM0YmZiMGI1NzE2ZTViYjUxNDkyOGUiLCJhdWQiOiJ3c3M6Ly9yZWxheS53YWxsZXRjb25uZWN0LmNvbSIsImlhdCI6MTY1NjkxMDA5NywiZXhwIjoxNjU2OTk2NDk3fQ.bAKl1swvwqqV_FgwvD4Bx3Yp987B9gTpZctyBviA-EkAuWc8iI8SyokOjkv9GJESgid4U8Tf2foCgrQp2qrxBA"
    );
}

fn hex32(s: &str) -> [u8; 32] {
    (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>().try_into().unwrap()
}

fn b64url(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
}

/// Decode and verify a relay JWT the way the relay does: the signature over
/// `header.payload` must verify under the key named by `iss` (`did:key`).
fn verify_relay_jwt(jwt: &str) -> serde_json::Value {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "jwt: {jwt}");
    let header: serde_json::Value = serde_json::from_slice(&b64url(parts[0])).unwrap();
    assert_eq!(header, serde_json::json!({ "alg": "EdDSA", "typ": "JWT" }));
    let claims: serde_json::Value = serde_json::from_slice(&b64url(parts[1])).unwrap();
    let iss = claims["iss"].as_str().unwrap();
    let mc = bs58::decode(iss.strip_prefix("did:key:z").expect("did:key multibase z")).into_vec().unwrap();
    assert_eq!(&mc[..2], &[0xed, 0x01], "ed25519 multicodec");
    let pk = purecrypto::ec::ed25519::Ed25519PublicKey::from_bytes(mc[2..].try_into().unwrap());
    let sig = purecrypto::ec::ed25519::Ed25519Signature::from_bytes(b64url(parts[2]).try_into().unwrap());
    pk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).expect("jwt signature verifies under iss");
    claims
}

/// The query value of `key` in `url` (no percent-decoding needed for the
/// URL-safe values used here).
fn query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    url.split_once('?')?.1.split('&').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

#[test]
fn relay_url_parsing() {
    let ep = wc::parse_relay_url("wss://relay.walletconnect.org").unwrap();
    assert!(ep.tls);
    assert_eq!((ep.host.as_str(), ep.port), ("relay.walletconnect.org", 443));
    assert_eq!(ep.audience(), "wss://relay.walletconnect.org");
    assert_eq!(ep.url(), "wss://relay.walletconnect.org/");

    let ep = wc::parse_relay_url("ws://127.0.0.1:5555/relay?x=1#frag").unwrap();
    assert!(!ep.tls);
    assert_eq!((ep.host.as_str(), ep.port), ("127.0.0.1", 5555));
    assert_eq!(ep.audience(), "ws://127.0.0.1:5555");
    assert_eq!(ep.url(), "ws://127.0.0.1:5555/relay?x=1");

    let ep = wc::parse_relay_url("wss://[::1]:8443?a=b").unwrap();
    assert_eq!((ep.host.as_str(), ep.port), ("::1", 8443));
    assert_eq!(ep.url(), "wss://[::1]:8443/?a=b");

    for bad in [
        "https://relay.walletconnect.org",
        "relay.walletconnect.org",
        "wss://",
        "wss://user:pw@relay.walletconnect.org",
        "wss://relay.walletconnect.org:0",
        "wss://relay.walletconnect.org:99999",
        "wss://[::1",
        "wss://host/pa th",
    ] {
        assert!(wc::parse_relay_url(bad).is_err(), "{bad} should be refused");
    }
}

#[test]
fn authenticated_relay_url_carries_project_id_and_a_valid_jwt() {
    let key = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes([7u8; 32]);
    let url = wc::authenticated_relay_url("wss://relay.walletconnect.org", "0123456789abcdef0123456789abcdef", &key).unwrap();
    assert!(url.starts_with("wss://relay.walletconnect.org/?projectId=0123456789abcdef0123456789abcdef&auth="), "{url}");
    let claims = verify_relay_jwt(query_param(&url, "auth").unwrap());
    assert_eq!(claims["iss"], wc::relay_client_id(&key));
    assert_eq!(claims["aud"], "wss://relay.walletconnect.org");
    let (iat, exp) = (claims["iat"].as_i64().unwrap(), claims["exp"].as_i64().unwrap());
    assert_eq!(exp - iat, wc::RELAY_AUTH_TTL_SECS);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!((iat - now).abs() < 60, "iat is now");
    let sub = claims["sub"].as_str().unwrap();
    assert_eq!(sub.len(), 64, "32-byte hex nonce");
    // A fresh nonce per connection.
    let again = wc::authenticated_relay_url("wss://relay.walletconnect.org", "p1", &key).unwrap();
    assert_ne!(verify_relay_jwt(query_param(&again, "auth").unwrap())["sub"], sub);

    // An existing query is kept; the audience never includes path or query.
    let url = wc::authenticated_relay_url("ws://127.0.0.1:9/r?x=1", "p1", &key).unwrap();
    assert!(url.starts_with("ws://127.0.0.1:9/r?x=1&projectId=p1&auth="), "{url}");
    assert_eq!(verify_relay_jwt(query_param(&url, "auth").unwrap())["aud"], "ws://127.0.0.1:9");

    // Refused: bad project ids, and a URL that already carries the auth params.
    for pid in ["", "a b", "x&auth=y", "p?", &"a".repeat(129)] {
        assert!(wc::authenticated_relay_url("wss://r.example", pid, &key).is_err(), "{pid:?}");
    }
    assert!(wc::authenticated_relay_url("wss://r.example/?projectId=x", "p1", &key).is_err());
    assert!(wc::authenticated_relay_url("wss://r.example/?auth=x", "p1", &key).is_err());
}

// ── Local TLS relay (wss://) ────────────────────────────────────────────────
//
// A test-only CA and a `localhost` leaf (P-256, SAN DNS:localhost only),
// generated once with OpenSSL, valid 2020–2120. The CA is trusted only by
// passing it to `connect_relay` as the root store: it is never in the default
// roots, which the "untrusted" test relies on.

const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBpTCCAUugAwIBAgIUeFMIy/79C5zZ1jfnzHrwuLEBwlAwCgYIKoZIzj0EAwIw
HzEdMBsGA1UEAwwUbGlid2FsbGV0LXdjLXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAw
WhgPMjEyMDAxMDEwMDAwMDBaMB8xHTAbBgNVBAMMFGxpYndhbGxldC13Yy10ZXN0
LWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENefz8zV10SMruhWP2muo/FC8
LZVXBiX2rDlQaowU8dG3yQr1YyXSdSWSDp4849sQTXfSBdFDgywXlNht7xx4xqNj
MGEwHQYDVR0OBBYEFF9ytB9Ka0bniKZtxOkPIP7Ma+6XMB8GA1UdIwQYMBaAFF9y
tB9Ka0bniKZtxOkPIP7Ma+6XMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgEGMAoGCCqGSM49BAMCA0gAMEUCIF2DxNnhtGY5GhmCJbi5aeD+RqAN/ozi4dBf
noeNgzRFAiEAsxN1EF6E3tQVtfnz/RqOx5lmYJRoIp7LV5tvX/AQY9Y=
-----END CERTIFICATE-----
";

const TEST_LEAF_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBrzCCAVWgAwIBAgICEAEwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUbGlid2Fs
bGV0LXdjLXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBa
MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BN0LgTbH0Wyt/p5R3raDY9vetNjGn+ypPCMD9G2mlVCrJq4vedC5yjzYGT6WAjcf
JkN79hrNT9MWv0ZMks42RX+jgYkwgYYwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAkG
A1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0G
A1UdDgQWBBSLQqWl6TNUEtCHdK76yiRtBSXAvjAfBgNVHSMEGDAWgBRfcrQfSmtG
54imbcTpDyD+zGvulzAKBggqhkjOPQQDAgNIADBFAiA/zSoirBkrMvNE7B5ln2yU
oqLmpY1dmjh+48PF92TPrwIhALIUuSHMn4WeG1p0FF6Hdk9EHi+KO4TTE1ot22hX
jhTE
-----END CERTIFICATE-----
";

const TEST_LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTMks8fhjAxmUtsHc
USJ4i+E+leA+sIYO2bMiB0Oq5+ehRANCAATdC4E2x9Fsrf6eUd62g2Pb3rTYxp/s
qTwjA/RtppVQqyauL3nQuco82Bk+lgI3HyZDe/YazU/TFr9GTJLONkV/
-----END PRIVATE KEY-----
";

fn pem_to_der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(body).unwrap()
}

fn test_roots() -> rsurl::tls::RootCertStore {
    let mut roots = rsurl::tls::RootCertStore::new();
    roots.add_pem(TEST_CA_PEM).unwrap();
    roots
}

/// A blocking server-side TLS stream over purecrypto's sans-I/O engine.
struct ServerTls {
    conn: purecrypto::tls::Connection,
    sock: std::net::TcpStream,
    plaintext: Vec<u8>,
}

impl ServerTls {
    fn accept(sock: std::net::TcpStream) -> std::io::Result<Self> {
        use purecrypto::tls::{Config, Connection, HandshakeStatus, SigningKey};
        use std::io::Read;
        let key = purecrypto::ec::BoxedEcdsaPrivateKey::from_pkcs8_pem(TEST_LEAF_KEY_PEM).unwrap();
        let cfg = Config::builder()
            .tls_only()
            .identity(vec![pem_to_der(TEST_LEAF_PEM)], SigningKey::Ecdsa(key))
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .build();
        let mut s = ServerTls { conn: Connection::server(&cfg).map_err(other)?, sock, plaintext: Vec::new() };
        let mut buf = [0u8; 16 * 1024];
        loop {
            s.flush_tls()?;
            match s.conn.handshake().map_err(other)? {
                HandshakeStatus::Complete => break,
                HandshakeStatus::WantWrite => continue,
                HandshakeStatus::WantRead => {
                    let n = s.sock.read(&mut buf)?;
                    if n == 0 {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                    s.feed(&buf[..n])?;
                }
            }
        }
        s.flush_tls()?;
        Ok(s)
    }

    fn feed(&mut self, mut wire: &[u8]) -> std::io::Result<()> {
        while !wire.is_empty() {
            let n = self.conn.feed(wire).map_err(other)?;
            if n == 0 {
                return Err(std::io::Error::other("server engine refused input"));
            }
            wire = &wire[n..];
        }
        Ok(())
    }

    fn flush_tls(&mut self) -> std::io::Result<()> {
        use std::io::Write;
        loop {
            let out = self.conn.pop().map_err(other)?;
            if out.is_empty() {
                return self.sock.flush();
            }
            self.sock.write_all(&out)?;
        }
    }
}

impl std::io::Read for ServerTls {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        let mut buf = [0u8; 16 * 1024];
        while self.plaintext.is_empty() {
            let app = self.conn.recv().map_err(other)?;
            if !app.is_empty() {
                self.plaintext = app;
                break;
            }
            let n = self.sock.read(&mut buf)?;
            if n == 0 {
                return Ok(0);
            }
            self.feed(&buf[..n])?;
            self.flush_tls()?;
        }
        let n = dst.len().min(self.plaintext.len());
        dst[..n].copy_from_slice(&self.plaintext[..n]);
        self.plaintext.drain(..n);
        Ok(n)
    }
}

impl std::io::Write for ServerTls {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.conn.send(data).map_err(other)?;
        self.flush_tls()?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_tls()
    }
}

fn other(e: purecrypto::tls::Error) -> std::io::Error {
    std::io::Error::other(format!("tls server: {e:?}"))
}

/// Accept one TLS connection on `listener`; `Err` when the client aborts the
/// handshake (an untrusted or mismatched certificate).
fn tls_accept(listener: &std::net::TcpListener) -> std::io::Result<ServerTls> {
    let (sock, _) = listener.accept()?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    ServerTls::accept(sock)
}

#[test]
fn wss_relay_over_local_tls_with_test_root() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes([9u8; 32]);
    let client_id = wc::relay_client_id(&key);
    let server = std::thread::spawn(move || {
        let tls = tls_accept(&listener).expect("TLS handshake");
        let mut seen_uri = String::new();
        let mut ws = tungstenite::accept_hdr(tls, |req: &tungstenite::handshake::server::Request, resp| {
            seen_uri = req.uri().to_string();
            Ok(resp)
        })
        .unwrap();
        let text = ws.read().unwrap().into_text().unwrap();
        assert!(text.contains("irn_subscribe") && text.contains("mytopic"), "got {text}");
        ws.send(tungstenite::Message::Text(
            r#"{"id":42,"method":"irn_subscription","params":{"data":{"topic":"mytopic","message":"CIPHER","tag":1108}}}"#.into(),
        ))
        .unwrap();
        let ack = ws.read().unwrap().into_text().unwrap();
        assert!(ack.contains("\"id\":42") && ack.contains("\"result\":true"), "ack: {ack}");
        seen_uri
    });

    let url = wc::authenticated_relay_url(&format!("wss://localhost:{port}"), "testproject", &key).unwrap();
    let transport = wc::connect_relay(&url, Some(test_roots())).expect("wss connect with the test root");
    let mut client = wc::RelayClient::new(transport);
    client.subscribe("mytopic").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let frame = loop {
        if let Some(f) = client.poll().unwrap() {
            break f;
        }
        assert!(std::time::Instant::now() < deadline, "no frame over TLS");
    };
    assert_eq!(
        frame,
        wc::RelayFrame::Subscription { ack_id: 42, topic: "mytopic".into(), message: "CIPHER".into(), tag: 1108 }
    );
    let uri = server.join().unwrap();
    // The relay saw the project id and an auth JWT issued by our client id,
    // with the relay URL as its audience.
    assert_eq!(query_param(&uri, "projectId"), Some("testproject"), "{uri}");
    let claims = verify_relay_jwt(query_param(&uri, "auth").expect("auth param"));
    assert_eq!(claims["iss"], client_id);
    assert_eq!(claims["aud"], format!("wss://localhost:{port}"));
}

#[test]
fn wss_relay_refuses_a_certificate_outside_the_trust_store() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || tls_accept(&listener).is_ok());
    // Default roots (the embedded Mozilla-derived set): the test CA is not in it.
    let err = wc::connect_relay(&format!("wss://localhost:{port}/"), None).err().expect("untrusted cert refused");
    assert!(err.to_string().contains("TLS"), "{err}");
    assert!(!server.join().unwrap(), "the handshake must not complete");
}

#[test]
fn wss_relay_refuses_a_certificate_for_another_host() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || tls_accept(&listener).is_ok());
    // Trusted chain, but the leaf names only DNS:localhost, not 127.0.0.1.
    let err = wc::connect_relay(&format!("wss://127.0.0.1:{port}/"), Some(test_roots()))
        .err()
        .expect("host mismatch refused");
    assert!(err.to_string().contains("TLS"), "{err}");
    let _ = server.join();
}

// ── Relay reconnection ──────────────────────────────────────────────────────

#[test]
fn reconnect_delay_is_jittered_exponential_and_capped() {
    use std::time::Duration;
    let s = Duration::from_secs;
    // Between half and all of base·2^(attempt-1).
    assert_eq!(wc::reconnect_delay(1, 0.0), Duration::from_millis(500));
    assert_eq!(wc::reconnect_delay(1, 1.0), s(1));
    assert_eq!(wc::reconnect_delay(2, 0.0), s(1));
    assert_eq!(wc::reconnect_delay(3, 1.0), s(4));
    assert_eq!(wc::reconnect_delay(4, 0.5), s(6));
    // Capped at a minute, however many attempts.
    for attempt in [7, 8, 30, u32::MAX] {
        assert_eq!(wc::reconnect_delay(attempt, 1.0), wc::RECONNECT_MAX_DELAY, "{attempt}");
        assert_eq!(wc::reconnect_delay(attempt, 0.0), wc::RECONNECT_MAX_DELAY / 2, "{attempt}");
    }
    // Out-of-range jitter is clamped, never a longer or negative wait.
    assert_eq!(wc::reconnect_delay(1, 7.0), s(1));
    assert_eq!(wc::reconnect_delay(1, -1.0), Duration::from_millis(500));
    assert_eq!(wc::reconnect_delay(1, f64::NAN), Duration::from_millis(500));
}

/// End to end through the FFI: `WalletConnect:start` against a local relay
/// that drops the wallet's connection server-side, first with a Close frame,
/// then by closing the socket without a closing handshake. Each time the
/// wallet dials again with a freshly signed auth token (same client id, new
/// `sub`), resubscribes the stored active session, and reports
/// `wc:connection` events. `stop()` while a reconnect is pending cancels it.
mod reconnect {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::time::{Duration, Instant};

    use libwallet::{
        EventCallback, LibwalletDestroy, LibwalletFree, LibwalletInit, LibwalletRequest, LibwalletSetEventCallback,
        ResponseCallback,
    };

    use super::{query_param, verify_relay_jwt};

    pub(super) extern "C" fn capture(resp: *const c_char, user_data: usize) {
        let json = unsafe { CStr::from_ptr(resp) }.to_str().unwrap().to_owned();
        LibwalletFree(resp as *mut c_char);
        let tx = unsafe { &*(user_data as *const Sender<String>) };
        let _ = tx.send(json);
    }

    pub(super) fn request(h: usize, body: &str) -> serde_json::Value {
        let (tx, rx) = channel::<String>();
        let ud = Box::into_raw(Box::new(tx));
        let req = CString::new(body).unwrap();
        LibwalletRequest(h, req.as_ptr(), Some(capture as ResponseCallback), ud as usize);
        let json = rx.recv_timeout(Duration::from_secs(30)).expect("callback fired");
        drop(unsafe { Box::from_raw(ud) });
        serde_json::from_str(&json).unwrap()
    }

    /// What the test relay saw.
    #[derive(Debug)]
    enum Seen {
        /// Connection `n` (1-based) upgraded on this URI.
        Connect(usize, String),
        /// A text frame on connection `n`.
        Frame(usize, String),
    }

    /// How the relay treats connection `n` once it has seen the first
    /// subscribe on it.
    fn drop_mode(n: usize) -> Option<&'static str> {
        match n {
            1 => Some("close-frame"),
            2 => Some("reset"),
            3 => Some("close-frame"),
            _ => None,
        }
    }

    fn test_relay() -> (String, Receiver<Seen>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (i, stream) in listener.incoming().flatten().enumerate() {
                let n = i + 1;
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let tx2 = tx.clone();
                    let ws = tungstenite::accept_hdr(stream, move |req: &tungstenite::handshake::server::Request, resp| {
                        let _ = tx2.send(Seen::Connect(n, req.uri().to_string()));
                        Ok(resp)
                    });
                    let Ok(mut ws) = ws else { return };
                    while let Ok(msg) = ws.read() {
                        let Ok(text) = msg.into_text() else { continue };
                        let subscribe = text.contains("irn_subscribe");
                        let _ = tx.send(Seen::Frame(n, text.to_string()));
                        if !subscribe {
                            continue;
                        }
                        match drop_mode(n) {
                            Some("close-frame") => {
                                let _ = ws.close(None);
                                while ws.read().is_ok() {}
                                return;
                            }
                            // Drop the socket without a closing handshake.
                            Some(_) => return,
                            None => {}
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}"), rx)
    }

    pub(super) extern "C" fn capture_event(json: *const c_char, user_data: usize) {
        let s = unsafe { CStr::from_ptr(json) }.to_str().unwrap().to_owned();
        LibwalletFree(json as *mut c_char);
        let tx = unsafe { &*(user_data as *const Sender<String>) };
        let _ = tx.send(s);
    }

    /// The next `wc:connection` event's data.
    pub(super) fn next_connection_event(erx: &Receiver<String>) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let ev = erx.recv_timeout(Duration::from_secs(15)).expect("a wc:connection event");
            let v: serde_json::Value = serde_json::from_str(&ev).unwrap();
            if v["event"] == "wc:connection" {
                return v["data"].clone();
            }
        }
        panic!("no wc:connection event");
    }

    /// The next connection's URI and its first subscribe frame.
    fn next_connection(seen: &Receiver<Seen>, want: usize) -> (String, String) {
        let uri = match seen.recv_timeout(Duration::from_secs(15)).expect("a connection") {
            Seen::Connect(n, uri) => {
                assert_eq!(n, want);
                uri
            }
            other => panic!("expected connection {want}, got {other:?}"),
        };
        loop {
            match seen.recv_timeout(Duration::from_secs(15)).expect("a subscribe frame") {
                Seen::Frame(n, text) if n == want && text.contains("irn_subscribe") => return (uri, text),
                Seen::Frame(..) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn relay_drop_reconnects_with_fresh_auth_and_resubscribes() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "libwallet-wc-reconnect-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // A stored active session, as left by an earlier run.
        let topic = "ab".repeat(32);
        {
            let env = libwallet::Env::init(dir.to_str().unwrap()).unwrap();
            libwallet::models::wc_session::init(&env).unwrap();
            let far = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
            libwallet::models::wc_session::create_active(&env, &topic, "p", "", "", "", "", "", "{}", &far).unwrap();
        }

        let c_dir = CString::new(dir.to_str().unwrap()).unwrap();
        let h = LibwalletInit(c_dir.as_ptr());
        assert!(h > 0);
        let (etx, erx) = channel::<String>();
        let eud = Box::into_raw(Box::new(etx));
        LibwalletSetEventCallback(h, Some(capture_event as EventCallback), eud as usize);

        let (relay, seen) = test_relay();
        let started = request(
            h,
            &format!(r#"{{"path":"WalletConnect:start","params":{{"RelayUrl":"{relay}","ProjectId":"proj1"}}}}"#),
        );
        assert_eq!(started["result"], "success", "{started}");
        let client_id = started["data"]["clientId"].as_str().unwrap().to_owned();
        assert_eq!(next_connection_event(&erx), serde_json::json!({ "state": "connected", "attempt": 0 }));

        let mut subs = Vec::new();
        for (conn, attempt) in [(1, None), (2, Some(1)), (3, Some(2))] {
            if let Some(attempt) = attempt {
                // The relay dropped the previous connection: backoff, then a new one.
                let ev = next_connection_event(&erx);
                assert_eq!(ev["state"], "reconnecting", "{ev}");
                assert_eq!(ev["attempt"], attempt, "{ev}");
                let full = 1000u64 << (attempt - 1);
                let delay = ev["delayMs"].as_u64().unwrap();
                assert!((full / 2..=full).contains(&delay), "attempt {attempt}: {delay} ms");
            }
            let (uri, sub) = next_connection(&seen, conn);
            // The auth runs again: same client id, a new token.
            assert!(uri.contains("projectId=proj1&auth="), "{uri}");
            let claims = verify_relay_jwt(query_param(&uri, "auth").unwrap());
            assert_eq!(claims["iss"], client_id.as_str());
            let now = chrono::Utc::now().timestamp();
            assert!(claims["exp"].as_i64().unwrap() > now && (claims["iat"].as_i64().unwrap() - now).abs() < 60);
            subs.push(claims["sub"].as_str().unwrap().to_owned());
            // The stored session is subscribed on every connection.
            assert!(sub.contains(&topic), "connection {conn}: {sub}");
            if let Some(attempt) = attempt {
                // The connection stays up only briefly in this test, so the
                // attempt count carries on rather than restarting.
                assert_eq!(next_connection_event(&erx), serde_json::json!({ "state": "connected", "attempt": attempt }));
            }
        }
        subs.dedup();
        assert_eq!(subs.len(), 3, "a fresh sub per connection");

        // Connection 3 is dropped too; stop while the reconnect waits.
        let ev = next_connection_event(&erx);
        assert_eq!(ev["state"], "reconnecting", "{ev}");
        assert_eq!(ev["attempt"], 3, "{ev}");
        let t = Instant::now();
        let stopped = request(h, r#"{"path":"WalletConnect:stop"}"#);
        assert_eq!(stopped["result"], "success", "{stopped}");
        assert!(t.elapsed() < Duration::from_secs(1), "stop waited out the backoff: {:?}", t.elapsed());
        assert_eq!(next_connection_event(&erx), serde_json::json!({ "state": "stopped", "attempt": 0 }));
        // No further dial, even past the longest delay attempt 3 could draw.
        std::thread::sleep(Duration::from_millis(4500));
        while let Ok(s) = seen.try_recv() {
            assert!(!matches!(s, Seen::Connect(..)), "dialled after stop: {s:?}");
        }

        LibwalletDestroy(h);
        drop(unsafe { Box::from_raw(eud) });
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ── Keepalive and idle detection ────────────────────────────────────────────

/// A transport whose inbound clock the test sets, counting the pings sent.
#[derive(Default)]
struct PingCounter {
    pings: usize,
    heard: Option<std::time::Instant>,
    tracks: bool,
}
impl wc::RelayTransport for PingCounter {
    fn send_text(&mut self, _text: &str) -> libwallet::Result<()> {
        Ok(())
    }
    fn recv_text(&mut self) -> libwallet::Result<Option<String>> {
        Ok(None)
    }
    fn send_ping(&mut self) -> libwallet::Result<()> {
        self.pings += 1;
        Ok(())
    }
    fn last_inbound(&self) -> Option<std::time::Instant> {
        self.heard
    }
    fn tracks_inbound(&self) -> bool {
        self.tracks
    }
}

#[test]
fn keepalive_config_defaults_and_bounds() {
    use std::time::Duration;
    let d = wc::KeepaliveConfig::default();
    assert_eq!((d.interval, d.timeout), (Duration::from_secs(30), Duration::from_secs(60)));
    assert!(d.enabled());
    let c = wc::KeepaliveConfig::new(Duration::from_secs(10), Some(Duration::from_secs(25)));
    assert_eq!(c.timeout, Duration::from_secs(25));
    // A timeout not above the interval would fire before a pong could come back.
    let c = wc::KeepaliveConfig::new(Duration::from_secs(10), Some(Duration::from_secs(10)));
    assert_eq!(c.timeout, Duration::from_secs(20));
    assert!(!wc::KeepaliveConfig::new(Duration::ZERO, None).enabled());
    assert!(!wc::KeepaliveConfig::disabled().enabled());
}

#[test]
fn keepalive_pings_on_schedule_and_drops_a_silent_connection() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    let cfg = wc::KeepaliveConfig::new(ms(1000), Some(ms(2000)));
    let t0 = std::time::Instant::now();
    let mut c = wc::RelayClient::new(PingCounter { tracks: true, ..Default::default() });
    assert!(!c.keepalive(&cfg, t0));
    assert!(!c.keepalive(&cfg, t0 + ms(999)));
    assert!(!c.keepalive(&cfg, t0 + ms(1000))); // first ping
    // The pong (any inbound frame) restarts the silence clock.
    let mut t = c.into_transport();
    assert_eq!(t.pings, 1);
    t.heard = Some(t0 + ms(1500));
    let mut c = wc::RelayClient::new(t);
    // A new client is a new connection: its clock starts at its first tick.
    assert!(!c.keepalive(&cfg, t0 + ms(1000)));
    assert!(!c.keepalive(&cfg, t0 + ms(2000))); // ping
    assert!(!c.keepalive(&cfg, t0 + ms(3499)), "1999 ms since the pong"); // ping
    assert!(!c.is_closed());
    assert!(c.keepalive(&cfg, t0 + ms(3500)), "2 s without anything");
    assert!(c.is_closed() && c.idle_timed_out());
    // A dropped connection is not used again.
    assert!(c.subscribe("t").is_err());
    assert!(c.publish("t", "m", 1, 0).is_err());
    assert!(c.poll().is_err());
    assert!(c.keepalive(&cfg, t0 + ms(9000)));
    assert_eq!(c.into_transport().pings, 3);
}

#[test]
fn keepalive_disabled_or_untracked_never_drops() {
    use std::time::Duration;
    let t0 = std::time::Instant::now();
    let mut c = wc::RelayClient::new(PingCounter { tracks: true, ..Default::default() });
    for s in 0..100 {
        assert!(!c.keepalive(&wc::KeepaliveConfig::disabled(), t0 + Duration::from_secs(s)));
    }
    assert_eq!(c.into_transport().pings, 0);
    // A transport that cannot tell when it last heard anything still gets
    // its pings, but is never declared silent.
    let cfg = wc::KeepaliveConfig::new(Duration::from_secs(1), None);
    let mut c = wc::RelayClient::new(PingCounter::default());
    for s in 0..100 {
        assert!(!c.keepalive(&cfg, t0 + Duration::from_secs(s)));
    }
    assert_eq!(c.into_transport().pings, 99);
}

/// The relay's own pings are answered, and the pong leaves at once (not only
/// on the wallet's next read). Pings and pongs count as inbound traffic.
#[test]
fn relay_pings_are_answered_and_count_as_traffic() {
    use wc::RelayTransport;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        ws.send(tungstenite::Message::Ping(b"relay-1".to_vec().into())).unwrap();
        // Our ping must come back as a pong; the wallet's own ping may come too.
        loop {
            match ws.read().unwrap() {
                tungstenite::Message::Pong(p) => {
                    tx.send(p.to_vec()).unwrap();
                    break;
                }
                tungstenite::Message::Ping(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        while ws.read().is_ok() {}
    });
    let mut t = wc::connect_ws(&format!("ws://{addr}")).unwrap();
    assert!(t.tracks_inbound());
    assert_eq!(t.last_inbound(), None);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let pong = loop {
        assert!(std::time::Instant::now() < deadline, "no pong");
        assert_eq!(t.recv_text().unwrap(), None);
        if let Ok(p) = rx.try_recv() {
            break p;
        }
    };
    assert_eq!(pong, b"relay-1");
    assert!(t.last_inbound().is_some());
    // The wallet's own ping: answered by the relay, seen as inbound.
    let before = t.last_inbound().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    t.send_ping().unwrap();
    while t.last_inbound() == Some(before) {
        assert!(std::time::Instant::now() < deadline, "no pong from the relay");
        assert_eq!(t.recv_text().unwrap(), None);
    }
    assert!(!t.is_closed());
    drop(t);
    server.join().unwrap();
}

/// End to end through the FFI with short keepalive intervals against a local
/// relay: one that stops answering without closing is reconnected within
/// the timeout; one that answers pings but sends nothing else stays up.
mod keepalive {
    use std::ffi::CString;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use libwallet::{EventCallback, LibwalletDestroy, LibwalletInit, LibwalletSetEventCallback};

    use super::reconnect::{capture_event, next_connection_event, request};

    #[derive(Debug)]
    enum Seen {
        Connect(usize),
        Subscribe(usize, Instant),
        Ping(usize),
    }

    /// A local relay. On a connection `silent(n)` picks, the relay goes
    /// quiet after the first subscribe: it stops reading (so it answers no
    /// ping) and sends nothing, but keeps the socket open until `release`.
    fn relay(silent: fn(usize) -> bool, release: Arc<AtomicBool>) -> (String, Receiver<Seen>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (i, stream) in listener.incoming().flatten().enumerate() {
                let n = i + 1;
                let (tx, release): (Sender<Seen>, _) = (tx.clone(), release.clone());
                std::thread::spawn(move || {
                    let Ok(mut ws) = tungstenite::accept(stream) else { return };
                    let _ = tx.send(Seen::Connect(n));
                    // `read` answers the wallet's pings itself.
                    while let Ok(msg) = ws.read() {
                        match msg {
                            tungstenite::Message::Ping(_) => {
                                let _ = tx.send(Seen::Ping(n));
                            }
                            tungstenite::Message::Text(t) if t.contains("irn_subscribe") => {
                                let _ = tx.send(Seen::Subscribe(n, Instant::now()));
                                if silent(n) {
                                    while !release.load(Ordering::SeqCst) {
                                        std::thread::sleep(Duration::from_millis(20));
                                    }
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}"), rx)
    }

    struct Wallet {
        h: usize,
        erx: Receiver<String>,
        eud: *mut Sender<String>,
        dir: std::path::PathBuf,
    }

    impl Wallet {
        /// A wallet with one stored active session, started on `relay`.
        fn start(relay: &str, keepalive: &str) -> Wallet {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "libwallet-wc-keepalive-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            {
                let env = libwallet::Env::init(dir.to_str().unwrap()).unwrap();
                libwallet::models::wc_session::init(&env).unwrap();
                let far = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
                libwallet::models::wc_session::create_active(&env, &"cd".repeat(32), "p", "", "", "", "", "", "{}", &far)
                    .unwrap();
            }
            let c_dir = CString::new(dir.to_str().unwrap()).unwrap();
            let h = LibwalletInit(c_dir.as_ptr());
            assert!(h > 0);
            let (etx, erx) = channel::<String>();
            let eud = Box::into_raw(Box::new(etx));
            LibwalletSetEventCallback(h, Some(capture_event as EventCallback), eud as usize);
            let started = request(
                h,
                &format!(r#"{{"path":"WalletConnect:start","params":{{"RelayUrl":"{relay}",{keepalive}}}}}"#),
            );
            assert_eq!(started["result"], "success", "{started}");
            assert_eq!(next_connection_event(&erx), serde_json::json!({ "state": "connected", "attempt": 0 }));
            Wallet { h, erx, eud, dir }
        }

        /// `stop()` returns promptly and reports `stopped`.
        fn stop(self) {
            let t = Instant::now();
            let stopped = request(self.h, r#"{"path":"WalletConnect:stop"}"#);
            assert_eq!(stopped["result"], "success", "{stopped}");
            assert!(t.elapsed() < Duration::from_secs(1), "stop took {:?}", t.elapsed());
            assert_eq!(next_connection_event(&self.erx), serde_json::json!({ "state": "stopped", "attempt": 0 }));
            LibwalletDestroy(self.h);
            drop(unsafe { Box::from_raw(self.eud) });
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn subscribed(seen: &Receiver<Seen>, want: usize) -> Instant {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match seen.recv_timeout(left).expect("a subscribe") {
                Seen::Subscribe(n, at) if n == want => return at,
                Seen::Connect(n) | Seen::Subscribe(n, _) => assert!(n <= want, "unexpected connection {n}"),
                Seen::Ping(_) => {}
            }
        }
    }

    #[test]
    fn silent_relay_is_reconnected_within_the_timeout() {
        let release = Arc::new(AtomicBool::new(false));
        let (url, seen) = relay(|n| n == 1, release.clone());
        let w = Wallet::start(&url, r#""PingIntervalSecs":1,"PingTimeoutSecs":2"#);
        let quiet_from = subscribed(&seen, 1);
        // The relay keeps the socket open but goes silent: no Close, no error.
        let ev = next_connection_event(&w.erx);
        let after = quiet_from.elapsed();
        assert_eq!(ev["state"], "reconnecting", "{ev}");
        assert_eq!(ev["attempt"], 1, "{ev}");
        // 2 s of silence, measured from about when the subscribe went out.
        assert!(after >= Duration::from_millis(1500), "dropped too early: {after:?}");
        assert!(after < Duration::from_millis(3500), "dropped too late: {after:?}");
        // The reconnect path runs as for a closed connection: a new
        // connection, the stored session resubscribed, `connected`.
        subscribed(&seen, 2);
        assert_eq!(next_connection_event(&w.erx), serde_json::json!({ "state": "connected", "attempt": 1 }));
        w.stop();
        release.store(true, Ordering::SeqCst);
    }

    #[test]
    fn pongs_keep_a_quiet_connection_up() {
        let release = Arc::new(AtomicBool::new(true));
        let (url, seen) = relay(|_| false, release);
        let w = Wallet::start(&url, r#""PingIntervalSecs":1,"PingTimeoutSecs":2"#);
        subscribed(&seen, 1);
        // Five intervals, two and a half timeouts, with nothing but pongs
        // from the relay.
        std::thread::sleep(Duration::from_secs(5));
        let mut pings = 0;
        while let Ok(s) = seen.try_recv() {
            match s {
                Seen::Ping(1) => pings += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!((4..=6).contains(&pings), "{pings} pings in 5 s");
        while let Ok(ev) = w.erx.try_recv() {
            assert!(!ev.contains("wc:connection"), "{ev}");
        }
        w.stop();
    }

    #[test]
    fn stop_is_prompt_while_the_relay_is_silent() {
        let release = Arc::new(AtomicBool::new(false));
        let (url, seen) = relay(|_| true, release.clone());
        let w = Wallet::start(&url, r#""PingIntervalSecs":1,"PingTimeoutSecs":4"#);
        subscribed(&seen, 1);
        std::thread::sleep(Duration::from_millis(1500));
        w.stop();
        release.store(true, Ordering::SeqCst);
        // Stopped means stopped: no reconnect after the timeout would have run.
        std::thread::sleep(Duration::from_secs(4));
        while let Ok(s) = seen.try_recv() {
            assert!(!matches!(s, Seen::Connect(..)), "dialled after stop: {s:?}");
        }
    }

    #[test]
    fn start_validates_the_keepalive_params() {
        let (url, _seen) = relay(|_| false, Arc::new(AtomicBool::new(true)));
        let dir = std::env::temp_dir().join(format!("libwallet-wc-keepalive-params-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c_dir = CString::new(dir.to_str().unwrap()).unwrap();
        let h = LibwalletInit(c_dir.as_ptr());
        for bad in [
            r#""PingIntervalSecs":-1"#,
            r#""PingIntervalSecs":"30""#,
            r#""PingIntervalSecs":1.5"#,
            r#""PingIntervalSecs":3601"#,
            r#""PingIntervalSecs":10,"PingTimeoutSecs":10"#,
            r#""PingTimeoutSecs":20"#,
            r#""PingTimeoutSecs":7201"#,
        ] {
            let r = request(h, &format!(r#"{{"path":"WalletConnect:start","params":{{"RelayUrl":"{url}",{bad}}}}}"#));
            assert_ne!(r["result"], "success", "{bad}: {r}");
        }
        // 0 disables keepalive; the start succeeds.
        let r = request(h, &format!(r#"{{"path":"WalletConnect:start","params":{{"RelayUrl":"{url}","PingIntervalSecs":0}}}}"#));
        assert_eq!(r["result"], "success", "{r}");
        request(h, r#"{"path":"WalletConnect:stop"}"#);
        LibwalletDestroy(h);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
