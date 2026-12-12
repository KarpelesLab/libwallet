use std::cell::Cell;

use serde_json::{json, Value};

use super::*;
use crate::txbuild::{Ed25519Secret, KeySource};

thread_local! {
    /// Held keys dropped (and wiped) on this thread.
    pub(super) static WIPED: Cell<usize> = const { Cell::new(0) };
}

const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const KEY: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
const WIF_C: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";
const WIF_U: &str = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";

fn call(action: &str, params: Value) -> Result<Value, String> {
    crate::rt::block_on(crate::handlers::keytool::route(action, &params)).map_err(|e| e.message)
}

fn ok(action: &str, params: Value) -> Value {
    call(action, params.clone()).unwrap_or_else(|e| panic!("KeyTool:{action} {params}: {e}"))
}

fn open() -> String {
    ok("open", json!({}))["Session"].as_str().unwrap().to_string()
}

fn import(s: &str, mut p: Value) -> Value {
    p["Session"] = s.into();
    ok("import", p)
}

fn addresses_of(s: &str, key: &str) -> Vec<Value> {
    ok("addresses", json!({ "Session": s, "Key": key }))["Keys"][0]["Addresses"].as_array().unwrap().clone()
}

fn find<'a>(list: &'a [Value], chain: &str, kind: &str) -> Option<&'a str> {
    list.iter().find(|e| e["Chain"] == chain && e["Kind"] == kind).and_then(|e| e["Address"].as_str())
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn session_ids_are_random_and_close_forgets() {
    let (a, b) = (open(), open());
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
    assert_eq!(ok("close", json!({ "Session": a }))["Closed"], true);
    assert_eq!(ok("close", json!({ "Session": a }))["Closed"], false);
    assert!(call("list", json!({ "Session": a })).unwrap_err().contains("not found"));
    ok("close", json!({ "Session": b }));
}

/// BIP-44 / 49 / 84 / 86 test vectors (all from "abandon … about"), plus the
/// EVM, Tron and Solana accounts of the same phrase.
#[test]
fn standard_paths_known_answers() {
    let s = open();
    let r = import(&s, json!({ "Type": "mnemonic", "Mnemonic": ABANDON }));
    let keys = r["Keys"].as_array().unwrap();
    assert_eq!(keys.len(), 7);
    let by_path = |p: &str| keys.iter().find(|k| k["Source"]["Path"] == p).unwrap_or_else(|| panic!("{p}"));
    let id = |p: &str| by_path(p)["Id"].as_str().unwrap().to_string();

    let a84 = addresses_of(&s, &id("m/84'/0'/0'/0/0"));
    assert_eq!(find(&a84, "bitcoin", "p2wpkh"), Some("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
    let a49 = addresses_of(&s, &id("m/49'/0'/0'/0/0"));
    assert_eq!(find(&a49, "bitcoin", "p2sh:p2wpkh"), Some("37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"));
    let a44 = addresses_of(&s, &id("m/44'/0'/0'/0/0"));
    assert_eq!(find(&a44, "bitcoin", "p2pkh"), Some("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"));
    let a86 = addresses_of(&s, &id("m/86'/0'/0'/0/0"));
    assert_eq!(find(&a86, "bitcoin", "p2tr"), Some("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"));
    assert_eq!(by_path("m/86'/0'/0'/0/0")["Addresses"]["bitcoin:p2tr"], "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    assert_eq!(by_path("m/86'/0'/0'/0/0")["Source"]["Hint"], "bitcoin:p2tr");
    assert_eq!(by_path("m/44'/60'/0'/0/0")["Addresses"]["evm"], "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    assert_eq!(by_path("m/44'/195'/0'/0/0")["Addresses"]["tron"], "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH");
    assert_eq!(by_path("m/44'/501'/0'/0'")["Addresses"]["solana"], "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
    assert_eq!(by_path("m/44'/501'/0'/0'")["Curve"], "ed25519");

    // BIP-86: the internal and output keys.
    with_session(&s, |sess| {
        let k = sess.key(&id("m/86'/0'/0'/0/0")).unwrap();
        assert_eq!(hex(&k.xonly_public().unwrap()), "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115");
        assert_eq!(hex(&k.taproot_output_key().unwrap()), "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
    })
    .unwrap();
    ok("close", json!({ "Session": s }));
}

#[test]
fn testnet_and_other_networks() {
    let s = open();
    // BIP-84's testnet vector: m/84'/1'/0'/0/0.
    let r = import(&s, json!({ "Type": "mnemonic", "Mnemonic": ABANDON, "Path": "m/84'/1'/0'/0/0", "Label": "tb" }));
    assert_eq!(r["Keys"][0]["Label"], "tb");
    let id = r["Keys"][0]["Id"].as_str().unwrap();
    let a = addresses_of(&s, id);
    assert_eq!(find(&a, "bitcoin-testnet", "p2wpkh"), Some("tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl"));
    for (chain, kind, prefix) in [
        ("bitcoin-testnet", "p2tr", "tb1p"),
        ("bitcoin-testnet", "p2pkh", "m"),
        ("litecoin", "p2wpkh", "ltc1q"),
        ("litecoin", "p2tr", "ltc1p"),
        ("dogecoin", "p2pkh", "D"),
        ("bitcoin-cash", "p2pkh", "bitcoincash:q"),
        ("monacoin", "p2wpkh", "mona1q"),
        ("zcash", "p2pkh", "t1"),
    ] {
        let got = find(&a, chain, kind).unwrap_or_else(|| panic!("{chain} {kind}"));
        assert!(got.starts_with(prefix) || (prefix == "m" && got.starts_with('n')), "{chain} {kind} {got}");
    }
    // A known-compressed key has no uncompressed address.
    assert!(a.iter().all(|e| e["Kind"] != "p2pukh"));
    // Chains filter.
    let only = ok("addresses", json!({ "Session": s, "Chains": ["evm"] }));
    assert_eq!(only["Keys"][0]["Addresses"].as_array().unwrap().len(), 1);
    ok("close", json!({ "Session": s }));
}

#[test]
fn wif_compressed_and_uncompressed() {
    let s = open();
    let c = import(&s, json!({ "Key": WIF_C }));
    let cid = c["Keys"][0]["Id"].as_str().unwrap().to_string();
    assert_eq!(c["Keys"][0]["Compressed"], true);
    let ac = addresses_of(&s, &cid);
    assert_eq!(find(&ac, "bitcoin", "p2pkh"), Some("1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK"));
    assert!(find(&ac, "bitcoin", "p2pukh").is_none());
    // The same key as an uncompressed WIF: same id, now knows its legacy address.
    let u = import(&s, json!({ "Key": WIF_U }));
    assert_eq!(u["Existing"], json!([cid]));
    ok("remove", json!({ "Session": s, "Key": cid }));
    let u = import(&s, json!({ "Key": WIF_U }));
    let uid = u["Keys"][0]["Id"].as_str().unwrap().to_string();
    assert_ne!(uid, cid, "ids are not reused");
    assert_eq!(u["Keys"][0]["Compressed"], false);
    let au = addresses_of(&s, &uid);
    assert_eq!(find(&au, "bitcoin", "p2pukh"), Some("1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"));
    // Electrum prefix becomes a hint.
    ok("close", json!({ "Session": s }));
    let s = open();
    let e = import(&s, json!({ "Key": format!("p2wpkh:{WIF_C}"), "Label": "electrum" }));
    assert_eq!(e["Keys"][0]["Source"]["Hint"], "bitcoin:p2wpkh");
    ok("close", json!({ "Session": s }));
}

#[test]
fn ambiguous_and_keystore_imports() {
    let s = open();
    let r = import(&s, json!({ "Key": KEY }));
    assert_eq!(r["Ambiguous"], true);
    assert_eq!(r["Keys"], json!([]));
    assert_eq!(r["Candidates"].as_array().unwrap().len(), 3);
    assert_eq!(ok("list", json!({ "Session": s }))["Keys"], json!([]));
    // ed25519 is still two readings (seed, scalar) until Format says.
    assert_eq!(import(&s, json!({ "Key": KEY, "Curve": "ed25519" }))["Ambiguous"], true);
    let seed = import(&s, json!({ "Key": KEY, "Curve": "ed25519", "Format": "seed" }));
    assert_eq!(seed["Keys"][0]["KeyType"], "seed");
    let scalar = import(&s, json!({ "Key": KEY, "Curve": "ed25519", "Format": "scalar" }));
    assert_eq!(scalar["Keys"][0]["KeyType"], "scalar");
    assert_ne!(seed["Keys"][0]["PublicKey"], scalar["Keys"][0]["PublicKey"]);
    // KeyType is Format's alias for seed / scalar ...
    let by_type = import(&s, json!({ "Key": KEY, "Curve": "ed25519", "KeyType": "scalar" }));
    assert_eq!(by_type["Keys"][0]["PublicKey"], scalar["Keys"][0]["PublicKey"]);
    assert!(call("import", json!({ "Session": s, "Key": KEY, "Curve": "ed25519", "Format": "seed", "KeyType": "scalar" })).unwrap_err().contains("disagree"));
    assert!(call("import", json!({ "Session": s, "Key": KEY, "Format": "hex" })).unwrap_err().contains("KeyType"));
    assert!(call("import", json!({ "Session": s, "Key": KEY, "KeyType": "hex" })).unwrap_err().contains("unsupported KeyType"));
    // ... so each Ambiguous candidate, sent back as it is (its Format is the
    // input format), imports exactly that reading.
    for c in r["Candidates"].as_array().unwrap() {
        let mut p = json!({ "Key": KEY });
        for f in ["Curve", "Format", "Encoding", "KeyType"] {
            p[f] = c[f].clone();
        }
        assert_eq!(c["Format"], "hex");
        let k = import(&s, p);
        assert_eq!(k["Keys"].as_array().unwrap().len(), 1, "{c}");
        assert_eq!((k["Keys"][0]["Curve"].clone(), k["Keys"][0]["KeyType"].clone()), (c["Curve"].clone(), c["KeyType"].clone()));
        let (mine, theirs) = if c["Curve"] == "secp256k1" { ("evm", "EVM") } else { ("solana", "Solana") };
        assert_eq!(k["Keys"][0]["Addresses"][mine], c["Addresses"][theirs], "{c}");
    }
    // An input format the key wasn't given in fits no reading.
    assert!(call("import", json!({ "Session": s, "Key": KEY, "Curve": "ed25519", "Format": "base58", "KeyType": "seed" })).is_err());
    let secp = import(&s, json!({ "Key": KEY, "Curve": "secp256k1" }));
    assert_eq!(secp["Keys"][0]["Compressed"], Value::Null);
    // Unknown compression: the uncompressed P2PKH is listed too.
    let a = addresses_of(&s, secp["Keys"][0]["Id"].as_str().unwrap());
    assert_eq!(find(&a, "bitcoin", "p2pukh"), Some("1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"));

    const KS: &str = r#"{"crypto":{"cipher":"aes-128-ctr","cipherparams":{"iv":"6087dab2f9fdbbfaddc31a909735c1e6"},"ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","kdf":"pbkdf2","kdfparams":{"c":262144,"dklen":32,"prf":"hmac-sha256","salt":"ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd"},"mac":"517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"},"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3,"address":"008aeeda4d805471df9b2a5b0f38a0c3bcba786b"}"#;
    let np = import(&s, json!({ "Key": KS }));
    assert_eq!(np["NeedsPassword"], true);
    assert_eq!(np["ClaimedAddress"], "0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b");
    assert!(call("import", json!({ "Session": s, "Key": KS, "Password": "nope" })).unwrap_err().contains("wrong password"));
    let k = import(&s, json!({ "Key": KS, "Password": "testpassword" }));
    assert_eq!(k["Keys"][0]["Addresses"]["evm"].as_str().unwrap().to_ascii_lowercase(), "0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b");
    assert_eq!(k["Keys"][0]["Source"]["Format"], "keystore");
    // Errors never echo the key.
    let e = call("import", json!({ "Session": s, "Key": "zz-not-a-key-zz" })).unwrap_err();
    assert!(!e.contains("zz-not"), "{e}");
    ok("close", json!({ "Session": s }));
}

#[test]
fn extended_keys() {
    let s = open();
    // BIP-84's account zprv for "abandon … about", m/84'/0'/0'.
    let zprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
    let r = import(&s, json!({ "Type": "xprv", "Key": zprv, "Paths": ["0/0", "m/0/1"] }));
    let keys = r["Keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["Addresses"]["bitcoin:p2wpkh"], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    assert_eq!(keys[0]["Source"]["Format"], "zprv");
    assert_eq!(keys[0]["Source"]["Hint"], "bitcoin:p2wpkh");
    assert_eq!(keys[1]["Addresses"]["bitcoin:p2wpkh"], "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    let xpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    assert!(call("import", json!({ "Session": s, "Type": "xprv", "Key": xpub })).unwrap_err().contains("PUBLIC"));
    ok("close", json!({ "Session": s }));
}

#[test]
fn lookups_by_address_script_and_pubkey() {
    let s = open();
    let r = import(&s, json!({ "Type": "mnemonic", "Mnemonic": ABANDON }));
    let tr = r["Keys"].as_array().unwrap().iter().find(|k| k["Source"]["Hint"] == "bitcoin:p2tr").unwrap()["Id"].clone();
    let found = ok("lookup", json!({ "Session": s, "Address": "BC1P5CYXNUXMEUWUVKWFEM96LQZSZD02N6XDCJRS20CAC6YQJJWUDPXQKEDRCR" }));
    assert_eq!((found["Key"].clone(), found["Kind"].as_str()), (tr.clone(), Some("p2tr")));
    let evm = ok("lookup", json!({ "Session": s, "Address": "0x9858effd232b4033e47d90003d41ec34ecaeda94" }));
    assert_eq!(evm["Chain"], "evm");
    let script = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
    assert_eq!(ok("lookup", json!({ "Session": s, "Script": script }))["Key"], tr);
    assert_eq!(ok("lookup", json!({ "Session": s, "PublicKey": "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115", "Curve": "secp256k1" }))["Key"], tr);
    assert_eq!(ok("lookup", json!({ "Session": s, "Address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }))["Found"], false);
    with_session(&s, |sess| {
        let (k, kind) = sess.key_by_script(&unhex(script)).unwrap();
        assert_eq!((k.id(), kind), (tr.as_str().unwrap(), ScriptKind::P2tr));
        // The uncompressed P2PKH is indexed for every secp key, listed or not.
        let k84 = sess.keys().find(|k| k.source().path.as_deref() == Some("m/84'/0'/0'/0/0")).unwrap();
        let p2pukh = outscript::script::Script::new(outscript::crypto::secp256k1::SecpPublicKey::from_sec1(&k84.secp_public().unwrap()).unwrap()).generate("p2pukh").unwrap();
        assert_eq!(sess.key_by_script(&p2pukh).map(|(k, kind)| (k.id(), kind)), Some((k84.id(), ScriptKind::P2pukh)));
    })
    .unwrap();
    ok("close", json!({ "Session": s }));
}

#[test]
fn key_source_lends_by_id() {
    let s = open();
    let secp = import(&s, json!({ "Key": WIF_C }))["Keys"][0]["Id"].as_str().unwrap().to_string();
    let ed = ok("generate", json!({ "Session": s, "Curve": "ed25519" }))["Key"]["Id"].as_str().unwrap().to_string();
    with_session(&s, |sess| {
        let mut got = String::new();
        sess.with_secp256k1(&secp, &mut |k| {
            got = hex(k);
            Ok(())
        })
        .unwrap();
        assert_eq!(got, KEY);
        assert!(sess.with_secp256k1(&ed, &mut |_| Ok(())).is_err());
        assert!(sess.with_ed25519(&secp, &mut |_| Ok(())).is_err());
        assert!(sess.with_secp256k1("k999", &mut |_| Ok(())).is_err());
        sess.with_ed25519(&ed, &mut |k| match k {
            Ed25519Secret::Seed(_) => Ok(()),
            Ed25519Secret::Scalar(_) => Err("seed expected".into()),
        })
        .unwrap();
    })
    .unwrap();
    ok("close", json!({ "Session": s }));
}

#[test]
fn export_round_trips() {
    let s = open();
    let id = import(&s, json!({ "Key": WIF_C }))["Keys"][0]["Id"].as_str().unwrap().to_string();
    let ex = |p: Value| {
        let mut p = p;
        p["Session"] = s.clone().into();
        p["Key"] = id.clone().into();
        ok("export", p)["Key"].as_str().unwrap().to_string()
    };
    assert_eq!(ex(json!({ "Format": "hex" })), KEY);
    assert_eq!(ex(json!({ "Format": "wif" })), WIF_C);
    assert_eq!(ex(json!({ "Format": "wif", "Compressed": false })), WIF_U);
    let tw = ex(json!({ "Format": "wif", "Chain": "bitcoin-testnet" }));
    assert!(tw.starts_with('c'), "{tw}");
    assert_eq!(ex(json!({ "Format": "wif", "ScriptType": "p2wpkh-p2sh" })), format!("p2wpkh-p2sh:{WIF_C}"));
    assert!(call("export", json!({ "Session": s, "Key": id, "Format": "wif", "ScriptType": "p2wpkh", "Compressed": false })).is_err());
    assert!(call("export", json!({ "Session": s, "Key": id, "Format": "solana" })).is_err());
    // Every export re-imports to the same key.
    for (text, password) in [(tw.clone(), None), (format!("p2wpkh:{WIF_C}"), None), (ex(json!({ "Format": "keystore", "Password": "pw", "ScryptN": 4096 })), Some("pw"))] {
        let p = crate::privkey::parse(&text, password).unwrap();
        let c = crate::privkey::select(&p, "secp256k1", "", "").unwrap();
        let crate::privkey::DecodedKey::Scalar(b) = &c.key else { panic!() };
        assert_eq!(hex(b), KEY);
    }
    // The keystore decrypts with the existing decryptor, at Geth's standard cost.
    let ks = ex(json!({ "Format": "keystore", "Password": "correct horse" }));
    let v: Value = serde_json::from_str(&ks).unwrap();
    assert_eq!(v["crypto"]["kdfparams"]["n"], 262144);
    assert_eq!(v["version"], 3);
    let (key, addr) = crate::recovery::keystore::decrypt_v3(&ks, b"correct horse").unwrap();
    assert_eq!(hex(&key[..]), KEY);
    assert_eq!(addr.unwrap(), crate::hdderive::evm_address(&with_session(&s, |x| x.key(&id).unwrap().secp_public().unwrap()).unwrap()).unwrap().to_ascii_lowercase());

    // ed25519: hex, Solana base58 and JSON.
    let g = ok("generate", json!({ "Session": s, "Curve": "ed25519" }))["Key"].clone();
    let gid = g["Id"].as_str().unwrap();
    let sol = ok("export", json!({ "Session": s, "Key": gid, "Format": "solana" }))["Key"].as_str().unwrap().to_string();
    let js = ok("export", json!({ "Session": s, "Key": gid, "Format": "solana-json" }))["Key"].as_str().unwrap().to_string();
    let hx = ok("export", json!({ "Session": s, "Key": gid, "Format": "hex" }))["Key"].as_str().unwrap().to_string();
    let s2 = open();
    for text in [&sol, &js] {
        let r = import(&s2, json!({ "Key": text }));
        assert_eq!(r["Keys"][0]["PublicKey"], g["PublicKey"], "{text}");
    }
    assert_eq!(import(&s2, json!({ "Key": hx, "Curve": "ed25519", "Format": "seed" }))["Keys"][0]["PublicKey"], g["PublicKey"]);
    assert!(call("export", json!({ "Session": s, "Key": gid, "Format": "wif" })).is_err());
    // A raw scalar has no Solana keypair form.
    let sc = import(&s2, json!({ "Key": KEY, "Curve": "ed25519", "Format": "scalar" }))["Keys"][0]["Id"].as_str().unwrap().to_string();
    assert!(call("export", json!({ "Session": s2, "Key": sc, "Format": "solana" })).unwrap_err().contains("scalar"));
    assert_eq!(ok("export", json!({ "Session": s2, "Key": sc, "Format": "hex" }))["Key"], KEY);
    // A generated secp key round-trips through WIF.
    let gs = ok("generate", json!({ "Session": s, "Curve": "secp256k1", "Label": "fresh" }))["Key"].clone();
    assert_eq!(gs["Label"], "fresh");
    let w = ok("export", json!({ "Session": s, "Key": gs["Id"], "Format": "wif" }))["Key"].as_str().unwrap().to_string();
    assert_eq!(import(&s2, json!({ "Key": w }))["Keys"][0]["PublicKey"], gs["PublicKey"]);
    ok("close", json!({ "Session": s }));
    ok("close", json!({ "Session": s2 }));
}

#[test]
fn evm_personal_sign_known_vector() {
    let s = open();
    // web3.js `accounts.sign("Some data", key)`.
    let id = import(&s, json!({ "Key": "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", "Curve": "secp256k1" }))["Keys"][0]["Id"].clone();
    let r = ok("signMessage", json!({ "Session": s, "Key": id, "Scheme": "evm", "Message": "Some data" }));
    assert_eq!(r["Signature"], "0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c");
    assert_eq!(r["Address"], "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
    let v = ok("verifyMessage", json!({ "Scheme": "evm", "Message": "Some data", "Signature": r["Signature"], "Address": r["Address"] }));
    assert_eq!(v["Valid"], true);
    let v = ok("verifyMessage", json!({ "Scheme": "evm", "Message": "Other data", "Signature": r["Signature"], "Address": r["Address"] }));
    assert_eq!(v["Valid"], false);
    // Signing by address, hex-encoded message.
    let r2 = ok("signMessage", json!({ "Session": s, "Address": "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23", "Scheme": "evm", "Message": "536f6d652064617461", "MessageEncoding": "hex" }));
    assert_eq!(r2["Signature"], r["Signature"]);
    ok("close", json!({ "Session": s }));
}

#[test]
fn bitcoin_signed_message_known_vector() {
    let s = open();
    // Bitcoin Core's util_tests message_sign.
    let id = import(&s, json!({ "Key": "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866", "Curve": "secp256k1" }))["Keys"][0]["Id"].clone();
    let r = ok("signMessage", json!({ "Session": s, "Key": id, "Scheme": "bitcoin", "Message": "Trust no one" }));
    assert_eq!(r["Signature"], "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=");
    assert_eq!(r["Address"], "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs");
    assert_eq!(ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "Trust no one", "Signature": r["Signature"], "Address": r["Address"] }))["Valid"], true);
    assert_eq!(ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "Trust me", "Signature": r["Signature"], "Address": r["Address"] }))["Valid"], false);
    // Segwit, nested, testnet, Litecoin: sign by address, verify.
    let list = addresses_of(&s, id.as_str().unwrap());
    for (chain, kind) in [("bitcoin", "p2wpkh"), ("bitcoin", "p2sh:p2wpkh"), ("bitcoin-testnet", "p2wpkh"), ("litecoin", "p2wpkh"), ("bitcoin", "p2pukh"), ("dogecoin", "p2pkh")] {
        let address = find(&list, chain, kind).unwrap();
        let r = ok("signMessage", json!({ "Session": s, "Address": address, "Scheme": "bitcoin", "Message": "hello" }));
        assert_eq!(r["Address"], address);
        let v = ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "hello", "Signature": r["Signature"], "Address": address }));
        assert_eq!(v["Valid"], true, "{chain} {kind}");
    }
    // Taproot needs BIP-322.
    let tr = find(&list, "bitcoin", "p2tr").unwrap();
    assert!(call("signMessage", json!({ "Session": s, "Address": tr, "Scheme": "bitcoin", "Message": "x" })).unwrap_err().contains("BIP-322"));
    ok("close", json!({ "Session": s }));
}

/// Whether a base64 compact signature recovers to `public_hex` over
/// `double_sha256(len(magic) ‖ magic ‖ len(message) ‖ message)`, the digest
/// written out here (single-byte lengths: short messages only).
fn recovers_under(signature: &Value, magic: &str, message: &str, public_hex: &Value) -> bool {
    let mut full = vec![magic.len() as u8];
    full.extend_from_slice(magic.as_bytes());
    full.push(message.len() as u8);
    full.extend_from_slice(message.as_bytes());
    let digest = purecrypto::hash::sha256(&purecrypto::hash::sha256(&full));
    let sig = outscript::btcmessage::MessageSignature::from_base64(signature.as_str().unwrap()).unwrap();
    let Ok(key) = sig.recover_hash(&digest) else { return false };
    super::hex(&key.sec1()) == public_hex.as_str().unwrap()
}

/// Each chain signs under its own magic. Known answers: Bitcoin Core's and
/// Litecoin Core's `signmessagewithprivkey` case (test/functional/
/// rpc_signmessage.py in each repository: same key and message, Bitcoin's
/// `INbV…`, Litecoin's `IGve…`). Dogecoin, Monacoin and Zcash have no such
/// vector here: their digests are checked against the magic strings in
/// dogecoin/dogecoin src/validation.cpp, monacoinproject/monacoin
/// src/util/message.cpp and zcash/zcash src/main.cpp (`strMessageMagic` /
/// `MESSAGE_MAGIC`), which Trezor's coin definitions also list.
#[test]
fn signed_message_magic_per_chain() {
    let s = open();
    let r = import(&s, json!({ "Key": "cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N" }));
    let (id, public) = (r["Keys"][0]["Id"].clone(), r["Keys"][0]["PublicKey"].clone());
    const MSG: &str = "This is just a test message";
    let sign = |chain: &str| ok("signMessage", json!({ "Session": s, "Key": id, "Scheme": "bitcoin", "Message": MSG, "Chain": chain }));
    let btc = sign("bitcoin-testnet");
    assert_eq!(btc["Address"], "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB");
    assert_eq!(btc["Signature"], "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0=");
    assert_eq!(sign("bitcoin")["Signature"], btc["Signature"]);
    assert_eq!(sign("bitcoin-cash")["Signature"], btc["Signature"]);
    assert_eq!(sign("litecoin")["Signature"], "IGve8AOjIcu+a/nYW1PABSfmp2oQlEqLIOwPgNW5/Y5teggr8S0vy4SMdjL2Viv3iuBZjJbhvyBo0tv5m3H63b8=");
    for (chain, magic) in [
        ("bitcoin", "Bitcoin Signed Message:\n"),
        ("litecoin", "Litecoin Signed Message:\n"),
        ("dogecoin", "Dogecoin Signed Message:\n"),
        ("monacoin", "Monacoin Signed Message:\n"),
        ("zcash", "Zcash Signed Message:\n"),
    ] {
        let r = sign(chain);
        assert!(recovers_under(&r["Signature"], magic, MSG, &public), "{chain}");
        assert!(chain == "bitcoin" || !recovers_under(&r["Signature"], "Bitcoin Signed Message:\n", MSG, &public), "{chain}");
        let v = ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": MSG, "Signature": r["Signature"], "Address": r["Address"] }));
        assert_eq!(v["Valid"], true, "{chain} {}", r["Address"]);
    }
    ok("close", json!({ "Session": s }));
}

/// Zcash transparent addresses (two-byte version) sign and verify like
/// zcashd's `signmessage` / `verifymessage`. Known answer: Zallet's
/// `verifymessage` test (zcash/zallet zallet-core/src/components/json_rpc/
/// methods/verify_message.rs, "a real signed message found on the Zcash
/// Community Forum").
#[test]
fn zcash_transparent_messages() {
    const ADDRESS: &str = "t1VydNnkjBzfL1iAMyUbwGKJAF7PgvuCfMY";
    const SIG: &str = "H3RY+6ZfWUbzaaXxK8I42thf+f3tOrwKP2elphxAxq8tKypwJG4+V7EGR+sTWMZ5MFyvTQW8ZIV0yGU+93JTioA=";
    const MSG: &str = "20251117: 1 Yay; 2 Yay; 3 Yay; 4 Yay; 5 Nay; 6 Nay; 7 Yay; 8 Yay; 9 Nay";
    let v = ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": MSG, "Signature": SIG, "Address": ADDRESS }));
    assert_eq!(v["Valid"], true);
    assert_eq!(v["Chain"], "zcash");
    assert_eq!(v["Chains"], json!(["zcash"]));
    assert_eq!(ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": MSG, "Signature": SIG, "Address": ADDRESS, "Chain": "zcash" }))["Valid"], true);
    assert_eq!(ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "wrongmessage", "Signature": SIG, "Address": ADDRESS }))["Valid"], false);
    // An explicit Chain is strict: a t1 address is no Bitcoin address.
    assert!(call("verifyMessage", json!({ "Scheme": "bitcoin", "Message": MSG, "Signature": SIG, "Address": ADDRESS, "Chain": "bitcoin" })).unwrap_err().contains("not a bitcoin address"));

    // Signing by the t1 address of a held key.
    let s = open();
    let id = import(&s, json!({ "Key": "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866", "Curve": "secp256k1" }))["Keys"][0]["Id"].clone();
    let t1 = find(&addresses_of(&s, id.as_str().unwrap()), "zcash", "p2pkh").unwrap().to_string();
    let r = ok("signMessage", json!({ "Session": s, "Address": t1, "Scheme": "bitcoin", "Message": "hello" }));
    assert_eq!(r["Address"], t1);
    assert_eq!(r["Chain"], "zcash");
    let v = ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "hello", "Signature": r["Signature"], "Address": t1 }));
    assert_eq!((v["Valid"].clone(), v["Chain"].clone()), (json!(true), json!("zcash")));
    // Not Bitcoin's magic: the same key's Bitcoin signature doesn't verify for the t1 address.
    let b = ok("signMessage", json!({ "Session": s, "Key": id, "Scheme": "bitcoin", "Message": "hello" }));
    assert_ne!(b["Signature"], r["Signature"]);
    assert_eq!(ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "hello", "Signature": b["Signature"], "Address": t1 }))["Valid"], false);
    ok("close", json!({ "Session": s }));
}

/// A base58 version byte shared by several chains: with no Chain, every
/// reading is tried and the ones that verify are reported; an explicit
/// Chain is strict. `0x32` is Monacoin P2PKH and Litecoin P2SH (both `M…`;
/// Monacoin's chainparams `base58Prefixes[PUBKEY_ADDRESS] = 50`, Litecoin's
/// `SCRIPT_ADDRESS2 = 50`); `0x00` is Bitcoin's and Bitcoin Cash's legacy
/// P2PKH.
#[test]
fn shared_version_bytes_try_every_chain() {
    let s = open();
    let id = import(&s, json!({ "Key": "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866", "Curve": "secp256k1" }))["Keys"][0]["Id"].clone();
    let list = addresses_of(&s, id.as_str().unwrap());
    let verify = |address: &str, sig: &Value, chain: Option<&str>| {
        let mut p = json!({ "Scheme": "bitcoin", "Message": "hello", "Signature": sig, "Address": address });
        if let Some(c) = chain {
            p["Chain"] = c.into();
        }
        call("verifyMessage", p)
    };

    // Monacoin P2PKH, M….
    let mona = find(&list, "monacoin", "p2pkh").unwrap();
    assert!(mona.starts_with('M'), "{mona}");
    let sig = ok("signMessage", json!({ "Session": s, "Address": mona, "Scheme": "bitcoin", "Message": "hello" }))["Signature"].clone();
    let v = verify(mona, &sig, None).unwrap();
    assert_eq!((v["Valid"].clone(), v["Chain"].clone(), v["Chains"].clone()), (json!(true), json!("monacoin"), json!(["monacoin"])));
    assert_eq!(verify(mona, &sig, Some("monacoin")).unwrap()["Valid"], true);
    // Read as Litecoin it is a P2SH address of another script: strict, so false.
    let v = verify(mona, &sig, Some("litecoin")).unwrap();
    assert_eq!((v["Valid"].clone(), v["Chains"].clone()), (json!(false), json!([])));
    assert!(verify(mona, &sig, Some("bitcoin")).is_err());

    // Litecoin P2SH-P2WPKH, also M….
    let ltc = find(&list, "litecoin", "p2sh:p2wpkh").unwrap();
    assert!(ltc.starts_with('M'), "{ltc}");
    let sig = ok("signMessage", json!({ "Session": s, "Address": ltc, "Scheme": "bitcoin", "Message": "hello" }))["Signature"].clone();
    let v = verify(ltc, &sig, None).unwrap();
    assert_eq!((v["Valid"].clone(), v["Chain"].clone(), v["Chains"].clone()), (json!(true), json!("litecoin"), json!(["litecoin"])));
    assert_eq!(verify(ltc, &sig, Some("monacoin")).unwrap()["Valid"], false);

    // A wrong signature tries both readings and matches neither.
    let v = verify(ltc, &json!("IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk="), None).unwrap();
    assert_eq!((v["Valid"].clone(), v["Chains"].clone()), (json!(false), json!([])));

    // Bitcoin legacy: Bitcoin Cash reads it too, under the same magic.
    let sig = "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=";
    let v = ok("verifyMessage", json!({ "Scheme": "bitcoin", "Message": "Trust no one", "Signature": sig, "Address": "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs" }));
    assert_eq!((v["Valid"].clone(), v["Chain"].clone(), v["Chains"].clone()), (json!(true), json!("bitcoin"), json!(["bitcoin", "bitcoin-cash"])));
    ok("close", json!({ "Session": s }));
}

/// BIP-322's test vectors.
#[test]
fn bip322_vectors() {
    use super::message::*;
    assert_eq!(hex(&bip322_message_hash(b"")), "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1");
    assert_eq!(hex(&bip322_message_hash(b"Hello World")), "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a");
    let p2wpkh = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";
    let spk = outscript::address::decode_bitcoin_based_address("bitcoin", p2wpkh).unwrap().script.to_vec();
    assert_eq!(hex(&bip322_to_spend_txid(&spk, b"")), "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7");
    assert_eq!(hex(&bip322_to_spend_txid(&spk, b"Hello World")), "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b");

    let v = |addr: &str, msg: &str, sig: &str| ok("verifyMessage", json!({ "Scheme": "bip322", "Message": msg, "Signature": sig, "Address": addr }))["Valid"].as_bool().unwrap();
    let hello = "AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
    let empty = "AkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
    assert!(v(p2wpkh, "Hello World", hello));
    assert!(v(p2wpkh, "", empty));
    assert!(!v(p2wpkh, "", hello));
    let tr = "bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3";
    assert!(v(tr, "Hello World", "AUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ=="));

    // Signing with the vectors' key: P2WPKH (deterministic ECDSA) and P2TR.
    let s = open();
    let id = import(&s, json!({ "Key": "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k" }))["Keys"][0]["Id"].clone();
    let list = addresses_of(&s, id.as_str().unwrap());
    assert_eq!(find(&list, "bitcoin", "p2wpkh"), Some(p2wpkh));
    assert_eq!(find(&list, "bitcoin", "p2tr"), Some(tr));
    let r = ok("signMessage", json!({ "Session": s, "Address": p2wpkh, "Scheme": "bip322", "Message": "Hello World" }));
    assert!(v(p2wpkh, "Hello World", r["Signature"].as_str().unwrap()));
    let r = ok("signMessage", json!({ "Session": s, "Address": tr, "Scheme": "bip322", "Message": "Hello World" }));
    assert!(v(tr, "Hello World", r["Signature"].as_str().unwrap()));
    assert!(!v(tr, "Hello", r["Signature"].as_str().unwrap()));
    assert!(call("signMessage", json!({ "Session": s, "Key": id, "Scheme": "bip322", "Kind": "p2pkh", "Message": "x" })).is_err());
    ok("close", json!({ "Session": s }));
}

#[test]
fn solana_messages() {
    let s = open();
    let seed = ok("generate", json!({ "Session": s, "Curve": "ed25519" }))["Key"].clone();
    let scalar = import(&s, json!({ "Key": KEY, "Curve": "ed25519", "Format": "scalar" }))["Keys"][0].clone();
    for k in [&seed, &scalar] {
        let r = ok("signMessage", json!({ "Session": s, "Key": k["Id"], "Scheme": "solana", "Message": "gm" }));
        assert_eq!(r["Address"], k["Addresses"]["solana"]);
        let v = |m: &str| ok("verifyMessage", json!({ "Scheme": "solana", "Message": m, "Signature": r["Signature"], "Address": r["Address"] }))["Valid"].as_bool().unwrap();
        assert!(v("gm"), "{}", k["KeyType"]);
        assert!(!v("gn"));
    }
    // A seed signs per RFC 8032 (test 1 of section 7.1).
    let s2 = open();
    let id = import(&s2, json!({ "Key": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "Curve": "ed25519", "Format": "seed" }))["Keys"][0]["Id"].clone();
    let r = ok("signMessage", json!({ "Session": s2, "Key": id, "Scheme": "solana", "Message": "", "MessageEncoding": "hex" }));
    let sig = bs58::decode(r["Signature"].as_str().unwrap()).into_vec().unwrap();
    assert_eq!(hex(&sig), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    assert!(call("signMessage", json!({ "Session": s2, "Key": id, "Scheme": "evm", "Message": "x" })).unwrap_err().contains("secp256k1"));
    ok("close", json!({ "Session": s }));
    ok("close", json!({ "Session": s2 }));
}

#[test]
fn secrets_are_wiped_on_remove_and_close() {
    let s = open();
    import(&s, json!({ "Type": "mnemonic", "Mnemonic": ABANDON, "Paths": ["m/44'/60'/0'/0/0", "m/44'/60'/0'/0/1"] }));
    let g = ok("generate", json!({ "Session": s, "Curve": "secp256k1" }))["Key"]["Id"].as_str().unwrap().to_string();
    let before = WIPED.with(Cell::get);
    assert_eq!(ok("remove", json!({ "Session": s, "Key": g }))["Removed"], true);
    assert_eq!(WIPED.with(Cell::get), before + 1);
    assert!(call("export", json!({ "Session": s, "Key": g, "Format": "hex" })).is_err());
    ok("close", json!({ "Session": s }));
    assert_eq!(WIPED.with(Cell::get), before + 3);
    assert!(with_session(&s, |_| ()).is_none());

    // The wipe itself zeroes the secret bytes.
    let mut k = import::generate(Curve::Secp256k1, "").unwrap();
    assert_ne!(k.secret.bytes_for_test(), [0u8; 32]);
    k.secret.wipe();
    assert_eq!(k.secret.bytes_for_test(), [0u8; 32]);
}

#[test]
fn debug_never_prints_secrets() {
    let k = import::generate(Curve::Secp256k1, "mine").unwrap();
    let secret = hex(&k.secret.bytes_for_test());
    let dbg = format!("{k:?}");
    assert!(!dbg.contains(&secret) && dbg.contains("mine"), "{dbg}");
    let sig = k.sign_ecdsa(&[1u8; 32]).unwrap();
    assert!(!format!("{sig:?}").contains(&hex(&sig.r)));
    let mut sess = Session::default();
    sess.add(k).unwrap();
    assert_eq!(format!("{sess:?}"), "Session(1 keys)");
}

#[test]
fn key_cap_and_labels() {
    let mut sess = Session::default();
    for _ in 0..MAX_KEYS {
        sess.add(import::generate(Curve::Ed25519, "").unwrap()).unwrap();
    }
    assert!(sess.add(import::generate(Curve::Ed25519, "").unwrap()).unwrap_err().contains("at most"));
    assert!(sess.set_label("k1", "  a\u{7}b  "));
    assert_eq!(sess.key("k1").unwrap().label(), "ab");
    assert!(!sess.set_label("nope", "x"));
}

#[test]
fn signing_hooks_verify() {
    let k = import::generate(Curve::Secp256k1, "").unwrap();
    let msg = [7u8; 32];
    let sig = k.sign_ecdsa(&msg).unwrap();
    let public = outscript::crypto::secp256k1::SecpPublicKey::from_sec1(&k.secp_public().unwrap()).unwrap();
    assert!(public.verify(&msg, &sig.r, &sig.s));
    let schnorr = k.sign_schnorr(&msg).unwrap();
    assert!(outscript::crypto::secp256k1::bip340_verify(&k.xonly_public().unwrap(), &msg, &schnorr));
    let tap = k.sign_taproot(&msg, None).unwrap();
    assert!(outscript::crypto::secp256k1::bip340_verify(&k.taproot_output_key().unwrap(), &msg, &tap));
    assert!(k.sign_ed25519(b"x").is_err());
}

// ── watch-only keys ────────────────────────────────────────────────────────

/// The account-level extended public key of "abandon … about" at `path`.
fn account_xpub(path: &str, version: u32) -> String {
    use outscript::bip32::{DerivationPath, ExtendedPrivKey};
    let seed = crate::recovery::mnemonic_seed(ABANDON, "").unwrap();
    let master = ExtendedPrivKey::from_seed(&seed[..]).unwrap();
    master.derive_path(DerivationPath::parse(path).unwrap()).unwrap().neuter().encode(version)
}

/// BIP-84 / 49 / 44 / 86: the public children of each account xpub are the
/// keys the private derivation gives (same public keys, same addresses), and
/// carry their BIP-32 origin.
#[test]
fn xpub_children_match_private_derivation() {
    use outscript::bip32::{XPUB, YPUB, ZPUB};
    let zpub = account_xpub("m/84'/0'/0'", ZPUB);
    assert_eq!(zpub, "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs");
    let cases = [
        ("84", ZPUB, "p2wpkh", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        ("49", YPUB, "p2sh:p2wpkh", "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"),
        ("44", XPUB, "p2pkh", "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"),
        ("86", XPUB, "p2tr", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"),
    ];
    let held = open();
    let watched = open();
    for (purpose, version, kind, first) in cases {
        let account = format!("m/{purpose}'/0'/0'");
        let xpub = account_xpub(&account, version);
        let paths: Vec<String> = (0..3).map(|i| format!("{account}/0/{i}")).collect();
        let private = import(&held, json!({ "Type": "mnemonic", "Mnemonic": ABANDON, "Paths": paths }));
        let public = import(&watched, json!({ "Type": "watch", "Key": format!("[73c5da0a/{purpose}h/0h/0h]{xpub}"), "Range": { "Count": 3 } }));
        let (pk, wk) = (private["Keys"].as_array().unwrap(), public["Keys"].as_array().unwrap());
        assert_eq!(wk.len(), 3);
        for i in 0..3 {
            assert_eq!(wk[i]["PublicKey"], pk[i]["PublicKey"], "{account}/0/{i}");
            assert_eq!(wk[i]["Watch"], true);
            assert_eq!(wk[i]["KeyType"], "watch");
            assert_eq!(wk[i]["Source"]["Type"], "watch");
            assert_eq!(wk[i]["Source"]["Path"], format!("m/0/{i}"));
            assert_eq!(wk[i]["Source"]["Bip32"], json!({ "Fingerprint": "73c5da0a", "Path": format!("{account}/0/{i}") }));
            // the mnemonic's key has the same origin, from its master key
            assert_eq!(pk[i]["Source"]["Bip32"], wk[i]["Source"]["Bip32"]);
            let id = wk[i]["Id"].as_str().unwrap();
            let (wa, pa) = (addresses_of(&watched, id), addresses_of(&held, pk[i]["Id"].as_str().unwrap()));
            assert_eq!(wa, pa);
        }
        assert_eq!(find(&addresses_of(&watched, wk[0]["Id"].as_str().unwrap()), "bitcoin", kind), Some(first));
    }
    // without an origin, the records name the xpub itself
    let s = open();
    let r = import(&s, json!({ "Type": "watch", "Key": zpub, "Paths": ["1/7"] }));
    let k = &r["Keys"][0];
    assert_eq!(k["Source"]["Format"], "zpub");
    assert_eq!(k["Source"]["Hint"], "bitcoin:p2wpkh");
    let own_fp = with_session(&s, |sess| hex(&sess.keys().next().unwrap().source().origin.as_ref().unwrap().fingerprint)).unwrap();
    assert_eq!(k["Source"]["Bip32"]["Path"], "m/1/7");
    assert_ne!(own_fp, "73c5da0a");
    // hardened steps, private keys, bad origins are refused
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": zpub, "Path": "0'/1" })).unwrap_err().contains("hardened"));
    let zprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": zprv })).unwrap_err().contains("PRIVATE"));
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": format!("[73c5da0a/84h]{zpub}") })).unwrap_err().contains("depth"));
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": zpub, "Origin": "73c5da0a/84'/0'/0'", "Range": { "Branch": "1", "Start": 5, "Count": 2 } }))
        .is_ok_and(|r| r["Keys"][1]["Source"]["Bip32"]["Path"] == "m/84'/0'/0'/1/6"));
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": zpub, "Range": { "Count": 101 } })).is_err());
    for x in [held, watched, s] {
        ok("close", json!({ "Session": x }));
    }
}

/// Public keys and addresses of every kind; a watch-only key is found by the
/// lookups but can't sign or export, and its private key upgrades it.
#[test]
fn watch_only_keys_cant_sign_or_export() {
    let s = open();
    // KEY's public key, compressed and uncompressed
    let compressed = "02d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645c";
    let r = import(&s, json!({ "Type": "watch", "Key": compressed, "Label": "theirs" }));
    let k = &r["Keys"][0];
    let id = k["Id"].as_str().unwrap().to_string();
    assert_eq!((k["Watch"].clone(), k["Label"].clone(), k["Source"]["Format"].clone()), (json!(true), json!("theirs"), json!("pubkey")));
    assert_eq!(k["Addresses"]["bitcoin:p2pkh"], "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK");
    assert_eq!(ok("lookup", json!({ "Session": s, "Address": "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK" }))["Key"], id);
    assert_eq!(ok("lookup", json!({ "Session": s, "PublicKey": compressed }))["Key"], id);

    // no secret: export, message signing, the KeySource loan all refuse
    for format in ["hex", "wif", "keystore"] {
        let e = call("export", json!({ "Session": s, "Key": id, "Format": format, "Password": "x" })).unwrap_err();
        assert!(e.contains("watch-only"), "{e}");
    }
    let e = call("signMessage", json!({ "Session": s, "Key": id, "Scheme": "bitcoin", "Message": "hi" })).unwrap_err();
    assert!(e.contains("watch-only"), "{e}");
    with_session(&s, |sess| {
        let e = sess.with_secp256k1(&id, &mut |_| Ok(())).unwrap_err();
        assert!(e.contains("watch-only"), "{e}");
        assert!(sess.is_watch_only(&id));
        assert_eq!(sess.secp256k1_public(&id).map(|p| hex(&p)), Some(compressed.to_string()));
        let k = sess.key(&id).unwrap();
        assert!(k.sign_ecdsa(&[1; 32]).unwrap_err().contains("watch-only"));
        assert!(k.sign_taproot(&[1; 32], None).is_err());
        assert!(!format!("{k:?}").is_empty());
    })
    .unwrap();

    // the same key again, uncompressed: the same entry
    let unc = with_session(&s, |sess| hex(&sess.key(&id).unwrap().secp_public_uncompressed().unwrap())).unwrap();
    assert_eq!(import(&s, json!({ "Type": "watch", "PublicKey": unc }))["Existing"], json!([id]));

    // its private key upgrades it in place: same id, now it signs
    let up = import(&s, json!({ "Key": WIF_C }));
    assert_eq!(up["Existing"], json!([id]));
    assert_eq!(up["Keys"][0]["Watch"], false);
    assert_eq!(up["Keys"][0]["Label"], "theirs");
    assert_eq!(ok("export", json!({ "Session": s, "Key": id, "Format": "hex" }))["Key"], KEY);
    // and a watch import of a held key changes nothing
    assert_eq!(import(&s, json!({ "Type": "watch", "Key": compressed }))["Existing"], json!([id]));
    assert_eq!(ok("list", json!({ "Session": s }))["Keys"][0]["Watch"], false);

    // x-only: taproot addresses only, found by the x-only key
    let xonly = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115";
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": xonly })).unwrap_err().contains("Curve"));
    let x = import(&s, json!({ "Type": "watch", "Key": xonly, "Curve": "secp256k1" }));
    let xk = &x["Keys"][0];
    assert_eq!((xk["XOnly"].clone(), xk["PublicKey"].clone()), (json!(true), json!(xonly)));
    let xa = addresses_of(&s, xk["Id"].as_str().unwrap());
    assert!(xa.iter().all(|a| a["Kind"] == "p2tr"), "{xa:?}");
    assert_eq!(find(&xa, "bitcoin", "p2tr"), Some("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"));
    assert_eq!(ok("lookup", json!({ "Session": s, "PublicKey": xonly, "Curve": "secp256k1" }))["Key"], xk["Id"]);

    // addresses: Bitcoin-family, EVM, Tron; Solana is its ed25519 key
    let a = import(&s, json!({ "Type": "watch", "Key": "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4" }))["Keys"][0].clone();
    assert_eq!((a["PublicKey"].clone(), a["Addresses"]["bitcoin:p2wpkh"].clone()), (Value::Null, json!("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")));
    let aid = a["Id"].as_str().unwrap();
    assert_eq!(ok("lookup", json!({ "Session": s, "Address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }))["Key"], aid);
    assert_eq!(ok("lookup", json!({ "Session": s, "Script": "0014751e76e8199196d454941c45d1b3a323f1433bd6" }))["Key"], aid);
    assert!(call("export", json!({ "Session": s, "Key": aid, "Format": "hex" })).unwrap_err().contains("watch-only"));
    let tb = import(&s, json!({ "Type": "watch", "Address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" }))["Keys"][0].clone();
    assert_eq!(tb["Addresses"]["bitcoin-testnet:p2wpkh"], "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
    let evm = import(&s, json!({ "Type": "watch", "Key": "0x9858effd232b4033e47d90003d41ec34ecaeda94" }))["Keys"][0].clone();
    assert_eq!(evm["Addresses"]["evm"], "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": "0x9858EFFD232B4033E47d90003D41EC34EcaEda94" })).unwrap_err().contains("checksum"));
    let tron = import(&s, json!({ "Type": "watch", "Key": "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH" }))["Keys"][0].clone();
    assert_eq!(tron["Addresses"]["tron"], "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH");
    let sol = import(&s, json!({ "Type": "watch", "Key": "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk" }))["Keys"][0].clone();
    assert_eq!((sol["Curve"].clone(), sol["Addresses"]["solana"].clone()), (json!("ed25519"), json!("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk")));
    let sid = sol["Id"].as_str().unwrap().to_string();
    assert!(call("signMessage", json!({ "Session": s, "Key": sid, "Scheme": "solana", "Message": "hi" })).unwrap_err().contains("watch-only"));
    with_session(&s, |sess| assert!(sess.with_ed25519(&sid, &mut |_| Ok(())).unwrap_err().contains("watch-only"))).unwrap();
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": "not-an-address" })).is_err());
    assert!(call("import", json!({ "Session": s, "Type": "watch", "Key": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "Chain": "litecoin" })).is_err());
    ok("close", json!({ "Session": s }));
}
