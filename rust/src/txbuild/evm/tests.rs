use super::*;
use crate::txbuild::MapKeys;
use serde_json::json;

fn key_from_hex(h: &str) -> [u8; 32] {
    let b = hex_decode(h).unwrap();
    let mut k = [0u8; 32];
    k.copy_from_slice(&b);
    k
}

fn keys_with(handle: &str, secret: &str) -> MapKeys {
    let mut k = MapKeys::new();
    k.add_secp256k1(handle, key_from_hex(secret));
    k
}

fn spec(v: Value) -> EvmTxSpec {
    serde_json::from_value(v).unwrap()
}

// The example of the EIP-155 specification,
// https://eips.ethereum.org/EIPS/eip-155#example
#[test]
fn eip155_spec_example() {
    let keys = keys_with("k", "0x4646464646464646464646464646464646464646464646464646464646464646");
    let s = spec(json!({
        "key": "k", "chainId": 1, "type": "legacy", "nonce": 9, "gasPrice": "20000000000", "gas": 21000,
        "to": "0x3535353535353535353535353535353535353535", "value": "1000000000000000000"
    }));
    let u = prepare(&s).unwrap();
    assert_eq!(u.unsigned, "0xec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
    assert_eq!(u.signing_hash, "0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
    let t = sign(&keys, &s).unwrap();
    assert_eq!(
        t.raw,
        "0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
    );
    assert_eq!(t.from, "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F");
    assert_eq!(t.hash, hex_encode(&keccak256(&hex_decode(&t.raw).unwrap())));
    assert_eq!(key_address(&keys, "k").unwrap(), t.from);
}

/// One case of ethers.js' `testcases/transactions.json.gz`
/// (https://github.com/ethers-io/ethers.js/tree/main/testcases): the same
/// transaction signed as EIP-155 legacy ("Eip155"), EIP-2930 ("Berlin") and
/// EIP-1559 ("London"), with RFC 6979 signatures.
struct EthersCase {
    name: &'static str,
    key: &'static str,
    tx: &'static str,
    unsigned_eip155: &'static str,
    signed_eip155: &'static str,
    unsigned_berlin: &'static str,
    signed_berlin: &'static str,
    unsigned_london: &'static str,
    signed_london: &'static str,
}

const ETHERS_CASES: &[EthersCase] = &[
    EthersCase {
        name: "random-2",
        key: "0xa248ca1e9bd9c10fb163baefd567da6658f7419f3b7ec8bb13800ef2c546cdc9",
        tx: r#"{"to":"0xD0F118AFa9C2c9cc50F10d94cCC1cbDda2758b36","nonce":15,"gasLimit":"0x331bce0f90","gasPrice":"0xe15a1b","maxFeePerGas":"0x58e8d1dda1","maxPriorityFeePerGas":"0x91bcff","data":"0xe0d1a7227d34c2ca72e3c0","value":"0x91e32e2f5a","accessList":[{"address":"0x032f5546f1B932555cB43e2b16C844d118078430","storageKeys":[]}],"chainId":"0xac9f74e3"}"#,
        unsigned_eip155: "0xf8390f83e15a1b85331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c084ac9f74e38080",
        signed_eip155: "0xf87a0f83e15a1b85331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c08501593ee9e9a0f42dbeea4337d8b48ed8f2bc257c83eb16725af6f3077e99fba6bac48c5e65f8a01869eaf77bc621843ba6c8b23919f7c9ebf0ac0001a840045609e1e96f14ab5a",
        unsigned_berlin: "0x01f84f84ac9f74e30f83e15a1b85331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c0",
        signed_berlin: "0x01f89284ac9f74e30f83e15a1b85331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c080a05cc5457e6561e9831b8e52fb09765dc00eaa07ba68f05dc7558ad0dab2d2b8c3a020c19425fafafdc458dd119f6a59780fc4dd3bbd7ae65f351d3adf5b217d2f4e",
        unsigned_london: "0x02f85584ac9f74e30f8391bcff8558e8d1dda185331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c0",
        signed_london: "0x02f89884ac9f74e30f8391bcff8558e8d1dda185331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c001a0e97853a3f394ebb19b1a152324c7f3f7ffde2e2a0dfa295dc61f8788dcfebe00a02f0c9626e967c4494ccd02f4e60c840ecce64216438f051efa95f0b8f196f7c9",
    },
    EthersCase {
        name: "random-25",
        key: "0xe81f01e0b6a747274a2c74800e1c5e8d98e793c508605de14b557517086a154a",
        tx: r#"{"to":"0xCF3Aae72e10af9157ca91a07aacB76FF5F4E714b","nonce":941,"gasLimit":"0x4e2767a5","gasPrice":"0xb7dbab6d","maxFeePerGas":"0x917fe51b9396d7","maxPriorityFeePerGas":"0x00c0f6","data":"0x151c1c2efc8678b90a90db505c748b8a3af7c2de","value":"0x40a3c72c","accessList":[{"address":"0x5382A3B7AE58E3b83ed04B361Dd24e858604e086","storageKeys":["0xf9f0fff83c5992655ea60b4ee4d87962402cf1e24ad838b2dff3ce1ceb5cf89d"]}],"chainId":"0x8080"}"#,
        unsigned_eip155: "",
        signed_eip155: "",
        unsigned_berlin: "0x01f8798280808203ad84b7dbab6d844e2767a594cf3aae72e10af9157ca91a07aacb76ff5f4e714b8440a3c72c94151c1c2efc8678b90a90db505c748b8a3af7c2def838f7945382a3b7ae58e3b83ed04b361dd24e858604e086e1a0f9f0fff83c5992655ea60b4ee4d87962402cf1e24ad838b2dff3ce1ceb5cf89d",
        signed_berlin: "0x01f8bc8280808203ad84b7dbab6d844e2767a594cf3aae72e10af9157ca91a07aacb76ff5f4e714b8440a3c72c94151c1c2efc8678b90a90db505c748b8a3af7c2def838f7945382a3b7ae58e3b83ed04b361dd24e858604e086e1a0f9f0fff83c5992655ea60b4ee4d87962402cf1e24ad838b2dff3ce1ceb5cf89d01a07b8c32f20b1286cf27a448045d2f7e3a1470508fd026ddbd0dd0e07c0631c9dca071f50cbb7dc155ce8fce9b71f951e0f5113e59cd4bc5293c8d30d416530704c5",
        unsigned_london: "0x02f87f8280808203ad82c0f687917fe51b9396d7844e2767a594cf3aae72e10af9157ca91a07aacb76ff5f4e714b8440a3c72c94151c1c2efc8678b90a90db505c748b8a3af7c2def838f7945382a3b7ae58e3b83ed04b361dd24e858604e086e1a0f9f0fff83c5992655ea60b4ee4d87962402cf1e24ad838b2dff3ce1ceb5cf89d",
        signed_london: "0x02f8c28280808203ad82c0f687917fe51b9396d7844e2767a594cf3aae72e10af9157ca91a07aacb76ff5f4e714b8440a3c72c94151c1c2efc8678b90a90db505c748b8a3af7c2def838f7945382a3b7ae58e3b83ed04b361dd24e858604e086e1a0f9f0fff83c5992655ea60b4ee4d87962402cf1e24ad838b2dff3ce1ceb5cf89d01a0734f9c033c0ef450e5da4d10f9f90a8b209b49e0315bb08a448ff56fe457ad42a079d28d004765bd0dff0bdd80c3f44dcaa20902105f98760510d326918fd98282",
    },
];

#[test]
fn ethers_vectors_legacy_2930_1559() {
    for c in ETHERS_CASES {
        let keys = keys_with("k", c.key);
        let t: Value = serde_json::from_str(c.tx).unwrap();
        let base = |kind: &str| {
            let mut s = json!({
                "key": "k", "chainId": t["chainId"], "type": kind, "nonce": t["nonce"], "gasLimit": t["gasLimit"],
                "to": t["to"], "value": t["value"], "data": t["data"],
            });
            match kind {
                "eip1559" => {
                    s["maxFeePerGas"] = t["maxFeePerGas"].clone();
                    s["maxPriorityFeePerGas"] = t["maxPriorityFeePerGas"].clone();
                }
                _ => s["gasPrice"] = t["gasPrice"].clone(),
            }
            if kind != "legacy" {
                s["accessList"] = t["accessList"].clone();
            }
            spec(s)
        };
        let mut checks = vec![("eip2930", c.unsigned_berlin, c.signed_berlin), ("eip1559", c.unsigned_london, c.signed_london)];
        if !c.signed_eip155.is_empty() {
            checks.push(("legacy", c.unsigned_eip155, c.signed_eip155));
        }
        for (kind, unsigned, signed) in checks {
            let s = base(kind);
            assert_eq!(prepare(&s).unwrap().unsigned, unsigned, "{} {kind} unsigned", c.name);
            let out = sign(&keys, &s).unwrap();
            assert_eq!(out.raw, signed, "{} {kind} signed", c.name);
            assert_eq!(out.tx_type, kind);
            // decode → recover gives back the key's address and the same fields
            let p = preview_raw(&out.raw, &Default::default()).unwrap();
            assert_eq!(p.from.as_deref(), Some(out.from.as_str()));
            assert_eq!(p.hash.as_deref(), Some(out.hash.as_str()));
            assert_eq!(p.to.as_deref(), t["to"].as_str());
            assert_eq!(p.data, t["data"].as_str().unwrap());
            if kind != "legacy" {
                assert_eq!(serde_json::to_value(&p.access_list).unwrap(), t["accessList"]);
            }
            // the unsigned encoding previews too
            let pu = preview_raw(unsigned, &Default::default()).unwrap();
            assert!(!pu.signed);
            assert_eq!(pu.chain_id, p.chain_id);
            assert_eq!(pu.signing_hash, out.signing_hash);
        }
    }
}

// go-ethereum core/types/transaction_test.go: emptyEip2718Tx / signedEip2718Tx
// (TestEIP2718TransactionSigHash, TestEIP2718TransactionEncode).
#[test]
fn geth_eip2930_vector_with_external_signature() {
    let s = spec(json!({
        "key": "unused", "chainId": 1, "type": "eip2930", "nonce": 3, "gasPrice": 1, "gas": 25000,
        "to": "0xb94f5374fce5edbc8e2a8697c15331677e6ebf0b", "value": 10, "data": "0x5544"
    }));
    assert_eq!(prepare(&s).unwrap().signing_hash, "0x49b486f0ec0a60dfbbca2d30cb07c9e8ffb2a2ff41f29a1ab6737475f6ff69f3");
    let sig = hex_decode("c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b266032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d3752101").unwrap();
    let t = attach_signature(&s, &sig, None).unwrap();
    assert_eq!(
        t.raw,
        "0x01f8630103018261a894b94f5374fce5edbc8e2a8697c15331677e6ebf0b0a825544c001a0c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b2660a032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d37521"
    );
    // naming another sender refuses it
    assert!(attach_signature(&s, &sig, Some("0x3535353535353535353535353535353535353535")).is_err());
    // the right sender with a wrong v hint is still found
    let mut wrong_v = sig.clone();
    wrong_v[64] = 0;
    assert_eq!(attach_signature(&s, &wrong_v, Some(&t.from)).unwrap().raw, t.raw);
}

#[test]
fn external_signature_round_trip() {
    let keys = keys_with("k", "0x4646464646464646464646464646464646464646464646464646464646464646");
    let s = spec(json!({
        "key": "k", "chainId": 137, "nonce": 0, "gas": 21000, "maxFeePerGas": "100", "maxPriorityFeePerGas": "2",
        "to": "0x3535353535353535353535353535353535353535", "value": "0x1"
    }));
    let u = prepare(&s).unwrap();
    let digest: [u8; 32] = hex_decode(&u.signing_hash).unwrap().try_into().unwrap();
    let (r, ss, parity, _) = sign_digest(&keys, "k", &digest).unwrap();
    let mut sig = r.to_vec();
    sig.extend_from_slice(&ss);
    sig.push(27 + parity);
    let ext = attach_signature(&s, &sig, Some("0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F")).unwrap();
    assert_eq!(ext.raw, sign(&keys, &s).unwrap().raw);
}

#[test]
fn spec_validation() {
    let ok = json!({
        "key": "k", "chainId": 1, "nonce": 0, "gas": 21000, "gasPrice": "1",
        "to": "0x3535353535353535353535353535353535353535"
    });
    assert!(spec(ok.clone()).build().is_ok());
    let with = |k: &str, v: Value| {
        let mut s = ok.clone();
        s[k] = v;
        serde_json::from_value::<EvmTxSpec>(s).map_err(|e| e.to_string()).and_then(|s| s.build().map(|_| ()))
    };
    assert!(with("chainId", json!(0)).is_err());
    assert!(with("gas", json!(20999)).is_err());
    assert!(with("maxFeePerGas", json!("5")).is_err()); // mixed with gasPrice
    assert!(with("to", json!("0x3535")).is_err());
    assert!(with("to", json!("0x52908400098527886e0F7030069857D2E4169EE7")).unwrap_err().contains("checksum"));
    assert!(with("to", json!("0x")).is_err()); // creation without init code
    assert!(with("value", json!("-1")).is_err());
    assert!(with("value", json!(1.5)).is_err());
    assert!(with("data", json!("0xabc")).is_err());
    assert!(with("typo", json!(1)).is_err());
    assert!(with("type", json!("eip4844")).is_err());
    assert!(with("accessList", json!([{"address": "0x3535353535353535353535353535353535353535"}])).is_ok()); // → eip2930
    assert!(with("type", json!("legacy")).is_ok());
    let mut legacy_al = ok.clone();
    legacy_al["type"] = json!("legacy");
    legacy_al["accessList"] = json!([{"address": "0x3535353535353535353535353535353535353535"}]);
    assert!(spec(legacy_al).build().is_err());
    // tip above max
    let s = spec(json!({"key": "k", "chainId": 1, "nonce": 0, "gas": 21000, "maxFeePerGas": "1", "maxPriorityFeePerGas": "2", "to": "0x3535353535353535353535353535353535353535"}));
    assert!(s.build().unwrap_err().contains("above"));
    // missing pieces
    let s = spec(json!({"key": "k", "chainId": 1, "to": "0x3535353535353535353535353535353535353535"}));
    assert!(s.build().is_err());
    // the spec round-trips through JSON
    let s = spec(ok);
    let back: EvmTxSpec = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert_eq!(prepare(&back).unwrap().unsigned, prepare(&s).unwrap().unsigned);
}

#[test]
fn calls_build_calldata() {
    let base = json!({
        "key": "k", "chainId": 1, "nonce": 0, "gas": 60000, "gasPrice": "1",
        "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7"
    });
    let with_call = |c: Value| {
        let mut s = base.clone();
        s["call"] = c;
        serde_json::from_value::<EvmTxSpec>(s).map_err(|e| e.to_string()).and_then(|s| s.build())
    };
    let t = with_call(json!({"kind": "erc20Transfer", "to": "0x3535353535353535353535353535353535353535", "amount": "1.5", "decimals": 6})).unwrap();
    assert_eq!(
        hex_encode(&t.data),
        "0xa9059cbb0000000000000000000000003535353535353535353535353535353535353535000000000000000000000000000000000000000000000000000000000016e360"
    );
    let abi = with_call(json!({"kind": "abi", "signature": "transfer(address,uint256)", "args": ["0x3535353535353535353535353535353535353535", "1500000"]})).unwrap();
    assert_eq!(abi.data, t.data);
    assert!(with_call(json!({"kind": "erc20Transfer", "to": "0x3535353535353535353535353535353535353535", "amount": "1.5"})).unwrap_err().contains("decimals"));
    assert!(with_call(json!({"kind": "erc20Transfer", "to": "0x3535353535353535353535353535353535353535", "amount": "1.0000001", "decimals": 6})).is_err());
    let a = with_call(json!({"kind": "erc20Approve", "spender": "0x3535353535353535353535353535353535353535", "amount": "max"})).unwrap();
    assert_eq!(&a.data[36..], &[0xff; 32]);
    let raw = with_call(json!({"kind": "raw", "data": "0xd0e30db0"})).unwrap();
    assert_eq!(raw.data, vec![0xd0, 0xe3, 0x0d, 0xb0]);
    assert!(with_call(json!({"kind": "nope"})).is_err());
    // data and call together are ambiguous
    let mut both = base.clone();
    both["data"] = json!("0x00");
    both["call"] = json!({"kind": "raw", "data": "0x01"});
    assert!(spec(both).build().is_err());
    // an ERC-20 call with ether attached is refused
    let mut v = base.clone();
    v["value"] = json!("1");
    v["call"] = json!({"kind": "erc20Approve", "spender": "0x3535353535353535353535353535353535353535", "amount": "1", "decimals": 0});
    assert!(spec(v).build().is_err());
}

#[test]
fn preview_warns() {
    let keys = keys_with("k", "0x4646464646464646464646464646464646464646464646464646464646464646");
    let approve = spec(json!({
        "key": "k", "chainId": 1, "nonce": 4, "gas": 60000, "maxFeePerGas": "1000000000", "maxPriorityFeePerGas": "1",
        "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        "call": {"kind": "erc20Approve", "spender": "0x3535353535353535353535353535353535353535", "amount": "max"}
    }));
    let t = sign(&keys, &approve).unwrap();
    let p = preview_raw(&t.raw, &PreviewOptions { balance: Some(Quantity(U256::from(1u8))), signatures: vec![] }).unwrap();
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&"unlimitedApproval"), "{codes:?}");
    assert!(codes.contains(&"insufficientBalance"), "{codes:?}");
    assert_eq!(p.call.as_ref().unwrap().signature.as_deref(), Some("approve(address,uint256)"));
    assert_eq!(p.max_fee_cost.as_deref(), Some("60000000000000"));
    assert_eq!(p.chain_id, 1);
    assert_eq!(p.native_decimals, 18);

    // contract creation on a chain nobody knows
    let create = spec(json!({
        "key": "k", "chainId": 987654321987u64, "nonce": 0, "gas": 100000, "gasPrice": "1", "data": "0x6000"
    }));
    let t = sign(&keys, &create).unwrap();
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&"contractCreation") && codes.contains(&"unknownChain"), "{codes:?}");
    assert!(p.to.is_none());
    // the CREATE address of 0x9d8A…'s nonce 0
    assert_eq!(p.contract_address, Some(create_address(&parse_address(&t.from).unwrap(), 0)));

    // a signature recognised from the caller's list
    let custom = spec(json!({
        "key": "k", "chainId": 1, "nonce": 0, "gas": 90000, "gasPrice": "1", "to": "0x3535353535353535353535353535353535353535",
        "call": {"kind": "abi", "signature": "swap((address,uint256)[] legs, bytes data)", "args": [[["0x3535353535353535353535353535353535353535", 7]], "0xbeef"]}
    }));
    let t = sign(&keys, &custom).unwrap();
    let opts = PreviewOptions { balance: None, signatures: vec!["function swap((address token, uint256 amount)[] legs, bytes data)".into()] };
    let p = preview_raw(&t.raw, &opts).unwrap();
    let call = p.call.unwrap();
    assert_eq!(call.signature.as_deref(), Some("swap((address,uint256)[],bytes)"));
    assert_eq!(call.args.unwrap()[0].value, json!([["0x3535353535353535353535353535353535353535", "7"]]));
    // unknown without it
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    assert!(p.call.unwrap().signature.is_none());
}

#[test]
fn preview_of_mainnet_vectors() {
    // outscript's mainnet EIP-1559 vector: parses, recovers, and is not ours
    let raw = "0x02f87101830bdfbb80850243e1963982798e94e866fecdb429c72c30868d3582192a878298698487d3c0ba13571e2080c080a08032999a5ae9477f5f52134c9dc1690d1e25d0bb78ef0f22b949afd0df73a9e4a07106563a788499eb370a48e7c86c08e357866fcc12867a8c530b5ca22175e784";
    let p = preview_raw(raw, &Default::default()).unwrap();
    assert_eq!(p.tx_type, "eip1559");
    assert!(p.from.is_some());
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    assert_eq!(p.chain_name.as_deref().map(|n| n.contains("Ethereum")), Some(true));
    assert!(preview_raw("0x03f8", &Default::default()).unwrap_err().contains("not supported"));
    assert!(preview_raw("0xzz", &Default::default()).is_err());
}

// EIP-712 spec "Mail" example (https://eips.ethereum.org/EIPS/eip-712,
// assets/eip-712/Example.js): key = keccak256("cow"), signature v=28,
// r=0x4355c47d…, s=0x07299936….
#[test]
fn eip712_spec_example() {
    let mail = r#"{
        "types": {
            "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
            "Person": [{"name":"name","type":"string"},{"name":"wallet","type":"address"}],
            "Mail": [{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]
        },
        "primaryType": "Mail",
        "domain": {"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
        "message": {
            "from": {"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
            "to": {"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
            "contents": "Hello, Bob!"
        }
    }"#;
    let mut keys = MapKeys::new();
    keys.add_secp256k1("cow", keccak256(b"cow"));
    let s = sign_typed_data(&keys, "cow", mail).unwrap();
    assert_eq!(s.address, "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826");
    assert_eq!(s.digest, "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    assert_eq!(
        s.signature,
        "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c"
    );
}

#[test]
fn personal_sign_recovers() {
    let keys = keys_with("k", "0x4646464646464646464646464646464646464646464646464646464646464646");
    let s = personal_sign(&keys, "k", b"hello KeyTool").unwrap();
    let sig = hex_decode(&s.signature).unwrap();
    assert_eq!(crate::evm::personal_ec_recover(b"hello KeyTool", &sig).unwrap(), s.address);
    assert!(sig[64] == 27 || sig[64] == 28);
    assert!(personal_sign(&keys, "missing", b"x").is_err());
}

#[test]
fn bad_keys_are_refused() {
    let mut keys = MapKeys::new();
    keys.add_secp256k1("zero", [0; 32]);
    keys.add_ed25519_seed("ed", [1; 32]);
    let s = spec(json!({"key": "zero", "chainId": 1, "nonce": 0, "gas": 21000, "gasPrice": "1", "to": "0x3535353535353535353535353535353535353535"}));
    assert!(sign(&keys, &s).is_err());
    let mut s2 = s.clone();
    s2.key = "ed".into();
    assert!(sign(&keys, &s2).is_err());
    // an expected `from` that is not the key's address
    let keys = keys_with("k", "0x4646464646464646464646464646464646464646464646464646464646464646");
    let mut s3 = s.clone();
    s3.key = "k".into();
    s3.from = Some("0x3535353535353535353535353535353535353535".into());
    assert!(sign(&keys, &s3).unwrap_err().contains("not the expected sender"));
}

// G4 / VERI-001: the KeyTool applies the EIP-55 rule every other EVM signer
// does (crate::evm::check_address), to `to` and to the addresses of the calls
// it encodes; an address without a checksum is accepted and flagged in the
// preview.
#[test]
fn eip55_rule_matches_the_wallet_signers() {
    let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let lower = good.to_lowercase();
    let base = |to: &str| json!({ "key": "k", "chainId": 1, "nonce": 0, "gas": 60000, "gasPrice": "1", "to": to });
    let build = |v: Value| spec(v).build();
    let codes = |v: Value| -> Vec<&'static str> {
        preview_spec(&spec(v), &Default::default()).unwrap().warnings.iter().map(|w| w.code).collect()
    };
    for to in [good, bad, lower.as_str(), "0x0x5aAeb6053F3E94C9b9A09f33669435E7Ef1Be"] {
        assert_eq!(build(base(to)).is_ok(), crate::evm::check_address(to).is_ok(), "{to}");
    }
    assert!(build(base(bad)).unwrap_err().contains("bad EIP-55 checksum"));
    assert!(!codes(base(good)).contains(&"noChecksum"));
    assert!(codes(base(&lower)).contains(&"noChecksum"));

    let token = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
    let call = |kind: &str, field: &str, addr: &str| {
        let mut v = base(token);
        v["call"] = json!({ "kind": kind, field: addr, "amount": "1", "decimals": 0 });
        v
    };
    for (kind, field) in [("erc20Transfer", "to"), ("erc20Approve", "spender")] {
        assert!(build(call(kind, field, bad)).unwrap_err().contains("bad EIP-55 checksum"), "{kind}");
        assert!(!codes(call(kind, field, good)).contains(&"noChecksum"), "{kind}");
        assert!(codes(call(kind, field, &lower)).contains(&"noChecksum"), "{kind}");
    }
    let mut abi = base(token);
    abi["call"] = json!({ "kind": "abi", "signature": "transfer(address,uint256)", "args": [bad, "1"] });
    assert!(build(abi).unwrap_err().contains("bad EIP-55 checksum"));
}
