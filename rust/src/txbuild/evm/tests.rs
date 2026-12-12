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
    let t = attach_signature(&s, &sig, None, None).unwrap();
    assert_eq!(
        t.raw,
        "0x01f8630103018261a894b94f5374fce5edbc8e2a8697c15331677e6ebf0b0a825544c001a0c9519f4f2b30335884581971573fadf60c6204f59a911df35ee8a540456b2660a032f1e8e2c5dd761f9e4f88f41c8310aeaba26a8bfcdacfedfa12ec3862d37521"
    );
    // naming another sender refuses it
    assert!(attach_signature(&s, &sig, Some("0x3535353535353535353535353535353535353535"), None).is_err());
    // the right sender with a wrong v hint is still found
    let mut wrong_v = sig.clone();
    wrong_v[64] = 0;
    assert_eq!(attach_signature(&s, &wrong_v, Some(&t.from), None).unwrap().raw, t.raw);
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
    let ext = attach_signature(&s, &sig, Some("0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"), None).unwrap();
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
    // a blob or set-code type needs its own fields
    assert!(with("type", json!("eip4844")).unwrap_err().contains("gasPrice"));
    assert!(with("type", json!("eip7702")).unwrap_err().contains("gasPrice"));
    assert!(with("type", json!(5)).unwrap_err().contains("unsupported transaction type"));
    assert!(with("blobVersionedHashes", json!([BLOB_HASH])).unwrap_err().contains("gasPrice")); // → eip4844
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
    assert!(preview_raw("0x03f8", &Default::default()).unwrap_err().contains("not an EVM transaction"));
    assert!(preview_raw("0x05c0", &Default::default()).is_err());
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

// --- EIP-4844 and EIP-7702 ---

const BLOB_HASH: &str = "0x012a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c";

/// outscript's testdata/evm_typed_mainnet.json "eip4844": mainnet
/// 0xb5d8606d…, as eth_getRawTransactionByHash gives it (canonical form).
const MAINNET_4844: &str = "0x03f893018242f8843b9aca0084b2d05e00825208945a2a0698355d06cd5c4e3872d2bc6b9f6a89d39b8080c0843b9aca00e1a0012a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c01a07453fc1d43435827c55dc39b70f15283f6764ca669c2b3bdb2d67d60c1b4f6f4a00ac3648b4d76ab1befaad05b6d9f33681c388a5580ab06ccc7f6f582c1c81917";

/// outscript's testdata/evm_typed_mainnet.json "eip7702": mainnet
/// 0x0bf666df…, a sponsored delegation of 0xe8a6… to 0x69e6….
const MAINNET_7702: &str = "0x04f903d10182f3cf8452cf8b558452cf8b558303b34494e8a606ebcf5cca7c4e830a5612cb38efbf0e29d180b9030432fba9bb000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000280000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000120000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000044a9059cbb00000000000000000000000033e2458cf217cad842a3054f11755a45fba5c429000000000000000000000000000000000000000000000000000000000c380d4000000000000000000000000000000000000000000000000000000000000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000044a9059cbb0000000000000000000000009968f86863cd0b7ce2f965fba2ed2749aa36416f00000000000000000000000000000000000000000000000000000000000887e8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041364e0188f4a2b4e59a9a0347427d223d87d1611684008c11d7d0ca416cf37be854ee1d11a475543f0123d43003ddbdb34e0cdca4ae9bcf26a793a29bcfec0ec31b00000000000000000000000000000000000000000000000000000000000000c0f85cf85a019469e6bd1c4082403fc7917a61f6216552fc1a541d8001a0d17723ce6e9d25625444efe201f3d00df50c0bcd8544b2515f6e264efa3b46bea015cc0086b5c478d9cb714267953d0b84392686efe865edd388031d820b00a1d180a0fc8080e7b23652935a9484e1468f07008cc965485869417b131fb99f99fedaa5a02acd2c9d8bf486c2dcc3e3eb14ca77a7f708559bb7c2fd5c47072096c4d74dc0";
const MAINNET_7702_INPUT: &str = "0x32fba9bb000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000280000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000120000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000044a9059cbb00000000000000000000000033e2458cf217cad842a3054f11755a45fba5c429000000000000000000000000000000000000000000000000000000000c380d4000000000000000000000000000000000000000000000000000000000000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000044a9059cbb0000000000000000000000009968f86863cd0b7ce2f965fba2ed2749aa36416f00000000000000000000000000000000000000000000000000000000000887e8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041364e0188f4a2b4e59a9a0347427d223d87d1611684008c11d7d0ca416cf37be854ee1d11a475543f0123d43003ddbdb34e0cdca4ae9bcf26a793a29bcfec0ec31b00000000000000000000000000000000000000000000000000000000000000";

fn mainnet_4844_spec() -> Value {
    json!({
        "key": "", "chainId": 1, "type": "eip4844", "nonce": "0x42f8", "gas": "0x5208",
        "maxFeePerGas": "0xb2d05e00", "maxPriorityFeePerGas": "0x3b9aca00",
        "to": "0x5a2a0698355d06cd5c4e3872d2bc6b9f6a89d39b", "value": "0x0",
        "maxFeePerBlobGas": "0x3b9aca00", "blobVersionedHashes": [BLOB_HASH]
    })
}

fn mainnet_7702_spec() -> Value {
    json!({
        "key": "", "chainId": 1, "nonce": "0xf3cf", "gas": "0x3b344",
        "maxFeePerGas": "0x52cf8b55", "maxPriorityFeePerGas": "0x52cf8b55",
        "to": "0xe8a606ebcf5cca7c4e830a5612cb38efbf0e29d1", "value": "0x0", "data": MAINNET_7702_INPUT,
        "authorizationList": [{
            "chainId": "0x1", "address": "0x69e6bd1c4082403fc7917a61f6216552fc1a541d", "nonce": "0x0", "yParity": "0x1",
            "r": "0xd17723ce6e9d25625444efe201f3d00df50c0bcd8544b2515f6e264efa3b46be",
            "s": "0x15cc0086b5c478d9cb714267953d0b84392686efe865edd388031d820b00a1d1"
        }]
    })
}

/// `r ‖ s ‖ yParity` of a node's JSON.
fn sig_of(r: &str, s: &str, y: u8) -> Vec<u8> {
    let mut sig = word32(r, "r").unwrap().to_vec();
    sig.extend_from_slice(&word32(s, "s").unwrap());
    sig.push(y);
    sig
}

#[test]
fn mainnet_4844_and_7702_rebuild_from_a_spec() {
    // the spec + the mainnet signature = the mainnet bytes
    let s = spec(mainnet_4844_spec());
    let sig = sig_of("0x7453fc1d43435827c55dc39b70f15283f6764ca669c2b3bdb2d67d60c1b4f6f4", "0xac3648b4d76ab1befaad05b6d9f33681c388a5580ab06ccc7f6f582c1c81917", 1);
    let t = attach_signature(&s, &sig, Some("0x9fb23129982c993743eb9bb156af8cc8fa2ac761"), None).unwrap();
    assert_eq!(t.raw, MAINNET_4844);
    assert_eq!(t.tx_type, "eip4844");
    assert_eq!(t.hash, "0xb5d8606dd497ee6318b3e14fde9c945b28ccc38dc19b3f8faeb39a47dd83e456");
    assert!(t.network_raw.is_none());

    let s = spec(mainnet_7702_spec());
    assert_eq!(s.kind(), Some(TxKind::Eip7702), "inferred from the authorization list");
    let sig = sig_of("0xfc8080e7b23652935a9484e1468f07008cc965485869417b131fb99f99fedaa5", "0x2acd2c9d8bf486c2dcc3e3eb14ca77a7f708559bb7c2fd5c47072096c4d74dc0", 0);
    let t = attach_signature(&s, &sig, Some("0xe3abed9c348aecb545b3d717f4c7b0694741d98b"), None).unwrap();
    assert_eq!(t.raw, MAINNET_7702);
    assert_eq!(t.tx_type, "eip7702");
    assert_eq!(t.hash, "0x0bf666dfbcde3c27f46a0b709708783b1a0fb2d3718c5f699a8f9cf0fffac5af");
    assert_eq!(prepare(&s).unwrap().signing_hash, t.signing_hash);

    // a signed authorization naming another authority is refused
    let mut v = mainnet_7702_spec();
    v["authorizationList"][0]["authority"] = json!("0x3535353535353535353535353535353535353535");
    assert!(spec(v).build().unwrap_err().contains("not the expected authority"));
    // a malleable (high-s) authorization is refused
    let mut v = mainnet_7702_spec();
    v["authorizationList"][0]["s"] = json!("0xea33ff794a3b87263480bd986ac2f47a8128564fc6e2ba67378b40aac535a4b0");
    assert!(spec(v).build().unwrap_err().contains("recovers no authority"));
}

#[test]
fn mainnet_4844_and_7702_preview() {
    let p = preview_raw(MAINNET_4844, &Default::default()).unwrap();
    assert_eq!(p.tx_type, "eip4844");
    assert_eq!(p.from.as_deref().map(str::to_lowercase).as_deref(), Some("0x9fb23129982c993743eb9bb156af8cc8fa2ac761"));
    assert_eq!(p.blob_versioned_hashes, vec![BLOB_HASH.to_string()]);
    assert_eq!(p.blob_gas, Some(131_072));
    assert_eq!(p.max_fee_per_blob_gas.as_deref(), Some("1000000000"));
    assert_eq!(p.max_blob_fee_cost.as_deref(), Some("131072000000000"));
    // gas × max fee + blob gas × max blob fee
    assert_eq!(p.max_total_cost.as_deref(), Some((21_000u128 * 3_000_000_000 + 131_072_000_000_000).to_string().as_str()));
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert_eq!(codes, ["noBlobSidecar"]);

    let p = preview_raw(MAINNET_7702, &Default::default()).unwrap();
    assert_eq!(p.tx_type, "eip7702");
    assert_eq!(p.max_fee_per_gas.as_deref(), Some("1389333333"));
    let [a] = p.authorizations.as_slice() else { panic!("{:?}", p.authorizations) };
    assert_eq!(a.address, checksum(&parse_address("0x69e6bd1c4082403fc7917a61f6216552fc1a541d").unwrap()));
    assert_eq!((a.chain_id.as_str(), a.nonce, a.signed, a.revocation), ("1", 0, true, false));
    // the authority is the account the transaction calls
    assert_eq!(a.authority, p.to);
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert_eq!(codes, ["delegation"]);
    assert!(p.warnings[0].message.contains(p.to.as_deref().unwrap()) && p.warnings[0].message.contains(&a.address));
}

const DELEGATE: &str = "0x69e6bd1c4082403fc7917a61f6216552fc1a541d";
const KEY46: &str = "0x4646464646464646464646464646464646464646464646464646464646464646";
const ADDR46: &str = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F";

fn delegation(auth: Value) -> EvmTxSpec {
    spec(json!({
        "key": "k", "chainId": 1, "nonce": 7, "gas": 100000, "maxFeePerGas": "1000000000", "maxPriorityFeePerGas": "1",
        "to": ADDR46, "authorizationList": [auth]
    }))
}

fn opts(delegate: bool, any_chain: bool) -> SignOptions<'static> {
    SignOptions { confirm_delegation: delegate, confirm_any_chain: any_chain, sidecar: None }
}

#[test]
fn authorizations_signed_here_need_confirmation() {
    let keys = keys_with("k", KEY46);
    let s = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k" }));
    // plain sign, prepare and attach never sign an authorization
    assert!(sign(&keys, &s).unwrap_err().contains("ConfirmDelegation"));
    assert!(prepare(&s).unwrap_err().contains("evmSign"));
    let e = sign_with(&keys, &s, &opts(false, true)).unwrap_err();
    assert!(e.contains("ConfirmDelegation") && e.contains(ADDR46) && e.contains(&checksum(&parse_address(DELEGATE).unwrap())), "{e}");

    let t = sign_with(&keys, &s, &opts(true, false)).unwrap();
    assert_eq!(t.tx_type, "eip7702");
    assert_eq!(t.from, ADDR46);
    let tx = EvmTx::from_bytes(&hex_decode(&t.raw).unwrap()).unwrap();
    let [auth] = tx.authorization_list.as_slice() else { panic!() };
    // the sender's own authorization: the transaction's nonce + 1
    assert_eq!((auth.nonce, auth.chain_id), (8, U256::ONE));
    assert_eq!(checksum(&auth.recover_authority().unwrap()), ADDR46);
    // the same signature as outscript's own signer (RFC 6979)
    let mut theirs = EvmAuthorization::new(1u64, parse_address(DELEGATE).unwrap(), 8);
    theirs.sign(&outscript::crypto::secp256k1::SecpPrivateKey::from_bytes(&key_from_hex(KEY46)).unwrap()).unwrap();
    assert_eq!(*auth, theirs);
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert_eq!(codes, ["delegation"]);

    // the sender's authorization at another nonce would be skipped: refused
    let bad = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k", "nonce": 7 }));
    assert!(sign_with(&keys, &bad, &opts(true, false)).unwrap_err().contains("+ 1 (8)"));
    // and so is a pre-signed one, once the sender is known
    let mut at7 = EvmAuthorization::new(1u64, parse_address(DELEGATE).unwrap(), 7);
    at7.sign(&outscript::crypto::secp256k1::SecpPrivateKey::from_bytes(&key_from_hex(KEY46)).unwrap()).unwrap();
    let mut pre = serde_json::to_value(&s).unwrap();
    pre["authorizationList"][0] = json!({
        "chainId": 1, "address": DELEGATE, "nonce": 7, "yParity": at7.y_parity, "r": hex_encode(&at7.r), "s": hex_encode(&at7.s)
    });
    assert!(spec(pre.clone()).build().is_ok(), "the sender is not known yet");
    assert!(sign(&keys, &spec(pre.clone())).unwrap_err().contains("+ 1 (8)"));
    // the preview of it says so, once it knows the sender
    let mut ps = spec(pre);
    ps.from = Some(ADDR46.into());
    let codes: Vec<&str> = preview_spec(&ps, &Default::default()).unwrap().warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&"authorizationNonce"), "{codes:?}");
    // another key's authorization needs its nonce
    let mut keys2 = keys_with("k", KEY46);
    keys2.add_secp256k1("other", [7; 32]);
    let other = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "other" }));
    assert!(sign_with(&keys2, &other, &opts(true, false)).unwrap_err().contains("nonce is missing"));
    let other = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "other", "nonce": 0 }));
    let t = sign_with(&keys2, &other, &opts(true, false)).unwrap();
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    assert_ne!(p.authorizations[0].authority, p.from);

    // chain id 0: valid everywhere, a confirmation of its own
    let any = delegation(json!({ "chainId": 0, "address": DELEGATE, "key": "k" }));
    assert!(sign_with(&keys, &any, &opts(true, false)).unwrap_err().contains("ConfirmAnyChain"));
    let t = sign_with(&keys, &any, &opts(true, true)).unwrap();
    let codes: Vec<&str> = preview_raw(&t.raw, &Default::default()).unwrap().warnings.iter().map(|w| w.code).collect();
    assert_eq!(codes, ["delegation", "delegationAnyChain"]);
    // another chain's authorization would be skipped: refused
    let foreign = delegation(json!({ "chainId": 10, "address": DELEGATE, "key": "k" }));
    assert!(sign_with(&keys, &foreign, &opts(true, true)).unwrap_err().contains("chain 10"));
    // chainId has no default
    let mut v = serde_json::to_value(&delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k" }))).unwrap();
    v["authorizationList"][0].as_object_mut().unwrap().remove("chainId");
    assert!(serde_json::from_value::<EvmTxSpec>(v).unwrap_err().to_string().contains("chainId"));

    // revoking (the zero address) needs no delegation confirmation
    let revoke = delegation(json!({ "chainId": 1, "address": "0x0000000000000000000000000000000000000000", "key": "k" }));
    let t = sign_with(&keys, &revoke, &SignOptions::default()).unwrap();
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    assert!(p.authorizations[0].revocation);
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert_eq!(codes, ["revokeDelegation"]);
    // ...but a revocation on every chain still needs ConfirmAnyChain
    let revoke_any = delegation(json!({ "chainId": 0, "address": "0x0000000000000000000000000000000000000000", "key": "k" }));
    assert!(sign_with(&keys, &revoke_any, &SignOptions::default()).unwrap_err().contains("ConfirmAnyChain"));
}

#[test]
fn set_code_and_blob_shapes_are_checked() {
    let keys = keys_with("k", KEY46);
    // a set-code or blob transaction cannot create a contract
    let mut v = serde_json::to_value(&delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k" }))).unwrap();
    v.as_object_mut().unwrap().remove("to");
    v["data"] = json!("0x6000");
    assert!(spec(v).build_unsigned_authorizations().unwrap_err().contains("cannot create a contract"));
    // an empty list, or a list on another type
    let mut v = serde_json::to_value(&delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k" }))).unwrap();
    v["type"] = json!("eip1559");
    assert!(spec(v.clone()).build_unsigned_authorizations().unwrap_err().contains("for an eip7702"));
    v["type"] = json!("eip7702");
    v["authorizationList"] = json!([]);
    assert!(spec(v).build().unwrap_err().contains("at least one authorization"));
    // both a key and a signature
    let both = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k", "nonce": 8, "yParity": 0, "r": "0x01", "s": "0x01" }));
    assert!(sign_with(&keys, &both, &opts(true, true)).unwrap_err().contains("not both"));
    // the preview of a spec with an authorization still to sign
    let mut s = delegation(json!({ "chainId": 1, "address": DELEGATE, "key": "k", "authority": ADDR46 }));
    s.from = Some(ADDR46.into());
    let p = preview_spec(&s, &Default::default()).unwrap();
    assert_eq!((p.authorizations[0].nonce, p.authorizations[0].signed), (8, false));
    assert_eq!(p.authorizations[0].authority.as_deref(), Some(ADDR46));
    let codes: Vec<&str> = p.warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&"unsignedAuthorization") && codes.contains(&"delegation"), "{codes:?}");

    // blobs: version 0x01 hashes, a max blob fee, a `to`
    let mut b = mainnet_4844_spec();
    b["blobVersionedHashes"] = json!(["0x022a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c"]);
    assert!(spec(b).build().unwrap_err().contains("version 0x02"));
    let mut b = mainnet_4844_spec();
    b["blobVersionedHashes"] = json!([]);
    assert!(spec(b).build().unwrap_err().contains("at least one blob"));
    let mut b = mainnet_4844_spec();
    b.as_object_mut().unwrap().remove("maxFeePerBlobGas");
    assert!(spec(b).build().unwrap_err().contains("maxFeePerBlobGas"));
    let mut b = mainnet_4844_spec();
    b["type"] = json!("eip1559");
    assert!(spec(b).build().unwrap_err().contains("for an eip4844"));
}

/// The zero blob, whose KZG commitment (and proof) is the point at
/// infinity: a sidecar that needs no KZG library to write.
fn zero_blob_sidecar(proofs: usize) -> BlobSidecarSpec {
    let mut infinity = vec![0u8; 48];
    infinity[0] = 0xc0;
    BlobSidecarSpec {
        blobs: vec![hex_encode(&vec![0u8; 131_072])],
        commitments: vec![hex_encode(&infinity)],
        proofs: vec![hex_encode(&infinity); proofs],
        version: None,
    }
}

#[test]
fn blob_sidecar_gives_the_network_form() {
    let keys = keys_with("k", KEY46);
    let sc = zero_blob_sidecar(1);
    let hash = hex_encode(&EvmBlobSidecar::versioned_hash(&word48(&sc.commitments[0])));
    let mut v = mainnet_4844_spec();
    v["key"] = json!("k");
    v["blobVersionedHashes"] = json!([hash]);
    let s = spec(v);
    for (sidecar, version) in [(zero_blob_sidecar(1), 0u8), (zero_blob_sidecar(CELL_PROOFS_PER_BLOB), 1)] {
        let t = sign_with(&keys, &s, &SignOptions { sidecar: Some(&sidecar), ..Default::default() }).unwrap();
        let net = t.network_raw.clone().unwrap();
        assert_eq!(t.broadcast_raw(), net);
        let back = EvmTx::parse_network_transaction(&hex_decode(&net).unwrap()).unwrap();
        assert_eq!(hex_encode(&back.hash().unwrap()), t.hash);
        assert_eq!(back.blob_sidecar.as_ref().unwrap().version, version);
        // the canonical form is the one signed and hashed
        assert_eq!(t.raw, sign(&keys, &s).unwrap().raw);
        let p = preview_raw(&net, &Default::default()).unwrap();
        assert_eq!((p.blob_sidecar_version, p.hash.as_deref()), (Some(version), Some(t.hash.as_str())));
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert!(online::parse_for_broadcast(&hex_decode(&net).unwrap()).is_ok());
    }
    // nodes do not take the canonical form
    let canonical = sign(&keys, &s).unwrap().raw;
    assert!(online::parse_for_broadcast(&hex_decode(&canonical).unwrap()).unwrap_err().contains("network form"));
    // a sidecar of other blobs is refused
    let e = sign_with(&keys, &spec(mainnet_4844_spec()).with_key("k"), &SignOptions { sidecar: Some(&sc), ..Default::default() }).unwrap_err();
    assert!(e.contains("does not match"), "{e}");
    // and one on another type
    let plain = spec(json!({"key": "k", "chainId": 1, "nonce": 0, "gas": 21000, "gasPrice": "1", "to": ADDR46}));
    assert!(sign_with(&keys, &plain, &SignOptions { sidecar: Some(&sc), ..Default::default() }).unwrap_err().contains("eip4844"));
}

fn word48(h: &str) -> [u8; 48] {
    hex_decode(h).unwrap().try_into().unwrap()
}

impl EvmTxSpec {
    fn with_key(mut self, k: &str) -> Self {
        self.key = k.into();
        self
    }
}

#[test]
fn a_lone_authorization() {
    let keys = keys_with("k", KEY46);
    let a = |v: Value| serde_json::from_value::<AuthorizationSpec>(v).unwrap();
    let want = a(json!({ "chainId": 1, "address": DELEGATE, "nonce": 3 }));
    assert!(sign_authorization(&keys, "k", &want, &SignOptions::default()).unwrap_err().contains("ConfirmDelegation"));
    let out = sign_authorization(&keys, "k", &want, &opts(true, false)).unwrap();
    assert_eq!(out.authority, ADDR46);
    assert!(!out.revocation);
    assert_eq!(out.warnings.iter().map(|w| w.code).collect::<Vec<_>>(), ["delegation"]);
    // the output is an authorizationList entry that checks out
    let back = out.authorization.to_signed(0).unwrap();
    assert_eq!(hex_encode(&back.signing_hash()), out.signing_hash);
    assert_eq!(checksum(&back.recover_authority().unwrap()), ADDR46);
    // a sponsor carries it: the authority is not the sender
    let mut s = delegation(serde_json::to_value(&out.authorization).unwrap());
    s.key = "sponsor".into();
    let mut keys2 = keys_with("k", KEY46);
    keys2.add_secp256k1("sponsor", [9; 32]);
    let t = sign(&keys2, &s).unwrap();
    let p = preview_raw(&t.raw, &Default::default()).unwrap();
    assert_eq!(p.authorizations[0].authority.as_deref(), Some(ADDR46));
    // no nonce, no default
    let no_nonce = a(json!({ "chainId": 1, "address": DELEGATE }));
    assert!(sign_authorization(&keys, "k", &no_nonce, &opts(true, true)).unwrap_err().contains("nonce"));
}
