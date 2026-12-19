//! Byte-exact vectors were generated with @solana/web3.js 1.99.0 and
//! @solana/spl-token 0.4.15 (Node), keys from `Keypair.fromSeed`:
//! A = seed [1; 32], B = seed [2; 32]; T = [0x33; 32], N = [0x22; 32],
//! M (mint) = [0x44; 32], R (token recipient) = [0x55; 32]; blockhash
//! [7; 32], nonce value [9; 32]. Each was compiled with
//! `new TransactionMessage({ payerKey, recentBlockhash, instructions })
//! .compileToLegacyMessage()` and signed with `VersionedTransaction.sign`:
//!
//! - TRANSFER_TX: `SystemProgram.transfer(A → T, 1000000)`, payer A.
//! - NONCE_TX: `SystemProgram.nonceAdvance(N, A)` then the same transfer,
//!   anchored on the nonce value.
//! - FEE_PAYER_TX: `SystemProgram.transfer(A → T, 42)`, payer B; signed by
//!   A and B.
//! - SPL_TX: `createAssociatedTokenAccountIdempotentInstruction(B, ata(R),
//!   R, M)` then `createTransferCheckedInstruction(ata(A), M, ata(R), A,
//!   1500000n, 6)` (Token program), payer B; signed by A and B.
//!
//! Ed25519 signing is deterministic (RFC 8032), so the signatures match too.
//!
//! v0 vectors (same library versions, `compileToV0Message(tables)`, tables
//! as `AddressLookupTableAccount`s; L1 = [0x99; 32], L2 = [0x98; 32], L3 =
//! [0x97; 32], F = [0x66; 32], P = [0x77; 32]):
//!
//! - ALT_TX: `SystemProgram.transfer(A → T, 1000000)`, then the SPL_TX
//!   instructions, payer B, one table L1 = [F, T, ata(R), ata(A), M, R,
//!   System program, Token program, A]; signed by A and B. A (a signer) and
//!   the programs stay static; T, the ATAs, M and R are looked up.
//! - TWO_TABLES_TX: the same instructions, tables L1 = [F, T, M], L2 =
//!   [ata(R), T, R, ata(A)], L3 = [A, System program] (T comes from L1, the
//!   first table holding it; L3 holds nothing loadable and is left out).
//! - V0_PLAIN_TX: TRANSFER_TX's transfer as a v0 message without tables.
//! - RAW_TX: program P called with [A (writable signer), T (writable), P
//!   (read-only), F (read-only)], data 010203, payer A, table L1 = [P, F,
//!   T]: P stays static (invoked), T and F are looked up.
//!
//! The lookup table fixture `testdata/alt_4kN8L62e.json` is the mainnet
//! `getAccountInfo` reply (base64) for table
//! 4kN8L62eRc9Gb9PM3t2HGXHS38xDWN2QuGp2JU9ciDsS at slot 480691967; its
//! expected fields come from web3.js `AddressLookupTableAccount.deserialize`.

use serde_json::json;

use super::*;
use crate::txbuild::MapKeys;

pub(crate) const TRANSFER_TX: &str = concat!(
    "01b47ab7b605aa8073bd3352fc3201d264b1a0d2452627cf0728232e0b6236002150fbc16c93f3a3323f6b8d3c069a91",
    "551b96ab22efc35bfa263002630f4c4708010001038a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf37488",
    "01b40f6f5c33333333333333333333333333333333333333333333333333333333333333330000000000000000000000",
    "000000000000000000000000000000000000000000070707070707070707070707070707070707070707070707070707",
    "070707070701020200010c0200000040420f0000000000",
);
const NONCE_TX: &str = concat!(
    "01305c31b88ecc76e5d39a4f256f5dc9733b59ba680572f03e61379b613d197664bfc7aead35ab69f06d8e02c75d985b",
    "97424efc4161af705c6fee08751caf490f010002058a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf37488",
    "01b40f6f5c22222222222222222222222222222222222222222222222222222222222222223333333333333333333333",
    "333333333333333333333333333333333333333333000000000000000000000000000000000000000000000000000000",
    "000000000006a7d517192c568ee08a845f73d29788cf035c3145b21ab344d8062ea94000000909090909090909090909",
    "0909090909090909090909090909090909090909090203030104000404000000030200020c0200000040420f00000000",
    "00",
);

pub(crate) const FEE_PAYER_TX: &str = concat!(
    "02ba9848e877b02d22951924830f321dc2f934848f8fcbe044ab31ccf7d034ddc7d43b350931521b02d96837ab4bcd36",
    "d530438c1e51826e569c170e766a01500d2d9bfd129128a38af5ac7ef547eb5c23b23cbdf348a214e9ecbd408d3926af",
    "79e6c381b6fca6b6b74297aa21ee980fa2e187c7cf384bd9acce62a539fb007a08020001048139770ea87d175f56a354",
    "66c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf37488",
    "01b40f6f5c33333333333333333333333333333333333333333333333333333333333333330000000000000000000000",
    "000000000000000000000000000000000000000000070707070707070707070707070707070707070707070707070707",
    "070707070701030201020c020000002a00000000000000",
);

const SPL_TX: &str = concat!(
    "02139d80420c69cc1a5b3057481c9545e473913044010da154004fae66467a3e557f1f9d4e02559f72298b919691d89f",
    "138f791e9d2917e3bc89c344f5b6fcfc0a08709f7efdd6436493577524978dedd3f26ec4153c0c7b9d1bdc4d61526b5b",
    "74b3ac5baf67edad4870bf78ec521cb2e7c940b963bfe97f3bfadd8bfc96365208020105098139770ea87d175f56a354",
    "66c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf37488",
    "01b40f6f5c30deb17b7f48fef193e78d3b45b2dc24517731feb5e6297a984a12d980ba016fc20cff96cef5ab9ac35cfd",
    "0cce69cae7cc00d6e5d6552e94cdefff4656ba5b0c8c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7b",
    "d8dbe9f85955555555555555555555555555555555555555555555555555555555555555554444444444444444444444",
    "444444444444444444444444444444444444444444000000000000000000000000000000000000000000000000000000",
    "000000000006ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a90707070707070707070707",
    "07070707070707070707070707070707070707070702040600020506070801010804030602010a0c60e3160000000000",
    "06",
);

pub(crate) const ALT_TX: &str = concat!(
    "02a44897f0474122fd66114828520c07fec3234fac30b2d58f1b7ce3b6366be422861b0fe9395c058163d6f08961a747",
    "e58b227467529b324ba94edf775c73db0b185e317d750adb98711e3d627e1e8072be548733b4502ac907909960a9913b",
    "ced0b8ebf37b41656e83220d512d0ad5af535f3262bf784c8418f91e3284c48c0580020003058139770ea87d175f56a3",
    "5466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf374",
    "8801b40f6f5c00000000000000000000000000000000000000000000000000000000000000008c97258f4e2489f1bb3d",
    "1029148e0d830b5a1399daff1084048e7bd8dbe9f85906ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8c",
    "f5857eff00a9070707070707070707070707070707070707070707070707070707070707070703020201050c02000000",
    "40420f0000000000030600060809020401010404070906010a0c60e31600000000000601999999999999999999999999",
    "999999999999999999999999999999999999999903010203020504",
);

const TWO_TABLES_TX: &str = concat!(
    "028797213a95ea37a744ffad292b7daf57c8159d1579cd74f1aee633a65cd4f28e7f42eaa889b720fe39051433c86150",
    "6cbbdcaa5f883db3e343ed6c1e123a420b8b3fc0956300a97556b3b7c44e32d5d296b27aff775a92cd61c7b3068cacc3",
    "7b4e5ab3760e1b0dc42e11efac3e71933efebae8ab1c0b6987ab058f57bfa16d0e80020003058139770ea87d175f56a3",
    "5466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf374",
    "8801b40f6f5c00000000000000000000000000000000000000000000000000000000000000008c97258f4e2489f1bb3d",
    "1029148e0d830b5a1399daff1084048e7bd8dbe9f85906ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8c",
    "f5857eff00a9070707070707070707070707070707070707070707070707070707070707070703020201050c02000000",
    "40420f0000000000030600060908020401010404070806010a0c60e31600000000000602999999999999999999999999",
    "999999999999999999999999999999999999999901010102989898989898989898989898989898989898989898989898",
    "98989898989898980200030102",
);

const V0_PLAIN_TX: &str = concat!(
    "01cddd7a01eff820e0ef052f11f3f598a3dcaaf6e4b0060c8f64cbd689d0750feb80a96ae1925587a40e337af4d74fb6",
    "eb7d1b7ca94df0254ffd52a0312aab060080010001038a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf374",
    "8801b40f6f5c333333333333333333333333333333333333333333333333333333333333333300000000000000000000",
    "000000000000000000000000000000000000000000000707070707070707070707070707070707070707070707070707",
    "07070707070701020200010c0200000040420f000000000000",
);

const RAW_TX: &str = concat!(
    "0175841f4ec76cc5d9c7de75974ac8519a6eaf903ba3453b5ba764862927b956a1a05f34ec6cddcd99e80d324bf9555b",
    "710ef2554f9492e82b971533ffc8cdee0e80010001028a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf374",
    "8801b40f6f5c777777777777777777777777777777777777777777777777777777777777777707070707070707070707",
    "070707070707070707070707070707070707070707070101040002010303010203019999999999999999999999999999",
    "99999999999999999999999999999999999901020101",
);

fn unhex(s: &str) -> Vec<u8> {
    spec::decode_data(s, Some("hex")).unwrap()
}

fn k(b: u8) -> String {
    b58(&[b; 32])
}

fn seed_pub(b: u8) -> Pubkey {
    purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes([b; 32]).public_key().to_bytes()
}

fn keys() -> MapKeys {
    let mut m = MapKeys::new();
    m.add_ed25519_seed("a", [1; 32]);
    m.add_ed25519_seed("b", [2; 32]);
    m
}

fn a() -> String {
    b58(&seed_pub(1))
}

fn b() -> String {
    b58(&seed_pub(2))
}

fn tx_bytes(out: &serde_json::Value) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(out["transaction"].as_str().unwrap()).unwrap()
}

#[test]
fn system_transfer_matches_web3js() {
    let spec = json!({
        "feePayer": a(),
        "recentBlockhash": k(7),
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1_000_000 }],
        "signers": ["a"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(TRANSFER_TX));
    assert_eq!(out["complete"], true);
    assert_eq!(out["signedBy"][0]["key"], "a");
    // The same message as the wallet's own transfer builder.
    let msg = crate::solana::build_transfer_message(&seed_pub(1), &[0x33; 32], 1_000_000, &[7; 32]);
    assert_eq!(decode_input(out["transaction"].as_str().unwrap()).unwrap().message_bytes, msg);
    // A decimal SOL amount scales exactly.
    let mut spec = spec;
    spec["instructions"][0] = json!({ "type": "transfer", "from": a(), "to": k(0x33), "amount": "0.001" });
    assert_eq!(tx_bytes(&build_json(&spec, &keys()).unwrap()), unhex(TRANSFER_TX));
}

#[test]
fn durable_nonce_transfer_matches_web3js() {
    let spec = json!({
        "feePayer": a(),
        "nonce": { "account": k(0x22), "authority": a(), "value": k(9) },
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": "1000000" }],
        "signers": ["a"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(NONCE_TX));
    let p = &out["preview"];
    assert_eq!(p["durableNonce"]["account"], k(0x22));
    assert_eq!(p["instructions"][0]["type"], "advanceNonce");
    assert_eq!(p["instructions"][1]["info"]["sol"], "0.001");
    assert!(out["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("does not expire")));
    // Offline, the nonce value is required.
    let mut spec = spec;
    spec["nonce"].as_object_mut().unwrap().remove("value");
    assert!(build_json(&spec, &keys()).unwrap_err().contains("nonce.value"));
}

#[test]
fn separate_fee_payer_signs_both_slots() {
    let spec = json!({
        "feePayer": b(),
        "recentBlockhash": k(7),
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 42 }],
        "signers": ["a", "b"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(FEE_PAYER_TX));
    let tx = decode_input(out["transactionBase58"].as_str().unwrap()).unwrap();
    assert_eq!(tx.message.signers(), &[seed_pub(2), seed_pub(1)]);
    for (pk, sig) in tx.message.signers().iter().zip(&tx.signatures) {
        let pk = purecrypto::ec::ed25519::Ed25519PublicKey::from_bytes(*pk);
        pk.verify(&tx.message_bytes, &purecrypto::ec::ed25519::Ed25519Signature::from_bytes(*sig)).unwrap();
    }
    assert_eq!(out["signature"], b58(&tx.signatures[0]), "the fee payer's signature is the tx id");
    assert_eq!(out["preview"]["fee"]["base"], 10_000);
}

#[test]
fn spl_transfer_checked_with_ata_matches_web3js() {
    let spec = json!({
        "feePayer": b(),
        "recentBlockhash": k(7),
        "instructions": [{
            "type": "tokenTransfer", "owner": a(), "to": k(0x55), "mint": k(0x44),
            "amount": "1.5", "decimals": 6, "tokenProgram": "spl-token",
        }],
        "signers": ["a", "b"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(SPL_TX));
    let ixs = &out["preview"]["instructions"];
    assert_eq!(ixs[0]["type"], "createIdempotent");
    assert_eq!(ixs[0]["info"]["payer"], b());
    assert_eq!(ixs[0]["info"]["account"], "4HmXCC1ZUwewRgZReE8Y5kk9aBqqZ6VnutFDvumMquwc");
    assert_eq!(ixs[1]["type"], "transferChecked");
    assert_eq!(ixs[1]["info"]["source"], "E4VbB7La8Gwfj9RuJHoAk7uZMkKNJsozVQmLh3HhByjR");
    assert_eq!(ixs[1]["info"]["amount"], "1500000");
    assert_eq!(ixs[1]["info"]["uiAmount"], "1.5");
    // More decimals than the mint has is refused, not rounded.
    let mut bad = spec.clone();
    bad["instructions"][0]["amount"] = json!("1.0000001");
    assert!(build_json(&bad, &keys()).unwrap_err().contains("more than 6 decimals"));
    // Offline, decimals and the program are required.
    let mut bad = spec.clone();
    bad["instructions"][0].as_object_mut().unwrap().remove("decimals");
    assert!(build_json(&bad, &keys()).unwrap_err().contains("decimals"));
    // An off-curve recipient (an ATA, say) is flagged.
    let mut pda = spec;
    pda["instructions"][0]["to"] = json!("4HmXCC1ZUwewRgZReE8Y5kk9aBqqZ6VnutFDvumMquwc");
    let out = build_json(&pda, &keys()).unwrap();
    assert!(out["warnings"][0].as_str().unwrap().contains("not a wallet key"));
}

#[test]
fn signs_with_a_raw_scalar() {
    // A scalar key, and the seed-1 key as its clamped scalar: both sign
    // valid signatures under the expected public keys.
    let scalar = {
        let mut s = [0u8; 32];
        s[31] = 7;
        s[0] = 0x01;
        s
    };
    let seed_scalar = {
        use purecrypto::hash::{Digest, Sha512};
        let mut h = Sha512::new();
        h.update(&[1u8; 32]);
        let d = h.finalize();
        let mut a = d[..32].to_vec();
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        a.reverse();
        <[u8; 32]>::try_from(a).unwrap()
    };
    let mut m = MapKeys::new();
    m.add_ed25519_scalar("s", scalar);
    m.add_ed25519_scalar("a-scalar", seed_scalar);
    let s_pub = sign::pubkey_of(&m, "s").unwrap();
    assert_eq!(sign::pubkey_of(&m, "a-scalar").unwrap(), seed_pub(1));
    let spec = json!({
        "feePayer": b58(&s_pub),
        "recentBlockhash": k(7),
        "instructions": [
            { "type": "transfer", "from": b58(&s_pub), "to": k(0x33), "lamports": 5 },
            { "type": "transfer", "from": a(), "to": k(0x33), "lamports": 6 },
        ],
        "signers": ["s", "a-scalar"],
    });
    let out = build_json(&spec, &m).unwrap();
    assert_eq!(out["complete"], true, "{out}");
    let tx = decode_input(out["transaction"].as_str().unwrap()).unwrap();
    for (pk, sig) in tx.message.signers().iter().zip(&tx.signatures) {
        assert!(sign::verify(pk, &tx.message_bytes, sig));
    }
    // Deterministic: the same message signs the same way.
    assert_eq!(build_json(&spec, &m).unwrap()["transaction"], out["transaction"]);
}

#[test]
fn partial_export_then_completion() {
    // Only B (the fee payer) is held: A's slot stays empty and is reported.
    let mut only_b = MapKeys::new();
    only_b.add_ed25519_seed("b", [2; 32]);
    let spec = json!({
        "feePayer": b(),
        "recentBlockhash": k(7),
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 42 }],
        "signers": ["b"],
    });
    let out = build_json(&spec, &only_b).unwrap();
    assert_eq!(out["complete"], false);
    assert_eq!(out["missingSigners"], json!([a()]));
    let partial = out["transaction"].as_str().unwrap().to_string();

    // A third party signs the exported message; its signature completes it.
    use base64::Engine;
    let msg = base64::engine::general_purpose::STANDARD.decode(out["message"].as_str().unwrap()).unwrap();
    let sig_a = purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes([1; 32]).sign(&msg).to_bytes();
    let done = add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: b58(&sig_a) }], &[]).unwrap();
    assert_eq!(done["complete"], true);
    assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));

    // Or another holder of A signs the partial transaction itself.
    let mut only_a = MapKeys::new();
    only_a.add_ed25519_seed("a", [1; 32]);
    let done = sign(&partial, &only_a, &["a".into()], &[]).unwrap();
    assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));

    // A bad signature or a non-signer is refused.
    let mut bad = sig_a;
    bad[0] ^= 1;
    assert!(add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: b58(&bad) }], &[]).unwrap_err().contains("does not verify"));
    assert!(add_signatures(&partial, &[ExternalSignature { pubkey: k(0x33), signature: b58(&sig_a) }], &[]).unwrap_err().contains("not a required signer"));

    // The unsigned message alone can be signed too, and the hex form works.
    let from_msg = sign(out["messageBase58"].as_str().unwrap(), &keys(), &["a".into(), "b".into()], &[]).unwrap();
    assert_eq!(tx_bytes(&from_msg), unhex(FEE_PAYER_TX));
    let hex_sig: String = sig_a.iter().map(|x| format!("{x:02x}")).collect();
    let done = add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: hex_sig }], &[]).unwrap();
    assert_eq!(done["complete"], true);
}

#[test]
fn unused_and_unknown_keys() {
    let spec = json!({
        "feePayer": a(),
        "recentBlockhash": k(7),
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1 }],
        "signers": ["a", "b"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(out["unusedKeys"], json!(["b"]));
    let mut spec = spec;
    spec["signers"] = json!(["nope"]);
    assert!(build_json(&spec, &keys()).is_err());
}

#[test]
fn preview_flags_risky_instructions() {
    let spec = json!({
        "feePayer": a(),
        "recentBlockhash": k(7),
        "instructions": [
            { "type": "computeUnitPrice", "microLamports": "100000000" },
            { "type": "computeUnitLimit", "units": 200000 },
            { "type": "memo", "text": "hello", "signers": [a()] },
            { "type": "raw", "programId": k(0x66), "accounts": [
                { "pubkey": a(), "signer": true, "writable": true },
                { "pubkey": k(0x77), "writable": true },
            ], "data": "0x0102" },
            { "type": "raw", "programId": crate::solana_spl::SPL_TOKEN_PROGRAM_B58, "accounts": [
                { "pubkey": k(0x78), "writable": true },
                { "pubkey": a(), "writable": true },
                { "pubkey": a(), "signer": true },
            ], "data": "09" },
            { "type": "raw", "programId": "11111111111111111111111111111111", "accounts": [
                { "pubkey": a(), "signer": true, "writable": true },
            ], "data": "AQAAAGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm", "encoding": "base64" },
        ],
        "signers": ["a"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    let p = &out["preview"];
    assert_eq!(p["instructions"][2]["info"]["text"], "hello");
    assert_eq!(p["instructions"][3]["program"], "unknown");
    assert_eq!(p["instructions"][3]["data"], "0102");
    assert_eq!(p["instructions"][4]["type"], "closeAccount");
    assert_eq!(p["instructions"][5]["type"], "assign");
    // 200000 units at 100 lamports each = 20 000 000 lamports.
    assert_eq!(p["fee"]["priority"], 20_000_000);
    assert_eq!(p["fee"]["total"], 20_005_000);
    let w = out["warnings"].to_string();
    for needle in ["large priority fee", "not decoded here", "writable account", "closes token account", "assigns account", "may move its funds"] {
        assert!(w.contains(needle), "missing {needle:?} in {w}");
    }
}

#[test]
fn nonce_accounts_and_compute_budget_defaults() {
    let spec = json!({
        "feePayer": a(),
        "recentBlockhash": k(7),
        "instructions": [
            { "type": "createNonceAccount", "from": a(), "nonceAccount": b(), "authority": a(), "lamports": 1_447_680 },
            { "type": "withdrawNonce", "nonceAccount": k(0x22), "authority": a(), "to": k(0x33), "amount": "1" },
            { "type": "authorizeNonce", "nonceAccount": k(0x22), "authority": a(), "newAuthority": k(0x33) },
            { "type": "computeUnitPrice", "microLamports": 10 },
        ],
        "signers": ["a", "b"],
    });
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(out["complete"], true);
    let p = &out["preview"];
    let types: Vec<_> = p["instructions"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["createAccount", "initializeNonce", "withdrawNonce", "authorizeNonce", "setComputeUnitPrice"]);
    assert_eq!(p["instructions"][0]["info"]["space"], 80);
    assert_eq!(p["instructions"][2]["info"]["lamports"], "1000000000");
    // No limit: 4 instructions × 200k default units; 10 µlamports each.
    assert_eq!(p["fee"]["computeUnitLimit"], 800_000);
    assert_eq!(p["fee"]["priority"], 8);
    assert!(out["warnings"].to_string().contains("without a compute unit limit"));
}

#[test]
fn decimals_are_exact() {
    use spec::{format_units, parse_decimal};
    assert_eq!(parse_decimal("1.5", 6), Ok(1_500_000));
    assert_eq!(parse_decimal("0.000001", 6), Ok(1));
    assert_eq!(parse_decimal("42", 0), Ok(42));
    assert_eq!(parse_decimal(".5", 1), Ok(5));
    assert_eq!(parse_decimal("18446744073709551615", 0), Ok(u64::MAX));
    for bad in ["", ".", "-1", "1e3", "1.2.3", " 1 2", "18446744073709551616", "1.0000001"] {
        assert!(parse_decimal(bad, 6).is_err(), "{bad}");
    }
    assert!(parse_decimal("18446744073709551616", 0).is_err());
    assert_eq!(format_units(1_500_000, 6), "1.5");
    assert_eq!(format_units(1, 9), "0.000000001");
    assert_eq!(format_units(0, 9), "0");
    assert_eq!(format_units(7, 0), "7");
}

#[test]
fn spec_rejects_unknown_fields_and_bad_input() {
    let base = json!({ "feePayer": a(), "recentBlockhash": k(7), "instructions": [] });
    let mut s = base.clone();
    s["instructions"] = json!([{ "type": "transfer", "from": a(), "to": k(1), "lamports": 1, "mint": "x" }]);
    assert!(build_json(&s, &keys()).is_err(), "unknown field");
    let mut s = base.clone();
    s["nonce"] = json!({ "account": k(1), "authority": a(), "value": k(2) });
    assert!(build_json(&s, &keys()).unwrap_err().contains("not both"));
    let mut s = base.clone();
    s["instructions"] = json!([{ "type": "transfer", "from": a(), "to": k(1), "lamports": 1, "amount": "1" }]);
    assert!(build_json(&s, &keys()).unwrap_err().contains("not both"));
    // Too large for one packet.
    let mut s = base;
    s["instructions"] = json!([{ "type": "memo", "text": "x".repeat(1200) }]);
    assert!(build_json(&s, &keys()).unwrap_err().contains("too large"));
    assert!(decode_input("not a tx").is_err());
}

#[test]
fn v0_messages_parse_and_sign() {
    // A v0 message with one lookup table: static keys [A, program], one
    // writable + one read-only address loaded from the table.
    let mut m = vec![0x80, 1, 0, 1, 2];
    m.extend_from_slice(&seed_pub(1));
    m.extend_from_slice(&[0x66; 32]);
    m.extend_from_slice(&[7; 32]);
    m.extend_from_slice(&[1, 1, 3, 0, 2, 3, 1, 0xab]); // ix: program 1, accounts [0,2,3], data [ab]
    m.push(1);
    m.extend_from_slice(&[0x99; 32]);
    m.extend_from_slice(&[1, 4, 1, 5]);
    let parsed = Message::parse(&m).unwrap();
    assert_eq!(parsed.serialize(), m);
    assert!(parsed.is_writable(2) && !parsed.is_writable(3));
    let out = sign(&b58(&m), &keys(), &["a".into()], &[]).unwrap();
    assert_eq!(out["complete"], true);
    let p = &out["preview"];
    assert_eq!(p["version"], 0);
    assert_eq!(p["instructions"][0]["accounts"][1], format!("lookup:{}#4", k(0x99)));
    assert!(out["warnings"].to_string().contains("lookup tables"));
    // Trailing bytes are refused.
    let mut bad = m.clone();
    bad.push(0);
    assert!(Message::parse(&bad).is_err());
}

#[test]
fn nonce_and_mint_account_parsing() {
    let mut d = vec![0u8; 80];
    d[0] = 1;
    d[4] = 1;
    d[8..40].copy_from_slice(&[3; 32]);
    d[40..72].copy_from_slice(&[4; 32]);
    d[72..80].copy_from_slice(&5000u64.to_le_bytes());
    let st = online::parse_nonce_account("11111111111111111111111111111111", &d).unwrap();
    assert_eq!((st.authority, st.nonce, st.lamports_per_signature), ([3; 32], [4; 32], 5000));
    assert!(online::parse_nonce_account(crate::solana_spl::SPL_TOKEN_PROGRAM_B58, &d).is_err());
    d[4] = 0;
    assert!(online::parse_nonce_account("11111111111111111111111111111111", &d).is_err());

    let mut mint = vec![0u8; 82];
    mint[44] = 6;
    mint[45] = 1;
    let info = online::parse_mint(crate::solana_spl::SPL_TOKEN_PROGRAM_B58, &mint).unwrap();
    assert_eq!((info.kind, info.decimals, info.transfer_fee), ("spl-token", 6, None));
    // A token account (165 bytes) is not a mint.
    assert!(online::parse_mint(crate::solana_spl::SPL_TOKEN_PROGRAM_B58, &[1u8; 165]).is_err());
    assert!(online::parse_mint("11111111111111111111111111111111", &mint).is_err());
}

/// A mock JSON-RPC node answering by method, for as many requests as come.
pub(crate) fn mock_rpc(answer: fn(&str, &serde_json::Value) -> serde_json::Value) -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { return };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let result = answer(req["method"].as_str().unwrap(), &req["params"]);
            let body = json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    format!("http://{addr}")
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub(crate) fn node(method: &str, params: &serde_json::Value) -> serde_json::Value {
    let account = |owner: &str, data: &[u8]| json!({ "value": { "owner": owner, "lamports": 1, "data": [b64(data), "base64"] } });
    match method {
        "getLatestBlockhash" => json!({ "value": { "blockhash": k(7), "lastValidBlockHeight": 100 } }),
        "getMinimumBalanceForRentExemption" => json!(2_039_280),
        "getAccountInfo" => {
            let addr = params[0].as_str().unwrap();
            if addr == k(0x44) {
                let mut mint = vec![0u8; 82];
                mint[44] = 6;
                mint[45] = 1;
                account(crate::solana_spl::SPL_TOKEN_PROGRAM_B58, &mint)
            } else if addr == k(0x56) {
                account(crate::solana_spl::SPL_TOKEN_PROGRAM_B58, &[0u8; 165])
            } else if addr == k(0x99) {
                account(online::ALT_PROGRAM_B58, &alt_data(Some(&seed_pub(1)), &alt_table()))
            } else if addr == k(0x98) {
                let mut d = alt_data(None, &[[0x33; 32]]);
                d[4..12].copy_from_slice(&480_000_000u64.to_le_bytes());
                account(online::ALT_PROGRAM_B58, &d)
            } else if addr == k(0x22) {
                let mut d = vec![0u8; 80];
                d[4] = 1;
                d[8..40].copy_from_slice(&seed_pub(1));
                d[40..72].copy_from_slice(&[9; 32]);
                account("11111111111111111111111111111111", &d)
            } else {
                json!({ "value": null })
            }
        }
        "getFeeForMessage" => json!({ "value": 10_000 }),
        "simulateTransaction" => json!({ "value": { "err": null, "logs": ["ok"], "unitsConsumed": 300 } }),
        "sendTransaction" => {
            use base64::Engine;
            let raw = base64::engine::general_purpose::STANDARD.decode(params[0].as_str().unwrap()).unwrap();
            json!(b58(&raw[1..65]))
        }
        _ => json!(null),
    }
}

#[tokio::test]
async fn prepare_fills_in_and_checks_online() {
    let rpc = mock_rpc(node);
    // Token transfer without blockhash, decimals or program: all fetched;
    // the missing recipient ATA is noted.
    let mut spec = MessageSpec::from_json(&json!({
        "feePayer": b(),
        "instructions": [{ "type": "tokenTransfer", "owner": a(), "to": k(0x55), "mint": k(0x44), "amount": "1.5" }],
        "signers": ["a", "b"],
    }))
    .unwrap();
    let notes = online::prepare(&rpc, &mut spec).await.unwrap();
    assert!(notes.iter().any(|n| n.contains("does not exist yet")), "{notes:?}");
    assert_eq!(tx_bytes(&build(&spec, &keys()).unwrap()), unhex(SPL_TX));

    // A token account as recipient is refused.
    let mut bad = MessageSpec::from_json(&json!({
        "feePayer": b(), "recentBlockhash": k(7),
        "instructions": [{ "type": "tokenTransfer", "owner": a(), "to": k(0x56), "mint": k(0x44), "amount": "1" }],
    }))
    .unwrap();
    assert!(online::prepare(&rpc, &mut bad).await.unwrap_err().contains("is a token account"));
    // Wrong decimals are refused.
    let mut bad = MessageSpec::from_json(&json!({
        "feePayer": b(), "recentBlockhash": k(7),
        "instructions": [{ "type": "tokenTransfer", "owner": a(), "to": k(0x55), "mint": k(0x44), "amount": "1", "decimals": 9 }],
    }))
    .unwrap();
    assert!(online::prepare(&rpc, &mut bad).await.unwrap_err().contains("has 6 decimals"));

    // Durable nonce: the value is read from the nonce account, the authority checked.
    let mut spec = MessageSpec::from_json(&json!({
        "feePayer": a(),
        "nonce": { "account": k(0x22), "authority": a() },
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1_000_000 }],
        "signers": ["a"],
    }))
    .unwrap();
    online::prepare(&rpc, &mut spec).await.unwrap();
    let out = build(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(NONCE_TX));
    let mut wrong = spec.clone();
    wrong.nonce = Some(spec::NonceSpec { account: k(0x22), authority: b(), value: None });
    assert!(online::prepare(&rpc, &mut wrong).await.unwrap_err().contains("is controlled by"));

    // Fee, simulate, send.
    let tx = decode_input(out["transaction"].as_str().unwrap()).unwrap();
    assert_eq!(online::fee_for_message(&rpc, &tx.message_bytes).await.unwrap(), Some(10_000));
    let sim = online::simulate(&rpc, &tx, true).await.unwrap();
    assert_eq!(sim["ok"], true);
    assert_eq!(online::send(&rpc, &tx).await.unwrap(), out["signature"].as_str().unwrap());
    let unsigned = Transaction::from_message_bytes(tx.message_bytes.clone()).unwrap();
    assert!(online::send(&rpc, &unsigned).await.unwrap_err().contains("not fully signed"));
    // Rent for a new nonce account.
    let mut spec = MessageSpec::from_json(&json!({
        "feePayer": a(), "recentBlockhash": k(7),
        "instructions": [{ "type": "createNonceAccount", "from": a(), "nonceAccount": b(), "authority": a() }],
    }))
    .unwrap();
    online::prepare(&rpc, &mut spec).await.unwrap();
    assert!(matches!(&spec.instructions[0], spec::InstructionSpec::CreateNonceAccount { lamports: Some(spec::U64(2_039_280)), .. }));
}

// ---- v0 messages with address lookup tables ----

const ATA_A: &str = "E4VbB7La8Gwfj9RuJHoAk7uZMkKNJsozVQmLh3HhByjR";
const ATA_R: &str = "4HmXCC1ZUwewRgZReE8Y5kk9aBqqZ6VnutFDvumMquwc";
const SYSTEM: &str = "11111111111111111111111111111111";

/// ALT_TX's table L1.
fn alt_table() -> Vec<Pubkey> {
    [k(0x66), k(0x33), ATA_R.into(), ATA_A.into(), k(0x44), k(0x55), SYSTEM.into(), crate::solana_spl::SPL_TOKEN_PROGRAM_B58.into(), a()]
        .iter()
        .map(|s| spec::b58_32(s, "t").unwrap())
        .collect()
}

/// Lookup table account data (the documented layout), active, with
/// `authority` and `addresses`.
fn alt_data(authority: Option<&Pubkey>, addresses: &[Pubkey]) -> Vec<u8> {
    let mut d = vec![0u8; 56];
    d[0] = 1;
    d[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    if let Some(a) = authority {
        d[21] = 1;
        d[22..54].copy_from_slice(a);
    }
    for a in addresses {
        d.extend_from_slice(a);
    }
    d
}

fn table_json(account: u8, addresses: &[String]) -> serde_json::Value {
    json!({ "account": k(account), "addresses": addresses })
}

fn alt_spec() -> serde_json::Value {
    json!({
        "feePayer": b(),
        "recentBlockhash": k(7),
        "version": "v0",
        "addressLookupTables": [{ "account": k(0x99), "addresses": alt_table().iter().map(|k| b58(k)).collect::<Vec<_>>() }],
        "instructions": [
            { "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1_000_000 },
            { "type": "tokenTransfer", "owner": a(), "to": k(0x55), "mint": k(0x44), "amount": "1.5", "decimals": 6, "tokenProgram": "spl-token" },
        ],
        "signers": ["a", "b"],
    })
}

#[test]
fn v0_transfer_and_spl_transfer_with_one_table_match_web3js() {
    let out = build_json(&alt_spec(), &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(ALT_TX));
    assert_eq!(out["complete"], true);
    let p = &out["preview"];
    assert_eq!(p["version"], 0);
    // Looked-up accounts are resolved from the tables the spec gave.
    assert_eq!(p["instructions"][0]["type"], "transfer");
    assert_eq!(p["instructions"][0]["info"]["to"], k(0x33));
    assert_eq!(p["instructions"][1]["type"], "createIdempotent");
    assert_eq!(p["instructions"][1]["info"]["account"], ATA_R);
    assert_eq!(p["instructions"][2]["info"]["source"], ATA_A);
    assert_eq!(p["instructions"][2]["info"]["uiAmount"], "1.5");
    assert_eq!(p["addressLookupTables"][0]["resolved"], true);
    let looked: Vec<&serde_json::Value> = p["accounts"].as_array().unwrap().iter().filter(|a| a["lookup"] == true).collect();
    assert_eq!(looked.len(), 5);
    assert_eq!(looked[0]["pubkey"], k(0x33));
    assert_eq!(looked[0]["lookupIndex"], 1);
    assert_eq!(looked[0]["writable"], true);
    assert!(!out["warnings"].to_string().contains("not resolved"), "{}", out["warnings"]);
    // Smaller than the same instructions as a legacy message.
    let mut legacy = alt_spec();
    legacy.as_object_mut().unwrap().remove("version");
    legacy.as_object_mut().unwrap().remove("addressLookupTables");
    let legacy_size = build_json(&legacy, &keys()).unwrap()["preview"]["size"].as_u64().unwrap();
    assert_eq!(p["size"].as_u64().unwrap() as usize, unhex(ALT_TX).len());
    assert!((unhex(ALT_TX).len() as u64) + 100 < legacy_size, "{legacy_size}");

    // Decoded without the tables, the lookups stay unresolved; with them
    // they resolve again; contents too short for an index are flagged.
    let msg = out["message"].as_str().unwrap();
    let bare = inspect(msg, &[]).unwrap();
    assert!(bare["warnings"].to_string().contains("not resolved"));
    assert_eq!(bare["preview"]["instructions"][0]["info"]["to"], format!("lookup:{}#1", k(0x99)));
    let tables = vec![TableContents { account: [0x99; 32], addresses: alt_table() }];
    let full = inspect(msg, &tables).unwrap();
    assert_eq!(full["preview"]["instructions"][0]["info"]["to"], k(0x33));
    let short = vec![TableContents { account: [0x99; 32], addresses: alt_table()[..3].to_vec() }];
    assert!(inspect(msg, &short).unwrap()["warnings"].to_string().contains("past the end"));
    // A table address that repeats a static key is flagged.
    let mut dup = alt_table();
    dup[1] = seed_pub(2);
    assert!(inspect(msg, &[TableContents { account: [0x99; 32], addresses: dup }]).unwrap()["warnings"].to_string().contains("listed twice"));
    // Partial signing and completion work on v0 too.
    let mut spec = alt_spec();
    spec["signers"] = json!(["b"]);
    let partial = build_json(&spec, &keys()).unwrap();
    assert_eq!(partial["missingSigners"], json!([a()]));
    let done = sign(partial["transaction"].as_str().unwrap(), &keys(), &["a".into()], &tables).unwrap();
    assert_eq!(tx_bytes(&done), unhex(ALT_TX));
}

#[test]
fn v0_table_order_and_unused_tables_match_web3js() {
    let mut spec = alt_spec();
    spec["addressLookupTables"] = json!([
        table_json(0x99, &[k(0x66), k(0x33), k(0x44)]),
        table_json(0x98, &[ATA_R.into(), k(0x33), k(0x55), ATA_A.into()]),
        table_json(0x97, &[a(), SYSTEM.into()]),
    ]);
    let out = build_json(&spec, &keys()).unwrap();
    assert_eq!(tx_bytes(&out), unhex(TWO_TABLES_TX));
    assert!(out["warnings"].to_string().contains(&format!("lookup table {} holds none", k(0x97))), "{}", out["warnings"]);
    assert_eq!(out["preview"]["addressLookupTables"].as_array().unwrap().len(), 2);

    // v0 without tables.
    let plain = json!({
        "feePayer": a(), "recentBlockhash": k(7), "version": "v0",
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1_000_000 }],
        "signers": ["a"],
    });
    assert_eq!(tx_bytes(&build_json(&plain, &keys()).unwrap()), unhex(V0_PLAIN_TX));

    // A program passed as an account stays static.
    let raw = json!({
        "feePayer": a(), "recentBlockhash": k(7), "version": "v0",
        "addressLookupTables": [table_json(0x99, &[k(0x77), k(0x66), k(0x33)])],
        "instructions": [{ "type": "raw", "programId": k(0x77), "data": "010203", "accounts": [
            { "pubkey": a(), "signer": true, "writable": true },
            { "pubkey": k(0x33), "writable": true },
            { "pubkey": k(0x77) },
            { "pubkey": k(0x66) },
        ] }],
        "signers": ["a"],
    });
    assert_eq!(tx_bytes(&build_json(&raw, &keys()).unwrap()), unhex(RAW_TX));
}

#[test]
fn v0_spec_errors() {
    let mut legacy = alt_spec();
    legacy.as_object_mut().unwrap().remove("version");
    assert!(build_json(&legacy, &keys()).unwrap_err().contains("need version"));
    let mut v = alt_spec();
    v["version"] = json!("v1");
    assert!(build_json(&v, &keys()).unwrap_err().contains("unknown version"));
    let mut offline = alt_spec();
    offline["addressLookupTables"][0].as_object_mut().unwrap().remove("addresses");
    assert!(build_json(&offline, &keys()).unwrap_err().contains("addresses is required offline"));
    let mut twice = alt_spec();
    let t = twice["addressLookupTables"][0].clone();
    twice["addressLookupTables"].as_array_mut().unwrap().push(t);
    assert!(build_json(&twice, &keys()).unwrap_err().contains("listed twice"));
    let mut big = alt_spec();
    big["addressLookupTables"][0]["addresses"] = json!(vec![k(1); 257]);
    assert!(build_json(&big, &keys()).unwrap_err().contains("at most 256"));
    // More than 256 accounts in all is refused, legacy or v0.
    let many: Vec<serde_json::Value> = (0..300u32)
        .map(|i| {
            let mut key = [0x10u8; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            json!({ "pubkey": b58(&key) })
        })
        .collect();
    let s = json!({
        "feePayer": a(), "recentBlockhash": k(7), "version": "v0",
        "instructions": [{ "type": "raw", "programId": k(0x77), "accounts": many }],
    });
    assert!(build_json(&s, &keys()).unwrap_err().contains("too many accounts"));
}

#[test]
fn lookup_table_account_parsing() {
    // A real mainnet table (see the module docs), checked against web3.js.
    let fixture: serde_json::Value = serde_json::from_str(include_str!("testdata/alt_4kN8L62e.json")).unwrap();
    let v = &fixture["result"]["value"];
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD.decode(v["data"][0].as_str().unwrap()).unwrap();
    let st = online::parse_lookup_table(v["owner"].as_str().unwrap(), &data).unwrap();
    assert!(st.is_active());
    assert_eq!(st.deactivation_slot, u64::MAX);
    assert_eq!(st.last_extended_slot, 450_637_436);
    assert_eq!(st.last_extended_slot_start_index, 60);
    assert_eq!(st.authority.map(|a| b58(&a)).as_deref(), Some("8qU9vNkBtC4nVeMJPgeVMyEASazGUogSXgJKBYoZTj1G"));
    assert_eq!(st.addresses.len(), 90);
    assert_eq!(b58(&st.addresses[0]), "CMD2sPaNJLK16Syms4ndvotHARgmeuRMFQQRvUwwicEt");
    assert_eq!(b58(&st.addresses[17]), "2yVjuQwpsvdsrywzsJJVs9Ueh4zayyo5DYJbBNc3DDpn");
    assert_eq!(b58(&st.addresses[89]), "6xTBTqJMBr5m7BKqVxmW2x11DfqUwtD3TJsqpxELx72L");
    let j = online::lookup_table_json("4kN8L62eRc9Gb9PM3t2HGXHS38xDWN2QuGp2JU9ciDsS", &st);
    assert_eq!(j["addresses"].as_array().unwrap().len(), 90);
    assert_eq!(j["deactivationSlot"], "18446744073709551615");

    // Built from the layout: no authority (frozen), deactivating.
    let mut d = alt_data(None, &[[5; 32]]);
    d[4..12].copy_from_slice(&7u64.to_le_bytes());
    let st = online::parse_lookup_table(online::ALT_PROGRAM_B58, &d).unwrap();
    assert_eq!((st.authority, st.is_active(), st.addresses.clone()), (None, false, vec![[5; 32]]));
    // Refused: another owner, uninitialized, a ragged address list, too short.
    assert!(online::parse_lookup_table(SYSTEM, &d).unwrap_err().contains("not an address lookup table"));
    let mut u = d.clone();
    u[0] = 0;
    assert!(online::parse_lookup_table(online::ALT_PROGRAM_B58, &u).unwrap_err().contains("not initialized"));
    let mut ragged = d.clone();
    ragged.push(0);
    assert!(online::parse_lookup_table(online::ALT_PROGRAM_B58, &ragged).is_err());
    assert!(online::parse_lookup_table(online::ALT_PROGRAM_B58, &d[..40]).is_err());
}

#[tokio::test]
async fn prepare_fetches_lookup_tables() {
    let rpc = mock_rpc(node);
    let mut spec = alt_spec();
    spec["addressLookupTables"][0].as_object_mut().unwrap().remove("addresses");
    let mut spec = MessageSpec::from_json(&spec).unwrap();
    let notes = online::prepare(&rpc, &mut spec).await.unwrap();
    assert!(notes.iter().any(|n| n.contains("9 addresses")), "{notes:?}");
    assert_eq!(tx_bytes(&build(&spec, &keys()).unwrap()), unhex(ALT_TX));
    let st = online::lookup_table(&rpc, &k(0x99)).await.unwrap();
    assert_eq!(st.authority, Some(seed_pub(1)));
    // A deactivating table is noted; a missing or non-table account refused.
    let mut deact = MessageSpec::from_json(&json!({
        "feePayer": a(), "recentBlockhash": k(7), "version": "v0",
        "addressLookupTables": [{ "account": k(0x98) }],
        "instructions": [{ "type": "transfer", "from": a(), "to": k(0x33), "lamports": 1 }],
    }))
    .unwrap();
    let notes = online::prepare(&rpc, &mut deact).await.unwrap();
    assert!(notes.iter().any(|n| n.contains("being deactivated")), "{notes:?}");
    assert!(online::lookup_table(&rpc, &k(0x12)).await.unwrap_err().contains("does not exist"));
    assert!(online::lookup_table(&rpc, &k(0x44)).await.unwrap_err().contains("not an address lookup table"));
    // Tables without v0 are refused before any fetch.
    let mut legacy = MessageSpec::from_json(&json!({
        "feePayer": a(), "recentBlockhash": k(7),
        "addressLookupTables": [{ "account": k(0x99) }],
        "instructions": [],
    }))
    .unwrap();
    assert!(online::prepare(&rpc, &mut legacy).await.unwrap_err().contains("need version"));
}

/// A mainnet v1 transaction (signature 46N3Ck3a…, slot 483413336), see
/// `solana.rs` tests: `[message][2 signatures]`, 29 keys, 3 instructions,
/// config mask 15 (priority fee, compute-unit limit, loaded-data limit).
#[test]
fn v1_transaction_parses_and_round_trips() {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(include_str!("../../../tests/data/solana_v1_tx.b64").trim()).unwrap();
    let tx = message::Transaction::parse(&raw).unwrap();
    assert_eq!(tx.signatures.len(), 2);
    assert_eq!(tx.message_bytes.len(), 1182);
    let m = &tx.message;
    assert_eq!(m.version, Some(1));
    assert_eq!((m.header.num_required_signatures, m.header.num_readonly_signed, m.header.num_readonly_unsigned), (2, 1, 14));
    assert_eq!(m.account_keys.len(), 29);
    assert_eq!(m.instructions.len(), 3);
    assert!(m.lookups.is_empty());
    let c = m.config.unwrap();
    assert!(c.priority_fee_lamports.is_some() && c.compute_unit_limit.is_some() && c.loaded_accounts_data_size_limit.is_some());
    assert_eq!(c.heap_size, None);
    // Byte-exact both ways, and the signed bytes are the message.
    assert_eq!(m.serialize(), tx.message_bytes);
    assert_eq!(tx.serialize(), raw);
    assert_eq!(tx.max_size(), message::MAX_TX_SIZE_V1);
    assert!(crate::tss::ed25519_verify(&m.account_keys[0], &tx.message_bytes, &tx.signatures[0]));
    assert_eq!(message::Transaction::parse_any(&tx.message_bytes).unwrap().signatures, vec![[0u8; 64]; 2]);
    // A compute-budget-free message of our own survives the v1 codec too.
    let mut own = m.clone();
    own.config = Some(message::TxConfig { heap_size: Some(64 * 1024), ..Default::default() });
    assert_eq!(message::Message::parse(&own.serialize()).unwrap(), own);
    // Malformed configs are refused: a lone priority-fee bit, unknown bits,
    // an odd heap size.
    let mut bad = tx.message_bytes.clone();
    bad[4] = 0b1101;
    assert!(message::Message::parse(&bad).unwrap_err().contains("both mask bits"));
    bad[4] = 0b10_1111;
    assert!(message::Message::parse(&bad).unwrap_err().contains("unknown transaction config bits"));
    own.config = Some(message::TxConfig { heap_size: Some(64 * 1024 + 1), ..Default::default() });
    assert!(message::Message::parse(&own.serialize()).unwrap_err().contains("heap size"));
    // Trailing bytes are not a transaction.
    let mut long = raw.clone();
    long.push(0);
    assert!(message::Transaction::parse(&long).is_err());
}
