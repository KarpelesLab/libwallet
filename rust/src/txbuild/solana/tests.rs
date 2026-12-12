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
    let done = add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: b58(&sig_a) }]).unwrap();
    assert_eq!(done["complete"], true);
    assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));

    // Or another holder of A signs the partial transaction itself.
    let mut only_a = MapKeys::new();
    only_a.add_ed25519_seed("a", [1; 32]);
    let done = sign(&partial, &only_a, &["a".into()]).unwrap();
    assert_eq!(tx_bytes(&done), unhex(FEE_PAYER_TX));

    // A bad signature or a non-signer is refused.
    let mut bad = sig_a;
    bad[0] ^= 1;
    assert!(add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: b58(&bad) }]).unwrap_err().contains("does not verify"));
    assert!(add_signatures(&partial, &[ExternalSignature { pubkey: k(0x33), signature: b58(&sig_a) }]).unwrap_err().contains("not a required signer"));

    // The unsigned message alone can be signed too, and the hex form works.
    let from_msg = sign(out["messageBase58"].as_str().unwrap(), &keys(), &["a".into(), "b".into()]).unwrap();
    assert_eq!(tx_bytes(&from_msg), unhex(FEE_PAYER_TX));
    let hex_sig: String = sig_a.iter().map(|x| format!("{x:02x}")).collect();
    let done = add_signatures(&partial, &[ExternalSignature { pubkey: a(), signature: hex_sig }]).unwrap();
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
    let out = sign(&b58(&m), &keys(), &["a".into()]).unwrap();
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
    assert_eq!((info.kind, info.decimals, info.transfer_fee_active), ("spl-token", 6, false));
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
