use std::collections::BTreeMap;

use outscript::btctx::{BtcTx, BtcTxInput, BtcTxOutput};
use outscript::BtcAmount;
use purecrypto::ec::secp256k1::ecdsa::{Secp256k1EcdsaPublicKey, Secp256k1EcdsaSignature};
use purecrypto::ec::secp256k1::schnorr;
use serde_json::json;

use super::plan::{plan, OutputKind, Plan, PlanRequest, RInput, ROutput, Resolved};
use super::sign::{sighashes, sign_plan, sign_plan_with, sign_resolved, AuxRand, SignOptions};
use super::*;
use crate::txbuild::MapKeys;

fn h(s: &str) -> Vec<u8> {
    unhex(s).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    unhex32(s).unwrap()
}

fn keys_with(list: &[(&str, [u8; 32])]) -> MapKeys {
    let mut k = MapKeys::new();
    for (name, secret) in list {
        k.add_secp256k1(name, *secret);
    }
    k
}

fn scalar(n: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[31] = n;
    s
}

/// A previous transaction paying `outputs`, and its txid.
fn prev_tx(tag: u8, outputs: &[(u64, Vec<u8>)]) -> (Vec<u8>, [u8; 32]) {
    let mut tx = BtcTx { version: 2, ..BtcTx::default() };
    tx.inputs.push(BtcTxInput { txid: [tag; 32], vout: 0, script: vec![0x51], sequence: 0xffff_ffff, witnesses: vec![] });
    for (n, (amount, script)) in outputs.iter().enumerate() {
        tx.outputs.push(BtcTxOutput { amount: BtcAmount(*amount), n, script: script.clone() });
    }
    (tx.to_bytes(), tx.hash())
}

fn resolved_input(txid: [u8; 32], vout: u32, amount: u64, key: &str, keys: &MapKeys, script: ScriptType, root: Option<[u8; 32]>, sequence: u32, sighash: u8) -> RInput {
    let pubkey = pubkey_of(keys, key).unwrap();
    RInput {
        txid,
        vout,
        amount,
        key: key.into(),
        pubkey: Some(pubkey),
        script,
        script_pubkey: script.script_pubkey(&pubkey, root.as_ref()).unwrap(),
        address: None,
        sequence,
        sighash: Sighash(sighash),
        merkle_root: root,
        bip32: None,
        height: Some(1),
        confirmed: Some(true),
    }
}

// ---------------------------------------------------------------------------
// Official vectors
// ---------------------------------------------------------------------------

/// BIP-143, native P2WPKH: the sighash and the (RFC 6979) signature of input 1.
#[test]
fn bip143_native_p2wpkh_sighash_and_signature() {
    let unsigned = BtcTx::from_bytes(&h("0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")).unwrap();
    let keys = keys_with(&[("a", h32("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")), ("dummy", scalar(7))]);
    assert_eq!(hex(&pubkey_of(&keys, "a").unwrap()), "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357");
    let i0 = &unsigned.inputs[0];
    let i1 = &unsigned.inputs[1];
    // Input 0 is a P2PK spend this engine does not sign; a BIP-143 digest of
    // input 1 only sees its outpoint and sequence.
    let r = Resolved {
        chain: chain("bitcoin").unwrap(),
        version: unsigned.version,
        locktime: unsigned.locktime,
        inputs: vec![
            resolved_input(i0.txid, i0.vout, 625_000_000, "dummy", &keys, ScriptType::P2pkh, None, i0.sequence, 1),
            resolved_input(i1.txid, i1.vout, 600_000_000, "a", &keys, ScriptType::P2wpkh, None, i1.sequence, 1),
        ],
        outputs: unsigned.outputs.iter().map(|o| ROutput { amount: o.amount.0, script_pubkey: o.script.clone(), kind: OutputKind::Payment, address: None, key: None }).collect(),
        fee: 0,
        prev_txs: Default::default(),
    };
    assert_eq!(hex(&r.inputs[1].script_pubkey), "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1");
    let digests = sighashes(&r).unwrap();
    assert_eq!(hex(&digests[1]), "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");
    let sig = sign::ecdsa_sign(&keys, "a", &digests[1], &r.inputs[1].pubkey.unwrap()).unwrap();
    assert_eq!(
        hex(&sig),
        "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee"
    );
}

/// BIP-143, P2SH-P2WPKH: the whole transaction, signed from a plan, byte for byte.
#[test]
fn bip143_p2sh_p2wpkh_signs_the_published_transaction() {
    let keys = keys_with(&[("k", h32("eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf"))]);
    let pubkey = pubkey_of(&keys, "k").unwrap();
    assert_eq!(hex(&pubkey), "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
    let p: Plan = serde_json::from_value(json!({
        "ChainId": "bitcoin", "Version": 1, "Locktime": 1170,
        "Inputs": [{ "txo": "77541aeb3c4dac9260b68f74f44c973081a9d4cb2ebe8038b2d70faa201b6bdb:1", "amount_sats": 1_000_000_000u64,
                     "key": "k", "pubkey": hex(&pubkey), "script": "p2sh-p2wpkh",
                     "script_pubkey": hex(&ScriptType::P2shP2wpkh.script_pubkey(&pubkey, None).unwrap()),
                     "sequence": 0xffff_fffeu32 }],
        "Outputs": [{ "script_pubkey": "76a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac", "amount": 199_996_600u64 },
                    { "script_pubkey": "76a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac", "amount": 800_000_000u64 }],
        "Fee": 3400
    }))
    .unwrap();
    let r = p.resolve().unwrap();
    assert_eq!(hex(&sighashes(&r).unwrap()[0]), "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6");
    let signed = sign_plan(&p, &keys).unwrap();
    assert_eq!(
        hex(&signed.raw),
        "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000"
    );
}

/// BIP-341 wallet vectors, key-path spending: the tweaks, every sighash
/// type, and the fully signed transaction byte for byte — seven taproot
/// inputs (most committing to a script tree) between a P2PKH and a P2WPKH
/// input, signed by nine keys.
#[test]
fn bip341_key_path_vectors_sign_the_published_transaction() {
    let unsigned = BtcTx::from_bytes(&h("02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d")).unwrap();
    let utxos: [(&str, u64); 9] = [
        ("512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343", 420_000_000),
        ("5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3", 462_000_000),
        ("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac", 294_000_000),
        ("5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e", 504_000_000),
        ("512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605", 630_000_000),
        ("00147dd65592d0ab2fe0d0257d571abf032cd9db93dc", 378_000_000),
        ("512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831", 672_000_000),
        ("5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5", 546_000_000),
        ("512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220", 588_000_000),
    ];
    // (input, internal secret, merkle root, hash type, expected sighash, tweaked secret)
    let taproot: [(usize, &str, Option<&str>, u8, &str, &str); 7] = [
        (0, "6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa", None, 3, "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555", "2405b971772ad26915c8dcdf10f238753a9b837e5f8e6a86fd7c0cce5b7296d9"),
        (1, "1e4da49f6aaf4e5cd175fe08a32bb5cb4863d963921255f33d3bc31e1343907f", Some("5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21"), 131, "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d", "ea260c3b10e60f6de018455cd0278f2f5b7e454be1999572789e6a9565d26080"),
        (3, "d3c7af07da2d54f7a7735d3d0fc4f0a73164db638b2f2f7c43f711f6d4aa7e64", Some("c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b"), 1, "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669", "97323385e57015b75b0339a549c56a948eb961555973f0951f555ae6039ef00d"),
        (4, "f36bb07a11e469ce941d16b63b11b9b9120a84d9d87cff2c84a8d4affb438f4e", Some("ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2"), 0, "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef", "a8e7aa924f0d58854185a490e6c41f6efb7b675c0f3331b7f14b549400b4d501"),
        (6, "415cfe9c15d9cea27d8104d5517c06e9de48e2f986b695e4f5ffebf230e725d8", Some("2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def"), 2, "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85", "241c14f2639d0d7139282aa6abde28dd8a067baa9d633e4e7230287ec2d02901"),
        (7, "c7b0e81f0a9a0b0499e112279d718cca98e79a12e2f137c72ae5b213aad0d103", Some("6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef"), 130, "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10", "65b6000cd2bfa6b7cf736767a8955760e62b6649058cbc970b7c0871d786346b"),
        (8, "77863416be0d0665e517e1c375fd6f75839544eca553675ef7fdf4949518ebaa", Some("ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc"), 129, "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2", "ec18ce6af99f43815db543f47b8af5ff5df3b2cb7315c955aa4a86e8143d2bf5"),
    ];
    let mut keys = MapKeys::new();
    for (n, secret, ..) in &taproot {
        keys.add_secp256k1(&format!("t{n}"), h32(secret));
    }
    // The P2PKH and P2WPKH inputs are keys 1 and 3 (their pubkeys are G and 3G).
    keys.add_secp256k1("one", scalar(1));
    keys.add_secp256k1("three", scalar(3));

    let mut inputs = Vec::new();
    for (n, inp) in unsigned.inputs.iter().enumerate() {
        let (spk, amount) = utxos[n];
        let r = match n {
            2 => resolved_input(inp.txid, inp.vout, amount, "one", &keys, ScriptType::P2pkh, None, inp.sequence, 1),
            5 => resolved_input(inp.txid, inp.vout, amount, "three", &keys, ScriptType::P2wpkh, None, inp.sequence, 1),
            _ => {
                let t = taproot.iter().find(|t| t.0 == n).unwrap();
                let root = t.2.map(h32);
                resolved_input(inp.txid, inp.vout, amount, &format!("t{n}"), &keys, ScriptType::P2tr, root, inp.sequence, t.3)
            }
        };
        assert_eq!(hex(&r.script_pubkey), spk, "input {n}'s output key");
        inputs.push(r);
    }
    let r = Resolved {
        chain: chain("bitcoin").unwrap(),
        version: unsigned.version,
        locktime: unsigned.locktime,
        inputs,
        outputs: unsigned.outputs.iter().map(|o| ROutput { amount: o.amount.0, script_pubkey: o.script.clone(), kind: OutputKind::Payment, address: None, key: None }).collect(),
        fee: 0,
        prev_txs: Default::default(),
    };
    let digests = sighashes(&r).unwrap();
    for (n, secret, root, _, sighash, tweaked) in &taproot {
        assert_eq!(hex(&digests[*n]), *sighash, "input {n} sighash");
        let t = sign::tweak_secret(&h32(secret), root.map(h32).as_ref()).unwrap();
        assert_eq!(hex(&t[..]), *tweaked, "input {n} tweaked key");
    }
    let tx = sign_resolved(&r, &keys, SignOptions { aux: AuxRand::Zero }).unwrap();
    assert_eq!(
        hex(&tx.to_bytes()),
        "020000000001097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a41842000000006b4830450221008f3b8f8f0537c420654d2283673a761b7ee2ea3c130753103e08ce79201cf32a022079e7ab904a1980ef1c5890b648c8783f4d10103dd62f740d13daa79e298d50c201210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0141ed7c1647cb97379e76892be0cacff57ec4a7102aa24296ca39af7541246d8ff14d38958d4cc1e2e478e4d4a764bbfd835b16d4e314b72937b29833060b87276c030141052aedffc554b41f52b521071793a6b88d6dbca9dba94cf34c83696de0c1ec35ca9c5ed4ab28059bd606a4f3a657eec0bb96661d42921b5f50a95ad33675b54f83000141ff45f742a876139946a149ab4d9185574b98dc919d2eb6754f8abaa59d18b025637a3aa043b91817739554f4ed2026cf8022dbd83e351ce1fabc272841d2510a010140b4010dd48a617db09926f729e79c33ae0b4e94b79f04a1ae93ede6315eb3669de185a17d2b0ac9ee09fd4c64b678a0b61a0a86fa888a273c8511be83bfd6810f0247304402202b795e4de72646d76eab3f0ab27dfa30b810e856ff3a46c9a702df53bb0d8cc302203ccc4d822edab5f35caddb10af1be93583526ccfbade4b4ead350781e2f8adcd012102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f90141a3785919a2ce3c4ce26f298c3d51619bc474ae24014bcdd31328cd8cfbab2eff3395fa0a16fe5f486d12f22a9cedded5ae74feb4bbe5351346508c5405bcfee0020141ea0c6ba90763c2d3a296ad82ba45881abb4f426b3f87af162dd24d5109edc1cdd11915095ba47c3a9963dc1e6c432939872bc49212fe34c632cd3ab9fed429c4820141bbc9584a11074e83bc8c6759ec55401f0ae7b03ef290c3139814f545b58a9f8127258000874f44bc46db7646322107d4d86aec8e73b8719a61fff761d75b5dd9810065cd1d"
    );
}

// ---------------------------------------------------------------------------
// One transaction, several keys
// ---------------------------------------------------------------------------

const ALICE: u8 = 0x11;
const BOB: u8 = 0x22;
const CAROL: u8 = 0x33;
const PAYEE: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

fn three_keys() -> MapKeys {
    keys_with(&[("alice", [ALICE; 32]), ("bob", [BOB; 32]), ("carol", [CAROL; 32])])
}

fn spk(keys: &MapKeys, key: &str, t: ScriptType) -> Vec<u8> {
    t.script_pubkey(&pubkey_of(keys, key).unwrap(), None).unwrap()
}

fn addr(keys: &MapKeys, key: &str, t: ScriptType) -> String {
    chain("bitcoin").unwrap().address_of(&spk(keys, key, t)).unwrap()
}

/// Verify every signature of a signed `tx` of plan `p` independently: the
/// digest recomputed, ECDSA against the key the input reveals (and the plan
/// names), Schnorr against the output key.
fn verify_each_signature(p: &Plan, raw: &[u8]) {
    let r = p.resolve().unwrap();
    let tx = BtcTx::from_bytes(raw).unwrap();
    let digests = sighashes(&r).unwrap();
    for (n, (i, ti)) in r.inputs.iter().zip(&tx.inputs).enumerate() {
        match i.script {
            ScriptType::P2tr => {
                let sig: [u8; 64] = ti.witnesses[0][..64].try_into().unwrap();
                let key: [u8; 32] = i.script_pubkey[2..34].try_into().unwrap();
                schnorr::verify(&key, &digests[n], &sig).expect("schnorr signature verifies");
            }
            _ => {
                let (sig, pubkey) = match i.script {
                    ScriptType::P2pkh | ScriptType::P2pkhUncompressed => {
                        let s = &ti.script;
                        let l = s[0] as usize;
                        (s[1..l].to_vec(), s[l + 2..].to_vec())
                    }
                    _ => (ti.witnesses[0][..ti.witnesses[0].len() - 1].to_vec(), ti.witnesses[1].clone()),
                };
                let expect_pk = if i.script == ScriptType::P2pkhUncompressed { uncompressed(&i.pubkey.unwrap()).unwrap().to_vec() } else { i.pubkey.unwrap().to_vec() };
                assert_eq!(pubkey, expect_pk, "input {n} reveals its key");
                let (r32, s32) = outscript::crypto::secp256k1::parse_der_signature(&sig).unwrap();
                let pk = Secp256k1EcdsaPublicKey::from_sec1(&pubkey).unwrap();
                pk.verify_prehash(&digests[n], &Secp256k1EcdsaSignature::from_components(&r32, &s32)).expect("ecdsa signature verifies");
            }
        }
    }
}

/// The user's requirement: one transaction spending coins of different held
/// keys — P2PKH and P2TR of alice, P2WPKH of bob, P2SH-P2WPKH of carol — each
/// input signed by its own key, the fee matching the rate asked.
#[test]
fn a_mixed_input_transaction_from_three_keys_signs_and_verifies() {
    let keys = three_keys();
    let (prev, prev_id) = prev_tx(9, &[(70_000, spk(&keys, "alice", ScriptType::P2pkh))]);
    let req: PlanRequest = serde_json::from_value(json!({
        "ChainId": "bitcoin",
        "UTXOs": [
            { "txo": format!("{}:0", hex(&prev_id)), "amount_sats": 70_000, "key": "alice", "address": addr(&keys, "alice", ScriptType::P2pkh), "height": 100, "prev_tx": hex(&prev) },
            { "txo": format!("{}:1", "aa".repeat(32)), "amount_sats": 60_000, "key": "bob", "script": "p2wpkh", "height": 100 },
            { "txo": format!("{}:2", "bb".repeat(32)), "amount_sats": 50_000, "key": "carol", "script_pubkey": hex(&spk(&keys, "carol", ScriptType::P2shP2wpkh)), "height": 100 },
            { "txo": format!("{}:3", "cc".repeat(32)), "amount_sats": 40_000, "key": "alice", "script": "p2tr", "height": 100 },
        ],
        "Inputs": [format!("{}:0", hex(&prev_id)), format!("{}:1", "aa".repeat(32)), format!("{}:2", "bb".repeat(32)), format!("{}:3", "cc".repeat(32))],
        "Outputs": [{ "address": PAYEE, "amount": 150_000 }, { "text": "one wallet" }],
        "Change": { "key": "bob", "script": "p2tr" },
        "FeeRate": 3.5
    }))
    .unwrap();
    let p = plan(&req, &keys).unwrap();
    assert_eq!(p.inputs.iter().map(|i| i.script).collect::<Vec<_>>(), [ScriptType::P2pkh, ScriptType::P2wpkh, ScriptType::P2shP2wpkh, ScriptType::P2tr]);
    assert_eq!(p.inputs.iter().map(|i| i.key.as_str()).collect::<Vec<_>>(), ["alice", "bob", "carol", "alice"]);
    assert_eq!(p.outputs.iter().map(|o| o.kind).collect::<Vec<_>>(), [OutputKind::Payment, OutputKind::Change, OutputKind::Data]);
    assert_eq!(p.outputs[1].key.as_deref(), Some("bob"));
    assert_eq!(p.outputs[1].address.as_deref(), Some(addr(&keys, "bob", ScriptType::P2tr).as_str()));
    assert_eq!(p.fee, (p.vsize * 3500).div_ceil(1000));
    assert_eq!(p.fee + 150_000 + p.outputs[1].amount, 220_000);

    // Through JSON, as it crosses the request API, then signed.
    let p: Plan = serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
    let signed = sign_plan(&p, &keys).unwrap();
    verify_each_signature(&p, &signed.raw);
    // The size estimate is an upper bound, off by at most the ECDSA
    // signatures that came out a byte shorter than the worst case.
    assert!(signed.weight <= p.weight, "{} > {}", signed.weight, p.weight);
    assert!(p.weight - signed.weight <= 4 + 2, "estimate too loose: {} vs {}", p.weight, signed.weight);
    assert!(signed.fee as f64 / signed.vsize as f64 >= 3.5);
    assert_eq!(signed.fee, p.fee);
}

/// A taproot-only spend has fixed-size signatures: the estimate is exact.
#[test]
fn taproot_fee_and_size_are_exact() {
    let keys = three_keys();
    let req: PlanRequest = serde_json::from_value(json!({
        "ChainId": "bitcoin",
        "UTXOs": [
            { "txo": format!("{}:0", "01".repeat(32)), "amount_sats": 30_000, "key": "alice", "script": "p2tr" },
            { "txo": format!("{}:0", "02".repeat(32)), "amount_sats": 20_000, "key": "bob", "script": "p2tr" },
        ],
        "Outputs": [{ "address": PAYEE, "amount": 45_000 }],
        "Change": { "key": "alice", "script": "p2tr" },
        "FeeRate": 7
    }))
    .unwrap();
    let p = plan(&req, &keys).unwrap();
    let signed = sign_plan(&p, &keys).unwrap();
    assert_eq!(signed.weight, p.weight);
    assert_eq!(signed.vsize, p.vsize);
    assert_eq!(p.fee, p.vsize * 7);
    // 2 key-path inputs, a P2WPKH and a P2TR output.
    assert_eq!(p.weight, 4 * (4 + 4 + 1 + 1) + 2 + 2 * 230 + 4 * 31 + 4 * 43);
    verify_each_signature(&p, &signed.raw);
}

#[test]
fn the_size_formula_matches_known_transactions() {
    let w = |ins: &[(ScriptType, bool)], outs: &[usize]| {
        let scripts: Vec<Vec<u8>> = outs.iter().map(|n| vec![0u8; *n]).collect();
        let refs: Vec<&[u8]> = scripts.iter().map(|s| s.as_slice()).collect();
        vsize_of(tx_weight(ins, &refs))
    };
    // 1-in 2-out P2WPKH: 141 vB (140.5); 1-in 2-out P2PKH: 226 B; P2TR 1-in 1-out: 111 vB
    assert_eq!(w(&[(ScriptType::P2wpkh, false)], &[22, 22]), 141);
    assert_eq!(w(&[(ScriptType::P2pkh, false)], &[25, 25]), 226);
    assert_eq!(w(&[(ScriptType::P2tr, false)], &[34]), 111);
    assert_eq!(w(&[(ScriptType::P2shP2wpkh, false)], &[23, 23]), 166);
}

// ---------------------------------------------------------------------------
// Coin control and selection
// ---------------------------------------------------------------------------

fn coin(n: u8, amount: u64, key: &str, script: &str, height: i64) -> serde_json::Value {
    json!({ "txo": format!("{}:{n}", format!("{n:02x}").repeat(32)), "amount_sats": amount, "key": key, "script": script, "height": height })
}

fn txo(n: u8) -> String {
    format!("{}:{n}", format!("{n:02x}").repeat(32))
}

fn plan_of(v: serde_json::Value) -> Result<Plan> {
    let req: PlanRequest = serde_json::from_value(v).map_err(|e| err(e.to_string()))?;
    plan(&req, &three_keys())
}

#[test]
fn selection_is_largest_first_across_keys_and_honours_coin_control() {
    let coins = json!([coin(1, 10_000, "alice", "p2wpkh", 5), coin(2, 80_000, "bob", "p2tr", 0), coin(3, 30_000, "carol", "p2wpkh", 9), coin(4, 50_000, "alice", "p2tr", 9)]);
    let base = |extra: serde_json::Value| {
        let mut v = json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": 85_000 }], "FeeRate": 2 });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let p = plan_of(base(json!({}))).unwrap();
    assert_eq!(p.inputs.iter().map(|i| i.txo.clone()).collect::<Vec<_>>(), [txo(2), txo(4)]);
    // change, by default, back to the first input's address
    assert_eq!(p.outputs[1].kind, OutputKind::Change);
    assert_eq!(p.outputs[1].script_pubkey, p.inputs[0].script_pubkey);

    let p = plan_of(base(json!({ "ConfirmedOnly": true }))).unwrap();
    assert_eq!(p.inputs.iter().map(|i| i.txo.clone()).collect::<Vec<_>>(), [txo(4), txo(3), txo(1)]);

    let p = plan_of(base(json!({ "Exclude": [txo(4)] }))).unwrap();
    assert_eq!(p.inputs.iter().map(|i| i.txo.clone()).collect::<Vec<_>>(), [txo(2), txo(3)]);

    // pinned: exactly these, in this order
    let p = plan_of(base(json!({ "Inputs": [txo(1), txo(3), txo(4), txo(2)] }))).unwrap();
    assert_eq!(p.inputs.iter().map(|i| i.txo.clone()).collect::<Vec<_>>(), [txo(1), txo(3), txo(4), txo(2)]);
    assert!(plan_of(base(json!({ "Inputs": [txo(1)] }))).unwrap_err().to_string().contains("insufficient"));
    assert!(plan_of(base(json!({ "Inputs": [txo(1)], "Exclude": [txo(1)] }))).is_err());
    assert!(plan_of(base(json!({ "Inputs": [txo(9)] }))).is_err());
    assert!(plan_of(base(json!({ "ConfirmedOnly": true, "Exclude": [txo(4)] }))).unwrap_err().to_string().contains("insufficient"));

    // the fee matches the rate on the planned size, every time
    for extra in [json!({}), json!({ "ConfirmedOnly": true }), json!({ "Inputs": [txo(1), txo(3), txo(4), txo(2)] })] {
        let p = plan_of(base(extra)).unwrap();
        assert_eq!(p.fee, p.vsize * 2);
    }
}

#[test]
fn outputs_and_inputs_reorder_without_changing_what_is_paid() {
    use super::plan::{reorder, Order};
    let coins = json!([coin(1, 10_000, "alice", "p2wpkh", 5), coin(2, 80_000, "bob", "p2tr", 0), coin(3, 30_000, "carol", "p2wpkh", 9), coin(4, 50_000, "alice", "p2tr", 9)]);
    let req = json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": 120_000 }, { "address": addr(&three_keys(), "carol", ScriptType::P2tr), "amount": 1_000 }],
        "Change": { "key": "bob", "script": "p2wpkh" }, "FeeRate": 2 });
    let base = plan_of(req.clone()).unwrap();
    assert_eq!(base.outputs.iter().map(|o| o.kind).collect::<Vec<_>>(), [OutputKind::Payment, OutputKind::Payment, OutputKind::Change]);
    let sorted = |p: &Plan| {
        let mut i: Vec<String> = p.inputs.iter().map(|i| i.txo.clone()).collect();
        let mut o: Vec<(u64, String)> = p.outputs.iter().map(|o| (o.amount, o.script_pubkey.clone())).collect();
        i.sort();
        o.sort();
        (i, o)
    };

    // BIP-69: outputs by amount then script, inputs by outpoint
    let mut p = base.clone();
    reorder(&mut p, Order::Bip69, false).unwrap();
    assert!(p.outputs.windows(2).all(|w| (w[0].amount, unhex(&w[0].script_pubkey).unwrap()) <= (w[1].amount, unhex(&w[1].script_pubkey).unwrap())));
    assert!(p.inputs.windows(2).all(|w| parse_txo(&w[0].txo).unwrap() <= parse_txo(&w[1].txo).unwrap()));
    assert_eq!(sorted(&p), sorted(&base));
    assert_eq!(p.resolve().unwrap().fee, base.fee, "still a valid plan, same fee");
    sign_plan(&p, &three_keys()).unwrap();

    // random: the same inputs and outputs, in more than one order over a few draws
    let mut seen = std::collections::HashSet::new();
    for _ in 0..40 {
        let mut p = base.clone();
        reorder(&mut p, Order::Random, false).unwrap();
        assert_eq!(sorted(&p), sorted(&base));
        p.resolve().unwrap();
        seen.insert(p.outputs.iter().map(|o| o.amount).collect::<Vec<_>>());
    }
    assert!(seen.len() > 1, "the outputs were never shuffled");

    // pinned inputs keep their order; as-given changes nothing
    let mut p = base.clone();
    reorder(&mut p, Order::Random, true).unwrap();
    assert_eq!(p.inputs, base.inputs);
    let mut p = base.clone();
    reorder(&mut p, Order::AsGiven, false).unwrap();
    assert_eq!(p, base);

    // SINGLE binds an input to its output's index: no reordering
    let mut single = req;
    single["UTXOs"][1]["sighash"] = json!("SINGLE");
    let mut p = plan_of(single).unwrap();
    assert!(reorder(&mut p, Order::Bip69, false).is_err());
    assert_eq!(Order::parse("bip69").unwrap(), Order::Bip69);
    assert!(Order::parse("sorted").is_err());
}

#[test]
fn max_send_dust_change_no_change_and_absolute_fee() {
    let coins = json!([coin(1, 10_000, "alice", "p2wpkh", 5), coin(2, 20_000, "bob", "p2tr", 5)]);
    // max: everything less the fee, no change
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": "max" }], "FeeRate": 4 })).unwrap();
    assert_eq!(p.inputs.len(), 2);
    assert_eq!(p.outputs.len(), 1);
    assert_eq!(p.fee, p.vsize * 4);
    assert_eq!(p.outputs[0].amount, 30_000 - p.fee);

    // max next to a fixed payment
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": 5000 }, { "address": addr(&three_keys(), "alice", ScriptType::P2tr), "amount": "max" }], "FeeRate": 1 })).unwrap();
    assert_eq!(p.outputs[1].amount, 25_000 - p.fee);
    // a payment to a key of the transaction is recognised as such
    assert_eq!(p.outputs[1].key.as_deref(), Some("alice"));

    // a change of 546 or less is left to the fee
    let one = json!([coin(2, 20_000, "bob", "p2tr", 5)]);
    let fee_no_change = vsize_of(tx_weight(&[(ScriptType::P2tr, false)], &[&[0u8; 22]])) * 2;
    let amount = 20_000 - fee_no_change - 500;
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": amount }], "FeeRate": 2 })).unwrap();
    assert_eq!(p.outputs.len(), 1);
    assert_eq!(p.fee, fee_no_change + 500);
    // ... and a larger one is change
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": amount - 1000 }], "FeeRate": 2 })).unwrap();
    assert_eq!(p.outputs.len(), 2);
    assert_eq!(p.fee, p.vsize * 2);

    // no change: the rest is fee
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": 15_000 }], "FeeRate": 2, "Change": "none" })).unwrap();
    assert_eq!((p.outputs.len(), p.fee), (1, 5_000));

    // an absolute fee
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": 15_000 }], "Fee": 777, "Change": { "address": PAYEE } })).unwrap();
    assert_eq!(p.fee, 777);
    assert_eq!(p.outputs[1].amount, 20_000 - 15_000 - 777);
    assert_eq!(p.outputs[1].key, None);

    // refusals
    assert!(plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": 1000 }] })).is_err());
    let ltc = chain("litecoin").unwrap().address_of(&spk(&three_keys(), "carol", ScriptType::P2wpkh)).unwrap();
    assert!(ltc.starts_with("ltc1q"));
    assert!(plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": ltc, "amount": 1000 }], "FeeRate": 1 })).unwrap_err().to_string().contains("not a bitcoin address"));
    assert!(plan_of(json!({ "ChainId": "bitcoin", "UTXOs": one, "Outputs": [{ "address": PAYEE, "amount": "max" }, { "address": PAYEE, "amount": "max" }], "FeeRate": 1 })).is_err());
    let doge = chain("dogecoin").unwrap().address_of(&spk(&three_keys(), "carol", ScriptType::P2pkh)).unwrap();
    assert!(plan_of(json!({ "ChainId": "dogecoin", "UTXOs": one, "Outputs": [{ "address": doge, "amount": 1000 }], "FeeRate": 1 })).unwrap_err().to_string().contains("not spendable"));
}

#[test]
fn a_coin_must_be_locked_to_the_key_that_signs_it() {
    let keys = three_keys();
    // bob's address claimed as alice's coin
    let r = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [{ "txo": txo(1), "amount_sats": 5000, "key": "alice", "address": addr(&keys, "bob", ScriptType::P2wpkh) }], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "FeeRate": 1 }));
    assert!(r.unwrap_err().to_string().contains("not locked"));
    // a type that does not match the address
    let r = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [{ "txo": txo(1), "amount_sats": 5000, "key": "alice", "script": "p2tr", "address": addr(&keys, "alice", ScriptType::P2wpkh) }], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "FeeRate": 1 }));
    assert!(r.is_err());
    // an unknown key
    let r = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 5000, "mallory", "p2wpkh", 1)], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "FeeRate": 1 }));
    assert!(r.is_err());
}

// ---------------------------------------------------------------------------
// Refusals at signing
// ---------------------------------------------------------------------------

fn legacy_plan(prev_amount: u64, claimed: u64) -> (Plan, MapKeys) {
    let keys = three_keys();
    let (prev, id) = prev_tx(3, &[(prev_amount, spk(&keys, "alice", ScriptType::P2pkh))]);
    let req: PlanRequest = serde_json::from_value(json!({
        "ChainId": "bitcoin",
        "UTXOs": [{ "txo": format!("{}:0", hex(&id)), "amount_sats": claimed, "key": "alice", "script": "p2pkh" }],
        "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "FeeRate": 1,
        "PrevTxs": { hex(&id): hex(&prev) }
    }))
    .unwrap();
    let p = plan(&req, &keys);
    (p.unwrap_or_else(|e| panic!("{e}")), keys)
}

#[test]
fn a_legacy_input_is_signed_only_against_its_previous_transaction() {
    let (p, keys) = legacy_plan(50_000, 50_000);
    let signed = sign_plan(&p, &keys).unwrap();
    verify_each_signature(&p, &signed.raw);

    // a coin claiming less than its transaction gives is refused at planning
    let keys2 = three_keys();
    let (prev, id) = prev_tx(3, &[(50_000, spk(&keys2, "alice", ScriptType::P2pkh))]);
    let req: PlanRequest = serde_json::from_value(json!({
        "ChainId": "bitcoin",
        "UTXOs": [{ "txo": format!("{}:0", hex(&id)), "amount_sats": 40_000, "key": "alice", "script": "p2pkh", "prev_tx": hex(&prev) }],
        "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "FeeRate": 1
    }))
    .unwrap();
    assert!(plan(&req, &keys2).unwrap_err().to_string().contains("refusing"));

    // ... and at signing: the amount edited consistently with the fee
    let mut edited = p.clone();
    edited.inputs[0].amount_sats -= 1000;
    edited.outputs[1].amount -= 1000;
    assert!(sign_plan(&edited, &keys).unwrap_err().to_string().contains("refusing to sign"));
    // without its previous transaction
    let mut bare = p.clone();
    bare.prev_txs = BTreeMap::new();
    assert!(sign_plan(&bare, &keys).unwrap_err().to_string().contains("previous transaction"));
    // another transaction passed off as the previous one
    let mut wrong = p.clone();
    let (other, _) = prev_tx(4, &[(50_000, spk(&keys, "alice", ScriptType::P2pkh))]);
    *wrong.prev_txs.values_mut().next().unwrap() = hex(&other);
    assert!(sign_plan(&wrong, &keys).is_err());
}

#[test]
fn a_plan_changed_after_it_was_shown_or_signed_by_another_key_is_refused() {
    let keys = three_keys();
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 50_000, "bob", "p2wpkh", 1)], "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "FeeRate": 1 })).unwrap();
    let mut more_fee = p.clone();
    more_fee.outputs[1].amount -= 5000;
    assert!(sign_plan(&more_fee, &keys).unwrap_err().to_string().contains("Fee"));
    let mut other_key = p.clone();
    other_key.inputs[0].key = "alice".into();
    assert!(sign_plan(&other_key, &keys).unwrap_err().to_string().contains("not the key"));
    let mut redirected = p.clone();
    redirected.outputs[0].script_pubkey = hex(&spk(&keys, "carol", ScriptType::P2wpkh));
    assert!(sign_plan(&redirected, &keys).is_err(), "address and script_pubkey disagree");
}

// ---------------------------------------------------------------------------
// Hash types, chains
// ---------------------------------------------------------------------------

#[test]
fn advanced_sighash_types_verify_in_the_interpreter() {
    let keys = three_keys();
    let (prev, id) = prev_tx(5, &[(30_000, spk(&keys, "carol", ScriptType::P2pkh))]);
    let p = plan_of(json!({
        "ChainId": "bitcoin",
        "UTXOs": [
            { "txo": format!("{}:0", hex(&id)), "amount_sats": 30_000, "key": "carol", "script": "p2pkh", "sighash": "ALL|ANYONECANPAY", "prev_tx": hex(&prev) },
            { "txo": txo(2), "amount_sats": 20_000, "key": "bob", "script": "p2wpkh", "sighash": "NONE|ANYONECANPAY" },
            { "txo": txo(3), "amount_sats": 10_000, "key": "alice", "script": "p2tr", "sighash": "SINGLE" },
            { "txo": txo(4), "amount_sats": 10_000, "key": "alice", "script": "p2sh-p2wpkh", "sighash": "SINGLE|ANYONECANPAY" },
        ],
        "Inputs": [format!("{}:0", hex(&id)), txo(2), txo(3), txo(4)],
        "Outputs": [{ "address": PAYEE, "amount": 1000 }, { "address": PAYEE, "amount": 1000 }, { "address": PAYEE, "amount": 1000 }, { "address": PAYEE, "amount": 1000 }],
        "Change": "none", "FeeRate": 1
    }))
    .unwrap();
    let signed = sign_plan(&p, &keys).unwrap(); // the interpreter checks every input
    verify_each_signature(&p, &signed.raw);
    let tx = BtcTx::from_bytes(&signed.raw).unwrap();
    assert_eq!(*tx.inputs[1].witnesses[0].last().unwrap(), 0x82);
    assert_eq!(tx.inputs[2].witnesses[0].len(), 65);
    // SINGLE needs an output at its index
    let r = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 5000, "bob", "p2wpkh", 1), { "txo": txo(2), "amount_sats": 5000, "key": "bob", "script": "p2wpkh", "sighash": "SINGLE" }],
        "Inputs": [txo(1), txo(2)], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "Change": "none", "FeeRate": 1 }));
    assert!(r.unwrap_err().to_string().contains("SINGLE"));
    // DEFAULT is taproot's alone
    assert!(plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [{ "txo": txo(1), "amount_sats": 5000, "key": "bob", "script": "p2wpkh", "sighash": "DEFAULT" }], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "FeeRate": 1 })).is_err());
}

#[test]
fn bitcoin_cash_signs_with_forkid_and_no_previous_transaction() {
    let keys = three_keys();
    let pk = pubkey_of(&keys, "alice").unwrap();
    let bch = chain("bitcoin-cash").unwrap();
    let own = bch.address_of(&ScriptType::P2pkh.script_pubkey(&pk, None).unwrap()).unwrap();
    assert!(own.starts_with("bitcoincash:q") || own.starts_with('q'), "{own}");
    let p = plan_of(json!({ "ChainId": "bitcoin-cash", "UTXOs": [{ "txo": txo(1), "amount_sats": 100_000, "key": "alice", "address": own }],
        "Outputs": [{ "address": "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy", "amount": 40_000 }], "FeeRate": 1 })).unwrap();
    assert!(!p.inputs[0].sequence == 0, "no RBF on bitcoin-cash");
    let signed = sign_plan(&p, &keys).unwrap();
    let tx = BtcTx::from_bytes(&signed.raw).unwrap();
    let s = &tx.inputs[0].script;
    assert_eq!(s[s[0] as usize], 0x41, "ALL|FORKID");
    verify_each_signature(&p, &signed.raw);
    assert!(psbt::from_plan(&p).is_err(), "no PSBT for bitcoin-cash");
    assert!(plan_of(json!({ "ChainId": "bitcoin-cash", "UTXOs": [coin(1, 100_000, "alice", "p2wpkh", 1)], "Outputs": [{ "address": "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy", "amount": 1000 }], "FeeRate": 1 })).is_err());
}

#[test]
fn litecoin_dogecoin_and_testnet_plans_sign() {
    let keys = three_keys();
    for (chain_id, script, prefix) in [("litecoin", "p2wpkh", "ltc1q"), ("litecoin", "p2tr", "ltc1p"), ("bitcoin-testnet", "p2tr", "tb1p"), ("dogecoin", "p2pkh", "D"), ("monacoin", "p2sh-p2wpkh", "P")] {
        let st = ScriptType::parse(script).unwrap();
        let to = chain(chain_id).unwrap().address_of(&spk(&keys, "alice", st)).unwrap();
        assert!(to.starts_with(prefix), "{to}");
        let (prev, id) = prev_tx(6, &[(5_000_000, spk(&keys, "carol", st))]);
        let p = plan_of(json!({ "ChainId": chain_id, "UTXOs": [{ "txo": format!("{}:0", hex(&id)), "amount_sats": 5_000_000, "key": "carol", "script": script, "prev_tx": hex(&prev) }],
            "Outputs": [{ "address": to, "amount": 1_000_000 }], "FeeRate": 10 }))
        .unwrap_or_else(|e| panic!("{chain_id}: {e}"));
        let c = chain(chain_id).unwrap();
        assert!(c.output_script(p.outputs[1].address.as_deref().unwrap()).is_ok(), "{chain_id} change address");
        let signed = sign_plan(&p, &keys).unwrap_or_else(|e| panic!("{chain_id}: {e}"));
        verify_each_signature(&p, &signed.raw);
    }
}

// ---------------------------------------------------------------------------
// PSBT
// ---------------------------------------------------------------------------

/// Exported as a PSBT, signed by each key on its own (as two parties would),
/// combined, finalized and extracted: the very transaction signing the plan
/// directly gives.
#[test]
fn psbt_round_trip_with_two_signers() {
    let keys = three_keys();
    let (prev, id) = prev_tx(7, &[(70_000, spk(&keys, "alice", ScriptType::P2pkh))]);
    let p = plan_of(json!({
        "ChainId": "bitcoin",
        "UTXOs": [
            { "txo": format!("{}:0", hex(&id)), "amount_sats": 70_000, "key": "alice", "script": "p2pkh", "prev_tx": hex(&prev),
              "bip32": { "fingerprint": "d90c6a4f", "path": "m/44'/0'/0'/0/7" } },
            { "txo": txo(2), "amount_sats": 60_000, "key": "bob", "script": "p2wpkh" },
            { "txo": txo(3), "amount_sats": 50_000, "key": "bob", "script": "p2sh-p2wpkh" },
            { "txo": txo(4), "amount_sats": 40_000, "key": "alice", "script": "p2tr", "bip32": { "fingerprint": "d90c6a4f", "path": "m/86h/0h/0h/0/1" } },
        ],
        "Inputs": [format!("{}:0", hex(&id)), txo(2), txo(3), txo(4)],
        "Outputs": [{ "address": PAYEE, "amount": 200_000 }],
        "Change": { "key": "alice", "script": "p2wpkh" }, "FeeRate": 2
    }))
    .unwrap();
    let unsigned = psbt::from_plan(&p).unwrap();
    // through base64 and back, as it would travel
    let text = psbt::encode(&unsigned);
    let unsigned = psbt::decode(text["Psbt"].as_str().unwrap()).unwrap();
    assert_eq!(psbt::decode(text["PsbtHex"].as_str().unwrap()).unwrap(), unsigned);

    let alice = keys_with(&[("alice", [ALICE; 32])]);
    let bob = keys_with(&[("bob", [BOB; 32])]);
    let a = psbt::sign(&unsigned, &alice, &["alice".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(a.signed, [(0, "alice".to_owned()), (3, "alice".to_owned())]);
    let b = psbt::sign(&unsigned, &bob, &["bob".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(b.signed, [(1, "bob".to_owned()), (2, "bob".to_owned())]);
    // nothing is extracted while a party has not signed
    let (half, done) = psbt::finalize(&a.psbt).unwrap();
    assert_eq!(done, 2);
    assert!(psbt::extract(&half).unwrap_err().to_string().contains("not finalized"));

    let both = psbt::combine(&[a.psbt, b.psbt]).unwrap();
    let (fin, done) = psbt::finalize(&both).unwrap();
    assert_eq!(done, 4);
    let extracted = psbt::extract(&fin).unwrap();
    let direct = sign_plan_with(&p, &keys, SignOptions { aux: AuxRand::Zero }).unwrap();
    assert_eq!(hex(&extracted.raw), hex(&direct.raw));
    assert_eq!(extracted.fee, p.fee);
    verify_each_signature(&p, &extracted.raw);

    // a key that signs nothing here adds nothing
    let carol = keys_with(&[("carol", [CAROL; 32])]);
    assert!(psbt::sign(&unsigned, &carol, &["carol".into()], &[], AuxRand::Zero).unwrap().signed.is_empty());
}

fn wif(s: &str) -> [u8; 32] {
    let raw = bs58::decode(s).into_vec().unwrap();
    raw[1..33].try_into().unwrap()
}

/// BIP-174's test vectors: the two signers, the combiner, the finalizer and
/// the extractor, signing through held keys, reproduce the published PSBTs
/// and transaction byte for byte.
#[test]
fn bip174_signer_combiner_finalizer_extractor_vectors() {
    // The updater's PSBT with SIGHASH_ALL set on both inputs (BIP-174).
    const SIGHASH: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000010304010000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8870103040100000001042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000";
    const SIGNER1: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000002202029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f473044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01010304010000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e887220203089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc473044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f010103040100000001042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000";
    const SIGNER2: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000220202dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7483045022100f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf2217770220056e675a675a6d0a02b85b14e5e29074d8a25a9b5760bea2816f661910a006ea01010304010000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8872202023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e73473044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d2010103040100000001042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000";
    const EXTRACTED: &str = "0200000000010258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7500000000da00473044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01483045022100f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf2217770220056e675a675a6d0a02b85b14e5e29074d8a25a9b5760bea2816f661910a006ea01475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752aeffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d01000000232200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f000400473044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f01473044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d20147522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae00000000";
    let first = keys_with(&[("w0", wif("cP53pDbR5WtAD8dYAW9hhTjuvvTVaEiQBdrz9XPrgLBeRFiyCbQr")), ("w2", wif("cR6SXDoyfQrcp4piaiHE97Rsgta9mNhGTen9XeonVgwsh4iSgw6d"))]);
    let second = keys_with(&[("w1", wif("cT7J9YpCwY3AVRFSjN6ukeEeWY6mhpbJPxRaDaP5QTdygQRxP9Au")), ("w3", wif("cNBc3SWUip9PPm1GjRoLEJT6T41iNzCYtD7qro84FMnM5zEqeJsE"))]);
    let start = psbt::decode(SIGHASH).unwrap();
    let s1 = psbt::sign(&start, &first, &["w0".into(), "w2".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(hex(&s1.psbt), SIGNER1);
    assert_eq!(s1.signed, [(0, "w0".to_owned()), (1, "w2".to_owned())]);
    let s2 = psbt::sign(&start, &second, &["w1".into(), "w3".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(hex(&s2.psbt), SIGNER2);
    let combined = psbt::combine(&[s1.psbt, s2.psbt]).unwrap();
    let (fin, done) = psbt::finalize(&combined).unwrap();
    assert_eq!(done, 2);
    assert_eq!(hex(&psbt::extract(&fin).unwrap().raw), EXTRACTED);
}

// ---------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------

fn codes(p: &preview::Preview) -> Vec<&'static str> {
    p.warnings.iter().map(|w| w.code).collect()
}

/// Coins of three keys, each with its real previous transaction.
fn mixed_with_prev_txs(keys: &MapKeys) -> (PlanRequest, BTreeMap<String, String>) {
    let mut prev = BTreeMap::new();
    let mut utxos = Vec::new();
    for (tag, key, t, amount) in [(1u8, "alice", ScriptType::P2pkh, 70_000u64), (2, "bob", ScriptType::P2wpkh, 60_000), (3, "carol", ScriptType::P2shP2wpkh, 50_000), (4, "alice", ScriptType::P2tr, 40_000)] {
        let (raw, id) = prev_tx(tag, &[(amount, spk(keys, key, t))]);
        prev.insert(hex(&id), hex(&raw));
        utxos.push(json!({ "txo": format!("{}:0", hex(&id)), "amount_sats": amount, "key": key, "script": t.name(), "height": 7 }));
    }
    let req = serde_json::from_value(json!({
        "ChainId": "bitcoin", "UTXOs": utxos, "Inputs": utxos.iter().map(|u| u["txo"].clone()).collect::<Vec<_>>(),
        "Outputs": [{ "address": PAYEE, "amount": 150_000 }], "Change": { "key": "bob", "script": "p2tr" }, "FeeRate": 2, "PrevTxs": prev
    }))
    .unwrap();
    (req, prev)
}

#[test]
fn a_plan_preview_names_each_inputs_key_and_states_common_ownership() {
    let keys = three_keys();
    let (req, _) = mixed_with_prev_txs(&keys);
    let p = plan(&req, &keys).unwrap();
    let v = preview::preview_plan(&p, &keys).unwrap();
    assert_eq!(v.keys, ["alice", "bob", "carol"]);
    assert_eq!(v.inputs.iter().map(|i| i.key.clone().unwrap()).collect::<Vec<_>>(), ["alice", "bob", "carol", "alice"]);
    assert_eq!((v.fee, v.total_in), (Some(p.fee), Some(220_000)));
    assert_eq!(v.vsize, p.vsize);
    assert!(v.rbf && !v.complete && v.size_is_estimate && v.txid.is_none());
    assert_eq!(codes(&v), ["common_ownership"]);
    assert!(v.warnings[0].message.contains("3 different keys"));
    let j = serde_json::to_value(&v).unwrap();
    assert_eq!(j["Outputs"][1]["kind"], "change");
    assert_eq!(j["Inputs"][3]["script"], "p2tr");

    // the change to a bare address nobody here holds, and back to an input
    let mut req2 = req.clone();
    req2.change = Some(plan::ChangeSpec::Address(addr(&keys, "bob", ScriptType::P2tr)));
    let v = preview::preview_plan(&plan(&req2, &keys).unwrap(), &keys).unwrap();
    assert!(!codes(&v).contains(&"change_not_held"), "bob's address is recognised: {:?}", codes(&v));
    req2.change = Some(plan::ChangeSpec::Address("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3".into()));
    assert!(codes(&preview::preview_plan(&plan(&req2, &keys).unwrap(), &keys).unwrap()).contains(&"change_not_held"));
    req2.change = None;
    assert!(codes(&preview::preview_plan(&plan(&req2, &keys).unwrap(), &keys).unwrap()).contains(&"address_reuse"));
    // a plan claiming a stranger's address as held change is not believed
    let mut forged = plan(&req, &keys).unwrap();
    forged.outputs[1].script_pubkey = String::new();
    forged.outputs[1].address = Some("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3".into());
    let v = preview::preview_plan(&forged, &keys).unwrap();
    assert_eq!(v.outputs[1].key, None);
    assert!(codes(&v).contains(&"change_not_held"));
}

#[test]
fn preview_warns_about_fee_dust_unconfirmed_and_missing_previous_transactions() {
    let keys = three_keys();
    // no change: 40,000 of fee, over 300 sat/vB
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 50_000, "bob", "p2wpkh", 0)], "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "Change": "none", "FeeRate": 1 })).unwrap();
    let c = codes(&preview::preview_plan(&p, &keys).unwrap());
    assert!(c.contains(&"high_fee") && c.contains(&"high_fee_rate") && c.contains(&"unconfirmed_inputs"), "{c:?}");
    // a dust payment
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 50_000, "bob", "p2wpkh", 3)], "Outputs": [{ "address": addr(&keys, "carol", ScriptType::P2pkh), "amount": 500 }], "FeeRate": 1 })).unwrap();
    assert_eq!(codes(&preview::preview_plan(&p, &keys).unwrap()), ["dust_output", "address_reuse"]);
    // a legacy input still without its previous transaction
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [coin(1, 50_000, "alice", "p2pkh", 3)], "Outputs": [{ "address": PAYEE, "amount": 5000 }], "Change": { "key": "alice", "script": "p2tr" }, "FeeRate": 1 })).unwrap();
    let v = preview::preview_plan(&p, &keys).unwrap();
    assert_eq!(codes(&v), ["prev_tx_missing"]);
    assert!(!v.inputs[0].amount_verified);
    // NONE / SINGLE / ANYONECANPAY are flagged
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [{ "txo": txo(1), "amount_sats": 5000, "key": "bob", "script": "p2wpkh", "sighash": "NONE", "height": 1 }], "Outputs": [{ "address": PAYEE, "amount": 1000 }], "Change": "none", "FeeRate": 1 })).unwrap();
    assert!(codes(&preview::preview_plan(&p, &keys).unwrap()).contains(&"partial_sighash"));
}

#[test]
fn a_signed_transaction_decodes_with_its_keys_fee_and_real_size() {
    let keys = three_keys();
    let (req, prev) = mixed_with_prev_txs(&keys);
    let p = plan(&req, &keys).unwrap();
    let signed = sign_plan(&p, &keys).unwrap();
    let held = preview::held_keys(&keys, &["alice".into(), "bob".into(), "carol".into()]).unwrap();
    let prev = plan::prev_txs_of(&prev).unwrap();
    let v = preview::preview_tx("bitcoin", &signed.raw, &prev, &held).unwrap();
    assert!(v.complete && !v.size_is_estimate);
    assert_eq!(v.txid.as_deref(), Some(hex(&signed.txid).as_str()));
    assert_eq!((v.fee, v.vsize, v.weight), (Some(p.fee), signed.vsize, signed.weight));
    assert_eq!(v.keys, ["alice", "bob", "carol"]);
    assert_eq!(v.inputs.iter().map(|i| i.script.unwrap()).collect::<Vec<_>>(), p.inputs.iter().map(|i| i.script).collect::<Vec<_>>());
    assert!(v.inputs.iter().all(|i| i.signed && i.amount_verified && i.sighash.is_some_and(|s| s.is_whole_tx())));
    assert_eq!(v.outputs.iter().map(|o| o.kind).collect::<Vec<_>>(), [OutputKind::Payment, OutputKind::Change]);
    assert_eq!(v.outputs[1].key.as_deref(), Some("bob"));

    // without previous transactions, nor the keys: what can be said is said
    let v = preview::preview_tx("bitcoin", &signed.raw, &Default::default(), &[]).unwrap();
    assert_eq!(v.fee, None);
    assert!(codes(&v).contains(&"fee_unknown"));
    assert!(v.keys.is_empty());
}

#[test]
fn a_psbt_preview_tells_our_inputs_from_a_co_signers() {
    let keys = three_keys();
    let (req, _) = mixed_with_prev_txs(&keys);
    let mut p = plan(&req, &keys).unwrap();
    // keep only the legacy input's previous transaction, as a minimal PSBT would
    let legacy = p.inputs[0].txo.split(':').next().unwrap().to_owned();
    p.prev_txs.retain(|k, _| *k == legacy);
    let unsigned = psbt::from_plan(&p).unwrap();
    // alice previews the PSBT: bob's and carol's inputs are a co-signer's
    let held = preview::held_keys(&keys, &["alice".into()]).unwrap();
    let v = preview::preview_psbt("bitcoin", &unsigned, &held).unwrap();
    assert_eq!(v.inputs.iter().map(|i| i.key.clone()).collect::<Vec<_>>(), [Some("alice".into()), None, None, Some("alice".into())]);
    assert_eq!(v.fee, Some(p.fee));
    assert_eq!(v.vsize, p.vsize);
    let c = codes(&v);
    assert!(c.contains(&"foreign_inputs") && c.contains(&"unverified_amount"), "{c:?}");
    assert!(!v.complete);
    // signed by everyone, finalized
    let s = psbt::sign(&unsigned, &keys, &["alice".into(), "bob".into(), "carol".into()], &[], AuxRand::Random).unwrap();
    assert_eq!(s.signed.len(), 4);
    let (fin, _) = psbt::finalize(&s.psbt).unwrap();
    let all = preview::held_keys(&keys, &["alice".into(), "bob".into(), "carol".into()]).unwrap();
    let v = preview::preview_psbt("bitcoin", &fin, &all).unwrap();
    assert!(v.complete && v.inputs.iter().all(|i| i.signed));
    assert_eq!(v.keys, ["alice", "bob", "carol"]);
    // a PSBT whose previous transaction is not the one its input spends is refused
    let mut forged = p.clone();
    let (other, _) = prev_tx(42, &[(70_000, spk(&keys, "alice", ScriptType::P2pkh))]);
    *forged.prev_txs.values_mut().next().unwrap() = hex(&other);
    assert!(psbt::from_plan(&forged).is_err());
}

// ---------------------------------------------------------------------------
// Online helpers, against a local mock node
// ---------------------------------------------------------------------------

/// A JSON-RPC node answering `replies` (method → result) for `n` requests.
fn mock_node(replies: Vec<(&'static str, serde_json::Value)>, n: usize) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for _ in 0..n {
            let Ok((mut s, _)) = listener.accept() else { return };
            let mut req = Vec::new();
            let mut buf = [0u8; 8192];
            // read headers and the body they announce
            loop {
                let k = s.read(&mut buf).unwrap_or(0);
                if k == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..k]);
                let text = String::from_utf8_lossy(&req);
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end].lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    if req.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&req);
            let body = &text[text.find("\r\n\r\n").map(|e| e + 4).unwrap_or(0)..];
            let call: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let method = call["method"].as_str().unwrap_or("");
            let result = replies.iter().find(|(m, _)| *m == method).map(|(_, r)| r.clone()).unwrap_or(serde_json::Value::Null);
            let out = json!({ "jsonrpc": "2.0", "id": call["id"], "result": result }).to_string();
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len()).as_bytes());
        }
    });
    format!("http://{addr}/")
}

#[test]
fn online_helpers_list_coins_fetch_previous_transactions_estimate_and_broadcast() {
    let keys = three_keys();
    let (raw, id) = prev_tx(1, &[(70_000, spk(&keys, "alice", ScriptType::P2pkh))]);
    let alice = addr(&keys, "alice", ScriptType::P2pkh);
    let assets = json!({ "assets": [{ "asset": "NATIVE", "balance": "0.0007", "txo": [
        { "txo": format!("{}:0", hex(&id)), "amt": "0.0007", "height": 812000 },
        { "txo": format!("{}:1", "ee".repeat(32)), "amt": "0.0001", "height": 0, "spent": { "txid": "x" } } ] }] });
    let url = mock_node(vec![("modchain_assets", assets), ("getrawtransaction", json!(hex(&raw))), ("estimatesmartfee", json!({ "feerate": 0.00012345, "blocks": 6 })), ("sendrawtransaction", json!("ab".repeat(32)))], 5);

    let coins = crate::rt::block_on(online::list_utxos(&url, "bitcoin", &[online::Watch { address: alice.clone(), key: "alice".into(), script: None }])).unwrap();
    assert_eq!(coins.len(), 1, "the spent output is left out");
    assert_eq!((coins[0].amount_sats, coins[0].key.as_str(), coins[0].height), (70_000, "alice", Some(812000)));

    let rate = crate::rt::block_on(online::estimate_fee_rate(&url, online::target_blocks(Some("medium")))).unwrap();
    assert_eq!(rate, 12.345);

    let req: PlanRequest = serde_json::from_value(json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": 20_000 }], "FeeRate": rate })).unwrap();
    let mut p = plan(&req, &keys).unwrap();
    assert!(sign_plan(&p, &keys).is_err(), "legacy input, previous transaction not yet known");
    crate::rt::block_on(online::complete_prev_txs(&url, &mut p, false)).unwrap();
    let signed = sign_plan(&p, &keys).unwrap();
    let txid = crate::rt::block_on(online::broadcast(&url, &signed.raw)).unwrap();
    assert_eq!(txid, "ab".repeat(32));
    // an address of another chain is refused before the node is asked
    assert!(crate::rt::block_on(online::list_utxos(&url, "litecoin", &[online::Watch { address: alice, key: "alice".into(), script: None }])).is_err());
}

/// An old key's uncompressed P2PKH output: signed directly and through a PSBT.
#[test]
fn uncompressed_p2pkh_signs_directly_and_through_a_psbt() {
    let keys = three_keys();
    let (prev, id) = prev_tx(8, &[(90_000, spk(&keys, "carol", ScriptType::P2pkhUncompressed))]);
    let a = addr(&keys, "carol", ScriptType::P2pkhUncompressed);
    // found from the address alone
    let p = plan_of(json!({ "ChainId": "bitcoin", "UTXOs": [{ "txo": format!("{}:0", hex(&id)), "amount_sats": 90_000, "key": "carol", "address": a, "prev_tx": hex(&prev) }],
        "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "Change": { "key": "carol", "script": "p2wpkh" }, "FeeRate": 1 })).unwrap();
    assert_eq!(p.inputs[0].script, ScriptType::P2pkhUncompressed);
    let direct = sign_plan_with(&p, &keys, SignOptions { aux: AuxRand::Zero }).unwrap();
    verify_each_signature(&p, &direct.raw);
    assert!(direct.weight <= p.weight);
    let s = psbt::sign(&psbt::from_plan(&p).unwrap(), &keys, &["carol".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(s.signed, [(0, "carol".to_owned())]);
    let (fin, _) = psbt::finalize(&s.psbt).unwrap();
    assert_eq!(psbt::extract(&fin).unwrap().raw, direct.raw);
}

// ---------------------------------------------------------------------------
// Dust per chain, and the confirmation state of coins
// ---------------------------------------------------------------------------

/// Each chain's dust threshold, against its reference node's defaults:
/// Bitcoin Core `GetDustThreshold` at `DUST_RELAY_TX_FEE` 3000 sat/kvB (its
/// own comments: P2PKH 546, P2WPKH 294); Litecoin Core v0.21.5.8 at 30 000;
/// Bitcoin Cash Node 3 × 1000 sat/kB with no witness discount; Dogecoin
/// Core v1.14.9 a flat `DEFAULT_DUST_LIMIT` of 0.01 DOGE (hard limit 0.001).
#[test]
fn dust_thresholds_follow_each_chains_node() {
    let keys = three_keys();
    let s = |t| spk(&keys, "alice", t);
    let th = |c: &str, t| chain(c).unwrap().dust_threshold(&s(t));
    assert_eq!((th("bitcoin", ScriptType::P2pkh), th("bitcoin", ScriptType::P2wpkh), th("bitcoin", ScriptType::P2shP2wpkh), th("bitcoin", ScriptType::P2tr)), (546, 294, 540, 330));
    assert_eq!((th("litecoin", ScriptType::P2pkh), th("litecoin", ScriptType::P2wpkh), th("litecoin", ScriptType::P2tr)), (5460, 2940, 3300));
    assert_eq!((th("monacoin", ScriptType::P2pkh), th("monacoin", ScriptType::P2wpkh)), (546, 294));
    // no witness discount on Bitcoin Cash, even for a script that looks like one
    assert_eq!((th("bitcoin-cash", ScriptType::P2pkh), th("bitcoin-cash", ScriptType::P2wpkh)), (546, 3 * (31 + 148)));
    assert_eq!((th("dogecoin", ScriptType::P2pkh), th("dogecoin", ScriptType::P2shP2wpkh)), (1_000_000, 1_000_000));
    // OP_RETURN has none
    assert_eq!(chain("dogecoin").unwrap().dust_threshold(&[0x6a, 0x01, 0x00]), 0);
    // the change floor: never below the wallet's 546
    assert_eq!(chain("bitcoin").unwrap().change_floor(&s(ScriptType::P2tr)), 546);
    assert_eq!(chain("litecoin").unwrap().change_floor(&s(ScriptType::P2wpkh)), 2940);
}

#[test]
fn litecoin_and_dogecoin_change_under_the_dust_limit_is_left_to_the_fee() {
    let keys = three_keys();
    let pk = pubkey_of(&keys, "carol").unwrap();
    for (id, t, dropped, kept) in [
        ("litecoin", ScriptType::P2wpkh, 2_940u64, 2_941u64),
        ("dogecoin", ScriptType::P2pkh, 1_000_000, 1_000_001),
        ("bitcoin", ScriptType::P2wpkh, 546, 547),
    ] {
        let c = chain(id).unwrap();
        let to = c.address_of(&t.script_pubkey(&pk, None).unwrap()).unwrap();
        let coins = json!([coin(1, 50_000_000, "alice", t.name(), 5)]);
        let change = json!({ "key": "bob", "script": t.name() });
        let with_change = vsize_of(tx_weight(&[(t, false)], &[&t.script_pubkey(&pk, None).unwrap(), &t.script_pubkey(&pk, None).unwrap()]));
        for (left, kept_change) in [(dropped, false), (kept, true)] {
            let amount = 50_000_000 - with_change - left;
            let p = plan_of(json!({ "ChainId": id, "UTXOs": coins, "Outputs": [{ "address": to, "amount": amount }], "Change": change, "FeeRate": 1 })).unwrap();
            assert_eq!(p.outputs.len(), if kept_change { 2 } else { 1 }, "{id}, {left} left");
            if !kept_change {
                assert_eq!(p.fee, 50_000_000 - amount, "{id}");
            }
        }
    }
    // a "max" that would be dust on Dogecoin is refused
    let to = chain("dogecoin").unwrap().address_of(&ScriptType::P2pkh.script_pubkey(&pk, None).unwrap()).unwrap();
    let e = plan_of(json!({ "ChainId": "dogecoin", "UTXOs": [coin(1, 1_000_100, "alice", "p2pkh", 5)], "Outputs": [{ "address": to, "amount": "max" }], "FeeRate": 1 })).unwrap_err();
    assert!(e.to_string().contains("max output"), "{e}");
}

#[test]
fn dogecoin_preview_flags_outputs_under_its_soft_and_hard_dust_limits() {
    let keys = three_keys();
    let pk = pubkey_of(&keys, "carol").unwrap();
    let to = chain("dogecoin").unwrap().address_of(&ScriptType::P2pkh.script_pubkey(&pk, None).unwrap()).unwrap();
    let msg = |amount: u64| {
        let p = plan_of(json!({ "ChainId": "dogecoin", "UTXOs": [coin(1, 50_000_000, "alice", "p2pkh", 5)], "Outputs": [{ "address": to, "amount": amount }], "Change": { "key": "bob", "script": "p2pkh" }, "FeeRate": 1 })).unwrap();
        let v = preview::preview_plan(&p, &keys).unwrap();
        v.warnings.iter().filter(|w| w.code == "dust_output").map(|w| w.message.clone()).collect::<Vec<_>>()
    };
    assert!(msg(50_000)[0].contains("relay at all"));
    assert!(msg(500_000)[0].contains("more fee"));
    assert!(msg(1_000_000).is_empty());
}

#[test]
fn a_coins_confirmation_is_given_or_unknown_never_assumed() {
    let keys = three_keys();
    let c = |extra: serde_json::Value| {
        let mut v = json!({ "txo": txo(1), "amount_sats": 50_000, "key": "alice", "script": "p2wpkh" });
        v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        v
    };
    let state = |coin: serde_json::Value| serde_json::from_value::<super::plan::Coin>(coin).unwrap().confirmation();
    assert_eq!(state(c(json!({}))).unwrap(), None);
    assert_eq!(state(c(json!({ "height": 0 }))).unwrap(), Some(false));
    assert_eq!(state(c(json!({ "height": -1 }))).unwrap(), Some(false));
    assert_eq!(state(c(json!({ "height": 800_000 }))).unwrap(), Some(true));
    assert_eq!(state(c(json!({ "confirmations": 0 }))).unwrap(), Some(false));
    assert_eq!(state(c(json!({ "confirmations": 6, "height": 800_000 }))).unwrap(), Some(true));
    assert_eq!(state(c(json!({ "confirmed": true }))).unwrap(), Some(true));
    assert!(state(c(json!({ "confirmed": false, "confirmations": 3 }))).is_err(), "disagreeing");

    let req = |coins: serde_json::Value, confirmed_only: bool| {
        json!({ "ChainId": "bitcoin", "UTXOs": coins, "Outputs": [{ "address": PAYEE, "amount": 10_000 }], "Change": { "key": "alice", "script": "p2tr" }, "FeeRate": 1, "ConfirmedOnly": confirmed_only })
    };
    let unknown = c(json!({}));
    let mut confirmed = c(json!({ "confirmed": true }));
    confirmed["txo"] = json!(txo(2));
    // unknown: planned, carried as unknown, and flagged in the preview
    let p = plan_of(req(json!([unknown.clone()]), false)).unwrap();
    assert_eq!((p.inputs[0].height, p.inputs[0].confirmed), (None, None));
    let pj = serde_json::to_value(&p).unwrap();
    assert!(pj["Inputs"][0].get("height").is_none() && pj["Inputs"][0].get("confirmed").is_none());
    let v = preview::preview_plan(&p, &keys).unwrap();
    assert!(codes(&v).contains(&"confirmation_unknown") && !codes(&v).contains(&"unconfirmed_inputs"), "{:?}", codes(&v));
    // ConfirmedOnly skips the unknown, and says why when nothing is left
    let e = plan_of(req(json!([unknown.clone()]), true)).unwrap_err().to_string();
    assert!(e.contains("unknown"), "{e}");
    let p = plan_of(req(json!([unknown, confirmed]), true)).unwrap();
    assert_eq!(p.inputs.len(), 1);
    assert_eq!((p.inputs[0].txo.as_str(), p.inputs[0].confirmed), (txo(2).as_str(), Some(true)));
    let v = preview::preview_plan(&p, &keys).unwrap();
    assert!(!codes(&v).contains(&"confirmation_unknown"));
    // a plan written before `confirmed` existed: height 0 is still unconfirmed
    let mut old = serde_json::to_value(&p).unwrap();
    old["Inputs"][0].as_object_mut().unwrap().remove("confirmed");
    old["Inputs"][0]["height"] = json!(0);
    let old: Plan = serde_json::from_value(old).unwrap();
    assert!(codes(&preview::preview_plan(&old, &keys).unwrap()).contains(&"unconfirmed_inputs"));
}

/// A watch-only key: planned with its public key alone, refused by
/// `sign_plan`, skipped by the PSBT signer, labelled by the preview.
#[test]
fn watch_only_inputs_are_left_to_their_owner() {
    let mut keys = keys_with(&[("mine", scalar(3))]);
    let theirs = pubkey_of(&keys_with(&[("x", scalar(5))]), "x").unwrap();
    keys.add_watch_secp256k1("theirs", theirs);
    let req: PlanRequest = serde_json::from_value(json!({
        "ChainId": "bitcoin",
        "UTXOs": [
            { "txo": format!("{}:0", "11".repeat(32)), "amount_sats": 50_000, "key": "mine", "script": "p2wpkh", "height": 1 },
            { "txo": format!("{}:1", "22".repeat(32)), "amount_sats": 50_000, "key": "theirs", "script": "p2tr", "height": 1,
              "bip32": { "fingerprint": "01020304", "path": "m/86'/0'/0'/0/3" } },
        ],
        "Outputs": [{ "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "amount": 90_000 }],
        "Change": "none",
        "FeeRate": 1,
    }))
    .unwrap();
    let p = plan(&req, &keys).unwrap();
    assert_eq!(p.inputs.len(), 2);
    let e = sign_plan(&p, &keys).unwrap_err().to_string();
    assert!(e.contains("watch-only") && e.contains("PSBT"), "{e}");
    let pv = preview::preview_plan(&p, &keys).unwrap();
    let w = pv.inputs.iter().position(|i| i.key.as_deref() == Some("theirs")).unwrap();
    assert!(pv.inputs[w].watch_only && pv.inputs[w].signer == Some(preview::WATCH_SIGNER));
    assert!(pv.warnings.iter().any(|x| x.code == "watch_only_inputs"));
    let unsigned = psbt::from_plan(&p).unwrap();
    let signed = psbt::sign(&unsigned, &keys, &["mine".into(), "theirs".into()], &[], AuxRand::Zero).unwrap();
    let mine = p.inputs.iter().position(|i| i.key == "mine").unwrap();
    assert_eq!(signed.signed, vec![(mine, "mine".to_string())]);
    // the owner completes it
    let owner = keys_with(&[("theirs", scalar(5))]);
    let done = psbt::sign(&signed.psbt, &owner, &["theirs".into()], &[], AuxRand::Zero).unwrap();
    assert_eq!(done.signed, vec![(1 - mine, "theirs".to_string())]);
    let (fin, n) = psbt::finalize(&done.psbt).unwrap();
    assert_eq!(n, 2);
    assert_eq!(psbt::extract(&fin).unwrap().fee, p.fee);
}
