//! Monero accounts of imported seed phrases: the keys Ledger's and Trezor's
//! Monero apps derive from the same phrase, the view key for a view-only
//! wallet, and the refusals — MPC wallets, promotion, a tampered backup.

use libwallet::models::{account, wallet};
use libwallet::sign::KeyDescription;
use libwallet::Env;

const PW: &str = "seal-password";
/// The Speculos seed of the Ledger Monero app's tests.
const LEDGER_SEED: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// MNEMONIC12 of the Trezor firmware's tests.
const TREZOR_SEED: &str = "alcohol woman abuse must during monitor noble actual mixed trade anger aisle";

fn pw() -> KeyDescription {
    KeyDescription { kind: "Password".into(), key: PW.into(), id: String::new() }
}

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    wallet::init(&env).unwrap();
    account::init(&env).unwrap();
    env
}

fn unhex32(s: &str) -> [u8; 32] {
    (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap()
}

#[test]
fn an_imported_seed_has_the_hardware_wallets_monero_accounts() {
    let env = env();
    // The wallet's curve doesn't matter: Monero keys come from the seed.
    for curve in ["secp256k1", "ed25519"] {
        let w = wallet::import_mnemonic(&env, "seed", curve, LEDGER_SEED, "", &pw()).unwrap();
        let unlock = vec![(w.keys[0].id.clone(), PW.to_string())];
        let a = account::create_with_unlock(&env, &w.id, "", "monero", 0, &unlock).unwrap();
        // Ledger's keys (LedgerHQ/app-monero tests/test_crypto.py), on mainnet.
        let want = libwallet::monero::address(
            &unhex32("dae41d6b13568fdd71ec3d20c2f614c65fe819f36ca5da8d24df3bd89b2bad9d"),
            &unhex32("865cbfab852a1d1ccdfc7328e4dac90f78fc2154257d07522e9b79e637326dfa"),
        );
        assert_eq!(a.address, want, "{curve}");
        assert!(a.address.starts_with('4'));
        assert_eq!((a.kind.as_str(), a.path.as_str(), a.curve.as_str()), ("monero", "m/44'/128'/0'/0/0", "ed25519"));
        assert_eq!(a.uri, format!("monero:{}", a.address));
        // Without the unlock key there is no seed to derive from.
        assert!(account::create_with_unlock(&env, &w.id, "", "monero", 1, &[]).is_err());
    }

    let w = wallet::import_mnemonic(&env, "trezor", "secp256k1", TREZOR_SEED, "", &pw()).unwrap();
    let unlock = vec![(w.keys[0].id.clone(), PW.to_string())];
    let a = account::create_monero(&env, &w.id, "", 1, &unlock, libwallet::monero::Derivation::Trezor).unwrap();
    assert_eq!(a.path, "m/44'/128'/1'");
    assert_eq!(a.address, "44iAazhoAkv5a5RqLNVyh82a1n3ceNggmN4Ho7bUBJ14WkEVR8uFTe9f7v5rNnJ2kEbVXxfXiRzsD5Jtc6NvBi4D6WNHPie");
}

#[test]
fn mpc_wallets_have_no_monero_account() {
    let env = env();
    let kds = vec![pw(), pw(), pw()];
    let w = wallet::create(&env, "TSS", "secp256k1", &kds).unwrap();
    let unlock: Vec<(String, String)> = w.keys.iter().map(|k| (k.id.clone(), PW.to_string())).collect();
    let err = account::create_with_unlock(&env, &w.id, "", "monero", 0, &unlock).unwrap_err().to_string();
    assert!(err.contains("promoted to MPC"), "{err}");
    assert!(account::create(&env, &w.id, "", "monero", 0).is_err());
}

#[test]
fn a_seed_with_a_monero_account_is_not_promoted() {
    let env = env();
    let w = wallet::import_mnemonic(&env, "seed", "secp256k1", LEDGER_SEED, "", &pw()).unwrap();
    let unlock = vec![(w.keys[0].id.clone(), PW.to_string())];
    account::create_with_unlock(&env, &w.id, "", "monero", 0, &unlock).unwrap();
    let new = vec![pw(), pw(), pw()];
    let err = wallet::promote(&env, &w.id, &unlock, &new, 1).unwrap_err().to_string();
    assert!(err.contains("Monero"), "{err}");
}

#[test]
fn monero_accounts_survive_a_backup_and_a_tampered_one_is_refused() {
    use base64::Engine;
    let src = env();
    let w = wallet::import_mnemonic(&src, "seed", "secp256k1", TREZOR_SEED, "", &pw()).unwrap();
    let unlock = vec![(w.keys[0].id.clone(), PW.to_string())];
    let ledger = account::create_with_unlock(&src, &w.id, "", "monero", 0, &unlock).unwrap();
    let trezor = account::create_monero(&src, &w.id, "", 2, &unlock, libwallet::monero::Derivation::Trezor).unwrap();
    let data = wallet::backup_entry(&src, &wallet::fetch(&src, &w.id).unwrap().unwrap()).unwrap()["data"].as_str().unwrap().to_owned();

    let dst = env();
    wallet::restore_entry(&dst, &data).unwrap();
    for a in [&ledger, &trezor] {
        let back = account::fetch(&dst, &a.id).unwrap().unwrap();
        assert_eq!((back.path.as_str(), back.address.as_str()), (a.path.as_str(), a.address.as_str()));
    }

    // Another address, or a path for another index, is refused.
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for (field, value) in [("Address", ledger.address.replace('4', "8")), ("Path", "m/44'/128'/5'/0/0".to_owned())] {
        let mut wj: serde_json::Value = serde_json::from_slice(&b64.decode(&data).unwrap()).unwrap();
        let accounts = wj["Accounts"].as_array_mut().unwrap();
        let entry = accounts.iter_mut().find(|e| e["Id"] == ledger.id.as_str()).unwrap();
        entry[field] = serde_json::json!(value);
        let tampered = b64.encode(serde_json::to_vec(&wj).unwrap());
        assert!(wallet::restore_entry(&env(), &tampered).is_err(), "{field}");
    }
}

mod ffi {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;
    use std::sync::mpsc::{channel, Sender};
    use std::time::Duration;

    use libwallet::{LibwalletDestroy, LibwalletFree, LibwalletInit, LibwalletRequest, ResponseCallback};
    use serde_json::{json, Value};

    extern "C" fn capture(resp: *const c_char, user_data: usize) {
        let text = unsafe { CStr::from_ptr(resp) }.to_str().unwrap().to_owned();
        LibwalletFree(resp as *mut c_char);
        let tx = unsafe { &*(user_data as *const Sender<String>) };
        tx.send(text).unwrap();
    }

    fn request(h: usize, body: &Value) -> Value {
        let (tx, rx) = channel::<String>();
        let ud = Box::into_raw(Box::new(tx)) as usize;
        let req = CString::new(body.to_string()).unwrap();
        let cb: ResponseCallback = capture;
        LibwalletRequest(h, req.as_ptr(), Some(cb), ud);
        let value = loop {
            let v: Value = serde_json::from_str(&rx.recv_timeout(Duration::from_secs(60)).unwrap()).unwrap();
            if v["result"] != "progress" {
                break v;
            }
        };
        drop(unsafe { Box::from_raw(ud as *mut Sender<String>) });
        value
    }

    // The API: an account per derivation, its view key, and a transfer file
    // that isn't the account's refused.
    #[test]
    fn monero_calls_through_the_ffi() {
        let dir = std::env::temp_dir().join(format!("libwallet-monero-ffi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let h = LibwalletInit(CString::new(dir.to_str().unwrap()).unwrap().as_ptr());
        let w = request(h, &json!({"path":"Wallet:importMnemonic","params":{"Name":"Seed","Curve":"secp256k1","Mnemonic":super::LEDGER_SEED,"Keys":[{"Type":"Password","Key":super::PW}]}}));
        assert_eq!(w["result"], "success", "{w}");
        let keys = json!([{"Type":"Password","Id":w["data"]["Keys"][0]["Id"],"Key":super::PW}]);

        let ledger = request(h, &json!({"path":"Account","verb":"POST","params":{"Wallet":w["data"]["Id"],"Type":"monero","Index":0,"Keys":keys}}));
        assert_eq!(ledger["result"], "success", "{ledger}");
        assert_eq!(ledger["data"]["Path"], "m/44'/128'/0'/0/0");
        let trezor = request(h, &json!({"path":"Account","verb":"POST","params":{"Wallet":w["data"]["Id"],"Type":"monero","Index":1,"Derivation":"trezor","Keys":keys}}));
        assert_eq!(trezor["data"]["Path"], "m/44'/128'/1'", "{trezor}");
        let bad = request(h, &json!({"path":"Account","verb":"POST","params":{"Wallet":w["data"]["Id"],"Type":"monero","Index":2,"Derivation":"coinomi","Keys":keys}}));
        assert_eq!(bad["result"], "error", "{bad}");

        let id = ledger["data"]["Id"].clone();
        let k = request(h, &json!({"path":"Account:moneroKeys","params":{"Id":id,"Keys":keys}}));
        assert_eq!(k["data"]["ViewSecret"], "0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201", "{k}");
        assert_eq!(k["data"]["Address"], ledger["data"]["Address"]);
        assert_eq!(k["data"]["Derivation"], "ledger");
        assert!(k["data"].get("SpendSecret").is_none());

        // Without the unlock key, or with another account's file: refused.
        let k = request(h, &json!({"path":"Account:moneroKeys","params":{"Id":id}}));
        assert_eq!(k["result"], "error", "{k}");
        let file = include_str!("../src/monero_testdata/wallet2_unsigned_tx.hex").trim();
        let d = request(h, &json!({"path":"Account:moneroDescribeTransfer","params":{"Id":id,"Keys":keys,"Transfer":file}}));
        assert_eq!(d["result"], "error", "{d}");
        LibwalletDestroy(h);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
