//! Wallet backups carry the wallet's accounts, so restoring on a fresh install
//! brings back every derived account (type, index, path, address) — not only
//! the index-0 account the host recreates by hand.

use libwallet::models::{account, wallet};
use libwallet::sign::KeyDescription;
use libwallet::Env;

const PW: &str = "seal-password";
const M: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn pw() -> KeyDescription {
    KeyDescription { kind: "Password".into(), key: PW.into(), id: String::new() }
}

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    wallet::init(&env).unwrap();
    account::init(&env).unwrap();
    env
}

fn summary(env: &Env, wallet_id: &str) -> Vec<(String, String, i64, String, String, String)> {
    let mut v: Vec<_> = account::for_wallet(env, wallet_id)
        .unwrap()
        .into_iter()
        .map(|a| (a.id, a.kind, a.index, a.path, a.address, a.name))
        .collect();
    v.sort();
    v
}

fn backup_data(env: &Env, wallet_id: &str) -> String {
    let w = wallet::fetch(env, wallet_id).unwrap().unwrap();
    wallet::backup_entry(env, &w).unwrap()["data"].as_str().unwrap().to_owned()
}

#[test]
fn restore_recreates_every_backed_up_account() {
    let src = env();
    let key = [0x11u8; 32];
    let wk = wallet::import_private_key(&src, "k", "secp256k1", &key, &pw()).unwrap();
    for (typ, idx) in [("ethereum", 0), ("ethereum", 1), ("ethereum", 2), ("bitcoin", 0), ("bitcoin", 1)] {
        account::create(&src, &wk.id, "", typ, idx).unwrap();
    }
    account::update(&src, &account::at_index(&src, &wk.id, "ethereum", 2).unwrap().unwrap().id, Some("Savings")).unwrap();

    let wm = wallet::import_mnemonic(&src, "seed", "secp256k1", M, "", &pw()).unwrap();
    let unlock = vec![(wm.keys[0].id.clone(), PW.to_string())];
    for idx in 0..3 {
        account::create_with_unlock(&src, &wm.id, "", "ethereum", idx, &unlock).unwrap();
    }

    let (dk, dm) = (backup_data(&src, &wk.id), backup_data(&src, &wm.id));
    let dst = env();
    assert_eq!(wallet::restore_entry(&dst, &dk).unwrap(), wk.id);
    assert_eq!(wallet::restore_entry(&dst, &dm).unwrap(), wm.id);
    assert_eq!(summary(&dst, &wk.id), summary(&src, &wk.id));
    assert_eq!(summary(&dst, &wm.id), summary(&src, &wm.id));

    // Restoring again (or over a wallet that is already here) is idempotent,
    // and fills in only what is missing.
    let eth1 = account::at_index(&dst, &wk.id, "ethereum", 1).unwrap().unwrap();
    account::delete(&dst, &eth1.id).unwrap();
    wallet::restore_entry(&dst, &dk).unwrap();
    assert_eq!(summary(&dst, &wk.id), summary(&src, &wk.id));
}

#[test]
fn restore_rejects_an_account_that_does_not_match_its_wallet() {
    let src = env();
    let w = wallet::import_private_key(&src, "k", "secp256k1", &[0x22u8; 32], &pw()).unwrap();
    account::create(&src, &w.id, "", "ethereum", 1).unwrap();

    // Tamper with the backed-up account's key: a group-key wallet re-derives
    // and refuses the mismatch.
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut wj: serde_json::Value = serde_json::from_slice(&b64.decode(backup_data(&src, &w.id)).unwrap()).unwrap();
    wj["Accounts"][0]["Pubkey"] = serde_json::json!(w.pubkey);
    let err = wallet::restore_entry(&env(), &b64.encode(serde_json::to_vec(&wj).unwrap())).unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");

    // A backup made before Accounts existed still restores the wallet alone.
    wj.as_object_mut().unwrap().remove("Accounts");
    let dst = env();
    wallet::restore_entry(&dst, &b64.encode(serde_json::to_vec(&wj).unwrap())).unwrap();
    assert!(account::for_wallet(&dst, &w.id).unwrap().is_empty());
}

fn decode(data: &str) -> serde_json::Value {
    use base64::Engine;
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data).unwrap()).unwrap()
}

fn encode(wj: &serde_json::Value) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(wj).unwrap())
}

/// An attacker's own seed-derived ethereum account (index `idx`), relabelled
/// as an account of `victim`.
fn planted_account(victim: &str, idx: i64) -> serde_json::Value {
    let atk = env();
    let m2 = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let w = wallet::import_mnemonic(&atk, "atk", "secp256k1", m2, "", &pw()).unwrap();
    let a = account::create_with_unlock(&atk, &w.id, "", "ethereum", idx, &[(w.keys[0].id.clone(), PW.to_string())]).unwrap();
    let mut a = serde_json::to_value(&a).unwrap();
    a["Wallet"] = serde_json::json!(victim);
    a
}

#[test]
fn a_crafted_backup_cannot_plant_accounts_in_a_wallet_already_here() {
    let dev = env();
    let wm = wallet::import_mnemonic(&dev, "seed", "secp256k1", M, "", &pw()).unwrap();
    let unlock = vec![(wm.keys[0].id.clone(), PW.to_string())];
    account::create_with_unlock(&dev, &wm.id, "", "ethereum", 0, &unlock).unwrap();
    let before = summary(&dev, &wm.id);

    // Same wallet fields and shares, plus an attacker's address at a new
    // index: the seed-derived account can't be checked without the seed, so
    // it isn't merged.
    let mut wj = decode(&backup_data(&dev, &wm.id));
    wj["Accounts"].as_array_mut().unwrap().push(planted_account(&wm.id, 4));
    assert_eq!(wallet::restore_entry(&dev, &encode(&wj)).unwrap(), wm.id);
    assert_eq!(summary(&dev, &wm.id), before);
    assert!(account::at_index(&dev, &wm.id, "ethereum", 4).unwrap().is_none());

    // A blob naming another group key under this wallet's id is refused.
    let mut forged = wj.clone();
    forged["Chaincode"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let e = wallet::restore_entry(&dev, &encode(&forged)).unwrap_err().to_string();
    assert!(e.contains("does not match the wallet already on this device"), "{e}");
    assert_eq!(summary(&dev, &wm.id), before);

    // On a group-key wallet a non-hardened account is still merged — checked
    // against the STORED key, whatever the blob's Pubkey says.
    let wk = wallet::import_private_key(&dev, "k", "secp256k1", &[0x33u8; 32], &pw()).unwrap();
    account::create(&dev, &wk.id, "", "ethereum", 1).unwrap();
    let full = backup_data(&dev, &wk.id);
    let eth1 = account::at_index(&dev, &wk.id, "ethereum", 1).unwrap().unwrap();
    account::delete(&dev, &eth1.id).unwrap();
    wallet::restore_entry(&dev, &full).unwrap();
    assert_eq!(account::at_index(&dev, &wk.id, "ethereum", 1).unwrap().unwrap().address, eth1.address);
}

#[test]
fn a_restored_seed_account_must_match_its_own_key_and_path() {
    let src = env();
    let wm = wallet::import_mnemonic(&src, "seed", "secp256k1", M, "", &pw()).unwrap();
    let unlock = vec![(wm.keys[0].id.clone(), PW.to_string())];
    account::create_with_unlock(&src, &wm.id, "", "ethereum", 0, &unlock).unwrap();
    let wj = decode(&backup_data(&src, &wm.id));

    // Address swapped for another one: refused.
    let mut t = wj.clone();
    t["Accounts"][0]["Address"] = planted_account(&wm.id, 0)["Address"].clone();
    let e = wallet::restore_entry(&env(), &encode(&t)).unwrap_err().to_string();
    assert!(e.contains("does not match its own key"), "{e}");

    // A non-standard hardened path: refused.
    let mut t = wj.clone();
    t["Accounts"][0]["Path"] = serde_json::json!("m/44'/60'/7'/0/0");
    let e = wallet::restore_entry(&env(), &encode(&t)).unwrap_err().to_string();
    assert!(e.contains("standard seed path"), "{e}");

    // Untampered: restored with the same public fields.
    let dst = env();
    wallet::restore_entry(&dst, &encode(&wj)).unwrap();
    assert_eq!(summary(&dst, &wm.id), summary(&src, &wm.id));
}
