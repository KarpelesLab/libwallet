use std::sync::atomic::Ordering;

use serde_json::json;

use super::platform::{self, testing::MemoryBackend};
use super::*;

const FAST: blob::Kdf = blob::Kdf { m_kib: 64, t: 1, p: 1 };

fn env() -> Env {
    let env = Env::init_memory().unwrap();
    crate::handlers::init_models(&env).unwrap();
    env
}

fn new<'a>(kind: Kind, backend: &'a str, policy: Policy, password: Option<&'a str>) -> NewEntry<'a> {
    NewEntry { label: "test", kind, backend, policy, password, secret: None, kdf: FAST }
}

#[test]
fn password_entry_roundtrip_load_and_change_password() {
    let env = env();
    let e = create(&env, new(Kind::Data, "password", Policy { exportable: true, ..Default::default() }, Some("correct horse"))).unwrap();
    assert_eq!(e.provider, "argon2id");
    assert!(!e.policy.user_presence);
    let s1 = unseal(&e, Some("correct horse"), "").unwrap();
    assert_eq!(s1.len(), 32);
    assert!(unseal(&e, Some("wrong horse!"), "").is_err());
    assert!(unseal(&e, None, "").is_err());

    // The blob alone re-registers the entry in a fresh env (browser extension).
    let other = super::tests::env();
    let loaded = load_blob(&other, &e.data).unwrap();
    assert_eq!((loaded.id.as_str(), loaded.kind), (e.id.as_str(), Kind::Data));
    assert_eq!(*unseal(&loaded, Some("correct horse"), "").unwrap(), *s1);

    let e2 = change_password(&env, &e.id, "correct horse", "battery staple", FAST).unwrap();
    assert!(unseal(&e2, Some("correct horse"), "").is_err());
    assert_eq!(*unseal(&e2, Some("battery staple"), "").unwrap(), *s1);
}

#[test]
fn edited_policy_in_the_database_is_refused() {
    let env = env();
    let e = create(&env, new(Kind::Data, "password", Policy::default(), Some("correct horse"))).unwrap();
    let mut forged = e.clone();
    forged.policy.exportable = true;
    let err = unseal(&forged, Some("correct horse"), "").unwrap_err().to_string();
    assert!(err.contains("does not match"), "{err}");
}

#[test]
fn secure_entry_prompts_per_policy_and_caches() {
    let _serial = platform::testing::serial();
    let be = MemoryBackend::leak();
    platform::set_test_backend(Some(be));
    let env = env();

    // CacheSeconds 0: every use prompts.
    let e = create(&env, new(Kind::StoreKey, "secure", Policy::default(), None)).unwrap();
    assert_eq!(e.provider, "test-memory");
    assert!(!e.public.is_empty());
    session::secret(&e, env.vault_scope(), None, "x").unwrap();
    session::secret(&e, env.vault_scope(), None, "x").unwrap();
    assert_eq!(be.prompts.load(Ordering::SeqCst), 2);
    assert!(session::unlock(&e, env.vault_scope(), None, "x").is_err(), "unlock is refused when caching is off");

    // CacheSeconds -1: one prompt, then cached until locked.
    let c = create(&env, new(Kind::StoreKey, "secure", Policy { cache_seconds: -1, ..Default::default() }, None)).unwrap();
    be.prompts.store(0, Ordering::SeqCst);
    session::unlock(&c, env.vault_scope(), None, "x").unwrap();
    session::secret(&c, env.vault_scope(), None, "x").unwrap();
    assert_eq!(be.prompts.load(Ordering::SeqCst), 1);
    session::lock_all();
    assert!(!session::is_unlocked(env.vault_scope(), &c.id));
    be.cancel.store(true, Ordering::SeqCst);
    assert!(session::secret(&c, env.vault_scope(), None, "x").is_err(), "a cancelled prompt is an error");
    be.cancel.store(false, Ordering::SeqCst);

    // Delete destroys the platform key.
    assert!(delete(&env, &c.id).unwrap());
    assert!(fetch(&env, &c.id).unwrap().is_none());
    platform::set_test_backend(None);
}

#[test]
fn vault_key_descriptions_create_and_sign_without_the_secret_in_params() {
    let _serial = platform::testing::serial();
    let be = MemoryBackend::leak();
    platform::set_test_backend(Some(be));
    let env = env();
    let sk = create(&env, new(Kind::StoreKey, "secure", Policy::default(), None)).unwrap();
    let pw = create(&env, new(Kind::Password, "password", Policy::default(), Some("vault password"))).unwrap();

    // Wallet:create with one vault StoreKey and one vault Password share. The
    // StoreKey recipient resolves to its public key without a prompt.
    let mut params = json!({ "Keys": [
        {"Type": "Vault", "Key": sk.id},
        {"Type": "Vault", "Key": pw.id, "Password": "vault password"},
        {"Type": "Password", "Key": "plain password"},
    ]});
    let lease = session::bind_params(&env, &mut params).unwrap();
    assert_eq!(params["Keys"][0]["Type"], "StoreKey");
    assert_eq!(params["Keys"][1]["Type"], "Password");
    assert!(params["Keys"][1].get("Password").is_none(), "the vault password is consumed");
    assert!(session::is_token(params["Keys"][0]["Key"].as_str().unwrap()));
    let kds: Vec<crate::sign::KeyDescription> = serde_json::from_value(params["Keys"].clone()).unwrap();
    let w = crate::models::wallet::create(&env, "V", "secp256k1", &kds).unwrap();
    assert_eq!(be.prompts.load(Ordering::SeqCst), 0, "creating to a StoreKey entry needs no unlock");
    assert_eq!(w.keys[0].key, sk.public, "the share is sealed to the entry's public key");
    drop(lease);

    // Sign with the two vault shares (2-of-3).
    let mut params = json!({ "Keys": [
        {"Type": "Vault", "Id": w.keys[0].id, "Key": sk.id},
        {"Type": "Vault", "Id": w.keys[1].id, "Key": pw.id, "Password": "vault password"},
    ]});
    let lease = session::bind_params(&env, &mut params).unwrap();
    let unlock: Vec<(String, String)> = params["Keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["Id"].as_str().unwrap().to_owned(), k["Key"].as_str().unwrap().to_owned()))
        .collect();
    let (r, s, _) = crate::models::wallet::dkls_sign_digest(&env, &w.id, &unlock, &[0u8; 32], &[0x11; 32]).unwrap();
    assert_eq!((r.len(), s.len()), (32, 32));
    assert_eq!(be.prompts.load(Ordering::SeqCst), 1, "the secure share prompted once");

    // Tokens die with their request.
    drop(lease);
    let err = crate::models::wallet::dkls_sign_digest(&env, &w.id, &unlock, &[0u8; 32], &[0x11; 32]).unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");

    // A data entry cannot stand in for a key.
    let data = create(&env, new(Kind::Data, "secure", Policy::default(), None)).unwrap();
    let mut params = json!({ "Keys": [{"Type": "Vault", "Key": data.id}] });
    assert!(session::bind_params(&env, &mut params).is_err());
    platform::set_test_backend(None);
}

#[test]
fn import_decodes_storekey_format_and_rejects_bad_secrets() {
    let env = env();
    let (private, public) = crate::keystore::create_store_key().unwrap();
    let secret = decode_secret(Kind::StoreKey, &private, None).unwrap();
    let e = create(&env, NewEntry { secret: Some(secret), ..new(Kind::StoreKey, "password", Policy::default(), Some("migrate me!")) }).unwrap();
    assert_eq!(e.public, public, "an imported StoreKey keeps its public key");
    assert_eq!(*encode_secret(Kind::StoreKey, &unseal(&e, Some("migrate me!"), "").unwrap()), private);

    let short = decode_secret(Kind::StoreKey, "AAAA", None).unwrap();
    assert!(create(&env, NewEntry { secret: Some(short), ..new(Kind::StoreKey, "password", Policy::default(), Some("migrate me!")) }).is_err());
    assert!(create(&env, new(Kind::Data, "password", Policy::default(), Some("short"))).is_err(), "8-char minimum");
}

#[test]
fn no_platform_backend_reports_why() {
    let _serial = platform::testing::serial();
    platform::set_test_backend(None);
    let caps = platform::capabilities();
    if !caps.secure {
        let env = env();
        let err = create(&env, new(Kind::StoreKey, "secure", Policy::default(), None)).unwrap_err().to_string();
        assert!(err.contains("secure storage unavailable"), "{err}");
    }
}

#[test]
fn wipe_value_clears_every_string() {
    let mut v = json!({"a": "secret", "b": [{"c": "pw"}], "n": 1});
    session::wipe_value(&mut v);
    assert_eq!(v["a"].as_str().unwrap().bytes().all(|b| b == 0), true);
    assert_eq!(v["b"][0]["c"].as_str().unwrap().bytes().all(|b| b == 0), true);
}

#[test]
fn unlocks_are_scoped_to_their_session() {
    let _serial = platform::testing::serial();
    let a = env();
    let e = create(&a, new(Kind::Data, "password", Policy { cache_seconds: -1, ..Default::default() }, Some("correct horse"))).unwrap();
    session::unlock(&e, a.vault_scope(), Some("correct horse"), "").unwrap();
    assert!(session::is_unlocked(a.vault_scope(), &e.id));

    // Another session that loads the same blob starts locked.
    let b = env();
    let loaded = load_blob(&b, &e.data).unwrap();
    assert!(!session::is_unlocked(b.vault_scope(), &loaded.id));
    assert!(session::secret(&loaded, b.vault_scope(), None, "").is_err());

    // Closing a session wipes what it unlocked.
    let scope = a.vault_scope();
    drop(a);
    assert!(!session::is_unlocked(scope, &e.id));
}

/// A password blob claiming to be entry `like`, sealed under an attacker's own
/// password with whatever policy they like.
fn forged_blob(like: &Entry, policy: Policy) -> Vec<u8> {
    let forged = Entry { policy, ..like.clone() };
    blob::seal_password(&forged.meta(), b"attacker password", b"attacker secret", FAST).unwrap()
}

#[test]
fn load_never_replaces_an_entry() {
    let _serial = platform::testing::serial();
    let be = MemoryBackend::leak();
    platform::set_test_backend(Some(be));
    let env = env();
    let scope = env.vault_scope();
    let loose = Policy { exportable: true, cache_seconds: -1, user_presence: false };

    for backend in ["password", "secure"] {
        let pw = (backend == "password").then_some("correct horse");
        let e = create(&env, new(Kind::Data, backend, Policy { cache_seconds: -1, ..Default::default() }, pw)).unwrap();
        session::unlock(&e, scope, pw, "x").unwrap();

        // A crafted blob claiming the same id with Exportable set is refused
        // and the entry, with its unlock, is left as it was.
        let err = load_blob(&env, &forged_blob(&e, loose.clone())).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        let row = fetch(&env, &e.id).unwrap().unwrap();
        assert_eq!((&row.data, &row.policy, row.backend.as_str()), (&e.data, &e.policy, backend));
        assert!(session::is_unlocked(scope, &e.id));
    }

    // Re-loading the blob an entry already holds stays a no-op.
    let p = create(&env, new(Kind::Data, "password", Policy::default(), Some("correct horse"))).unwrap();
    assert_eq!(load_blob(&env, &p.data).unwrap().data, p.data);
    assert_eq!(list(&env).unwrap().iter().filter(|x| x.id == p.id).count(), 1);
    platform::set_test_backend(None);
}

#[test]
fn storekey_public_is_checked_against_its_envelope() {
    let _serial = platform::testing::serial();
    let env = env();
    let pw = "correct horse";
    let e = create(&env, new(Kind::StoreKey, "password", Policy::default(), Some(pw))).unwrap();
    let (_, attacker_pub) = crate::keystore::create_store_key().unwrap();
    let bind = |password: Option<&str>| {
        let mut p = json!({ "Keys": [{"Type": "Vault", "Key": e.id}] });
        if let Some(pw) = password {
            p["Keys"][0]["Password"] = json!(pw);
        }
        let lease = session::bind_params(&env, &mut p).unwrap();
        (lease, p["Keys"][0]["Key"].as_str().unwrap().to_owned())
    };
    let (_l1, t) = bind(None);
    assert_eq!(session::public_for_token(&t).unwrap().unwrap(), e.public);

    // The Public column edited alone: refused, so a new share is never sealed
    // to the attacker's key.
    store(&env, &Entry { public: attacker_pub.clone(), ..e.clone() }).unwrap();
    let (_l2, t) = bind(None);
    let err = session::public_for_token(&t).unwrap().unwrap_err().to_string();
    assert!(err.contains("does not match"), "{err}");

    // The whole row rewritten into a self-consistent envelope naming the
    // attacker's key: not the envelope this process verified, so with the
    // password at hand it is opened first — and fails.
    let mut forged = Entry { public: attacker_pub.clone(), ..e.clone() };
    forged.data = blob::seal_password(&forged.meta(), b"attacker password", &[7u8; 64], FAST).unwrap();
    store(&env, &forged).unwrap();
    let (_l3, t) = bind(Some(pw));
    assert!(session::public_for_token(&t).unwrap().is_err());

    // The genuine row answers again.
    store(&env, &e).unwrap();
    let (_l4, t) = bind(None);
    assert_eq!(session::public_for_token(&t).unwrap().unwrap(), e.public);
}

#[test]
fn change_password_rewrites_the_row_in_place() {
    let env = env();
    let e = create(&env, new(Kind::StoreKey, "password", Policy::default(), Some("correct horse"))).unwrap();
    let e2 = change_password(&env, &e.id, "correct horse", "battery staple", FAST).unwrap();
    let rows = list(&env).unwrap();
    assert_eq!(rows.iter().filter(|x| x.id == e.id).count(), 1);
    let row = fetch(&env, &e.id).unwrap().unwrap();
    assert_eq!((&row.data, &row.public, &row.created), (&e2.data, &e.public, &e.created));
    assert!(row.matches_envelope());
}

#[test]
fn cached_secret_only_answers_for_the_envelope_it_came_from() {
    let _serial = platform::testing::serial();
    let env = env();
    let scope = env.vault_scope();
    let e = create(&env, new(Kind::Data, "password", Policy { cache_seconds: -1, ..Default::default() }, Some("correct horse"))).unwrap();
    session::unlock(&e, scope, Some("correct horse"), "").unwrap();
    assert!(session::secret(&e, scope, None, "").is_ok(), "cached");

    // The row is swapped behind the cache (written straight to the table, as
    // if `Vault:load` did not refuse): a self-consistent envelope with the
    // same id and a looser policy is not answered with the cached secret.
    let mut swapped = e.clone();
    swapped.policy.exportable = true;
    swapped.data = forged_blob(&e, swapped.policy.clone());
    store(&env, &swapped).unwrap();
    let row = fetch(&env, &e.id).unwrap().unwrap();
    assert!(row.policy.exportable && row.matches_envelope());
    assert!(session::secret(&row, scope, None, "").is_err(), "falls through to a real unseal, which needs a password");
    assert!(!session::is_unlocked(scope, &e.id), "the stale cached secret is dropped");
    assert_eq!(*session::secret(&row, scope, Some("attacker password"), "").unwrap(), b"attacker secret".to_vec());

    // Same envelope, policy edited in the row only: not served from the cache.
    store(&env, &e).unwrap();
    session::unlock(&e, scope, Some("correct horse"), "").unwrap();
    let mut edited = e.clone();
    edited.policy.exportable = true;
    assert!(session::secret(&edited, scope, None, "").is_err());
}

#[test]
fn expired_secrets_are_purged_on_any_cache_access() {
    let _serial = platform::testing::serial();
    let env = env();
    let scope = env.vault_scope();
    let e = create(&env, new(Kind::Data, "password", Policy { cache_seconds: 60, ..Default::default() }, Some("correct horse"))).unwrap();
    session::unlock(&e, scope, Some("correct horse"), "").unwrap();
    assert!(session::is_unlocked(scope, &e.id));

    // Once expired it is gone as soon as anything touches the cache, without
    // the entry itself being asked for again.
    session::expire_for_test(scope, &e.id);
    assert!(session::holds_for_test(scope, &e.id));
    assert!(!session::is_unlocked(scope, "vlt-some-other-entry"));
    assert!(!session::holds_for_test(scope, &e.id));
    assert!(!session::is_unlocked(scope, &e.id));
    assert!(session::secret(&e, scope, None, "").is_err(), "expired: a real unseal, which needs the password");
}

#[test]
fn new_vault_passwords_follow_the_policy() {
    let env = env();
    for weak in ["password", "12345678", "qwertyui", "Password1!", "short"] {
        let err = create(&env, new(Kind::Data, "password", Policy::default(), Some(weak))).unwrap_err().to_string();
        assert!(err.contains("password"), "{weak}: {err}");
    }
    // Not the entry's own label.
    let labelled = NewEntry { label: "Savings Wallet", ..new(Kind::Data, "password", Policy::default(), Some("savingswallet1")) };
    assert!(create(&env, labelled).is_err());

    // A Password secret is a share password: 8 characters (6 before).
    let seven = decode_secret(Kind::Password, "abc-xyz", None).unwrap();
    assert!(create(&env, NewEntry { secret: Some(seven), ..new(Kind::Password, "password", Policy::default(), Some("correct horse")) }).is_err());
    let eight = decode_secret(Kind::Password, "abc-xyz9", None).unwrap();
    assert!(create(&env, NewEntry { secret: Some(eight), ..new(Kind::Password, "password", Policy::default(), Some("correct horse")) }).is_ok());

    // changePassword: the new password must pass the policy.
    let e = create(&env, new(Kind::Data, "password", Policy::default(), Some("correct horse"))).unwrap();
    let err = change_password(&env, &e.id, "correct horse", "password1", FAST).unwrap_err().to_string();
    assert!(err.contains("password policy"), "{err}");
    assert!(unseal(&fetch(&env, &e.id).unwrap().unwrap(), Some("correct horse"), "").is_ok(), "unchanged");
}

/// An entry sealed (before the policy) under a password the policy now
/// refuses still unlocks with it, and can move to a strong one.
#[test]
fn old_weak_vault_password_still_unlocks() {
    let env = env();
    let mut e = create(&env, new(Kind::Data, "password", Policy { cache_seconds: 60, ..Default::default() }, Some("correct horse"))).unwrap();
    let secret = unseal(&e, Some("correct horse"), "").unwrap();
    e.data = blob::seal_password(&e.meta(), b"123456", &secret, FAST).unwrap();
    store(&env, &e).unwrap();

    let e = fetch(&env, &e.id).unwrap().unwrap();
    let scope = env.vault_scope();
    session::unlock(&e, scope, Some("123456"), "").unwrap();
    assert_eq!(*session::secret(&e, scope, None, "").unwrap(), *secret);
    session::lock_scope(scope);

    let moved = change_password(&env, &e.id, "123456", "a much better passphrase", FAST).unwrap();
    assert_eq!(*unseal(&moved, Some("a much better passphrase"), "").unwrap(), *secret);
}

#[test]
fn backoff_schedule() {
    use session::{backoff_ms, Throttle};
    assert_eq!((1..=6).map(backoff_ms).collect::<Vec<_>>(), [0, 0, 1_000, 2_000, 4_000, 8_000]);
    assert_eq!(backoff_ms(40), session::MAX_DELAY_MS);
    assert_eq!(backoff_ms(u32::MAX), session::MAX_DELAY_MS);

    let mut t = Throttle::default();
    let t0 = 1_000_000;
    assert_eq!(t.fail("a", t0), (1, t0));
    assert_eq!(t.fail("a", t0), (2, t0));
    assert!(t.check("a", t0).is_ok(), "two free attempts");
    assert_eq!(t.fail("a", t0), (3, t0 + 1_000));
    assert_eq!(t.check("a", t0 + 999), Err(t0 + 1_000));
    assert!(t.check("a", t0 + 1_000).is_ok());
    assert!(t.check("b", t0).is_ok(), "per entry");
    assert_eq!(t.fail("a", t0 + 1_000), (4, t0 + 3_000));
    t.succeed("a");
    assert!(t.check("a", t0 + 1_000).is_ok());
    assert_eq!(t.fail("a", t0 + 1_000), (1, t0 + 1_000), "reset on success");
}

/// Wrong passwords on `Vault:unlock` back off (with a fake clock: no sleep),
/// a refused attempt fails fast without trying the password, and the right
/// password after the window unlocks and resets the count.
#[test]
fn unlock_backs_off_after_wrong_passwords() {
    let env = env();
    let e = create(&env, new(Kind::Data, "password", Policy { cache_seconds: 60, ..Default::default() }, Some("correct horse"))).unwrap();
    let scope = env.vault_scope();
    let skew = |ms: i64| session::THROTTLE_SKEW_MS.with(|c| c.set(ms));
    skew(0);

    for _ in 0..2 {
        let err = session::unlock(&e, scope, Some("wrong horse"), "").unwrap_err().to_string();
        assert!(!err.contains("try again"), "{err}");
    }
    let err = session::unlock(&e, scope, Some("wrong horse"), "").unwrap_err().to_string();
    assert!(err.contains("try again in 1 s"), "{err}");
    assert!(!err.contains("wrong horse"));

    // Inside the window even the right password is refused, at once.
    let err = session::unlock(&e, scope, Some("correct horse"), "").unwrap_err().to_string();
    assert!(err.contains("locked for 1 s"), "{err}");
    assert!(!session::is_unlocked(scope, &e.id));

    // The window grows: 4th wrong password → 2 s.
    skew(1_000);
    let err = session::unlock(&e, scope, Some("wrong horse"), "").unwrap_err().to_string();
    assert!(err.contains("try again in 2 s"), "{err}");

    // After it, the right password unlocks and the count starts over.
    skew(3_000);
    session::unlock(&e, scope, Some("correct horse"), "").unwrap();
    assert!(session::is_unlocked(scope, &e.id));
    let err = session::unlock(&e, scope, Some("wrong horse"), "").unwrap_err().to_string();
    assert!(!err.contains("try again"), "{err}");

    // Vault:changePassword goes through the same backoff.
    for _ in 0..2 {
        let _ = change_password(&env, &e.id, "wrong horse", "a new long passphrase", FAST);
    }
    let err = change_password(&env, &e.id, "correct horse", "a new long passphrase", FAST).unwrap_err().to_string();
    assert!(err.contains("locked for"), "{err}");
    skew(0);
}
