//! Request-scoped references to vault entries, and the unlock cache.
//!
//! [`bind_params`] runs in the dispatcher before a request is routed: every
//! KeyDescription `{"Type":"Vault","Key":"<entry id>"}` in the params becomes
//! `{"Type":"StoreKey"|"Password","Key":"<token>"}`, where the token is an
//! unguessable, request-scoped reference held in [`Lease`]. Handlers pass the
//! token around like any other key material; [`crate::keystore`] recognises it
//! at the point of use and asks [`secret_for_token`] for the real secret,
//! which is unsealed then (prompting Face ID etc. if the policy says so),
//! used, and wiped. A use that only needs the public half (a StoreKey
//! recipient at wallet creation) gets it from [`public_for_token`] without
//! unsealing anything. Dropping the lease at the end of the request revokes
//! its tokens.
//!
//! The cache holds unsealed secrets for entries whose policy allows it
//! (`CacheSeconds` ≠ 0), until expiry, [`lock`], or the app going to the
//! background. Values are `Zeroizing`, wiped on removal.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use purecrypto::hash::sha256;
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::zeroize::{Zeroize, Zeroizing};
use serde_json::Value;

use super::{Entry, Kind};
use crate::{Env, Error, Result};

/// Prefix of every token. It starts with NUL, which no JSON-sourced password a
/// user typed will (and a forged token resolves to nothing anyway: tokens are
/// 128-bit random and live only for their request).
const TOKEN_PREFIX: &str = "\u{0}lwvault:";

/// Default text for the OS prompt when the request gives no `Reason`.
pub const DEFAULT_REASON: &str = "Unlock your wallet";

struct Ref {
    entry: Entry,
    scope: u64,
    password: Option<Zeroizing<String>>,
    reason: String,
}

struct Cached {
    secret: Zeroizing<Vec<u8>>,
    /// SHA-256 of the envelope (`Entry::data`) this secret was unsealed from:
    /// a cached secret only ever answers for that exact envelope, so a row
    /// whose envelope or policy changed since has to be unsealed again.
    sealed: [u8; 32],
    /// Unix ms; None = until locked.
    expires_ms: Option<i64>,
}

static REFS: LazyLock<Mutex<HashMap<String, Arc<Ref>>>> = LazyLock::new(Default::default);
/// Keyed by (session scope, entry id): see [`crate::Env::vault_scope`].
static CACHE: LazyLock<Mutex<HashMap<(u64, String), Cached>>> = LazyLock::new(Default::default);

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The unlock cache, minus everything that has expired: each access drops
/// (and so wipes) every expired secret, not just the one being asked for, so
/// none outlives its `CacheSeconds` waiting to be requested again.
fn cache() -> MutexGuard<'static, HashMap<(u64, String), Cached>> {
    let mut cache = CACHE.lock().unwrap();
    let now = now_ms();
    cache.retain(|_, c| c.expires_ms.is_none_or(|t| t > now));
    cache
}

/// The tokens one request bound; dropping it revokes them.
#[derive(Default)]
pub struct Lease {
    tokens: Vec<String>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut refs = REFS.lock().unwrap();
        for t in self.tokens.drain(..) {
            refs.remove(&t);
        }
    }
}

/// Rewrite every `Type:"Vault"` KeyDescription in `params` into a token (see
/// the module docs). `Password` and `Reason` on such a KeyDescription are
/// consumed: the password backend's password for this one use, and the text
/// of the OS prompt.
pub fn bind_params(env: &Env, params: &mut Value) -> Result<Lease> {
    let mut lease = Lease::default();
    walk(env, params, &mut lease)?;
    Ok(lease)
}

fn walk(env: &Env, v: &mut Value, lease: &mut Lease) -> Result<()> {
    match v {
        Value::Object(m) if m.get("Type").and_then(Value::as_str) == Some("Vault") => {
            let id = m.get("Key").and_then(Value::as_str).unwrap_or("").to_owned();
            let entry = super::fetch(env, &id)?.ok_or_else(|| Error::Env(format!("vault entry {id:?} not found")))?;
            let key_type = entry
                .kind
                .key_type()
                .ok_or_else(|| Error::Env(format!("vault entry {id} holds data, which cannot unlock a key")))?;
            let password = match m.remove("Password") {
                Some(Value::String(s)) => Some(Zeroizing::new(s)),
                _ => None,
            };
            let reason = m.remove("Reason").and_then(|r| r.as_str().map(str::to_owned)).unwrap_or_default();
            let mut raw = [0u8; 16];
            OsRng.fill_bytes(&mut raw);
            let token = format!("{TOKEN_PREFIX}{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
            REFS.lock().unwrap().insert(token.clone(), Arc::new(Ref { entry, scope: env.vault_scope(), password, reason }));
            m.insert("Type".into(), Value::String(key_type.into()));
            m.insert("Key".into(), Value::String(token.clone()));
            lease.tokens.push(token);
            Ok(())
        }
        Value::Object(m) => m.values_mut().try_for_each(|x| walk(env, x, lease)),
        Value::Array(a) => a.iter_mut().try_for_each(|x| walk(env, x, lease)),
        _ => Ok(()),
    }
}

pub fn is_token(material: &str) -> bool {
    material.starts_with(TOKEN_PREFIX)
}

fn lookup(token: &str) -> Option<Arc<Ref>> {
    REFS.lock().unwrap().get(token).cloned()
}

/// The secret behind a token, or None when `material` is not a token. A token
/// whose request ended resolves to an error, never to the token text.
pub fn secret_for_token(material: &str) -> Option<Result<Zeroizing<Vec<u8>>>> {
    if !is_token(material) {
        return None;
    }
    Some(match lookup(material) {
        Some(r) => {
            let reason = if r.reason.is_empty() { DEFAULT_REASON } else { &r.reason };
            secret(&r.entry, r.scope, r.password.as_ref().map(|p| p.as_str()), reason)
        }
        None => Err(Error::Env("vault reference expired".into())),
    })
}

/// The StoreKey public key behind a token, or None when `material` is not a
/// token. New wallet shares are sealed to it, so the row's `Public` column
/// (not authenticated by itself) is not taken on trust:
///
/// - it must agree with the metadata its envelope carries
///   ([`Entry::matches_envelope`]), which stops an edit of the column alone;
/// - once this process has opened that very envelope (or created it), the
///   public key is known to be the one sealed with the secret and is used as
///   is ([`note_verified`]);
/// - otherwise, if the secret is at hand without prompting (a live unlock, or
///   a password entry used with its password), it is opened now to prove it.
///
/// Left: a password/secure entry that is locked and was never opened in this
/// process answers with the public key its envelope's (not yet authenticated)
/// header names. An attacker able to rewrite the whole row can still forge
/// that header until the entry is next unsealed; opening the entry first
/// (`Vault:unlock`) closes it.
pub fn public_for_token(material: &str) -> Option<Result<String>> {
    if !is_token(material) {
        return None;
    }
    Some(match lookup(material) {
        Some(r) if r.entry.kind == Kind::StoreKey && !r.entry.public.is_empty() => verified_public(&r),
        Some(_) => Err(Error::Env("this vault entry has no public key".into())),
        None => Err(Error::Env("vault reference expired".into())),
    })
}

fn verified_public(r: &Ref) -> Result<String> {
    let e = &r.entry;
    if !e.matches_envelope() {
        return Err(Error::Env("vault entry does not match its sealed metadata".into()));
    }
    if is_verified(e) {
        return Ok(e.public.clone());
    }
    let at_hand = is_unlocked(r.scope, &e.id) || (e.backend == "password" && r.password.is_some());
    if at_hand {
        let reason = if r.reason.is_empty() { DEFAULT_REASON } else { &r.reason };
        secret(e, r.scope, r.password.as_ref().map(|p| p.as_str()), reason)?;
        note_verified(e);
    }
    Ok(e.public.clone())
}

/// StoreKey public keys known to be the ones sealed with their entry's
/// secret: entry id → (SHA-256 of that envelope, public key). Public data;
/// kept until the entry is deleted.
static VERIFIED: LazyLock<Mutex<HashMap<String, ([u8; 32], String)>>> = LazyLock::new(Default::default);

/// Record that `e`'s row — its `Public` included — is what its envelope
/// authenticates: call after the envelope opened (its metadata is associated
/// data, and the row was checked against it) or was just sealed here.
pub(crate) fn note_verified(e: &Entry) {
    if e.kind == Kind::StoreKey && !e.public.is_empty() {
        VERIFIED.lock().unwrap().insert(e.id.clone(), (sha256(&e.data), e.public.clone()));
    }
}

fn is_verified(e: &Entry) -> bool {
    VERIFIED.lock().unwrap().get(&e.id).is_some_and(|(h, p)| *h == sha256(&e.data) && *p == e.public)
}

/// An entry's secret in session `scope` ([`crate::Env::vault_scope`]): from
/// the cache when it holds a live copy, else unsealed (and cached when the
/// policy allows it).
pub fn secret(e: &Entry, scope: u64, password: Option<&str>, reason: &str) -> Result<Zeroizing<Vec<u8>>> {
    let key = (scope, e.id.clone());
    {
        let mut cache = cache();
        match cache.get(&key) {
            // The row must still be the envelope the secret came out of, and
            // agree with the policy sealed in it: the cache never answers for
            // an entry that was replaced or edited after the unlock.
            Some(c) if c.sealed == sha256(&e.data) && e.matches_envelope() => {
                return Ok(c.secret.clone());
            }
            Some(_) => {
                cache.remove(&key);
            }
            None => {}
        }
    }
    let s = unseal_throttled(e, password, reason)?;
    note_verified(e);
    keep(e, key, &s);
    Ok(s)
}

fn keep(e: &Entry, key: (u64, String), s: &Zeroizing<Vec<u8>>) {
    let expires_ms = match e.policy.cache_seconds {
        0 => return,
        n if n < 0 => None,
        n => Some(now_ms().saturating_add(n.saturating_mul(1000))),
    };
    cache().insert(key, Cached { secret: s.clone(), sealed: sha256(&e.data), expires_ms });
}

/// `Vault:unlock`: unseal now and keep the secret for the entry's
/// `CacheSeconds`, so later uses don't prompt. Returns the expiry (Unix ms,
/// None = until locked).
pub fn unlock(e: &Entry, scope: u64, password: Option<&str>, reason: &str) -> Result<Option<i64>> {
    if e.policy.cache_seconds == 0 {
        return Err(Error::Env(format!(
            "vault entry {} is set to unlock on every use (CacheSeconds 0); use it directly instead",
            e.id
        )));
    }
    forget(scope, &e.id);
    secret(e, scope, password, reason)?;
    Ok(cache().get(&(scope, e.id.clone())).and_then(|c| c.expires_ms))
}

/// Whether the entry has a live cached secret.
pub fn is_unlocked(scope: u64, id: &str) -> bool {
    cache().contains_key(&(scope, id.to_owned()))
}

/// Tests: make a cached secret already expired, and look at the cache without
/// the purge every other access does.
#[cfg(test)]
pub(crate) fn expire_for_test(scope: u64, id: &str) {
    if let Some(c) = CACHE.lock().unwrap().get_mut(&(scope, id.to_owned())) {
        c.expires_ms = Some(now_ms() - 1);
    }
}

#[cfg(test)]
pub(crate) fn holds_for_test(scope: u64, id: &str) -> bool {
    CACHE.lock().unwrap().contains_key(&(scope, id.to_owned()))
}

/// Drop one entry's cached secret in session `scope` (wiped by `Zeroizing`).
pub fn forget(scope: u64, id: &str) {
    cache().remove(&(scope, id.to_owned()));
}

/// Drop one entry's cached secret in every session (the entry was deleted).
pub fn forget_everywhere(id: &str) {
    cache().retain(|(_, e), _| e != id);
    VERIFIED.lock().unwrap().remove(id);
    THROTTLE.lock().unwrap().succeed(id);
}

// ── Wrong-password backoff ───────────────────────────────────────────────────

/// Wrong passwords allowed on an entry before the backoff starts.
pub const FREE_ATTEMPTS: u32 = 3;
/// First backoff delay; it doubles with each further wrong password.
pub const BASE_DELAY_MS: i64 = 1_000;
/// Longest backoff delay.
pub const MAX_DELAY_MS: i64 = 5 * 60 * 1_000;

/// How long to wait after `failures` consecutive wrong passwords: nothing for
/// the first [`FREE_ATTEMPTS`], then 1 s, 2 s, 4 s, … up to [`MAX_DELAY_MS`].
pub fn backoff_ms(failures: u32) -> i64 {
    if failures < FREE_ATTEMPTS {
        return 0;
    }
    let doublings = (failures - FREE_ATTEMPTS).min(20);
    BASE_DELAY_MS.saturating_mul(1 << doublings).min(MAX_DELAY_MS)
}

/// Consecutive wrong passwords per password-backend entry, in memory only
/// (a restart forgets them). Keyed by entry id across every session scope,
/// so opening another session doesn't reset it. Time is passed in, so tests
/// drive it with a fake clock.
#[derive(Default)]
pub struct Throttle {
    failures: HashMap<String, (u32, i64)>,
}

impl Throttle {
    /// `Err(retry_at_ms)` while `id` is inside its backoff window at `now_ms`.
    pub fn check(&self, id: &str, now_ms: i64) -> std::result::Result<(), i64> {
        match self.failures.get(id) {
            Some(&(_, retry_at)) if retry_at > now_ms => Err(retry_at),
            _ => Ok(()),
        }
    }

    /// Record a wrong password at `now_ms`; returns the consecutive count and
    /// when the next attempt is allowed.
    pub fn fail(&mut self, id: &str, now_ms: i64) -> (u32, i64) {
        let f = self.failures.entry(id.to_owned()).or_insert((0, 0));
        f.0 = f.0.saturating_add(1);
        f.1 = now_ms.saturating_add(backoff_ms(f.0));
        *f
    }

    /// The right password (or the entry is gone): start over.
    pub fn succeed(&mut self, id: &str) {
        self.failures.remove(id);
    }
}

static THROTTLE: LazyLock<Mutex<Throttle>> = LazyLock::new(Default::default);

#[cfg(test)]
thread_local! {
    /// Tests: shift the backoff clock of this thread (no real sleeps).
    pub(crate) static THROTTLE_SKEW_MS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn throttle_now() -> i64 {
    #[cfg(test)]
    return now_ms() + THROTTLE_SKEW_MS.with(|c| c.get());
    #[cfg(not(test))]
    now_ms()
}

/// [`super::unseal`] with the wrong-password backoff for password entries:
/// inside the backoff window it fails at once, without deriving anything,
/// with an error saying when to retry. It never sleeps, so no worker thread
/// is held. The lock isn't held during the (slow) key derivation.
///
/// Only new attempts are delayed: a correct password after the window opens
/// unlocks as always and resets the count. Secure-backend entries are left
/// to the OS, which throttles its own prompts.
pub(crate) fn unseal_throttled(e: &Entry, password: Option<&str>, reason: &str) -> Result<Zeroizing<Vec<u8>>> {
    if e.backend != "password" || password.is_none() {
        return super::unseal(e, password, reason);
    }
    let now = throttle_now();
    if let Err(retry_at) = THROTTLE.lock().unwrap().check(&e.id, now) {
        let secs = (retry_at - now + 999) / 1000;
        return Err(Error::Env(format!(
            "vault entry {} is locked for {secs} s after too many wrong passwords (retry after {retry_at} Unix ms)",
            e.id
        )));
    }
    match super::unseal(e, password, reason) {
        Ok(s) => {
            THROTTLE.lock().unwrap().succeed(&e.id);
            Ok(s)
        }
        Err(err) => {
            let (count, retry_at) = THROTTLE.lock().unwrap().fail(&e.id, now);
            if retry_at > now {
                let msg = match err {
                    Error::Env(m) => m,
                    other => other.to_string(),
                };
                let secs = (retry_at - now + 999) / 1000;
                return Err(Error::Env(format!("{msg} ({count} wrong passwords: try again in {secs} s)")));
            }
            Err(err)
        }
    }
}

/// `Vault:lock` without an id, or the session closing: drop every cached
/// secret of session `scope`.
pub fn lock_scope(scope: u64) {
    cache().retain(|(s, _), _| *s != scope);
}

/// App backgrounded: drop every cached secret of every session, and dismiss
/// any prompt on screen.
pub fn lock_all() {
    cache().clear();
    if let Some(b) = super::platform::backend() {
        b.cancel_prompts();
    }
}

/// Overwrite every string in a request's params in place. The dispatcher runs
/// this once the request is answered, so passwords, imported secrets and the
/// like don't linger in the parsed request.
pub fn wipe_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(m) => m.values_mut().for_each(wipe_value),
        _ => {}
    }
}
