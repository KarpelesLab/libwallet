//! Advanced transaction builders for the KeyTool (`docs/keytool.md`): build,
//! serialise and sign transactions whose inputs/signers are keys held in
//! memory, by handle, rather than wallet accounts.
//!
//! Each chain lives in its own submodule (`bitcoin`, `evm`, `solana`). They
//! never own key material: they ask a [`KeySource`] to lend a held secret for
//! the duration of one closure call, so the secret is never copied out of the
//! session that holds it. One transaction may use several keys (a Bitcoin
//! spend with inputs from different keys, a Solana message with a separate
//! fee payer); each is named by its handle.
//!
//! The KeyTool session implements [`KeySource`]; tests use [`MapKeys`].

pub(crate) mod solana;
pub(crate) mod evm;
pub(crate) mod bitcoin;

use std::collections::HashMap;

use purecrypto::zeroize::Zeroizing;

/// An Ed25519 secret as a key was imported: the RFC 8032 seed (what Solana
/// tools export) or a bare scalar (what a threshold/derived key gives).
pub(crate) enum Ed25519Secret<'a> {
    Seed(&'a [u8; 32]),
    /// Big-endian scalar, as `privkey::DecodedKey::Scalar` holds it.
    Scalar(&'a [u8; 32]),
}

/// Lends held secrets to the builders, by handle.
///
/// Implementations must not copy the secret anywhere that outlives the call,
/// and must return an error (never panic) for an unknown handle or a handle of
/// the other curve. Callers must not stash what they are lent.
pub(crate) trait KeySource {
    /// Run `f` with the 32-byte big-endian secp256k1 secret of `key`.
    fn with_secp256k1(&self, key: &str, f: &mut dyn FnMut(&[u8; 32]) -> Result<(), String>) -> Result<(), String>;
    /// Run `f` with the Ed25519 secret of `key`.
    fn with_ed25519(&self, key: &str, f: &mut dyn FnMut(Ed25519Secret<'_>) -> Result<(), String>) -> Result<(), String>;
    /// The compressed secp256k1 public key of `key` when known without its
    /// secret (a watch-only key has none). `None`: ask the secret.
    fn secp256k1_public(&self, _key: &str) -> Option<[u8; 33]> {
        None
    }
    /// `key` is watch-only: its public key is known, but someone else signs
    /// for it (the builders leave its inputs unsigned).
    fn is_watch_only(&self, _key: &str) -> bool {
        false
    }
    /// The scriptPubKey of a watch-only Bitcoin-family *address* `key` (no
    /// public key known): its coins are planned from the script alone.
    fn watch_script(&self, _key: &str) -> Option<Vec<u8>> {
        None
    }
    /// The Ed25519 public key of `key` when known without its secret (a
    /// watch-only key's). `None`: ask the secret.
    fn ed25519_public(&self, _key: &str) -> Option<[u8; 32]> {
        None
    }
}

/// A minimal in-memory [`KeySource`]: handle → secret. Secrets are zeroized
/// on drop. For tests and simple callers; the KeyTool session is the real one.
#[derive(Default)]
pub(crate) struct MapKeys {
    secp: HashMap<String, Zeroizing<[u8; 32]>>,
    ed_seed: HashMap<String, Zeroizing<[u8; 32]>>,
    ed_scalar: HashMap<String, Zeroizing<[u8; 32]>>,
    /// Watch-only secp256k1 keys: handle → compressed public key.
    watch: HashMap<String, [u8; 33]>,
    /// Watch-only Bitcoin-family addresses: handle → scriptPubKey.
    watch_script: HashMap<String, Vec<u8>>,
    /// Watch-only ed25519 keys: handle → public key.
    watch_ed: HashMap<String, [u8; 32]>,
}

#[allow(dead_code)] // used by the chain builders' tests as they land
impl MapKeys {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn add_secp256k1(&mut self, handle: &str, secret: [u8; 32]) {
        self.secp.insert(handle.to_owned(), Zeroizing::new(secret));
    }
    pub(crate) fn add_ed25519_seed(&mut self, handle: &str, seed: [u8; 32]) {
        self.ed_seed.insert(handle.to_owned(), Zeroizing::new(seed));
    }
    pub(crate) fn add_ed25519_scalar(&mut self, handle: &str, scalar: [u8; 32]) {
        self.ed_scalar.insert(handle.to_owned(), Zeroizing::new(scalar));
    }
    /// A watch-only secp256k1 key: its public key, no secret.
    pub(crate) fn add_watch_secp256k1(&mut self, handle: &str, pubkey: [u8; 33]) {
        self.watch.insert(handle.to_owned(), pubkey);
    }
    /// A watch-only address: its scriptPubKey, no key.
    pub(crate) fn add_watch_script(&mut self, handle: &str, script: Vec<u8>) {
        self.watch_script.insert(handle.to_owned(), script);
    }
    /// A watch-only ed25519 key: its public key, no secret.
    pub(crate) fn add_watch_ed25519(&mut self, handle: &str, pubkey: [u8; 32]) {
        self.watch_ed.insert(handle.to_owned(), pubkey);
    }
}

impl KeySource for MapKeys {
    fn with_secp256k1(&self, key: &str, f: &mut dyn FnMut(&[u8; 32]) -> Result<(), String>) -> Result<(), String> {
        if self.watch.contains_key(key) || self.watch_script.contains_key(key) {
            return Err(format!("key {key:?} is watch-only"));
        }
        let s = self.secp.get(key).ok_or_else(|| format!("no secp256k1 key {key:?}"))?;
        f(s)
    }
    fn secp256k1_public(&self, key: &str) -> Option<[u8; 33]> {
        self.watch.get(key).copied()
    }
    fn is_watch_only(&self, key: &str) -> bool {
        self.watch.contains_key(key) || self.watch_script.contains_key(key) || self.watch_ed.contains_key(key)
    }
    fn watch_script(&self, key: &str) -> Option<Vec<u8>> {
        self.watch_script.get(key).cloned()
    }
    fn ed25519_public(&self, key: &str) -> Option<[u8; 32]> {
        self.watch_ed.get(key).copied()
    }
    fn with_ed25519(&self, key: &str, f: &mut dyn FnMut(Ed25519Secret<'_>) -> Result<(), String>) -> Result<(), String> {
        if self.watch_ed.contains_key(key) {
            return Err(format!("key {key:?} is watch-only"));
        }
        if let Some(s) = self.ed_seed.get(key) {
            return f(Ed25519Secret::Seed(s));
        }
        let s = self.ed_scalar.get(key).ok_or_else(|| format!("no ed25519 key {key:?}"))?;
        f(Ed25519Secret::Scalar(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_keys_lends_by_handle_and_curve() {
        let mut k = MapKeys::new();
        k.add_secp256k1("a", [1; 32]);
        k.add_ed25519_seed("b", [2; 32]);
        let mut seen = 0u8;
        k.with_secp256k1("a", &mut |s| {
            seen = s[0];
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 1);
        assert!(k.with_secp256k1("b", &mut |_| Ok(())).is_err());
        assert!(k.with_ed25519("a", &mut |_| Ok(())).is_err());
        k.with_ed25519("b", &mut |s| match s {
            Ed25519Secret::Seed(x) => {
                assert_eq!(x[0], 2);
                Ok(())
            }
            Ed25519Secret::Scalar(_) => Err("wrong kind".into()),
        })
        .unwrap();
    }
}
