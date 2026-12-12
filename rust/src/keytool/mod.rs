//! KeyTool: a memory-only key workbench. Import keys in many formats, see the
//! addresses they control, export them, sign messages and (through the hooks
//! below) build and sign transactions with them — with **nothing written to
//! disk**: no database rows, no browser storage, no logs. See
//! `docs/keytool.md` for the request API and the privacy model.
//!
//! # Sessions and held keys
//!
//! A [`Session`] lives in this process's memory under an unguessable id (256
//! random bits from the OS RNG) and holds up to [`MAX_KEYS`] [`HeldKey`]s.
//! Each key has a short id (`k1`, `k2`, … never reused within a session), a
//! user label, a [`Curve`] and its [`Source`] (how it was imported). At most
//! [`MAX_SESSIONS`] sessions are open at once. Closing a session, removing a
//! key, or the process ending drops the secrets, and every secret buffer
//! wipes itself on drop.
//!
//! A key may also be **watch-only** ([`HeldKey::is_watch`]): a public key, a
//! child of an extended public key, or a bare address, held without any
//! secret — someone else's coins, to plan for and track. It lists its
//! addresses and is found by the lookups like any key, but it can't sign or
//! export: the signing methods and the `KeySource` loan refuse it, and the
//! Bitcoin builder leaves its inputs for their owner to sign (PSBT).
//!
//! Secrets never leave this module except through `KeyTool:export`, on an
//! explicit request. [`HeldKey`]'s `Debug` prints its id, curve and label
//! only, and no error message here carries key material.
//!
//! # Hooks for transaction builders (crate-internal)
//!
//! The builders in [`crate::txbuild`] sign through its `KeySource` trait,
//! which [`Session`] implements: a key's handle is its KeyTool id (`k1`, …),
//! and the secret is lent to the builder's closure for one call, never
//! copied out. Run a builder inside [`with_session`]:
//!
//! ```ignore
//! keytool::with_session(session_id, |s| {
//!     // Which held key owns this UTXO's scriptPubKey, and how it is spent?
//!     let (key, kind) = s.key_by_script(&utxo_script).ok_or("not ours")?;
//!     crate::txbuild::bitcoin::sign(s /* &dyn KeySource */, key.id(), ...)
//! })
//! .ok_or("KeyTool session not found")?
//! ```
//!
//! - [`with_session`] / [`with_session_mut`]: run a closure with the session
//!   (`None` when it doesn't exist). The closure holds the global KeyTool
//!   lock: keep it CPU-only (no `.await`, no network) and never call back
//!   into `with_session` from inside it.
//! - [`Session::key`], [`Session::keys`]: the held keys (id, label, curve,
//!   public keys, source).
//! - [`Session::key_by_script`] (O(1), any Bitcoin-family scriptPubKey:
//!   P2PKH, P2PKH-uncompressed, P2WPKH, P2SH-P2WPKH, P2TR, with the
//!   [`ScriptKind`] saying how it is spent),
//!   [`Session::key_by_address`] (O(1), every address `KeyTool:addresses`
//!   lists; EVM, bech32 and cashaddr case-insensitively) and
//!   [`Session::key_by_pubkey`] (compressed, uncompressed, x-only or
//!   ed25519 public key — what a PSBT's derivation records carry).
//! - The message signers use [`HeldKey`]'s own signing methods
//!   ([`HeldKey::sign_ecdsa`], [`HeldKey::sign_schnorr`],
//!   [`HeldKey::sign_taproot`], [`HeldKey::sign_ed25519`]); they are
//!   available to other KeyTool code too.
//!
//! # Request handlers
//!
//! `KeyTool:<action>` requests are routed by
//! [`crate::handlers::keytool::route`], which is `async` and wired for both
//! native and the browser: a new action is one line in that `route`.

// The hook API is for the transaction builders landing in later stages: not
// every accessor has a caller yet.
#![allow(dead_code)]

pub mod addr;
pub mod export;
pub mod import;
pub mod message;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use outscript::crypto::secp256k1::{DerSignature, SecpPrivateKey};
use purecrypto::zeroize::{Zeroize, Zeroizing};

pub use addr::ScriptKind;

/// The most sessions open at once.
pub const MAX_SESSIONS: usize = 32;
/// The most keys one session holds.
pub const MAX_KEYS: usize = 1000;
/// The longest label kept (characters).
pub const MAX_LABEL: usize = 200;

/// A key's curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

impl Curve {
    pub fn name(self) -> &'static str {
        match self {
            Curve::Secp256k1 => "secp256k1",
            Curve::Ed25519 => "ed25519",
        }
    }

    pub fn parse(s: &str) -> Option<Curve> {
        match s {
            "secp256k1" => Some(Curve::Secp256k1),
            "ed25519" => Some(Curve::Ed25519),
            _ => None,
        }
    }
}

/// How a key came into the session (public metadata only).
#[derive(Debug, Clone, Default)]
pub struct Source {
    /// `privateKey`, `mnemonic`, `xprv`, `generated` or `watch`.
    pub kind: &'static str,
    /// What the input was: privkey.rs's format (`hex`, `wif`, `keystore`,
    /// `json-array`, `base64`, `base58`, `solana-keypair`), `bip39`, the
    /// extended key's prefix (`xprv`, `tprv`, `yprv`, `zprv`, `uprv`,
    /// `vprv`), or `random`; for a watch-only key `address`, `pubkey`,
    /// `xonly`, or the extended public key's prefix (`xpub`, `tpub`, `ypub`,
    /// `zpub`, `upub`, `vpub`).
    pub format: String,
    /// How its bytes were encoded (privkey.rs's encoding), when it applies.
    pub encoding: String,
    /// The derivation path below the mnemonic / extended key.
    pub path: Option<String>,
    /// The address the source says the key is for, `chain:kind` (an Electrum
    /// script prefix, a SLIP-132 extended-key version, a BIP purpose).
    pub hint: Option<String>,
    /// A WIF's version byte.
    pub wif_version: Option<u8>,
    /// The key's BIP-32 origin, when derived: the fingerprint of the key the
    /// path starts from, and that path. For a mnemonic that is the master
    /// key; for an extended key, the key origin given with it
    /// (`[fingerprint/path]xpub…`), else the extended key itself. Written
    /// into exported PSBTs so the key's own wallet recognises its inputs.
    pub origin: Option<Origin>,
}

/// A BIP-32 key origin (see [`Source::origin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub fingerprint: [u8; 4],
    /// `m/84'/0'/0'/0/5` style, hardened steps with `'`.
    pub path: String,
}

/// The secret of a held key. Every variant wipes itself on drop.
pub(crate) enum Secret {
    /// A secp256k1 scalar, big-endian, valid (0 < d < n).
    Secp(Zeroizing<[u8; 32]>),
    /// An RFC 8032 Ed25519 seed (what Solana wallets hold).
    Ed25519Seed(Zeroizing<[u8; 32]>),
    /// A raw Ed25519 scalar, as the big-endian bytes it was imported as
    /// (reduced mod L when used), as libwallet's TSS wallets hold it.
    Ed25519Scalar(Zeroizing<[u8; 32]>),
    /// No secret: a watch-only key.
    Watch,
}

impl Secret {
    fn wipe(&mut self) {
        match self {
            Secret::Secp(b) | Secret::Ed25519Seed(b) | Secret::Ed25519Scalar(b) => b.zeroize(),
            Secret::Watch => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn bytes_for_test(&self) -> [u8; 32] {
        match self {
            Secret::Secp(b) | Secret::Ed25519Seed(b) | Secret::Ed25519Scalar(b) => **b,
            Secret::Watch => [0; 32],
        }
    }
}

/// A key's public half, computed once at import.
#[derive(Clone)]
pub enum PublicKey {
    Secp { compressed: [u8; 33], uncompressed: [u8; 65] },
    Ed25519([u8; 32]),
    /// A watch-only address whose public key isn't known (a Bitcoin-family,
    /// EVM or Tron address).
    Address(WatchAddress),
}

/// A watch-only address (see [`PublicKey::Address`]).
#[derive(Debug, Clone)]
pub struct WatchAddress {
    /// `bitcoin`, `bitcoin-testnet`, …, `evm` or `tron`.
    pub chain: &'static str,
    /// How it is locked, when the address says (a P2SH address is taken for
    /// P2SH-P2WPKH, the single-key script KeyTool knows; it may be another).
    pub kind: ScriptKind,
    pub address: String,
    /// The scriptPubKey (Bitcoin-family only).
    pub script: Option<Vec<u8>>,
}

/// A recoverable ECDSA signature: `r`, `s` (low-S) and the recovery id (0..=3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSig {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recid: u8,
}

impl EcdsaSig {
    /// DER encoding (no sighash byte), as Bitcoin scripts carry it.
    pub fn to_der(&self) -> Vec<u8> {
        DerSignature::from_rs(&self.r, &self.s).map(|d| d.as_bytes().to_vec()).unwrap_or_default()
    }

    /// `r ‖ s ‖ v` with `v = recid + offset` (27 for EIP-191 / legacy EVM).
    pub fn to_rsv(&self, offset: u8) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&self.r);
        out[32..64].copy_from_slice(&self.s);
        out[64] = self.recid + offset;
        out
    }
}

impl std::fmt::Debug for EcdsaSig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EcdsaSig(recid {})", self.recid)
    }
}

/// One key in a session.
pub struct HeldKey {
    id: String,
    label: String,
    source: Source,
    secret: Secret,
    /// `Some(false)`: an uncompressed WIF; `Some(true)`: known compressed (a
    /// compressed WIF, HD derivation, generated); `None`: the format doesn't
    /// say (hex, base64, keystore…).
    compressed: Option<bool>,
    public: PublicKey,
    /// A watch-only BIP-340 x-only key: only its taproot (BIP-86) addresses
    /// are its own (the even-Y key stands for it).
    xonly: bool,
}

impl std::fmt::Debug for HeldKey {
    /// Never prints the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeldKey({} {} {:?})", self.id, self.curve().name(), self.label)
    }
}

impl Drop for HeldKey {
    fn drop(&mut self) {
        // Zeroizing would wipe on its own; this makes it explicit and lets the
        // tests observe it.
        self.secret.wipe();
        #[cfg(test)]
        tests::WIPED.with(|w| w.set(w.get() + 1));
    }
}

impl HeldKey {
    /// A key from its secret. Validates it and computes the public key.
    pub(crate) fn new(secret: Secret, compressed: Option<bool>, source: Source, label: String) -> Result<HeldKey, String> {
        let public = match &secret {
            Secret::Secp(d) => {
                let k = SecpPrivateKey::from_bytes(d).map_err(|_| "not a valid secp256k1 private key (0 < key < n)".to_string())?;
                let p = k.public_key();
                PublicKey::Secp { compressed: p.serialize_compressed(), uncompressed: p.serialize_uncompressed() }
            }
            Secret::Ed25519Seed(seed) => PublicKey::Ed25519(purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(**seed).public_key().to_bytes()),
            Secret::Ed25519Scalar(b) => {
                let s = tsslib::frost::scalar_from_be_mod_l(&b[..]);
                if s.to_bytes() == [0u8; 32] {
                    return Err("an Ed25519 scalar of 0 (mod L) is not a key".into());
                }
                PublicKey::Ed25519(purecrypto::ec::edwards25519::hazmat::EdwardsPoint::mul_base(&s).compress())
            }
            Secret::Watch => return Err("a watch-only key is made with HeldKey::watch".into()),
        };
        let compressed = if matches!(secret, Secret::Secp(_)) { compressed } else { None };
        Ok(HeldKey { id: String::new(), label: clean_label(&label), source, secret, compressed, public, xonly: false })
    }

    /// A watch-only key: no secret. `compressed` as for [`HeldKey::new`]
    /// (secp256k1 only); `xonly` for a BIP-340 x-only key (`public` is then
    /// its even-Y compressed form, and only taproot addresses are listed).
    pub(crate) fn watch(public: PublicKey, compressed: Option<bool>, xonly: bool, source: Source, label: String) -> HeldKey {
        let compressed = if matches!(public, PublicKey::Secp { .. }) && !xonly { compressed } else { None };
        HeldKey { id: String::new(), label: clean_label(&label), source, secret: Secret::Watch, compressed, public, xonly }
    }

    /// Held without a secret: it can't sign or be exported.
    pub fn is_watch(&self) -> bool {
        matches!(self.secret, Secret::Watch)
    }
    /// A watch-only BIP-340 x-only key (taproot addresses only).
    pub fn is_xonly(&self) -> bool {
        self.xonly
    }
    /// The watch-only address, when that is all this key is.
    pub fn watch_address(&self) -> Option<&WatchAddress> {
        match &self.public {
            PublicKey::Address(a) => Some(a),
            _ => None,
        }
    }
    /// What two keys are the same key by: the curve and public key, or a
    /// watch-only address.
    pub(crate) fn identity(&self) -> String {
        match &self.public {
            PublicKey::Address(a) => format!("address:{}:{}", a.chain, if a.kind.case_insensitive(&a.address) { a.address.to_ascii_lowercase() } else { a.address.clone() }),
            _ => format!("{}:{}", self.curve().name(), self.public_hex()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn source(&self) -> &Source {
        &self.source
    }
    pub fn curve(&self) -> Curve {
        match self.public {
            PublicKey::Secp { .. } | PublicKey::Address(_) => Curve::Secp256k1,
            PublicKey::Ed25519(_) => Curve::Ed25519,
        }
    }
    /// `scalar` or `seed` (ed25519); `scalar` for secp256k1; `watch` for a
    /// watch-only key.
    pub fn key_type(&self) -> &'static str {
        match self.secret {
            Secret::Ed25519Seed(_) => "seed",
            Secret::Watch => "watch",
            _ => "scalar",
        }
    }
    /// See the field: `Some(false)` only for an uncompressed WIF.
    pub fn compressed(&self) -> Option<bool> {
        self.compressed
    }
    pub fn public(&self) -> &PublicKey {
        &self.public
    }
    /// The 33-byte compressed secp256k1 public key.
    pub fn secp_public(&self) -> Option<[u8; 33]> {
        match &self.public {
            PublicKey::Secp { compressed, .. } => Some(*compressed),
            _ => None,
        }
    }
    /// The 65-byte uncompressed secp256k1 public key.
    pub fn secp_public_uncompressed(&self) -> Option<[u8; 65]> {
        match &self.public {
            PublicKey::Secp { uncompressed, .. } => Some(*uncompressed),
            _ => None,
        }
    }
    /// The BIP-340 x-only public key (a taproot internal key).
    pub fn xonly_public(&self) -> Option<[u8; 32]> {
        self.secp_public().map(|c| c[1..].try_into().expect("33 bytes"))
    }
    /// The BIP-86 taproot output key (internal key tweaked with no script tree).
    pub fn taproot_output_key(&self) -> Option<[u8; 32]> {
        outscript::crypto::secp256k1::taproot_tweak(&self.xonly_public()?).ok().map(|(k, _)| k)
    }
    /// The Ed25519 public key (a Solana address's bytes).
    pub fn ed25519_public(&self) -> Option<[u8; 32]> {
        match &self.public {
            PublicKey::Ed25519(p) => Some(*p),
            _ => None,
        }
    }
    /// The public key as hex: compressed secp256k1 (x-only for an x-only
    /// watch key), or ed25519; empty for a watch-only address.
    pub fn public_hex(&self) -> String {
        match &self.public {
            PublicKey::Secp { compressed, .. } if self.xonly => hex(&compressed[1..]),
            PublicKey::Secp { compressed, .. } => hex(compressed),
            PublicKey::Ed25519(p) => hex(p),
            PublicKey::Address(_) => String::new(),
        }
    }

    /// The error for signing or exporting a watch-only key.
    pub(crate) fn watch_error(&self) -> String {
        format!("key {} is watch-only: it holds no secret, so it can't sign or be exported (its owner signs; use a PSBT)", self.id)
    }

    /// Run `f` with the secp256k1 signing key (built for the call, wiped
    /// after). Module-private: callers outside KeyTool use the signing methods.
    fn with_secp<T>(&self, f: impl FnOnce(&SecpPrivateKey) -> T) -> Result<T, String> {
        match &self.secret {
            Secret::Secp(d) => {
                let k = SecpPrivateKey::from_bytes(d).map_err(|_| "held key is invalid".to_string())?;
                Ok(f(&k))
            }
            Secret::Watch => Err(self.watch_error()),
            _ => Err(format!("key {} is an ed25519 key, not secp256k1", self.id)),
        }
    }

    /// ECDSA over a 32-byte digest: RFC 6979 nonce, low-S, with the recovery
    /// id. For EVM (`v = recid + 27`, or EIP-155), Tron and Bitcoin (DER via
    /// [`EcdsaSig::to_der`]).
    pub fn sign_ecdsa(&self, digest: &[u8; 32]) -> Result<EcdsaSig, String> {
        self.with_secp(|k| {
            let (r, s, recid) = k.sign_recoverable(digest);
            EcdsaSig { r, s, recid }
        })
    }

    /// BIP-340 Schnorr over a 32-byte message with the key as is (no taproot
    /// tweak): a tapscript `OP_CHECKSIG`, or plain BIP-340. Deterministic
    /// (zero auxiliary randomness).
    pub fn sign_schnorr(&self, msg: &[u8; 32]) -> Result<[u8; 64], String> {
        self.with_secp(|k| k.sign_schnorr(msg))?.map_err(|_| "schnorr signing failed".to_string())
    }

    /// BIP-341 key-path signature over a taproot `sighash`: the key tweaked
    /// for an empty script tree (BIP-86, `merkle_root = None`) or for the
    /// tree with `merkle_root`. Verifies against [`taproot_output_key`].
    ///
    /// [`taproot_output_key`]: HeldKey::taproot_output_key
    pub fn sign_taproot(&self, sighash: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> Result<[u8; 64], String> {
        self.with_secp(|k| k.sign_taproot_with_root(sighash, merkle_root))?.map_err(|_| "taproot signing failed".to_string())
    }

    /// Ed25519 over `msg` (Solana transactions and off-chain messages). A seed
    /// signs per RFC 8032; a raw scalar with a deterministic nonce derived
    /// from the scalar and the message (the signature verifies the same way).
    pub fn sign_ed25519(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        match &self.secret {
            Secret::Ed25519Seed(seed) => Ok(purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(**seed).sign(msg).to_bytes()),
            Secret::Ed25519Scalar(b) => Ok(sign_ed25519_scalar(b, &self.ed25519_public().expect("ed25519"), msg)),
            Secret::Secp(_) => Err(format!("key {} is a secp256k1 key, not ed25519", self.id)),
            Secret::Watch => Err(self.watch_error()),
        }
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }
}

/// EdDSA with a raw scalar `a`: `r = H(H("libwallet/keytool/ed25519-nonce" ‖
/// a) ‖ M)`, `R = rB`, `S = r + H(R ‖ A ‖ M)·a` — a standard Ed25519
/// signature, with the nonce prefix derived from the scalar since there is no
/// seed to take it from.
fn sign_ed25519_scalar(be: &[u8; 32], public: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    use purecrypto::ec::edwards25519::hazmat::{EdwardsPoint, Scalar};
    use purecrypto::hash::{Digest, Sha512};
    let a = tsslib::frost::scalar_from_be_mod_l(&be[..]);
    let mut prefix = Zeroizing::new([0u8; 64]);
    {
        let mut h = Sha512::new();
        h.update(b"libwallet/keytool/ed25519-nonce");
        h.update(&Zeroizing::new(a.to_bytes())[..]);
        prefix.copy_from_slice(&h.finalize());
    }
    let mut h = Sha512::new();
    h.update(&prefix[32..]);
    h.update(msg);
    let mut wide = Zeroizing::new([0u8; 64]);
    wide.copy_from_slice(&h.finalize());
    let r = Scalar::from_bytes_mod_order(&wide);
    let big_r = EdwardsPoint::mul_base(&r).compress();
    let mut h = Sha512::new();
    h.update(&big_r);
    h.update(public);
    h.update(msg);
    let k: [u8; 64] = h.finalize();
    let k = Scalar::from_bytes_mod_order(&k);
    let s = r.add(&k.mul(&a));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..].copy_from_slice(&s.to_bytes());
    sig
}

impl crate::txbuild::KeySource for Session {
    fn with_secp256k1(&self, key: &str, f: &mut dyn FnMut(&[u8; 32]) -> Result<(), String>) -> Result<(), String> {
        match self.key(key).map(HeldKey::secret) {
            Some(Secret::Secp(d)) => f(d),
            Some(Secret::Watch) => Err(self.key(key).expect("held").watch_error()),
            Some(_) => Err(format!("key {key:?} is not a secp256k1 key")),
            None => Err(format!("no key {key:?} in this KeyTool session")),
        }
    }
    fn with_ed25519(&self, key: &str, f: &mut dyn FnMut(crate::txbuild::Ed25519Secret<'_>) -> Result<(), String>) -> Result<(), String> {
        use crate::txbuild::Ed25519Secret;
        match self.key(key).map(HeldKey::secret) {
            Some(Secret::Ed25519Seed(s)) => f(Ed25519Secret::Seed(s)),
            Some(Secret::Ed25519Scalar(s)) => f(Ed25519Secret::Scalar(s)),
            Some(Secret::Watch) => Err(self.key(key).expect("held").watch_error()),
            Some(_) => Err(format!("key {key:?} is not an ed25519 key")),
            None => Err(format!("no key {key:?} in this KeyTool session")),
        }
    }
    fn secp256k1_public(&self, key: &str) -> Option<[u8; 33]> {
        self.key(key)?.secp_public()
    }
    fn is_watch_only(&self, key: &str) -> bool {
        self.key(key).is_some_and(HeldKey::is_watch)
    }
    fn watch_script(&self, key: &str) -> Option<Vec<u8>> {
        self.key(key)?.watch_address()?.script.clone()
    }
    fn ed25519_public(&self, key: &str) -> Option<[u8; 32]> {
        self.key(key).filter(|k| k.is_watch())?.ed25519_public()
    }
}

/// What [`Session::key_by_address`] found.
#[derive(Debug, Clone)]
pub struct AddressRef {
    pub key: String,
    /// `bitcoin`, `bitcoin-testnet`, `litecoin`, …, `evm`, `tron`, `solana`.
    pub chain: &'static str,
    pub kind: ScriptKind,
}

/// An open KeyTool session: its keys and the lookup indexes over them.
#[derive(Default)]
pub struct Session {
    keys: Vec<HeldKey>,
    next: u64,
    /// scriptPubKey → (key id, kind). Bitcoin-family scripts are the same on
    /// every network, so one entry serves them all.
    by_script: HashMap<Vec<u8>, (String, ScriptKind)>,
    /// Address → where it came from. Case-insensitive address kinds (EVM,
    /// bech32, cashaddr) are stored lowercased.
    by_address: HashMap<String, AddressRef>,
    /// Public key bytes (compressed, uncompressed, x-only, ed25519) → key id.
    by_pubkey: HashMap<Vec<u8>, String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({} keys)", self.keys.len())
    }
}

impl Session {
    /// The held keys, in import order.
    pub fn keys(&self) -> impl Iterator<Item = &HeldKey> {
        self.keys.iter()
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    pub fn key(&self, id: &str) -> Option<&HeldKey> {
        self.keys.iter().find(|k| k.id == id)
    }
    fn key_mut(&mut self, id: &str) -> Option<&mut HeldKey> {
        self.keys.iter_mut().find(|k| k.id == id)
    }

    /// The held key a Bitcoin-family scriptPubKey pays to, and how it is
    /// spent (`P2tr`: [`HeldKey::sign_taproot`], otherwise ECDSA; `P2pukh`
    /// signs with the uncompressed public key).
    pub fn key_by_script(&self, script_pubkey: &[u8]) -> Option<(&HeldKey, ScriptKind)> {
        let (id, kind) = self.by_script.get(script_pubkey)?;
        Some((self.key(id)?, *kind))
    }

    /// The held key behind an address `KeyTool:addresses` lists, and which.
    pub fn key_by_address(&self, address: &str) -> Option<(&HeldKey, &AddressRef)> {
        let a = address.trim();
        let r = self.by_address.get(a).or_else(|| self.by_address.get(&a.to_ascii_lowercase()))?;
        Some((self.key(&r.key)?, r))
    }

    /// The held key with this public key: 33-byte compressed or 65-byte
    /// uncompressed secp256k1, 32-byte x-only (BIP-340 / taproot internal
    /// key), or 32-byte ed25519. An x-only key and an ed25519 key can't be
    /// told apart by length: pass `curve` to say which is meant.
    pub fn key_by_pubkey(&self, public: &[u8], curve: Option<Curve>) -> Option<&HeldKey> {
        let k = self.key(self.by_pubkey.get(public)?)?;
        match curve {
            Some(c) if c != k.curve() => None,
            _ => Some(k),
        }
    }

    /// Add a key. Returns its id and whether the session already held it (the
    /// same curve and public key): then the existing key is kept, `key`
    /// dropped, and the id is the existing one's.
    /// A watch-only key the session already holds is upgraded in place by
    /// its private key (the id stays; the source becomes the private key's).
    pub(crate) fn add(&mut self, mut key: HeldKey) -> Result<(String, bool), String> {
        let identity = key.identity();
        if let Some(existing) = self.keys.iter_mut().find(|k| k.identity() == identity) {
            if existing.is_watch() && !key.is_watch() {
                std::mem::swap(&mut existing.secret, &mut key.secret);
                std::mem::swap(&mut existing.source, &mut key.source);
                existing.compressed = existing.compressed.or(key.compressed);
                let id = existing.id.clone();
                self.reindex();
                return Ok((id, true));
            }
            // An uncompressed WIF teaches us about the key's legacy address.
            if existing.compressed.is_none() && key.compressed.is_some() {
                existing.compressed = key.compressed;
                let id = existing.id.clone();
                self.reindex();
                return Ok((id, true));
            }
            return Ok((existing.id.clone(), true));
        }
        if self.keys.len() >= MAX_KEYS {
            return Err(format!("a KeyTool session holds at most {MAX_KEYS} keys"));
        }
        self.next += 1;
        key.id = format!("k{}", self.next);
        if key.label.is_empty() {
            key.label = default_label(&key);
        }
        self.index(&key);
        let id = key.id.clone();
        self.keys.push(key);
        Ok((id, false))
    }

    /// Forget a key (its secret is wiped as it drops).
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(pos) = self.keys.iter().position(|k| k.id == id) else { return false };
        drop(self.keys.remove(pos));
        self.reindex();
        true
    }

    pub fn set_label(&mut self, id: &str, label: &str) -> bool {
        match self.key_mut(id) {
            Some(k) => {
                k.label = clean_label(label);
                true
            }
            None => false,
        }
    }

    fn reindex(&mut self) {
        self.by_script.clear();
        self.by_address.clear();
        self.by_pubkey.clear();
        let keys = std::mem::take(&mut self.keys);
        for k in &keys {
            self.index(k);
        }
        self.keys = keys;
    }

    fn index(&mut self, key: &HeldKey) {
        for e in addr::addresses(key) {
            if let Some(script) = &e.script {
                self.by_script.entry(script.clone()).or_insert_with(|| (key.id.clone(), e.kind));
            }
            let norm = if e.kind.case_insensitive(&e.address) { e.address.to_ascii_lowercase() } else { e.address.clone() };
            self.by_address.entry(norm).or_insert_with(|| AddressRef { key: key.id.clone(), chain: e.chain, kind: e.kind });
        }
        if key.is_xonly() {
            // only the x-only key itself: the even-Y key may not be it
            if let Some(x) = key.xonly_public() {
                self.by_pubkey.entry(x.to_vec()).or_insert_with(|| key.id.clone());
            }
            return;
        }
        // The uncompressed P2PKH script is indexed even when not listed (a
        // hex key's compression is unknown): coins there are still this key's.
        if let Some(u) = key.secp_public_uncompressed() {
            let script = addr::script_for(key, ScriptKind::P2pukh).unwrap_or_default();
            if !script.is_empty() {
                self.by_script.entry(script).or_insert_with(|| (key.id.clone(), ScriptKind::P2pukh));
            }
            self.by_pubkey.entry(u.to_vec()).or_insert_with(|| key.id.clone());
        }
        if let Some(c) = key.secp_public() {
            self.by_pubkey.entry(c.to_vec()).or_insert_with(|| key.id.clone());
            self.by_pubkey.entry(c[1..].to_vec()).or_insert_with(|| key.id.clone());
        }
        if let Some(p) = key.ed25519_public() {
            self.by_pubkey.entry(p.to_vec()).or_insert_with(|| key.id.clone());
        }
    }
}

fn default_label(key: &HeldKey) -> String {
    let s = &key.source;
    match (&s.path, s.kind) {
        (Some(p), _) => p.clone(),
        (None, "generated") => format!("New {} key", key.curve().name()),
        _ => format!("{} {}", key.curve().name(), s.format),
    }
}

fn clean_label(label: &str) -> String {
    label.trim().chars().filter(|c| !c.is_control()).take(MAX_LABEL).collect()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ── the session store ──────────────────────────────────────────────────────

fn store() -> &'static Mutex<HashMap<String, Session>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();
    SESSIONS.get_or_init(Default::default)
}

fn lock() -> std::sync::MutexGuard<'static, HashMap<String, Session>> {
    // A panic while holding the lock leaves the map usable: recover it.
    store().lock().unwrap_or_else(|e| e.into_inner())
}

/// Open an empty session. Its id is 256 bits from the OS RNG.
pub fn open() -> Result<String, String> {
    let mut store = lock();
    if store.len() >= MAX_SESSIONS {
        return Err(format!("at most {MAX_SESSIONS} KeyTool sessions can be open: close one first"));
    }
    let mut raw = [0u8; 32];
    purecrypto::rng::RngCore::fill_bytes(&mut purecrypto::rng::OsRng, &mut raw);
    let id = hex(&raw);
    store.insert(id.clone(), Session::default());
    Ok(id)
}

/// Close a session: every key's secret is wiped. `false` if it wasn't open.
pub fn close(id: &str) -> bool {
    let removed = lock().remove(id);
    // Dropped here, outside the lock.
    removed.is_some()
}

/// Run `f` with session `id`. `None` when no such session is open. Holds the
/// KeyTool lock for the call: no `.await`, no network, no re-entry.
pub fn with_session<T>(id: &str, f: impl FnOnce(&Session) -> T) -> Option<T> {
    let store = lock();
    store.get(id).map(f)
}

/// [`with_session`], mutably.
pub fn with_session_mut<T>(id: &str, f: impl FnOnce(&mut Session) -> T) -> Option<T> {
    let mut store = lock();
    store.get_mut(id).map(f)
}

/// How many sessions are open (for tests and diagnostics).
pub fn open_sessions() -> usize {
    lock().len()
}
