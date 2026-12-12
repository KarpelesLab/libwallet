//! walletcore — the offline, single-key HD wallet operations behind the
//! browser-WASM build (`src/wasm.rs`). Pure crypto only: mnemonic ↔ seed,
//! address derivation, password-based vault encryption, and raw-key
//! transaction/message signing for EVM, Bitcoin (P2WPKH), and Solana. No DB, no
//! network, no threads — every function here compiles for `wasm32` and is
//! unit-tested on native so the fund-critical paths are verified before they
//! ever reach the browser.
//!
//! Signing uses a single derived key per chain (not libwallet's TSS model): the
//! web wallet holds one mnemonic. secp256k1 signing (EVM, BTC) and the tx
//! encoders come from `outscript`; ed25519 (Solana) and the vault AEAD from
//! `purecrypto`.
//!
//! Every seed-consuming entry point takes the BIP-39 `passphrase` (the "25th
//! word") alongside the mnemonic — `""` for none. It is part of the seed, not
//! of the phrase: a different passphrase over the same mnemonic is a different
//! wallet with different addresses, so derivation and signing must always be
//! handed the same one or the signature won't match the displayed address.

use serde::Deserialize;

use crate::{bip39, hdderive, solana};

use outscript::btctx::{BtcTx, BtcTxInput, BtcTxSign};
use outscript::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey};
use outscript::script::Script;
use purecrypto::cipher::XChaCha20Poly1305;
use purecrypto::ec::ed25519::Ed25519PrivateKey;
use purecrypto::hash::{keccak256, Sha256};
use purecrypto::kdf::pbkdf2;
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::zeroize::Zeroizing;

/// Default single-key derivation paths.
pub const EVM_PATH: &str = "m/44'/60'/0'/0/0";
pub const BTC_PATH: &str = "m/84'/0'/0'/0/0"; // native SegWit (bc1…)
pub const SOL_PATH: &str = "m/44'/501'/0'/0'"; // Phantom-compatible

/// Vault format: every blob starts with `LW` and a version byte (ASCII
/// `'1'`, `'2'`, …) that fixes the KDF and its parameters. Nothing in the blob
/// chooses the cost, so a crafted blob can't ask for gigabytes of memory.
const VAULT_PREFIX: &[u8; 2] = b"LW";
/// Version 1 (`LW1`): PBKDF2-HMAC-SHA256, 210 000 iterations (the OWASP-2023
/// floor). Still opened; [`upgrade`] re-seals it as the current version.
const VAULT_V1_PBKDF2: u8 = b'1';
const PBKDF2_ITERS: u32 = 210_000;
/// Version 2 (`LW2`): Argon2id v1.3, 64 MiB, t = 3, p = 1 (the cost the
/// backend uses for Password shares, `keystore::PasswordKdf::CURRENT`). The
/// 3-byte header is the AEAD's associated data, so the version can't be
/// swapped without the tag failing.
const VAULT_V2_ARGON2ID: u8 = b'2';
const ARGON2_M_KIB: u32 = 64 * 1024;
const ARGON2_T: u32 = 3;
/// Argon2 associated data: keeps this key apart from any other Argon2 use of
/// the same password (e.g. a Password share's).
const ARGON2_AD: &[u8] = b"libwallet web vault v2";
/// The version [`encrypt`] writes.
pub const VAULT_VERSION: u8 = VAULT_V2_ARGON2ID;
const VAULT_HEADER: usize = 3 + 16 + 24 + 16; // prefix+version ‖ salt ‖ nonce ‖ tag
/// The chain [`sign_bitcoin_tx`] signs for: its key is BIP-84 coin type 0
/// ([`BTC_PATH`]), so only Bitcoin. A change of at most that chain's
/// [`crate::bitcoin::change_floor`] (546 satoshi) is left to the fee.
const BTC_CHAIN_ID: &str = "bitcoin";

type R<T> = Result<T, String>;

/// Fill `buf` with cryptographic randomness via purecrypto's OsRng. On native
/// this is the OS CSPRNG; on wasm32 it routes to the host-supplied
/// `purecrypto.random_get` import (wired to crypto.getRandomValues in the web
/// build). `fill_bytes` is infallible (it traps if the host can't supply
/// entropy), so this never returns Err — the Result is kept for call-site
/// symmetry.
fn fill_random(buf: &mut [u8]) -> R<()> {
    let mut rng = OsRng;
    rng.fill_bytes(buf);
    Ok(())
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_dec(s: &str) -> R<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("bad base64: {e}"))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn from_hex(s: &str) -> R<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err("hex string has odd length".into());
    }
    // Only ASCII hex digits: this also keeps the two-byte slices below on
    // char boundaries (a multi-byte character would make the slice panic).
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad hex: non-hexadecimal character".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("bad hex: {e}")))
        .collect()
}

fn hex_32(s: &str) -> R<[u8; 32]> {
    from_hex(s)?.try_into().map_err(|_| "expected 32-byte hex".to_string())
}

fn bs58_32(s: &str) -> R<[u8; 32]> {
    bs58::decode(s)
        .into_vec()
        .map_err(|e| format!("bad base58: {e}"))?
        .try_into()
        .map_err(|_| "expected 32-byte base58 value".to_string())
}

fn dec_u256(s: &str) -> R<outscript::U256> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(outscript::U256::ZERO);
    }
    s.parse::<outscript::U256>().map_err(|e| format!("bad decimal integer {s:?}: {e}"))
}

// ── Mnemonic ────────────────────────────────────────────────────────────────

/// Generate a fresh BIP-39 mnemonic (`words` = 12, 15, 18, 21 or 24).
pub fn generate_mnemonic(words: u32) -> R<String> {
    // BIP-39: 32 bits of entropy per 3 words (12 → 128 bits … 24 → 256).
    let entropy_len = match words {
        12 | 15 | 18 | 21 | 24 => words as usize * 4 / 3,
        _ => return Err("words must be 12, 15, 18, 21 or 24".into()),
    };
    let mut ent = Zeroizing::new(vec![0u8; entropy_len]);
    fill_random(&mut ent)?;
    bip39::entropy_to_mnemonic(&ent).map_err(|e| e.to_string())
}

/// Whether `mnemonic` is a valid BIP-39 phrase (checksum included).
pub fn validate_mnemonic(mnemonic: &str) -> bool {
    bip39::mnemonic_to_entropy(mnemonic).is_ok()
}

// ── Addresses ─────────────────────────────────────────────────────────────--

/// The three chain addresses for a mnemonic.
#[derive(serde::Serialize)]
pub struct Addresses {
    pub evm: String,
    pub bitcoin: String,
    pub solana: String,
}

/// The three chain addresses for `mnemonic` under `passphrase` (`""` = none).
pub fn derive_addresses(mnemonic: &str, passphrase: &str) -> R<Addresses> {
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(mnemonic, passphrase));

    let evm_pub = hdderive::derive_pubkey_for_path(&seed[..], "secp256k1", EVM_PATH).map_err(|e| e.to_string())?;
    let evm = hdderive::evm_address(&evm_pub).map_err(|e| e.to_string())?;

    let btc_pub = hdderive::derive_pubkey_for_path(&seed[..], "secp256k1", BTC_PATH).map_err(|e| e.to_string())?;
    let pk = SecpPublicKey::from_sec1(&btc_pub).map_err(|e| format!("btc pubkey: {e:?}"))?;
    let bitcoin = Script::new(pk).address("p2wpkh", &["bitcoin"]).map_err(|e| format!("btc address: {e}"))?;

    let sol_pub = hdderive::derive_pubkey_for_path(&seed[..], "ed25519", SOL_PATH).map_err(|e| e.to_string())?;
    let solana = bs58::encode(&sol_pub).into_string();

    Ok(Addresses { evm, bitcoin, solana })
}

// ── Vault (password-encrypted localStorage blob) ────────────────────────────

/// Encrypt `plaintext` (typically the mnemonic) under `password`. Returns a
/// base64 string: `"LW" ‖ version ‖ salt(16) ‖ nonce(24) ‖ tag(16) ‖
/// ciphertext`, sealed with the current version ([`VAULT_VERSION`]:
/// Argon2id 64 MiB, t = 3 → 32-byte key → XChaCha20-Poly1305).
///
/// `password` is a NEW password, so it must pass
/// [`crate::password_policy`]; [`decrypt`] applies no policy, so a vault
/// encrypted under a password the policy now refuses still opens.
pub fn encrypt(plaintext: &str, password: &str) -> R<String> {
    crate::password_policy::enforce(password, &[])?;
    seal_vault(VAULT_VERSION, plaintext, password)
}

/// The 32-byte vault key for `version`.
fn vault_key(version: u8, password: &str, salt: &[u8]) -> R<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    match version {
        VAULT_V1_PBKDF2 => pbkdf2::<Sha256>(password.as_bytes(), salt, PBKDF2_ITERS, &mut *key),
        VAULT_V2_ARGON2ID => {
            use purecrypto::kdf::argon2::{argon2, Argon2Params, Argon2Type};
            let params = Argon2Params {
                t_cost: ARGON2_T,
                m_cost_kib: ARGON2_M_KIB,
                parallelism: 1,
                variant: Argon2Type::Argon2id,
                version: 0x13,
            };
            argon2(&params, password.as_bytes(), salt, &[], ARGON2_AD, &mut *key)
                .map_err(|e| format!("vault key derivation failed: {e:?}"))?;
        }
        _ => return Err("unrecognised vault format".into()),
    }
    Ok(key)
}

/// The AEAD associated data of a vault version: none for version 1 (as it
/// was written), the 3-byte header from version 2 on.
fn vault_aad(header: &[u8]) -> &[u8] {
    if header[2] == VAULT_V1_PBKDF2 { &[] } else { header }
}

/// Seal `plaintext` as a vault of `version`, without the password policy.
/// [`encrypt`] (after the policy) and [`upgrade`] (whose password already
/// opened the vault) use it; tests also build pre-policy / version-1 vaults
/// with it.
fn seal_vault(version: u8, plaintext: &str, password: &str) -> R<String> {
    let mut salt = [0u8; 16];
    fill_random(&mut salt)?;
    let mut nonce = [0u8; 24];
    fill_random(&mut nonce)?;

    let key = vault_key(version, password, &salt)?;
    let header = [VAULT_PREFIX[0], VAULT_PREFIX[1], version];

    let cipher = XChaCha20Poly1305::new(&key);
    let mut buf = Zeroizing::new(plaintext.as_bytes().to_vec());
    let tag = cipher.encrypt(&nonce, vault_aad(&header), &mut buf);

    let mut out = Vec::with_capacity(VAULT_HEADER + buf.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&buf);
    Ok(b64(&out))
}

/// The format version of a vault blob (`1` = PBKDF2, `2` = Argon2id), or an
/// error if it isn't one. Needs no password.
pub fn vault_version(blob_b64: &str) -> R<u8> {
    vault_bytes(blob_b64).map(|data| data[2] - b'0')
}

/// The decoded blob, once its header names a known version.
fn vault_bytes(blob_b64: &str) -> R<Vec<u8>> {
    let data = b64_dec(blob_b64)?;
    if data.len() < VAULT_HEADER
        || &data[..2] != VAULT_PREFIX
        || !matches!(data[2], VAULT_V1_PBKDF2 | VAULT_V2_ARGON2ID)
    {
        return Err("unrecognised vault format".into());
    }
    Ok(data)
}

/// Decrypt a vault produced by [`encrypt`] (any version). Errors (without
/// leaking which part failed) on a wrong password or tampering.
pub fn decrypt(blob_b64: &str, password: &str) -> R<String> {
    let data = vault_bytes(blob_b64)?;
    let header = &data[..3];
    let salt = &data[3..19];
    let nonce: [u8; 24] = data[19..43].try_into().unwrap();
    let tag: [u8; 16] = data[43..59].try_into().unwrap();
    let mut buf = Zeroizing::new(data[59..].to_vec());

    let key = vault_key(header[2], password, salt)?;
    let cipher = XChaCha20Poly1305::new(&key);
    cipher
        .decrypt(&nonce, vault_aad(header), &mut buf, &tag)
        .map_err(|_| "wrong password or corrupt vault".to_string())?;
    // The buffer moves into the String (no copy); if it isn't UTF-8 it's
    // wiped on the way out.
    String::from_utf8(std::mem::take(&mut *buf)).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        "decrypted data is not valid UTF-8".to_string()
    })
}

/// Re-seal an older vault with the current KDF. Returns `None` when
/// `blob_b64` is already [`VAULT_VERSION`], or the new blob, which holds the
/// same plaintext under the same password. Errors like [`decrypt`] on a
/// wrong password. The password policy is NOT applied: this password already
/// opens the vault, and refusing it would leave the vault on the weaker KDF.
///
/// The caller must keep the old blob until it has stored the new one and
/// decrypted it back (see `web/app.js`, `upgradeVault`).
pub fn upgrade(blob_b64: &str, password: &str) -> R<Option<String>> {
    if vault_version(blob_b64)? >= VAULT_VERSION - b'0' {
        return Ok(None);
    }
    let plain = Zeroizing::new(decrypt(blob_b64, password)?);
    seal_vault(VAULT_VERSION, &plain, password).map(Some)
}

// ── Signing ─────────────────────────────────────────────────────────────────

fn secp_key(seed: &[u8], path: &str) -> R<SecpPrivateKey> {
    let priv_bytes = Zeroizing::new(
        hdderive::derive_privkey_from_seed(seed, "secp256k1", path).map_err(|e| e.to_string())?,
    );
    SecpPrivateKey::from_bytes(&priv_bytes).map_err(|e| format!("bad secp key: {e:?}"))
}

/// EIP-191 `personal_sign`: sign `message` with the EVM key, returning the
/// 0x-prefixed 65-byte `R ‖ S ‖ V` (V ∈ {27,28}) signature ecrecover expects.
pub fn sign_evm_personal(mnemonic: &str, passphrase: &str, message: &str) -> R<String> {
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(mnemonic, passphrase));
    let key = secp_key(&seed[..], EVM_PATH)?;
    let mut full = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    full.extend_from_slice(message.as_bytes());
    let digest = keccak256(&full);
    let (r, s, recid) = key.sign_recoverable(&digest);
    let mut sig = Vec::with_capacity(65);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&s);
    sig.push(27 + recid);
    Ok(format!("0x{}", to_hex(&sig)))
}

#[derive(Deserialize)]
struct EvmTxJson {
    #[serde(rename = "chainId")]
    chain_id: u64,
    nonce: u64,
    gas: u64,
    to: String,
    value: String,
    #[serde(default)]
    data: String,
    #[serde(rename = "maxFeePerGas", default)]
    max_fee: Option<String>,
    #[serde(rename = "maxPriorityFeePerGas", default)]
    max_priority: Option<String>,
    #[serde(rename = "gasPrice", default)]
    gas_price: Option<String>,
}

/// Sign an EVM transfer/transaction. `tx_json` carries decimal-wei amounts and
/// 0x-hex calldata; EIP-1559 when `maxFeePerGas` is present, else legacy.
/// Returns the 0x-hex raw signed transaction ready for `eth_sendRawTransaction`.
pub fn sign_evm_tx(mnemonic: &str, passphrase: &str, tx_json: &str) -> R<String> {
    let p: EvmTxJson = serde_json::from_str(tx_json).map_err(|e| format!("bad EVM tx json: {e}"))?;
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(mnemonic, passphrase));
    let key = secp_key(&seed[..], EVM_PATH)?;

    let eip1559 = p.max_fee.is_some();
    let fee = |s: Option<&str>| -> R<String> { Ok(dec_u256(s.unwrap_or("0"))?.to_string()) };
    let req = crate::evm::EvmTxRequest {
        nonce: p.nonce,
        gas: p.gas,
        max_fee: fee(p.max_fee.as_deref().or(p.gas_price.as_deref()))?,
        max_priority: if eip1559 { fee(p.max_priority.as_deref())? } else { "0".into() },
        to: p.to,
        value: dec_u256(&p.value)?.to_string(),
        data: if p.data.is_empty() { Vec::new() } else { from_hex(&p.data)? },
        chain_id: p.chain_id,
        eip1559,
    };
    // The shared builder every EVM signer uses: it refuses a zero chain id
    // and a recipient with a bad EIP-55 checksum.
    let mut tx = crate::evm::build_unsigned(&req).map_err(|e| match e {
        crate::Error::Env(m) => m,
        e => e.to_string(),
    })?;
    tx.sign(&key).map_err(|e| e.to_string())?;
    Ok(format!("0x{}", to_hex(&tx.to_bytes().map_err(|e| e.to_string())?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)] // a `mint` here must not sign a plain SOL transfer
struct SolTxJson {
    to: String,
    lamports: u64,
    #[serde(rename = "recentBlockhash")]
    blockhash: String,
}

/// Sign a native SOL transfer. Returns the base58-encoded signed transaction
/// for `sendTransaction` (base58 encoding).
pub fn sign_solana_transfer(mnemonic: &str, passphrase: &str, tx_json: &str) -> R<String> {
    let p: SolTxJson = serde_json::from_str(tx_json).map_err(|e| format!("bad Solana tx json: {e}"))?;
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(mnemonic, passphrase));
    let priv_bytes = Zeroizing::new(
        hdderive::derive_privkey_from_seed(&seed[..], "ed25519", SOL_PATH).map_err(|e| e.to_string())?,
    );
    let key = Ed25519PrivateKey::from_bytes(*priv_bytes);

    let from = key.public_key().to_bytes();
    let to = bs58_32(&p.to)?;
    let blockhash = bs58_32(&p.blockhash)?;

    let msg = solana::build_transfer_message(&from, &to, p.lamports, &blockhash);
    let sig = key.sign(&msg).to_bytes();
    let raw = solana::assemble_tx(&msg, &sig);
    Ok(bs58::encode(&raw).into_string())
}

#[derive(Deserialize)]
struct BtcUtxo {
    txid: String,
    vout: u32,
    value: u64,
}

#[derive(Deserialize)]
struct BtcTxJson {
    utxos: Vec<BtcUtxo>,
    to: String,
    #[serde(rename = "amountSats")]
    amount: u64,
    #[serde(rename = "feeSats")]
    fee: u64,
    #[serde(rename = "changeAddress")]
    change: String,
}

/// Sign a P2WPKH Bitcoin transaction spending the provided UTXOs (all belonging
/// to the wallet's single key) to `to`, with change back to `changeAddress`.
/// Returns the raw signed tx as hex for broadcast.
pub fn sign_bitcoin_tx(mnemonic: &str, passphrase: &str, tx_json: &str) -> R<String> {
    let p: BtcTxJson = serde_json::from_str(tx_json).map_err(|e| format!("bad Bitcoin tx json: {e}"))?;
    if p.utxos.is_empty() {
        return Err("no UTXOs provided".into());
    }
    // Both addresses must be Bitcoin mainnet ones, checked before any key is
    // derived: `BtcTx::add_output` alone takes any network's address (a
    // testnet `tb1…`, a Litecoin `ltc1…` with the same program) and would pay
    // it. The change address is checked even when no change output is made.
    for (what, address) in [("to", &p.to), ("changeAddress", &p.change)] {
        if !crate::bitcoin::is_address_of(BTC_CHAIN_ID, address) {
            return Err(format!("{what}: {address:?} is not a Bitcoin mainnet address"));
        }
    }
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(mnemonic, passphrase));
    let key = secp_key(&seed[..], BTC_PATH)?;

    // Every UTXO is the wallet's own P2WPKH output, so the prev scriptPubKey
    // (OP_0 ‖ hash160(pubkey)) — needed for the segwit sighash — is the same for
    // all inputs and derivable from our own key. mempool.space's /utxo endpoint
    // doesn't return it, so we reconstruct it rather than require it as input.
    let btc_pub = hdderive::derive_pubkey_for_path(&seed[..], "secp256k1", BTC_PATH).map_err(|e| e.to_string())?;
    let mut script_pubkey = Vec::with_capacity(22);
    script_pubkey.push(0x00); // OP_0 (witness v0)
    script_pubkey.push(0x14); // push 20 bytes
    script_pubkey.extend_from_slice(&outscript::hash::hash160(&btc_pub));

    let total: u64 = p.utxos.iter().map(|u| u.value).sum();
    let spend = p.amount.checked_add(p.fee).ok_or("amount+fee overflow")?;
    if total < spend {
        return Err(format!("insufficient funds: have {total} sats, need {spend}"));
    }

    let mut tx = BtcTx { version: 2, locktime: 0, ..BtcTx::default() };
    for u in &p.utxos {
        tx.inputs.push(BtcTxInput {
            txid: hex_32(&u.txid)?,
            vout: u.vout,
            script: Vec::new(),
            sequence: 0xffff_ffff,
            witnesses: Vec::new(),
        });
    }
    crate::bitcoin::add_chain_output(&mut tx, BTC_CHAIN_ID, &p.to, p.amount).map_err(|e| e.to_string())?;
    let change = total - spend;
    if change > crate::bitcoin::change_floor(BTC_CHAIN_ID) {
        crate::bitcoin::add_chain_output(&mut tx, BTC_CHAIN_ID, &p.change, change).map_err(|e| e.to_string())?;
    }

    // One key signs every input; each carries the same reconstructed scriptPubKey.
    let signs: Vec<BtcTxSign> = p
        .utxos
        .iter()
        .map(|u| BtcTxSign::new(&key, "p2wpkh").amount(u.value).prev_script(script_pubkey.clone()))
        .collect();
    tx.sign(&signs).map_err(|e| e.to_string())?;
    Ok(to_hex(&tx.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Canonical all-zero-entropy mnemonic.
    const M: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn mnemonic_generate_validate_roundtrip() {
        let m12 = generate_mnemonic(12).unwrap();
        assert_eq!(m12.split_whitespace().count(), 12);
        assert!(validate_mnemonic(&m12));
        let m24 = generate_mnemonic(24).unwrap();
        assert_eq!(m24.split_whitespace().count(), 24);
        assert!(validate_mnemonic(&m24));
        assert!(!validate_mnemonic("not a real mnemonic phrase at all here nope"));
        for n in [15, 18, 21] {
            let m = generate_mnemonic(n).unwrap();
            assert_eq!(m.split_whitespace().count(), n as usize);
            assert!(validate_mnemonic(&m));
        }
        for n in [0, 11, 13, 25, 27] {
            assert!(generate_mnemonic(n).is_err(), "{n}");
        }
    }

    #[test]
    fn addresses_match_known_vectors() {
        let a = derive_addresses(M, "").unwrap();
        // Standard BIP-44 m/44'/60'/0'/0/0 address for this mnemonic (MetaMask vector).
        assert_eq!(a.evm, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
        // P2WPKH m/84'/0'/0'/0/0 (BIP-84 test vector).
        assert_eq!(a.bitcoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        // Solana address is a base58 ed25519 pubkey (44 chars typical).
        assert!(a.solana.len() >= 32 && a.solana.len() <= 44);
    }

    // The BIP-39 passphrase is part of the seed, so it yields a wholly different
    // wallet — and derivation and signing must agree on it, or the web wallet
    // would show one address and sign with another's key.
    // Audit KC-11: hex input is untrusted (it comes from the page); a
    // multi-byte character must be an error, never a slicing panic.
    #[test]
    fn from_hex_rejects_non_hex_without_panicking() {
        assert_eq!(from_hex("0x00ff").unwrap(), vec![0x00, 0xff]);
        assert_eq!(from_hex("ABcd").unwrap(), vec![0xab, 0xcd]);
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
        // "é" is two bytes: even byte length, but not sliceable per byte pair.
        for bad in ["aé1", "é", "0xé0é", "€0", "zz", "+1", "0x1", " 0"] {
            assert!(from_hex(bad).is_err(), "{bad:?}");
        }
        assert!(hex_32("é".repeat(32).as_str()).is_err());
    }

    #[test]
    fn passphrase_derives_a_different_wallet_and_signs_for_it() {
        let plain = derive_addresses(M, "").unwrap();
        let hidden = derive_addresses(M, "TREZOR").unwrap();
        assert_ne!(plain.evm, hidden.evm);
        assert_ne!(plain.bitcoin, hidden.bitcoin);
        assert_ne!(plain.solana, hidden.solana);
        // An empty passphrase is exactly "no passphrase".
        assert_eq!(derive_addresses(M, "").unwrap().evm, plain.evm);

        let sig = sign_evm_personal(M, "TREZOR", "hello world").unwrap();
        let recovered = crate::evm::personal_ec_recover(b"hello world", &from_hex(&sig).unwrap()).unwrap();
        assert_eq!(recovered, hidden.evm);
    }

    #[test]
    fn vault_roundtrip_and_wrong_password() {
        let blob = encrypt(M, "correct horse battery staple").unwrap();
        assert_ne!(blob, M);
        assert_eq!(decrypt(&blob, "correct horse battery staple").unwrap(), M);
        assert!(decrypt(&blob, "wrong password").is_err());
        // Two encryptions differ (random salt+nonce).
        let pw = "another long passphrase";
        assert_ne!(encrypt(M, pw).unwrap(), encrypt(M, pw).unwrap());
    }

    /// A vault written by the PBKDF2-only code (web/pkg built 2026-12-05,
    /// `encrypt_blob(M, "correct horse battery staple")`), byte for byte.
    const LEGACY_V1_BLOB: &str = "TFcxZkMZzopLjpJ9zRIxet7o0jMPJi9thL1NW1mhqCzUcT1zA49QjlDN9qtfvGRiKEZgSI9S5vxhPGH2MExwAIbbyxqfEI/moHFJWqnz4ewNoslCKJlEHav2qcxDTa+/bwziExMBOfEp3LnV6V8AYGL6E9rSeJ2WuUH2fDyMhWJmndBqT6IlKfcscVZBWBxSE1hmZZLp2Pk=";

    #[test]
    fn legacy_pbkdf2_vault_still_opens_and_upgrades() {
        let pw = "correct horse battery staple";
        assert_eq!(vault_version(LEGACY_V1_BLOB).unwrap(), 1);
        assert_eq!(decrypt(LEGACY_V1_BLOB, pw).unwrap(), M);
        assert!(decrypt(LEGACY_V1_BLOB, "correct horse battery stapler").is_err());

        // Upgrade: same plaintext, same password, now version 2.
        assert!(upgrade(LEGACY_V1_BLOB, "wrong password").is_err());
        let new = upgrade(LEGACY_V1_BLOB, pw).unwrap().expect("a v1 vault is upgraded");
        assert_eq!(vault_version(&new).unwrap(), 2);
        assert_eq!(&b64_dec(&new).unwrap()[..3], b"LW2");
        assert_eq!(decrypt(&new, pw).unwrap(), M);
        assert!(decrypt(&new, "wrong password").is_err());
        // Already current: nothing to do.
        assert_eq!(upgrade(&new, pw).unwrap(), None);
        // The upgrade keeps a password the policy now refuses (it already
        // opens the vault); encrypt() would refuse it.
        let weak_old = seal_vault(VAULT_V1_PBKDF2, M, "12345678").unwrap();
        let weak_new = upgrade(&weak_old, "12345678").unwrap().unwrap();
        assert_eq!(decrypt(&weak_new, "12345678").unwrap(), M);
    }

    #[test]
    fn new_vaults_are_argon2id_v2() {
        let pw = "correct horse battery staple";
        let blob = encrypt(M, pw).unwrap();
        let raw = b64_dec(&blob).unwrap();
        assert_eq!(&raw[..3], b"LW2", "the version byte");
        assert_eq!(vault_version(&blob).unwrap(), 2);
        assert_eq!(raw.len(), VAULT_HEADER + M.len());
        assert_eq!(decrypt(&blob, pw).unwrap(), M);
        assert!(decrypt(&blob, "Correct horse battery staple").is_err());

        // The version byte is authenticated: relabelling a v2 blob as v1 (or
        // anything else) doesn't open it.
        for v in [b'1', b'3', b'0'] {
            let mut forged = raw.clone();
            forged[2] = v;
            assert!(decrypt(&b64(&forged), pw).is_err(), "version {v}");
        }
        // Unknown / truncated blobs are refused before any KDF runs.
        assert!(vault_version(&b64(b"LW9aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).is_err());
        assert!(vault_version(&b64(&raw[..VAULT_HEADER - 1])).is_err());
        assert!(vault_version("not base64!").is_err());

        // The key really is Argon2id 64 MiB / t=3 with the vault's AD: a
        // blob sealed with that key by hand opens.
        let (salt, nonce) = ([7u8; 16], [9u8; 24]);
        let mut key = [0u8; 32];
        {
            use purecrypto::kdf::argon2::{argon2, Argon2Params, Argon2Type};
            let p = Argon2Params { t_cost: 3, m_cost_kib: 65536, parallelism: 1, variant: Argon2Type::Argon2id, version: 0x13 };
            argon2(&p, pw.as_bytes(), &salt, &[], b"libwallet web vault v2", &mut key).unwrap();
        }
        let mut buf = M.as_bytes().to_vec();
        let tag = XChaCha20Poly1305::new(&key).encrypt(&nonce, b"LW2", &mut buf);
        let hand = [&b"LW2"[..], &salt, &nonce, &tag, &buf].concat();
        assert_eq!(decrypt(&b64(&hand), pw).unwrap(), M);
    }

    #[test]
    fn vault_password_policy_applies_to_new_vaults_only() {
        for weak in ["pw", "password", "12345678", "qwertyui", "Password1!"] {
            let err = encrypt(M, weak).unwrap_err();
            assert!(err.contains("password policy"), "{weak}: {err}");
            if weak.len() >= 8 && weak != "password" {
                assert!(!err.contains(weak), "the refusal never echoes the password");
            }
        }
        // A vault sealed before the policy under a now-refused password
        // still opens with it.
        let old = seal_vault(VAULT_VERSION, M, "12345678").unwrap();
        assert_eq!(decrypt(&old, "12345678").unwrap(), M);
        assert!(decrypt(&old, "123456789").is_err());
    }

    #[test]
    fn evm_personal_sign_recovers_to_address() {
        let a = derive_addresses(M, "").unwrap();
        let sig = sign_evm_personal(M, "", "hello world").unwrap();
        let sig_bytes = from_hex(&sig).unwrap();
        let recovered = crate::evm::personal_ec_recover(b"hello world", &sig_bytes).unwrap();
        assert_eq!(recovered, a.evm);
    }

    #[test]
    fn evm_tx_recovers_to_sender() {
        let a = derive_addresses(M, "").unwrap();
        let tx = r#"{"chainId":1,"nonce":0,"maxFeePerGas":"30000000000","maxPriorityFeePerGas":"1000000000","gas":21000,"to":"0x0000000000000000000000000000000000000001","value":"1000000000000000","data":"0x"}"#;
        let raw = sign_evm_tx(M, "", tx).unwrap();
        let raw_bytes = from_hex(&raw).unwrap();
        let sender = crate::evm::recover_sender(&raw_bytes).unwrap();
        assert_eq!(sender, a.evm);
    }

    /// The web wallet's signer applies the same EIP-55 rule as every other
    /// EVM signer, and refuses a zero chain id.
    #[test]
    fn evm_tx_checks_recipient_checksum_and_chain_id() {
        let tx = |to: &str, chain: u64| format!(r#"{{"chainId":{chain},"nonce":0,"maxFeePerGas":"30000000000","maxPriorityFeePerGas":"1000000000","gas":21000,"to":"{to}","value":"1","data":"0x"}}"#);
        let good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        sign_evm_tx(M, "", &tx(good, 1)).unwrap();
        sign_evm_tx(M, "", &tx(&good.to_lowercase(), 1)).unwrap();
        let err = sign_evm_tx(M, "", &tx("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", 1)).unwrap_err();
        assert!(err.contains("bad EIP-55 checksum"), "{err}");
        let err = sign_evm_tx(M, "", &tx(good, 0)).unwrap_err();
        assert!(err.contains("chain id"), "{err}");
    }

    #[test]
    fn solana_transfer_signs_and_verifies() {
        let tx = r#"{"to":"11111111111111111111111111111112","lamports":1000000,"recentBlockhash":"11111111111111111111111111111111"}"#;
        let signed = sign_solana_transfer(M, "", tx).unwrap();
        let raw = bs58::decode(&signed).into_vec().unwrap();
        // shortvec(1) + 64-byte sig + message; verify the sig over the message.
        let msg = crate::solana::tx_message(&raw).expect("message");
        let seed = bip39::mnemonic_to_seed(M, "");
        let pk = hdderive::derive_pubkey_for_path(&seed, "ed25519", SOL_PATH).unwrap();
        let pk32: [u8; 32] = pk.try_into().unwrap();
        let sig64: [u8; 64] = raw[1..65].try_into().unwrap();
        assert!(crate::tss::ed25519_verify(&pk32, msg, &sig64));
    }

    #[test]
    fn bitcoin_tx_signs() {
        // One 100k-sat P2WPKH utxo on the wallet's own address, send 40k, fee 1k.
        let a = derive_addresses(M, "").unwrap();
        let tx = format!(
            r#"{{"utxos":[{{"txid":"{}","vout":0,"value":100000}}],"to":"{}","amountSats":40000,"feeSats":1000,"changeAddress":"{}"}}"#,
            "0".repeat(64),
            a.bitcoin,
            a.bitcoin
        );
        let hex = sign_bitcoin_tx(M, "", &tx).unwrap();
        assert!(!hex.is_empty());
        // Version 2, little-endian, is the first 4 bytes.
        assert!(hex.starts_with("02000000"));
    }

    /// The change floor on Bitcoin, pinned byte for byte: a change of 546
    /// satoshi is left to the fee (one output), 547 is made an output. These
    /// are the transactions the signer produced when the floor was a constant
    /// 546, so moving to `bitcoin::change_floor` changed nothing on Bitcoin.
    #[test]
    fn bitcoin_change_floor_vector() {
        let a = derive_addresses(M, "").unwrap();
        let sign = |amount: u64| {
            let tx = format!(
                r#"{{"utxos":[{{"txid":"{}","vout":1,"value":100000}}],"to":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","amountSats":{amount},"feeSats":1000,"changeAddress":"{}"}}"#,
                "11".repeat(32),
                a.bitcoin
            );
            sign_bitcoin_tx(M, "", &tx).unwrap()
        };
        let dropped = sign(100_000 - 1_000 - 546);
        let kept = sign(100_000 - 1_000 - 547);
        // One output (98454 to the recipient); the 546 is in the fee.
        assert_eq!(dropped, "0200000000010111111111111111111111111111111111111111111111111111111111111111110100000000ffffffff019680010000000000160014751e76e8199196d454941c45d1b3a323f1433bd602483045022100a67096c66494115d48af077f874c233f9d599973dbb36204e48b36b50ce974700220533ab878dd419f8c9f53b85f8ffdecb1e1a4d4b7c665c051b0fc38a44db1b49301210330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c00000000");
        // Two outputs: 98453 to the recipient, 547 (0x0223) of change.
        assert_eq!(kept, "0200000000010111111111111111111111111111111111111111111111111111111111111111110100000000ffffffff029580010000000000160014751e76e8199196d454941c45d1b3a323f1433bd62302000000000000160014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e20247304402205bcf273510804fc5efab8afb4b7459b41cb55c458d10810543cbf05590b47f1f02207c2ddda461033711baffc8f0a7a28d63b56296587603ecd3ed5f8c86c8a43b2d01210330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c00000000");
    }

    /// The recipient and the change address must be Bitcoin mainnet
    /// addresses: another network's (testnet, Litecoin, Bitcoin Cash, the
    /// same key's), a malformed one or an empty one is refused, whether or not
    /// a change output would be made.
    #[test]
    fn bitcoin_tx_refuses_other_networks_addresses() {
        let a = derive_addresses(M, "").unwrap();
        let pk = hdderive::derive_pubkey_for_path(&bip39::mnemonic_to_seed(M, ""), "secp256k1", BTC_PATH).unwrap();
        let pk: [u8; 33] = pk.as_slice().try_into().unwrap();
        let on = |script: &str, net: &str| crate::bitcoin::address_for(&pk, script, net).unwrap();
        let sign = |to: &str, change: &str, amount: u64| {
            let tx = serde_json::json!({ "utxos": [{ "txid": "11".repeat(32), "vout": 1, "value": 100_000 }], "to": to, "amountSats": amount, "feeSats": 1000, "changeAddress": change });
            sign_bitcoin_tx(M, "", &tx.to_string())
        };
        assert!(sign(&a.bitcoin, &a.bitcoin, 40_000).is_ok());
        let bad = [
            on("p2wpkh", "bitcoin-testnet"),
            on("p2pkh", "bitcoin-testnet"),
            on("p2wpkh", "litecoin"),
            on("p2pkh", "litecoin"),
            on("p2pkh", "dogecoin"),
            on("p2pkh", "bitcoincash"),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5".to_owned(), // bad checksum
            "not an address".to_owned(),
            String::new(),
        ];
        for addr in &bad {
            let e = sign(addr, &a.bitcoin, 40_000).unwrap_err();
            assert!(e.starts_with("to:"), "{addr}: {e}");
            let e = sign(&a.bitcoin, addr, 40_000).unwrap_err();
            assert!(e.starts_with("changeAddress:"), "{addr}: {e}");
            // No change output (all but the fee is sent): still refused.
            assert!(sign(&a.bitcoin, addr, 99_000).is_err(), "{addr}");
        }
        // Every mainnet script type is taken.
        for script in ["p2pkh", "p2sh:p2wpkh", "p2wpkh", "p2tr"] {
            assert!(sign(&on(script, "bitcoin"), &a.bitcoin, 40_000).is_ok(), "{script}");
        }
    }
}
