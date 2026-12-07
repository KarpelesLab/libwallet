//! Monero for wallets that hold their seed: imported BIP-39 phrases that have
//! not been promoted to MPC. The threshold committees sign ECDSA and EdDSA,
//! not Monero's key images and CLSAG ring signatures, so an MPC wallet has no
//! Monero account.
//!
//! # Keys
//!
//! There is no single standard for Monero keys from a BIP-39 seed; the two
//! hardware wallets each have theirs, and an account follows one of them, so
//! the same phrase opens the same Monero wallet there:
//!
//! - **Ledger** (the default), `m/44'/128'/<account>'/0/0`: the secp256k1
//!   BIP-32 key at that path, hashed (Keccak-256) into a Monero seed;
//! - **Trezor**, `m/44'/128'/<account>'`: the SLIP-10 ed25519 key at that
//!   path, taken as the Monero seed.
//!
//! In both the spend key is the seed reduced modulo the group order and the
//! view key the reduced hash of the spend key, as for a 25-word seed. The
//! account's path says which one it is.
//!
//! # Signing
//!
//! Spending goes through the reference wallet's cold signing
//! (`monero-wallet-cli`, Feather, the wallet RPC), all offline: a view-only
//! wallet made from the account's view key follows the chain, and exchanges
//! files with this one, each encrypted with a key derived from the view key:
//!
//! 1. its output export (`export_outputs all`) comes in, and the key images
//!    of those outputs go back ([`key_images`]), so it can tell what is spent;
//! 2. its unsigned transaction set (`transfer`, `unsigned_monero_tx`) comes
//!    in, is shown to the user ([`describe_transfer`]) and signed
//!    ([`sign_transfer`]); the signed set goes back for it to broadcast
//!    (`submit_transfer`).
//!
//! Nothing in those files is trusted: outscript checks every key derived from
//! them against the public key it is for, and only signs a transaction whose
//! change comes back to this account.

use outscript::monero::{
    AccountKeys, Network, OutputExport, TxConstructionData, TxDestination, UnsignedTxSet, WalletCipher,
};

use crate::{Error, Result};

/// Monero's SLIP-44 coin type.
const COIN_TYPE: u32 = 128;

/// Which hardware wallet's keys an account has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// Ledger: secp256k1 BIP-32 at `m/44'/128'/<a>'/0/0`, then Keccak-256.
    Ledger,
    /// Trezor: SLIP-10 ed25519 at `m/44'/128'/<a>'`.
    Trezor,
}

impl Derivation {
    /// `ledger` or `trezor`.
    pub fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "" | "ledger" => Ok(Derivation::Ledger),
            "trezor" => Ok(Derivation::Trezor),
            other => Err(Error::Env(format!("unknown Monero derivation {other:?} (ledger or trezor)"))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Derivation::Ledger => "ledger",
            Derivation::Trezor => "trezor",
        }
    }

    /// The path of account `index`.
    pub fn path(self, index: u32) -> String {
        match self {
            Derivation::Ledger => format!("m/44'/{COIN_TYPE}'/{index}'/0/0"),
            Derivation::Trezor => format!("m/44'/{COIN_TYPE}'/{index}'"),
        }
    }
}

/// The derivation and account index a Monero account's path names, which
/// must be exactly one of the two shapes of [`Derivation::path`].
pub fn parse_path(path: &str) -> Result<(Derivation, u32)> {
    let bad = || Error::Env(format!("not a Monero account path: {path:?}"));
    let steps = crate::hdderive::parse_bip32_path(path).map_err(|_| bad())?;
    const H: u32 = 0x8000_0000;
    let (derivation, account) = match steps.as_slice() {
        [p, c, a, 0, 0] => (Derivation::Ledger, (p, c, a)),
        [p, c, a] => (Derivation::Trezor, (p, c, a)),
        _ => return Err(bad()),
    };
    let (purpose, coin, account) = account;
    if *purpose != (44 | H) || *coin != (COIN_TYPE | H) || *account & H == 0 {
        return Err(bad());
    }
    // The canonical spelling only, so one account has one path.
    if derivation.path(*account & !H) != path {
        return Err(bad());
    }
    Ok((derivation, *account & !H))
}

/// The keys of the Monero account at `path` (see [`parse_path`]) of a BIP-39
/// `seed`.
pub fn account_keys(seed: &[u8], path: &str) -> Result<AccountKeys> {
    let (derivation, _) = parse_path(path)?;
    let derive = |curve| {
        crate::hdderive::derive_privkey_from_seed(seed, curve, path)
            .map(purecrypto::zeroize::Zeroizing::new)
            .map_err(|e| Error::Env(e.to_string()))
    };
    let monero_seed = match derivation {
        Derivation::Ledger => purecrypto::zeroize::Zeroizing::new(outscript::cryptonote::cn_fast_hash(&derive("secp256k1")?[..])),
        Derivation::Trezor => derive("ed25519")?,
    };
    AccountKeys::from_seed(&monero_seed).map_err(merr)
}

/// The main-network address of an account's public spend and view keys.
pub fn address(spend_public: &[u8; 32], view_public: &[u8; 32]) -> String {
    outscript::monero::Address::standard(Network::Mainnet, *spend_public, *view_public).to_string()
}

pub(crate) fn merr(e: outscript::monero::Error) -> Error {
    Error::Env(format!("monero: {e}"))
}

/// Fill `buf` from the system's secure random source.
fn rng(buf: &mut [u8]) {
    use purecrypto::rng::RngCore;
    purecrypto::rng::OsRng.fill_bytes(buf);
}

/// The cipher of the files the account's view-only wallet exchanges.
fn cipher(keys: &AccountKeys) -> Result<WalletCipher> {
    WalletCipher::new(keys.view_secret()).map_err(merr)
}

/// A file as the host hands it over: hexadecimal (as the wallet RPC writes
/// them) or base64 (the raw file).
pub fn decode_file(text: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let text = text.trim();
    if !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok((0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or(0)).collect());
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Error::Env("a Monero file is hex or base64".into()))
}

/// A file handed back: its hexadecimal (for the wallet RPC) and base64 (to
/// save as the file itself) spellings.
pub fn encode_file(file: &[u8]) -> serde_json::Value {
    use base64::Engine;
    serde_json::json!({
        "Hex": file.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "Base64": base64::engine::general_purpose::STANDARD.encode(file),
    })
}

/// Answer an output export (`export_outputs`) of the account's view-only
/// wallet with the signed key images of its outputs (the file
/// `import_key_images` reads). Returns the file and the number of outputs.
pub fn key_images(keys: &AccountKeys, outputs_file: &[u8]) -> Result<(Vec<u8>, usize)> {
    let cipher = cipher(keys)?;
    let export = OutputExport::from_file(&cipher, outputs_file).map_err(merr)?;
    own_export(keys, &export)?;
    let images = export.key_images(keys, &mut rng).map_err(merr)?;
    let file = images.to_file(&cipher, &mut rng).map_err(merr)?;
    Ok((file, export.outputs.len()))
}

/// Refuse an output export made for another account.
fn own_export(keys: &AccountKeys, export: &OutputExport) -> Result<()> {
    if export.spend_public != *keys.spend_public() || export.view_public != keys.view_public() {
        return Err(Error::Env("this output export is another account's".into()));
    }
    Ok(())
}

/// One output of a transaction to sign, as shown to the user.
fn destination_json(d: &TxDestination, own: &str) -> serde_json::Value {
    let address = d.address(Network::Mainnet).to_string();
    serde_json::json!({
        "Address": address,
        "Amount": d.amount.to_string(),
        "Change": address == own,
    })
}

/// What one transaction of a set does: every output it makes (the change
/// marked), the fee and the number of inputs.
fn transaction_json(tx: &TxConstructionData, own: &str) -> Result<serde_json::Value> {
    let fee = tx.fee().ok_or_else(|| Error::Env("a transaction of the set spends more than its inputs hold".into()))?;
    let outputs: Vec<serde_json::Value> = tx.splitted_destinations.iter().map(|d| destination_json(d, own)).collect();
    let sent = tx
        .splitted_destinations
        .iter()
        .filter(|d| d.address(Network::Mainnet).to_string() != own)
        .try_fold(0u64, |sum, d| sum.checked_add(d.amount))
        .ok_or_else(|| Error::Env("output total overflows".into()))?;
    Ok(serde_json::json!({
        "Outputs": outputs,
        "Amount": sent.to_string(),
        "Fee": fee.to_string(),
        "Inputs": tx.sources.len(),
        "RingSize": tx.sources.first().map_or(0, |s| s.outputs.len()),
    }))
}

/// Read an unsigned transaction set (`unsigned_monero_tx`) of the account's
/// view-only wallet, for the user to check before it is signed. Amounts are
/// in piconero, as decimal strings.
pub fn describe_transfer(keys: &AccountKeys, unsigned_file: &[u8]) -> Result<serde_json::Value> {
    let set = UnsignedTxSet::from_file(&cipher(keys)?, unsigned_file).map_err(merr)?;
    if set.transactions.is_empty() {
        return Err(Error::Env("the transaction set is empty".into()));
    }
    let own = keys.address(Network::Mainnet).to_string();
    let transactions = set.transactions.iter().map(|tx| transaction_json(tx, &own)).collect::<Result<Vec<_>>>()?;
    Ok(serde_json::json!({ "Account": own, "Transactions": transactions }))
}

/// Sign an unsigned transaction set of the account's view-only wallet,
/// returning the signed set (`signed_monero_tx`, for `submit_transfer`) and
/// what was signed. `outputs_file`, the wallet's full output export
/// (`export_outputs all`), is needed when the set doesn't describe every
/// output up to the last one it spends — that is, once key images have been
/// imported.
pub fn sign_transfer(keys: &AccountKeys, unsigned_file: &[u8], outputs_file: Option<&[u8]>) -> Result<(Vec<u8>, serde_json::Value)> {
    let cipher = cipher(keys)?;
    let set = UnsignedTxSet::from_file(&cipher, unsigned_file).map_err(merr)?;
    if set.transactions.is_empty() {
        return Err(Error::Env("the transaction set is empty".into()));
    }
    let known = match outputs_file {
        Some(file) => {
            let export = OutputExport::from_file(&cipher, file).map_err(merr)?;
            own_export(keys, &export)?;
            if export.offset != 0 {
                return Err(Error::Env("the output export must list every output (export_outputs all)".into()));
            }
            export.outputs
        }
        None => Vec::new(),
    };
    let signed = set.sign(keys, &known, &mut rng).map_err(|e| match e {
        outscript::monero::Error::MissingOutputs => {
            Error::Env("the wallet's outputs are needed to sign this set: pass its full output export (export_outputs all)".into())
        }
        e => merr(e),
    })?;
    let own = keys.address(Network::Mainnet).to_string();
    let transactions = signed
        .transactions
        .iter()
        .map(|p| {
            let mut tx = transaction_json(&p.construction_data, &own)?;
            tx["Fee"] = serde_json::json!(p.fee.to_string());
            tx["TxId"] = serde_json::json!(p.transaction.hash().iter().map(|b| format!("{b:02x}")).collect::<String>());
            Ok(tx)
        })
        .collect::<Result<Vec<_>>>()?;
    let file = signed.to_file(&cipher, &mut rng).map_err(merr)?;
    Ok((file, serde_json::json!({ "Account": own, "Transactions": transactions })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // The Ledger Monero app's own test vector: the Speculos seed, account 0
    // (LedgerHQ/app-monero, tests/test_crypto.py).
    #[test]
    fn ledger_keys_match_the_ledger_app() {
        let seed = crate::bip39::mnemonic_to_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "");
        let keys = account_keys(&seed, &Derivation::Ledger.path(0)).unwrap();
        assert_eq!(hex(keys.spend_secret()), "3b094ca7218f175e91fa2402b4ae239a2fe8262792a3e718533a1a357a1e4109");
        assert_eq!(hex(keys.view_secret()), "0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201");
        assert_eq!(hex(keys.spend_public()), "dae41d6b13568fdd71ec3d20c2f614c65fe819f36ca5da8d24df3bd89b2bad9d");
        assert_eq!(hex(&keys.view_public()), "865cbfab852a1d1ccdfc7328e4dac90f78fc2154257d07522e9b79e637326dfa");
        assert_eq!(
            keys.address(Network::Stagenet).to_string(),
            "5A8FgbMkmG2e3J41sBdjvjaBUyz8qHohsQcGtRf63qEUTMBvmA45fpp5pSacMdSg7A3b71RejLzB8EkGbfjp5PELVHCRUaE"
        );
    }

    // Trezor's device tests (tests/device_tests/monero/test_getaddress.py,
    // MNEMONIC12).
    #[test]
    fn trezor_keys_match_the_trezor_firmware() {
        let seed = crate::bip39::mnemonic_to_seed("alcohol woman abuse must during monitor noble actual mixed trade anger aisle", "");
        let want = [
            "4Ahp23WfMrMFK3wYL2hLWQFGt87ZTeRkufS6JoQZu6MEFDokAQeGWmu9MA3GFq1yVLSJQbKJqVAn9F9DLYGpRzRAEXqAXKM",
            "44iAazhoAkv5a5RqLNVyh82a1n3ceNggmN4Ho7bUBJ14WkEVR8uFTe9f7v5rNnJ2kEbVXxfXiRzsD5Jtc6NvBi4D6WNHPie",
            "47ejhmbZ4wHUhXaqA4b7PN667oPMkokf4ZkNdWrMSPy9TNaLVr7vLqVUQHh2MnmaAEiyrvLsX8xUf99q3j1iAeMV8YvSFcH",
        ];
        for (index, want) in want.iter().enumerate() {
            let keys = account_keys(&seed, &Derivation::Trezor.path(index as u32)).unwrap();
            assert_eq!(address(keys.spend_public(), &keys.view_public()), *want);
        }
    }

    #[test]
    fn only_the_two_canonical_paths_are_monero_accounts() {
        assert_eq!(parse_path("m/44'/128'/3'/0/0").unwrap(), (Derivation::Ledger, 3));
        assert_eq!(parse_path("m/44'/128'/7'").unwrap(), (Derivation::Trezor, 7));
        for bad in ["m/44'/128'/0'/0/1", "m/44'/128'/0", "m/44'/60'/0'", "m/44h/128h/0h", "m/44'/128'/0'/0'/0", "m", ""] {
            assert!(parse_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn files_are_hex_or_base64() {
        assert_eq!(decode_file("00ff10").unwrap(), vec![0, 0xff, 0x10]);
        assert_eq!(decode_file("AP8Q").unwrap(), vec![0, 0xff, 0x10]);
        let back = encode_file(&[0, 0xff, 0x10]);
        assert_eq!(decode_file(back["Hex"].as_str().unwrap()).unwrap(), decode_file(back["Base64"].as_str().unwrap()).unwrap());
    }

    // The reference wallet's own files (monero-wallet-cli 0.18.5.4, regtest;
    // see src/monero_testdata): key images for its output export, then its
    // unsigned set described and signed.
    #[test]
    fn cold_signing_with_the_reference_wallets_files() {
        use outscript::monero::{KeyImageExport, SignedTxSet};
        let keys = AccountKeys::from_seed(
            &outscript::monero::seed_from_mnemonic(
                "washing thirsty occur lectures tuesday fainted toxic adapt abnormal memoir nylon mostly building \
                 shrugged online ember northern ruby woes dauntless boil family illness inroads northern",
            )
            .unwrap(),
        )
        .unwrap();
        let cipher = cipher(&keys).unwrap();
        let outputs = decode_file(include_str!("monero_testdata/wallet2_outputs.hex")).unwrap();
        let unsigned = decode_file(include_str!("monero_testdata/wallet2_unsigned_tx.hex")).unwrap();

        let (file, count) = key_images(&keys, &outputs).unwrap();
        assert_eq!(count, 20);
        let images = KeyImageExport::from_file(&cipher, &file).unwrap();
        let export = OutputExport::from_file(&cipher, &outputs).unwrap();
        assert_eq!(images.key_images.len(), 20);
        assert!(images.key_images.iter().zip(&export.outputs).all(|(k, o)| k.verify(&o.public_key)));

        let shown = describe_transfer(&keys, &unsigned).unwrap();
        let tx = &shown["Transactions"][0];
        assert_eq!(tx["Amount"], "1000000000000");
        assert_eq!(tx["Fee"], "2599200000");
        assert_eq!(tx["Inputs"], 2);
        let outs = tx["Outputs"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["Change"] == true && o["Address"] == shown["Account"]));
        assert!(outs.iter().any(|o| o["Change"] == false && o["Amount"] == "1000000000000"));

        // The view-only wallet had every key image, so the set describes no
        // output: the export is needed.
        let err = sign_transfer(&keys, &unsigned, None).unwrap_err().to_string();
        assert!(err.contains("export_outputs all"), "{err}");
        let (signed_file, summary) = sign_transfer(&keys, &unsigned, Some(&outputs)).unwrap();
        let signed = SignedTxSet::from_file(&cipher, &signed_file).unwrap();
        assert_eq!(signed.transactions.len(), 1);
        assert_eq!(signed.key_images.len(), 20);
        let pending = &signed.transactions[0];
        assert_eq!(pending.fee, 2_599_200_000);
        assert_eq!(summary["Transactions"][0]["TxId"], hex(&pending.transaction.hash()));
        assert_eq!(summary["Transactions"][0]["Fee"], "2599200000");

        // Another account's keys open none of these files.
        let other = account_keys(&[7u8; 64], &Derivation::Ledger.path(0)).unwrap();
        assert!(key_images(&other, &outputs).is_err());
        assert!(describe_transfer(&other, &unsigned).is_err());
        assert!(sign_transfer(&other, &unsigned, Some(&outputs)).is_err());
    }
}
