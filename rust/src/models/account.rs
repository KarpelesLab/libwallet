//! wltacct — accounts (addresses derived from a wallet).
//!
//! Fetch/list plus create for the ed25519/Solana path: a Solana account is the
//! wallet's group public key used directly (path "m", no HD), base58-encoded
//! as the address. secp256k1 (ethereum/bitcoin/tron) accounts derive by BIP-32
//! from the wallet's group key.

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use xuid::Xuid;

use crate::{Env, Error, Result, SqlValue};

const TABLE_DDL: &str = r#"CREATE TABLE IF NOT EXISTS "Account" ("Id" text, "Wallet" text, "Name" text, "Index" integer, "Type" text, "Curve" text, "Path" text, "Address" text, "URI" text, "Pubkey" text, "Chaincode" text, "IL" text, "Created" text, "Updated" text, PRIMARY KEY ("Id"));"#;
const COLS: &str = r#""Id", "Wallet", "Name", "Index", "Type", "Curve", "Path", "Address", "URI", "Pubkey", "Chaincode", "IL", "Created", "Updated""#;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Account {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "Wallet", default)]
    pub wallet: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Index", default)]
    pub index: i64,
    #[serde(rename = "Type", default)]
    pub kind: String,
    #[serde(rename = "Curve", default)]
    pub curve: String,
    #[serde(rename = "Path", default)]
    pub path: String,
    #[serde(rename = "Address", default)]
    pub address: String,
    #[serde(rename = "URI", default)]
    pub uri: String,
    #[serde(rename = "Pubkey", default)]
    pub pubkey: String,
    #[serde(rename = "Chaincode", default)]
    pub chaincode: String,
    /// Intermediate derivation value (big.Int as JSON). Passed through as-is;
    /// the Dart client ignores it.
    #[serde(rename = "IL", default)]
    pub il: Value,
    #[serde(rename = "Created", default)]
    pub created: String,
    #[serde(rename = "Updated", default)]
    pub updated: String,
}

pub fn init(env: &Env) -> Result<()> {
    env.ensure_table(TABLE_DDL)
}

pub fn fetch(env: &Env, id: &str) -> Result<Option<Account>> {
    // "@" resolves to the current account (Go `apiFetchAccount` / `CurrentAccount`).
    if id == "@" {
        return current(env);
    }
    let sql = format!(r#"SELECT {COLS} FROM "Account" WHERE "Id" = ?1"#);
    let rows = env.query(&sql, vec![SqlValue::Text(id.to_owned())])?;
    Ok(rows.first().map(|r| row_to_account(r)))
}

/// The current account (Go `wltacct.CurrentAccount`): the account selected via
/// `set_current("account", …)`, or — when that is unset or points at a missing
/// row — the first account on record. Returns `None` only when there are no
/// accounts at all.
pub fn current(env: &Env) -> Result<Option<Account>> {
    if let Some(cur) = env.get_current("account")? {
        if let Some(a) = fetch(env, &cur)? {
            return Ok(Some(a));
        }
    }
    // Fall back to the first account (Go `FirstAccount`).
    Ok(list(env)?.into_iter().next())
}

pub fn list(env: &Env) -> Result<Vec<Account>> {
    let sql = format!(r#"SELECT {COLS} FROM "Account" ORDER BY "Index" ASC"#);
    let rows = env.query(&sql, Vec::new())?;
    Ok(rows.iter().map(|r| row_to_account(r)).collect())
}

/// Resolve an account by its id (acct-…) or, failing that, its address —
/// mirrors Go `wltacct.FindAccount`, which a Transaction's `From` uses.
pub fn find(env: &Env, id_or_address: &str) -> Result<Option<Account>> {
    if let Some(a) = fetch(env, id_or_address)? {
        return Ok(Some(a));
    }
    let sql = format!(r#"SELECT {COLS} FROM "Account" WHERE "Address" = ?1"#);
    let rows = env.query(&sql, vec![SqlValue::Text(id_or_address.to_owned())])?;
    Ok(rows.first().map(|r| row_to_account(r)))
}

/// Accounts belonging to a wallet (used by wallet-scoped views).
pub fn for_wallet(env: &Env, wallet_id: &str) -> Result<Vec<Account>> {
    let sql = format!(r#"SELECT {COLS} FROM "Account" WHERE "Wallet" = ?1 ORDER BY "Index" ASC"#);
    let rows = env.query(&sql, vec![SqlValue::Text(wallet_id.to_owned())])?;
    Ok(rows.iter().map(|r| row_to_account(r)).collect())
}

/// The next free account index for `typ` on `wallet_id`: one past the highest
/// index in use (0 when the wallet has no account of that type). Hosts should
/// let the backend pick this rather than counting accounts — after a delete,
/// `count` would re-issue a live index and re-derive an existing address.
pub fn next_index(env: &Env, wallet_id: &str, typ: &str) -> Result<i64> {
    Ok(for_wallet(env, wallet_id)?
        .iter()
        .filter(|a| a.kind == typ)
        .map(|a| a.index)
        .max()
        .map_or(0, |m| m + 1))
}

/// The existing `typ` account of `wallet_id` at `index`, if any. Accounts are
/// deterministic per (wallet, type, index), so a create for an index that is
/// already in use should hand this back rather than insert a duplicate.
pub fn at_index(env: &Env, wallet_id: &str, typ: &str, index: i64) -> Result<Option<Account>> {
    Ok(for_wallet(env, wallet_id)?.into_iter().find(|a| a.kind == typ && a.index == index))
}

/// Create account `index` of `typ` for `wallet_id`.
///
/// Index 0 uses **null derivation**: the account IS the wallet's direct group
/// key for its network (no HD child). Its address is the group key's address
/// (evm/bitcoin/base58-solana), `path` is empty (`"m"` for solana), and `il` is
/// Null — so signing uses the untweaked group key. Every further index derives
/// a distinct child at [`default_path`], so additional accounts get their own
/// address instead of all collapsing onto the group key. Sets the new account
/// as current, matching Go CreateAccount. Use [`create_derived`] to pick the
/// derivation path explicitly (imported / legacy addresses).
pub fn create(env: &Env, wallet_id: &str, name: &str, typ: &str, index: i64) -> Result<Account> {
    let path = default_path(typ, index);
    create_impl(env, wallet_id, name, typ, index, path.as_deref())
}

/// Create account `index` of `typ` for a **mnemonic-keep** wallet: decrypt the
/// seed with `unlock` (the wallet's single key) and derive at the standard
/// hardened path ([`mnemonic_account_path`]) so the account lands where
/// MetaMask / Phantom / BIP-84 wallets keep the funds for that seed — not at the
/// BIP-32 master the wallet row records. `il` is Null: signing re-derives the
/// private key at `path` from the seed instead of tweaking a group key. For a
/// non-mnemonic wallet this is just [`create`].
pub fn create_with_unlock(
    env: &Env,
    wallet_id: &str,
    name: &str,
    typ: &str,
    index: i64,
    unlock: &[(String, String)],
) -> Result<Account> {
    create_with_unlock_script(env, wallet_id, name, typ, index, unlock, None)
}

/// [`create_with_unlock`] with the primary address kind of a **single-key**
/// Bitcoin account (see [`Account::is_single_key`]): `p2wpkh` (the default),
/// `p2sh:p2wpkh` (Electrum's `p2wpkh-p2sh`) or `p2pkh` — what an Electrum WIF's
/// script prefix says. It decides the address shown and where change goes;
/// the coins at the key's other addresses are spent all the same. `script`
/// is refused for any other account.
pub fn create_with_unlock_script(
    env: &Env,
    wallet_id: &str,
    name: &str,
    typ: &str,
    index: i64,
    unlock: &[(String, String)],
    script: Option<&str>,
) -> Result<Account> {
    if let Some(script) = script {
        let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("wallet not found".into()))?;
        if typ != "bitcoin" || index != 0 || !is_imported_key(&wallet) {
            return Err(Error::Env(format!(
                "Script {script:?} applies only to the Bitcoin account (index 0) of a wallet imported from a private key"
            )));
        }
        let path = default_path(typ, index);
        let account = derive(env, &wallet, name, typ, index, path.as_deref(), BtcKey::Single(single_key_script(script)?))?;
        persist(env, &account)?;
        return Ok(account);
    }
    if typ == "monero" {
        return create_monero(env, wallet_id, name, index, unlock, crate::monero::Derivation::Ledger);
    }
    let wallet = crate::models::wallet::fetch(env, wallet_id)?
        .ok_or_else(|| Error::Env("wallet not found".into()))?;
    if !wallet.is_mnemonic() {
        return create(env, wallet_id, name, typ, index);
    }
    if unlock.is_empty() {
        return Err(Error::Env(
            "accounts on a mnemonic wallet derive from the seed: pass Keys (the wallet's unlock key)".into(),
        ));
    }
    let seed = crate::models::wallet::decrypt_mnemonic_seed(env, wallet_id, unlock)?;
    create_from_seed(env, &wallet, name, typ, index, &seed)
}

/// Create Monero account `index` of an imported-seed wallet, with the keys
/// `derivation` (Ledger's or Trezor's) gives for that seed — see
/// [`crate::monero`]. A wallet whose seed has been split into an MPC
/// committee has no Monero account: the committee can't make Monero
/// signatures.
pub fn create_monero(
    env: &Env,
    wallet_id: &str,
    name: &str,
    index: i64,
    unlock: &[(String, String)],
    derivation: crate::monero::Derivation,
) -> Result<Account> {
    let wallet = crate::models::wallet::fetch(env, wallet_id)?
        .ok_or_else(|| Error::Env("wallet not found".into()))?;
    if !wallet.is_mnemonic() {
        return Err(Error::Env(
            "Monero accounts need an imported seed phrase that hasn't been promoted to MPC: the signing committee can't make Monero signatures".into(),
        ));
    }
    let index = u32::try_from(index).ok().filter(|i| *i <= 0x7fff_ffff).ok_or_else(|| Error::Env(format!("invalid Monero account index {index}")))?;
    if unlock.is_empty() {
        return Err(Error::Env("Monero accounts derive from the seed: pass Keys (the wallet's unlock key)".into()));
    }
    let seed = purecrypto::zeroize::Zeroizing::new(crate::models::wallet::decrypt_mnemonic_seed(env, wallet_id, unlock)?);
    create_from_seed_at(env, &wallet, name, "monero", i64::from(index), &seed, derivation.path(index))
}

/// The standard single-key derivation path for account `index` of `typ`, used
/// for mnemonic-keep wallets (hardened steps are fine — we hold the seed):
/// ethereum `m/44'/60'/0'/0/<i>` (BIP-44 / MetaMask), bitcoin `m/84'/0'/<i>'`
/// (the BIP-84 account root; receive addresses are `m/0/<j>` below it, so
/// index 0 shows `m/84'/0'/0'/0/0`), solana `m/44'/501'/<i>'/0'` (Phantom),
/// tron `m/44'/195'/0'/0/<i>` (TronLink).
pub fn mnemonic_account_path(typ: &str, index: i64) -> Option<String> {
    if index < 0 {
        return None;
    }
    Some(match typ {
        "ethereum" => format!("m/44'/60'/0'/0/{index}"),
        "bitcoin" => format!("m/84'/0'/{index}'"),
        "solana" => format!("m/44'/501'/{index}'/0'"),
        "tron" => format!("m/44'/195'/0'/0/{index}"),
        "monero" => crate::monero::Derivation::Ledger.path(u32::try_from(index).ok()?),
        _ => return None,
    })
}

/// Build + persist a mnemonic wallet's account at its standard hardened path
/// (see [`mnemonic_account_path`]), deriving pubkey/address from `seed`. The
/// account records its own node's chaincode so a bitcoin xpub (and its m/0/i
/// receive addresses) is the standard BIP-84 one. IL is Null.
fn create_from_seed(env: &Env, wallet: &crate::models::wallet::Wallet, name: &str, typ: &str, index: i64, seed: &[u8]) -> Result<Account> {
    if index < 0 {
        return Err(Error::Env("index must be non-negative".into()));
    }
    let path = mnemonic_account_path(typ, index).ok_or_else(|| Error::Env(format!("unsupported account type {typ}")))?;
    create_from_seed_at(env, wallet, name, typ, index, seed, path)
}

/// The curve of a seed-derived `typ` account's key, and whether the wallet
/// must be of that curve. Monero keys come from the seed itself, whatever
/// curve the wallet was imported for.
fn seed_account_curve(typ: &str) -> (&'static str, bool) {
    match typ {
        "solana" => ("ed25519", true),
        "monero" => ("ed25519", false),
        _ => ("secp256k1", true),
    }
}

/// [`create_from_seed`] at an explicit seed `path`.
fn create_from_seed_at(
    env: &Env,
    wallet: &crate::models::wallet::Wallet,
    name: &str,
    typ: &str,
    index: i64,
    seed: &[u8],
    path: String,
) -> Result<Account> {
    let name = if name.is_empty() { format!("Account {}", index + 1) } else { name.to_owned() };
    let (need_curve, wallet_curve) = seed_account_curve(typ);
    if wallet_curve && wallet.curve != need_curve {
        return Err(Error::Env(format!("{typ} account requires {need_curve} wallet, got {}", wallet.curve)));
    }

    let (pk, cc): (Vec<u8>, Vec<u8>) = match typ {
        // The public spend key, and the public view key in the chain code's
        // place: the address needs both.
        "monero" => {
            let keys = crate::monero::account_keys(seed, &path)?;
            (keys.spend_public().to_vec(), keys.view_public().to_vec())
        }
        "solana" => {
            let pk = crate::hdderive::derive_pubkey_for_path(seed, "ed25519", &path).map_err(|e| Error::Env(e.to_string()))?;
            (pk, Vec::new())
        }
        _ => {
            let (pk, cc) = seed_secp_node(seed, &path)?;
            (pk.to_vec(), cc.to_vec())
        }
    };
    let (pubkey_b64, chaincode_b64, address, uri) = seed_account_public(env, wallet, typ, &pk, &cc)?;

    let now = crate::now_rfc3339();
    let account = Account {
        id: Xuid::new("acct").to_string(),
        wallet: wallet.id.clone(),
        name,
        index,
        kind: typ.to_owned(),
        curve: need_curve.to_owned(),
        path,
        address,
        uri,
        pubkey: pubkey_b64,
        chaincode: chaincode_b64,
        il: Value::Null,
        created: now.clone(),
        updated: now,
    };
    persist(env, &account)?;
    Ok(account)
}

/// The public fields `(pubkey, chaincode, address, uri)` of a mnemonic
/// wallet's seed-derived `typ` account whose node is `pk` (+ chain code `cc`,
/// unused for solana): everything but the key itself follows from it.
fn seed_account_public(
    env: &Env,
    wallet: &crate::models::wallet::Wallet,
    typ: &str,
    pk: &[u8],
    cc: &[u8],
) -> Result<(String, String, String, String)> {
    Ok(match typ {
        "monero" => {
            let spend: [u8; 32] = pk.try_into().map_err(|_| Error::Env("monero account key must be 32 bytes".into()))?;
            let view: [u8; 32] = cc.try_into().map_err(|_| Error::Env("monero account view key must be 32 bytes".into()))?;
            let addr = crate::monero::address(&spend, &view);
            (b64url(&spend), b64url(&view), addr.clone(), format!("monero:{addr}"))
        }
        "solana" => {
            if pk.len() != 32 {
                return Err(Error::Env("solana account key must be 32 bytes".into()));
            }
            let addr = bs58::encode(pk).into_string();
            (b64url(pk), wallet.chaincode.clone(), addr.clone(), format!("solana:{addr}"))
        }
        "ethereum" | "tron" => {
            let addr = account_address(typ, pk)?;
            (b64url(pk), b64url(cc), addr.clone(), format!("{typ}:{addr}"))
        }
        "bitcoin" => {
            // The BIP-84 account root; the display address is its first receive
            // address m/0/0, encoded for the current bitcoin-family network when
            // one is selected, else mainnet-BTC P2PKH.
            let root: [u8; 33] = pk.try_into().map_err(|_| Error::Env("bitcoin account key must be 33 bytes".into()))?;
            if cc.len() != 32 {
                return Err(Error::Env("bitcoin account chain code must be 32 bytes".into()));
            }
            let child = crate::hdderive::derive_pub(&root, cc, &[0, 0]).map_err(|e| Error::Env(e.to_string()))?;
            let addr = bitcoin_current_address(env, &root, cc)
                .unwrap_or_else(|| outscript::address::encode_base58_addr(0x00, &outscript::hash::hash160(&child)));
            (b64url(&root), b64url(cc), addr.clone(), format!("bitcoin:{addr}"))
        }
        other => return Err(Error::Env(format!("unsupported account type {other}"))),
    })
}

/// A backed-up seed-derived account of mnemonic `wallet`, rebuilt from its
/// public key (see [`restore`]): standard path, Null IL, and an address that
/// is recomputed from the key rather than taken from the backup.
fn seed_account_from_backup(env: &Env, wallet: &crate::models::wallet::Wallet, backed: &Account) -> Result<Account> {
    let bad = |why: &str| Error::Env(format!("backed-up account {} {why}", backed.id));
    let path = if backed.kind == "monero" {
        // Either hardware wallet's path, for the account's own index.
        match crate::monero::parse_path(&backed.path) {
            Ok((_, index)) if i64::from(index) == backed.index => backed.path.clone(),
            _ => return Err(bad(&format!("is not at a Monero account path for index {}", backed.index))),
        }
    } else {
        mnemonic_account_path(&backed.kind, backed.index)
            .ok_or_else(|| Error::Env(format!("unsupported account type {}", backed.kind)))?
    };
    if backed.path != path {
        return Err(bad(&format!("is not at its standard seed path {path:?}")));
    }
    if !backed.il.is_null() {
        return Err(bad("carries a tweak on a seed-derived path"));
    }
    let (need_curve, wallet_curve) = seed_account_curve(&backed.kind);
    if wallet_curve && wallet.curve != need_curve {
        return Err(bad(&format!("requires a {need_curve} wallet, got {}", wallet.curve)));
    }
    let pk = b64url_decode(&backed.pubkey)?;
    let cc = if backed.kind == "solana" { Vec::new() } else { b64url_decode(&backed.chaincode)? };
    let (pubkey, chaincode, address, uri) = seed_account_public(env, wallet, &backed.kind, &pk, &cc)?;
    // A bitcoin display address follows the current network; the others are
    // fixed by the key, so a backup naming another one was altered.
    if backed.kind != "bitcoin" && backed.address != address {
        return Err(bad("does not match its own key"));
    }
    let name = if backed.name.is_empty() { format!("Account {}", backed.index + 1) } else { backed.name.clone() };
    let now = crate::now_rfc3339();
    Ok(Account {
        id: backed.id.clone(),
        wallet: wallet.id.clone(),
        name,
        index: backed.index,
        kind: backed.kind.clone(),
        curve: need_curve.to_owned(),
        path,
        address,
        uri,
        pubkey,
        chaincode,
        il: Value::Null,
        created: now.clone(),
        updated: now,
    })
}

/// The address of a compressed secp256k1 key for an `ethereum` (EIP-55) or
/// `tron` (`T...`) account.
fn account_address(typ: &str, pubkey: &[u8]) -> Result<String> {
    let addr = match typ {
        "tron" => crate::hdderive::tron_address(pubkey),
        _ => crate::hdderive::evm_address(pubkey),
    };
    addr.map_err(|e| Error::Env(e.to_string()))
}

/// The compressed secp256k1 pubkey and chain code of the BIP-32 node at `path`
/// (hardened steps allowed) below a BIP-39 `seed`.
fn seed_secp_node(seed: &[u8], path: &str) -> Result<([u8; 33], [u8; 32])> {
    let (_priv, cc) = crate::hdderive::derive_secp_privkey_and_chaincode(seed, path).map_err(|e| Error::Env(e.to_string()))?;
    let pk: [u8; 33] = crate::hdderive::derive_pubkey_for_path(seed, "secp256k1", path)
        .map_err(|e| Error::Env(e.to_string()))?
        .try_into()
        .map_err(|_| Error::Env("derived secp pubkey is not 33 bytes".into()))?;
    Ok((pk, cc))
}

/// Insert a freshly built account row and make it the current account (Go
/// CreateAccount saves then setCurrent).
pub(crate) fn persist(env: &Env, account: &Account) -> Result<()> {
    insert(env, account)?;
    env.set_current("account", &account.id)?;
    Ok(())
}

fn insert(env: &Env, account: &Account) -> Result<()> {
    let il_json = serde_json::to_string(&account.il).unwrap_or_else(|_| "null".into());
    env.exec(
        &format!(r#"INSERT INTO "Account" ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#),
        vec![
            SqlValue::Text(account.id.clone()),
            SqlValue::Text(account.wallet.clone()),
            SqlValue::Text(account.name.clone()),
            SqlValue::Int(account.index),
            SqlValue::Text(account.kind.clone()),
            SqlValue::Text(account.curve.clone()),
            SqlValue::Text(account.path.clone()),
            SqlValue::Text(account.address.clone()),
            SqlValue::Text(account.uri.clone()),
            SqlValue::Text(account.pubkey.clone()),
            SqlValue::Text(account.chaincode.clone()),
            SqlValue::Text(il_json),
            SqlValue::Text(account.created.clone()),
            SqlValue::Text(account.updated.clone()),
        ],
    )?;
    Ok(())
}

/// The derivation path for account `index` of `typ`: `None` for index 0 (null
/// derivation, the group key itself), else a non-hardened BIP-44-shaped child
/// `m/44/<coin>/0/<index>`. Threshold keys cannot derive hardened steps, so the
/// whole path is non-hardened — these addresses are wallet-internal and are
/// not expected to match a single-key BIP-44 wallet for the same seed.
pub fn default_path(typ: &str, index: i64) -> Option<String> {
    if index <= 0 {
        return None;
    }
    let coin = match typ {
        "ethereum" => 60,
        "bitcoin" => 0,
        "solana" => 501,
        "tron" => 195,
        _ => return None, // create_impl rejects the type
    };
    Some(format!("m/44/{coin}/0/{index}"))
}

/// Create an account with an **explicit (legacy) HD derivation** `path`
/// (e.g. `"m/44/60/0/0"`): the address is the derived child key and `il` stores
/// the accumulated derivation tweak so signing verifies under the child key
/// (secp via `derive_pub_tweak` + `dkls_sign_*_tweaked`, ed25519 via
/// `ed25519_derive_pub_tweak` + `frost_sign_local_tweaked`). This is the path
/// used for imported legacy accounts and secondary addresses.
pub fn create_derived(env: &Env, wallet_id: &str, name: &str, typ: &str, index: i64, path: &str) -> Result<Account> {
    create_impl(env, wallet_id, name, typ, index, Some(path))
}

fn create_impl(
    env: &Env,
    wallet_id: &str,
    name: &str,
    typ: &str,
    index: i64,
    explicit_path: Option<&str>,
) -> Result<Account> {
    let wallet = crate::models::wallet::fetch(env, wallet_id)?
        .ok_or_else(|| Error::Env("wallet not found".into()))?;
    let account = derive(env, &wallet, name, typ, index, explicit_path, BtcKey::Auto)?;
    persist(env, &account)?;
    Ok(account)
}

/// Whether `wallet` was imported from one secp256k1 private key
/// (`Wallet:importPrivateKey`): a 1-of-1 DKLs wallet (threshold 0, its one
/// share a `dkls23` key) — no keygen makes one, and a mnemonic import is
/// `mnemonic`. Its chain code is random, not the key's: there is no HD tree
/// whose coins anyone could have received.
fn is_imported_key(wallet: &crate::models::wallet::Wallet) -> bool {
    wallet.curve == "secp256k1"
        && wallet.protocol == "dkls23"
        && wallet.threshold == 0
        && wallet.keys.len() == 1
        && wallet.keys[0].schema == "dkls23"
}

/// The canonical primary kind of a single-key account from a caller's
/// `script` (Electrum's names accepted).
fn single_key_script(script: &str) -> Result<&'static str> {
    match crate::bitcoin::canonical_script(&script.trim().to_ascii_lowercase()) {
        "p2wpkh" => Ok("p2wpkh"),
        "p2sh:p2wpkh" => Ok("p2sh:p2wpkh"),
        "p2pkh" => Ok("p2pkh"),
        other => Err(Error::Env(format!("unsupported Script {other:?} (expected p2wpkh, p2wpkh-p2sh or p2pkh)"))),
    }
}

/// What a null-derivation Bitcoin account is.
#[derive(Clone, Copy)]
enum BtcKey {
    /// Single-key on an imported-key wallet (primary P2WPKH), HD otherwise.
    Auto,
    /// HD below the wallet's chain code, as every Bitcoin account was before
    /// single-key accounts (a backed-up one is restored as it was).
    Hd,
    /// Single-key, with this primary address kind.
    Single(&'static str),
}

/// Build (without persisting) account `index` of `typ` from a non-mnemonic
/// wallet's group key: null derivation when `explicit_path` is `None`, else the
/// explicit non-hardened path. See [`create`] / [`create_derived`].
fn derive(
    env: &Env,
    wallet: &crate::models::wallet::Wallet,
    name: &str,
    typ: &str,
    index: i64,
    explicit_path: Option<&str>,
    btc: BtcKey,
) -> Result<Account> {
    let wallet_id = wallet.id.as_str();
    let mut chaincode = wallet.chaincode.clone();

    let name = if name.is_empty() { format!("Account {}", index + 1) } else { name.to_owned() };
    if index < 0 {
        return Err(Error::Env("index must be non-negative".into()));
    }

    // Parse an explicit derivation path into non-hardened indices, if any. With
    // no path (`None`) the account uses null derivation (the direct group key).
    let path_indices: Option<Vec<u32>> = match explicit_path {
        Some(p) => Some(crate::hdderive::parse_bip32_path(p).map_err(|e| Error::Env(e.to_string()))?),
        None => None,
    };

    // Derive (curve, path, account pubkey b64url, address, uri, IL) per chain.
    // IL is the HD-derivation tweak (Σ IL_i mod n), stored so signing can pass
    // it to sign_with_tweak; Null when the account is the direct group key.
    let (curve_out, path, pubkey_b64, address, uri, il): (String, String, String, String, String, Value) =
        match typ {
            "solana" => {
                if wallet.curve != "ed25519" {
                    return Err(Error::Env(format!("solana account requires ed25519 wallet, got {}", wallet.curve)));
                }
                let pb = b64url_decode(&wallet.pubkey)?;
                if pb.len() != 32 {
                    return Err(Error::Env("ed25519 wallet pubkey is not 32 bytes".into()));
                }
                let group: [u8; 32] = pb.clone().try_into().unwrap();
                match &path_indices {
                    Some(indices) if !indices.is_empty() => {
                        // Explicit ed25519 (SLIP-0010-style additive) derivation.
                        let (tweak, child) = crate::hdderive::ed25519_derive_pub_tweak(&group, indices)
                            .map_err(|e| Error::Env(e.to_string()))?;
                        let addr = bs58::encode(&child).into_string();
                        let il = num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, &tweak).to_string();
                        ("ed25519".into(), explicit_path.unwrap().to_owned(), b64url(&child), addr.clone(), format!("solana:{addr}"), Value::String(il))
                    }
                    _ => {
                        // Null derivation: the group pubkey IS the account key.
                        let addr = bs58::encode(&pb).into_string();
                        ("ed25519".into(), "m".into(), wallet.pubkey.clone(), addr.clone(), format!("solana:{addr}"), Value::Null)
                    }
                }
            }
            // Tron accounts are Ethereum's key hash behind another encoding, so
            // both derive the same way and differ only in the address.
            "ethereum" | "tron" => {
                if wallet.curve != "secp256k1" {
                    return Err(Error::Env(format!("{typ} account requires secp256k1 wallet, got {}", wallet.curve)));
                }
                let pb = b64url_decode(&wallet.pubkey)?;
                match &path_indices {
                    Some(indices) if !indices.is_empty() => {
                        // Explicit BIP32 non-hardened public derivation.
                        let cc = b64url_decode(&wallet.chaincode)?;
                        let (child, tweak) = crate::hdderive::derive_pub_tweak(&pb, &cc, indices)
                            .map_err(|e| Error::Env(e.to_string()))?;
                        let addr = account_address(typ, &child)?;
                        let il = num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, &tweak).to_string();
                        ("secp256k1".into(), explicit_path.unwrap().to_owned(), b64url(&child), addr.clone(), format!("{typ}:{addr}"), Value::String(il))
                    }
                    _ => {
                        // Null derivation: the secp group key's own address.
                        let addr = account_address(typ, &pb)?;
                        ("secp256k1".into(), String::new(), wallet.pubkey.clone(), addr.clone(), format!("{typ}:{addr}"), Value::Null)
                    }
                }
            }
            "bitcoin" => {
                if wallet.curve != "secp256k1" {
                    return Err(Error::Env(format!("bitcoin account requires secp256k1 wallet, got {}", wallet.curve)));
                }
                let pb = b64url_decode(&wallet.pubkey)?;
                match &path_indices {
                    Some(indices) if !indices.is_empty() => {
                        // Explicit BIP32 non-hardened derivation, then the display
                        // address for the current network (Go
                        // `UpdateAddressForNetwork`): on a bitcoin-family network
                        // the first receive address (m/0/0) in that chain's format;
                        // otherwise the mainnet-BTC P2PKH fallback.
                        let cc = b64url_decode(&wallet.chaincode)?;
                        let (child, tweak) = crate::hdderive::derive_pub_tweak(&pb, &cc, indices)
                            .map_err(|e| Error::Env(e.to_string()))?;
                        let h160 = outscript::hash::hash160(&child);
                        let addr = bitcoin_current_address(env, &child, &cc)
                            .unwrap_or_else(|| outscript::address::encode_base58_addr(0x00, &h160));
                        let il = num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, &tweak).to_string();
                        ("secp256k1".into(), explicit_path.unwrap().to_owned(), b64url(&child), addr.clone(), format!("bitcoin:{addr}"), Value::String(il))
                    }
                    _ if matches!(btc, BtcKey::Single(_)) || (matches!(btc, BtcKey::Auto) && is_imported_key(wallet)) => {
                        // A single-key account (see Account::is_single_key): the
                        // imported key and its own addresses, no chain code. The
                        // address shown is its primary kind (P2WPKH unless the
                        // import said otherwise) on the current bitcoin-family
                        // network, else on Bitcoin.
                        let primary = match btc {
                            BtcKey::Single(script) => script,
                            _ => "p2wpkh",
                        };
                        let pk: [u8; 33] = pb.as_slice().try_into().map_err(|_| Error::Env("secp256k1 wallet pubkey is not 33 bytes".into()))?;
                        let chain = crate::models::network::fetch(env, "@")
                            .ok()
                            .flatten()
                            .filter(|n| n.kind == "bitcoin")
                            .map_or_else(|| "bitcoin".to_owned(), |n| n.chain_id);
                        let addr = crate::bitcoin::single_key_address(&pk, &chain, primary)
                            .or_else(|_| crate::bitcoin::single_key_address(&pk, "bitcoin", primary))?;
                        chaincode = String::new();
                        ("secp256k1".into(), String::new(), wallet.pubkey.clone(), addr.clone(), format!("bitcoin:{addr}"), Value::Null)
                    }
                    _ => {
                        // Null derivation: the group key's own BTC address. On a
                        // bitcoin-family network use that chain's format for the
                        // group key directly; otherwise mainnet-BTC P2PKH.
                        let addr = bitcoin_direct_address(env, &pb)
                            .unwrap_or_else(|| outscript::address::encode_base58_addr(0x00, &outscript::hash::hash160(&pb)));
                        ("secp256k1".into(), String::new(), wallet.pubkey.clone(), addr.clone(), format!("bitcoin:{addr}"), Value::Null)
                    }
                }
            }
            other => return Err(Error::Env(format!("unsupported account type {other}"))),
        };
    let now = crate::now_rfc3339();

    let account = Account {
        id: Xuid::new("acct").to_string(),
        wallet: wallet_id.to_owned(),
        name,
        index,
        kind: typ.to_owned(),
        curve: curve_out,
        path,
        address,
        uri,
        pubkey: pubkey_b64,
        chaincode,
        il,
        created: now.clone(),
        updated: now,
    };
    Ok(account)
}

/// Recreate a backed-up account of `wallet` (from a `Wallet:backup` entry's
/// `Accounts`), keeping its id, name, type, index and path. Returns `false`
/// when it is already present (same id, or the same type + index).
///
/// The backup is untrusted. An account on a non-hardened (or null) path is
/// re-derived from `wallet`'s group key and must match the backup. A mnemonic
/// wallet's seed-derived accounts sit at hardened paths, which can't be
/// re-derived without the seed: those must be at their standard
/// [`mnemonic_account_path`], and their address is recomputed from their own
/// public key (an address not matching it is refused), but the key itself is
/// taken from the backup. That is accepted only when the whole wallet comes
/// from this backup (`merge == false`); merged into a wallet already on this
/// device (`merge`) such an account is skipped — it can be derived again with
/// the wallet's unlock key.
pub fn restore(env: &Env, wallet: &crate::models::wallet::Wallet, backed: &Account, merge: bool) -> Result<bool> {
    if backed.wallet != wallet.id {
        return Err(Error::Env(format!("backed-up account {} belongs to another wallet", backed.id)));
    }
    if fetch(env, &backed.id)?.is_some() || at_index(env, &wallet.id, &backed.kind, backed.index)?.is_some() {
        return Ok(false);
    }
    let seed_derived = wallet.is_mnemonic() && backed.path.contains(['\'', 'h', 'H']);
    let mut account = if seed_derived {
        if merge {
            return Ok(false);
        }
        seed_account_from_backup(env, wallet, backed)?
    } else {
        let path = Some(backed.path.as_str()).filter(|p| !p.is_empty() && *p != "m");
        // A Bitcoin account at null derivation comes back as it was backed up:
        // single-key (no chain code; its primary kind read from its address)
        // or HD below the wallet's chain code.
        let btc = if backed.kind == "bitcoin" && path.is_none() {
            if backed.chaincode.is_empty() {
                let pk: Option<[u8; 33]> = b64url_decode(&backed.pubkey).ok().and_then(|b| b.try_into().ok());
                BtcKey::Single(pk.and_then(|pk| crate::bitcoin::single_key_kind_of(&pk, &backed.address)).unwrap_or("p2wpkh"))
            } else {
                BtcKey::Hd
            }
        } else {
            BtcKey::Auto
        };
        let derived = derive(env, wallet, &backed.name, &backed.kind, backed.index, path, btc)?;
        // Compare keys, not addresses: a bitcoin display address follows the
        // current network.
        if derived.pubkey != backed.pubkey {
            return Err(Error::Env(format!(
                "backed-up account {} does not match its wallet's key at {:?}",
                backed.id, backed.path
            )));
        }
        derived
    };
    account.id = backed.id.clone();
    if !backed.created.is_empty() {
        account.created = backed.created.clone();
    }
    insert(env, &account)?;
    Ok(true)
}

/// Create a view-only account from a bare address (Go `CreateViewAccount`,
/// address path): no wallet, no derivation — just a watch address. Curve is
/// ed25519 for solana, secp256k1 otherwise.
pub fn create_view(env: &Env, name: &str, typ: &str, address: &str) -> Result<Account> {
    if !matches!(typ, "ethereum" | "bitcoin" | "solana" | "tron") {
        return Err(Error::Env(format!("unsupported account type {typ}")));
    }
    if address.is_empty() {
        return Err(Error::Env("address required for a view account".into()));
    }
    // A Tron address has one canonical form; store that (it is what balance
    // lookups and the From check of a send compare against).
    let normalized;
    let address = if typ == "tron" {
        normalized = crate::tron::normalize_address(address)?;
        normalized.as_str()
    } else {
        address
    };
    let name = if name.is_empty() { "View Account".to_owned() } else { name.to_owned() };
    let curve = if typ == "solana" { "ed25519" } else { "secp256k1" };
    let now = crate::now_rfc3339();
    let account = Account {
        id: Xuid::new("acct").to_string(),
        wallet: String::new(), // view-only: no signing wallet
        name,
        index: 0,
        kind: typ.to_owned(),
        curve: curve.to_owned(),
        path: String::new(),
        address: address.to_owned(),
        uri: format!("{typ}:{address}"),
        pubkey: String::new(),
        chaincode: String::new(),
        il: Value::Null,
        created: now.clone(),
        updated: now,
    };
    env.exec(
        &format!(r#"INSERT INTO "Account" ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#),
        vec![
            SqlValue::Text(account.id.clone()),
            SqlValue::Text(account.wallet.clone()),
            SqlValue::Text(account.name.clone()),
            SqlValue::Int(account.index),
            SqlValue::Text(account.kind.clone()),
            SqlValue::Text(account.curve.clone()),
            SqlValue::Text(account.path.clone()),
            SqlValue::Text(account.address.clone()),
            SqlValue::Text(account.uri.clone()),
            SqlValue::Text(account.pubkey.clone()),
            SqlValue::Text(account.chaincode.clone()),
            SqlValue::Text("null".into()),
            SqlValue::Text(account.created.clone()),
            SqlValue::Text(account.updated.clone()),
        ],
    )?;
    env.set_current("account", &account.id)?;
    Ok(account)
}

/// Create a view-only account from a BIP-32 extended public key (Go
/// `CreateViewAccount`, xpub path). Bitcoin-family only: the xpub's pubkey +
/// chaincode are decoded so HD gap-limit scans work. Stores them base64url
/// (matching Go's `ecckd.FromString` → RawURLEncoding), sets the display
/// address for the current network, and marks the account current.
pub fn create_view_xpub(env: &Env, name: &str, typ: &str, xpub: &str) -> Result<Account> {
    if typ != "bitcoin" {
        return Err(Error::Env(
            "xpub view accounts are only supported for bitcoin-family networks".into(),
        ));
    }
    let (pubkey, chaincode) = crate::bitcoin::parse_xpub(xpub)?;
    let name = if name.is_empty() { "View Account".to_owned() } else { name.to_owned() };
    let now = crate::now_rfc3339();
    // Display address for the current network (empty when no bitcoin-family
    // network is selected; refreshed by callers that know the network).
    let address = bitcoin_current_address(env, &pubkey, &chaincode).unwrap_or_default();
    let uri = if address.is_empty() { String::new() } else { format!("bitcoin:{address}") };
    let account = Account {
        id: Xuid::new("acct").to_string(),
        wallet: String::new(), // view-only: no signing wallet
        name,
        index: 0,
        kind: typ.to_owned(),
        curve: "secp256k1".to_owned(),
        path: String::new(),
        address,
        uri,
        pubkey: b64url(&pubkey),
        chaincode: b64url(&chaincode),
        il: Value::Null,
        created: now.clone(),
        updated: now,
    };
    env.exec(
        &format!(r#"INSERT INTO "Account" ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"#),
        vec![
            SqlValue::Text(account.id.clone()),
            SqlValue::Text(account.wallet.clone()),
            SqlValue::Text(account.name.clone()),
            SqlValue::Int(account.index),
            SqlValue::Text(account.kind.clone()),
            SqlValue::Text(account.curve.clone()),
            SqlValue::Text(account.path.clone()),
            SqlValue::Text(account.address.clone()),
            SqlValue::Text(account.uri.clone()),
            SqlValue::Text(account.pubkey.clone()),
            SqlValue::Text(account.chaincode.clone()),
            SqlValue::Text("null".into()),
            SqlValue::Text(account.created.clone()),
            SqlValue::Text(account.updated.clone()),
        ],
    )?;
    env.set_current("account", &account.id)?;
    Ok(account)
}

/// The bitcoin display address (first receive address, `m/0/0`) for the current
/// network, when it is a bitcoin-family network — the derivation Go
/// `UpdateAddressForNetwork` performs for the bitcoin branch. `pubkey` is the
/// account's compressed key and `chaincode` its 32-byte chain code. `None` when
/// no bitcoin network is selected or derivation fails, so callers keep their
/// own default.
fn bitcoin_current_address(env: &Env, pubkey: &[u8], chaincode: &[u8]) -> Option<String> {
    let net = crate::models::network::fetch(env, "@").ok().flatten()?;
    if net.kind != "bitcoin" {
        return None;
    }
    let child = crate::hdderive::derive_pub(pubkey, chaincode, &[0, 0]).ok()?;
    crate::bitcoin::hd_address(&child, &net.chain_id).ok()
}

/// The bitcoin display address for a **direct** (null-derivation) key: the group
/// pubkey encoded for the current network with no further HD child derivation.
/// `None` when no bitcoin network is selected, so the caller keeps its P2PKH
/// fallback. `pubkey` is the 33-byte compressed group key.
fn bitcoin_direct_address(env: &Env, pubkey: &[u8]) -> Option<String> {
    let net = crate::models::network::fetch(env, "@").ok().flatten()?;
    if net.kind != "bitcoin" {
        return None;
    }
    let pk: [u8; 33] = pubkey.try_into().ok()?;
    crate::bitcoin::hd_address(&pk, &net.chain_id).ok()
}

/// Update mutable account fields (Go `Account.ApiUpdate`): only `Name` is
/// mutable. Returns the updated account, or `None` when the id is unknown. With
/// no `Name` supplied the row is left untouched (Go returns without saving).
pub fn update(env: &Env, id: &str, name: Option<&str>) -> Result<Option<Account>> {
    let mut a = match fetch(env, id)? {
        Some(a) => a,
        None => return Ok(None),
    };
    let Some(n) = name else {
        return Ok(Some(a));
    };
    a.name = n.to_owned();
    a.updated = crate::now_rfc3339();
    env.exec(
        r#"UPDATE "Account" SET "Name"=?1, "Updated"=?2 WHERE "Id"=?3"#,
        vec![
            SqlValue::Text(a.name.clone()),
            SqlValue::Text(a.updated.clone()),
            SqlValue::Text(a.id.clone()),
        ],
    )?;
    Ok(Some(a))
}

/// Delete an account and cascade-delete its Web3 connections (Go
/// `Account.accountDelete`). The ConnectedSite cleanup is best-effort — a
/// failure there (e.g. the table doesn't exist in a minimal env) is ignored so
/// the account still gets removed, matching Go which logs but does not block.
/// Transactions are intentionally left intact: tx history outlives the account.
pub fn delete(env: &Env, id: &str) -> Result<()> {
    let _ = env.exec(
        r#"DELETE FROM "ConnectedSite" WHERE "Account" = ?1"#,
        vec![SqlValue::Text(id.to_owned())],
    );
    env.exec(
        r#"DELETE FROM "Account" WHERE "Id" = ?1"#,
        vec![SqlValue::Text(id.to_owned())],
    )
    .map(|_| ())
}

/// The Bitcoin-family chain of a SLIP-44 coin type: `(chain id, name)`.
/// Coin type 0 (Bitcoin) is listed too, though only a signer's account is
/// pinned by it (see [`Account::bitcoin_chain`]).
pub fn bitcoin_chain_of_coin(coin: u32) -> Option<(&'static str, &'static str)> {
    match coin {
        0 => Some(("bitcoin", "Bitcoin")),
        1 => Some(("bitcoin-testnet", "Bitcoin testnet")),
        2 => Some(("litecoin", "Litecoin")),
        3 => Some(("dogecoin", "Dogecoin")),
        22 => Some(("monacoin", "Monacoin")),
        133 => Some((crate::zcash::CHAIN_ID, "Zcash")),
        145 => Some(("bitcoin-cash", "Bitcoin Cash")),
        _ => None,
    }
}

/// The SLIP-44 coin type of a BIP-44-shaped path (`m/<purpose>'/<coin>'/…`).
pub fn path_coin_type(path: &str) -> Option<u32> {
    let mut parts = path.split('/');
    if parts.next()? != "m" {
        return None;
    }
    parts.next()?;
    parts.next()?.trim_end_matches(['\'', 'h', 'H']).parse().ok()
}

impl Account {
    /// The one Bitcoin-family chain this account's keys are for, when there is
    /// one: an external signer's account is its coin type's (a Keystone
    /// `m/49'/2'/0'` export is Litecoin's, `m/44'/3'/0'` Dogecoin's,
    /// `m/84'/0'/0'` Bitcoin's), and the signer signs no other chain with it.
    /// Its coins, balance and addresses are of that chain only: asking another
    /// chain's node about them reads the wrong ledger.
    ///
    /// `None` for an account that is not bitcoin, or that serves every
    /// Bitcoin-family chain: a wallet's own HD account (`m/84'/0'/n'`, the
    /// same key on each chain, encoded per network), a view-only xpub, a
    /// single key.
    pub fn bitcoin_chain(&self, env: &Env) -> Option<(&'static str, &'static str)> {
        if self.kind != "bitcoin" {
            return None;
        }
        let chain = bitcoin_chain_of_coin(path_coin_type(&self.path)?)?;
        // Coin type 0 is also the path of the wallet's own (multi-chain)
        // accounts: it pins only a signer's key.
        if chain.0 == "bitcoin" && !crate::airgap::import::account_key_info(env, &self.id).is_ok_and(|i| i.is_some()) {
            return None;
        }
        Some(chain)
    }

    /// A **single-key** Bitcoin account: the index-0 account of a wallet
    /// imported from one secp256k1 private key. Its coins are at that key's
    /// own addresses (P2WPKH, P2SH-P2WPKH, P2PKH) and every Bitcoin operation
    /// uses exactly that key — no HD children, since an imported key has no
    /// chain code of its own (see [`crate::bitcoin::single_key_addresses`]).
    ///
    /// Recorded on the account itself, so it survives the wallet being
    /// promoted to MPC or backed up: a Bitcoin account at null derivation
    /// (empty path, Null IL, index 0) that has a key but **no chain code**.
    /// Only [`create`] on an imported-key wallet (and [`restore`] of such an
    /// account) makes one; with no chain code, every HD code path (the xpub
    /// included) refuses the account rather than derive below a made-up one.
    pub fn is_single_key(&self) -> bool {
        self.kind == "bitcoin"
            && !self.wallet.is_empty()
            && self.index == 0
            && self.path.is_empty()
            && self.il.is_null()
            && self.chaincode.is_empty()
            && !self.pubkey.is_empty()
    }

    /// The BIP-32 extended public key (`xpub…`) for this account, built from its
    /// compressed pubkey + chain code (Go `Account.Xpub`). Secp256k1-family
    /// (bitcoin/ethereum) only; errors when pubkey/chaincode are missing or the
    /// wrong length.
    pub fn xpub(&self) -> Result<String> {
        if self.pubkey.is_empty() {
            return Err(Error::Env("account has no pubkey".into()));
        }
        if self.chaincode.is_empty() {
            return Err(Error::Env("account has no chaincode".into()));
        }
        let pb: [u8; 33] = b64url_decode(&self.pubkey)?
            .try_into()
            .map_err(|_| Error::Env("pubkey is not 33 bytes (compressed secp256k1)".into()))?;
        let cc: [u8; 32] = b64url_decode(&self.chaincode)?
            .try_into()
            .map_err(|_| Error::Env("chaincode is not 32 bytes".into()))?;
        Ok(crate::bitcoin::build_xpub(&pb, &cc))
    }
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| Error::Env(format!("bad base64url: {e}")))
}

pub(crate) fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn row_to_account(row: &[SqlValue]) -> Account {
    let text = |i: usize| row.get(i).and_then(|v| v.as_text()).unwrap_or("").to_owned();
    let il = row
        .get(11)
        .and_then(|v| v.as_text())
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null);
    Account {
        id: text(0),
        wallet: text(1),
        name: text(2),
        index: row.get(3).and_then(|v| v.as_i64()).unwrap_or(0),
        kind: text(4),
        curve: text(5),
        path: text(6),
        address: text(7),
        uri: text(8),
        pubkey: text(9),
        chaincode: text(10),
        il,
        created: text(12),
        updated: text(13),
    }
}
