//! Monero accounts of imported-seed wallets (see [`crate::monero`]): their
//! view keys, and cold signing with the account's view-only wallet. Every
//! call takes the account `Id` and the wallet's unlock `Keys`: the keys are
//! derived from the seed each time, never stored.

use serde_json::Value;

use super::{ApiError, ApiResult};
use crate::Env;

/// The account named by `Id`, which must be a Monero account.
fn monero_account(env: &Env, params: &Value) -> Result<crate::models::account::Account, ApiError> {
    let id = params.get("Id").and_then(Value::as_str).ok_or_else(|| ApiError::new(400, "Id (account) required"))?;
    let account = crate::models::account::fetch(env, id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(404, "account not found"))?;
    if account.kind != "monero" {
        return Err(ApiError::new(400, format!("not a Monero account ({})", account.kind)));
    }
    Ok(account)
}

/// The account's keys, from its wallet's seed (unlocked by `Keys`), checked
/// against the public spend key the account records.
fn account_keys(env: &Env, account: &crate::models::account::Account, params: &Value) -> Result<outscript::monero::AccountKeys, ApiError> {
    let unlock = super::account::unlock_keys(params);
    if unlock.is_empty() {
        return Err(ApiError::new(400, "Keys (the wallet's unlock key) required"));
    }
    let seed = purecrypto::zeroize::Zeroizing::new(
        crate::models::wallet::decrypt_mnemonic_seed(env, &account.wallet, &unlock).map_err(|e| ApiError::new(400, e.to_string()))?,
    );
    let keys = crate::monero::account_keys(&seed, &account.path).map_err(ApiError::internal)?;
    if crate::models::account::b64url(keys.spend_public()) != account.pubkey {
        return Err(ApiError::new(500, "the seed doesn't give this account's key"));
    }
    Ok(keys)
}

/// A file parameter (hex or base64).
fn file_param(params: &Value, name: &str) -> Result<Option<Vec<u8>>, ApiError> {
    match params.get(name).and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        Some(text) => crate::monero::decode_file(text).map(Some).map_err(|e| ApiError::new(400, format!("{name}: {e}"))),
        None => Ok(None),
    }
}

fn required_file(params: &Value, name: &str) -> Result<Vec<u8>, ApiError> {
    file_param(params, name)?.ok_or_else(|| ApiError::new(400, format!("{name} required (hex or base64)")))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// `Account:moneroKeys {Id, Keys}` — what a view-only wallet of the account
/// is made from: the address, the secret view key and the public spend key
/// (`monero-wallet-cli --generate-from-view-key`, Feather's "view-only
/// wallet"). The spend key stays here.
pub fn keys(env: &Env, params: &Value) -> ApiResult {
    let account = monero_account(env, params)?;
    let keys = account_keys(env, &account, params)?;
    let (derivation, index) = crate::monero::parse_path(&account.path).map_err(ApiError::internal)?;
    Ok(serde_json::json!({
        "Address": account.address,
        "Derivation": derivation.name(),
        "Path": account.path,
        "AccountIndex": index,
        "SpendPublic": hex(keys.spend_public()),
        "ViewPublic": hex(&keys.view_public()),
        "ViewSecret": hex(keys.view_secret()),
    }))
}

/// `Account:moneroKeyImages {Id, Keys, Outputs}` — answer the view-only
/// wallet's output export (`export_outputs`, hex or base64) with the signed
/// key images of those outputs, for its `import_key_images`.
pub fn key_images(env: &Env, params: &Value) -> ApiResult {
    let account = monero_account(env, params)?;
    let outputs = required_file(params, "Outputs")?;
    let keys = account_keys(env, &account, params)?;
    let (file, count) = crate::monero::key_images(&keys, &outputs).map_err(|e| ApiError::new(400, e.to_string()))?;
    Ok(serde_json::json!({ "KeyImages": crate::monero::encode_file(&file), "Count": count }))
}

/// `Account:moneroDescribeTransfer {Id, Keys, Transfer}` — what the view-only
/// wallet's unsigned transaction set (`unsigned_monero_tx`, hex or base64)
/// would send: for each transaction its outputs (`Change` marking those
/// back to this account), the amount leaving the account and the fee, in
/// piconero (decimal strings). Show this before signing.
pub fn describe_transfer(env: &Env, params: &Value) -> ApiResult {
    let account = monero_account(env, params)?;
    let transfer = required_file(params, "Transfer")?;
    let keys = account_keys(env, &account, params)?;
    crate::monero::describe_transfer(&keys, &transfer).map_err(|e| ApiError::new(400, e.to_string()))
}

/// `Account:moneroSignTransfer {Id, Keys, Transfer, Outputs?}` — sign the
/// unsigned transaction set and return the signed one (`signed_monero_tx`,
/// for the view-only wallet's `submit_transfer`) with what was signed and
/// the transaction ids. `Outputs` is the view-only wallet's full output
/// export, needed once it has imported key images.
pub fn sign_transfer(env: &Env, params: &Value) -> ApiResult {
    let account = monero_account(env, params)?;
    let transfer = required_file(params, "Transfer")?;
    let outputs = file_param(params, "Outputs")?;
    let keys = account_keys(env, &account, params)?;
    let (file, summary) =
        crate::monero::sign_transfer(&keys, &transfer, outputs.as_deref()).map_err(|e| ApiError::new(400, e.to_string()))?;
    let mut reply = summary;
    reply["Signed"] = crate::monero::encode_file(&file);
    Ok(reply)
}
