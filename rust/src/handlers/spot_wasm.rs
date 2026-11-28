//! Browser (wasm32) twins of the spot ceremony handlers that must `.await` the
//! async Spot transport: `Wallet:initiateKeygen`, `Wallet:joinSign`,
//! `Wallet:reshare` and `Wallet:repairRemoteKey`. The
//! native `mod spot` is native-only (blocking threads + the sync Spot client),
//! so these small async twins live here and route through
//! [`crate::reshare_wasm`]. Param parsing + response shapes match the native
//! handlers in `handlers::spot` byte-for-byte.

use serde_json::{json, Value};

use crate::reshare_common::JoinPeer;
use crate::Env;

use super::{ApiError, ApiResult};

/// `Spot:status` (wasm) — start the Spot client if needed and report its
/// connection state. Sync (spot_start/connection_count/target_id are all sync on
/// wasm); mirrors [`crate::handlers::spot::status`]. Lets the browser confirm the
/// spotlib client actually comes online before running a ceremony.
pub fn status(env: &Env) -> ApiResult {
    let c = env.spot_start().map_err(ApiError::internal)?;
    let (total, online) = c.connection_count();
    Ok(json!({
        "online": online > 0,
        "target_id": c.target_id(),
        "connections": { "total": total, "online": online },
    }))
}

/// Parse the `peers` array into [`JoinPeer`]s (shared by both handlers).
fn parse_peers(params: &Value) -> Vec<JoinPeer> {
    params
        .get("peers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|p| JoinPeer {
                    spot_id: p.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                    moniker: p.get("moniker").and_then(Value::as_str).unwrap_or("").to_string(),
                    key: p.get("key").and_then(Value::as_str).unwrap_or("").to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `Wallet:initiateKeygen` (wasm) — see [`crate::handlers::spot::initiate_keygen`].
pub async fn initiate_keygen_async(env: &Env, params: &Value) -> ApiResult {
    let remote_key = params.get("remote_key").and_then(Value::as_str).unwrap_or("");
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let curve = params.get("curve").and_then(Value::as_str).unwrap_or("");
    let me_moniker = params.get("me_moniker").and_then(Value::as_str).unwrap_or("");
    let peers = parse_peers(params);
    if peers.is_empty() {
        return Err(ApiError::new(400, "peers is required"));
    }
    let (wlt_id, solana_address, pubkey) =
        crate::reshare_wasm::initiate_keygen(env, remote_key, &peers, name, curve, me_moniker)
            .await
            .map_err(|e| ApiError::new(500, e.to_string()))?;
    Ok(json!({ "wlt_id": wlt_id, "solana_address": solana_address, "pubkey": pubkey }))
}

/// `Wallet:joinSign` (wasm) — see [`crate::handlers::spot::join_sign`].
pub async fn join_sign_async(env: &Env, params: &Value) -> ApiResult {
    use base64::Engine;
    let wlt_id = params.get("wlt_id").and_then(Value::as_str).unwrap_or("");
    let remote_key = params.get("remote_key").and_then(Value::as_str).unwrap_or("");
    let curve = params.get("curve").and_then(Value::as_str).unwrap_or("");
    let digest_s = params.get("digest").and_then(Value::as_str).unwrap_or("");
    if wlt_id.is_empty() {
        return Err(ApiError::new(400, "wlt_id is required"));
    }
    let digest = base64::engine::general_purpose::STANDARD
        .decode(digest_s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(digest_s))
        .map_err(|_| ApiError::new(400, "invalid base64 digest"))?;
    let peers = parse_peers(params);
    if peers.is_empty() {
        return Err(ApiError::new(400, "peers is required"));
    }
    let sig = crate::reshare_wasm::join_sign(env, wlt_id, remote_key, &peers, curve, &digest)
        .await
        .map_err(|e| ApiError::new(500, e.to_string()))?;
    Ok(json!({ "signature": base64::engine::general_purpose::STANDARD.encode(sig) }))
}

/// The wallet id of a `Wallet/<id>:<action>` or `Wallet:<action>` request:
/// `WalletId` / `Id` from the params, else the id in the path.
fn wallet_id_of<'a>(path: &'a str, params: &'a Value) -> &'a str {
    params
        .get("WalletId")
        .or_else(|| params.get("Id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| path.strip_prefix("Wallet/").and_then(|r| r.split_once(':')).map(|(id, _)| id))
        .unwrap_or("")
}

/// `Wallet:reshare` (wasm) — see [`crate::handlers::spot::wallet_reshare`].
/// Same params (`Old`, `New`), same answer (the updated wallet).
pub async fn wallet_reshare_async(env: &Env, path: &str, params: &Value) -> ApiResult {
    let wallet_id = wallet_id_of(path, params);
    if wallet_id.is_empty() {
        return Err(ApiError::new(400, "wallet id required"));
    }
    let old: Vec<crate::sign::KeyDescription> = params.get("Old").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let new: Vec<crate::sign::KeyDescription> = params.get("New").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    if old.is_empty() || new.is_empty() {
        return Err(ApiError::new(400, "Old and New key lists are required"));
    }
    if crate::models::wallet::fetch(env, wallet_id).map_err(ApiError::internal)?.is_none() {
        return Err(ApiError::new(404, "wallet not found"));
    }
    crate::reshare_wasm::reshare(env, wallet_id, &old, &new).await.map_err(|e| ApiError::new(500, e.to_string()))?;
    let w = crate::models::wallet::fetch(env, wallet_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::new(404, "wallet not found"))?;
    Ok(serde_json::to_value(w).unwrap())
}

/// `Wallet:repairRemoteKey` (wasm) — see
/// [`crate::handlers::spot::repair_remote_key`].
pub async fn repair_remote_key_async(env: &Env, path: &str, params: &Value) -> ApiResult {
    let wallet_id = wallet_id_of(path, params);
    if wallet_id.is_empty() {
        return Err(ApiError::new(400, "wallet id required"));
    }
    let key = params.get("Key").and_then(Value::as_str).unwrap_or("");
    if key.is_empty() {
        return Err(ApiError::new(400, "Key (validated RemoteKey session) is required"));
    }
    let w = crate::models::wallet::repair_remote_key_async(env, wallet_id, key).await.map_err(|e| ApiError::new(500, e.to_string()))?;
    Ok(serde_json::to_value(w).unwrap())
}
