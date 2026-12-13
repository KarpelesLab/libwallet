//! Unsigned Solana transfer building, shared by `Transaction:signAndSend` (which
//! signs + broadcasts the message), `Transaction:validate` (which returns it) and
//! `Transaction:simulate` (which runs it through `simulateTransaction`). One
//! builder for the high-level tx fields — `from`/`to`/`amount`/`asset` — so the
//! preview and the send can never disagree about what gets signed.
//!
//! Async (chain I/O over `rpc::call_async`) so the browser's simulate path runs
//! the very same code; native callers drive it with `crate::rt::block_on`.

use serde_json::{json, Value};

use crate::models::account::Account;
use crate::models::network::Network;
use crate::txbuild::solana::online;
use crate::Env;

use super::ApiError;

/// An SPL mint resolved from a tx `asset`: its owning token program and
/// decimals, and optional on-chain transfer fee schedule.
pub(crate) struct SplMint {
    pub mint: [u8; 32],
    pub mint_b58: String,
    pub program: [u8; 32],
    pub decimals: u8,
    fee_config: Option<crate::solana_spl::TransferFeeConfig>,
}

/// A built, unsigned Solana transfer.
pub(crate) struct UnsignedSolana {
    /// The legacy message bytes — what the fee payer signs.
    pub message: Vec<u8>,
    /// Network fee in lamports (base signature fee + any priority fee).
    pub fee_lamports: u64,
    /// Token-2022 fee withheld from the recipient, in the mint's base units.
    pub transfer_fee: Option<u64>,
    pub cu_limit: u32,
    pub cu_price: u64,
    /// Gross amount: lamports, or the token's base units.
    pub amount: u64,
    /// Decimals of [`Self::amount`] (9 for SOL, the mint's for SPL).
    pub decimals: i64,
    /// The tx carried the MAX sentinel, resolved to [`Self::amount`].
    pub amount_was_max: bool,
    /// The SPL mint for a token transfer; `None` for native SOL.
    pub token: Option<SplMint>,
    /// Recipient owner (base58).
    pub to: String,
    /// Recipient ATA for an SPL transfer (provisioned in-tx when missing).
    pub recipient_ata: Option<[u8; 32]>,
    /// The recent blockhash the message is anchored on (base58).
    pub blockhash: String,
}

impl UnsignedSolana {
    /// Keep the network fee in SOL and any fee withheld by the mint separate.
    pub fn add_spl_fields(&self, out: &mut Value) {
        if self.token.is_none() {
            return;
        }
        out["computeUnitLimit"] = json!(self.cu_limit);
        out["computeUnitPrice"] = json!(self.cu_price);
        if let Some(fee) = self.transfer_fee {
            out["transferFee"] = json!(crate::Amount::new_raw(fee.into(), self.decimals));
            out["recipientAmount"] = json!(crate::Amount::new_raw((self.amount - fee).into(), self.decimals));
        }
    }

    /// Signing needs explicit approval of a nonzero token fee. A provided
    /// amount was already checked against the current epoch by the builder.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn require_reviewed_fee(&self, tx: &Value) -> Result<(), ApiError> {
        if self.transfer_fee.unwrap_or_default() > 0 && tx.get("transferFee").is_none() {
            return Err(ApiError::new(400, "review the Token-2022 fee with Transaction:simulate or Transaction:validate and supply transferFee"));
        }
        Ok(())
    }

    /// The wire transaction with an all-zero signature slot — what
    /// `simulateTransaction` (sigVerify false) and an external signer take.
    pub fn unsigned_tx(&self) -> Vec<u8> {
        crate::solana::assemble_tx(&self.message, &[0u8; 64])
    }
}

/// Whether an asset id names the chain's native coin (empty / "NATIVE" /
/// "<type>.<chainId>.NATIVE"), mirroring Go `isNativeAsset`.
pub(crate) fn is_native_asset(asset: &str) -> bool {
    asset.is_empty() || asset == "NATIVE" || asset.ends_with(".NATIVE")
}

/// Resolve a tx `asset` to an SPL mint (port of Go `resolveTokenAsset`, Solana
/// side). `None` for native SOL. Accepts a `tok-…` XUID, the canonical
/// "<type>.<chainId>.<mint>" asset key `Asset:list` returns, or a bare mint.
/// A mint missing from the Token table (Solana assets are discovered on-chain,
/// so most never are) is introspected on-chain: its owner names the token
/// program and byte 44 of the mint layout is its decimals.
pub(crate) async fn resolve_spl_asset(
    env: &Env,
    net: &Network,
    rpc: &str,
    asset: &str,
) -> Result<Option<SplMint>, ApiError> {
    if is_native_asset(asset) {
        return Ok(None);
    }
    let row = if xuid::Xuid::parse_prefix(asset, "tok").is_ok() {
        Some(
            crate::models::token::fetch(env, asset)
                .map_err(ApiError::internal)?
                .ok_or_else(|| ApiError::new(400, format!("token {asset} not found")))?,
        )
    } else {
        None
    };
    let mint_b58 = match &row {
        Some(t) => t.address.clone(),
        None => asset.rsplit('.').next().unwrap_or("").to_string(),
    };
    let mint = b58_32(&mint_b58)
        .map_err(|_| ApiError::new(400, format!("asset {asset:?} is not a native asset, tok-… XUID or SPL mint")))?;

    // Registered token row: the stored id (net-…) or the deterministic id of
    // the canonical "<type>.<chainId>" an ephemeral network carries.
    let row = match row {
        Some(r) => Some(r),
        None => {
            let mut found = None;
            for id in [net.id.clone(), crate::models::network::network_id_for(&net.kind, &net.chain_id)] {
                if id.is_empty() {
                    continue;
                }
                if let Some(t) = crate::models::token::lookup_by_mint(env, &id, &mint_b58).map_err(ApiError::internal)? {
                    found = Some(t);
                    break;
                }
            }
            found
        }
    };
    // A registered Token-1 mint has no fee extension. Token-2022 must
    // always be re-read because its fee schedule can change on chain.
    if let Some(t) = row.as_ref().filter(|t| t.kind == "spl-token") {
        let program = crate::solana_spl::token_program_for_type(&t.kind).map_err(|e| ApiError::new(400, e))?;
        let decimals = u8::try_from(t.decimals).map_err(|_| ApiError::new(400, "token decimals out of range"))?;
        return Ok(Some(SplMint { mint, mint_b58, program, decimals, fee_config: None }));
    }
    let info = online::mint_info(rpc, &mint_b58).await.map_err(|e| ApiError::new(502, e))?;
    if row.is_some_and(|t| t.kind != info.kind || u8::try_from(t.decimals) != Ok(info.decimals)) {
        return Err(ApiError::new(400, "registered token program or decimals disagree with the mint"));
    }
    Ok(Some(SplMint { mint, mint_b58, program: info.program, decimals: info.decimals, fee_config: info.transfer_fee }))
}

/// Build the unsigned transfer a tx describes (Go `buildSolanaTx`): a
/// SystemProgram transfer for native SOL, or for an SPL `asset` an idempotent
/// recipient-ATA create and checked transfer. Resolves the MAX amount
/// sentinel on native sends (balance − fee − rent reserves) and anchors the
/// message on a freshly fetched blockhash.
pub(crate) async fn build_unsigned(
    env: &Env,
    account: &Account,
    net: &Network,
    rpc: &str,
    tx: &Value,
) -> Result<UnsignedSolana, ApiError> {
    if account.kind != "solana" {
        return Err(ApiError::new(400, format!("account {} is {}, not solana", account.id, account.kind)));
    }
    let asset = tx.get("asset").and_then(Value::as_str).unwrap_or("");
    let token = resolve_spl_asset(env, net, rpc, asset).await?;
    let to_b58 = tx
        .get("to")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(400, "to is required"))?;
    let to = b58_32(to_b58)?;
    let from = crate::solana::pubkey_from_b64url(&account.pubkey).ok_or_else(|| ApiError::new(500, "bad account pubkey"))?;
    let amount_was_max = tx
        .get("amount")
        .and_then(|v| serde_json::from_value::<crate::Amount>(v.clone()).ok())
        .map(|a| a.is_max())
        .unwrap_or(false);

    let Some(token) = token else {
        // Native SOL, with the priority fee the caller set (computeUnitPrice,
        // else priorityLevel). A MAX send resolves to balance − fee − rent
        // reserve, the same math as Transaction:maxSendable (Go
        // `preflightSolanaNativeSend`).
        let cu_price = Box::pin(priority_price(rpc, tx, &[from, to])).await;
        let cu_limit = match pinned_cu_limit(tx) {
            Some(l) => l,
            None if cu_price > 0 => NATIVE_TRANSFER_CU_LIMIT,
            None => 0,
        };
        let fee = crate::solana_spl::fee_lamports(cu_limit, cu_price);
        let lamports = if amount_was_max {
            crate::solana::resolve_max_lamports(rpc, &account.address, to_b58, native_fee_lamports(tx).max(fee))
                .await
                .map_err(|e| ApiError::new(400, e.to_string()))?
        } else {
            amount_u64(tx, 9)?
        };
        let (blockhash, bh_b58) = recent_blockhash(rpc).await?;
        return Ok(UnsignedSolana {
            message: crate::solana::build_transfer_message_with_budget(&from, &to, lamports, &blockhash, cu_limit, cu_price),
            fee_lamports: fee,
            transfer_fee: None,
            cu_limit,
            cu_price,
            amount: lamports,
            decimals: 9,
            amount_was_max,
            token: None,
            to: to_b58.to_string(),
            recipient_ata: None,
            blockhash: bh_b58,
        });
    };

    // SPL. MAX is native-only — reject it rather than silently sending zero.
    if amount_was_max {
        return Err(ApiError::new(400, "MAX amount is not supported for SPL token sends"));
    }
    let amount = amount_u64(tx, i64::from(token.decimals))?;

    // Pin even a zero fee for a mint with the extension: an epoch
    // transition must not change the amount the recipient keeps.
    let transfer_fee = match token.fee_config {
        None => None,
        Some(config) if !config.is_active() => Some(0),
        Some(config) => {
            let reply = Box::pin(crate::rpc::call_async(rpc, "getEpochInfo", json!([{ "commitment": "confirmed" }])))
                .await
                .map_err(ApiError::internal)?;
            let epoch = reply["epoch"].as_u64().ok_or_else(|| ApiError::new(502, "getEpochInfo: missing epoch"))?;
            Some(config.fee_for_epoch(epoch, amount))
        }
    };
    if let Some(expected) = tx.get("transferFee") {
        let reviewed = super::simulate::amount_bigint(Some(expected), token.decimals.into())?;
        if reviewed != Some(transfer_fee.unwrap_or_default().into()) {
            return Err(ApiError::new(400, "transferFee differs from the current mint fee. Review the transfer again."));
        }
    }

    // A recipient token account would receive an ATA of its own that
    // nobody could spend from. The recipient must be the owner.
    online::check_token_recipient(rpc, to_b58).await.map_err(|e| ApiError::new(400, e))?;

    let sender_ata = crate::solana_spl::derive_ata(&from, &token.mint, &token.program)
        .ok_or_else(|| ApiError::new(500, "failed to derive sender ATA"))?;
    let recipient_ata = crate::solana_spl::derive_ata(&to, &token.mint, &token.program)
        .ok_or_else(|| ApiError::new(500, "failed to derive recipient ATA"))?;
    let cu_price = Box::pin(priority_price(rpc, tx, &[from, sender_ata, recipient_ata])).await;
    let (blockhash, bh_b58) = recent_blockhash(rpc).await?;
    let build = |limit, price| {
        crate::solana_spl::build_spl_transfer_message_with_fee(
            &from, &to, &token.mint, &sender_ata, &recipient_ata, &token.program,
            amount, token.decimals, &blockhash, limit, price, transfer_fee,
        )
    };
    let cu_limit = match pinned_cu_limit(tx) {
        Some(limit) => limit,
        None => {
            // Include a price instruction when needed, but avoid charging
            // the simulation for the generous draft limit at the real price.
            let draft = build(200_000, u64::from(cu_price > 0));
            let raw = crate::solana::assemble_tx(&draft, &[0; 64]);
            let sim = Box::pin(super::simulate::run_solana_simulation(rpc, &raw, true)).await;
            spl_limit(&sim)
        }
    };
    let message = build(cu_limit, cu_price);
    Ok(UnsignedSolana {
        message,
        fee_lamports: crate::solana_spl::fee_lamports(cu_limit, cu_price),
        transfer_fee,
        cu_limit,
        cu_price,
        amount,
        decimals: token.decimals as i64,
        amount_was_max,
        token: Some(token),
        to: to_b58.to_string(),
        recipient_ata: Some(recipient_ata),
        blockhash: bh_b58,
    })
}

/// Compute units a native SOL transfer is given when it carries a priority
/// fee and the caller set no limit: the transfer (~150 CU) and the two
/// ComputeBudget instructions (~150 CU each), with room to spare. The priority
/// fee is paid on the limit, so it is kept tight.
pub(crate) const NATIVE_TRANSFER_CU_LIMIT: u32 = 1_000;

/// The caller's `computeUnitLimit`, when set (> 0).
fn pinned_cu_limit(tx: &Value) -> Option<u32> {
    tx.get("computeUnitLimit").and_then(Value::as_u64).filter(|v| *v > 0).map(|v| v.min(u64::from(MAX_CU_LIMIT)) as u32)
}

/// The most compute units a transaction can ask for.
const MAX_CU_LIMIT: u32 = 1_400_000;

/// The priority fee (microlamports per CU) the caller set: `computeUnitPrice`
/// when > 0; else `priorityLevel` `low` / `medium` / `high`, the 25th / 50th
/// / 75th percentile of the fees recently paid to write the accounts this
/// transaction writes (`getRecentPrioritizationFees`); else (`none`, unset,
/// or a node that can't say) none.
pub(crate) async fn priority_price(rpc: &str, tx: &Value, writable: &[[u8; 32]]) -> u64 {
    if let Some(p) = tx.get("computeUnitPrice").and_then(Value::as_u64).filter(|p| *p > 0) {
        return p;
    }
    let pct = match tx.get("priorityLevel").and_then(Value::as_str).unwrap_or("") {
        "low" => 25,
        "medium" => 50,
        "high" => 75,
        _ => return 0,
    };
    let accounts: Vec<String> = writable.iter().map(|a| bs58::encode(a).into_string()).collect();
    let Ok(reply) = crate::rpc::call_async(rpc, "getRecentPrioritizationFees", json!([accounts])).await else {
        return 0;
    };
    let mut fees: Vec<u64> = reply
        .as_array()
        .map(|a| a.iter().filter_map(|f| f.get("prioritizationFee").and_then(Value::as_u64)).collect())
        .unwrap_or_default();
    percentile(&mut fees, pct)
}

/// The `pct`th percentile (nearest rank) of `values`; 0 when empty.
fn percentile(values: &mut [u64], pct: usize) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let rank = (pct * values.len()).div_ceil(100).max(1);
    values[rank - 1]
}

/// Whether a Solana account exists (`getAccountInfo` value non-null). `None`
/// when the node can't say.
pub(crate) async fn account_exists(rpc: &str, address: &str) -> Option<bool> {
    let info = crate::rpc::call_async(rpc, "getAccountInfo", json!([address, { "encoding": "base64" }]))
        .await
        .ok()?;
    Some(info.get("value").map(|v| !v.is_null()).unwrap_or(false))
}

/// Reserve 10% or 1,000 CU, whichever is larger. A node that cannot
/// measure the draft leaves the conservative ATA-creation budget in place.
fn spl_limit(sim: &Value) -> u32 {
    match sim["unitsConsumed"].as_u64() {
        Some(n) if sim["willRevert"] == false && (1..=u64::from(MAX_CU_LIMIT)).contains(&n) => {
            (n + n.div_ceil(10).max(1_000)).min(u64::from(MAX_CU_LIMIT)) as u32
        }
        _ => crate::solana_spl::SPL_DEFAULT_CU_LIMIT,
    }
}

/// A recent blockhash (finalized, matching Go's commitment), raw and base58.
async fn recent_blockhash(rpc: &str) -> Result<([u8; 32], String), ApiError> {
    let bh = crate::rpc::call_async(rpc, "getLatestBlockhash", json!([{ "commitment": "finalized" }]))
        .await
        .map_err(ApiError::internal)?;
    let bh_b58 = bh
        .get("value")
        .and_then(|v| v.get("blockhash"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(502, "no blockhash in getLatestBlockhash response"))?;
    Ok((b58_32(bh_b58)?, bh_b58.to_string()))
}

/// The fee (lamports) a MAX native send reserves: the caller's `fee` Amount when
/// present, else the flat base signature fee (Go's priority-inclusive `tx.Fee`
/// with a 5000 fallback).
fn native_fee_lamports(tx: &Value) -> u64 {
    tx.get("fee")
        .and_then(|v| serde_json::from_value::<crate::Amount>(v.clone()).ok())
        .and_then(|a| a.value().and_then(|b| u64::try_from(b).ok()))
        .unwrap_or(crate::solana::SOLANA_BASE_FEE_LAMPORTS)
}

/// The tx `amount` ({v,e,f} object or decimal string) as u64 base units of an
/// asset with `decimals` decimals (see [`super::simulate::amount_bigint`]).
fn amount_u64(tx: &Value, decimals: i64) -> Result<u64, ApiError> {
    let v = tx.get("amount").ok_or_else(|| ApiError::new(400, "amount is required"))?;
    let bi = super::simulate::amount_bigint(Some(v), decimals)?.ok_or_else(|| ApiError::new(400, "invalid amount"))?;
    u64::try_from(&bi).map_err(|_| ApiError::new(400, "amount exceeds representable u64 base units"))
}

/// Decode a base58 string into a 32-byte array (Solana pubkey / blockhash).
fn b58_32(s: &str) -> Result<[u8; 32], ApiError> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| ApiError::new(400, format!("bad base58 32-byte value: {s}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spl_compute_margin_fallback_and_cap() {
        let measured = |n| spl_limit(&json!({"unitsConsumed":n, "willRevert":false}));
        assert_eq!(measured(6_200), 7_200);
        assert_eq!(measured(15_001), 16_502);
        assert_eq!(measured(1_300_000), MAX_CU_LIMIT);
        assert_eq!(measured(0), crate::solana_spl::SPL_DEFAULT_CU_LIMIT);
        assert_eq!(spl_limit(&json!({"willRevert":true, "unitsConsumed":7})), crate::solana_spl::SPL_DEFAULT_CU_LIMIT);
        assert_eq!(spl_limit(&json!({})), crate::solana_spl::SPL_DEFAULT_CU_LIMIT);
    }
}
