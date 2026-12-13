//! Online helpers (async; native and wasm through `rpc::call_async`). Nothing
//! here runs unless the caller asks: building and signing are offline.

use base64::Engine as _;
use serde_json::{json, Value};

use super::message::Transaction;
use super::spec::{b58_32, format_units, InstructionSpec, MessageSpec, U64};
use super::{ix, Pubkey};
use crate::solana_spl::{SPL_TOKEN_PROGRAM_B58, TOKEN_2022_PROGRAM_B58};

/// The default Solana mainnet RPC (the seeded network's endpoint).
pub(crate) fn default_rpc() -> String {
    crate::models::network::modchain_rpc("solana")
}

/// The caller's RPC URL (validated) or the default.
pub(crate) fn rpc_url(given: Option<&str>) -> Result<String, String> {
    match given.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => {
            crate::models::network::validate_rpc_url(u).map_err(|e| e.to_string())?;
            Ok(u.to_string())
        }
        None => Ok(default_rpc()),
    }
}

async fn call(rpc: &str, method: &str, params: Value) -> Result<Value, String> {
    // Boxed: the transport's future is large, and these helpers nest it.
    Box::pin(crate::rpc::call_async(rpc, method, params)).await.map_err(|e| e.to_string())
}

fn b58(k: &[u8]) -> String {
    bs58::encode(k).into_string()
}

/// `getLatestBlockhash`: the blockhash (base58) and the last block height at
/// which a transaction anchored on it is accepted.
pub(crate) async fn latest_blockhash(rpc: &str) -> Result<(String, u64), String> {
    let v = call(rpc, "getLatestBlockhash", json!([{ "commitment": "finalized" }])).await?;
    let bh = v["value"]["blockhash"].as_str().ok_or("no blockhash in getLatestBlockhash reply")?;
    b58_32(bh, "blockhash")?;
    Ok((bh.to_string(), v["value"]["lastValidBlockHeight"].as_u64().unwrap_or(0)))
}

/// An account as `getAccountInfo` returns it.
pub(crate) struct AccountInfo {
    pub owner: String,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// `getAccountInfo` (base64); `None` when the account doesn't exist.
pub(crate) async fn account_info(rpc: &str, address: &str) -> Result<Option<AccountInfo>, String> {
    let v = call(rpc, "getAccountInfo", json!([address, { "encoding": "base64", "commitment": "confirmed" }])).await?;
    let Some(value) = v.get("value").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let data = value["data"][0].as_str().ok_or_else(|| format!("account {address}: no data in reply"))?;
    Ok(Some(AccountInfo {
        owner: value["owner"].as_str().unwrap_or("").to_string(),
        lamports: value["lamports"].as_u64().unwrap_or(0),
        data: base64::engine::general_purpose::STANDARD.decode(data).map_err(|e| format!("account {address}: bad base64 data: {e}"))?,
    }))
}

/// A durable-nonce account's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NonceState {
    pub authority: Pubkey,
    /// The current nonce: what a transaction using it is anchored on.
    pub nonce: [u8; 32],
    pub lamports_per_signature: u64,
}

/// Parse a nonce account (`nonce::state::Versions`, 80 bytes): version u32,
/// state u32 (1 = initialized), authority, durable nonce, fee calculator.
pub(crate) fn parse_nonce_account(owner: &str, data: &[u8]) -> Result<NonceState, String> {
    if owner != "11111111111111111111111111111111" {
        return Err(format!("not a nonce account: owned by {owner}, not the System program"));
    }
    if data.len() != 80 {
        return Err(format!("not a nonce account: {} bytes of data, not 80", data.len()));
    }
    if u32::from_le_bytes(data[4..8].try_into().expect("4")) != 1 {
        return Err("the nonce account is not initialized".into());
    }
    Ok(NonceState {
        authority: data[8..40].try_into().expect("32"),
        nonce: data[40..72].try_into().expect("32"),
        lamports_per_signature: u64::from_le_bytes(data[72..80].try_into().expect("8")),
    })
}

pub(crate) async fn nonce_state(rpc: &str, account: &str) -> Result<NonceState, String> {
    let a = account_info(rpc, account).await?.ok_or_else(|| format!("nonce account {account} does not exist"))?;
    parse_nonce_account(&a.owner, &a.data)
}

/// The Address Lookup Table program, which owns every lookup table.
pub(crate) const ALT_PROGRAM_B58: &str = "AddressLookupTab1e1111111111111111111111111";
/// `LOOKUP_TABLE_META_SIZE`: the metadata before the addresses.
const LOOKUP_TABLE_META_SIZE: usize = 56;

/// An address lookup table account's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LookupTableState {
    /// `u64::MAX` while the table is active.
    pub deactivation_slot: u64,
    pub last_extended_slot: u64,
    pub last_extended_slot_start_index: u8,
    /// `None` once the table is frozen.
    pub authority: Option<Pubkey>,
    pub addresses: Vec<Pubkey>,
}

impl LookupTableState {
    pub(crate) fn is_active(&self) -> bool {
        self.deactivation_slot == u64::MAX
    }
}

/// Parse a lookup table account (`ProgramState`, as the Address Lookup Table
/// program and `@solana/web3.js` `AddressLookupTableAccount.deserialize` lay
/// it out): a u32 tag (0 uninitialized, 1 lookup table), then
/// `LookupTableMeta` — deactivation slot u64, last extended slot u64, its
/// start index u8, the authority as `Option<Pubkey>` (a 0/1 byte, then 32
/// bytes when present), padding — in the first 56 bytes, then the addresses,
/// 32 bytes each.
pub(crate) fn parse_lookup_table(owner: &str, data: &[u8]) -> Result<LookupTableState, String> {
    if owner != ALT_PROGRAM_B58 {
        return Err(format!("not an address lookup table: owned by {owner}, not the Address Lookup Table program"));
    }
    if data.len() < LOOKUP_TABLE_META_SIZE {
        return Err(format!("not an address lookup table: {} bytes of data", data.len()));
    }
    match u32::from_le_bytes(data[0..4].try_into().expect("4")) {
        1 => {}
        0 => return Err("the address lookup table is not initialized".into()),
        t => return Err(format!("not an address lookup table: state {t}")),
    }
    let rest = &data[LOOKUP_TABLE_META_SIZE..];
    if rest.len() % 32 != 0 {
        return Err(format!("bad address lookup table: {} address bytes is not a multiple of 32", rest.len()));
    }
    let authority = match data[21] {
        0 => None,
        1 => Some(data[22..54].try_into().expect("32")),
        b => return Err(format!("bad address lookup table: authority tag {b}")),
    };
    Ok(LookupTableState {
        deactivation_slot: u64::from_le_bytes(data[4..12].try_into().expect("8")),
        last_extended_slot: u64::from_le_bytes(data[12..20].try_into().expect("8")),
        last_extended_slot_start_index: data[20],
        authority,
        addresses: rest.chunks_exact(32).map(|c| c.try_into().expect("32")).collect(),
    })
}

/// Online, opt-in: fetch and parse the lookup table at `account`.
pub(crate) async fn lookup_table(rpc: &str, account: &str) -> Result<LookupTableState, String> {
    b58_32(account, "lookup table")?;
    let a = account_info(rpc, account).await?.ok_or_else(|| format!("lookup table {account} does not exist"))?;
    parse_lookup_table(&a.owner, &a.data).map_err(|e| format!("{account}: {e}"))
}

/// A lookup table as JSON: `{account, addresses, authority, active,
/// deactivationSlot, lastExtendedSlot, lastExtendedSlotStartIndex}`.
pub(crate) fn lookup_table_json(account: &str, st: &LookupTableState) -> Value {
    json!({
        "account": account,
        "addresses": st.addresses.iter().map(|a| b58(a)).collect::<Vec<_>>(),
        "authority": st.authority.map(|a| b58(&a)),
        "active": st.is_active(),
        "deactivationSlot": st.deactivation_slot.to_string(),
        "lastExtendedSlot": st.last_extended_slot.to_string(),
        "lastExtendedSlotStartIndex": st.last_extended_slot_start_index,
    })
}

/// `getMinimumBalanceForRentExemption(space)`.
pub(crate) async fn rent_exemption(rpc: &str, space: u64) -> Result<u64, String> {
    call(rpc, "getMinimumBalanceForRentExemption", json!([space])).await?.as_u64().ok_or_else(|| "bad rent reply".into())
}

pub(crate) async fn account_exists(rpc: &str, address: &str) -> Result<bool, String> {
    Ok(account_info(rpc, address).await?.is_some())
}

/// The ATA of `owner` for `mint` and whether it exists.
pub(crate) async fn ata_exists(rpc: &str, owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Result<(Pubkey, bool), String> {
    let ata = ix::ata(owner, mint, token_program)?;
    Ok((ata, account_exists(rpc, &b58(&ata)).await?))
}

/// What a mint account says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MintInfo {
    pub program: Pubkey,
    /// `spl-token` | `spl-token-2022`.
    pub kind: &'static str,
    pub decimals: u8,
    /// The fee schedule is present only on Token-2022 mints with this extension.
    pub transfer_fee: Option<crate::solana_spl::TransferFeeConfig>,
}

/// Parse a mint: its owner names the program, byte 44 is the decimals.
pub(crate) fn parse_mint(owner: &str, data: &[u8]) -> Result<MintInfo, String> {
    let kind = match owner {
        SPL_TOKEN_PROGRAM_B58 => "spl-token",
        TOKEN_2022_PROGRAM_B58 => "spl-token-2022",
        _ => return Err(format!("not a token mint: owned by {owner}")),
    };
    // A Token mint is 82 bytes; a Token-2022 mint with extensions is longer,
    // with account type 1 (Mint) at byte 165. 165 bytes is a token account.
    let is_mint = data.len() == 82 || (data.len() > 165 && data[165] == 1);
    if !is_mint || data[45] != 1 {
        return Err("not an initialized token mint".into());
    }
    let transfer_fee = if kind == "spl-token-2022" { crate::solana_spl::token2022_transfer_fee(data)? } else { None };
    Ok(MintInfo { program: ix::token_program(kind)?, kind, decimals: data[44], transfer_fee })
}

pub(crate) async fn mint_info(rpc: &str, mint: &str) -> Result<MintInfo, String> {
    let a = account_info(rpc, mint).await?.ok_or_else(|| format!("mint {mint} does not exist"))?;
    parse_mint(&a.owner, &a.data)
}

/// Refuse a token account as a token recipient: tokens go to the ATA derived
/// from the recipient, and the ATA of a token account is spendable by no one.
pub(crate) async fn check_token_recipient(rpc: &str, to: &str) -> Result<(), String> {
    if let Some(a) = account_info(rpc, to).await? {
        if a.owner == SPL_TOKEN_PROGRAM_B58 || a.owner == TOKEN_2022_PROGRAM_B58 {
            return Err(format!("recipient {to} is a token account, not a wallet address; send to the wallet that owns it"));
        }
    }
    Ok(())
}

/// `getFeeForMessage`: the fee the network charges for `message` (base64),
/// `None` when the node cannot say (e.g. an expired blockhash).
pub(crate) async fn fee_for_message(rpc: &str, message: &[u8]) -> Result<Option<u64>, String> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(message);
    let v = call(rpc, "getFeeForMessage", json!([b64, { "commitment": "confirmed" }])).await?;
    Ok(v["value"].as_u64())
}

/// `simulateTransaction`. Without `sig_verify` the node swaps in a fresh
/// blockhash (unless the tx uses a durable nonce, which must stay), so an
/// unsigned or partially signed tx can be simulated.
pub(crate) async fn simulate(rpc: &str, tx: &Transaction, sig_verify: bool) -> Result<Value, String> {
    let durable = super::preview::preview(tx)["durableNonce"].is_object();
    let mut cfg = json!({ "encoding": "base64", "commitment": "confirmed", "sigVerify": sig_verify });
    if !sig_verify && !durable {
        cfg["replaceRecentBlockhash"] = json!(true);
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(tx.serialize());
    let v = call(rpc, "simulateTransaction", json!([b64, cfg])).await?;
    let value = &v["value"];
    Ok(json!({
        "ok": value["err"].is_null(),
        "err": value["err"],
        "logs": value["logs"],
        "unitsConsumed": value["unitsConsumed"],
    }))
}

/// `sendTransaction`, only once every required signature is present and
/// valid. Returns the transaction signature (its id).
pub(crate) async fn send(rpc: &str, tx: &Transaction) -> Result<String, String> {
    let missing: Vec<String> = super::sign::slot_states(tx).into_iter().filter(|(_, s)| *s != "signed").map(|(pk, s)| format!("{} ({s})", b58(&pk))).collect();
    if !missing.is_empty() {
        return Err(format!("not fully signed: {}", missing.join(", ")));
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(tx.serialize());
    let v = call(rpc, "sendTransaction", json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }])).await?;
    let sig = v.as_str().ok_or("bad sendTransaction reply")?;
    let expected = b58(&tx.signatures[0]);
    if sig != expected {
        return Err(format!("the node reported signature {sig}, expected {expected}"));
    }
    Ok(sig.to_string())
}

/// Fill in what an offline spec leaves out, from the network: a blockhash
/// (when neither it nor a nonce is given), the nonce value (checking the
/// authority), the rent of new accounts, each token transfer's decimals and
/// program (checked against the mint when given), the addresses of each
/// lookup table given without them (v0). Refuses a token recipient
/// that is a token account and Token-2022 mints with an active transfer fee.
/// Only missing values are fetched. Returns notes for the user.
pub(crate) async fn prepare(rpc: &str, spec: &mut MessageSpec) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    match &mut spec.nonce {
        Some(n) => {
            if n.value.is_none() {
                let st = nonce_state(rpc, &n.account).await?;
                if st.authority != b58_32(&n.authority, "nonce.authority")? {
                    return Err(format!("nonce account {} is controlled by {}, not {}", n.account, b58(&st.authority), n.authority));
                }
                n.value = Some(b58(&st.nonce));
            }
        }
        None => {
            if spec.recent_blockhash.is_none() {
                let (bh, height) = latest_blockhash(rpc).await?;
                notes.push(format!("blockhash {bh}: the transaction must land by block height {height} (about a minute)"));
                spec.recent_blockhash = Some(bh);
            }
        }
    }
    if !spec.address_lookup_tables.is_empty() && !spec.is_v0()? {
        return Err("addressLookupTables need version \"v0\"".into());
    }
    for (i, t) in spec.address_lookup_tables.iter_mut().enumerate() {
        if t.addresses.is_some() {
            continue;
        }
        let st = lookup_table(rpc, &t.account).await.map_err(|e| format!("addressLookupTables[{i}]: {e}"))?;
        if !st.is_active() {
            notes.push(format!("lookup table {} is being deactivated (since slot {}): a transaction using it fails once that finishes", t.account, st.deactivation_slot));
        }
        notes.push(format!("lookup table {}: {} addresses", t.account, st.addresses.len()));
        t.addresses = Some(st.addresses.iter().map(|a| b58(a)).collect());
    }
    let fee_payer = spec.fee_payer.clone();
    for (i, s) in spec.instructions.iter_mut().enumerate() {
        match s {
            InstructionSpec::CreateNonceAccount { lamports, amount, .. } if lamports.is_none() && amount.is_none() => {
                let r = rent_exemption(rpc, ix::NONCE_ACCOUNT_SIZE).await?;
                notes.push(format!("instructions[{i}]: funding the nonce account with its rent-exempt minimum, {} SOL", format_units(r, 9)));
                *lamports = Some(U64(r));
            }
            InstructionSpec::CreateAccount { lamports, amount, space, .. } if lamports.is_none() && amount.is_none() => {
                let r = rent_exemption(rpc, space.0).await?;
                notes.push(format!("instructions[{i}]: funding the new account with its rent-exempt minimum, {} SOL", format_units(r, 9)));
                *lamports = Some(U64(r));
            }
            InstructionSpec::TokenTransfer { to, mint, decimals, token_program, create_recipient_ata, payer, .. } => {
                let info = mint_info(rpc, mint).await.map_err(|e| format!("instructions[{i}]: {e}"))?;
                if info.transfer_fee.is_some_and(|cfg| cfg.is_active()) {
                    return Err(format!("instructions[{i}]: Token-2022 mint {mint} charges a transfer fee, which a plain TransferChecked cannot pay"));
                }
                if let Some(p) = token_program.as_deref() {
                    if ix::token_program(p)? != info.program {
                        return Err(format!("instructions[{i}]: mint {mint} belongs to {}, not {p}", info.kind));
                    }
                }
                if let Some(d) = *decimals {
                    if d != info.decimals {
                        return Err(format!("instructions[{i}]: mint {mint} has {} decimals, not {d}", info.decimals));
                    }
                }
                *decimals = Some(info.decimals);
                *token_program = Some(info.kind.to_string());
                check_token_recipient(rpc, to).await.map_err(|e| format!("instructions[{i}]: {e}"))?;
                let (ata, exists) = ata_exists(rpc, &b58_32(to, "to")?, &b58_32(mint, "mint")?, &info.program).await?;
                if !exists {
                    if *create_recipient_ata {
                        let rent = rent_exemption(rpc, if info.kind == "spl-token" { 165 } else { 170 }).await.unwrap_or(0);
                        let p = payer.as_deref().unwrap_or(&fee_payer);
                        notes.push(format!(
                            "instructions[{i}]: the recipient's token account {} does not exist yet; {p} pays about {} SOL to create it",
                            b58(&ata),
                            format_units(rent, 9)
                        ));
                    } else {
                        return Err(format!("instructions[{i}]: the recipient's token account {} does not exist and createRecipientAta is false", b58(&ata)));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(notes)
}
