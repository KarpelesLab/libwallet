//! Instruction builders: System (transfer, create account, durable nonces),
//! ComputeBudget, SPL Memo v2, SPL Token / Token-2022 `TransferChecked` and the
//! idempotent associated-token-account create.

use super::message::{AccountMeta, Instruction};
use super::Pubkey;
use crate::solana_spl::{program_id, ATA_PROGRAM_B58, COMPUTE_BUDGET_PROGRAM_B58, SPL_TOKEN_PROGRAM_B58, TOKEN_2022_PROGRAM_B58};

pub(crate) const SYSTEM_PROGRAM: Pubkey = [0u8; 32];
pub(crate) const MEMO_PROGRAM_B58: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
pub(crate) const MEMO_V1_PROGRAM_B58: &str = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo";
pub(crate) const SYSVAR_RECENT_BLOCKHASHES_B58: &str = "SysvarRecentB1ockHashes11111111111111111111";
pub(crate) const SYSVAR_RENT_B58: &str = "SysvarRent111111111111111111111111111111111";
/// Size of a nonce account (`nonce::State::size()`).
pub(crate) const NONCE_ACCOUNT_SIZE: u64 = 80;

fn system_ix(accounts: Vec<AccountMeta>, discriminant: u32, rest: &[u8]) -> Instruction {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(rest);
    Instruction { program_id: SYSTEM_PROGRAM, accounts, data }
}

/// `SystemInstruction::Transfer` (2).
pub(crate) fn transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    system_ix(vec![AccountMeta::ws(*from), AccountMeta::w(*to)], 2, &lamports.to_le_bytes())
}

/// `SystemInstruction::CreateAccount` (0): `from` funds a fresh `new` account
/// of `space` bytes owned by `owner`. Both sign.
pub(crate) fn create_account(from: &Pubkey, new: &Pubkey, lamports: u64, space: u64, owner: &Pubkey) -> Instruction {
    let mut rest = lamports.to_le_bytes().to_vec();
    rest.extend_from_slice(&space.to_le_bytes());
    rest.extend_from_slice(owner);
    system_ix(vec![AccountMeta::ws(*from), AccountMeta::ws(*new)], 0, &rest)
}

/// `CreateAccount` + `InitializeNonceAccount` (6): a durable-nonce account
/// whose nonce `authority` may advance or withdraw it.
pub(crate) fn create_nonce_account(from: &Pubkey, nonce: &Pubkey, authority: &Pubkey, lamports: u64) -> [Instruction; 2] {
    [
        create_account(from, nonce, lamports, NONCE_ACCOUNT_SIZE, &SYSTEM_PROGRAM),
        system_ix(
            vec![AccountMeta::w(*nonce), AccountMeta::r(program_id(SYSVAR_RECENT_BLOCKHASHES_B58)), AccountMeta::r(program_id(SYSVAR_RENT_B58))],
            6,
            authority,
        ),
    ]
}

/// `AdvanceNonceAccount` (4). Must be a durable-nonce transaction's first
/// instruction.
pub(crate) fn advance_nonce(nonce: &Pubkey, authority: &Pubkey) -> Instruction {
    system_ix(
        vec![AccountMeta::w(*nonce), AccountMeta::r(program_id(SYSVAR_RECENT_BLOCKHASHES_B58)), AccountMeta::rs(*authority)],
        4,
        &[],
    )
}

/// `WithdrawNonceAccount` (5).
pub(crate) fn withdraw_nonce(nonce: &Pubkey, authority: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    system_ix(
        vec![
            AccountMeta::w(*nonce),
            AccountMeta::w(*to),
            AccountMeta::r(program_id(SYSVAR_RECENT_BLOCKHASHES_B58)),
            AccountMeta::r(program_id(SYSVAR_RENT_B58)),
            AccountMeta::rs(*authority),
        ],
        5,
        &lamports.to_le_bytes(),
    )
}

/// `AuthorizeNonceAccount` (7).
pub(crate) fn authorize_nonce(nonce: &Pubkey, authority: &Pubkey, new_authority: &Pubkey) -> Instruction {
    system_ix(vec![AccountMeta::w(*nonce), AccountMeta::rs(*authority)], 7, new_authority)
}

/// `SetComputeUnitLimit`.
pub(crate) fn compute_unit_limit(units: u32) -> Instruction {
    Instruction { program_id: program_id(COMPUTE_BUDGET_PROGRAM_B58), accounts: vec![], data: crate::solana_spl::compute_budget_set_limit(units) }
}

/// `SetComputeUnitPrice`, in micro-lamports per compute unit (the priority
/// fee).
pub(crate) fn compute_unit_price(micro_lamports: u64) -> Instruction {
    Instruction { program_id: program_id(COMPUTE_BUDGET_PROGRAM_B58), accounts: vec![], data: crate::solana_spl::compute_budget_set_price(micro_lamports) }
}

/// SPL Memo v2: UTF-8 `text`, which every one of `signers` must sign.
pub(crate) fn memo(text: &str, signers: &[Pubkey]) -> Instruction {
    Instruction { program_id: program_id(MEMO_PROGRAM_B58), accounts: signers.iter().map(|s| AccountMeta::rs(*s)).collect(), data: text.as_bytes().to_vec() }
}

/// The token program a name or id selects: Token or Token-2022.
pub(crate) fn token_program(name: &str) -> Result<Pubkey, String> {
    match name {
        "spl-token" | "token" | SPL_TOKEN_PROGRAM_B58 => Ok(program_id(SPL_TOKEN_PROGRAM_B58)),
        "spl-token-2022" | "token-2022" | TOKEN_2022_PROGRAM_B58 => Ok(program_id(TOKEN_2022_PROGRAM_B58)),
        other => Err(format!("unknown token program {other:?} (spl-token or spl-token-2022)")),
    }
}

/// The associated token account of `owner` for `mint`.
pub(crate) fn ata(owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Result<Pubkey, String> {
    crate::solana_spl::derive_ata(owner, mint, token_program).ok_or_else(|| "cannot derive the associated token account".into())
}

/// ATA `CreateIdempotent` (1): `payer` creates `owner`'s token account for
/// `mint` unless it already exists.
pub(crate) fn create_ata_idempotent(payer: &Pubkey, owner: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Result<Instruction, String> {
    Ok(Instruction {
        program_id: program_id(ATA_PROGRAM_B58),
        accounts: vec![
            AccountMeta::ws(*payer),
            AccountMeta::w(ata(owner, mint, token_program)?),
            AccountMeta::r(*owner),
            AccountMeta::r(*mint),
            AccountMeta::r(SYSTEM_PROGRAM),
            AccountMeta::r(*token_program),
        ],
        data: vec![1],
    })
}

/// Token `TransferChecked` (12): `amount` base units from `source` to
/// `destination` (both token accounts), signed by `authority`. The program
/// checks `decimals` against the mint.
pub(crate) fn transfer_checked(
    token_program: &Pubkey,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::w(*source), AccountMeta::r(*mint), AccountMeta::w(*destination), AccountMeta::rs(*authority)],
        data,
    }
}
