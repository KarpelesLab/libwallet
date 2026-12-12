//! The JSON message spec (see the module docs of `txbuild::solana` for the
//! shape) and its lowering to instructions.

use serde::{Deserialize, Serialize};

use super::ix;
use super::message::{AccountMeta, Instruction, TableContents};
use super::Pubkey;

/// A u64 given as a JSON number or a decimal string (JSON numbers above 2^53
/// lose precision in JavaScript, so amounts may come as strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(into = "String")]
pub(crate) struct U64(pub u64);

impl From<U64> for String {
    fn from(v: U64) -> String {
        v.0.to_string()
    }
}

impl<'de> Deserialize<'de> for U64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            N(u64),
            S(String),
        }
        match Raw::deserialize(d)? {
            Raw::N(n) => Ok(U64(n)),
            Raw::S(s) => s.trim().parse().map(U64).map_err(|_| serde::de::Error::custom(format!("{s:?} is not a whole number"))),
        }
    }
}

/// A message to build.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MessageSpec {
    /// Pays the fee; always the first signer.
    pub fee_payer: String,
    /// The recent blockhash (base58). Exactly one of this and `nonce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_blockhash: Option<String>,
    /// Durable nonce: `AdvanceNonceAccount` goes first and the nonce value
    /// stands in for the blockhash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<NonceSpec>,
    pub instructions: Vec<InstructionSpec>,
    /// `legacy` (the default) or `v0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// v0 only: address lookup tables to load accounts from, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_lookup_tables: Vec<LookupTableSpec>,
    /// Held keys (KeySource handles) to sign with. Each signs the slot of
    /// its public key, if the message requires it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NonceSpec {
    pub account: String,
    pub authority: String,
    /// The nonce account's current nonce (base58), which the message is
    /// anchored on. Offline it must be given; `prepare` fetches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// An address lookup table: its account and the addresses it holds, in
/// order. Offline the addresses must be given; `prepare` fetches them.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LookupTableSpec {
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Vec<String>>,
}

/// The most addresses a lookup table holds (`LOOKUP_TABLE_MAX_ADDRESSES`).
pub(crate) const LOOKUP_TABLE_MAX_ADDRESSES: usize = 256;

impl LookupTableSpec {
    /// The table's contents; `what` names it in errors.
    pub(crate) fn contents(&self, what: &str) -> Result<TableContents, String> {
        let account = b58_32(&self.account, &format!("{what}.account"))?;
        let list = self.addresses.as_ref().ok_or_else(|| format!("{what}.addresses is required offline; prepare fetches it"))?;
        if list.len() > LOOKUP_TABLE_MAX_ADDRESSES {
            return Err(format!("{what}.addresses: {} addresses (a lookup table holds at most {LOOKUP_TABLE_MAX_ADDRESSES})", list.len()));
        }
        let addresses = list.iter().enumerate().map(|(j, a)| b58_32(a, &format!("{what}.addresses[{j}]"))).collect::<Result<Vec<_>, _>>()?;
        Ok(TableContents { account, addresses })
    }
}

/// Lookup tables given as `[{account, addresses}]` (as in a spec, or as
/// `online::lookup_table_json` gives them: other fields are ignored), to
/// resolve a v0 message's lookups.
pub(crate) fn tables_from_json(v: &serde_json::Value) -> Result<Vec<TableContents>, String> {
    #[derive(Deserialize)]
    struct Entry {
        account: String,
        #[serde(default)]
        addresses: Option<Vec<String>>,
    }
    if v.is_null() {
        return Ok(Vec::new());
    }
    let list: Vec<Entry> = serde_json::from_value(v.clone()).map_err(|e| format!("bad addressLookupTables: {e}"))?;
    list.into_iter()
        .enumerate()
        .map(|(i, e)| LookupTableSpec { account: e.account, addresses: e.addresses }.contents(&format!("addressLookupTables[{i}]")))
        .collect()
}

/// An account of a raw instruction.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RawAccount {
    pub pubkey: String,
    #[serde(default)]
    pub signer: bool,
    #[serde(default)]
    pub writable: bool,
}

/// One instruction, tagged by `type`. Lamport amounts are `lamports` (base
/// units) or `amount` (a decimal SOL string, exact: "0.5" is 500000000).
/// Token amounts are `baseUnits` or `amount` (decimal, scaled by the mint's
/// decimals, never rounded).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub(crate) enum InstructionSpec {
    Transfer {
        from: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lamports: Option<U64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
    },
    CreateAccount {
        from: String,
        new_account: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lamports: Option<U64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
        space: U64,
        owner: String,
    },
    /// CreateAccount + InitializeNonceAccount. Without lamports, `prepare`
    /// fills in the rent-exempt minimum.
    CreateNonceAccount {
        from: String,
        nonce_account: String,
        authority: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lamports: Option<U64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
    },
    AdvanceNonce {
        nonce_account: String,
        authority: String,
    },
    WithdrawNonce {
        nonce_account: String,
        authority: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lamports: Option<U64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
    },
    AuthorizeNonce {
        nonce_account: String,
        authority: String,
        new_authority: String,
    },
    ComputeUnitLimit {
        units: u32,
    },
    /// The priority fee, in micro-lamports per compute unit.
    ComputeUnitPrice {
        micro_lamports: U64,
    },
    Memo {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        signers: Vec<String>,
    },
    /// Send tokens to the wallet `to` (never a token account: its associated
    /// token account is derived), from `source` or `owner`'s ATA.
    TokenTransfer {
        owner: String,
        to: String,
        mint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_units: Option<U64>,
        /// Offline: required. `prepare` reads it from the mint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
        /// `spl-token` / `spl-token-2022` (or the program id). Offline:
        /// required. `prepare` reads it from the mint's owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_program: Option<String>,
        /// Create the recipient's ATA (idempotent) first. Default true.
        #[serde(default = "yes")]
        create_recipient_ata: bool,
        /// Who pays the ATA rent; default the fee payer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payer: Option<String>,
        /// The source token account; default `owner`'s ATA.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    /// Idempotent ATA create on its own.
    CreateAta {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payer: Option<String>,
        owner: String,
        mint: String,
        token_program: String,
    },
    /// Anything else. `data` in `encoding` hex (default), base58 or base64.
    Raw {
        program_id: String,
        #[serde(default)]
        accounts: Vec<RawAccount>,
        #[serde(default)]
        data: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoding: Option<String>,
    },
}

fn yes() -> bool {
    true
}

/// A base58 32-byte key.
pub(crate) fn b58_32(s: &str, what: &str) -> Result<Pubkey, String> {
    bs58::decode(s.trim())
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| format!("{what}: {s:?} is not a base58 32-byte key"))
}

/// Exact decimal → base units: "1.5" at 6 decimals is 1500000. More
/// fractional digits than `decimals` is an error, never rounded.
pub(crate) fn parse_decimal(s: &str, decimals: u8) -> Result<u64, String> {
    let t = s.trim();
    let (int, frac) = t.split_once('.').unwrap_or((t, ""));
    let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (int.is_empty() && frac.is_empty()) || !digits(int) || !digits(frac) {
        return Err(format!("amount {s:?} is not a plain decimal number"));
    }
    if frac.len() > decimals as usize {
        return Err(format!("amount {s:?} has more than {decimals} decimals"));
    }
    let mut v: u128 = 0;
    for b in int.bytes().chain(frac.bytes()).chain(std::iter::repeat_n(b'0', decimals as usize - frac.len())) {
        v = v.checked_mul(10).and_then(|v| v.checked_add(u128::from(b - b'0'))).ok_or_else(|| format!("amount {s:?} is too large"))?;
    }
    u64::try_from(v).map_err(|_| format!("amount {s:?} is too large"))
}

/// Base units → decimal string, trailing zeros trimmed.
pub(crate) fn format_units(v: u64, decimals: u8) -> String {
    let d = decimals as usize;
    let s = format!("{v:0>width$}", width = d + 1);
    let (int, frac) = s.split_at(s.len() - d);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        int.to_string()
    } else {
        format!("{int}.{frac}")
    }
}

/// Exactly one of a base-unit count and a decimal amount.
fn units(base: Option<U64>, amount: Option<&str>, decimals: u8, what: &str) -> Result<u64, String> {
    match (base, amount) {
        (Some(v), None) => Ok(v.0),
        (None, Some(a)) => parse_decimal(a, decimals),
        (Some(_), Some(_)) => Err(format!("{what}: give either the base units or amount, not both")),
        (None, None) => Err(format!("{what}: amount is required")),
    }
}

/// What a spec lowers to.
pub(crate) struct Lowered {
    pub fee_payer: Pubkey,
    /// v0 (then compiled against `tables`) rather than legacy.
    pub v0: bool,
    pub tables: Vec<TableContents>,
    pub blockhash: [u8; 32],
    pub instructions: Vec<Instruction>,
    /// Notes for the preview (e.g. checks only `prepare` can make).
    pub warnings: Vec<String>,
}

impl MessageSpec {
    pub(crate) fn from_json(v: &serde_json::Value) -> Result<Self, String> {
        serde_json::from_value(v.clone()).map_err(|e| format!("bad Solana message spec: {e}"))
    }

    /// Whether `version` asks for a v0 message.
    pub(crate) fn is_v0(&self) -> Result<bool, String> {
        match self.version.as_deref().map(str::trim) {
            None | Some("legacy") => Ok(false),
            Some("v0" | "0") => Ok(true),
            Some(v) => Err(format!("unknown version {v:?} (legacy or v0)")),
        }
    }

    /// Lower to instructions. Offline: every value must be present.
    pub(crate) fn lower(&self) -> Result<Lowered, String> {
        let fee_payer = b58_32(&self.fee_payer, "feePayer")?;
        let v0 = self.is_v0()?;
        if !v0 && !self.address_lookup_tables.is_empty() {
            return Err("addressLookupTables need version \"v0\"".into());
        }
        let mut tables: Vec<TableContents> = Vec::new();
        for (i, t) in self.address_lookup_tables.iter().enumerate() {
            let c = t.contents(&format!("addressLookupTables[{i}]"))?;
            if tables.iter().any(|x| x.account == c.account) {
                return Err(format!("lookup table {} is listed twice", t.account));
            }
            tables.push(c);
        }
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let blockhash = match (&self.recent_blockhash, &self.nonce) {
            (Some(bh), None) => b58_32(bh, "recentBlockhash")?,
            (None, Some(n)) => {
                let value = n.value.as_deref().ok_or("nonce.value (the current nonce) is required offline; prepare fetches it")?;
                out.push(ix::advance_nonce(&b58_32(&n.account, "nonce.account")?, &b58_32(&n.authority, "nonce.authority")?));
                b58_32(value, "nonce.value")?
            }
            (Some(_), Some(_)) => return Err("give either recentBlockhash or nonce, not both".into()),
            (None, None) => return Err("recentBlockhash or nonce is required (prepare fetches a blockhash)".into()),
        };
        for (i, spec) in self.instructions.iter().enumerate() {
            let at = |field: &str| format!("instructions[{i}].{field}");
            let key = |s: &str, field: &str| b58_32(s, &at(field));
            match spec {
                InstructionSpec::Transfer { from, to, lamports, amount } => {
                    out.push(ix::transfer(&key(from, "from")?, &key(to, "to")?, units(*lamports, amount.as_deref(), 9, &at("lamports"))?));
                }
                InstructionSpec::CreateAccount { from, new_account, lamports, amount, space, owner } => {
                    out.push(ix::create_account(
                        &key(from, "from")?,
                        &key(new_account, "newAccount")?,
                        units(*lamports, amount.as_deref(), 9, &at("lamports"))?,
                        space.0,
                        &key(owner, "owner")?,
                    ));
                }
                InstructionSpec::CreateNonceAccount { from, nonce_account, authority, lamports, amount } => {
                    let lamports = units(*lamports, amount.as_deref(), 9, &at("lamports"))
                        .map_err(|e| format!("{e} (the rent-exempt minimum for 80 bytes; prepare fills it in)"))?;
                    out.extend(ix::create_nonce_account(&key(from, "from")?, &key(nonce_account, "nonceAccount")?, &key(authority, "authority")?, lamports));
                }
                InstructionSpec::AdvanceNonce { nonce_account, authority } => {
                    out.push(ix::advance_nonce(&key(nonce_account, "nonceAccount")?, &key(authority, "authority")?));
                }
                InstructionSpec::WithdrawNonce { nonce_account, authority, to, lamports, amount } => {
                    out.push(ix::withdraw_nonce(
                        &key(nonce_account, "nonceAccount")?,
                        &key(authority, "authority")?,
                        &key(to, "to")?,
                        units(*lamports, amount.as_deref(), 9, &at("lamports"))?,
                    ));
                }
                InstructionSpec::AuthorizeNonce { nonce_account, authority, new_authority } => {
                    out.push(ix::authorize_nonce(&key(nonce_account, "nonceAccount")?, &key(authority, "authority")?, &key(new_authority, "newAuthority")?));
                }
                InstructionSpec::ComputeUnitLimit { units } => out.push(ix::compute_unit_limit(*units)),
                InstructionSpec::ComputeUnitPrice { micro_lamports } => out.push(ix::compute_unit_price(micro_lamports.0)),
                InstructionSpec::Memo { text, signers } => {
                    let signers = signers.iter().map(|s| key(s, "signers")).collect::<Result<Vec<_>, _>>()?;
                    out.push(ix::memo(text, &signers));
                }
                InstructionSpec::TokenTransfer { owner, to, mint, amount, base_units, decimals, token_program, create_recipient_ata, payer, source } => {
                    let owner = key(owner, "owner")?;
                    let to_key = key(to, "to")?;
                    let mint = key(mint, "mint")?;
                    let decimals = decimals.ok_or_else(|| format!("{} is required offline (prepare reads it from the mint)", at("decimals")))?;
                    let program = ix::token_program(
                        token_program.as_deref().ok_or_else(|| format!("{} is required offline (prepare reads it from the mint)", at("tokenProgram")))?,
                    )?;
                    let base = units(*base_units, amount.as_deref(), decimals, &at("amount"))?;
                    // The ATA of an ATA (or of any token account) belongs to
                    // nobody who can spend it: `to` must be the wallet.
                    // Offline only an off-curve `to` (a PDA, which includes
                    // every ATA) can be flagged; `prepare` checks the owner.
                    if purecrypto::ec::edwards25519::hazmat::EdwardsPoint::decompress(&to_key).is_none() {
                        warnings.push(format!(
                            "instructions[{i}]: recipient {to} is not a wallet key (a program-derived address); if it is a token account the tokens would be lost. prepare checks it online"
                        ));
                    }
                    let source = match source {
                        Some(s) => key(s, "source")?,
                        None => ix::ata(&owner, &mint, &program)?,
                    };
                    let destination = ix::ata(&to_key, &mint, &program)?;
                    if destination == source {
                        return Err(format!("{}: source and destination are the same token account", at("to")));
                    }
                    if *create_recipient_ata {
                        let payer = match payer {
                            Some(p) => key(p, "payer")?,
                            None => fee_payer,
                        };
                        out.push(ix::create_ata_idempotent(&payer, &to_key, &mint, &program)?);
                    }
                    out.push(ix::transfer_checked(&program, &source, &mint, &destination, &owner, base, decimals));
                }
                InstructionSpec::CreateAta { payer, owner, mint, token_program } => {
                    let payer = match payer {
                        Some(p) => key(p, "payer")?,
                        None => fee_payer,
                    };
                    out.push(ix::create_ata_idempotent(&payer, &key(owner, "owner")?, &key(mint, "mint")?, &ix::token_program(token_program)?)?);
                }
                InstructionSpec::Raw { program_id, accounts, data, encoding } => {
                    let accounts = accounts
                        .iter()
                        .map(|a| Ok(AccountMeta::new(key(&a.pubkey, "accounts")?, a.signer, a.writable)))
                        .collect::<Result<Vec<_>, String>>()?;
                    out.push(Instruction { program_id: key(program_id, "programId")?, accounts, data: decode_data(data, encoding.as_deref()).map_err(|e| format!("{}: {e}", at("data")))? });
                }
            }
        }
        Ok(Lowered { fee_payer, v0, tables, blockhash, instructions: out, warnings })
    }
}

/// Instruction data in hex (the default; `0x` optional), base58 or base64.
pub(crate) fn decode_data(data: &str, encoding: Option<&str>) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let d = data.trim();
    match encoding.unwrap_or("hex") {
        "hex" => {
            let h = d.strip_prefix("0x").unwrap_or(d);
            if !h.len().is_multiple_of(2) {
                return Err("odd-length hex".into());
            }
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| "bad hex".to_string())).collect()
        }
        "base58" => bs58::decode(d).into_vec().map_err(|e| format!("bad base58: {e}")),
        "base64" => base64::engine::general_purpose::STANDARD.decode(d).map_err(|e| format!("bad base64: {e}")),
        other => Err(format!("unknown encoding {other:?} (hex, base58 or base64)")),
    }
}
