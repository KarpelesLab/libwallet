//! Decode a message or transaction for review: instructions, signers, fee,
//! and warnings about what deserves a second look.

use serde_json::{json, Value};

use super::ix::{MEMO_PROGRAM_B58, MEMO_V1_PROGRAM_B58, SYSTEM_PROGRAM};
use super::message::{TableContents, Transaction};
use super::Pubkey;
use super::sign::slot_states;
use super::spec::format_units;
use crate::solana_spl::{program_id, ATA_PROGRAM_B58, COMPUTE_BUDGET_PROGRAM_B58, SPL_TOKEN_PROGRAM_B58, TOKEN_2022_PROGRAM_B58};

/// Base fee per signature, lamports.
pub(crate) const LAMPORTS_PER_SIGNATURE: u64 = 5_000;
/// Compute units an instruction gets when no `SetComputeUnitLimit` is set.
const DEFAULT_CU_PER_INSTRUCTION: u64 = 200_000;
const MAX_CU: u64 = 1_400_000;
/// Priority fees above this (0.01 SOL) are flagged.
pub(crate) const LARGE_PRIORITY_FEE: u64 = 10_000_000;

fn b58(k: &[u8]) -> String {
    bs58::encode(k).into_string()
}

fn sol(lamports: u64) -> String {
    format_units(lamports, 9)
}

fn le_u64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

fn le_u32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// A decoded instruction: `(program name, type, info)`, `None` when the data
/// isn't understood.
type Decoded = Option<(&'static str, &'static str, Value)>;

struct Ctx<'a> {
    /// Account names by instruction position.
    accts: Vec<String>,
    warnings: &'a mut Vec<String>,
    idx: usize,
}

impl Ctx<'_> {
    fn a(&self, i: usize) -> Value {
        self.accts.get(i).cloned().map(Value::String).unwrap_or(Value::Null)
    }
    fn warn(&mut self, s: String) {
        self.warnings.push(format!("instruction #{}: {s}", self.idx));
    }
}

fn decode_system(c: &mut Ctx, d: &[u8]) -> Decoded {
    let tag = le_u32(d, 0)?;
    let s = "system";
    Some(match (tag, d.len()) {
        (0, 52) => {
            let lamports = le_u64(d, 4)?;
            (s, "createAccount", json!({ "from": c.a(0), "newAccount": c.a(1), "lamports": lamports.to_string(), "sol": sol(lamports), "space": le_u64(d, 12)?, "owner": b58(&d[20..52]) }))
        }
        (1, 36) => {
            c.warn(format!("assigns account {} to program {}", c.a(0), b58(&d[4..36])));
            (s, "assign", json!({ "account": c.a(0), "owner": b58(&d[4..36]) }))
        }
        (2, 12) => {
            let lamports = le_u64(d, 4)?;
            (s, "transfer", json!({ "from": c.a(0), "to": c.a(1), "lamports": lamports.to_string(), "sol": sol(lamports) }))
        }
        (4, 4) => {
            if c.idx != 0 {
                c.warn("AdvanceNonceAccount is not the first instruction, so this is not a durable-nonce transaction".into());
            }
            (s, "advanceNonce", json!({ "nonceAccount": c.a(0), "authority": c.a(2) }))
        }
        (5, 12) => {
            let lamports = le_u64(d, 4)?;
            (s, "withdrawNonce", json!({ "nonceAccount": c.a(0), "to": c.a(1), "authority": c.a(4), "lamports": lamports.to_string(), "sol": sol(lamports) }))
        }
        (6, 36) => (s, "initializeNonce", json!({ "nonceAccount": c.a(0), "authority": b58(&d[4..36]) })),
        (7, 36) => {
            c.warn(format!("hands nonce account {} to a new authority {}", c.a(0), b58(&d[4..36])));
            (s, "authorizeNonce", json!({ "nonceAccount": c.a(0), "authority": c.a(1), "newAuthority": b58(&d[4..36]) }))
        }
        (8, 12) => (s, "allocate", json!({ "account": c.a(0), "space": le_u64(d, 4)? })),
        _ => return None,
    })
}

fn decode_compute_budget(d: &[u8]) -> Decoded {
    let s = "computeBudget";
    Some(match (d.first()?, d.len()) {
        (1, 5) => (s, "requestHeapFrame", json!({ "bytes": le_u32(d, 1)? })),
        (2, 5) => (s, "setComputeUnitLimit", json!({ "units": le_u32(d, 1)? })),
        (3, 9) => (s, "setComputeUnitPrice", json!({ "microLamports": le_u64(d, 1)?.to_string() })),
        (4, 5) => (s, "setLoadedAccountsDataSizeLimit", json!({ "bytes": le_u32(d, 1)? })),
        _ => return None,
    })
}

fn decode_token(c: &mut Ctx, name: &'static str, d: &[u8]) -> Decoded {
    let amount = |at: usize| le_u64(d, at).map(|v| v.to_string());
    Some(match (d.first()?, d.len()) {
        (3, 9) => (name, "transfer", json!({ "source": c.a(0), "destination": c.a(1), "authority": c.a(2), "amount": amount(1)? })),
        (12, 10) => {
            let v = le_u64(d, 1)?;
            (
                name,
                "transferChecked",
                json!({ "source": c.a(0), "mint": c.a(1), "destination": c.a(2), "authority": c.a(3), "amount": v.to_string(), "decimals": d[9], "uiAmount": format_units(v, d[9]) }),
            )
        }
        (4, 9) => {
            c.warn(format!("lets {} spend up to {} base units from {}", c.a(1), amount(1)?, c.a(0)));
            (name, "approve", json!({ "source": c.a(0), "delegate": c.a(1), "owner": c.a(2), "amount": amount(1)? }))
        }
        (13, 10) => {
            c.warn(format!("lets {} spend up to {} base units from {}", c.a(2), amount(1)?, c.a(0)));
            (name, "approveChecked", json!({ "source": c.a(0), "mint": c.a(1), "delegate": c.a(2), "owner": c.a(3), "amount": amount(1)?, "decimals": d[9] }))
        }
        (5, 1) => (name, "revoke", json!({ "source": c.a(0), "owner": c.a(1) })),
        (6, _) => {
            c.warn(format!("changes an authority of {}", c.a(0)));
            let new = match d.get(2) {
                Some(1) => d.get(3..35).map(|k| Value::String(b58(k))).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            (name, "setAuthority", json!({ "account": c.a(0), "authorityType": d.get(1), "newAuthority": new, "currentAuthority": c.a(1) }))
        }
        (7, 9) => (name, "mintTo", json!({ "mint": c.a(0), "account": c.a(1), "authority": c.a(2), "amount": amount(1)? })),
        (8, 9) => (name, "burn", json!({ "account": c.a(0), "mint": c.a(1), "authority": c.a(2), "amount": amount(1)? })),
        (15, 10) => (name, "burnChecked", json!({ "account": c.a(0), "mint": c.a(1), "authority": c.a(2), "amount": amount(1)?, "decimals": d[9] })),
        (9, 1) => {
            c.warn(format!("closes token account {} (its rent goes to {})", c.a(0), c.a(1)));
            (name, "closeAccount", json!({ "account": c.a(0), "destination": c.a(1), "owner": c.a(2) }))
        }
        (10, 1) => (name, "freezeAccount", json!({ "account": c.a(0), "mint": c.a(1), "authority": c.a(2) })),
        (11, 1) => (name, "thawAccount", json!({ "account": c.a(0), "mint": c.a(1), "authority": c.a(2) })),
        (17, 1) => (name, "syncNative", json!({ "account": c.a(0) })),
        _ => return None,
    })
}

fn decode_ata(c: &mut Ctx, d: &[u8]) -> Decoded {
    let kind = match d {
        [] | [0] => "create",
        [1] => "createIdempotent",
        [2] => "recoverNested",
        _ => return None,
    };
    if kind == "recoverNested" {
        return Some(("associatedToken", kind, json!({ "accounts": (0..7).map(|i| c.a(i)).collect::<Vec<_>>() })));
    }
    Some(("associatedToken", kind, json!({ "payer": c.a(0), "account": c.a(1), "owner": c.a(2), "mint": c.a(3), "tokenProgram": c.a(5) })))
}

/// The preview of `tx` (signature states included; an unsigned message has
/// every slot missing).
pub(crate) fn preview(tx: &Transaction) -> Value {
    preview_with(tx, &[])
}

/// [`preview`], resolving a v0 message's looked-up accounts through `tables`
/// (the contents of some or all of its lookup tables). An account a table
/// doesn't resolve is named `lookup:<table>#<index>`.
pub(crate) fn preview_with(tx: &Transaction, tables: &[TableContents]) -> Value {
    let m = &tx.message;
    let mut warnings: Vec<String> = Vec::new();
    let resolve = |t: &Pubkey, j: u8| tables.iter().find(|c| &c.account == t).map(|c| c.addresses.get(j as usize).copied());
    let name_of = |i: usize| match m.key(i) {
        Some(k) => b58(k),
        None => match m.lookup_ref(i) {
            Some((t, j)) => match resolve(&t, j) {
                Some(Some(k)) => b58(&k),
                _ => format!("lookup:{}#{j}", b58(&t)),
            },
            None => "?".into(),
        },
    };
    let (mut unresolved, mut out_of_range) = (Vec::<String>::new(), Vec::<String>::new());
    let mut seen: Vec<Pubkey> = m.account_keys.clone();
    let accounts: Vec<Value> = (0..m.total_accounts())
        .map(|i| {
            let mut a = json!({ "pubkey": name_of(i), "signer": m.is_signer(i), "writable": m.is_writable(i) });
            if let (None, Some((t, j))) = (m.key(i), m.lookup_ref(i)) {
                a["lookup"] = json!(true);
                a["lookupTable"] = json!(b58(&t));
                a["lookupIndex"] = json!(j);
                match resolve(&t, j) {
                    Some(Some(k)) => {
                        if seen.contains(&k) {
                            warnings.push(format!("account {} is listed twice (lookup table {} index {j}): the network rejects the transaction", b58(&k), b58(&t)));
                        }
                        seen.push(k);
                    }
                    Some(None) => out_of_range.push(format!("{}#{j}", b58(&t))),
                    None => {
                        if !unresolved.contains(&b58(&t)) {
                            unresolved.push(b58(&t));
                        }
                    }
                }
            }
            a
        })
        .collect();
    if !out_of_range.is_empty() {
        warnings.push(format!(
            "lookup indices past the end of the table contents given: {} (the transaction fails on chain, or the tables given are stale)",
            out_of_range.join(", ")
        ));
    }

    let system = SYSTEM_PROGRAM;
    let cb = program_id(COMPUTE_BUDGET_PROGRAM_B58);
    let token = program_id(SPL_TOKEN_PROGRAM_B58);
    let token22 = program_id(TOKEN_2022_PROGRAM_B58);
    let ata = program_id(ATA_PROGRAM_B58);
    let memo = program_id(MEMO_PROGRAM_B58);
    let memo1 = program_id(MEMO_V1_PROGRAM_B58);

    let (mut cu_limit, mut cu_price, mut n_non_cb) = (None::<u64>, 0u64, 0u64);
    let mut durable = Value::Null;
    let mut instructions = Vec::new();
    for (idx, ci) in m.instructions.iter().enumerate() {
        let prog = m.account_keys[ci.program_index as usize];
        let accts: Vec<String> = ci.accounts.iter().map(|a| name_of(*a as usize)).collect();
        let mut c = Ctx { accts, warnings: &mut warnings, idx };
        let d = &ci.data;
        let decoded = if prog == system {
            decode_system(&mut c, d)
        } else if prog == cb {
            decode_compute_budget(d)
        } else if prog == token {
            decode_token(&mut c, "splToken", d)
        } else if prog == token22 {
            decode_token(&mut c, "splToken2022", d)
        } else if prog == ata {
            decode_ata(&mut c, d)
        } else if prog == memo || prog == memo1 {
            Some(("memo", "memo", match std::str::from_utf8(d) {
                Ok(t) => json!({ "text": t, "signers": c.accts }),
                Err(_) => json!({ "hex": hex(d), "signers": c.accts }),
            }))
        } else {
            None
        };
        let known = [system, cb, token, token22, ata, memo, memo1].contains(&prog);
        if prog != cb {
            n_non_cb += 1;
        }
        let mut out = json!({ "programId": b58(&prog), "accounts": c.accts });
        match decoded {
            Some((program, kind, info)) => {
                if program == "computeBudget" {
                    match kind {
                        "setComputeUnitLimit" => cu_limit = info["units"].as_u64(),
                        "setComputeUnitPrice" => cu_price = info["microLamports"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                        _ => {}
                    }
                }
                if kind == "advanceNonce" && idx == 0 {
                    durable = json!({ "account": info["nonceAccount"], "authority": info["authority"] });
                }
                out["program"] = json!(program);
                out["type"] = json!(kind);
                out["info"] = info;
            }
            None => {
                out["program"] = json!(if known { "known" } else { "unknown" });
                out["type"] = json!("raw");
                out["data"] = json!(hex(d));
                if known {
                    c.warn(format!("instruction of {} not decoded", b58(&prog)));
                } else {
                    c.warn(format!("calls program {} that is not decoded here: check what it does", b58(&prog)));
                    for a in &ci.accounts {
                        let a = *a as usize;
                        if m.is_writable(a) && !m.is_signer(a) {
                            let n = name_of(a);
                            c.warn(format!("program {} may modify writable account {n}, which is not a signer here", b58(&prog)));
                        }
                    }
                }
            }
        }
        if !known {
            for a in &ci.accounts {
                let a = *a as usize;
                if m.is_signer(a) && m.is_writable(a) {
                    let n = name_of(a);
                    let p = b58(&prog);
                    warnings.push(format!("instruction #{idx}: signer {n} is passed writable to program {p}, which may move its funds"));
                }
            }
        }
        instructions.push(out);
    }

    // Fee: base per signature + priority on the requested compute units.
    let limit_default = cu_limit.is_none();
    let limit = cu_limit.unwrap_or_else(|| (n_non_cb * DEFAULT_CU_PER_INSTRUCTION).min(MAX_CU));
    let priority = ((limit as u128 * cu_price as u128).div_ceil(1_000_000)).min(u64::MAX as u128) as u64;
    let base = LAMPORTS_PER_SIGNATURE * m.num_signers() as u64;
    if priority > LARGE_PRIORITY_FEE {
        warnings.push(format!("large priority fee: {} SOL ({cu_price} micro-lamports per unit for {limit} units)", sol(priority)));
    }
    if cu_price > 0 && limit_default {
        warnings.push(format!("priority fee without a compute unit limit: paid on the default {limit} units"));
    }
    if !durable.is_null() {
        warnings.push("durable nonce: this transaction does not expire; it stays valid until the nonce is advanced".into());
    }
    if !unresolved.is_empty() {
        warnings.push(format!(
            "v0 message with address lookup tables: the looked-up accounts are not resolved here (give the contents of {} to resolve them)",
            unresolved.join(", ")
        ));
    }

    let states = slot_states(tx);
    let signers: Vec<Value> = states.iter().map(|(pk, st)| json!({ "pubkey": b58(pk), "status": st })).collect();
    let missing: Vec<String> = states.iter().filter(|(_, st)| *st != "signed").map(|(pk, _)| b58(pk)).collect();
    for (pk, st) in &states {
        if *st == "invalid" {
            warnings.push(format!("the signature of {} does not verify", b58(pk)));
        }
    }
    json!({
        "version": match m.version { None => json!("legacy"), Some(v) => json!(v) },
        // v1 only: the compute budget the header carries in place of
        // ComputeBudget instructions.
        "transactionConfig": m.config.map(|c| json!({
            "priorityFeeLamports": c.priority_fee_lamports,
            "computeUnitLimit": c.compute_unit_limit,
            "loadedAccountsDataSizeLimit": c.loaded_accounts_data_size_limit,
            "heapSize": c.heap_size,
        })),
        "feePayer": b58(m.fee_payer()),
        "recentBlockhash": b58(&m.recent_blockhash),
        "durableNonce": durable,
        "accounts": accounts,
        "addressLookupTables": m.lookups.iter().map(|l| json!({
            "account": b58(&l.account),
            "writable": l.writable,
            "readonly": l.readonly,
            "resolved": tables.iter().any(|c| c.account == l.account),
        })).collect::<Vec<_>>(),
        "instructions": instructions,
        "signers": signers,
        "missingSigners": missing,
        "fee": {
            "base": base,
            "priority": priority,
            "total": base.saturating_add(priority),
            "computeUnitLimit": limit,
            "computeUnitLimitIsDefault": limit_default,
            "computeUnitPrice": cu_price,
        },
        "size": tx.size(),
        "warnings": warnings,
    })
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
