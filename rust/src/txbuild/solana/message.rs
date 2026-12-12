//! Solana wire format: instructions, message compilation (legacy and v0),
//! message and transaction parsing (legacy and v0), serialisation.
//!
//! Account ordering follows `@solana/web3.js` `TransactionMessage
//! .compileToLegacyMessage` (its `CompiledKeys`): the fee payer first, then
//! every other key in the order the instructions first mention it (an
//! instruction's program id before its accounts), grouped as writable signers,
//! read-only signers, writable non-signers, read-only non-signers. Any order
//! within a group is valid on chain; this one keeps the accounts in the order
//! they are used and is reproducible with web3.js (the test vectors are).
//!
//! v0 compilation follows web3.js `MessageV0.compile` (`CompiledKeys
//! .extractTableLookup`): before the static keys are grouped, each lookup
//! table in the order given takes the accounts it holds that are neither a
//! signer nor an invoked program (the fee payer is a signer, so it always
//! stays static): first the writable ones, then the read-only ones, each in
//! first-mention order, at the first index the table holds them. A table that
//! takes none is left out. Instruction account indices run over the static
//! keys, then every table's writable addresses, then every table's read-only
//! addresses. (The Rust SDK's `v0::Message::try_compile` walks a `BTreeMap`,
//! so its static key order differs; both are valid on chain.)

use super::Pubkey;

/// The largest serialised transaction a node accepts (`PACKET_DATA_SIZE`).
pub(crate) const MAX_TX_SIZE: usize = 1232;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub(crate) fn new(pubkey: Pubkey, is_signer: bool, is_writable: bool) -> Self {
        Self { pubkey, is_signer, is_writable }
    }
    /// Writable, not a signer.
    pub(crate) fn w(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, true)
    }
    /// Read-only, not a signer.
    pub(crate) fn r(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, false)
    }
    /// Writable signer.
    pub(crate) fn ws(pubkey: Pubkey) -> Self {
        Self::new(pubkey, true, true)
    }
    /// Read-only signer.
    pub(crate) fn rs(pubkey: Pubkey) -> Self {
        Self::new(pubkey, true, false)
    }
}

/// One instruction before compilation: program, accounts with their flags,
/// data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub num_required_signatures: u8,
    pub num_readonly_signed: u8,
    pub num_readonly_unsigned: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompiledInstruction {
    pub program_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

/// An address lookup table's addresses, to compile a v0 message against or
/// to resolve one's lookups for review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableContents {
    pub account: Pubkey,
    pub addresses: Vec<Pubkey>,
}

fn compiled_programs_static(instructions: &[Instruction], statics: &[Pubkey]) -> bool {
    instructions.iter().all(|ix| statics.contains(&ix.program_id))
}

/// A v0 address-lookup-table reference: the table and the indices loaded
/// from it, writable then read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LookupTable {
    pub account: Pubkey,
    pub writable: Vec<u8>,
    pub readonly: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Message {
    /// `None` for a legacy message, `Some(0)` for v0.
    pub version: Option<u8>,
    pub header: Header,
    pub account_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
    pub lookups: Vec<LookupTable>,
}

/// Append a compact-u16 (shortvec) length.
pub(crate) fn shortvec(n: usize, out: &mut Vec<u8>) {
    let mut n = n;
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

/// A byte reader over a message or transaction.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.b.get(self.pos).ok_or("truncated")?;
        self.pos += 1;
        Ok(v)
    }
    fn len(&mut self) -> Result<usize, String> {
        let (n, used) = crate::solana::read_compact_u16(&self.b[self.pos.min(self.b.len())..]).ok_or("bad length prefix")?;
        self.pos += used;
        Ok(n as usize)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn key(&mut self) -> Result<Pubkey, String> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }
}

impl Message {
    /// Compile `instructions` into a legacy message paid by `payer`.
    pub(crate) fn compile(payer: &Pubkey, instructions: &[Instruction], recent_blockhash: &[u8; 32]) -> Result<Self, String> {
        Self::compile_with(payer, instructions, recent_blockhash, None)
    }

    /// Compile `instructions` into a v0 message paid by `payer`, loading
    /// accounts from `tables` where they can be (see [`TableContents`]).
    pub(crate) fn compile_v0(payer: &Pubkey, instructions: &[Instruction], recent_blockhash: &[u8; 32], tables: &[TableContents]) -> Result<Self, String> {
        Self::compile_with(payer, instructions, recent_blockhash, Some(tables))
    }

    fn compile_with(payer: &Pubkey, instructions: &[Instruction], recent_blockhash: &[u8; 32], tables: Option<&[TableContents]>) -> Result<Self, String> {
        // (key, signer, writable, invoked), in first-mention order.
        let mut metas: Vec<(Pubkey, bool, bool, bool)> = vec![(*payer, true, true, false)];
        let mut upsert = |k: &Pubkey, s: bool, w: bool, inv: bool| match metas.iter_mut().find(|m| &m.0 == k) {
            Some(m) => {
                m.1 |= s;
                m.2 |= w;
                m.3 |= inv;
            }
            None => metas.push((*k, s, w, inv)),
        };
        for ix in instructions {
            if &ix.program_id == payer {
                return Err("the fee payer cannot be a program an instruction calls".into());
            }
            upsert(&ix.program_id, false, false, true);
            for a in &ix.accounts {
                upsert(&a.pubkey, a.is_signer, a.is_writable, false);
            }
        }
        // v0: each table in turn takes the non-signer, non-program accounts
        // it holds (writable, then read-only, each in first-mention order, at
        // the first index holding them); a table that holds none is left out.
        let mut lookups = Vec::new();
        let (mut loaded_w, mut loaded_r) = (Vec::new(), Vec::new());
        for t in tables.unwrap_or_default() {
            let mut drain = |writable: bool, loaded: &mut Vec<Pubkey>| -> Result<Vec<u8>, String> {
                let mut idx = Vec::new();
                let mut i = 0;
                while i < metas.len() {
                    let m = metas[i];
                    if !m.1 && !m.3 && m.2 == writable {
                        if let Some(p) = t.addresses.iter().position(|a| *a == m.0) {
                            idx.push(u8::try_from(p).map_err(|_| format!("lookup table {} index {p} is past 255", bs58::encode(&t.account).into_string()))?);
                            loaded.push(m.0);
                            metas.remove(i);
                            continue;
                        }
                    }
                    i += 1;
                }
                Ok(idx)
            };
            let writable = drain(true, &mut loaded_w)?;
            let readonly = drain(false, &mut loaded_r)?;
            if !writable.is_empty() || !readonly.is_empty() {
                lookups.push(LookupTable { account: t.account, writable, readonly });
            }
        }
        let group = |s: bool, w: bool| metas.iter().filter(move |m| m.1 == s && m.2 == w).map(|m| m.0);
        let mut keys: Vec<Pubkey> = group(true, true).collect();
        let ro_signed: Vec<Pubkey> = group(true, false).collect();
        keys.extend_from_slice(&ro_signed);
        let signed = keys.len();
        keys.extend(group(false, true));
        let ro_unsigned: Vec<Pubkey> = group(false, false).collect();
        keys.extend_from_slice(&ro_unsigned);
        let total = keys.len() + loaded_w.len() + loaded_r.len();
        if total > 256 {
            return Err(match tables {
                None => format!("too many accounts: {total} (a legacy message holds at most 256; a v0 message with lookup tables can hold more)"),
                Some(_) => format!("too many accounts: {total} (at most 256, static and looked up)"),
            });
        }
        let static_len = keys.len();
        let all: Vec<Pubkey> = keys.iter().chain(&loaded_w).chain(&loaded_r).copied().collect();
        let idx = |k: &Pubkey| all.iter().position(|x| x == k).expect("key listed") as u8;
        let compiled = instructions
            .iter()
            .map(|ix| CompiledInstruction {
                program_index: idx(&ix.program_id),
                accounts: ix.accounts.iter().map(|a| idx(&a.pubkey)).collect(),
                data: ix.data.clone(),
            })
            .collect();
        debug_assert!(compiled_programs_static(instructions, &all[..static_len]));
        let header = Header {
            num_required_signatures: u8::try_from(signed).map_err(|_| "too many signers")?,
            num_readonly_signed: ro_signed.len() as u8,
            num_readonly_unsigned: u8::try_from(ro_unsigned.len()).map_err(|_| "too many read-only accounts")?,
        };
        let version = tables.map(|_| 0);
        Ok(Message { version, header, account_keys: keys, recent_blockhash: *recent_blockhash, instructions: compiled, lookups })
    }

    pub(crate) fn serialize(&self) -> Vec<u8> {
        let mut m = Vec::new();
        if let Some(v) = self.version {
            m.push(0x80 | v);
        }
        m.extend_from_slice(&[self.header.num_required_signatures, self.header.num_readonly_signed, self.header.num_readonly_unsigned]);
        shortvec(self.account_keys.len(), &mut m);
        for k in &self.account_keys {
            m.extend_from_slice(k);
        }
        m.extend_from_slice(&self.recent_blockhash);
        shortvec(self.instructions.len(), &mut m);
        for ix in &self.instructions {
            m.push(ix.program_index);
            shortvec(ix.accounts.len(), &mut m);
            m.extend_from_slice(&ix.accounts);
            shortvec(ix.data.len(), &mut m);
            m.extend_from_slice(&ix.data);
        }
        if self.version.is_some() {
            shortvec(self.lookups.len(), &mut m);
            for l in &self.lookups {
                m.extend_from_slice(&l.account);
                shortvec(l.writable.len(), &mut m);
                m.extend_from_slice(&l.writable);
                shortvec(l.readonly.len(), &mut m);
                m.extend_from_slice(&l.readonly);
            }
        }
        m
    }

    /// Parse a serialised message, legacy or v0, requiring every byte to be
    /// consumed and every index to be in range.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut r = Reader { b: bytes, pos: 0 };
        let first = *bytes.first().ok_or("empty message")?;
        let version = if first & 0x80 != 0 {
            r.pos = 1;
            let v = first & 0x7f;
            if v != 0 {
                return Err(format!("unsupported message version {v}"));
            }
            Some(v)
        } else {
            None
        };
        let header = Header { num_required_signatures: r.u8()?, num_readonly_signed: r.u8()?, num_readonly_unsigned: r.u8()? };
        let n_keys = r.len()?;
        let account_keys = (0..n_keys).map(|_| r.key()).collect::<Result<Vec<_>, _>>()?;
        let recent_blockhash = r.key()?;
        let n_ix = r.len()?;
        let mut instructions = Vec::with_capacity(n_ix.min(64));
        for _ in 0..n_ix {
            let program_index = r.u8()?;
            let n = r.len()?;
            let accounts = r.take(n)?.to_vec();
            let n = r.len()?;
            let data = r.take(n)?.to_vec();
            instructions.push(CompiledInstruction { program_index, accounts, data });
        }
        let mut lookups = Vec::new();
        if version.is_some() {
            for _ in 0..r.len()? {
                let account = r.key()?;
                let n = r.len()?;
                let writable = r.take(n)?.to_vec();
                let n = r.len()?;
                let readonly = r.take(n)?.to_vec();
                lookups.push(LookupTable { account, writable, readonly });
            }
        }
        if r.pos != bytes.len() {
            return Err(format!("{} trailing bytes after the message", bytes.len() - r.pos));
        }
        let m = Message { version, header, account_keys, recent_blockhash, instructions, lookups };
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> Result<(), String> {
        let h = &self.header;
        let n = self.account_keys.len();
        if h.num_required_signatures == 0 {
            return Err("message has no signer (no fee payer)".into());
        }
        if h.num_readonly_signed >= h.num_required_signatures {
            return Err("the fee payer must be writable".into());
        }
        if h.num_required_signatures as usize + h.num_readonly_unsigned as usize > n {
            return Err("header counts exceed the account keys".into());
        }
        let total = self.total_accounts();
        for ix in &self.instructions {
            // Programs are static keys; v0 lookups cannot supply them.
            if ix.program_index as usize >= n || ix.program_index == 0 {
                return Err(format!("bad program index {}", ix.program_index));
            }
            if let Some(a) = ix.accounts.iter().find(|a| **a as usize >= total) {
                return Err(format!("account index {a} out of range"));
            }
        }
        Ok(())
    }

    /// Static keys plus the addresses v0 lookup tables load.
    pub(crate) fn total_accounts(&self) -> usize {
        self.account_keys.len() + self.lookups.iter().map(|l| l.writable.len() + l.readonly.len()).sum::<usize>()
    }

    pub(crate) fn num_signers(&self) -> usize {
        self.header.num_required_signatures as usize
    }

    /// The required signers, in signature-slot order.
    pub(crate) fn signers(&self) -> &[Pubkey] {
        &self.account_keys[..self.num_signers()]
    }

    pub(crate) fn fee_payer(&self) -> &Pubkey {
        &self.account_keys[0]
    }

    pub(crate) fn is_signer(&self, i: usize) -> bool {
        i < self.num_signers()
    }

    /// Whether account `i` (static or lookup-loaded) is writable.
    pub(crate) fn is_writable(&self, i: usize) -> bool {
        let h = &self.header;
        let n = self.account_keys.len();
        if i < n {
            let ns = h.num_required_signatures as usize;
            return if i < ns { i < ns - h.num_readonly_signed as usize } else { i < n - h.num_readonly_unsigned as usize };
        }
        // Lookup-loaded: every table's writable addresses come first.
        i - n < self.lookups.iter().map(|l| l.writable.len()).sum::<usize>()
    }

    /// The static key at `i`, or `None` for a lookup-loaded address.
    pub(crate) fn key(&self, i: usize) -> Option<&Pubkey> {
        self.account_keys.get(i)
    }

    /// The lookup table and index an address `i >= account_keys.len()` loads.
    pub(crate) fn lookup_ref(&self, i: usize) -> Option<(Pubkey, u8)> {
        let mut j = i.checked_sub(self.account_keys.len())?;
        for l in &self.lookups {
            if j < l.writable.len() {
                return Some((l.account, l.writable[j]));
            }
            j -= l.writable.len();
        }
        for l in &self.lookups {
            if j < l.readonly.len() {
                return Some((l.account, l.readonly[j]));
            }
            j -= l.readonly.len();
        }
        None
    }
}

/// A transaction: one signature slot per required signer (all-zero when
/// missing) and the message bytes exactly as they will be signed.
#[derive(Clone, Debug)]
pub(crate) struct Transaction {
    pub signatures: Vec<[u8; 64]>,
    pub message: Message,
    pub message_bytes: Vec<u8>,
}

impl Transaction {
    /// An unsigned transaction over `message_bytes`.
    pub(crate) fn from_message_bytes(message_bytes: Vec<u8>) -> Result<Self, String> {
        let message = Message::parse(&message_bytes)?;
        Ok(Self { signatures: vec![[0u8; 64]; message.num_signers()], message, message_bytes })
    }

    pub(crate) fn from_message(message: Message) -> Self {
        let message_bytes = message.serialize();
        Self { signatures: vec![[0u8; 64]; message.num_signers()], message, message_bytes }
    }

    /// Parse a serialised transaction whose signature count matches the
    /// message header.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let (n, used) = crate::solana::read_compact_u16(bytes).ok_or("bad signature count")?;
        let n = n as usize;
        let start = used + n * 64;
        if start > bytes.len() {
            return Err("truncated signatures".into());
        }
        let message_bytes = bytes[start..].to_vec();
        let message = Message::parse(&message_bytes)?;
        if message.num_signers() != n {
            return Err(format!("{n} signatures for a message that requires {}", message.num_signers()));
        }
        let signatures = (0..n).map(|i| bytes[used + i * 64..used + (i + 1) * 64].try_into().expect("64 bytes")).collect();
        Ok(Self { signatures, message, message_bytes })
    }

    /// Parse either a full transaction or a bare message (then unsigned).
    pub(crate) fn parse_any(bytes: &[u8]) -> Result<Self, String> {
        Self::parse(bytes).or_else(|e| Self::from_message_bytes(bytes.to_vec()).map_err(|_| format!("not a Solana transaction or message: {e}")))
    }

    pub(crate) fn serialize(&self) -> Vec<u8> {
        let mut t = Vec::with_capacity(3 + 64 * self.signatures.len() + self.message_bytes.len());
        shortvec(self.signatures.len(), &mut t);
        for s in &self.signatures {
            t.extend_from_slice(s);
        }
        t.extend_from_slice(&self.message_bytes);
        t
    }

    pub(crate) fn size(&self) -> usize {
        self.serialize().len()
    }
}
