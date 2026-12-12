//! Solana wire format: instructions, message compilation (legacy), message and
//! transaction parsing (legacy and v0), serialisation.
//!
//! Account ordering follows `@solana/web3.js` `TransactionMessage
//! .compileToLegacyMessage` (its `CompiledKeys`): the fee payer first, then
//! every other key in the order the instructions first mention it (an
//! instruction's program id before its accounts), grouped as writable signers,
//! read-only signers, writable non-signers, read-only non-signers. Any order
//! within a group is valid on chain; this one keeps the accounts in the order
//! they are used and is reproducible with web3.js (the test vectors are).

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
        // (key, signer, writable), in first-mention order.
        let mut metas: Vec<(Pubkey, bool, bool)> = vec![(*payer, true, true)];
        let mut upsert = |k: &Pubkey, s: bool, w: bool| match metas.iter_mut().find(|m| &m.0 == k) {
            Some(m) => {
                m.1 |= s;
                m.2 |= w;
            }
            None => metas.push((*k, s, w)),
        };
        for ix in instructions {
            if &ix.program_id == payer {
                return Err("the fee payer cannot be a program an instruction calls".into());
            }
            upsert(&ix.program_id, false, false);
            for a in &ix.accounts {
                upsert(&a.pubkey, a.is_signer, a.is_writable);
            }
        }
        let group = |s: bool, w: bool| metas.iter().filter(move |m| m.1 == s && m.2 == w).map(|m| m.0);
        let mut keys: Vec<Pubkey> = group(true, true).collect();
        let ro_signed: Vec<Pubkey> = group(true, false).collect();
        keys.extend_from_slice(&ro_signed);
        keys.extend(group(false, true));
        let ro_unsigned: Vec<Pubkey> = group(false, false).collect();
        keys.extend_from_slice(&ro_unsigned);
        if keys.len() > 256 {
            return Err(format!("too many accounts: {} (a legacy message holds at most 256)", keys.len()));
        }
        let signed = keys.len() - ro_unsigned.len() - metas.iter().filter(|m| !m.1 && m.2).count();
        let idx = |k: &Pubkey| keys.iter().position(|x| x == k).expect("key listed") as u8;
        let compiled = instructions
            .iter()
            .map(|ix| CompiledInstruction {
                program_index: idx(&ix.program_id),
                accounts: ix.accounts.iter().map(|a| idx(&a.pubkey)).collect(),
                data: ix.data.clone(),
            })
            .collect();
        let header = Header {
            num_required_signatures: u8::try_from(signed).map_err(|_| "too many signers")?,
            num_readonly_signed: ro_signed.len() as u8,
            num_readonly_unsigned: u8::try_from(ro_unsigned.len()).map_err(|_| "too many read-only accounts")?,
        };
        Ok(Message { version: None, header, account_keys: keys, recent_blockhash: *recent_blockhash, instructions: compiled, lookups: vec![] })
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
