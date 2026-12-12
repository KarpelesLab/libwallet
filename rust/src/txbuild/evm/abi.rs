//! Solidity ABI for the KeyTool: parse a human function signature, encode a
//! call from JSON arguments, and decode calldata back for preview.
//!
//! outscript's `evmabi` covers flat argument lists; this adds the rest of the
//! type grammar: dynamic and fixed arrays (`uint256[]`, `bytes3[2]`), tuples
//! (`(address,uint256)[]`), nested to any depth up to [`MAX_DEPTH`].
//!
//! Signatures may be written the way Solidity declares them:
//! `transfer(address,uint256)`, `transfer(address to, uint256 amount)` or
//! `function transfer(address to, uint256 amount) external returns (bool)`.
//! Parameter names, data locations and anything after the parameter list
//! are kept out of the canonical signature the selector is hashed from.
//!
//! Arguments are JSON, one per parameter:
//! - `address`: a `0x` string (a mixed-case one must carry a valid EIP-55
//!   checksum);
//! - `bool`: `true`/`false`;
//! - `uintN`/`intN`: a JSON integer, or a string of decimal digits or `0x`
//!   hex (with a leading `-` for a negative `intN`); range-checked;
//! - `bytes`/`bytesN`: a `0x` hex string (exactly N bytes for `bytesN`);
//! - `string`: a JSON string;
//! - arrays and tuples: a JSON array.
//!
//! Decoded values come back the same way, with integers as decimal strings
//! and addresses EIP-55 checksummed.

use outscript::U256;
use purecrypto::hash::keccak256;
use serde::Serialize;
use serde_json::{json, Value};

use super::{hex_decode, hex_encode, parse_address};

/// How deeply types may nest (arrays of tuples of arrays…).
pub(crate) const MAX_DEPTH: usize = 32;
/// The largest fixed array length accepted in a type.
const MAX_FIXED_LEN: usize = 1 << 20;
/// The most values one decode may produce. Calldata offsets may point to the
/// same tail many times over, so without a budget a short input could make
/// decoding exponential.
const DECODE_BUDGET: usize = 100_000;

/// A Solidity ABI type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AbiType {
    Address,
    Bool,
    String,
    Bytes,
    /// `bytes1` … `bytes32`.
    FixedBytes(usize),
    /// `uint8` … `uint256` (bits).
    Uint(u32),
    /// `int8` … `int256` (bits).
    Int(u32),
    /// `T[]`.
    Array(Box<AbiType>),
    /// `T[k]`.
    FixedArray(Box<AbiType>, usize),
    /// `(T1,T2,…)`.
    Tuple(Vec<AbiType>),
}

impl AbiType {
    /// Parse one type, e.g. `uint256`, `(address,bytes)[]`, `tuple(uint8)[2]`.
    pub(crate) fn parse(s: &str) -> Result<AbiType, String> {
        let mut p = Parser { s: s.as_bytes(), i: 0 };
        p.ws();
        let t = p.ty(0)?;
        p.ws();
        if p.i != p.s.len() {
            return Err(format!("unexpected {:?} in type {s:?}", &s[p.i..]));
        }
        Ok(t)
    }

    /// The canonical spelling the selector hashes (`uint` → `uint256`, no
    /// spaces or names).
    pub(crate) fn canonical(&self) -> String {
        match self {
            AbiType::Address => "address".into(),
            AbiType::Bool => "bool".into(),
            AbiType::String => "string".into(),
            AbiType::Bytes => "bytes".into(),
            AbiType::FixedBytes(n) => format!("bytes{n}"),
            AbiType::Uint(b) => format!("uint{b}"),
            AbiType::Int(b) => format!("int{b}"),
            AbiType::Array(t) => format!("{}[]", t.canonical()),
            AbiType::FixedArray(t, n) => format!("{}[{n}]", t.canonical()),
            AbiType::Tuple(ts) => format!("({})", ts.iter().map(AbiType::canonical).collect::<Vec<_>>().join(",")),
        }
    }

    fn is_dynamic(&self) -> bool {
        match self {
            AbiType::String | AbiType::Bytes | AbiType::Array(_) => true,
            AbiType::FixedArray(t, _) => t.is_dynamic(),
            AbiType::Tuple(ts) => ts.iter().any(AbiType::is_dynamic),
            _ => false,
        }
    }

    /// Bytes this type takes in the head of its enclosing tuple.
    fn head_size(&self) -> Result<usize, String> {
        if self.is_dynamic() {
            return Ok(32);
        }
        match self {
            AbiType::FixedArray(t, n) => t.head_size()?.checked_mul(*n).ok_or_else(too_big),
            AbiType::Tuple(ts) => ts.iter().try_fold(0usize, |a, t| a.checked_add(t.head_size()?).ok_or_else(too_big)),
            _ => Ok(32),
        }
    }
}

fn too_big() -> String {
    "ABI type too large".into()
}

/// One parameter of a function signature.
#[derive(Clone, Debug)]
pub(crate) struct Param {
    pub name: Option<String>,
    pub ty: AbiType,
}

/// A parsed function signature.
#[derive(Clone, Debug)]
pub(crate) struct Function {
    pub name: String,
    pub inputs: Vec<Param>,
}

impl Function {
    /// Parse `name(type [location] [name], …)`, optionally prefixed by
    /// `function` and followed (after a space) by modifiers / `returns (…)`,
    /// which are ignored.
    pub(crate) fn parse(sig: &str) -> Result<Function, String> {
        let t = sig.trim();
        let t = t.strip_prefix("function ").map(str::trim_start).unwrap_or(t);
        let mut p = Parser { s: t.as_bytes(), i: 0 };
        let name = p.ident().ok_or_else(|| format!("{sig:?}: expected a function name"))?;
        p.ws();
        if !p.eat(b'(') {
            return Err(format!("{sig:?}: expected `(` after the function name"));
        }
        let inputs = p.params(0)?;
        // Anything after the parameter list must be separated by a space
        // (`external`, `returns (bool)`), and plays no part in the call.
        if p.i < p.s.len() && !p.s[p.i].is_ascii_whitespace() {
            return Err(format!("{sig:?}: unexpected {:?} after the parameter list", &t[p.i..]));
        }
        Ok(Function { name, inputs })
    }

    /// `name(type1,type2,…)`, the string the selector is the hash of.
    pub(crate) fn canonical(&self) -> String {
        format!("{}({})", self.name, self.inputs.iter().map(|p| p.ty.canonical()).collect::<Vec<_>>().join(","))
    }

    pub(crate) fn selector(&self) -> [u8; 4] {
        let h = keccak256(self.canonical().as_bytes());
        [h[0], h[1], h[2], h[3]]
    }

    /// Selector + ABI-encoded `args` (one JSON value per parameter).
    pub(crate) fn encode_call(&self, args: &[Value]) -> Result<Vec<u8>, String> {
        if args.len() != self.inputs.len() {
            return Err(format!("{} takes {} argument(s), got {}", self.canonical(), self.inputs.len(), args.len()));
        }
        let items: Vec<(&AbiType, &Value)> = self.inputs.iter().map(|p| &p.ty).zip(args).collect();
        let mut out = self.selector().to_vec();
        out.extend(encode_seq(&items).map_err(|e| format!("{}: {e}", self.canonical()))?);
        Ok(out)
    }

    /// Decode the arguments of a call to this function: `data` is the
    /// calldata after the 4-byte selector.
    pub(crate) fn decode_args(&self, data: &[u8]) -> Result<Vec<DecodedArg>, String> {
        let types: Vec<&AbiType> = self.inputs.iter().map(|p| &p.ty).collect();
        let mut budget = DECODE_BUDGET;
        let vals = decode_seq(&types, data, &mut budget)?;
        Ok(self
            .inputs
            .iter()
            .zip(vals)
            .map(|(p, value)| DecodedArg { name: p.name.clone(), ty: p.ty.canonical(), value })
            .collect())
    }
}

/// Encode `args` against `types` (no selector): `abi.encode(...)`.
pub(crate) fn encode_params(types: &[AbiType], args: &[Value]) -> Result<Vec<u8>, String> {
    if types.len() != args.len() {
        return Err(format!("{} type(s) but {} value(s)", types.len(), args.len()));
    }
    let items: Vec<(&AbiType, &Value)> = types.iter().zip(args).collect();
    encode_seq(&items)
}

/// One decoded argument.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct DecodedArg {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: Value,
}

// --- signature parsing ---

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

const SKIPPED_WORDS: [&str; 5] = ["memory", "calldata", "storage", "indexed", "payable"];

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn ident(&mut self) -> Option<String> {
        let start = self.i;
        while self.i < self.s.len() && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == b'_' || self.s[self.i] == b'$') {
            self.i += 1;
        }
        if start == self.i || self.s[start].is_ascii_digit() {
            self.i = start;
            return None;
        }
        Some(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    /// The parameters after an opening `(`, through the closing `)`.
    fn params(&mut self, depth: usize) -> Result<Vec<Param>, String> {
        let mut out = Vec::new();
        self.ws();
        if self.eat(b')') {
            return Ok(out);
        }
        loop {
            self.ws();
            let ty = self.ty(depth)?;
            let mut name = None;
            loop {
                self.ws();
                match self.ident() {
                    Some(w) if SKIPPED_WORDS.contains(&w.as_str()) => continue,
                    Some(w) if name.is_none() => name = Some(w),
                    Some(w) => return Err(format!("unexpected {w:?} in the parameter list")),
                    None => break,
                }
            }
            out.push(Param { name, ty });
            self.ws();
            if self.eat(b')') {
                return Ok(out);
            }
            if !self.eat(b',') {
                return Err(match self.s.get(self.i) {
                    Some(c) => format!("unexpected {:?} in the parameter list", *c as char),
                    None => "unterminated parameter list".into(),
                });
            }
        }
    }

    fn ty(&mut self, depth: usize) -> Result<AbiType, String> {
        if depth >= MAX_DEPTH {
            return Err(format!("types nest deeper than {MAX_DEPTH}"));
        }
        let mut t = if self.eat(b'(') {
            AbiType::Tuple(self.params(depth + 1)?.into_iter().map(|p| p.ty).collect())
        } else {
            let w = self.ident().ok_or_else(|| "expected a type".to_string())?;
            if w == "tuple" && self.eat(b'(') {
                AbiType::Tuple(self.params(depth + 1)?.into_iter().map(|p| p.ty).collect())
            } else {
                elementary(&w)?
            }
        };
        let mut arrays = 0;
        while self.eat(b'[') {
            arrays += 1;
            if depth + arrays >= MAX_DEPTH {
                return Err(format!("types nest deeper than {MAX_DEPTH}"));
            }
            let start = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            let digits = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
            if !self.eat(b']') {
                return Err("expected `]`".into());
            }
            t = if digits.is_empty() {
                AbiType::Array(Box::new(t))
            } else {
                let n: usize = digits.parse().map_err(|_| format!("bad array length {digits}"))?;
                if n == 0 || n > MAX_FIXED_LEN || digits.starts_with('0') {
                    return Err(format!("bad array length {digits}"));
                }
                AbiType::FixedArray(Box::new(t), n)
            };
        }
        Ok(t)
    }
}

fn elementary(w: &str) -> Result<AbiType, String> {
    let int_bits = |n: &str| -> Option<u32> {
        if n.is_empty() {
            return Some(256);
        }
        if n.starts_with('0') {
            return None;
        }
        let b: u32 = n.parse().ok()?;
        (b.is_multiple_of(8) && (8..=256).contains(&b)).then_some(b)
    };
    let t = match w {
        "address" => AbiType::Address,
        "bool" => AbiType::Bool,
        "string" => AbiType::String,
        "bytes" => AbiType::Bytes,
        _ => {
            if let Some(n) = w.strip_prefix("uint") {
                AbiType::Uint(int_bits(n).ok_or_else(|| format!("unknown type {w:?}"))?)
            } else if let Some(n) = w.strip_prefix("int") {
                AbiType::Int(int_bits(n).ok_or_else(|| format!("unknown type {w:?}"))?)
            } else if let Some(n) = w.strip_prefix("bytes") {
                let len: usize = n.parse().map_err(|_| format!("unknown type {w:?}"))?;
                if !(1..=32).contains(&len) || n.starts_with('0') {
                    return Err(format!("unknown type {w:?}"));
                }
                AbiType::FixedBytes(len)
            } else {
                return Err(format!("unknown or unsupported type {w:?}"));
            }
        }
    };
    Ok(t)
}

// --- encoding ---

fn word_usize(n: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&(n as u64).to_be_bytes());
    w
}

/// Encode a sequence (a tuple's components, or array elements): heads, then
/// the tails of the dynamic members, with offsets from the sequence start.
fn encode_seq(items: &[(&AbiType, &Value)]) -> Result<Vec<u8>, String> {
    let head_len = items.iter().try_fold(0usize, |a, (t, _)| a.checked_add(t.head_size()?).ok_or_else(too_big))?;
    let mut head = Vec::with_capacity(head_len);
    let mut tail = Vec::new();
    for (t, v) in items {
        let enc = encode_one(t, v)?;
        if t.is_dynamic() {
            head.extend_from_slice(&word_usize(head_len + tail.len()));
            tail.extend(enc);
        } else {
            head.extend(enc);
        }
    }
    head.extend(tail);
    Ok(head)
}

/// A static value's head bytes, or a dynamic value's tail.
fn encode_one(t: &AbiType, v: &Value) -> Result<Vec<u8>, String> {
    match t {
        AbiType::Address => {
            let s = v.as_str().ok_or_else(|| format!("address: expected a 0x string, got {v}"))?;
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&parse_address(s)?);
            Ok(w.to_vec())
        }
        AbiType::Bool => {
            let b = match v {
                Value::Bool(b) => *b,
                Value::String(s) if s == "true" => true,
                Value::String(s) if s == "false" => false,
                _ => return Err(format!("bool: expected true/false, got {v}")),
            };
            Ok(word_usize(b as usize).to_vec())
        }
        AbiType::Uint(bits) => {
            let n = super::units::quantity_from_json(v).map_err(|e| format!("uint{bits}: {e}"))?;
            if n.bits() > *bits {
                return Err(format!("uint{bits}: {n} is out of range"));
            }
            Ok(n.to_be_bytes().to_vec())
        }
        AbiType::Int(bits) => Ok(int_word(v, *bits)?.to_vec()),
        AbiType::FixedBytes(n) => {
            let b = hex_arg(v, &format!("bytes{n}"))?;
            if b.len() != *n {
                return Err(format!("bytes{n}: expected {n} bytes, got {}", b.len()));
            }
            let mut w = [0u8; 32];
            w[..*n].copy_from_slice(&b);
            Ok(w.to_vec())
        }
        AbiType::Bytes => Ok(encode_dyn_bytes(&hex_arg(v, "bytes")?)),
        AbiType::String => {
            let s = v.as_str().ok_or_else(|| format!("string: expected a string, got {v}"))?;
            Ok(encode_dyn_bytes(s.as_bytes()))
        }
        AbiType::Array(e) => {
            let arr = v.as_array().ok_or_else(|| format!("{}: expected an array", t.canonical()))?;
            let items: Vec<(&AbiType, &Value)> = arr.iter().map(|x| (&**e, x)).collect();
            let mut out = word_usize(arr.len()).to_vec();
            out.extend(encode_seq(&items)?);
            Ok(out)
        }
        AbiType::FixedArray(e, n) => {
            let arr = v.as_array().ok_or_else(|| format!("{}: expected an array", t.canonical()))?;
            if arr.len() != *n {
                return Err(format!("{}: expected {n} elements, got {}", t.canonical(), arr.len()));
            }
            let items: Vec<(&AbiType, &Value)> = arr.iter().map(|x| (&**e, x)).collect();
            encode_seq(&items)
        }
        AbiType::Tuple(ts) => {
            let arr = v.as_array().ok_or_else(|| format!("{}: expected an array of the tuple's components", t.canonical()))?;
            if arr.len() != ts.len() {
                return Err(format!("{}: expected {} components, got {}", t.canonical(), ts.len(), arr.len()));
            }
            let items: Vec<(&AbiType, &Value)> = ts.iter().zip(arr).collect();
            encode_seq(&items)
        }
    }
}

fn hex_arg(v: &Value, ty: &str) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or_else(|| format!("{ty}: expected a 0x hex string, got {v}"))?;
    if !s.starts_with("0x") {
        return Err(format!("{ty}: expected a 0x hex string, got {s:?}"));
    }
    hex_decode(s).map_err(|e| format!("{ty}: {e}"))
}

fn encode_dyn_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = word_usize(b.len()).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// A signed integer in two's complement, range-checked for `intN`.
fn int_word(v: &Value, bits: u32) -> Result<[u8; 32], String> {
    let (neg, mag) = match v {
        Value::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => (false, U256::from(u)),
            (None, Some(i)) => (true, U256::from(i.unsigned_abs())),
            _ => return Err(format!("int{bits}: {n} is not an integer")),
        },
        Value::String(s) => match s.strip_prefix('-') {
            Some(m) => (true, super::units::parse_quantity(m).map_err(|e| format!("int{bits}: {e}"))?),
            None => (false, super::units::parse_quantity(s).map_err(|e| format!("int{bits}: {e}"))?),
        },
        _ => return Err(format!("int{bits}: expected an integer, got {v}")),
    };
    // 2^(bits-1): the magnitude bound (inclusive for negatives)
    let limit_bits = bits - 1;
    let fits = if neg {
        // |v| <= 2^(bits-1)
        mag.bits() <= limit_bits || (mag.bits() == limit_bits + 1 && mag == pow2(limit_bits))
    } else {
        mag.bits() <= limit_bits
    };
    if !fits {
        return Err(format!("int{bits}: {}{mag} is out of range", if neg { "-" } else { "" }));
    }
    let w = if neg && !mag.is_zero() { (!mag).wrapping_add(U256::ONE) } else { mag };
    Ok(w.to_be_bytes())
}

/// 2^n, for n < 256 (`U256` has no shift).
fn pow2(n: u32) -> U256 {
    let mut b = [0u8; 32];
    b[31 - (n / 8) as usize] = 1 << (n % 8);
    U256::from_be_bytes(&b).unwrap_or(U256::ZERO)
}

// --- decoding ---

fn read_word(data: &[u8], pos: usize) -> Result<&[u8; 32], String> {
    data.get(pos..pos.checked_add(32).ok_or("offset overflow")?)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "calldata too short".to_string())
}

/// A word that must hold a small length/offset.
fn read_usize(data: &[u8], pos: usize) -> Result<usize, String> {
    let w = read_word(data, pos)?;
    if w[..24].iter().any(|&b| b != 0) {
        return Err("offset or length out of range".into());
    }
    let n = u64::from_be_bytes(w[24..].try_into().unwrap_or([0; 8]));
    usize::try_from(n).map_err(|_| "offset or length out of range".to_string())
}

fn spend(budget: &mut usize) -> Result<(), String> {
    *budget = budget.checked_sub(1).ok_or("calldata expands to too many values")?;
    Ok(())
}

fn decode_seq(types: &[&AbiType], frame: &[u8], budget: &mut usize) -> Result<Vec<Value>, String> {
    let mut out = Vec::with_capacity(types.len());
    let mut pos = 0usize;
    for t in types {
        spend(budget)?;
        if t.is_dynamic() {
            let off = read_usize(frame, pos)?;
            let tail = frame.get(off..).ok_or("offset past the end of the calldata")?;
            out.push(decode_tail(t, tail, budget)?);
            pos += 32;
        } else {
            out.push(decode_static(t, frame, pos, budget)?);
            pos = pos.checked_add(t.head_size()?).ok_or_else(too_big)?;
        }
    }
    Ok(out)
}

/// `n` elements of `e`, checking first that the data can hold their heads
/// (so a forged length cannot make us allocate).
fn decode_n(e: &AbiType, n: usize, frame: &[u8], budget: &mut usize) -> Result<Vec<Value>, String> {
    let need = e.head_size()?.checked_mul(n).ok_or_else(too_big)?;
    if need > frame.len() {
        return Err("array length exceeds the calldata".into());
    }
    if n > *budget {
        return Err("calldata expands to too many values".into());
    }
    let types = vec![e; n];
    decode_seq(&types, frame, budget)
}

fn decode_tail(t: &AbiType, buf: &[u8], budget: &mut usize) -> Result<Value, String> {
    match t {
        AbiType::Bytes | AbiType::String => {
            let len = read_usize(buf, 0)?;
            let b = buf.get(32..32usize.checked_add(len).ok_or("length overflow")?).ok_or("bytes run past the end of the calldata")?;
            Ok(match (t, std::str::from_utf8(b)) {
                (AbiType::String, Ok(s)) => Value::String(s.to_owned()),
                // not UTF-8: show the bytes rather than guess
                _ => Value::String(hex_encode(b)),
            })
        }
        AbiType::Array(e) => {
            let n = read_usize(buf, 0)?;
            Ok(Value::Array(decode_n(e, n, &buf[32..], budget)?))
        }
        AbiType::FixedArray(e, n) => Ok(Value::Array(decode_n(e, *n, buf, budget)?)),
        AbiType::Tuple(ts) => {
            let types: Vec<&AbiType> = ts.iter().collect();
            Ok(Value::Array(decode_seq(&types, buf, budget)?))
        }
        _ => decode_static(t, buf, 0, budget),
    }
}

fn decode_static(t: &AbiType, frame: &[u8], pos: usize, budget: &mut usize) -> Result<Value, String> {
    match t {
        AbiType::FixedArray(e, n) => Ok(Value::Array(decode_n(e, *n, frame.get(pos..).ok_or("calldata too short")?, budget)?)),
        AbiType::Tuple(ts) => {
            let types: Vec<&AbiType> = ts.iter().collect();
            Ok(Value::Array(decode_seq(&types, frame.get(pos..).ok_or("calldata too short")?, budget)?))
        }
        _ => decode_word(t, read_word(frame, pos)?),
    }
}

/// One word, strictly: dirty high bits in an address, a bool other than 0/1,
/// an out-of-range integer or nonzero padding after `bytesN` are refused
/// (Solidity's decoder reverts on them too, so a preview must not show a
/// value the contract would never see).
fn decode_word(t: &AbiType, w: &[u8; 32]) -> Result<Value, String> {
    let n = U256::from_be_bytes(w).map_err(|e| e.to_string())?;
    match t {
        AbiType::Address => {
            if w[..12].iter().any(|&b| b != 0) {
                return Err("address word has dirty high bytes".into());
            }
            Ok(json!(outscript::address::eip55(&w[12..])))
        }
        AbiType::Bool => match n.to_u64() {
            Some(0) => Ok(json!(false)),
            Some(1) => Ok(json!(true)),
            _ => Err("bool word is not 0 or 1".into()),
        },
        AbiType::Uint(bits) => {
            if n.bits() > *bits {
                return Err(format!("uint{bits} out of range"));
            }
            Ok(json!(n.to_string()))
        }
        AbiType::Int(bits) => {
            let neg = w[0] & 0x80 != 0;
            let mag = if neg { (!n).wrapping_add(U256::ONE) } else { n };
            // sign-extension check: the value must fit `bits`
            let fits = if neg {
                mag.bits() < *bits || mag == pow2(bits - 1)
            } else {
                mag.bits() < *bits
            };
            if !fits {
                return Err(format!("int{bits} out of range"));
            }
            Ok(json!(format!("{}{mag}", if neg { "-" } else { "" })))
        }
        AbiType::FixedBytes(len) => {
            if w[*len..].iter().any(|&b| b != 0) {
                return Err(format!("bytes{len} has nonzero padding"));
            }
            Ok(json!(hex_encode(&w[..*len])))
        }
        _ => Err("not a word type".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex_decode(&s.split_whitespace().collect::<String>()).unwrap()
    }

    fn call(sig: &str, args: Value) -> Vec<u8> {
        Function::parse(sig).unwrap().encode_call(args.as_array().unwrap()).unwrap()
    }

    // The examples of the Solidity ABI specification ("Examples" and "Use of
    // Dynamic Types"), https://docs.soliditylang.org/en/latest/abi-spec.html
    #[test]
    fn solidity_spec_examples() {
        assert_eq!(
            call("baz(uint32,bool)", json!([69, true])),
            h("cdcd77c0
               0000000000000000000000000000000000000000000000000000000000000045
               0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(
            call("bar(bytes3[2])", json!([["0x616263", "0x646566"]])),
            h("fce353f6
               6162630000000000000000000000000000000000000000000000000000000000
               6465660000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(
            call("sam(bytes,bool,uint256[])", json!(["0x64617665", true, [1, 2, 3]])),
            h("a5643bf2
               0000000000000000000000000000000000000000000000000000000000000060
               0000000000000000000000000000000000000000000000000000000000000001
               00000000000000000000000000000000000000000000000000000000000000a0
               0000000000000000000000000000000000000000000000000000000000000004
               6461766500000000000000000000000000000000000000000000000000000000
               0000000000000000000000000000000000000000000000000000000000000003
               0000000000000000000000000000000000000000000000000000000000000001
               0000000000000000000000000000000000000000000000000000000000000002
               0000000000000000000000000000000000000000000000000000000000000003")
        );
        assert_eq!(
            call("f(uint256,uint32[],bytes10,bytes)", json!(["0x123", ["0x456", "0x789"], "0x31323334353637383930", "0x48656c6c6f2c20776f726c6421"])),
            h("8be65246
               0000000000000000000000000000000000000000000000000000000000000123
               0000000000000000000000000000000000000000000000000000000000000080
               3132333435363738393000000000000000000000000000000000000000000000
               00000000000000000000000000000000000000000000000000000000000000e0
               0000000000000000000000000000000000000000000000000000000000000002
               0000000000000000000000000000000000000000000000000000000000000456
               0000000000000000000000000000000000000000000000000000000000000789
               000000000000000000000000000000000000000000000000000000000000000d
               48656c6c6f2c20776f726c642100000000000000000000000000000000000000")
        );
        let g = h("2289b18c
               0000000000000000000000000000000000000000000000000000000000000040
               0000000000000000000000000000000000000000000000000000000000000140
               0000000000000000000000000000000000000000000000000000000000000002
               0000000000000000000000000000000000000000000000000000000000000040
               00000000000000000000000000000000000000000000000000000000000000a0
               0000000000000000000000000000000000000000000000000000000000000002
               0000000000000000000000000000000000000000000000000000000000000001
               0000000000000000000000000000000000000000000000000000000000000002
               0000000000000000000000000000000000000000000000000000000000000001
               0000000000000000000000000000000000000000000000000000000000000003
               0000000000000000000000000000000000000000000000000000000000000003
               0000000000000000000000000000000000000000000000000000000000000060
               00000000000000000000000000000000000000000000000000000000000000a0
               00000000000000000000000000000000000000000000000000000000000000e0
               0000000000000000000000000000000000000000000000000000000000000003
               6f6e650000000000000000000000000000000000000000000000000000000000
               0000000000000000000000000000000000000000000000000000000000000003
               74776f0000000000000000000000000000000000000000000000000000000000
               0000000000000000000000000000000000000000000000000000000000000005
               7468726565000000000000000000000000000000000000000000000000000000");
        assert_eq!(call("g(uint256[][],string[])", json!([[[1, 2], [3]], ["one", "two", "three"]])), g);
        // and decode it back
        let f = Function::parse("g(uint256[][] a, string[] b)").unwrap();
        let args = f.decode_args(&g[4..]).unwrap();
        assert_eq!(args[0].value, json!([["1", "2"], ["3"]]));
        assert_eq!(args[1].value, json!(["one", "two", "three"]));
        assert_eq!(args[1].name.as_deref(), Some("b"));
    }

    #[test]
    fn signatures_parse_like_solidity() {
        let f = Function::parse("function transfer(address to, uint amount) external returns (bool)").unwrap();
        assert_eq!(f.canonical(), "transfer(address,uint256)");
        assert_eq!(f.selector(), [0xa9, 0x05, 0x9c, 0xbb]);
        let f = Function::parse("swap((address token, uint256 amt)[] memory legs, bytes calldata data, address payable to)").unwrap();
        assert_eq!(f.canonical(), "swap((address,uint256)[],bytes,address)");
        assert_eq!(Function::parse("f(tuple(uint8,bool)[2])").unwrap().canonical(), "f((uint8,bool)[2])");
        assert_eq!(Function::parse("deposit()").unwrap().canonical(), "deposit()");
        for bad in ["", "f", "f(", "f(uint7)", "f(bytes33)", "f(uint256[0])", "f(foo)", "f(uint256,)", "f(uint256 a b)", "f(uint256)x", "1f()"] {
            assert!(Function::parse(bad).is_err(), "{bad:?} accepted");
        }
        let deep = format!("f({}uint256{})", "(".repeat(40), ")".repeat(40));
        assert!(Function::parse(&deep).is_err());
    }

    #[test]
    fn integer_ranges() {
        let enc = |t: &str, v: Value| encode_params(&[AbiType::parse(t).unwrap()], &[v]);
        assert!(enc("uint8", json!(255)).is_ok());
        assert!(enc("uint8", json!(256)).is_err());
        assert!(enc("uint8", json!(-1)).is_err());
        assert_eq!(enc("int8", json!(-128)).unwrap(), h(&format!("{}80", "ff".repeat(31))));
        assert!(enc("int8", json!(-129)).is_err());
        assert!(enc("int8", json!(127)).is_ok());
        assert!(enc("int8", json!(128)).is_err());
        assert_eq!(enc("int256", json!("-1")).unwrap(), vec![0xff; 32]);
        assert!(enc("int256", json!("-57896044618658097711785492504343953926634992332820282019728792003956564819968")).is_ok());
        assert!(enc("int256", json!("57896044618658097711785492504343953926634992332820282019728792003956564819968")).is_err());
        assert!(enc("uint256", json!("115792089237316195423570985008687907853269984665640564039457584007913129639935")).is_ok());
        assert!(enc("uint256", json!(1.5)).is_err());
        // decode the int words back
        let f = Function::parse("f(int8,int256,uint16)").unwrap();
        let data = encode_params(
            &[AbiType::Int(8), AbiType::Int(256), AbiType::Uint(16)],
            &[json!(-128), json!("-12345"), json!(65535)],
        )
        .unwrap();
        let v: Vec<Value> = f.decode_args(&data).unwrap().into_iter().map(|a| a.value).collect();
        assert_eq!(v, vec![json!("-128"), json!("-12345"), json!("65535")]);
    }

    #[test]
    fn addresses_and_bytes() {
        let enc = |t: &str, v: Value| encode_params(&[AbiType::parse(t).unwrap()], &[v]);
        assert!(enc("address", json!("0x52908400098527886E0F7030069857D2E4169EE7")).is_ok());
        assert!(enc("address", json!("0x52908400098527886e0F7030069857D2E4169EE7")).unwrap_err().contains("checksum"));
        assert!(enc("address", json!("0x1234")).is_err());
        assert!(enc("bytes4", json!("0x0102")).is_err());
        assert!(enc("bytes", json!("0102")).is_err());
        assert_eq!(enc("bytes", json!("0x")).unwrap(), h(&format!("{}20{}", "00".repeat(31), "00".repeat(32))));
        assert!(enc("(uint8,bool)", json!([1])).is_err());
    }

    #[test]
    fn decode_is_strict_and_bounded() {
        let f = Function::parse("f(address)").unwrap();
        let mut w = [0u8; 32];
        w[0] = 1;
        assert!(f.decode_args(&w).is_err());
        assert!(Function::parse("f(bool)").unwrap().decode_args(&word_usize(2)).is_err());
        assert!(Function::parse("f(uint8)").unwrap().decode_args(&word_usize(256)).is_err());
        assert!(f.decode_args(&[0u8; 31]).is_err());
        // an array claiming 2^32 elements in a tiny buffer
        let mut d = word_usize(32).to_vec();
        d.extend(word_usize(1 << 32));
        assert!(Function::parse("f(uint256[])").unwrap().decode_args(&d).is_err());
        // an outer array whose elements all point at the same inner array:
        // L*M values from (L+M) words, so the decode budget must stop it
        let shared = |l: usize, m: usize| {
            let mut d = word_usize(32).to_vec();
            d.extend(word_usize(l));
            for _ in 0..l {
                d.extend(word_usize(32 * l)); // relative to just after the length
            }
            d.extend(word_usize(m));
            for i in 0..m {
                d.extend(word_usize(i));
            }
            Function::parse("f(uint256[][])").unwrap().decode_args(&d)
        };
        assert_eq!(shared(100, 100).unwrap()[0].value.as_array().unwrap().len(), 100);
        assert!(shared(400, 400).unwrap_err().contains("too many values"));
    }
}
