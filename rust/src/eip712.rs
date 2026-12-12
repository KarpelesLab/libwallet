//! EIP-712 typed-structured-data hashing (port of `wltbase/eip712.go`). Produces
//! the signable digest `keccak256("\x19\x01" || domainSeparator ||
//! hashStruct(message))` that `eth_signTypedData_v3/v4` signs.

use std::collections::{BTreeSet, HashMap};

use num_bigint::{BigInt, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use purecrypto::hash::keccak256;

#[derive(Deserialize, Debug, Clone)]
pub struct TypedData {
    #[serde(default)]
    pub types: HashMap<String, Vec<Field>>,
    #[serde(rename = "primaryType", default)]
    pub primary_type: String,
    #[serde(default)]
    pub domain: Map<String, Value>,
    #[serde(default)]
    pub message: Map<String, Value>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub typ: String,
}

/// Parse a typed-data JSON string (Go `ParseEIP712TypedData`).
pub fn parse(data: &str) -> Result<TypedData, String> {
    let td: TypedData = serde_json::from_str(data).map_err(|e| format!("failed to parse typed data: {e}"))?;
    if td.primary_type.is_empty() {
        return Err("primaryType is required".into());
    }
    if td.types.is_empty() {
        return Err("types is required".into());
    }
    if !td.types.contains_key(&td.primary_type) {
        return Err(format!("primaryType {} not found in types", td.primary_type));
    }
    td.check_limits()?;
    Ok(td)
}

/// The most struct types a typed-data document may declare. Real ones use a
/// handful; the cap bounds the work a dApp-supplied document can demand.
pub const MAX_TYPES: usize = 256;

/// How deep a value may nest (structs within structs, arrays within arrays).
/// Encoding recurses once per level, so this bounds the stack it uses.
pub const MAX_DEPTH: usize = 32;

impl TypedData {
    fn check_limits(&self) -> Result<(), String> {
        if self.types.len() > MAX_TYPES {
            return Err(format!("too many types: {} (at most {MAX_TYPES})", self.types.len()));
        }
        Ok(())
    }

    /// The two hashes the digest is made of — `(domainSeparator,
    /// hashStruct(message))` — which is what a device that cannot parse the
    /// typed data itself is given to sign.
    pub fn hashes(&self) -> Result<([u8; 32], [u8; 32]), String> {
        self.check_limits()?;
        Ok((self.hash_struct("EIP712Domain", &self.domain)?, self.hash_struct(&self.primary_type, &self.message)?))
    }

    /// The EIP-712 signable digest: `keccak256("\x19\x01" || domainSep || hashStruct(message))`.
    pub fn hash(&self) -> Result<[u8; 32], String> {
        let (domain_sep, msg_hash) = self.hashes()?;
        let mut raw = vec![0x19u8, 0x01];
        raw.extend_from_slice(&domain_sep);
        raw.extend_from_slice(&msg_hash);
        Ok(keccak256(&raw))
    }

    /// The document reduced to what is signed: `domain` and `message` keep only
    /// the fields their types declare (recursively), so a prompt rendered from
    /// it cannot show values the signature does not cover. Hashes the same as
    /// the original. Undeclared keys are dropped rather than refused, as other
    /// wallets (eth-sig-util) ignore them and some dApp libraries send them.
    pub fn declared_only(&self) -> Value {
        serde_json::json!({
            "types": self.types,
            "primaryType": self.primary_type,
            "domain": self.prune("EIP712Domain", &Value::Object(self.domain.clone()), 0),
            "message": self.prune(&self.primary_type, &Value::Object(self.message.clone()), 0),
        })
    }

    /// `val` (of type `typ`) with undeclared struct fields removed, at any depth
    /// up to [`MAX_DEPTH`] (deeper values fail to hash anyway).
    fn prune(&self, typ: &str, val: &Value, depth: usize) -> Value {
        if depth > MAX_DEPTH {
            return val.clone();
        }
        if let Some((elem, _)) = array_elem_type(typ) {
            if let Some(arr) = val.as_array() {
                return Value::Array(arr.iter().map(|v| self.prune(&elem, v, depth + 1)).collect());
            }
        } else if let (Some(fields), Some(obj)) = (self.types.get(typ), val.as_object()) {
            let mut out = Map::new();
            for f in fields {
                if let Some(v) = obj.get(&f.name) {
                    out.insert(f.name.clone(), self.prune(&f.typ, v, depth + 1));
                }
            }
            return Value::Object(out);
        }
        val.clone()
    }

    /// `keccak256(typeHash || encodeData(value))`.
    fn hash_struct(&self, type_name: &str, data: &Map<String, Value>) -> Result<[u8; 32], String> {
        self.hash_struct_at(type_name, data, 0)
    }

    /// [`Self::hash_struct`] for a struct nested `depth` levels down.
    fn hash_struct_at(&self, type_name: &str, data: &Map<String, Value>, depth: usize) -> Result<[u8; 32], String> {
        if depth > MAX_DEPTH {
            return Err(format!("value nested deeper than {MAX_DEPTH} levels"));
        }
        let type_hash = self.type_hash(type_name)?;
        let encoded = self.encode_data(type_name, data, depth)?;
        let mut raw = Vec::with_capacity(32 + encoded.len());
        raw.extend_from_slice(&type_hash);
        raw.extend_from_slice(&encoded);
        Ok(keccak256(&raw))
    }

    fn type_hash(&self, type_name: &str) -> Result<[u8; 32], String> {
        Ok(keccak256(self.encode_type(type_name)?.as_bytes()))
    }

    /// The type encoding string, e.g. `Mail(address from,...)Person(...)` with
    /// referenced types appended in sorted order.
    fn encode_type(&self, type_name: &str) -> Result<String, String> {
        let fields = self.types.get(type_name).ok_or_else(|| format!("type {type_name} not found"))?;
        let mut deps = BTreeSet::new();
        self.find_deps(type_name, &mut deps);
        deps.remove(type_name); // primary type comes first
        let mut result = format_type(type_name, fields);
        for dep in &deps {
            result.push_str(&format_type(dep, &self.types[dep]));
        }
        Ok(result)
    }

    /// Every struct type reachable from `type_name` (itself included). Walks
    /// the type graph with an explicit stack: the chain of types is as long as
    /// the dApp cares to make it, so it must not be walked by recursion.
    fn find_deps(&self, type_name: &str, deps: &mut BTreeSet<String>) {
        let mut pending = vec![type_name];
        while let Some(name) = pending.pop() {
            if deps.contains(name) {
                continue;
            }
            let Some(fields) = self.types.get(name) else { continue };
            deps.insert(name.to_owned());
            for f in fields {
                let base = strip_array_suffix(&f.typ);
                if self.types.contains_key(base) && !deps.contains(base) {
                    pending.push(base);
                }
            }
        }
    }

    fn encode_data(&self, type_name: &str, data: &Map<String, Value>, depth: usize) -> Result<Vec<u8>, String> {
        let fields = self.types.get(type_name).ok_or_else(|| format!("type {type_name} not found"))?;
        let mut encoded = Vec::new();
        for field in fields {
            let val = data.get(&field.name).unwrap_or(&Value::Null);
            let enc = self
                .encode_value(&field.typ, val, depth)
                .map_err(|e| format!("field {type_name}.{}: {e}", field.name))?;
            encoded.extend_from_slice(&enc);
        }
        Ok(encoded)
    }

    /// Encode one value of type `typ`, itself `depth` levels down. Arrays and
    /// structs recurse one level deeper, up to [`MAX_DEPTH`].
    fn encode_value(&self, typ: &str, val: &Value, depth: usize) -> Result<Vec<u8>, String> {
        // Array types (T[] / T[N]) → keccak of concatenated member encodings.
        if let Some((elem, fixed_len)) = array_elem_type(typ) {
            if depth >= MAX_DEPTH {
                return Err(format!("value nested deeper than {MAX_DEPTH} levels"));
            }
            let arr = val.as_array().ok_or_else(|| format!("expected array for {typ}"))?;
            if let Some(n) = fixed_len {
                if arr.len() != n {
                    return Err(format!("{typ} expects {n} elements, got {}", arr.len()));
                }
            }
            let mut inner = Vec::new();
            for item in arr {
                inner.extend_from_slice(&self.encode_value(&elem, item, depth + 1)?);
            }
            return Ok(keccak256(&inner).to_vec());
        }
        // Referenced struct types → hashStruct.
        if self.types.contains_key(typ) {
            let m = val.as_object().ok_or_else(|| format!("expected object for struct type {typ}"))?;
            return Ok(self.hash_struct_at(typ, m, depth + 1)?.to_vec());
        }
        // Atomic types.
        match typ {
            // An absent field encodes as the empty string / false (compat); a
            // value of the wrong JSON type is refused, never coerced.
            "string" => match val {
                Value::Null => Ok(keccak256(b"").to_vec()),
                Value::String(s) => Ok(keccak256(s.as_bytes()).to_vec()),
                _ => Err("string value must be a JSON string".into()),
            },
            "bytes" => {
                let s = val.as_str().ok_or("bytes value must be hex string")?;
                Ok(keccak256(&hex_decode(s)?).to_vec())
            }
            "bool" => match val {
                Value::Null | Value::Bool(_) => Ok(pad_left32(&[bool_to_byte(val)])),
                _ => Err("bool value must be true or false".into()),
            },
            // An absent field keeps encoding as the zero address; a value that
            // is there must be exactly 20 bytes — never truncated to fit.
            "address" => match val {
                Value::Null => Ok(vec![0u8; 32]),
                _ => {
                    let s = val.as_str().ok_or("address value must be a hex string")?;
                    Ok(pad_left32(&hex_exact(s, 20).ok_or("address value must be exactly 20 bytes of hex")?))
                }
            },
            _ if typ.starts_with("uint") => {
                let bits = int_bits(&typ[4..]).ok_or_else(|| format!("unsupported EIP-712 type: {typ}"))?;
                let n = bigint_from_val(val).ok_or_else(|| format!("invalid value for {typ}"))?;
                if n.sign() == Sign::Minus {
                    return Err(format!("negative value for unsigned {typ}"));
                }
                if n >= (BigInt::from(1) << bits) {
                    return Err(format!("value out of range for {typ}"));
                }
                Ok(encode_uint256(&n))
            }
            _ if typ.starts_with("int") => {
                let bits = int_bits(&typ[3..]).ok_or_else(|| format!("unsupported EIP-712 type: {typ}"))?;
                let n = bigint_from_val(val).ok_or_else(|| format!("invalid value for {typ}"))?;
                let bound = BigInt::from(1) << (bits - 1);
                if n >= bound || n < -bound {
                    return Err(format!("value out of range for {typ}"));
                }
                Ok(encode_int256(&n))
            }
            _ if typ.starts_with("bytes") => {
                // Fixed-size bytesN (1 ≤ N ≤ 32) — right-padded. As for an
                // address: absent encodes as zero, present must be exactly N bytes.
                let n = decimal(&typ[5..]).filter(|n| (1..=32).contains(n)).ok_or_else(|| format!("unsupported EIP-712 type: {typ}"))?;
                match val {
                    Value::Null => Ok(vec![0u8; 32]),
                    _ => {
                        let s = val.as_str().ok_or_else(|| format!("{typ} value must be a hex string"))?;
                        Ok(pad_right32(&hex_exact(s, n).ok_or_else(|| format!("{typ} value must be exactly {n} bytes of hex"))?))
                    }
                }
            }
            other => Err(format!("unsupported EIP-712 type: {other}")),
        }
    }
}

/// A canonical decimal number (digits only, no leading zero or sign).
fn decimal(s: &str) -> Option<usize> {
    if s.is_empty() || s.len() > 3 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The bit width named by the suffix of a `uintN` / `intN` type: a multiple of
/// 8 from 8 to 256. A bare `uint` / `int` is the 256-bit alias signers accept.
fn int_bits(suffix: &str) -> Option<usize> {
    if suffix.is_empty() {
        return Some(256);
    }
    decimal(suffix).filter(|n| n % 8 == 0 && (8..=256).contains(n))
}

/// Decode a 0x-prefixed (or bare) hex string of exactly `len` bytes.
fn hex_exact(s: &str, len: usize) -> Option<Vec<u8>> {
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if digits.len() != len * 2 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    hex_decode(digits).ok()
}

fn format_type(name: &str, fields: &[Field]) -> String {
    let parts: Vec<String> = fields.iter().map(|f| format!("{} {}", f.typ, f.name)).collect();
    format!("{name}({})", parts.join(","))
}

fn strip_array_suffix(t: &str) -> &str {
    match t.find('[') {
        Some(i) => &t[..i],
        None => t,
    }
}

/// `(elemType, Some(n)|None)` for a fixed/dynamic array type, else None.
fn array_elem_type(typ: &str) -> Option<(String, Option<usize>)> {
    if !typ.ends_with(']') {
        return None;
    }
    let open = typ.rfind('[')?;
    let inner = &typ[open + 1..typ.len() - 1];
    let base = typ[..open].to_owned();
    if inner.is_empty() {
        return Some((base, None));
    }
    inner.parse::<usize>().ok().map(|n| (base, Some(n)))
}

/// Decode a 0x-prefixed (or bare) hex string, erroring on invalid input.
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.is_empty() {
        return Ok(Vec::new());
    }
    // Hex digits only: this also keeps the two-byte slices below on character
    // boundaries (a non-ASCII string would panic there).
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex string".into());
    }
    let s = if s.len() % 2 != 0 { format!("0{s}") } else { s.to_owned() };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// Parse an EIP-712 numeric value (decimal/hex string or JSON number).
pub(crate) fn bigint_from_val(val: &Value) -> Option<BigInt> {
    match val {
        Value::String(s) => {
            let s = s.trim();
            let (neg, s) = match s.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, s),
            };
            let n = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                BigInt::parse_bytes(h.as_bytes(), 16)?
            } else {
                BigInt::parse_bytes(s.as_bytes(), 10)?
            };
            Some(if neg { -n } else { n })
        }
        Value::Number(n) => BigInt::parse_bytes(n.to_string().as_bytes(), 10),
        _ => None,
    }
}

fn max_uint256() -> BigInt {
    (BigInt::from(1) << 256) - 1
}

/// The low 256 bits of `n` as big-endian 32 bytes.
fn encode_uint256(n: &BigInt) -> Vec<u8> {
    let masked = n & max_uint256();
    to_be_32(&masked)
}

/// `n` as a 32-byte two's-complement big-endian integer.
fn encode_int256(n: &BigInt) -> Vec<u8> {
    let m = if n.sign() != Sign::Minus {
        n & max_uint256()
    } else {
        ((BigInt::from(1) << 256) + n) & max_uint256()
    };
    to_be_32(&m)
}

/// A non-negative BigInt (< 2^256) as exactly 32 big-endian bytes.
fn to_be_32(n: &BigInt) -> Vec<u8> {
    let (_, mut bytes) = n.to_bytes_be();
    if bytes.len() > 32 {
        bytes = bytes[bytes.len() - 32..].to_vec();
    }
    let mut out = vec![0u8; 32 - bytes.len()];
    out.extend_from_slice(&bytes);
    out
}

fn pad_left32(b: &[u8]) -> Vec<u8> {
    if b.len() >= 32 {
        return b[b.len() - 32..].to_vec();
    }
    let mut out = vec![0u8; 32 - b.len()];
    out.extend_from_slice(b);
    out
}

fn pad_right32(b: &[u8]) -> Vec<u8> {
    let mut out = if b.len() >= 32 { b[..32].to_vec() } else { b.to_vec() };
    out.resize(32, 0);
    out
}

fn bool_to_byte(val: &Value) -> u8 {
    matches!(val, Value::Bool(true)) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    // The canonical EIP-712 spec "Mail" example → its well-known signable digest.
    const MAIL: &str = r#"{
        "types": {
            "EIP712Domain": [
                {"name":"name","type":"string"},
                {"name":"version","type":"string"},
                {"name":"chainId","type":"uint256"},
                {"name":"verifyingContract","type":"address"}
            ],
            "Person": [
                {"name":"name","type":"string"},
                {"name":"wallet","type":"address"}
            ],
            "Mail": [
                {"name":"from","type":"Person"},
                {"name":"to","type":"Person"},
                {"name":"contents","type":"string"}
            ]
        },
        "primaryType": "Mail",
        "domain": {
            "name": "Ether Mail",
            "version": "1",
            "chainId": 1,
            "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
        },
        "message": {
            "from": {"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
            "to": {"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
            "contents": "Hello, Bob!"
        }
    }"#;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn mail_example_digest_matches_spec() {
        let td = parse(MAIL).unwrap();
        // encodeType(Mail) with the sorted Person dependency appended.
        assert_eq!(td.encode_type("Mail").unwrap(), "Mail(Person from,Person to,string contents)Person(string name,address wallet)");
        // The domain separator and message hash are the spec's known values.
        assert_eq!(hex(&td.hash_struct("EIP712Domain", &td.domain).unwrap()), "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        // The full signable digest.
        assert_eq!(hex(&td.hash().unwrap()), "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    }

    /// `T0(T1 next)`, `T1(T2 next)`, … `T{n-1}(uint256 x)`.
    fn chained_types(n: usize) -> HashMap<String, Vec<Field>> {
        (0..n)
            .map(|i| {
                let field = if i + 1 < n {
                    Field { name: "next".into(), typ: format!("T{}", i + 1) }
                } else {
                    Field { name: "x".into(), typ: "uint256".into() }
                };
                (format!("T{i}"), vec![field])
            })
            .collect()
    }

    // Audit M7: a dApp-supplied chain of types is walked without recursion (a
    // long one used to overflow the stack and abort the process), and a
    // document declaring an absurd number of types is refused outright.
    #[test]
    fn long_type_chains_neither_overflow_nor_pass() {
        let big = TypedData {
            types: chained_types(100_000),
            primary_type: "T0".into(),
            domain: Map::new(),
            message: Map::new(),
        };
        let mut deps = BTreeSet::new();
        big.find_deps("T0", &mut deps);
        assert_eq!(deps.len(), 100_000);
        assert!(big.hash().unwrap_err().contains("too many types"));

        let fields = |i: usize| if i + 1 < 300 { format!(r#"[{{"name":"next","type":"T{}"}}]"#, i + 1) } else { r#"[{"name":"x","type":"uint256"}]"#.to_owned() };
        let types: Vec<String> = (0..300).map(|i| format!(r#""T{i}":{}"#, fields(i))).collect();
        let doc = format!(r#"{{"types":{{{}}},"primaryType":"T0","domain":{{}},"message":{{}}}}"#, types.join(","));
        assert!(parse(&doc).unwrap_err().contains("too many types"));

        // Within the cap the chain still encodes, dependencies sorted.
        let ok = TypedData { types: chained_types(3), primary_type: "T0".into(), domain: Map::new(), message: Map::new() };
        assert_eq!(ok.encode_type("T0").unwrap(), "T0(T1 next)T1(T2 next)T2(uint256 x)");
    }

    // Audit M7: values nest only so deep.
    #[test]
    fn value_nesting_is_capped() {
        let doc = |levels: usize| {
            let mut v = serde_json::json!({ "children": [] });
            for _ in 0..levels {
                v = serde_json::json!({ "children": [v] });
            }
            let td = serde_json::json!({
                "types": { "EIP712Domain": [], "Node": [{ "name": "children", "type": "Node[]" }] },
                "primaryType": "Node",
                "domain": {},
                "message": v,
            });
            parse(&td.to_string()).unwrap()
        };
        assert!(doc(10).hash().is_ok());
        assert!(doc(40).hash().unwrap_err().contains("nested deeper"));
    }

    // Audit M8: atomic values are encoded only when they fit their type — an
    // over-long address or bytesN is not truncated, an out-of-range integer is
    // not masked, and a made-up width is not a type.
    #[test]
    fn atomic_values_must_fit_their_type() {
        let td = parse(MAIL).unwrap();
        let enc = |typ: &str, val: Value| td.encode_value(typ, &val, 0).map(|b| hex(&b));
        let j = |v: &str| Value::String(v.to_owned());
        let addr = "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826";
        let word = |h: &str| format!("{h:0>64}");

        assert_eq!(enc("address", j(addr)).unwrap(), word(&addr[2..].to_lowercase()));
        assert_eq!(enc("address", j(&addr[2..])).unwrap(), word(&addr[2..].to_lowercase()));
        for bad in [
            format!("0xdeadbeef{}", &addr[2..]), // 24 bytes: used to keep the last 20
            addr[..40].to_owned(),               // 19 bytes
            addr[..41].to_owned(),               // odd length
            String::new(),
            "0x".to_owned(),
            format!("0x{}zz", &addr[2..40]),
            format!("0x{}\u{e9}", &addr[2..40]),
        ] {
            assert!(enc("address", j(&bad)).is_err(), "address {bad:?} accepted");
        }
        assert!(enc("address", serde_json::json!(1)).is_err());

        assert_eq!(enc("bytes4", j("0xa9059cbb")).unwrap(), format!("a9059cbb{}", "0".repeat(56)));
        assert_eq!(enc("bytes32", j(&format!("0x{}", "ab".repeat(32)))).unwrap(), "ab".repeat(32));
        assert_eq!(enc("bytes1", j("0xff")).unwrap(), format!("ff{}", "0".repeat(62)));
        for (typ, val) in [
            ("bytes4", "0xa9059cbb00".to_owned()),          // too long
            ("bytes4", "0xa9059c".to_owned()),              // too short
            ("bytes32", format!("0x{}", "ab".repeat(33))),  // used to keep the first 32
            ("bytes4", "0xa9059cb".to_owned()),             // odd
            ("bytes4", String::new()),
        ] {
            assert!(enc(typ, j(&val)).is_err(), "{typ} {val:?} accepted");
        }
        for typ in ["bytes0", "bytes33", "bytes04", "bytes4x", "bytes-1", "bytes+4", "bytes\u{e9}"] {
            assert!(enc(typ, j("0x")).unwrap_err().contains("unsupported"), "{typ}");
        }

        assert_eq!(enc("uint8", serde_json::json!(255)).unwrap(), word("ff"));
        assert_eq!(enc("uint256", j(&format!("0x{}", "f".repeat(64)))).unwrap(), "f".repeat(64));
        assert_eq!(enc("uint", j("7")).unwrap(), word("7"));
        assert_eq!(enc("int8", serde_json::json!(-128)).unwrap(), format!("{}80", "f".repeat(62)));
        assert_eq!(enc("int8", serde_json::json!(127)).unwrap(), word("7f"));
        assert_eq!(enc("int256", j("-1")).unwrap(), "f".repeat(64));
        for (typ, val) in [
            ("uint8", serde_json::json!(256)),
            ("uint8", serde_json::json!(-1)),
            ("uint256", j(&format!("0x1{}", "0".repeat(64)))), // 2^256: used to wrap to 0
            ("uint160", j(&format!("0x1{}", "0".repeat(40)))),
            ("int8", serde_json::json!(128)),
            ("int8", serde_json::json!(-129)),
            ("int256", j(&format!("0x8{}", "0".repeat(63)))), // 2^255
        ] {
            assert!(enc(typ, val.clone()).unwrap_err().contains("out of range") || typ == "uint8" && val == serde_json::json!(-1), "{typ} {val}");
        }
        for typ in ["uint7", "uint0", "uint264", "uint08", "uintx", "uint256x", "int12", "int512", "interface", "integer"] {
            assert!(enc(typ, serde_json::json!(1)).unwrap_err().contains("unsupported"), "{typ}");
        }

        // Kept as they were (compat): an absent address / bytesN field is zero.
        assert_eq!(enc("address", Value::Null).unwrap(), "0".repeat(64));
        assert_eq!(enc("bytes32", Value::Null).unwrap(), "0".repeat(64));
    }

    // Audit L1: hex that isn't hex is an error, not a slicing panic.
    #[test]
    fn hex_decode_refuses_non_hex() {
        assert_eq!(hex_decode("0x0aFF").unwrap(), vec![0x0a, 0xff]);
        assert_eq!(hex_decode("0xf").unwrap(), vec![0x0f]);
        for bad in ["0x\u{e9}\u{e9}", "a\u{e9}b", "0x+f", "0xzz"] {
            assert!(hex_decode(bad).is_err(), "{bad:?}");
        }
        let td = parse(MAIL).unwrap();
        assert!(td.encode_value("bytes", &Value::String("0x\u{e9}\u{e9}".into()), 0).is_err());
    }

    /// A `string` / `bool` field holding another JSON type is refused instead of
    /// hashing as "" / false; absent ones keep their old encoding.
    #[test]
    fn string_and_bool_fields_must_have_their_json_type() {
        let td = parse(MAIL).unwrap();
        let enc = |typ: &str, val: Value| td.encode_value(typ, &val, 0).map(|b| hex(&b));
        assert_eq!(enc("string", serde_json::json!("Hello")).unwrap(), hex(&keccak256(b"Hello")));
        assert_eq!(enc("string", Value::Null).unwrap(), hex(&keccak256(b"")));
        for bad in [serde_json::json!(1), serde_json::json!(true), serde_json::json!(["a"]), serde_json::json!({ "a": 1 })] {
            assert!(enc("string", bad.clone()).is_err(), "string {bad}");
        }
        assert_eq!(enc("bool", serde_json::json!(true)).unwrap(), format!("{:0>64}", "1"));
        assert_eq!(enc("bool", serde_json::json!(false)).unwrap(), "0".repeat(64));
        assert_eq!(enc("bool", Value::Null).unwrap(), "0".repeat(64));
        for bad in [serde_json::json!(1), serde_json::json!("true"), serde_json::json!("false"), serde_json::json!([])] {
            assert!(enc("bool", bad.clone()).is_err(), "bool {bad}");
        }
        // A whole document: a struct's string field given a number fails to hash.
        let mut doc: Value = serde_json::from_str(MAIL).unwrap();
        doc["message"]["contents"] = serde_json::json!(42);
        assert!(parse(&doc.to_string()).unwrap().hash().unwrap_err().contains("Mail.contents"));
    }

    /// `declared_only` drops keys the types do not declare (at any depth), and
    /// hashes exactly like the original.
    #[test]
    fn declared_only_shows_just_what_is_signed() {
        let mut doc: Value = serde_json::from_str(MAIL).unwrap();
        doc["domain"]["salt"] = serde_json::json!("0x01"); // not in EIP712Domain
        doc["message"]["amount"] = serde_json::json!("1000000"); // not in Mail
        doc["message"]["from"]["note"] = serde_json::json!("hidden"); // not in Person
        let td = parse(&doc.to_string()).unwrap();
        let clean = td.declared_only();
        assert!(clean["domain"].get("salt").is_none());
        assert!(clean["message"].get("amount").is_none());
        assert!(clean["message"]["from"].get("note").is_none());
        assert_eq!(clean["message"]["from"]["name"], "Cow");
        assert_eq!(clean["domain"]["chainId"], 1);
        let reparsed = parse(&clean.to_string()).unwrap();
        assert_eq!(reparsed.hash().unwrap(), td.hash().unwrap());
        assert_eq!(hex(&reparsed.hash().unwrap()), "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    }

    #[test]
    fn missing_primary_type_errors() {
        assert!(parse(r#"{"types":{"X":[]},"domain":{},"message":{}}"#).is_err());
    }
}
