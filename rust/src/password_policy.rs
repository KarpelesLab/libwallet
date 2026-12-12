//! The password policy applied to every NEW password libwallet seals
//! something under: Password key shares (`keystore::password_to_ed25519`),
//! password vault entries (`vault::create` / `vault::change_password`) and the
//! web wallet's vault blob (`walletcore::encrypt`). Also answered as
//! `Password:check {Password, Context?}` for live feedback.
//!
//! The policy favours length over complexity (NIST SP 800-63B, WSC 3.3):
//!
//! - at least [`MIN_LEN`] characters (Unicode scalar values);
//! - not one of the most common passwords ([`COMMON`]), nor one of them with a
//!   few digits or symbols around it or simple letter substitutions
//!   (`P@ssw0rd1`);
//! - not a trivial pattern: one repeated character or short unit, a
//!   sequence (`abcdefgh`, `87654321`), a keyboard walk (`qwertyui`);
//! - not built on the wallet name or the user's email, when the caller passes
//!   them as context.
//!
//! No composition rules (upper case, digits, symbols): a long passphrase of
//! lower-case words is fine. `Strength` (0–4) is advisory only.
//!
//! Only new passwords are checked. Opening anything sealed under an existing
//! password (shares, vault entries, web vault blobs) never consults this
//! module, so a password that is now considered weak keeps working.
//!
//! Nothing here logs or returns the password.

use std::collections::HashSet;
use std::sync::LazyLock;

use serde_json::{json, Value};

/// Shortest acceptable new password, in characters.
pub const MIN_LEN: usize = 8;

/// The embedded common-password list: see the header of
/// `password_common.txt` for its source (SecLists, MIT License).
const COMMON_TXT: &str = include_str!("password_common.txt");

static COMMON: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| COMMON_TXT.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect());

/// Keyboard rows and common walks (QWERTY, QWERTZ, AZERTY, columns). A
/// password that is a run of one of these, either way round, is refused.
const WALKS: &[&str] = &[
    "`1234567890-=",
    "~!@#$%^&*()_+",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "qwertyuiopasdfghjklzxcvbnm",
    "qwertzuiopasdfghjklyxcvbnm",
    "azertyuiopqsdfghjklmwxcvbn",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
    "qazwsxedcrfvtgbyhnujmikolp",
    "zaq1xsw2cde3vfr4bgt5nhy6mju7",
    "0147258369",
    "7894561230",
];

/// One reason a password is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reason {
    /// Stable machine-readable code (`too_short`, `common`, `common_variant`,
    /// `repeated`, `sequence`, `keyboard`, `personal`).
    pub code: &'static str,
    /// English text for the user.
    pub message: &'static str,
}

const TOO_SHORT: Reason = Reason { code: "too_short", message: "Use at least 8 characters; a few unrelated words make a strong, memorable password." };
const COMMON_PW: Reason = Reason { code: "common", message: "This is one of the most common passwords." };
const COMMON_VARIANT: Reason =
    Reason { code: "common_variant", message: "This is a common password with a few characters added or swapped." };
const REPEATED: Reason = Reason { code: "repeated", message: "Avoid repeated characters or repeated patterns." };
const SEQUENCE: Reason = Reason { code: "sequence", message: "Avoid sequences such as abcdefgh or 87654321." };
const KEYBOARD: Reason = Reason { code: "keyboard", message: "Avoid keyboard patterns such as qwerty or 1qaz2wsx." };
const PERSONAL: Reason = Reason { code: "personal", message: "Don't base the password on the wallet name or your email." };

/// The result of [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// True when the password may be used as a new password.
    pub ok: bool,
    /// Why it may not (empty when `ok`).
    pub reasons: Vec<Reason>,
    /// Advisory strength, 0 (very weak) to 4 (strong). 0 whenever the
    /// password is common or trivial.
    pub strength: u8,
}

impl Report {
    /// `{Ok, Reasons:[{Code, Message}], Strength}`.
    pub fn to_json(&self) -> Value {
        json!({
            "Ok": self.ok,
            "Reasons": self.reasons.iter().map(|r| json!({ "Code": r.code, "Message": r.message })).collect::<Vec<_>>(),
            "Strength": self.strength,
        })
    }

    /// The reasons as one sentence, for an error message.
    pub fn message(&self) -> String {
        let msgs: Vec<&str> = self.reasons.iter().map(|r| r.message).collect();
        format!("password refused by the password policy: {}", msgs.join(" "))
    }
}

/// Check a candidate NEW password. `context` holds user-specific strings the
/// password must not be built on (wallet name, email); pass `&[]` if none.
pub fn check(password: &str, context: &[&str]) -> Report {
    let mut reasons = Vec::new();
    if password.chars().count() < MIN_LEN {
        reasons.push(TOO_SHORT);
    }
    if !password.is_empty() {
        if let Some(r) = weak_pattern(password) {
            reasons.push(r);
        }
        if is_personal(password, context) {
            reasons.push(PERSONAL);
        }
    }
    let trivial = reasons.iter().any(|r| r.code != TOO_SHORT.code);
    let mut strength = if trivial { 0 } else { estimate(password) };
    if reasons.contains(&TOO_SHORT) {
        strength = strength.min(1);
    }
    Report { ok: reasons.is_empty(), reasons, strength }
}

/// [`check`], as a `Result` with the reasons as the error text.
pub fn enforce(password: &str, context: &[&str]) -> Result<(), String> {
    let r = check(password, context);
    if r.ok {
        Ok(())
    } else {
        Err(r.message())
    }
}

/// `Password:check {Password, Context?: [string]}` → `{Ok, Reasons, Strength}`.
/// `Context` holds the wallet name, the user's email and the like.
pub fn request(params: &Value) -> Result<Value, String> {
    let pw = params.get("Password").and_then(Value::as_str).ok_or("Password required")?;
    let context: Vec<&str> = match params.get("Context") {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    };
    Ok(check(pw, &context).to_json())
}

// ── Patterns ────────────────────────────────────────────────────────────────

/// Undo the usual letter substitutions. `1` is read as `i` or `l`, so this
/// returns both readings.
fn deleet(s: &str) -> [String; 2] {
    let map = |c: char, one: char| match c {
        '@' | '4' => 'a',
        '8' => 'b',
        '3' => 'e',
        '6' | '9' => 'g',
        '!' | '|' => 'i',
        '1' => one,
        '0' => 'o',
        '$' | '5' => 's',
        '7' | '+' => 't',
        '2' => 'z',
        c => c,
    };
    [s.chars().map(|c| map(c, 'i')).collect(), s.chars().map(|c| map(c, 'l')).collect()]
}

fn is_affix(c: char) -> bool {
    c.is_ascii_digit() || c.is_ascii_punctuation() || c.is_whitespace()
}

/// Cheap padding around a weak core: at most 4 characters, or a trivial run
/// (`2024`, `!!`, `123456`).
fn cheap(affix: &str) -> bool {
    affix.chars().count() <= 4 || trivial(affix).is_some()
}

/// Every way of cutting cheap digits / symbols / spaces off the ends of `s`:
/// `(prefix, core, suffix)` with at least one of them non-empty.
fn trims(s: &str) -> Vec<(&str, &str, &str)> {
    let lead: Vec<usize> = std::iter::once(0).chain(s.char_indices().take_while(|(_, c)| is_affix(*c)).map(|(i, c)| i + c.len_utf8())).collect();
    let tail: Vec<usize> = std::iter::once(s.len()).chain(s.char_indices().rev().take_while(|(_, c)| is_affix(*c)).map(|(i, _)| i)).collect();
    let mut out = Vec::new();
    for &i in &lead {
        for &j in &tail {
            if i < j && (i > 0 || j < s.len()) {
                let (prefix, core, suffix) = (&s[..i], &s[i..j], &s[j..]);
                if cheap(prefix) && cheap(suffix) {
                    out.push((prefix, core, suffix));
                }
            }
        }
    }
    out
}

/// Whether `s` (lower case) is a trivial pattern, and which.
fn trivial(s: &str) -> Option<Reason> {
    let c: Vec<char> = s.chars().collect();
    if c.len() < 2 {
        return (!c.is_empty()).then_some(REPEATED);
    }
    // A short unit repeated: "aaaaaaaa", "abcabcabc", "12121212".
    for unit in 1..=4.min(c.len() / 2) {
        if c.len() % unit == 0 && c.chunks(unit).all(|ch| ch == &c[..unit]) {
            return Some(REPEATED);
        }
    }
    // Ascending or descending by one: "abcdefgh", "98765432".
    let step = c[1] as i64 - c[0] as i64;
    if step.abs() == 1 && c.windows(2).all(|w| w[1] as i64 - w[0] as i64 == step) {
        return Some(SEQUENCE);
    }
    if c.len() >= 3 {
        let rev: String = c.iter().rev().collect();
        if WALKS.iter().any(|w| w.contains(s) || w.contains(rev.as_str())) {
            return Some(KEYBOARD);
        }
    }
    None
}

/// A common password, or a trivial pattern, possibly dressed up.
fn weak_pattern(password: &str) -> Option<Reason> {
    let lower = password.to_lowercase();
    // The whole thing.
    if COMMON.contains(lower.as_str()) {
        return Some(COMMON_PW);
    }
    if let Some(r) = trivial(&lower) {
        return Some(r);
    }
    if deleet(&lower).iter().any(|d| COMMON.contains(d.as_str())) {
        return Some(COMMON_VARIANT);
    }
    // A common or trivial core with cheap digits / symbols around it:
    // "password123", "!!monkey2024", "trustno1!", "qwertyui99", "P@ssw0rd!".
    for (_, core, _) in trims(&lower) {
        if COMMON.contains(core) || deleet(core).iter().any(|d| COMMON.contains(d.as_str())) {
            return Some(COMMON_VARIANT);
        }
        if core.chars().count() >= 4 {
            if let Some(r) = trivial(core) {
                return Some(r);
            }
        }
    }
    None
}

/// Whether the password is little more than one of the context strings (or
/// a word of one: an email's local part, a name's words).
fn is_personal(password: &str, context: &[&str]) -> bool {
    let lower = password.to_lowercase();
    let mut tokens: Vec<String> = Vec::new();
    for c in context {
        let c = c.trim().to_lowercase();
        if c.is_empty() {
            continue;
        }
        if let Some((local, _)) = c.split_once('@') {
            tokens.push(local.to_owned());
        }
        tokens.extend(c.split(|ch: char| !ch.is_alphanumeric()).filter(|t| t.chars().count() >= 3).map(str::to_owned));
        tokens.push(c.chars().filter(|ch| ch.is_alphanumeric()).collect());
        tokens.push(c);
    }
    tokens.retain(|t| t.chars().count() >= 3);
    // Longest first, so "alice.smith" goes before "alice".
    tokens.sort_by_key(|t| std::cmp::Reverse(t.len()));
    let mut rest = lower.clone();
    let mut hit = false;
    for t in &tokens {
        if rest.contains(t.as_str()) {
            rest = rest.replace(t.as_str(), "");
            hit = true;
        }
    }
    hit && (rest.chars().count() <= 4
        || (rest.chars().count() <= 6 && rest.chars().all(is_affix))
        || trivial(&rest).is_some()
        || COMMON.contains(rest.trim()))
}

/// Rough guessing-entropy estimate mapped to 0–4. Length dominates: the pool
/// only grows by character class, and repeated characters count half.
fn estimate(password: &str) -> u8 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0;
    }
    let mut pool = 0u32;
    if chars.iter().any(char::is_ascii_lowercase) {
        pool += 26;
    }
    if chars.iter().any(char::is_ascii_uppercase) {
        pool += 26;
    }
    if chars.iter().any(char::is_ascii_digit) {
        pool += 10;
    }
    if chars.iter().any(|c| c.is_ascii_punctuation() || *c == ' ') {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let unique = chars.iter().collect::<HashSet<_>>().len() as f64;
    let effective = unique + (chars.len() as f64 - unique) / 2.0;
    let bits = effective * f64::from(pool.max(2)).log2();
    match bits {
        b if b < 28.0 => 0,
        b if b < 36.0 => 1,
        b if b < 60.0 => 2,
        b if b < 80.0 => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(pw: &str) -> Vec<&'static str> {
        let r = check(pw, &[]);
        assert!(!r.ok, "{pw:?} should be refused");
        assert_eq!(r.ok, r.reasons.is_empty());
        r.reasons.iter().map(|r| r.code).collect()
    }

    #[test]
    fn list_is_loaded() {
        assert!(COMMON.len() > 900, "{}", COMMON.len());
        assert!(COMMON.contains("password") && COMMON.contains("12345678") && COMMON.contains("iloveyou"));
        assert!(!COMMON.iter().any(|l| l.starts_with('#')));
    }

    #[test]
    fn refuses_short_common_and_trivial() {
        assert_eq!(refused(""), ["too_short"]);
        assert_eq!(refused("Zx9!q"), ["too_short"]);
        assert_eq!(refused("1234567")[0], "too_short");
        for pw in ["12345678", "password", "qwertyui", "iloveyou", "sunshine", "PASSWORD", "football"] {
            assert!(refused(pw).contains(&"common"), "{pw}: {:?}", refused(pw));
        }
        for pw in ["password1", "Password123!", "P@ssw0rd", "p@$$w0rd2024", "!!monkey2024", "Dragon99", "trustno1!", "1password"] {
            let r = refused(pw);
            assert!(r == ["common_variant"] || r == ["common"], "{pw}: {r:?}");
        }
        for pw in ["aaaaaaaa", "zzzzzzzzzzzzzzzz", "abcabcabc", "12121212", "........"] {
            let r = refused(pw);
            assert!(r == ["repeated"] || r == ["common"], "{pw}: {r:?}");
        }
        for pw in ["abcdefgh", "87654321", "abcdefghijklmnop", "hgfedcba"] {
            let r = refused(pw);
            assert!(r == ["sequence"] || r == ["common"], "{pw}: {r:?}");
        }
        for pw in ["qwertyuiop[]", "asdfghjkl;", "1qaz2wsx3edc", "poiuytrewq", "zaq1xsw2cde3", "asdfghjk12"] {
            let r = refused(pw);
            assert!(r == ["keyboard"] || r == ["common"] || r == ["common_variant"], "{pw}: {r:?}");
        }
        assert_eq!(refused("abcdefgh12"), ["sequence"]);
        assert_eq!(refused("xyzxyzxyz"), ["repeated"]);
        assert_eq!(refused("lmnopqrs"), ["sequence"]);
        assert_eq!(refused("hjkl;'"), ["too_short", "keyboard"]);
    }

    #[test]
    fn accepts_long_and_random_passwords() {
        for pw in [
            "correct horse battery staple",
            "correct horse",
            "passwordone",
            "vault password",
            "migrate me!",
            "Tr0ub4dor&3",
            "monkey839274",
            "hunter2hunter",
            "x7#Kp2!vQ9",
            "mot de passe très long",
            "ünïcödé pässwörd",
            "8394720193",
        ] {
            let r = check(pw, &[]);
            assert!(r.ok, "{pw:?} refused: {:?}", r.reasons);
        }
    }

    #[test]
    fn strength_favours_length() {
        assert_eq!(check("password", &[]).strength, 0);
        assert!(check("abc", &[]).strength <= 1);
        let words = check("correct horse battery staple", &[]).strength;
        let short_complex = check("x7#Kp2!v", &[]).strength;
        assert_eq!(words, 4);
        assert!(words > short_complex, "{words} vs {short_complex}");
        assert!(check("8394720193", &[]).strength <= 2);
    }

    #[test]
    fn refuses_passwords_built_on_the_context() {
        let ctx = ["Savings Wallet", "alice.smith@example.com"];
        assert_eq!(check("savingswallet", &ctx).reasons, [PERSONAL]);
        assert_eq!(check("Savings2024!", &ctx).reasons, [PERSONAL]);
        assert_eq!(check("alice.smith1", &ctx).reasons, [PERSONAL]);
        assert_eq!(check("alice.smith@example.com", &ctx).reasons, [PERSONAL]);
        assert!(check("alice in a long garden", &ctx).ok, "a long password containing a context word is fine");
        assert!(check("savingswallet", &[]).ok);
    }

    #[test]
    fn request_shape() {
        let v = request(&json!({ "Password": "Sunshine12!" })).unwrap();
        assert_eq!(v["Ok"], false);
        assert_eq!(v["Strength"], 0);
        assert_eq!(v["Reasons"][0]["Code"], "common_variant");
        assert!(v["Reasons"][0]["Message"].as_str().unwrap().len() > 10);
        let v = request(&json!({ "Password": "my wallet pw", "Context": ["my wallet"] })).unwrap();
        assert_eq!(v["Ok"], false);
        let v = request(&json!({ "Password": "correct horse battery staple" })).unwrap();
        assert_eq!((v["Ok"].as_bool(), v["Reasons"].as_array().map(Vec::len)), (Some(true), Some(0)));
        assert!(request(&json!({})).is_err());
        // The password never appears in the refusal text.
        assert!(!check("Hunter22", &[]).message().contains("Hunter22"));
    }
}
