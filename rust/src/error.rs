use std::fmt;

#[derive(Debug)]
pub enum Error {
    Sql(graphitesql::Error),
    Io(std::io::Error),
    /// Environment/config problem (bad data dir, non-UTF8 path, ...).
    Env(String),
    /// A transaction the library declined to sign because a safety check on
    /// it failed. Carries what a support report needs to reproduce the case.
    Refused(Box<Refusal>),
}

/// Why a transaction was not signed: the check that failed, in words and as a
/// stable rule id, with the technical details of what was looked at.
///
/// The details hold public data only (addresses, amounts, the unsigned
/// transaction): never key material.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Refusal {
    /// Stable identifier of the check, e.g. `solana.sol_transfer_foreign`.
    pub rule: &'static str,
    /// What was refused, in plain English, naming the values involved.
    pub message: String,
    /// Technical details, keyed by name.
    pub details: serde_json::Map<String, serde_json::Value>,
}

impl Refusal {
    pub fn new(rule: &'static str, message: impl Into<String>) -> Self {
        Refusal { rule, message: message.into(), details: serde_json::Map::new() }
    }

    /// Add a detail. An entry already present is kept: the check that raised
    /// the refusal knows best, callers only add context around it.
    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.details.entry(key.to_owned()).or_insert_with(|| value.into());
        self
    }

    /// The whole refusal as one JSON object, as sent to the host in an error
    /// response's `details`.
    pub fn report(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        m.insert("kind".into(), "security_refusal".into());
        m.insert("rule".into(), self.rule.into());
        m.insert("reason".into(), self.message.clone().into());
        m.insert("libwallet".into(), env!("CARGO_PKG_VERSION").into());
        for (k, v) in &self.details {
            m.entry(k.clone()).or_insert_with(|| v.clone());
        }
        serde_json::Value::Object(m)
    }
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        Error::Refused(Box::new(r))
    }
}

impl Error {
    /// Add context to a refusal on its way up (the transaction, the quote);
    /// any other error passes through untouched.
    pub fn refusal_context(self, add: impl FnOnce(Refusal) -> Refusal) -> Self {
        match self {
            Error::Refused(r) => Error::Refused(Box::new(add(*r))),
            other => other,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sql(e) => write!(f, "sql error: {e:?}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Env(s) => write!(f, "env error: {s}"),
            Error::Refused(r) => write!(f, "refused: {}", r.message),
        }
    }
}

impl std::error::Error for Error {}

impl From<graphitesql::Error> for Error {
    fn from(e: graphitesql::Error) -> Self {
        Error::Sql(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
