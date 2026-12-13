//! wlttx (Transaction model) — port of the Go `wlttx` Transaction type.
//!
//! Read surface: fetch/list of stored transactions. Lowercase JSON keys with
//! omitempty; Fee/Amount/Value are Amount JSON; Raw is a BLOB emitted as a
//! base64 string (matching Go's []byte JSON).

use base64::Engine;
use serde::{Deserialize, Serialize};
use crate::{Amount, Env, Result, SqlValue};

const TABLE_DDL: &str = r#"CREATE TABLE IF NOT EXISTS "Transaction" ("Id" text, "Type" text, "Asset" text, "From" text, "To" text, "Gas" integer, "GasPrice" text, "MaxFeePerGas" text, "MaxPriorityFeePerGas" text, "Fee" text, "Nonce" integer, "Format" text, "Raw" blob, "Hash" text, "URL" text, "Network" text, "Amount" text, "Value" text, "Data" text, "Created" text, PRIMARY KEY ("Id"));"#;
const COLS: &str = r#""Id", "Type", "Asset", "From", "To", "Gas", "GasPrice", "MaxFeePerGas", "MaxPriorityFeePerGas", "Fee", "Nonce", "Format", "Raw", "Hash", "URL", "Network", "Amount", "Value", "Data", "Created""#;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Transaction {
    #[serde(rename = "id", default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(rename = "asset", default)]
    pub asset: String,
    #[serde(rename = "from", default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(rename = "to", default)]
    pub to: String,
    #[serde(rename = "gas", default)]
    pub gas: u64,
    #[serde(rename = "gasPrice", default, skip_serializing_if = "String::is_empty")]
    pub gas_price: String,
    #[serde(rename = "maxFeePerGas", default, skip_serializing_if = "String::is_empty")]
    pub max_fee_per_gas: String,
    #[serde(rename = "maxPriorityFeePerGas", default, skip_serializing_if = "String::is_empty")]
    pub max_priority_fee_per_gas: String,
    #[serde(rename = "fee", default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<Amount>,
    #[serde(rename = "nonce", default)]
    pub nonce: u64,
    #[serde(rename = "format", default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    /// base64 of the Raw blob (Go marshals []byte as base64).
    #[serde(rename = "raw", default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    #[serde(rename = "hash", default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
    #[serde(rename = "url", default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(rename = "network", default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(rename = "amount", default)]
    pub amount: Option<Amount>,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Amount>,
    #[serde(rename = "data", default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(rename = "created", default, skip_serializing_if = "String::is_empty")]
    pub created: String,

    // Computed (never persisted) fiat conversion, matching Go's sql:"-" fields.
    #[serde(rename = "fiat_amount", default, skip_serializing_if = "Option::is_none")]
    pub fiat_amount: Option<Amount>,
    #[serde(rename = "fiat_currency", default, skip_serializing_if = "String::is_empty")]
    pub fiat_currency: String,
    #[serde(rename = "fiat_quote", default, skip_serializing_if = "Option::is_none")]
    pub fiat_quote: Option<crate::quote::CmcQuoteEntry>,
}

impl Transaction {
    /// Resolve the asset on its original chain. A locally supplied token
    /// symbol is insufficient to identify a quote, so require a curated
    /// address/mint and use the registry's symbol and precision.
    fn priced_amount(&self, env: &Env) -> Option<(String, Amount)> {
        let chain = if self.network.is_empty() {
            self.asset.rsplit_once('.')?.0
        } else {
            &self.network
        };
        let net = super::network::fetch(env, chain).ok()??;
        if net.testnet {
            return None;
        }
        let key = net.key_prefix();
        let asset = self.asset.strip_prefix(&format!("{key}.")).unwrap_or(&self.asset);
        let amount = self.amount.as_ref().filter(|a| a.sign() > 0);
        let (symbol, decimals, amount) = if matches!(asset, "" | "NATIVE") {
            if matches!(self.kind.as_str(), "erc20_transfer" | "trc20_transfer" | "solana_spl_transfer" | "spl-token") {
                return None;
            }
            let amount = amount.or_else(|| self.value.as_ref().filter(|a| a.sign() > 0))?;
            (net.native_symbol().ok()?, net.native_decimals(), amount)
        } else {
            let amount = amount?;
            let address = if asset.starts_with("tok-") {
                let token = super::token::fetch(env, asset).ok()??;
                if token.network.is_empty() || (token.network != net.id && token.network != key
                    && token.network != super::network::network_id_for(&net.kind, &net.chain_id)) {
                    return None;
                }
                token.address
            } else {
                asset.to_owned()
            };
            let token = crate::curated::for_chain(&key).into_iter().find(|t| {
                t["address"].as_str().is_some_and(|a| {
                    if net.kind == "evm" { a.eq_ignore_ascii_case(&address) } else { a == address }
                })
            })?;
            (token["symbol"].as_str()?.to_owned(), token["decimals"].as_i64()?, amount)
        };
        // As in the signer, exponent zero denotes unscaled base units. All
        // positive exponents already carry the intended decimal scale.
        let amount = if amount.exp() == 0 {
            Amount::new_raw(amount.value()?.clone(), decimals)
        } else {
            amount.clone()
        };
        Some((symbol, amount))
    }

    /// Populate fiat fields only when the quote table uniquely identifies
    /// this asset and contains a positive price in the requested currency.
    pub fn convert_to(&mut self, env: &Env, currency: &str) -> Result<bool> {
        self.fiat_amount = None;
        self.fiat_currency.clear();
        self.fiat_quote = None;
        let Some((symbol, amt)) = self.priced_amount(env) else { return Ok(false) };
        let mut quotes = crate::quote::get_quotes_data(env, crate::rest::DEFAULT_HOST)?
            .into_iter().filter(|q| q.symbol == symbol);
        let Some(quote) = quotes.next() else { return Ok(false) };
        let Some(entry) = quote.quote.get(currency) else { return Ok(false) };
        if quotes.next().is_some() || entry.price <= 0.0 {
            return Ok(false);
        }
        let price = Amount::from_float64(entry.price, 8);
        let mut fiat = Amount::new(0, 8);
        fiat.mul(&amt, &price);
        self.fiat_amount = Some(fiat);
        self.fiat_currency = currency.to_owned();
        self.fiat_quote = Some(entry.clone());
        Ok(true)
    }
}

pub fn init(env: &Env) -> Result<()> {
    env.ensure_table(TABLE_DDL)?;
    env.ensure_table(r#"CREATE TABLE IF NOT EXISTS "HistoryCursor" ("Chain" text, "Address" text, "Cursor" text, PRIMARY KEY ("Chain", "Address"));"#)
}

pub fn fetch(env: &Env, id: &str) -> Result<Option<Transaction>> {
    let sql = format!(r#"SELECT {COLS} FROM "Transaction" WHERE "Id" = ?1"#);
    let rows = env.query(&sql, vec![SqlValue::Text(id.to_owned())])?;
    Ok(rows.first().map(|r| row_to_tx(r)))
}

pub fn list(env: &Env) -> Result<Vec<Transaction>> {
    let sql = format!(r#"SELECT {COLS} FROM "Transaction" ORDER BY "Created" DESC, "Id" DESC"#);
    let rows = env.query(&sql, Vec::new())?;
    Ok(rows.iter().map(|r| row_to_tx(r)).collect())
}

/// Accept an RFC3339 cutoff for compatibility or the opaque cursor returned by
/// Transaction GET. Empty timestamps occur on rows without a block time.
pub fn parse_cursor(s: &str) -> std::result::Result<(String, Option<String>), &'static str> {
    let (created, id) = match s.split_once('|') {
        Some((_, "")) => return Err("empty transaction cursor id"),
        Some((created, id)) => (created, Some(id.to_owned())),
        None => (s, None),
    };
    if created.is_empty() && id.is_some() {
        return Ok((String::new(), id));
    }
    let ts = chrono::DateTime::parse_from_rfc3339(created).map_err(|_| "invalid transaction cursor")?;
    // Preserve the stored spelling for composite cursors on older rows.
    let cutoff = if id.is_some() { created.to_owned() }
        else { ts.to_utc().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true) };
    Ok((cutoff, id))
}

/// Match the network's stored id and its ephemeral key. Older sends sometimes
/// stored an empty network; only include these when the asset names the chain.
pub(crate) fn network_condition(net: &super::network::Network, args: &mut Vec<SqlValue>) -> String {
    let n = args.len() + 1;
    let id = super::network::network_id_for(&net.kind, &net.chain_id);
    let key = net.key_prefix();
    args.push(SqlValue::Text(key.clone()));
    args.push(SqlValue::Text(id));
    args.push(SqlValue::Text(if net.id.is_empty() { key.clone() } else { net.id.clone() }));
    args.push(SqlValue::Text(format!("{key}.")));
    format!(
        r#"("Network" IN (?{n}, ?{}, ?{}) OR ("Network" = '' AND substr("Asset", 1, length(?{})) = ?{}))"#,
        n + 1, n + 2, n + 3, n + 3
    )
}

fn filters(env: &Env, from: Option<&str>, network: Option<&str>) -> (Vec<String>, Vec<SqlValue>) {
    let mut conds = Vec::new();
    let mut args = Vec::new();
    if let Some(from) = from {
        // An unknown id/address must still match literally (e.g. after the
        // account has been deleted). Only hex addresses are case-insensitive.
        let account = super::account::find(env, from).ok().flatten();
        let id = account.as_ref().map(|a| a.id.as_str()).filter(|s| !s.is_empty()).unwrap_or(from);
        let address = account.as_ref().map(|a| a.address.as_str()).filter(|s| !s.is_empty()).unwrap_or(from);
        args.push(SqlValue::Text(id.to_owned()));
        if address.starts_with("0x") {
            conds.push(r#"("From" = ?1 OR lower("From") = ?2)"#.to_owned());
            args.push(SqlValue::Text(address.to_ascii_lowercase()));
        } else {
            conds.push(r#"("From" = ?1 OR "From" = ?2)"#.to_owned());
            args.push(SqlValue::Text(address.to_owned()));
        }
    }
    if let Some(network) = network {
        if let Some(net) = super::network::fetch(env, network).ok().flatten() {
            conds.push(network_condition(&net, &mut args));
        } else {
            args.push(SqlValue::Text(network.to_owned()));
            conds.push(format!(r#""Network" = ?{}"#, args.len()));
        }
    }
    (conds, args)
}

fn where_clause(conds: &[String]) -> String {
    if conds.is_empty() { String::new() } else { format!(" WHERE {}", conds.join(" AND ")) }
}

/// List up to 200 transactions, continuing strictly after the previous
/// (timestamp, id) pair in descending order. SQL filters run before LIMIT.
pub fn list_page(
    env: &Env,
    from: Option<&str>,
    network: Option<&str>,
    before: Option<(String, Option<String>)>,
    limit: u64,
) -> Result<Vec<Transaction>> {
    let (mut conds, mut args) = filters(env, from, network);
    if let Some((created, id)) = before {
        args.push(SqlValue::Text(created));
        let n = args.len();
        if let Some(id) = id {
            args.push(SqlValue::Text(id));
            conds.push(format!(r#"("Created" < ?{n} OR ("Created" = ?{n} AND "Id" < ?{}))"#, n + 1));
        } else {
            conds.push(format!(r#""Created" < ?{n}"#));
        }
    }
    args.push(SqlValue::Int(limit.min(200) as i64));
    let sql = format!(
        r#"SELECT {COLS} FROM "Transaction"{} ORDER BY "Created" DESC, "Id" DESC LIMIT ?{}"#,
        where_clause(&conds), args.len()
    );
    Ok(env.query(&sql, args)?.iter().map(|r| row_to_tx(r)).collect())
}

/// Insert (or replace) a transaction row after signing/broadcast. `Amount`
/// columns are stored as their JSON encoding (matching the read path's decode).
pub fn persist(env: &Env, tx: &Transaction) -> Result<()> {
    let amount_json = |a: &Option<Amount>| -> String {
        a.as_ref().map(|v| serde_json::to_string(v).unwrap_or_default()).unwrap_or_default()
    };
    let raw_bytes = base64::engine::general_purpose::STANDARD.decode(&tx.raw).unwrap_or_default();
    env.exec(r#"DELETE FROM "Transaction" WHERE "Id" = ?1"#, vec![SqlValue::Text(tx.id.clone())])?;
    env.exec(
        &format!(r#"INSERT INTO "Transaction" ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)"#),
        vec![
            SqlValue::Text(tx.id.clone()),
            SqlValue::Text(tx.kind.clone()),
            SqlValue::Text(tx.asset.clone()),
            SqlValue::Text(tx.from.clone()),
            SqlValue::Text(tx.to.clone()),
            SqlValue::Int(tx.gas as i64),
            SqlValue::Text(tx.gas_price.clone()),
            SqlValue::Text(tx.max_fee_per_gas.clone()),
            SqlValue::Text(tx.max_priority_fee_per_gas.clone()),
            SqlValue::Text(amount_json(&tx.fee)),
            SqlValue::Int(tx.nonce as i64),
            SqlValue::Text(tx.format.clone()),
            SqlValue::Blob(raw_bytes),
            SqlValue::Text(tx.hash.clone()),
            SqlValue::Text(tx.url.clone()),
            SqlValue::Text(tx.network.clone()),
            SqlValue::Text(amount_json(&tx.amount)),
            SqlValue::Text(amount_json(&tx.value)),
            SqlValue::Text(tx.data.clone()),
            SqlValue::Text(tx.created.clone()),
        ],
    )?;
    Ok(())
}

/// Delete a single transaction by id (Go `Transaction.ApiDelete` →
/// `psql.ForceDelete[Transaction]{"Id": id}`). No error when the row is
/// already absent — the caller fetches first and 404s on a miss.
pub fn delete_one(env: &Env, id: &str) -> Result<()> {
    if let Some(tx) = fetch(env, id)? {
        reset_progress(env, Some(&tx.network))?;
        env.exec(r#"DELETE FROM "Transaction" WHERE "Id" = ?1"#, vec![SqlValue::Text(id.to_owned())])?;
    }
    Ok(())
}

/// Clear the transaction collection (Go `apiClearTransaction`). Honours the
/// optional `From` (account) and `Network` filters exactly like Go's
/// `psql.ForceDelete` where-clause; with neither, deletes every row.
pub fn clear(env: &Env, from: Option<&str>, network: Option<&str>) -> Result<()> {
    let (conds, args) = filters(env, from, network);
    reset_progress(env, network)?;
    env.exec(&format!(r#"DELETE FROM "Transaction"{}"#, where_clause(&conds)), args)?;
    Ok(())
}

/// A deleted row may touch multiple addresses (including change). Restart
/// all sweeps on its chain so none of them can resume past the missing row.
fn reset_progress(env: &Env, network: Option<&str>) -> Result<()> {
    if let Some(net) = network.and_then(|id| super::network::fetch(env, id).ok().flatten()) {
        env.exec(r#"DELETE FROM "HistoryCursor" WHERE "Chain" = ?1"#, vec![SqlValue::Text(net.key_prefix())])?;
    } else {
        env.exec(r#"DELETE FROM "HistoryCursor""#, Vec::new())?;
    }
    Ok(())
}

fn amount_at(row: &[SqlValue], i: usize) -> Option<Amount> {
    row.get(i)
        .and_then(|v| v.as_text())
        .filter(|s| !s.is_empty() && *s != "null")
        .and_then(|s| serde_json::from_str::<Amount>(s).ok())
}

fn row_to_tx(row: &[SqlValue]) -> Transaction {
    let text = |i: usize| row.get(i).and_then(|v| v.as_text()).unwrap_or("").to_owned();
    let uint = |i: usize| row.get(i).and_then(|v| v.as_i64()).unwrap_or(0).max(0) as u64;
    let raw = row
        .get(12)
        .and_then(|v| v.as_blob())
        .filter(|b| !b.is_empty())
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
        .unwrap_or_default();
    Transaction {
        id: text(0),
        kind: text(1),
        asset: text(2),
        from: text(3),
        to: text(4),
        gas: uint(5),
        gas_price: text(6),
        max_fee_per_gas: text(7),
        max_priority_fee_per_gas: text(8),
        fee: amount_at(row, 9),
        nonce: uint(10),
        format: text(11),
        raw,
        hash: text(13),
        url: text(14),
        network: text(15),
        amount: amount_at(row, 16),
        value: amount_at(row, 17),
        data: text(18),
        created: text(19),
        fiat_amount: None,
        fiat_currency: String::new(),
        fiat_quote: None,
    }
}
