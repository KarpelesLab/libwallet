//! Token swaps via the OKX DEX (port of `wltswap`): quote, execute (fetch the
//! swap tx, sign locally, broadcast through OKX's `broadcastTransaction`, and
//! confirm via orderStatus), and ERC-20 approval. All OKX calls go through the
//! platform's `Crypto/Okx:*` proxy, authenticated by the app's clientId in the
//! `Sec-ClientId` header (no request signature) — see [`crate::rest`].

use num_bigint::BigInt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::Refusal;
use crate::{Amount, Env, Error, Result};

/// Default platform fee (bps), matching Go `DefaultFeeBps`.
pub const DEFAULT_FEE_BPS: u16 = 50;
/// Default slippage (bps), matching Go `DefaultSlippageBps`.
pub const DEFAULT_SLIPPAGE_BPS: u16 = 50;
/// Max accepted slippage (bps), matching Go `MaxSlippageBps`.
pub const MAX_SLIPPAGE_BPS: u16 = 5000;

const OKX_EVM_NATIVE: &str = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const WRAPPED_SOL_MINT: &str = "So11111111111111111111111111111111111111112";

/// OKX's identifier for NATIVE SOL on its DEX quote/swap endpoints: the all-1s
/// System Program address (the 32-byte zero pubkey), NOT the wSOL mint (Go
/// `okxSolanaNativeSentinel`, commit bce9c70).
///
/// Load-bearing. Passing the wSOL mint (`So111…112`) makes OKX treat the input
/// as "spend the user's existing wSOL SPL token" and build a tx that does NOT
/// wrap native SOL — so the swap's source token account is uninitialized for
/// any wallet that doesn't already hold wSOL and the swap reverts on-chain
/// (AnchorError AccountNotInitialized / "custom program error: 0xb"). The
/// all-1s form makes OKX include the SOL→wSOL wrap (and the wSOL→SOL unwrap when
/// SOL is the output).
pub const OKX_SOLANA_NATIVE: &str = "11111111111111111111111111111111";

/// A token reference (Go `TokenRef`), the Dart `SwapTokenRef` wire shape:
/// `{address, symbol?, decimals}`. Address `"NATIVE"` (or empty) is the
/// chain's native currency; on Solana the wSOL mint means native SOL too. The
/// PascalCase aliases keep pre-Dart-contract callers working.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRef {
    #[serde(default, alias = "Address")]
    pub address: String,
    #[serde(default, alias = "Symbol", skip_serializing_if = "String::is_empty")]
    pub symbol: String,
    #[serde(default, alias = "Decimals")]
    pub decimals: i64,
}

/// One hop of a swap route (Go `RouteHop`, Dart `SwapRouteHop`). Display-only.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteHop {
    pub venue: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub in_symbol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub out_symbol: String,
    #[serde(default)]
    pub share: f64,
}

/// A swap quote (Go `Quote`), serialized field-for-field as the Dart
/// `SwapQuote.fromJson` reads it. [`get_quote`] fills the provider-side fields;
/// the `Swap:*` handlers stamp `quote_id` / `expires_at` (and the EVM approval
/// fields) and cache it so `Swap:execute` / `Swap:buildApproval` can run by id.
/// A non-empty `status` marks an advisory, non-executable quote (maxSpendable).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quote {
    #[serde(default)]
    pub quote_id: String,
    pub provider: String,
    #[serde(default)]
    pub provider_label: String,
    pub chain: String,
    pub token_in: TokenRef,
    pub token_out: TokenRef,
    pub amount_in: Amount,
    pub amount_out: Amount,
    pub min_amount_out: Amount,
    #[serde(default)]
    pub price_impact: f64,
    #[serde(default)]
    pub fee_bps: u16,
    #[serde(default)]
    pub slippage_bps: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referral_fee: Option<Amount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_fee: Option<Amount>,
    #[serde(default)]
    pub route: Vec<RouteHop>,
    /// RFC 3339; past this `Swap:execute` answers `quote_expired`.
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval_spender: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_allowance: Option<Amount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needed_allowance: Option<Amount>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status_message: String,
}

/// The routed provider name for a network type (Go `providerOrderForChain`).
pub fn provider_for(kind: &str) -> Option<&'static str> {
    match kind {
        "solana" => Some("okx_solana"),
        "evm" => Some("okx_evm"),
        _ => None,
    }
}

/// The display label for a provider name (Go `providerDisplayLabel`).
pub fn provider_label(provider: &str) -> &str {
    match provider {
        "okx_solana" | "okx_evm" => "OKX",
        other => other,
    }
}

impl Quote {
    /// A non-executable advisory quote (Go `buildAdvisoryQuote`): the resolved
    /// `amount_in`, zero outputs, and a `status` the host renders as a hint.
    /// Never cached — it carries no quoteId.
    pub fn advisory(
        kind: &str,
        token_in: TokenRef,
        token_out: TokenRef,
        amount_in: BigInt,
        slippage_bps: u16,
        status: &str,
        message: &str,
    ) -> Quote {
        let provider = provider_for(kind).unwrap_or_default();
        let zero_out = Amount::new_raw(BigInt::from(0), token_out.decimals);
        Quote {
            quote_id: String::new(),
            provider: provider.to_owned(),
            provider_label: provider_label(provider).to_owned(),
            chain: kind.to_owned(),
            amount_in: Amount::new_raw(amount_in, token_in.decimals),
            amount_out: zero_out.clone(),
            min_amount_out: zero_out,
            price_impact: 0.0,
            fee_bps: 0,
            slippage_bps: normalize_slippage(slippage_bps),
            referral_fee: None,
            network_fee: None,
            route: Vec::new(),
            expires_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            requires_approval: false,
            approval_spender: String::new(),
            current_allowance: None,
            needed_allowance: None,
            status: status.to_owned(),
            status_message: message.to_owned(),
            token_in,
            token_out,
        }
    }
}

/// One token block of an OKX `/quote` hop.
#[derive(Debug, Deserialize, Default)]
struct OkxToken {
    #[serde(default, rename = "tokenSymbol")]
    token_symbol: String,
}

#[derive(Debug, Deserialize, Default)]
struct OkxDexProtocol {
    #[serde(default, rename = "dexName")]
    dex_name: String,
    #[serde(default)]
    percent: String,
}

/// One hop of OKX's flat V6 `dexRouterList` (Go `okxRouter`).
#[derive(Debug, Deserialize, Default)]
struct OkxRouter {
    #[serde(default, rename = "dexProtocol")]
    dex_protocol: OkxDexProtocol,
    #[serde(default, rename = "fromToken")]
    from_token: OkxToken,
    #[serde(default, rename = "toToken")]
    to_token: OkxToken,
}

/// The platform's echo of the referral fee it forwarded (Go `okxPlatformFee`).
#[derive(Debug, Deserialize, Default)]
struct OkxPlatformFee {
    #[serde(default)]
    side: String,
    #[serde(default)]
    percent: String,
    #[serde(default)]
    amount: String,
}

/// The OKX `/quote` response entry we consume.
#[derive(Debug, Deserialize, Default)]
struct OkxQuoteEntry {
    #[serde(default, rename = "fromTokenAmount")]
    from_token_amount: String,
    #[serde(default, rename = "toTokenAmount")]
    to_token_amount: String,
    #[serde(default, rename = "priceImpactPercent")]
    price_impact_percent: String,
    #[serde(default, rename = "estimateGasFee")]
    estimate_gas_fee: String,
    #[serde(default, rename = "dexRouterList")]
    dex_router_list: Vec<OkxRouter>,
    #[serde(default, rename = "platformFee")]
    platform_fee: Option<OkxPlatformFee>,
}

/// Flatten OKX's `dexRouterList` into display hops (Go `okxBuildRoute`): hop
/// symbols from the entry, falling back to the request symbols at the ends.
fn okx_build_route(routers: &[OkxRouter], in_sym: &str, out_sym: &str) -> Vec<RouteHop> {
    let last = routers.len().saturating_sub(1);
    routers
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut hop_in = r.from_token.token_symbol.clone();
            let mut hop_out = r.to_token.token_symbol.clone();
            if hop_in.is_empty() && i == 0 {
                hop_in = in_sym.to_owned();
            }
            if hop_out.is_empty() && i == last {
                hop_out = out_sym.to_owned();
            }
            RouteHop {
                venue: r.dex_protocol.dex_name.clone(),
                in_symbol: hop_in,
                out_symbol: hop_out,
                share: r.dex_protocol.percent.parse::<f64>().map(|p| p / 100.0).unwrap_or(0.0),
            }
        })
        .collect()
}

/// Strip a `<type>.<chainId>.` address prefix (Go `stripChainPrefix`).
fn strip_chain_prefix(addr: &str) -> &str {
    match addr.rfind('.') {
        Some(i) => &addr[i + 1..],
        None => addr,
    }
}

/// The OKX chain index for a network (Go `okxChainIndexFor`): EVM chain id,
/// Solana 501/103 by cluster.
pub fn okx_chain_index(kind: &str, chain_id: &str) -> Result<String> {
    match kind {
        "evm" => {
            if chain_id.is_empty() {
                Err(Error::Env("okx: evm network missing ChainId".into()))
            } else {
                Ok(chain_id.to_owned())
            }
        }
        "solana" => match chain_id {
            "" | "mainnet" | "mainnet-beta" => Ok("501".into()),
            "devnet" => Ok("103".into()),
            "testnet" => Err(Error::Env("okx: solana testnet is not supported".into())),
            other => Ok(other.to_owned()),
        },
        other => Err(Error::Env(format!("okx: unsupported network type {other}"))),
    }
}

/// Map a token address for OKX (Go `okxTokenAddrFor`): native → the chain's
/// sentinel (EVM 0xeee…, Solana [`OKX_SOLANA_NATIVE`]), else the stripped
/// address. On Solana the wSOL mint also maps to the native sentinel: the Dart
/// contract documents `So111…112` as an accepted spelling of SOL, and handing
/// the mint itself to OKX builds a tx that never wraps (the 0xb revert).
pub fn okx_token_addr(kind: &str, addr: &str) -> String {
    let addr = strip_chain_prefix(addr);
    if addr.is_empty() || addr.eq_ignore_ascii_case("NATIVE") || (kind == "solana" && addr == WRAPPED_SOL_MINT) {
        return if kind == "solana" { OKX_SOLANA_NATIVE } else { OKX_EVM_NATIVE }.to_owned();
    }
    addr.to_owned()
}

/// Whether a token address is the chain's native currency: empty / `NATIVE`
/// everywhere, plus the 0xeee… sentinel on EVM and the wSOL mint on Solana.
pub fn is_native_for(kind: &str, addr: &str) -> bool {
    let addr = strip_chain_prefix(addr);
    match kind {
        "solana" => is_native_token_address(addr),
        _ => addr.is_empty() || addr.eq_ignore_ascii_case("NATIVE") || addr.eq_ignore_ascii_case(OKX_EVM_NATIVE),
    }
}

/// The bare mint / contract for a token address (`<type>.<chainId>.` prefix
/// stripped), as on-chain lookups (balanceOf, token accounts) need it.
pub fn bare_token_addr(addr: &str) -> &str {
    strip_chain_prefix(addr)
}

/// Clamp slippage to `[1, MAX]`, defaulting 0 (Go `normalizeSlippageBps`).
pub fn normalize_slippage(bps: u16) -> u16 {
    if bps == 0 {
        DEFAULT_SLIPPAGE_BPS
    } else if bps > MAX_SLIPPAGE_BPS {
        MAX_SLIPPAGE_BPS
    } else {
        bps
    }
}

/// Whether OKX offers swaps in a country (ISO 3166-1 alpha-2), Go
/// `okxAvailableCountries` — the exact 121-country allow-list.
pub fn okx_available_country(code: &str) -> bool {
    matches!(
        code,
        "AE" | "AG" | "AI" | "AM" | "AR" | "AT" | "AU" | "AZ" | "BB" | "BE" | "BG" | "BH" | "BM"
            | "BO" | "BR" | "BS" | "BW" | "BY" | "BZ" | "CA" | "CF" | "CH" | "CI" | "CL" | "CM"
            | "CO" | "CR" | "CZ" | "DE" | "DK" | "DM" | "DO" | "EC" | "EE" | "ES" | "FI" | "FR"
            | "GB" | "GD" | "GE" | "GN" | "GQ" | "GR" | "GT" | "GW" | "GY" | "HK" | "HN" | "HR"
            | "HU" | "IE" | "IL" | "IT" | "JM" | "JO" | "JP" | "KE" | "KG" | "KN" | "KR" | "KW"
            | "KY" | "KZ" | "LC" | "LI" | "LT" | "LU" | "LV" | "MA" | "MD" | "ME" | "MG" | "MK"
            | "ML" | "MO" | "MT" | "MU" | "MX" | "MY" | "MZ" | "NE" | "NG" | "NI" | "NL" | "NO"
            | "NZ" | "OM" | "PA" | "PE" | "PL" | "PR" | "PT" | "PY" | "QA" | "RO" | "RU" | "SA"
            | "SE" | "SG" | "SI" | "SK" | "SN" | "SR" | "SV" | "TC" | "TJ" | "TM" | "TN" | "TR"
            | "TT" | "TW" | "UA" | "UG" | "US" | "UY" | "UZ" | "VC" | "VE" | "VG" | "VN" | "ZA"
    )
}

/// A country-availability verdict (Go `CountryAvailabilityResult`).
#[derive(Debug, Clone, Serialize)]
pub struct CountryAvailability {
    pub available: bool,
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Whether swaps are offered in a country (Go `swapCountryAvailability`). A
/// malformed code (not two ASCII letters) is `invalid_country`; a well-formed
/// but non-allow-listed code is `country_not_supported`. (Go additionally
/// validates against a full ISO 3166-1 table; that country DB isn't ported, so
/// a well-formed but non-existent code reads as `country_not_supported` here.)
pub fn country_availability(country: &str) -> CountryAvailability {
    let code = country.trim().to_uppercase();
    let well_formed = code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase());
    if !well_formed {
        return CountryAvailability { available: false, country: code, reason: "invalid_country".into() };
    }
    if okx_available_country(&code) {
        CountryAvailability { available: true, country: code, reason: String::new() }
    } else {
        CountryAvailability { available: false, country: code, reason: "country_not_supported".into() }
    }
}

/// Whether OKX routes swaps on this EVM chain id (Go `okxSupportedEVMChains`).
pub fn okx_supported_evm_chain(chain_id: &str) -> bool {
    matches!(
        chain_id,
        "1" | "10" | "25" | "56" | "100" | "137" | "169" | "196" | "250" | "324" | "480"
            | "1101" | "5000" | "8217" | "8453" | "34443" | "42161" | "42220" | "43114"
            | "59144" | "81457" | "534352"
    )
}

/// Whether swaps are available on a network + the eligible providers (Go
/// `computeAvailability`). OKX is the only routed provider; EVM is gated per
/// chain id, Solana to mainnet.
#[derive(Debug, Clone, Serialize)]
pub struct Availability {
    pub available: bool,
    pub network: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Compute swap availability for `kind`.`chain_id`.
pub fn availability(kind: &str, chain_id: &str) -> Availability {
    let network = format!("{kind}.{chain_id}");
    let (providers, reason): (Vec<String>, &str) = match kind {
        "solana" if chain_id == "mainnet" => (vec!["okx_solana".into()], ""),
        "evm" if okx_supported_evm_chain(chain_id) => (vec!["okx_evm".into()], ""),
        _ => (vec![], "unsupported_chain"),
    };
    Availability {
        available: !providers.is_empty(),
        network,
        providers,
        reason: reason.to_owned(),
    }
}

/// OKX slippage in percent units (Go `okxSlippagePercent`): bps/100, e.g.
/// 50 bps -> "0.5".
fn okx_slippage_percent(bps: u16) -> String {
    let bps = normalize_slippage(bps);
    let whole = bps / 100;
    let frac = bps % 100;
    if frac == 0 {
        format!("{whole}")
    } else if frac % 10 == 0 {
        format!("{whole}.{}", frac / 10)
    } else {
        format!("{whole}.{frac:02}")
    }
}

/// What the user approved in a cached quote, checked against the provider's
/// `/swap` response before anything is signed (Go `okxValidateEVMTx` /
/// `okxAssertMinReceive`). Empty fields skip their check.
#[derive(Debug, Clone, Default)]
pub struct ExecuteGuard {
    /// The quote's `minAmountOut` — the floor for OKX's `minReceiveAmount`.
    pub min_amount_out: Option<BigInt>,
    /// EVM: the approved router; the swap tx must target it (token-in only).
    pub spender: Option<String>,
    /// EVM: the exact `tx.value` expected (amountIn for native-in, else 0).
    pub value: Option<BigInt>,
}

impl ExecuteGuard {
    /// The guard for a cached quote: its min-out, approved spender, and (EVM)
    /// the native value the swap tx must carry.
    pub fn for_quote(q: &Quote) -> ExecuteGuard {
        let value = if q.chain != "evm" {
            None
        } else if is_native_for("evm", &q.token_in.address) {
            q.amount_in.value().cloned()
        } else {
            Some(BigInt::from(0))
        };
        ExecuteGuard {
            min_amount_out: q.min_amount_out.value().cloned(),
            spender: Some(q.approval_spender.clone()).filter(|s| !s.is_empty()),
            value,
        }
    }

    /// Run the guard against an OKX `/swap` `tx` block.
    fn check(&self, tx: &Value, slippage_bps: u16) -> Result<()> {
        let field = |k: &str| tx.get(k).and_then(Value::as_str).unwrap_or("").trim().to_owned();
        okx_assert_min_receive(self.min_amount_out.as_ref(), slippage_bps, &field("minReceiveAmount"))?;
        if let Some(sp) = &self.spender {
            if !field("to").eq_ignore_ascii_case(sp.trim()) {
                return Err(Refusal::new(
                    "evm.spender_mismatch",
                    format!("okx: refusing to sign: the swap transaction calls {:?}, not the contract {sp:?} approved with the quote", field("to")),
                )
                .with("to", field("to"))
                .with("approvedSpender", sp.clone())
                .into());
            }
        }
        if let Some(want) = &self.value {
            let got = BigInt::parse_bytes(field("value").as_bytes(), 10).unwrap_or_else(|| BigInt::from(0));
            if &got != want {
                return Err(Refusal::new(
                    "evm.value_mismatch",
                    format!("okx: refusing to sign: the swap transaction sends {got} wei of the native coin, the quote approved {want}"),
                )
                .with("value", got.to_string())
                .with("expectedValue", want.to_string())
                .into());
            }
        }
        Ok(())
    }
}

/// Who signs a swap's transaction.
pub enum Signer<'a> {
    /// The wallet's own key shares, unlocked with these secrets.
    Keys(&'a [(String, String)]),
    /// The account's hardware wallet (`protocol`: `ledger`, `catcard`,
    /// `airgap`); `params` are the route's, for the device link.
    Device { protocol: &'a str, params: &'a Value },
}

/// Execute an EVM swap (Go `okxExecuteEVM`): fetch the swap transaction from the
/// OKX proxy, build a legacy EVM tx (gas raised 50% per OKX guidance), DKLs-sign
/// it locally, and broadcast **through OKX** (`Crypto/Okx:broadcastTransaction`,
/// MEV protection per `mev`) rather than our own node — OKX routes it through a
/// MEV-protected mempool where supported. Confirms settlement via orderStatus
/// (OKX returns an orderId on accept, before the tx lands, so a revert would
/// otherwise read as a phantom success). Returns `{chain, hash, orderId, quoteId}`.
///
/// The quote-approval tripwires of `guard` are applied to the fetched swap tx
/// before signing, and its `tx.to` must be OKX's router for the chain (from
/// `Crypto/Okx:supportedChains`) on every swap, native-in included: when the
/// router can't be looked up, nothing is signed.
#[allow(clippy::too_many_arguments)]
pub fn execute_evm_guarded(
    env: &Env,
    account_id: &str,
    signer: &Signer<'_>,
    client_id: Option<&str>,
    base: &str,
    rpc: &str,
    chain_id: &str,
    token_in: &TokenRef,
    token_out: &TokenRef,
    amount_in: &str,
    slippage_bps: u16,
    mev: bool,
    quote_id: &str,
    guard: &ExecuteGuard,
) -> Result<serde_json::Value> {
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "ethereum" {
        return Err(Error::Env("swap execute is EVM-only here".into()));
    }
    let chain_index = okx_chain_index("evm", chain_id)?;
    // Never fall back to another chain (mainnet) for the EIP-155 signature.
    let evm_chain_id: u64 = chain_id
        .parse()
        .map_err(|_| Error::Env(format!("okx: non-numeric EVM chain id {chain_id:?}")))?;

    // 1. Fetch the swap tx from the authenticated OKX proxy.
    let params = json!({
        "chainIndex": chain_index,
        "fromTokenAddress": okx_token_addr("evm", &token_in.address),
        "toTokenAddress": okx_token_addr("evm", &token_out.address),
        "amount": amount_in,
        "userWalletAddress": acct.address,
        "slippagePercent": okx_slippage_percent(slippage_bps),
    });
    let data = crate::rest::do_get_params(base, "Crypto/Okx:swap", &params, client_id)?;
    let entry = match &data {
        Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
        _ => data.clone(),
    };
    let tx = entry.get("tx").ok_or_else(|| Error::Env("okx swap: no tx".into()))?;
    let to = tx.get("to").and_then(Value::as_str).unwrap_or("");
    let tx_data = tx.get("data").and_then(Value::as_str).unwrap_or("");
    if to.is_empty() || tx_data.is_empty() {
        return Err(Error::Env("okx: evm swap returned empty tx".into()));
    }
    // A refusal reports the transaction it refused, as the provider sent it.
    let with_tx = |e: Error| e.refusal_context(|r| r.with("transaction", tx.clone()));
    // Tripwires: the /swap tx is signed as-is, so it must still match the quote.
    guard.check(tx, slippage_bps).map_err(with_tx)?;
    // ...and it must call OKX's router, whatever the input token: native-in
    // swaps have no approved spender in the quote, so look it up here and
    // refuse to sign when it can't be confirmed.
    let router = okx_approve_address(client_id, base, &chain_index).map_err(|e| {
        Error::from(
            Refusal::new(
                "evm.router_unconfirmed",
                format!("okx: refusing to sign: cannot confirm OKX's swap contract for chain {chain_index} ({e}), so the transaction's target {to:?} can't be checked"),
            )
            .with("to", to)
            .with("lookupError", e.to_string())
            .with("transaction", tx.clone()),
        )
    })?;
    if !to.trim().eq_ignore_ascii_case(router.trim()) {
        return Err(Refusal::new(
            "evm.router_mismatch",
            format!("okx: refusing to sign: the swap transaction calls {to:?}, which is not OKX's swap contract {router:?} for chain {chain_index}"),
        )
        .with("to", to)
        .with("expectedRouter", router)
        .with("transaction", tx.clone())
        .into());
    }
    let value =tx.get("value").and_then(Value::as_str).unwrap_or("0").to_owned();
    // The provider's gas / gasPrice are untrusted: bound both before signing.
    let gas = okx_checked_gas(chain_id, tx.get("gas").and_then(Value::as_str).unwrap_or("")).map_err(with_tx)?;
    let provider_gas_price = tx.get("gasPrice").and_then(Value::as_str).unwrap_or("0");

    // 2. Nonce.
    let nonce_hex = crate::rpc::call(rpc, "eth_getTransactionCount", json!([acct.address, "pending"]))?;
    let nonce_hex = nonce_hex.as_str().unwrap_or("0x0");
    let nonce = u64::from_str_radix(nonce_hex.strip_prefix("0x").unwrap_or(nonce_hex), 16).unwrap_or(0);

    // 2b. The node's own gas price bounds the provider's.
    let node_gp = crate::rpc::call(rpc, "eth_gasPrice", json!([]))?;
    let node_gp = node_gp.as_str().unwrap_or("");
    let node_gp = Some(node_gp.strip_prefix("0x").unwrap_or(node_gp))
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|h| BigInt::parse_bytes(h.as_bytes(), 16))
        .ok_or_else(|| Error::Env("okx: node returned no usable eth_gasPrice".into()))?;
    let gas_price = okx_checked_gas_price(provider_gas_price, &node_gp).map_err(with_tx)?;

    // 3. Build + sign a legacy tx.
    let data_hex = tx_data.strip_prefix("0x").unwrap_or(tx_data);
    if data_hex.len() % 2 != 0 || !data_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Env("bad tx data hex: not an even-length hex string".into()));
    }
    let call_data = (0..data_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(data_hex.get(i..i + 2).unwrap_or(""), 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|e| Error::Env(format!("bad tx data hex: {e}")))?;
    let req = crate::evm::EvmTxRequest {
        nonce,
        gas,
        max_fee: gas_price,
        max_priority: "0".into(),
        to: to.to_owned(),
        value,
        data: call_data,
        chain_id: evm_chain_id,
        eip1559: false,
    };
    let raw = match signer {
        Signer::Keys(unlock) => crate::evm::sign_tx(env, account_id, unlock, &req)?,
        // The owner confirms the swap transaction on the device's own screen.
        Signer::Device { protocol, params } => crate::rt::block_on(crate::handlers::signer::sign_evm_request(env, &acct, protocol, params, &req)).map_err(|e| Error::Env(e.message))?,
    };
    let raw_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    // Local tx hash = keccak256(signed RLP), used as a fallback until OKX
    // reports the on-chain hash.
    let local_hash = format!(
        "0x{}",
        purecrypto::hash::keccak256(&raw).iter().map(|b| format!("{b:02x}")).collect::<String>()
    );

    // 4. Broadcast through OKX (MEV per pref) and confirm settlement. We do NOT
    // retry EVM here — re-signing burns the nonce; the host can re-quote.
    let bres = okx_broadcast_swap_tx(client_id, base, &chain_index, &acct.address, quote_id, &format!("0x{raw_hex}"), mev)?;
    let mut hash = local_hash;
    if !bres.order_id.is_empty() {
        let (tx_hash, failed, reason) = okx_await_order(client_id, base, &chain_index, &acct.address, &bres.order_id);
        if failed {
            return Err(Error::Env(format!("okx evm swap did not land (orderId {}): {reason}", bres.order_id)));
        }
        if !tx_hash.is_empty() {
            hash = tx_hash;
        }
    } else if !bres.tx_hash.is_empty() {
        hash = bres.tx_hash;
    }
    Ok(json!({ "chain": "evm", "hash": hash, "orderId": bres.order_id, "quoteId": quote_id, "raw": format!("0x{raw_hex}") }))
}

/// Hard ceiling on the gas limit of a provider-built swap tx, after the +50%
/// headroom: 30M, the Ethereum block gas limit scale. A real swap needs a few
/// hundred thousand gas (low millions on Arbitrum / zkSync), so nothing honest
/// comes near it.
pub const OKX_EVM_MAX_GAS: u64 = 30_000_000;

/// How far above the node's own `eth_gasPrice` the provider's `gasPrice` may
/// sit. Generous (a provider adds a priority premium and the two are sampled
/// moments apart), while still stopping a tampered response from burning the
/// account's native balance in fees.
pub const OKX_EVM_GAS_PRICE_NODE_MULTIPLE: u32 = 10;

/// EVM chains whose gas units aren't comparable to Ethereum's, so
/// [`OKX_EVM_MAX_GAS`] can't apply: Mantle (5000) folds the L1 data fee into
/// the gas limit, giving ordinary transactions limits far beyond 30M.
fn okx_gas_cap_exempt(chain_id: &str) -> bool {
    chain_id == "5000"
}

/// The gas limit to sign for a provider-supplied `gas` (decimal string): +50%
/// headroom per OKX guidance, with checked arithmetic and the
/// [`OKX_EVM_MAX_GAS`] ceiling. A blank value keeps the historical `0`.
pub fn okx_checked_gas(chain_id: &str, provider_gas: &str) -> Result<u64> {
    let g = provider_gas.trim();
    if g.is_empty() {
        return Ok(0);
    }
    let gas = Some(g)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|v| v.checked_mul(3))
        .map(|v| v / 2)
        .ok_or_else(|| Error::Env(format!("okx: swap tx gas {g:?} is not a usable gas limit")))?;
    if gas > OKX_EVM_MAX_GAS && !okx_gas_cap_exempt(chain_id) {
        return Err(Refusal::new(
            "evm.gas_limit",
            format!("okx: refusing to sign: swap tx gas limit {gas} (provider's {g} plus 50% headroom) exceeds the {OKX_EVM_MAX_GAS} sanity ceiling"),
        )
        .with("gasLimit", gas)
        .with("providerGas", g)
        .with("maxGasLimit", OKX_EVM_MAX_GAS)
        .into());
    }
    Ok(gas)
}

/// The gas price (wei, decimal) to sign for a provider-supplied `gasPrice`:
/// it must be a non-negative decimal no higher than
/// [`OKX_EVM_GAS_PRICE_NODE_MULTIPLE`] × the node's current `eth_gasPrice`.
/// A blank value keeps the historical `0`.
pub fn okx_checked_gas_price(provider_gas_price: &str, node_gas_price: &BigInt) -> Result<String> {
    let p = provider_gas_price.trim();
    if p.is_empty() {
        return Ok("0".into());
    }
    let got = Some(p)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| BigInt::parse_bytes(s.as_bytes(), 10))
        .ok_or_else(|| Error::Env(format!("okx: swap tx gasPrice {p:?} is not a decimal wei amount")))?;
    let limit = node_gas_price * BigInt::from(OKX_EVM_GAS_PRICE_NODE_MULTIPLE);
    if got > limit {
        return Err(Refusal::new(
            "evm.gas_price",
            format!("okx: refusing to sign: swap tx gasPrice {got} wei exceeds {OKX_EVM_GAS_PRICE_NODE_MULTIPLE}x the node gas price {node_gas_price} wei (limit {limit})"),
        )
        .with("gasPrice", got.to_string())
        .with("nodeGasPrice", node_gas_price.to_string())
        .with("maxGasPrice", limit.to_string())
        .into());
    }
    Ok(got.to_string())
}

/// Decode an OKX Solana `tx.data` blob (Go `okxDecodeSolanaTxData`): try base58
/// (the documented encoding) then base64/base64url, preferring the candidate
/// that parses as a transaction whose fee-payer is `signer`.
pub fn decode_solana_tx_data(s: &str, signer: &[u8; 32]) -> Result<Vec<u8>> {
    crate::solana::decode_tx_for_signer(s, signer)
        .ok_or_else(|| Error::Env("tx.data is neither valid base58 nor base64 transaction".into()))
}

/// Refuse an OKX Solana swap message whose top-level instructions spend the
/// user's authority outside the swap (the tx used to be signed blind, only its
/// fee payer and the echoed minReceive checked). The router call itself is
/// left to OKX, but around it only the plumbing a swap needs is accepted:
///
/// - System: `Transfer` from the user only to the user, their wSOL ATA, or a
///   temporary token account this same message sets up for them (below);
///   `CreateAccount[WithSeed]` funded by the user only for a token-program
///   owned account. Every other System instruction (Assign, Allocate*,
///   TransferWithSeed, the nonce family) is refused.
/// - SPL Token / Token-2022: `InitializeAccount*` only with the user as owner;
///   `CloseAccount` only paying the rent to the user; `Transfer[Checked]` /
///   `Burn[Checked]` not under the user's authority; Approve / ApproveChecked /
///   SetAuthority and every other instruction refused (SyncNative, Revoke and
///   the read-only helpers pass).
///
/// A temporary token account counts as the user's in two shapes, both seen
/// on OKX routes that wrap SOL outside the canonical ATA:
///
/// - an earlier top-level `InitializeAccount[2|3]` names it with the user as
///   token owner (the `CreateAccountWithSeed` + `InitializeAccount` wrap),
///   and no `CloseAccount` on it sits between that and the transfer;
/// - it is the router's own per-wallet wSOL account: a top-level
///   `create_token_account(bump)` or `create_token_account_with_seed(bump,
///   seed)` call to some program whose PDA for `[wSOL mint, user, bump]`
///   resp. `[wSOL mint, user, seed LE, bump]` is exactly that account. The
///   router allocates and initializes it for the user inside that call and
///   leaves the funding to a plain `Transfer`, which may come before the
///   call in the same message. The address is re-derived
///   here, never taken from the instruction's account list, so a destination
///   that merely sits next to such a call is still refused. The program is
///   not pinned (see below): it already runs with the user's signature.
///
/// Accounts loaded through a v0 address-lookup table can't be resolved here;
/// where the check needs one to be the user, it fails closed. A v1 message
/// (SIMD-0385) has no lookup tables and carries its compute budget in the
/// header, so every account it names is checked. Programs other
/// than System / SPL Token / Token-2022 (the router, ComputeBudget, the ATA
/// program) are not restricted: no OKX router program id is pinned in this
/// repo to build an allowlist from.
pub fn okx_check_solana_message(message: &[u8], user: &[u8; 32]) -> Result<()> {
    use crate::solana::read_compact_u16;
    use crate::solana_spl::{program_id, SPL_TOKEN_PROGRAM_B58, TOKEN_2022_PROGRAM_B58};
    let bad = || Error::Env("okx solana tx: malformed message".into());
    // Each instruction: its program, account indexes and data.
    type Ix<'a> = (&'a [u8; 32], &'a [u8], &'a [u8]);
    let version = crate::solana::message_version(message);
    if let Some(version @ 2..) = version {
        return Err(Refusal::new(
            "solana.unsupported_version",
            format!("okx solana tx: refusing to sign: unsupported transaction version {version} (only legacy, v0 and v1 can be checked)"),
        )
        .with("version", version)
        .into());
    }
    let mut pos = if version.is_some() { 1 } else { 0 };
    pos += 3; // header
    let keys: Vec<[u8; 32]>;
    let mut ixs: Vec<Ix> = Vec::new();
    if version == Some(1) {
        // v1 (SIMD-0385): [config mask u32][lifetime 32][n instructions u8]
        // [n keys u8][keys][config values 4 × popcount(mask)]
        // [instruction headers (program u8, n accounts u8, n data u16 LE)]
        // [instruction payloads: accounts then data]. No lookup tables.
        let mask = u32::from_le_bytes(message.get(pos..pos + 4).ok_or_else(bad)?.try_into().unwrap_or([0; 4]));
        pos += 4 + 32;
        let nix = *message.get(pos).ok_or_else(bad)? as usize;
        let nkeys = *message.get(pos + 1).ok_or_else(bad)? as usize;
        pos += 2;
        keys = message
            .get(pos..pos + nkeys * 32)
            .ok_or_else(bad)?
            .chunks_exact(32)
            .map(|k| k.try_into().unwrap_or([0u8; 32]))
            .collect();
        pos += nkeys * 32 + 4 * mask.count_ones() as usize;
        let headers = message.get(pos..pos + nix * 4).ok_or_else(bad)?;
        pos += nix * 4;
        for h in headers.chunks_exact(4) {
            let (prog, na, nd) = (h[0] as usize, h[1] as usize, u16::from_le_bytes([h[2], h[3]]) as usize);
            let accts = message.get(pos..pos + na).ok_or_else(bad)?;
            pos += na;
            let data = message.get(pos..pos + nd).ok_or_else(bad)?;
            pos += nd;
            ixs.push((keys.get(prog).ok_or_else(bad)?, accts, data));
        }
    } else {
        let (nkeys, c) = read_compact_u16(message.get(pos..).ok_or_else(bad)?).ok_or_else(bad)?;
        pos += c;
        let keys_end = pos + nkeys as usize * 32;
        keys = message
            .get(pos..keys_end)
            .ok_or_else(bad)?
            .chunks_exact(32)
            .map(|k| k.try_into().unwrap_or([0u8; 32]))
            .collect();
        pos = keys_end + 32; // recent blockhash
        let (nix, c) = read_compact_u16(message.get(pos..).ok_or_else(bad)?).ok_or_else(bad)?;
        pos += c;
        for _ in 0..nix {
            let prog = *message.get(pos).ok_or_else(bad)? as usize;
            pos += 1;
            let (na, c) = read_compact_u16(message.get(pos..).ok_or_else(bad)?).ok_or_else(bad)?;
            pos += c;
            let accts = message.get(pos..pos + na as usize).ok_or_else(bad)?;
            pos += na as usize;
            let (nd, c) = read_compact_u16(message.get(pos..).ok_or_else(bad)?).ok_or_else(bad)?;
            pos += c;
            let data = message.get(pos..pos + nd as usize).ok_or_else(bad)?;
            pos += nd as usize;
            ixs.push((keys.get(prog).ok_or_else(bad)?, accts, data));
        }
    }

    let system = [0u8; 32];
    let spl = program_id(SPL_TOKEN_PROGRAM_B58);
    let t22 = program_id(TOKEN_2022_PROGRAM_B58);
    let wsol_ata = crate::solana_spl::derive_ata(user, &program_id(WRAPPED_SOL_MINT), &spl);
    // The static key an instruction's account index names (None: missing, or
    // loaded from a lookup table).
    let key = |accts: &[u8], i: usize| accts.get(i).and_then(|&k| keys.get(k as usize));
    let is_user = |k: Option<&[u8; 32]>| k == Some(user);

    // Whether `to`, the destination of the SOL transfer at instruction `at`,
    // is a temporary token account this message sets up for the user.
    let wsol_mint = program_id(WRAPPED_SOL_MINT);
    let is_temp_token_account = |at: usize, to: &[u8; 32]| {
        ixs.iter().enumerate().any(|(i, &(program, accts, data))| {
            if *program == spl || *program == t22 {
                // Initialized for the user before the transfer, and not closed
                // again since: a closed account is a plain system account
                // that whoever holds its key can empty.
                let closed = ixs[i..at.max(i)].iter().any(|&(p, a, d)| {
                    (*p == spl || *p == t22) && d.first() == Some(&9) && key(a, 0) == Some(to)
                });
                if closed {
                    return false;
                }
                let owner_is_user = match data.first().copied() {
                    Some(1) => is_user(key(accts, 2)),
                    Some(16) | Some(18) => data.get(1..33) == Some(user.as_slice()),
                    _ => false,
                };
                i < at && owner_is_user && key(accts, 0) == Some(to)
            } else {
                // The router's per-wallet wSOL PDA, from either of its two
                // calls: create_token_account [disc, bump u8] derives
                // [wSOL mint, user, bump]; create_token_account_with_seed
                // [disc, bump u8, seed u32 LE] derives [wSOL mint, user, seed, bump].
                let seeds: Option<Vec<&[u8]>> = match data.len() {
                    9 if data[..8] == OKX_CREATE_TOKEN_ACCOUNT => Some(vec![&wsol_mint, user, &data[8..9]]),
                    13 if data[..8] == OKX_CREATE_TOKEN_ACCOUNT_WITH_SEED => {
                        Some(vec![&wsol_mint, user, &data[9..13], &data[8..9]])
                    }
                    _ => None,
                };
                seeds.is_some_and(|s| crate::solana_spl::create_program_address(&s, program) == Some(*to))
            }
        })
    };

    let b58 = |k: &[u8; 32]| bs58::encode(k).into_string();
    // An account as a report names it: its address, or where it comes from
    // when the message doesn't carry it.
    let name = |k: Option<&[u8; 32]>| k.map(b58).unwrap_or_else(|| "an account loaded from a lookup table".into());
    // Refuse instruction `at`: `what` says what it does, `extra` adds the
    // values the rule looked at to the instruction itself.
    let refuse = |at: usize, rule: &'static str, what: String, extra: Value| -> Result<()> {
        let (program, accts, data) = ixs[at];
        let accounts: Vec<String> = accts
            .iter()
            .map(|&a| keys.get(a as usize).map(b58).unwrap_or_else(|| format!("lookup-table account #{}", a as usize - keys.len())))
            .collect();
        let mut r = Refusal::new(rule, format!("okx solana tx: refusing to sign: {what} (instruction {at} of {})", ixs.len()))
            .with("wallet", b58(user))
            .with(
                "instruction",
                json!({
                    "index": at,
                    "program": b58(program),
                    "accounts": accounts,
                    "data": data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                }),
            );
        if let Value::Object(extra) = extra {
            for (k, v) in extra {
                r = r.with(&k, v);
            }
        }
        Err(r.into())
    };

    for (at, &(program, accts, data)) in ixs.iter().enumerate() {
        if *program == system {
            match data.get(..4).map(|d| u32::from_le_bytes([d[0], d[1], d[2], d[3]])) {
                // Transfer: from the user only to the user's own accounts.
                Some(2) => {
                    let to = key(accts, 1);
                    let own = is_user(to)
                        || to.is_some_and(|t| Some(*t) == wsol_ata || is_temp_token_account(at, t));
                    if is_user(key(accts, 0)) && !own {
                        let lamports = data.get(4..12).map(|d| u64::from_le_bytes(d.try_into().unwrap_or([0; 8])));
                        let amount = lamports
                            .map(|l| format!("{l} lamports ({}.{:09} SOL)", l / 1_000_000_000, l % 1_000_000_000))
                            .unwrap_or_else(|| "an unreadable amount".into());
                        return refuse(
                            at,
                            "solana.sol_transfer_foreign",
                            format!(
                                "a SOL transfer from the wallet to an account that is not its own: {amount} to {}, \
                                 which is not the wallet, its wSOL token account, or a token account this transaction sets up for it",
                                name(to)
                            ),
                            json!({
                                "destination": to.map(b58),
                                "lamports": lamports,
                                "walletWsolAccount": wsol_ata.as_ref().map(b58),
                            }),
                        );
                    }
                }
                // CreateAccount / CreateAccountWithSeed: the owner program is
                // the trailing 32 bytes of both.
                Some(0) | Some(3) => {
                    let owner = data.len().checked_sub(32).and_then(|o| data.get(o..)).ok_or_else(bad)?;
                    if is_user(key(accts, 0)) && owner != spl.as_slice() && owner != t22.as_slice() {
                        let owner = bs58::encode(owner).into_string();
                        return refuse(
                            at,
                            "solana.create_account_foreign_owner",
                            format!("a wallet-funded account owned by a program other than the token program: {} would belong to program {owner}", name(key(accts, 1))),
                            json!({ "newAccount": key(accts, 1).map(b58), "ownerProgram": owner }),
                        );
                    }
                }
                op => {
                    return refuse(
                        at,
                        "solana.system_instruction",
                        format!("a System instruction other than Transfer / CreateAccount (System instruction {})", op.map(|o| o.to_string()).unwrap_or_else(|| "with no opcode".into())),
                        json!({ "opcode": op }),
                    )
                }
            }
        } else if *program == spl || *program == t22 {
            let op = data.first().copied();
            match op {
                // InitializeAccount: [account, mint, owner, rent].
                Some(1) => {
                    if !is_user(key(accts, 2)) {
                        return refuse(
                            at,
                            "solana.token_init_foreign_owner",
                            format!("a token account initialized for an owner other than the wallet: {} for owner {}", name(key(accts, 0)), name(key(accts, 2))),
                            json!({ "tokenAccount": key(accts, 0).map(b58), "owner": key(accts, 2).map(b58) }),
                        );
                    }
                }
                // InitializeAccount2 / 3: the owner is in the data.
                Some(16) | Some(18) => {
                    if data.get(1..33) != Some(user.as_slice()) {
                        let owner = data.get(1..33).map(|o| bs58::encode(o).into_string());
                        return refuse(
                            at,
                            "solana.token_init_foreign_owner",
                            format!("a token account initialized for an owner other than the wallet: {} for owner {}", name(key(accts, 0)), owner.as_deref().unwrap_or("(missing)")),
                            json!({ "tokenAccount": key(accts, 0).map(b58), "owner": owner }),
                        );
                    }
                }
                // CloseAccount: [account, destination, owner].
                Some(9) => {
                    if !is_user(key(accts, 1)) {
                        return refuse(
                            at,
                            "solana.token_close_foreign",
                            format!("a token account closed to an account that is not the wallet: {} would pay its SOL to {}", name(key(accts, 0)), name(key(accts, 1))),
                            json!({ "tokenAccount": key(accts, 0).map(b58), "destination": key(accts, 1).map(b58) }),
                        );
                    }
                }
                // Transfer [src, dst, auth], Burn / BurnChecked [acct, mint,
                // auth], TransferChecked [src, mint, dst, auth].
                Some(op @ (3 | 8 | 12 | 15)) => {
                    if is_user(key(accts, if op == 12 { 3 } else { 2 })) {
                        let what = if matches!(op, 8 | 15) { "burn" } else { "transfer" };
                        let amount = data.get(1..9).map(|d| u64::from_le_bytes(d.try_into().unwrap_or([0; 8])));
                        return refuse(
                            at,
                            "solana.token_transfer_by_wallet",
                            format!(
                                "a token transfer or burn under the wallet's authority outside the swap: a {what} of {} base units from {}",
                                amount.map(|a| a.to_string()).unwrap_or_else(|| "unreadable".into()),
                                name(key(accts, 0))
                            ),
                            json!({
                                "operation": what,
                                "source": key(accts, 0).map(b58),
                                "destination": if what == "transfer" { key(accts, if op == 12 { 2 } else { 1 }).map(b58) } else { None },
                                "amount": amount.map(|a| a.to_string()),
                            }),
                        );
                    }
                }
                // Revoke, SyncNative, GetAccountDataSize, InitializeImmutableOwner,
                // AmountToUiAmount, UiAmountToAmount.
                Some(5 | 17 | 21 | 22 | 23 | 24) => {}
                _ => {
                    let label = match op {
                        Some(4) => "Approve".to_owned(),
                        Some(13) => "ApproveChecked".to_owned(),
                        Some(6) => "SetAuthority".to_owned(),
                        Some(o) => format!("token instruction {o}"),
                        None => "a token instruction with no opcode".to_owned(),
                    };
                    return refuse(
                        at,
                        "solana.token_instruction",
                        format!("a token instruction that can hand over the wallet's tokens or authority: {label} on {}", name(key(accts, 0))),
                        json!({ "opcode": op, "operation": label, "tokenAccount": key(accts, 0).map(b58) }),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Anchor discriminator of the OKX Solana router's
/// `create_token_account(bump: u8)`: `sha256("global:create_token_account")[..8]`.
const OKX_CREATE_TOKEN_ACCOUNT: [u8; 8] = [147, 241, 123, 100, 244, 132, 174, 118];

/// Anchor discriminator of the OKX Solana router's
/// `create_token_account_with_seed(bump: u8, seed: u32)`:
/// `sha256("global:create_token_account_with_seed")[..8]`.
const OKX_CREATE_TOKEN_ACCOUNT_WITH_SEED: [u8; 8] = [125, 191, 239, 140, 66, 8, 9, 228];

/// Bounds the Solana fetch→sign→broadcast retries (Go `okxSolanaBroadcastAttempts`).
const OKX_SOLANA_BROADCAST_ATTEMPTS: u32 = 3;

/// Execute a Solana swap (Go `okxExecuteSolana`): fetch the swap tx from the OKX
/// proxy, FROST-sign its message, splice the signature into slot 0 (self-verified
/// under the fee-payer key), and broadcast **through OKX** (base58 signedTx —
/// OKX's node knows the blockhash it embedded, avoiding node-lag "Blockhash not
/// found"). On a retryable broadcast/settlement failure, re-fetches with a fresh
/// blockhash and re-signs (up to 3 attempts). Confirms via orderStatus. Returns
/// `{chain, hash, signature, orderId, quoteId}`. `rpc` is unused now that
/// broadcast goes through OKX, but kept for signature parity with
/// [`execute_evm_guarded`].
///
/// Each fetched swap tx must pass the quote's min-receive tripwire (`guard`)
/// and [`okx_check_solana_message`] before it is signed.
#[allow(clippy::too_many_arguments)]
pub fn execute_solana_guarded(
    env: &Env,
    account_id: &str,
    signer_keys: &Signer<'_>,
    client_id: Option<&str>,
    base: &str,
    _rpc: &str,
    chain_id: &str,
    token_in: &TokenRef,
    token_out: &TokenRef,
    amount_in: &str,
    slippage_bps: u16,
    _mev: bool,
    quote_id: &str,
    guard: &ExecuteGuard,
) -> Result<serde_json::Value> {
    let acct = crate::models::account::fetch(env, account_id)?
        .ok_or_else(|| Error::Env("account not found".into()))?;
    if acct.kind != "solana" {
        return Err(Error::Env("solana swap execute requires a solana account".into()));
    }
    let signer = crate::solana::pubkey_from_b64url(&acct.pubkey)
        .ok_or_else(|| Error::Env("bad account pubkey".into()))?;
    let chain_index = okx_chain_index("solana", chain_id)?;
    let params = json!({
        "chainIndex": chain_index,
        "fromTokenAddress": okx_token_addr("solana", &token_in.address),
        "toTokenAddress": okx_token_addr("solana", &token_out.address),
        "amount": amount_in,
        "userWalletAddress": acct.address,
        "slippagePercent": okx_slippage_percent(slippage_bps),
        // Pinned: OKX also builds v1 transactions (`V1`, returned as base64),
        // which this code signs and checks, but OKX's broadcast gateway hands
        // `signedTx` to its node as base58, capped at 1232 raw bytes, and a v1
        // swap with every account inline tends to exceed that (verified
        // 2026-12-20 with a 1310-byte v1 transaction: refused either way).
        // Stay on v0 until OKX can broadcast v1, whatever the proxy's default.
        "solanaTransactionVersion": "V0",
    });

    let mut last_err: Option<Error> = None;
    for attempt in 1..=OKX_SOLANA_BROADCAST_ATTEMPTS {
        // Re-fetch the swap tx each attempt so a retry gets a fresh blockhash.
        let data = crate::rest::do_get_params(base, "Crypto/Okx:swap", &params, client_id)?;
        let entry = match &data {
            Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
            _ => data.clone(),
        };
        let tx_data = entry
            .get("tx")
            .and_then(|t| t.get("data"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Env("okx: solana swap returned empty tx.data".into()))?;
        // OKX echoes the minReceiveAmount it baked into the router call —
        // refuse to sign below the floor the user approved.
        if let Some(tx) = entry.get("tx") {
            guard.check(tx, slippage_bps).map_err(|e| e.refusal_context(|r| r.with("transaction", tx.clone())))?;
        }

        let raw_tx = decode_solana_tx_data(tx_data, &signer)?;
        let message = crate::solana::tx_message(&raw_tx)
            .ok_or_else(|| Error::Env("okx solana tx: no message".into()))?
            .to_vec();
        // The body is otherwise signed as-is: refuse anything that uses the
        // user's authority outside the swap itself.
        // A refusal reports the unsigned transaction it refused.
        okx_check_solana_message(&message, &signer).map_err(|e| {
            e.refusal_context(|r| {
                use base64::Engine as _;
                r.with("transaction", base64::engine::general_purpose::STANDARD.encode(&raw_tx))
                    .with("transactionEncoding", "base64, unsigned")
            })
        })?;

        // FROST-sign the message and self-verify under the fee-payer key.
        let sig64: [u8; 64] = match signer_keys {
            Signer::Keys(unlock) => crate::models::wallet::sign_ed25519_for_account(env, &acct, unlock, &message)?
                .try_into()
                .map_err(|_| Error::Env("unexpected signature length".into()))?,
            // A retried broadcast is a new transaction: the device asks again.
            Signer::Device { protocol, params } => crate::rt::block_on(crate::handlers::signer::sign_solana_message(env, &acct, protocol, params, &message)).map_err(|e| Error::Env(e.message))?,
        };
        if !crate::tss::ed25519_verify(&signer, &message, &sig64) {
            return Err(Error::Env("signature does not verify under fee-payer pubkey".into()));
        }
        let signed = crate::solana::splice_signature(&raw_tx, &sig64)
            .ok_or_else(|| Error::Env("failed to splice signature".into()))?;

        // Broadcast through OKX as base58 (NOT base64 — OKX base58-decodes it).
        // MEV is Solana-ignored, so pass false.
        let signed_b58 = bs58::encode(&signed).into_string();
        let bres = match okx_broadcast_swap_tx(client_id, base, &chain_index, &acct.address, quote_id, &signed_b58, false) {
            Ok(b) => b,
            Err(e) => {
                let es = e.to_string();
                last_err = Some(e);
                if attempt < OKX_SOLANA_BROADCAST_ATTEMPTS && is_retryable_solana_broadcast(&es) {
                    continue;
                }
                return Err(last_err.unwrap());
            }
        };

        // Solana txid = base58(slot-0 signature); OKX may report a different
        // on-chain hash once it lands. `signature` stays the local signature.
        let signature = bs58::encode(&sig64).into_string();
        let mut hash = signature.clone();
        if !bres.order_id.is_empty() {
            let (tx_hash, failed, reason) = okx_await_order(client_id, base, &chain_index, &acct.address, &bres.order_id);
            if failed {
                let msg = format!("okx solana swap did not land (orderId {}): {reason}", bres.order_id);
                if attempt < OKX_SOLANA_BROADCAST_ATTEMPTS && is_retryable_solana_broadcast(&reason) {
                    last_err = Some(Error::Env(msg));
                    continue;
                }
                return Err(Error::Env(msg));
            }
            if !tx_hash.is_empty() {
                hash = tx_hash;
            }
        }
        return Ok(json!({
            "chain": "solana", "hash": hash, "signature": signature,
            "orderId": bres.order_id, "quoteId": quote_id,
        }));
    }
    Err(last_err.unwrap_or_else(|| Error::Env("okx solana broadcast: exhausted attempts".into())))
}

/// The unlimited-approval amount (uint256 max, 2^256 − 1).
pub fn max_uint256() -> BigInt {
    (BigInt::from(1) << 256) - 1
}

/// True when an approval amount has the top bit set (≥ 2^255) — the "unlimited"
/// threshold, matching Go `isUnlimitedApprovalAmount`.
pub fn is_unlimited_approval(amount: &BigInt) -> bool {
    *amount >= (BigInt::from(1) << 255)
}

/// Encode ERC-20 `approve(spender, amount)` calldata (Go `encodeERC20Approve`):
/// `0x` + selector `095ea7b3` + the 32-byte left-padded spender + the 32-byte
/// left-padded amount. Errors on a malformed address or an out-of-range amount.
pub fn encode_erc20_approve(spender: &str, amount: &BigInt) -> Result<String> {
    let lower = spender.to_lowercase();
    let hexs = lower
        .strip_prefix("0x")
        .ok_or_else(|| Error::Env("erc20 approve spender must be a 0x-prefixed address".into()))?;
    if hexs.len() != 40 {
        return Err(Error::Env(format!(
            "erc20 approve spender must be 20 bytes (40 hex chars), got {}",
            hexs.len()
        )));
    }
    // The spender can come from the backend: require plain ASCII hex before
    // slicing by byte offset (a multi-byte char would panic the slice below,
    // and `from_str_radix` alone accepts a leading '+').
    if !hexs.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Env("erc20 approve spender must be 40 ASCII hex chars".into()));
    }
    let addr = (0..40)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hexs[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|e| Error::Env(format!("erc20 approve spender: {e}")))?;
    if amount.sign() == num_bigint::Sign::Minus {
        return Err(Error::Env("erc20 approve amount must be non-negative".into()));
    }
    if amount.bits() > 256 {
        return Err(Error::Env("erc20 approve amount overflows uint256".into()));
    }

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let amt = amount.to_bytes_be().1; // big-endian magnitude
    let mut out = String::from("0x095ea7b3");
    out.push_str(&"00".repeat(12)); // address left-pad
    out.push_str(&hex(&addr));
    out.push_str(&"00".repeat(32 - amt.len())); // amount left-pad
    out.push_str(&hex(&amt));
    Ok(out)
}

/// The quote's input amount: always the amount the CALLER requested, never the
/// provider's echo. The quote response is untrusted and its `amountIn` later
/// drives `Swap:execute` (the swap amount, the native `tx.value` the
/// [`ExecuteGuard`] expects, the approval amount), so a provider
/// `fromTokenAmount` that is present but differs from the request is an error
/// rather than a silent substitution.
fn okx_checked_amount_in(requested: &str, from_token_amount: &str) -> Result<BigInt> {
    let want = Some(requested)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| BigInt::parse_bytes(s.as_bytes(), 10))
        .filter(|v| v.sign() == num_bigint::Sign::Plus)
        .ok_or_else(|| Error::Env("okx: bad amountIn".into()))?;
    let echoed = from_token_amount.trim();
    if !echoed.is_empty() && BigInt::parse_bytes(echoed.as_bytes(), 10).as_ref() != Some(&want) {
        return Err(Error::Env(format!(
            "okx: quote fromTokenAmount {echoed:?} does not match the requested amount {want}"
        )));
    }
    Ok(want)
}

fn native_decimals(kind: &str) -> i64 {
    if kind == "solana" {
        9
    } else {
        18
    }
}

/// Fetch a swap quote from the OKX proxy (Go `okxQuote`). `base` is the REST
/// backend; auth is the app clientId (Sec-ClientId). Returns a [`Quote`] with the
/// out amount, slippage-adjusted minimum, price impact, and network fee.
#[allow(clippy::too_many_arguments)]
pub fn get_quote(
    client_id: Option<&str>,
    base: &str,
    kind: &str,
    chain_id: &str,
    token_in: TokenRef,
    token_out: TokenRef,
    amount_in: &str,
    slippage_bps: u16,
) -> Result<Quote> {
    let chain_index = okx_chain_index(kind, chain_id)?;
    let from_addr = okx_token_addr(kind, &token_in.address);
    let to_addr = okx_token_addr(kind, &token_out.address);
    if amount_in.is_empty() || amount_in == "0" {
        return Err(Error::Env("okx: amountIn is required and non-zero".into()));
    }

    let params = json!({
        "chainIndex": chain_index,
        "fromTokenAddress": from_addr,
        "toTokenAddress": to_addr,
        "amount": amount_in,
    });
    let data = crate::rest::do_get_params(base, "Crypto/Okx:quote", &params, client_id)?;
    // The proxy returns the OKX entry (or a `[{}]`/`[entry]` array form).
    let entry_val = match &data {
        Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
        _ => data.clone(),
    };
    let entry: OkxQuoteEntry = serde_json::from_value(entry_val).unwrap_or_default();

    let amount_in_bi = okx_checked_amount_in(amount_in, &entry.from_token_amount)?;
    if entry.to_token_amount.is_empty() || entry.to_token_amount == "0" {
        return Err(Error::Env(format!(
            "okx: no route for {amount_in} {from_addr} -> {to_addr} on chain {chain_index}"
        )));
    }
    let amount_out_bi = BigInt::parse_bytes(entry.to_token_amount.as_bytes(), 10)
        .ok_or_else(|| Error::Env(format!("okx: parse toTokenAmount {}", entry.to_token_amount)))?;

    // minReceive = amountOut * (10000 - slippage) / 10000.
    let slippage = normalize_slippage(slippage_bps);
    let min_out_bi = (&amount_out_bi * BigInt::from(10_000 - slippage as i64)) / BigInt::from(10_000);

    // priceImpact: percent string -> fraction.
    let price_impact = entry
        .price_impact_percent
        .parse::<f64>()
        .map(|p| p / 100.0)
        .unwrap_or(0.0);

    let network_fee = BigInt::parse_bytes(entry.estimate_gas_fee.as_bytes(), 10)
        .map(|g| Amount::new_raw(g, native_decimals(kind)));

    // Platform referral fee, when the proxy echoes it (Go okxApplyPlatformFee):
    // percent → bps, amount in the smallest unit of whichever side it's on.
    let mut fee_bps = DEFAULT_FEE_BPS;
    let mut referral_fee = None;
    if let Some(pf) = &entry.platform_fee {
        if let Ok(pct) = pf.percent.parse::<f64>() {
            if pct > 0.0 {
                fee_bps = (pct * 100.0).round() as u16;
            }
        }
        if let Some(a) = BigInt::parse_bytes(pf.amount.as_bytes(), 10) {
            let dec = if pf.side == "to" { token_out.decimals } else { token_in.decimals };
            referral_fee = Some(Amount::new_raw(a, dec));
        }
    }

    let provider = provider_for(kind).unwrap_or("okx_evm");
    Ok(Quote {
        quote_id: String::new(),
        provider: provider.to_owned(),
        provider_label: provider_label(provider).to_owned(),
        chain: kind.to_owned(),
        amount_in: Amount::new_raw(amount_in_bi, token_in.decimals),
        amount_out: Amount::new_raw(amount_out_bi, token_out.decimals),
        min_amount_out: Amount::new_raw(min_out_bi, token_out.decimals),
        price_impact,
        slippage_bps: slippage,
        fee_bps,
        referral_fee,
        network_fee,
        route: okx_build_route(&entry.dex_router_list, &token_in.symbol, &token_out.symbol),
        expires_at: String::new(),
        requires_approval: false,
        approval_spender: String::new(),
        current_allowance: None,
        needed_allowance: None,
        status: String::new(),
        status_message: String::new(),
        token_in,
        token_out,
    })
}

/// OKX's ERC-20 approve spender (the DEX router) for an EVM chain index, from
/// `Crypto/Okx:supportedChains` (Go `okxApproveAddress`).
pub fn okx_approve_address(client_id: Option<&str>, base: &str, chain_index: &str) -> Result<String> {
    let data = crate::rest::do_get_params(base, "Crypto/Okx:supportedChains", &json!({}), client_id)?;
    data.as_array()
        .into_iter()
        .flatten()
        .find(|c| c.get("chainIndex").and_then(Value::as_str) == Some(chain_index))
        .and_then(|c| c.get("dexTokenApproveAddress").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Error::Env(format!("okx: chain {chain_index} not in supportedChains")))
}

/// Fill the EVM approval fields of a token-in quote (Go okxQuote's allowance
/// block): spender = OKX's router, needed = amountIn, current = the on-chain
/// allowance. Best-effort — an unknown spender leaves the quote untouched; an
/// allowance read failure reports zero and requires approval.
pub fn apply_evm_approval(q: &mut Quote, client_id: Option<&str>, base: &str, chain_id: &str, rpc: Option<&str>, owner: &str) {
    if q.chain != "evm" || is_native_for("evm", &q.token_in.address) {
        return;
    }
    let Ok(spender) = okx_approve_address(client_id, base, chain_id) else { return };
    let dec = q.token_in.decimals;
    let needed = q.amount_in.value().cloned().unwrap_or_else(|| BigInt::from(0));
    let current = rpc
        .ok_or(())
        .and_then(|r| crate::erc20::allowance(r, bare_token_addr(&q.token_in.address), owner, &spender).map_err(|_| ()));
    match current {
        Ok(cur) => {
            q.requires_approval = cur < needed;
            q.current_allowance = Some(Amount::new_raw(cur, dec));
        }
        Err(()) => {
            q.requires_approval = true;
            q.current_allowance = Some(Amount::new_raw(BigInt::from(0), dec));
        }
    }
    q.needed_allowance = Some(Amount::new_raw(needed, dec));
    q.approval_spender = spender;
}

/// The SPL balance (base units) `owner` holds of `mint`, summed over its token
/// accounts (`getTokenAccountsByOwner`, jsonParsed).
pub fn solana_spl_balance(rpc: &str, owner: &str, mint: &str) -> Result<BigInt> {
    let res = crate::rpc::call(
        rpc,
        "getTokenAccountsByOwner",
        json!([owner, { "mint": mint }, { "encoding": "jsonParsed" }]),
    )?;
    let mut total = BigInt::from(0);
    for acct in res.get("value").and_then(Value::as_array).into_iter().flatten() {
        let amount = acct
            .pointer("/account/data/parsed/info/tokenAmount/amount")
            .and_then(Value::as_str)
            .and_then(|s| BigInt::parse_bytes(s.as_bytes(), 10));
        if let Some(a) = amount {
            total += a;
        }
    }
    Ok(total)
}

// ── OKX settlement robustness (ports of wltswap/okx.go) ─────────────────────

/// True when `addr` refers to native SOL (Go `isNativeTokenAddress`): the empty
/// string, the case-insensitive "NATIVE" sentinel, or the on-chain wSOL mint.
/// Does NOT strip a chain prefix (matches Go — it keys off the host sentinel).
pub fn is_native_token_address(addr: &str) -> bool {
    addr.is_empty() || addr.eq_ignore_ascii_case("NATIVE") || addr == WRAPPED_SOL_MINT
}

/// Resolve an output-token address to its on-chain mint (Go
/// `solanaNativeMintOrAddr`): strips a `<type>.<chainId>.` prefix and maps
/// native/empty to the real wSOL mint.
pub fn solana_native_mint_or_addr(addr: &str) -> String {
    let a = strip_chain_prefix(addr);
    if a == "NATIVE" || a.is_empty() {
        WRAPPED_SOL_MINT.to_owned()
    } else {
        a.to_owned()
    }
}

/// Client-side min-receive tripwire (Go `okxAssertMinReceive`, commit 2f419bc).
/// Rejects a swap whose provider-returned `min_receive` (OKX's execute-time
/// `minReceiveAmount`) falls grossly below the approved `min_amount_out` — a
/// tamper / gross-underpayment guard, NOT the user's real slippage protection
/// (that is `minReceiveAmount` itself, enforced on-chain against the current
/// price).
///
/// The comparison can't be exact: `min_amount_out` is a stale snapshot
/// (amountOut at quote time × the user's slippage) while OKX recomputes
/// `minReceiveAmount` from a FRESH quote at execute time, so normal downward
/// price drift in the seconds between quote and execute leaves it a hair under
/// the approved minimum on a perfectly honest fill (the field case: 713177 vs
/// 713274, 0.0136%). We therefore relax the floor by one slippage band:
/// `floor = min_amount_out × (10_000 − slippageBps) / 10_000`. No-op when the
/// quote carries no minimum; when it does, a blank / unparseable `min_receive`
/// FAILS CLOSED — the provider response is untrusted, and omitting the field
/// must not be a way around the tripwire.
pub fn okx_assert_min_receive(
    min_amount_out: Option<&BigInt>,
    slippage_bps: u16,
    min_receive: &str,
) -> Result<()> {
    let min_out = match min_amount_out {
        Some(m) => m,
        None => return Ok(()),
    };
    let mr = min_receive.trim();
    let got = Some(mr)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| BigInt::parse_bytes(s.as_bytes(), 10))
        .ok_or_else(|| {
            // Worded without the field name: this is a malformed provider
            // response, not the slippage breach the handler keys on.
            Error::from(
                Refusal::new(
                    "swap.min_receive_missing",
                    format!(
                        "okx: swap response carries no usable min-receive amount ({mr:?}); \
                         refusing to sign without the approved floor {min_out} being checked"
                    ),
                )
                .with("minReceive", mr)
                .with("approvedMinimum", min_out.to_string()),
            )
        })?;
    // floor = MinAmountOut × (10_000 − slippageBps) / 10_000 — relax the
    // approved minimum by one slippage band to absorb quote→execute drift.
    let slip = normalize_slippage(slippage_bps) as i64;
    let floor = (min_out * BigInt::from(10_000 - slip)) / BigInt::from(10_000);
    if got < floor {
        return Err(Error::Env(format!(
            "okx: swap minReceiveAmount {got} is below the approved floor {floor} \
             (approved minimum {min_out}, less {slip} bps drift tolerance)"
        )));
    }
    Ok(())
}

/// Whether an OKX Solana broadcast/settlement error is the kind a fresh
/// blockhash + re-sign can cure (Go `isRetryableSolanaBroadcast`, commit
/// 6fcb1a8).
///
/// Both a retryable stale-blockhash case ("… Blockhash not found") and a
/// terminal program revert ("… Error processing Instruction 5: custom program
/// error: 0xb") arrive as the same `-32002 "Transaction simulation failed"`
/// envelope, so we check the DETERMINISTIC markers FIRST and bail, then allow
/// only genuine transient / blockhash markers.
pub fn is_retryable_solana_broadcast(err: &str) -> bool {
    if err.is_empty() {
        return false;
    }
    let s = err.to_lowercase();
    // Deterministic reverts — a fresh blockhash changes nothing.
    for m in [
        "custom program error",
        "error processing instruction",
        "insufficient",
        "slippage",
        "exceeds desired",
        "deserialize",
    ] {
        if s.contains(m) {
            return false;
        }
    }
    // Transient / stale-blockhash failures a fresh fetch + re-sign can cure.
    for m in ["blockhash", "block height exceeded", "expired", "timeout", "timed out", "deadline"] {
        if s.contains(m) {
            return true;
        }
    }
    false
}

/// Resolve whether to request OKX MEV-protected broadcast for an EVM swap (Go
/// `mevEnabled`, commit dd8197e). Defaults to on when the host sets no
/// preference; honors an explicit host choice otherwise. Solana ignores it.
pub fn mev_enabled(pref: Option<bool>) -> bool {
    pref.unwrap_or(true)
}

/// One tracked OKX order (Go `okxOrderStatusEntry`). `tx_status` is OKX's
/// numeric code as a string: "1" pending, "2" success, "3" failed.
/// `fail_reason` carries the upstream RPC error on failure; `tx_hash` is set
/// once the tx is on chain.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OkxOrderStatusEntry {
    #[serde(default, rename = "orderId")]
    pub order_id: String,
    #[serde(default, rename = "txStatus")]
    pub tx_status: String,
    #[serde(default, rename = "failReason")]
    pub fail_reason: String,
    #[serde(default, rename = "txHash")]
    pub tx_hash: String,
}

/// The `Crypto/Okx:orderStatus` data entry: a paginated envelope wrapping the
/// matched orders (Go `okxOrderStatusPage`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OkxOrderStatusPage {
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub orders: Vec<OkxOrderStatusEntry>,
}

/// Normalize OKX's numeric `txStatus` into a stable label (Go
/// `okxTxStatusLabel`): "pending" | "success" | "failed". A missing entry
/// (order not yet visible to OKX) reads as "pending".
pub fn okx_tx_status_label(entry: Option<&OkxOrderStatusEntry>) -> &'static str {
    match entry {
        None => "pending",
        Some(e) => match e.tx_status.as_str() {
            "2" => "success",
            "3" => "failed",
            "1" => "pending",
            _ => {
                if !e.tx_hash.is_empty() {
                    "success"
                } else {
                    "pending"
                }
            }
        },
    }
}

/// Fetch a single OKX orderStatus entry (Go `okxFetchOrderStatus`). Returns
/// `Ok(None)` when the order isn't visible to OKX yet (just-accepted / unknown
/// id); surfaces transport / decode errors for callers that want them.
pub fn okx_fetch_order_status(
    client_id: Option<&str>,
    base: &str,
    chain_index: &str,
    address: &str,
    order_id: &str,
) -> Result<Option<OkxOrderStatusEntry>> {
    let params = json!({ "chainIndex": chain_index, "address": address, "orderId": order_id });
    let data = crate::rest::do_get_params(base, "Crypto/Okx:orderStatus", &params, client_id)?;
    let entry_val = match &data {
        Value::Array(a) => match a.first() {
            Some(v) => v.clone(),
            None => return Ok(None),
        },
        Value::Null => return Ok(None),
        other => other.clone(),
    };
    let page: OkxOrderStatusPage = serde_json::from_value(entry_val)
        .map_err(|e| Error::Env(format!("okx: decode orderStatus: {e}")))?;
    Ok(page.orders.into_iter().next())
}

/// A client-generated, opaque swap correlation id (Go `newQuoteID`): `"q_" +
/// hex(16 random bytes)`. Passed to OKX `broadcastTransaction` as `quoteId`;
/// OKX treats it as an opaque tracking token (settlement is keyed by the
/// returned `orderId`, not this).
pub fn new_quote_id() -> String {
    format!("q_{}", uuid::Uuid::new_v4().simple())
}

/// The `Crypto/Okx:broadcastTransaction` result entry (Go `okxBroadcastResult`).
/// `order_id` means OKX ACCEPTED the tx — not that it landed; confirm via
/// [`okx_await_order`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OkxBroadcastResult {
    #[serde(default, rename = "orderId")]
    pub order_id: String,
    #[serde(default, rename = "txHash")]
    pub tx_hash: String,
}

/// Broadcast a signed swap tx through OKX (Go `okxBroadcastSwapTx`). `signed_tx`
/// is base58 (Solana) or 0x-hex (EVM) — OKX base58-decodes the Solana form, so
/// base64 silently fails to land. `mev` is honored EVM-side only. The returned
/// `order_id` means "accepted", not "landed" — confirm via [`okx_await_order`].
pub fn okx_broadcast_swap_tx(
    client_id: Option<&str>,
    base: &str,
    chain_index: &str,
    address: &str,
    quote_id: &str,
    signed_tx: &str,
    mev: bool,
) -> Result<OkxBroadcastResult> {
    let mut body = json!({
        "quoteId": quote_id,
        "chainIndex": chain_index,
        "address": address,
        "signedTx": signed_tx,
    });
    if mev {
        body["enableMevProtection"] = Value::Bool(true);
    }
    let data = crate::rest::do_post(base, "Crypto/Okx:broadcastTransaction", &body, client_id)?;
    let entry = match &data {
        Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
        other => other.clone(),
    };
    if entry.is_null() {
        return Err(Error::Env("okx: broadcastTransaction returned empty response".into()));
    }
    serde_json::from_value(entry).map_err(|e| Error::Env(format!("okx: decode broadcast entry: {e}")))
}

/// Post-broadcast settlement poll bounds (Go `okxSolanaConfirmTimeout` /
/// `okxSolanaConfirmInterval`).
const OKX_CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);
const OKX_CONFIRM_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Poll `Crypto/Okx:orderStatus` until the order lands (success / has a txHash),
/// terminally fails, or the timeout elapses (Go `okxAwaitOrder`). Returns the
/// on-chain `txHash` when known, whether it failed, and the failure reason. A
/// timeout-while-pending returns `("", false, "")` so the caller proceeds
/// optimistically — the tx may still be in flight.
pub fn okx_await_order(
    client_id: Option<&str>,
    base: &str,
    chain_index: &str,
    address: &str,
    order_id: &str,
) -> (String, bool, String) {
    let deadline = std::time::Instant::now() + OKX_CONFIRM_TIMEOUT;
    loop {
        let entry = okx_fetch_order_status(client_id, base, chain_index, address, order_id)
            .ok()
            .flatten();
        match okx_tx_status_label(entry.as_ref()) {
            "success" => return (entry.map(|e| e.tx_hash).unwrap_or_default(), false, String::new()),
            "failed" => {
                let e = entry.unwrap_or_default();
                return (e.tx_hash, true, e.fail_reason);
            }
            _ => {} // pending
        }
        if std::time::Instant::now() >= deadline {
            return (String::new(), false, String::new());
        }
        std::thread::sleep(OKX_CONFIRM_INTERVAL);
    }
}

/// Normalized settlement state of a broadcast swap (Go `SwapOrderStatus`), the
/// `Swap:orderStatus` output. Status is "pending" | "success" | "failed".
#[derive(Debug, Clone, Serialize)]
pub struct SwapOrderStatus {
    #[serde(rename = "orderId")]
    pub order_id: String,
    pub chain: String,
    pub status: String,
    #[serde(rename = "txHash", skip_serializing_if = "String::is_empty")]
    pub tx_hash: String,
    #[serde(rename = "failReason", skip_serializing_if = "String::is_empty")]
    pub fail_reason: String,
}

/// Whether `owner` already holds at least one SPL token account for `mint` (Go
/// `solanaHasTokenAccount`): a `getTokenAccountsByOwner` probe with a mint
/// filter.
pub fn solana_has_token_account(rpc: &str, owner: &str, mint: &str) -> Result<bool> {
    let res = crate::rpc::call(
        rpc,
        "getTokenAccountsByOwner",
        json!([owner, { "mint": mint }, { "encoding": "base64" }]),
    )?;
    Ok(res
        .get("value")
        .and_then(Value::as_array)
        .map(|v| !v.is_empty())
        .unwrap_or(false))
}

/// Rent-exempt minimum lamports for an account of `data_bytes` (Go
/// `SolanaRentExemptMinimum`).
pub fn solana_rent_exempt_minimum(rpc: &str, data_bytes: u64) -> Result<u64> {
    let res = crate::rpc::call(rpc, "getMinimumBalanceForRentExemption", json!([data_bytes]))?;
    res.as_u64()
        .ok_or_else(|| Error::Env("parse getMinimumBalanceForRentExemption".into()))
}

/// Canonical SPL token-account rent fallback (lamports), used when the live
/// `getMinimumBalanceForRentExemption` probe fails.
pub const SOLANA_TOKEN_ACCOUNT_RENT: u64 = 2_039_280;

/// Sanity ceiling on a node-reported token-account rent: 10× the canonical
/// value. Above it the answer is treated as bogus and the fallback is used.
pub const SOLANA_TOKEN_ACCOUNT_RENT_MAX: u64 = 10 * SOLANA_TOKEN_ACCOUNT_RENT;

/// Extra lamports a native-SOL → SPL swap must hold back beyond the plain-send
/// reservation — the reservation for `Swap:maxSpendable` on Solana (Go
/// `solanaSwapSolReservation`, commit 03ad446). A native-SOL swap can create up
/// to TWO transient rent-exempt token accounts the wallet must front at peak
/// (both are closed before the tx ends, but Solana debits them mid-execution,
/// so the balance has to cover them or the swap reverts with "custom program
/// error: 0xb"):
///
///  1. the INPUT wSOL wrap account — unless the user already holds wSOL;
///  2. the OUTPUT token's ATA — unless it already exists or the output is wSOL.
///
/// Returns 0 when the input isn't native SOL. RPC probe errors degrade to
/// "assume the account is missing" (reserve it) so a slow upstream hands a
/// conservative max. The `SOLANA_TOKEN_ACCOUNT_RENT` fallback matches the
/// canonical SPL token-account rent.
///
/// Wired into `Swap:maxSpendable` (and `amountIn: "MAX"`) for native-SOL input.
pub fn solana_swap_sol_reservation(
    rpc: &str,
    owner: &str,
    token_in_addr: &str,
    token_out_addr: &str,
) -> u64 {
    if !is_native_token_address(token_in_addr) {
        return 0;
    }
    // 165 = SPL token-account size. The node's answer is untrusted: anything
    // implausible (0, or far above the canonical rent) uses the fallback.
    let mut rent = solana_rent_exempt_minimum(rpc, 165).unwrap_or(0);
    if rent == 0 || rent > SOLANA_TOKEN_ACCOUNT_RENT_MAX {
        rent = SOLANA_TOKEN_ACCOUNT_RENT;
    }

    let mut total = 0u64;
    // (1) Input wSOL wrap account, unless the user already holds wSOL.
    if !matches!(solana_has_token_account(rpc, owner, WRAPPED_SOL_MINT), Ok(true)) {
        total = total.saturating_add(rent);
    }
    // (2) Output token ATA, unless it already exists or the output is wSOL.
    let out_mint = solana_native_mint_or_addr(token_out_addr);
    if out_mint != WRAPPED_SOL_MINT {
        let has = solana_has_token_account(rpc, owner, &out_mint).unwrap_or(false);
        if !has {
            total = total.saturating_add(rent);
        }
    }
    total
}

// ── Close the input token account after a MAX sell ──────────────────────────

/// The most base units a MAX sell may leave behind and still be burned when
/// the account is closed. OKX's Solana router floors its fee and the swapped
/// portion separately, so it pulls up to one unit less than asked (issue #7);
/// 2 leaves room for that and nothing more. Tokens that arrive after the
/// balance is read are protected by the transaction itself: it burns only
/// the units seen here and must close the account in the same transaction,
/// which the token program refuses unless the balance is then zero (see
/// [`crate::solana_spl::build_close_accounts_message`]).
pub const MAX_SELL_DUST_UNITS: u64 = 2;

/// How long to wait for the RPC to show the post-swap balance.
const CLOSE_BALANCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const CLOSE_BALANCE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// The owner's token accounts for `mint`: (pubkey, balance, lamports, program).
fn solana_token_accounts(rpc: &str, owner: &str, mint: &str) -> Result<Vec<(String, u64, u64, String)>> {
    let res = crate::rpc::call(
        rpc,
        "getTokenAccountsByOwner",
        json!([owner, { "mint": mint }, { "encoding": "jsonParsed", "commitment": "confirmed" }]),
    )?;
    let mut out = Vec::new();
    for a in res.get("value").and_then(Value::as_array).into_iter().flatten() {
        let pubkey = a.get("pubkey").and_then(Value::as_str).unwrap_or_default().to_owned();
        let acct = a.get("account").cloned().unwrap_or(Value::Null);
        let amount = acct
            .pointer("/data/parsed/info/tokenAmount/amount")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| Error::Env(format!("token account {pubkey}: no balance")))?;
        let lamports = acct.get("lamports").and_then(Value::as_u64).unwrap_or(0);
        let program = acct.get("owner").and_then(Value::as_str).unwrap_or_default().to_owned();
        out.push((pubkey, amount, lamports, program));
    }
    Ok(out)
}

/// After a MAX sell of SPL `mint`, burn what the swap left (at most
/// [`MAX_SELL_DUST_UNITS`]) and close the owner's token accounts for it, so the
/// rent comes back to the wallet. Waits for the RPC to show the post-swap
/// balance; anything larger is left alone. The transaction is simulated
/// before it is signed, so an account the token program won't close (frozen,
/// Token-2022 withheld fees, ...) is skipped instead of failing on-chain.
///
/// Never fails the swap: returns `{status: "closed", signature, accounts,
/// burned, rentRecovered}`, or `{status: "skipped" | "failed", reason}`.
pub fn close_after_max_sell(
    env: &Env,
    acct: &crate::models::account::Account,
    unlock: &[(String, String)],
    rpc: &str,
    mint: &str,
) -> Value {
    match close_after_max_sell_inner(env, acct, unlock, rpc, mint) {
        Ok(v) => v,
        Err(e) => json!({ "status": "failed", "reason": e.to_string() }),
    }
}

fn close_after_max_sell_inner(
    env: &Env,
    acct: &crate::models::account::Account,
    unlock: &[(String, String)],
    rpc: &str,
    mint: &str,
) -> Result<Value> {
    use crate::solana_spl::{CloseTarget, SPL_TOKEN_PROGRAM_B58, TOKEN_2022_PROGRAM_B58};
    let skipped = |reason: &str| Ok(json!({ "status": "skipped", "reason": reason }));
    if rpc.is_empty() {
        return skipped("no RPC endpoint");
    }
    let owner = crate::solana::pubkey_from_b64url(&acct.pubkey).ok_or_else(|| Error::Env("bad account pubkey".into()))?;

    // Wait for the swap to show up: every account at dust or empty.
    let deadline = std::time::Instant::now() + CLOSE_BALANCE_TIMEOUT;
    let accounts = loop {
        let accounts = solana_token_accounts(rpc, &acct.address, mint)?;
        if accounts.iter().all(|a| a.1 <= MAX_SELL_DUST_UNITS) {
            break accounts;
        }
        if std::time::Instant::now() >= deadline {
            return skipped("token balance remains after the swap");
        }
        std::thread::sleep(CLOSE_BALANCE_INTERVAL);
    };
    if accounts.is_empty() {
        return skipped("no token account to close");
    }

    let b58 = |s: &str| -> Result<[u8; 32]> {
        bs58::decode(s)
            .into_vec()
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or_else(|| Error::Env(format!("bad base58 key {s:?}")))
    };
    let mint_key = b58(mint)?;
    let mut targets = Vec::new();
    for (pubkey, amount, _, program) in &accounts {
        if program != SPL_TOKEN_PROGRAM_B58 && program != TOKEN_2022_PROGRAM_B58 {
            return skipped("token account is not owned by a token program");
        }
        targets.push(CloseTarget { account: b58(pubkey)?, mint: mint_key, program: b58(program)?, burn: *amount });
    }

    let bh = crate::rpc::call(rpc, "getLatestBlockhash", json!([{ "commitment": "finalized" }]))?;
    let bh = bh
        .pointer("/value/blockhash")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Env("no blockhash in getLatestBlockhash response".into()))?;
    let message = crate::solana_spl::build_close_accounts_message(&owner, &targets, &b58(bh)?);

    // Dry run first: a refusal from the token program skips, it doesn't burn a fee.
    use base64::Engine as _;
    let unsigned = base64::engine::general_purpose::STANDARD.encode(crate::solana::assemble_tx(&message, &[0u8; 64]));
    let sim = crate::rpc::call(
        rpc,
        "simulateTransaction",
        json!([unsigned, { "encoding": "base64", "sigVerify": false, "commitment": "confirmed" }]),
    )?;
    if let Some(err) = sim.pointer("/value/err").filter(|e| !e.is_null()) {
        return Ok(json!({ "status": "skipped", "reason": format!("the token program refuses to close the account: {err}") }));
    }

    let sig: [u8; 64] = crate::models::wallet::sign_ed25519_for_account(env, acct, unlock, &message)?
        .try_into()
        .map_err(|_| Error::Env("unexpected signature length".into()))?;
    if !crate::tss::ed25519_verify(&owner, &message, &sig) {
        return Err(Error::Env("signature does not verify under the account key".into()));
    }
    let raw = bs58::encode(crate::solana::assemble_tx(&message, &sig)).into_string();
    let signature = crate::rpc::call(rpc, "sendTransaction", json!([raw, { "encoding": "base58" }]))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::Env("sendTransaction did not return a signature".into()))?;
    Ok(json!({
        "status": "closed",
        "signature": signature,
        "accounts": accounts.iter().map(|a| a.0.clone()).collect::<Vec<_>>(),
        "burned": accounts.iter().map(|a| a.1).sum::<u64>().to_string(),
        "rentRecovered": accounts.iter().map(|a| a.2).sum::<u64>().to_string(),
    }))
}
