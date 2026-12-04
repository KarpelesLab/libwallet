//! Interactive RemoteKey reshare over the live WalletSign wdrone fleet — the
//! one ceremony where a wdrone participates as a live TSS party (a RemoteKey
//! share is never opened locally; the wdrone holds it and co-reshares over the
//! Spot `walletsign` transport). Port of wltwallet/reshare.go (FROST path) +
//! broker.go (`tssHub` / `localBroker` / `spotPeer`).
//!
//! Topology: the new committee + the local (non-RemoteKey) old parties run
//! in-process through a [`Hub`] of [`LocalBroker`]s; each old RemoteKey party is
//! a [`WdronePeer`] reached over Spot. selectPeer pings the fleet, the winner
//! gets a `walletsign/<remotekey>/init` handshake carrying the old/new
//! committees, then the tss-lib resharing rounds flow over the same transport.

use std::collections::HashMap;
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tsslib::frosttss::{Key as FrostKey, Keygen, Resharing};
use tsslib::tss::{BrokerResult, JsonMessage, MessageBroker, Parameters, PartyId, ReSharingParameters};

use crate::sign::KeyDescription;
use crate::{Env, Error, Result};

// The transport-free committee helpers live in `reshare_common` so the browser
// (wasm32) ceremonies can reuse them (this module is native-only). Re-exported
// here so `crate::reshare::{JoinPeer, sid_from_remote_key, ...}` paths — and the
// tests below via `super::*` — keep resolving unchanged.
pub use crate::reshare_common::{build_party_ids, open_local_share, sid_from_remote_key, JoinPeer};
use crate::reshare_common::{check_reshare, rounds_error, Hub, RemoteParty, ResharePlan, RoundsProgress, CEREMONY_TIMEOUT_SECS, RESHARE_ROUNDS_TIMEOUT_SECS};

/// A TSS party living on the other end of the Spot network (Go `spotPeer`) — a
/// wdrone that holds a RemoteKey share. Forwards outbound tss messages over
/// Spot and feeds inbound ones back into the hub.
pub struct WdronePeer {
    hub: Weak<Hub>,
    party_id: PartyId,
    client: Arc<spotlib::Client>,
    sid: String,
    self_spot_id: String,
    peer: Mutex<String>,
}

/// Arm the inbound handler on `<sid>` for the remote parties `peers` (all on
/// that session, sharing one client): the peers reply to our sender path
/// `<self>/<sid>/<party>`, so our client dispatches those on the first segment
/// == sid. A frame is taken only from a peer's own Spot id, as a verified
/// bottle, and only for the parties that peer plays; anything else on the
/// session is dropped before the hub sees it — a `walletsign:error` included.
/// Must run before any TSS round.
fn arm_handler(client: &spotlib::Client, sid: &str, hub: Weak<Hub>, peers: &[Arc<WdronePeer>]) {
    let peers: Vec<Weak<WdronePeer>> = peers.iter().map(Arc::downgrade).collect();
    client.set_handler(
        sid,
        Some(move |m: &spotlib::Message| {
            // The parties the sender plays (a peer not selected yet has no id).
            let mut parties: Vec<String> = Vec::new();
            for rp in peers.iter().filter_map(Weak::upgrade) {
                if crate::reshare_common::spot_sender_is(m, &rp.peer.lock().unwrap()) {
                    parties.push(rp.party_id.id.clone());
                }
            }
            if parties.is_empty() {
                return Ok(None);
            }
            if let Some(hub) = hub.upgrade() {
                hub.deliver_inbound_bytes_from(&m.body, |id| parties.iter().any(|p| p == id));
            }
            Ok(None)
        }),
    );
}

/// Poll a tss party's `try_result` until it yields or `deadline` passes, so a
/// silent peer fails the request instead of blocking it forever (`wait()` has
/// no deadline).
fn wait_until<T, E: std::fmt::Debug>(what: &str, deadline: Instant, mut poll: impl FnMut() -> Option<std::result::Result<T, E>>) -> Result<T> {
    loop {
        if let Some(r) = poll() {
            return r.map_err(|e| Error::Env(format!("{what} failed: {e:?}")));
        }
        if Instant::now() >= deadline {
            return Err(Error::Env(format!("{what} timed out: a peer stopped responding")));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl WdronePeer {
    /// Reshare mode (Go non-joiner `spotPeer.Start`): arm the handler, selectPeer
    /// (ping the fleet), then the `walletsign/<sid>/init` query handshake.
    fn start(self: &Arc<Self>, base: &str, client_id: Option<&str>, info: &Value) -> Result<()> {
        arm_handler(&self.client, &self.sid, self.hub.clone(), std::slice::from_ref(self));
        let peer = select_peer(base, client_id, &self.client)?;
        *self.peer.lock().unwrap() = peer.clone();
        let body = serde_json::to_vec(info).map_err(|e| Error::Env(e.to_string()))?;
        let target = format!("{peer}/walletsign/{}/init", self.sid);
        self.client
            .query(&target, &body, Duration::from_secs(15))
            .map_err(|e| Error::Env(format!("reshare: wdrone init failed: {e}")))?;
        Ok(())
    }

    /// Joiner mode (Go `apiInitiateKeygen`): the peer's Spot id is already known
    /// (from the committee) and the session's handler armed for every peer, so
    /// just fire the InitPayload at `<peer>/walletsign/<sid>/init` (send-to, not
    /// a query — the peer answers with TSS round frames, not an init reply).
    fn start_joiner(self: &Arc<Self>, info: &Value) -> Result<()> {
        let peer = self.peer.lock().unwrap().clone();
        let body = serde_json::to_vec(info).map_err(|e| Error::Env(e.to_string()))?;
        let target = format!("{peer}/walletsign/{}/init", self.sid);
        let me = self.party_id.id.clone();
        let sender = format!("/{}/{}", self.sid, me);
        self.client
            .send_to_with_from(&target, &body, &sender, Duration::from_secs(30))
            .map_err(|e| Error::Env(format!("initiateKeygen: send init to {peer}: {e}")))?;
        Ok(())
    }

    /// Forward an outbound tss message to the wdrone (Go `spotPeer.Send`). The
    /// sender uses the relative `/<sid>/<party>` form so the relay prepends this
    /// client's authenticated id → Go-identical `k.<self>/<sid>/<party>`.
    fn send(&self, msg: &JsonMessage) -> BrokerResult {
        let body = serde_json::to_vec(msg).map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
        let peer = self.peer.lock().unwrap().clone();
        let base = format!("{peer}/walletsign/{}", self.sid);
        let target = if msg.to.is_some() { format!("{base}/single") } else { format!("{base}/broadcast") };
        let from_id = msg.from.as_ref().map(|f| f.id.clone()).unwrap_or_default();
        let sender = format!("/{}/{}", self.sid, from_id);
        let _ = self.self_spot_id; // sender is relative on purpose (see doc above)
        self.client
            .send_to_with_from(&target, &body, &sender, Duration::from_secs(20))
            .map_err(|e| Box::new(std::io::Error::other(e.to_string())) as Box<dyn std::error::Error + Send + Sync>)?;
        Ok(())
    }
}

impl RemoteParty for WdronePeer {
    fn send(&self, msg: &JsonMessage) -> BrokerResult {
        WdronePeer::send(self, msg)
    }
}

/// selectPeer: fetch the fleet's Spot ids, ping each, return the first that
/// answers within the deadline (Go `selectPeer`).
fn select_peer(base: &str, client_id: Option<&str>, client: &spotlib::Client) -> Result<String> {
    let ids = crate::walletsign::fetch_peer_spot_ids(base, client_id)?;
    for k in &ids {
        let ping = vec![0u8; 32];
        if client.query(&format!("{k}/ping"), &ping, Duration::from_secs(10)).is_ok() {
            return Ok(k.clone());
        }
    }
    Err(Error::Env("reshare: no wdrone peer answered ping".into()))
}

// ── Reshare rounds deadline + remote-reported failures (Go reshare.go) ───────

/// Bounds the interactive TSS reshare rounds (remote peer init + message
/// exchange). The rounds themselves complete in seconds, but the window must
/// also cover the remote-peer init worst case (`maxInitAttempts=3 × (15s
/// selectPeer + 15s init query) ≈ 90s`) plus ~30s of rounds headroom. Without
/// a bound, a remote party that goes silent after init hangs the ceremony
/// forever (Go `reshareRoundsTimeout`).
pub const RESHARE_ROUNDS_TIMEOUT: Duration = Duration::from_secs(RESHARE_ROUNDS_TIMEOUT_SECS);

/// Bounds a [`RoundsGuard`]-wrapped reshare and turns the terminal condition
/// into a descriptive, actionable error (Go `reshareRoundsContext`). Because
/// the Rust reshare runs its parties on threads (not ctx-aware goroutines), the
/// guard carries the deadline plus a slot for a remote-reported failure reason;
/// the collection loop consults both.
pub struct RoundsGuard {
    /// When the interactive rounds must be abandoned.
    deadline: Instant,
    /// Set once by the [`Hub`] `on_error` hook when a `walletsign:error` frame
    /// arrives (Go: the remote's reason becomes the ctx cancel cause).
    fail_reason: Arc<Mutex<Option<String>>>,
    /// The host/caller aborted (Go `parent.Err() != nil`): errors pass through
    /// untouched. No parent ctx exists in this synchronous port, so this is only
    /// set in tests to exercise the passthrough branch.
    caller_canceled: bool,
}

impl RoundsGuard {
    /// A fresh guard whose deadline starts now (Go derives the bounded ctx).
    pub fn new() -> RoundsGuard {
        RoundsGuard {
            deadline: Instant::now() + RESHARE_ROUNDS_TIMEOUT,
            fail_reason: Arc::new(Mutex::new(None)),
            caller_canceled: false,
        }
    }

    /// Builder for the caller-cancelled variant (test parity with Go's
    /// "caller cancel passes through untouched").
    pub fn with_caller_canceled(mut self) -> RoundsGuard {
        self.caller_canceled = true;
        self
    }

    /// The [`Hub`] `on_error` hook: records the remote's reason once (Go
    /// `fail(reason)` cancelling the ctx with the reason as cause).
    pub fn on_error_hook(&self) -> Box<dyn Fn(String) + Send + Sync> {
        let slot = self.fail_reason.clone();
        Box::new(move |reason| {
            let mut g = slot.lock().unwrap();
            if g.is_none() {
                *g = Some(reason);
            }
        })
    }

    /// The remote-reported failure reason, if any arrived.
    pub fn remote_failure(&self) -> Option<String> {
        self.fail_reason.lock().unwrap().clone()
    }

    /// Whether the rounds deadline has elapsed.
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Turn the rounds' terminal condition into a descriptive error, mirroring
    /// Go `reshareRoundsContext`'s wrap. Priorities: caller cancel → passthrough;
    /// remote-reported reason → surface it; our deadline → "stopped responding";
    /// otherwise the party error is returned unchanged.
    pub fn wrap(&self, err_msg: String, hit_deadline: bool) -> Error {
        self.wrap_at(err_msg, hit_deadline, None)
    }

    /// [`RoundsGuard::wrap`], saying how far the rounds got when they stalled.
    pub fn wrap_at(&self, err_msg: String, hit_deadline: bool, progress: Option<&RoundsProgress>) -> Error {
        // Caller-initiated cancel: pass the error through untouched.
        if self.caller_canceled {
            return Error::Env(err_msg);
        }
        rounds_error(self.remote_failure(), hit_deadline, progress, err_msg)
    }
}

impl Default for RoundsGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Collect one result per reshare party over `rx`, bounded by `guard`'s deadline
/// and interrupted fast by a remote-reported failure. New-committee parties
/// occupy indices `0..new_sorted.len()`; only their (non-`None`) shares are
/// returned, keyed by `PartyId.id` (Go: `wg.Wait()` + the `wrapRoundsErr` gate).
fn collect_reshared<K>(
    guard: &RoundsGuard,
    hub: &Hub,
    new_sorted: &[PartyId],
    rx: mpsc::Receiver<(usize, std::result::Result<Option<K>, String>)>,
    total: usize,
) -> Result<HashMap<String, K>> {
    let mut new_shares: HashMap<String, K> = HashMap::new();
    let mut got = 0usize;
    while got < total {
        // A wdrone reported a terminal failure: abort now with its reason.
        if guard.remote_failure().is_some() {
            return Err(guard.wrap(String::new(), false));
        }
        if guard.expired() {
            let progress = hub.progress(got, total);
            return Err(guard.wrap_at("rounds deadline exceeded".into(), true, Some(&progress)));
        }
        // Poll in short slices so a mid-flight remote failure / the deadline is
        // observed promptly even while a party thread is still running.
        let remaining = guard.deadline.saturating_duration_since(Instant::now());
        let poll = remaining.min(Duration::from_millis(250));
        match rx.recv_timeout(poll) {
            Ok((i, res)) => {
                got += 1;
                match res {
                    Ok(share) => {
                        if i < new_sorted.len() {
                            if let Some(k) = share {
                                new_shares.insert(new_sorted[i].id.clone(), k);
                            }
                        }
                    }
                    // A party failed: wrap prefers a remote reason if one landed.
                    Err(e) => return Err(guard.wrap(format!("reshare failed: {e}"), false)),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(new_shares)
}

// ── Tenacious RemoteKey share upload (Go restretry.go restDoRetryCritical) ───

const CRITICAL_RETRY_BUDGET: Duration = Duration::from_secs(300);
const CRITICAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);
const CRITICAL_RETRY_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// A classified upload failure, mirroring the shapes Go's
/// `isRetryableCriticalError` distinguishes on a `rest.Error`.
#[derive(Debug, Clone, PartialEq)]
pub enum UploadError {
    /// A rest-level HTTP error carrying a status code (Go `rest.Error` with a
    /// non-nil `Response`).
    Rest(u16),
    /// A rest-level error with no HTTP response attached (Go `rest.Error{}` /
    /// `Response == nil`): the transport failed, retry.
    RestNoResponse,
    /// A transport-level failure — http2 header timeout, connection reset, … —
    /// (not a `rest.Error`): the request may already have landed, retry.
    Transport(String),
}

/// Retry 5xx AND anything that is not a definitive rest-level 4xx: a non-rest
/// (transport) error means we cannot know whether the server processed the
/// request, and abandoning a share upload can desync server-side state (Go
/// `isRetryableCriticalError`). `None` (no error) is not retryable.
pub fn is_retryable_critical_error(err: Option<&UploadError>) -> bool {
    match err {
        None => false,
        Some(UploadError::Rest(code)) => *code >= 500,
        Some(UploadError::RestNoResponse) => true,
        Some(UploadError::Transport(_)) => true,
    }
}

/// Recover a classification from the REST layer's stringly-typed error. The
/// `rest` module collapses HTTP status into the error message; when a
/// `status code <N>` is present we treat it as a rest-level HTTP error,
/// otherwise as a transport failure (Go's default for a non-`rest.Error`).
pub fn classify_upload_error(err: &Error) -> UploadError {
    let s = err.to_string();
    match parse_status_code(&s) {
        Some(code) => UploadError::Rest(code),
        None => UploadError::Transport(s),
    }
}

/// Extract an HTTP status code from a REST error string (`… status code 404 …`).
fn parse_status_code(s: &str) -> Option<u16> {
    let idx = s.find("status code ")?;
    let rest = &s[idx + "status code ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Keep attempting `Crypto/WalletSign:setGeneratedKey` (via [`crate::rest::
/// do_post`]) until it succeeds, hits a deterministic 4xx, or
/// [`CRITICAL_RETRY_BUDGET`] elapses — retrying 5xx and transport failures with
/// exponential backoff (Go `restDoRetryCritical`). Used for the one reshare step
/// whose abandonment can desync the server-side RemoteKey share.
pub fn rest_do_retry_critical(base: &str, path: &str, params: &Value, client_id: Option<&str>) -> Result<Value> {
    let deadline = Instant::now() + CRITICAL_RETRY_BUDGET;
    let mut backoff = CRITICAL_RETRY_BACKOFF;
    loop {
        match crate::rest::do_post(base, path, params, client_id) {
            Ok(v) => return Ok(v),
            Err(e) => {
                let ue = classify_upload_error(&e);
                if !is_retryable_critical_error(Some(&ue)) {
                    return Err(e);
                }
                if Instant::now() >= deadline {
                    return Err(e);
                }
                std::thread::sleep(backoff);
                if backoff < CRITICAL_RETRY_BACKOFF_MAX {
                    backoff = (backoff * 2).min(CRITICAL_RETRY_BACKOFF_MAX);
                }
            }
        }
    }
}

/// Resolve the committees, wire the hub (local new + local non-RemoteKey old),
/// and run the `walletsign/<remotekey>/init` handshake for each old RemoteKey
/// (Go `startReshareRemotes`). Protocol-agnostic — the caller then spawns the
/// FROST/DKLs resharing parties over the plan's hub. The returned peers must
/// stay alive for the ceremony: their handlers feed the hub.
fn setup_ceremony(
    env: &Arc<Env>,
    wallet: &crate::models::wallet::Wallet,
    old_keys: &[KeyDescription],
    new_keys: &[KeyDescription],
    threshold: usize,
    curve: &str,
    protocol: &str,
    on_error: Box<dyn Fn(String) + Send + Sync>,
) -> Result<(ResharePlan, Vec<Arc<WdronePeer>>)> {
    let plan = ResharePlan::new(wallet, old_keys, new_keys)?;
    // Wire the terminal-failure handler before any remote starts, so a
    // `walletsign:error` frame during init or rounds fails fast (Go sets
    // `hub.onError = failRounds` before `startReshareRemotes`).
    plan.hub.set_on_error(on_error);

    let base = crate::rest::DEFAULT_HOST;
    let client_id = env
        .config_get("walletinfo:clientId")
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty());
    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    for _ in 0..60 {
        if client.connection_count().1 > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let self_spot_id = client.target_id();

    let mut remotes: Vec<Arc<WdronePeer>> = Vec::new();
    for r in &plan.remotes {
        let rp = Arc::new(WdronePeer {
            hub: Arc::downgrade(&plan.hub),
            party_id: r.party.clone(),
            client: client.clone(),
            // reshare uses the FULL RemoteKey string as the walletsign sid.
            sid: r.sid.clone(),
            self_spot_id: self_spot_id.clone(),
            peer: Mutex::new(String::new()),
        });
        plan.hub.add_remote(&r.party, rp.clone());
        // Descriptive spot-offline error (Go `waitOnlineSpot` wrap at the
        // remote-init sites): a bare timeout here is indistinguishable from a
        // ceremony failure, so name the real cause.
        if client.connection_count().1 == 0 {
            return Err(Error::Env(
                "spot network unavailable (could not reach the relay mesh to contact the remote 2FA participant): spot client is not online"
                    .into(),
            ));
        }
        rp.start(base, client_id.as_deref(), &plan.init_info(&r.party, threshold, curve, protocol))?;
        remotes.push(rp);
    }

    Ok((plan, remotes))
}

/// FROST reshare of an ed25519 wallet whose committee includes a RemoteKey held
/// by the wdrone fleet (Go `Wallet.ReshareFrost`). Rotates the shares to
/// `new_keys`, preserving the group pubkey.
pub fn reshare_frost(
    env: &Arc<Env>,
    wallet_id: &str,
    old_keys: &[KeyDescription],
    new_keys: &[KeyDescription],
) -> Result<()> {
    let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("wallet not found".into()))?;
    let threshold = check_reshare(&wallet, "ed25519", "frost", old_keys, new_keys)?;

    // Bound the interactive rounds so a silent remote party errors out instead
    // of hanging the ceremony forever (Go `reshareRoundsContext`). The guard's
    // deadline covers the remote-peer init inside setup_ceremony too.
    let guard = RoundsGuard::new();
    let (cx, _remotes) = setup_ceremony(env, &wallet, old_keys, new_keys, threshold, "ed25519", "frost", guard.on_error_hook())?;

    // Spawn resharing parties: new committee (input None) + local old committee
    // (input = decrypted old share). Each runs on its own thread and reports its
    // result over `tx`; new-committee parties occupy indices 0..new_sorted.len().
    let (tx, rx) = mpsc::channel::<(usize, std::result::Result<Option<FrostKey>, String>)>();
    let mut idx = 0usize;
    for p in &cx.new_sorted {
        let broker = cx.hub.local_broker(&p.id).unwrap();
        let params = ReSharingParameters::new(cx.old_sorted.clone(), cx.new_sorted.clone(), threshold, threshold, p.clone(), broker as Arc<dyn MessageBroker + Send + Sync>);
        let tx = tx.clone();
        let i = idx;
        idx += 1;
        std::thread::spawn(move || {
            let r = Resharing::new(params, None).map_err(|e| format!("{e:?}")).and_then(|r| r.wait().map_err(|e| format!("{e:?}")));
            let _ = tx.send((i, r));
        });
    }
    for kd in old_keys {
        let wk = wallet.keys.iter().find(|k| k.id == kd.id).unwrap();
        if wk.kind == "RemoteKey" {
            continue;
        }
        let sp = cx.old_sorted.iter().find(|s| s.id == wk.id).unwrap().clone();
        let key = FrostKey::from_json(&open_local_share(wk, &kd.key)?).map_err(|e| Error::Env(format!("load old frost share: {e:?}")))?;
        let broker = cx.hub.local_broker(&sp.id).unwrap();
        let params = ReSharingParameters::new(cx.old_sorted.clone(), cx.new_sorted.clone(), threshold, threshold, sp.clone(), broker as Arc<dyn MessageBroker + Send + Sync>);
        let tx = tx.clone();
        let i = idx;
        idx += 1;
        std::thread::spawn(move || {
            let r = Resharing::new(params, Some(key)).map_err(|e| format!("{e:?}")).and_then(|r| r.wait().map_err(|e| format!("{e:?}")));
            let _ = tx.send((i, r));
        });
    }
    let total = idx;
    drop(tx);

    let new_shares = collect_reshared(&guard, &cx.hub, &cx.new_sorted, rx, total)?;
    crate::models::wallet::persist_reshared_frost(env, &wallet, new_keys, &cx.new_wk_ids, &cx.new_parties, &new_shares)?;
    Ok(())
}

/// DKLs23 reshare of a secp256k1 wallet whose committee includes a RemoteKey
/// (Go `Wallet.ReshareDkls`). dkls23 requires exactly T+1 old signers, and every
/// party binds to the wallet's existing group pubkey (`old_ecdsa_pub`).
pub fn reshare_dkls(
    env: &Arc<Env>,
    wallet_id: &str,
    old_keys: &[KeyDescription],
    new_keys: &[KeyDescription],
) -> Result<()> {
    use tsslib::dklstss::{Key as DklsKey, ResharingParty};

    let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("wallet not found".into()))?;
    let threshold = check_reshare(&wallet, "secp256k1", "dkls23", old_keys, new_keys)?;

    let old_ecdsa_pub = crate::reshare_common::dkls_wallet_pub(&wallet)?;

    // Bound the interactive rounds — see RESHARE_ROUNDS_TIMEOUT (Go
    // `reshareRoundsContext`).
    let guard = RoundsGuard::new();
    let (cx, _remotes) = setup_ceremony(env, &wallet, old_keys, new_keys, threshold, "secp256k1", "dkls23", guard.on_error_hook())?;

    let (tx, rx) = mpsc::channel::<(usize, std::result::Result<Option<DklsKey>, String>)>();
    let mut idx = 0usize;
    for p in &cx.new_sorted {
        let broker = cx.hub.local_broker(&p.id).unwrap();
        let params = ReSharingParameters::new(cx.old_sorted.clone(), cx.new_sorted.clone(), threshold, threshold, p.clone(), broker as Arc<dyn MessageBroker + Send + Sync>);
        let pub_pt = old_ecdsa_pub.clone();
        let tx = tx.clone();
        let i = idx;
        idx += 1;
        std::thread::spawn(move || {
            let r = ResharingParty::new(params, pub_pt, None).map_err(|e| format!("{e:?}")).and_then(|r| r.wait().map_err(|e| format!("{e:?}")));
            let _ = tx.send((i, r));
        });
    }
    for kd in old_keys {
        let wk = wallet.keys.iter().find(|k| k.id == kd.id).unwrap();
        if wk.kind == "RemoteKey" {
            continue;
        }
        let sp = cx.old_sorted.iter().find(|s| s.id == wk.id).unwrap().clone();
        let key = DklsKey::from_json(&open_local_share(wk, &kd.key)?).map_err(|e| Error::Env(format!("load old dkls share: {e:?}")))?;
        let broker = cx.hub.local_broker(&sp.id).unwrap();
        let params = ReSharingParameters::new(cx.old_sorted.clone(), cx.new_sorted.clone(), threshold, threshold, sp.clone(), broker as Arc<dyn MessageBroker + Send + Sync>);
        let pub_pt = old_ecdsa_pub.clone();
        let tx = tx.clone();
        let i = idx;
        idx += 1;
        std::thread::spawn(move || {
            let r = ResharingParty::new(params, pub_pt, Some(key)).map_err(|e| format!("{e:?}")).and_then(|r| r.wait().map_err(|e| format!("{e:?}")));
            let _ = tx.send((i, r));
        });
    }
    let total = idx;
    drop(tx);

    let new_shares = collect_reshared(&guard, &cx.hub, &cx.new_sorted, rx, total)?;
    crate::models::wallet::persist_reshared_dkls(env, &wallet, new_keys, &cx.new_wk_ids, &cx.new_parties, &new_shares)?;
    Ok(())
}

// ── ClawdWallet Stage-1 multi-device keygen (Wallet:initiateKeygen) ──────────
//
// Port of wltwallet/join.go. The mobile is the keygen LEADER: it builds the
// canonical committee from the caller-supplied `peers`, sends the InitPayload to
// every other peer over the walletsign transport, runs its own FROST keygen
// party against the shared hub, and uploads its resulting share to the wdrone as
// a RemoteKey. ed25519/FROST only (Stage 1). The other parties (agent + wdrone)
// must be online and running their joiner parties — that half of the committee
// lives on other devices / the backend, so the full ceremony is exercised in the
// field, not in this repo's tests; the transport it rides on is proven by the
// reshare + walletsign-routing tests.

/// `Wallet:initiateKeygen` — the leader-side FROST keygen ceremony. Returns
/// `(wallet_id, solana_address, pubkey_b64url)`.
pub fn initiate_keygen(
    env: &Arc<Env>,
    remote_key: &str,
    peers: &[JoinPeer],
    name: &str,
    curve: &str,
    me_moniker: &str,
) -> Result<(String, String, String)> {
    if remote_key.is_empty() {
        return Err(Error::Env("remote_key is required".into()));
    }
    let curve = if curve.is_empty() { "ed25519" } else { curve };
    if curve != "ed25519" {
        return Err(Error::Env(format!("initiateKeygen: curve {curve:?} not supported in Stage 1 (ed25519 only)")));
    }

    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    for _ in 0..60 {
        if client.connection_count().1 > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let me_spot = client.target_id();
    let self_spot_id = me_spot.clone();

    let (sorted, by_moniker, me_idx) = build_party_ids(peers, &me_spot, me_moniker)?;
    let sid = sid_from_remote_key(remote_key).to_string();
    let me = sorted[me_idx].clone();

    let hub = Hub::new();
    let me_broker = hub.add_local(&me);

    // A remote peer per non-self committee member; arm handlers + send init.
    let mut remotes: Vec<Arc<WdronePeer>> = Vec::new();
    for (i, id) in sorted.iter().enumerate() {
        if i == me_idx {
            continue;
        }
        let p = by_moniker.get(&id.moniker).ok_or_else(|| Error::Env(format!("initiateKeygen: peer {} missing", id.moniker)))?;
        if p.spot_id.is_empty() {
            return Err(Error::Env(format!("initiateKeygen: peer {} missing spot_id", id.moniker)));
        }
        let rp = Arc::new(WdronePeer {
            hub: Arc::downgrade(&hub),
            party_id: id.clone(),
            client: client.clone(),
            sid: sid.clone(),
            self_spot_id: self_spot_id.clone(),
            peer: Mutex::new(p.spot_id.clone()),
        });
        hub.add_remote(id, rp.clone());
        remotes.push(rp);
    }
    // Canonical InitPayload sent to every non-self peer (verbatim peer list).
    let peers_json_val = Value::Array(
        peers
            .iter()
            .map(|p| json!({ "id": p.spot_id, "moniker": p.moniker, "key": p.key }))
            .collect(),
    );
    let info = json!({
        "sid": sid,
        "type": "keygen",
        "curve": "ed25519",
        "protocol": "frost",
        "threshold": 1,
        "wire": crate::reshare_common::TSS_WIRE,
        "peers": peers_json_val,
    });
    let deadline = Instant::now() + Duration::from_secs(CEREMONY_TIMEOUT_SECS);
    arm_handler(&client, &sid, Arc::downgrade(&hub), &remotes);
    for rp in &remotes {
        rp.start_joiner(&info)?;
    }

    // Run the mobile's FROST keygen party over the shared hub.
    let params = Parameters::new(sorted.clone(), &me, 1, me_broker as Arc<dyn MessageBroker + Send + Sync>);
    let kg = Keygen::new(params).map_err(|e| Error::Env(format!("initiateKeygen: start keygen: {e:?}")))?;
    let key = wait_until("initiateKeygen: keygen", deadline, || kg.try_result())?;

    use base64::Engine;
    let pk = crate::tss::frost_group_pubkey(&key);
    let pubkey = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk);
    let solana_addr = bs58::encode(pk).into_string();

    // Persist the mobile's wallet: one RemoteKey share (uploaded to the wdrone).
    let wallet_id = crate::models::wallet::persist_agent_keygen(env, name, &pubkey, remote_key, &key)?;
    Ok((wallet_id, solana_addr, pubkey))
}

/// `Wallet:joinSign` — the mobile joins a FROST signing ceremony led by the
/// agent (Go `apiJoinSign`, joiner-only). Decrypts the wallet's local FROST
/// share, arms handlers for the committee peers, runs its signing party over the
/// shared hub, and returns the 64-byte Ed25519 signature. ed25519 only.
///
/// Note: the standard ClawdWallet mobile share is Type=RemoteKey (sealed to the
/// wdrone), which cannot be opened on-device — decrypt errors, matching Go's
/// opener (which has no RemoteKey arm). A locally-held FROST share (Plain /
/// Password / StoreKey) signs normally.
pub fn join_sign(
    env: &Arc<Env>,
    wallet_id: &str,
    remote_key: &str,
    peers: &[JoinPeer],
    curve: &str,
    digest: &[u8],
) -> Result<Vec<u8>> {
    if remote_key.is_empty() {
        return Err(Error::Env("remote_key is required".into()));
    }
    if digest.len() != 32 {
        return Err(Error::Env(format!("joinSign: digest must be 32 bytes, got {}", digest.len())));
    }
    let curve = if curve.is_empty() { "ed25519" } else { curve };
    if curve != "ed25519" {
        return Err(Error::Env(format!("joinSign: curve {curve:?} not supported in Stage 1 (ed25519 only)")));
    }
    let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("joinSign: wallet not found".into()))?;
    if wallet.curve != "ed25519" {
        return Err(Error::Env(format!("joinSign: wallet curve is {:?}, expected ed25519", wallet.curve)));
    }

    // Locate the local signing share: the RemoteKey-typed key matching the
    // session (else the first RemoteKey), same as Go.
    let local_key = wallet
        .keys
        .iter()
        .find(|k| k.kind == "RemoteKey" && k.key == remote_key)
        .or_else(|| wallet.keys.iter().find(|k| k.kind == "RemoteKey"))
        .ok_or_else(|| Error::Env("joinSign: no RemoteKey share on wallet".into()))?;
    if local_key.kind == "RemoteKey" {
        // Matches Go: the mobile's own share is wdrone-sealed and cannot be
        // opened locally (the opener has no RemoteKey arm).
        return Err(Error::Env("joinSign: RemoteKey share cannot be opened on-device".into()));
    }
    let share_json = open_local_share(local_key, "")?;
    let key = FrostKey::from_json(&share_json).map_err(|e| Error::Env(format!("joinSign: load frost share: {e:?}")))?;

    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    for _ in 0..60 {
        if client.connection_count().1 > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let me_spot = client.target_id();
    let self_spot_id = me_spot.clone();
    let (sorted, by_moniker, me_idx) = build_party_ids(peers, &me_spot, "")?;
    let sid = sid_from_remote_key(remote_key).to_string();
    let me = sorted[me_idx].clone();

    let hub = Hub::new();
    let me_broker = hub.add_local(&me);
    // Joiner mode: arm the handler for the peers (the agent leads, so no init send).
    let deadline = Instant::now() + Duration::from_secs(CEREMONY_TIMEOUT_SECS);
    let mut remotes: Vec<Arc<WdronePeer>> = Vec::new();
    for (i, id) in sorted.iter().enumerate() {
        if i == me_idx {
            continue;
        }
        let p = by_moniker.get(&id.moniker).ok_or_else(|| Error::Env(format!("joinSign: peer {} missing", id.moniker)))?;
        let rp = Arc::new(WdronePeer {
            hub: Arc::downgrade(&hub),
            party_id: id.clone(),
            client: client.clone(),
            sid: sid.clone(),
            self_spot_id: self_spot_id.clone(),
            peer: Mutex::new(p.spot_id.clone()),
        });
        hub.add_remote(id, rp.clone());
        remotes.push(rp);
    }
    arm_handler(&client, &sid, Arc::downgrade(&hub), &remotes);

    let params = Parameters::new(sorted.clone(), &me, wallet.threshold.max(0) as usize, me_broker as Arc<dyn MessageBroker + Send + Sync>);
    let signing = key
        .new_signing(digest.to_vec(), params)
        .map_err(|e| Error::Env(format!("joinSign: start signing: {e:?}")))?;
    let sig = wait_until("joinSign: signing", deadline, || signing.try_result())?;
    if sig.signature.len() != 64 {
        return Err(Error::Env(format!("joinSign: expected 64-byte signature, got {}", sig.signature.len())));
    }
    Ok(sig.signature)
}

/// Audit KC-02: frames arriving from the network must not be able to pose as
/// an in-process party.
#[cfg(test)]
#[allow(deprecated)] // `JsonMessage`, as in the rest of this module
mod inbound_sender_tests {
    use super::*;
    use crate::reshare_common::check_inbound_sender;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tsslib::tss::MessageReceiver;

    struct Counter(AtomicUsize);
    impl MessageReceiver for Counter {
        fn receive(&self, _msg: &JsonMessage) -> BrokerResult {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn party(id: &str) -> PartyId {
        PartyId::new(id.to_string(), id.to_string(), id.as_bytes().to_vec())
    }

    fn frame(from: Option<&str>, to: Option<&str>) -> JsonMessage {
        let v = json!({
            "type": "round1",
            "from": from.map(|f| serde_json::to_value(party(f)).unwrap()),
            "to": to.map(|t| serde_json::to_value(party(t)).unwrap()),
            "data": {},
        });
        serde_json::from_value(v).unwrap()
    }

    /// A hub with two local parties, each with a counting `round1` handler.
    fn hub_ab() -> (Arc<Hub>, Arc<Counter>, Arc<Counter>) {
        let hub = Hub::new();
        let (ca, cb) = (Arc::new(Counter(AtomicUsize::new(0))), Arc::new(Counter(AtomicUsize::new(0))));
        hub.add_local(&party("a")).connect("round1", ca.clone());
        hub.add_local(&party("b")).connect("round1", cb.clone());
        (hub, ca, cb)
    }

    #[test]
    fn inbound_frame_from_a_local_party_is_refused_without_recursing() {
        let (hub, ca, cb) = hub_ab();
        // from == to == a local party: used to bounce between LocalBroker::
        // receive and Hub::dispatch until the stack overflowed.
        assert!(hub.deliver(&frame(Some("a"), Some("a"))).is_err());
        // One local party impersonated towards another, directly and by broadcast.
        assert!(hub.deliver(&frame(Some("a"), Some("b"))).is_err());
        assert!(hub.deliver(&frame(Some("a"), None)).is_err());
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 0));
    }

    #[test]
    fn inbound_frame_from_an_unknown_or_missing_sender_is_refused() {
        let (hub, ca, cb) = hub_ab();
        assert!(hub.deliver(&frame(Some("stranger"), Some("a"))).is_err());
        assert!(hub.deliver(&frame(Some("stranger"), None)).is_err());
        assert!(hub.deliver(&frame(None, Some("a"))).is_err());
        assert!(hub.deliver(&frame(None, None)).is_err());
        assert!(hub.deliver(&frame(Some(""), Some("b"))).is_err());
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 0));
    }

    #[test]
    fn local_parties_still_talk_to_each_other_through_the_hub() {
        let (hub, ca, cb) = hub_ab();
        // Outbound from a (its own broker sees from == self and dispatches).
        let a = hub.local_broker("a").unwrap();
        a.receive(&frame(Some("a"), Some("b"))).unwrap();
        a.receive(&frame(Some("a"), None)).unwrap();
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 2));
    }

    #[test]
    fn only_a_registered_remote_party_passes_the_sender_check() {
        let local = |id: &str| id == "a" || id == "b";
        let remote = |id: &str| (id == "wdrone").then(|| party("wdrone"));
        assert!(check_inbound_sender(Some(&party("wdrone")), local, remote).is_ok());
        assert!(check_inbound_sender(Some(&party("a")), local, remote).is_err());
        assert!(check_inbound_sender(Some(&party("stranger")), local, remote).is_err());
        assert!(check_inbound_sender(Some(&party("")), local, remote).is_err());
        assert!(check_inbound_sender(None, local, remote).is_err());
        // An id registered on both sides is still treated as local.
        assert!(check_inbound_sender(Some(&party("a")), local, |id: &str| Some(party(id))).is_err());
    }

    /// A remote party's own id with another party's key: tsslib files a frame
    /// by `from.key`, so this would fill that party's slot.
    fn posing(id: &str, as_key_of: &str) -> PartyId {
        PartyId::new(id.to_string(), id.to_string(), as_key_of.as_bytes().to_vec())
    }

    #[test]
    fn a_remote_party_cannot_carry_another_partys_key() {
        let local = |id: &str| id == "a" || id == "b";
        let remote = |id: &str| (id == "wdrone").then(|| party("wdrone"));
        assert!(check_inbound_sender(Some(&posing("wdrone", "a")), local, remote).is_err());
        assert!(check_inbound_sender(Some(&posing("wdrone", "stranger")), local, remote).is_err());

        // Through the hub: the frame never reaches a local party's handler.
        let (hub, ca, cb) = hub_ab();
        struct Sink;
        impl RemoteParty for Sink {
            fn send(&self, _msg: &JsonMessage) -> BrokerResult {
                Ok(())
            }
        }
        hub.add_remote(&party("wdrone"), Arc::new(Sink));
        let forged = |to: Option<&str>| {
            let v = json!({
                "type": "round1",
                "from": serde_json::to_value(posing("wdrone", "a")).unwrap(),
                "to": to.map(|t| serde_json::to_value(party(t)).unwrap()),
                "data": {},
            });
            serde_json::from_value::<JsonMessage>(v).unwrap()
        };
        assert!(hub.deliver(&forged(Some("b"))).is_err());
        assert!(hub.deliver(&forged(None)).is_err());
        assert_eq!((ca.0.load(Ordering::SeqCst), cb.0.load(Ordering::SeqCst)), (0, 0));
        // The genuine wdrone frame still goes through.
        assert!(hub.deliver(&frame(Some("wdrone"), Some("b"))).is_ok());
        assert_eq!(cb.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_frame_for_a_party_the_spot_peer_does_not_play_is_dropped() {
        let (hub, _ca, cb) = hub_ab();
        struct Sink;
        impl RemoteParty for Sink {
            fn send(&self, _msg: &JsonMessage) -> BrokerResult {
                Ok(())
            }
        }
        hub.add_remote(&party("agent"), Arc::new(Sink));
        hub.add_remote(&party("wdrone"), Arc::new(Sink));
        let bytes = serde_json::to_vec(&frame(Some("wdrone"), Some("b"))).unwrap();
        // The agent's Spot peer speaking as the wdrone party.
        hub.deliver_inbound_bytes_from(&bytes, |id| id == "agent");
        assert_eq!(cb.0.load(Ordering::SeqCst), 0);
        hub.deliver_inbound_bytes_from(&bytes, |id| id == "wdrone");
        assert_eq!(cb.0.load(Ordering::SeqCst), 1);
    }

    fn spot_msg(flags: u64, sender: &str) -> spotlib::Message {
        spotlib::Message { message_id: [0; 16], flags, recipient: "k.me/sid/x".into(), sender: sender.into(), body: Vec::new() }
    }

    #[test]
    fn only_a_bottle_from_the_expected_spot_peer_is_taken() {
        use crate::reshare_common::spot_sender_is;
        use spotlib::spotproto::MSG_FLAG_NOT_BOTTLE;
        assert!(spot_sender_is(&spot_msg(0, "k.peer/sid/wdrone"), "k.peer"));
        assert!(spot_sender_is(&spot_msg(0, "k.peer"), "k.peer"));
        // Unverified (not a bottle), even from the right id.
        assert!(!spot_sender_is(&spot_msg(MSG_FLAG_NOT_BOTTLE, "k.peer/sid/wdrone"), "k.peer"));
        // Another peer, a prefix of the id, or no expected peer yet.
        assert!(!spot_sender_is(&spot_msg(0, "k.other/sid/wdrone"), "k.peer"));
        assert!(!spot_sender_is(&spot_msg(0, "k.peerX/sid/wdrone"), "k.peer"));
        assert!(!spot_sender_is(&spot_msg(0, "/sid/wdrone"), ""));
        assert!(!spot_sender_is(&spot_msg(0, "k.peer/sid"), ""));
    }
}

#[cfg(test)]
mod keygen_tests {
    use super::*;
    use base64::Engine;

    fn peer(moniker: &str, key: &[u8]) -> JoinPeer {
        JoinPeer {
            spot_id: format!("k.{moniker}"),
            moniker: moniker.into(),
            key: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
        }
    }

    #[test]
    fn sid_extraction() {
        assert_eq!(sid_from_remote_key("crws-abc:crwsv-xyz"), "crwsv-xyz");
        assert_eq!(sid_from_remote_key("crwsv-only"), "crwsv-only");
    }

    #[test]
    fn party_ids_sort_by_key_and_locate_me() {
        // Keys chosen so sort order differs from input order.
        let peers = vec![peer("mobile", &[3u8; 32]), peer("agent", &[1u8; 32]), peer("wdrone", &[2u8; 32])];
        // Locate by moniker.
        let (sorted, by_moniker, me_idx) = build_party_ids(&peers, "", "mobile").unwrap();
        assert_eq!(sorted.len(), 3);
        assert_eq!(sorted[me_idx].moniker, "mobile");
        // Sorted ascending by key bytes → agent(1), wdrone(2), mobile(3).
        assert_eq!(sorted.iter().map(|p| p.moniker.as_str()).collect::<Vec<_>>(), ["agent", "wdrone", "mobile"]);
        assert_eq!(by_moniker.len(), 3);
        // Locate by spot id when moniker hint is absent.
        let (_, _, idx2) = build_party_ids(&peers, "k.agent", "").unwrap();
        assert_eq!(idx2, 0);
        // Caller not in list → error.
        assert!(build_party_ids(&peers, "k.stranger", "nobody").is_err());
        // Too few peers → error.
        assert!(build_party_ids(&peers[..1], "", "mobile").is_err());
    }
}
