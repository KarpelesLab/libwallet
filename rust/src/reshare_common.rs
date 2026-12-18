//! Pure (transport-free) helpers shared by the native [`crate::reshare`]
//! ceremonies and the browser [`crate::reshare_wasm`] ones. These carry no
//! threads and no Spot client, so they compile on both targets — unlike
//! `reshare`, which is native-only (blocking threads + the sync Spot client).
//!
//! Ported from wltwallet/join.go (`joinPeer`, `sidFromRemoteKey`,
//! `buildPartyIDs`) plus the local-share opener shared with reshare.go.

use std::collections::HashMap;

use tsslib::tss::PartyId;

use crate::{Error, Result};

/// One committee member as described on the wire (Go `joinPeer`).
pub struct JoinPeer {
    pub spot_id: String,
    pub moniker: String,
    /// base64url(raw Ed25519 pubkey) — becomes the tss `PartyId.key`.
    pub key: String,
}

/// Extract the walletsign session id (`crwsv-*`) from a `<crws>:<crwsv>`
/// RemoteKey (Go `sidFromRemoteKey`). initiateKeygen/joinSign use the crwsv
/// suffix (unlike reshare, which uses the whole string).
pub fn sid_from_remote_key(rk: &str) -> &str {
    match rk.find(':') {
        Some(i) => &rk[i + 1..],
        None => rk,
    }
}

/// Build the sorted committee from the peer list + locate the local party (Go
/// `buildPartyIDs`). `PartyId.key` = base64url-decoded Ed25519 pubkey (all
/// parties must agree so SortedPartyIDs matches); id/moniker carry the moniker.
pub fn build_party_ids<'a>(
    peers: &'a [JoinPeer],
    me_spot: &str,
    me_moniker: &str,
) -> Result<(Vec<PartyId>, HashMap<String, &'a JoinPeer>, usize)> {
    use base64::Engine;
    if peers.len() < 2 {
        return Err(Error::Env(format!("initiateKeygen: need at least 2 peers, got {}", peers.len())));
    }
    let mut ids = Vec::with_capacity(peers.len());
    let mut by_moniker = HashMap::new();
    for p in peers {
        if p.moniker.is_empty() {
            return Err(Error::Env("initiateKeygen: peer with empty moniker".into()));
        }
        if by_moniker.insert(p.moniker.clone(), p).is_some() {
            return Err(Error::Env(format!("initiateKeygen: duplicate moniker {}", p.moniker)));
        }
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&p.key)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&p.key))
            .map_err(|_| Error::Env(format!("initiateKeygen: peer {} has an invalid base64 key", p.moniker)))?;
        if key.is_empty() {
            return Err(Error::Env(format!("initiateKeygen: peer {} has empty key bytes", p.moniker)));
        }
        ids.push(PartyId::new(p.moniker.clone(), p.moniker.clone(), key));
    }
    let sorted = PartyId::sort(ids, 0);
    let mut me_idx = None;
    if !me_moniker.is_empty() {
        me_idx = sorted.iter().position(|id| id.moniker == me_moniker);
    }
    if me_idx.is_none() && !me_spot.is_empty() {
        me_idx = sorted.iter().position(|id| by_moniker.get(&id.moniker).map(|p| p.spot_id.as_str()) == Some(me_spot));
    }
    let me_idx = me_idx.ok_or_else(|| Error::Env(format!("initiateKeygen: caller not in peer list (spot={me_spot} moniker={me_moniker})")))?;
    Ok((sorted, by_moniker, me_idx))
}

/// Gate for a TSS frame that arrived from OUTSIDE the process (the Spot
/// `walletsign` channel) before it is handed to an in-process party. The
/// claimed sender must be present and must be one of the ceremony's remote
/// parties, exactly as registered:
///
/// - a frame claiming a LOCAL party as its sender is refused — a local party's
///   messages never arrive from the network, the brokers treat "from == self"
///   as an outbound message (re-dispatching it, which a `from == to == local`
///   frame turns into unbounded recursion), and accepting it would let the
///   network speak as one in-process party to another;
/// - a frame from an id that is not a registered remote party, or with no
///   sender at all, has no place in the ceremony;
/// - a frame whose `from.key` is not the registered party's key is refused:
///   tsslib files a message under the party whose KEY matches `from` (and
///   keeps the first one per slot), so `{id: <remote>, key: <another
///   party's>}` would let a remote party fill another party's slot.
///
/// `is_local` answers for a tss `PartyId.id`; `remote` returns the registered
/// remote party for one. This checks the sender the frame CLAIMS; binding it
/// to the Spot peer that delivered it is the transport handler's job (see
/// [`spot_sender_is`]).
pub fn check_inbound_sender(
    from: Option<&PartyId>,
    is_local: impl Fn(&str) -> bool,
    remote: impl Fn(&str) -> Option<PartyId>,
) -> std::result::Result<(), String> {
    let from = match from {
        Some(f) if !f.id.is_empty() => f,
        _ => return Err("inbound tss frame has no sender".into()),
    };
    let id = from.id.as_str();
    if is_local(id) {
        return Err(format!("inbound tss frame claims local party {id} as its sender"));
    }
    let registered = match remote(id) {
        Some(p) => p,
        None => return Err(format!("inbound tss frame from unknown party {id}")),
    };
    if registered.cmp_key(from) != std::cmp::Ordering::Equal {
        return Err(format!("inbound tss frame from {id} carries another party's key"));
    }
    Ok(())
}

/// Whether a Spot message on a `walletsign` session really comes from the peer
/// `spot_id` (`k.<hash>`) the ceremony expects there. spotlib hands a handler
/// two kinds of message: a bottle, opened and checked to be signed by the
/// identity named in the first segment of `m.sender`, and a
/// `MSG_FLAG_NOT_BOTTLE` one, passed through with nothing verified. So a
/// not-bottle message is refused outright, and a bottle must name the
/// expected peer as its sender (`k.<hash>/<sid>/<party>`).
pub fn spot_sender_is(m: &spotlib::Message, spot_id: &str) -> bool {
    if m.flags & spotlib::spotproto::MSG_FLAG_NOT_BOTTLE != 0 {
        return false;
    }
    let want = spot_id.split('/').next().unwrap_or("");
    !want.is_empty() && m.sender.split('/').next() == Some(want)
}

/// Open a locally-held (Plain/Password/StoreKey) FROST share to its JSON.
#[allow(clippy::ptr_arg)]
pub fn open_local_share(wk: &crate::models::wallet::WalletKey, material: &str) -> Result<String> {
    let xid: xuid::Xuid = wk.id.parse().map_err(|e| Error::Env(format!("bad walletkey id: {e}")))?;
    let uuid = xid.uuid().as_bytes().to_vec();
    let json = if wk.kind == "Plain" {
        crate::keystore::open(&wk.data, []).map_err(|e| Error::Env(e.to_string()))?
    } else {
        let k = crate::models::wallet::resolve_unlock_key(&wk.kind, material, &uuid, &wk.key, &wk.data)?;
        crate::keystore::open(&wk.data, [k]).map_err(|e| Error::Env(e.to_string()))?
    };
    String::from_utf8(json).map_err(|e| Error::Env(e.to_string()))
}

// ── In-process ceremony router (shared by the native and browser reshare) ────

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use serde_json::{json, Value};
use tsslib::tss::{BrokerResult, Message as Message, MessageBroker, MessageReceiver};

use crate::sign::KeyDescription;

/// A TSS party living outside the process (a wdrone holding a RemoteKey
/// share): the hub hands it the frames addressed to it. The native reshare
/// sends them over the blocking Spot client; the browser queues them for its
/// async sender task.
pub trait RemoteParty: Send + Sync {
    fn send(&self, msg: &Message) -> BrokerResult;
}

/// Per-operation router: local (in-process) brokers + remote (Spot) wdrone
/// peers, keyed by tss `PartyId.id` (Go `tssHub`).
pub struct Hub {
    local: Mutex<HashMap<String, Arc<LocalBroker>>>,
    /// Each remote party as registered (its `PartyId`, whose key inbound
    /// frames must carry) and the transport reaching it.
    remote: Mutex<HashMap<String, (PartyId, Arc<dyn RemoteParty>)>>,
    /// Invoked (once) with the reason carried by a `walletsign:error` frame — a
    /// remote (wdrone) participant reporting a terminal ceremony failure (e.g.
    /// its resharing party failed to start on a stale share). Ceremony owners
    /// wire this so the ceremony fails fast with the remote's reason instead
    /// of waiting out the rounds deadline. Fleet versions that predate the
    /// frame simply never send it (Go `tssHub.onError`).
    on_error: Mutex<Option<Box<dyn Fn(String) + Send + Sync>>>,
    error_fired: AtomicBool,
    /// TSS frames accepted from remote parties — what tells a remote that
    /// never spoke apart from one that stalled mid-ceremony.
    inbound: AtomicUsize,
}

impl Hub {
    pub fn new() -> Arc<Hub> {
        Arc::new(Hub {
            local: Mutex::new(HashMap::new()),
            remote: Mutex::new(HashMap::new()),
            on_error: Mutex::new(None),
            error_fired: AtomicBool::new(false),
            inbound: AtomicUsize::new(0),
        })
    }

    /// Wire the terminal-failure handler (Go `hub.onError = failRounds`).
    pub fn set_on_error(&self, f: Box<dyn Fn(String) + Send + Sync>) {
        *self.on_error.lock().unwrap() = Some(f);
    }

    /// Deliver a remote-reported terminal error to the ceremony owner, once
    /// (Go `tssHub.fail` guarded by `errorOnce`).
    pub fn fail(&self, reason: String) {
        if self.error_fired.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(f) = self.on_error.lock().unwrap().as_ref() {
            f(reason);
        }
        // No handler wired: the reason is dropped (Go logs it). In this port
        // the handler is always installed before remotes start.
    }

    /// Register an in-process party and return its broker (Go `addLocal`).
    pub fn add_local(self: &Arc<Self>, id: &PartyId) -> Arc<LocalBroker> {
        let b = Arc::new(LocalBroker {
            hub: Arc::downgrade(self),
            self_id: id.id.clone(),
            handlers: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        });
        self.local.lock().unwrap().insert(id.id.clone(), b.clone());
        b
    }

    /// The broker of a registered in-process party.
    pub fn local_broker(&self, id: &str) -> Option<Arc<LocalBroker>> {
        self.local.lock().unwrap().get(id).cloned()
    }

    /// Register the remote party playing `id`.
    pub fn add_remote(&self, id: &PartyId, p: Arc<dyn RemoteParty>) {
        self.remote.lock().unwrap().insert(id.id.clone(), (id.clone(), p));
    }

    /// How many TSS frames remote parties have delivered so far.
    pub fn inbound_frames(&self) -> usize {
        self.inbound.load(Ordering::SeqCst)
    }

    /// The message types that arrived and that no local party has a round
    /// for. A broadcast also reaches parties that have no use for it (an
    /// old-only member gets the dealers' commitments), so a type counts only
    /// when no party at all listens for it — what a peer on another protocol
    /// revision sends.
    pub fn unclaimed_types(&self) -> Vec<String> {
        let brokers: Vec<Arc<LocalBroker>> = self.local.lock().unwrap().values().cloned().collect();
        let mut types: Vec<String> = Vec::new();
        for b in &brokers {
            for t in b.pending.lock().unwrap().keys() {
                if !types.contains(t) {
                    types.push(t.clone());
                }
            }
        }
        types.retain(|t| !brokers.iter().any(|b| b.handlers.lock().unwrap().contains_key(t)));
        types.sort();
        types
    }

    /// Where the rounds stand, for the error of a ceremony that stalled.
    pub fn progress(&self, local_done: usize, local_total: usize) -> RoundsProgress {
        RoundsProgress { remote_frames: self.inbound_frames(), local_done, local_total, unclaimed: self.unclaimed_types() }
    }

    /// Feed one serialized frame that arrived from a remote party's channel.
    /// The wdrone also emits a non-tss `{step,...}` diagnostic stream there;
    /// anything that isn't a well-formed tss message is ignored. A
    /// `walletsign:error` frame is a remote participant reporting a terminal
    /// failure: it goes to [`Hub::fail`] rather than to a party.
    ///
    /// This trusts the channel: whoever wrote `bytes` may speak for any
    /// remote party. A Spot transport uses [`Hub::deliver_inbound_bytes_from`].
    pub fn deliver_inbound_bytes(&self, bytes: &[u8]) {
        self.deliver_inbound_bytes_from(bytes, |_| true)
    }

    /// [`Hub::deliver_inbound_bytes`] for a frame from an authenticated peer
    /// (the caller has checked the Spot sender, see [`spot_sender_is`], before
    /// this — `walletsign:error` included) that plays only the remote parties
    /// `speaks_for` accepts: a frame naming any other party as its sender is
    /// dropped, so one remote peer cannot stand in for another.
    pub fn deliver_inbound_bytes_from(&self, bytes: &[u8], speaks_for: impl Fn(&str) -> bool) {
        let jm: Message = match serde_json::from_slice(bytes) {
            Ok(m) => m,
            Err(_) => return,
        };
        if jm.typ.is_empty() {
            return;
        }
        if jm.typ == "walletsign:error" {
            let reason = match &jm.data {
                tsslib::tss::Payload::Json(v) => v.as_str().unwrap_or("").to_string(),
                _ => String::new(),
            };
            self.fail(if reason.is_empty() { "remote participant reported an unspecified failure".to_string() } else { reason });
            return;
        }
        // A frame the hub refuses (no / local / unknown sender, unknown
        // target) is dropped, like any other stray traffic on the channel.
        if !jm.from.as_ref().is_some_and(|f| speaks_for(&f.id)) {
            return;
        }
        let _ = self.deliver(&jm);
    }

    /// Route an outbound message produced by a local party (Go `dispatch`).
    fn dispatch(&self, msg: &Message) -> BrokerResult {
        let from_id = msg.from.as_ref().map(|f| f.id.clone());
        if let Some(to) = msg.to.as_ref() {
            // Release the map lock BEFORE delivering: delivery re-enters the hub
            // (a party's round callback runs inline and may dispatch again), and
            // std Mutex is not reentrant — holding the guard here would deadlock.
            let lb = self.local.lock().unwrap().get(&to.id).cloned();
            if let Some(lb) = lb {
                return lb.receive(msg);
            }
            let rp = self.remote.lock().unwrap().get(&to.id).map(|(_, p)| p.clone());
            if let Some(rp) = rp {
                return rp.send(msg);
            }
            return Err(format!("tssHub: unknown target party {}", to.id).into());
        }
        // Broadcast: every party except the sender.
        let locals: Vec<Arc<LocalBroker>> = self
            .local
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| from_id.as_deref() != Some(id.as_str()))
            .map(|(_, b)| b.clone())
            .collect();
        let remotes: Vec<Arc<dyn RemoteParty>> = self
            .remote
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| from_id.as_deref() != Some(id.as_str()))
            .map(|(_, (_, p))| p.clone())
            .collect();
        let mut first_err: BrokerResult = Ok(());
        for lb in locals {
            if let Err(e) = lb.receive(msg) {
                if first_err.is_ok() {
                    first_err = Err(e);
                }
            }
        }
        for rp in remotes {
            if let Err(e) = rp.send(msg) {
                if first_err.is_ok() {
                    first_err = Err(e);
                }
            }
        }
        first_err
    }

    /// Route a message that arrived from outside the process (Go `deliver`):
    /// only local parties are candidates, and only a registered remote party
    /// may be the sender. The frame is untrusted network input: one claiming a
    /// local party as its sender would be taken for that party's own outbound
    /// message by [`LocalBroker::receive`] and re-dispatched (endlessly when it
    /// is also addressed to that party), or impersonate one local party to
    /// another — see [`check_inbound_sender`].
    pub fn deliver(&self, msg: &Message) -> BrokerResult {
        // Each guard is dropped at the end of its closure (before any receive).
        check_inbound_sender(
            msg.from.as_ref(),
            |id| self.local.lock().unwrap().contains_key(id),
            |id| self.remote.lock().unwrap().get(id).map(|(p, _)| p.clone()),
        )?;
        self.inbound.fetch_add(1, Ordering::SeqCst);
        let from_id = msg.from.as_ref().map(|f| f.id.clone());
        if let Some(to) = msg.to.as_ref() {
            let lb = self.local.lock().unwrap().get(&to.id).cloned(); // guard dropped before receive
            return match lb {
                Some(lb) => lb.receive(msg),
                None => Err(format!("tssHub: no local party {}", to.id).into()),
            };
        }
        let locals: Vec<Arc<LocalBroker>> = self
            .local
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| from_id.as_deref() != Some(id.as_str()))
            .map(|(_, b)| b.clone())
            .collect();
        let mut first_err: BrokerResult = Ok(());
        for lb in locals {
            if let Err(e) = lb.receive(msg) {
                if first_err.is_ok() {
                    first_err = Err(e);
                }
            }
        }
        first_err
    }
}

/// tss `MessageBroker` for one in-process party (Go `localBroker`). Outbound
/// (from == self) routes through the hub; inbound dispatches to a handler or
/// buffers until one connects.
pub struct LocalBroker {
    hub: Weak<Hub>,
    self_id: String,
    handlers: Mutex<HashMap<String, Arc<dyn MessageReceiver + Send + Sync>>>,
    pending: Mutex<HashMap<String, Vec<Message>>>,
}

impl MessageReceiver for LocalBroker {
    fn receive(&self, msg: &Message) -> BrokerResult {
        if msg.from.as_ref().map(|f| f.id.as_str()) == Some(self.self_id.as_str()) {
            return match self.hub.upgrade() {
                Some(hub) => hub.dispatch(msg),
                None => Ok(()),
            };
        }
        let handler = self.handlers.lock().unwrap().get(&msg.typ).cloned();
        match handler {
            Some(h) => h.receive(msg),
            None => {
                self.pending.lock().unwrap().entry(msg.typ.clone()).or_default().push(msg.clone());
                Ok(())
            }
        }
    }
}

impl MessageBroker for LocalBroker {
    fn connect(&self, typ: &str, dest: Arc<dyn MessageReceiver + Send + Sync>) {
        let queued = {
            let mut h = self.handlers.lock().unwrap();
            h.insert(typ.to_string(), dest.clone());
            self.pending.lock().unwrap().remove(typ).unwrap_or_default()
        };
        for m in queued {
            let _ = dest.receive(&m);
        }
    }
}

// ── Reshare committees ──────────────────────────────────────────────────────

/// Bounds the interactive TSS reshare rounds, in seconds (remote peer init +
/// message exchange). The rounds themselves complete in seconds, but the
/// window must also cover the remote-peer init worst case plus rounds
/// headroom. Without a bound, a remote party that goes silent after init hangs
/// the ceremony forever (Go `reshareRoundsTimeout`).
pub const RESHARE_ROUNDS_TIMEOUT_SECS: u64 = 120;

/// Bounds a whole multi-device keygen / signing ceremony (`initiateKeygen`,
/// `joinSign`), in seconds: a peer that goes silent fails the request instead
/// of holding it forever. One deadline from the start, not an idle timer — a
/// trickle of frames (junk included) must not keep a ceremony alive.
pub const CEREMONY_TIMEOUT_SECS: u64 = 120;

/// The revision of the FROST wires this build speaks, sent to the wdrone in
/// the `walletsign/<sid>/init` body (reshare, keygen) so it starts the
/// matching party.
///
/// 2 is tsslib ≥ 0.2.17: the FROST messages are `frost:ed25519:*:v2:*` (keygen
/// binds the round-1 transcript, signing hashes the group key into the binding
/// factors, reshare seals its sub-shares and exchanges view digests). It
/// follows tsslib's wire, not libwallet's version: raise it when a tsslib
/// upgrade changes those messages again, and not otherwise. A wdrone that is
/// told nothing runs both revisions. DKLs23 has a single wire (`dkls:sign2:*`
/// since the choice-bit padding fix); the field does not apply to it.
pub const TSS_WIRE: u32 = 2;

/// tss `PartyId` for a WalletKey id (party key = its UUID bytes), matching Go
/// `tss.NewPartyID(id, id, big.Int(UUID))`.
pub fn party_for(wk_id: &str) -> Result<PartyId> {
    let xid: xuid::Xuid = wk_id.parse().map_err(|e| Error::Env(format!("bad walletkey id {wk_id}: {e}")))?;
    let uuid = xid.uuid().as_bytes().to_vec();
    Ok(PartyId::new(wk_id.to_string(), wk_id.to_string(), uuid))
}

/// Serialize a sorted committee to the Go `tss.SortedPartyIDs` JSON shape.
fn peers_json(sorted: &[PartyId]) -> Value {
    Value::Array(sorted.iter().map(|p| serde_json::to_value(p).unwrap_or(Value::Null)).collect())
}

/// One old-committee member that lives on the wdrone fleet.
pub struct RemoteOld {
    /// Its party, as it appears in the sorted old committee.
    pub party: PartyId,
    /// The walletsign session id: the FULL RemoteKey string (`crws:crwsv`),
    /// from the descriptor, else the one stored on the wallet key.
    pub sid: String,
}

/// The resolved committees of a reshare, with its [`Hub`] holding a broker for
/// every in-process party (the whole new committee + the old members whose
/// share is opened locally).
pub struct ResharePlan {
    pub old_sorted: Vec<PartyId>,
    pub new_sorted: Vec<PartyId>,
    /// The new committee in `new_keys` order (`new_wk_ids[i]` ↔ `new_parties[i]`).
    pub new_parties: Vec<PartyId>,
    pub new_wk_ids: Vec<xuid::Xuid>,
    pub remotes: Vec<RemoteOld>,
    pub hub: Arc<Hub>,
}

impl ResharePlan {
    /// Resolve the old committee against the wallet's keys, mint the new
    /// committee's WalletKey ids, and register every in-process party on a new
    /// hub. No network: the caller starts the [`RemoteOld`] members.
    pub fn new(wallet: &crate::models::wallet::Wallet, old_keys: &[KeyDescription], new_keys: &[KeyDescription]) -> Result<ResharePlan> {
        let mut old_parties: Vec<PartyId> = Vec::with_capacity(old_keys.len());
        for kd in old_keys {
            let wk = wallet.keys.iter().find(|k| k.id == kd.id).ok_or_else(|| Error::Env(format!("old key {} not on wallet", kd.id)))?;
            let p = party_for(&wk.id)?;
            if old_parties.iter().any(|o| o.id == p.id) {
                return Err(Error::Env(format!("old key {} is listed twice", kd.id)));
            }
            old_parties.push(p);
        }
        let old_sorted = PartyId::sort(old_parties.clone(), 0);

        let new_wk_ids: Vec<xuid::Xuid> = (0..new_keys.len()).map(|_| xuid::Xuid::new("wkey")).collect();
        let new_parties: Vec<PartyId> = new_wk_ids.iter().map(|x| party_for(&x.to_string())).collect::<Result<_>>()?;
        let new_sorted = PartyId::sort(new_parties.clone(), 0);

        let hub = Hub::new();
        for p in &new_sorted {
            hub.add_local(p);
        }
        let mut remotes = Vec::new();
        for (kd, party) in old_keys.iter().zip(old_parties.iter()) {
            let wk = wallet.keys.iter().find(|k| k.id == kd.id).ok_or_else(|| Error::Env(format!("old key {} not on wallet", kd.id)))?;
            let sorted_party = old_sorted.iter().find(|s| s.id == party.id).ok_or_else(|| Error::Env("old party missing from its committee".into()))?;
            if wk.kind == "RemoteKey" {
                let sid = if kd.key.is_empty() { wk.key.clone() } else { kd.key.clone() };
                remotes.push(RemoteOld { party: sorted_party.clone(), sid });
            } else {
                hub.add_local(sorted_party);
            }
        }
        Ok(ResharePlan { old_sorted, new_sorted, new_parties, new_wk_ids, remotes, hub })
    }

    /// The `walletsign/<sid>/init` body telling the wdrone which party it
    /// plays and who the committees are.
    pub fn init_info(&self, party: &PartyId, threshold: usize, curve: &str, protocol: &str) -> Value {
        json!({
            "old_peers": peers_json(&self.old_sorted),
            "new_peers": peers_json(&self.new_sorted),
            "name": serde_json::to_value(party).unwrap_or(Value::Null),
            "old_partycount": self.old_sorted.len(),
            "new_partycount": self.new_sorted.len(),
            "old_threshold": threshold,
            "new_threshold": threshold,
            "curve": curve,
            "protocol": protocol,
            "wire": TSS_WIRE,
        })
    }
}

/// Where a reshare's interactive rounds stood when they were abandoned.
pub struct RoundsProgress {
    /// TSS frames received from the remote participant(s).
    pub remote_frames: usize,
    /// In-process parties that finished / that took part.
    pub local_done: usize,
    pub local_total: usize,
    /// Message types that arrived for a party with no round to take them.
    pub unclaimed: Vec<String>,
}

/// Turn the terminal condition of a reshare's rounds into a descriptive,
/// actionable error (Go `reshareRoundsContext`'s wrap). A remote-reported
/// reason wins; then our own deadline ("stopped responding", with how far the
/// rounds got); otherwise the party error is returned unchanged.
pub fn rounds_error(remote_reason: Option<String>, hit_deadline: bool, progress: Option<&RoundsProgress>, err_msg: String) -> Error {
    // On our own deadline the cause is the silence itself, not `err_msg`.
    if let Some(reason) = remote_reason {
        return Error::Env(format!("reshare failed — remote participant reported: {reason}; the wallet committee is unchanged"));
    }
    if hit_deadline {
        let detail = match progress {
            Some(p) if p.remote_frames == 0 => format!(
                " The remote participant accepted the ceremony but never sent a round message ({} of {} local parties finished).",
                p.local_done, p.local_total
            ),
            Some(p) => format!(
                " The remote participant sent {} round message(s), then went quiet ({} of {} local parties finished).",
                p.remote_frames, p.local_done, p.local_total
            ),
            None => String::new(),
        };
        let detail = match progress {
            Some(p) if !p.unclaimed.is_empty() => format!(
                "{detail} Messages arrived that no round of this ceremony takes ({}): the signing fleet and this libwallet most likely speak different TSS protocol versions.",
                p.unclaimed.join(", ")
            ),
            _ => detail,
        };
        return Error::Env(format!(
            "reshare TSS rounds timed out after {RESHARE_ROUNDS_TIMEOUT_SECS}s — a committee participant stopped responding mid-ceremony (for a RemoteKey this can indicate the server-side share is out of sync); the wallet committee is unchanged.{detail}"
        ));
    }
    Error::Env(err_msg)
}

/// What a reshare needs from a wallet before any party starts: the protocol
/// matches the curve and the committees have a workable size. Returns the
/// threshold.
pub fn check_reshare(wallet: &crate::models::wallet::Wallet, curve: &str, protocol: &str, old_keys: &[KeyDescription], new_keys: &[KeyDescription]) -> Result<usize> {
    if wallet.curve != curve || wallet.protocol != protocol {
        return Err(Error::Env(format!("this reshare requires a {curve}/{protocol} wallet")));
    }
    let threshold = wallet.threshold.max(0) as usize;
    if new_keys.is_empty() || threshold >= new_keys.len() {
        return Err(Error::Env("invalid new committee size/threshold".into()));
    }
    // dkls23 takes exactly T+1 old signers; FROST needs at least that many.
    if protocol == "dkls23" && old_keys.len() != threshold + 1 {
        return Err(Error::Env(format!("dkls23 reshare needs exactly T+1={} old signers, got {}", threshold + 1, old_keys.len())));
    }
    if old_keys.len() < threshold + 1 {
        return Err(Error::Env(format!("reshare needs at least T+1={} old signers, got {}", threshold + 1, old_keys.len())));
    }
    Ok(threshold)
}

// ── Single-threaded party driver ────────────────────────────────────────────

/// A started in-process resharing party: polled for its result (`Some` once it
/// finished — its new share for a new-committee member, `None` for an old-only
/// one — or failed).
type PartyPoll<K> = Box<dyn FnMut() -> Option<std::result::Result<Option<K>, String>>>;

/// The in-process parties of a reshare, driven without threads: tsslib's
/// rounds run inside `receive`, so feeding the hub advances them and
/// [`LocalParties::poll`] only collects what finished. This is what the browser
/// (one thread, no blocking) runs; the native reshare gives each party a thread
/// and blocks on it instead.
pub struct LocalParties<K> {
    /// `(new-committee PartyId.id, poll)`; the id is empty for old-only parties.
    pending: Vec<(String, PartyPoll<K>)>,
    shares: HashMap<String, K>,
    total: usize,
}

impl<K> LocalParties<K> {
    fn new() -> Self {
        LocalParties { pending: Vec::new(), shares: HashMap::new(), total: 0 }
    }

    fn push(&mut self, new_id: Option<&str>, poll: PartyPoll<K>) {
        self.pending.push((new_id.unwrap_or("").to_string(), poll));
        self.total += 1;
    }

    /// Parties that finished / that were started.
    pub fn progress(&self) -> (usize, usize) {
        (self.total - self.pending.len(), self.total)
    }

    /// Collect the parties that finished since the last call. `Ok(true)` once
    /// every party is done; `Err` with the first party failure.
    pub fn poll(&mut self) -> std::result::Result<bool, String> {
        let mut i = 0;
        while i < self.pending.len() {
            match (self.pending[i].1)() {
                None => i += 1,
                Some(Err(e)) => return Err(e),
                Some(Ok(share)) => {
                    let (id, _) = self.pending.swap_remove(i);
                    if let (false, Some(k)) = (id.is_empty(), share) {
                        self.shares.insert(id, k);
                    }
                }
            }
        }
        Ok(self.pending.is_empty())
    }

    /// The new committee's shares, keyed by `PartyId.id`.
    pub fn into_shares(self) -> HashMap<String, K> {
        self.shares
    }
}

/// The wallet key behind each old-committee member whose share is opened
/// in-process, with the descriptor that unlocks it.
fn local_old<'a>(
    wallet: &'a crate::models::wallet::Wallet,
    old_keys: &'a [KeyDescription],
) -> impl Iterator<Item = (&'a crate::models::wallet::WalletKey, &'a KeyDescription)> {
    old_keys.iter().filter_map(move |kd| wallet.keys.iter().find(|k| k.id == kd.id).filter(|wk| wk.kind != "RemoteKey").map(|wk| (wk, kd)))
}

fn reshare_params(plan: &ResharePlan, threshold: usize, party: &PartyId) -> Result<tsslib::tss::ReSharingParameters> {
    let broker = plan.hub.local_broker(&party.id).ok_or_else(|| Error::Env(format!("no broker for party {}", party.id)))?;
    Ok(tsslib::tss::ReSharingParameters::new(
        plan.old_sorted.clone(),
        plan.new_sorted.clone(),
        threshold,
        threshold,
        party.clone(),
        broker as Arc<dyn MessageBroker + Send + Sync>,
    ))
}

/// Start every in-process FROST resharing party of `plan` on this thread: the
/// new committee first (they only listen), then the old members that hold a
/// local share (their first round goes out as they start).
pub fn start_frost_parties(
    plan: &ResharePlan,
    wallet: &crate::models::wallet::Wallet,
    old_keys: &[KeyDescription],
    threshold: usize,
) -> Result<LocalParties<tsslib::frosttss::Key>> {
    use tsslib::frosttss::{Key, Resharing};
    // Open every local share before any party starts.
    let mut old: Vec<(PartyId, Key)> = Vec::new();
    for (wk, kd) in local_old(wallet, old_keys) {
        let sp = plan.old_sorted.iter().find(|s| s.id == wk.id).ok_or_else(|| Error::Env("old party missing from its committee".into()))?;
        let key = Key::from_json(&open_local_share(wk, &kd.key)?).map_err(|e| Error::Env(format!("load old frost share: {e:?}")))?;
        old.push((sp.clone(), key));
    }
    let mut parties = LocalParties::new();
    for p in &plan.new_sorted {
        let r = Resharing::new(reshare_params(plan, threshold, p)?, None).map_err(|e| Error::Env(format!("reshare failed: {e:?}")))?;
        parties.push(Some(&p.id), Box::new(move || r.try_result().map(|x| x.map_err(|e| format!("{e:?}")))));
    }
    for (sp, key) in old {
        let r = Resharing::new(reshare_params(plan, threshold, &sp)?, Some(key)).map_err(|e| Error::Env(format!("reshare failed: {e:?}")))?;
        parties.push(None, Box::new(move || r.try_result().map(|x| x.map_err(|e| format!("{e:?}")))));
    }
    Ok(parties)
}

/// DKLs23 twin of [`start_frost_parties`]. Every party binds to the wallet's
/// existing group pubkey.
pub fn start_dkls_parties(
    plan: &ResharePlan,
    wallet: &crate::models::wallet::Wallet,
    old_keys: &[KeyDescription],
    threshold: usize,
) -> Result<LocalParties<tsslib::dklstss::Key>> {
    use tsslib::dklstss::{Key, ResharingParty};
    let old_pub = dkls_wallet_pub(wallet)?;
    let mut old: Vec<(PartyId, Key)> = Vec::new();
    for (wk, kd) in local_old(wallet, old_keys) {
        let sp = plan.old_sorted.iter().find(|s| s.id == wk.id).ok_or_else(|| Error::Env("old party missing from its committee".into()))?;
        let key = Key::from_json(&open_local_share(wk, &kd.key)?).map_err(|e| Error::Env(format!("load old dkls share: {e:?}")))?;
        old.push((sp.clone(), key));
    }
    let mut parties = LocalParties::new();
    for p in &plan.new_sorted {
        let r = ResharingParty::new(reshare_params(plan, threshold, p)?, old_pub.clone(), None).map_err(|e| Error::Env(format!("reshare failed: {e:?}")))?;
        parties.push(Some(&p.id), Box::new(move || r.try_result().map(|x| x.map_err(|e| format!("{e:?}")))));
    }
    for (sp, key) in old {
        let r = ResharingParty::new(reshare_params(plan, threshold, &sp)?, old_pub.clone(), Some(key)).map_err(|e| Error::Env(format!("reshare failed: {e:?}")))?;
        parties.push(None, Box::new(move || r.try_result().map(|x| x.map_err(|e| format!("{e:?}")))));
    }
    Ok(parties)
}

/// The wallet's compressed group pubkey as the point every DKLs23 resharing
/// party binds to (Go `oldECDSAPub`).
pub fn dkls_wallet_pub(wallet: &crate::models::wallet::Wallet) -> Result<purecrypto::ec::secp256k1::ProjectivePoint> {
    let pk = crate::models::wallet::b64url_decode(&wallet.pubkey)?;
    Ok(purecrypto::ec::secp256k1::AffinePoint::from_sec1(&pk).map_err(|e| Error::Env(format!("bad wallet pubkey: {e:?}")))?.to_projective())
}

/// The single-threaded driver the browser runs, exercised natively against a
/// simulated wdrone: a second hub holding the RemoteKey party, joined to the
/// wallet's hub only by queues of serialized frames (as Spot would carry them).
#[cfg(test)]
mod driver_tests {
    use super::*;
    use std::collections::VecDeque;

    type Queue = Arc<Mutex<VecDeque<Vec<u8>>>>;

    /// A party on the far side of a queue.
    struct Wire(Queue);
    impl RemoteParty for Wire {
        fn send(&self, msg: &Message) -> BrokerResult {
            self.0.lock().unwrap().push_back(serde_json::to_vec(msg).unwrap());
            Ok(())
        }
    }

    fn keys(v: serde_json::Value) -> Vec<KeyDescription> {
        serde_json::from_value(v).unwrap()
    }

    /// Create a 3-Plain wallet, hand its third share to a simulated wdrone,
    /// and reshare from [first share, wdrone] to three new Plain shares.
    fn reshare_with_simulated_wdrone(curve: &str, protocol: &str) {
        let env = crate::Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let plain = keys(json!([{"Type": "Plain"}, {"Type": "Plain"}, {"Type": "Plain"}]));
        let created = crate::models::wallet::create(&env, "t", curve, &plain).unwrap();
        assert_eq!(created.protocol, protocol);

        // The wallet as the reshare sees it: its third key is a RemoteKey.
        let mut wallet = created.clone();
        let remote_share = open_local_share(&wallet.keys[2], "").unwrap();
        wallet.keys[2].kind = "RemoteKey".into();
        let old = keys(json!([
            {"Id": wallet.keys[0].id},
            {"Type": "RemoteKey", "Id": wallet.keys[2].id, "Key": "crws-x:crwsv-y"},
        ]));

        let threshold = check_reshare(&wallet, curve, protocol, &old, &plain).unwrap();
        let plan = ResharePlan::new(&wallet, &old, &plain).unwrap();
        assert_eq!(plan.remotes.len(), 1);
        assert_eq!(plan.remotes[0].sid, "crws-x:crwsv-y");
        let me = plan.remotes[0].party.clone();

        // The wdrone's side: its own hub, every other party across the wire.
        let (to_wdrone, to_wallet): (Queue, Queue) = Default::default();
        plan.hub.add_remote(&me, Arc::new(Wire(to_wdrone.clone())));
        let far = Hub::new();
        let far_broker = far.add_local(&me);
        for p in plan.old_sorted.iter().chain(&plan.new_sorted).filter(|p| p.id != me.id) {
            far.add_remote(p, Arc::new(Wire(to_wallet.clone())));
        }
        let params = tsslib::tss::ReSharingParameters::new(
            plan.old_sorted.clone(),
            plan.new_sorted.clone(),
            threshold,
            threshold,
            me.clone(),
            far_broker as Arc<dyn MessageBroker + Send + Sync>,
        );
        // Started on init, before the wallet's parties (kept alive to the end).
        let _wdrone: Box<dyn std::any::Any> = if protocol == "frost" {
            let key = tsslib::frosttss::Key::from_json(&remote_share).unwrap();
            Box::new(tsslib::frosttss::Resharing::new(params, Some(key)).unwrap())
        } else {
            let key = tsslib::dklstss::Key::from_json(&remote_share).unwrap();
            Box::new(tsslib::dklstss::ResharingParty::new(params, dkls_wallet_pub(&wallet).unwrap(), Some(key)).unwrap())
        };

        // Pump frames both ways, polling the wallet's parties after each batch.
        let pump = |q: &Queue, hub: &Hub| {
            let mut moved = 0;
            loop {
                let Some(frame) = q.lock().unwrap().pop_front() else { break };
                hub.deliver_inbound_bytes(&frame);
                moved += 1;
            }
            moved
        };
        macro_rules! drive {
            ($parties:expr) => {{
                let mut parties = $parties;
                loop {
                    if parties.poll().unwrap() {
                        break parties.into_shares();
                    }
                    let moved = pump(&to_wdrone, &far) + pump(&to_wallet, &plan.hub);
                    assert!(moved > 0, "ceremony stalled at {:?}", parties.progress());
                }
            }};
        }
        if protocol == "frost" {
            let shares = drive!(start_frost_parties(&plan, &wallet, &old, threshold).unwrap());
            crate::models::wallet::persist_reshared_frost(&env, &wallet, &old, &plain, &plan.new_wk_ids, &plan.new_parties, &shares).unwrap();
        } else {
            let shares = drive!(start_dkls_parties(&plan, &wallet, &old, threshold).unwrap());
            crate::models::wallet::persist_reshared_dkls(&env, &wallet, &old, &plain, &plan.new_wk_ids, &plan.new_parties, &shares).unwrap();
        }
        assert!(plan.hub.inbound_frames() > 0);

        // Same group key, a wholly new committee.
        let after = crate::models::wallet::fetch(&env, &wallet.id).unwrap().unwrap();
        assert_eq!(after.pubkey, created.pubkey);
        assert_eq!(after.keys.len(), 3);
        assert!(after.keys.iter().all(|k| created.keys.iter().all(|o| o.id != k.id)));
        assert_eq!(after.generation, created.generation + 1);
    }

    /// The same reshare, with the Go implementation (tss-lib's
    /// `cmd/tss-peer`, which builds its party the way a wdrone does)
    /// playing the RemoteKey share: the two implementations must agree on
    /// every byte of the wire. Runs when `TSS_GO_PEER` names the built binary.
    ///
    /// `announce_wire: false` is a client that predates the `wire` field: the
    /// peer then runs both FROST revisions, as a wdrone does, and this side
    /// must complete on its own while ignoring the other's messages.
    fn reshare_with_go_peer(curve: &str, protocol: &str, announce_wire: bool) {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let Ok(peer_bin) = std::env::var("TSS_GO_PEER") else { return };

        let env = crate::Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let plain = keys(json!([{"Type": "Plain"}, {"Type": "Plain"}, {"Type": "Plain"}]));
        let created = crate::models::wallet::create(&env, "t", curve, &plain).unwrap();
        let mut wallet = created.clone();
        let remote_share = open_local_share(&wallet.keys[2], "").unwrap();
        wallet.keys[2].kind = "RemoteKey".into();
        let old = keys(json!([
            {"Id": wallet.keys[0].id},
            {"Type": "RemoteKey", "Id": wallet.keys[2].id, "Key": "crws-x:crwsv-y"},
        ]));
        let threshold = check_reshare(&wallet, curve, protocol, &old, &plain).unwrap();
        let plan = ResharePlan::new(&wallet, &old, &plain).unwrap();
        let me = plan.remotes[0].party.clone();

        let mut child = Command::new(peer_bin).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("start the Go peer");
        let stdin = Arc::new(Mutex::new(child.stdin.take().unwrap()));
        let mut init = plan.init_info(&me, threshold, curve, protocol);
        init["share"] = json!(remote_share);
        assert_eq!(init["wire"], TSS_WIRE);
        if !announce_wire {
            init.as_object_mut().unwrap().remove("wire");
        }
        writeln!(stdin.lock().unwrap(), "{init}").unwrap();

        /// The Go peer's stdin: one message per line.
        struct Pipe(Arc<Mutex<std::process::ChildStdin>>);
        impl RemoteParty for Pipe {
            fn send(&self, msg: &Message) -> BrokerResult {
                let mut line = serde_json::to_vec(msg)?;
                line.push(b'\n');
                // A peer that has quit says why on its stdout: let that be read.
                let _ = self.0.lock().unwrap().write_all(&line);
                Ok(())
            }
        }
        plan.hub.add_remote(&me, Arc::new(Pipe(stdin.clone())));
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let mut peer_done = false;
        macro_rules! drive {
            ($parties:expr) => {{
                let mut parties = $parties;
                loop {
                    if parties.poll().unwrap() && peer_done {
                        break parties.into_shares();
                    }
                    let line = rx.recv_timeout(std::time::Duration::from_secs(60)).unwrap_or_else(|_| panic!("the Go peer went quiet at {:?}, unclaimed {:?}", parties.progress(), plan.hub.unclaimed_types()));
                    let v: Value = serde_json::from_str(&line).unwrap();
                    match v["type"].as_str() {
                        Some("tss-peer:done") => peer_done = true,
                        Some("tss-peer:error") => panic!("the Go peer failed: {}", v["data"]),
                        _ => plan.hub.deliver_inbound_bytes(line.as_bytes()),
                    }
                }
            }};
        }
        if protocol == "frost" {
            let shares = drive!(start_frost_parties(&plan, &wallet, &old, threshold).unwrap());
            crate::models::wallet::persist_reshared_frost(&env, &wallet, &[], &plain, &plan.new_wk_ids, &plan.new_parties, &shares).unwrap();
        } else {
            let shares = drive!(start_dkls_parties(&plan, &wallet, &old, threshold).unwrap());
            crate::models::wallet::persist_reshared_dkls(&env, &wallet, &[], &plain, &plan.new_wk_ids, &plan.new_parties, &shares).unwrap();
        }
        // Nothing of ours went unanswered; the only strangers are the other
        // revision's opening messages when the peer ran both.
        let strangers: Vec<String> = if announce_wire || protocol != "frost" { vec![] } else { vec!["frost:ed25519:reshare:round1".into()] };
        assert_eq!(plan.hub.unclaimed_types(), strangers);
        let after = crate::models::wallet::fetch(&env, &wallet.id).unwrap().unwrap();
        assert_eq!(after.pubkey, created.pubkey);
        assert!(after.keys.iter().all(|k| created.keys.iter().all(|o| o.id != k.id)));
        drop(stdin);
        let _ = child.wait();
    }

    /// A Go `tss-peer` process playing one party: frames for it go to its
    /// stdin, and what it sends comes back line by line.
    struct GoPeer {
        child: std::process::Child,
        stdin: Arc<Mutex<std::process::ChildStdin>>,
        lines: std::sync::mpsc::Receiver<String>,
    }

    struct GoPeerIn(Arc<Mutex<std::process::ChildStdin>>);
    impl RemoteParty for GoPeerIn {
        fn send(&self, msg: &Message) -> BrokerResult {
            use std::io::Write;
            let mut line = serde_json::to_vec(msg)?;
            line.push(b'\n');
            if std::env::var("TSS_GO_PEER_TRACE").is_ok() {
                eprintln!("rust -> {} to={:?}", msg.typ, msg.to.as_ref().map(|t| &t.id));
            }
            // A peer that has quit says why on its stdout: let that be read.
            let _ = self.0.lock().unwrap().write_all(&line);
            Ok(())
        }
    }

    impl GoPeer {
        /// `None` unless `TSS_GO_PEER` names the built binary.
        fn start(init: Value) -> Option<GoPeer> {
            use std::io::{BufRead, BufReader, Write};
            use std::process::{Command, Stdio};
            let bin = std::env::var("TSS_GO_PEER").ok()?;
            let mut child = Command::new(bin).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("start the Go peer");
            let stdin = Arc::new(Mutex::new(child.stdin.take().unwrap()));
            writeln!(stdin.lock().unwrap(), "{init}").unwrap();
            let (tx, lines) = std::sync::mpsc::channel::<String>();
            let stdout = child.stdout.take().unwrap();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            Some(GoPeer { child, stdin, lines })
        }

        fn remote(&self) -> Arc<dyn RemoteParty> {
            Arc::new(GoPeerIn(self.stdin.clone()))
        }

        /// Feed the peer's frames to `hub` until `local_done` says the local
        /// parties finished and the peer reported its own result, which is
        /// returned.
        fn drive(mut self, hub: &Hub, mut local_done: impl FnMut() -> bool) -> Value {
            let mut peer: Option<Value> = None;
            loop {
                if local_done() {
                    if let Some(data) = peer.take() {
                        let _ = self.child.wait();
                        return data;
                    }
                }
                let line = self.lines.recv_timeout(std::time::Duration::from_secs(60)).unwrap_or_else(|_| panic!("the Go peer went quiet; unclaimed {:?}", hub.unclaimed_types()));
                let v: Value = serde_json::from_str(&line).unwrap();
                if std::env::var("TSS_GO_PEER_TRACE").is_ok() {
                    eprintln!("go -> {} to={}", v["type"], v["to"]["id"]);
                }
                match v["type"].as_str() {
                    Some("tss-peer:done") => peer = Some(v["data"].clone()),
                    Some("tss-peer:error") => panic!("the Go peer failed: {}", v["data"]),
                    _ => hub.deliver_inbound_bytes(line.as_bytes()),
                }
            }
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn test_parties(n: u8) -> Vec<PartyId> {
        PartyId::sort((1..=n).map(|i| PartyId::new(format!("p{i}"), format!("p{i}"), vec![0x40 + i; 16])).collect(), 0)
    }

    /// A 2-of-3 keygen with two parties here and the third in Go: all three
    /// must end with the same group key.
    fn keygen_with_go_peer(protocol: &str, wire: Option<u32>) {
        let ids = test_parties(3);
        let go = ids[1].clone();
        let mut init = json!({"op": "keygen", "protocol": protocol, "peers": peers_json(&ids), "name": go, "threshold": 1});
        if let Some(w) = wire {
            init["wire"] = json!(w);
        }
        let Some(peer) = GoPeer::start(init) else { return };
        let hub = Hub::new();
        hub.add_remote(&go, peer.remote());
        let locals: Vec<&PartyId> = ids.iter().filter(|p| p.id != go.id).collect();
        // Every local party is on the hub before the first one speaks.
        for me in &locals {
            hub.add_local(me);
        }
        let params = |me: &PartyId| tsslib::tss::Parameters::new(ids.clone(), me, 1, hub.local_broker(&me.id).unwrap() as Arc<dyn MessageBroker + Send + Sync>);
        let mut pubs: Vec<Option<String>> = vec![None; locals.len()];
        let go_pub = if protocol == "frost" {
            let kgs: Vec<_> = locals.iter().map(|me| tsslib::frosttss::Keygen::new(params(me)).unwrap()).collect();
            peer.drive(&hub, || {
                for (slot, kg) in pubs.iter_mut().zip(&kgs) {
                    if let Some(r) = kg.try_result() {
                        *slot = Some(hex(&crate::tss::frost_group_pubkey(&r.unwrap())));
                    }
                }
                pubs.iter().all(Option::is_some)
            })
        } else {
            let kgs: Vec<_> = locals.iter().map(|me| tsslib::dklstss::KeygenParty::new(params(me)).unwrap()).collect();
            peer.drive(&hub, || {
                for (slot, kg) in pubs.iter_mut().zip(&kgs) {
                    if let Some(r) = kg.try_result() {
                        *slot = Some(hex(&crate::tss::dkls_group_pubkey(&r.unwrap()).unwrap()));
                    }
                }
                pubs.iter().all(Option::is_some)
            })
        };
        assert_eq!(pubs[0], pubs[1]);
        assert_eq!(go_pub["pubkey"].as_str(), pubs[0].as_deref(), "Go and Rust disagree on the group key");
    }

    /// A signature by two holders of a 2-of-3 key, one here and one in Go.
    fn sign_with_go_peer(protocol: &str, wire: Option<u32>) {
        if std::env::var("TSS_GO_PEER").is_err() {
            return;
        }
        let party_keys: Vec<Vec<u8>> = (1..=3u8).map(|i| vec![0x40 + i; 16]).collect();
        let digest = [0x5au8; 32];
        let init = |go: &PartyId, committee: &[PartyId], share: String| {
            let mut v = json!({"op": "sign", "protocol": protocol, "peers": peers_json(committee), "name": go, "threshold": 1, "digest": hex(&digest), "share": share});
            if let Some(w) = wire {
                v["wire"] = json!(w);
            }
            v
        };
        if protocol == "frost" {
            let keys = crate::tss::frost_keygen_with_parties(party_keys, 1).unwrap();
            let committee = PartyId::sort(vec![keys[0].0.clone(), keys[2].0.clone()], 0);
            // As listed in the committee: a party's index is its place there.
            let in_committee = |id: &str| committee.iter().find(|p| p.id == id).unwrap().clone();
            let (me, go) = (in_committee(&keys[0].0.id), in_committee(&keys[2].0.id));
            let peer = GoPeer::start(init(&go, &committee, keys[2].1.to_json().unwrap())).unwrap();
            let hub = Hub::new();
            hub.add_remote(&go, peer.remote());
            let params = tsslib::tss::Parameters::new(committee.clone(), &me, 1, hub.add_local(&me) as Arc<dyn MessageBroker + Send + Sync>);
            let signing = keys[0].1.new_signing(digest.to_vec(), params).unwrap();
            let mut sig = None;
            let theirs = peer.drive(&hub, || {
                if let Some(r) = signing.try_result() {
                    sig = Some(hex(&r.unwrap().signature));
                }
                sig.is_some()
            });
            assert_eq!(theirs["signature"].as_str(), sig.as_deref());
        } else {
            let keys = crate::tss::dkls_keygen_local(party_keys, 1).unwrap();
            let committee = PartyId::sort(vec![keys[0].0.clone(), keys[2].0.clone()], 0);
            // As listed in the committee: a party's index is its place there.
            let in_committee = |id: &str| committee.iter().find(|p| p.id == id).unwrap().clone();
            let (me, go) = (in_committee(&keys[0].0.id), in_committee(&keys[2].0.id));
            let peer = GoPeer::start(init(&go, &committee, keys[2].1.to_json().unwrap())).unwrap();
            let hub = Hub::new();
            hub.add_remote(&go, peer.remote());
            let params = tsslib::tss::Parameters::new(committee.clone(), &me, 1, hub.add_local(&me) as Arc<dyn MessageBroker + Send + Sync>);
            let signing = tsslib::dklstss::SigningParty::new(params, keys[0].1.clone(), digest.to_vec(), committee.clone(), None).unwrap();
            let mut sig = None;
            let theirs = peer.drive(&hub, || {
                if let Some(r) = signing.try_result() {
                    let s = r.unwrap();
                    sig = Some(format!("{}{}", hex(&s.r), hex(&s.s)));
                }
                sig.is_some()
            });
            assert_eq!(theirs["signature"].as_str(), sig.as_deref());
        }
    }

    #[test]
    fn frost_keygen_against_the_go_implementation() {
        keygen_with_go_peer("frost", Some(TSS_WIRE));
        // A leader that does not say which wire it speaks: the peer runs both.
        keygen_with_go_peer("frost", None);
    }

    #[test]
    fn dkls_keygen_against_the_go_implementation() {
        keygen_with_go_peer("dkls23", None);
    }

    #[test]
    fn frost_signing_against_the_go_implementation() {
        sign_with_go_peer("frost", Some(TSS_WIRE));
        sign_with_go_peer("frost", None);
    }

    #[test]
    fn dkls_signing_against_the_go_implementation() {
        sign_with_go_peer("dkls23", None);
    }

    #[test]
    fn frost_reshare_against_the_go_implementation() {
        reshare_with_go_peer("ed25519", "frost", true);
    }

    #[test]
    fn frost_reshare_against_a_go_peer_running_both_wires() {
        reshare_with_go_peer("ed25519", "frost", false);
    }

    #[test]
    fn dkls_reshare_against_the_go_implementation() {
        reshare_with_go_peer("secp256k1", "dkls23", true);
        reshare_with_go_peer("secp256k1", "dkls23", false);
    }

    #[test]
    fn frost_reshare_runs_on_one_thread_with_a_remote_party() {
        reshare_with_simulated_wdrone("ed25519", "frost");
    }

    #[test]
    fn dkls_reshare_runs_on_one_thread_with_a_remote_party() {
        reshare_with_simulated_wdrone("secp256k1", "dkls23");
    }

    #[test]
    fn a_stalled_ceremony_says_how_far_it_got() {
        let silent = RoundsProgress { remote_frames: 0, local_done: 0, local_total: 4, unclaimed: vec![] };
        let s = rounds_error(None, true, Some(&silent), String::new()).to_string();
        assert!(s.contains("never sent a round message") && s.contains("committee is unchanged"), "{s}");
        let mid = RoundsProgress { remote_frames: 3, local_done: 1, local_total: 4, unclaimed: vec!["frost:ed25519:reshare:round1".into()] };
        let s = rounds_error(None, true, Some(&mid), String::new()).to_string();
        assert!(s.contains("sent 3 round message(s), then went quiet"), "{s}");
        assert!(s.contains("(frost:ed25519:reshare:round1)") && s.contains("different TSS protocol versions"), "{s}");
        // A reason from the remote participant wins over the deadline.
        let s = rounds_error(Some("stale share".into()), true, Some(&mid), String::new()).to_string();
        assert!(s.contains("remote participant reported: stale share"), "{s}");
    }

    /// A wallet restored from a backup keeps the password it was backed up
    /// with, which may be one the password policy now refuses (here six
    /// characters and common, sealed with the pre-0.5.11 KDF). Resharing it,
    /// which is how the restored wallet gets a share for the new device,
    /// keeps that password: it opened the old share, so it isn't new. A
    /// password that IS new still has to pass the policy.
    #[test]
    fn reshare_keeps_a_verified_password_the_policy_refuses() {
        use crate::keystore;
        const OLD_PW: &str = "abc123";
        assert!(keystore::password_to_ed25519(OLD_PW, b"salt").is_err(), "the policy refuses it as a new password");

        let env = crate::Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let initial = keys(json!([{"Type": "Password", "Key": "first seal password"}, {"Type": "Plain"}, {"Type": "Plain"}]));
        let created = crate::models::wallet::create(&env, "t", "ed25519", &initial).unwrap();
        // Re-seal the Password share the way an old libwallet did, under OLD_PW.
        let k0 = &created.keys[0];
        let payload = open_local_share(k0, "first seal password").unwrap();
        let uuid = k0.id.parse::<xuid::Xuid>().unwrap().uuid().as_bytes().to_vec();
        let legacy = keystore::password_to_ed25519_legacy(OLD_PW, &uuid).unwrap();
        env.exec(
            r#"UPDATE "WalletKey" SET "Key" = ?1, "Data" = ?2 WHERE "Id" = ?3"#,
            vec![
                crate::SqlValue::Text(keystore::public_key_to_pkix_b64(&legacy.public()).unwrap()),
                crate::SqlValue::Blob(keystore::seal(payload.as_bytes(), &[legacy.public()]).unwrap()),
                crate::SqlValue::Text(k0.id.clone()),
            ],
        )
        .unwrap();
        let wallet = crate::models::wallet::fetch(&env, &created.id).unwrap().unwrap();

        // Run an all-local FROST reshare to `new`, unlocking with `old_pw`.
        let reshare = |old_pw: &str, new: serde_json::Value| -> Result<()> {
            let old = keys(json!([{"Type": "Password", "Id": wallet.keys[0].id, "Key": old_pw}, {"Id": wallet.keys[1].id}]));
            let new = keys(new);
            let threshold = check_reshare(&wallet, "ed25519", "frost", &old, &new)?;
            let plan = ResharePlan::new(&wallet, &old, &new)?;
            let mut parties = start_frost_parties(&plan, &wallet, &old, threshold)?;
            let mut spins = 0;
            while !parties.poll().map_err(Error::Env)? {
                spins += 1;
                assert!(spins < 100_000, "ceremony stalled at {:?}", parties.progress());
            }
            let shares = parties.into_shares();
            crate::models::wallet::persist_reshared_frost(&env, &wallet, &old, &new, &plan.new_wk_ids, &plan.new_parties, &shares)
        };
        let unchanged = || {
            let now = crate::models::wallet::fetch(&env, &wallet.id).unwrap().unwrap();
            assert_eq!(now.generation, wallet.generation);
            assert!(now.keys.iter().zip(&wallet.keys).all(|(a, b)| a.id == b.id));
        };

        // A wrong password never gets to keep anything.
        assert!(reshare("abc124", json!([{"Type": "Password", "Key": "abc124"}, {"Type": "Plain"}, {"Type": "Plain"}])).is_err());
        unchanged();
        // A new password, even alongside the kept one, must pass the policy.
        let e = reshare(OLD_PW, json!([{"Type": "Password", "Key": OLD_PW}, {"Type": "Password", "Key": "12345678"}, {"Type": "Plain"}]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("password policy"), "{e}");
        unchanged();

        // The original password is kept, next to a new strong one.
        reshare(OLD_PW, json!([{"Type": "Password", "Key": OLD_PW}, {"Type": "Password", "Key": "a long new passphrase"}, {"Type": "Plain"}])).unwrap();
        let after = crate::models::wallet::fetch(&env, &wallet.id).unwrap().unwrap();
        assert_eq!(after.pubkey, wallet.pubkey);
        assert_eq!(after.generation, wallet.generation + 1);
        // The new share opens with it, and now sits on the current KDF.
        assert!(open_local_share(&after.keys[0], OLD_PW).is_ok());
        assert!(open_local_share(&after.keys[0], "abc124").is_err());
        assert_eq!(keystore::share_kdf(&after.keys[0].data).unwrap(), Some(keystore::PasswordKdf::CURRENT));
        assert!(open_local_share(&after.keys[1], "a long new passphrase").is_ok());
    }

    #[test]
    fn reshare_refuses_too_few_old_shares() {
        let env = crate::Env::init_memory().unwrap();
        crate::handlers::init_models(&env).unwrap();
        let plain = keys(json!([{"Type": "Plain"}, {"Type": "Plain"}, {"Type": "Plain"}]));
        let w = crate::models::wallet::create(&env, "t", "ed25519", &plain).unwrap();
        let one = keys(json!([{"Id": w.keys[0].id}]));
        assert!(check_reshare(&w, "ed25519", "frost", &one, &plain).is_err());
        let twice = keys(json!([{"Id": w.keys[0].id}, {"Id": w.keys[0].id}]));
        assert!(ResharePlan::new(&w, &twice, &plain).is_err());
    }
}
