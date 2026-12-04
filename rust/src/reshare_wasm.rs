//! Browser (wasm32) TSS ceremonies over spotlib's async transport. Mirrors
//! `reshare::{initiate_keygen, join_sign}` but single-threaded/async: the spotlib
//! `Client` is `!Send`, so it never enters the tsslib broker graph. The broker
//! enqueues addressed outbound frames to a `Send+Sync` channel drained by a
//! `spawn_local` task that owns the `Client`; inbound arrives via `set_handler`;
//! completion is polled with tsslib's non-blocking `try_result()`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
use futures_util::future::{select, Either};
use futures_util::StreamExt;
use serde_json::{json, Value};

use tsslib::frosttss::{Key as FrostKey, Keygen};
use tsslib::tss::{BrokerResult, Message as JsonMessage, MessageBroker, MessageReceiver, Parameters};

use crate::env::Env;
use crate::error::{Error, Result};
use crate::reshare_common::{build_party_ids, open_local_share, sid_from_remote_key, JoinPeer, CEREMONY_TIMEOUT_SECS};

/// An addressed outbound frame queued for the drainer task.
struct OutMsg { target: String, sender: String, body: Vec<u8> }

#[derive(Default)]
struct Inner {
    handlers: HashMap<String, Arc<dyn MessageReceiver + Send + Sync>>,
    pending: HashMap<String, Vec<JsonMessage>>,
}

/// Single-local-party wasm ceremony broker (tsslib `MessageBroker`). Outbound
/// (from the local party) is addressed to the wdrone (`single`/`broadcast`) and
/// enqueued; inbound dispatches to the connected handler (buffered until
/// `connect`). Holds only `Send+Sync` state — the `!Send` Client is elsewhere.
struct WasmBroker {
    self_id: String,
    sid: String,
    /// tss PartyId.id -> (that registered party, its peer's spot id): the
    /// spot id for `single`/to-addressed routing and for binding an inbound
    /// frame to the peer that sent it, the party for its key.
    peers: HashMap<String, (tsslib::tss::PartyId, String)>,
    out: UnboundedSender<OutMsg>,
    inner: Mutex<Inner>,
}

impl WasmBroker {
    fn distinct_peers(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.peers.values().map(|(_, p)| p).filter(|p| seen.insert((*p).clone())).cloned().collect()
    }
    fn enqueue_raw(&self, o: OutMsg) { let _ = self.out.unbounded_send(o); }
    fn enqueue_out(&self, msg: &JsonMessage) {
        let body = match serde_json::to_vec(msg) { Ok(b) => b, Err(_) => return };
        let from_id = msg.from.as_ref().map(|f| f.id.clone()).unwrap_or_default();
        let sender = format!("/{}/{}", self.sid, from_id);
        match msg.to.as_ref() {
            Some(to) => {
                if let Some((_, peer)) = self.peers.get(&to.id) {
                    self.enqueue_raw(OutMsg { target: format!("{peer}/walletsign/{}/single", self.sid), sender, body });
                }
            }
            None => {
                for peer in self.distinct_peers() {
                    self.enqueue_raw(OutMsg { target: format!("{peer}/walletsign/{}/broadcast", self.sid), sender: sender.clone(), body: body.clone() });
                }
            }
        }
    }
    fn dispatch_inbound(&self, msg: JsonMessage) {
        let h = self.inner.lock().unwrap().handlers.get(&msg.typ).cloned();
        match h {
            Some(h) => { let _ = h.receive(&msg); }
            None => { self.inner.lock().unwrap().pending.entry(msg.typ.clone()).or_default().push(msg); }
        }
    }
    /// Feed one inbound serialized frame from the verified Spot sender
    /// `sender`; `Err(reason)` on a terminal `walletsign:error`, `Ok` otherwise
    /// (non-tss diagnostics and frames not from a committee peer are ignored).
    fn deliver_inbound_bytes(&self, sender: &str, bytes: &[u8]) -> std::result::Result<(), String> {
        let from_peer = |spot: &str| sender.split('/').next() == Some(spot.split('/').next().unwrap_or(""));
        // Only a committee peer has a say here — a `walletsign:error` included.
        if !self.peers.values().any(|(_, spot)| !spot.is_empty() && from_peer(spot)) { return Ok(()); }
        let jm: JsonMessage = match serde_json::from_slice(bytes) { Ok(m) => m, Err(_) => return Ok(()) };
        if jm.typ.is_empty() { return Ok(()); }
        if jm.typ == "walletsign:error" {
            let r = match &jm.data { tsslib::tss::Payload::Json(v) => v.as_str().unwrap_or("").to_string(), _ => String::new() };
            return Err(if r.is_empty() { "remote participant reported an unspecified failure".into() } else { r });
        }
        // Untrusted network input: only a known remote party may be the sender,
        // with its own key, and only the peer playing it may speak for it. A
        // frame claiming the local party (or an unknown / missing one, or one
        // another peer plays) is dropped rather than handed to the local party.
        let remote = |id: &str| self.peers.get(id).filter(|(_, spot)| from_peer(spot)).map(|(p, _)| p.clone());
        if crate::reshare_common::check_inbound_sender(jm.from.as_ref(), |id| id == self.self_id, remote).is_err() {
            return Ok(());
        }
        self.dispatch_inbound(jm);
        Ok(())
    }
}

impl MessageReceiver for WasmBroker {
    fn receive(&self, msg: &JsonMessage) -> BrokerResult {
        if msg.from.as_ref().map(|f| f.id.as_str()) == Some(self.self_id.as_str()) {
            self.enqueue_out(msg);
        } else {
            self.dispatch_inbound(msg.clone());
        }
        Ok(())
    }
}
impl MessageBroker for WasmBroker {
    fn connect(&self, typ: &str, dest: Arc<dyn MessageReceiver + Send + Sync>) {
        let queued = {
            let mut i = self.inner.lock().unwrap();
            i.handlers.insert(typ.to_string(), dest.clone());
            i.pending.remove(typ).unwrap_or_default()
        };
        for m in queued { let _ = dest.receive(&m); }
    }
}

/// Wire the inbound handler + outbound drainer, then run tsslib rounds as inbound
/// frames arrive, polling `poll` (a party's `try_result`) after each until it
/// yields a result. One deadline bounds the whole ceremony
/// ([`CEREMONY_TIMEOUT_SECS`]): inbound frames do not extend it.
async fn run_ceremony<T>(
    client: Rc<spotlib::Client>,
    sid: String,
    broker: Arc<WasmBroker>,
    mut out_rx: UnboundedReceiver<OutMsg>,
    mut poll: impl FnMut() -> Option<std::result::Result<T, tsslib::frosttss::Error>>,
) -> Result<T> {
    let (in_tx, mut in_rx) = unbounded::<(String, Vec<u8>)>();
    // Inbound: closure captures only the Send+Sync sender (never Client/Env).
    // A message spotlib did not verify (not a bottle) is dropped here; the
    // broker binds the verified sender to the committee.
    client.set_handler(&sid, Some(move |m: &spotlib::Message| {
        if m.flags & spotlib::spotproto::MSG_FLAG_NOT_BOTTLE == 0 {
            let _ = in_tx.unbounded_send((m.sender.clone(), m.body.clone()));
        }
        Ok(None)
    }));
    // Outbound drainer owns the Client; FIFO await preserves frame order.
    {
        let client = client.clone();
        wasm_bindgen_futures::spawn_local(async move {
            while let Some(o) = out_rx.next().await {
                let _ = client.send_to_with_from(&o.target, &o.body, &o.sender, Duration::from_secs(20)).await;
            }
        });
    }
    if let Some(r) = poll() { return r.map_err(|e| Error::Env(format!("ceremony failed: {e:?}"))); }
    let mut deadline = gloo_timers::future::TimeoutFuture::new((CEREMONY_TIMEOUT_SECS * 1000) as u32);
    loop {
        match select(in_rx.next(), &mut deadline).await {
            Either::Left((Some((sender, bytes)), _)) => {
                if let Err(reason) = broker.deliver_inbound_bytes(&sender, &bytes) {
                    return Err(Error::Env(format!("ceremony failed: {reason}")));
                }
                if let Some(r) = poll() { return r.map_err(|e| Error::Env(format!("ceremony failed: {e:?}"))); }
            }
            Either::Left((None, _)) => return Err(Error::Env("ceremony inbound channel closed".into())),
            Either::Right(_) => return Err(Error::Env(format!("ceremony timed out (not done after {CEREMONY_TIMEOUT_SECS}s)"))),
        }
    }
}

fn build_peer_map(sorted: &[tsslib::tss::PartyId], by_moniker: &HashMap<String, &JoinPeer>, me_idx: usize) -> Result<HashMap<String, (tsslib::tss::PartyId, String)>> {
    let mut m = HashMap::new();
    for (i, id) in sorted.iter().enumerate() {
        if i == me_idx { continue; }
        let p = by_moniker.get(&id.moniker).ok_or_else(|| Error::Env(format!("peer {} missing", id.moniker)))?;
        if p.spot_id.is_empty() { return Err(Error::Env(format!("peer {} missing spot_id", id.moniker))); }
        m.insert(id.id.clone(), (id.clone(), p.spot_id.clone()));
    }
    Ok(m)
}

/// `Wallet:initiateKeygen` (wasm): leader-side FROST keygen. Returns
/// `(wallet_id, solana_address, pubkey_b64url)`.
pub async fn initiate_keygen(env: &Env, remote_key: &str, peers: &[JoinPeer], name: &str, curve: &str, me_moniker: &str) -> Result<(String, String, String)> {
    use base64::Engine;
    if remote_key.is_empty() { return Err(Error::Env("remote_key is required".into())); }
    let curve = if curve.is_empty() { "ed25519" } else { curve };
    if curve != "ed25519" { return Err(Error::Env(format!("initiateKeygen: curve {curve:?} not supported (ed25519 only)"))); }

    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    client.wait_online(Duration::from_secs(15)).await.map_err(|e| Error::Env(format!("initiateKeygen: spot not online: {e}")))?;
    let me_spot = client.target_id();
    let (sorted, by_moniker, me_idx) = build_party_ids(peers, &me_spot, me_moniker)?;
    let sid = sid_from_remote_key(remote_key).to_string();
    let me = sorted[me_idx].clone();
    let peer_map = build_peer_map(&sorted, &by_moniker, me_idx)?;

    let (out_tx, out_rx) = unbounded::<OutMsg>();
    let broker = Arc::new(WasmBroker { self_id: me.id.clone(), sid: sid.clone(), peers: peer_map, out: out_tx, inner: Mutex::new(Inner::default()) });

    // InitPayload (verbatim peer list) sent to each distinct peer FIRST (before
    // round1 — the FIFO queue preserves this order).
    let peers_json = Value::Array(peers.iter().map(|p| json!({"id": p.spot_id, "moniker": p.moniker, "key": p.key})).collect());
    let info = json!({"sid": sid, "type": "keygen", "curve": "ed25519", "protocol": "frost", "threshold": 1, "wire": crate::reshare_common::TSS_WIRE, "peers": peers_json});
    let info_body = serde_json::to_vec(&info).map_err(|e| Error::Env(e.to_string()))?;
    for peer in broker.distinct_peers() {
        broker.enqueue_raw(OutMsg { target: format!("{peer}/walletsign/{}/init", sid), sender: format!("/{}/{}", sid, me.id), body: info_body.clone() });
    }

    let params = Parameters::new(sorted.clone(), &me, 1, broker.clone() as Arc<dyn MessageBroker + Send + Sync>);
    let kg = Keygen::new(params).map_err(|e| Error::Env(format!("initiateKeygen: start keygen: {e:?}")))?;
    let key = run_ceremony(client.clone(), sid.clone(), broker.clone(), out_rx, || kg.try_result()).await?;

    let pk = crate::tss::frost_group_pubkey(&key);
    let pubkey = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk);
    let solana_addr = bs58::encode(pk).into_string();
    let wallet_id = crate::models::wallet::persist_agent_keygen_async(env, name, &pubkey, remote_key, &key).await?;
    Ok((wallet_id, solana_addr, pubkey))
}

/// `Wallet:joinSign` (wasm): mobile joins a FROST signing ceremony. Returns the
/// 64-byte Ed25519 signature. Errors if the mobile's share is RemoteKey-typed
/// (wdrone-sealed, unopenable on-device) — matching native.
pub async fn join_sign(env: &Env, wallet_id: &str, remote_key: &str, peers: &[JoinPeer], curve: &str, digest: &[u8]) -> Result<Vec<u8>> {
    if remote_key.is_empty() { return Err(Error::Env("remote_key is required".into())); }
    if digest.len() != 32 { return Err(Error::Env(format!("joinSign: digest must be 32 bytes, got {}", digest.len()))); }
    let curve = if curve.is_empty() { "ed25519" } else { curve };
    if curve != "ed25519" { return Err(Error::Env(format!("joinSign: curve {curve:?} not supported (ed25519 only)"))); }
    let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("joinSign: wallet not found".into()))?;
    if wallet.curve != "ed25519" { return Err(Error::Env(format!("joinSign: wallet curve is {:?}, expected ed25519", wallet.curve))); }
    let local_key = wallet.keys.iter().find(|k| k.kind == "RemoteKey" && k.key == remote_key)
        .or_else(|| wallet.keys.iter().find(|k| k.kind == "RemoteKey"))
        .ok_or_else(|| Error::Env("joinSign: no RemoteKey share on wallet".into()))?;
    if local_key.kind == "RemoteKey" {
        return Err(Error::Env("joinSign: RemoteKey share cannot be opened on-device".into()));
    }
    let share_json = open_local_share(local_key, "")?;
    let key = FrostKey::from_json(&share_json).map_err(|e| Error::Env(format!("joinSign: load frost share: {e:?}")))?;

    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    client.wait_online(Duration::from_secs(15)).await.map_err(|e| Error::Env(format!("joinSign: spot not online: {e}")))?;
    let me_spot = client.target_id();
    let (sorted, by_moniker, me_idx) = build_party_ids(peers, &me_spot, "")?;
    let sid = sid_from_remote_key(remote_key).to_string();
    let me = sorted[me_idx].clone();
    let peer_map = build_peer_map(&sorted, &by_moniker, me_idx)?;

    let (out_tx, out_rx) = unbounded::<OutMsg>();
    let broker = Arc::new(WasmBroker { self_id: me.id.clone(), sid: sid.clone(), peers: peer_map, out: out_tx, inner: Mutex::new(Inner::default()) });

    let params = Parameters::new(sorted.clone(), &me, wallet.threshold.max(0) as usize, broker.clone() as Arc<dyn MessageBroker + Send + Sync>);
    let signing = key.new_signing(digest.to_vec(), params).map_err(|e| Error::Env(format!("joinSign: start signing: {e:?}")))?;
    let sig = run_ceremony(client.clone(), sid.clone(), broker.clone(), out_rx, || signing.try_result()).await?;
    if sig.signature.len() != 64 { return Err(Error::Env(format!("joinSign: expected 64-byte signature, got {}", sig.signature.len()))); }
    Ok(sig.signature)
}

// ── Wallet:reshare (wasm) ───────────────────────────────────────────────────
//
// The same ceremony as the native `reshare::{reshare_frost, reshare_dkls}`,
// over the same shared pieces (`reshare_common`: committees, hub, error
// wording, party start). What differs is only the driving: here every
// in-process party runs on the one thread, the wdrone's frames arrive through
// a channel, and a single timer bounds the whole ceremony.

use crate::reshare_common::{check_reshare, rounds_error, start_dkls_parties, start_frost_parties, LocalParties, RemoteParty, ResharePlan, RESHARE_ROUNDS_TIMEOUT_SECS};
use crate::sign::KeyDescription;

/// A wdrone playing an old RemoteKey party: frames for it are queued for the
/// sender task (Go `spotPeer.Send` addressing).
struct QueuedRemote {
    sid: String,
    peer: String,
    out: UnboundedSender<OutMsg>,
}

impl RemoteParty for QueuedRemote {
    fn send(&self, msg: &JsonMessage) -> BrokerResult {
        let body = serde_json::to_vec(msg).map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
        let kind = if msg.to.is_some() { "single" } else { "broadcast" };
        let from_id = msg.from.as_ref().map(|f| f.id.clone()).unwrap_or_default();
        let _ = self.out.unbounded_send(OutMsg {
            target: format!("{}/walletsign/{}/{kind}", self.peer, self.sid),
            sender: format!("/{}/{from_id}", self.sid),
            body,
        });
        Ok(())
    }
}

/// selectPeer: the first wdrone of the fleet that answers a ping.
async fn select_peer(client: &spotlib::Client, client_id: Option<&str>) -> Result<String> {
    let ids = crate::walletsign::fetch_peer_spot_ids(client, client_id).await?;
    for k in &ids {
        if client.query(&format!("{k}/ping"), &[0u8; 32], Duration::from_secs(10)).await.is_ok() {
            return Ok(k.clone());
        }
    }
    Err(Error::Env("reshare: no wdrone peer answered ping".into()))
}

/// The transport of a browser reshare: the frames the wdrones send back, the
/// reason one of them gave for failing, and the ceremony's deadline.
struct Rounds {
    /// Each frame with the one remote party its (verified) Spot sender plays.
    in_rx: UnboundedReceiver<(String, Vec<u8>)>,
    fail: Arc<Mutex<Option<String>>>,
    deadline: gloo_timers::future::TimeoutFuture,
}

/// Start the remote side of a reshare: for each old RemoteKey, pick a wdrone,
/// listen on the session, and run the `walletsign/<sid>/init` handshake. The
/// deadline starts here, so it covers the handshake as well as the rounds.
async fn start_remotes(env: &Env, plan: &ResharePlan, threshold: usize, curve: &str, protocol: &str) -> Result<Rounds> {
    let fail: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let slot = fail.clone();
        plan.hub.set_on_error(Box::new(move |reason| {
            slot.lock().unwrap().get_or_insert(reason);
        }));
    }
    let (in_tx, in_rx) = unbounded::<(String, Vec<u8>)>();
    let deadline = gloo_timers::future::TimeoutFuture::new((RESHARE_ROUNDS_TIMEOUT_SECS * 1000) as u32);
    if plan.remotes.is_empty() {
        return Ok(Rounds { in_rx, fail, deadline });
    }

    let client = env.spot_start().map_err(|e| Error::Env(e.to_string()))?;
    client.wait_online(Duration::from_secs(15)).await.map_err(|e| {
        Error::Env(format!("spot network unavailable (could not reach the relay mesh to contact the remote 2FA participant): {e}"))
    })?;
    let client_id = env.config_get("walletinfo:clientId").ok().flatten().and_then(|b| String::from_utf8(b).ok()).filter(|s| !s.is_empty());

    let (out_tx, mut out_rx) = unbounded::<OutMsg>();
    for r in &plan.remotes {
        // Inbound first: the closure holds only Send+Sync state. Until the
        // wdrone is picked nothing is taken; then only verified bottles from
        // it, and only as this session's party (`walletsign:error` included).
        let tx = in_tx.clone();
        let expected: Arc<Mutex<String>> = Arc::default();
        let (want, party) = (expected.clone(), r.party.id.clone());
        client.set_handler(&r.sid, Some(move |m: &spotlib::Message| {
            if crate::reshare_common::spot_sender_is(m, &want.lock().unwrap()) {
                let _ = tx.unbounded_send((party.clone(), m.body.clone()));
            }
            Ok(None)
        }));
        let peer = select_peer(&client, client_id.as_deref()).await?;
        *expected.lock().unwrap() = peer.clone();
        plan.hub.add_remote(&r.party, Arc::new(QueuedRemote { sid: r.sid.clone(), peer: peer.clone(), out: out_tx.clone() }));
        let body = serde_json::to_vec(&plan.init_info(&r.party, threshold, curve, protocol)).map_err(|e| Error::Env(e.to_string()))?;
        client
            .query(&format!("{peer}/walletsign/{}/init", r.sid), &body, Duration::from_secs(15))
            .await
            .map_err(|e| Error::Env(format!("reshare: wdrone init failed: {e}")))?;
    }
    // The sender task owns the Client and ends when the hub (and with it the
    // last queue sender) is dropped. One task, awaited in order: a frame is
    // never overtaken by a later one. A failed send surfaces as the ceremony
    // error rather than as two minutes of silence.
    drop(out_tx);
    let send_failed = fail.clone();
    wasm_bindgen_futures::spawn_local(async move {
        while let Some(o) = out_rx.next().await {
            if let Err(e) = client.send_to_with_from(&o.target, &o.body, &o.sender, Duration::from_secs(20)).await {
                send_failed.lock().unwrap().get_or_insert(format!("could not send a round message to the remote participant: {e}"));
            }
        }
    });
    Ok(Rounds { in_rx, fail, deadline })
}

/// Run the started parties to completion: feed each frame from the wdrones to
/// the hub (which runs the rounds), until every in-process party finished, a
/// participant reported a failure, or the deadline passed.
async fn run_rounds<K>(plan: &ResharePlan, mut rounds: Rounds, mut parties: LocalParties<K>) -> Result<HashMap<String, K>> {
    loop {
        let remote_failure = || rounds.fail.lock().unwrap().clone();
        match parties.poll() {
            Ok(true) => return Ok(parties.into_shares()),
            Ok(false) => {}
            Err(e) => return Err(rounds_error(remote_failure(), false, None, format!("reshare failed: {e}"))),
        }
        if let Some(reason) = remote_failure() {
            return Err(rounds_error(Some(reason), false, None, String::new()));
        }
        match select(rounds.in_rx.next(), &mut rounds.deadline).await {
            Either::Left((Some((party, bytes)), _)) => plan.hub.deliver_inbound_bytes_from(&bytes, |id| id == party),
            Either::Left((None, _)) => return Err(Error::Env("reshare: inbound channel closed".into())),
            Either::Right(_) => {
                let (local_done, local_total) = parties.progress();
                let progress = plan.hub.progress(local_done, local_total);
                return Err(rounds_error(remote_failure(), true, Some(&progress), String::new()));
            }
        }
    }
}

/// `Wallet:reshare` (wasm): rotate a wallet's shares to a new committee,
/// keeping its group public key. An old RemoteKey share is played by the
/// wdrone fleet over the walletsign transport; a new one is sealed to the
/// fleet and uploaded once every local share is sealed.
pub async fn reshare(env: &Env, wallet_id: &str, old_keys: &[KeyDescription], new_keys: &[KeyDescription]) -> Result<()> {
    let wallet = crate::models::wallet::fetch(env, wallet_id)?.ok_or_else(|| Error::Env("wallet not found".into()))?;
    match wallet.curve.as_str() {
        "ed25519" => {
            let threshold = check_reshare(&wallet, "ed25519", "frost", old_keys, new_keys)?;
            let plan = ResharePlan::new(&wallet, old_keys, new_keys)?;
            let rounds = start_remotes(env, &plan, threshold, "ed25519", "frost").await?;
            let parties = start_frost_parties(&plan, &wallet, old_keys, threshold)?;
            let shares = run_rounds(&plan, rounds, parties).await?;
            crate::models::wallet::persist_reshared_frost_async(env, &wallet, new_keys, &plan.new_wk_ids, &plan.new_parties, &shares).await
        }
        "secp256k1" => {
            let threshold = check_reshare(&wallet, "secp256k1", "dkls23", old_keys, new_keys)?;
            let plan = ResharePlan::new(&wallet, old_keys, new_keys)?;
            let rounds = start_remotes(env, &plan, threshold, "secp256k1", "dkls23").await?;
            let parties = start_dkls_parties(&plan, &wallet, old_keys, threshold)?;
            let shares = run_rounds(&plan, rounds, parties).await?;
            crate::models::wallet::persist_reshared_dkls_async(env, &wallet, new_keys, &plan.new_wk_ids, &plan.new_parties, &shares).await
        }
        other => Err(Error::Env(format!("reshare unsupported for curve {other}"))),
    }
}
