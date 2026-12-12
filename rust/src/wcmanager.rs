//! WalletConnect v2 session manager — the session state machine over a
//! [`RelayTransport`] (port of wltwc `Manager`). Ties together the pairing store,
//! envelope crypto, relay protocol, inbound dispatch, and namespace/settle
//! builders. Transport-independent, so it drives a real relay in production and
//! a loopback/mock socket in tests. The persistent connection wiring into the
//! FFI `Env` (a background reader thread) is the deployment step on top of this.

use crate::models::wc_session;
use crate::walletconnect as wc;
use crate::{Env, Error, Result};

/// Seven days in seconds — the default WC v2 session lifetime.
const SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// How many inbound JSON-RPC request ids are remembered per topic for replay
/// detection (oldest forgotten first).
const SEEN_IDS_PER_TOPIC: usize = 1024;

/// How many `wc_sessionRequest`s may wait for `WalletConnect:handle` on one
/// session. Past that the oldest is dropped (and its peer answered with an
/// error), so a dApp cannot grow the queue without bound.
const PENDING_REQUESTS_PER_TOPIC: usize = 32;

/// Prefix of the synthetic origin a WalletConnect session is known by in the
/// `ConnectedSite` store and the approval queue: `wc:<sessionTopic>`.
///
/// The session topic is derived from the key the wallet agreed with the peer,
/// so it identifies the *session*, not the dApp. The dApp's self-reported URL
/// is never used as an origin: anyone can claim any URL in a proposal. A
/// `Web3:request` origin always contains `://`, so no WebView frame can ever
/// produce a `wc:` key.
pub const WC_ORIGIN_PREFIX: &str = "wc:";

/// The synthetic origin (`wc:<topic>`) of a WalletConnect session.
pub fn wc_origin(topic: &str) -> String {
    format!("{WC_ORIGIN_PREFIX}{topic}")
}

/// A `wc_sessionRequest` received on an active session, held until the host
/// calls `WalletConnect:handle {Topic, Id}`. The host names the request; it
/// never supplies the method or params itself.
#[derive(Debug, Clone)]
pub struct PendingWcRequest {
    pub topic: String,
    pub id: i64,
    pub method: String,
    pub chain_id: String,
    pub params: serde_json::Value,
}

/// A WalletConnect session manager driving one relay connection.
pub struct WcManager<T: wc::RelayTransport> {
    client: wc::RelayClient<T>,
    /// Pending `wc_sessionPropose` ids keyed by pairing topic (mirrors Go's
    /// `proposalsByPairing`) so `reject` can address the right proposal.
    pending_proposals: std::collections::HashMap<String, i64>,
    /// JSON-RPC ids of the peer requests already processed on each topic, so a
    /// frame replayed by the relay (or anyone who captured it) is not acted on
    /// twice. Bounded to [`SEEN_IDS_PER_TOPIC`] per topic; in-memory only.
    seen_ids: std::collections::HashMap<String, std::collections::VecDeque<i64>>,
    /// `wc_sessionRequest`s that passed the namespace checks and wait for
    /// `WalletConnect:handle`, per session topic. In-memory only.
    pending_requests: std::collections::HashMap<String, std::collections::VecDeque<PendingWcRequest>>,
    /// Keepalive pings and idle detection for the relay connection (see
    /// [`Self::keepalive`]).
    keepalive: wc::KeepaliveConfig,
}

impl<T: wc::RelayTransport> WcManager<T> {
    pub fn new(transport: T) -> Self {
        WcManager {
            client: wc::RelayClient::new(transport),
            pending_proposals: std::collections::HashMap::new(),
            seen_ids: std::collections::HashMap::new(),
            pending_requests: std::collections::HashMap::new(),
            keepalive: wc::KeepaliveConfig::default(),
        }
    }

    /// Set the keepalive ping interval and idle timeout (the default is
    /// [`wc::KeepaliveConfig::default`]; [`wc::KeepaliveConfig::disabled`]
    /// turns both off). Applies to this and every later connection.
    pub fn set_keepalive(&mut self, cfg: wc::KeepaliveConfig) {
        self.keepalive = cfg;
    }

    pub fn keepalive_config(&self) -> wc::KeepaliveConfig {
        self.keepalive
    }

    /// One keepalive tick (the relay reader runs it after every poll): ping
    /// the relay when due, and mark the connection dropped once it has been
    /// silent past the timeout, so [`Self::transport_closed`] reports it and
    /// the reader reconnects. Returns whether the connection is dropped.
    pub fn keepalive(&mut self, now: std::time::Instant) -> bool {
        self.client.keepalive(&self.keepalive, now)
    }

    /// Whether the connection was dropped for silence (rather than closed
    /// by the relay or a socket error).
    pub fn idle_timed_out(&self) -> bool {
        self.client.idle_timed_out()
    }

    /// Subscribe to the topic of every stored, unexpired active session (on
    /// `WalletConnect:start`): a new relay connection has no subscriptions, so
    /// without this, sessions approved before an app restart or reconnect
    /// would receive nothing. Returns how many topics were subscribed.
    pub fn resubscribe_active(&mut self, env: &Env) -> Result<usize> {
        let now = now_unix();
        let mut n = 0;
        for s in wc_session::list_by_state(env, "active")? {
            if !s.is_expired(now) {
                self.client.subscribe(&s.topic)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Whether the relay connection is gone and a new one must be dialled:
    /// closed by the relay, failed, or silent past the keepalive timeout.
    pub fn transport_closed(&self) -> bool {
        self.client.is_closed()
    }

    /// Carry on over a new relay connection after the previous one dropped:
    /// swap in `transport`, then subscribe again to every live session topic
    /// ([`Self::resubscribe_active`]) and to every pairing still waiting for
    /// its proposal (a relay subscription does not outlive its connection).
    /// Pending proposals and queued requests are kept: they are answered by
    /// publishing, which works on the new connection. Returns how many topics
    /// were subscribed.
    pub fn reconnect(&mut self, env: &Env, transport: T) -> Result<usize> {
        self.client = wc::RelayClient::new(transport);
        let mut n = self.resubscribe_active(env)?;
        let now = now_unix();
        for s in wc_session::list_by_state(env, "pairing")? {
            if !s.is_expired(now) {
                self.client.subscribe(&s.topic)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// `WalletConnect:pair`: parse the pairing URI, generate the wallet's
    /// proposal keypair, persist the pairing session, and subscribe to its
    /// topic. Returns the pairing topic.
    pub fn pair(&mut self, env: &Env, uri: &str) -> Result<String> {
        let p = wc::parse_pairing_uri(uri)?;
        let (self_priv, self_pub) = wc::new_x25519_keypair();
        wc_session::create_pairing(
            env,
            &p.topic,
            &b64url(&p.sym_key),
            &b64url(&self_priv),
            &b64url(&self_pub),
        )?;
        self.client.subscribe(&p.topic)?;
        Ok(p.topic)
    }

    /// Poll one inbound relay frame, decrypt it under the owning session's keys,
    /// and classify it. Returns `(topic, message)` — the session topic the frame
    /// arrived on and the decoded WalletConnect message.
    pub fn pump(&mut self, env: &Env) -> Result<Option<(String, wc::WcInbound)>> {
        let frame = self.client.poll()?;
        let (topic, message) = match frame {
            Some(wc::RelayFrame::Subscription { topic, message, .. }) => (topic, message),
            _ => return Ok(None),
        };
        let s = wc_session::fetch_by_topic(env, &topic)?
            .ok_or_else(|| Error::Env(format!("inbound for unknown topic {topic}")))?;
        // Only a live row takes traffic: a disconnected (or consumed-pairing)
        // row's keys must not keep authenticating frames, and neither may a row
        // past its expiry — that one is torn down on the spot.
        if s.state != "pairing" && s.state != "active" {
            return Err(Error::Env(format!("inbound on {} session dropped", s.state)));
        }
        if s.is_expired(now_unix()) {
            wc_session::set_state(env, &s.id, "disconnected")?;
            self.forget_topic(env, &topic)?;
            return Err(Error::Env("inbound on expired session dropped".into()));
        }
        let sym: [u8; 32] = b64url_decode(&s.sym_key)?
            .try_into()
            .map_err(|_| Error::Env("session symKey not 32 bytes".into()))?;
        // Only Type-0 (symmetric) envelopes are accepted, on every topic. Nothing
        // in the wallet-side Sign flow is Type-1: `wc_sessionPropose` arrives
        // Type-0 under the pairing symKey, and the wallet's proposal public key
        // is not disclosed to anyone until the approve response, after which all
        // traffic is Type-0 on the session topic. Offering the proposal private
        // key here would only let a frame bypass the pairing symKey (the sole
        // thing authenticating the dApp), so it is never offered.
        let active = s.state == "active";
        let inbound = wc::process_inbound(&sym, None, active, &message)?;
        // Replay protection: every peer request (anything but a reply to one of
        // ours) is processed at most once per topic. The id is only recorded
        // after the envelope authenticated, so garbage cannot poison the set.
        let request_id = match &inbound {
            wc::WcInbound::Response { .. } => None,
            wc::WcInbound::Propose { id, .. }
            | wc::WcInbound::Settle { id }
            | wc::WcInbound::Request { id, .. }
            | wc::WcInbound::Delete { id }
            | wc::WcInbound::Other { id, .. } => Some(*id),
        };
        if let Some(id) = request_id {
            if !self.first_sighting(&topic, id) {
                return Ok(None);
            }
        }
        match &inbound {
            // A proposal only makes sense on a pairing topic; track it so a
            // later reject can address it.
            wc::WcInbound::Propose { id, .. } => {
                if active {
                    return Err(Error::Env("wc_sessionPropose on a settled session dropped".into()));
                }
                self.pending_proposals.insert(topic.clone(), *id);
            }
            // Requests only exist inside a settled session.
            wc::WcInbound::Request { .. } if !active => {
                return Err(Error::Env("wc_sessionRequest on a pairing topic dropped".into()));
            }
            // …and only for the chains + methods that session approved. Anything
            // else is answered here with the WalletConnect error and never
            // reaches the host.
            wc::WcInbound::Request { id, method, chain_id, params } => {
                let violation = wc::request_violation(&s.namespaces, chain_id, method)
                    .or_else(|| wc::request_account_violation(&s.namespaces, chain_id, method, params));
                if let Some((code, msg)) = violation {
                    let rpc = wc::build_jsonrpc_error(*id, code, msg);
                    let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
                    self.client.publish(&topic, &env0, wc::TAG_SESSION_RESPONSE, 0)?;
                    return Ok(None);
                }
                // Hold it for `WalletConnect:handle`, which routes it through
                // the Web3:request approval pipeline under `wc:<topic>`.
                // Past the cap the oldest unhandled request is dropped and its
                // peer told so.
                let queue = self.pending_requests.entry(topic.clone()).or_default();
                let evicted = if queue.len() >= PENDING_REQUESTS_PER_TOPIC { queue.pop_front() } else { None };
                if let Some(old) = evicted {
                    let rpc = wc::build_jsonrpc_error(old.id, -32005, "Request dropped: too many pending requests");
                    let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
                    self.client.publish(&topic, &env0, wc::TAG_SESSION_RESPONSE, 0)?;
                }
                self.pending_requests.entry(topic.clone()).or_default().push_back(PendingWcRequest {
                    topic: topic.clone(),
                    id: *id,
                    method: method.clone(),
                    chain_id: chain_id.clone(),
                    params: params.clone(),
                });
            }
            // The peer ended the session (Go `handleSessionDelete`): tear it
            // down locally so its keys stop being accepted.
            wc::WcInbound::Delete { .. } => {
                wc_session::set_state(env, &s.id, "disconnected")?;
                self.forget_topic(env, &topic)?;
            }
            _ => {}
        }
        Ok(Some((topic, inbound)))
    }

    /// Record `id` as seen on `topic`; false when it was already there (a
    /// replay). Keeps the newest [`SEEN_IDS_PER_TOPIC`] ids per topic.
    fn first_sighting(&mut self, topic: &str, id: i64) -> bool {
        let seen = self.seen_ids.entry(topic.to_owned()).or_default();
        if seen.contains(&id) {
            return false;
        }
        if seen.len() >= SEEN_IDS_PER_TOPIC {
            seen.pop_front();
        }
        seen.push_back(id);
        true
    }

    /// `WalletConnect:approveSession`: settle a pending proposal. Derives the
    /// session key from the proposer's X25519 pubkey, subscribes + persists the
    /// active session, publishes `wc_sessionSettle` on the session topic, and the
    /// proposal response on the pairing topic. Returns the session topic.
    pub fn approve(
        &mut self,
        env: &Env,
        pairing_topic: &str,
        proposal_id: i64,
        proposal: &serde_json::Value,
        accounts: &[String],
        methods: &[String],
        events: &[String],
    ) -> Result<String> {
        let pairing = wc_session::fetch_by_topic(env, pairing_topic)?
            .ok_or_else(|| Error::Env("pairing session not found".into()))?;
        let now = now_unix();
        self.check_pairing_live(env, &pairing, now)?;
        let pairing_sym: [u8; 32] = b64url_decode(&pairing.sym_key)?
            .try_into()
            .map_err(|_| Error::Env("pairing symKey not 32 bytes".into()))?;
        let self_priv: [u8; 32] = b64url_decode(&pairing.self_priv)?
            .try_into()
            .map_err(|_| Error::Env("pairing selfPriv not 32 bytes".into()))?;
        let self_pub = wc::x25519_public(&self_priv);

        // Derive the session key from the proposer's X25519 public key.
        let peer_pub_str = proposal
            .get("proposer")
            .and_then(|p| p.get("publicKey"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Env("proposal missing proposer.publicKey".into()))?;
        let peer_pub = wc::decode_pubkey32(peer_pub_str)
            .ok_or_else(|| Error::Env("bad proposer publicKey".into()))?;
        // Fails for a small-order proposer key (all-zero shared secret), which
        // would otherwise settle the session under a publicly computable key.
        let session_sym = wc::derive_sym_key(&self_priv, &peer_pub)?;
        let session_topic = wc::derive_topic(&session_sym);

        let namespaces = wc::build_namespaces(proposal, accounts, methods, events);
        // WC v2 `expiry` is an ABSOLUTE Unix timestamp (seconds); the same value
        // is stored on the row and enforced on every inbound frame.
        let expiry = now + SESSION_TTL_SECS;
        self.client.subscribe(&session_topic)?;

        // The dApp's self-described metadata (name / url / icons), shown with
        // its later requests.
        let peer_metadata = proposal
            .get("proposer")
            .and_then(|p| p.get("metadata"))
            .filter(|m| m.is_object())
            .map(|m| m.to_string())
            .unwrap_or_default();

        // Persist the active session.
        wc_session::create_active(
            env,
            &session_topic,
            pairing_topic,
            &b64url(&session_sym),
            &b64url(&self_priv),
            &b64url(&self_pub),
            &b64url(&peer_pub),
            &peer_metadata,
            &namespaces.to_string(),
            &crate::db::unix_to_rfc3339(expiry),
        )?;
        // The approved accounts become this session's connection, under the
        // synthetic origin `wc:<sessionTopic>` (never the dApp's claimed URL).
        record_wc_connections(env, &session_topic, &namespaces)?;

        // wc_sessionSettle on the session topic (Type-0 under the session key).
        let settle = serde_json::json!({
            "id": proposal_id,
            "jsonrpc": "2.0",
            "method": "wc_sessionSettle",
            "params": {
                "relay": { "protocol": "irn" },
                "controller": {
                    "publicKey": wc::hex_lower(&self_pub),
                    "metadata": { "name": "libwallet", "description": "", "url": "", "icons": [] },
                },
                "namespaces": namespaces,
                "requiredNamespaces": proposal.get("requiredNamespaces"),
                "optionalNamespaces": proposal.get("optionalNamespaces"),
                "expiry": expiry,
            },
        });
        let settle_env = wc::seal_type0(&session_sym, settle.to_string().as_bytes());
        self.client.publish(&session_topic, &settle_env, wc::TAG_SESSION_SETTLE, 0)?;

        // The proposal response on the pairing topic (Type-0 under the pairing key).
        let response = serde_json::json!({
            "id": proposal_id,
            "jsonrpc": "2.0",
            "result": {
                "relay": { "protocol": "irn" },
                "responderPublicKey": wc::hex_lower(&self_pub),
            },
        });
        let resp_env = wc::seal_type0(&pairing_sym, response.to_string().as_bytes());
        self.client.publish(pairing_topic, &resp_env, wc::TAG_SESSION_SETTLE, 0)?;

        // The pairing has served its purpose: retire it so its symKey stops
        // authenticating further proposals.
        self.pending_proposals.remove(pairing_topic);
        self.seen_ids.remove(pairing_topic);
        wc_session::set_state(env, &pairing.id, "disconnected")?;
        Ok(session_topic)
    }

    /// `WalletConnect:rejectSession`: publish a JSON-RPC error for the pending
    /// proposal on `pairing_topic` (Go `RejectProposal`). Defaults: code 5000,
    /// message "User rejected".
    pub fn reject(&mut self, env: &Env, pairing_topic: &str, code: i64, message: &str) -> Result<()> {
        let proposal_id = self
            .pending_proposals
            .remove(pairing_topic)
            .ok_or_else(|| Error::Env("no pending proposal on that pairing topic".into()))?;
        let pairing = wc_session::fetch_by_topic(env, pairing_topic)?
            .ok_or_else(|| Error::Env("pairing session not found".into()))?;
        self.check_pairing_live(env, &pairing, now_unix())?;
        let sym: [u8; 32] = b64url_decode(&pairing.sym_key)?
            .try_into()
            .map_err(|_| Error::Env("pairing symKey not 32 bytes".into()))?;
        let code = if code == 0 { 5000 } else { code };
        let message = if message.is_empty() { "User rejected" } else { message };
        let rpc = wc::build_jsonrpc_error(proposal_id, code, message);
        let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
        // Retire the pairing whether or not the publish goes through — the
        // proposal is consumed either way.
        wc_session::set_state(env, &pairing.id, "disconnected")?;
        self.client.publish(pairing_topic, &env0, wc::TAG_SESSION_SETTLE, 0)?;
        Ok(())
    }

    /// A pairing row can only be approved/rejected while it is still in the
    /// `pairing` state and inside its TTL; an expired one is retired here.
    fn check_pairing_live(&mut self, env: &Env, pairing: &wc_session::WcSession, now: i64) -> Result<()> {
        if pairing.state != "pairing" {
            return Err(Error::Env(format!("pairing is no longer pending (state {})", pairing.state)));
        }
        if pairing.is_expired(now) {
            wc_session::set_state(env, &pairing.id, "disconnected")?;
            self.pending_proposals.remove(&pairing.topic);
            return Err(Error::Env("pairing expired".into()));
        }
        Ok(())
    }

    /// `WalletConnect:respondError`: publish a JSON-RPC error for a
    /// `wc_sessionRequest` (Go `RespondSessionError`). Default code 5000.
    pub fn respond_error(&mut self, env: &Env, topic: &str, id: i64, code: i64, message: &str) -> Result<()> {
        let sym = self.session_sym(env, topic)?;
        self.take_request(topic, id);
        let code = if code == 0 { 5000 } else { code };
        let rpc = wc::build_jsonrpc_error(id, code, message);
        let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
        self.client.publish(topic, &env0, wc::TAG_SESSION_RESPONSE, 0)?;
        Ok(())
    }

    /// `WalletConnect:emitEvent`: publish `wc_sessionEvent` on a session (Go
    /// `EmitSessionEvent`) — used for chainChanged / accountsChanged pushes.
    pub fn emit_event(&mut self, env: &Env, topic: &str, name: &str, data: serde_json::Value, chain_id: &str) -> Result<()> {
        let sym = self.session_sym(env, topic)?;
        let rpc = serde_json::json!({
            "id": rpc_id(),
            "jsonrpc": "2.0",
            "method": "wc_sessionEvent",
            "params": { "event": { "name": name, "data": data }, "chainId": chain_id },
        });
        let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
        self.client.publish(topic, &env0, wc::TAG_SESSION_EVENT, 0)?;
        Ok(())
    }

    /// `WalletConnect:disconnect`: send `wc_sessionDelete` to the peer and mark
    /// the session disconnected locally (Go `Disconnect` + `handleSessionDelete`).
    pub fn disconnect(&mut self, env: &Env, topic: &str) -> Result<()> {
        let s = wc_session::fetch_by_topic(env, topic)?
            .ok_or_else(|| Error::Env("unknown topic".into()))?;
        let sym: [u8; 32] = b64url_decode(&s.sym_key)?
            .try_into()
            .map_err(|_| Error::Env("session symKey not 32 bytes".into()))?;
        let rpc = serde_json::json!({
            "id": rpc_id(),
            "jsonrpc": "2.0",
            "method": "wc_sessionDelete",
            "params": { "code": 6000, "message": "User disconnected" },
        });
        let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
        // Best-effort publish, then always tear down locally.
        let _ = self.client.publish(topic, &env0, wc::TAG_SESSION_DELETE, 0);
        wc_session::set_state(env, &s.id, "disconnected")?;
        self.forget_topic(env, topic)?;
        Ok(())
    }

    /// Drop everything held for `topic`: pending proposal, replay set, queued
    /// requests, the `wc:<topic>` connection, and any approval prompt still
    /// open for it (rejected, so a revoked session cannot get a late approval).
    fn forget_topic(&mut self, env: &Env, topic: &str) -> Result<()> {
        self.pending_proposals.remove(topic);
        self.seen_ids.remove(topic);
        self.pending_requests.remove(topic);
        revoke_wc_connections(env, topic)
    }

    /// Take the queued `wc_sessionRequest` `id` on `topic` (each one can be
    /// handled once). None when it was never received, was already taken, or
    /// its session was torn down.
    pub fn take_request(&mut self, topic: &str, id: i64) -> Option<PendingWcRequest> {
        let queue = self.pending_requests.get_mut(topic)?;
        let pos = queue.iter().position(|r| r.id == id)?;
        queue.remove(pos)
    }

    /// The active, unexpired session on `topic`. A row that is not `active`
    /// (pairing / disconnected) is "unknown topic", as in Go's `sessionByTopic`;
    /// one past its expiry is torn down (connection included) on the spot.
    pub fn live_session(&mut self, env: &Env, topic: &str) -> Result<wc_session::WcSession> {
        let s = wc_session::fetch_by_topic(env, topic)?
            .filter(|s| s.state == "active")
            .ok_or_else(|| Error::Env("unknown topic".into()))?;
        if s.is_expired(now_unix()) {
            wc_session::set_state(env, &s.id, "disconnected")?;
            self.forget_topic(env, topic)?;
            return Err(Error::Env("session expired".into()));
        }
        Ok(s)
    }

    /// Fetch an active session by topic and decode its 32-byte symmetric key
    /// (see [`Self::live_session`]).
    fn session_sym(&mut self, env: &Env, topic: &str) -> Result<[u8; 32]> {
        let s = self.live_session(env, topic)?;
        b64url_decode(&s.sym_key)?
            .try_into()
            .map_err(|_| Error::Env("session symKey not 32 bytes".into()))
    }

    /// `WalletConnect:respond`: publish a JSON-RPC result for a `wc_sessionRequest`
    /// on an active session (Type-0 under the session key).
    pub fn respond(&mut self, env: &Env, topic: &str, id: i64, result: serde_json::Value) -> Result<()> {
        let sym = self.session_sym(env, topic)?;
        self.take_request(topic, id);
        let rpc = wc::build_jsonrpc_result(id, result);
        let env0 = wc::seal_type0(&sym, rpc.to_string().as_bytes());
        self.client.publish(topic, &env0, wc::TAG_SESSION_RESPONSE, 0)?;
        Ok(())
    }

    /// Access the underlying transport (e.g. to read what was sent, in tests).
    pub fn transport(self) -> T {
        self.client.into_transport()
    }
}

/// Format an inbound WalletConnect message as a host event JSON (broadcast by
/// the relay reader thread so the host UI can react to proposals/requests).
///
/// Proposals and requests use the event names and flat shapes the Dart client
/// subscribes to (`wc_session_propose` → `WcSessionProposal`,
/// `wc_session_request` → `WcSessionRequest`); `peer_metadata` is the session's
/// stored dApp metadata, when there is any.
pub fn inbound_event_with(topic: &str, msg: &wc::WcInbound, peer_metadata: serde_json::Value) -> String {
    let (kind, data) = match msg {
        wc::WcInbound::Propose { id, params } => (
            "wc_session_propose",
            serde_json::json!({
                "pairingTopic": topic,
                "proposalId": id,
                "proposer": params.get("proposer").and_then(|p| p.get("metadata")).cloned().unwrap_or_else(|| serde_json::json!({})),
                "proposal": params,
            }),
        ),
        wc::WcInbound::Request { id, method, chain_id, params } => (
            "wc_session_request",
            serde_json::json!({
                "topic": topic,
                "id": id,
                "method": method,
                "chainId": chain_id,
                "params": params,
                "peerMetadata": peer_metadata,
            }),
        ),
        wc::WcInbound::Settle { id } => ("wc_sessionSettle", serde_json::json!({ "topic": topic, "payload": { "id": id } })),
        wc::WcInbound::Delete { id } => ("wc_sessionDelete", serde_json::json!({ "topic": topic, "payload": { "id": id } })),
        wc::WcInbound::Response { id, error } => ("wc_response", serde_json::json!({ "topic": topic, "payload": { "id": id, "error": error } })),
        wc::WcInbound::Other { id, method } => ("wc_other", serde_json::json!({ "topic": topic, "payload": { "id": id, "method": method } })),
    };
    crate::response::event(kind, data)
}

/// [`inbound_event_with`] without session metadata.
pub fn inbound_event(topic: &str, msg: &wc::WcInbound) -> String {
    inbound_event_with(topic, msg, serde_json::json!({}))
}

/// [`inbound_event_with`], taking the dApp metadata from the stored session.
pub fn inbound_event_for(env: &Env, topic: &str, msg: &wc::WcInbound) -> String {
    let meta = wc_session::fetch_by_topic(env, topic)
        .ok()
        .flatten()
        .and_then(|row| serde_json::from_str::<serde_json::Value>(&row.peer_metadata).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    inbound_event_with(topic, msg, meta)
}

/// Create the tables the session's connection bookkeeping touches (a no-op on
/// a fully initialised Env; lets a bare test Env drive the manager).
fn ensure_connection_tables(env: &Env) -> Result<()> {
    crate::models::connected_site::init(env)?;
    crate::models::account::init(env)?;
    crate::models::request::init(env)
}

/// Record the session's approved accounts as connections of the synthetic
/// origin `wc:<topic>`, so the `Web3:request` pipeline sees exactly those
/// accounts (and nothing else) for requests on this session. `namespaces` is
/// the settled namespace object; each CAIP-10 account (`ns:ref:address`) is
/// matched to a wallet account by address (case-insensitively for `eip155`).
/// Approved accounts the wallet does not hold are skipped: nothing can be
/// signed for them anyway. Returns how many accounts were connected.
pub fn record_wc_connections(env: &Env, topic: &str, namespaces: &serde_json::Value) -> Result<usize> {
    ensure_connection_tables(env)?;
    let origin = wc_origin(topic);
    let accounts = crate::models::account::list(env)?;
    let mut linked = std::collections::BTreeSet::new();
    let entries = namespaces.as_object().into_iter().flat_map(|m| m.values());
    for caip10 in entries
        .filter_map(|e| e.get("accounts").and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(serde_json::Value::as_str)
    {
        let mut parts = caip10.splitn(3, ':');
        let (Some(ns), Some(_reference), Some(addr)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if addr.is_empty() {
            continue;
        }
        let evm = ns == "eip155";
        let found = accounts.iter().find(|a| {
            if evm {
                a.address.starts_with("0x") && a.address.eq_ignore_ascii_case(addr)
            } else {
                a.address == addr
            }
        });
        if let Some(a) = found {
            if linked.insert(a.id.clone()) {
                crate::models::connected_site::connect(env, &origin, &a.id)?;
            }
        }
    }
    Ok(linked.len())
}

/// Delete the `wc:<topic>` connection and reject any approval prompt still
/// open for it. Called when the session is disconnected (by either side),
/// expires, or is found revoked.
pub fn revoke_wc_connections(env: &Env, topic: &str) -> Result<()> {
    ensure_connection_tables(env)?;
    let origin = wc_origin(topic);
    crate::models::connected_site::delete_for_host(env, &origin)?;
    for id in crate::models::request::pending_ids_for_host(env, &origin)? {
        if crate::models::request::transition(env, &id, "pending", "rejected")? {
            env.request_resolve(&id, "rejected");
        }
    }
    Ok(())
}

/// Delete every `wc:` connection whose session is not active and unexpired
/// any more (a session that expired while the app was closed, or a row left
/// by an older build). Expired active sessions are marked disconnected.
pub fn prune_wc_connections(env: &Env) -> Result<()> {
    ensure_connection_tables(env)?;
    let now = now_unix();
    for host in crate::models::connected_site::hosts_with_prefix(env, WC_ORIGIN_PREFIX)? {
        let topic = &host[WC_ORIGIN_PREFIX.len()..];
        let live = match wc_session::fetch_by_topic(env, topic)? {
            Some(s) if s.state == "active" && !s.is_expired(now) => true,
            Some(s) if s.state == "active" => {
                wc_session::set_state(env, &s.id, "disconnected")?;
                false
            }
            _ => false,
        };
        if !live {
            revoke_wc_connections(env, topic)?;
        }
    }
    Ok(())
}

/// The dApp's self-reported metadata for a `wc:<topic>` origin, as an
/// UNVERIFIED display object for approval prompts:
/// `{name, url, icons, verified: false, note}`. Nothing in it was checked:
/// any dApp can claim any name, URL or icon in its proposal. Strings are
/// length-capped and at most four `https:` icon URLs are kept. None for an
/// origin that is not `wc:` or a session without metadata.
pub fn claimed_peer(env: &Env, origin: &str) -> Option<serde_json::Value> {
    let topic = origin.strip_prefix(WC_ORIGIN_PREFIX)?;
    let row = wc_session::fetch_by_topic(env, topic).ok().flatten()?;
    let meta: serde_json::Value = serde_json::from_str(&row.peer_metadata).ok()?;
    let cap = |v: Option<&serde_json::Value>, max: usize| -> String {
        v.and_then(serde_json::Value::as_str).unwrap_or("").chars().take(max).collect()
    };
    let icons: Vec<String> = meta
        .get("icons")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .filter(|u| u.starts_with("https://") && u.len() <= 512)
                .take(4)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some(serde_json::json!({
        "name": cap(meta.get("name"), 100),
        "url": cap(meta.get("url"), 512),
        "icons": icons,
        "verified": false,
        "note": "Self-reported by the WalletConnect peer; not verified. The request's origin is the session (wc:<topic>), not this URL.",
    }))
}

/// `KvConfig` key of the relay client key: the 32-byte Ed25519 seed whose
/// `did:key` is this wallet's client id on the WalletConnect relay.
pub const RELAY_CLIENT_KEY_CONFIG: &str = "wc_relay_client_key";

/// The relay client key, generated on first use and persisted in the config
/// store so the relay sees one stable client id (it keys the wallet's offline
/// mailbox on it).
///
/// That id is linkable: every connection this wallet makes, with any project
/// id and for any dApp, presents the same `did:key` to the relay operator.
/// [`rotate_relay_client_key`] replaces it (`WalletConnect:start
/// {RotateClientId: true}`); messages the relay was holding for the old id
/// are then not delivered. The seed is stored like the rest of `KvConfig`
/// (not under the vault): it authenticates to the relay only and controls no
/// funds.
pub fn relay_client_key(env: &Env) -> Result<purecrypto::ec::ed25519::Ed25519PrivateKey> {
    if let Some(raw) = env.config_get(RELAY_CLIENT_KEY_CONFIG)? {
        if let Ok(seed) = <[u8; 32]>::try_from(raw.as_slice()) {
            return Ok(purecrypto::ec::ed25519::Ed25519PrivateKey::from_bytes(seed));
        }
    }
    rotate_relay_client_key(env)
}

/// Generate and persist a new relay client key, replacing the old one (a new,
/// unlinkable relay client id from the next connection on).
pub fn rotate_relay_client_key(env: &Env) -> Result<purecrypto::ec::ed25519::Ed25519PrivateKey> {
    let key = purecrypto::ec::ed25519::Ed25519PrivateKey::generate(&mut purecrypto::rng::OsRng);
    let mut seed = key.to_bytes();
    let stored = env.config_set(RELAY_CLIENT_KEY_CONFIG, &seed);
    seed.fill(0);
    stored?;
    Ok(key)
}

/// The current Unix time in seconds (session / pairing expiry checks).
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A JSON-RPC id for outbound notifications (Go uses `time.Now().UnixNano()`).
fn rpc_id() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| Error::Env(format!("base64: {e}")))
}
