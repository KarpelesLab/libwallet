//! WalletConnect v2 envelope cryptography + pairing-URI parsing (port of the
//! deterministic parts of `wltwc`), the `irn` relay protocol client, and the
//! relay connection itself: `ws://` / `wss://` (TLS via rsurl's purecrypto
//! backend) with the relay's client authentication (`projectId` + an Ed25519
//! did-jwt). The session state machine lives in `wcmanager`.
//!
//! Envelope formats (then base64-encoded):
//!   Type 0 — `[0x00][nonce:12][ciphertext][tag:16]`, keyed by the shared symKey.
//!   Type 1 — `[0x01][senderPub:32][nonce:12][ciphertext][tag:16]`, keyed by a
//!            per-message symKey derived via X25519 + HKDF-SHA256.

use base64::Engine as _;
use purecrypto::cipher::ChaCha20Poly1305;
use purecrypto::ec::x25519::x25519;

use crate::{Error, Result};

const SYM_KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// A parsed WalletConnect v2 pairing URI
/// (`wc:<topic>@2?relay-protocol=irn&symKey=<hex>`).
#[derive(Debug, Clone)]
pub struct PairingUri {
    pub topic: String,
    pub version: String,
    pub protocol: String,
    pub sym_key: [u8; 32],
}

/// The pairing topic for a symKey: `hex(sha256(symKey))` (Go `topicFromSymKey`).
pub fn derive_topic(sym_key: &[u8; 32]) -> String {
    purecrypto::hash::sha256(sym_key).iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse and validate a WalletConnect v2 pairing URI (Go `parsePairingURI`).
/// Only v2 is accepted; the URI topic must equal the symKey-derived topic.
pub fn parse_pairing_uri(raw: &str) -> Result<PairingUri> {
    let rest = raw.strip_prefix("wc:").ok_or_else(|| Error::Env("not a wc: URI".into()))?;
    let (opaque, query) = rest.split_once('?').unwrap_or((rest, ""));
    let opaque = opaque.trim_start_matches('/'); // tolerate wc://
    let (topic, version) =
        opaque.split_once('@').ok_or_else(|| Error::Env("URI missing @version".into()))?;
    if version != "2" {
        return Err(Error::Env(format!("unsupported WalletConnect version {version}")));
    }

    let mut sym_key_hex = "";
    let mut protocol = "irn";
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "symKey" => sym_key_hex = v,
                "relay-protocol" => protocol = v,
                _ => {}
            }
        }
    }
    if sym_key_hex.is_empty() {
        return Err(Error::Env("symKey query param missing".into()));
    }
    let sym_key = decode_hex32(sym_key_hex).ok_or_else(|| Error::Env("symKey not 32-byte hex".into()))?;

    let derived = derive_topic(&sym_key);
    if topic != derived {
        return Err(Error::Env(format!("topic mismatch: URI says {topic}, derives to {derived}")));
    }
    Ok(PairingUri {
        topic: topic.to_owned(),
        version: version.to_owned(),
        protocol: protocol.to_owned(),
        sym_key,
    })
}

/// Seal a Type-0 (symmetric) envelope with an explicit nonce (deterministic).
pub fn seal_type0_with_nonce(sym_key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> String {
    let aead = ChaCha20Poly1305::new(sym_key);
    let mut buf = plaintext.to_vec();
    let tag = aead.encrypt(nonce, &[], &mut buf);
    let mut env = Vec::with_capacity(1 + NONCE_SIZE + buf.len() + TAG_SIZE);
    env.push(0x00);
    env.extend_from_slice(nonce);
    env.extend_from_slice(&buf);
    env.extend_from_slice(&tag);
    base64::engine::general_purpose::STANDARD.encode(env)
}

/// The X25519 public key for a private scalar.
pub fn x25519_public(priv_key: &[u8; 32]) -> [u8; 32] {
    x25519(priv_key, &X25519_BASEPOINT)
}

/// A fresh random X25519 keypair `(private, public)` (the wallet's per-session
/// proposal keypair).
pub fn new_x25519_keypair() -> ([u8; 32], [u8; 32]) {
    use purecrypto::rng::RngCore;
    let mut priv_key = [0u8; 32];
    purecrypto::rng::OsRng.fill_bytes(&mut priv_key);
    let pub_key = x25519_public(&priv_key);
    (priv_key, pub_key)
}

/// Seal a Type-0 envelope with a fresh random nonce (production path).
pub fn seal_type0(sym_key: &[u8; 32], plaintext: &[u8]) -> String {
    use purecrypto::rng::RngCore;
    let mut nonce = [0u8; 12];
    purecrypto::rng::OsRng.fill_bytes(&mut nonce);
    seal_type0_with_nonce(sym_key, &nonce, plaintext)
}

/// Lowercase-hex encode (WC uses hex for public keys in JSON-RPC bodies).
pub fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decode a hex or base64url 32-byte public key (Go `hexOrB64Decode`).
pub fn decode_pubkey32(s: &str) -> Option<[u8; 32]> {
    if s.len() == 64 {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        return Some(out);
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()?.try_into().ok()
}

/// Derive the per-message symKey for a Type-1 envelope: `HKDF-SHA256(X25519(priv,
/// peerPub))` with empty salt/info (Go `deriveSymKey`).
///
/// Fails when the X25519 output is all-zero (RFC 7748 §6.1): that is what a
/// small-order peer point yields for ANY private key, so accepting it would make
/// the derived key a public constant an attacker can compute without knowing
/// either private key.
pub fn derive_sym_key(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = x25519(priv_key, peer_pub);
    // Constant-time all-zero check: fold every byte, branch once on the result.
    if shared.iter().fold(0u8, |acc, b| acc | b) == 0 {
        return Err(Error::Env("x25519: small-order peer public key (all-zero shared secret)".into()));
    }
    let mut out = [0u8; 32];
    purecrypto::kdf::hkdf::<purecrypto::hash::Sha256>(&[], &shared, &[], &mut out);
    Ok(out)
}

/// Seal a Type-1 (asymmetric) envelope from `sender_priv` to `peer_pub` with an
/// explicit nonce. Returns `(base64 envelope, sender public key)`; fails for a
/// small-order `peer_pub` (see [`derive_sym_key`]).
pub fn seal_type1_with_nonce(
    peer_pub: &[u8; 32],
    sender_priv: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<(String, [u8; 32])> {
    let sender_pub = x25519_public(sender_priv);
    let sym_key = derive_sym_key(sender_priv, peer_pub)?;
    let aead = ChaCha20Poly1305::new(&sym_key);
    let mut buf = plaintext.to_vec();
    let tag = aead.encrypt(nonce, &[], &mut buf);
    let mut env = Vec::with_capacity(1 + 32 + NONCE_SIZE + buf.len() + TAG_SIZE);
    env.push(0x01);
    env.extend_from_slice(&sender_pub);
    env.extend_from_slice(nonce);
    env.extend_from_slice(&buf);
    env.extend_from_slice(&tag);
    Ok((base64::engine::general_purpose::STANDARD.encode(env), sender_pub))
}

/// Decrypt a base64 envelope (Go `openEnvelope`). Type-0 needs `sym_key`;
/// Type-1 needs `recipient_priv` (the wallet's proposal keypair) and returns the
/// sender's public key so the caller can pin it.
pub fn open_envelope(
    sym_key: Option<&[u8; 32]>,
    recipient_priv: Option<&[u8; 32]>,
    raw: &str,
) -> Result<(Vec<u8>, Option<[u8; 32]>)> {
    let buf = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| Error::Env(format!("envelope base64: {e}")))?;
    if buf.is_empty() {
        return Err(Error::Env("envelope empty".into()));
    }
    match buf[0] {
        0x00 => {
            let key = sym_key.ok_or_else(|| Error::Env("type-0 envelope but no symKey".into()))?;
            if buf.len() < 1 + NONCE_SIZE + TAG_SIZE {
                return Err(Error::Env("type-0 envelope truncated".into()));
            }
            let nonce: [u8; 12] = buf[1..1 + NONCE_SIZE].try_into().unwrap();
            let (ct, tag) = split_ct_tag(&buf[1 + NONCE_SIZE..])?;
            let pt = decrypt(key, &nonce, ct, tag)?;
            Ok((pt, None))
        }
        0x01 => {
            let priv_key =
                recipient_priv.ok_or_else(|| Error::Env("type-1 envelope but no private key".into()))?;
            if buf.len() < 1 + SYM_KEY_SIZE + NONCE_SIZE + TAG_SIZE {
                return Err(Error::Env("type-1 envelope truncated".into()));
            }
            let sender_pub: [u8; 32] = buf[1..1 + 32].try_into().unwrap();
            let nonce: [u8; 12] = buf[1 + 32..1 + 32 + NONCE_SIZE].try_into().unwrap();
            let key = derive_sym_key(priv_key, &sender_pub)?;
            let (ct, tag) = split_ct_tag(&buf[1 + 32 + NONCE_SIZE..])?;
            let pt = decrypt(&key, &nonce, ct, tag)?;
            Ok((pt, Some(sender_pub)))
        }
        other => Err(Error::Env(format!("unknown envelope type {other}"))),
    }
}

// ── Relay JSON-RPC protocol (irn) — transport-independent message layer ──────
// The relay is a JSON-RPC 2.0 endpoint over WebSocket. These builders/parsers
// are deterministic and testable; only the socket I/O (the write/read loops)
// needs a live `irn` relay.

/// Default publish TTL in seconds (Go `irnDefaultTTL`).
pub const IRN_DEFAULT_TTL: i64 = 300;

/// Relay message tags (Go `tagSession*`).
pub const TAG_SESSION_PROPOSE: i64 = 1100;
pub const TAG_SESSION_SETTLE: i64 = 1102;
pub const TAG_SESSION_REQUEST: i64 = 1108;
pub const TAG_SESSION_RESPONSE: i64 = 1109;
pub const TAG_SESSION_EVENT: i64 = 1110;
pub const TAG_SESSION_DELETE: i64 = 1112;

/// A JSON-RPC 2.0 request for the relay.
pub fn build_relay_request(id: i64, method: &str, params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "id": id, "jsonrpc": "2.0", "method": method, "params": params })
}

/// `irn_subscribe(topic)` request.
pub fn build_subscribe(id: i64, topic: &str) -> serde_json::Value {
    build_relay_request(id, "irn_subscribe", serde_json::json!({ "topic": topic }))
}

/// `irn_publish(topic, message, tag, ttl)` request. `prompt` is set for the
/// session-propose / session-request tags (Go `Publish`). `ttl <= 0` defaults.
pub fn build_publish(id: i64, topic: &str, message: &str, tag: i64, ttl: i64) -> serde_json::Value {
    let ttl = if ttl <= 0 { IRN_DEFAULT_TTL } else { ttl };
    let prompt = tag == TAG_SESSION_PROPOSE || tag == TAG_SESSION_REQUEST;
    build_relay_request(
        id,
        "irn_publish",
        serde_json::json!({ "topic": topic, "message": message, "ttl": ttl, "tag": tag, "prompt": prompt }),
    )
}

/// The ack a subscriber sends for an inbound `irn_subscription` so the relay
/// doesn't redeliver: `{id, jsonrpc:"2.0", result:true}`.
pub fn build_ack(id: i64) -> serde_json::Value {
    serde_json::json!({ "id": id, "jsonrpc": "2.0", "result": true })
}

/// A decoded inbound relay frame.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayFrame {
    /// A reply to one of our requests.
    Response { id: i64, error: Option<String> },
    /// An inbound `irn_subscription` event carrying a topic message.
    Subscription { ack_id: i64, topic: String, message: String, tag: i64 },
    /// Anything else (ignored by the client).
    Other,
}

/// Parse an inbound relay JSON frame (Go `readLoop` peek + subscription decode).
pub fn parse_relay_frame(data: &[u8]) -> Result<RelayFrame> {
    let v: serde_json::Value =
        serde_json::from_slice(data).map_err(|e| Error::Env(format!("relay frame json: {e}")))?;
    let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
    if v.get("method").and_then(|m| m.as_str()) == Some("irn_subscription") {
        let data = v.get("params").and_then(|p| p.get("data"));
        let topic = data.and_then(|d| d.get("topic")).and_then(|t| t.as_str()).unwrap_or("").to_owned();
        let message = data.and_then(|d| d.get("message")).and_then(|m| m.as_str()).unwrap_or("").to_owned();
        let tag = data.and_then(|d| d.get("tag")).and_then(|t| t.as_i64()).unwrap_or(0);
        return Ok(RelayFrame::Subscription { ack_id: id, topic, message, tag });
    }
    if v.get("result").is_some() || v.get("error").is_some() {
        let error = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .map(|s| s.to_owned());
        return Ok(RelayFrame::Response { id, error });
    }
    Ok(RelayFrame::Other)
}

/// The relay transport: a bidirectional text-frame channel (the WebSocket to
/// the `irn` relay). Abstracted so the client loop is testable with a mock and
/// the live socket (tungstenite) is a thin impl.
pub trait RelayTransport {
    /// Send one text frame.
    fn send_text(&mut self, text: &str) -> Result<()>;
    /// Receive the next text frame, or `None` if none is available / closed.
    fn recv_text(&mut self) -> Result<Option<String>>;
    /// Whether the connection is gone for good (closed by the peer, reset, or
    /// a failed read or write), so the owner should dial a new one. Transports
    /// that cannot tell answer `false`.
    fn is_closed(&self) -> bool {
        false
    }
    /// Send a keepalive ping (a WebSocket Ping frame). Transports without
    /// one do nothing.
    fn send_ping(&mut self) -> Result<()> {
        Ok(())
    }
    /// When the last inbound frame of any kind (data, ping, pong) arrived,
    /// so the owner can tell a silent connection from a quiet one. `None`
    /// when nothing has arrived yet, or when the transport cannot tell;
    /// see [`RelayTransport::tracks_inbound`].
    fn last_inbound(&self) -> Option<std::time::Instant> {
        None
    }
    /// Whether [`RelayTransport::last_inbound`] reports real traffic. Idle
    /// detection only runs over a transport that does.
    fn tracks_inbound(&self) -> bool {
        false
    }
}

/// Keepalive and idle detection for a relay connection: send a ping every
/// `interval`, and treat the connection as dropped when nothing at all (a
/// pong, a relay ping, a data frame) has arrived for `timeout`. This is
/// what catches a connection that died without a Close frame or a socket
/// error (a half-open TCP connection, a NAT mapping that timed out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveConfig {
    /// Time between two pings. Zero disables keepalive and idle detection.
    pub interval: std::time::Duration,
    /// Silence after which the connection counts as dropped. Kept above
    /// `interval`, so a healthy relay always has a ping to answer in time.
    pub timeout: std::time::Duration,
}

/// Default time between two keepalive pings.
pub const DEFAULT_PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

impl KeepaliveConfig {
    /// Ping every `interval`; the connection drops after `timeout` without
    /// any inbound frame, two intervals when `None`. A `timeout` not above
    /// `interval` is raised to two intervals. A zero `interval` disables.
    pub fn new(interval: std::time::Duration, timeout: Option<std::time::Duration>) -> Self {
        let twice = interval.saturating_mul(2);
        let timeout = match timeout {
            Some(t) if t > interval => t,
            _ => twice,
        };
        KeepaliveConfig { interval, timeout }
    }

    /// No pings, no idle detection.
    pub fn disabled() -> Self {
        KeepaliveConfig { interval: std::time::Duration::ZERO, timeout: std::time::Duration::ZERO }
    }

    pub fn enabled(&self) -> bool {
        !self.interval.is_zero()
    }
}

impl Default for KeepaliveConfig {
    /// A ping every 30 s; dropped after 60 s without any inbound frame.
    fn default() -> Self {
        KeepaliveConfig::new(DEFAULT_PING_INTERVAL, None)
    }
}

/// Per-connection keepalive clock (see [`RelayClient::keepalive`]).
#[derive(Debug, Clone, Copy)]
struct KeepaliveClock {
    /// First keepalive tick on this connection: silence is measured from
    /// here until something arrives.
    since: std::time::Instant,
    last_ping: std::time::Instant,
}

/// A JSON-RPC relay client over a [`RelayTransport`] (Go `RelayClient`): assigns
/// request ids, subscribes/publishes, and dispatches inbound frames, auto-acking
/// `irn_subscription` events. The transport (socket) I/O is injected.
pub struct RelayClient<T: RelayTransport> {
    transport: T,
    next_id: i64,
    /// Started on the first [`Self::keepalive`] tick (not in `new`, which
    /// must not read the clock on wasm).
    keepalive: Option<KeepaliveClock>,
    /// Set once the connection went silent for longer than the keepalive
    /// timeout: it is treated as closed from then on.
    idle_timed_out: bool,
}

impl<T: RelayTransport> RelayClient<T> {
    pub fn new(transport: T) -> Self {
        RelayClient { transport, next_id: 0, keepalive: None, idle_timed_out: false }
    }

    fn check_open(&self) -> Result<()> {
        if self.idle_timed_out {
            return Err(Error::Env("relay connection timed out".into()));
        }
        Ok(())
    }

    /// One keepalive tick at `now` (the reader calls it after every poll):
    /// send a ping when `cfg.interval` has passed since the last one, and
    /// once nothing has arrived for `cfg.timeout` mark the connection
    /// dropped, so [`Self::is_closed`] reports it and the owner reconnects.
    /// Silence is measured from the last inbound frame, or from the first
    /// tick when nothing arrived since. Over a transport that does not
    /// track inbound traffic only the pings are sent. Returns whether the
    /// connection is now considered dropped. A failed ping write closes the
    /// transport (so this returns true) rather than erroring.
    pub fn keepalive(&mut self, cfg: &KeepaliveConfig, now: std::time::Instant) -> bool {
        if !cfg.enabled() || self.is_closed() {
            return self.is_closed();
        }
        let clock = self.keepalive.get_or_insert(KeepaliveClock { since: now, last_ping: now });
        if self.transport.tracks_inbound() {
            let heard = match self.transport.last_inbound() {
                Some(t) if t > clock.since => t,
                _ => clock.since,
            };
            if now.saturating_duration_since(heard) >= cfg.timeout {
                self.idle_timed_out = true;
                return true;
            }
        }
        if now.saturating_duration_since(clock.last_ping) >= cfg.interval {
            clock.last_ping = now;
            let _ = self.transport.send_ping();
        }
        self.is_closed()
    }

    /// Whether the last [`Self::keepalive`] tick found the connection silent
    /// past its timeout.
    pub fn idle_timed_out(&self) -> bool {
        self.idle_timed_out
    }

    fn next_id(&mut self) -> i64 {
        self.next_id += 1;
        self.next_id
    }

    /// `irn_subscribe(topic)` — returns the request id sent.
    pub fn subscribe(&mut self, topic: &str) -> Result<i64> {
        self.check_open()?;
        let id = self.next_id();
        self.transport.send_text(&build_subscribe(id, topic).to_string())?;
        Ok(id)
    }

    /// `irn_publish(topic, message, tag, ttl)` — returns the request id sent.
    pub fn publish(&mut self, topic: &str, message: &str, tag: i64, ttl: i64) -> Result<i64> {
        self.check_open()?;
        let id = self.next_id();
        self.transport.send_text(&build_publish(id, topic, message, tag, ttl).to_string())?;
        Ok(id)
    }

    /// Receive and parse the next relay frame, auto-acking subscription events
    /// (so the relay stops redelivering). Returns `None` when no frame is ready.
    pub fn poll(&mut self) -> Result<Option<RelayFrame>> {
        self.check_open()?;
        let raw = match self.transport.recv_text()? {
            Some(r) => r,
            None => return Ok(None),
        };
        let frame = parse_relay_frame(raw.as_bytes())?;
        if let RelayFrame::Subscription { ack_id, .. } = &frame {
            self.transport.send_text(&build_ack(*ack_id).to_string())?;
        }
        Ok(Some(frame))
    }

    /// Whether the underlying connection is gone (see
    /// [`RelayTransport::is_closed`]), or went silent past the keepalive
    /// timeout ([`Self::keepalive`]).
    pub fn is_closed(&self) -> bool {
        self.idle_timed_out || self.transport.is_closed()
    }

    /// Consume the client, returning the underlying transport.
    pub fn into_transport(self) -> T {
        self.transport
    }
}

/// A [`RelayTransport`] backed by a tungstenite WebSocket over any byte stream
/// (`S`). The caller performs the ws/wss handshake ([`connect_relay`] does it
/// for a relay URL); this wraps the resulting socket. Give the stream a read
/// timeout (or make it non-blocking) for a `recv_text` that returns `None`
/// instead of blocking.
pub struct WsTransport<S: std::io::Read + std::io::Write> {
    socket: tungstenite::WebSocket<S>,
    /// Set once a read or write failed for a reason other than "no data yet",
    /// or the peer sent a Close frame: the socket is not used again.
    closed: bool,
    /// When the last frame of any kind was read.
    last_inbound: Option<std::time::Instant>,
}

impl<S: std::io::Read + std::io::Write> WsTransport<S> {
    pub fn new(socket: tungstenite::WebSocket<S>) -> Self {
        WsTransport { socket, closed: false, last_inbound: None }
    }
}

/// Forward through a boxed transport, so the manager can be stored behind
/// `WcManager<Box<dyn RelayTransport + Send>>` in the FFI environment.
impl RelayTransport for Box<dyn RelayTransport + Send> {
    fn send_text(&mut self, text: &str) -> Result<()> {
        (**self).send_text(text)
    }
    fn recv_text(&mut self) -> Result<Option<String>> {
        (**self).recv_text()
    }
    fn is_closed(&self) -> bool {
        (**self).is_closed()
    }
    fn send_ping(&mut self) -> Result<()> {
        (**self).send_ping()
    }
    fn last_inbound(&self) -> Option<std::time::Instant> {
        (**self).last_inbound()
    }
    fn tracks_inbound(&self) -> bool {
        (**self).tracks_inbound()
    }
}

// ── Relay endpoint, client authentication and the live (ws/wss) socket ──────

/// The public WalletConnect relay, the one dApps' SDKs connect to by default.
pub const DEFAULT_RELAY_URL: &str = "wss://relay.walletconnect.org";

/// Lifetime of a relay auth JWT: one day, as the WalletConnect SDKs issue it.
/// A fresh token is minted on every connect.
pub const RELAY_AUTH_TTL_SECS: i64 = 86_400;

/// How long one `recv_text` waits for bytes before reporting "no frame yet".
/// The reader thread holds the manager lock for at most this long per poll.
const RELAY_POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(20);

/// Bound on the TCP connect, the TLS handshake, the WebSocket upgrade and any
/// later blocking write.
const RELAY_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// A parsed `ws://` / `wss://` relay URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    /// `wss://` (TLS) rather than `ws://`.
    pub tls: bool,
    /// The host, without IPv6 brackets: the TLS reference identity.
    pub host: String,
    /// The TCP port (default 443 for `wss`, 80 for `ws`).
    pub port: u16,
    /// The authority exactly as written (`host[:port]`, IPv6 bracketed).
    authority: String,
    /// Path plus query (`/…[?…]`), fragment dropped; `/` when empty.
    path_query: String,
}

impl RelayEndpoint {
    /// `ws` or `wss`.
    pub fn scheme(&self) -> &'static str {
        if self.tls { "wss" } else { "ws" }
    }

    /// The relay auth JWT's audience: `scheme://authority`, with no path or
    /// query (what the SDKs pass: their configured relay URL, e.g.
    /// `wss://relay.walletconnect.org`).
    pub fn audience(&self) -> String {
        format!("{}://{}", self.scheme(), self.authority)
    }

    /// The URL to dial (as parsed, fragment dropped).
    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme(), self.authority, self.path_query)
    }

    /// Whether the URL's query already carries `key`.
    fn has_query_key(&self, key: &str) -> bool {
        self.path_query
            .split_once('?')
            .map(|(_, q)| q.split('&').any(|kv| kv.split('=').next() == Some(key)))
            .unwrap_or(false)
    }

    /// The URL with `params` appended to its query (values percent-encoded).
    fn url_with_query(&self, params: &[(&str, &str)]) -> String {
        let mut url = self.url();
        for (i, (k, v)) in params.iter().enumerate() {
            let sep = if i == 0 && !self.path_query.contains('?') { '?' } else { '&' };
            url.push(sep);
            url.push_str(k);
            url.push('=');
            url.push_str(&query_escape(v));
        }
        url
    }

    /// `host:port` for the TCP connect (IPv6 re-bracketed).
    fn dial_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Percent-encode a query value (RFC 3986 unreserved characters pass through).
fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse a relay URL. Only `ws://` and `wss://` are accepted; userinfo is
/// refused (it would be sent nowhere useful and hides the real host).
pub fn parse_relay_url(url: &str) -> Result<RelayEndpoint> {
    let bad = |why: &str| Error::Env(format!("relay URL {url:?}: {why}"));
    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(bad("must start with ws:// or wss://"));
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let mut tail = &rest[end..];
    if let Some(i) = tail.find('#') {
        tail = &tail[..i];
    }
    if authority.contains('@') {
        return Err(bad("userinfo is not allowed"));
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let close = r.find(']').ok_or_else(|| bad("unclosed IPv6 bracket"))?;
        let after = &r[close + 1..];
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| bad("junk after IPv6 host"))?),
        };
        (&r[..close], port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(bad("missing or invalid host"));
    }
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| bad("invalid port"))?,
        None if tls => 443,
        None => 80,
    };
    let path_query = match tail {
        "" => "/".to_owned(),
        t if t.starts_with('?') => format!("/{t}"),
        t => t.to_owned(),
    };
    if path_query.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(bad("invalid path"));
    }
    Ok(RelayEndpoint { tls, host: host.to_owned(), port, authority: authority.to_owned(), path_query })
}

/// Check a WalletConnect Cloud project id: a short token of URL-safe
/// characters (they are 32 hex characters in practice).
pub fn validate_project_id(project_id: &str) -> Result<()> {
    let ok = !project_id.is_empty()
        && project_id.len() <= 128
        && project_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::Env("invalid WalletConnect project id".into()))
    }
}

/// The multicodec prefix of an Ed25519 public key (varint 0xed).
const MULTICODEC_ED25519: [u8; 2] = [0xed, 0x01];

/// The `did:key` of an Ed25519 public key (`did:key:z` + base58btc of the
/// multicodec-prefixed key): the relay's client id.
pub fn did_key_ed25519(public_key: &[u8; 32]) -> String {
    let mut b = Vec::with_capacity(34);
    b.extend_from_slice(&MULTICODEC_ED25519);
    b.extend_from_slice(public_key);
    format!("did:key:z{}", bs58::encode(b).into_string())
}

/// The relay client id (`did:key`) for a relay client key.
pub fn relay_client_id(key: &purecrypto::ec::ed25519::Ed25519PrivateKey) -> String {
    did_key_ed25519(&key.public_key().to_bytes())
}

/// The relay auth claims, in the order the WalletConnect SDKs serialize them
/// (`iss, sub, aud, iat, exp`; the spec's test vector depends on it).
#[derive(serde::Serialize)]
struct RelayAuthClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

/// Sign a relay client-auth did-jwt (WalletConnect specs: "Relay Client Auth"
/// and "Crypto Authentication"): header `{"alg":"EdDSA","typ":"JWT"}`, claims
/// `iss` = the key's `did:key`, `sub` = a per-connection nonce, `aud` = the
/// relay URL, `iat`/`exp` in seconds; base64url (no padding) parts joined by
/// `.`, the Ed25519 signature over `header.payload`.
///
/// No `act` claim: the spec's prose lists `act: "client_auth"`, but its own
/// test vector, the JS SDK (`@walletconnect/relay-auth`) and the Rust SDK
/// (`relay_rpc::auth`) all omit it, and the relay accepts their tokens.
pub fn sign_relay_jwt(
    key: &purecrypto::ec::ed25519::Ed25519PrivateKey,
    sub: &str,
    aud: &str,
    iat: i64,
    ttl_secs: i64,
) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let iss = relay_client_id(key);
    let claims = RelayAuthClaims { iss: &iss, sub, aud, iat, exp: iat + ttl_secs };
    let header = b64.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let payload = b64.encode(serde_json::to_vec(&claims).expect("claims serialize"));
    let message = format!("{header}.{payload}");
    let sig = key.sign(message.as_bytes()).to_bytes();
    format!("{message}.{}", b64.encode(sig))
}

/// A fresh relay auth JWT for `endpoint`: a random 32-byte hex `sub`, issued
/// now, valid for [`RELAY_AUTH_TTL_SECS`].
pub fn relay_auth_jwt(key: &purecrypto::ec::ed25519::Ed25519PrivateKey, endpoint: &RelayEndpoint) -> String {
    use purecrypto::rng::RngCore;
    let mut nonce = [0u8; 32];
    purecrypto::rng::OsRng.fill_bytes(&mut nonce);
    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    sign_relay_jwt(key, &hex_lower(&nonce), &endpoint.audience(), iat, RELAY_AUTH_TTL_SECS)
}

/// The URL to dial for an authenticated relay connection: the relay URL plus
/// `projectId=<id>&auth=<jwt>` (the query form of the relay's client auth,
/// which is what the SDKs send; no `ua`, to stay as anonymous as the relay
/// permits). The JWT's audience is the relay URL without path or query.
/// Refuses a relay URL that already carries `projectId` or `auth`.
pub fn authenticated_relay_url(
    relay_url: &str,
    project_id: &str,
    key: &purecrypto::ec::ed25519::Ed25519PrivateKey,
) -> Result<String> {
    validate_project_id(project_id)?;
    let ep = parse_relay_url(relay_url)?;
    if ep.has_query_key("projectId") || ep.has_query_key("auth") {
        return Err(Error::Env("relay URL must not carry projectId/auth itself".into()));
    }
    let jwt = relay_auth_jwt(key, &ep);
    Ok(ep.url_with_query(&[("projectId", project_id), ("auth", &jwt)]))
}

/// The byte stream under a relay WebSocket: plain TCP (`ws://`) or TLS over
/// TCP (`wss://`, rsurl's purecrypto-tls).
pub enum RelayStream {
    Plain(std::net::TcpStream),
    Tls(Box<rsurl::tls::TlsStream<std::net::TcpStream>>),
}

impl std::io::Read for RelayStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            RelayStream::Plain(s) => s.read(buf),
            RelayStream::Tls(s) => s.read(buf),
        }
    }
}

/// Writes are blocking (bounded by the 20 s write timeout) and a write that
/// fails is fatal: the TLS stream has already encrypted (and may have half
/// sent) the record, so tungstenite retrying the same bytes, as it does after
/// `WouldBlock`, would put a duplicate or torn record on the wire. A timed
/// out write is therefore reported as `BrokenPipe`, which tungstenite does
/// not retry and the transport treats as the end of the connection.
impl std::io::Write for RelayStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let r = match self {
            RelayStream::Plain(s) => s.write(buf),
            RelayStream::Tls(s) => s.write(buf),
        };
        r.map_err(fatal_write_error)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let r = match self {
            RelayStream::Plain(s) => s.flush(),
            RelayStream::Tls(s) => s.flush(),
        };
        r.map_err(fatal_write_error)
    }
}

fn fatal_write_error(e: std::io::Error) -> std::io::Error {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, format!("relay write stalled: {e}"))
        }
        _ => e,
    }
}

/// Connect a [`WsTransport`] to a `ws://` or `wss://` relay URL (dialled as
/// given: build an authenticated one with [`authenticated_relay_url`]).
///
/// `wss://` runs TLS 1.2/1.3 through rsurl's purecrypto backend with
/// verification always on: the chain must lead to a trusted root and the
/// leaf must match the URL's host (SAN DNS name or IP). `roots` replaces the
/// default trust store (the Mozilla-derived roots `cacrt` embeds, the same
/// set every rsurl HTTPS request in libwallet uses; the OS store is not
/// read); it exists so tests can trust a private CA, and is never a way to
/// skip verification.
///
/// The handshakes run blocking (bounded by a 20 s timeout); afterwards reads
/// time out after 20 ms, so `recv_text` returns `None` instead of blocking.
/// (A read timeout rather than a non-blocking socket: TLS writes must not be
/// cut short mid-record.)
pub fn connect_relay(
    url: &str,
    roots: Option<rsurl::tls::RootCertStore>,
) -> Result<WsTransport<RelayStream>> {
    use std::net::ToSocketAddrs;
    let ep = parse_relay_url(url)?;
    let dial = ep.dial_addr();
    let addrs = dial.to_socket_addrs().map_err(|e| Error::Env(format!("relay resolve {}: {e}", ep.host)))?;
    let mut last = None;
    let mut tcp = None;
    for a in addrs {
        match std::net::TcpStream::connect_timeout(&a, RELAY_IO_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        Error::Env(format!(
            "relay connect {dial}: {}",
            last.map(|e| e.to_string()).unwrap_or_else(|| "no address".into())
        ))
    })?;
    let io = |e: std::io::Error| Error::Env(format!("relay socket: {e}"));
    tcp.set_read_timeout(Some(RELAY_IO_TIMEOUT)).map_err(io)?;
    tcp.set_write_timeout(Some(RELAY_IO_TIMEOUT)).map_err(io)?;
    let _ = tcp.set_nodelay(true);
    // A handle on the same socket, to shorten the read timeout once the
    // handshakes are done (socket options are per socket, not per handle).
    let ctl = tcp.try_clone().map_err(io)?;
    let stream = if ep.tls {
        let mut opts = rsurl::tls::TlsOpts::verifying();
        opts.roots = roots;
        debug_assert!(opts.verify && opts.verify_callback.is_none());
        let tls = rsurl::tls::connect_over_tls(tcp, &ep.host, opts)
            .map_err(|e| Error::Env(format!("relay TLS {}: {e}", ep.host)))?;
        RelayStream::Tls(Box::new(tls))
    } else {
        RelayStream::Plain(tcp)
    };
    let (socket, _resp) = tungstenite::client(url, stream).map_err(|e| Error::Env(format!("ws handshake: {e}")))?;
    ctl.set_read_timeout(Some(RELAY_POLL_TIMEOUT)).map_err(io)?;
    Ok(WsTransport::new(socket))
}

/// Dials a new relay connection: what the WalletConnect reader calls to
/// reconnect after the relay dropped the previous one.
pub type RelayDialer = std::sync::Arc<dyn Fn() -> Result<Box<dyn RelayTransport + Send>> + Send + Sync>;

/// A [`RelayDialer`] for `relay_url`. With `auth` (`project id`, client key)
/// every dial builds a fresh [`authenticated_relay_url`]: a new JWT with a
/// new `sub` nonce and `iat`, so a reconnect never replays a token and never
/// presents one past its `exp`. The client key is the same on every dial,
/// so the relay sees the same client id. Without `auth` the URL is dialled
/// bare. `roots` is as for [`connect_relay`].
pub fn relay_dialer(
    relay_url: &str,
    auth: Option<(String, purecrypto::ec::ed25519::Ed25519PrivateKey)>,
    roots: Option<rsurl::tls::RootCertStore>,
) -> RelayDialer {
    let base = relay_url.to_owned();
    std::sync::Arc::new(move || {
        let url = match &auth {
            Some((project_id, key)) => authenticated_relay_url(&base, project_id, key)?,
            None => base.clone(),
        };
        let t = connect_relay(&url, roots.clone())?;
        Ok(Box::new(t) as Box<dyn RelayTransport + Send>)
    })
}

/// First reconnect delay, before jitter.
pub const RECONNECT_BASE_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Longest delay between two reconnect attempts, before jitter.
pub const RECONNECT_MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(60);

/// The wait before reconnect attempt `attempt` (1-based): exponential from
/// [`RECONNECT_BASE_DELAY`], doubling per attempt, capped at
/// [`RECONNECT_MAX_DELAY`], then jittered to between half and all of that
/// (`jitter` in `[0, 1)`), so wallets dropped together by a relay restart do
/// not all come back in the same instant.
pub fn reconnect_delay(attempt: u32, jitter: f64) -> std::time::Duration {
    let exp = attempt.saturating_sub(1).min(16);
    let full = RECONNECT_BASE_DELAY.saturating_mul(1u32 << exp).min(RECONNECT_MAX_DELAY);
    let jitter = if jitter.is_finite() { jitter.clamp(0.0, 1.0) } else { 0.0 };
    full / 2 + full.mul_f64(jitter / 2.0)
}

/// Connect to a plain `ws://` relay. Kept for callers that only dial local or
/// test relays; [`connect_relay`] handles both schemes.
pub fn connect_ws(url: &str) -> Result<WsTransport<RelayStream>> {
    if !url.starts_with("ws://") {
        return Err(Error::Env("relay URL must be ws://".into()));
    }
    connect_relay(url, None)
}

impl<S: std::io::Read + std::io::Write> RelayTransport for WsTransport<S> {
    fn send_text(&mut self, text: &str) -> Result<()> {
        if self.closed {
            return Err(Error::Env("ws send: relay connection closed".into()));
        }
        self.socket.send(tungstenite::Message::Text(text.into())).map_err(|e| {
            self.closed = true;
            Error::Env(format!("ws send: {e}"))
        })
    }

    fn recv_text(&mut self) -> Result<Option<String>> {
        if self.closed {
            return Err(Error::Env("ws read: relay connection closed".into()));
        }
        let msg = self.socket.read();
        if msg.is_ok() {
            self.last_inbound = Some(std::time::Instant::now());
        }
        match msg {
            Ok(tungstenite::Message::Text(t)) => Ok(Some(t.as_str().to_owned())),
            Ok(tungstenite::Message::Ping(_)) => {
                // tungstenite queued the Pong; send it now rather than on the
                // next read. Same lock, same blocking write as any other frame.
                match self.socket.flush() {
                    Ok(()) => Ok(None),
                    Err(tungstenite::Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                    Err(e) => {
                        self.closed = true;
                        Err(Error::Env(format!("ws pong: {e}")))
                    }
                }
            }
            Ok(tungstenite::Message::Close(_)) => {
                // tungstenite has queued the closing reply; nothing more will
                // arrive on this connection.
                self.closed = true;
                let _ = self.socket.flush();
                Ok(None)
            }
            Ok(_) => Ok(None), // pong/binary — no payload for the client
            // No bytes within the read timeout (or on a non-blocking socket).
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
            {
                Ok(None)
            }
            Err(e) => {
                self.closed = true;
                Err(Error::Env(format!("ws read: {e}")))
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed
    }

    fn send_ping(&mut self) -> Result<()> {
        if self.closed {
            return Err(Error::Env("ws ping: relay connection closed".into()));
        }
        // `send` writes and flushes the whole frame before returning (the
        // caller holds the manager lock, so no other frame interleaves).
        self.socket.send(tungstenite::Message::Ping(Default::default())).map_err(|e| {
            self.closed = true;
            Error::Env(format!("ws ping: {e}"))
        })
    }

    fn last_inbound(&self) -> Option<std::time::Instant> {
        self.last_inbound
    }

    fn tracks_inbound(&self) -> bool {
        true
    }
}

/// A decoded inbound WalletConnect JSON-RPC message (Go `handleIncoming`
/// dispatch), after the relay envelope is decrypted.
#[derive(Debug, Clone, PartialEq)]
pub enum WcInbound {
    /// `wc_sessionPropose` — a dApp requests a session.
    Propose { id: i64, params: serde_json::Value },
    /// `wc_sessionSettle` — the peer confirms the session.
    Settle { id: i64 },
    /// `wc_sessionRequest` — a signing/RPC request within a session.
    /// `chain_id` is the CAIP-2 chain the dApp is calling against
    /// (`params.chainId`, e.g. `eip155:1`); empty when the peer omitted it.
    Request { id: i64, method: String, chain_id: String, params: serde_json::Value },
    /// `wc_sessionDelete` — the peer ends the session.
    Delete { id: i64 },
    /// A JSON-RPC reply to one of our requests.
    Response { id: i64, error: Option<String> },
    /// An unrecognized method.
    Other { id: i64, method: String },
}

/// Decrypt a relay envelope and classify the WalletConnect JSON-RPC message it
/// carries (the core of Go `handleIncoming`). `active` toggles the envelope
/// type-confusion guard: a settled (active) session only accepts Type-0
/// (symmetric) envelopes, so no private key is offered and any Type-1 envelope
/// is rejected; before settle the proposal keypair is supplied for Type-1.
pub fn process_inbound(
    sym_key: &[u8; 32],
    self_priv: Option<&[u8; 32]>,
    active: bool,
    envelope: &str,
) -> Result<WcInbound> {
    let priv_for_open = if active { None } else { self_priv };
    let (plain, _sender) = open_envelope(Some(sym_key), priv_for_open, envelope)?;
    let v: serde_json::Value =
        serde_json::from_slice(&plain).map_err(|e| Error::Env(format!("wc rpc json: {e}")))?;
    let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(0);

    if v.get("result").is_some() || v.get("error").is_some() {
        let error = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .map(|s| s.to_owned());
        return Ok(WcInbound::Response { id, error });
    }
    let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = v.get("params").cloned().unwrap_or(serde_json::Value::Null);
    Ok(match method {
        "wc_sessionPropose" => WcInbound::Propose { id, params },
        "wc_sessionSettle" => WcInbound::Settle { id },
        "wc_sessionRequest" => WcInbound::Request {
            id,
            method: params.get("request").and_then(|r| r.get("method")).and_then(|m| m.as_str()).unwrap_or("").to_owned(),
            chain_id: params.get("chainId").and_then(|c| c.as_str()).unwrap_or("").to_owned(),
            params: params.get("request").and_then(|r| r.get("params")).cloned().unwrap_or(serde_json::Value::Null),
        },
        "wc_sessionDelete" => WcInbound::Delete { id },
        other => WcInbound::Other { id, method: other.to_owned() },
    })
}

/// WalletConnect v2 error: the request targets a chain the session did not
/// approve (`UNSUPPORTED_CHAINS`).
pub const ERR_UNSUPPORTED_CHAINS: i64 = 5100;
/// WalletConnect v2 error: the request uses a method the session did not
/// approve (`UNSUPPORTED_METHODS`).
pub const ERR_UNSUPPORTED_METHODS: i64 = 5101;

/// Check a `wc_sessionRequest` against the session's approved namespaces (the
/// JSON stored at approval: `{<namespace>: {accounts, methods, events, chains}}`,
/// where the key may also be a full CAIP-2 chain). Returns the WalletConnect
/// error `(code, message)` to answer with when the request's chain or method is
/// outside what was approved, or `None` when it is allowed.
///
/// Rows whose namespaces are empty or unparseable (sessions stored before
/// namespaces were recorded) are not enforced — `None` — so they keep working.
pub fn request_violation(namespaces_json: &str, chain_id: &str, method: &str) -> Option<(i64, &'static str)> {
    use serde_json::Value;
    const BAD_CHAIN: (i64, &str) = (ERR_UNSUPPORTED_CHAINS, "Unsupported chains");
    const BAD_METHOD: (i64, &str) = (ERR_UNSUPPORTED_METHODS, "Unsupported methods");

    let parsed: Value = serde_json::from_str(namespaces_json).ok()?;
    let namespaces = parsed.as_object().filter(|m| !m.is_empty())?;

    // The request must name a CAIP-2 chain (`namespace:reference`). A bare
    // namespace (`"eip155"`) would otherwise match a namespace key directly and
    // skip the chain / accounts check below.
    let (namespace, reference) = chain_id.split_once(':').unwrap_or(("", ""));
    if namespace.is_empty() || reference.is_empty() {
        return Some(BAD_CHAIN);
    }

    let entry = match namespaces.get(chain_id) {
        // Namespace keyed by the chain itself (`"eip155:1": {…}`).
        Some(e) => e,
        None => {
            let Some(e) = namespaces.get(namespace) else { return Some(BAD_CHAIN) };
            // The chain must be one the approval names, either in `chains` or
            // through an approved CAIP-10 account on it. An entry carrying
            // neither list cannot be judged and is left alone.
            let chains = e.get("chains").and_then(Value::as_array);
            let accounts = e.get("accounts").and_then(Value::as_array);
            if chains.is_some() || accounts.is_some() {
                let in_chains = chains.is_some_and(|c| c.iter().any(|v| v.as_str() == Some(chain_id)));
                let in_accounts = accounts.is_some_and(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .any(|acct| acct.strip_prefix(chain_id).is_some_and(|rest| rest.starts_with(':')))
                });
                if !in_chains && !in_accounts {
                    return Some(BAD_CHAIN);
                }
            }
            e
        }
    };
    if let Some(methods) = entry.get("methods").and_then(Value::as_array) {
        if !methods.iter().any(|m| m.as_str() == Some(method)) {
            return Some(BAD_METHOD);
        }
    }
    None
}

/// WalletConnect v2 error: the request names an account the session did not
/// approve (`UNSUPPORTED_ACCOUNTS`).
pub const ERR_UNSUPPORTED_ACCOUNTS: i64 = 5103;

/// The account a `wc_sessionRequest` asks the wallet to act as, by method:
/// `Some(Some(addr))` when the request names one, `Some(None)` when the method
/// requires one and it is missing, `None` for methods that name no account (or
/// where naming one is optional and it was left out).
fn request_account<'a>(method: &str, params: &'a serde_json::Value) -> Option<Option<&'a str>> {
    use serde_json::Value;
    let at = |i: usize| params.get(i).and_then(Value::as_str);
    match method {
        "eth_sendTransaction" | "eth_signTransaction" => {
            Some(params.get(0).and_then(|t| t.get("from")).and_then(Value::as_str))
        }
        "personal_sign" => Some(at(1)),
        "eth_sign" | "eth_signTypedData" | "eth_signTypedData_v3" | "eth_signTypedData_v4" => Some(at(0)),
        // Solana: `pubkey` is optional in the WalletConnect Solana RPC spec.
        m if m.starts_with("solana_") => params.get("pubkey").and_then(Value::as_str).map(Some),
        _ => None,
    }
}

/// Check that the account a `wc_sessionRequest` names (the `from` of
/// `eth_sendTransaction`, the address of `personal_sign` / `eth_sign` /
/// `eth_signTypedData*`, a Solana `pubkey`) is one of the session's approved
/// CAIP-10 accounts on `chain_id`. Returns the WalletConnect error to answer
/// with, or `None` when allowed.
///
/// Sessions whose namespaces are not recorded, or record no `accounts` list for
/// the chain's namespace (legacy rows), are not enforced. EVM addresses compare
/// case-insensitively (EIP-55 checksums are only a casing).
pub fn request_account_violation(
    namespaces_json: &str,
    chain_id: &str,
    method: &str,
    params: &serde_json::Value,
) -> Option<(i64, &'static str)> {
    use serde_json::Value;
    const BAD_ACCOUNT: (i64, &str) = (ERR_UNSUPPORTED_ACCOUNTS, "Unsupported accounts");

    let wanted = request_account(method, params)?;
    let parsed: Value = serde_json::from_str(namespaces_json).ok()?;
    let namespaces = parsed.as_object().filter(|m| !m.is_empty())?;
    let namespace = chain_id.split(':').next().unwrap_or("");
    let lists: Vec<&Vec<Value>> = [chain_id, namespace]
        .iter()
        .filter_map(|k| namespaces.get(*k))
        .filter_map(|e| e.get("accounts").and_then(Value::as_array))
        .collect();
    if lists.is_empty() {
        return None;
    }
    let Some(wanted) = wanted.filter(|a| !a.is_empty()) else { return Some(BAD_ACCOUNT) };
    let evm = namespace == "eip155";
    let approved = lists.iter().flat_map(|l| l.iter()).filter_map(Value::as_str).any(|caip10| {
        caip10
            .strip_prefix(chain_id)
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|addr| if evm { addr.eq_ignore_ascii_case(wanted) } else { addr == wanted })
    });
    if approved {
        None
    } else {
        Some(BAD_ACCOUNT)
    }
}

/// A JSON-RPC 2.0 success reply `{id, jsonrpc, result}` (Go response payload).
pub fn build_jsonrpc_result(id: i64, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "id": id, "jsonrpc": "2.0", "result": result })
}

/// A JSON-RPC 2.0 error reply `{id, jsonrpc, error:{code, message}}`.
pub fn build_jsonrpc_error(id: i64, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({ "id": id, "jsonrpc": "2.0", "error": { "code": code, "message": message } })
}

/// The signing / account / chain methods `Web3:request` implements itself:
/// what a session advertises when the host passes no `Methods` allow-list.
/// (Read methods are the dApp's own RPC's business over WalletConnect.)
pub const WALLET_METHODS: &[&str] = &[
    "personal_sign",
    "personal_ecRecover",
    "eth_signTypedData",
    "eth_signTypedData_v3",
    "eth_signTypedData_v4",
    "eth_sendTransaction",
    "eth_accounts",
    "eth_requestAccounts",
    "eth_chainId",
    "net_version",
    "web3_clientVersion",
    "web3_sha3",
    "wallet_switchEthereumChain",
    "wallet_addEthereumChain",
    "wallet_getPermissions",
    "wallet_requestPermissions",
    "wallet_revokePermissions",
    "solana_signMessage",
    "solana_signTransaction",
    "solana_signAndSendTransaction",
];

/// Methods `Web3:request` refuses (EIP-1193 4200) because they sign arbitrary
/// data, use or reveal key material, or name the account to the node:
/// `eth_sign`, `eth_signTransaction` and every other `eth_sign*` method it does
/// not implement, `eth_decrypt`, `eth_getEncryptionPublicKey`, `eth_coinbase`,
/// and node-side `personal_*` methods. Never advertised, even when a host's
/// allow-list names them.
pub fn is_refused_method(method: &str) -> bool {
    if WALLET_METHODS.contains(&method) {
        return false;
    }
    let m = method.to_ascii_lowercase();
    m.starts_with("eth_sign")
        || m.starts_with("personal_")
        || matches!(m.as_str(), "eth_decrypt" | "eth_getencryptionpublickey" | "eth_coinbase")
}

/// Build the session-settle `namespaces` object for an approval (Go
/// `buildNamespaces`). For each namespace in the proposal's required + optional
/// namespaces (first occurrence wins), emit `{accounts, methods, events,
/// chains}`: accounts filtered to that namespace's CAIP prefix, and methods /
/// events intersected with the wallet's allow-lists. An empty `methods`
/// allow-list means [`WALLET_METHODS`]; methods libwallet refuses
/// ([`is_refused_method`]) are dropped whatever the allow-list says. An empty
/// `events` allow-list echoes the requested events. `accounts` are CAIP-10
/// (e.g. "eip155:1:0x…").
pub fn build_namespaces(
    proposal: &serde_json::Value,
    accounts: &[String],
    methods: &[String],
    events: &[String],
) -> serde_json::Value {
    use serde_json::{Map, Value};
    let mut result = Map::new();
    for key in ["requiredNamespaces", "optionalNamespaces"] {
        let ns = match proposal.get(key).and_then(Value::as_object) {
            Some(m) => m,
            None => continue,
        };
        for (name, desc) in ns {
            if result.contains_key(name) {
                continue;
            }
            let req_methods = desc.get("methods").and_then(Value::as_array).cloned().unwrap_or_default();
            let req_events = desc.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
            let req_chains = desc.get("chains").and_then(Value::as_array).cloned().unwrap_or_default();

            let prefix = format!("{name}:");
            let ns_accounts: Vec<Value> = accounts
                .iter()
                .filter(|a| a.starts_with(&prefix))
                .map(|a| Value::String(a.clone()))
                .collect();

            let mut entry = Map::new();
            entry.insert("accounts".into(), Value::Array(ns_accounts));
            let mut ns_methods = if methods.is_empty() {
                let defaults: Vec<String> = WALLET_METHODS.iter().map(|m| (*m).to_owned()).collect();
                merge_string_list(&req_methods, &defaults)
            } else {
                merge_string_list(&req_methods, methods)
            };
            ns_methods.retain(|m| m.as_str().is_some_and(|m| !is_refused_method(m)));
            entry.insert("methods".into(), Value::Array(ns_methods));
            entry.insert("events".into(), Value::Array(merge_string_list(&req_events, events)));
            entry.insert("chains".into(), Value::Array(req_chains));
            result.insert(name.clone(), Value::Object(entry));
        }
    }
    Value::Object(result)
}

/// Intersect `requested` (JSON strings) with `allowed`, preserving requested
/// order (Go `mergeStringList`). An empty allow-list echoes the requested set.
fn merge_string_list(requested: &[serde_json::Value], allowed: &[String]) -> Vec<serde_json::Value> {
    let strs = requested.iter().filter_map(|v| v.as_str());
    if allowed.is_empty() {
        return strs.map(|s| serde_json::Value::String(s.to_owned())).collect();
    }
    strs.filter(|s| allowed.iter().any(|a| a == s))
        .map(|s| serde_json::Value::String(s.to_owned()))
        .collect()
}

fn decrypt(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>> {
    let aead = ChaCha20Poly1305::new(key);
    let mut buf = ct.to_vec();
    aead.decrypt(nonce, &[], &mut buf, tag)
        .map_err(|_| Error::Env("envelope authentication failed".into()))?;
    Ok(buf)
}

fn split_ct_tag(rest: &[u8]) -> Result<(&[u8], &[u8; 16])> {
    if rest.len() < TAG_SIZE {
        return Err(Error::Env("envelope missing tag".into()));
    }
    let (ct, tag) = rest.split_at(rest.len() - TAG_SIZE);
    Ok((ct, tag.try_into().unwrap()))
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}
