# WalletConnect v2 integration guide

libwallet ships a full WalletConnect v2 wallet-side implementation — the
relay WebSocket client, envelope crypto (ChaCha20-Poly1305 +
X25519/HKDF), session persistence (SQL-backed, restart-safe), and the
pair/propose/settle/request/event/delete message flow. What the host app
has to wire is the UI.

Pair with the WebView guide: the WebView guide covers in-app dApps
(injected providers); this covers out-of-app dApps (the user scans a
QR or pastes a `wc:…` URI).

## Prerequisites

- A WalletConnect Cloud `projectId` — register once at
  `cloud.walletconnect.com`. Needed for relay access.
- Keep the projectId in platform config; don't hardcode in source.

## Step 1 — start the relay

```dart
final clientId = await client.walletConnect.start(projectId: myProjectId);
```

This connects to the public relay (`wss://relay.walletconnect.org`),
authenticates, and starts the reader that turns relay traffic into
`wc_session_propose` / `wc_session_request` events. Call it once at app
startup.

- **TLS.** `wss://` runs over libwallet's pure-Rust TLS stack (rsurl's
  purecrypto backend, TLS 1.2/1.3). The certificate chain must lead to
  one of the Mozilla-derived roots libwallet embeds (the `cacrt` bundle
  every libwallet HTTPS request uses; the OS store is not read) and must
  name the relay's host. Verification cannot be turned off.
- **Authentication.** The relay requires the `projectId` and an `auth`
  token on the connection URL. libwallet signs that token (an EdDSA
  did-jwt: issuer `did:key` of the relay client key, audience the relay
  URL, one-day lifetime, a fresh random `sub` per connection) with an
  Ed25519 key it generates on first use and keeps in its config store.
  `start` returns that key's `did:key`, the wallet's relay client id.
- **Other relays.** Pass `relayUrl` to use another relay: `wss://` for
  a real one, `ws://` for a local or test relay. With an explicit
  `relayUrl` and an empty `projectId`, libwallet dials the URL without
  any authentication.

```dart
// Local test relay, no authentication.
await client.walletConnect.start(projectId: '', relayUrl: 'ws://127.0.0.1:5555');
```

> **The relay client id is linkable.** The relay sees the same client id
> on every connection, whatever the project id or dApp. It addresses the
> wallet's offline mailbox, and it lets the relay operator tie all of
> this wallet's WalletConnect sessions together. To start over with a new
> id, call `start(projectId: …, rotateClientId: true)`. Messages the relay
> was holding for the old id are then lost, so rotate between sessions,
> not during them.

Only the native builds have a relay connection. The web wallet (wasm)
has no WalletConnect support.

### Connection drops

When the relay drops the connection (relay restart, network change,
the phone going to sleep), libwallet reconnects by itself; the host
does not call `stop()` / `start()`. On each new connection it signs a
fresh auth token (same client id, new `sub`, within the token's
lifetime) and resubscribes every active session and every pairing
still waiting for its proposal. Proposals and requests already received
stay answerable.

Attempts are spaced by jittered exponential backoff: 0.5–1 s before the
first, doubling each time, capped at 30–60 s. They go on until one
succeeds or `stop()` is called; `stop()` cancels a pending or in-flight
attempt at once. A connection that stays up 30 s resets the count.

libwallet notices a drop when the relay closes the socket, a read or
write fails, or the connection goes silent. A connection can die without
either side being told (a half-open TCP connection after a network
change, a NAT mapping that timed out): to catch that, libwallet sends
the relay a WebSocket ping every 30 s, and a connection that receives
nothing at all, not even a pong, for 60 s is treated as dropped and
reconnected like a closed one (`reconnecting`, then `connected`). The
relay's own pings are answered. Both times can be set on `start()`:

```dart
await client.walletConnect.start(
  projectId: projectId,
  pingInterval: const Duration(seconds: 20), // default 30 s; zero turns it off
  pingTimeout: const Duration(seconds: 45),  // default twice the interval
);
```

The timeout must be longer than the interval. A shorter interval notices
a dead connection sooner, at the cost of a little traffic (a ping is a
few bytes) and of waking the radio more often on a phone.

The state arrives as `wc:connection` events, as
`client.walletConnectConnection`:

```dart
client.walletConnectConnection.listen((s) {
  switch (s.state) {
    case WcConnectionState.connected:
      hideBanner();
    case WcConnectionState.reconnecting:
      // s.attempt: 1, 2, …; s.delay: wait before this attempt.
      showBanner('WalletConnect offline, retrying (attempt ${s.attempt})');
    case WcConnectionState.stopped:
    case WcConnectionState.unknown:
      hideBanner();
  }
});
```

| `state` | `attempt` | `delayMs` | When |
|---|---|---|---|
| `connected` | 0 | — | `start()` succeeded |
| `reconnecting` | 1, 2, … | backoff before this attempt | the relay dropped the connection, or the previous attempt failed |
| `connected` | the attempt that succeeded | — | reconnected and resubscribed |
| `stopped` | 0 | — | `stop()` (or the client was destroyed) |

Messages a dApp publishes while the wallet is offline are kept by the
relay for their TTL and delivered once the topic is resubscribed.

## Step 2 — pair

When the user scans a QR code or pastes a `wc:TOPIC@2?...` URI:

```dart
final pairingTopic = await client.walletConnect.pair(uri);
```

The relay subscription is now live on the pairing topic; the dApp's
`wc_sessionPropose` message will arrive shortly.

## Step 3 — handle the proposal

```dart
client.walletConnectProposals.listen((proposal) async {
  final ok = await showConnectSheet(
    // Self-reported by the dApp and UNVERIFIED: show as
    // "claims to be <url> (unverified)", never as a verified origin.
    claimedName: proposal.name,
    claimedUrl: proposal.url,
    request: proposal.proposal, // shows requested chains/methods/events
  );
  if (!ok) {
    await client.walletConnect.rejectSession(proposal.pairingTopic);
    return;
  }
  final sessionTopic = await client.walletConnect.approveSession(
    proposal,
    accounts: [
      // CAIP-10: <namespace>:<chainId>:<address>
      'eip155:1:0xd8da6bf26964af9d7eed9e03e53415d37aa96045',
      // 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:SomeBase58Pubkey',
    ],
    // Restrict to what libwallet implements; never offer eth_sign.
    methods: ['personal_sign', 'eth_signTypedData_v4', 'eth_sendTransaction'],
  );
});
```

After `approveSession`, libwallet generates the session X25519 keypair,
derives the session symKey via ECDH + HKDF, subscribes to the session
topic, emits `wc_sessionSettle` on it, and replies to the pairing-topic
proposal. The session is now `active` and persists across restarts.

It also records the approved accounts as the **connection of the
synthetic origin `wc:<sessionTopic>`**. That is the session's identity
for every later request: the topic is derived from the key the wallet
agreed with this peer, whereas the dApp's metadata URL is whatever the
dApp chose to write. The connection shows up in `client.web3Connections`
(host `wc:…`) next to WebView sites. Approved accounts the wallet does
not hold are not connected (nothing could be signed for them).

## Step 4 — handle session requests

```dart
client.walletConnectRequests.listen((req) async {
  try {
    await client.walletConnect.handle(req);
  } on LibwalletException {
    // Refused or rejected; libwallet has already answered the dApp.
  }
});
```

`handle` names the request by topic and id; libwallet uses the method
and params it received itself, so the app cannot alter them. It then:

1. checks the session is active and unexpired and that its
   `wc:<topic>` connection still exists (otherwise the dApp gets 4100
   and, for a revoked connection, the session is ended);
2. refuses an EVM request whose `chainId` is not the wallet's current
   network (4901: switch networks first);
3. runs the request through the **same pipeline as `Web3:request`**,
   with the origin `wc:<topic>`: `eth_accounts` / `eth_requestAccounts`
   answer the session's accounts, privileged methods (`personal_sign`,
   `eth_signTypedData*`, `eth_sendTransaction`, chain switch / add,
   Solana sign*, mpurse sign*) raise a prompt on
   `client.pendingRequests`, and refused methods (`eth_sign`,
   `personal_*` / `admin_*` node methods, …) are refused with 4200;
4. publishes the result or the error to the dApp (a user rejection is
   sent as WalletConnect's 5000 "User rejected.").

`handle` blocks while the user decides, like `web3.request`. Do not
call `respond` / `respondError` for a request you passed to `handle`.
`respond` remains for methods your app implements itself; never use it
to answer a signing or sending method.

### The prompt

Wire `client.pendingRequests` exactly as for the WebView. For a
WalletConnect request:

- `req.host` is `wc:<topic>` and `req.isWalletConnect` is true. Show it
  as "WalletConnect session", not as a web origin.
- `req.claimedPeer` carries the dApp's **self-reported** `name`, `url`
  and `icons` (`https:` only, at most four), with `verified: false`.
  Show it as "claims to be example.com (unverified)", framed apart from
  wallet text. Do not load the icons without the user's consent.

## Step 5 — push chain / account updates

When the user changes networks or connected accounts, tell every active
session so the dApp re-renders:

```dart
Future<void> pushChain(String caip2ChainId, String hexChainId) async {
  final sessions = await client.walletConnect.sessions();
  for (final s in sessions.where((s) => s.isActive)) {
    await client.walletConnect.emitEvent(
      topic: s.topic,
      name: 'chainChanged',
      data: hexChainId,        // EIP-1193 shape
      chainId: caip2ChainId,   // required CAIP-2 routing hint
    );
  }
}
```

Similarly `name: 'accountsChanged'` with a `['0xabc…']` list.

## Step 6 — disconnect (revoke)

```dart
await client.walletConnect.disconnect(session.topic);
```

Sends `wc_sessionDelete` to the dApp, marks the session disconnected
locally, deletes its `wc:<topic>` connection and rejects any prompt
still open for it. Later requests on the session are refused. It works
even when the relay is not started (the dApp is then not told).

The same revoke happens when the dApp disconnects, when the session
expires (7 days), and when the user deletes the session's rows from
the connected-sites screen (`Web3/Connection` DELETE): the next request
gets 4100 and the session is ended. Build one "Connected sites" screen
that lists both WebView sites and `wc:` sessions.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `ProjectId required for the public relay` | No projectId passed; register at cloud.walletconnect.com |
| `ws handshake: HTTP error: 401 Unauthorized` | The relay refused the projectId or token: check the projectId (and any allow-list on it in WalletConnect Cloud) |
| `relay TLS …: UnknownIssuer` / `BadCertificate` | The relay's certificate does not chain to a trusted root or does not name the relay's host (a TLS-intercepting proxy does this). libwallet will not connect |
| dApp QR shows "trying to connect" forever | Wallet and dApp are on different relays, or the wallet is offline: `walletConnectConnection` reports `reconnecting` until the relay is reachable again |
| Proposals arrive but session never settles | dApp rejected your accounts — inspect the `requiredNamespaces` field and make sure your CAIP-10 accounts match every `eip155:*` / `solana:*` chain the dApp asked for |
| `unknown topic` on `respond` | Session expired (7-day default) or was disconnected — fetch with `sessions()` to confirm |
| `handle` fails with 4100 | The session is no longer active, or its `wc:` connection was revoked |
| `handle` fails with 4901 | The request's `chainId` is not the wallet's current network: switch networks (`Network:setCurrent`) and let the dApp retry |
| `handle` fails with 400 "no such pending WalletConnect request" | Already handled, never received on that session, or dropped (more than 32 unhandled requests queue per session) |
| `relay URL … must start with ws:// or wss://` | Malformed `relayUrl` |

## Security notes

- libwallet's stored Ed25519 relay client key lets the same wallet
  re-authenticate with the relay after restart. It's never shared with
  dApps and never leaves the device; only its public key (the client id)
  is sent to the relay. It controls no funds and is stored in the config
  store, not the vault. The client id is linkable across sessions; see
  Step 1 for rotation.
- The relay connection carries no `Origin`, bundle id or user-agent, so
  a projectId restricted to an allow-list in WalletConnect Cloud may be
  refused (untested); leave the wallet's projectId unrestricted.
- Session symmetric keys are stored in the SQL database alongside the
  rest of libwallet's state. Protect that directory at the OS level.
- `sessions()` lists active rows; one can be past its expiry until its
  next use tears it down, so filter with
  `s.expiry?.isAfter(DateTime.now())` before showing to users.
- The dApp's name, URL and icons are self-reported. libwallet never uses
  them as an origin and labels them `verified: false`; there is no
  WalletConnect Verify API check yet.
