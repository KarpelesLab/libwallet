import '../client/transport.dart';
import '../models/wc_session.dart';

/// WalletConnect v2 integration.
///
/// Covers the full lifecycle: start the relay connection, pair with a
/// dApp via a `wc:...` URI, approve/reject the resulting session
/// proposal, respond to incoming `wc_sessionRequest` messages, push
/// chain/account updates, and disconnect.
///
/// Session proposals arrive as `wc_session_propose` events on
/// `client.events` (or via the sugar `client.walletConnect.proposals`
/// stream). Each in-flight signing/send request arrives as a
/// `wc_session_request` event (see `client.walletConnect.requests`).
///
/// Typical host flow:
///
/// 1. `await client.walletConnect.start(projectId: '…');`
/// 2. User pastes a QR-scanned URI, host calls `pair(uri)`.
/// 3. A proposal arrives on `proposals` — host shows a sheet, user
///    picks accounts, then host calls `approveSession(...)` or
///    `rejectSession(...)`.
/// 4. Requests arrive on `requests`. Answer each with
///    `handle(req)`: libwallet runs it through the same approval
///    pipeline as `client.web3.request(...)`, under the session's own
///    origin `wc:<topic>` (never the dApp's claimed URL), raises the
///    usual `client.pendingRequests` prompt for privileged methods, and
///    publishes the result or error to the dApp itself.
/// 5. When the user changes the current network or connected accounts,
///    call `emitEvent(...)` on each active session so dApps see the
///    update in real time.
class WalletConnectApi {
  final Transport _conn;

  WalletConnectApi(this._conn);

  /// Open the relay WebSocket at [relayUrl]. [projectId] is the
  /// WalletConnect Cloud project id for your wallet.
  ///
  /// The Rust core currently dials plain `ws://` relays only: no TLS and
  /// no project-id authentication, so the public
  /// `wss://relay.walletconnect.com` cannot be reached yet. A second
  /// call after a successful start returns an error.
  Future<void> start({
    required String projectId,
    String? relayUrl,
  }) async {
    await _conn.request('WalletConnect:start', 'POST', {
      'ProjectID': projectId,
      if (relayUrl != null) 'RelayUrl': relayUrl,
    });
  }

  /// Close the relay connection. In-flight proposals/requests are dropped.
  Future<void> stop() async {
    await _conn.request('WalletConnect:stop', 'POST');
  }

  /// Start pairing from a `wc:TOPIC@2?relay-protocol=irn&symKey=...` URI.
  /// Returns the pairing topic. A `wc_session_propose` event will arrive
  /// shortly with the dApp's metadata.
  Future<String> pair(String uri) async {
    final data = await _conn.request('WalletConnect:pair', 'POST', {
      'Uri': uri,
    });
    return (data as Map)['pairingTopic'] as String;
  }

  /// List the active WalletConnect sessions.
  Future<List<WcSession>> sessions() async {
    final data = await _conn.request('WalletConnect:sessions', 'POST');
    if (data == null) return [];
    return (data as List)
        .map((e) => WcSession.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Approve a session [proposal] (as delivered on `proposals`).
  /// [accounts] is a CAIP-10 list, e.g.
  /// `['eip155:1:0xabc...', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:someBase58']`.
  /// [methods] and [events] let the host restrict the approved surface.
  /// With no [methods], the session offers the requested methods that
  /// `Web3:request` implements (signing, accounts, chain switching);
  /// methods libwallet refuses (`eth_sign`, `eth_decrypt`,
  /// `eth_getEncryptionPublicKey`, …) are never offered, even when listed
  /// in [methods]. With no [events], the requested events are echoed.
  ///
  /// libwallet records the approved accounts as the connection of the
  /// synthetic origin `wc:<sessionTopic>`; they are the only accounts
  /// the session's requests can use. Accounts the wallet does not hold
  /// are not connected. Returns the session topic.
  Future<String> approveSession(
    WcSessionProposal proposal, {
    required List<String> accounts,
    List<String>? methods,
    List<String>? events,
  }) async {
    final data = await _conn.request('WalletConnect:approveSession', 'POST', {
      'PairingTopic': proposal.pairingTopic,
      'ProposalId': proposal.proposalId,
      'Proposal': proposal.proposal,
      'Accounts': accounts,
      if (methods != null) 'Methods': methods,
      if (events != null) 'Events': events,
    });
    return (data as Map)['sessionTopic'] as String;
  }

  /// Reject a session proposal with a JSON-RPC error.
  Future<void> rejectSession(
    String pairingTopic, {
    int code = 5000,
    String message = 'User rejected',
  }) async {
    await _conn.request('WalletConnect:rejectSession', 'POST', {
      'PairingTopic': pairingTopic,
      'Code': code,
      'Message': message,
    });
  }

  /// Answer an incoming `wc_sessionRequest` through libwallet's approval
  /// pipeline — the WalletConnect counterpart of `client.web3.request`.
  ///
  /// libwallet looks up the request it received (by topic and id; the
  /// method and params cannot be supplied here), checks the session is
  /// active and still connected, and runs it as `Web3:request` with the
  /// origin `wc:<topic>`. Privileged methods raise the usual
  /// `client.pendingRequests` prompt, whose `claimedPeer` carries the
  /// dApp's self-reported name/url/icons, UNVERIFIED. Methods
  /// `Web3:request` refuses (`eth_sign`, …) are refused. The result or
  /// error is published to the dApp before this returns, so do not
  /// call [respond] / [respondError] for it.
  ///
  /// Blocks while the user decides. Returns the JSON-RPC result;
  /// throws `LibwalletException` when the request was refused (the dApp
  /// has already been told).
  Future<dynamic> handle(WcSessionRequest request) async {
    final data = await _conn.request('WalletConnect:handle', 'POST', {
      'Topic': request.topic,
      'Id': request.id,
    });
    return (data as Map)['result'];
  }

  /// Respond to an incoming `wc_sessionRequest` with a result you
  /// computed yourself. Bypasses the approval pipeline: use [handle]
  /// for everything libwallet implements, and never answer a signing
  /// or sending method here.
  Future<void> respond(String topic, int id, dynamic result) async {
    await _conn.request('WalletConnect:respond', 'POST', {
      'Topic': topic,
      'ID': id,
      'Result': result,
    });
  }

  /// Respond to an incoming `wc_sessionRequest` with a JSON-RPC error.
  Future<void> respondError(
    String topic,
    int id, {
    int code = 5000,
    String message = 'User rejected',
  }) async {
    await _conn.request('WalletConnect:respondError', 'POST', {
      'Topic': topic,
      'ID': id,
      'Code': code,
      'Message': message,
    });
  }

  /// Push a `wc_sessionEvent` on [topic] — used for `chainChanged` and
  /// `accountsChanged` notifications (CAIP-2 chain id, e.g. `eip155:1`).
  Future<void> emitEvent({
    required String topic,
    required String name,
    required dynamic data,
    required String chainId,
  }) async {
    await _conn.request('WalletConnect:emitEvent', 'POST', {
      'Topic': topic,
      'Name': name,
      'Data': data,
      'ChainID': chainId,
    });
  }

  /// Disconnect a session: the user's revoke. Sends `wc_sessionDelete`
  /// to the peer, marks it disconnected locally, deletes its `wc:<topic>`
  /// connection and rejects any prompt still open for it. Works without
  /// a started relay (the peer is then not told).
  Future<void> disconnect(String topic) async {
    await _conn.request('WalletConnect:disconnect', 'POST', {
      'Topic': topic,
    });
  }
}
