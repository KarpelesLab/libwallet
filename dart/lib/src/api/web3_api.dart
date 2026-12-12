import '../client/transport.dart';
import '../models/origin_check.dart';

/// Web3 JSON-RPC proxy + webview injection helper.
class Web3Api {
  final Transport _conn;

  Web3Api(this._conn);

  /// Send a Web3 JSON-RPC request. Most consumers won't call this directly
  /// — the typical use is to wire a webview's JS channel to route
  /// messages from [injectionScript] into this method.
  ///
  /// [origin] MUST be the authoritative security origin (`scheme://host`) of
  /// the frame that produced the message, read from the webview's per-frame
  /// message API — **not** the top-level page URL:
  ///
  /// - iOS/macOS (`WKScriptMessageHandler`):
  ///   `message.frameInfo.securityOrigin` → `"$protocol://$host[:$port]"`.
  /// - Android (`WebViewCompat.addWebMessageListener`):
  ///   the `sourceOrigin` argument of `onPostMessage`.
  ///
  /// This origin keys the per-site permission store: it decides which
  /// accounts the caller may see and sign with. Passing the top-level URL
  /// would let a cross-origin iframe (an embedded ad or tracker) inherit the
  /// top page's connection and enumerate the user's address. If your webview
  /// only injects into the main frame, that origin equals the page origin;
  /// this API still requires you to pass it explicitly so sub-frame injection
  /// can never be wired incorrectly by omission.
  Future<dynamic> request({
    required String origin,
    required Map<String, dynamic> query,
  }) async {
    return await _conn.request('Web3:request', 'POST', {
      'origin': origin,
      'query': query,
    });
  }

  /// How long libwallet waits for a transaction's simulation when it
  /// raises a `TransactionSignRequest` (`Web3:setSimulationTimeout`).
  /// Default 2500 ms, at most 10000; `Duration.zero` turns simulation
  /// off. When the bound is hit the request is raised anyway, with
  /// `effectsUnavailable` set. Returns the bound now in force.
  Future<Duration> setSimulationTimeout(Duration timeout) async {
    final data = await _conn.request('Web3:setSimulationTimeout', 'POST', {
      'Ms': timeout.inMilliseconds,
    });
    return Duration(milliseconds: ((data as Map)['ms'] as num).toInt());
  }

  /// Generate JavaScript to inject into a WebView. Exposes libwallet as:
  ///
  /// - **`window.ethereum`** — EIP-1193 provider, announced via EIP-6963.
  ///   Ethereum + any configured EVM chain (Polygon, BSC, Sepolia, …).
  /// - **`window.solana`** — legacy provider + minimal Wallet Standard
  ///   announce. Solana mainnet + devnet.
  /// - **`window.mpurse`** — Monacoin (https://github.com/tadajam/mpurse).
  ///   `getAddress`, `signMessage`, `signRawTransaction`,
  ///   `sendRawTransaction` all work; `sendAsset` is refused with EIP-1193
  ///   4200 (the dApp composes the Counterparty transaction and signs it
  ///   with `signRawTransaction`).
  ///
  /// For the full wiring walkthrough (outbound RPC bridge, inbound event
  /// relay, approval UI, on-navigation re-injection, testing against real
  /// dApps, common pitfalls) see
  /// `doc/webview_integration.md` in the package source, or
  /// https://github.com/KarpelesLab/libwallet/blob/master/dart/doc/webview_integration.md
  ///
  /// Short form: the script expects two host-side hooks, both wired once:
  ///
  /// 1. **Outbound**: a JS message channel named by [bridge] (e.g.
  ///    `libwalletBridge`). The host reads each `postMessage(json)`, calls
  ///    [request] with the decoded payload **plus the message's frame
  ///    `origin`** (from the per-frame message API — see [request]), and on
  ///    completion runs `webview.runJavaScript('__libwalletResolve($id,
  ///    ${jsonEncode(jsonEncode(response))})')`.
  /// 2. **Inbound**: whenever `client.jsEvents` fires (accountsChanged /
  ///    chainChanged / …), the host runs
  ///    `webview.runJavaScript('__libwalletEvent(${jsonEncode(name)},
  ///    ${jsonEncode(data)})')` and the provider re-emits it in the right
  ///    shape per standard (EIP-1193 / mpurse updateEmitter / Solana).
  ///
  /// [name] / [icon] / [rdns] / [uuid] are the EIP-6963 info fields.
  /// Per EIP-6963, [uuid] must be a UUIDv4 that uniquely identifies this
  /// provider announcement for the lifetime of the page — generate a
  /// fresh one on every injection (or on every `start` of a new WebView
  /// session). Do NOT persist it across launches. Icon is a `data:` URL
  /// (recommended — works offline and avoids leaking the user's wallet
  /// to your CDN) or HTTPS URL.
  ///
  /// [host] is accepted but not used: the script never carries the
  /// page's accounts (no autoconnect; a dApp gets them only through
  /// `eth_accounts` / `eth_requestAccounts` for its own origin).
  ///
  /// Inject the script at document start (`WKUserScript`
  /// `.atDocumentStart`, Android `addDocumentStartJavaScript`) where the
  /// WebView allows it; see the guide's Step 5.
  Future<String> injectionScript({
    required String name,
    required String rdns,
    required String uuid,
    required String icon,
    required String bridge,
    String? host,
  }) async {
    final data = await _conn.request('Web3:injectionScript', 'POST', {
      'Name': name,
      'Rdns': rdns,
      'Uuid': uuid,
      'Icon': icon,
      'Bridge': bridge,
      if (host != null) 'Host': host,
    });
    return (data as Map)['script'] as String;
  }

  /// Classify an origin (or URL) without a request: trusted / unknown /
  /// lookalike / phishing, decoded host, warnings, and whether
  /// [request] would serve it. Call it before loading a page to show a
  /// phishing interstitial (THRE-003).
  Future<OriginCheck> checkOrigin(String origin) async {
    final data = await _conn.request('Web3:checkOrigin', 'POST', {
      'Origin': origin,
    });
    return OriginCheck.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Load or replace the phishing denylist with a MetaMask
  /// `eth-phishing-detect` config (`blacklist`, `whitelist`, `fuzzylist`,
  /// `tolerance`, `version`; e.g. the decoded
  /// https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json).
  /// Pass null to clear it. The list is stored, so it keeps applying after a
  /// restart; refresh it periodically. A listed origin is refused (EIP-1193
  /// 4100) for every method, before any prompt.
  Future<PhishingListStatus> setPhishingList(Map<String, dynamic>? list) async {
    final data = await _conn.request('Web3:setPhishingList', 'POST', {
      'List': list,
    });
    return PhishingListStatus.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Status of the loaded phishing denylist.
  Future<PhishingListStatus> phishingListStatus() async {
    final data = await _conn.request('Web3:phishingListStatus', 'POST', {});
    return PhishingListStatus.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Extend (default) or, with [replace], replace the embedded trusted-dApp
  /// list. Origins must be https and match exactly (scheme, host, port).
  /// An empty list without [replace] restores the embedded list.
  Future<List<TrustedOrigin>> setTrustedOrigins(
    List<TrustedOrigin> origins, {
    bool replace = false,
  }) async {
    final data = await _conn.request('Web3:setTrustedOrigins', 'POST', {
      'Origins': origins.map((o) => o.toJson()).toList(),
      'Replace': replace,
    });
    return _trusted(data);
  }

  /// The effective trusted-dApp list.
  Future<List<TrustedOrigin>> trustedOrigins() async {
    return _trusted(await _conn.request('Web3:trustedOrigins', 'POST', {}));
  }

  static List<TrustedOrigin> _trusted(dynamic data) => (data as List)
      .whereType<Map>()
      .map((e) => TrustedOrigin.fromJson(Map<String, dynamic>.from(e)))
      .toList();

  /// Allow non-loopback `http://` origins (default false). By default
  /// [request] refuses them with EIP-1193 4100 and the injected provider
  /// does not install on a non-secure page; `localhost` / `127.0.0.1` /
  /// `::1` are always allowed. Enable only for LAN development. Re-generate
  /// the [injectionScript] after changing it.
  Future<void> setAllowInsecureOrigins(bool allow) async {
    await _conn.request('Web3:setConfig', 'POST', {
      'AllowInsecureOrigins': allow,
    });
  }

  /// Whether non-loopback `http://` origins are allowed.
  Future<bool> allowInsecureOrigins() async {
    final data = await _conn.request('Web3:getConfig', 'POST', {});
    return (data as Map)['AllowInsecureOrigins'] == true;
  }
}
