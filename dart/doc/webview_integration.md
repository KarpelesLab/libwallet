# WebView integration guide

This guide walks through wiring a Flutter/Dart WebView to libwallet so
arbitrary dApps can speak Web3 (Ethereum / Solana / Monacoin) through
the user's wallet — discovery, connection, signing, sending, and
real-time state updates.

The libwallet side is already done. What the host app has to do:

1. Ask libwallet for the injected JS blob (`client.web3.injectionScript(...)`).
2. Run it in the WebView on every page load, at document start.
3. Forward JS-initiated RPC calls to libwallet (`client.web3.request(...)`)
   and route responses back into the WebView.
4. Forward libwallet events (`client.jsEvents`) into the WebView.
5. Render the approval UI when `client.pendingRequests` fires.

Each of these is a small amount of code; skipping any of them breaks a
piece of the protocol (dApp hangs, wallet discovery fails, chain-switch
is invisible, etc.), so treat them as non-optional.

> **Security.** A dApp browser is where most wallet attacks happen. Build
> it to Coinspect's [Wallet Security Framework](https://github.com/coinspect/wallet-security-framework)
> and test it with their testing dApp ([wsf.tools](https://wsf.tools))
> before shipping. [`docs/wallet-security-framework.md`](../../docs/wallet-security-framework.md)
> lists what libwallet enforces, what your connect and signing sheets must
> show, the known gaps, and how to run the testing dApp in your WebView.

## Architecture in one diagram

```
┌─────────────────────────┐            ┌────────────────────────┐
│   dApp (inside WebView) │            │   libwallet (Go core)  │
│                         │            │                        │
│  window.ethereum        │            │  Web3:request          │
│  window.solana          │            │  Web3:injectionScript  │
│  window.mpurse          │            │  Request:approve/reject│
│                         │            │                        │
└──────┬──────────────┬───┘            └──┬──────────────────┬──┘
       │ postMessage  │ __libwalletEvent  │ request()        │ events
       │ (outbound)   │ (inbound)         │                  │
       ▼              ▲                   ▼                  ▲
┌─────────────────────┴─────────────────────────────────────────┐
│                       Host app (Dart)                         │
│  JavaScriptChannel  ────►  client.web3.request(origin, query) │
│  runJavaScript      ◄────  client.jsEvents                    │
│  approval sheet     ◄────  client.pendingRequests             │
└───────────────────────────────────────────────────────────────┘
```

Everything in the middle box is what you implement.

## Prerequisites

- A WebView that supports JS channels and `runJavaScript`. Tested with
  `webview_flutter 4.x`. Same shape works on `flutter_inappwebview`,
  `InAppWebView`, and equivalent Android/iOS native WebViews.
- A **UUIDv4 per page load**. Per EIP-6963, the `uuid` in the announce
  event identifies the announcement for the lifetime of the page only.
  Generate a fresh one every time you inject — do NOT cache across
  launches, and do NOT share it across tabs/pages.

## Step 1 — ask libwallet for the script

```dart
final js = await client.web3.injectionScript(
  name: 'MyWallet',
  rdns: 'com.example.mywallet',          // reverse-DNS, required by EIP-6963
  uuid: Uuid().v4(),                     // fresh per page load (spec requirement)
  icon: 'data:image/svg+xml;base64,...', // or https://... URL
  bridge: 'libwalletBridge',             // name of the JS channel you install
);
```

Regenerate the script (and its UUID) on every navigation. The provider
JS itself has no external dependencies; the heavy work is the
embedded config JSON which is small.

## Step 2 — outbound: JS → host → libwallet → host → JS

When the dApp calls `ethereum.request({method, params})` the injected
provider serializes `{id, method, params}` and calls
`window.libwalletBridge.postMessage(json)` (where `libwalletBridge` is
the name you passed as `bridge:`).

Wire a JS channel on the WebView that routes these to libwallet:

```dart
webview.addJavaScriptChannel(
  'libwalletBridge',
  onMessageReceived: (JavaScriptMessage msg) async {
    final req = jsonDecode(msg.message) as Map<String, dynamic>;
    final id = req['id'];
    try {
      final result = await client.web3.request(
        // REQUIRED and security-critical — the origin of the *frame* that
        // sent this message, from the per-frame message API, NOT the
        // top-level page URL. See "Frame origin" below.
        origin: msg.frameOrigin, // however your WebView exposes it
        query: {
          'method': req['method'],
          'params': req['params'],
        },
      );
      final payload = jsonEncode({'result': result});
      await webview.runJavaScript(
        '__libwalletResolve($id, ${jsonEncode(payload)})',
      );
    } on LibwalletException catch (e) {
      final payload = jsonEncode({
        'error': {'code': int.tryParse(e.code) ?? -32000, 'message': e.message},
      });
      await webview.runJavaScript(
        '__libwalletResolve($id, ${jsonEncode(payload)})',
      );
    }
  },
);
```

Important:

- **`jsonEncode(payload)` twice.** The provider calls `JSON.parse(payload)`
  on the argument, so it needs to be a quoted JSON string on the JS
  side — the outer `jsonEncode` produces that. Skipping one level makes
  `__libwalletResolve` throw silently inside the provider.
- **Always resolve.** Even on error, call `__libwalletResolve` — the
  Promise on the dApp side is still waiting. Dropping it means a stuck
  dApp.
- **`id` is an integer** from the JS side. Don't quote it.

### Frame origin (required, security-critical)

`client.web3.request` takes a required **`origin`** — the `scheme://host`
of the *frame* that produced the message. This origin is the permission
key: it decides which accounts the caller may see (`eth_accounts`) and
sign with. Get it wrong and a cross-origin iframe (an embedded ad or
tracker) can inherit the top page's connection and enumerate the user's
address. There is deliberately **no default** — you must pass it, so this
can't be wired incorrectly by omission.

Where to read it from:

- **Main-frame-only injection (the default, recommended).** libwallet's
  injected provider refuses to install in a cross-origin sub-frame, so
  the only frames that can reach your bridge are the top frame and
  same-origin sub-frames — all sharing the top page's origin. Passing the
  current page's origin is correct here:

  ```dart
  origin: Uri.parse(await webview.currentUrl() ?? pageUrl).origin,
  ```

- **If you inject into sub-frames** (you turned off main-frame-only): you
  MUST read the per-frame origin from the webview's message API and pass
  that — never the top URL:
  - iOS/macOS `WKScriptMessageHandler`:
    `message.frameInfo.securityOrigin` → `"$protocol://$host[:$port]"`.
  - Android `WebViewCompat.addWebMessageListener`: the `sourceOrigin`
    argument of `onPostMessage`.
  - `flutter_inappwebview`: the `origin` on the message handler callback.

  Plain `webview_flutter` `JavaScriptChannel` does not expose a per-frame
  origin — if you need sub-frame injection, use one of the APIs above.

libwallet reduces whatever you pass to `scheme://host` (path/query
dropped), so passing a full frame URL is fine; what matters is that its
origin is the *real requesting frame's* origin.

## Step 3 — inbound: libwallet events → WebView

libwallet emits `js:accountsChanged` and `js:chainChanged` events, each
tagged with the origin (`host`) it is for. The provider's
`__libwalletEvent(name, data)` entry point re-dispatches them per
standard (EIP-1193 emit, mpurse `updateEmitter`, etc.).

| Event | Data | When |
|---|---|---|
| `js:accountsChanged` | `{"host", "accounts": ["0x…"]}` | A `connect` approval added an account to `host`; a connection of `host` was removed (`wallet_revokePermissions`, `solana_disconnect`, `client.web3Connections` delete). `accounts` is what `eth_accounts` now returns there: `[]` once nothing is left. |
| `js:chainChanged` | `{"host", "chainId": "0x89"}` | The EVM chain changed: an approved `wallet_switchEthereumChain`, or `client.networks.setCurrent(...)` to an EVM network on another chain. One event per connected origin, plus the origin that asked for the switch. Origins with no connection get none. |

```dart
client.jsEvents.listen((event) async {
  // event.jsEventName is 'accountsChanged' or 'chainChanged'
  final host = event.data['host'];
  final page = Uri.parse(await webview.currentUrl() ?? '').origin;
  if (host != page) return; // another origin's event
  final name = jsonEncode(event.jsEventName);
  final data = jsonEncode(event.data);
  webview.runJavaScript('__libwalletEvent($name, $data)');
});
```

Both are per origin. Forward an event only to frames of its `host` —
never to the top page or to other frames when `host` differs, or one
site learns the accounts connected to another, or that the user is
active elsewhere. The provider also drops any event whose `host` is not
its own `location.origin`, as a second line of defence. With
main-frame-only injection, that means: deliver it when `host` is the
current page's origin, drop it otherwise.

Use a single, long-lived subscription — don't re-subscribe per page
load (the host's event stream is the same across navigations).

## Step 4 — approval UI

Whenever a dApp asks for something that needs a human decision
(connect, sign, add network, etc.) libwallet puts a `PendingRequest`
on `client.pendingRequests`. The full request payload is attached to
the event, so you can render the prompt on first paint.
An origin may have at most 3 unanswered prompts at a time; further
requests from it fail immediately with the EIP-1193 error `-32002`
(request already pending) and raise no `PendingRequest`.


```dart
client.pendingRequests.listen((req) async {
  switch (req) {
    case ConnectRequest():
      final accts = await showConnectSheet(req.host); // your UI
      if (accts.isNotEmpty) {
        await client.requests.approve(req.id, accounts: accts);
      } else {
        await client.requests.reject(req.id);
      }

    case TransactionSignRequest():
      // Unified on-chain tx signing. Covers eth_sendTransaction,
      // solana_signTransaction, solana_signAndSendTransaction,
      // mpurse_signRawTransaction. Branch on req.chain / req.method
      // for chain-specific copy; the decoded payload (effects,
      // balanceChanges, warnings, fee, etc.) drives the sheet.
      // libwallet simulated the transaction before raising the
      // request (bounded by web3.setSimulationTimeout). When it
      // could not, req.effectsUnavailable says why and the effects
      // are empty: tell the user the outcome is unknown.
      final ok = await showTransactionSheet(
        host: req.host,
        from: req.from,
        chain: req.chain,
        method: req.method,
        effectsUnavailable: req.effectsUnavailable,
        decodedMethod: req.decodedMethod,
        decodedArgs: req.decodedArgs,
        effects: req.effects,
        balanceChanges: req.balanceChanges,
        warnings: req.warnings,
        feeAmount: req.feeAmount,
        feeDecimals: req.feeDecimals,
        feeSymbol: req.feeSymbol,
        networkName: req.networkName,
        sizeBytes: req.sizeBytes,
        willRevert: req.willRevert,
        revertReason: req.revertReason,
      );
      ok
          ? await client.requests.approve(req.id, keys: await askKeys())
          : await client.requests.reject(req.id);

    case MessageSignRequest():
      // Unified message signing — personal_sign,
      // eth_signTypedData*, solana_signMessage, mpurse_signMessage.
      // Branch on req.method or use the decoded helpers:
      //
      //   - req.isSiwe / req.isSiws  → render "Login to <domain>"
      //     (a sign-in for another site than req.host never gets
      //     here: libwallet refuses it with 4100)
      //   - req.typedDataSummary     → Permit / Permit2 / Seaport
      //     summary (token, spender, amount, deadline)
      //   - req.structuredData       → typed-data tree view
      //   - req.messageText          → plain text fallback
      //   - req.warnings             → show every one, prominently
      //
      final ok = await showMessageSheet(
        host: req.host,
        from: req.from,
        chain: req.chain,
        method: req.method,
        text: req.messageText,
        bytes: req.messageBytes,
        structured: req.structuredData,
        primaryType: req.structuredPrimaryType,
        domain: req.structuredDomain,
        verifyingContractLabel: req.verifyingContractLabel,
        isSiwe: req.isSiwe,
        isSiws: req.isSiws,
        siweFields: req.siweFields,
        summary: req.typedDataSummary,
        warnings: req.warnings,
      );
      ok
          ? await client.requests.approve(req.id, keys: await askKeys())
          : await client.requests.reject(req.id);

    case AddNetworkRequest():
      // dApp called wallet_addEthereumChain — pure add, no
      // switch. Show the proposed network next to what the chain
      // registry knows (req.isKnown / req.knownName) and every
      // req.warnings entry. On approve, libwallet saves the Network
      // record without activating it (distinct from
      // ChainSwitchRequest below which DOES switch). No host-side
      // `networks.setCurrent` call needed.
      final ok = await showAddNetworkSheet(
        host: req.host,
        network: req.network,
        isKnown: req.isKnown,
        knownName: req.knownName,
        warnings: req.warnings,
      );
      ok
          ? await client.requests.approve(req.id)
          : await client.requests.reject(req.id);

    case ChainSwitchRequest():
      // dApp called wallet_switchEthereumChain. Show the current and
      // target networks; when req.isNewNetwork is true the target is
      // a chain-registry network the user never saved (say so).
      // On approve libwallet makes the target the current network
      // and emits js:chainChanged; the connected accounts are
      // unchanged. No `networks.setCurrent(...)` call needed.
      final ok = await showSwitchSheet(
        host: req.host,
        from: req.currentNetwork,
        to: req.targetNetwork,
        isNew: req.isNewNetwork,
      );
      ok
          ? await client.requests.approve(req.id)
          : await client.requests.reject(req.id);

    default:
      // Forward-compat: reject anything the host doesn't understand.
      await client.requests.reject(req.id);
  }
});
```

`askKeys()` is where your UI collects the password / biometric /
remote-key ceremony. Each `SigningKey` pairs a `wallet.keys[i].id` with
its key material — the user's password-encrypted key share is
decrypted server-side using the password the user just typed.

## Network + permission semantics

This section answers the three questions every host integrator hits
once and never asks again. Before you build a workaround, check here.

### Who actually switches the network on approval?

**libwallet does — server-side, atomically with `approve()`.** A
`wallet_switchEthereumChain` raises a `ChainSwitchRequest`. On approve
libwallet makes the target the current network (a chain-registry
network the user never saved is selected as is, not saved) before the
original RPC handler returns to the dApp. A `js:chainChanged` event is
then broadcast on `client.jsEvents` for each connected origin and the
requesting one, and the EIP-1193 provider re-emits it. The same event
goes out when your own UI changes the network with
`client.networks.setCurrent(...)`.

The host should **not** call `client.networks.setCurrent(...)` after
`requests.approve(...)`. Doing so is harmless (it's a no-op since
SetCurrent already ran) but it's a red flag that something else is
wrong: usually the "Current network" badge in the dApp staying on
"not connected" because `eth_accounts` returned bad data, not because
the switch didn't happen.

### Who switches the connected account?

Nobody: a chain switch does not change which accounts a dApp is
connected to. EVM addresses are the same on every EVM chain, so the
dApp keeps the account(s) it was given at connect time.
`ChainSwitchRequest.candidateAccounts` is there for context only, and
`accounts` passed to `approve` is ignored for a chain switch.

### EIP-2255 permissions wire shape

`wallet_requestPermissions` and `wallet_getPermissions` return EIP-2255
exactly:

```json
[
  {
    "id": "perm:https://app.example.com",
    "parentCapability": "eth_accounts",
    "invoker": "https://app.example.com",
    "caveats": [
      {
        "type": "restrictReturnedAccounts",
        "value": ["0xaddr1", "0xaddr2"]
      }
    ]
  }
]
```

Notes:

- **One entry per permission**, not one per account. All authorised
  EVM addresses go into the single `restrictReturnedAccounts` caveat
  value array. (Pre-0.3.22 builds emitted one entry per account with
  no `parentCapability` field — dApps reading `perm.parentCapability`
  printed `undefined`.)
- **`eth_accounts` returns only EVM addresses.** Solana / Monacoin
  accounts that happen to be connected to the same host don't leak
  through, and no `"N/A"` placeholders appear (those came from
  ed25519 accounts re-derived for EVM during a chain switch).
- **Empty result is `[]` not `null`.** A dApp that hasn't been granted
  permissions sees an empty array, not a missing key.

### `wallet_revokePermissions`

Handled fully server-side — no `PendingRequest` fires. Per EIP-2255,
revoking shouldn't require user confirmation (the dApp is asking the
wallet to forget about it), so we just drop every `ConnectedSite`
row for the host and return `null`. The next call to `eth_accounts`
returns `[]`, and a `js:accountsChanged` `{host, accounts: []}` is
emitted for that origin, as it is when your UI deletes a connection
through `client.web3Connections`, so an open page drops the account it
cached.

### `wallet_watchAsset`

Not supported: libwallet refuses it with EIP-1193 error 4200 before any
prompt, so a host never receives a `WatchAssetRequest` (the type exists
only for forward compatibility). To track a token, use your own UI and
`client.tokens`.

If you see `failed to decode response to wallet_revokePermissions:
invalid character 'm' looking for beginning of value`, you're on a
build older than 0.3.21 — that's the chain RPC relay returning a
plain "method not found" string. Update libwallet.

## Step 5 — inject at document start, on every page load

Inject the script **before the page's own scripts run**, in every new
document, so a dApp that looks for `window.ethereum` (or listens for
the EIP-6963 announce) as soon as it loads finds it:

- iOS / macOS `WKWebView`: a `WKUserScript` with
  `injectionTime: .atDocumentStart`, `forMainFrameOnly: true`.
- Android: `WebViewCompat.addDocumentStartJavaScript(webView, js,
  setOf("*"))` (AndroidX WebKit, when
  `WebViewFeature.DOCUMENT_START_SCRIPT` is supported).
- `flutter_inappwebview`: a `UserScript` with
  `injectionTime: UserScriptInjectionTime.AT_DOCUMENT_START`,
  `forMainFrameOnly: true`.

```dart
final js = await client.web3.injectionScript(
  name: 'MyWallet',
  rdns: 'com.example.mywallet',
  uuid: Uuid().v4(), // fresh UUIDv4 per page load — spec requirement
  icon: iconDataUrl,
  bridge: 'libwalletBridge',
);
// flutter_inappwebview
await controller.addUserScript(userScript: UserScript(
  source: js,
  injectionTime: UserScriptInjectionTime.AT_DOCUMENT_START,
  forMainFrameOnly: true,
));
```

A document-start script registered once runs in every later document,
so the EIP-6963 `uuid` would stay the same across page loads: remove
and re-add it with a fresh UUID when a navigation starts.

Only when the WebView has no document-start hook (plain
`webview_flutter` on some platforms), fall back to `runJavaScript` from
`onPageStarted`, or `onPageFinished` at the latest. The provider still
works when injected late (it defines `window.ethereum` and answers
EIP-6963 `requestProvider` whenever it arrives), but a dApp that checked
for a wallet before that may report "no wallet" until it is reloaded.

## Gotchas

- **JS channel name must match the `bridge:` argument.** Mismatch =
  silent hang. The provider logs `console.warn` if it can't find the
  channel — check the WebView console first.
- **Fresh UUID per page load.** EIP-6963 scopes `uuid` to "the
  lifetime of the page" — generate a new UUIDv4 on every injection.
  Don't cache it, don't persist it across launches. dApps identify a
  wallet across page loads via `rdns` (which IS stable), not `uuid`.
- **iOS WKWebView text-channel escaping.** The Dart `runJavaScript`
  wrapper handles quoting, but if you build the JS string manually,
  backtick-escape user-provided strings. Use `jsonEncode` for
  everything going into a `runJavaScript` call.
- **Multiple frames / iframes.** Inject into the main frame only (the
  default); most dApps don't need sub-frame injection. The provider also
  refuses to install itself in a cross-origin sub-frame as a safety net.
  If you do inject into sub-frames, you MUST pass each message's true
  per-frame `origin` to `web3.request` — see "Frame origin" under Step 2.
  Passing the top-level URL there would let an embedded iframe enumerate
  the connected account.
- **The Solana provider exposes only legacy window.solana.** A full
  Wallet Standard implementation is announced via
  `wallet-standard:register-wallet`, but the feature set is minimal
  (connect, disconnect, signMessage, signTransaction,
  signAndSendTransaction). dApps that depend on advanced features
  (e.g. `solana:signIn`) will need additions — open an issue.
- **mpurse_signRawTransaction is strict.** Every input must belong to
  the connected account. Counterparty / monacoin asset txs the dApp
  composes work out of the box; arbitrary multi-party co-sign flows don't.
- **mpurse_sendAsset is refused (4200).** The wallet does not compose
  Counterparty transactions: the asset, quantity and recipient a
  Counterparty server writes are hidden in an obfuscated OP_RETURN the
  prompt could not show. Compose the send in the dApp and use
  `signRawTransaction`. No prompt is raised.

## End-to-end minimal example

```dart
class WebWalletWebView extends StatefulWidget {
  final String url;
  final LibwalletClient client;

  const WebWalletWebView({
    required this.url,
    required this.client,
  });

  @override
  State<WebWalletWebView> createState() => _WebWalletWebViewState();
}

class _WebWalletWebViewState extends State<WebWalletWebView> {
  late final WebViewController _webview;
  late final StreamSubscription _eventsSub;
  late final StreamSubscription _requestsSub;

  @override
  void initState() {
    super.initState();

    _webview = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..addJavaScriptChannel('libwalletBridge', onMessageReceived: _onRpc)
      ..setNavigationDelegate(NavigationDelegate(
        // webview_flutter has no document-start hook: inject as early as
        // it allows. With flutter_inappwebview or a native WebView, use a
        // document-start user script instead (Step 5).
        onPageStarted: (url) async {
          final js = await widget.client.web3.injectionScript(
            name: 'MyWallet',
            rdns: 'com.example.mywallet',
            uuid: const Uuid().v4(), // fresh per injection
            icon: _kWalletIconDataUrl,
            bridge: 'libwalletBridge',
          );
          await _webview.runJavaScript(js);
        },
      ))
      ..loadRequest(Uri.parse(widget.url));

    _eventsSub = widget.client.jsEvents.listen((e) async {
      // Per-origin events: deliver only to the page they are for.
      final page = Uri.parse(await _webview.currentUrl() ?? widget.url).origin;
      if (e.data['host'] != page) return;
      final name = jsonEncode(e.jsEventName);
      final data = jsonEncode(e.data);
      _webview.runJavaScript('__libwalletEvent($name, $data)');
    });

    _requestsSub = widget.client.pendingRequests.listen(_onPending);
  }

  Future<void> _onRpc(JavaScriptMessage msg) async {
    final req = jsonDecode(msg.message) as Map<String, dynamic>;
    final id = req['id'];
    String payload;
    try {
      final result = await widget.client.web3.request(
        // Main-frame-only injection (this example injects with
        // runJavaScript, which is the main frame), so the frame origin is
        // the page origin.
        // For sub-frame injection, use the per-frame origin API — see the
        // "Frame origin" section above.
        origin: Uri.parse(await _webview.currentUrl() ?? widget.url).origin,
        query: {'method': req['method'], 'params': req['params']},
      );
      payload = jsonEncode({'result': result});
    } on LibwalletException catch (e) {
      payload = jsonEncode({
        'error': {'code': int.tryParse(e.code) ?? -32000, 'message': e.message},
      });
    }
    await _webview.runJavaScript('__libwalletResolve($id, ${jsonEncode(payload)})');
  }

  Future<void> _onPending(PendingRequest req) async {
    // Dispatch to your approval UI — see "Step 4" above.
    // In a minimal demo, auto-reject:
    await widget.client.requests.reject(req.id);
  }

  @override
  void dispose() {
    _eventsSub.cancel();
    _requestsSub.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => WebViewWidget(controller: _webview);
}
```

## Testing against real dApps

- **EIP-6963 discovery**: open https://revoke.cash/ or any dApp that
  lists available wallets. Your name + icon should appear.
- **Personal sign**: https://sign.ethereum.org or any SIWE-powered
  dApp.
- **Typed data**: https://opensea.io listing flow.
- **Solana**: https://jup.ag (uses Wallet Standard).
- **Monacoin mpurse**: https://monapalette.info and other mpurse-aware
  dApps.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| dApp doesn't show wallet in picker | EIP-6963 announce is blocked — check console, verify icon is a valid data: URL or HTTPS |
| Every RPC call hangs | `bridge:` name doesn't match the JS channel name |
| `__libwalletResolve is not a function` | Script wasn't re-injected after navigation |
| Accounts don't update when user switches | `jsEvents` listener not wired or WebView was disposed before the stream |
| `could not find account` on approve | User switched network between the request and approve — refetch the account by ID, not by address |
| `this input is not owned by this account` on mpurse_signRawTransaction | dApp sent a multi-party tx; v1 only signs fully-owned txs |
| dApp shows "Current network: not connected" right after a network switch | dApp is reading `perm.parentCapability` / a malformed `eth_accounts`; pre-0.3.22 emitted the wrong shape. Update libwallet. |
| dApp's "Request Permissions" prints `undefined, undefined` | Same root cause: missing `parentCapability` on each EIP-2255 perm entry. Fixed in 0.3.22+. |
| `eth_accounts` returns `["N/A"]` or a base58 Solana address on an EVM dApp | A non-EVM account is connected to the host. Pre-0.3.22 didn't filter; 0.3.22+ returns only `0x…` addresses. |
| `failed to decode response to wallet_revokePermissions: invalid character 'm'` | Pre-0.3.21 build — `wallet_revokePermissions` was unhandled and fell through to the chain RPC relay. Update libwallet. |
| Host calls `client.networks.setCurrent(...)` after `requests.approve(...)` to "force" the switch | Not needed — libwallet does SetCurrent server-side as part of approve. The workaround was probably masking Bug 1 above; remove it once you're on 0.3.22+. |
