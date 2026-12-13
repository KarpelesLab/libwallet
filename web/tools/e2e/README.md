# Browser smoke test (headless Chrome)

`e2e.mjs` clicks through the browser wallet (`web/index.html`) and the KeyTool
page (`web/keytool/`) in headless Chrome, over the DevTools protocol. It needs
Node 22 or later (global `WebSocket` and `fetch`) and Chrome or Chromium. No
npm packages. The Pages workflow (`.github/workflows/pages.yml`) runs it after
the wasm checks, before deploying; on failure its `--artifacts` directory is
uploaded as `e2e-artifacts`.

## Run

Build the wasm first (from `rust/`, as the Pages workflow does):

```sh
wasm-pack build --release --target web --out-dir ../web/pkg --no-typescript
rm -f ../web/pkg/.gitignore ../web/pkg/package.json
node ../web/tools/inject-entropy.mjs ../web/pkg/libwallet.js
```

Then, from the repository root:

```sh
node web/tools/e2e/e2e.mjs
```

Options:

- `--chrome PATH` (or `CHROME=PATH`): the browser; by default the first of
  `google-chrome-stable`, `google-chrome`, `chromium`, `chromium-browser` on
  `PATH`.
- `--only wallet,keytool`: run only these scenarios.
- `--artifacts DIR`: write `results.json` there, plus a screenshot of a
  scenario that failed and, when the run failed, Chrome's log.
- `--web DIR`: serve another copy of `web/`.
- `--verbose`: keep the console log of passing scenarios in `results.json`.
- `--no-sandbox` (or `E2E_NO_SANDBOX=1`): start Chrome without its sandbox.
  Only for CI runners whose kernel denies the sandbox its user namespaces
  (Ubuntu 24.04's AppArmor restriction); the Pages workflow sets it. Never
  the default.

It exits 0 when every check passed. A full run takes about a minute, 30 seconds of
it waiting for the auto-lock timer.

## What it does

- Serves `web/` from a small static server of its own (Node's `http`, bound
  to 127.0.0.1 on a free port: `index.html` for a directory, JavaScript MIME
  type for `.mjs`, `application/wasm`, nothing outside `web/`), and starts
  Chrome headless with a new profile in a temporary directory. Chrome is
  started in its own process group and stopped by that recorded pid (never
  by name: other Chrome windows are left alone); the server is closed and
  the temporary directory deleted at the end, also on Ctrl-C.
- The "other signer" of the watch-only checks is the built wasm loaded in
  Node (a KeyTool session of its own) and Node's Ed25519: the keys it holds
  never reach the page.
- Each scenario runs in its own browser context (empty localStorage).
- Chrome intercepts all external requests before they leave. The send checks
  answer selected `rpc.modchain.net` calls locally, including broadcasts.
  Other RPC requests and WebSockets are blocked. Any unexpected target fails
  the scenario.
- In `wallet` and `solkey`, the browser asks the real WASM planner for Max
  after entering a recipient. The checks compare the amount, fee and total
  against the signed bytes intercepted by the test node. Ethereum reserves
  the gas limit times the fee cap, Bitcoin spends the selected coins less
  the mining fee, and Solana leaves the signature fee and rent reserves.
  The checks also cover a changed recipient and an insufficient balance.
- In every scenario: no CSP violation (a `securitypolicyviolation` listener
  injected before the page's scripts, plus Chrome's own console reports), no
  uncaught exception.

| Scenario | Covers |
| --- | --- |
| `wallet` | Private-key onboarding: an Ethereum keystore loaded as a file (wrong then right password), a Solana `id.json` dropped on the key box, an ambiguous 64-hex key with both readings, EVM picked; the vault is an Argon2id key vault; reload asks for the password only; the wrong-password delay (two free tries, then 1 s, 2 s…); the send confirm sheet with `Recipient:check`: a lookalike of an own account (Sign disabled until acknowledged), a denylisted address (set through the Backend tab's raw request; Sign stays disabled), a first-time recipient, the full recipient, a 375 px screen; Bitcoin: a malformed address refused, P2WPKH / P2TR / P2PKH accepted; the reveal (blurred, shown while held, Show / Hide); copying the key (confirm first) and the clipboard cleared on lock, unless the user copied something else; auto-lock after 1 minute (the page's `Date.now` is skewed) and on a tab shown again after being hidden (emulated `document.hidden`). |
| `migrate` | A slowly typed password after a passphrase isn't counted as wrong guesses by the preview. An old PBKDF2 (format 1) vault from `test-vault-migrate.mjs` opens, is re-sealed as Argon2id with the old blob kept as a backup, and the next unlock drops the backup. |
| `create` | A new 12-word wallet with a BIP-39 passphrase (typed twice), a common password refused, reload and unlock with the passphrase preview; the preview's unwrapped vault is kept while in use and dropped after a minute unused, on window blur, on a hidden page, on `pagehide` and when the password is edited (checked with the vault blob set aside, so only the memo can answer); the revealed words and the passphrase warning, unlock without the passphrase gives another wallet. |
| `solkey` | An Ed25519 seed imported as a Solana wallet: its address, Send offers Solana only, the confirm sheet, the reveal gives the base58 keypair, Receive draws a QR code, Remove names the private key and clears the vault. |
| `tour` | The hardware areas (Ledger, Keystone, CatCard) and the backend console open from onboarding and back; inside a frame the wallet refuses to run. |
| `keytool` | Three keys imported (secp256k1, two Ed25519); an EIP-1559 transfer signed offline (`0x02…`); a Solana transfer whose fee payer is another key, both signatures, then with someone else paying (partly signed, Send disabled); the results fit 375 px; a custom RPC off the CSP refused, a local one accepted; the go-online confirmation names `rpc.modchain.net`, the EVM node and the custom node. Cancel keeps the page offline. Immediately reopening the confirmation keeps the new prompt visible after the earlier close event. |
| `kt-types` | EIP-7702 in the EVM pane: the red box names the account, the delegate and the chain; Sign is refused until the box is ticked; changing the delegate, chain, action or key (or removing the key) clears the tick; chain id 0 needs the second, any-chain confirmation; a signed type-4 transaction (`0x04…`) and its review box; *Sign this authorization only* (nonce required, confirmation required, a signed entry). EIP-4844: a malformed versioned hash refused, a type-3 transaction (`0x03…`) with the caller's hash. |
| `kt-watch` | A delayed engine load keeps the key forms hidden until the session opens. A watch-only EVM address (dashed `.watch` card): *Build unsigned*, the signing hash matching the owner's, a signature by another key refused, the owner's signature attached to the exact raw transaction the owner signs. A watch-only Solana fee payer: partly signed, its slot named and its signature row pre-filled, a wrong signature refused, the owner's completes it (Send enabled). |

Not covered: anything that needs a live node or a device (broadcasting,
balances, hardware wallets, WalletConnect, the MPC backend, passkeys), the
clipboard's 60-second timer (only the clear on lock), and other browsers.
