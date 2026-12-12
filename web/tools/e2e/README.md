# Browser smoke test (headless Chrome)

`e2e.mjs` clicks through the browser wallet (`web/index.html`) and the KeyTool
page (`web/keytool/`) in headless Chrome, over the DevTools protocol. It needs
Node 22 or later (global `WebSocket` and `fetch`), Python 3 (for
`http.server`; 3.12+ serves `.mjs` as JavaScript) and Chrome or Chromium. No
npm packages.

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
  scenario that failed.
- `--web DIR`: serve another copy of `web/`.
- `--verbose`: keep the console log of passing scenarios in `results.json`.

It exits 0 when every check passed. A full run takes about 45 seconds, 30 of
them waiting for the auto-lock timer.

## What it does

- Serves `web/` with `python3 -m http.server` on a free port bound to
  127.0.0.1, and starts Chrome headless with a new profile, both in a
  temporary directory. Both are started in their own process group and
  stopped by that recorded pid (never by name: other Chrome windows are left
  alone); the temporary directory is deleted at the end, also on Ctrl-C.
- Each scenario runs in its own browser context (empty localStorage).
- Offline: every request that isn't to the local server is failed through
  the Fetch domain before it leaves, WebSockets are blocked, and the URLs
  are listed in the output. The wallet's balance lookups to
  `rpc.modchain.net` are expected (and blocked); any other request fails the
  scenario.
- In every scenario: no CSP violation (a `securitypolicyviolation` listener
  injected before the page's scripts, plus Chrome's own console reports), no
  uncaught exception.

| Scenario | Covers |
| --- | --- |
| `wallet` | Private-key onboarding: an Ethereum keystore loaded as a file (wrong then right password), a Solana `id.json` dropped on the key box, an ambiguous 64-hex key with both readings, EVM picked; the vault is an Argon2id key vault; reload asks for the password only; the wrong-password delay (two free tries, then 1 s, 2 s…); the send confirm sheet with `Recipient:check`: a lookalike of an own account (Sign disabled until acknowledged), a denylisted address (set through the Backend tab's raw request; Sign stays disabled), a first-time recipient, the full recipient, a 375 px screen; Bitcoin: a malformed address refused, P2WPKH / P2TR / P2PKH accepted; the reveal (blurred, shown while held, Show / Hide); copying the key (confirm first) and the clipboard cleared on lock, unless the user copied something else; auto-lock after 1 minute (the page's `Date.now` is skewed) and on a tab shown again after being hidden (emulated `document.hidden`). |
| `migrate` | A slowly typed password after a passphrase isn't counted as wrong guesses by the preview. An old PBKDF2 (format 1) vault from `test-vault-migrate.mjs` opens, is re-sealed as Argon2id with the old blob kept as a backup, and the next unlock drops the backup. |
| `create` | A new 12-word wallet with a BIP-39 passphrase (typed twice), a common password refused, reload and unlock with the passphrase preview, the revealed words and the passphrase warning, unlock without the passphrase gives another wallet. |
| `solkey` | An Ed25519 seed imported as a Solana wallet: its address, Send offers Solana only, the confirm sheet, the reveal gives the base58 keypair, Receive draws a QR code, Remove names the private key and clears the vault. |
| `tour` | The hardware areas (Ledger, Keystone, CatCard) and the backend console open from onboarding and back; inside a frame the wallet refuses to run. |
| `keytool` | Three keys imported (secp256k1, two Ed25519); an EIP-1559 transfer signed offline (`0x02…`); a Solana transfer whose fee payer is another key, both signatures, then with someone else paying (partly signed, Send disabled); the results fit 375 px; a custom RPC off the CSP refused, a local one accepted; the go-online confirmation names `rpc.modchain.net`, the EVM node and the custom node, Cancel stays offline. |

Not covered: anything that needs a live node or a device (broadcasting,
balances, hardware wallets, WalletConnect, the MPC backend, passkeys), the
clipboard's 60-second timer (only the clear on lock), and other browsers.
