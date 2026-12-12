# KeyTool: memory-only keys

KeyTool is a workbench for keys the user holds outside any libwallet wallet:
import them in whatever format another wallet exported, see every address
they control, export them in another format, sign and verify messages, and
(through the transaction builders in `rust/src/txbuild/`) build and sign
transactions with them.

It works the same natively (Dart, through the FFI) and in the browser (the
wasm build): every call is a `KeyTool:<action>` request.

## Privacy model

- **Nothing is written anywhere.** Keys live in the libwallet process's
  memory, in a session. No database row, no file, no browser storage
  (`localStorage`, IndexedDB), no log line. `Env`'s database is never
  touched; a KeyTool session works without a wallet.
- **Sessions are short-lived and unguessable.** `KeyTool:open` returns a
  256-bit random id from the OS RNG (the browser's `crypto.getRandomValues`
  in the wasm build). The session ends at `KeyTool:close`, or when the process
  (the browser tab) ends; there is no way to reopen it. At most 32 sessions are
  open at once, each holding at most 1000 keys.
- **Secrets are wiped.** Every secret buffer zeroizes itself when dropped:
  on `KeyTool:remove`, on `KeyTool:close`, and at process exit. Signing
  builds a transient signing key for the call and wipes it after. The request
  parameters themselves (passwords, pasted keys) are wiped by the dispatcher
  once a request is answered.
- **Secrets leave only on request.** `KeyTool:export` is the only call that
  returns secret material. Every other reply carries public data only: ids,
  labels, curves, public keys, addresses, signatures. Error messages never
  echo key material, and the Rust `Debug` output of a key shows its id, curve
  and label only.
- **No guessing.** An input with several readings (64 hex characters are a
  secp256k1 key, an Ed25519 seed and an Ed25519 scalar at once) is not
  imported: the reply lists the readings and the caller chooses.

What KeyTool can't protect against: a compromised host (the browser or app
process can read its own memory), and the JavaScript or Dart side keeping
copies of what it sent or received (exported keys, the text the user
pasted). Callers should clear their own fields once a request is sent.

## Requests

Every request takes `Session` (from `open`) unless noted. Key ids are short
(`k1`, `k2`, …) and never reused within a session.

### `KeyTool:open` {}

Returns `{Session, MaxKeys}`.

### `KeyTool:close` {Session}

Forget the session and wipe its keys. Returns `{Closed}` (`false` if it was
not open).

### `KeyTool:import` {Session, Type?, Label?, …}

`Type` is:

- **`privateKey`** (default) {Key, Curve?, Encoding?, Format?, Password?}:
  any format `Wallet:inspectPrivateKey` reads — hex (`0x` optional), WIF
  (compressed or not, any network's version byte, Electrum `p2pkh:` /
  `p2wpkh:` / `p2wpkh-p2sh:` prefixes), base58, base64 / base64url, a JSON byte
  array, a Solana keypair (base58 or `id.json`), an Ethereum v3 keystore with
  its `Password`. `Curve` (`secp256k1` / `ed25519`), `Encoding` and `Format`
  (`seed` / `scalar`, ed25519) narrow the readings. When more than one is
  left the reply is `{Keys: [], Ambiguous: true, Candidates: [{Curve, Format,
  Encoding, KeyType, Addresses}]}` and nothing is imported; a keystore without
  its password gives `{Keys: [], NeedsPassword: true, ClaimedAddress}`.
- **`mnemonic`** {Mnemonic, Passphrase?, Path? | Paths?, Curve?, Index?}: a
  BIP-39 phrase (checksum checked). `Paths` entries are path strings or
  `{Path, Curve?, Label?}`; a path's curve defaults to `ed25519` under
  `m/44'/501'` (Solana, SLIP-10) and `secp256k1` otherwise (BIP-32). With no
  path, the standard set at address `Index` (default 0): BIP-84
  `m/84'/0'/0'/0/i`, BIP-86 `m/86'/0'/0'/0/i`, BIP-49, BIP-44, EVM
  `m/44'/60'/0'/0/i`, Tron `m/44'/195'/0'/0/i` and Solana `m/44'/501'/i'/0'`.
- **`xprv`** {Key, Path? | Paths?}: an extended private key (`xprv`, `tprv`,
  `yprv`, `zprv`, `uprv`, `vprv`), one key per path below it (`0/5` or
  `m/0/5`, relative to the given key; default the key itself). Extended
  public keys are refused (watch-only entries are not supported).

Returns `{Keys: [key], Added: [ids], Existing: [ids]}`. A key the session
already holds (same curve and public key) keeps its id and is listed under
`Existing`.

A **key** is `{Id, Label, Curve, KeyType, PublicKey, Compressed, Source:
{Type, Format, Encoding, Path, Hint, WifVersion}, Addresses}`:

- `KeyType`: `scalar`, or `seed` for an Ed25519 seed (RFC 8032, what Solana
  wallets hold). An Ed25519 *scalar* is a raw key as libwallet's threshold
  wallets use it.
- `Compressed`: `false` for an uncompressed WIF, `true` when known compressed
  (compressed WIF, HD derivation, generated), `null` when the format doesn't
  say.
- `Source.Hint`: the address the source says the key is for, as
  `chain:kind`: an Electrum prefix, a SLIP-132 version (`zprv` →
  `bitcoin:p2wpkh`), a standard path (`m/86'/…` → `bitcoin:p2tr`).
- `Addresses`: the main ones, `{evm, tron, bitcoin:p2wpkh,
  bitcoin:p2sh:p2wpkh, bitcoin:p2pkh, bitcoin:p2tr, bitcoin:p2pukh?}` or
  `{solana}`. `KeyTool:addresses` has them all.

### `KeyTool:generate` {Session, Curve, Label?}

A fresh `secp256k1` or `ed25519` (seed) key from the OS RNG. Returns `{Key:
key}`. It exists only in the session: export it to keep it.

### `KeyTool:list` {Session}

Returns `{Keys: [key]}`.

### `KeyTool:addresses` {Session, Key?, Chains?}

Every address of each key (or of `Key`): `{Keys: [{Id, Label, Addresses:
[{Chain, Kind, Label, Address, Script?}]}]}`. `Script` is the scriptPubKey
(hex) of Bitcoin-family addresses. `Chains` keeps only the chains listed.

secp256k1 keys:

| Chain | Kinds |
|---|---|
| `evm` | `evm` (EIP-55, every EVM chain) |
| `tron` | `tron` |
| `bitcoin`, `bitcoin-testnet`, `litecoin` | `p2wpkh`, `p2sh:p2wpkh`, `p2pkh`, `p2tr` |
| `monacoin` | `p2wpkh`, `p2sh:p2wpkh`, `p2pkh` |
| `dogecoin`, `bitcoin-cash` (cashaddr), `zcash` (transparent) | `p2pkh` |

`p2tr` is BIP-86: the key is the internal key, tweaked for an empty script
tree. Keys not known to be compressed (`Compressed` false or null) also list
`p2pukh`, the legacy P2PKH of the uncompressed public key (not on Zcash).

ed25519 keys: `solana`.

### `KeyTool:lookup` {Session, Address | Script | PublicKey, Curve?}

Which held key owns an address (any listed above; EVM, bech32 and cashaddr
case-insensitively), a scriptPubKey (hex), or a public key (hex: compressed,
uncompressed or x-only secp256k1, or ed25519 — `Curve` disambiguates 32-byte
keys). Returns `{Found, Key?, Chain?, Kind?}`.

### `KeyTool:setLabel` {Session, Key, Label} / `KeyTool:remove` {Session, Key}

`setLabel` returns the key. `remove` forgets one key (wiping its secret) and
returns `{Removed}`.

### `KeyTool:export` {Session, Key, Format, …}

The key's secret, `{Format, Key, Id, …}`:

- `hex`: the 32 bytes (secp256k1 scalar, Ed25519 seed or scalar).
- `wif` (secp256k1) {Compressed?, Chain? | WifVersion?, ScriptType?}:
  compressed by default (or as imported); the version byte of `Chain`
  (`bitcoin` 0x80 default, `bitcoin-testnet` 0xef, `litecoin` 0xb0,
  `dogecoin` 0x9e, …) or `WifVersion`; `ScriptType` adds an Electrum prefix
  (`p2pkh`, `p2wpkh`, `p2wpkh-p2sh`).
- `solana` / `solana-json` (Ed25519 seed): the 64-byte `seed ‖ pubkey`
  keypair as base58 (Phantom) or a JSON byte array (solana-keygen). A raw
  scalar has no keypair form: export it as hex.
- `keystore` (secp256k1) {Password, ScryptN?}: an Ethereum v3 keystore:
  scrypt with Geth's standard `n = 2^18, r = 8, p = 1` (`ScryptN` lowers `n`,
  down to 2^12), AES-128-CTR, keccak MAC.

### `KeyTool:signMessage` {Session, Key | Address, Scheme, Message, MessageEncoding?, Chain?, Kind?}

Sign with a held key, named by `Key` or by one of its addresses (which also
sets `Chain` and `Kind`). `Message` is text, or hex / base64 per
`MessageEncoding` (`utf8` default, `hex`, `base64`). `Scheme`:

- `evm`: EIP-191 `personal_sign`. `Signature` is 0x-hex `r ‖ s ‖ v` (v
  27/28).
- `bitcoin`: the legacy signed message (`signmessage`) with a BIP-137 header
  for the address type: `p2pkh` (default), `p2pukh`, `p2wpkh`, `p2sh:p2wpkh`,
  under the chain's magic (`Bitcoin Signed Message:\n`, Litecoin's, …).
  Base64. Taproot addresses need `bip322`.
- `bip322`: a BIP-322 *simple* signature (the serialized witness, base64) for
  a `p2wpkh` (default) or `p2tr` address.
- `solana`: Ed25519 over the message bytes, base58 (Phantom's
  `signMessage`).

Returns `{Scheme, Signature, Address, Key, Chain?, Kind?}`.

### `KeyTool:verifyMessage` {Scheme, Message, MessageEncoding?, Signature, Address, Chain?}

No session needed. Returns `{Scheme, Valid, Address, Signer?}` (`Signer`: the
EVM address the signature recovers to). BIP-322 verification runs Bitcoin
Core's script rules, so any witness-only address (P2WPKH, P2TR, P2WSH)
verifies. The Bitcoin-family chain is inferred from the address when `Chain`
is omitted. A malformed signature or address is an error; a valid-looking
signature by another key is `Valid: false`.

## For transaction builders (crate-internal)

`crate::keytool` (see its module docs) is the hook later code builds on:

- `keytool::with_session(id, |s: &Session| …) -> Option<T>` and
  `with_session_mut`: run a closure with the session (`None`: not open). The
  closure holds the KeyTool lock: no `.await`, no network, no re-entry.
- `Session` implements `crate::txbuild::KeySource`: a key's handle is its
  KeyTool id, and its secret is lent to the builder's closure for one call.
- `Session::key_by_script(&[u8]) -> Option<(&HeldKey, ScriptKind)>`,
  `key_by_address(&str) -> Option<(&HeldKey, &AddressRef)>`,
  `key_by_pubkey(&[u8], Option<Curve>) -> Option<&HeldKey>`: O(1) lookups to
  find which key signs each input (Bitcoin scripts are network-independent;
  the uncompressed P2PKH script is indexed for every secp256k1 key).
- `HeldKey`: `id()`, `label()`, `curve()`, `secp_public()`,
  `secp_public_uncompressed()`, `xonly_public()`, `taproot_output_key()`,
  `ed25519_public()`, and signing without copying the secret out:
  `sign_ecdsa(&[u8; 32]) -> EcdsaSig` (RFC 6979, low-S, recovery id),
  `sign_schnorr` (BIP-340), `sign_taproot(sighash, merkle_root)` (BIP-341 key
  path), `sign_ed25519(&[u8])`.

New `KeyTool:*` actions are one line each in
`rust/src/handlers/keytool.rs`'s `route`, which is `async` and wired for both
native and wasm.

## The web page

`web/keytool/` (linked from the wallet's onboarding screen and dashboard)
is the browser front end: a standalone page that shares nothing with the
wallet's vault. It opens a session on load and closes it on `pagehide` and
on "Forget everything"; it stores nothing, runs under a strict CSP
(`connect-src 'self' https://rpc.modchain.net`, no inline code or style),
refuses to run framed, and is offline by default: the network toggle in its
header stays disabled until a feature needs it.

Transactions plug in per chain: each pane in `index.html` (`data-tx-pane`
`bitcoin` / `evm` / `solana`) has four empty slots (`data-slot` `form`,
`review`, `output`, `online`), and `TX_PANES` in `keytool.mjs` maps a chain
to a lazily imported module exporting `mount(slots, api)` and `reset()`.
`api` gives `call`, `kt`, `keys()`, `addresses(id)`, `onKeysChanged`,
`refreshKeys`, `net` and `requireOnline(what)`.

## Not supported

- Watch-only entries (an address, a public key or an xpub without the
  secret).
- BIP-322 *full* and *legacy* signatures (P2PKH, P2SH-P2WPKH, multisig);
  use the `bitcoin` scheme for those address types.
- Litecoin, Dogecoin and Monacoin test networks (outscript has no address
  encodings for them); Bitcoin's testnet and signet share `bitcoin-testnet`.
- Exporting a mnemonic-derived node as an extended key.
