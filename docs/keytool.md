# KeyTool: memory-only keys

KeyTool is a workbench for keys the user holds outside any libwallet wallet:
import them in whatever format another wallet exported, see every address
they control, export them in another format, sign and verify messages, and
build and sign Bitcoin-family, EVM and Solana transactions with them (see
[Transactions](#transactions)).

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
- **No network unless asked.** Building, signing and previewing are
  offline. Only the requests and flags documented as online contact a
  node, and an RPC call shows that node your addresses and your IP (see
  [Transactions](#transactions)).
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

- **`privateKey`** (default) {Key, Curve?, Encoding?, KeyType? | Format?,
  Password?}: any format `Wallet:inspectPrivateKey` reads — hex (`0x`
  optional), WIF (compressed or not, any network's version byte, Electrum
  `p2pkh:` / `p2wpkh:` / `p2wpkh-p2sh:` prefixes), base58, base64 /
  base64url, a JSON byte array, a Solana keypair (base58 or `id.json`), an
  Ethereum v3 keystore with its `Password`. `Curve` (`secp256k1` /
  `ed25519`), `Encoding` and `KeyType` (`seed` / `scalar`, ed25519) narrow
  the readings. `Format: "seed"` / `"scalar"` is the older name for
  `KeyType` and still works (`Format` and `KeyType` that disagree are
  refused). When more than one reading is left the reply is `{Keys: [],
  Ambiguous: true, Candidates: [{Curve, Format, Encoding, KeyType,
  Addresses}]}` and nothing is imported; a keystore without its password
  gives `{Keys: [], NeedsPassword: true, ClaimedAddress}`.

  Mind the two meanings of `Format`: in a **candidate** it is the *input*
  format (`hex`, `wif`, `base58`, `base64`, `json-array`, `solana-keypair`,
  `keystore`) and the candidate's `KeyType` is its `seed` / `scalar`; in the
  **request**, `Format` alone means `seed` / `scalar`. A request with a
  `KeyType` may carry an input-format `Format` (`hex`, …), which then narrows
  to readings of that input format, so a candidate's `Curve`, `Format`,
  `Encoding` and `KeyType` can be sent back as they are to import that
  reading. An input-format `Format` without `KeyType` is refused.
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

- `evm`: EIP-191 `personal_sign` (the prefix is added here; `Message` is
  the raw bytes per `MessageEncoding`). `Signature` is 0x-hex `r ‖ s ‖ v`
  (v 27/28).
- `eip712`: EIP-712 typed data (`eth_signTypedData_v4`). `Message` is the
  typed-data JSON document. Same signature form as `evm`; the reply adds
  `Digest`, `DomainHash` and `MessageHash`.
- `bitcoin`: the legacy signed message (`signmessage`) with a BIP-137 header
  for the address type: `p2pkh` (default), `p2pukh`, `p2wpkh`, `p2sh:p2wpkh`,
  under the chain's magic, a compact recoverable signature, base64.
  Taproot addresses need `bip322`. The magic per `Chain`:

  | Chain | Magic | Source |
  |---|---|---|
  | `bitcoin`, `bitcoin-testnet`, `bitcoin-cash` | `Bitcoin Signed Message:\n` | Bitcoin Core `src/util/message.cpp`; Bitcoin Core's `signmessagewithprivkey` test vector |
  | `litecoin` | `Litecoin Signed Message:\n` | Litecoin Core `src/util/message.cpp`; Litecoin Core's `signmessagewithprivkey` test vector |
  | `dogecoin` | `Dogecoin Signed Message:\n` | Dogecoin Core `src/validation.cpp` (`strMessageMagic`) |
  | `monacoin` | `Monacoin Signed Message:\n` | Monacoin Core `src/util/message.cpp` |
  | `zcash` | `Zcash Signed Message:\n` | zcashd `src/main.cpp` (`strMessageMagic`); Zallet's `verifymessage` test vector |

  Zcash: transparent P2PKH (`t1…`) addresses, as zcashd's `signmessage` /
  `verifymessage`; the signature is the compact recoverable form with the
  compressed-key header. Monacoin: Monacoin Core v0.20.2 shipped with
  Bitcoin's magic by mistake (fixed in v0.20.3, commit 26badb2); a
  signature from that release verifies as Bitcoin's, not Monacoin's.
  Dogecoin and Monacoin signatures have no third-party known-answer test
  here: only the digest's magic is checked against the sources above.
- `bip322`: a BIP-322 *simple* signature (the serialized witness, base64) for
  a `p2wpkh` (default) or `p2tr` address.
- `solana`: Ed25519 over the message bytes, base58 (Phantom's
  `signMessage`).

Returns `{Scheme, Signature, Address, Key, Chain?, Kind?}`.

### `KeyTool:verifyMessage` {Scheme, Message, MessageEncoding?, Signature, Address, Chain?}

No session needed. Returns `{Scheme, Valid, Address, Signer?, Chain?,
Chains?}` (`Signer`: the EVM address the signature recovers to, for `evm`
and `eip712`). BIP-322 verification runs Bitcoin Core's script rules, so
any witness-only address (P2WPKH, P2TR, P2WSH) verifies. A malformed
signature or address is an error; a valid-looking signature by another key
is `Valid: false`.

`bitcoin` scheme and the chain: with `Chain` given, the address must be an
address of that chain (else an error) and only that chain's magic is
tried. With no `Chain`, the address is read on every Bitcoin-family chain
it is valid on, and each reading is checked with its own script and magic:
`Valid` is true if any matches, `Chains` lists the chains that matched and
`Chain` is the first of them (or, when none did, the first chain tried).
Addresses valid on more than one chain:

- `M…` (base58 version `0x32`): Monacoin P2PKH and Litecoin P2SH — a
  different script and magic on each, so only the right one verifies;
- `1…` / `3…` (`0x00` / `0x05`): Bitcoin and Bitcoin Cash legacy — the same
  script and magic, so both are listed.

Every other version KeyTool's chains use is unique to one of them
(Litecoin `L…` 0x30, Dogecoin `D…` 0x1e and `9…`/`A…` 0x16, Monacoin `P…`
0x37, testnet `m…`/`n…` 0x6f and `2…` 0xc4, Zcash's two-byte `t1…` /
`t3…`). An address of a chain KeyTool doesn't list (regtest `bcrt1…`,
Namecoin, Dash) is checked under Bitcoin's magic.

## Transactions

Bitcoin-family, EVM and Solana transactions are built and signed from held
keys by the engines in `rust/src/txbuild/` (each module's documentation gives
the full JSON shapes). Keys are named by KeyTool id (`k1`) or by one of their
addresses. Replies carry public data only, and errors name keys by id or
address, never by their secret.

### Offline by default; the network only when asked

Every request below is offline unless it is marked **online**, or one of its
online flags (`Online`, `Fill`, `Prepare`, `Simulate`, `Send`, `Broadcast`)
is set. Online work goes to `Rpc` when given (an `http(s)` URL; loopback is
allowed for development), otherwise to the documented default:

| Chain | Default endpoint |
|---|---|
| Bitcoin family | the wallet's modchain endpoint for the chain |
| EVM | the chain registry's first public `https` RPC that needs no API key |
| Solana | the wallet's modchain mainnet endpoint |

The reply's `Rpc` says which was used. **An RPC call shows the node your
addresses and your IP address**, and a node asked about several addresses in
one session can link them as one owner. Use a node you trust (your own), or
stay offline: give the coins, nonce, fees and blockhash yourself and
broadcast elsewhere.

Signing never happens while the network is in use: a request reads what it
needs (addresses, public keys) from the session, releases it, talks to the
node, then takes the session again only for the signing call.

### Bitcoin family (`btc*`)

Chains: `bitcoin`, `bitcoin-testnet` (testnet, signet, regtest), `litecoin`,
`monacoin`, `dogecoin`, `bitcoin-cash`. One transaction may spend coins of
several held keys, each input signed by the key that owns it (P2PKH,
uncompressed P2PKH, P2WPKH, P2SH-P2WPKH, P2TR key path).

#### `KeyTool:btcPlan` {Session, Tx, Order?, AntiFeeSniping?, Height?, Online?, From?, Priority?, SpacingMs?, Rpc?}

Choose the coins, lay out the outputs and the fee; nothing is signed. `Tx` is
the engine's `PlanRequest` (`txbuild/bitcoin/plan.rs`): `{ChainId, UTXOs,
Inputs?, Exclude?, ConfirmedOnly?, Outputs, Change, FeeRate | Fee, Version?,
Locktime?, RBF?, PrevTxs?}`. A coin's `key` is a key id or address, or may be
left out when its `address` / `script_pubkey` is a held key's.
Returns `{Plan, Preview, Height?, Rpc?}`.

Privacy defaults, applied here rather than in the engine:

- **`Change` is required** (unless an output takes the `"max"`): a held key's
  address `{"key": id | address, "script": "p2wpkh" | "p2tr" | …}`, any
  address of the chain, or `"none"` (what is left goes to the fee). KeyTool
  never sends change back to an input's address on its own.
- **`Order`**: `random` (default: outputs, and inputs unless `Tx.Inputs` pins
  them, shuffled with the OS RNG), `bip69` (BIP-69 sort), or `as-given`. An
  input signing with `SINGLE` requires `as-given`.
- **Anti-fee-sniping**: without an explicit `Tx.Locktime`, the locktime is
  set to the tip height (one time in ten up to 99 blocks earlier, as Bitcoin
  Core does) when the height is known: `Height` offline, or read from the
  node with `Online`. The inputs' default sequence then lets it apply.
  `AntiFeeSniping: false` turns it off; `true` makes a missing height an
  error. An explicit `Tx.Locktime` always wins.

`Online` (opt-in) fills what `Tx` leaves out: the coins of `From` (key ids:
every address of the key on that chain; or held addresses) when `UTXOs` is
empty, a fee rate (`Priority` `low` / `medium` / `high`) when neither
`FeeRate` nor `Fee` is given, the tip height, and the previous transactions
of legacy inputs.

#### `KeyTool:btcSign` {Session, Plan, Online?, Broadcast?, Rpc?}

Sign the plan as it stands (checked again first: fee = inputs − outputs, each
input locked to the key it names, legacy amounts against their previous
transactions). Every key must be held; to sign only some inputs use a PSBT.
`Online` fetches legacy inputs' previous transactions; `Broadcast` sends the
result (the node must report its txid). Returns `{Signed: {Raw, Txid, Wtxid,
VSize, Weight, Fee, FeeRate}, Preview, Plan, Txid?, Rpc?}`.

#### PSBT (BIP-174)

- `KeyTool:btcPsbt` {Plan, Online?, Rpc?}: the unsigned plan as a PSBT
  (`Online`: with every input's previous transaction). `{Psbt (base64),
  PsbtHex}`.
- `KeyTool:btcPsbtSign` {Session, Psbt, Keys?, AllowSighash?, ChainId?}: sign
  every input a held key can, in any PSBT (`Keys`: ids or addresses; default
  every held secp256k1 key). Only sighash types committing to the whole
  transaction, unless `AllowSighash` (names: `NONE`, `SINGLE|ANYONECANPAY`,
  …) adds some. `{Psbt, PsbtHex, Signed: [{input, key}], Preview?}`
  (`Preview` with `ChainId`).
- `KeyTool:btcPsbtCombine` {Psbts}: `{Psbt, PsbtHex}`.
- `KeyTool:btcPsbtFinalize` {Psbt, Extract?}: `{Psbt, PsbtHex, Finalized,
  Signed?}`.
- `KeyTool:btcPsbtExtract` {Psbt}: the network transaction, checked by the
  script interpreter. `{Signed}`.

`Psbt` is base64 or hex.

#### `KeyTool:btcPreview` {ChainId, Plan | Raw | Psbt, Session?, PrevTxs?}

What a plan (needs the session), a raw transaction (with `PrevTxs`
`{txid: raw hex}` to know amounts) or a PSBT does: inputs with the held key
that signs each, outputs, fee and rate, size, RBF, and warnings
(`common_ownership`, `change_not_held`, `address_reuse`, `high_fee_rate`, …;
see `txbuild/bitcoin/preview.rs`). `{Preview}`.

#### Online: `btcUtxos`, `btcFeeRate`, `btcBroadcast`

- `KeyTool:btcUtxos` {Session, ChainId, From, SpacingMs?, Rpc?}: the unspent
  coins of `From` as `Tx.UTXOs` entries. `{UTXOs, Rpc}`. **All the addresses
  are asked of one node, which can link them.** `SpacingMs` (up to 600000)
  asks each address on its own, in a random order, a random 0 to 2 ×
  `SpacingMs` apart: the node still sees one IP, but not one burst of
  addresses. (`btcPlan` takes `SpacingMs` too.)
- `KeyTool:btcFeeRate` {ChainId, Priority?, Rpc?}: `{FeeRate (sat/vB),
  Target (blocks), Rpc}`.
- `KeyTool:btcBroadcast` {ChainId, Raw, Rpc?}: `{Txid, Rpc}`; refused if the
  node reports another txid.

### EVM (`evm*`)

`Tx` is the engine's spec (`txbuild/evm.rs`), camelCase: `{key, from?,
chainId, type?, nonce, gas, gasPrice | maxFeePerGas + maxPriorityFeePerGas,
to, value?, data? | call?, accessList?}`; `call` builds calldata from an ABI
signature, or an ERC-20 transfer / approve. Legacy (EIP-155), EIP-2930 and
EIP-1559. `Tx.key` is a key id or one of its addresses; with a session, `from`
is set to the key's address. `Signatures` (function signatures) helps the
preview decode calldata; `Balance` (wei) enables its balance check.

- `KeyTool:evmSign` {Session, Tx, Fill?, Broadcast?, Rpc?, Balance?,
  Signatures?}: build and sign. `Fill` (online) first completes the spec from
  the node; `Broadcast` (online) sends it after checking the node's chain id.
  `{Signed: {type, chainId, from, raw, hash, unsigned, signingHash}, Preview,
  Tx, Filled?, Balance?, Rpc?, Hash?}`.
- `KeyTool:evmPrepare` {Tx, Session?, Fill?, Rpc?}: for an external signer,
  `{Unsigned: {type, chainId, unsigned, signingHash}, Preview, Tx, …}`.
  `Tx.key` may be left out (then `Fill` needs `Tx.from`).
- `KeyTool:evmAttachSignature` {Tx, Signature, From?, Session?}: put an
  external 65-byte `r ‖ s ‖ v` (or 64-byte `r ‖ s`) hex signature on the
  transaction; it must recover to `From` / `Tx.from` / the key when one is
  given. `{Signed, Preview}`.
- `KeyTool:evmPreview` {Raw | Tx, Session?, Balance?, Signatures?}: explain
  a raw transaction (signed or unsigned) or a spec: fees, decoded calldata,
  warnings (`unlimitedApproval`, `contractCreation`, `insufficientBalance`,
  …). `{Preview}`.
- `KeyTool:evmFill` {Tx, Session?, Rpc?} — **online**: check the node's chain
  id, then fill the nonce (pending), fees (EIP-1559 where the chain has a base
  fee), gas (estimate + 20%) and ERC-20 decimals, never overriding what `Tx`
  sets. `{Tx, From, Balance, Filled, Rpc, Preview}`.
- `KeyTool:evmBroadcast` {Raw, ChainId?, Rpc?} — **online**: checks the
  node's chain id, sends, and refuses a node answering another hash. `{Hash,
  ChainId, Rpc}`.
- `KeyTool:evmBalance` {ChainId, Address | (Session, Key), Rpc?} —
  **online**: `{Address, ChainId, Balance (wei), Formatted, Symbol?, Rpc}`.

Messages: `KeyTool:signMessage` with `Scheme: "evm"` (EIP-191) or
`"eip712"` (typed data).

### Solana (`sol*`)

`Tx` is the engine's message spec (`txbuild/solana.rs`): `{feePayer,
recentBlockhash | nonce, instructions, signers?}` with `transfer`,
`tokenTransfer`, `createAta`, nonce-account, compute-budget, `memo` and `raw`
instructions. `signers` / `Signers` name held keys (ids or Solana addresses);
when neither is given, every held key the message needs signs; `[]` signs
nothing. A transaction or message (`Transaction`) is base64 or base58. The
output is `{transaction, transactionBase58, message, messageBase58,
signature, complete, missingSigners, signedBy, unusedKeys, warnings,
preview}`; a partly signed `transaction` keeps zero signatures in the missing
slots.

- `KeyTool:solBuild` {Tx, Session?, Signers?, Prepare?, Simulate?, Send?,
  Rpc?}: compile and sign (no session: unsigned). `Prepare` (online) first
  fills the blockhash or nonce value, rents and token decimals; `Simulate`
  (online) simulates it; `Send` (online) sends it, once complete.
  `{Transaction: output, Tx, Notes?, Simulation?, Signature?, Rpc?}`.
- `KeyTool:solSign` {Session, Transaction, Signers?}: sign an existing
  transaction or message with held keys. `{Transaction: output}`.
- `KeyTool:solAddSignatures` {Transaction, Signatures: [{Pubkey,
  Signature}]}: splice in signatures made elsewhere (base58, base64 or hex);
  each must verify. `{Transaction: output}`.
- `KeyTool:solInspect` {Transaction}: decode for review. `{Transaction:
  output}`.
- `KeyTool:solPrepare` {Tx, Rpc?} — **online**: `{Tx, Notes, Rpc}`. Refuses
  a token recipient that is a token account, and Token-2022 mints with a
  transfer fee.
- `KeyTool:solSimulate` {Transaction, SigVerify?, Rpc?} — **online**:
  `{Simulation: {ok, err, logs, unitsConsumed}, Fee, Rpc}`.
- `KeyTool:solSend` {Transaction, Rpc?} — **online**: only a fully signed
  transaction. `{Signature, Rpc}`.

A Solana off-chain message is `KeyTool:signMessage` with `Scheme: "solana"`.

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
native and wasm; the transaction requests live in `keytool_btc.rs`,
`keytool_evm.rs` and `keytool_sol.rs` beside it. An async arm is boxed
(`Box::pin`) so that `route`'s own future stays small.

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
