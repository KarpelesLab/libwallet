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
  `m/0/5`, relative to the given key; default the key itself). A key origin
  may precede it (`[fingerprint/path]xprv…`, see `watch`). An extended
  *public* key is refused here: import it as `watch`.
- **`watch`** {Key | Address | PublicKey, Chain?, Curve?, Origin?, Path? |
  Paths? | Range?}: a **watch-only** entry — no secret, someone else's coins,
  to track and to plan for (their owner signs, through a PSBT). `Key` is
  told apart by its form; `Address` and `PublicKey` say which it is:
  - an **address**: Bitcoin-family (P2PKH, P2WPKH, P2SH — taken for
    P2SH-P2WPKH —, P2TR; on every network KeyTool lists, the first that reads
    it unless `Chain` says which), EVM (an EIP-55 checksum, if mixed case,
    must be right), Tron, or Solana (an ed25519 public key, so it is held as
    one). An address alone has no public key (`PublicKey: null`): its coins
    can be listed (`btcUtxos`), and spent in a plan when its type fixes the
    spend's size (P2WPKH, P2PKH, P2TR; not P2SH: see *Watch-only inputs*);
    an EVM address can be the sender of an unsigned transaction (`evmSign`).
  - a **public key** in hex: 33-byte compressed or 65-byte uncompressed
    secp256k1 (every address of the key, as for a private key), 32 bytes
    with `Curve: "secp256k1"` (a BIP-340 x-only key: its taproot addresses
    only) or `Curve: "ed25519"`; or an ed25519 key in base58. 32 bytes
    without `Curve` are refused as ambiguous.
  - an **extended public key** (`xpub`, `tpub`, `ypub`, `zpub`, `upub`,
    `vpub`), one entry per public child: `Paths` (non-hardened, below the
    key) or `Range` {Branch? (`"0"`, receive; `"1"`, change), Start? (0),
    Count (1 to 100)} for `m/Branch/Start` … (default: the key itself).
    Its **key origin** — the master key's fingerprint and the path to the
    xpub, as wallets show them, written `[73c5da0a/84'/0'/0']zpub…` or
    passed as `Origin: "73c5da0a/84'/0'/0'"` (its path must be as long as
    the key's depth) — becomes each child's `Source.Bip32`, which an
    exported PSBT carries for each of its inputs (`PSBT_IN_BIP32_DERIVATION`,
    or `PSBT_IN_TAP_BIP32_DERIVATION` for P2TR) so the owner's wallet
    recognises them as its own. Without an origin the records name the xpub
    itself (its own fingerprint, the path below it), which only a wallet that
    holds that very xpub as its root matches.

  A watch-only key (`Watch: true`, `KeyType: "watch"`) is listed, looked up
  and its addresses indexed like any key, but it **can't sign or be
  exported**: `export`, `signMessage`, the transaction signers and the
  builders' `KeySource` loan refuse it with an error that says it is
  watch-only. Transactions leave its part for its owner: a Bitcoin plan
  becomes a partly signed PSBT, an EVM transaction is returned unsigned with
  its signing hash, and a Solana transaction keeps its signer slot empty. Importing the private key of a watch-only key upgrades it in
  place (same id, now `Watch: false`); a watch import of a key the session
  holds changes nothing.

Returns `{Keys: [key], Added: [ids], Existing: [ids]}`. A key the session
already holds (same curve and public key, or the same watch-only address)
keeps its id and is listed under `Existing`.

A **key** is `{Id, Label, Curve, KeyType, Watch, PublicKey, XOnly,
Compressed, Source: {Type, Format, Encoding, Path, Hint, WifVersion,
Bip32?}, Addresses}`:

- `KeyType`: `scalar`, or `seed` for an Ed25519 seed (RFC 8032, what Solana
  wallets hold), or `watch` for a watch-only key. An Ed25519 *scalar* is a
  raw key as libwallet's threshold wallets use it.
- `Watch`: no secret (see `watch` above). `PublicKey` is `null` for a
  watch-only address; `XOnly` marks an x-only key (`PublicKey` is then the
  32-byte x-only key).
- `Source.Bip32` `{Fingerprint, Path}`: the key's BIP-32 origin when it was
  derived over secp256k1 — from a mnemonic, the master key's fingerprint and
  the full path; from an extended key, its origin (see `watch`). Only a
  watch-only key's origin is written into PSBTs.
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

**Confirmation of a coin.** A coin says whether it is confirmed with any of
`height` (the block it is in; 0 or less: unconfirmed, as nodes report a
mempool coin), `confirmations` (0: unconfirmed) or `confirmed` (a boolean);
when it gives several they must agree. A coin that gives none is *unknown*
and stays unknown: `ConfirmedOnly` skips it (and says so when that leaves
nothing to spend), the plan input carries no `confirmed` / `height`, and
the preview warns `confirmation_unknown`. Plan inputs carry `confirmed`
when it is known; a plan whose input says only `"height": 0` still reads as
unconfirmed. Coins from `btcUtxos` / `Online` carry the node's height.

**Dust.** A change (or a `"max"` output) is made an output only when it is
above the chain's floor, and is otherwise left to the fee: 546 satoshi, or
the chain's dust threshold for the change script when that is higher.
The thresholds are each reference node's defaults:

| Chain | Rule (source) | Floor |
|---|---|---|
| Bitcoin, testnet, Monacoin | `GetDustThreshold` at `DUST_RELAY_TX_FEE` 3000 sat/kvB (Bitcoin Core, Monacoin 0.20 `policy.h`): P2PKH 546, P2SH 540, P2TR 330, P2WPKH 294 | 546 |
| Litecoin | the same at 30 000 sat/kvB (Litecoin Core v0.21.5.8 `policy.h`): P2PKH 5460, P2TR 3300, P2WPKH 2940 | the script's threshold |
| Bitcoin Cash | 3 × 1000 sat/kB, no witness discount (Bitcoin Cash Node `policy.cpp`): P2PKH 546 | 546 |
| Dogecoin | flat `DEFAULT_DUST_LIMIT` 0.01 DOGE: below it each output owes 0.01 DOGE more fee; below `DEFAULT_HARD_DUST_LIMIT` 0.001 DOGE it is not relayed (Dogecoin Core v1.14.9 `policy.h`, `dogecoin-fees.cpp`) | 1 000 000 |

The preview's `dust_output` warning applies the same rules to every output
(for Dogecoin it names which limit an output is under; the extra 0.01 DOGE
per soft-dust output is not added to the fee). Every other signer uses the
same per-chain floor (`bitcoin::change_floor`): 546, Litecoin 5460 (its
highest, P2PKH), Dogecoin 0.01 DOGE. That is the wallet's own sends
(`bitcoin.rs`), the air-gapped signer's `{To, Amount}` request
(`airgap/sign.rs`, whose `summary.fee_sats` counts the dropped change) and
the web wallet's signer (`walletcore.rs`, Bitcoin only, so 546; it refuses
a recipient or change address that is not a Bitcoin mainnet one).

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

When inputs belong to **watch-only** keys, the transaction can't be finished
here: the reply is instead `{Partial: true, Psbt, PsbtHex, SignedInputs:
[{input, key}], UnsignedInputs: [{input, key, signer: "watch-only (someone
else signs)"}], Preview, Plan, Rpc?}` — the plan as a PSBT (with the watch
keys' BIP-32 origins) with every input a held key can sign signed, for the
co-signer to complete; then `btcPsbtCombine` / `btcPsbtFinalize`. `Online`
then fetches every input's previous transaction; `Broadcast` is refused.

#### Watch-only inputs

A coin of a watch-only key with a public key (an xpub's child, or a public
key) is planned like any other: its `key` is the watch entry's id or one of
its addresses (or left out, found from the coin's address). The plan input
gets the key's BIP-32 origin as `bip32` (unless the coin gives one), which
`btcPsbt` writes into the PSBT. The preview marks the input `"watch_only":
true, "signer": "watch-only (someone else signs)"` and warns
`watch_only_inputs`. `btcPsbtSign` never signs for a watch-only key (skipped
by default, refused when named in `Keys`), and a watch-only key is never a
default change destination in the page. An x-only key spends `p2tr` coins
only.

A watch-only *address* (no public key) is planned from its script when the
script type alone says how large the spend is: **P2WPKH** (a compressed key,
as segwit v0 policy requires), **P2PKH** (sized for a compressed key; give
the coin `"script": "p2pkh-uncompressed"` to size it for an uncompressed one,
32 vbytes more) and **P2TR** (sized for a key-path spend: a script-path spend
would be larger, so the rate paid would be lower than asked). Its plan input
has an empty `pubkey`; its PSBT input carries the previous output
(`witness_utxo`, and `non_witness_utxo` when the previous transaction is
known, as legacy inputs require) but no key, no internal key and no BIP-32
origin: the owner's wallet recognises the script. `tap_merkle_root` and
`bip32` can't be given for such a coin. A **P2SH** address is refused: it may
lock any script (P2SH-P2WPKH or a multisig), so neither the spend's size nor
its signer can be known — import the public key (P2SH-P2WPKH) instead.

A preview with the session (`btcPreview` of a `Raw` transaction or a `Psbt`,
and the `Preview` that `btcSign` and `btcPsbtSign` return) recognises a
watch-only address's inputs and outputs by their scriptPubKey, since no public
key of theirs is known: such an input carries the entry's id as `key`, with
`"watch_only": true` and the watch-only `signer`, and counts toward
`watch_only_inputs` rather than `foreign_inputs`. A watch-only P2SH address is
recognised too; its input's `script` then comes from the PSBT's redeem script
when it has one.

#### PSBT (BIP-174)

- `KeyTool:btcPsbt` {Plan, Online?, Rpc?}: the unsigned plan as a PSBT
  (`Online`: with every input's previous transaction). `{Psbt (base64),
  PsbtHex}`.
- `KeyTool:btcPsbtSign` {Session, Psbt, Keys?, AllowSighash?, ChainId?}: sign
  every input a held key can, in any PSBT (`Keys`: ids or addresses; default
  every held secp256k1 key; watch-only keys are skipped, and refused when
  named). Only sighash types committing to the whole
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

#### `KeyTool:btcTxid` {Raw, ChainId?}

Offline: the `{Txid, Wtxid, Size, VSize, Weight, Segwit, Inputs, Outputs,
UnsignedInputs}` of a raw transaction, signed or not — what `PrevTxs` is
keyed by. The txid leaves the witnesses out, so signing a native segwit or
taproot input does not change it; signing a legacy or nested segwit input
does (`UnsignedInputs` lists every input with neither a scriptSig nor a
witness). Only the standard encoding is read (no trailing bytes, at least
one input); `ChainId`, if given, must be one of the chains above (Zcash's
format is not read).

#### Online: `btcUtxos`, `btcFeeRate`, `btcTipHeight`, `btcBroadcast`

- `KeyTool:btcUtxos` {Session, ChainId, From, SpacingMs?, Rpc?}: the unspent
  coins of `From` as `Tx.UTXOs` entries. `{UTXOs, Rpc}`. **All the addresses
  are asked of one node, which can link them.** `SpacingMs` (up to 600000)
  asks each address on its own, in a random order, a random 0 to 2 ×
  `SpacingMs` apart: the node still sees one IP, but not one burst of
  addresses. (`btcPlan` takes `SpacingMs` too.)
- `KeyTool:btcFeeRate` {ChainId, Priority?, Rpc?}: `{FeeRate (sat/vB),
  Target (blocks), Rpc}`.
- `KeyTool:btcTipHeight` {ChainId, Rpc?}: the node's best block height
  (`getblockchaininfo`), for `btcPlan`'s `Height` (anti-fee-sniping) and to
  turn coins' heights into confirmations. `{ChainId, Height, Rpc}`.
- `KeyTool:btcBroadcast` {ChainId, Raw, Rpc?}: `{Txid, Rpc}`; refused if the
  node reports another txid.

### EVM (`evm*`)

`Tx` is the engine's spec (`txbuild/evm.rs`), camelCase: `{key, from?,
chainId, type?, nonce, gas, gasPrice | maxFeePerGas + maxPriorityFeePerGas,
to, value?, data? | call?, accessList?, maxFeePerBlobGas?,
blobVersionedHashes?, authorizationList?}`; `call` builds calldata from an
ABI signature, or an ERC-20 transfer / approve. Legacy (EIP-155), EIP-2930,
EIP-1559, EIP-4844 (blobs) and EIP-7702 (set code); `type` is inferred from
the fields when left out. `Tx.key` is a key id or one of its addresses; with
a session, `from` is set to the key's address. `Signatures` (function
signatures) helps the preview decode calldata; `Balance` (wei) enables its
balance check.

**EIP-7702** (`type: "eip7702"`): each `authorizationList` entry is
`{chainId, address, nonce, yParity, r, s}` (signed elsewhere, used as is
once its signature checks out: y-parity 0/1, low s) or `{chainId, address,
nonce?, key}`, signed by the held `key` in `evmSign`. An authorization
**hands the account to the code at `address`**, which can then move
everything it holds, on `chainId`'s chain, or on **every chain** for
`chainId` 0. So `evmSign` signs such an entry only when the request sets
`ConfirmDelegation: true`, and for `chainId` 0 also `ConfirmAnyChain:
true`; delegating to the zero address revokes a delegation and needs no
`ConfirmDelegation`. `chainId` has no default; one other than the
transaction's (or 0) is refused, as the network would skip it. With a
session each entry's `key` is bound like `Tx.key` and its `authority` set to
the key's address (an `authority` given must match). The sender's own
authorization carries the transaction's nonce + 1 (the sender's nonce is
counted first): left out it is set so, and another is refused. `evmPrepare`
and `evmAttachSignature` take signed entries only. The preview lists
`authorizations` (`chainId`, `address` (the delegate), `nonce`,
`authority`, `signed`, `revocation`) and warns `delegation`,
`delegationAnyChain`, `revokeDelegation`, `authorizationWrongChain`,
`authorizationNonce`, `badAuthorization` or `unsignedAuthorization`.

**EIP-4844** (`type: "eip4844"`): there is no KZG library (nor its trusted
setup) here, so blobs cannot be committed to: `blobVersionedHashes`
(`0x01…`, 32 bytes each) and `maxFeePerBlobGas` come from the caller, with
`to` (no contract creation). That is the canonical, signed transaction
(`Signed.raw`, `hash`); nodes take it in its network form, with the blobs,
commitments and proofs: a `BlobSidecar` `{blobs, commitments, proofs,
version?}` (`0x` hex, go-ethereum's JSON; 128 proofs per blob is the
EIP-7594 cell-proof wrapper, one per blob the EIP-4844 one) given to
`evmSign` / `evmAttachSignature` is checked against the hashes (the proofs
are the node's to verify) and gives `Signed.networkRaw`, which `Broadcast`
and `evmBroadcast` need. The preview adds `maxFeePerBlobGas`,
`blobVersionedHashes`, `blobGas`, `maxBlobFeeCost` (included in
`maxTotalCost`) and warns `noBlobSidecar` for the canonical form.

- `KeyTool:evmSign` {Session, Tx, Fill?, Broadcast?, Rpc?, Balance?,
  Signatures?, ConfirmDelegation?, ConfirmAnyChain?, BlobSidecar?}: build
  and sign. `Fill` (online) first completes the spec from the node;
  `Broadcast` (online) sends it after checking the node's chain id.
  `{Signed: {type, chainId, from, raw, hash, unsigned, signingHash,
  networkRaw?}, Preview, Tx, Filled?, Balance?, Rpc?, Hash?}`. With a
  **watch-only** key as `Tx.key` (an EVM address, a public key or an xpub's
  child) the transaction is built (and filled) but not signed: `{WatchOnly:
  true, From, Unsigned: {type, chainId, unsigned, signingHash}, Preview, Tx,
  Filled?, Balance?, Rpc?}` — its owner signs `signingHash` (or the unsigned
  bytes) elsewhere, and `evmAttachSignature` with the returned `Tx` finishes
  it. `Broadcast` is refused. Authorizations of held keys in its
  `authorizationList` are signed first (same confirmations) and the returned
  `Tx` carries them signed.
- `KeyTool:evmSignAuthorization` {Session, Key, Authorization: {chainId,
  address, nonce}, ConfirmDelegation?, ConfirmAnyChain?}: sign one EIP-7702
  authorization with a held key, for a transaction another account sends
  (sponsored delegation). Same confirmations as above; `nonce` is required
  (the account's current nonce, + 1 if it also sends the transaction).
  `{Authorization (an authorizationList entry), Authority, SigningHash,
  Revocation, Warnings}`.
- `KeyTool:evmPrepare` {Tx, Session?, Fill?, Rpc?}: for an external signer,
  `{Unsigned: {type, chainId, unsigned, signingHash}, Preview, Tx, …}`.
  `Tx.key` may be left out (then `Fill` needs `Tx.from`).
- `KeyTool:evmAttachSignature` {Tx, Signature | (R, S, YParity | V), From?,
  Session?, BlobSidecar?}: put an external 65-byte `r ‖ s ‖ v` (or 64-byte
  `r ‖ s`) hex signature, or its `R`, `S` (hex) and `YParity` (0 / 1) or `V`
  (27 / 28, EIP-155), on the transaction; it must recover to `From` /
  `Tx.from` / the key (with a session, a watch-only one too) when one is
  given. `{Signed, Preview}`.
- `KeyTool:evmPreview` {Raw | Tx, Session?, Balance?, Signatures?}: explain
  a raw transaction (signed or unsigned) or a spec: fees, decoded calldata,
  warnings (`unlimitedApproval`, `contractCreation`, `insufficientBalance`,
  …). `{Preview}`.
- `KeyTool:evmFill` {Tx, Session?, Rpc?} — **online**: check the node's chain
  id, then fill the nonce (pending), fees (EIP-1559 where the chain has a base
  fee), gas (estimate + 20%) and ERC-20 decimals, never overriding what `Tx`
  sets; for EIP-4844 `maxFeePerBlobGas` (twice `eth_blobBaseFee`), for
  EIP-7702 the nonce of each authorization to sign here (the sender's: its
  nonce + 1; another key's: its pending nonce). A call into an account whose
  delegation is still to be signed cannot be estimated: set `gas`. `{Tx,
  From, Balance, Filled, Rpc, Preview}`.
- `KeyTool:evmBroadcast` {Raw, ChainId?, Rpc?} — **online**: checks the
  node's chain id, sends, and refuses a node answering another hash (a blob
  transaction: its network form, and the hash of its canonical one). `{Hash,
  ChainId, Rpc}`.
- `KeyTool:evmBalance` {ChainId, Address | (Session, Key), Rpc?} —
  **online**: `{Address, ChainId, Balance (wei), Formatted, Symbol?, Rpc}`.
- `KeyTool:evmBlockNumber` {ChainId, Rpc?} — **online**: `eth_blockNumber`
  after the chain id check. `{ChainId, BlockNumber, Rpc}`.
- `KeyTool:evmDefaultRpc` {ChainId | ChainIds} — offline: the endpoint the
  online requests use when no `Rpc` is given, per chain, from the built-in
  registry. `{Rpcs: [{ChainId, Rpc (null: none), Name?, Symbol?}]}`.

Messages: `KeyTool:signMessage` with `Scheme: "evm"` (EIP-191) or
`"eip712"` (typed data).

### Solana (`sol*`)

`Tx` is the engine's message spec (`txbuild/solana.rs`): `{feePayer,
recentBlockhash | nonce, version?, addressLookupTables?, instructions,
signers?}` with `transfer`, `tokenTransfer`, `createAta`, nonce-account,
compute-budget, `memo` and `raw` instructions. `signers` / `Signers` name held keys (ids or Solana addresses);
when neither is given, every held key the message needs signs; `[]` signs
nothing. A transaction or message (`Transaction`) is base64 or base58. The
output is `{transaction, transactionBase58, message, messageBase58,
signature, complete, missingSigners, signedBy, unusedKeys, watchOnly,
warnings, preview}`; a partly signed `transaction` keeps zero signatures in
the missing slots.

A **watch-only** Ed25519 key (a Solana address or public key held without
its secret) can be any signer, the fee payer included. It signs nothing: its
slot stays empty and it is listed in `watchOnly: [{pubkey, key}]` (and in
`missingSigners`), whether named in `Signers` or taken as a held key the
message needs. Its owner signs `message` (the exact message bytes, legacy or
v0) with any Ed25519 signer, and `solAddSignatures` splices the signature in
after checking it verifies under that public key.

Messages are legacy unless `version` is `"v0"`. A v0 message can load
accounts from address lookup tables: `addressLookupTables: [{account,
addresses: [...]}]`, each table's full contents in order (index 0 first).
Offline the addresses must be given; `solPrepare` / `Prepare` fetch the
missing ones (`solLookupTable` fetches one table). Compilation matches
`@solana/web3.js` `MessageV0.compile` byte for byte: signers (the fee payer
among them) and invoked programs always stay static keys; every other
account goes to the first listed table holding it (at its first index),
writable ones first, then read-only, in the order the instructions first
mention them; a table holding none of them is left out, with a warning. At
most 256 accounts in all, static and looked up. The preview resolves
looked-up accounts (`accounts[]` with `lookup`, `lookupTable`,
`lookupIndex`; instruction fields by address) when the tables are known:
always for `solBuild`, and for `solSign` / `solAddSignatures` /
`solInspect` given `AddressLookupTables` (then with a warning that the
contents were not checked against the chain). Otherwise a looked-up account
shows as `lookup:<table>#<index>`, with a warning. Addresses appended to a
table in the current slot are not usable until the next one.

- `KeyTool:solBuild` {Tx, Session?, Signers?, Prepare?, Simulate?, Send?,
  Rpc?}: compile and sign (no session: unsigned). `Prepare` (online) first
  fills the blockhash or nonce value, rents, token decimals and lookup table
  addresses; `Simulate`
  (online) simulates it; `Send` (online) sends it, once complete.
  `{Transaction: output, Tx, Notes?, Simulation?, Signature?, Rpc?}`.
- `KeyTool:solSign` {Session, Transaction, Signers?, AddressLookupTables?}:
  sign an existing transaction or message with held keys. `{Transaction:
  output}`.
- `KeyTool:solAddSignatures` {Transaction, Signatures: [{Pubkey,
  Signature}], AddressLookupTables?}: splice in signatures made elsewhere
  (base58, base64 or hex); each must verify. `{Transaction: output}`.
- `KeyTool:solInspect` {Transaction, AddressLookupTables?}: decode for
  review. `{Transaction: output}`.
- `KeyTool:solPrepare` {Tx, Rpc?} — **online**: `{Tx, Notes, Rpc}`. Refuses
  a token recipient that is a token account, and Token-2022 mints with a
  transfer fee. Fills the addresses of each lookup table given without them
  (noting a table being deactivated).
- `KeyTool:solLookupTable` {Account, Rpc?} — **online**: fetch an address
  lookup table (`getAccountInfo`; owner and layout checked). `{Table:
  {account, addresses, authority (null once frozen), active,
  deactivationSlot, lastExtendedSlot, lastExtendedSlotStartIndex}, Rpc}`;
  `Table` can be passed as is in `AddressLookupTables`.
- `KeyTool:solSimulate` {Transaction, SigVerify?, Rpc?} — **online**:
  `{Simulation: {ok, err, logs, unitsConsumed}, Fee, Rpc}`.
- `KeyTool:solSend` {Transaction, Rpc?} — **online**: only a fully signed
  transaction. `{Signature, Rpc}`.
- `KeyTool:solSlot` {Rpc?, Commitment? (`processed`, `confirmed`,
  `finalized`)} — **online**: `getSlot`. `{Slot, Commitment?, Rpc}`.

A Solana off-chain message is `KeyTool:signMessage` with `Scheme: "solana"`.

## For transaction builders (crate-internal)

`crate::keytool` (see its module docs) is the hook later code builds on:

- `keytool::with_session(id, |s: &Session| …) -> Option<T>` and
  `with_session_mut`: run a closure with the session (`None`: not open). The
  closure holds the KeyTool lock: no `.await`, no network, no re-entry.
- `Session` implements `crate::txbuild::KeySource`: a key's handle is its
  KeyTool id, and its secret is lent to the builder's closure for one call.
  A watch-only key has none: the loan fails with a watch-only error,
  `KeySource::secp256k1_public` gives its public key and
  `KeySource::is_watch_only` says so (builders leave its inputs unsigned),
  `KeySource::ed25519_public` gives a watch-only Ed25519 key's public key
  and `KeySource::watch_script` a watch-only address's scriptPubKey.
- `Session::key_by_script(&[u8]) -> Option<(&HeldKey, ScriptKind)>`,
  `key_by_address(&str) -> Option<(&HeldKey, &AddressRef)>`,
  `key_by_pubkey(&[u8], Option<Curve>) -> Option<&HeldKey>`: O(1) lookups to
  find which key signs each input (Bitcoin scripts are network-independent;
  the uncompressed P2PKH script is indexed for every secp256k1 key).
- `HeldKey`: `id()`, `label()`, `curve()`, `is_watch()`, `is_xonly()`,
  `watch_address()`, `secp_public()`,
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
on "Forget everything"; it stores nothing, runs under a strict CSP (no
inline code or style, `connect-src` limited as below), refuses to run
framed, and logs nothing. Results are put on the page as text, never as
HTML; secrets appear only in the export dialog, and only when revealed.

### Transactions

The Transactions tab has a pane per chain family, each a lazily imported
module (`tx-bitcoin.mjs`, `tx-evm.mjs`, `tx-solana.mjs`, sharing
`tx-common.mjs`). Each pane in `index.html` (`data-tx-pane`) has four slots
(`data-slot` `form`, `review`, `output`, `online`); `TX_PANES` in
`keytool.mjs` maps a chain to its module, which exports `mount(slots, api)`
and `reset()` (run on "Forget everything", which rebuilds every form).
`api` gives `call`, `kt`, `keys()`, `addresses(id)`, `onKeysChanged`,
`onNetChanged`, `refreshKeys`, `net` and `requireOnline(what)`. Each module
builds its request payloads in exported pure functions (`planParams`,
`evmSpec`, `solSpec`, …), so the exact payloads can be checked in Node
against the built WASM.

Amounts are typed in human units (BTC, ETH, gwei, SOL, tokens) and shown
next to the base units; the conversion is exact, on decimal strings (no
floating point). Every result (raw transaction, txid, PSBT, signature,
transaction) has a copy button and wraps in monospace.

- **Bitcoin family** (`bitcoin`, `bitcoin-testnet`, `litecoin`, `dogecoin`,
  `bitcoin-cash`, `monacoin`): coins come from a paste (`txid:vout amount
  [address] [height | conf=N | confirmed | unconfirmed]` lines, amounts in
  the unit chosen; or a JSON list of coins, amounts in satoshi, with
  `height`, `confirmations`, `confirmed` or an Esplora `status`), or online
  from `btcUtxos` (keys ticked, optional spacing between address lookups).
  A pasted coin that says nothing of its confirmation is shown as
  "confirmation unknown" and stays unknown (so "confirmed only" skips it),
  unless the user picks "confirmed" or "unconfirmed" for such coins. With a
  tip height, a coin's height is shown as its number of confirmations. Coins are
  listed by key; each is *Auto* (the planner chooses), *Spend* (then only
  those are spent: `Inputs`) or *Don't spend* (`Exclude`); "confirmed only"
  sets `ConfirmedOnly`. Several recipients, one may take the maximum, an
  optional OP_RETURN (text or hex, 80 bytes), a fee rate (sat/vB) or an
  absolute fee (a rate can be asked of the node), RBF (default per chain).
  The change destination is required — one of the held keys' addresses on
  the chain (an address holding listed coins is marked as reuse), any
  address, or none — and has no default. Under *Advanced*: order (random
  default, BIP-69, as given), anti-fee-sniping (on: needs the tip height
  typed in, or asked of the node with its button (`btcTipHeight`, online),
  or the "ask the node" box, which sends `Online` to `btcPlan`; without
  any the locktime stays 0 and the review says so), locktime, version.
  Previous transactions pasted as raw hex are keyed by `btcTxid` (offline,
  signed or not). The review is `btcPlan`'s preview (inputs with the key that signs
  each, outputs, fee, rate, size, warnings; `common_ownership` and
  `foreign_inputs` shown as neutral notes). Then *Sign* (`btcSign`: raw hex,
  txid, broadcast online) or *Export as PSBT*. The PSBT section imports a
  PSBT (paste base64 / hex, or a `.psbt` file, binary or text), reviews it,
  signs it with held keys (all, or those ticked), combines several,
  finalizes (and extracts) or extracts, and saves the result as a binary
  `.psbt` file. Coins of watch-only keys (Keys → *Watch-only*: an address,
  a public key, or an xpub with a range of receive / change addresses and
  its key origin) are listed, fetched and spent like any other, tagged
  "watch-only (someone else signs)" in the coin list and the review; they
  are never offered as the change destination. *Sign* of such a plan gives
  a partly signed PSBT, loaded into the PSBT section, to send to the
  co-signer; watch-only keys are not among the PSBT signers.
- **EVM**: sender (held secp256k1 key), chain (a list of known chains, or
  any chain id), type, nonce, gas, fees (gwei; *Fill* asks the node for
  what is empty), recipient, value, and a call: plain transfer, ERC-20
  transfer or approve (token contract, amount, decimals; unlimited approval
  is explicit), a function signature with arguments (one per line or a JSON
  array), or raw calldata; access list and preview hints (function
  signatures, balance) under *Advanced*. Preview, Sign (`evmSign`), Prepare
  unsigned (`evmPrepare`: signing hash and unsigned bytes for an external
  signer), Attach a signature (`evmAttachSignature`), Preview / broadcast a
  raw transaction, balance of the sender (online). Type EIP-7702 adds an
  *Authorizations* section: the held key whose account is delegated, the
  action (delegate to a contract, revoke, or none), the delegate contract,
  the nonce (empty: the sender's, tx nonce + 1), "valid on every chain",
  and pasted signed authorizations. A red box names the account, the
  delegate and the chain, and Sign sends `ConfirmDelegation` only when its
  "I trust the contract …" box is ticked (`ConfirmAnyChain`: a second box,
  for chain id 0); any change to the key, delegate, chain or action clears
  them. *Sign this authorization only* (`evmSignAuthorization`) gives the
  signed entry for a sponsor. The review shows each authorization in the
  same red box. Type EIP-4844 adds the blob versioned hashes, the max fee
  per blob gas and an optional sidecar (JSON); with it the signed output
  carries the network form, which Broadcast sends.
- **Solana**: fee payer (a held Ed25519 key, or another address: then the
  result is partly signed), instructions added, removed and reordered (SOL
  transfer, token transfer with optional recipient ATA creation, memo,
  compute unit limit, compute unit price, raw instruction with `pubkey
  [signer] [writable]` account lines), the message format (legacy, or v0
  with address lookup tables: each table's address and its addresses, one
  per line, pasted or fetched online with `solLookupTable`), a recent
  blockhash or a durable nonce
  (account, authority, value; `AdvanceNonceAccount` goes first), signers
  (every held key the message needs, the ones ticked, or none). Build
  (`solBuild`) shows complete or partly signed, the missing signers, the
  decoded preview and fee; an existing transaction can be inspected, signed
  with held keys or completed with external signatures; *Fetch* (online,
  `solPrepare`) fills the blockhash or nonce value, token details and empty
  lookup tables; with v0 chosen, the tables listed resolve the looked-up
  accounts of an inspected or signed transaction; simulate and send are
  online.
- **Watch-only entries** in the panes: a watch-only card on the Keys tab has
  a dashed, warn-tinted edge. EVM offers a watch-only sender (an EVM
  address or public key): *Sign* becomes *Build unsigned*, shows the signing
  hash, the unsigned bytes and the spec, and fills *Attach a signature*
  (which takes `r ‖ s ‖ v` hex, `r, s, yParity`, or `{r, s, yParity | v}`).
  Solana never offers a watch-only key to sign; a build that needs one shows
  the message to sign and pre-fills its row under *Signatures made
  elsewhere*. Bitcoin spends coins of watch-only P2WPKH, P2PKH and P2TR
  addresses (a P2SH one is listed only).

### The network

The page is offline when it opens. The header's toggle turns the network
on after a confirmation that names the hosts that will see the requests:
`rpc.modchain.net` for the Bitcoin family and Solana, the EVM chain's
public node (shown in the EVM pane), and any custom node set. Turning it
on fetches nothing: each online action is a button marked "online", which
calls `requireOnline` and refuses while the network is off. A node asked
about several addresses can link them, and sees the IP address; each
pane's *Node* section says which node it uses.

**Custom RPC and the CSP.** A static page cannot widen its own CSP at run
time, so a custom RPC URL only works if its host is already in
`connect-src`. The page allows exactly:

- `https://rpc.modchain.net` (Bitcoin family, Solana);
- the default public RPC host of each EVM chain in the picker, as
  `txbuild/evm/online.rs`'s `default_rpc` picks it from the chain registry
  (`api.mycryptoapi.com`, `mainnet.optimism.io`, `mainnet.base.org`,
  `arb1.arbitrum.io`, `polygon.drpc.org`, `bsc-dataseed1.bnbchain.org`,
  `api.avax.network`, `rpc.gnosischain.com`, `rpc.linea.build`,
  `rpc.scroll.io`, `mainnet.era.zksync.io`, `mainnet.unichain.org`,
  `rpc.sepolia.org`, `rpc.holesky.ethpandaops.io`, `sepolia.base.org`);
- a node on the same computer: `http(s)://127.0.0.1:*` and
  `http(s)://localhost:*`.

The list lives twice, in `index.html`'s CSP and in `ALLOWED_HOSTS` /
`EVM_CHAINS` in `tx-common.mjs`. `web/tools/check-keytool-hosts.mjs [pkg]`
checks both against the built WASM's chain registry (`evmDefaultRpc`) and
runs in the Pages workflow after the WASM build, so a registry change that
moves a listed chain's endpoint fails CI; `--write` rewrites both lists to
match (review the diff: a new host is a new party the page talks to). The page
checks a custom URL against it and explains a refusal instead of letting
the browser fail silently.

Why not allow any `https:` host: the page holds private keys, and a narrow
`connect-src` is what stops injected or compromised script from posting
them anywhere; `connect-src https:` would make any host on the internet a
drop box. Why not drop custom RPC entirely: running your own node is the
most private way to go online, and a local node (or an SSH tunnel to one,
on a loopback port) needs no new host. For any other node — a LAN address,
your own https endpoint, an EVM chain not in the picker — use the Dart or
native API (which takes any `Rpc`), or serve `web/` yourself with that
origin added to `connect-src`. Offline, every chain id and every Bitcoin
family chain works; only the online buttons are limited.

## Not supported

- Spending the coins of a watch-only *P2SH* address (its script is
  unknown): import the public key (P2SH-P2WPKH) instead; multisig is not
  modelled.
- BIP-322 *full* and *legacy* signatures (P2PKH, P2SH-P2WPKH, multisig);
  use the `bitcoin` scheme for those address types.
- Litecoin, Dogecoin and Monacoin test networks (outscript has no address
  encodings for them); Bitcoin's testnet and signet share `bitcoin-testnet`.
- Exporting a mnemonic-derived node as an extended key.
