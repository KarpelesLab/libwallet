## Unreleased

- **Solana transaction v1 (SIMD-0385) is accepted everywhere a serialized
  transaction is signed, checked or previewed.** v1 went live on mainnet in
  September 2026: the version byte opens the transaction, signatures trail
  the message, the compute budget sits in a header config instead of
  ComputeBudget instructions, there are no address lookup tables, and a
  transaction may be 4096 bytes. Until now a v1 transaction was refused as
  "unsupported message version 1" by `signTransaction`, the OKX swap policy
  check and the transaction preview, and history sync stopped on the first v1
  transaction in an account's history.
  - The OKX swap policy applies the same rules to v1 messages; versions after
    1 are still refused.
  - `Transaction` previews of a v1 transaction report `"version": 1` and a
    new `transactionConfig` object (`priorityFeeLamports`,
    `computeUnitLimit`, `loadedAccountsDataSizeLimit`, `heapSize`); it is
    `null` for legacy and v0.
  - Signed dapp transactions are now sent to the node as base64, since the
    node caps base58 payloads at 1232 bytes.
  - History sync asks the node for `maxSupportedTransactionVersion` 1.
  - OKX swaps keep requesting v0 transactions explicitly
    (`solanaTransactionVersion: V0`): OKX's broadcast gateway cannot yet carry
    a v1 transaction over 1232 bytes.

- **Fix OKX Solana swaps still refused over the router's temporary wSOL
  account.** 0.5.20 accepted the router's per-wallet wSOL address only when
  set up through `create_token_account_with_seed`. OKX routes for SOL to and
  from PumpSwap tokens use the plain `create_token_account(bump)` call, whose
  address is `[wSOL mint, wallet, bump]`, and were refused with
  `solana.sol_transfer_foreign`. The check now re-derives and accepts that
  address too. SOL sent anywhere else is still refused.
  - Verified against the live OKX transactions for both directions, which
    also simulate successfully on mainnet. `cargo run --example
    okx_solana_check` in `rust/` replays a reported transaction through the
    check and `simulateTransaction` for future reports.

## 0.5.20

- **Fix restored wallets stuck behind the password policy.** A wallet
  restored from a backup could not be reshared (to give the new device its
  share) when its original password did not meet the password policy: the
  reshare ran, then failed sealing the new share. A password that has just
  unlocked an old share is now kept as it is. The policy applies only to
  passwords that are new to the wallet.
  - Applies to `Wallet:reshare`, to promoting an imported key, and to
    `recrypt` with the same password, on native and web.
  - **(change)** This includes passwords under 8 characters that a share is
    already sealed with: `recrypt` to the same 6 or 7 character password used
    to be refused and now upgrades the share's KDF.
  - Pass the kept password identically in `Old` and `New`. Any other password
    in `New` must still pass the policy.
  - A password entered to unlock an existing share is no longer checked
    against any rule, including the old 6-character minimum: it opens the
    share or it is a wrong password. Password rules are for choosing a new
    password only.
- **(new) Security refusals explain themselves.** When libwallet declines to
  sign a swap transaction, the error now says what was refused, with the
  amounts and addresses involved, and carries technical details for support.
  - `LibwalletException.details` holds the failed check (`rule`), the values
    it looked at, the quote and the refused unsigned transaction.
    `isSecurityRefusal` and `rule` let a UI branch on it.
  - `LibwalletException.supportReport` renders all of it as one block of
    text for a "copy details" button. Public data only, but it includes the
    wallet address.
  - **(change)** These errors are now `security_refused:` with code 403
    instead of `provider_unavailable:` with code 502, so they can be told
    apart from an outage. Their wording changed too; match on `rule`.
  - See "Errors and security refusals" in `docs/endpoints.md` for the fields
    and the list of rules.
- **Fix OKX Solana swaps refused over the router's temporary wSOL account.**
  Routes that wrap SOL into a temporary account instead of the wallet's
  associated token account (seen on SOL to PumpSwap tokens) failed with
  "a SOL transfer from the wallet to an account that is not its own". The
  check now also accepts that account when the transaction itself sets it up
  for the wallet: either it is initialized with the wallet as token owner
  before being funded, or it is the router's per-wallet wSOL address,
  re-derived from the wallet and the seed in the router call. SOL sent
  anywhere else is still refused.

## 0.5.19

- Fix publication by moving the native asset helper to `lib/src/`. The package now keeps only `build.dart` in the hook directory.
- Includes all changes listed under 0.5.18. That release shipped native binaries on GitHub, but pub.dev rejected the Dart archive.

## 0.5.18

- **History pagination changes.** `transactions.list` applies the sender and network filters and returns 50 rows by default, up to 200 per request. Use the last row's `cursor` as `before` to continue. Backfill resumes incomplete pages and includes imported Bitcoin keys.
- `Transaction.rawBytes` decodes signed bytes from send and history responses. Check `persistenceWarning` after broadcast. The account methods `signAndSendPreparedWithReceipt` and `signAndSendTransactionWithReceipt` return the ID with any warning. The existing methods still return the ID.
- `transactions.validateDetailed` exposes warnings and chain-specific validation fields. Web3 approvals preserve wei values, fee caps and nonce zero. The native and ERC-20 transfer factories now support the full signing flow.
- **Transfer checks.** Network, account and asset conflicts, invalid amounts and malformed Web3 quantities are rejected. Native EVM MAX reserves fees. Hardware Bitcoin requests respect coin control, and Zcash maximums account for ZIP-317.
- SPL previews include compute limits and prices, recipient amounts and Token-2022 transfer fees. Submit the reviewed `transferFee` for any positive deduction. A changed fee requires another review.
- Windows x64 is included in the native release workflow. Android developers should stage ABI-specific libraries under `testserver/` as described in the README.

## 0.5.17

KeyTool, private-key wallets and Wallet Security Framework release.
Highlights: the memory-only KeyTool (advanced Bitcoin / EVM / Solana
transactions, watch-only keys, EIP-7702 and EIP-4844), private-key
wallets in many formats, the gaps of Coinspect's Wallet Security
Framework closed (see `docs/wallet-security-framework.md`), per-chain
Litecoin / Dogecoin / Bitcoin Cash accounts, and WalletConnect over the
public relay. Behaviour changes apps may notice are marked **(change)**.

- **(new) KeyTool EVM: EIP-7702 (set code) and EIP-4844 (blob)
  transactions.** A spec takes `type: 'eip7702'` with an
  `authorizationList` (signed entries `{chainId, address, nonce, yParity,
  r, s}`, or `{chainId, address, nonce?, key}` signed by a held key), and
  `type: 'eip4844'` with `blobVersionedHashes` and `maxFeePerBlobGas`
  (computed elsewhere: no KZG here). `KeyToolSession.evmSign` gains
  `confirmDelegation` / `confirmAnyChain`: an authorization that delegates
  an account to contract code is signed only with the first, one valid on
  every chain (`chainId` 0) only with both (a revocation, to the zero
  address, needs none). `evmSign` / `evmAttachSignature` take
  `blobSidecar` for the network form (`Signed.networkRaw`, which
  broadcasting needs). New `KeyToolSession.evmSignAuthorization` signs a
  lone authorization for a sponsor.
- **(change) Web3 / Transaction: an EVM `accessList` is signed, not
  dropped.** A dApp's `eth_sendTransaction` `accessList` (and
  `UnsignedTransaction.accessList`, new, with `EvmAccessListEntry`) is
  checked (addresses, 32-byte storage keys, at most 256 addresses / 2048
  keys), estimated with and signed: type 2 with EIP-1559 fees, type 1
  (`Transaction.format` `eip2930`) at legacy pricing. A malformed one, or
  one on an explicit `type: 0x0`, is refused with -32602 before any
  prompt; a hardware wallet's account refuses it with 4200 (it used to be
  dropped silently). `TransactionSignRequest` gains `evmAccessList`,
  `accessListAddresses` and `accessListStorageKeys` for the summary.
  `Account:signTransaction` on an MPC account signs it too; the paths that
  cannot (hardware, air-gap, sweep) refuse it.
- **(change) Web3: dApp EIP-7702 / EIP-4844 transactions are refused.**
  `eth_sendTransaction` with an `authorizationList`, blob fields or a
  `type` other than 0 to 2 now fails with 4200 before any prompt (these
  fields used to be dropped and an EIP-1559 transaction signed).

- **(change) A re-import is recognised by the key, not the address.**
  `LedgerApi.importKeys` / `CatCardApi.importKeys` into a `wallet:` skip a
  key the wallet already holds even when its account's address was stored
  in another chain's format (a Litecoin account imported before per-chain
  addresses); new `LedgerImportResult.existing` /
  `CatCardImportResult.existing` (and `AirgapImportResult.existing`) list
  the wallet's accounts for those keys, while `accounts` still lists only
  the accounts created.
- **(change) KeyTool: a PSBT preview tags a watch-only address's inputs.**
  With the session, `btcPreview` (raw or PSBT) and the previews of
  `btcSign` / `btcPsbtSign` match an input paying a watch-only *address*
  (no public key) by its scriptPubKey: it carries the entry's id as `key`,
  `watch_only: true` and the watch-only `signer`, and warns
  `watch_only_inputs` instead of `foreign_inputs`.

- **(new) KeyTool watch-only senders and signers.** `evmSign` of a
  watch-only key (an EVM address, a public key) returns the transaction
  unsigned (`WatchOnly: true`, `Unsigned` with the signing hash) and
  `KeyToolSession.evmAttachSignature` puts its owner's signature on it
  (hex, or `r` / `s` / `yParity` / `v`), checked to recover to that
  address. A Solana watch-only signer leaves its slot empty and
  is listed in the output's `watchOnly`; `solAddSignatures` completes it.
  A Bitcoin plan may spend coins of a watch-only P2WPKH, P2PKH or P2TR
  *address* (no public key): its input's `pubkey` is empty and its PSBT
  input carries no key; a P2SH address is still refused.
- **(new) Per-chain Bitcoin-family accounts: `Account.chain`,
  `AccountApi.list(chain:)`.** A hardware / air-gapped signer's account is
  for one chain (its coin type: Litecoin 2, Dogecoin 3, Bitcoin Cash 145,
  Bitcoin 0); `Account.chain` names it (`Chain` in the JSON, also on the
  accounts `AirgapApi` / `LedgerApi` / `CatCardApi` imports return) and is
  null for an account serving every chain. `list(chain: 'litecoin')` (or
  `'bitcoin.litecoin'`) lists only the accounts usable there; `list(wallet:)`
  now really filters by wallet.
- **(change) A signer's Litecoin/Dogecoin account is read on its own chain.**
  Balance, UTXOs, addresses, `prepareTransaction`, sends and air-gapped
  requests of such an account use its chain's node whatever network is
  current (it used to be the Bitcoin node's view of a Litecoin xpub), and a
  `network` / `ChainId` of another chain is refused (400). A
  `prepareTransaction` / `signAndSendTransaction` with a `ChainId` asks
  that chain's node, not the current network's; without one, the
  network's chain is used (no longer always `bitcoin`). A Bitcoin-family
  chain no node serves is refused (`no node for the bitcoin-family chain`)
  unless its network has its own RPC.
- **(change) An imported Litecoin/Dogecoin account shows its own address.**
  `Account.address` is the first address in its chain's format (`ltc1…` /
  `M…`, `D…`) and `uri` names the chain (`litecoin:`, `dogecoin:`), no
  longer a Bitcoin-format address or the current network's. A signer key
  with no address on its chain (P2WPKH at coin type 3) is skipped at import.
  Accounts imported before are migrated when libwallet starts: their
  stored Bitcoin-format address and `bitcoin:` URI are re-encoded for their
  chain (same account id, key and path; an address that can't be
  re-encoded, such as a Dogecoin P2WPKH key's, is left as it was). The
  old values are kept in the `migrate:account-chain-display` config
  entry. The air-gapped
  signer's accepted Bitcoin-family transaction carries `chainId` and is
  broadcast to that chain's node.

- **(new) KeyTool Solana: v0 messages with address lookup tables.** A
  `solBuild` / `solPrepare` spec takes `version: 'v0'` and
  `addressLookupTables: [{account, addresses}]`; compiled like
  `@solana/web3.js` `MessageV0.compile`. `solPrepare` fetches the addresses
  of a table given without them; `KeyToolApi.solLookupTable(account)`
  (online) fetches one table. `solInspect`, `solSign` and
  `solAddSignatures` take an optional `addressLookupTables` to resolve a v0
  message's looked-up accounts in the preview.

- **(new) KeyTool watch-only entries.** `KeyToolSession.importWatch` holds
  an address, a public key (compressed, uncompressed, x-only, ed25519) or
  the public children of an xpub / ypub / zpub / tpub (paths or a range,
  with its key origin) with no secret: listed, looked up and planned for,
  but never signed with or exported. `KeyToolKey` gains `watch`, `xOnly`,
  `bip32Fingerprint` and `bip32Path`; `publicKey` is empty for a watch-only
  address. A Bitcoin plan may spend a watch-only key's coins: the PSBT
  carries its BIP-32 origin, and `btcSign` of such a plan returns
  `{Partial: true, Psbt, SignedInputs, UnsignedInputs, …}` (the held
  inputs signed) instead of a raw transaction; `btcPsbtSign` skips
  watch-only keys. The preview marks their inputs `watch_only` and warns
  `watch_only_inputs`.
- **(new) KeyTool: offline txid, tip height, block number, slot.**
  `KeyToolApi.btcTxid(raw)` computes a Bitcoin-family txid / wtxid from raw
  hex, signed or not, without the network. Online, opt-in:
  `btcTipHeight(chainId)`, `evmBlockNumber(chainId)`, `solSlot()`.
  `evmDefaultRpc(chainIds)` (offline) gives the endpoint each EVM chain
  defaults to.
- **(change) KeyTool Bitcoin coins: confirmation is given or unknown.** A
  `btcPlan` coin may carry `height`, `confirmations` or `confirmed`; one
  that carries none is unknown (no longer unconfirmed by default):
  `ConfirmedOnly` skips it, its plan input has no `height` / `confirmed`,
  and the preview warns `confirmation_unknown`. Plan inputs gain
  `confirmed`; `height` is left out when unknown.
- **(change) Bitcoin-family dust per chain.** Change (and a "max" output)
  under the chain's dust limit is left to the fee: still 546 satoshi on
  Bitcoin, Bitcoin Cash, Monacoin and Zcash, but 5460 on Litecoin (2940 to
  5460 by script in the KeyTool) and 0.01 DOGE on Dogecoin, for the
  wallet's sends and the KeyTool alike. A Dogecoin or Litecoin send that
  used to make a small change output now pays it as fee.
- **(change) Every Bitcoin-family signer uses the per-chain dust floor.**
  The air-gapped signer's `Airgap:signRequest` with `{To, Amount}` left
  change of up to 546 satoshi to the fee on every chain; it now uses the
  chain's floor, so a Litecoin request leaves change up to 5460 litoshi
  and a Dogecoin one up to 0.01 DOGE to the fee instead of asking the
  device to sign an output the network would not relay. The web wallet's
  Bitcoin signer takes the same floor (546 satoshi: it signs Bitcoin
  only). Bitcoin transactions are unchanged.
- **(change) Air-gapped PSBT summary: dropped change is fee.** In
  `AirgapSignRequest.payload['summary']`, `fee_sats` now includes a change
  left to the fee (at or below the chain's dust floor) and `change_sats` is
  0 when there is no change output, so `amount_sats + fee_sats +
  change_sats` is what the inputs hold. It used to report that change as
  `change_sats` and leave it out of `fee_sats`. The PSBT is unchanged.
- **(change) Air-gapped Litecoin, Dogecoin and Bitcoin Cash use their own
  account.** `airgap.signRequest` signs a bitcoin-family `ChainId` only
  with the signer's account of that coin type (Litecoin 2, e.g.
  `m/49'/2'/0'`; Dogecoin 3, `m/44'/3'/0'`; Bitcoin Cash 145; Bitcoin 0).
  A request with another chain's account (typically the Bitcoin one) used
  to name `m/84'/0'` keys in the PSBT, or failed with "address encode:
  unsupported network" for Dogecoin change; it is now refused, the error
  naming the wallet's account for that chain, or saying the device
  exported none. Dogecoin and Bitcoin Cash are signed with a P2PKH account
  and coins (P2PKH change). Any other `ChainId` is refused, and the
  recipient must be an address of the request's chain (a testnet or
  Litecoin address on a Bitcoin request is refused). Pass the chain's
  account and its `ChainId`. Bitcoin requests are unchanged.
- **(change) Web wallet Bitcoin signer checks its addresses.** The wasm
  `sign_bitcoin_tx` refuses a `to` or `changeAddress` that is not a Bitcoin
  mainnet address (testnet, Litecoin, Bitcoin Cash, malformed) before
  signing, the change address even when no change output is made.

- **(new) WalletConnect notices a silently dead relay connection.**
  libwallet pings the relay every 30 s; a connection that receives
  nothing, not even a pong, for 60 s (half-open TCP, an expired NAT
  mapping) is treated as dropped and reconnected, with the usual
  `wc:connection` `reconnecting` / `connected` events. It used to stay
  up and deliver nothing. `walletConnect.start(...)` gains
  `pingInterval` (`Duration.zero` turns it off) and `pingTimeout`
  (default twice the interval). The relay's own pings are answered.
- **(new) WalletConnect reconnects to the relay by itself.** When the
  relay drops the connection, libwallet dials again with jittered
  exponential backoff (0.5–1 s, doubling, capped at 30–60 s), signs a
  fresh auth token each time and resubscribes every active session and
  pending pairing; the host no longer calls `stop()` / `start()`.
  `stop()` cancels a reconnection in progress. The new
  `client.walletConnectConnection` stream (`WcConnectionStatus`:
  `state` connected / reconnecting / stopped, `attempt`, `delay`) carries
  the `wc:connection` events for a status banner.
- **(change) `mpurse_sendAsset` is refused with EIP-1193 4200.** It used
  to compose the send through a Counterparty server and raise a
  `TransactionSignRequest` that could never be approved ("unknown
  transaction_sign method"). It now answers 4200 before any prompt or
  network call, once its parameters and the origin's connection are
  checked: the asset, quantity and recipient a Counterparty server encodes
  sit in an obfuscated OP_RETURN the prompt cannot show. dApps compose the
  transaction and call `signRawTransaction`.
- **(change) Phishing denylist; dApp origin checks.** New
  `web3.setPhishingList(config)` loads (or, with null, clears) a phishing
  denylist in MetaMask's `eth-phishing-detect` format (`blacklist`,
  `whitelist`, `fuzzylist`, `tolerance`), matched as that project does:
  allowlist first, then the blocklist (domain or any subdomain), then fuzzy
  (Levenshtein) matching. The list is stored and survives a restart; nothing
  is bundled. A listed origin is refused with EIP-1193 error 4100 for
  **every** method, before any prompt, including a site that was already
  connected. `web3.checkOrigin(url)` classifies a page before it is loaded.
  `ConnectRequest` gains `origin` (full ASCII origin), `originUnicode`
  (punycode decoded), `originClassification` (`trusted` / `unknown` /
  `lookalike`), `originTrusted`, `knownName`, `lookalikeOf`,
  `originWarnings` (`punycode`, `mixed_script`, `confusable_script`,
  `lookalike`, `insecure_origin`, …) and `disclosure` (what connecting
  grants: account read access, signature and transaction requests). A small
  curated trusted-dApp list is embedded; `web3.setTrustedOrigins` extends or
  replaces it.
- **(change) Secure-context gating.** `Web3:request` refuses `http://`
  origins (EIP-1193 4100) unless the host is `localhost`, `*.localhost`,
  `127.0.0.0/8` or `::1`, and the injected provider no longer installs on a
  page that is not a secure context. LAN development setups
  (`http://192.168.x.y:3000`) break unless the app calls
  `web3.setAllowInsecureOrigins(true)` and regenerates the injection script.
- **(change) Block explorer URLs are validated.** A network's
  `BlockExplorer`, from `Network:create` or a dApp's
  `wallet_addEthereumChain` `blockExplorerUrls`, must be `https://` on a
  public host (no localhost, private / link-local IPs, `.local`,
  `.internal`, single-label names, or user names). Such a URL is refused
  (`wallet_addEthereumChain` answers -32602 before any prompt), not
  stripped. A stored network saved earlier with such a URL keeps working:
  its links fall back to the chain registry's explorer, and an update
  resets it to `auto`.
- **`client.passwords.check`.** New `PasswordApi` wrapping `Password:check`:
  `check(password, context: [walletName, email])` returns a `PasswordCheck`
  with `ok`, `reasons` (`PasswordReason` `code` / `message`) and `strength`
  0–4, for live feedback as the user types a new password.
- **`names.resolve` works without an RPC.** `Names:resolve` now falls back to
  the stored Ethereum mainnet (ENS) / Solana mainnet (SNS) network, as
  `Names:reverse` does; before, the Dart call (which sent no `RPC`) always
  failed with "RPC endpoint required". `resolve` takes an optional `rpc`
  override. `NameResolution.fromJson` no longer requires a `network` field,
  which the reply never had (`{name, address}`): `network` is now derived
  from the name (`solana` for `.sol`, else `ethereum`).
- **Sends through `accounts.signAndSendTransaction` are recorded.** Native
  builds now store a `Transaction` row for them, as `Transaction:signAndSend`
  does (once per transaction hash, so retries and a later history backfill
  add no duplicate): they appear in the local history and count as past
  sends for `Recipient:check`. The reply is unchanged.
- **Solana SPL past sends.** `Recipient:check` now counts SPL transfers from
  the backfilled history, whose rows name token accounts: a destination that
  is the associated token account of the checked address (or of a contact
  or own account) counts as a send to that wallet.
- **WalletConnect reaches the public relay.** **(change)**
  `walletConnect.start(projectId:)` now connects to
  `wss://relay.walletconnect.org` by default: TLS through libwallet's
  pure-Rust stack with the certificate chain and host name always
  verified, and the relay's client authentication (`projectId` plus an
  EdDSA did-jwt signed by an Ed25519 relay key libwallet generates once
  and keeps). `start` now returns the relay client id (a `did:key`, or
  null when unauthenticated) instead of `void`. The relay sees that id on
  every connection, so it can link the wallet's sessions; the new
  `rotateClientId: true` replaces the key. `relayUrl` still overrides
  the relay (`wss://`, or `ws://` for local and test relays; with an
  empty `projectId` that URL is dialled without authentication). Stored
  active sessions are resubscribed on `start`. Before this, the core only
  dialled `ws://` and ignored `projectId`. Native only, as before.
- **Pending requests carry what the approval sheet shows.** The request
  fields the models promised are now filled when libwallet raises the
  request. `TransactionSignRequest`: `from`, `network` / `networkId` /
  `networkName`, `sizeBytes` (Solana / Bitcoin), `evmTransaction`, the
  `Recipient:check` warnings for the payee (always, even without a
  simulation), and a simulation run before the prompt (`decodedMethod`, `decodedArgs`,
  `effects`, `balanceChanges`, `willRevert` / `revertReason`, fee, Solana
  logs / units, Bitcoin inputs / outputs / fee, its `warnings`). It is
  best-effort and bounded: `Web3Api.setSimulationTimeout` (default 2.5 s,
  0 = off); when it fails or times out, new `effectsUnavailable` says why
  and `warnings` gains `simulation_unavailable`. It never changes what is
  signed. `MessageSignRequest`: `from`, `structuredData` /
  `structuredPrimaryType` / `structuredDomain` (the declared-only document
  that is signed), `verifyingContractLabel`, and a `message_not_text`
  warning for a message that is not readable text. `ChainSwitchRequest`:
  `currentNetwork` / `targetNetwork` are Network objects (**(change)**
  `targetNetwork` was a string id on the wire; the id is now
  `targetNetworkId`), `isNewNetwork`, `candidateAccounts`.
  `AddNetworkRequest`: `isKnown`, `knownName`, `alreadyExists`, and new
  `warnings` (`network_symbol_mismatch`). `Network.fromJson` accepts a
  network without `Created` / `Updated`.
- **Provider events.** `js:chainChanged` `{host, chainId}` is now emitted,
  once per connected origin (and to the origin that asked), when an
  approved `wallet_switchEthereumChain` or `Network:setCurrent` changes the
  EVM chain. `js:accountsChanged` `{host, accounts}` is emitted when a
  connection is removed (`wallet_revokePermissions`, `solana_disconnect`,
  `Web3/Connection` delete): `[]` once the origin has none left. Forward
  each event only to frames of its `host`; the provider also ignores any
  event tagged for another origin.
- **`TransactionApi.validateAddress`** wraps `Address:validate`
  (new `AddressValidation`: `valid`, `checksummed`, `warning`, `error`).
- **(change) Recovery sweep** accepts an all-uppercase EVM destination, as
  every EVM signer does; a bad mixed-case checksum is still refused.
- Docs: the WebView guide injects at document start, and no longer
  promises a `WatchAssetRequest` (`wallet_watchAsset` is refused with 4200).
- **EIP-55 checks on every EVM signing path.** **(change)** A recipient
  written in mixed case must be its exact EIP-55 checksum on every EVM
  signer: the Ledger, air-gap, CatCard and Bitfi flows used to sign such a
  transaction and now refuse it before the device is asked, as the MPC
  signer already did; so do `walletcore` (the web wallet's signer) and
  ERC-20 sends, whose recipient was encoded into calldata unchecked. A dApp
  `eth_sendTransaction` with a bad checksum is refused (-32602) before any
  approval prompt is raised. All-lowercase / all-uppercase addresses are
  still accepted, with a `recipient_no_checksum` warning in
  `Transaction:simulate` / `Transaction:validate` and in a dApp
  transaction request's `value.warnings`. New `Address:validate
  {Address}` returns `{valid, checksummed, warning}` for send forms.
- **(change) Sign-In With Ethereum / Solana checked against the origin.**
  `personal_sign` and `solana_signMessage` parse EIP-4361 and Sign-In With
  Solana messages. One whose domain or `URI` is not the requesting origin is
  now refused with EIP-1193 error 4100 before any `MessageSignRequest` is
  raised, so the user cannot approve it by mistake. Otherwise the request
  now fills `isSiwe` / `isSiws` and `siweFields` (plus `scheme` and
  `statement`), and `warnings` gains `siwe_address_mismatch`,
  `siwe_chain_mismatch`, `siwe_expired`, `siwe_not_yet_valid`,
  `siwe_uri_unverifiable` and `siwe_malformed`.
- **EIP-712 summaries.** `MessageSignRequest.typedDataSummary` (new
  `TypedDataSummary` / `TypedDataToken`) summarises ERC-2612 and DAI
  permits, Uniswap Permit2 (`PermitSingle`, `PermitBatch`,
  `PermitTransferFrom`, `PermitBatchTransferFrom`) and Seaport orders:
  token, spender or offerer with curated labels, decimal-scaled amount,
  deadline, offer and consideration, and a one-line `title`. `warnings`
  gains `eip712_unlimited_amount`, `eip712_deadline_far_future`,
  `eip712_no_deadline`, `eip712_deadline_passed`,
  `eip712_unexpected_verifying_contract`,
  `seaport_offerer_receives_nothing` and `seaport_third_party_recipient`.
- **(change) Wallet-only methods are no longer relayed to the RPC node.**
  `eth_decrypt`, `eth_getEncryptionPublicKey`, unimplemented `eth_sign*`
  methods and unimplemented `solana_*`, `mpurse_*`, `snap_*`, `metamask_*`
  methods now answer EIP-1193 4200 from `Web3:request` instead of being
  forwarded (with the user's address) to the node.
- **(change) WalletConnect session methods.** `approveSession` with no
  `methods` no longer echoes the dApp's list: the session offers the
  requested methods `Web3:request` implements. `eth_sign`,
  `eth_signTransaction`, `eth_decrypt`, `eth_getEncryptionPublicKey` and
  node-side `personal_*` methods are never offered, even when listed in
  `methods`. A dApp that *requires* one of them may now refuse the session.
- **Recipient checks (`client.recipients`, `RecipientApi`).** `check()`
  (`Recipient:check`) tells whether an address is a saved contact, one of
  the wallet's own accounts or a past recipient (`sentCount`, from the
  stored transaction history; not in the browser build), a first-time
  recipient, a lookalike of a known address (address poisoning: at least 3
  leading and 3 trailing characters of the address body in common, 7 or
  more in total, case-insensitive) or on the host's denylist
  (`setDenylist()`, stored in the wallet database). EVM, Bitcoin family,
  Solana and Tron. `Transaction:simulate` now also returns
  `recipient_denylisted` (block), `recipient_lookalike` (warn) and
  `recipient_first_time` (info) warnings for the payee, so an unknown
  recipient now always carries a `recipient_first_time` info warning.
- **Reverse name lookup (`client.names.reverse`, `ReverseName`).**
  `Names:reverse` returns the ENS primary name of an EVM address or the SNS
  primary domain of a Solana address, only when it resolves back to the
  same address; a reverse record that does not is reported as
  `unverified` without its name.
- **Token approvals (`tokens.allowances`, `tokens.buildRevoke`).** Lists the
  approvals an EVM account (or any address) still has in force: ERC-20
  allowances, ERC-721 / ERC-1155 approvalForAll and Uniswap Permit2
  sub-allowances, each read live from the chain, with the spender's
  registry label and an `unlimited` flag (`TokenAllowances`,
  `TokenAllowance`, `TokenAllowanceKind`). Candidates come from the owner's
  approval logs, scanned in chunks that shrink when the node refuses a
  range; a per-account cursor makes later calls scan only new blocks (the
  first covers the latest 2,000,000; pass `fromBlock` for older history).
  `buildRevoke` returns the unsigned revoke (`approve(spender, 0)`,
  `setApprovalForAll(operator, false)` or Permit2 `approve(token, spender,
  0, 0)`) as a `RevokeTransaction` whose `transaction` goes to the usual
  sign-and-send call. Also in the browser build. The log scan tells the RPC
  node which address you are asking about. Covers WSR-PERM-005.
- **(change) WalletConnect requests go through the approval pipeline.**
  Approving a session now records its approved accounts as the connection
  of a synthetic origin `wc:<sessionTopic>`; the dApp's self-reported URL is
  never used as an origin. New `WalletConnect:handle {Topic, Id}` (Dart
  `walletConnect.handle(req)`) runs a received `wc_sessionRequest` through
  the same `Web3:request` pipeline as the WebView: privileged methods raise
  the usual prompt, refused methods such as `eth_sign` stay refused, and the
  result or error is published to the dApp. Prompts for such requests have
  `host` `wc:<topic>` and a `claimedPeer` (`{name, url, icons, verified:
  false}`, Dart `PendingRequest.claimedPeer` / `WcClaimedPeer`) to show as
  "claims to be … (unverified)". An EVM request for a chain other than the
  wallet's current network is refused with 4901. `WalletConnect:disconnect`,
  a peer's `wc_sessionDelete`, session expiry and deleting the session's
  `Web3/Connection` rows all revoke it: the connection is deleted, open
  prompts are rejected, and later requests are refused (4100). The old
  guide's `web3.request(url: peerMetadata.url)` routing never worked; use
  `handle`. Dart: `approveSession` now takes the `WcSessionProposal` (it
  must send the proposal id and payload) and returns the session topic;
  `pair` and `start` send the parameter names the core reads (`Uri`,
  `RelayUrl`).

- **Docs: Wallet Security Framework.** New
  `docs/wallet-security-framework.md` maps every Coinspect Wallet Security
  Framework control (WSC) and Wallet Security Ranking / Benchmark check
  (WSR/WSB) to what libwallet enforces, what it provides for the app's UI,
  and what the app must do itself, with an implementor checklist, the known
  gaps, and how to run Coinspect's testing dApp (wsf.tools) against a
  libwallet WebView. Every implementor is advised to follow the framework and
  test with that tool before shipping; linked from the README and the WebView
  guide.
- **KeyTool (`client.keyTool`, `KeyToolApi`).** A memory-only key
  workbench: open a session, import raw private keys (every format
  `inspectPrivateKey` reads; ambiguous inputs are refused with their
  candidates), BIP-39 mnemonics (explicit paths or the standard
  BIP-84/86/49/44, EVM, Tron and Solana set), extended private keys
  (xprv/tprv/yprv/zprv/uprv/vprv) or fresh random keys; list every address
  each key controls (EVM, Tron, Bitcoin P2PKH / P2WPKH / P2SH-P2WPKH /
  Taproot, testnet, Litecoin, Dogecoin, Bitcoin Cash, Monacoin, Zcash,
  Solana); export as hex, WIF, Solana keypair or an Ethereum keystore; sign
  and verify messages (EIP-191, Bitcoin signed message, BIP-322, Solana).
  Nothing is written to storage. See `docs/keytool.md`.
- **KeyTool transactions.** `KeyToolSession` builds and signs transactions
  with held keys: Bitcoin family (`btcPlan` with inputs of several keys,
  `btcSign`, `btcPsbtSign`, `btcPreview`, `btcUtxos`; change must be named,
  outputs shuffled by default, anti-fee-sniping locktime), EVM (`evmSign`,
  `evmPrepare`, `evmFill`, `evmBalance`; legacy, EIP-2930, EIP-1559, ABI and
  ERC-20 calls) and Solana (`solBuild` with several signers, `solSign`).
  `KeyToolApi` adds the session-less steps: EVM prepare / attach an external
  signature / preview / broadcast / balance, Solana add signatures / inspect
  / prepare / simulate / send, Bitcoin PSBT export / combine / finalize /
  extract, preview, fee rate, broadcast. Each takes and returns the engines'
  JSON maps. Offline unless an online call or flag is used; an online call
  shows the node your addresses and IP. `signMessage` / `verifyMessage`
  take the `eip712` scheme (typed data). See `docs/keytool.md`.
- **Import more private-key formats.** `WalletApi.importPrivateKey` also
  takes a raw 32-byte key as base64 / base64url or (for `secp256k1` too) a
  JSON byte array, an Electrum script-typed WIF (`p2wpkh:…`, `p2pkh:…`,
  `p2wpkh-p2sh:…`), and an Ethereum v3 keystore with the new `password`
  argument. The new `encoding` argument picks one reading of an ambiguous
  input. **(change)** A `secp256k1` key of 0 or ≥ the curve order is now
  refused at import.
- **`WalletApi.inspectPrivateKey`** reports what a key is without storing
  it: format, possible curves (`ambiguous`), a WIF's compression, whether a
  keystore needs its password, and the EVM / Bitcoin (P2WPKH, P2SH-P2WPKH,
  P2PKH) / Solana addresses an import would produce
  (`PrivateKeyInspection`). An uncompressed WIF is flagged: the imported
  wallet signs with the compressed key, so Bitcoin at the uncompressed
  address is not reachable from it.
- **Bitcoin for a wallet imported from a private key.** The `bitcoin`
  account (index 0) of a `secp256k1` `importPrivateKey` wallet is now a
  single-key account: `listUTXOs`, the balance, `maxSendable`,
  `prepareTransaction` and the sends find and spend the coins at the key's
  own P2WPKH, P2SH-P2WPKH and P2PKH addresses (P2PKH inputs checked against
  their previous transactions, as for any legacy input), and the change goes
  back to the key's address. Before, they looked only at HD children below
  a random chain code, so the key's own coins were never found.
  `accounts.create(script: …)` (`'p2wpkh'` by default, `'p2wpkh-p2sh'` or
  `'p2pkh'`, e.g. an Electrum WIF's prefix) picks the address shown and the
  change address; it matches what `inspectPrivateKey` reports. Such an
  account has no chain code: its coins and change carry the path `m`, and
  `xpub` (and the HD-only calls built on it, such as transaction history and
  raw-transaction signing) are refused for it. **(change)** A Bitcoin account
  created before this release on such a wallet keeps its old (HD) behaviour;
  delete it and create it again to get the key's own coins. Uncompressed
  P2PKH coins remain out of reach, as before.
- **Password policy for new passwords.** **(change)** New passwords below
  the policy are refused: at least 8 characters, not one of the most common
  passwords (also with a few digits / symbols added or letters swapped, e.g.
  `Password1!`), no repeated characters, sequences or keyboard walks
  (`12345678`, `abcdefgh`, `qwertyui`). It applies to new `Password` shares
  (wallet creation, import, promote, reshare, `walletKeys.recrypt` to a new
  password), password vault entries (`vault.create` / `vault.import`
  password, `vault.changePassword`'s new password; a `password`-kind
  secret now needs 8 characters, was 6) and the web vault blob. Existing
  shares, vault entries and backups keep opening with their old passwords,
  and `recrypt` to the same password (the KDF upgrade) still works. Check a
  password before submitting it with the `Password:check` request
  (`{Password, Context?}` → `{Ok, Reasons: [{Code, Message}], Strength}`
  0–4; put the wallet name / email in `Context`), typed as
  `client.passwords.check(password, context: [...])` → `PasswordCheck`.
- **Vault unlock backoff.** **(change)** Wrong passwords on a password vault
  entry back off: after 3 in a row the entry refuses attempts for 1 s,
  then 2 s, 4 s … up to 5 minutes, failing at once with an error that gives
  the wait instead of trying the password. The right password after the
  wait unlocks and resets the count. In memory, per entry.

## 0.5.16

Security hardening release. Behaviour changes apps may notice are marked
**(change)**.

- **Transfers sign what the amount says.**
  - A `transfer` with an ERC-20 `asset` on EVM now sends the token
    (`transfer(to, amount)` on the contract) instead of the native coin.
  - Bitcoin-family transfers refuse any non-native asset.
  - An amount's exponent is honoured: `{v, e}` is rescaled exactly to the
    asset's decimals, and refused if that would drop digits. `e` equal to
    the decimals, or `e = 0`, still means base units.
  - SPL sends to a token account (not a wallet) are refused, so the tokens
    can't be stranded.
- **Legacy Bitcoin inputs are checked against their previous transaction**
  (Dogecoin's default P2PKH, and legacy addresses on BTC/LTC/MONA). A node can
  no longer under-report a coin's value and turn the difference into miner
  fee. **(change)** Offline signing of such inputs needs
  `Transaction.PrevTxs` (`{txid: raw hex}`); when the node supplies the coins,
  libwallet fetches them itself.
- **Swaps fail closed.**
  - OKX EVM swaps must target OKX's contract for the chain, including
    native-in swaps.
  - OKX Solana swaps are refused when they carry instructions that use the
    wallet's authority outside the swap (approvals, authority changes, SOL
    or tokens sent elsewhere).
  - **(change)** `Swap:execute` requires a `quoteId`.
  - The THORChain Bitcoin deposit fee rate is capped.
  - `RPC` and `Backend` overrides are validated, and quotes are cached per
    backend.
- **Web3 / WalletConnect.**
  - **(change)** `js:accountsChanged` now carries `{host, accounts}`; forward
    it only to frames of that origin. `accounts` lists EVM addresses only.
  - `solana_signMessage` refuses a message that is a serialized transaction.
  - **(change)** A site with 3 prompts waiting gets `-32002`.
  - **(change)** Request and connected-site lists are newest first, and
    finished requests older than 7 days are pruned.
  - The transaction preview reports NFT transfers and approvals (ERC-721 and
    ERC-1155, `nft_transfer` / `nft_approve` / `nft_approval_for_all`). The
    unlimited-approval warning fires from 2^128.
  - EIP-712: a `string` or `bool` field holding the wrong JSON type is
    refused, and keys not declared in `types` are stripped before display.
  - WalletConnect sessions keep the dApp's metadata. Requests must name a
    CAIP-2 chain and an account the session approved.
- **Keys and backups.**
  - Restoring a backup into an existing wallet requires matching
    Pubkey/Chaincode/curve and key ids. Restored accounts are re-derived
    where possible, so a tampered file can't plant receive addresses.
  - An unknown mnemonic word is reported by position, not echoed.
  - KDF parameters read from a share are bounded.
  - Seeds, keys and request params are wiped from memory after use, on both
    the native and Dart sides of the FFI.
  - A vault StoreKey's public key is checked against its sealed envelope.
  - `Vault:changePassword` updates the entry in place.
- **Threshold signing.** Inbound frames are bound to their party's key and to
  the expected Spot peer, and unsigned frames are dropped. Keygen and
  joinSign have an overall deadline. tsslib 0.2.18 (same wire).
- **Hardware.**
  - Ledger Bitcoin message signatures are verified.
  - A scanned private key QR is refused and not cached.
  - Air-gap Solana requests must be a transaction naming the account.
  - **(change)** `EthAccounts` must be 1..100.
  - CatCard checks the device key before signing on a shared account.
- **FFI.** No event callback runs after `LibwalletDestroy`, and a malformed
  callback payload fails its request instead of hanging.
- **Native binaries are checksum-verified.** The published package carries
  `native_checksums.json`. The build hook and the iOS podspec verify every
  download against it, and fail on a mismatch or HTTP error.

- **`accounts.exportPrivateKey(accountId, keys:)`** reveals one account's
  private key on a seed (mnemonic) wallet as an `AccountPrivateKey`, for
  the default account and derived ones alike, without handing the recovery
  phrase to the app: libwallet derives the key at the account's path itself.
  Solana accounts export the base58 keypair Phantom / Solflare import,
  Ethereum accounts the `0x` hex key MetaMask imports, Tron accounts the
  bare hex key TronLink imports. The key is checked against the account's
  address first. MPC wallets, private-key imports (see
  `wallets.exportSecret`) and bitcoin accounts are refused.

## 0.5.15

- **`Transaction:simulate` reports the fee on every chain.**
  `TransactionSimulation.fee` is now set for EVM, the Bitcoin family and
  Tron as well as Solana, in the chain's native coin and priced the way
  `signAndSend` signs:
  - **EVM:** the gas limit the signer sets times its gas price
    (`gasLimit`, `gasPrice`, `maxPriorityFeePerGas`).
  - **Bitcoin, Litecoin, Bitcoin Cash, Dogecoin and Monacoin:** an unsigned
    transfer is now dry-run against the `from` account's coins with the
    signer's own plan, `utxos` / `excludeUtxos` coin control included. It
    returns the planned inputs, the recipient and change outputs,
    `bitcoinFee`, `bitcoinFeeRate` and `bitcoinChange`, or `willRevert` when
    the coins can't fund it. For a built `raw` tx, the fee is its inputs less
    its outputs.
  - **Tron (new):** TRX and TRC-20 transfers. The fee covers bandwidth,
    the 1 TRX that activates a new recipient, and the energy a TRC-20 call
    needs (`energyEstimate`). `maxFee` is the most the transfer can burn.
- **`signAndSend` signs the fee the user set, on every chain.**
  - **EVM:** a `maxPriorityFeePerGas` given on its own is now used (it was
    ignored, or overwritten on `Account:signAndSendTransaction`), with a max
    fee that leaves room to pay it. A `maxFeePerGas` on its own takes the
    node's tip, capped at that max. A tip above the max fee is refused.
  - **Solana:** `computeUnitPrice` / `computeUnitLimit` now apply to plain
    SOL transfers too (they only applied to SPL). `priorityLevel`
    (`low` / `medium` / `high`) prices the priority fee from the fees
    recently paid for the accounts the transfer writes, as documented. It
    was ignored before.
  - **Bitcoin family:** `priorityLevel` uses the documented confirmation
    targets (`high` 2 blocks, `medium` 6, `low` 144). It was 1 / 3 / 6.
  - **Tron:** `UnsignedTransaction.feeLimit` caps a TRC-20 transfer's
    energy burn. A `feeLimit` of 0 now means the default rather than a
    zero cap.
- **Cross-chain swaps through THORChain.** `Swap:quote` with a `networkOut`
  (`swap.quote(networkOut:, to:)`) quotes a swap from one chain to another —
  BTC, LTC, DOGE, BCH, and ETH / BNB / AVAX / Base with their listed ERC-20s as
  sources; those plus SOL and TRX as destinations. `Swap:execute` sends the
  deposit (a Bitcoin-family transaction with the memo, or the THORChain router
  call, approving an ERC-20 for exactly the amount first), and
  `Swap:orderStatus` with `provider: "thorchain"` follows it to the payout or a
  refund. `Swap:crossChainAssets` (`swap.crossChainAssets()`) lists what can be
  swapped. A quote is checked before it is offered: its memo, its minimum and
  its vault address. Native and WASM. See `docs/cross-chain-swaps.md`.
- **Bitcoin-family memo.** `Account:prepareTransaction` takes `Memo` (an
  `OP_RETURN` output, 80 bytes at most) and `ChangeToSender`; software and
  hardware signing include the memo output.
- **Preview a Bitcoin-family send, then sign what was shown.**
  `Account:prepareTransaction` (`accounts.prepareTransaction`) plans a BTC,
  BCH, LTC or DOGE transfer without signing it and returns the inputs, the
  outputs with the change, and the fee. Passing that transaction back to
  `Account:signAndSendTransaction` (`accounts.signAndSendPrepared`) or
  `Account:signTransaction` signs exactly it; a transaction whose amounts no
  longer match its stated fee is refused. Works in the WASM build too. See
  `docs/bitcoin-coin-control.md`.
- **Coin control.** A prepare or a one-shot send takes `Inputs` (spend exactly
  these outputs), `Exclude` and `ConfirmedOnly`, and `"Amount": "max"`.
  `Account:utxos` is now answered in the browser as well.
- `Account:utxos` returns what `BitcoinUTXOList` reads: `chainId`, and for each
  output its `address` and a string `amount` (they were missing, so the Dart
  list showed empty addresses and zero amounts). Largest first.
- `Transaction:signAndSend` honours a `bitcoin_transfer`'s `utxos`, as its
  documentation said; it selected inputs on its own before.
- **Browser passkey 2FA follows the backend.** The WASM build proxies
  `RemoteKey:passkeyBegin` / `passkeyFinish` (the discoverable flow: the
  passkey names the wallet, and the operation is bound into the challenge) in
  place of `passkeyAuthBegin` / `passkeyAuthFinish`, which the backend no
  longer has. See `docs/passkeys.md`.
- **Agent-wallet keygen names its TSS wire.** `Wallet:initiateKeygen` tells
  the signing fleet which FROST wire revision it speaks, as reshare does. The
  fleet now speaks libwallet's keygen and signing wires too (it ran the older
  ones, so keygen and co-signing with a fleet member could not complete).

## 0.5.14

- **Reshare in the browser.** The WASM build answers `Wallet:reshare` and
  `Wallet:repairRemoteKey` (they were "unknown endpoint"), with the same
  parameters as everywhere else, so a web wallet or an extension can restore
  a backup made by the mobile app and reshare it onto its own committee. See
  "In the browser (WASM)" in `docs/key-handling.md`.
- **A stalled reshare says how far it got.** The "TSS rounds timed out" error
  now reports whether the remote participant sent any round message, how many
  local parties finished, and the types of messages no round was waiting for
  (a TSS protocol version mismatch with the signing fleet).
- **Reshare tells the signing fleet which TSS wire it speaks.** libwallet on
  tsslib 0.2.17 uses a hardened resharing wire the fleet did not know, so every
  reshare with a RemoteKey share timed out (ed25519) or failed on a missing
  field (secp256k1). The fleet now speaks both, and libwallet names its
  revision in the ceremony's opening message.
- A reshare with fewer than `Threshold + 1` old shares, or with the same old
  share listed twice, is refused before anything starts.

## 0.5.13

- **Wallet recovery: `client.recovery`.** Bring funds over from another
  wallet. `open` a `RecoverySource` (a recovery phrase with its passphrase, a
  private key as hex, WIF or Solana keypair, an Ethereum keystore file and
  password, or a Bitfi salt and phrase) and get a `RecoverySession`:
  `addresses()` lists every address the source may have used, offline, and
  `scan()` adds what each holds. A failed check is an `error`, never an empty
  list. `prepareSweep()` signs a transfer to one of the user's accounts
  (`toAccount:`) or an address without broadcasting it, and `broadcast()`
  sends it. `export()` gives one address's key, and `close()` wipes the
  secret, which never leaves memory. The session covers Bitcoin, Litecoin,
  Dogecoin, Bitcoin Cash and Monacoin (every script type, BIP-44/49/84
  receive and change), Ethereum with ERC-20 (MetaMask and Ledger Live
  layouts), Solana with SPL (Phantom, Trust Wallet, Sollet) and Tron (TRX,
  USDT), plus Monero keys for Bitfi. See `docs/wallet-recovery.md`.
- **Recovery covers non-standard derivations.** A recovery phrase's addresses
  come in layouts (`session.layouts`, `RecoveredAddress.layout`). The
  standard set, scanned by default, now also has Ledger's legacy Ethereum
  path (`m/44'/60'/0'/i`) and Ledger Live on Tron. `layouts: ['all']` (or
  ids) adds BIP-44/49/84 paths used with another script type (e.g. the
  standard Bitcoin path used for SegWit), Blockchain.info's legacy layout
  without a change level, Bitcoin Core, MultiBit HD and Samourai Whirlpool.
  `accounts:` covers more Bitcoin-family accounts.

## 0.5.12

- **Password shares record their KDF.** Every new Password share carries a
  cleartext `kdf` header with its exact parameters (e.g.
  `argon2id$v=19$m=65536,t=3,p=1`), and libwallet derives the key from it. The
  cost of new shares can now go up in a later release without breaking older
  shares, and a share naming an unknown scheme fails with an "update
  libwallet" error rather than "wrong password". Parameters read from a share
  (a backup is untrusted) are bounded before use. Shares without the header
  still open: PBKDF2 (before 0.5.11) or Argon2id at 0.5.11's fixed cost.
- **`WalletKeyCheck` gives `kdfParams` and `kdfUpgrade`.** `needsKdfUpgrade` is
  now true for any share whose KDF differs from what new shares get, not only
  PBKDF2 ones.

## 0.5.11

- **Password shares are sealed with Argon2id.** New Password shares (wallet
  creation, reshare, promote, import, `recrypt`) derive their key with Argon2id
  (64 MiB × 3) instead of PBKDF2-SHA256 × 4096, which was cheap to brute-force
  from a backup. Sealing now needs a password of at least 8 characters (it was
  6). Existing shares keep opening with their password, whatever its length:
  libwallet picks the KDF that matches the share. Re-seal one with
  `walletKeys.recrypt` (the same password on both sides is fine) to move it to
  Argon2id. **libwallet older than this release can't open the new shares**, so
  a backup made now won't restore its Password share in an older app.
  `StoreKey:derivePassword` returns the key matching the share's KDF, plus
  `Kdf`.
- **`walletKeys.verify` checks that a local share opens** without changing
  anything (`Wallet/Key/<id>:verify`). With a key (password, vault entry or
  StoreKey) it decrypts the share; with none, it tells whether a vault entry
  on this device holds a StoreKey share's key, without a prompt. The result
  (`WalletKeyCheck`) also gives a Password share's KDF. This is the check to
  run after `wallets.restore`; see `docs/key-handling.md`.
- **Signer imports check every key's address.** `Ledger:import`,
  `CatCard:import` and `Airgap:importKeys` refuse a key whose `address` is not
  the one its public key derives (bitcoin: the account's first receive
  address; ethereum/tron/solana: the key's own address). Nothing is created
  when one is refused. They used to create an account at whatever address the
  host passed.

## 0.5.10

- **Selling a whole Solana token balance closes its account.** When a swap
  quote came from `amountIn: "MAX"` or `swap.maxSpendable()`,
  `swap.execute()` waits for the swap to land, then burns what it left and
  closes the token account in a second transaction, so the rent (~0.002 SOL)
  comes back to the wallet. OKX rounds its fee and the swapped part down
  separately and can leave one base unit, which kept the account from being
  closed (#7). At most 2 base units are burned: a balance that grew in the
  meantime is left alone. The transaction is simulated first, so an account
  the token program won't close is skipped. The outcome is in
  `SwapResult.closeAccount` (`SwapCloseAccount`); pass
  `closeTokenAccount: false` to keep the account. Software wallets only.

## 0.5.9

- **Hardware wallets sign more.** All of this goes through the generic routes
  (`Account.signTransaction`, `signAndSendTransaction`, `signMessage`, the new
  `Account.signTypedData`, `Transaction.signAndSend`, dApp approvals) as well
  as the device-specific ones.
  - **Swaps.** `Swap.execute` signs on the device when the account is on a
    hardware wallet; no `keys` are needed.
  - **Tron.** Ledger (Tron app) and air-gapped signers (Keystone
    `tron-sign-request`) hold and sign for Tron accounts: TRX and TRC-20
    transfers, and messages. Tron keys in a signer's export are now imported.
  - **Messages on air-gapped signers.** `client.airgap.signMessageRequest()`
    builds the request for an Ethereum `personal_sign`, EIP-712 typed data, a
    Solana message, a Bitcoin message or a Tron message; `submitSignature()`
    returns the signature (`isMessage`), accepted only if it is the account's
    over that message. Through the generic routes it arrives as an
    `airgap:sign` event like a transaction.
  - **Typed data on Ledger.** `client.ledger.signTypedData()`. The device
    shows the two EIP-712 hashes, not the data.
  - **Solana messages on Ledger.** The Solana app signs the text wrapped as an
    off-chain message; `SignedMessage.signedMessage` /
    `client.ledger.signSolanaMessage()` return the bytes the signature is
    over. A verifier expecting a signature over the bare message rejects it.
  - **Solana transactions with several signers** get the hardware account's
    signature in its slot (`missingSignatures` in the result) instead of
    being refused.
  - **Bitcoin `{UTXOs, Outputs}`** is accepted for hardware accounts.
  - **CatCard** still answers 501 for Tron, typed data and Solana messages:
    its firmware has no request for them.
- **Fixed: a crash on macOS when HID devices were listed more than once**
  (`Ledger.list` / `CatCard.list` from different requests), which also made
  the FFI integration test abort now and then.
- `AirgapSignedTransaction.type` / `isMessage`.
- **`CuratedToken.verified`.** True for tokens whose owner has been
  identified and confirmed (it says who issued the token, not that it is
  safe). 48 Solana tokens are marked, 41 of them new to the catalog. Only a
  JSON `true` counts; anything else reads as false.

- **CatCard hardware wallets (`client.catcard`).** Use a CatCard (our open
  firmware for Coldcard hardware) as the signer for Bitcoin, Ethereum and
  Solana accounts over its own USB protocol: `getKeys()` / `importKeys()` read
  the account the user shares on the device into a `Protocol: catcard` wallet,
  `signTransaction()` signs on the device. The channel is paired by a
  six-digit code the user compares on both screens (`pairing` /
  `confirmPairing()`). libwallet opens USB itself on desktop; on iOS and
  Android the app relays APDUs to the device's smart-card reader with
  `client.catcard.ccidBridge()`. The firmware's README says it is not ready for
  funds. See `docs/catcard.md`.
- **CatCard: show an address, sign messages, read keys by path.** These need
  firmware that has the requests; older firmware answers them with code 501,
  and `info().hostInfo` (available once a call has paired) says what a device
  can do.
  - `showAddress()` displays the account's address on the device for the user
    to compare, and fails if the device shows another one.
  - `signMessage()` signs an Ethereum `personal_sign` message or a Bitcoin
    message (BIP-137 by default; the new optional `scheme` asks for `bip322`
    or `bip322-full`). The device signs printable ASCII text only, of limited
    length. EIP-712 typed data and Solana messages are not signed. A BIP-322
    signature is returned without being verified by libwallet;
    `signMessageDetailed()` reports the scheme and whether it was verified.
  - `getKeys(paths: [...])` reads individual keys by derivation path, with
    optional `chain` and `format`. Ethereum and Solana keys can be imported;
    a Bitcoin path is a single address, not an account, and is not imported.
  - After a reconnect, signing for an Ethereum or Solana account asks the
    user to share that one key rather than the whole account again.
- **Ledger hardware wallets (`client.ledger`).** Use a Ledger device as the
  signer for Ethereum, Bitcoin and Solana accounts: `getKeys()` /
  `importKeys()` read the open app's keys into a `Protocol: ledger` wallet,
  `signTransaction()` and `signMessage()` sign on the device, `showAddress()`
  verifies an address on its screen. libwallet opens USB itself on desktop;
  on iOS and Android the app relays the APDUs with `client.ledger.bridge()`.
  A signature is only returned when it verifies under the account's key over
  what was requested. See `docs/ledger.md`.
- **Ledger device management.** `client.ledger.status()`, `genuineCheck()`,
  `installedApps()`, `catalog()`, `installApp()`, `uninstallApp()`,
  `firmwareUpdate()` and `firmwareFlash()`.
- **Air-gapped signers in the browser build.** `Airgap:signRequest` and
  `Airgap:submitSignature` now work there too. `client.airgap.qr()` returns QR
  code modules for apps without a renderer, and `client.airgap.scanFrame()`
  reads the QR codes in a camera frame for apps without a detector.
- **Hardware wallets behind the generic routes.** `accounts.signTransaction`,
  `signAndSendTransaction`, `signMessage`, `transactions.signAndSend` and the
  dApp request approvals now work for Ledger, CatCard and air-gapped accounts
  with no `Keys`: the device signs. An air-gapped account makes the call emit
  an `airgap:sign` event (the request to show as QR) and wait for
  `airgap.submitSignature(requestId: …)`, or `airgap.cancelSign()`.
- **Hardware wallets are left out of `wallets.backup()`**; add the device
  again to get its accounts back.
- **WalletConnect events.** `walletConnectProposals` and
  `walletConnectRequests` now receive the proposals and requests the backend
  emits (the event names and payload shape did not match before).
- **Rejected Web3 requests** now fail with the EIP-1193 code 4001 instead of
  being reported to the dApp as a success.

## 0.5.8

- **secp256k1 MPC wallets sign with any threshold+1 shares.** A 2-of-3
  wallet now signs EVM, Tron and Bitcoin-family transactions and messages with
  whichever two shares the caller unlocks, in any order. Before, every share
  had to be unlocked. Unlocking more shares than needed still works. With too
  few, the error says how many are needed.
- **Bitcoin-family transaction history.** `transactions.backfill()` now
  fills the history of BTC, LTC, DOGE, BCH and MONA accounts through
  modchain, the same provider as EVM; `Network.txHistoryProvider` is
  `"modchain"` for these networks. Every used receive and change address is
  swept, and each confirmed transaction is stored once, as seen by the
  account. Outgoing rows carry the amount the account sent and, when every
  input was the account's, the fee. Incoming rows carry what the account
  received. Unconfirmed transactions are stored once they confirm.
- **`wallets.generateMnemonic({words})` and `wallets.validateMnemonic()`.**
  Mobile and desktop apps can now generate a fresh English BIP39 phrase of
  12 (default), 15, 18, 21 or 24 words, the lengths import accepts, and check a typed one, through libwallet,
  as the browser build's `generate_mnemonic` / `validate_mnemonic` already
  did. The request endpoints are `Wallet:generateMnemonic` `{Words}` and
  `Wallet:validateMnemonic` `{Mnemonic}`. Nothing is stored: pass the backed-up
  phrase to `importMnemonic`.
- **Vault: libwallet keeps your secrets.** `client.vault` holds StoreKeys,
  wallet passwords and opaque data inside libwallet. They can live in the Secure
  Enclave or Keychain (iOS, macOS), in the Android Keystore (StrongBox or
  TEE) behind Face ID, Touch ID, fingerprint or passcode, or in a
  password-sealed blob (Argon2id) for hosts with no secure hardware, such as
  browser extensions, Linux and Windows. Refer to an entry with
  `KeyDescription.vault(id)` or `SigningKey.vault(...)` anywhere keys are
  taken: wallet creation, signing, recrypt and reshare. The secret is
  unsealed, used and wiped inside libwallet, and never reaches Dart unless the
  entry was created `exportable`. Each entry's policy sets user presence, how
  long an unlock lasts (`cacheSeconds`, 0 by default) and exportability.
  `lifecycle.update('paused')` locks everything and dismisses pending
  prompts. Migrate app-held secrets with `vault.import` and
  `walletKeys.moveToVault`. Device transfer can keep the device share in the
  vault on both ends (`DeviceShareEntry.vault`,
  `importFromDevice(vaultPolicy: …)`). Android apps need `MainActivity` to
  extend `FlutterFragmentActivity`; the package now includes a small Kotlin
  plugin for the Keystore. The guide is `docs/secret-storage.md`; the browser
  version is `web/examples/vault-extension.mjs`.
- **Device transfer results reach Dart.** `importFromDevice` returned an
  empty wallet id and no device shares, because it read camelCase keys while
  libwallet answers in snake_case. It now reads both.
- **`tx:history_updated` carries `network`**, as `TxHistoryUpdatedEvent.networkId`
  already documented.

## 0.5.7

- **`Account:signTransaction` no longer signs a SOL transfer when it was
  given token fields.** A Solana `Transaction` object carrying anything
  beyond `{to, value, recentBlockhash}`, such as `mint`, `token` or
  `instructions`, used to have the extras ignored, so `value` went out as
  lamports of SOL. It is now refused, on `signAndSendTransaction` too. A
  serialized transaction must likewise be the object's only field.
  `sign_solana_transfer` in the browser build refuses unknown fields too.
  Sign SPL transfers and swaps as a complete serialized transaction.
- **`raw` and `serializedTransaction` are accepted** alongside
  `transaction` as the field holding a serialized Solana transaction.
- **Bitfi wallet recovery.** New `Bitfi:*` endpoints derive keys from a Bitfi
  salt and secret phrase, held in memory only until the session closes:
  `open`, `addresses`, `balances`, `prepareSend`, `broadcast`, `export` and
  `close`. They cover BTC, LTC, DOGE, BCH, MONA and ETH with ERC-20 tokens,
  including Bitfi's uncompressed legacy addresses. For Monero they give the
  address and keys, without balances or sending. The web wallet adds a
  no-login page for this at `recover/bitfi.html`. (These are request-API
  endpoints with no Dart wrapper; from Dart, use `client.recovery` with
  `RecoverySource.bitfi`, since 0.5.13.)
- **Docs:** `docs/solana-signing.md` covers the request and response
  format, with a working browser example in `web/examples/`.

## 0.5.6

- **`accounts.signTransaction()` / `signAndSendTransaction()` sign
  serialized Solana transactions.** The `Transaction` they send (a base64
  string, as before) is now signed as-is instead of being rejected: legacy
  or v0 (address-lookup tables included), for mnemonic, FROST (MPC),
  derived and imported accounts. The signature goes into the account's own
  signer slot, not always slot 0, so a transaction with another fee payer
  can be co-signed. A transaction that does not name the account as a
  required signer is refused. The same path is in the browser build
  (`libwallet_request` → `Account:signTransaction`, `Transaction` as a
  base64/base58 string or `{transaction}`), returning `transaction`
  (base64), `raw` (base58) and `signature`. dApp `solana_signTransaction`
  approvals use it as well.

## 0.5.5

- **`transactions.maxSendable()` works from Dart.** The native handler now
  takes the Dart params (`from`, `to`, `asset`, `priority`, `data`) and
  resolves `asset` — `<type>.<chainId>.NATIVE`, an ERC-20 / TRC-20
  contract or an SPL mint (newly supported, read on-chain when not in the
  Token table) — on the network its prefix names. Fee and rent reserves
  are kept; token results always carry the native `fee` (plus the new
  recipient token account's rent on SPL), and bitcoin returns
  `bitcoinUtxos` / honours `priority`.
- **Solana `transactions.simulate()` / `validate()`.** A `transfer` from a
  Solana account (or on a Solana `network`) no longer goes to the EVM
  path. libwallet builds the unsigned SOL or SPL transfer itself (fresh
  blockhash, recipient ATA created when missing) and simulates it with
  `sigVerify: false` + `replaceRecentBlockhash`, returning `effects`, the
  new `TransactionSimulation.fee`, and a `recipient_new_account` warning;
  `validate` returns the built tx (`raw`, `amount`, `fee`). Sends use the
  same builder.
- **`wallets.exportSecret(walletId, keys:)`** reveals a single-key imported
  wallet's secret as a `WalletSecret`: the recovery phrase + BIP-39
  passphrase for mnemonic imports, the private key (hex + WIF) for
  secp256k1 imports, and for Solana imports the base58 keypair Phantom /
  Solflare accept. Solana keys imported from now on keep their seed (sealed
  in the share) for this; ones imported earlier, or as a raw scalar, export
  the scalar (re-importable into libwallet only). MPC wallets are refused.
- **Imported Solana (ed25519) keys sign.** A non-promoted private-key import
  is a 1-of-1 key (threshold 0), which the FROST protocol refuses; it now
  signs as plain Ed25519 from its single share, including derived accounts.
- **`wallets.promote()` works for ed25519 imports again**, as documented:
  the imported key is split into a FROST committee, keeping its address.
  (Mnemonic ed25519 wallets still go through `promoteMnemonic`.)

## 0.5.4

- **Swaps work from Dart again.** The Rust `Swap:*` endpoints now speak the
  `SwapApi` contract: camelCase params (`tokenIn`, `amountIn`, `from`, …),
  a 90 s server-side quote cache so `execute` / `buildApproval` run by
  `quoteId`, `SwapQuote` / `SwapResult` / `ApprovalPreview` shaped as the
  Dart models parse them, `amountIn: "MAX"` and `maxSpendable` on Solana and
  tokens. SOL ↔ SPL routes map `NATIVE` and the wSOL mint to OKX's native-SOL
  id. Error codes (`quote_expired`, `no_liquidity`, …) prefix the exception
  message.
- **Standard Solana private keys import directly.**
  `wallets.importPrivateKey(curve: 'ed25519')` accepts the base58 64-byte
  keypair Phantom / Solflare export, a solana-keygen `id.json` byte array,
  or a 32-byte base58 seed, and yields the address the source wallet showed
  (the embedded public key is verified). 32-byte hex keeps its historic
  meaning (raw Ed25519 scalar) unless the new `format: 'seed'` is passed.
- `importPrivateKey(curve: 'secp256k1')` accepts WIF, as documented.
- **`accounts.nativeAsset()` reads any account's chain.** It no longer
  errors when the current network is another chain (e.g. an imported Solana
  account while Ethereum is selected): it uses the new `network` argument,
  else the current network if it matches, else the chain's default network.
  Per-account RPC resolution (`balance`, `signAndSend`, `maxSendable`, …)
  likewise honours an explicit `Network` id of the account's chain.
- **Backups keep the wallet's accounts.** `wallets.backup()` now includes
  every account of the wallet (type, index, path, name) and
  `wallets.restore()` recreates them — re-derived and checked against the
  wallet key for threshold / private-key wallets. Backups from earlier
  versions still restore (the wallet alone).
- WalletConnect: initialization no longer fails on older databases holding
  several sessions with an empty Topic; such unreachable rows are removed
  before the unique Topic index is created.

## 0.5.3

- **Rust backend dependencies refreshed.** The KLB crypto stack moves to
  purecrypto 0.10 (outscript 0.2.7, bottlers 0.1.5, tsslib 0.2.16,
  spotlib 0.1.3, klbfw 0.1.8, rsurl 0.1.19), plus base64 0.23 and
  tungstenite 0.30. Building the native library now requires Rust 1.95+.
- The native library no longer links rsurl's SSH and BitTorrent clients;
  only HTTP(S) was ever used.

## 0.5.2

- **Native asset back in `assets.list()`.** The live native-currency entry
  (SOL/ETH/BTC/TRX, key `<type>.<chainId>.NATIVE`) for the current account
  is listed first again, as before the Rust port. Best-effort: a chain
  mismatch or RPC failure drops only that entry.
- **`accounts.nativeAsset(id, {convert})`** exposes `Account:nativeAsset`:
  one account's live native balance, optionally priced in fiat.
- **Fiat conversion from Dart works again.** `assets.list(convert:)` and
  `transactions.list(convert:)` send `_convert`, which the Rust backend now
  accepts alongside `Currency`.
- `Asset.fromJson` accepts the empty `Created`/`Updated` of computed
  (non-persisted) assets instead of throwing.
- **Tron (TRX + TRC-20).** New network type `tron` (`NetworkType.tron`) and
  account type `tron` (secp256k1, the same key hash as Ethereum behind a `T…`
  address). Tron mainnet is seeded by default; `nile` and `shasta` testnets
  can be created.
  - Accounts: mnemonic wallets derive at TronLink's `m/44'/195'/0'/0/<i>`;
    threshold wallets use the group key at index 0 and `m/44/195/0/<i>` after
    that. View accounts accept `T…` or `41…` hex addresses.
  - Balance, `maxSendable` (bandwidth and new-account fees reserved),
    `tokenBalance`, TRC-20 token registry/discovery and registered-token
    assets.
  - `Transaction:signAndSend` / `Account:signAndSendTransaction` send TRX, or
    TRC-20 when the asset is a registered token (`feeLimit` in sun caps the
    energy burn, default 100 TRX). Transactions are built and signed locally
    and checked to recover to the account before broadcast.
  - `Account:signTransaction` signs a node-built `rawDataHex` after checking
    the account owns it, or builds a transfer on a supplied `refBlock`.
  - `Account:signMessage` follows TronWeb `signMessageV2`.
  - A network's RPC is a java-tron HTTP API base (`…/wallet/<method>` is
    appended); tronscan explorer links use `/transaction/<id>`.

## 0.5.1

- **Air-gapped signer interop (`client.airgap`).** QR-payload APIs for
  external signers (Keystone, Coldcard, Passport, SeedSigner, Sparrow
  exports) over BC-UR (fountain-coded animated QRs) and BBQr. libwallet
  handles only the strings; the app renders and scans the QR codes.
  - `newDecoder()` returns a context you feed one scanned frame at a time;
    each `feed` reports progress (`received`/`expected`/`percent`) and
    `complete`, after which the payload is ready.
  - `parseKeys`/`importKeys` take a key export — Keystone
    `crypto-multi-accounts` (several chains in one transmission),
    `crypto-account`, `crypto-hdkey`, Coldcard/Sparrow JSON, SLIP-132
    `xpub`/`ypub`/`zpub` with an optional `[xfp/path]` origin, or an output
    descriptor — and create a signer wallet (`Protocol: airgap`) with
    watch-only accounts (BTC xpub-scanned, ETH leaf accounts, SOL).
  - `signRequest` builds the unsigned request for one of those accounts:
    a PSBT with `bip32_derivation` (fingerprint + full path) for bitcoin,
    `eth-sign-request` with the exact signing preimage for ethereum,
    `sol-sign-request` for solana. `submitSignature` accepts the signer's
    answer — only the signature for eth/sol, the signed PSBT for bitcoin —
    verifies it, assembles the transaction and optionally broadcasts.
  - `encode`/`decode` frame and reassemble arbitrary payloads.
- **Mnemonic-imported wallets derive at the standard paths.** Accounts of a
  `Wallet:importMnemonic` wallet now sit at MetaMask `m/44'/60'/0'/0/i`,
  BIP-84 `m/84'/0'/i'` and Phantom `m/44'/501'/i'/0'` — where the funds
  actually are — instead of the BIP-32 master key (which showed a zero
  native balance). `AccountApi.create` takes `keys` (the wallet's unlock
  key) for such wallets; signing re-derives the key at the account's path.
  Accounts created for these wallets before 0.5.1 point at the master key
  and should be deleted and re-created with `keys`.
- **Additional accounts get distinct addresses.** Index `n > 0` of a TSS
  wallet derives `m/44/<coin>/0/n` instead of repeating the group-key
  address; signing for those accounts applies the derivation (Solana
  included).
- **`AccountApi.create` `index` is optional.** Omitted, the backend assigns
  the next free index for the wallet/type (never reusing a deleted one);
  an explicit index that already exists returns that account.
- **`AccountApi.addressFormats` / `allAddresses` / `listUTXOs` /
  `nextAddress` honour `network`.** Resolving BTC/BCH/DOGE/LTC addresses for
  an account no longer requires switching the global network.
- **Fix: `StoreKeyApi.derivePassword` returned `''`.** It read the wrong
  response field, so correct passwords were rejected.

## 0.5.0

- **Native backend rewritten in Rust.** The bundled `liblibwallet` is now
  built from the Rust crate under `rust/` instead of Go. It keeps the same C
  ABI (`LibwalletInit`/`Request`/`SetEventCallback`/`ShowDebug`/`Destroy`/
  `Free`), the same JSON request/response shapes, and the same on-disk
  database and key-share formats, so no Dart-side changes are needed for
  this part. Release assets keep their `liblibwallet-<os>-<arch>` names.
- **BIP-39 passphrase support** for mnemonic wallets; the mnemonic and
  passphrase are NFKD-normalized as the standard requires.

- **BREAKING: `Web3Api.request` renames `url` → `origin`.** The parameter
  is now the authoritative `scheme://host` of the *requesting frame*, not
  the top-level page URL, and it is required with no fallback so it can't
  be wired incorrectly by omission. It keys the per-site permission store
  (which accounts a caller may see/sign with), so passing the top URL for
  a sub-frame message would let a cross-origin iframe (an embedded ad or
  tracker) enumerate the user's address. Read it from the webview's
  per-frame message API (iOS `WKScriptMessage.frameInfo.securityOrigin`,
  Android `WebMessageListener` `sourceOrigin`); with main-frame-only
  injection it equals the page origin. `Web3:request` on the native side
  likewise requires `origin` instead of `url`. See
  `doc/webview_integration.md` → "Frame origin". Motivated by the privacy
  analysis in arXiv 2607.06141.
- **Injected provider refuses cross-origin sub-frames.** `provider.js` no
  longer installs `window.ethereum`/`window.solana`/`window.mpurse` in a
  sub-frame whose origin differs from the top document, so an embedded
  ad/tracker iframe cannot enumerate the connected account even if the
  host injects into all frames.
- **Registered ERC-20 tokens now appear in `Asset:list` with live
  balances.** EVM tokens added via `Token:create` / `Token:discoverToken`
  (or auto-registered by a swap) previously produced a Token row but never
  showed up in the asset/balance list — only native currencies and Solana
  SPL tokens did. `Asset:list` now enumerates the network's registered
  ERC-20 tokens and reads each balance via `eth_call balanceOf`, riding the
  existing balance-snapshot cache and the 60 s poller (so `balances_changed`
  now fires for ERC-20 movements too). Zero balances are included on
  purpose: a token the user explicitly registered shows as "0" rather than
  vanishing. Reimplements the feature from the long-lived `erc20` branch
  natively on the current codebase (the branch predates the `wlttoken`
  package and the Asset:list rewrite).

## 0.4.77

- **Remote reshare failures now surface their real cause in seconds.** The
  signing fleet (wdrone) now validates at init time that its stored 2FA
  share matches the committee the reshare asks it to play — a stale/desynced
  share (the `Wallet:repairRemoteKey` scenario) fails the ceremony
  immediately with an actionable message instead of stalling. Any later
  fleet-side round failure is shipped back as a `walletsign:error` frame,
  which the client now intercepts to fail the ceremony with the remote's
  reason ("reshare failed — remote participant reported: …; the wallet
  committee is unchanged") rather than waiting out the 2-minute rounds
  deadline. Wire-compatible in both directions with older fleet/clients.

## 0.4.76

- **Add `Wallet:repairRemoteKey` (`wallets.repairRemoteKey`) — restore a
  desynced server-side 2FA share from a backup.** The RemoteKey share lives
  server-side per `crws-…` record and is overwritten in place by share
  uploads, so a reshare abandoned mid-upload can leave the record holding a
  share from the abandoned ceremony while the wallet keeps its old
  committee. If the StoreKey is also gone, the wallet drops below T+1
  recoverable shares — no in-app reshare can authorize. Because the wallet
  keeps a byte-identical, fleet-encrypted copy of the uploaded share in its
  key data (preserved by `Wallet:backup`), a wallet restored from backup can
  now push that consistent copy back under a fresh validated 2FA session:
  `remoteKeys.reshare` → `validate` → `wallets.repairRemoteKey(walletId,
  remoteKey: v.remoteKey)` → then run the recovery reshare as usual. The
  blob is encrypted to the signing fleet's keys — the device never sees the
  share plaintext. Validated end-to-end against the live fleet, including a
  faithful reproduction of the corruption (an "abandoned" ceremony whose
  upload lands) and post-repair recovery.

## 0.4.75

- **Reshare no longer hangs forever on a silent participant.** The TSS
  reshare rounds (all four protocols: dkls23, FROST, legacy GG18/EdDSA) are
  now bounded at 2 minutes — sized to the remote-peer init worst case
  (3 attempts × 30 s) plus rounds headroom; healthy ceremonies complete in
  seconds. A
  remote (RemoteKey/wdrone) participant that goes quiet after init now
  surfaces a descriptive error ("a committee participant stopped responding
  mid-ceremony…, the wallet committee is unchanged") instead of hanging the
  host UI indefinitely. Field case: device-share recovery stuck at
  `ready for TSS rounds` when the server-side RemoteKey share was out of
  sync. A host-initiated cancel still passes through unchanged.
- **Tenacious RemoteKey share upload.** `Crypto/WalletSign:setGeneratedKey`
  — the one reshare step whose abandonment can leave the server-side share
  out of sync with the local (unchanged) committee — now retries transport
  failures (http2 header timeouts, connection resets) as well as 5xx, with
  exponential backoff for up to 5 minutes before giving up. On final
  failure the error spells out the recovery step (re-run the reshare from a
  device holding the local shares). Previously a single 90-second http2
  timeout aborted the reshare after one attempt — the abandoned upload
  could still land server-side and silently desync the RemoteKey share
  (root cause of the recovery hang above).

## 0.4.74

- **Fix native-SOL swaps not wrapping (the real `0xb` cause).** For native
  SOL, the OKX adapter sent the **wSOL mint** (`So111…112`) as the token
  identifier, which OKX interprets as "spend the user's existing wSOL SPL
  token" — it builds a tx that does **not** wrap native SOL. So for any
  wallet that doesn't already hold wSOL (i.e. almost every user) the swap's
  source token account was uninitialized and the tx reverted on-chain
  (`AccountNotInitialized` / `custom program error: 0xb`), regardless of
  balance or slippage. The adapter now sends OKX's **native-SOL identifier**
  (`11111111111111111111111111111111`), which makes OKX include the SOL→wSOL
  wrap (and the wSOL→SOL unwrap when SOL is the output). Confirmed by
  simulating real OKX txs against mainnet for an affected wallet. (Pairs with
  a platform-side fix to the OKX commission account for native-SOL swaps.)
- **Confirm EVM swap settlement (no more phantom success).** The EVM swap
  path broadcast through OKX and returned the `orderId`/hash without checking
  whether the tx actually landed — so a swap that reverted on-chain (missing
  ERC-20 approval, slippage, gas) reported success with a hash that never
  mined. It now polls `Crypto/Okx:orderStatus` (same as Solana) and surfaces
  the real `failReason` on failure. (The EVM `signedTx` hex encoding was
  verified correct against OKX, so this was purely the missing confirmation.)
- **Fix adding tokens on Polygon (and any chain): `invalid UUID length: 7`.**
  `Token:create` / `Token:discoverToken` parsed the `Network` field directly
  as an xuid, but the Dart API sends the canonical `"<type>.<chainId>"` form
  (e.g. `"evm.137"` = 7 chars) that `Asset.network` uses — so token-add failed
  with `invalid UUID length: 7`. Both endpoints now resolve a network ref in
  either form (xuid `net-…` or `"<type>.<chainId>"`).

## 0.4.73

- **Reserve the wSOL wrap rent on max native-SOL swaps.** `Swap:maxSpendable`
  for a native-SOL input reserved the *output* token ATA rent but not the
  transient *input* wSOL wrap account (~2.04M lamports) that every native-SOL
  swap creates, funds with `amount_in`, and closes. The wallet must front
  that rent at peak, so the reported max over-stated by ~0.002 SOL and a
  max/near-max SOL swap couldn't fund the wrap — failing on-chain at the swap
  instruction (`custom program error: 0xb`). Max now reserves both the input
  wSOL wrap and the output ATA (each gated on whether the account already
  exists). Note: this corrects the max-amount math; a host that lets the user
  enter an amount manually should still validate it against `maxSpendable`.

## 0.4.72

- **Fail fast on deterministic swap reverts.** The Solana swap retry loop
  treated any `-32002 "Transaction simulation failed"` as a stale-blockhash
  case and re-fetched + re-signed up to 3×. But a program revert (e.g.
  `Error processing Instruction N: custom program error: 0xb` — typically
  slippage / unfillable route) is deterministic: a fresh blockhash changes
  nothing. Such errors now surface immediately with their reason instead of
  burning two extra signing rounds. (A genuinely failing swap still fails —
  this only makes it fast and clear; raise slippage if the revert is a
  min-output check.)

## 0.4.71

- **Fix Solana swaps silently not landing.** OKX's broadcast endpoint
  base58-decodes the Solana `signedTx`, but we were sending **base64** —
  OKX accepted the request (returned an `orderId`) yet the chain RPC
  rejected it with `invalid base58 encoding`, so the tx never hit the chain
  while the app saw a success with a hash. Now broadcast the signed Solana
  tx as base58.
- **Confirm OKX swap broadcasts before reporting success.** OKX returns an
  `orderId` the moment it *accepts* a request — before the tx has landed or
  even been validated (it returns one even for a garbage payload). We now
  poll `Crypto/Okx:orderStatus` after broadcasting and only report success
  once the order lands (or surface the real `failReason` / retry with a
  fresh blockhash on failure), instead of trusting the `orderId`. Also
  fixes the orderStatus response parsing (the orders are nested under a
  paginated envelope with a numeric `txStatus`).
- **Add `Swap:orderStatus` (typed `swap.orderStatus(orderId)`).** Lets the
  host poll a swap's settlement state by `orderId` — `pending` / `success`
  / `failed`, with the on-chain `txHash` and, on failure, the provider's
  `failReason`. Use it after `execute` to confirm a swap actually landed
  (a success from `execute` only means the broadcast was accepted, not
  settled).
- **Support the MAX amount sentinel on native Solana sends.** `Amount.max(9)`
  (`{"v":"MAX"}`) can now be passed as a native-SOL `Transaction.amount` and
  is resolved server-side to balance − fee − rent at build time — same as
  EVM. Hosts should prefer this over precomputing the max client-side (it
  avoids decimals mistakes and the quote→send race). Unsupported MAX paths
  (ERC-20, SPL, Bitcoin) now fail with a clear message instead of a vague
  error.

## 0.4.70

- **Fix swaps rejected by an over-strict min-receive tripwire.** The 0.4.69
  client-side tripwire compared OKX's execute-time `minReceiveAmount`
  against the stale quote-time `MinAmountOut` and rejected on *any*
  shortfall, so normal sub-bps price drift between quote and execute failed
  every swap (`minReceiveAmount 713177 is below the approved minimum
  713274` — a 0.0136% gap). The check now tolerates drift up to one
  slippage band below the approved minimum (the drift the user already
  accepts; the on-chain `minReceiveAmount` still enforces their real
  slippage), while still tripping on the gross underpayment a tampered
  response would produce.
- **EVM swap MEV protection is now opt-out.** It stays on by default but
  the host can disable it per-swap via
  `SwapApi.execute(mevProtection: false)` (in 0.4.69 it was unconditionally
  on). Threaded through `ExecuteRequest.mevProtection` → `ExecuteOpts` →
  `Provider.Execute`; Solana ignores it.
- **Surface OKX `orderId` on the Dart `SwapResult`.** The `orderId` from
  the OKX broadcast is now exposed on the Dart model (it was already on the
  Go `SwapResult`) so the host can poll `Crypto/Okx:orderStatus` for final
  settlement.
- **Update `outscript` to v0.3.34 (security).** Pulls in upstream hardening
  on decode/sign paths libwallet uses — Solana transaction decoding,
  EVM tx `Signature()`/`ParseTransaction` panic guards, `evmabi` address
  encoding, plus Bitcoin script and address bounds/overflow fixes.

## 0.4.69

- **Broadcast OKX swaps through OKX's own API instead of our RPC.**
  Solana swaps now go through `Crypto/Okx:broadcastTransaction` rather
  than a direct `sendTransaction` to our chain RPC. OKX's node knows the
  blockhash it just embedded in the swap tx, which eliminates the
  node-lag `Transaction simulation failed: Blockhash not found` rejection
  at preflight (the blockhash was valid but our broadcast node hadn't
  observed it yet). The Solana path also gains a bounded retry: on a
  blockhash/expiry error it re-fetches the swap tx with a **fresh
  blockhash**, re-signs, and re-broadcasts (no new user approval — the
  signing keys are already in hand). The on-chain txid is taken from the
  spliced slot-0 signature, so the explorer link is available without
  polling.
- **Enable MEV protection on EVM swaps.** EVM swaps are now signed
  locally and broadcast through OKX with `enableMevProtection` on, routing
  them through a private/MEV-protected mempool where the chain supports it
  (OKX ignores the flag on chains that don't). Adds `Transaction.SignEVMRaw`
  (sign without broadcasting) so the raw signed tx can be handed to OKX.
- **Track swap settlement via `orderId`.** `SwapResult` now carries OKX's
  `orderId`; the host can poll `Crypto/Okx:orderStatus` for final
  settlement. A cheap post-broadcast status check surfaces an
  already-failed order instead of reporting a phantom success.
- **Security hardening pass across the native library.** A parallel
  security audit produced fixes spanning the Go packages: WalletConnect
  now enforces per-request namespace scope, session state/expiry, replay
  protection and envelope-type binding; EIP-712 signing surfaces
  chain-mismatch and Permit/approve risk instead of blind-signing, and
  the approval flow is guarded against double-broadcast; RPC/metadata
  URLs are validated against internal-IP SSRF; Solana `signMessage`
  refuses transaction-shaped payloads and ed25519 signatures are verified
  before broadcast; the Solana priority fee from RPC is capped; token
  decimals/metadata and swap slippage are bounded with OKX swap-vs-quote
  tripwires; and the cgo FFI boundary gains lifecycle locking and panic
  recovery. The Dart `FfiTransport.send` now rejects calls after
  `dispose()`.

## 0.4.68

- **Coalesce redundant balance-snapshot RPCs into one upstream scan.**
  `currentAssets` — shared by the `Asset:list` endpoint and the 60 s
  balance poller — had no memoization, so each balance refresh fanned
  out into a fresh `getBalance` + `getMinimumBalanceForRentExemption` +
  `getTokenAccountsByOwner`, and the poller's `balances_changed`
  broadcast made the host call `Asset:list` again, multiplying the
  traffic. A per-`(account, network)` snapshot cache now collapses
  near-simultaneous callers onto a single scan: a short (2 s) TTL serves
  callers arriving just after a fetch, and an in-flight latch shares one
  fetch among truly concurrent callers. `currentAssets` returns a cloned
  snapshot so `ConvertTo`'s in-place fiat mutation can't corrupt the
  cache. A tx broadcast invalidates the cache so post-send balances are
  never served stale, and the host can force a fresh read via the new
  `Asset:invalidateCache` command (`assets.invalidateCache()` in Dart).
- **Fix the local-dev native-library override on Android.** When a
  `testserver/liblibwallet.so` is present the build hook bundled it
  under its on-disk name, but on Android the host `dlopen()`s the
  version-stamped `liblibwallet-android-<abi>-v<version>.so`, so the
  load failed with `library "..." not found`. The hook now stages a
  correctly-named copy for Android; desktop (which loads the unversioned
  name) is unchanged. No effect on released builds — the override only
  activates when a local binary is present.

## 0.4.67

- **Fix OKX Solana swap signing: decode `tx.data` as base58 or
  base64.** OKX's DEX aggregator `/swap` endpoint returns Solana
  `tx.data` base58-encoded, but the decoder only ran it through
  base64. Because base58's alphabet is a subset of base64's, a base64
  decode of a base58 payload *succeeds* but yields garbage — whose
  leading byte was read as a 79-signature count, surfacing as
  `LibwalletException(500): sign okx solana transaction: signatures
  truncated: declared 79, tx only 708 bytes`. Some routes do return
  genuine base64 (notably larger v0/ALT transactions), so both
  encodings occur. The decoder now tries both schemes and returns the
  candidate that parses as a structurally valid Solana transaction.

## 0.4.66

- **Doc fix: Dart `promote` and `promoteMnemonic` are no longer
  documented as secp256k1-only.** The Go side gained FROST/Ed25519
  support a while back; both Dart wrappers' docstrings still said
  "secp256k1 source wallets only in this release; ed25519 mnemonic
  migration is a follow-up" / "Currently supports secp256k1 wallets
  only; ed25519 promotion is a follow-up", leaving SDK readers to
  conclude the surface didn't exist. The docs now describe the
  actual coverage:
  - `secp256k1` source → DKLs23 MPC.
  - `ed25519`   source → FROST MPC.
  - `promoteMnemonic` can fan out from a single BIP39 seed to chains
    on either curve in one call (per-`ChainMigration.curve`).
- Same docstrings now spell out the canonical 1-of-3 committee
  `[StoreKey, RemoteKey, Password]` with threshold 1, matching the
  godoc and error guidance added on the Go side in 0.4.65.

## 0.4.65

- **Document the canonical new-committee shape for Promote /
  PromoteMnemonic.** A field caller (tibaneapp's in-app mnemonic
  import flow) was calling `Wallet:promoteMnemonic` with
  `newKeys = [Password]` and surfacing the 500 error
  `New must contain at least 2 KeyDescriptions (got 1)`. The
  validation is correct — modern FROST / DKLs23 wallets are
  inherently multi-party — but the error message gave no hint at
  the expected shape. Both `Promote` and `PromoteMnemonic` godocs
  now describe the canonical 3-key committee
  `[StoreKey, RemoteKey, Password]` with threshold 1 (matching what
  the standard wallet-create flow uses) and the error messages
  reference the godoc. No functional change in libwallet; tibaneapp's
  caller is being updated to mint the full committee in lockstep.

## 0.4.64

- **Fix `invalid key for wallet: wlet` 500 on imported wallets.**
  `Wallet:importPrivateKey` (`wltwallet/import.go`) and
  `Wallet:promoteMnemonic` (`wltwallet/promote_mnemonic.go`) were
  minting the new wallet row with `xuid.New("wlet")` — a typo for
  the canonical `"wlt"` prefix. Every imported wallet that later
  flowed back through `WalletById` (and there's no path that
  doesn't) tripped the strict `Prefix != "wlt"` check at
  `api.go:36` and returned 500. The typo is corrected at both
  mint sites and `transfer.go`'s tolerant-prefix workaround (which
  accepted the bad prefix as a stopgap) is tightened back to
  strict `"wlt"` only. Wallets persisted with the bad prefix in
  the field will need to be re-imported — `"wlet"` is illegal at
  every reader site and must never reach the DB again.

## 0.4.63

- **Fix FROST reshare `wi PoK verification failed` against wdrone.**
  Root cause: `tss-lib` version drift. libwallet was on v2.2.9; wdrone
  on v2.3.1. v2.3.1 changed `common.SHA512_256i_TAGGED` to bind each
  big.Int operand's sign (extra `0x00`/`0x01` byte per operand), which
  is a wire-incompatible hash change. The two sides computed different
  Schnorr challenges `c` for the same inputs, so wdrone's PoK
  (built with v2.3.1's `c`) failed verification by the new committee
  (using v2.2.9's `c`). Sign worked because in-field signing in the
  current app shape uses `[StoreKey + Password]` (no wdrone). Reshare
  for password reset requires wdrone in the OLD committee — and that's
  where the hash drift surfaced as `frost-reshare-round2 round 0,
  culprits [...] wi PoK verification failed`.
  - libwallet `tss-lib v2.2.9` → `v2.3.1`. The four real-infra reshare
    tests (`TestRemoteWallet`, `TestEdDSALocalToRemoteReshare`,
    `TestReshare_FROST_StoreKeyPlusRemote_AsOldCommittee`,
    `TestReshare_FROST_PasswordPlusRemote_AsOldCommittee`) all pass
    end-to-end against the live wdrone fleet.
- **Wait for the full spot relay mesh before reshare init.**
  `spot.WaitOnline` returns at `onlineCnt > 0` — i.e. after just the
  first relay handshake. spotlib typically dials 2 relays in parallel
  and the second takes ~1–2 s longer; sending peer queries in that
  window routes via a single relay and can stall when the target peer
  prefers the other one. `waitOnlineSpot` now polls
  `ConnectionCount()` until `connCnt` is stable for 1 s (no new
  connections arriving) or 8 s elapses, then proceeds. Healthy
  reshare timings are unchanged; only fresh-process flows (test
  binaries, cold-start hosts) see the small new pre-roll.

## 0.4.62

- **Reshare init per-attempt timeout: 90 s → 15 s.** 0.4.57 raised
  the spot init query ceiling to 90 s on the theory that wdrone's
  internal `loadShare` could take up to its 60 s worst case;
  0.4.60 then stacked a 3-attempt peer-fallback retry on top.
  Together that made a hard reshare failure take ~4–5 minutes
  before surfacing to the user, even though a healthy reshare
  completes in seconds end-to-end. 0.4.62 reverts the per-attempt
  budget to 15 s: well above the typical ~1–2 s success, short
  enough that a wedged wdrone fails fast. With the 3-attempt
  fallback still in place, a hard failure now exhausts in ~30–45 s
  instead of 4–5 min, and a single slow peer still gets routed
  around. Healthy reshare timings are unchanged.
- **spotlib v0.3.0 → v0.3.2.** Confirmed `TestRemoteWallet` against
  the live wdrone fleet succeeds with the retry on top of v0.3.2:
  first peer wedged, second peer succeeds in ~3 s, full TSS reshare
  completes in ~30 s total.

## 0.4.61

- **Fix dkls23 RemoteKey share wrapper/raw-bytes mismatch.**
  libwallet was uploading dkls23 shares as `{"data":"<base64>"}`
  (the `dklsKeyWrapper` struct it uses for local round-tripping),
  but wdrone's `loadShare` decodes the share into a `[]byte`
  target via the cryptutil bottle pipeline — a wrapped struct
  produced `json: cannot unmarshal object into Go value of type
  []uint8` and wedged every dkls23 RemoteKey reshare at the
  server side. The wrapper is now only used for local
  StoreKey/Password decrypt (where `decryptDkls23` expects it);
  RemoteKey uploads ship the raw `dklstss.Save()` bytes directly,
  which JSON encodes as a base64 string and round-trips into
  `[]byte` on the wdrone side.
- **Real-infra reshare tests are now active.** Added a `TestMain`
  that registers `Sec-ClientId: com.ellipx.walletapp` (the app
  identifier ellipx-mobile-app ships) so `TestRemoteWallet` and
  `TestEdDSALocalToRemoteReshare` exercise the live
  Crypto/WalletSign + wdrone path — previously they were hard-
  skipped despite the credentials being available. Backend
  reachability flakes still trigger the documented skip
  predicates; otherwise these tests fully drive
  create → keygen → upload → reshare → re-upload.
- TestRemoteWallet's old-keys subset bug fixed: it was passing all
  3 wallet keys as the old committee, tripping the dkls23 guard
  `requires exactly T+1=2 old signers in the active subset, got 3`.
  Now selects one Plain + the RemoteKey, the same shape an
  end-user reshare would use.

## 0.4.60

- **Reshare init retries on a different wdrone peer when the
  selected one hangs.** A wdrone can pass `/ping` in sub-second
  and then hang on `/init` (slow `loadShare`, internal goroutine
  wedged) — without retry, one bad pick produced a 90-s reshare
  failure even when other wdrones in the fleet would have served
  the init promptly. `spotPeer.Start` now makes up to 3 attempts,
  re-running `selectPeer` with previously-tried peers excluded so
  a retry never re-rolls into the same bad peer. The 90 s per-
  attempt budget is unchanged; wdrone's own `loadShare` ceiling
  is 60 s and the spare 30 s covers response routing. The
  surfaced error names every peer that was tried so field reports
  can be matched to specific wdrones.
- `selectPeer` now accepts a variadic `excludes` list and filters
  the candidate set before pinging. Zero excludes preserves the
  original behaviour exactly.

## 0.4.59

- **Fix legacy WalletSign protocol naming.** 0.4.57's RemoteKey
  share upload sent the libwallet-internal dispatch tags
  `protocol=eddsa` (legacy ed25519) and `protocol=gg18` (legacy
  secp256k1) on the wire — but wdrone's `loadShare`
  (`walletsign.go:173`) only recognises `""` / `"legacy"` /
  `"frost"` / `"dkls23"`. Anything else lands in the
  `"unsupported share protocol %q"` arm and the wallet is
  unreshareable. Legacy uploads now send `protocol=legacy`,
  matching wdrone's own `reportResult` convention. The on-wire
  vocabulary is pinned in a new `TestUploadCurveProtocol` so a
  future refactor can't re-leak the internal tags. FROST / DKLs
  uploads are unchanged — they already shipped the right values.
- Reshare regression tests skip on `failed to init remote: context
  deadline exceeded` (a backend reachability flake on real-network
  runs) but still fail loud on `no payload available …` — that's
  the user-facing protocol-on-upload regression signature.

## 0.4.58

- **Fix OKX Solana swap `illegal base64 at input 1096`.** OKX's
  Solana adapter returns `tx.data` as standard base64 for most
  routes but as base64url (URL-safe `-_` instead of `+/`) for
  versioned (v0) transactions that reference address-lookup-tables —
  in practice routes whose serialized payload exceeds ~1 KB. The
  decode path used `base64.StdEncoding.DecodeString` and tripped on
  the first URL-safe byte. Now normalizes the alphabet (`-` → `+`,
  `_` → `/`) and re-pads to a multiple of four before decoding, so
  both shapes round-trip. New `TestOkxDecodeSolanaTxData` covers
  standard / URL-safe / raw / unpadded variants.
- **CI: gate publish on `lib/src/version.dart`.** v0.4.57 shipped to
  pub.dev with a stale `libwalletPackageVersion = '0.4.56'` because
  the publish workflow's only version gate was tag vs `pubspec.yaml`.
  `dart-test.yml` already runs `tools/bump_version.dart --check` on
  every master push, but that's a separate workflow — `publish-dart`
  now re-runs the same check before doing anything else, so a drifted
  constant fails the publish job itself.
- **CI: nil-guard `Transaction.Validate`** (also in 0.4.57; tracked
  here for completeness because the panic was caught by apirouter and
  turned into a 500, so 0.4.57's FFI users still saw the bad path).
  The `transfer` and `solana_transfer`/`solana_spl_transfer`
  branches were calling `tx.Amount.Sign()` without a nil check; they
  now match `erc20_transfer` / `bitcoin_transfer`.

## 0.4.57

- **Fix FROST reshare timeout for `[StoreKey + RemoteKey]`.**
  The remote-share upload in `setGeneratedKey` was sending only
  the `curve` parameter (`ed25519` / `secp256k1`); wdrone keys
  its `Crypto/WalletSign:pull` lookup by `(sid, curve, protocol)`
  so FROST shares were filed without their protocol tag and the
  later reshare pull returned `no payload available for curve
  ed25519 protocol frost`. The init RPC then sat until
  `context deadline exceeded`, which surfaced to the field as
  `failed to init remote: context deadline exceeded`. Upload
  now sends `protocol` for FROST/DKLs/legacy-EdDSA/legacy-ECDSA,
  so wdrone can find the share.
- **Raise reshare init timeout from 15 s to 90 s.** wdrone's
  `loadShare` has a 60 s internal ceiling for the phplatform
  `Crypto/WalletSign:pull` fetch. The 15 s client timeout was
  tripping every slow DB read while wdrone was still happily
  loading the share. 90 s leaves a 30 s margin over wdrone's
  ceiling for the local handshake plus broker setup.
- **`Transaction:validate` no longer panics on missing amount.**
  The `transfer` and `solana_transfer`/`solana_spl_transfer`
  branches were calling `tx.Amount.Sign()` without a nil check,
  matching what `erc20_transfer` and `bitcoin_transfer` already
  do. A dart caller sending `{type: "transfer", from, to}` with
  no amount now gets `"invalid amount"` instead of a goroutine
  panic captured by apirouter.
- **CI: restore `-short` flag.** `TestNftMetadata` self-skips
  in short mode because it depends on an external Ethereum
  contract still implementing `tokenURI`/`uri`/`contractURI`.
  Tolerate the same transient `eth_getBalance` -32603 in the
  dart `Asset:list` integration tests as the existing
  `testRpc`/simulation tests do.
- Reshare regression tests (`reshare_scenarios_test.go`):
  reproduce the FROST `[StoreKey + RemoteKey]` and
  `[Password + RemoteKey]` recovery flows against the real
  backend; conditionally skip when the GHA runner can't reach
  phplatform (same `failed to select peer` pattern
  `TestWalletPeers` already uses).

## 0.4.56

- **Swap is OKX-only now.** Jupiter Ultra, dFlow, and 1inch
  adapters are removed from the tree — the OKX migration shipped
  in earlier bumps left them in as a flip-back safety net behind
  commented `RegisterProvider` lines, and they've been unreached
  since. `wltswap/jupiter.go`, `wltswap/dflow.go`, and
  `wltswap/oneinch.go` are deleted; the Jupiter HTTP regression
  tests in `wltswap/http_test.go` go with them. `Swap:availability`
  and the `QuoteAttempt.provider*` fields now advertise only
  `"okx_solana"` / `"okx_evm"`. Host code that conditioned on the
  legacy names should switch to the OKX names; the `missing_api_key`
  reason is no longer emitted (kept defined in `errors.go` as a
  reserved code for any future adapter that ships keyless).
- **New `Swap:countryAvailability` endpoint.** Cheap predicate the
  host can call from settings / onboarding to decide whether the
  Swap UI should be visible at all for the user's jurisdiction.
  Takes ISO 3166-1 alpha-2 (case-insensitive); returns
  `{available, country, reason}` where `reason` is empty on
  success, `"invalid_country"` on a bad code, or
  `"country_not_supported"` when the code parses but isn't on the
  allow-list. Source of truth is OKX's published iOS app
  availability list at https://www.okx.com/app-availability/ios
  (121 jurisdictions as of the 2025-05-22 snapshot); refresh by
  re-fetching the page and reconciling against
  `okxAvailableCountries` in `wltswap/country_availability.go`.

## 0.4.55

- **Fix "Program failed to complete" on SPL transfers with priority
  fees.** 0.4.53 introduced an SPL transfer path that always emits
  an `AssociatedToken::CreateIdempotent` prelude (~15,200 CUs) plus
  `TransferChecked` (~300 CUs). But the existing
  `solanaDefaultCULimit = 1_000` constant was calibrated for the
  native SOL System-Program transfer (~200 CUs) — so any SPL
  transfer that triggered the `ComputeUnitLimit` default
  (i.e. anyone using `PriorityLevel` or `ComputeUnitPrice`) ran
  out of compute mid-flight and got back the cryptic
  `Transaction simulation failed: Error processing Instruction 1:
  Program failed to complete` from the RPC.
- **CU limit now comes from `simulateTransaction`.** Before signing,
  the sign path builds a draft message with a 200k cap, calls
  `simulateTransaction(sigVerify=false)`, reads `unitsConsumed`,
  and sets the on-wire CB limit to that value plus a 10%-or-+1000
  headroom (the larger of the two). Caps at Solana's per-tx 1.4M
  CU maximum; never lowers a caller-pinned `ComputeUnitLimit`.
  On RPC failure falls back to a conservative hardcoded default
  (1k native, 30k SPL) so a network burp doesn't block the
  transaction. This is the same pattern Phantom and Solflare use.

## 0.4.54

- **SPL Token-2022 support — including transfer-fee mints.** 0.4.53
  shipped SPL Token-1 (USDT/USDC) and rejected Token-2022 mints
  outright with a clear error. This release adds the Token-2022
  program id (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`) for
  both ATA derivation and the SPL instruction, plus on-chain mint
  introspection for the TransferFeeConfig extension. When the mint
  has an active transfer-fee for the current epoch, the sign path
  fetches the mint account, parses the TLV extension data, computes
  the fee with the on-chain formula (`ceil(amount * bps / 10_000)`
  capped at `maximum_fee`, with epoch-based newer/older config
  selection), and emits `TransferCheckedWithFee` (extension
  instruction 26→1) so the program accepts the pre-computed fee.
  Plain Token-2022 mints (no fee extension) use the same
  TransferChecked path as Token-1, just under the Token-2022
  program id.
- **SPL transfer preflight.** Before signing an SPL transfer, the
  sign path now runs a fast precondition check: sender's SOL must
  cover the network fee plus a conservative ATA-rent reserve
  (2,039,280 lamports — covers the recipient-ATA-doesn't-exist
  case; over-reserving when it does exist is recoverable for the
  user), and sender's SPL token account must hold at least the
  transfer amount. Surfaces as `PreflightError` codes
  `insufficient_balance` with a clear message naming the shortfall;
  the previous behaviour let the RPC's "insufficient funds"
  bubble through after the TSS sign had already run.
- Best-effort: RPC failures during preflight are treated as
  non-blocking; the broadcast surface any real problem.

## 0.4.53

- **`Transaction.type = "transfer"` now actually transfers the asset
  you asked for.** Previously the Solana sign/send path ignored
  `tx.Type` and unconditionally built a native SOL transfer, so a
  USDT/USDC transfer became a SOL transfer with the token base-units
  (e.g. 1_315_764 = 1.315764 USDT) sent as lamports of SOL (~0.00132
  SOL). The fix lifts the asset resolution into `Validate` and
  routes every chain family from there:
  - **Solana SPL Token-1**: `tx.Asset` resolves to an SPL mint →
    the sign path derives sender + recipient associated token
    accounts, attaches an idempotent ATA-create instruction (so the
    recipient doesn't need a pre-existing token account), and emits
    an SPL `TransferChecked` (opcode 12). USDT, USDC, and every
    other Token-1 mint work transparently. **Token-2022 mints are
    rejected with a clear error** for now — opcode + extension
    handling is the next bump.
  - **EVM ERC-20**: `tx.Type = "transfer"` + an ERC-20 asset
    auto-routes to the existing ERC-20 path (rewrites tx.To /
    tx.Data to the contract). The explicit `"erc20_transfer"` type
    still works for callers that prefer it.
  - **Bitcoin family**: any non-native asset rejected at Validate
    time. There are no contract-level assets on bitcoin-family
    chains; the previous code would have silently treated the asset
    as native.
  - `solana_transfer` / `solana_spl_transfer` kept as accepted
    aliases for back-compat.

## 0.4.52

- **Device-transfer confirm/cancel endpoints are actually reachable
  now.** The session-lifetime fix in 0.4.51 was correct, but the
  endpoint names `Wallet:exportToDevice:confirm` and
  `Wallet:exportToDevice:cancel` were structurally unreachable
  because of a parser disagreement between two libs in the stack:
  `pobj.RegisterStatic` splits the name at the FIRST `:` to find
  the object (so the handler ended up at `Wallet/static["exportToDevice:confirm"]`),
  while `apirouter.Call` splits the request path at the LAST `:`
  to find the method (so it looked for `Wallet:exportToDevice/static["confirm"]`).
  Two different keys, lookup always missed, every confirm call
  produced the `LibwalletException(404): Not found` Tibane was
  seeing on 0.4.51. The earlier chain of bugs (transfer/<sid>
  dispatch, e.Emitter vs BroadcastJson, registry-delete-on-claim)
  kept the flow from ever reaching the confirm endpoint, so the
  routing miss never surfaced. Renamed to single-colon
  `Wallet:exportToDeviceConfirm` / `Wallet:exportToDeviceCancel`;
  pobj and apirouter now agree on the split. Dart-side callers
  updated to match.

## 0.4.51

- **`Wallet:exportToDevice:confirm` now resolves the session it
  needs.** 0.4.49's "claim out of registry on handler entry" pattern
  (added to race-protect the new global dispatcher) deleted the
  session before the host could run its biometric prompt — the
  confirm endpoint looks the session up by sid in the same registry,
  found nothing, returned `errTransferSessionNotFound`, and the host
  saw `LibwalletException(404): Not found`. The session now stays in
  `transferRegistry` for the full confirm window; race protection
  moves to a new `claimed` flag on the session itself, so concurrent
  pair requests for the same sid still resolve as session_not_found
  without disturbing the confirm path. The registry entry gets
  removed in the handler's defer once the confirm round trip
  completes (success / decline / timeout), with the existing 5-min
  cleanup ticker as the backstop.

## 0.4.50

- **`wallet:transfer:pair_received` actually reaches the host now.**
  0.4.49 fixed the spotlib dispatcher mismatch so the source's
  handler started firing — but the event was emitted to
  `e.Emitter()`, which is the in-process Go-side hub used for
  cross-package signals (e.g. `wallet:pubkey_repaired`). Host
  events have to go through `apirouter.BroadcastJson` → the FFI
  socketpair bridge wired up in `cshared/ffi.go`. The receiver's
  `importFromDevice` was timing out at 90 s — the handler entered
  the confirm-wait select, but nothing forwarded the pair event to
  the host, so no `exportToDeviceConfirm` ever came back. Switched
  the emit to `apirouter.BroadcastJson` with the canonical
  `{result, event, data}` envelope.

## 0.4.49

- **Device transfer actually fires `wallet:transfer:pair_received`
  now.** The handler endpoint was registered at `"transfer/<sid>"`,
  but spotlib's dispatcher (`spotlib/connect.go:317-336`) only
  matches the first path segment after the recipient id —
  `"transfer"`. The lookup always missed, the source's handler was
  never invoked, and the receiver hung the full
  `transferQueryTimeout` before giving up. Refactor:
  - One permanent handler installed at `InitEnv` under the bare
    `"transfer"` prefix, the same single-segment shape `pair.go`
    uses successfully.
  - Sessions are demuxed by a new `sid` field in the wire body
    (`transferQueryBody.Sid`). Receiver sends `<spotID>/transfer`
    as the target; the source's handler claims the matching session
    out of `transferRegistry` under one lock per request.
  - 0.4.48's `local_offline` fast-fail on offline Spot still applies.
  Hosts already on 0.4.48 will see receivers fall through to
  `peer_unreachable` after 2 minutes — bump both ends together.

## 0.4.48

- **`Wallet:exportToDevice` now fails fast when Spot isn't online.**
  Previously the source painted a syntactically valid pairing QR even
  when its Spot client hadn't completed the broker handshake — because
  `spot.TargetId()` returns a static key-derived id that's available
  whether or not the node is reachable. The receiver's `spot.Query`
  then hung the full `transferQueryTimeout = 2 minutes` before giving
  up with `peer_unreachable`. Export now calls `waitOnlineSpot` first
  (15 s ceiling) and returns `local_offline` if the handshake doesn't
  finish, so the host can surface a clear "you're offline" error and
  not paint a dead QR. `client.wallets.exportToDevice` documents the
  new error code.
- **New `Spot:status` endpoint, exposed as `client.spot.status()`.**
  Returns `{online, targetId, connections: {total, online}}`. Lets
  hosts positively poll Spot connectivity instead of relying on the
  edge-triggered `online_status` event, which is silently missed when
  Spot comes online before the host subscribes to events.

## 0.4.47

- **Fix `EXC_BAD_ACCESS` segfault in `(*ECPoint).ToEd25519PubKey` when
  switching to a FROST wallet.** `EnsureEd25519Pubkey` (and the legacy
  ed25519 sign-path self-heal) gated only on `Wallet.Curve == "ed25519"`,
  not on `Protocol`. FROST wallets carry `Curve == "ed25519"` too, so
  the helper ran `decryptEdDSA` against a FROST share. fxamacker/cbor
  silently zero-filled the unknown fields, leaving `*eddsatss.Key`'s
  `EDDSAPub` nil; the chained `.ToEd25519PubKey()` then dereferenced a
  nil `*ECPoint` and segfaulted at offset 0x10. Now both self-heal sites
  gate on `resolveProtocol() == ProtocolLegacyEdDSA`, and
  `decryptEdDSA` fails loudly when EDDSAPub is missing so future
  miswired callers raise an error instead of crashing the process.

## 0.4.46

- **Fix `lib/src/version.dart` drift in 0.4.45.** The 0.4.45 release
  shipped with `libwalletPackageVersion` still at `0.4.44`, because the
  release commit edited `pubspec.yaml` directly instead of going through
  `tools/bump_version.dart`. At runtime this made `LibwalletClient.initialize`
  see a stale-binary mismatch on every 0.4.45 install — the very condition
  the constant exists to detect. Both files are now bumped together.
- Bundles the latest Go core, which adds Solana ChiefStaker mint
  pulls to the curated wlttoken set.

## 0.4.45

- **Build hook prunes stale-version binaries from the shared cache.**
  The cache key embeds the package version (`liblibwallet-<platform>-v<version>.<ext>`),
  so bumping the package left the previous version's binary sitting in the
  shared output cache forever. The hook now deletes other-version binaries
  for the current platform before serving the downloaded one. Best-effort:
  a deletion failure never breaks the build.

## 0.4.44

- **iOS: actually fixed the dual Go runtime that caused Tibane's
  TestFlight SIGABRT in `runtime.raise_trampoline.abi0`.** 0.4.43's
  attempt (`s.static_framework = true`) was the wrong tree — it
  killed the duplicate framework, but moved the Objective-C bridge
  into Runner as a hidden-visibility static-lib symbol that dlsym
  couldn't find, so iOS wouldn't initialise at all. The real fix
  is to stop force-loading the libwallet `.a` into Runner at all:

  - Removed `s.user_target_xcconfig` from the podspec. The
    `-force_load` it added is what made Xcode link the Go static
    archive into Runner alongside the dynamic libwallet.framework
    that CocoaPods builds under `use_frameworks!` (Flutter
    default). Pre-0.4.43, both copies initialised their own Go
    runtime; the two fought over signal-handler ownership and
    occasionally aborted.
  - The pod is back to a normal dynamic framework. The Go static
    archive (`libwallet.xcframework`) is linked into that
    framework via `vendored_frameworks`. The bridge `.m` is
    compiled into the same framework. Every libwallet entry point
    — bridge and underlying Go symbols — lives in
    libwallet.framework's export trie, in exactly one place.
    `dlsym(RTLD_DEFAULT, libwallet_init)` walks all loaded images
    and finds it there.
  - Kept `s.pod_target_xcconfig['GCC_SYMBOLS_PRIVATE_EXTERN'] =
    'NO'` and per-function `__attribute__((visibility("default")))`
    on each bridge function as belt-and-suspenders, so a future
    podspec/linker tweak doesn't silently re-hide the symbols.

  Net for hosts: no API changes; a `pod install` rebuild against
  the new framework eliminates the duplicate runtime. Tibane's
  recurring crash will stop without any host-side edits.

## 0.4.43

- **Fixed: iOS TestFlight crash from two Go runtimes in the same
  process.** When the host app's Podfile declared `use_frameworks!`
  (Flutter's default for Swift-using projects), CocoaPods wrapped
  the libwallet pod into a dynamic `libwallet.framework` dylib —
  while the same static archive *also* got linked into the host
  Runner target via `-force_load` from `s.user_target_xcconfig`.
  Both copies initialised their own Go runtime; the runtimes
  fought for signal-handler ownership and SIGABRT'd inside
  `runtime.raise_trampoline.abi0` (typically while another goroutine
  was mid-`getaddrinfo` for a chain RPC). Reported as a TestFlight
  crash on `net.tibane.tibaneapp` (build 54). The podspec now
  declares `s.static_framework = true`, which forces CocoaPods to
  treat the pod as static regardless of `use_frameworks!` — the
  Go runtime ends up exactly once, inside Runner.

## 0.4.42

- **OKX adapter: migrated from V5 to V6 of OKX's DEX aggregator
  API.** OKX deprecated V5 on the day 0.4.41 shipped, so every
  `Crypto/Okx:quote` round-trip was returning HTTP 50050 ("V5 API
  is being deprecated") and surfacing to the host as
  `OKX: provider_unavailable`. The platform's `Crypto/Okx:*` proxy
  was rewritten against `/api/v6/dex/aggregator/...`; libwallet
  caught up here:

  - request param `chainId` → `chainIndex` on `/quote`, `/swap`,
    `/approveTransaction`;
  - `/quote` no longer accepts a slippage parameter (V6 applies
    slippage only at `/swap`);
  - `/swap` param `slippage` (fraction, e.g. `0.005`) → `slippagePercent`
    (percent, e.g. `0.5`);
  - response field `chainId` → `chainIndex` on every entry;
  - response field `priceImpactPercentage` → `priceImpactPercent`;
  - response field `slippage` on `tx` → `slippagePercent`, plus new
    `maxSpendAmount`;
  - `dexRouterList` flattened: the V5 nested
    `router/routerPercent/subRouterList/dexProtocol[]` tree
    collapsed to a flat list of per-hop entries, each carrying a
    single `dexProtocol` object plus its hop's from/to token
    decoration. The route builder walks entries in order and emits
    one `RouteHop` per entry.

  No host-side changes. Quote / Execute / availability surfaces and
  the `okx_solana` / `okx_evm` provider names are unchanged.

- **Better diagnostics on empty OKX responses.** When OKX has no
  route for a pair, the proxy returns a `[{}]` envelope and the
  entry decodes into the zero value. Pre-0.4.42 this surfaced as
  `provider_unavailable: okx: parse toTokenAmount`; now it surfaces
  as `no_liquidity: okx: no route for <amount> <from> → <to> on
  chain <chainIndex>` — both code and message reflect what
  actually happened, so the host UI can downgrade to an advisory
  instead of erroring.

## 0.4.41

- **Fixed: reshare ceremony was mis-routed when the host had a
  stale/defaulted `wallet.curve`.** Two layers conspired:

  - `Wallet.fromJson` silently defaulted a missing `Curve` to
    `'secp256k1'`. An ed25519 wallet whose serialised payload
    dropped or blanked the field appeared as secp256k1 to the host,
    which then chose the wrong protocol for the next ceremony. The
    factory now keeps an empty string instead — the host can pick
    a default with full context if it needs one.
  - `RemoteKey:reshare` (Go endpoint + `RemoteKeyApi.reshare` Dart
    wrapper) accepted a `curve` parameter and forwarded it to
    `Crypto/WalletSign:reshare`. The backend already records the
    remote key's curve at issue time, so the right answer is to let
    the backend pick — passing curve back in just opened the
    foot-gun. The argument is removed on both sides; hosts that
    used to call `remoteKeys.reshare(key: …, curve: wallet.curve)`
    should drop the `curve:` argument (breaking change for that
    one endpoint).

  Net effect: a wallet's curve/protocol now flow from where they're
  authoritative — the Wallet row server-side and the remote key
  record on Crypto/WalletSign — instead of being re-derived from a
  host-side cached value that might have lost the field along the
  way.

## 0.4.40

- **Fixed: `client.accounts.list(wallet: id)` now actually scopes to
  the wallet.** The Go-side `wltintf.ListHelper` accepted a
  `searchKey` list naming which request params should drive the
  `WHERE` clause, but never read those params — `psql.Fetch` was
  always called with `where=nil`. Result: every list endpoint that
  passed a `searchKey` (Account by `Wallet`, Network by `TestNet`,
  Token by `Name`/`Symbol`/`Address`/`Type`, Contact by `Name`/etc.,
  WalletKey, Crash) silently returned every row in the table
  regardless of the filter. Apps either lived with the noise or
  workaround-filtered client-side. Wired up here so `Account?Wallet=…`
  returns only that wallet's accounts; tibaneapp PR #6 (client-side
  defensive filter) is no longer needed.

- **Swap aggregator: switched to OKX DEX (under `Crypto/Okx:*`).**
  Licensing forced the move off Jupiter / dFlow (Solana) and 1inch
  (EVM); every chain libwallet supported swaps on now routes through
  the platform's server-side OKX proxy. The legacy adapters stay in
  the tree behind unregistered `RegisterProvider` lines — the
  flip-back is two `//` removals in `wltswap/init.go` plus restoring
  `wltswap/provider.go`'s per-chain ordering. EVM swap coverage
  expanded from 11 chains (1inch's list) to 22 (OKX's), notably
  picking up Cronos / Manta / X Layer / World Chain / Polygon
  zkEVM / Mantle / Klaytn / Mode / Celo / Blast / Scroll. The
  50bps platform fee is now applied server-side (the libwallet
  binary no longer carries an API key) and echoed back in the
  response so the UI's "Platform fee" line still renders. No host
  changes required — `Swap:availability` / `Swap:quote` /
  `Swap:execute` surface is unchanged; `Quote.Provider` becomes
  `"okx_solana"` / `"okx_evm"` and `Quote.ProviderLabel` becomes
  `"OKX"`.

## 0.4.39

- **ethrpc v0.2.11 → v0.2.12.** Upstream landed the
  `DoNamedCtx` fix that 0.4.38's `Network.DoRPCNamedCtx` was
  working around (the variadic-packing bug that serialised
  named-params as `"params":[{...}]` instead of `"params":{...}`).
  `Network.DoRPCNamedCtx` reverts to its natural one-liner
  (`r.DoNamedCtx(ctx, method, args)`); the workaround is no
  longer needed. No behaviour change for callers — Solana
  `getAssetsByOwner` and other DAS calls keep working.

## 0.4.38

- **Added: Solana on-chain transaction-history backfill.** The
  `Account:setCurrent` / `Network:setCurrent` side-effect that
  already populated the Dart `Transaction` table for EVM accounts
  (via `modchain_historyByAddress` / `ots_searchTransactionsAfter`)
  now also covers Solana, via
  `getSignaturesForAddress` + `getTransaction` (`jsonParsed`).
  Hosts that already wired up `client.transactions.list(from: …)`
  / `LibwalletClient.txHistoryUpdates` for EVM get the wallet's
  Solana history with no additional changes — the rows just land
  in the same table on the same `tx:history_updated` event. Each
  signature condenses into one row: native SOL transfers and SPL
  token transfers are detected by walking the parsed instruction
  list (system-program `transfer`, spl-token / spl-token-2022
  `transfer` / `transferChecked`); anything else (DEX swaps, NFT
  mints, multi-step program calls) gets surfaced as
  `type: "other"` with the account's net SOL balance delta as the
  amount.

- **Added: `Network.txHistoryProvider`.** New JSON field on the
  Network model (and a `Network.txHistoryProvider()` Go method
  feeding it) so hosts can tell "indexer hasn't returned anything
  yet" from "no indexer implemented on this chain". Stable
  values: `"modchain"` (EVM, primary), `"otterscan"` (EVM,
  fallback), `"signatures"` (Solana), `""` (no provider — Bitcoin
  family, custom chains). Hosts that want to hide the
  transactions tab on chains without indexer support can check
  `network.txHistoryProvider.isEmpty`.

- **Added: `Transaction:backfill` endpoint** /
  `client.transactions.backfill()`. Forces a tx-history sweep for
  the current (account, network) without juggling
  `Account:setCurrent` / `Network:setCurrent` to retrigger the
  side-effect path. Useful for pull-to-refresh in the
  transactions tab, post-import refreshes, and retry-after-blip
  flows. Idempotent — concurrent calls are deduped via the
  in-flight map the existing backfill already uses. Returns
  `{started, provider, reason?}` so the caller can render an
  immediate "Refreshing…" state and know whether to wait for the
  `tx:history_updated` event or fall through (no provider).

- **Fixed: Solana `getAssetsByOwner` and other DAS calls.**
  `wltnet.Network.DoRPCNamedCtx` was routing through
  `ethrpc.RPC.DoNamedCtx`, which has a variadic-packing bug that
  serialised the named-params map as a one-element positional
  array (`"params": [{ownerAddress: "…"}]`) instead of a true
  named object (`"params": {ownerAddress: "…"}`). Helius returns
  `jsonrpc error -32602: invalid type: map, expected a string at
  line 1 column 1` for the wrong shape. Now bypasses the wrapper
  by calling `r.SendCtx(ctx, ethrpc.NewRequestMap(method, args))`
  directly. Unblocks Solana token auto-discovery on every Helius
  endpoint. Upstream fix has been dispatched to the ethrpc
  maintainer; the libwallet-side workaround stays in place
  regardless.

## 0.4.37

- **Docs: cross-device-import recovery flow.** The
  `doc/device_share.md` "Restoring a backup on a fresh device —
  auto-rotation" section now explicitly walks through the
  `RemoteKey:reshare` → `RemoteKey:validate` →
  `Wallet:reshare` sequence with the load-bearing detail that was
  tripping every host wiring this for the first time: the
  wallet's stored `WalletKey.key` is a server-side WalletSign
  session that's `done` once the wallet was created, and calling
  `Wallet:reshare` against it returns `invalid status for wallet
  sign session: done`. The fix is to run `RemoteKey:reshare` +
  `:validate` first to mint a fresh session, then pass the
  resulting id on **both** old-committee and new-committee
  `RemoteKey` `KeyDescription`s. `RemoteKeyApi.reshare`'s
  docstring now spells out that its `key` parameter is the
  `crws-…:crwsv-…` resource id (`WalletKey.key`), NOT the
  `wkey-…` uuid (`WalletKey.id`) — passing the wrong one returned
  a vague "Invalid key" from the server.
  `RemoteKeyValidation.remoteKey`'s docstring carries the
  reshare-with-new-id example inline so the IDE hover surfaces
  it. No runtime change; documentation only.

## 0.4.36

- **Added: device-to-device wallet transfer.** New endpoints
  `Wallet:exportToDevice` (old device, paints a QR),
  `Wallet:exportToDevice:confirm` / `:cancel` (decision callback
  after the user confirms on the source device), and
  `Wallet:importFromDevice` (new device, takes the scanned code).
  Single Spot round trip per transfer, 5-minute single-use
  pairing token, AES-256-GCM payload sealed with a key derived
  from the QR-borne token, includes the wallet JSON + device
  share private keys in one shot so the destination can sign
  immediately without a reshare. Dart surface ships
  `DeviceTransferSession`, `DeviceShareEntry`, and
  `DeviceTransferImportResult` models. Full implementor guide in
  `doc/device_share.md` under the "Device-to-device transfer"
  section.

- **Security: tss-lib v2.2.8 → v2.2.9.** Big upstream hardening
  release covering both DKLs23 and FROST. Highlights: FROST round-2
  shares are now wire-encrypted (X25519 + HKDF + ChaCha20-Poly1305)
  instead of relying on broker-layer encryption alone; FROST nonce
  generation follows RFC 9591 §4.1 verbatim; FROST DKG round 1 has
  identity + sid binding hardened, and resharing carries a
  per-dealer Schnorr PoK on `wi` with deep `Xi` scrub via
  `Key.Zeroize`; DKLs23 signing gets a broker-driven Mul-then-check
  party (`SigningCheckedParty`) with identifiable abort, plus an
  echo-broadcast defense against K_i equivocation, an
  echo-coverage fix that closes the omitted-dealer hole, and
  sid-binding hardening that mixes `T` into keygen/refresh
  sessions; format-magic-byte + hash validation on
  `dklstss.ImportKey`. All-additive on the libwallet side — every
  existing sign / reshare / promote / device-transfer test passes
  against 2.2.9 without code changes.

- **CI: iOS simulator integration tests no longer flake.** The
  "Application … is unknown to FrontBoard" / "Simulator device
  failed to launch" failures that hit ~20% of runs since the
  macos-latest image moved to M-series were two underlying bugs:
  the dart-test workflow's device-type picker landed on iPhone
  XS Max under iOS 18.x (which trips
  `FBOpenApplicationServiceErrorDomain` at launch), and the
  "fresh sim per job" workaround didn't reset the shared
  CoreSimulator service's stale state. Picker now sorts by
  parsed iPhone model number + variant rank
  (base < Plus < Pro < Pro Max) so it always picks the most
  recent iPhone the runtime supports, and the workflow runs
  `simctl shutdown all` + `simctl erase all` + `killall
  Simulator` to reset the service cleanly. Also pinned
  `objective_c` to 9.2.4 in the test_app (pre-arm64e-regression)
  + dropped the test's `path_provider` dependency in favour of
  `Directory.systemTemp` so the objective_c framework never
  enters the iOS build closure.

## 0.4.35

- **Modernized: TSS protocols.** All new wallets are now created
  with modern threshold protocols — DKLs23 for secp256k1
  (Bitcoin / Ethereum / …) and FROST per RFC 9591 for ed25519
  (Solana / Sui / …). The legacy GG18 / eddsatss keygen paths are
  no longer reachable; existing wallets created under those
  protocols keep working (sign + reshare + promote all detect the
  protocol and use the matching primitive). `Wallet.protocol`
  surfaces `"dkls23"` or `"frost"` for new wallets; existing rows
  with empty `protocol` are interpreted per their curve. Modern
  resharing, modern promote, and the ClawdWallet keygen handshake
  all run through the new protocols transparently — no Dart-side
  API change beyond the optional `ChainMigration.curve` below.

- **Added: `ChainMigration.curve`** for the modern `Wallet:promoteMnemonic`
  fan-out. The Go side now dispatches each chain on its curve —
  `"secp256k1"` lands on a DKLs23 wallet (Bitcoin, Ethereum, …) and
  `"ed25519"` lands on a FROST wallet (Solana, Sui, …) — so one
  BIP39 mnemonic can produce wallets on both curves in the same
  call. The Dart model picks the field up automatically when you
  build via `ChainMigration.fromProbeRow(row)`; manual constructions
  should pass `curve: 'secp256k1'` or `curve: 'ed25519'` explicitly.
  Empty defaults to `"secp256k1"` for backwards compatibility with
  pre-modern callers.

- **Added: `SwapQuote.status` + `SwapQuote.statusMessage` + `SwapQuote.isExecutable`.**
  `SwapApi.maxSpendable` previously errored out on two soft-failure
  paths — the wallet's spendable balance can't cover network fee +
  rent, or the provider returned no route at the resolved amount
  (Jupiter's "Failed to get quotes" on dust-sized SOL trades).
  Hosts that built source-list UIs by hiding any asset that
  errored ended up hiding assets the user actually held: e.g.,
  swap most of your SOL → USDC, end up with 0.0061 SOL, and SOL
  disappears from the "from" picker even though the wallet still
  owns it. `maxSpendable` now returns a `SwapQuote` with
  `status == "balance_too_small"` or `status == "no_route"` and a
  human-readable `statusMessage` instead. `isExecutable` returns
  false for these — show the row with the message and skip
  `SwapApi.execute` until the conditions change. `SwapApi.quote` /
  `SwapApi.quotes` still error on no-route (the user is asking
  for a specific trade and a silent no-route would be misleading).

## 0.4.33

- **Changed: transient phplatform errors retry transparently** in
  every libwallet → `Crypto/WalletSign:*` call (`remoteNew`,
  `remoteVerify`, `remoteSign`, `remoteReshare`, `walletkey`'s
  key-list + setGeneratedKey, etc.). HTTP 5xx — including the
  "There was a database error" blip the integration tests have
  been tripping on — retries up to 3 attempts with 500ms / 1s
  backoff. 4xx errors (auth, validation, not-found) pass through
  immediately. Context cancellation aborts the loop. Affects
  runtime callers too, not just tests — a brief backend hiccup no
  longer surfaces as a user-visible error.

## 0.4.32

- **Fixed: Jupiter "Failed to get quotes" on tiny Solana swaps.**
  At small input amounts (typically under ~0.01 SOL), Jupiter's
  RFQ market makers (JupiterZ) will gladly fill the trade — they
  even subsidize the gas — but stacking our 50 bps platform fee on
  top makes the route stop penciling and Jupiter falls back to
  aggregator routes that can't handle the size. The Jupiter
  adapter now retries once without the `referralFee` /
  `referralAccount` params on the specific "Failed to get quotes"
  no-route response. The retry's success path returns a Quote
  with `feeBps: 0` and `referralFee: 0` so the host's approval
  sheet correctly shows "no platform fee on this swap". One extra
  RTT only when the first attempt couldn't route.



- **Added: `Asset.isNative` + `Asset.tokenAddress`** on the Dart
  model (plus matching `IsNative()` / `TokenAddress()` on Go's
  `wltasset.Asset`). Use `asset.isNative` to branch native-vs-token
  instead of inventing a matcher on `Asset.type` / `Asset.symbol`
  / `Asset.name`. libwallet emits `Type: "fungible"` for both
  native and tokens — `Asset.key`'s `.NATIVE` suffix is the only
  invariant native-vs-token signal, and these getters wrap it as
  the canonical predicate.
- **Doc clarification on `Asset.type`** — the field's old example
  list (`"native"`, `"erc20"`, `"spl-token"`) was aspirational;
  the runtime value is always `"fungible"` for balance entries.
  Updated to reflect reality and point readers at `isNative`.

## 0.4.31

- **Added: `client.swap.quotes(...)`** — quote the same swap across
  every available provider for the chain in parallel and get one
  `QuoteAttempt` per provider back. Successful attempts carry a
  `SwapQuote` (with its own `quoteId` ready for `swap.execute(...)`);
  failed attempts carry a typed `SwapError` so the picker UI can
  render `"Jupiter Ultra: Failed to get quotes"` next to
  `"dFlow: 0.00748 SOL → 1.49 USDC"`. The user picks; libwallet
  never silently switches between providers.
- **Changed: `swap.quote(...)` no longer silently falls back from
  Jupiter to dFlow on Solana.** If the primary provider errors,
  the host receives that error directly. Hosts that want
  comparison should call `swap.quotes(...)` instead; hosts that
  want the old "best-effort single quote" behaviour can call
  `swap.quote(provider: 'jupiter_ultra')` then `swap.quote(provider:
  'dflow')` themselves on failure.
- **Changed: Jupiter `HTTP 400 "Failed to get quotes"`** is now
  classified as `no_liquidity` instead of `provider_bad_request`.
  This is semantically correct (it's a routing failure, not a
  malformed request) and matches Jupiter's `HTTP 200` "empty
  transaction" path which already maps to `no_liquidity`. Hosts
  that branch on the error code now see one code for both
  no-route surfaces.

## 0.4.30

- **Fixed: `Swap:quote` / `Swap:maxSpendable` rejected `Asset.Key`-shaped
  token addresses.** Hosts that piped `Asset.Key` (the
  `"solana.mainnet.<mint>"` / `"evm.1.<contract>"` shape returned by
  `Asset:list`) into `tokenIn.address` / `tokenOut.address` got an
  HTTP 400 from Jupiter ("Invalid outputMint") or 1inch — libwallet
  was passing the prefixed string straight through to the aggregator,
  which only accepts bare mints / contracts. The swap entry points
  now strip the `<type>.<chainId>.` prefix; bare addresses pass
  through unchanged. The `"NATIVE"` sentinel works in both forms.

- **Added: `MessageSignRequest.verifyingContractLabel`** — typed-data
  approval sheets can now show `"Uniswap V3: SwapRouter02"` (or
  `"OpenSea: Seaport 1.6"`, `"Aave V3: Pool"`, …) above the raw
  `0x…` for EIP-712 messages whose domain `verifyingContract`
  matches a known address in libwallet's contract registry. Empty
  for unknown contracts — host falls back to the raw address.
  Domain `chainId` is normalised (JSON number, decimal string, hex
  string, `0x`-prefixed) so dApp idiosyncrasies don't matter.
- **Added: `LibwalletClient.contracts.lookup(chainKey:, address:)`**
  — generic registry lookup for hosts that want to label addresses
  at other render sites (effect rows, watch_asset, explorer-link
  rows). Returns a `ContractLabel` (`address`, `label`, `kind`,
  `project`) or `null` for unknown addresses. Same registry that
  backs the typed-data field.
- **Initial registry coverage:** Uniswap V2/V3 routers, Universal
  Router, Permit2; OpenSea Seaport 1.5 + 1.6; Aave V3 Pool;
  Compound V3 Comet (cUSDCv3, cWETHv3); Balancer V2 Vault;
  Curve 3pool. Chains: Ethereum, Base, Arbitrum, Optimism, Polygon,
  Avalanche. Permit2 + Seaport are deterministic-address contracts —
  they resolve correctly across every chain that's in the registry
  without per-chain copies of the entry.

## 0.4.29

- **Added: `Network.addressUrl(address)` + `Network.transactionUrl(hash)`
  helpers on the Dart model.** Pure-sync, return a fully-composed
  block-explorer URL with the right per-chain shape applied —
  `?cluster=<id>` suffix for non-mainnet Solana, `/address/` vs
  `/tx/` paths, `""` when no explorer is resolvable. Hosts no longer
  need to fork the per-chain composition logic to render "tap address
  → open in explorer" affordances on signing-critical rows.
- **Added: `Network.resolvedBlockExplorer`** — populated by libwallet
  with the bare base URL after resolving the `"auto"` sentinel
  against the chain registry. Backs the URL helpers; also useful to
  hosts that compose other URL shapes (`/token/`, `/block/`). Empty
  when no canonical explorer is known (custom chains with nothing
  configured) — hosts should hide the affordance in that case.

- **Added: `Amount.max(decimals)` sentinel — resolved at build time.**
  Pass `Amount.max(...)` as `Transaction.amount` and libwallet's build
  path (`Transaction.Validate`, called by `signAndSend`) substitutes
  `balance - actual-fee` at the latest possible moment using the
  resolved gas estimate of the actual tx contents (recipient,
  calldata). Eliminates the `transactions.maxSendable` →
  `transactions.signAndSend` race where the gas price or balance can
  drift between the two calls — the same `Validate` pass that picks
  the gas number also picks the amount. Native EVM only in this
  release; Bitcoin uses the existing UTXO-pinning path
  (`bitcoinUtxos` + `bitcoinFeeRate` from `MaxSendable`); Solana MAX
  resolution is a follow-up. Wire form: `{"v": "MAX", "e": <decimals>}`
  (or bare `"MAX"` string).
- **Added: `Transaction:maxSendable` accepts `data` (EVM).** When
  set, the EVM path runs `eth_estimateGas` with the calldata to get
  the contract's actual gas cost instead of the 21000 EOA-transfer
  default — the right number for previews of native swaps where the
  default reserved ~10x too little. The placeholder value passed to
  estimateGas (some swap routers revert with `value: 0`) is
  `balance/2`, computed internally; the caller never has to specify
  it. Plain transfers (no `data`) keep the 21000 fast-path with no
  extra RTT. **Prefer `Amount.max` in the actual tx** over computing
  max upfront — same answer with no drift-window between maxSendable
  and signAndSend.

## 0.4.28

- **Added: Solana mainnet token-list auto-discovery on first asset
  list.** The first time `Asset:list` runs for a (mainnet Solana,
  owner) pair, libwallet calls Helius DAS `getAssetsByOwner` with
  `showFungible: true` and seeds the user's `Token` table with the
  fungibles the address actually holds — name + symbol + decimals
  in one round trip, no manual `Token:create` per token. A
  conservative spam filter rejects entries with empty symbol,
  symbol > 12 chars, name > 64 chars (typical link-stuffing
  pattern), or non-positive decimals. Subsequent `Asset:list`
  calls skip the discovery (config flag gated per
  network/owner) and use the cached Token rows for name/symbol
  enrichment. Devnet/testnet are excluded — DAS coverage there
  is patchy.
- **Changed: Solana SPL balances enrich names from the Token table.**
  `SolanaTokenBalances` previously returned `EPjFW.../EPjFW`-style
  truncated mint fallback whenever the embedded curated registry
  didn't recognise a mint. Now the result is overlaid with the
  user's Token-table metadata (populated by the auto-discovery,
  by `Token:create`, or by post-swap registration). So newly-
  acquired tokens — via swap, airdrop, or transfer — surface with
  their proper name without a manual lookup.

## 0.4.27

- **Fixed: balances stayed stale after a successful swap.**
  `Swap:execute` paths through Jupiter / dFlow / 1inch broadcast via
  the aggregator's own HTTP/RPC route and never called
  `wltintf.NotifyTxBroadcast`, so the balance poller didn't get the
  nudge it does after every other broadcast. Both the spent
  (`TokenIn`) and earned (`TokenOut`) balances now refresh within
  ~a second of the swap landing instead of waiting up to 60 s for
  the next polling tick.
- **Added: previously-unknown swap outputs auto-register in the
  user's token list.** When `Swap:execute` lands on a `TokenOut` the
  user has never held before, libwallet inserts a `Token` row with
  the metadata from the swap quote (symbol, decimals) so the new
  asset surfaces in `Token:list` with its name instead of
  "Unknown". Native outputs (SOL / ETH) are skipped. Failure to add
  the token is non-fatal — logged but doesn't fail the swap.
- **Added: `wlttoken.EnsureToken(env, network, address, symbol,
  name, decimals, type)`** — Go-side helper that idempotently
  ensures a Token row exists for `(network, address)`. Currently
  called by the swap path; available for any future caller that
  wants to surface a previously-unknown asset without an explicit
  `Token:create` round trip.

## 0.4.26

- **Fixed: Solana devnet / testnet transaction-explorer links resolved
  to "Transaction not found".** `Network.TransactionUrl` was appending
  `/tx/<hash>` to the explorer base without `?cluster=`, so links to
  explorer.solana.com / solscan.io / solana.fm always queried the
  default cluster (mainnet). Non-mainnet `ChainId`s now get
  `?cluster=<id>` suffixed; mainnet stays bare.

## 0.4.25

- **Added: `LibwalletClient.wallets.createAgentWallet`** — one
  high-level call that opens the server-side `Crypto/WalletSign:newAgent`
  session (filling in `mobile_spot_id` from libwallet's own Spot
  client) and drives the 3-party EdDSA keygen ceremony to completion.
  Returns a `CreateAgentWalletResult` with the new wallet id + Solana
  address. The host passes its existing `AtOnline` session in as
  `api:` so libwallet doesn't have to manage bearer tokens. Replaces
  the previous "do four things in a row from the screen" flow.
- **Removed: `info.spotId()` / `Info:spotId` endpoint.** Hosts no
  longer need to read the local Spot TargetId — `createAgentWallet`
  fills it in internally. The shape of the previous flow (host reads
  spot id, app posts newAgent, app calls initiateKeygen) collapsed
  to a single call.
- **Added: dependency on `atonline_api` ^0.5.0** (passed in by the
  host; libwallet does not store or refresh tokens).

## 0.4.24

- **Added: `LibwalletClient.clawdWallet.pair(url)`** — verifies a
  ClawdWallet pairing URL (`tibane://pair?agent=...&token=...`) by
  handshaking with the agent over Spot and returns the verified
  `AgentIdentity` (`agentSpotId`, `suggestedName`, `agentVersion`,
  `capabilities`). Used as the deep-link replacement for the manual
  "paste agent_spot_id" field on the Create-agent-wallet flow. The
  app hands a URL string in; libwallet drives the entire Spot
  handshake. Failures throw typed `PairingException` subclasses —
  `PairingURLMalformedException`, `PairingAgentUnreachableException`
  (15s timeout), `PairingTokenInvalidException`,
  `PairingTokenExpiredException`, `PairingTokenConsumedException`,
  `PairingBadRequestException`, and
  `PairingIdentityMismatchException` (security: response's
  `agent_spot_id` ≠ URL `agent` param). Wire contract:
  `tibaneapp/docs/clawdwallet-pairing.md`.

## 0.4.23

- **Fixed: `libwalletPackageVersion` was stuck at `0.4.20` in the
  0.4.21 and 0.4.22 publishes.** The bump for those releases only
  touched `pubspec.yaml`; the constant in `lib/src/version.dart`
  was never updated, so `LibwalletClient.initialize` would trip
  its stale-binary mismatch check at runtime against the bundled
  native library. Republished with both files in sync. Use
  `dart run tools/bump_version.dart <version>` (not a hand edit)
  to keep them locked.

## 0.4.22

- **Added: `info.spotId()`** returns the local Spot TargetId
  (`k.<base64url>`). Hosts pass it into `Crypto/WalletSign:newAgent`
  as `mobile_spot_id` so the policy module includes the mobile in
  the canonical peers list for the keygen ceremony.
- **Changed: `peers[].id` wire tag** (was `spot_id`) on
  `Wallet:initiateKeygen` and `Wallet:joinSign`. Aligns with
  tss-lib's `MessageWrapper_PartyID` protobuf JSON tag so wdrone
  can unmarshal peers directly into `tss.SortedPartyIDs`.

## 0.4.21

- **Added: `Wallet:initiateKeygen` + `Wallet:joinSign`** for the
  ClawdWallet skill-gated agent-wallet protocol. `initiateKeygen` is
  the keygen leader — it sends `walletsign/<sid>/init` to each peer in
  the committee with the canonical InitPayload, then runs the local
  EdDSA keygen as a share holder. `joinSign` is the joiner side of the
  threshold-sign ceremony (mobile is not in the sign committee for
  ClawdWallet; the agent leads). PartyID.Key is taken from the
  peer-supplied `key` field, matching wdrone's existing convention.

## 0.4.20

- **Fixed: `Account:signAndSendTransaction` (Solana) failed
  with "failed to decode account address" whenever the wallet
  UI was on a non-Solana network.** `acct.Address` is the
  network-specific display string and becomes `"N/A"` off
  Solana, so basing the slot lookup on it broke any host that
  hadn't called `networks.setCurrent` for a Solana cluster
  first. Read the raw 32-byte pubkey from the stable
  `acct.Pubkey` field instead.

## 0.4.19

- **Fixed: Solana `Account:signAndSendTransaction` posted to
  whatever the wallet UI was currently showing** — typically an
  EVM RPC, which then returned
  `The method sendTransaction does not exist`. The send path
  now picks an actual Solana network: if `CurrentNetwork` is
  already a Solana cluster (so a user testing on devnet keeps
  that selection) it's preserved, otherwise the default Solana
  mainnet entry seeded by `MakeDefaultNetworks` is used.

## 0.4.18

- **Fixed: Solana sponsored transactions silently lost the
  owner's signature.** `Account:signTransaction` /
  `signAndSendTransaction` wrote the signature unconditionally
  into signature slot 0. For sponsored txs the relay (fee
  payer) holds slot 0 and the wallet owner is at slot 1+ — so
  the owner's signature clobbered the relay's slot, the relay
  re-signed slot 0 with its own key (overwriting the owner's),
  and the tx hit Solana with slot 1 still zeroed and got
  rejected with "missing signature for account 1". libwallet
  now walks the message's account-keys array to find which
  slot matches the signer's pubkey and writes there. Handles
  both legacy and v0 versioned messages. Pubkeys that aren't
  required signers for the transaction are rejected.

## 0.4.17

- **Fixed: the FFI transport only worked on macOS.** The
  default library loader unconditionally opened
  `liblibwallet.dylib`, so iOS, Android, Linux, and Windows
  builds either failed to find a library or loaded a stale
  one. Now picks the right thing per platform:
    - iOS uses `DynamicLibrary.process()` (bridge symbols are
      statically linked into the host binary via
      `LibwalletBridge.m`; there is no `.dylib` to dlopen);
    - Android constructs the versioned per-ABI filename
      `liblibwallet-android-<abi>-v<version>.so` that
      `hook/build.dart` actually ships;
    - macOS / Linux / Windows use the conventional
      `liblibwallet.{dylib,so}` / `libwallet.dll`.
  Unknown platforms or ABIs raise `UnsupportedError` instead
  of silently failing.

## 0.4.16

- **Fixed: bitcoin "send max" intermittently failed with
  insufficient-funds at signAndSend** even when the
  `maxSendable` value was correct. Two races contributed:
  1. Math mismatch — `maxSendable` budgeted vsize for 1 output
     (max-send → no change), but `signAndSend`'s coin-selection
     guard assumes 2 outputs (recipient + change). For an
     exact-max send, build's fee was strictly larger and
     `change` went negative.
  2. Fee-rate drift — both calls independently asked
     `estimatesmartfee`, and a different reading between them
     would push the math out of agreement.

  Fix bundles two complementary parts:
    - `MaxSendableResult` now exposes `bitcoinUtxos` +
      `bitcoinFeeRate` carrying the exact selection + sat/vB
      it computed against.
    - `UnsignedTransaction` accepts `bitcoinFeeRate` (`utxos`
      already existed). When set, the build path skips the
      `estimatesmartfee` RPC and uses the pinned values.
    - New convenience `UnsignedTransaction.maxSend(m, to: ...)`
      threads both fields automatically — recommended path
      for any "Send Max" button.
    - `maxSendable` now budgets at 2-output vsize so the
      coin-selection check passes; build emits a 1-output tx
      and the small ~31 vbyte × rate overestimate goes to
      the miner. No special-casing needed elsewhere.
- **New: `priority` field on `Transaction:maxSendable` + the
  existing `priorityLevel` on `Transaction` now drives bitcoin
  fee selection.** Map: `"low"` → `estimatesmartfee` target 144
  blocks (cheap), `""` / `"medium"` → 6 (default), `"high"` →
  2 (fast). Call `maxSendable` twice with different priorities
  to power a "cheap vs fast" comparison UI; pass the chosen
  result through `UnsignedTransaction.maxSend` and the actual
  send uses the same fee budget. EVM and Solana semantics
  unchanged (Solana already used `priorityLevel` for
  ComputeBudget pricing).

## 0.4.15

- **Fixed: `transactions.maxSendable` returned 0 right after a
  send.** The bitcoin path was still scanning only `m/0` while
  `signAndSend` had moved to both chains in 0.4.10 — change
  UTXOs landed on `m/1` and were invisible to maxSendable.
  Switched to the same combined fetch `signAndSend` uses.
- **Performance: collapsed two bitcoin UTXO fetchers into one.**
  Coin selection, max-sendable, listUTXOs, sign-raw, and the
  simulate dry-run all now read from a single
  `modchain_assets` call. Previously some paths additionally
  hit `modchain_lookupTxoBIP32` per chain just to discover the
  next change index — which becomes meaningful overhead on
  wallets with hundreds of historical outputs. Next-change-
  index is now derived from the same unspent set's `m/1`
  entries (see `nextChangeIndex` for the fully-spent-history
  caveat).

## 0.4.14

- **Fixed: every bitcoin-family `signAndSend` failed with `-25
  bad-txns-inputs-missingorspent` since BTC support shipped on
  Apr 14.** `parseTxoRef` reversed the txid bytes before storing
  them in `BtcTxInput.TXID`, but outscript also reverses TXID
  at marshal time (its convention is "TXID stored in displayable
  / big-endian form, wire reversal happens at serialize"). The
  double-reverse meant every broadcast tx referenced a bogus
  txid that was the modchain-reported id with its bytes flipped
  — and the litecoin / bitcoin / dogecoin / monacoin / bitcoin-
  cash node correctly rejected it because no such UTXO exists.
  All previous `bad-txns-inputs-missingorspent` reports
  attributed to "modchain reindex lag" or "stale UTXO state"
  were really this bug. The 0.4.12 in-memory tracker and 0.4.12
  spent-filter remain useful but were never the actual fix.
- **Same byte-order bug fixed in `SignRawBitcoinTx`** (mpurse /
  Counterparty path): wire-decoded TXIDs were reversed before
  the modchain ownership lookup, making every input report as
  "not owned by this account". Removed the reverse.
- **Regression test pins the byte-order convention** so a future
  refactor that flips `parseTxoRef` back to the old behaviour
  fires loudly at test time, not in production.

## 0.4.13

- **Diagnostics: bitcoin broadcast errors now carry the inputs +
  raw tx hex.** When `sendrawtransaction` rejects a tx (e.g.
  `bad-txns-inputs-missingorspent`) the error message now
  includes the full `(txid:vout)` list libwallet selected and
  the hex-encoded transaction. Without these, reproducing the
  failure required guessing which UTXO modchain reported but
  the bitcoin node disagreed about. Format:
  `sendrawtransaction: <upstream> (inputs=a:0,b:1 rawhex=...)`.

## 0.4.12

- **Fixed: bitcoin-family `signAndSend` errored with `-25
  bad-txns-inputs-missingorspent`** in two distinct cases:
  1. modchain returning a `txo[]` entry with a non-null `spent`
     field. Fetch path now drops anything with a populated
     `spent` value before coin selection sees it.
  2. Back-to-back sends. Send #1 spends UTXO A and creates
     change UTXO B; send #2 issued seconds later picked A
     again because modchain hadn't reindexed past send #1's
     mempool tx, and the broadcast failed because the bitcoin
     node knew A was already spent.
- **New: in-memory UTXO tracker** that bridges the
  modchain-reindex gap. After every successful broadcast it
  records the inputs that were just spent + the change UTXO
  that was just created (with the broadcast tx hash filled in).
  The next coin-selection call layers this on top of modchain's
  response — drops the spent ones, injects the pending change.
  TTL: 1 hour. When modchain catches up the matching pending
  entry auto-prunes (the modchain ground truth replaces our
  local copy). Process-local state — survives within one
  libwallet session, lost on restart (by which time modchain is
  current anyway). Lets a user fire several bitcoin sends in a
  row without waiting for confirmations between them.

## 0.4.11

- **Fixed: bitcoin-family `signAndSend` errored with "pubkey of
  type *ecdsa.PublicKey does not support pubkey:comp export"**
  on the first spend that touched a non-`p2wpkh` UTXO (legacy
  `p2pkh` or wrapped-segwit `p2sh:p2wpkh`). The TSS input
  signer's `Public()` returned `*ecdsa.PublicKey`, but
  outscript's witness builder requires a type that implements
  `SerializeCompressed()`. Returns `*secp256k1.PublicKey`
  directly now (which has the method natively). Latent since
  forever; surfaced by 0.4.10's m/0+m/1 coin selection because
  before then we only ever spent receive-chain p2wpkh outputs.

## 0.4.10

- **Fixed: bitcoin-family `signAndSend` could only spend receive-
  chain UTXOs.** Coin selection used to fetch only `m/0` —
  anything that landed on a change address (`m/1/i`) showed up in
  the balance but couldn't be spent until it happened to land on
  a future receive address. `buildBitcoinTx` now scans both
  chains via a single `modchain_assets` call and signs each
  input with the right key derived from its own path
  (`m/0/*` vs `m/1/*`).
- **Fixed: bitcoin-family fee under-payment with mixed-shape
  inputs.** Per-input vsize is now read from the actual script
  type (`p2wpkh` ≈ 68 vb, `p2sh:p2wpkh` ≈ 91, `p2pkh` ≈ 148)
  instead of assuming every input is `p2wpkh`. A wallet that
  received funds at a legacy address mixed with segwit no
  longer broadcasts an under-paid tx that stalls in the mempool.
- **`account.findAccount` fallback by network-derived address.**
  Frontends often hand back the displayed `Account.address`
  (which is the current network's derived form, e.g. `ltc1...`)
  as `from`, but the DB column still holds the creation-time
  address. `FindAccount` now derives each candidate's address
  for the current network and matches — fixes
  `LibwalletException(404): file does not exist` on
  `Transaction:maxSendable` (and any other `from`-resolving
  endpoint) when called from a non-EVM chain.
- **Fixed: bitcoin-family `Asset:list` (cont.)** — reverted the
  0.4.9 lookupTxoBIP32 sum back to `modchain_assets` now that
  the backend merges receive + change correctly. Single RPC,
  same source of truth as the rest of the bitcoin path.
- **`txo.path` accepted alongside legacy `i`/`branch`.** Newer
  modchain emits `path: "m/0/0"` only; the wallet now reads the
  trailing segment for the BIP32 child index and falls back to
  the legacy `i` field when present.
- **New: `accounts.listUTXOs(id, network: ...)`** — returns
  every spendable UTXO the bitcoin-family account holds across
  receive + change, ordered largest amount first. Each entry
  carries `txo`, `path`, `amount`, `script`, `address`, and
  `height`. Pair with the new `utxos` field on
  `UnsignedTransaction` to power a manual coin-selection
  picker.
- **New: `UnsignedTransaction.utxos: List<String>?`** — when set
  on a `bitcoin_transfer`, libwallet skips greedy auto-selection
  and uses exactly the supplied `"<txid>:<vout>"` entries
  (each verified to be owned). Empty / null preserves the
  auto-selection behaviour.
- **`transactions.simulate(...)` for bitcoin: dry-run preview.**
  When the tx hasn't been built yet (no `raw`), the simulator
  runs the same coin-selection + fee math `signAndSend` would,
  stops short of signing, and returns the planned shape:
  inputs with resolved `amount` + `address` + `path`,
  recipient + change outputs with addresses, fee in sats, and
  the new `bitcoinChange` and `bitcoinVSize` fields. Honours
  the manual `utxos` selection so a manually-picked spend
  previews exactly what it'll send. Decode-from-`raw` path
  unchanged.

## 0.4.9

- **Fixed: Bitcoin-family `Asset:list` reported zero balance even
  when the xpub held funds.** `bitcoinBalance` was calling
  `modchain_assets` with the account xpub. That endpoint can
  return `balance:0 / txo:null` for some xpubs even when
  spendable UTXOs exist at the standard `m/0` / `m/1` paths
  (observed on Litecoin: a wallet with 0.1 LTC at `m/0/0`
  surfaced as 0 in `Asset:list` while every other libwallet
  bitcoin path — sign, max-sendable, next-address — saw the
  funds correctly because they all use `modchain_lookupTxoBIP32`).

  Switched xpub balance queries to sum
  `modchain_lookupTxoBIP32(m/0)` + `(m/1)`, which is now the
  single source of truth for bitcoin-family balance / signing /
  max across the whole library. Plain-address fallback (used by
  view-only accounts with no xpub) keeps `modchain_assets` since
  that path works for single addresses. Amounts stay in satoshis
  via `outscript.BtcAmount`, so no float drift.

## 0.4.8

- **New: `accounts.addressFormats(id, network: ...)`** — returns
  every receive-address shape available for a Bitcoin-family
  account on the given chain, ordered by display preference
  (modern first). Use it to power a "show my address as Native
  SegWit / SegWit-wrapped / Legacy / …" picker, or to display
  every form a counterparty might use to send funds (the backend
  already watches every key type, so funds received at any of
  these forms land in the same balance).

  Per-chain coverage:
  - bitcoin → Native SegWit (`bc1...`), SegWit-wrapped (`3...`),
    Legacy (`1...`)
  - litecoin → Native SegWit (`ltc1...`), SegWit-wrapped (`M...`),
    Legacy (`L...`)
  - monacoin → Native SegWit (`mona1...`), Legacy (`M...`)
  - bitcoin-cash → CashAddr (`bitcoincash:...`)
  - dogecoin → Standard (`D...`)

  The first entry's `isDefault` is true and matches the address
  shown in `Account.address` for that chain — so a frontend
  switching from `Account.address` to the picker sees the same
  primary address. Pinned by a Go test that asserts byte-equality
  between `AddressFormats[0].address` and the canonical
  `bitcoinAddress()` output, so the default entry can never
  silently drift from the rest of libwallet.
- **New Dart models `AddressFormat` and `AddressFormatsResult`**,
  exported from the top-level barrel.

## 0.4.7

- **Fixed: every EVM `signAndSend` without a prior `validate` call
  errored with "invalid maxFeePerGas".** The fee-population block
  (MaxFeePerGas / MaxPriorityFeePerGas / Nonce / Gas) lived only
  inside `Transaction:validate`, so a Dart caller that built an
  `UnsignedTransaction` and shipped it straight to `signAndSend`
  reached signing with empty fee fields. `signAndSend` now runs
  `validate` as its first step (idempotent — only fills empty
  fields). Side benefit: closes a latent bug where an
  `erc20_transfer` built without `validate` would have signed with
  the recipient address as `to` instead of the token contract.
- **Fixed: `swap.maxSpendable` for SOL → SPL handed back amounts
  Jupiter would reject** when the user didn't already hold the
  output mint. Jupiter / dFlow auto-inject
  `createAssociatedTokenAccount` for the destination, costing
  ~2,039,280 lamports of rent paid by the taker. The previous max
  reserved only the system-account rent, leaving the wallet too
  tight to cover the new ATA — Jupiter then returned HTTP 400
  "Failed to get quotes". Now: when the input is native SOL and
  the user has no ATA for the output mint, the output ATA's
  rent-exempt minimum is subtracted from the resolved max
  (probed live via `getTokenAccountsByOwner` +
  `getMinimumBalanceForRentExemption`, with a canonical fallback).
  Doesn't apply to non-Solana chains, native→wSOL, or when the
  user already holds the output mint.

## 0.4.6

- **New: `swap.maxSpendable(...)`** — returns the same `SwapQuote`
  shape as `swap.quote()`, automatically resolved to the largest
  `tokenIn` amount the account can spend. `quote.amountIn` carries
  the resolved value so the UI can render "MAX → 1.234 SOL"
  alongside the standard quote display. Native input reserves the
  network fee + (Solana) rent-exempt minimums; token input returns
  the full balance because gas is paid in the chain's native
  currency. Returns `invalid_request` if the resolved max is zero.
- **New: `"MAX"` sentinel on `swap.quote(amountIn: ...)`.** Same
  end result as `swap.maxSpendable` — the libwallet side resolves
  the max amount before issuing the upstream quote, so a Max
  button in a swap form can wire straight to `quote()` without
  branching on a separate code path.
- **`transactions.maxSendable()` now supports tokens.** Previously
  errored with "v1 supports native assets only" for any token
  asset. SPL (Solana) and ERC-20 (EVM) now return `max == balance`
  (fees are paid in native currency, so the full token balance is
  spendable). The `fee` field reports the *native-currency* fee a
  token transfer would cost so the UI can warn when the user
  doesn't have enough native to cover gas.

## 0.4.5

- **Fixed: every Solana swap quote crashed with `404 Not Found` from
  Jupiter Ultra.** Jupiter's `/ultra/v1/order` endpoint accepts only
  `GET` with query parameters; we'd been POSTing JSON since the
  swap feature shipped. Switched to GET with `url.Values`;
  `/execute` stays POST (the signed transaction blob doesn't fit a
  query string). The httptest-backed adapter test is now pinned to
  GET so a future regression fires loudly instead of silently
  404'ing in production.
- **Improved: surface Jupiter routing errors verbatim.** When
  Jupiter returns HTTP 200 with `transaction:""` (insufficient
  funds, no route, slippage too tight) the adapter now passes
  through the upstream `errorMessage` instead of the generic
  "Jupiter returned an empty order".

## 0.4.4

- **New: `Token:listCurated` endpoint + `tokens.listCurated(network)`
  Dart method.** Returns a vetted list of well-known tokens per
  chain (USDT / USDC / DAI / WBTC / WETH / LINK / UNI on EVM
  mainnet, USDC / USDT / SOL / mSOL / JUP and ~650 other Jupiter-
  verified mints above $1M mcap on Solana mainnet, plus
  hand-curated entries upstream feeds don't carry — notably
  `DRtvTCzfiKGhCVREmBbZdN9sB8PHeq9KdRZ3VmFhpump` ("Tibane Thecat",
  $ChiefPussy)). Frontend use cases:
  - "Swap to X" dropdown without asking the user to paste a
    contract address.
  - Map an unrecognized mint / contract in the user's balances to
    its `symbol` + `logoURI` + `tags`.
  - Pass `"<type>.<chainId>"` form (same shape `Asset.network`
    returns — e.g. `"evm.1"`, `"solana.mainnet"`).
- **New Dart model `CuratedToken`** with `chainKey`, `address`,
  `symbol`, `name`, `decimals`, `type`, `logoUri`, `coingeckoId`,
  `cmcId`, `tags` + `isStablecoin` / `isWrapped` convenience
  getters. Exported from the top-level barrel.
- **Data source**: embedded JSON per chain (go:embed), refreshed at
  release time via `go generate ./wlttoken/curated/...` which pulls
  Uniswap's default list for EVM and Jupiter's verified feed for
  Solana. No runtime external fetch, no API keys. Hand-curated
  overlays merge on top of the generated base.
- **SPL balance enrichment**: on Solana, `Asset:list` now reads
  `name` / `symbol` from the curated registry when the mint is
  well-known. USDC on Solana used to surface as
  `Symbol="EPjFWd"` / `Name="EPjFWdd5..."`; now surfaces as
  `Symbol="USDC"` / `Name="USD Coin"`. Unlisted mints keep the
  previous truncated display.
- **Chains seeded on day 1**: EVM 1 / 10 / 56 / 137 / 324 / 8453
  / 42161 / 43114 + Solana mainnet. Gnosis (100), Fantom (250),
  Linea (59144) are registered with empty lists — Uniswap doesn't
  cover them; to be filled by an alternative feed or overlay in a
  follow-up.

## 0.4.3

- **Fixed: `Asset:list` crashed with `-32602 Invalid param: WrongSize`
  on Solana** for any wallet whose account is secp256k1
  (EVM-flavoured). `Account.UpdateAddressForNetwork` was blindly
  base58-encoding the 33-byte compressed secp256k1 pubkey as if it
  were a 32-byte ed25519 point; Solana's `getBalance` then rejected
  the oversized pubkey. Non-ed25519 accounts on a Solana network
  now resolve to `Address="N/A"` (same convention EVM / Bitcoin
  use for ed25519 accounts) and the balance call is skipped.
- **Fixed: `Swap:availability` reported every Solana wallet as
  `unsupported_chain`.** The live Solana network row uses
  `ChainId="mainnet"` (set by `wltnet/api.go`), but the
  availability gate only accepted Solana's internal cluster name
  `"mainnet-beta"`. The Swap button was hidden on Solana as a
  result. Gate now matches the real stored ChainId.

## 0.4.2

- **Fixed: `eth_sendTransaction` approval crashed with "failed to get
  env"** before signing. The transaction-sign approval handler was
  passing `*env` (whose embedded context is the bare psql sqlCtx) to
  `Transaction.SignAndSend`, which expects an apirouter context so it
  can extract the env. Now passes the original apirouter context.
  This also clears the cascading "unexpected end of JSON input" the
  dApp side reported — that was the dApp's parser choking on the
  stringified upstream error.
- **Fixed: `personal_ecRecover` returned RPC error -32601** ("method
  does not exist"). The previous default-relay path forwarded it to
  the chain's JSON-RPC node, but `personal_ecRecover` is a wallet-
  side operation and most public nodes don't implement it. Now
  handled locally: applies the EIP-191 prefix, runs ECDSA recovery,
  returns the EIP-55 address. Accepts both `{27, 28}` and `{0, 1}`
  v bytes, matching MetaMask / ethers / viem tolerance.
- **Fixed: `wallet_switchEthereumChain` crashed loading the approval
  back out of psql** with `math/big: cannot unmarshal "1.74…e+76"
  into a *big.Int`. `Account.IL` (the BIP32 intermediate value) was
  emitted as a raw JSON number, lost precision through float64 in
  the `any` roundtrip the request loader does, then failed to
  unmarshal. `Account` now has custom `MarshalJSON` /
  `UnmarshalJSON` that emit IL as a JSON string and parse the
  string-or-number / scientific-notation forms on the way back in.

## 0.4.1

- **`Wallet:probeActivity`** — new endpoint for mnemonic-backed
  wallets. Walks the BIP44 standard derivation paths for every
  supported chain (BTC BIP44 + BIP84, LTC BIP84, MONA BIP44 + BIP84,
  BCH BIP44, DOGE BIP44, EVM mainnet, Solana Sollet + Phantom
  conventions) and probes each candidate's RPC in parallel for
  on-chain activity. Returns one row per candidate with the derived
  address, pubkey, raw balance, and a `hasActivity` flag. Host UI
  uses this to auto-select which chains to migrate; per-candidate
  RPC errors land on `row.error` so one upstream failure doesn't
  fail the whole scan.
- **`Wallet:promoteMnemonic`** — new endpoint. Migrates a mnemonic
  wallet into N fresh MPC wallets, one per chain the caller picked
  from the probe output. Each migration derives the mnemonic at the
  chain's BIP32 path (full hardened BIP32 for secp256k1 via
  `ecckd.Derive`; Sollet seed[:32] / SLIP-0010 for ed25519) and
  runs TSS resharing on the resulting privkey. The source mnemonic
  wallet is NOT modified — the caller validates each migrated
  wallet, then deletes the source separately. secp256k1 source
  only in this release; ed25519 mnemonic migration is a follow-up.
- **Dart models added**: `ProbeActivityRow`, `ChainMigration`.
  `ChainMigration.fromProbeRow(row, stripAddressSuffix: true)`
  drops the trailing `/0/0` address-suffix so migration lands at the
  BIP44 account level (`m/44'/60'/0'`) instead of a specific
  leaf address — preserves the ability to derive child receive /
  change addresses from the new MPC wallet.
- **Test vectors locked in** (`wltwallet/bip44_vectors_test.go`,
  `derivation_test.go`): the user-supplied BTC / EVM / BTC-segwit /
  Solana addresses for two reference mnemonics pin the derivation
  math so a future change can't silently land imports on the wrong
  address and lose user funds.
- **Existing mnemonic import sign path unchanged** in this release —
  the mnemonic wallet still signs at the BIP32 master, so direct
  signing from a mnemonic wallet won't match MetaMask / Phantom
  addresses. Users hitting that: run `Wallet:probeActivity` then
  `Wallet:promoteMnemonic` to get proper per-chain MPC wallets, and
  sign from those. The direct-sign path will be rewritten to use
  Account-level derivation paths in a follow-up.

## 0.4.0

- **Import existing wallets: raw private keys + BIP39 mnemonics, with
  promote-to-MPC.** Three new endpoints on `client.wallets`:

  - `importPrivateKey({privateKey, curve, name, keys})` — accepts
    `0x`-prefixed hex, bare hex, or Bitcoin-family WIF (auto-sniffed;
    WIF only for `secp256k1`). The imported wallet is stored as a
    1-of-1 share with a new `RawKey` content type and is signable
    immediately — no TSS rounds, just direct `crypto/ecdsa` /
    `crypto/ed25519`.

  - `importMnemonic({mnemonic, passphrase, curve, name, keys})` —
    auto-detects the BIP39 wordlist (English, Japanese, Korean,
    Spanish, Chinese Simplified / Traditional, French, Italian, Czech)
    and stores the decoded entropy + the detected language tag, NOT
    the raw mnemonic string. That lets the same backup be re-rendered
    in any other language for display, while keeping the seed
    derivation stable (BIP39's PBKDF2 is sensitive to the literal
    mnemonic, so the original language must drive sign-time
    derivation). Optional BIP39 passphrase supported.

  - `promote(walletId, {oldKeys, newKeys, threshold})` — converts an
    imported 1-of-1 wallet into a normal N-of-T TSS wallet via
    tss-lib's resharing protocol. The master pubkey and chaincode
    are preserved (the wallet's address does NOT change) — only the
    storage of the signing key changes from "single share, full
    privkey" to "M shares with T-threshold reconstruction". After
    promote the imported share row is deleted; the wallet looks
    identical to a freshly-created TSS wallet. **secp256k1 only**
    in this release; ed25519 promote is a follow-up.

  All three reuse the existing `KeyDescription` encryption layer
  (`Password`, `StoreKey`, `RemoteKey`, `Plain`) — `RawKey` /
  `Mnemonic` are *content* types, the encryption-at-rest mechanism
  is orthogonal. So importing with `Keys: [Password(...)]` works
  out of the box.

  Both curves on day 1 for the import path: `secp256k1` (EVM /
  Bitcoin family) + `ed25519` (Solana).

## 0.3.32

- **iOS: ship as `.xcframework` (Apple's recommended format).** The
  podspec's `prepare_command` now wraps the per-SDK static archives
  into `libwallet.xcframework` via `xcodebuild -create-xcframework`,
  and the spec switches from `vendored_libraries` to
  `vendored_frameworks`. CocoaPods picks the right slice for the
  active SDK at build time, eliminating the wrong-SDK
  "ignoring file ... built for iOS [Simulator]" warning the previous
  layout emitted on every link. `-force_load` is still required
  because the FFI entry points are dlsym'd, but it now reaches into
  the xcframework's source slice (which exists from `pod install`
  onward) — Xcode's link-phase input validation runs before the
  CocoaPods Copy XCFrameworks build phase, so referencing the
  build-time copy path errored with "Build input file cannot be
  found" even though the file would exist by link time.

## 0.3.31

- **Fixed: `personal_sign` / `eth_signTypedData_v3` / `_v4` returned
  DER, not Ethereum wire format.** ecrecover, viem.verifyTypedData,
  ethers.verifyMessage, OpenSea, Snapshot, Permit2, MetaMask test-dapp's
  Recover button — every off-chain Ethereum signature verifier — would
  reject the output with "Invalid signature v value" or a silent
  address mismatch. Now produces the canonical 65-byte form
  R(32) || S(32) || V(1) where V ∈ {27, 28} via the new
  `wltacct.SignEthereumDigest` helper, which post-processes the TSS
  signer's DER output (parse → bruteforce recovery code → repack).
  Same fix applied to the host-direct `Account:signMessage` flow with
  `Mode: "evm"` / `"personal_sign"`. EIP-155 chain-id adjustment is
  intentionally NOT applied — that lives in the on-chain transaction
  signing path; off-chain flows always use legacy v.

## 0.3.30

- **`Info:version` now exposes the release tag.** New `version` field
  alongside `dateTag` / `gitTag`, populated from the `v*` tag the
  binary was built from (empty on dev / non-tagged builds). The Dart
  wrapper got a typed `client.info.versionInfo()` returning a
  `VersionInfo` (version + gitTag + dateTag) for diagnostics; the
  long-broken `client.info.version()` now correctly returns the
  release-tag string instead of the toString'd map.

- **Runtime version-mismatch detection (with release-mode rejection).**
  `LibwalletClient.initialize` asynchronously calls `Info:version` and
  compares it against the hardcoded `libwalletPackageVersion` constant.
  Result is exposed as `client.ready` (a `Future<void>`):
  - **Debug/test Dart VM** (`dart.vm.product=false`): mismatch logs an
    actionable warning via `dart:developer` and `ready` completes
    normally — debug runs of the in-tree test app can iterate against a
    locally-built binary without ceremony.
  - **Release Dart VM** (AOT, `dart.vm.product=true`): `ready` rejects
    with a `StateError` carrying the same message. Apps should
    `await client.ready` after `initialize` and surface a fatal-error
    UI on failure — operating with mismatched wire shapes is what
    causes events to arrive as `UnknownPendingRequest`, sign approvals
    to error with "keys are required", etc.

  Catches the same class of bug across iOS (skipped `pod install`),
  Android (stale build-hook cache), and macOS/Linux/Windows.

- **Fixed: build-time `-X` ldflags targeted the wrong package.** The
  `Makefile` and `build.yml` had been passing `-X main.dateTag=...` /
  `-X main.gitTag=...` for the entire history of the project, but
  those variables live in `wltbase`. The `-X` was a silent no-op —
  every release binary shipped with empty `dateTag` / `gitTag`.
  Corrected to use the fully qualified package path; release binaries
  built on or after this commit return populated values from
  `Info:version`. Also propagated the ldflags to the c-shared /
  c-archive Dart-FFI builds, which had no version metadata at all.

- **Release tooling: `dart/tools/bump_version.dart`.** One command
  (`dart run tools/bump_version.dart --patch` / `--minor` / `--major`
  / explicit `X.Y.Z`) rewrites both `pubspec.yaml` and
  `lib/src/version.dart` — the two files that have to move in
  lockstep for the runtime mismatch check to work. CI runs the
  script's `--check` mode on every push so a release commit that only
  touches `pubspec.yaml` fails fast.

## 0.3.29

- **CI publish workflow: install BOTH Flutter and Dart.** v0.3.28
  switched from `dart-lang/setup-dart` to `subosito/flutter-action`
  so the publish job had Flutter on PATH (needed once the package
  pinned a Flutter SDK lower bound). But Flutter's bundled Dart does
  not configure pub.dev OIDC credentials, so `dart pub publish --force`
  hung indefinitely waiting for an interactive auth flow. Install the
  Dart SDK action *after* Flutter so its credential plumbing is the
  one in effect.

## 0.3.28

- **CI publish workflow: install Flutter alongside Dart.** Once the
  package declares a Flutter SDK lower bound (added in 0.3.27), plain
  `dart-lang/setup-dart` rejects `dart pub get` with "libwallet
  requires the Flutter SDK, version solving failed". Switch the publish
  step to `subosito/flutter-action` so the Flutter+Dart SDK pair is
  available on PATH. Cuts a no-op release after v0.3.27 because the
  workflow file used at publish time is the one snapshot-bound to the
  triggering tag, so the fix only takes effect on a fresh tag push.

## 0.3.27

- **pubspec: declare a Flutter SDK constraint.** Required by pub.dev
  whenever `flutter.plugin.platforms` is set; published as a no-op
  release after v0.3.26 was rejected at validation. v0.3.26's
  GitHub Release assets remain valid for any pinned consumer.

## 0.3.26

- **Build hook: invalidate the binary cache on a Dart upgrade.**
  The `hook/build.dart` cache filename was version-agnostic
  (`liblibwallet-android-arm64.so`), so a previously cached binary kept
  serving stale code after `dart pub upgrade` — the Dart layer would
  decode events using the new shape while the loaded `.so` / `.dylib`
  still emitted the old shape. Most visible failure: post-0.3.24
  signing events arriving with pre-unification type strings like
  `sign_typed_data` instead of `message_sign`, falling through to
  `UnknownPendingRequest`. Cached filenames now embed the package
  version (`liblibwallet-android-arm64-v0.3.26.so`); the next
  `dart pub get` after this upgrade re-downloads the matching binary.

- **iOS: ship as a Flutter FFI plugin (fixes external `dlsym` failure).**
  The build hook's `LinkMode = LookupInProcess()` for the iOS `.a`
  archive worked for the in-tree test app, but Flutter's iOS pipeline
  did not reliably pass the static archive through to Xcode's linker
  for *external* consumers — the FFI symbols (`LibwalletInit`, …) got
  dead-stripped and `dlsym` failed at runtime with "symbol not found".
  This release adds `flutter.plugin.platforms.ios.ffiPlugin: true` to
  `pubspec.yaml` and ships `ios/libwallet.podspec`, which downloads
  the matching per-SDK static archives from the GitHub Release at
  `pod install` time and force-loads them into the host app target via
  per-SDK `OTHER_LDFLAGS`. Both device + simulator slices are pulled,
  combined into a single fat simulator archive via `lipo`, and the
  per-SDK xcconfig picks the correct one per build configuration.
  No code changes for app authors — `flutter pub upgrade` then a
  fresh `pod install` is enough.

## 0.3.25

- **Rich payloads on the remaining approval events.** Same
  decode-at-emit philosophy as 0.3.24's sign events, now applied
  to `ConnectRequest`, `AddNetworkRequest`, and `WatchAssetRequest`:
  - **`ConnectRequest`** now carries `method` (which RPC asked),
    `family` (evm/solana/bitcoin), `availableAccounts`
    (curve-compatible accounts pre-fetched for the picker),
    `alreadyConnectedIds` (pre-check in picker; render "Reconnect"
    vs "Connect"), and `requestedPermissions` (EIP-2255).
  - **`AddNetworkRequest`** flags phishing vectors: `isKnown`
    (chainId in the static chain registry), `knownName` (the
    canonical name — compare to `network.name` to detect
    impersonation), `alreadyExists` (no-op approval), and the
    `nameMismatch` convenience getter.
  - **`WatchAssetRequest`** gains typed EIP-747 accessors:
    `assetType`, `address`, `symbol`, `decimals`, `image`,
    `tokenId`, plus `addressLooksInvalid` and `isAlreadyTracked`
    heuristics. The old `asset` raw-map getter still works for
    backward compat.

## 0.3.24

- **BREAKING: unified signing events.** Every on-chain transaction
  signing flow (`eth_sendTransaction`, `solana_signTransaction`,
  `solana_signAndSendTransaction`, `mpurse_signRawTransaction`)
  now comes through a single `TransactionSignRequest`. Every
  arbitrary-data signing flow (`personal_sign`,
  `eth_signTypedData*`, `solana_signMessage`, `mpurse_signMessage`)
  comes through a single `MessageSignRequest`. Branch on
  `req.method` (and `req.chain`) for chain-specific copy.

  **Removed Dart classes:** `SignRequest`, `PersonalSignRequest`,
  `SignTypedDataRequest`, `SolanaSignMessageRequest`,
  `SolanaSignTransactionRequest`,
  `SolanaSignAndSendTransactionRequest`,
  `MpurseSignMessageRequest`, `MpurseSignTransactionRequest`.

- **Rich decoded payload on every event** — host UIs no longer
  need a follow-up `Transaction:simulate` call to render an
  approval sheet. `TransactionSignRequest` carries:
  - `decodedMethod` / `decodedArgs` — recognised top-level
    operation (`native_transfer`, `erc20_transfer`,
    `erc20_approve`, …)
  - `effects` — every transfer / approve at any call depth
  - `balanceChanges` — signed native-balance deltas per address
  - `warnings` — stable-coded advisories
    (`recipient_is_contract`, `erc20_approve_unlimited`,
    `net_loss_exceeds_amount`, …)
  - `willRevert` / `revertReason`
  - `feeAmount` + `feeDecimals` + `feeSymbol`, `networkName`,
    `sizeBytes`, `raw`
  - chain-specific extras: `evmTransaction`,
    `solanaUnitsConsumed`, `solanaLogs`, `bitcoinInputs`,
    `bitcoinOutputs`, `bitcoinFeeSats`

  EVM gets the full simulate decoder run at request-emit time;
  Solana decodes the common System Program transfer locally;
  Bitcoin runs through the existing `simulateBitcoin` decoder.

- **`MessageSignRequest` decoded payload:**
  - `messageBytes` (raw) + `messageText` (UTF-8 try)
  - `structuredData` / `structuredPrimaryType` /
    `structuredDomain` for EIP-712
  - **Auto-detected SIWE / SIWS** (`isSiwe` / `isSiws`) with
    parsed `siweFields` (`domain`, `address`, `uri`, `version`,
    `chainid`, `nonce`, `issuedat`, `expirationtime`, …) — UIs
    can render a friendly "Login to example.com" prompt instead
    of a raw message body.
  - `warnings` (e.g. message contains a URL)

- **New helper types** for the rich payload: `TxSignEffect`,
  `TxSignBalanceChange`, `TxSignWarning`, `TxSignBitcoinIO` —
  exported from `package:libwallet/libwallet.dart`.

## 0.3.23

- **BREAKING: unified network-switch approval.** Every network
  switch — `wallet_switchEthereumChain` (with or without an
  unknown-but-recognized chain) AND cross-family action methods —
  now flows through a single `ChainSwitchRequest` event. Two
  shapes distinguished by which fields are populated:
  - **Pre-specified target** (`req.targetNetwork != null`): dApp
    named a specific chain. Render a confirm sheet. When
    `req.isNewNetwork` is true, the chain isn't in the wallet yet
    and approval implies Add + Switch. Approve with
    `accounts: [accountId]` only — `network` is taken from the
    request.
  - **Picker** (`req.targetNetwork == null`,
    `req.candidateNetworks` populated): dApp triggered a
    cross-family action. Render a network + account picker.
    Approve with both `network: pickedId` and
    `accounts: [pickedId]`.

  `ChangeNetworkRequest` and `AddAndSwitchNetworkRequest` are
  removed. Hosts pattern-matching on those need to switch to
  `ChainSwitchRequest` and branch on `req.targetNetwork != null`.
  See `dart/doc/webview_integration.md` for the new example.

  `AddNetworkRequest` is unchanged — pure add (no switch) is a
  distinct intent from `wallet_addEthereumChain`.

  On approval libwallet still does Save (when new) + SetCurrent +
  implicit connect server-side. Hosts do **not** need a separate
  `client.networks.setCurrent(...)` call.

## 0.3.22

- **EIP-2255 wire shape fix.** `wallet_requestPermissions` and
  `wallet_getPermissions` now return one permission entry per
  capability (the EIP-2255 shape) with all authorised addresses in
  a single `restrictReturnedAccounts` caveat — instead of one entry
  per account with a missing `parentCapability` field. dApps that
  read `perm.parentCapability` (etherscan.io, MetaMask test-dapp,
  most wallet UI kits) now get `"eth_accounts"` instead of
  `undefined`.
- **`eth_accounts` is filtered to EVM-compatible addresses.** Solana
  / Monacoin accounts that happen to be connected to the same dApp
  no longer leak through, and `"N/A"` placeholders (from ed25519
  accounts re-derived for an EVM network) are dropped. Empty result
  is `[]`, not `null`.
- **Cross-chain auto-switch (`ChainSwitchRequest`).** When a dApp
  calls an action method (sign / send / connect) on a chain family
  different from the wallet's current network, libwallet now emits
  a `chain_switch` approval that lets the user pick BOTH the target
  network AND an account in one prompt. On approve, the wallet
  switches network and saves a `ConnectedSite` for `(host, account)`
  so the original method runs with the dApp already connected. Skip
  the prompt automatically when the wallet has no compatible
  network or account for the requested family — original handler
  errors more informatively in that case.
- **`Web3:request` recognises `wallet_revokePermissions`** (EIP-2255
  revoke). Was unhandled in pre-0.3.21 builds and fell through to
  the chain RPC relay producing `failed to decode response …
  invalid character 'm'`. Already fixed in 0.3.21; the docs now call
  this out explicitly.
- **`wallet_switchEthereumChain` accepts both spec + bare-string
  param shapes.** Etherscan and other EIP-3326-compliant dApps no
  longer 500 with `failed to convert map[string]interface {} to
  string`. When the target chain isn't registered yet but is in
  libwallet's static metadata, emits a combined
  `add_and_switch_network` approval instead of bouncing 4902.
- **Network change happens server-side.** When the user approves
  any network-changing request (`change_network`,
  `add_and_switch_network`, `chain_switch`), libwallet calls
  `SetCurrent` itself before returning to the dApp. Hosts no longer
  need to call `client.networks.setCurrent(...)` after
  `requests.approve(...)` — the workaround is redundant on 0.3.22+.
- **NFTs on non-mainnet EVM chains return `[]` instead of 500.**
  `Nft:list` on Sepolia (and any other non-mainnet EVM chain not
  covered by the modchain provider) now returns an empty list so
  the wallet UI just renders "no NFTs" instead of failing the whole
  asset view.
- **Doc: webview integration guide gained a "Network + permission
  semantics" section** answering who switches the network on
  approval, who switches the account, what the EIP-2255 wire shape
  is, and where the typical workarounds were masking real bugs.
  Step 4's example switch covers `AddNetworkRequest`,
  `ChangeNetworkRequest`, `AddAndSwitchNetworkRequest`,
  `ChainSwitchRequest`, and `WatchAssetRequest` with concrete
  approve calls.

## 0.3.21

- **Fix: `wallet_revokePermissions` (EIP-2255).** Was unhandled in
  0.3.20 and fell through to the chain-RPC relay, surfacing as
  `invalid character 'm' looking for beginning of value` on
  etherscan.io and any other dApp that calls it. Now revoking
  `eth_accounts` drops every `ConnectedSite` row for the requesting
  host (same effect as `solana_disconnect` on the Solana side) and
  returns null. Unknown permissions are silently ignored for
  forward-compat (matches MetaMask).

## 0.3.20

- **Fix: `swap.availability()` 404 on 0.3.19.** The handler
  signature included a spurious `*struct{}` second arg that
  apirouter's dispatcher didn't match, so the endpoint never
  resolved at call time. Realigned to the idiomatic zero-param
  shape used by other parameterless handlers.
- **Fix: `wallet_switchEthereumChain` params.** 0.3.19 decoded the
  first param as a string, which failed with `failed to convert
  map[string]interface {} to string` on EIP-3326-compliant dApps
  like etherscan.io. Now accepts both the spec shape
  `[{chainId: "0x…"}]` and the bare-string form some non-compliant
  dApps still send.
- **New: combined add + switch approval flow.** When a dApp calls
  `wallet_switchEthereumChain` for a chain the wallet hasn't seen
  yet but which libwallet recognizes from its static chain
  metadata, emits a single `add_and_switch_network` approval
  request (new `AddAndSwitchNetworkRequest` subtype). The UI can
  render "etherscan.io wants to add Polygon and switch to it" in
  one prompt instead of bouncing the dApp with a 4902 error and
  forcing it to retry through `wallet_addEthereumChain`.
  Unknown-to-libwallet chains still return 4902.
- **Breaking: `rawRequest` / `rawRequestWithProgress` removed**
  from `LibwalletClient`. The typed API namespaces cover the
  feature surface; the raw door encouraged callers to hardcode
  paths and couple themselves to internal wire shapes, which
  meant every server-side rename silently broke them. Migrate to
  the equivalent typed call (`client.info.ping()`,
  `client.transactions.list()`, etc).

## 0.3.19

- **New `swap.availability()` endpoint** — UI feature-flag for the
  "Swap" button. No RPC calls; returns `{available, network,
  providers, reason}` in a couple of ms. Gate per specific
  `<type>.<chainId>` (e.g. `"evm.1"` / `"solana.mainnet-beta"`) so
  devnet / testnet / unsupported EVM chains don't render the Swap
  affordance:
  - Solana mainnet → available (Jupiter + dFlow).
  - Solana devnet / testnet → `unsupported_chain`.
  - EVM chains covered by 1inch (`1`, `10`, `56`, `100`, `137`,
    `250`, `324`, `8453`, `42161`, `43114`, `59144`) → available
    once `OneInchAPIKey` is compiled in; `missing_api_key` until
    then.
  - Other EVM chains → `unsupported_chain` (1inch doesn't cover
    them — would 404 upstream).
  - Bitcoin-family (bitcoin, bitcoin-cash, litecoin, dogecoin,
    monacoin, …) → `unsupported_chain`.
  - `SwapAvailability.chainFamily` / `chainId` getters split
    `network` for apps that need the family vs. the specific id.

## 0.3.18

- **`accounts.delete()` now cascade-removes Web3 connections** that
  reference the deleted account. Before 0.3.18 those rows were left
  behind pointing at a non-existent account id — every list of
  connected sites for that account would keep returning stale data
  until the user manually deleted each one. Done synchronously, so
  no orphan window exists. Scoped: unrelated connections for other
  accounts are untouched. Transactions are intentionally NOT
  cascaded (tx history outlives the originating account by design).

## 0.3.17

- **`Transaction:list` now supports cursor pagination + filters that
  the docs always promised.** Up to 0.3.16 the handler was hardcoded
  to 50 rows and the `From` / `Network` query params were silently
  ignored on this path (only `DELETE Transaction` honoured them).
  New `before` (RFC3339Nano cursor on `Created`) and `limit`
  (default 50, capped 200) params drive an infinite-scroll pattern
  — the response stays a flat list, clients derive the next cursor
  from `last.created`. Dart `transactions.list()` gains the new
  parameters with an example in the docstring.

## 0.3.16

- **Fix: `Transaction:signAndSend` now backfills `Fee` server-side**
  before saving. The new typed `UnsignedTransaction` deliberately
  omits `fee` (server is the source of truth) but signAndSend
  wasn't recomputing it on its own — apps that went straight to
  signAndSend (or used the typed shape) ended up with `null` Fee
  in tx history. Same formulas Validate already uses (gas ×
  gasPrice on EVM, `5000 + ceil(cuLimit*cuPrice/1e6)` on Solana).
  No client change needed.
- **`Transaction:maxSendable` no longer takes `network`** — it's
  derived from the asset key's `<type>.<chainId>.` prefix (the
  same shape `Asset:list` returns). Empty / bare `NATIVE` falls
  back to the current network. Pre-release cleanup; 0.3.15 was
  not consumed externally with the old shape.

## 0.3.15

- **Swap API** (`SwapApi` / `client.swap`): token swaps on Solana
  (Jupiter Ultra primary, dFlow fallback) and EVM (1inch). Two-step
  flow: `quote()` returns a `SwapQuote` with expected output, min
  output after slippage, route breakdown, and a 90 s quoteId;
  `execute(quoteId, keys)` signs and broadcasts, returning a
  `SwapResult` with the on-chain tx hash + explorer URL. All
  providers are wired with a 50 bps referral fee to libwallet's fee
  accounts (Solana: `BF436…`, EVM: `0x17Ab…`).
- **Approval detection + tight default on EVM swaps**: for ERC-20
  input tokens on 1inch, `quote()` now reads the router's current
  allowance via `eth_call` and populates
  `SwapQuote.requiresApproval`, `approvalSpender`,
  `currentAllowance`, and `neededAllowance`. When
  `requiresApproval` is true, call the new `swap.buildApproval()`
  — it returns a rich `ApprovalPreview` (token, spender label,
  amount, `isUnlimited` flag, current allowance, network fee, plus
  the validated `Transaction` to sign) ready to drop into an
  approval sheet. Default approval amount is **exactly** the swap's
  input amount, so a compromised router can only drain what the
  user already agreed to. Pass `approvalAmount: 'max'` to opt into
  the classic unlimited approve, or a decimal string for a custom
  cap — surface the trade-off via `preview.isUnlimited` in the UI.
- **Richer Quote payload for UI approval sheets**: `SwapQuote` now
  carries `providerLabel` (human-friendly name), `referralFee`
  (the 50 bps platform fee as an absolute amount in the input
  token's units), and `networkFee` (estimated chain gas in native
  currency). Apps no longer have to compute these from bps or
  gas*gasPrice themselves.
- **Known limitations in v1**:
  - The 1inch API key ships empty in this build; populate
    `wltswap.OneInchAPIKey` to enable EVM swaps.
  - No token resolver yet: callers pass `SwapTokenRef` with
    `address` + `decimals` fully resolved (the data is already
    available from `Asset:list`).

## 0.3.14

- **`Transaction:maxSendable`** (`TransactionApi.maxSendable`): new
  cross-chain endpoint that returns the largest amount safely
  sendable from an account, with a breakdown of the fee and (on
  Solana) rent-exempt reservations. Fixes the "tap Max → get
  `insufficient funds for rent`" bug: apps can now pre-compute the
  right amount instead of letting the broadcast fail. EVM and
  Bitcoin supported; token (ERC-20 / SPL) assets return an explicit
  error — full token balance is always sendable, fees paid in
  native.
- **Solana native-send preflight**: `Transaction:validate` now runs
  a balance / fee / rent check for Solana native transfers before
  signing. Typed codes: `insufficient_balance`, `below_sender_rent`,
  `recipient_rent_not_funded` — apps see a structured error with the
  exact shortfall instead of Solana's opaque simulator rejection.
- **`TransactionSimulation.warnings`**: simulate now returns a list
  of advisory `Warning`s with stable codes. Non-blocking — the tx
  can still be signed; apps decide whether to confirm with the
  user. Initial codes: `recipient_is_contract` (EVM native send to
  a contract address), `recipient_new_account` (Solana recipient
  doesn't exist yet), `erc20_approve_unlimited` (approve with top
  bit set — drainer vector), `priority_fee_recommended` (Solana
  median priority fee > 0 but tx has no ComputeBudget).
- **Solana priority fees** (opt-in): new `computeUnitLimit` /
  `computeUnitPrice` / `priorityLevel` fields on
  `UnsignedTransaction`. Set `priorityLevel: "low" | "medium" |
  "high"` to have `validate` pick a percentile of recent on-chain
  prioritization fees; or pin `computeUnitPrice` (microlamports/CU)
  directly. `"none"` opts out explicitly. Empty (default) preserves
  the legacy 5000-lamport flat fee — the serialized message is
  byte-identical to pre-0.3.14 for unchanged callers.
- **Solana displayed balance excludes rent reserve**: a user who
  receives 0.01 SOL now sees `0.01` in their wallet instead of
  `0.01089` (the extra ~0.00089 is the rent-exempt minimum the
  account needs to stay alive on-chain and is never spendable
  without closing the account). `maxSendable` still reports the raw
  balance and breakdown for apps that want to show "0.01 spendable
  + 0.00089 reserved + 0.000005 fee".

## 0.3.13

- **Logs routed over the event channel** (fixes 0.3.12's silent
  logging on iOS). 0.3.12 wired every internal diagnostic through
  `wltlog`, but the underlying `log.Printf` writes to the Go
  runtime's `os.Stderr` — which Flutter+iOS swallows entirely, and
  Flutter+Android filters out of `flutter logs` by default. End
  result: testers saw no output even with `logLevel: "debug"`. Fixed
  by routing every wltlog emission through the apirouter broadcast
  channel (same pipe Web3 requests / balance changes already use).
- **New `LogEvent` + `client.logs` stream**: subscribe once at
  startup and forward to `developer.log` / `print` so the logs show
  up in Flutter's log output on every platform:

      import 'dart:developer' as developer;
      client.logs.listen((e) {
        developer.log(e.message, name: 'libwallet.${e.level}');
      });
      await client.info.setWalletInfo(
        clientId: '...',
        logLevel: kDebugMode ? 'debug' : 'off',
      );

  `LogEvent` is also emitted on the general `client.events` stream
  for hosts that want a single subscription.
- **Sink safety**: a panic inside the sink falls back to stderr
  with no rethrow, so a broken logging pipeline can never take down
  a send.

## 0.3.12

- **Leveled logging (`wltlog`) controlled by `setWalletInfo`**: new
  `LogLevel` field on `WalletInfo`. Valid: `"debug" | "info" | "warn"
  | "error" | "off"`; empty resolves to libwallet's auto-default —
  `"debug"` on dev binaries (gitTag empty), `"info"` on release
  binaries. Typical pattern: `logLevel: kDebugMode ? "debug" : "off"`.
  Every log call site routes through `wltlog.{Debugf,Infof,Warnf,
  Errorf}`; lines are prefixed `[debug] / [info] / [warn] / [error]`
  so testers can grep by level regardless of the host's logger.
  `getWalletInfo` also returns `effectiveLogLevel` so the host can
  see what libwallet actually resolved `""` to.
- **Ed25519 self-heal diagnostics**: the self-heal now logs a
  specific skip reason at every gate (nil account, no wallet,
  `GetEnv(ctx)` nil, `WalletById` failed, wrong curve, no keys,
  decrypt failed, empty want, already-correct), visible at `debug`.
  The actual repair (Pubkey/Address flip) logs at `info`. Combined
  with the always-on `want` vs `acct.Pubkey` vs `wallet.Pubkey`
  dump, a tester flipping `logLevel: "debug"` gets everything
  needed to pin down why a Solana send fails.
- **`FindAccount` now runs `check()` on the address-lookup path**:
  previously only the ID-lookup branch refreshed Curve / Address —
  tx.From is almost always an address, so account records with an
  empty Curve (rare but possible) would silently short-circuit the
  Ed25519 self-heal's curve gate. Fixed by calling `acct.check(e)`
  after the by-Address fetch.
- **Pre-broadcast Ed25519 verify**: `Transaction:signAndSend` on
  Solana now runs `ed25519.Verify(fee_payer, message, sig)` locally
  before sending to the RPC. Catches pubkey/key-share mismatches
  with a specific error message ("TSS key shares may be inconsistent
  with stored pubkey") instead of the generic Solana-side rejection.
- **Extended pre-flight repair to every Solana sign path**: 0.3.11
  put the pre-flight only in `Transaction:signAndSend`. The shared
  helper `wltacct.EnsureEd25519PubkeyOnAccount` is now called from
  `Account:signMessage` (solana mode), `Account:signTransaction`,
  `Account:signAndSendTransaction`, and Web3 `solana_sign_message`
  / `solana_sign_transaction` / `solana_sign_send_transaction`. The
  helper also saves the repaired Account row synchronously so the
  dApp's next `window.solana.publicKey` read returns the corrected
  address.
- **Per-RPC timing logs** (at `debug`): every `Network.DoRPC` /
  `DoRPCNamed` emits `rpc: chain=X method=Y OK in Nms (B bytes)` or
  `FAIL in Nms: err`. Quiet at `info`; noisy but invaluable when
  reproducing a bug.
- **Per-key-decrypt timing** (`wallet-sign` logs, at `debug`): entry
  line with wallet id/threshold/keys/msg_len; per-key "decrypted in
  N ms (type=Password|StoreKey|…)". Pubkey mismatch detected during
  sign logs at `warn`.

## 0.3.11

- **Solana ed25519 self-heal across every sign path**: 0.3.10 only
  repaired the legacy pubkey encoding inside `Transaction:signAndSend`.
  A tester reported sends still failing on 0.3.10, which turned out to
  be a different entry point: `Account:signAndSendTransaction` and the
  Web3 `solana_sign_{message,transaction,send_transaction}` approvers
  bypassed the repair. Extracted the fix into
  `wltacct.EnsureEd25519PubkeyOnAccount` and wired it into every
  Solana-capable sign path, including `Account:signMessage`. The
  helper also saves the repaired Account row synchronously (not just
  via the async `wallet:pubkey_repaired` handler) so the next
  `FindAccount` / `window.solana.publicKey` read returns the
  corrected address in the same request lifecycle.
- **Visibility log**: self-heal now emits
  `ed25519-repair: account <id> (wallet <id>) pubkey/address
  repaired: ...` to `log.Printf` when it fires. If affected users
  report that sends still fail after upgrading, grep logs for
  `ed25519-repair:` — presence confirms the native binary upgrade
  landed and the repair ran; absence means the app is still running
  a pre-0.3.9 `liblibwallet.<ext>` from the package cache.
- **Regression test**: `TestEdDSAWalletCreate` now asserts the stored
  `Wallet.Pubkey` byte-matches the canonical compressed-Y Ed25519
  form, and that stdlib `ed25519.Verify(storedPubkey, msg, sig)`
  accepts the TSS signature. Either assert would have caught the
  original 0.3.9 encoding bug locally — same rejection Solana does
  on-chain.

## 0.3.10

- **Solana ed25519 self-heal now actually runs** (follow-up to 0.3.9):
  the self-heal path in 0.3.9 had a wrong type assertion against the
  signing context — it silently never triggered, so affected wallets
  kept failing every send attempt. Fixed to use `wltintf.GetEnv(ctx)`.
  Additionally, added a pre-flight repair step in the Solana send
  path that decrypts one key share BEFORE building the transaction
  and patches `acct.Pubkey` in-memory, so the **first** send on an
  upgraded install succeeds instead of needing a failed-then-retry
  cycle. New exported helper `wltwallet.EnsureEd25519Pubkey` is a
  no-op when the wallet is already correct.

## 0.3.9

- **Solana ed25519 pubkey fix** (breaking for existing Solana wallets):
  ed25519 wallets created pre-0.3.9 stored the X coordinate of the
  Edwards point (big-endian) as the "public key" instead of the
  standard compressed encoding (Y little-endian with X's sign bit in
  the MSB of byte 31). Consequences: the displayed Solana address was
  wrong, balance queries hit a different address from the one the
  TSS signs with, and every `sendTransaction` failed with
  "Transaction did not pass signature verification". Fixed at wallet
  creation via `ToEd25519PubKey().Serialize()`. Existing broken
  wallets self-heal on the first sign attempt (which fails once,
  then the repair propagates to the wallet + linked accounts and
  the retry succeeds).
- **On-chain tx history backfill** (EVM): `client.transactions.list()`
  now includes on-chain activity, not just txs this install built.
  Triggered in the background on `Account:setCurrent` /
  `Network:setCurrent` / env init. First tries
  `modchain_historyByAddress`, falls back to Otterscan's
  `ots_searchTransactionsAfter` (erigon v3). New
  `client.txHistoryUpdates` stream fires when new rows land.
- **Immediate balance refresh after sends**: every `Transaction:
  signAndSend` / `Account:signAndSendTransaction` /
  `mpurse_sendRawTransaction` / `solana_sign_send_transaction` now
  nudges the background balance poller. Users see the new balance
  within ~1 s instead of up to 60 s.

## 0.3.8

- **Background balance polling**: new `client.balanceChanges` stream
  yields a `BalancesChangedEvent` (full `{network, account, assets}`
  snapshot) every 60 s when the current account / network balances
  change. Lifecycle-aware — pauses under `Lifecycle:update('background')`
  / `paused`, resumes with an immediate poll on `foreground` /
  `resumed` / `active`.
- **RPC timeouts (reliability fix)**: all `Network.DoRPC` /
  `DoRPCNamed` calls are now bounded by a 30 s default deadline.
  A misbehaving upstream (dead Ethereum public RPC, stale Solana
  endpoint, etc.) can no longer wedge a goroutine forever. The
  balance poller uses a tighter 15 s cap. Callers that need a
  specific deadline can use the existing `DoRPCCtx` /
  `DoRPCNamedCtx`. Fixes an iOS CI hang.
- **Network:testRPC extended**: now accepts `type` = `evm` /
  `solana` / `bitcoin` and probes the right health method per
  family. EVM is still the default; `RpcTestResult` gained
  `solanaVersion` / `solanaCluster` / `bitcoinChain` /
  `bitcoinBlocks` fields + `isEvm` / `isSolana` / `isBitcoin`
  getters.
- **Android 16 KB page alignment**: CI now builds every Android
  `.so` (both the AAR and the Dart FFI set) with
  `-Wl,-z,max-page-size=16384` and verifies it with `readelf`.
  Required for Android 15+ devices with 16 KB page size (Pixel 8+).

## 0.3.7

- **Wallet-identity plumbing**: new `client.info.setWalletInfo(clientId:,
  name?, version?)` registers the host wallet with libwallet. The
  `clientId` is sent as the `Sec-ClientId` HTTP header on every
  `Crypto/WalletSign:*` call, which the WalletSign backend uses to
  pick branded SMS / email copy, apply per-app rate limits, and tag
  audit logs. `name` / `version` are stored for future use (untrusted
  display strings, diagnostics). Called once at startup; backward-
  compatible (header not sent if not configured).
- **EIP-6963 UUID fix**: webview injection docs corrected — generate a
  fresh UUIDv4 per page load (spec requirement), do NOT persist
  across launches. `rdns` is the stable identifier dApps key off, not
  `uuid`.
- **Drop Unix-socket transport fallback**: FFI is the only supported
  transport now. Removed `LibwalletClient.connect(socketPath)` /
  `.fromSocket(socket)`, `JsonRpcConnection`, request framing helper,
  and the socket-based testserver binary. `Transport` interface stays
  (test mocks still work) but has one implementation.

## 0.3.6

- **WalletConnect v2**: full wallet-side implementation. `client.walletConnect`
  covers pair / sessions / approveSession / rejectSession / respond /
  respondError / emitEvent / disconnect. Two sugar streams
  (`walletConnectProposals`, `walletConnectRequests`) deliver typed
  `WcSessionProposal` / `WcSessionRequest` objects. Sessions persist
  across restarts (SQL-backed); relay reconnects with backoff.
  Protocol pieces implemented: X25519 + HKDF + ChaCha20-Poly1305
  envelopes, Ed25519 relay JWT auth, CAIP-10/-2 namespace handling,
  `wc_sessionPropose` / `Settle` / `Request` / `Event` / `Delete`. See
  `doc/walletconnect_integration.md`.
- **Transaction simulation + decoding**: new `client.transactions.simulate`.
  On EVM (erigon v3 backend), uses `debug_traceCall` with the `callTracer`
  to walk the full call frame tree and return every ERC-20 Transfer +
  Approval and every value-carrying CALL at any depth as
  `TransactionSimulation.effects`. Second pass with `prestateTracer`
  (diff mode) returns per-address native-balance deltas as
  `balanceChanges`. Top-level calldata decoded into `decodedMethod` +
  `decodedArgs` (`native_transfer` / `erc20_transfer` / `erc20_approve` /
  `unknown`). Revert reasons decoded from standard `Error(string)` ABI.
  Solana wraps `simulateTransaction` (logs + unitsConsumed + err).
  Bitcoin parses via `outscript.BtcTx` (inputs + outputs + fee).
- **WebView injection**: new `client.web3.injectionScript(...)` generates
  a JS blob exposing libwallet as `window.ethereum` (EIP-1193 + EIP-6963),
  `window.solana` (Wallet Standard), and `window.mpurse` (Monacoin —
  github.com/tadajam/mpurse). Full wiring walkthrough in
  `doc/webview_integration.md`.
- **Bitcoin-family message signing (via mpurse)**: `mpurse_signMessage`
  signs with the TSS key over the standard "\x18Bitcoin Signed Message:\n"
  / "\x19Monacoin Signed Message:\n" / etc. prefix, returning the
  65-byte compact signature (base64, Bitcoin Core `signmessage` format).
  `mpurse_signRawTransaction` parses the hex, matches inputs to the
  user's xpub via `modchain_lookupTxoBIP32`, signs each input, and
  returns the signed hex. `mpurse_sendRawTransaction` is a direct
  passthrough to `sendrawtransaction`. `mpurse_sendAsset` still errors
  (Counterparty server interaction is out of scope).
- **Monacoin network support**: `bitcoinAddress` recognizes `monacoin`
  chain id and emits the bech32 `mona1...` address via
  `outscript.Out.Address("monacoin")`.
- **Typed pending-request flow**: `PendingRequest` is now sealed with
  one subtype per Web3 request kind (ConnectRequest, PersonalSignRequest,
  SignTypedDataRequest, SolanaSign* / Mpurse* / …, UnknownPendingRequest).
  The `request` event now carries the full request object so consumers
  can render the prompt on first paint without a follow-up
  `Request/<id>` fetch. New `client.pendingRequests` stream yields
  fully-parsed requests ready for pattern matching.
- **Example package layout**: new `example/libwallet_example.dart` CLI
  sample covering init / wallet create with live progress / account /
  balance / pendingRequests subscription. Satisfies pub.dev's example
  requirement.
- **pubspec**: description trimmed to 129 chars (was 212) to satisfy
  pub.dev's metadata scan.

## 0.3.5

- **Direct account signing**: new `Account.signMessage`, `signTransaction`,
  `signAndSendTransaction` endpoints let wallet-host apps sign directly
  without routing through the Web3 pending-request/approve flow. Removes
  ~80 lines of async listener code from the typical Dart integration.
- **View accounts** (read-only): `accounts.createView(type:, address:, xpub:)`
  creates accounts with no backing wallet — suitable for watching a
  counterparty address or an HD tree (xpub, bitcoin-family). Balance and
  NFT queries work; signing is rejected. New `Account.isViewOnly` getter.
- **Progress redesign**: progress events are now a single 0..1 `fraction`
  instead of `{count, running}`. ECDSA wallet creation now emits fine-
  grained ticks during Paillier / NTilde safe-prime generation (one per
  prime found out of 4, per key) — previously the UI was blind for 20+
  seconds per key share. Requires tss-lib v2.2.4+.
- **Typed-API cleanup**: removed `dynamic` returns and raw `Map<String,
  dynamic>` param inputs across the API surface. New typed models:
  `SignedMessage`, `RemoteKeySession`, `RemoteKeyValidation`, `NftListing`,
  `WalletBackupEntry`, `RpcTestResult`, `UnsignedTransaction`. Methods
  like `transactions.signAndSend(UnsignedTransaction)`, `wallets.backup()`,
  `remoteKeys.validate()` now return proper model instances. Raw param
  maps on `contacts.update`, `networks.update`, `tokens.update` replaced
  with named parameters.
- **Validation**: reject wallet `Curve` values outside `{secp256k1,
  ed25519}`; reject account type/curve mismatches (e.g. `solana` on
  secp256k1, `ethereum` on ed25519). Bitcoin accounts now derive on
  BIP-44 coin_type 0 (`m/44/0/0/i`) instead of Ethereum's coin_type 60.

## 0.3.4

- **Email 2FA**: `RemoteKey:new` (and `remoteKeys.create`) now accept
  an email address in addition to phone numbers. Pass either `number` or
  `email` — the EllipX backend routes SMS vs email verification based on
  whether the value contains `@`.

## 0.3.3

- **Bitcoin balance fix**: `modchain_assets` returns `balance` as a
  decimal-formatted number (`"0.00000000"`), not int64. Decode via
  `outscript.BtcAmount` which handles both forms. Previously failed with:
  `json: cannot unmarshal number 0.00000000 into Go struct field`.
- **Solana NFT fix**: `getAssetsByOwner` (Helius DAS API) requires named
  JSON-RPC params, not positional. New `Network.DoRPCNamed()` helper.
  Previously failed with: `invalid type: map, expected a string`.
- **Bitcoin UTXO decode**: `modchain_lookupTxoBIP32` response uses the
  same `BtcAmount` serialization for `amt` and `balance` fields. Type
  switched from int64 to outscript.BtcAmount across wlttx/bitcoin.go.
- **EVM NFT lookup hardening**: type assertions on the `modchain_assets`
  response in wltnet/nft.go could panic if any field was missing or the
  wrong type. Replaced with comma-ok form.
- iOS Dart Tests CI timeout bumped 45 → 60 minutes (Xcode build slow).

## 0.3.2

- **iOS simulator support**: build hook now detects `iphoneos` vs
  `iphonesimulator` SDK and downloads the correct binary. Previously
  the simulator would try to link the device-only binary and fail.
- Release now includes `liblibwallet-iossimulator-arm64.a` (Apple Silicon)
  and `liblibwallet-iossimulator-x64.a` (Intel Mac simulators) alongside
  the existing `liblibwallet-ios-arm64.a` device binary.

## 0.3.1

- **Bitcoin HD address support**: `bitcoin`-type accounts now derive
  multi-address HD trees under their account xpub. Balance queries call
  `modchain_assets(xpub)` which scans `0..lastI+20` child keys (BIP-44
  style gap limit) server-side.
- New `AccountApi.xpub(id)`: returns the BIP-32 extended public key.
- New `AccountApi.nextAddress(id)`: returns the next clean receive (or
  change) address based on on-chain scan.
- New `AccountApi.allAddresses(id)`: lists all HD addresses across
  receive and change chains with activity markers.
- `Account.Address` now points to `m/0/0` (first receive address) instead
  of `m/0` for Bitcoin-family accounts. BTC/LTC/DOGE/BCH supported.

## 0.3.0

- **EIP-1559 transactions**: Auto-selected when the chain supports it. New
  `maxFeePerGas` and `maxPriorityFeePerGas` fields on `Transaction`.
- **ERC-20 transfers**: New `erc20_transfer` transaction type. Pass a token
  XUID in `Asset`, recipient in `To`, and amount — libwallet encodes the
  `transfer(address,uint256)` call automatically.
- **ENS / SNS name resolution**: New `client.names.resolve('vitalik.eth')` API.
  Auto-detects `.eth` (Ethereum) and `.sol` (Solana) suffixes.
- **Solana devnet**: Routes to the correct Helius devnet RPC endpoint
  when using a Solana network with `chainId: "devnet"`.
- Local dev: `hook/build.dart` now prefers a local `testserver/liblibwallet.<ext>`
  over downloading from GitHub Releases.
- Fix: macOS dylibs built with `-headerpad_max_install_names` so Dart can
  bundle them without relinking.

## 0.2.0

- Auto-download native binaries from GitHub Releases at build time
- CI testing on macOS, Android emulator, and iOS simulator
- 43 integration tests covering all API endpoints
- Full dartdoc on all model fields (~130 fields)
- Comprehensive README with usage examples

## 0.1.0

- Initial release
- FFI transport with `NativeCallable.listener` for Go→Dart callbacks
- 17 typed API classes covering all libwallet endpoints
- 15 model classes with full dartdoc
- Socket transport as legacy fallback
- Native asset hook for pub.dev binary distribution
