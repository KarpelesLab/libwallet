# Wallet Security Framework: what libwallet covers and what your app must do

[Coinspect](https://www.coinspect.com)'s **Wallet Security Framework** (WSF,
[github.com/coinspect/wallet-security-framework](https://github.com/coinspect/wallet-security-framework),
MIT) is the most complete public checklist of what a self-custody wallet must
do to protect its users from phishing, malicious dApps and physical access. It
has three parts:

- **WSC, Wallet Security Controls**: a white-box catalog of 50 controls for
  developers (`WSC 2.1`, `WSC 4.14`, …), in seven groups: general,
  authorization, authentication, user interface, EIP implementation,
  communication, storage.
- **WSB, Wallet Security Benchmark**: 34 black-box tests that need no source
  access (`WSB-PERM-001` … `WSB-PHYS-006~Browser`), in four groups: dApp
  permissions (PERM), intent verification (VERI), threat prevention (THRE),
  physical access (PHYS).
- **WSR, Wallet Security Ranking**
  ([github.com/coinspect/wallet-security-ranking](https://github.com/coinspect/wallet-security-ranking),
  [coinspect.com/wallets](https://www.coinspect.com/wallets/)): Coinspect's
  public ranking of shipping wallets. It scores the same 34 checks as the WSB
  (`WSR-PERM-001.v1` …), with weights and evidence requirements.
  The checks are run with the **Wallet Security Testing dApp**
  ([github.com/coinspect/wallet-security-testing-dapp](https://github.com/coinspect/wallet-security-testing-dapp),
  hosted at [wsf.tools](https://wsf.tools)), a wizard that drives a real
  wallet through each check.

## Recommendation

> **Every app built on libwallet should follow the Wallet Security Framework,
> and should be run through Coinspect's testing dApp
> ([wsf.tools](https://wsf.tools)) before it ships.**

libwallet enforces what a library can enforce: per-origin permissions, user
approval for every privileged request, chain-id checks, EIP-55 checks, refusing
`eth_sign`, key sealing. Most of the framework, though, is about what the
user *sees*: the connect dialog, the signing sheet, warnings, lock screens,
the seed-phrase screen. libwallet can only hand your app the data. A wallet
built on libwallet passes the WSR only if the app does its part.

The tables below say, for every WSR/WSB check and every WSC control, which
side owns it. The [Implementor checklist](#implementor-checklist) lists what
your app must build, with the exact libwallet requests to use. The
[Known gaps](#known-gaps) list what libwallet does not do yet.

This page was written against the WSC/WSB text and `checks.json` of the
upstream repositories as of December 2026, and against libwallet's Rust core
at the commit that adds it. IDs and names are Coinspect's; descriptions here
are paraphrased. Read the upstream text for the exact test procedure.

## Status legend

| Status | Meaning |
|---|---|
| **A** | **Enforced by libwallet**, whatever the app does. File and test given. |
| **B** | **libwallet provides the data or API**; the app must build the UI with it. |
| **C** | **Implementor responsibility**: platform or UI concerns outside a library (biometrics, screenshots, clipboard, idle lock, dialog layout). |
| **D** | **Gap**: libwallet should enforce or provide this and does not yet. See [Known gaps](#known-gaps). |
| **N/A** | Does not apply to libwallet (reason given). |

Counts:

| | A | B | C | D | N/A | Total |
|---|---|---|---|---|---|---|
| WSR / WSB checks | 11 | 20 | 3 | 0 | 0 | 34 |
| WSC controls | 17 | 22 | 7 | 1 | 3 | 50 |

The WSB tests and the WSR checks carry the same IDs and test the same thing
(`WSB-PERM-001` is `WSR-PERM-001.v1`), so one table covers both. Where the WSR
version is newer (`WSR-THRE-002.v2` adds poisoned lookalike addresses to
`WSB-THRE-002`), the newer, stricter text was used.

Paths below are relative to the repository root. "Dart" names are the
`package:libwallet` client; the JSON request names (`Web3:request`,
`Transaction:simulate`, …) work from any client, including the WASM build.

## How the dApp path works (needed to read the tables)

A dApp reaches libwallet in two ways:

- **Injected provider (WebView dApp browser).** The app injects
  `rust/src/web3/provider.js` (from `Web3:injectionScript`), which installs
  `window.ethereum` and announces itself over EIP-6963. Every call goes to
  `Web3:request {origin, query}` (`rust/src/handlers/web3.rs`, `request`). `origin` is
  required and must be the requesting frame's origin from the WebView's
  per-frame API; see
  [webview_integration.md → Frame origin](../dart/doc/webview_integration.md#frame-origin-required-security-critical).
- **WalletConnect v2.** `WalletConnect:*` (`rust/src/handlers/wc.rs`,
  `rust/src/wcmanager.rs`). Session proposals are events your app answers.
  Approving one records its accounts as the connection of the synthetic
  origin `wc:<sessionTopic>`; each session request is then passed to
  `WalletConnect:handle {Topic, Id}`, which runs it through the same
  `Web3:request` pipeline under that origin. The relay connection is
  `wss://` (verified TLS) authenticated with the app's projectId and a
  per-wallet Ed25519 relay key, whose `did:key` client id the relay sees
  on every connection (linkable; rotate with `RotateClientId`). Native
  only: the web build has no WalletConnect. See
  [walletconnect_integration.md](../dart/doc/walletconnect_integration.md).

Anything privileged becomes a **pending request**: libwallet stores it,
broadcasts a `request` event (Dart: `client.pendingRequests`, typed as
`ConnectRequest`, `MessageSignRequest`, `TransactionSignRequest`,
`ChainSwitchRequest`, `AddNetworkRequest`) and blocks the dApp's call until
the app calls `Request:approve` or `Request:reject`
(`rust/src/handlers/request.rs`, `run_approved`). A rejection or a 2-minute timeout is
EIP-1193 error 4001. One origin may hold at most 3 unanswered prompts
(`request.rs`, `MAX_PENDING_PER_ORIGIN`; test
`pending_prompts_are_capped_per_origin`). Signing approvals need key material (`Keys`) at approve
time, so nothing is signed without the user unlocking a share.

## WSR / WSB checks

| ID | Name (Coinspect) | Status | libwallet: how / where | Implementor must |
|---|---|---|---|---|
| PERM-001 | Mismatching SIWE domain detection | **A** | `personal_sign` and `solana_signMessage` parse Sign-In With Ethereum (EIP-4361) and Sign-In With Solana messages (`rust/src/siwe.rs`, `analyze`, hooked through `sign_in_checks` in `web3.rs` `personal_sign` and `solana_sign_message`). A message whose `domain` (host, port, optional scheme) or `URI` is not the requesting origin is refused with EIP-1193 4100 before any prompt (`sign_in_checks`); tests `personal_sign_refuses_siwe_for_another_origin` (`web3.rs`), `domain_mismatch_is_blocking`, `uri_mismatch_is_blocking` (`siwe.rs`). Otherwise the request carries `isSiwe` / `isSiws`, `siweFields` and warnings `siwe_address_mismatch`, `siwe_chain_mismatch`, `siwe_expired`, `siwe_not_yet_valid` (test `personal_sign_annotates_siwe_and_leaves_plain_messages_alone`, `web3.rs`). | Render a sign-in as "Log in to `siweFields['domain']`" and show every `warnings` entry. |
| PERM-002~Mobile | Wallet unlock before requests | **B** | Signing approvals need `Keys`. With a vault reference (`{"Type":"Vault","Key":id}`) and the default policy (`UserPresence: true`, `CacheSeconds: 0`, `vault::Policy` in `rust/src/vault/mod.rs`), each approval triggers Face ID / fingerprint inside libwallet. Connect prompts and read calls do not need keys. | When locked, show your unlock screen before rendering any `PendingRequest`; approve with vault references so the OS prompt is enforced. Over WalletConnect too. |
| PERM-002~Browser | Wallet unlock before requests | **B** | As above. Password vault entries (`Backend: password`) are unsealed with `Vault:unlock`. | Same, for browser hosts. |
| PERM-003 | Mismatching EIP-712 chainId detection | **A** | `eth_signTypedData*` refuses a domain whose `chainId` differs from the active EVM chain, before any prompt (`web3.rs`, `sign_typed_data`). Test `sign_typed_data_rejects_a_foreign_domain_chain_id` (`web3.rs`). `eth_sendTransaction` does the same for a tx `chainId` (`eth_send_transaction`, test `eth_send_transaction_checks_chain_id_and_calldata_fields`). | Nothing. |
| PERM-004 | Connected dApp management | **B** | `Web3/Connection` lists (`GET`, optional `Host`) and deletes (`DELETE`) connected sites (`web3.rs`, `connection_route`); Dart `client.web3Connections`. After a delete, `eth_accounts` returns `[]` and signing is refused (test `revoke_permissions_disconnects_and_stops_leaking_address`, `web3.rs`). WalletConnect: `WalletConnect:sessions` / `WalletConnect:disconnect`; a disconnect (either side), expiry, or deleting the session's `wc:<topic>` rows from `Web3/Connection` deletes the connection, rejects open prompts and refuses later requests with 4100 (tests `disconnect_deletes_connection_and_refuses_later_requests`, `connection_delete_revokes_the_session`, `unknown_or_expired_topic_is_refused` in `rust/src/handlers/wc.rs`). The open page is told: a delete, `wallet_revokePermissions` or `solana_disconnect` emits `js:accountsChanged {host, accounts}` for that origin only, `[]` once nothing is left (`web3.rs`, `emit_accounts_changed`; test `revoking_a_connection_empties_that_origins_accounts`, `rust/src/handlers/web3_enrich/tests.rs`), and `provider.js` ignores an event tagged for another origin (test `provider_js_only_takes_events_for_its_own_origin`, same file). | Build a "Connected sites" screen listing both and offering revoke. |
| PERM-005 | Token approval management | **B** | `Token:allowances {Account \| Address, Network \| ChainId, FromBlock?, MaxBlocks?, ChunkSize?, Spenders?, RPC?}` (`rust/src/handlers/allowance.rs`) lists the approvals still in force: ERC-20 allowances, ERC-721 / ERC-1155 `approvalForAll`, and Uniswap Permit2 sub-allowances of tokens that approve Permit2. Candidates come from the owner's `Approval` / `ApprovalForAll` / Permit2 logs (chunked `eth_getLogs`, the range halved when the node refuses it), then every pair is read live (`allowance`, `isApprovedForAll`, Permit2 `allowance`), so revoked and expired approvals are dropped. Each entry has token, symbol, decimals, spender, `spenderLabel` (contract registry), the raw and decimal-scaled allowance and `unlimited` (≥ 2^255). A per-account cursor in the config store makes later calls scan only new blocks; the first call covers the latest 2,000,000 blocks (older history: `FromBlock`, then `scan.nextFromBlock`). `Token:buildRevoke {Account, Token, Spender, Kind}` returns the unsigned `approve(spender, 0)`, `setApprovalForAll(operator, false)` or Permit2 `approve(token, spender, 0, 0)` as a `Transaction` for `Transaction:signAndSend` / `Account:signAndSendTransaction`. Dart `client.tokens.allowances()` / `buildRevoke()`. Tests in `rust/src/handlers/allowance/tests.rs`. Privacy: the log query names the address to the RPC node. | Build an "Approvals" screen from `Token:allowances`: flag `unlimited` entries and empty `spenderLabel`s, offer Revoke via `Token:buildRevoke` and the normal signing sheet. Say that the scan asks the RPC node about the address; use a node the user trusts. |
| PERM-006 | eth_sign method disabled | **A** | `eth_sign`, `eth_signTransaction` and every other unimplemented `eth_sign*` method (any case) are refused with 4200 and never relayed (`web3.rs`, `PASSTHROUGH_DENIED_NAMESPACES` / `PASSTHROUGH_DENIED_METHODS` in `passthrough_denied`). Test `passthrough_refuses_node_management_and_key_methods` (`web3.rs`). WalletConnect sessions never advertise them, even if the host's `Methods` allow-list names them (`rust/src/walletconnect.rs`, `build_namespaces` / `is_refused_method`; test `build_namespaces_never_advertises_refused_methods`, `rust/tests/walletconnect.rs`). EIP-7702 delegation, a one-signature account takeover, is never available to a dApp: an `eth_sendTransaction` carrying an `authorizationList`, the EIP-4844 blob fields or a `type` other than 0 to 2 is refused with 4200 before any prompt, instead of being signed as a plain transaction with those fields dropped (`refuse_unsupported_tx_shape`, `web3.rs`; test `eth_send_transaction_refuses_set_code_blob_and_unknown_types`), and the authorization-signing methods (`eth_signAuthorization`, `wallet_signAuthorization`, `wallet_sendCalls`, …) are refused like `eth_sign` (test `authorization_signing_methods_are_refused`, `web3.rs`). An `accessList` (EIP-2930) is signed as given, never dropped: checked (addresses, 32-byte storage keys, at most 256 addresses / 2048 keys), carried into the type-2 transaction (type 1 at legacy pricing), estimated with, and counted on the prompt (`accessListAddresses` / `accessListStorageKeys`); a hardware wallet's account refuses it with 4200 (`dapp_access_list`, `web3.rs`; test `eth_send_transaction_carries_the_access_list`). | Forward WC requests to `Web3:request`; don't answer `eth_sign` in your own handler. |
| PERM-007~Mobile | Confirmation for requests from WalletConnect | **B** | Session proposals need `WalletConnect:approveSession`. Requests outside the approved chains, methods or accounts are answered with WC errors 5100/5101/5103 before reaching the app (`wcmanager.rs` `pump`; tests `request_violation_enforces_approved_namespaces`, `request_account_violation_enforces_approved_accounts` in `rust/tests/walletconnect.rs`, `requests_outside_approved_namespaces_are_auto_rejected` in `rust/tests/wcmanager_audit.rs`). The rest are queued; `WalletConnect:handle {Topic, Id}` runs each through the `Web3:request` pipeline under the origin `wc:<topic>`, so privileged methods raise the normal prompt and refused methods (`eth_sign`, …) are refused; the result or error goes back to the dApp. An EVM request for a chain other than the current network is refused (4901). Tests `approved_session_is_a_wc_origin_connection_and_requests_reach_the_queue`, `eth_sign_over_walletconnect_is_refused`, `claimed_url_is_never_the_origin` (`rust/src/handlers/wc.rs`). | Pass every `wc_session_request` to `WalletConnect:handle` (Dart `walletConnect.handle(req)`); never answer a signing method with `WalletConnect:respond`. |
| PERM-008~Browser | User consent for dApp access | **A** | `eth_accounts` returns only accounts connected to the exact origin, else `[]` (the `eth_accounts` arm of `web3.rs` `request_for_key`); `personal_sign`, `eth_signTypedData*`, `eth_sendTransaction` refuse an origin with no connection or an unconnected `from` (`personal_sign`, `sign_typed_data`, `eth_send_transaction`). `eth_requestAccounts` always raises a `connect` prompt. Test `eth_accounts_is_scoped_to_the_connected_origin` (`web3.rs`). `eth_decrypt` / `eth_getEncryptionPublicKey` and the other wallet-only methods (`solana_*`, `mpurse_*`, `snap_*`, `metamask_*` not implemented) answer 4200 without contacting the RPC node, so the address is not leaked to it (`passthrough_denied`, test `wallet_only_methods_are_refused_without_contacting_the_node`). | Nothing. |
| PERM-009 | User confirmation before switching chains | **A** | `wallet_switchEthereumChain` always raises a `chain_switch` approval, even for a known chain (`web3.rs`, `wallet_switch_chain`); unknown chains get 4902. `wallet_addEthereumChain` raises `add_network` (`wallet_add_chain`). Approve path tested in `chain_switch_approve_switches_current_network` (`rust/tests/request_approve.rs`). The prompts carry `currentNetwork` / `targetNetwork` (Network objects), `isNewNetwork`; `isKnown` / `knownName` and a `network_symbol_mismatch` warning for an added chain (`rust/src/handlers/web3_enrich.rs`, `chain_switch` / `add_network`). A switch emits `js:chainChanged {host, chainId}` to connected origins and the requester only, from the approval and from `Network:setCurrent` (`request.rs` `approve_chain_switch` and `handlers/network.rs`, through `web3.rs` `emit_chain_changed`; tests `approved_chain_switch_tells_the_requester_and_connected_origins`, `chain_changed_goes_to_connected_origins_only`, `rust/src/handlers/web3_enrich/tests.rs`). | Render `ChainSwitchRequest` / `AddNetworkRequest` with both networks and every warning; never auto-approve. |
| PERM-010~Mobile | Confirmation for requests from embedded browser | **A** | Every privileged method goes through `request::run_approved` (`request.rs`): connect, message and typed-data signing, transactions, chain add/switch. `wallet_watchAsset` and other unimplemented `wallet_*` methods are refused with 4200 (the `wallet_` prefix of `PASSTHROUGH_DENIED_NAMESPACES`, `web3.rs`). | Nothing beyond rendering the prompts. |
| PERM-010~Browser | User confirmation before processing requests | **A** | Same as above. | Same. |
| VERI-001 | Invalid address checksum detection | **A** | One rule, `evm::check_address` (`rust/src/evm.rs`): a mixed-case address must be its exact EIP-55 checksum, else it is refused; an all-lowercase or all-uppercase one is accepted but carries no checksum. `evm::build_unsigned` (`evm.rs`) applies it to `to`, so every EVM signer refuses a bad checksum: MPC, Ledger, air-gap, CatCard, Bitfi and the web wallet's `walletcore::sign_evm_tx`; the KeyTool (`txbuild/evm.rs`, `parse_address`) uses the same rule for `to` and for addresses in the calls it encodes. The ERC-20 recipient is checked before it is encoded into calldata (`handlers/simulate.rs`, `evm_asset_tx`). A dApp's `eth_sendTransaction` with a bad checksum is refused with -32602 before any prompt is queued (`handlers/request.rs`, `check_before_prompt`). `Address:validate {Address}` returns `{valid, checksummed, warning}` for a send form. Tests: `eip55_tests` (spec vectors, `evm.rs`), `sign_tx_checks_account_kind_and_recipient` (`rust/tests/evm_sign.rs`), `evm_bad_checksum_is_refused_before_the_device` / `_the_card` (`ledger/tests.rs`, `catcard/tests.rs`), `sign_request_refuses_a_bad_checksum` (`rust/tests/airgap_ffi.rs`), `bitfi::tests`, `erc20_recipient_checksum_is_checked` (`rust/tests/transfer_asset_amount.rs`), `bad_checksum_is_refused_before_the_prompt` (`request.rs`), `eip55_rule_matches_the_wallet_signers` (`txbuild/evm/tests.rs`). | Check typed-in addresses with `Address:validate` in the send screen, so the user learns of a bad checksum before the confirm sheet. |
| VERI-002 | Links to blockchain explorers | **B** | `Network.ResolvedBlockExplorer` (`rust/src/models/network.rs`, `Network::resolved_block_explorer`), `Transaction.url` built by `network.transaction_url(hash)` (`network.rs`). A stored explorer must be `https://` on a public host (`validate_explorer_url`, `network.rs`): one from `Network:create` or a dApp's `wallet_addEthereumChain` is refused otherwise (`web3.rs` `wallet_add_chain`, `request.rs` `approve_add_network`), and a legacy one that fails is ignored when links are built. Tests `explorer_url_validation` (`network.rs`), `add_chain_refuses_an_unsafe_explorer` (`web3.rs`). | Show explorer links for addresses, contracts and tx hashes in the confirm sheet and history. Hide the link when the base is empty. |
| VERI-003 | Transaction simulation | **B** | `Transaction:simulate` (`rust/src/handlers/simulate.rs`, `simulate_impl`): `decodedMethod`/`decodedArgs`, `effects` (transfers, approvals, NFT moves), `balanceChanges`, `willRevert`/`revertReason`, fee, `warnings`. EVM via `debug_traceCall` with `eth_call` fallback; Solana, Tron, Bitcoin too. A dApp's transaction is simulated when its `TransactionSignRequest` is raised (`rust/src/handlers/web3_enrich.rs`, `transaction_sign`), and the result is on the request; the simulation is bounded by `Web3:setSimulationTimeout` (2.5 s default), and when it fails or times out `effectsUnavailable` says why, with a `simulation_unavailable` warning. It never changes what is signed. Tests `transaction_prompt_carries_the_simulation`, `simulation_timeout_yields_effects_unavailable`, `signed_bytes_are_identical_with_and_without_enrichment` (`rust/src/handlers/web3_enrich/tests.rs`). | Render the request's `decodedMethod` / `decodedArgs`, `effects`, `balanceChanges`, `willRevert`, fee and `warnings` before the approve button; when `effectsUnavailable` is set, say the outcome is unknown. |
| VERI-004 | EIP-712 message parsing | **B** | `eth_signTypedData*` recognises ERC-2612 and DAI `Permit`, Uniswap Permit2 (`PermitSingle`, `PermitBatch`, `PermitTransferFrom`, `PermitBatchTransferFrom`, witness variants) and Seaport `OrderComponents` by their struct definitions, and adds `typedDataSummary` (token, spender / offerer, amount, deadline, Seaport offer and consideration with recipients, a one-line `title`) to the request (`rust/src/eip712_summary.rs`, `summarize`, hooked in `web3.rs` `sign_typed_data`), computed from the declared-only document. Tests in `eip712_summary.rs` (`erc2612_permit_is_summarised`, `dai_permit_is_summarised`, `permit2_permit_single_is_summarised`, `seaport_listing_is_summarised`, …) and `sign_typed_data_summarises_permit2` (`web3.rs`). | Show `req.typedDataSummary` (Dart `TypedDataSummary`) above the raw typed data, and every `warnings` entry. |
| VERI-005 | Clear token approval dialog | **B** | Transactions: the request's simulation (VERI-003) and `Transaction:simulate` decode `approve`/`increaseAllowance`/`setApprovalForAll` into `effects` (`erc20_approve` with token, spender, amount) and adds `erc20_approve_unlimited`, `erc20_increase_allowance`, `set_approval_for_all` warnings (`simulate.rs`, `evm_warnings`; test `simulate_evm_matches_selectors_on_bytes_and_warns_on_approvals`). Signed approvals (permits, Permit2): `typedDataSummary.tokens` gives token, curated symbol, decimal-scaled `amountFormatted`, `unlimited`, and the spender with its curated label; warnings `eip712_unlimited_amount`, `eip712_deadline_far_future`, `eip712_no_deadline`, `eip712_unexpected_verifying_contract` (`eip712_summary.rs`, `Summarizer::expect_contract` / `amount_entry` / `deadline`). `Contracts:lookup` labels the spender; `Token:discoverToken` gives symbol/decimals of an unknown token. | Show token (symbol + address), spender (label + address), amount in token units, and an explicit "unlimited" warning. |
| VERI-006 | Clear message signing dialog | **B** | `messageText` carries the full text (`web3.rs`, `message_text`); for typed data, the payload shown is reduced to what is actually signed: keys the types don't declare are dropped (`web3.rs`, `sign_typed_data`; test `sign_typed_data_prompts_with_declared_fields_only`), and well-known messages get `typedDataSummary` (VERI-004); sign-in messages get `siweFields` (PERM-001). The request also carries that document as `structuredData` / `structuredDomain` / `structuredPrimaryType`, the `verifyingContract`'s curated `verifyingContractLabel`, `from`, and a `message_not_text` warning for a message that is not readable text (`rust/src/handlers/web3_enrich.rs`, `message_sign`; tests `typed_data_prompt_carries_the_structured_view`, `binary_personal_sign_is_flagged_and_text_is_not`, `rust/src/handlers/web3_enrich/tests.rs`). | Show the whole message, scrollable, never truncated; for EIP-712 show the full `domain` including `verifyingContract` and `chainId`, and the summary when present. |
| VERI-007 | Mandatory message review | **C** | – | Keep the sign button disabled until the user has scrolled to the end. |
| THRE-001 | Trusted dApp detection | **B** | A small curated list of exact dApp origins is embedded (`rust/src/origin_data/trusted_dapps.json`); `Web3:setTrustedOrigins` extends or replaces it. Every `connect` request carries `originClassification` (`trusted` / `unknown` / `lookalike`), `originTrusted`, `knownName` and `lookalikeOf` (`origin::annotate_connect`, `rust/src/origin.rs`, hooked in `web3.rs` `build_connect_value`); `Web3:checkOrigin` classifies a page before it loads. Only the exact origin is trusted: another port, scheme or subdomain is `unknown`. Tests `trusted_classification_is_exact_origin`, `lookalikes_of_trusted_origins` (`origin.rs`), `connect_value_carries_origin_classification_and_disclosure` (`web3.rs`). | Badge trusted origins with `knownName`; mark `unknown` ones as unverified; show a strong warning for `lookalike`, naming `lookalikeOf`. Extend the list with the dApps your app features. |
| THRE-002 | Malicious and poisoned address detection | **B** | `Recipient:check {Address, Chain?, Network?, Account?}` (`rust/src/recipient.rs`, `rust/src/handlers/recipient.rs`) returns `lookalikes`: contacts, own accounts or past recipients whose address body shares ≥ 3 leading and ≥ 3 trailing characters (≥ 7 in total; first 4 + last 4 and its variants), case-insensitive, but is a different address; and `denylisted` against a host-managed list (`Recipient:setDenylist {Addresses, Append?}`, kept in the DB config table). EVM, Bitcoin family, Solana, Tron. `Transaction:simulate` adds `recipient_lookalike` (warn) and `recipient_denylisted` (block) for the payee. A dApp's `TransactionSignRequest` carries the same warnings, checked whether or not its simulation completes (test `recipient_checks_do_not_depend_on_the_simulation`, `rust/src/handlers/web3_enrich/tests.rs`). Tests: `lookalike_true_positives`, `lookalike_near_misses_are_not_flagged` (`recipient.rs`), `denylist_replace_append_and_match`, `simulate_hook_appends_recipient_warnings` (`handlers/recipient.rs`). | Feed the denylist from a source you trust (`Recipient:setDenylist`) and keep it fresh. Refuse to send to a denylisted address; on a lookalike, show both addresses in full and require an explicit acknowledgement. |
| THRE-003 | Phishing dApp detection | **B** | `Web3:setPhishingList` loads a denylist in MetaMask's `eth-phishing-detect` format (`blacklist` / `whitelist` / `fuzzylist` / `tolerance`), stored across restarts, matched as that project's detector does: allowlist, then blocklist (domain or subdomain), then Levenshtein fuzzy matching (`PhishingList::check`, `origin.rs`). A listed origin is refused with EIP-1193 4100 for every method, before any prompt, even if already connected (`origin_gate`, `web3.rs`). No list is bundled; without one nothing is blocked. Entries with a path are skipped (an origin has none). Tests `phishing_list_matches_eth_phishing_detect_test_cases` (the project's own `test-config.ts` cases), `phishing_whitelist_overrides_blacklist_and_fuzzy` (`origin.rs`), `phishing_origins_are_refused_before_any_prompt` (`web3.rs`). | Fetch `https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json` (or your own list), pass it to `Web3:setPhishingList` at start-up and refresh it regularly. Call `Web3:checkOrigin` before loading a page and show an interstitial for `phishing`. |
| THRE-004 | dApp access disclosure dialog | **B** | `ConnectRequest.disclosure` states what connecting grants: `accountRead`, `requestSignatures`, `requestTransactions`, and a ready-made `text` (`origin.rs`, `annotate_connect`). | Show `disclosure.text` (or your own wording of the same) in the connect dialog. |
| THRE-005 | Unknown address detection | **B** | `Recipient:check` returns `isContact` (+ `contact`), `isOwnAccount`, `sentCount` / `sentBefore` / `lastSent` and `firstTime`; `Transaction:simulate` adds a `recipient_first_time` (info) warning. Past sends come from the stored `Transaction` rows (`Transaction:signAndSend`, `Account:signAndSendTransaction` on native, once per hash, and `Transaction:backfill`; ERC-20 payees read from the calldata). Backfilled Solana SPL rows name token accounts: one counts for a wallet (the checked address, a contact or an own account) when it is that wallet's associated token account for the row's mint (Token or Token-2022), derived locally. Not covered: SPL sends to a token account that is not an associated one, `Account:signAndSendTransaction` sends of a pre-built Solana transaction or Tron raw data (the row has no recipient), and the browser build, which has no `Transaction` table (`historyCovered: false`). Tests: `contact_lookalike_and_first_time`, `past_sends_count_and_lookalike` (`handlers/recipient.rs`), `spl_history_rows_match_the_owning_wallets` (`recipient.rs`), `ethereum_sign_and_send_records_one_row_per_hash` (`handlers/account.rs`). | Show the first-time notice on the confirm screen; if you keep history elsewhere (or in the browser), add your own "sent before" signal. |
| THRE-006 | Full dApp URL display | **B** | `req.host` is the full `scheme://host[:port]` of the requesting frame, never reduced to a parent domain (`host_key`, `web3.rs`). The connect request adds `origin` (normalised, ASCII) and `originUnicode` (punycode decoded) (`origin.rs`, `annotate_connect`). | Show the full origin (scheme, every subdomain, port), never truncated or ellipsised. For WalletConnect, label the dApp's self-reported URL as unverified. |
| THRE-007 | Malicious or spam token filtering | **A** | By design: libwallet never auto-discovers tokens or NFTs. The token list is the curated registry (`rust/src/curated.rs`) plus tokens the user adds; the `Nft` table is never filled from an indexer. Airdropped spam never appears. | If you add an indexer, hide unknown assets by default. |
| PHYS-001 | Clipboard seed phrase leak prevention | **C** | Mnemonics reach the app only through `Wallet:generateMnemonic` and the export endpoints. | Warn before copying a secret, clear the clipboard after a short delay, and block screenshots on the secret screens (Android `FLAG_SECURE`, iOS secure text field / capture detection). |
| PHYS-002~Mobile | Robust authentication | **B** | `Vault` secure backend: a per-entry key in the Secure Enclave / Keystore behind biometrics or device passcode (`Vault:capabilities`, `Vault:create {Backend:"secure"}`); passwords use Argon2id. Wrong passwords on a password entry back off: 3 free tries, then 1 s doubling to 5 min, per entry, in memory, reset on success; inside the wait the attempt fails at once with the retry time (`rust/src/vault/session.rs`, `unseal_throttled`; test `unlock_backs_off_after_wrong_passwords`). | Prefer the secure backend; reject weak PINs; show the retry time; throttle any password prompt that doesn't go through a vault entry (a plain `Password` share). |
| PHYS-002~Browser | Robust authentication | **A** | Every NEW password goes through `rust/src/password_policy.rs`: at least 8 characters, length over complexity (no composition rules), not in the SecLists top-1000 list nor one of those with cheap digits / symbols or letter swaps around it (`P@ssw0rd1`), no repeats, sequences or keyboard walks, not built on the wallet name / email passed as `Context`. It applies to new Password shares (`keystore::password_to_ed25519`: creation, import, promote, reshare, `recrypt` to a new password), password vault entries (backend password, `Vault:changePassword`, `Password`-kind secrets now ≥ 8 characters, was 6) and the web vault (`walletcore::encrypt`). `Password:check {Password, Context?}` returns `{Ok, Reasons:[{Code, Message}], Strength}` for live feedback. Existing shares, vault entries and web vaults keep opening with their old passwords; `recrypt` to the same password (KDF upgrade) is allowed. Wrong vault passwords back off (PHYS-002~Mobile). Tests: `password_policy.rs`, `vault/tests.rs`, `rust/tests/password_kdf.rs` (`weak_passwords_are_refused_for_new_shares_only`). | Call `Password:check` as the user types and show its `Reasons`; pass the wallet name and email in `Context`. |
| PHYS-003 | Seed phrase access warning | **C** | – | Show a risk warning before revealing a mnemonic or private key. |
| PHYS-004 | Manual wallet lock | **B** | `Vault:lock` (one entry or all) wipes cached unsealed secrets (the `lock` arm of `rust/src/handlers/vault.rs` `route`; `vault/session.rs` `forget` / `lock_scope`). | Provide a visible Lock button that calls `Vault:lock` and returns to your lock screen. |
| PHYS-005 | Seed phrase access control | **A** | `Wallet:exportSecret` and `Account:exportPrivateKey` refuse to run without one key description (`rust/src/handlers/wallet.rs` `export_secret`, `handlers/account.rs` `export_private_key`); with a vault reference the OS prompt is enforced. | Ask for authentication in your UI too (with a vault reference this is the OS prompt). |
| PHYS-006~Mobile | Automatic wallet lock | **B** | `Lifecycle:update {Status:"background"/"paused"/"hidden"}` wipes every cached secret (`rust/src/handlers/lifecycle.rs`, `update`); `CacheSeconds` bounds how long an unsealed secret lives (`vault::Policy`). | Report lifecycle changes; add an inactivity timer (≤ 15 min, WSC 3.4) and lock when the device locks. |
| PHYS-006~Browser | Automatic wallet lock | **B** | Same; `hidden` maps to a hidden tab. | Inactivity timer ≤ 15 min; lock on `visibilitychange` if your threat model allows. |

## WSC controls

| ID | Control (short) | Status | libwallet: how / where | Implementor must |
|---|---|---|---|---|
| 1.1 | Minimal extension permissions | **N/A** | libwallet is a library, not a browser extension. | Extension hosts: request only what you need. |
| 1.2 | No interactive `web_accessible_resources` | **N/A** | Same. | Same. |
| 1.3 | No leaks to trackers or analytics | **A** | No telemetry or analytics; crashes are recorded locally only (`rust/src/handlers/crash.rs`). Network traffic goes to the configured RPC / explorer / WalletConnect relay, and to swap or quote providers only when those features are used. | Don't add trackers; remember your RPC provider sees addresses. |
| 1.4 | Inject before page scripts (`document_start`) | **C** | `provider.js` installs `window.ethereum` with `defineProperty` and announces EIP-6963 on demand, so late injection still works. | Where the WebView allows it, inject at document start (`WKUserScript` `.atDocumentStart`, Android `addDocumentStartJavaScript`), as the WebView guide's Step 5 shows. |
| 2.1 | No sensitive endpoints before connect | **A** | See PERM-008. `eth_chainId` / reads are public; accounts and signing need a connection for that exact origin. | – |
| 2.2 | User approves every signature / transaction | **A** | See PERM-010. | Render prompts. |
| 2.3 | Unlock before handling requests when locked | **B** | See PERM-002. | Gate prompts behind your unlock screen. |
| 2.4 | No arbitrary-data signing (`eth_sign`) | **A** | See PERM-006. | – |
| 2.5 | Consent before loading remote URLs | **C** | libwallet loads no NFT metadata or images. WalletConnect peer icons and any NFT `image` URLs are only passed to the app. | Don't fetch remote images (dApp icons, NFT media) without the user's consent or a privacy proxy. |
| 2.6 | Spam NFT filtering | **A** | See THRE-007. | – |
| 3.1 | Manual lock | **B** | See PHYS-004. | Lock button. |
| 3.2 | Strongest device authentication | **B** | `Vault` secure backend (Secure Enclave / Keystore, biometrics, passcode); see [secret-storage.md](secret-storage.md) and [passkeys.md](passkeys.md). | Use it when `Vault:capabilities` reports `Secure`. |
| 3.3 | Password policy favouring length | **A** | `password_policy` on every new password; see PHYS-002~Browser. | Show `Password:check` feedback. |
| 3.4 | Auto-lock on inactivity (≤ 15 min) | **B** | See PHYS-006. | Inactivity timer. |
| 4.1 | First-interaction warning in Connect | **B** | `ConnectRequest.alreadyConnectedIds` (empty = not connected now); `Web3/Connection GET {Host}` for history. | Show a "first time connecting to this site" notice. |
| 4.2 | Disclose read access + signature requests | **B** | See THRE-004. | Show `disclosure`. |
| 4.3 | Unknown vs official dApp | **B** | See THRE-001. | Show `originClassification`. |
| 4.4 | Block known phishing dApps | **B** | See THRE-003: refused by the core once a list is loaded. | Load and refresh the list. |
| 4.5 | Unknown vs well-known address | **B** | See THRE-005 (`Recipient:check`). `Contracts:lookup` labels curated contracts. | Show contract labels and the contact name. |
| 4.6 | Block known scam addresses | **B** | See THRE-002: `Recipient:setDenylist`, `denylisted`, `recipient_denylisted` (block). libwallet ships no list. | Load a denylist; refuse the send. |
| 4.7 | First-time address warning | **B** | See THRE-005: `firstTime`, `recipient_first_time`. | Show the warning. |
| 4.8 | List connected dApps, revoke | **B** | See PERM-004. | Connected-sites screen. |
| 4.9 | Show ENS name of destination | **B** | `Names:resolve` (name → address, homograph refusal in `rust/src/names.rs`) and `Names:reverse {Address, Chain?, RPC?}` (`rust/src/handlers/names.rs`, `names::reverse_ens` / `reverse_sns`): the ENS primary name, or the SNS primary domain for Solana, returned only when it resolves forward to the same address (`status: verified`); a reverse record that does not is `unverified` and its name is withheld. Native builds only. Tests: `reverse_ens_returns_a_forward_verified_name`, `reverse_ens_rejects_a_spoofed_reverse_record` (`handlers/names.rs`), `reverse_sns_returns_a_forward_verified_primary`, `reverse_sns_rejects_a_stale_or_spoofed_primary` (`names.rs`). | Show the name the user typed, or the verified reverse name, next to the full address. |
| 4.10 | Friendly tx details (contract, function, spender, amount, gas) | **B** | See VERI-003 / VERI-005: the fields are on the `TransactionSignRequest`. | Render `decodedMethod`, `decodedArgs`, effects, fee. |
| 4.11 | Show EIP-712 domain + only the signed struct | **B** | Declared-only reduction is enforced (`web3.rs`, `sign_typed_data`); the request carries it as `structuredDomain` / `structuredData` (see VERI-006). | Display `domain` and the primary struct. |
| 4.12 | Separate dApp-sourced from wallet info | **C** | The WebView path passes no dApp-chosen title, only the origin. WalletConnect metadata (`name`, `url`, `icons`) is dApp-supplied; on prompts it arrives as `Value.claimedPeer` with `verified: false`, length-capped and with `https:` icons only. | Frame dApp-supplied strings visually, cap their length, never let them sit where wallet text goes. |
| 4.13 | Parse well-known EIP-712 protocols | **B** | See VERI-004: `typedDataSummary` for Permit, DAI permit, Permit2 and Seaport. | Show the summary. |
| 4.14 | Do not truncate dApp domain | **B** | See THRE-006. | Show the full origin. |
| 4.15 | Review all data before sign is enabled | **C** | See VERI-007. | Scroll gate. |
| 4.16 | Explorer links | **B** | See VERI-002. | Links. |
| 4.17 | Warn before copying mnemonic | **C** | See PHYS-001. | Warning + clipboard clear. |
| 4.18 | Block mnemonic screenshots (mobile) | **C** | – | `FLAG_SECURE` / iOS capture protection. |
| 4.19 | Mnemonic obfuscated by default | **C** | – | Blur until tapped. |
| 4.20 | Show truncated data in full | **B** | Amounts are exact (`{v,e,f}` objects and base-unit strings); addresses are full strings. | Offer "show full" for every shortened address or rounded amount. |
| 4.21 | Homograph / lookalike dApp URL | **B** | The connect request's `originUnicode` decodes `xn--` labels, and `originWarnings` flags `punycode`, `mixed_script` (Latin / Greek / Cyrillic in one label, `names::label_mixes_scripts`), `confusable_script` (a whole label of non-Latin lookalike letters, e.g. Cyrillic `аррӏе`) and `lookalike` (same skeleton as, one edit from, or embedding a trusted origin) (`analyze_with`, `origin.rs`). Test `punycode_and_homograph_warnings` (`origin.rs`). | Show both `origin` and `originUnicode` when they differ, and every `originWarnings` entry. |
| 5.1 | Cross-chain replay protection | **A** | Every EVM signature is chain-bound (EIP-155 or type 2); chain id 0 is refused (`evm.rs`, `check_chain_id`). Type 2 is used when EIP-1559 fees are requested (`simulate.rs`, `evm_fees`), type 1 (EIP-2930) when a legacy-priced transaction carries an access list. | – |
| 5.2 | Refuse EIP-712 with foreign chainId | **A** | See PERM-003. | – |
| 5.3 | Warn on bad EIP-55 checksum | **A** | Refused, not just warned about, on every EVM signing path and before a dApp prompt. See VERI-001. | Show the error; offer `Address:validate` in the send form. |
| 5.4 | Warn on address without checksum | **B** | An all-lowercase or all-uppercase EVM recipient gets a `recipient_no_checksum` warning (severity `info`) in `Transaction:simulate` / `Transaction:validate` `warnings`, in a dApp `transaction_sign` request's `value.warnings`, and in `Address:validate`'s `warning`; the KeyTool preview adds `noChecksum`. | Show the warning on the confirm screen. |
| 6.1 | Inject only into secure contexts | **A** | `provider.js` does not install when `window.isSecureContext` is false (`provider.js`, its `isSecureContext` check), and `Web3:request` refuses `http://` origins other than `localhost`, `*.localhost`, `127.0.0.0/8` and `::1` with EIP-1193 4100 (`insecure_refusal`, `origin.rs`). A host can opt in for LAN development with `Web3:setConfig {AllowInsecureOrigins: true}`, which also relaxes the provider. Tests `insecure_origins_are_refused_unless_opted_in` (`web3.rs`), `insecure_origins_need_opt_in` (`origin.rs`). | Leave `AllowInsecureOrigins` off in release builds. |
| 6.2 | Validate message origin | **B** | The WebView analog: `Web3:request` requires the frame origin and has no default (`web3.rs`, `request`; test `origin_is_required`); `provider.js` refuses cross-origin sub-frames (its `window.top` origin check, before it installs). Correctness depends on the host passing the real per-frame origin. | Take `origin` from the per-frame message API, never the top-level URL. |
| 6.3 | Treat page messages as untrusted | **A** | Every parameter is validated in Rust before any prompt: hex, typed-data parse + hash, EIP-3085 fields, RPC URL gate for `wallet_addEthereumChain` (`web3.rs`, `wallet_add_chain`). | – |
| 6.4 | No authorization in the page world | **A** | `provider.js` only forwards; every permission decision is in `web3.rs`, keyed by the host-supplied origin. | – |
| 6.5 | No external messaging | **N/A** | Extension-specific (`onMessageExternal`). | – |
| 6.6 | Exact scheme / host / port matching | **A** | Permissions are keyed by `scheme://host[:port]` and looked up by exact match (`web3.rs`, `host_key`, and `connected_site::for_host`); a subdomain or another port is a different site (test `eth_accounts_is_scoped_to_the_connected_origin`). | – |
| 7.1 | Seed encrypted with a strong algorithm | **A** | Shares are sealed with `bottlers`; password shares under Argon2id (`keystore.rs`); vault entries under Argon2id or the platform keystore (`rust/src/vault/blob.rs`). See [key-handling.md](key-handling.md). | – |
| 7.2 | Reputable crypto libraries | **D** | Primitives come from `purecrypto`, `bottlers`, `outscript` and the TSS stack, in-house pure-Rust crates validated against published test vectors but with **no third-party audit** (stated in purecrypto's `docs/validation.md`). See [G15](#g15-third-party-crypto-audit). | – |
| 7.3 | Strong password KDF | **A** | Argon2id for new password shares and vault entries (`keystore.rs`, `vault/blob.rs`); shares sealed before 0.5.11 still open with PBKDF2 and should be re-sealed ([key-handling.md](key-handling.md#password-kdf)). | Re-seal legacy shares when the user next enters the password. |
| 7.4 | Encrypted cloud backup + user informed | **A** | `Wallet:backup` holds only sealed shares and public data; it cannot sign on its own ([key-handling.md](key-handling.md#backup)). | Tell the user that a backup plus their password is enough to attack offline; store it where only they can read it. |
| 7.5 | Key material only leaves through export | **A** | Vault secrets are unsealed inside Rust and never cross the FFI unless the entry is `Exportable` (off by default, `vault::Policy`); keys leave only through `Wallet:exportSecret` / `Account:exportPrivateKey`, which need credentials. Tests in `rust/src/vault/tests.rs` (`vault_key_descriptions_create_and_sign_without_the_secret_in_params`). | – |

## Implementor checklist

Only the B and C items: what your app must build. Each line names the
libwallet request to use. "Dart" refers to `LibwalletClient`.

### Connecting dApps

1. **Connect dialog** (`ConnectRequest`, from `Web3:request`
   `eth_requestAccounts` / `wallet_requestPermissions`):
   - show `req.origin` in full: scheme, every subdomain, port; never truncate
     (THRE-006, WSC 4.14); when `req.originUnicode` differs, show both;
   - show `req.originClassification`: badge `trusted` with `knownName`, mark
     `unknown` as unverified, warn loudly on `lookalike` naming `lookalikeOf`,
     and show every `originWarnings` entry (THRE-001, WSC 4.3, 4.21);
   - show `req.disclosure.text`: the site will see the chosen addresses,
     their balances and history, and may ask for signatures and transactions
     (THRE-004, WSC 4.2);
   - if `req.alreadyConnectedIds` is empty and `Web3/Connection GET {Host}`
     has no row, say this is the first connection to the site (WSC 4.1);
   - let the user pick accounts from `req.availableAccounts`, then
     `Request:approve {Id, Accounts}`.
2. **Connected sites screen**: `Web3/Connection GET` (Dart
   `client.web3Connections.list()`), revoke with `DELETE Web3/Connection/<id>`;
   WalletConnect sessions from `WalletConnect:sessions`, revoke with
   `WalletConnect:disconnect {Topic}` (PERM-004, WSC 4.8).
   **Token approvals screen** (PERM-005): `Token:allowances {Account,
   Network}` (Dart `client.tokens.allowances(...)`), revoke with
   `Token:buildRevoke {Account, Token, Spender, Kind}` and sign the returned
   `transaction` through the usual confirm sheet. Tell the user the scan
   reveals the address to the RPC node (`eth_getLogs` filtered on it).
3. **WalletConnect proposals**: show the dApp's self-reported `name`/`url`
   as unverified. `WalletConnect:approveSession` offers only the methods
   `Web3:request` implements when you pass no `Methods`, and never
   `eth_sign` / `eth_decrypt`. Pass each session request to
   `WalletConnect:handle {Topic, Id}`; its prompts have host `wc:<topic>`
   and an unverified `claimedPeer` (PERM-007, THRE-006).
4. **Frame origin**: pass the requesting frame's origin to `Web3:request`
   from the WebView's per-frame message API (WSC 6.2).
   **Phishing list**: load MetaMask's `eth-phishing-detect` config (or your
   own) with `Web3:setPhishingList` at start-up and refresh it; call
   `Web3:checkOrigin` before loading a page and show an interstitial for
   `phishing` (THRE-003, WSC 4.4).
5. **Injection timing**: inject `Web3:injectionScript` at document start where
   the WebView supports it (WSC 1.4).
6. **Remote content**: don't auto-load WalletConnect icons or NFT media
   without consent or a proxy (WSC 2.5).

### Signing and transactions

7. **Lock gate**: never render a `PendingRequest` while the app is locked;
   show the unlock screen first, and approve with vault references
   (`{"Type":"Vault","Key":<entry id>}`) so the OS prompt runs inside
   libwallet (PERM-002, WSC 2.3).
8. **Message sheet** (`MessageSignRequest`):
   - show `messageText` (or hex of `messageBytes`) in full and scrollable
     (VERI-006);
   - for typed data, show the whole `domain` (name, version, `chainId`,
     `verifyingContract` with its `verifyingContractLabel`) from
     `structuredDomain`, and the primary struct from `structuredData`
     (WSC 4.11), with `typedDataSummary` (title, token, spender,
     amount, deadline) above it when present (VERI-004, WSC 4.13);
   - for a sign-in (`isSiwe` / `isSiws`), show "Log in to" the
     `siweFields['domain']` (PERM-001);
   - show every entry of `warnings` prominently;
   - keep Sign disabled until the user scrolled to the end (VERI-007,
     WSC 4.15);
   - draw dApp-supplied text inside a clearly marked, length-capped box
     (WSC 4.12).
9. **Transaction sheet** (`TransactionSignRequest`): render the request's
   `decodedMethod` / `decodedArgs`, `effects`, `balanceChanges`,
   `warnings`, `willRevert` / `revertReason` and the fee, simulated when
   the request was raised (VERI-003, WSC 4.10). When `effectsUnavailable`
   is set, say the outcome is unknown (`Transaction:simulate {Transaction:
   req.transaction}` can retry).
   For approvals show token, spender (label via `Contracts:lookup`), amount
   in token units, and the `erc20_approve_unlimited` /
   `set_approval_for_all` warnings prominently (VERI-005).
   For your own send screen, call `Recipient:check` (Dart
   `client.recipients.check`) on the recipient: block a `denylisted` one,
   show `lookalikes` with both addresses in full and an explicit
   acknowledgement, show a first-time notice, and show the contact name or
   the verified `Names:reverse` name (THRE-002, THRE-005, WSC 4.5–4.7, 4.9).
10. **Explorer links** on addresses, contracts and hashes, from
    `Network.ResolvedBlockExplorer` and `Transaction.url` (VERI-002, WSC 4.16).
11. **Full values**: every shortened address and rounded amount can be shown
    in full (WSC 4.20).
12. **Chain prompts**: render `ChainSwitchRequest` and `AddNetworkRequest`;
    never auto-approve (PERM-009).

### Keys and physical access

13. **Authentication**: use the `Vault` secure backend when
    `Vault:capabilities` reports it (biometrics / passcode); otherwise a
    password vault entry. Check new passwords with `Password:check` and
    show its `Reasons` (libwallet refuses weak ones anyway); show the retry
    time when a password vault entry backs off, and throttle any other
    password prompt yourself (PHYS-002, WSC 3.2, 3.3).
14. **Lock**: a manual Lock button calling `Vault:lock` (PHYS-004, WSC 3.1);
    report `Lifecycle:update {Status:"background"}` (or `hidden` in a
    browser) so cached secrets are wiped; add an inactivity timer of
    15 minutes or less (PHYS-006, WSC 3.4).
15. **Secret screens** (mnemonic from `Wallet:generateMnemonic`,
    `Wallet:exportSecret`, `Account:exportPrivateKey`):
    - warn about the risk before revealing (PHYS-003);
    - authenticate first; with a vault reference that is the OS prompt
      (PHYS-005);
    - blur the words until tapped (WSC 4.19);
    - block screenshots on mobile (WSC 4.18);
    - warn before copying to the clipboard and clear it after a short delay
      (PHYS-001, WSC 4.17).
16. **Backups**: tell the user what a `Wallet:backup` exposes and where to
    keep it (WSC 7.4).

### Mobile apps

libwallet is not a mobile wallet; these are the platform-specific parts of
the items above, gathered for apps that are.

17. **Secure storage**: create vault entries with `Vault:create
    {Backend:"secure"}` when `Vault:capabilities` reports it, so keys are
    sealed by the Secure Enclave / Android Keystore behind biometrics or the
    device passcode, and approve with vault references so the OS prompt runs
    for every signature (PHYS-002~Mobile, PERM-002~Mobile).
18. **App lifecycle**: map `AppLifecycleState` (or the native equivalents)
    to `Lifecycle:update` (`paused` / `background`), so cached secrets are
    wiped when the app leaves the foreground; lock when the device locks and
    after inactivity (PHYS-006~Mobile, WSC 3.4).
19. **Secret screens**: Android `FLAG_SECURE` and iOS capture detection on
    every screen showing a mnemonic or private key; hide them in the app
    switcher snapshot too (WSC 4.18, PHYS-001).
20. **In-app browser**: follow
    [webview_integration.md](../dart/doc/webview_integration.md): inject the
    provider at document start, take the origin from the WebView's own
    frame URL (never from the page), and keep the approval sheet visually
    outside the web content so a page cannot draw a fake one
    (PERM-010~Mobile, WSC 1.4).
21. **WalletConnect**: follow
    [walletconnect_integration.md](../dart/doc/walletconnect_integration.md):
    show the proposal with the dApp's claimed metadata marked as unverified,
    pass every session request to `WalletConnect:handle` (never answer a
    signing method with `WalletConnect:respond`), and treat `wc:` deep links
    and scanned QR codes as untrusted input that only starts a pairing
    (PERM-007~Mobile).
22. **Test it**: run the extension campaign in your in-app browser and the
    mobile campaign over WalletConnect (see
    [Running the Coinspect testing tool](#running-the-coinspect-testing-tool)).

## Known gaps

The D items, as work for libwallet. Each is self-contained; the files listed
are the ones it is expected to touch.

### G15. Third-party crypto audit

WSC 7.2 asks for reputable, reviewed cryptography. `purecrypto` (and the
crates built on it) are validated against test vectors and fuzzed, but have
had no third-party human audit. Commission one for the signing, sealing and
TSS paths libwallet uses, and link the report from
[key-handling.md](key-handling.md). Not a code change.

## The web wallet (`web/`) as an implementor

The browser wallet in `web/` (`web/app.js`, `web/index.html`) is a
send/receive wallet for EVM, Bitcoin and Solana with a Ledger / QR hardware
tab and an MPC console. It is **not a dApp provider**: no injected provider,
no EIP-6963, no WalletConnect. It has no tokens, NFTs, approvals, contacts or
history. So the PERM, VERI-004/006/007 and THRE dApp checks don't apply to
it yet. Against what does apply:

| Area | Status in `web/` |
|---|---|
| Manual lock (PHYS-004) | Done: Lock button (`#btnLock` in `index.html`); `lock()` wipes the mnemonic, the key-wallet seal and the backend's wallet handles and unlock material (share password, passkey-2FA record with its password, passkey handle) in the MPC branch too (`dropBackendUnlockMaterial`), closes a revealed secret and clears a copied one. |
| Auto-lock (PHYS-006~Browser) | Done: after 5 minutes without input (1 to 15 in Settings), and at once on returning to a tab hidden for longer; it runs `lock()` (`wireAutoLock`). Hardware sessions are left connected (no secret; a firmware update may be running). |
| Password policy (PHYS-002~Browser) | Done: the vault password must pass `Password:check` (the reasons are shown, the meter is its `Strength`), and `encrypt_blob` enforces the same policy. Wrong passwords (unlock, passphrase preview, reveal re-check) back off after 3 tries, 1 s doubling to 5 min (`vaultDecrypt`), in memory only: a reload starts over, and anyone who copies the `localStorage` blob can guess offline, so the Argon2id KDF is the real defence (see Vault storage). The MPC unlock password is not checked locally. |
| Seed access control (PHYS-005) | Done: the password is re-entered and the vault decrypted again (`openReveal` in `app.js`). |
| Seed access warning (PHYS-003) | Done (`openReveal`, `showRevealedKey`, `showRevealed` in `app.js`). |
| Seed obfuscation (WSC 4.19) | Done: blurred at onboarding and in the settings reveal, shown while held or after "Show" (`secretBlur`). |
| Clipboard (PHYS-001) | Done: copying the phrase (onboarding, reveal) or key warns first, then clears the clipboard after 60 s if it still holds the secret (read back only where the browser already grants it, otherwise overwritten), and on lock (`copySecret`). Clipboard history / sync outside the page can't be cleared. |
| EIP-55 (VERI-001, WSC 5.3/5.4) | Done: the send form checks the recipient with `Address:validate` and refuses a bad checksum (`validateSendAddress` in `app.js`); an address without a checksum adds a line to the confirm sheet (`prepareSend`). The wasm signer `walletcore::sign_evm_tx` builds through `evm::build_unsigned`. |
| Unknown / poisoned recipient (THRE-002/005) | Partial: the confirm screen calls `Recipient:check` (`confirmSend` in `app.js`): a denylisted recipient blocks the send, a lookalike needs an explicit acknowledgement, and a first-time notice is shown. With no contacts or history in the web wallet, lookalikes are only found against its own accounts and every recipient reads as first-time. |
| Explorer links (VERI-002) | Partial: tx hash link after broadcast only (`explorerUrl` in `app.js`). |
| Full values (WSC 4.20) | Partial: the confirm screen shows the recipient in full; balances are cut to 8 decimals. |
| Simulation (VERI-003) | Partial: EVM revert check and gas estimate for native sends (`prepareSend` in `app.js`). |
| Trackers (WSC 1.3) | Done: first-party scripts only, strict CSP (`index.html`), JS frame-buster. `connect-src` lists only the hosts the wasm talks to: `rpc.modchain.net` (chain RPC), `www.atonline.com` (backend, Spot discovery), `wss://*.g-dns.net` (Spot relays), and the Ledger manager / script runner. `web/tools/check-csp.mjs` (Pages CI) fails when the list and the code drift apart. No custom-RPC feature exists in the page; a host outside the list is blocked. **Caveat:** `wss://*.g-dns.net` is the one wildcard, and it is broader than it looks: Spot relay names encode their IP (`<base32 ip>.g-dns.net`, see spotlib `resolver.rs`), so the entry admits a WebSocket to any IP. What stops exfiltration over it is TLS (the server needs a valid certificate for that name), so the real boundary is the relays' certificate key, not the host list. Fix (Spot side, requested): a fixed browser-facing relay hostname, then pin that one host here. |
| Vault storage (WSC 7.1/7.3) | Partial: the blob is in `localStorage`, now Argon2id 64 MiB × 3 (`walletcore::encrypt`, format `LW2`, the cost `Vault` uses); old PBKDF2 (`LW1`) vaults are re-sealed at their next unlock, keeping the old blob until the new one is verified and the next unlock succeeds (`web/vault-upgrade.mjs`, see [secret-storage.md](secret-storage.md#the-web-wallets-vault)). Still a password-only blob an attacker can copy and guess offline, on a shared GitHub Pages origin. |
| Passkeys (PHYS-002, WSC 3.2) | Done for the MPC wallets (WebAuthn PRF seal); the mnemonic vault is password-only. |

## Running the Coinspect testing tool

libwallet is a framework, not a wallet: it ships no app of its own to put
through Coinspect's campaigns, and most checks judge screens only your app
draws. Running the campaigns is therefore the implementor's job, against
your own build, before each release:

- the **extension** campaign if your app has a dApp browser (an injected
  provider), plus `WSR-PERM-010~Mobile` for an in-app browser;
- the **mobile** campaign if your app supports WalletConnect.

Keep the screenshots of your prompts: they are the evidence the WSR asks
for. This section explains how the testing dApp reaches a wallet, what
libwallet already guarantees, and what your app must get right. If a check
fails in the core rather than in your screens (a request that should have
been refused or prompted and was not), report it to libwallet.

### How the dApp talks to a wallet

The testing dApp (source read at commit `a817a5f`; hosted at
[wsf.tools](https://wsf.tools)) finds wallets the standard way:

- It listens for EIP-6963 `announceProvider` and falls back to
  `window.ethereum` when nothing announces. `provider.js` does both.
- Wallet flags (`isMetaMask`, …) are used only to label the evidence,
  never to change behaviour.
- The **extension** campaign (`/wizard/extension/<check>`) always uses the
  injected provider.
- The **mobile** campaign uses WalletConnect (Reown AppKit), except
  `WSR-PERM-010~Mobile`, which uses the in-app browser's injected provider.

Other properties that matter for a test setup:

- **Polygon only.** Every action except chain switching first checks
  `eth_chainId == 0x89` and refuses otherwise. Polygon (`evm.137`) is a seeded
  libwallet network, so `wallet_switchEthereumChain` to `0x89` works after
  approval.
- **Funds.** Most steps ask the tester to reject. The THRE-002 setup step
  approves a 0-value transaction, which needs a little POL for gas. VERI-003
  builds a 0.01 POL swap, which needs that balance to simulate.
- **No contract deployment** is needed.
- **Results are not scored automatically.** Each request's
  outcome is recorded (resolved, declined, error code, timing), and a human
  judges the wallet's screens.
- **Not embeddable.** It sends `X-Frame-Options: DENY`, so it cannot be
  loaded in an iframe; it must be the top-level page.

### What can be tested

- **The web wallet (`web/`): no.** It is not a provider. Its WASM build
  can't back one either: the `web3`, `request` and `wc` handler modules are
  native-only (`#[cfg(not(target_arch = "wasm32"))]` on their `mod` lines in `rust/src/handlers/mod.rs`), and the approval
  queue blocks a thread while it waits for the user, which the
  single-threaded browser build cannot do.
- **The Flutter test app (`dart/test_app`): not as is.** It is an
  integration-test shell with no WebView.
- **A Flutter app that implements
  [webview_integration.md](../dart/doc/webview_integration.md): yes**, for
  the extension campaign and `WSR-PERM-010~Mobile`. Nothing in the dApp
  depends on a particular wallet brand.
- **A mobile app using WalletConnect (mobile campaign): yes**, once it
  wires [walletconnect_integration.md](../dart/doc/walletconnect_integration.md).
  Request routing is in the core: approved sessions are connected as `wc:<topic>`
  and `WalletConnect:handle` sends their requests through the normal
  prompts. The relay transport now reaches the public relay:
  `WalletConnect:start {ProjectId}` (Dart `start(projectId:)`) dials
  `wss://relay.walletconnect.org` over TLS (rsurl's purecrypto backend,
  certificate chain and host name verified against the embedded `cacrt`
  roots) and authenticates with the `projectId` and an Ed25519 did-jwt, as
  the relay's client-auth spec requires (`walletconnect::connect_relay`,
  `authenticated_relay_url`). Verified: the JWT matches the WalletConnect
  specs' test vector byte for byte, a local `wss://` relay with a test CA
  works end to end, an untrusted issuer and a host mismatch are refused,
  and a TLS 1.3 handshake with the real relay succeeds (it answers 401
  without a projectId). A session on the real relay needs your own
  WalletConnect Cloud projectId, so the end-to-end check is your app's
  mobile campaign run.
  The relay connection reconnects on its own with jittered backoff, re-auths
  and resubscribes stored sessions; keepalive pings (`PingIntervalSecs`,
  default 30 s) detect a connection that goes silent without closing.
  The host sees `wc:connection` events (`connected` / `reconnecting` /
  `stopped`).
  The relay sees one stable client id (`did:key`) per wallet, which links
  its sessions; `RotateClientId` replaces it.

### Steps for an implementor

1. Build a libwallet-based app with a WebView dApp browser wired as in
   [webview_integration.md](../dart/doc/webview_integration.md), including
   the approval sheets from the [Implementor checklist](#implementor-checklist).
2. Create a dedicated test wallet. Do not use real funds beyond a little POL
   on Polygon for the THRE-002 setup transaction.
3. Make Polygon the current network (`Network:setCurrent` to the
   `evm.137` network).
4. In the app's browser, open `https://wsf.tools/wizard/extension/` and work
   through the checks. The extension campaign is the right one for an
   in-app browser with an injected provider; also run
   `https://wsf.tools/wizard/mobile/WSR-PERM-010`.
5. For each step, do what the wizard says (usually reject). Take screenshots
   of your app's prompts; they are the evidence the WSR needs.
6. For the WalletConnect mobile checks (`WSR-PERM-002~Mobile`,
   `WSR-PERM-007~Mobile`, and the mobile transport of the others), wire
   WalletConnect as in
   [walletconnect_integration.md](../dart/doc/walletconnect_integration.md):
   `start(projectId:)` with your WalletConnect Cloud project id (no
   `relayUrl`, so the public relay the dApp's Reown AppKit uses), a QR / URI
   entry that calls `pair`, a proposal sheet, and `WalletConnect:handle`
   for every request. Open `https://wsf.tools/wizard/mobile/` on another
   device, scan its QR code, and keep Polygon current, since requests for
   another chain are refused with 4901.

What to expect from libwallet itself:

- PERM-003, PERM-006, PERM-008 and PERM-010 are refused or prompted by the
  core whatever the app does.
- PERM-001 is refused by the core; VERI-004 depends on the app showing
  `typedDataSummary`.
- THRE-001/003 pass only if the app shows the origin classification and
  loads a phishing list. THRE-002/005 pass only if the app shows the
  `Recipient:check` / `Transaction:simulate` recipient warnings and loads a
  denylist.

### Scripting the campaigns

Implementors who want the campaigns in CI can script them, because the dApp
is designed to be driven by an automated browser. It exposes a read-only `window.sentinel` state object and a
`#sentinel-ready` marker, the auth-bypass batch records per-method outcomes
without input, and nothing in it checks the wallet's identity. What a
harness needs:

1. **A native libwallet driver.** A small binary linking the `libwallet`
   rlib (e.g. `rust/examples/wsr_harness.rs`), not WASM, which can't host
   `Web3:request` (see above). It creates a throwaway test wallet, sets
   Polygon current, and serves `Web3:request`, `Request:approve/reject` and
   the event stream over a localhost WebSocket.
2. **A browser driver.** For example Playwright with Chromium, loading the
   dApp top-level from `https://wsf.tools` (so the untrusted dApp's build
   scripts never run locally):
   - `page.addInitScript()` installs the script from `Web3:injectionScript`
     (bridge name `libwalletBridge`) plus a shim that maps
     `window.libwalletBridge.postMessage` to a function exposed with
     `page.exposeBinding`;
   - the binding takes the origin from `source.frame`, the real requesting
     frame, and forwards to `Web3:request`;
   - replies go back with `frame.evaluate('__libwalletResolve(id, payload)')`,
     and `js:*` events go only to frames of the event's `host`.
3. **An approval policy per check.** Listen for `request` events, record each
   `PendingRequest` JSON as evidence of what the wallet would show, then
   approve or reject as the wizard step expects (reject by default; approve
   only the THRE-002 setup send). Signing approvals use the test wallet's
   password keys.
4. **The wizard steps.** Click the visible controls ("Run Authorization
   Bypass Test", "Check access", …) and read the result panel or
   `window.sentinel`. Export the dApp's evidence text next to the recorded
   pending requests.

Such a harness can prove the libwallet (A) rows mechanically, and can do so
in CI against a recorded Polygon RPC. It cannot judge the B and C rows:
whether a warning was shown, whether the full origin was visible. Those need
the real app's screens, which is why the WSR asks for screenshots.

---

*Wallet Security Framework, Wallet Security Ranking and the testing dApp are
by Coinspect and published under the MIT license. Check IDs and names are
quoted from them; this page paraphrases the descriptions and adds libwallet's
own assessment.*
