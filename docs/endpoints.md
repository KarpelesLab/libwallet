# Native and browser transaction APIs

Use the native C ABI or Dart client for the full transaction API. The browser exposes account operations through the asynchronous WASM request entry point. Network operations require an RPC endpoint accessible to the caller. In the browser the RPC server must also allow the page's origin.

## Endpoint availability

| Operation | Native | WASM | How to use it |
| --- | --- | --- | --- |
| `Account:balance` | Yes | Yes | Supply the account ID and selected network. |
| `Account:tokenBalance`, `Account:nativeAsset` | Yes | No | Native asset and token balance helpers. |
| `Account:addressFormats`, `Account:xpub` | Yes | Yes | A single imported private key has no xpub. |
| `Account:utxos`, `Account:listUTXOs` | Yes | Yes | Return Bitcoin-family coins for planning. |
| `Account:prepareTransaction` | Yes | Yes | Bitcoin family only. Pass the returned `Transaction` unchanged to sign the reviewed plan. |
| `Account:signTransaction` | Yes | Yes | Chain-specific signing without broadcast. |
| `Account:signAndSendTransaction` | Yes | Yes | Send through the account's software or device signer. |
| `Account:signMessage`, `Account:signTypedData` | Yes | Yes | Subject to [device and chain support](ledger.md). |
| `Transaction:simulate` | Yes | Yes | Preview gas or fees, and inspect warnings and error fields before approval. |
| `Account:maxSendable`, `Transaction:maxSendable` | Yes | No | The browser wallet calculates its own fee-aware plan. |
| `Transaction:validate`, `Transaction:signAndSend` | Yes | No | High-level asset and amount requests. Browser clients use the corresponding chain's account transaction shape. |
| `Transaction` reads and deletes, `Transaction:backfill` | Yes | No | Native history and RPC synchronization. Browser hosts should keep receipts themselves. |
| `Address:validate`, `Token:allowances`, `Token:buildRevoke` | Yes | Yes | Check addresses and preview ERC-20 allowance revocations. |
| `Web3:request` | Yes | No | Native dApp provider and approvals. |

For an account action, use either `Account:prepareTransaction` with `Id` in the parameters or `Account/<id>:prepareTransaction` with the same `Transaction` parameters. Use only one source for the account ID. See the [Bitcoin example](bitcoin-coin-control.md), [WASM test](../web/tools/test-bitcoin-prepare.mjs) and [Solana example](solana-signing.md). Routes are defined by the [shared router](../rust/src/handlers/mod.rs) and [async browser dispatcher](../rust/src/dispatch.rs).

## Receipts and history

Keep the transaction hash as soon as the node accepts a transaction. On native sends, a `persistenceWarning` means the local history write still failed after a retry. The library retries only that write. Look up the hash on the selected network before deciding what to do next. Repeating the original request can create a second payment.

For `GET Transaction`, use `From` (sender account ID or address), `Network` (ID or network key) and a positive `limit` (default 50, maximum 200). To fetch the next page, pass the last row's `cursor` back as `before` with the same filters. An RFC 3339 cutoff is also accepted. The cursor preserves rows with equal timestamps. The local page cursor is separate from the progress saved by `Transaction:backfill`.

Use `rawEncoding` to interpret signed wire data. Account sends return base58 for Solana and hex for EVM, Bitcoin-family and Tron transactions. High-level transaction responses use hex or base64 and stored rows use base64. In Dart, `Transaction.rawBytes` decodes both high-level formats. Fiat amounts are optional and require a quote for the asset being shown.
