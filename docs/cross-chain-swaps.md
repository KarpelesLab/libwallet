# Cross-chain swaps (THORChain)

A user holding BTC can end up holding ETH, a user holding DOGE can end up
holding USDT, without an exchange account and without wrapped tokens. libwallet
does this through [THORChain](https://thorchain.org): the user sends an
ordinary transaction on the chain they are leaving, to a THORChain vault, with
a *memo* that says what to swap to and where to send it. THORChain pays the
destination address from its vault on the other chain.

The requests are the `Swap:*` ones a same-chain swap uses. A cross-chain swap is
told apart by `networkOut`. They work in the native library and in the WASM
build (where they are the only `Swap:*` requests).

## What can be swapped

| Network | From | To |
|---|---|---|
| Bitcoin, Litecoin, Dogecoin, Bitcoin Cash | yes | yes |
| Ethereum, BNB Chain, Avalanche, Base — coin and listed ERC-20s | yes | yes |
| Solana (SOL), Tron (TRX, USDT) | not yet | yes |

Solana and Tron are destinations only for now: libwallet's transfers on those
chains cannot carry a memo yet.

`Swap:crossChainAssets` lists the assets THORChain trades at the moment:

```json
{ "assets": [
  { "network": "bitcoin.bitcoin", "chain": "BTC", "asset": "BTC.BTC", "symbol": "BTC",
    "address": "NATIVE", "decimals": 8, "canSend": true },
  { "network": "evm.1", "chain": "ETH", "asset": "ETH.USDT-0XDAC1…", "symbol": "USDT",
    "address": "0xdac17f958d2ee523a2206206994597c13d831ec7", "decimals": 6, "canSend": true }
] }
```

`Swap:availability` on a network also answers `crossChain: {provider, chain,
canSend, canReceive}` when THORChain connects it.

## The flow

### 1. `Swap:quote`

```json
{ "network": "bitcoin.bitcoin", "tokenIn":  { "address": "NATIVE" }, "amountIn": "1000000",
  "networkOut": "evm.1",        "tokenOut": { "address": "NATIVE" } }
```

| Field | |
|---|---|
| `network`, `tokenIn` | What is spent. `tokenIn.address` is `NATIVE` or an ERC-20 contract. |
| `amountIn` | Base units of `tokenIn` (satoshi, wei). `"MAX"` is not accepted. |
| `networkOut`, `tokenOut` | What is received. A token needs `decimals` unless THORChain lists them. |
| `to` | The address that receives. Default: the same wallet's account on `networkOut` (for a Bitcoin-family chain, its first receive address). Required when the wallet has no such account. |
| `from` | The paying account (id or address). Default: the current account, or the wallet's account on `network`. |
| `slippageBps` | How far below the expected amount the swap may settle. Default 100 (1%), at most 5000. |
| `affiliate`, `affiliateBps` | A THORName that takes a fee, and its basis points. None by default. |
| `streamingInterval`, `streamingQuantity` | Ask for a streaming swap. THORChain may also stream a large swap on its own. |
| `thornode` | THORNode API base URL, or a list of them. See *Trust* below. |

It answers a quote in the `Swap:quote` shape, nothing being signed:

| Field | |
|---|---|
| `quoteId` | What `Swap:execute` takes. Starts with `thor-`. |
| `provider` | `thorchain`. |
| `amountIn` | What will be deposited. An amount finer than 1e-8 is rounded down to it (THORChain counts every asset in 1e-8 units). |
| `amountOut` | What THORChain expects to pay, after its fees. |
| `minAmountOut` | The least it may pay. Below it, the deposit is refunded. |
| `recipient` | Where it pays. |
| `expiresAt` | Nothing is sent after it (ten minutes at most). |
| `estimatedSeconds` | How long the swap should take once the deposit is sent. A Bitcoin deposit waits for a confirmation; an EVM one is seconds. |
| `fees` | `{total, outbound, liquidity, affiliate}`, in `tokenOut`. Already deducted from `amountOut`. |
| `feeBps`, `priceImpact` | Total fees and price impact. |
| `inboundAddress`, `router`, `memo` | The vault, the EVM router contract and the memo of the deposit. |
| `requiresApproval`, `approvalSpender`, `currentAllowance`, `neededAllowance` | For an ERC-20: whether the router still needs an allowance. |

`Swap:quotes` with `networkOut` answers the same thing as a one-entry
`attempts` list, a refusal being the attempt's `error`.

### 2. `Swap:execute`

```json
{ "quoteId": "thor-…", "Keys": [ … ] }
```

sends the deposit. A software wallet needs its `Keys`; a hardware wallet's
account confirms on the device instead.

- **Bitcoin family.** One transaction: the vault first, the change back to the
  address of the first input, and the memo in an `OP_RETURN` — the layout
  THORChain asks for. It is planned the way `Account:prepareTransaction` plans
  (see [bitcoin-coin-control.md](bitcoin-coin-control.md)), so `Inputs`,
  `Exclude` and `ConfirmedOnly` are honoured. The fee rate is the higher of the
  node's estimate and THORChain's recommendation; `FeeRate` (sat/vB) overrides
  it.
- **EVM.** A call of the THORChain router's `depositWithExpiry`, which reverts
  if it is mined after the quote's expiry. For an ERC-20 the router must hold
  an allowance: when it does not, `execute` first sends an `approve` for
  exactly the amount, waits for it to be mined, then deposits. A token that
  refuses to change a non-zero allowance (USDT) gets a reset to zero in
  between. Pass `"approve": false` to get `approval_required` instead and send
  the approval yourself.

The answer is `{quoteId, provider, chain, network, hash, raw, url, orderId,
quote, approvalHashes?}`. `orderId` is the deposit's hash. A quote is good for
one deposit: executing it again answers `quote_not_found`.

### 3. `Swap:orderStatus`

```json
{ "orderId": "<deposit hash>", "provider": "thorchain" }
```

| Field | |
|---|---|
| `status` | `pending`, `success`, or `failed`. |
| `stage` | What is being waited for: `inbound` (the deposit to be seen), `confirming` (its confirmations), `swapping`, `outbound` (the payout to be sent), `done`. |
| `txHash` | The payout on the destination chain — or the refund, on the source chain. |
| `refunded` | The deposit was sent back because the swap could not pay the minimum. `status` is then `failed`. A refund returns the deposit less THORChain's outbound fee. |
| `remainingSeconds` | For the current stage, when THORChain says. |

A swap takes from half a minute (EVM to a fast chain) to ten minutes or more
(from Bitcoin). Poll every 10 to 30 seconds.

## Error codes

Failures carry a code before the message, like the other `Swap:*` requests:

| Code | |
|---|---|
| `unsupported_chain` | THORChain does not connect the network, or a swap cannot start from it yet. |
| `no_liquidity` | No tradable pool for the asset. |
| `amount_too_small` | Under THORChain's dust threshold, or under the amount its fees need. |
| `quote_refused` | The node's answer failed the checks below. Nothing was signed. |
| `trading_halted` | THORChain has paused the chain or the pool. |
| `provider_unavailable` | No THORNode answered. |
| `quote_not_found`, `quote_expired` | Ask for a new quote. |
| `approval_required`, `approval_failed`, `approval_pending` | The ERC-20 allowance step. |

## Trust

The vault address, the router and the memo come from a THORNode — by default a
public gateway, which the wallet does not run. A node that lied could point a
deposit at its own address. libwallet therefore checks a quote before issuing
it, and again before signing:

- **The memo is read back.** It must be a plain swap, to the asset asked for,
  to the destination asked for, with a minimum no lower than the tolerance
  allows, and no affiliate or extra field that was not asked for.
- **The address is a vault's.** It, and the router, must belong to an *active*
  vault according to `/thorchain/vaults/asgard` of **every** configured node.
- **The destination is an address of the destination chain**, the amount is
  above the dust threshold, and the quote is not expired.
- **Token decimals come from the token contract**, not from the caller or the
  node, since the amount signed depends on them.

The vault check is only as independent as the nodes are. With the single
default node it guards against a wrong or stale answer, not against that node
lying consistently. To close that gap, pass two or more independent THORNodes
in `thornode` — ideally one you run or proxy yourself:

```json
{ "thornode": ["https://thornode.example.org", "https://gateway.liquify.com/chain/thorchain_api"], … }
```

Pass the same `thornode` to `Swap:orderStatus` and `Swap:crossChainAssets`
(`Swap:execute` reuses the quote's).

## Memo and change-to-sender on a plain Bitcoin transaction

The two pieces a THORChain deposit needs are available on their own in
`Account:prepareTransaction`: `Memo` (text for an `OP_RETURN` output, 80 bytes
at most, placed last and paid for in the fee) and `ChangeToSender` (the change
returns to the first input's address instead of a new change address). The
prepared transaction carries the `Memo`, and signing it — software or hardware
wallet — includes that output. A one-shot send without a prepared transaction
refuses a `Memo` rather than dropping it.
