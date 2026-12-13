# Bitcoin-family sends: preview and coin control

For BTC, BCH, LTC, DOGE, MONA and transparent ZEC, a send can be planned first, shown to
the user, and then signed exactly as shown. The same requests work in the
native library and in the WASM build.

| Request | What it does |
|---|---|
| `Account:utxos` (alias `Account:listUTXOs`) | Lists the account's spendable outputs. |
| `Account:prepareTransaction` | Plans a transfer. Signs nothing. |
| `Account:signAndSendTransaction` | Signs a prepared transaction and broadcasts it. |
| `Account:signTransaction` | Signs a prepared transaction without broadcasting. |

## 1. List the coins (optional)

`Account:utxos {Id, Network?}` returns:

```json
{ "chainId": "litecoin", "count": 2, "total_sats": 130000,
  "utxos": [
    { "txo": "<txid>:0", "address": "ltc1q…", "path": "m/0/3",
      "script": "p2wpkh", "amount": "80000", "amount_sats": 80000, "height": 2901234 }
  ] }
```

Largest first. `height` is 0 while the output is unconfirmed. `Network` is a
network id or `bitcoin.<chainId>`; without it the current network is used
when it is a Bitcoin-family one (the browser falls back to Bitcoin).

## 2. Prepare

`Account:prepareTransaction {Id, Network?, Transaction}`. `Transaction` takes:

| Field | Meaning |
|---|---|
| `To`, `Amount` | Recipient and amount in satoshi (number or decimal string). `"Amount": "max"` sends everything, less the fee. |
| `Outputs` | Instead of `To`/`Amount`: `[{address, amount}, …]` to pay several recipients. |
| `FeeRate` | sat/vB. Without it, the node's estimate for `Priority`. |
| `Priority` | `low` (144 blocks), `medium` (6, the default) or `high` (2). |
| `ChainId` | `bitcoin`, `litecoin`, `dogecoin`, `bitcoin-cash`, `monacoin`, `zcash`. Defaults to the network's. |
| `Inputs` | Coin control: spend exactly these `"<txid>:<vout>"` outputs, all of them and no other. |
| `Exclude` | Coin control: never spend these. |
| `ConfirmedOnly` | Coin control: leave unconfirmed outputs alone. |
| `Memo` | Text for an `OP_RETURN` output (80 bytes at most), placed last and paid for in the fee. The prepared transaction carries it. |
| `ChangeToSender` | `true`: the change returns to the first input's address instead of a new change address. |
| `UTXOs` | The account's outputs, as `Account:utxos` lists them, in place of asking the node. With a `FeeRate` the plan is then made offline, except for Zcash. |

Zcash uses ZIP-317 fees in zatoshi. The planner ignores `Priority` and
`FeeRate` and still queries the node for the consensus branch and expiry
height. A single 100,000-zatoshi input paying one recipient without a memo
has a 10,000-zatoshi fee and a maximum send of 90,000 zatoshi.

Without `Inputs`, outputs are selected largest first until the amount and the
fee are covered. What is left comes back to the account's next unused change
address (`m/1/<n>`). A change at or below the chain's floor is not made an
output: it is left to the fee. The floor is 546 satoshi, Litecoin 5460,
Dogecoin 0.01 DOGE (see the dust table in [keytool.md](keytool.md)), and
every signer uses it: this plan, the air-gapped signer's request and the
web wallet's Bitcoin signer. Change left to the fee is fee everywhere it is
reported: in this plan's `Fee`, and in the air-gapped request's
`payload.summary`, whose `fee_sats` includes it and whose `change_sats` is
0 when there is no change output.

The reply (amounts in satoshi):

```json
{ "Chain": "bitcoin", "Amount": 30000, "Fee": 282, "Change": 19718,
  "Total": 50000, "Available": 130000, "FeeRate": 2, "VSize": 141,
  "Transaction": {
    "ChainId": "bitcoin",
    "UTXOs":   [ { "txo": "<txid>:1", "address": "bc1q…", "path": "m/1/2",
                   "script": "p2wpkh", "amount_sats": 50000, "height": 6 } ],
    "Outputs": [ { "address": "bc1q…recipient", "amount": 30000 },
                 { "address": "bc1q…change", "amount": 19718, "path": "m/1/3", "change": true } ],
    "Fee": 282, "FeeRate": 2, "VSize": 141 } }
```

`Transaction` is the whole unsigned transaction: show its `UTXOs`, `Outputs`
and `Fee` to the user.

### Zcash

Zcash (transparent `t1…` addresses only) uses the same account, calls and
plan, with three differences:

- the fee is ZIP-317's: 5,000 zatoshi per logical action (the larger of the
  number of inputs and of output bytes / 34), and at least 10,000. `FeeRate`
  and `Priority` are ignored and `FeeRate` reads back `0`;
- the prepared transaction also carries `BranchId` (the consensus branch of
  the next block, 8 hex digits) and `ExpiryHeight` (40 blocks on), both read
  from the node's `getblockchaininfo`. Signing refuses a Zcash transaction
  without them. A transaction left unsigned past its expiry height, or across
  a network upgrade, has to be prepared again;
- it is signed as a v5 transaction (ZIP-225, ZIP-244 digests), with no
  replace-by-fee. Sending to a shielded or unified address is not supported.

## 3. Sign and send what was shown

Pass that `Transaction` back unchanged:

```json
{ "Id": "<account>", "Keys": [ … ], "Transaction": { …as prepared… } }
```

to `Account:signAndSendTransaction` (returns `{txid, raw}`) or
`Account:signTransaction` (returns `{raw}`, nothing is broadcast). Nothing is
selected again: the inputs and outputs signed are the ones listed.

Before signing, the transaction is checked:

- `Fee` must be present and equal the inputs less the outputs. An amount
  changed after the user saw the plan is refused.
- An output with a `path` must really be this account's address at that path.
- Every output must be an address of `ChainId`.
- No input may be listed twice.

A host can also assemble such a `Transaction` itself (its own selection, its
own change path), as long as it states the `Fee`.

If an input was spent in the meantime, the node rejects the broadcast;
prepare again.

## The one-shot send

`Account:signAndSendTransaction` with `Transaction: {To, Amount, FeeRate?,
ChainId?}` still builds, signs and broadcasts in one call. It accepts the same
`Inputs`, `Exclude` and `ConfirmedOnly`. `Transaction:simulate` and
`Transaction:signAndSend` use `utxos`, `excludeUtxos` and `confirmedOnly`
for the same choices. An unconfirmed pinned input conflicts with
`confirmedOnly: true` and the request fails. Malformed references also
fail. Use a 64-character hexadecimal transaction ID followed by a colon
and the output index.

For a native `Transaction:maxSendable` quote, supply `from`, `asset` and
`to`. The recipient's script determines the output size. Without `to`,
the estimate assumes the chain's default address format. Pass the result's
`max`, `bitcoinUtxos` and `bitcoinFeeRate` as the transfer's `amount`,
`utxos` and `bitcoinFeeRate` respectively. Zcash returns a zero rate.
For a memo or a subset of coins, use `Account:prepareTransaction` with
`"Amount": "max"` and the desired options.

## Single-key accounts (an imported private key)

A wallet imported with `Wallet:importPrivateKey` from a `secp256k1` key
(hex, WIF, keystore…) has no HD tree of its own: the import draws a random
chain code. Its Bitcoin account (index 0) is therefore a **single-key**
account: every call above works on that one key and its own addresses, with
no HD derivation.

- Its coins are looked for at the key's P2WPKH, P2SH-P2WPKH and P2PKH
  addresses (P2PKH only on Bitcoin Cash, Dogecoin and Zcash; no P2SH-P2WPKH
  on Monacoin). `Account:utxos` lists them with `"path": "m"` and the
  `script` and `address` each is at; the balance is their sum.
- The address shown is the key's **primary** one: P2WPKH, unless the account
  was created with `Script` (`p2wpkh`, `p2wpkh-p2sh` or `p2pkh`), e.g. the
  prefix of an Electrum WIF (`p2pkh:K…`). It is the address
  `Wallet:inspectPrivateKey` reports for that kind:

  ```json
  { "Wallet": "<wallet>", "Type": "bitcoin", "Index": 0, "Script": "p2pkh" }
  ```

- A plan spends coins of every kind of the key in one transaction. Its change
  returns to the primary address, marked `"path": "m"`; when signing, such an
  output must be one of the key's own addresses. A P2PKH input needs its
  previous transaction (`PrevTxs`) like any legacy input: the node's, or the
  host's when it supplies the coins.
- History backfill checks each supported address of the key on the selected
  chain and counts each confirmed transaction ID once.
- An HD `path` (`m/0/3`) on one of its coins is refused, as are
  `Account:xpub` and raw signing with `mpurse_signRawTransaction`.
- `Account:addressFormats`, `nextAddress` and `allAddresses` report the key's
  own addresses (path `m`).
- Coins at the **uncompressed** P2PKH address of an uncompressed WIF stay out
  of reach: the wallet signs with the compressed key.

The account records that it is single-key itself (it has no chain code), so
it stays so once its wallet is promoted to an MPC committee, and a backup
restores it as it was. Further Bitcoin accounts of such a wallet (index 1 on),
and every account of a mnemonic or MPC wallet, are HD as before. A Bitcoin
account made on such a wallet before single-key accounts existed keeps its HD
behaviour; delete it and create it again to reach the key's own coins.

## Hardware wallets

`Account:prepareTransaction` works for a hardware wallet's account too, with
the change address in the account's own script type. The prepared
`Transaction` is the explicit `{UTXOs, Outputs}` form the Ledger, CatCard and
air-gapped paths take. One-shot sends through these devices apply the same
coin control as the preview. After preparation, pass the resulting
`Transaction` unchanged. Adding coin-control options to explicit outputs
at signing time is rejected.

A Ledger or a CatCard signs Bitcoin only. An air-gapped signer
(`Airgap:signRequest`) also signs Litecoin, Dogecoin and Bitcoin Cash, each
with **its own account**: a multi-coin device (Keystone, Passport…) exports
one account per coin, and the request's `ChainId` must match the coin type
of the account's path: `bitcoin` 0 (`m/84'/0'/0'`…), `litecoin` 2
(`m/49'/2'/0'` on a Keystone), `dogecoin` 3 (`m/44'/3'/0'`), `bitcoin-cash`
145. A request with another chain's account (a Litecoin send from the
Bitcoin `m/84'/0'` account, say) is refused, and the error names the
wallet's account for that chain, or says the device exported none. Dogecoin
and Bitcoin Cash have no segwit: they are signed with a P2PKH account and
P2PKH coins only, so their change is P2PKH. Any other `ChainId` is refused.
Every output address, as for the wallet's own sends, must be one of the
request's chain: a testnet or Litecoin address on a Bitcoin request is
refused.

## Dart

```dart
final coins = await client.accounts.listUTXOs(account.id);
final plan = await client.accounts.prepareTransaction(account.id,
    to: address, amount: BigInt.from(30000), feeRate: 2,
    inputs: [coins.utxos.last.txo]);
// show plan.inputs, plan.outputs, plan.fee …
final txid = await client.accounts.signAndSendPrepared(account.id,
    prepared: plan, keys: keys);
```
