# Monero

Monero accounts exist on wallets imported from a BIP-39 seed phrase
(`Wallet:importMnemonic`) that hasn't been promoted to MPC. The signing
committees make ECDSA and EdDSA signatures, not Monero's key images and CLSAG
ring signatures, so an MPC wallet has no Monero account. `Wallet:promote`
refuses a seed with a Monero account. `Wallet:promoteMnemonic` can still
migrate its other chains, because it leaves the seed wallet, and its Monero
account, in place.

Spending is offline and goes through the reference wallet's cold signing. A
view-only wallet (`monero-wallet-cli`, `monero-wallet-rpc`, Feather) follows
the chain and broadcasts. This wallet holds the spend key and signs. No node
access is needed here.

## Keys

There is no single standard for Monero keys from a BIP-39 seed. An account
uses one of the two hardware wallets' derivations, so the same phrase opens the
same Monero wallet as on that device:

| `Derivation` | Path | Keys |
|---|---|---|
| `ledger` (default) | `m/44'/128'/<i>'/0/0` | the secp256k1 BIP-32 key there, Keccak-256 → Monero seed |
| `trezor` | `m/44'/128'/<i>'` | the SLIP-10 ed25519 key there = Monero seed |

In both, the spend key is the seed reduced mod ℓ, and the view key is the
reduced Keccak hash of the spend key. Both are checked against the Ledger
Monero app's and the Trezor firmware's own test vectors.

```json
{"path":"Account","verb":"POST","params":{"Wallet":"wlt-…","Type":"monero","Index":0,
  "Derivation":"ledger","Keys":[{"Type":"Password","Id":"wkey-…","Key":"…"}]}}
```

The account's `Address` is its main-network primary address. `Pubkey` is the
public spend key and `Chaincode` the public view key (base64url). No secret is
stored: every call below takes the wallet's `Keys` and derives the keys again
from the seed.

## The view-only wallet

`Account:moneroKeys {Id, Keys}` returns `Address`, `ViewSecret`,
`SpendPublic`, `ViewPublic` (hex), `Derivation`, `Path` and `AccountIndex`.
Create the view-only wallet from the address and the secret view key, e.g.
`monero-wallet-cli --generate-from-view-key`, or Feather's "view-only wallet".
The spend key is never returned (`Wallet:exportSecret` reveals the phrase
itself).

## Cold signing

Files go in as hex (what `monero-wallet-rpc` uses) or base64 (the file
itself). Files come out as `{Hex, Base64}`. Every file is encrypted with a key
derived from the view key, and a file made for another account is refused.

1. **Key images.** The view-only wallet can't tell which of its outputs are
   spent. Its `export_outputs all` goes to
   `Account:moneroKeyImages {Id, Keys, Outputs}`, which returns `KeyImages`
   (and `Count`). Feed that to its `import_key_images`.
2. **Prepare.** The view-only wallet's `transfer` writes `unsigned_monero_tx`.
3. **Show.** `Account:moneroDescribeTransfer {Id, Keys, Transfer}` lists, per
   transaction, every output (`Address`, `Amount`, and `Change` for those back
   to this account), the `Amount` leaving the account, the `Fee`, `Inputs` and
   `RingSize`. Amounts are piconero (10⁻¹² XMR), as decimal strings.
4. **Sign.** `Account:moneroSignTransfer {Id, Keys, Transfer, Outputs?}`
   returns the same description plus each `TxId`, and `Signed`: the
   `signed_monero_tx` for the view-only wallet's `submit_transfer`.
   - `Outputs` is the view-only wallet's full output export. It's needed
     once that wallet has imported key images: its transfer set then no
     longer describes the outputs it spends.

Nothing in these files is trusted. Every key derived from them is checked
against the public key it's for. Only transactions in the current format
(RingCT type 6: CLSAG and Bulletproofs+) are signed, and only when their
change comes back to this account's primary address. Check the destinations
and the fee (step 3) before signing: signing spends the money.

## Not yet

- Balances, history and sending from the wallet itself. These need a node
  that serves the account's transactions, ring members and broadcast
  (`get_transactions`, `get_outs`, `send_raw_transaction`). modchain's Monero
  endpoint doesn't whitelist those calls yet.
- Subaddresses, and the 25-word Monero seed or Polyseed as an import format.
