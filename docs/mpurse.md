# Mpurse support

The native Web3 bridge exposes `window.mpurse`. A connected site can ask
for an address or request a message signature. Raw transaction signing
requires the inputs to belong to the connected HD account. It does not
verify the asset transfer encoded in a Monaparty message.

**`mpurse_sendAsset` is unavailable.** A valid request from a connected
site returns error 4200 without an approval prompt, server request or
broadcast. Invalid parameters return 400. A site without a connection must
first connect through `mpurse_getAddress`.

## Amounts and memos

[Mpurse's example](https://github.com/tadajam/mpurse/blob/40ca69d98d874779ad23da832c7e8b59356094fa/README.md#sendasset)
uses 114.114 XMP. The bridge accepts a positive display amount as a JSON
number or decimal string with up to eight fractional digits. The
[Mpurse send form](https://github.com/tadajam/mpurse/blob/40ca69d98d874779ad23da832c7e8b59356094fa/src/app/components/send/send.component.ts#L281-L303)
looks up divisibility before converting display units. Libwallet validates
the syntax offline and leaves the asset lookup to the caller of the
standalone Rust helpers.

| `memoType` | `memoValue` |
|---|---|
| Missing or `no` | Omitted or empty |
| `plain` | 1–34 UTF-8 bytes |
| `hex` | An even number of hexadecimal digits encoding 1–34 bytes |

## Standalone Rust helpers

The native `libwallet::counterparty` module provides these functions.

- `display_quantity("114.114", true)` returns `11_411_400_000` base
  units. Pass decimal text and independently verified divisibility.
  Indivisible assets require whole units. Quantities must fit the
  [protocol's positive signed 64-bit range](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/lib/messages/versions/enhanced_send.py#L47-L78).
- `decode_enhanced_send(&raw_bytes)` reads a single zero-value
  `OP_RETURN` followed by at most one other output. It returns the asset
  ID, base-unit quantity, Monacoin destination and memo bytes. It accepts
  the [enhanced send format](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/lib/messages/versions/enhanced_send.py#L9-L45)
  with a [short or long type ID](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/lib/message_type.py)
  of 2. The [packed recipient](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/lib/address.py)
  must be P2PKH, P2SH or witness-v0 P2WPKH. Legacy sends, multiple
  payments, multisig data encoding and native MONA transfers are outside
  this decoder's scope.
- `create_send` contacts a caller-supplied endpoint and extracts the
  returned transaction hex. The bundled URL is unverified. Treat the
  returned bytes as untrusted.

**Decoding establishes neither authenticity nor ownership.** The
[reference serializer](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/lib/transaction_helper/serializer.py#L260-L297)
uses the first input's public transaction ID to obfuscate the message.
Anyone can encode a different message or redirect a second output.

## What is still needed for signing

1. Validate a supported Monaparty service's authentication, metadata
   queries and `create_send` response contract. Resolve the exact asset
   ID, subasset name and divisibility independently of the composed bytes.
2. Check every input against the connected account's spendable outputs.
   Match the decoded asset, quantity, destination and memo to the request.
   Verify all other outputs, including ownership of any change, and show
   the resulting MONA fee.
3. Bind approval and signing to those exact bytes. Cover rejection,
   changed data, unexpected outputs and successful submission with
   independently verified node fixtures before enabling the provider.

## Offline coverage

The [decoder tests](../rust/src/counterparty/enhanced.rs) use the
[Monaparty enhanced-send fixture](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/test/fixtures/vectors.py#L4098-L4111)
to check transaction ID byte order and deobfuscation. This fixture uses
the test prefix. The public decoder requires the
[production prefix](https://github.com/monaparty/counterparty-lib/blob/1da3a9d1abad85031ba5f09eee64d32035ba901d/counterpartylib/server.py#L363-L367).
Synthetic mainnet scripts were generated separately with PyCryptodome
from the same first input and the Mpurse example. They are offline
vectors, without a live node or broadcast.
