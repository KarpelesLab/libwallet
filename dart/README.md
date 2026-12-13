# libwallet

[![pub package](https://img.shields.io/pub/v/libwallet.svg)](https://pub.dev/packages/libwallet)

Dart client for [libwallet](https://github.com/KarpelesLab/libwallet) — a multi-chain cryptocurrency wallet library with TSS (Threshold Signature Scheme) key management.

> **Security:** every app built on libwallet should follow Coinspect's
> [Wallet Security Framework](https://github.com/coinspect/wallet-security-framework)
> and be tested with their [wallet security testing dApp](https://wsf.tools)
> before it ships. libwallet enforces what a library can (per-origin dApp
> permissions, approval for every signature, chain-id checks, no `eth_sign`);
> the dialogs, warnings and lock screens are yours. See
> [Wallet security](#wallet-security) below.

## Features

- **Multi-chain support**: EVM chains (Ethereum, Polygon, BNB, etc.), Bitcoin-family chains, and Solana
- **TSS key management**: Threshold signatures with distributed key storage — no single point of failure
- **Direct FFI** connects Dart to the Rust core. Native worker threads deliver callbacks through `NativeCallable.listener`.
- **Typed APIs** cover wallets, accounts, networks, transactions, tokens, NFTs, contacts and Web3.
- **Event streams** deliver Web3 requests, network status and chain changes.

## Supported Networks

| Network | Type | Curve | Features |
|---------|------|-------|----------|
| Ethereum & EVM chains | evm | secp256k1 | Balance, transfers, NFTs, Web3, EIP-712 |
| Bitcoin, Litecoin, Dogecoin, etc. | bitcoin | secp256k1 | Balance, address derivation |
| Solana | solana | ed25519 | Balance, SOL/SPL transfers, NFTs |

## Quick Start

Pass a writable data directory and the three key descriptions your app has prepared for a 2-of-3 wallet. Keep the shares independently recoverable. This example creates a wallet and an Ethereum account, then closes the client. A long-running app can keep the client open for the lifetime of its session.

```dart
import 'package:libwallet/libwallet.dart';

Future<String> createAddress(String dataDir, List<KeyDescription> keys) async {
  final client = LibwalletClient.initialize(dataDir);
  try {
    await client.ready;
    await for (final event in client.wallets.create(
      name: 'My Wallet',
      curve: 'secp256k1',
      keys: keys,
    )) {
      switch (event) {
        case Progress(:final fraction):
          print('Key generation ${(fraction * 100).round()}%');
        case Complete(:final value):
          final account = await client.accounts.create(
            name: 'Main',
            wallet: value.id,
            type: 'ethereum',
            index: 0,
          );
          return account.address;
      }
    }
    throw StateError('Wallet creation ended before completion');
  } finally {
    client.dispose();
  }
}
```

### Transfer amounts and networks

Set `from` to the sending account ID or address. Pin `network` to a network ID or a key such as `evm.1`. A qualified asset key such as `evm.1.NATIVE` must agree with the network. Use `UnsignedTransaction.transfer` for native transfers and `UnsignedTransaction.erc20Transfer` for a registered ERC-20 token. The latter accepts a token ID or a qualified contract address and builds the transfer calldata in Rust.

An `Amount` carries an integer significand and a decimal exponent. For example, `Amount(BigInt.from(1500000), 6)` represents 1.5 tokens. For native EVM transfers, `Amount.max(18)` requests the pending balance less the gas limit times the gas price or EIP-1559 fee cap. Omit the separate `value` field. Each preview and send resolves the amount independently. To confirm an exact amount, submit a fixed amount and the reviewed gas and fee fields. An explicit nonce of zero is preserved.

Use `client.transactions.simulate` for a fee preview. A Web3 approval exposes the requested EVM value in wei at exponent zero, plus any requested fee caps. Keep large wire quantities as decimal strings. For account-level SOL transfers, supply a positive integer `value` in lamports. Use a decimal string when the number may exceed JavaScript's safe integer range.

For SPL token sends, preview the gross token amount, the optional Token-2022 `transferFee`, the net `recipientAmount` and the separate SOL network fee. A positive token fee needs explicit approval. Pass the reviewed `transferFee` with the fixed transfer amount and the simulated compute budget. If the fee has changed, preview again. See the [Dart request example](lib/src/api/transaction_api.dart). Recovery sweeps and the KeyTool still refuse fee-bearing mints.

### Validation, receipts and history

Use `client.transactions.validateDetailed(tx)` for warnings and the chain-specific validation result. A successful EVM validation checks the request shape. Use simulation to obtain fees.

After a send, keep the returned hash. A non-null `persistenceWarning` means the node accepted the transaction but the local record could not be saved after a retry. Check the hash on that network and refresh history. Repeating the send could make a second payment. For account-level sends use `signAndSendPreparedWithReceipt` (Bitcoin family) or `signAndSendTransactionWithReceipt` (serialized Solana) to see this warning alongside the transaction ID.

`Transaction.rawBytes` decodes the tagged `rawEncoding` on send responses and stored rows. EVM send responses use hex and stored rows use base64. When paging `client.transactions.list`, pass the last row's `cursor` unchanged as `before` and keep the same sender and network filters. Pages default to 50 and are capped at 200. Using a rounded timestamp can skip tied rows.

## API Overview

| Namespace | Description |
|-----------|-------------|
| `client.info` | Ping, version, onboarding state |
| `client.wallets` | Wallet CRUD, backup, restore, reshare, multi-create |
| `client.walletKeys` | Key share management, password change |
| `client.accounts` | Account CRUD, current account |
| `client.networks` | Network CRUD, current network, RPC testing |
| `client.assets` | Balance queries with fiat conversion |
| `client.transactions` | Transaction history, validation, signing |
| `client.swap` | Token swaps (Jupiter Ultra / dFlow on Solana, 1inch on EVM) |
| `client.tokens` | Custom token CRUD, on-chain discovery |
| `client.nfts` | NFT listing and metadata |
| `client.contacts` | Address book CRUD |
| `client.storeKeys` | Device-secured key generation |
| `client.remoteKeys` | Phone-based 2FA key setup |
| `client.web3` | Web3 JSON-RPC proxy |
| `client.web3Connections` | DApp connection management |
| `client.requests` | Web3 request approval/rejection |
| `client.crashes` | Crash report management |
| `client.lifecycle` | App lifecycle events |
| `client.walletConnect` | WalletConnect v2 (pairing, sessions, requests) |

## Running dApps in a WebView

`client.web3.injectionScript(...)` generates a JS blob that exposes
libwallet as `window.ethereum` (EIP-1193 + EIP-6963 discovery),
`window.solana` (Wallet Standard), and `window.mpurse` (Monacoin /
github.com/tadajam/mpurse). Wire it into a Flutter WebView to let
arbitrary dApps connect to your wallet.

See **[`doc/webview_integration.md`](doc/webview_integration.md)** for
the complete guide — outbound RPC bridge, inbound event relay,
approval-sheet dispatch, re-injection on navigation, and a full
minimal working example.

## Wallet security

Follow Coinspect's [Wallet Security Framework](https://github.com/coinspect/wallet-security-framework)
(WSC controls, WSB/WSR checks) and run your app through
[wsf.tools](https://wsf.tools) before shipping.
**[`docs/wallet-security-framework.md`](../docs/wallet-security-framework.md)**
maps every check to what libwallet enforces and what your app must build
(connect dialog, signing sheets, simulation, lock, seed-phrase screens), with
the exact requests to use, the known gaps, and how to run Coinspect's testing
dApp against a libwallet WebView.

## Connecting to out-of-app dApps (WalletConnect v2)

For dApps running outside your app (mobile browsers, desktop sites that
can't embed a WebView), libwallet ships a full WalletConnect v2
implementation: relay WebSocket client, session persistence, pair /
propose / request / event / delete flows. Register a projectId at
cloud.walletconnect.com, then:

```dart
await client.walletConnect.start(projectId: myProjectId);
final topic = await client.walletConnect.pair(scannedUri);

client.walletConnectProposals.listen((proposal) async {
  // show approval sheet, then approveSession(proposal, …) / rejectSession
});
client.walletConnectRequests.listen((req) async {
  // libwallet prompts (origin wc:<topic>) and answers the dApp itself
  await client.walletConnect.handle(req);
});
```

Full walkthrough: **[`doc/walletconnect_integration.md`](doc/walletconnect_integration.md)**.

## Token swaps

`client.swap` exposes a quote-then-execute flow powered by Jupiter
Ultra + dFlow on Solana and 1inch on EVM. Quotes carry everything a
UI needs — expected output, min-received, price impact, route
breakdown, absolute fees — and the approval step (EVM ERC-20 input
only) returns a rich `ApprovalPreview` pre-decoded for an approval
sheet. The default approval amount is *exactly* the swap's input so
a compromised router can only drain what the user agreed to; apps
can opt into unlimited with `approvalAmount: 'max'`.

```dart
final quote = await client.swap.quote(
  tokenIn: SwapTokenRef(address: 'NATIVE', decimals: 9),
  tokenOut: SwapTokenRef(
    address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    symbol: 'USDC',
    decimals: 6,
  ),
  amountIn: '10000000',
);
if (quote.requiresApproval) {
  final preview = await client.swap.buildApproval(quoteId: quote.quoteId);
  await client.transactions.signAndSendSimple(preview.tx, keys: keys);
}
final result = await client.swap.execute(quoteId: quote.quoteId, keys: keys);
```

Full walkthrough with UI patterns, copy guidelines, and error
handling: **[`doc/swap_integration.md`](doc/swap_integration.md)**.

## Keeping secrets: the vault

Don't keep StoreKeys, wallet passwords or recovery phrases in Dart (Dart
strings can't be wiped) or in your own secure storage. `client.vault`
holds them inside libwallet: in the Secure Enclave / Keychain on iOS and
macOS, or the Keystore on Android, behind Face ID or fingerprint, or in a
password-sealed blob where there is no secure hardware (browser extensions,
Linux, Windows). You refer to an entry by id, with
`KeyDescription.vault(id)` / `SigningKey.vault(...)`, and its secret is
unsealed and wiped inside libwallet at the moment of use.

```dart
final caps = await client.vault.capabilities();
final device = await client.vault.create(
    kind: 'storekey', backend: caps.secure ? 'secure' : 'password', password: caps.secure ? null : pw);
// …create the wallet with KeyDescription.vault(device.id), sign with SigningKey.vault(...)
```

Android apps need `MainActivity` to extend `FlutterFragmentActivity`, and
iOS apps an `NSFaceIDUsageDescription`. Migration from app-held secrets,
caching, the browser-extension pattern and recovery are covered in
**[`docs/secret-storage.md`](../docs/secret-storage.md)**.

## Backup, restore, and the device share

Every libwallet wallet is 1-of-3 threshold-signed (StoreKey +
RemoteKey + Password — any two can sign). `Wallet:backup`
returns a JSON blob that's safe to store anywhere; it does NOT
include the device share's private key, which lives in your
platform keystore. After restoring on a fresh device, the host
must mint a new device share and reshare onto it before signing
— the wallet's address is preserved by the reshare so funds stay
put. There's also an opt-in path to bundle the device share with
the backup for a device transfer, with the obvious security
tradeoff.

Full guidance for implementors:
**[`doc/device_share.md`](doc/device_share.md)**.

## Native Library

The Dart build hook
(`hook/build.dart`) downloads the matching pre-built
native binary from the [libwallet GitHub Release](https://github.com/KarpelesLab/libwallet/releases)
for your target platform at build time.

Supported targets

| Platform | Binary |
|----------|--------|
| macOS arm64 / x64 | `.dylib` |
| Linux x64 | `.so` |
| Android arm64 / arm / x64 | `.so` |
| iOS device arm64 | static `.a` (linked into the app) |
| iOS simulator arm64 / x64 | static `.a` (linked into the app) |

The hook caches binaries by package version. iOS links the static archive through the Flutter plugin's CocoaPods specification.

### Building from source

Install Rust, Make and Flutter. Linux builds also need `pkg-config` and the libudev development headers for Ledger USB support (`libudev-dev` on Debian and Ubuntu). From the repository root on Linux or macOS, run

```bash
make dart-native
cd dart
flutter pub get
flutter test --concurrency=1
```

The Make target expects Cargo's default `rust/target` output directory. If you use a custom Cargo target directory, run `CARGO_TARGET_DIR="$PWD/rust/target" make dart-native` from the root. The FFI tests load `dart/testserver/liblibwallet.so` on Linux and `dart/testserver/liblibwallet.dylib` on macOS.

The build hook first looks for a local binary named like its release asset in `dart/testserver/`. Desktop development also accepts `liblibwallet.so` on Linux, `liblibwallet.dylib` on macOS and `libwallet.dll` on Windows x64. Both downloaded and local desktop libraries are bundled under these runtime names.

For Android, stage `liblibwallet-android-arm64.so`, `liblibwallet-android-x64.so` or `liblibwallet-android-arm.so` for each ABI you build. The hook checks ELF architecture and the Android NDK identification note and ignores the desktop `.so`. It downloads the matching release for any ABI without a local build. The [native release workflow](https://github.com/KarpelesLab/libwallet/blob/master/.github/workflows/build.yml) has the target-specific commands. iOS uses the CocoaPods bridge and static archives.

## License

Copyright 2025 Karpeles Lab Inc. See [LICENSE](LICENSE) for details.

Free for personal projects, educational use, and projects with fewer than 10,000 monthly active users. Contact contact@klb.jp for commercial licensing.
