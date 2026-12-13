# libwallet

[![pub package](https://img.shields.io/pub/v/libwallet.svg)](https://pub.dev/packages/libwallet)

libwallet is a Rust wallet library with a [Dart/Flutter client](dart/) and a [browser wallet](web/). The native library exposes a JSON request API over a C ABI and an event callback. The browser uses a subset of the same handlers through WebAssembly. See [endpoint availability](docs/endpoints.md).

## Networks and signing

| Network | Software accounts | External transaction signers |
| --- | --- | --- |
| Ethereum and EVM chains | Native and ERC-20 transfers, contract calls, NFTs, Web3 approvals | Ledger, air-gapped, CatCard |
| Bitcoin | Address discovery, fee estimation, coin selection, preparation, signing and broadcast | Ledger, air-gapped, CatCard |
| Litecoin, Bitcoin Cash and Dogecoin | Bitcoin-family planning, signing and broadcast | Air-gapped with the corresponding coin account |
| Monacoin and transparent Zcash | Bitcoin-family planning, signing and broadcast, including ZIP-317 fees for Zcash | Use software accounts |
| Solana | SOL, SPL token transfers, NFTs and serialized transactions | Ledger, air-gapped, CatCard |
| Tron | TRX and TRC-20 transfers | Ledger and air-gapped |
| Monero | Imported seed, view key export and [cold signing with a view-only wallet](docs/monero.md) | No general account send route |

EVM, Bitcoin-family and Tron accounts use secp256k1. Solana uses Ed25519. Namecoin and Electra Protocol have network metadata only in this wallet's HD transaction planner. See the [Bitcoin coin control guide](docs/bitcoin-coin-control.md), [signer capabilities](docs/ledger.md) and [CatCard guide](docs/catcard.md) for input formats, coin support and device-specific limits.

## Features

- **Multi-chain Support**: EVM chains, Bitcoin-family chains, Solana, and Tron
- **Secure Key Management**: TSS (Threshold Signature Scheme) with support for both ECDSA (secp256k1) and EdDSA (ed25519) curves
- **Transaction Handling**: Create, sign and broadcast transactions across supported networks
- **Asset Management**: Track native balances, ERC-20/SPL/TRC-20 tokens, and NFTs
- **Account Management**: HD address derivation for ECDSA chains, direct pubkey addressing for Ed25519 chains
- **Web3 Integration**: Ethereum JSON-RPC provider for decentralized applications
- **Price Quotes**: Currency conversion for displaying asset values in fiat
- **Backup & Recovery**: Secure wallet backup and restore functionality

## Requirements

- Rust 1.95+ (stable) toolchain
- Linux builds need libudev headers and pkg-config for Ledger USB support (`sudo apt install libudev-dev pkg-config` on Debian or Ubuntu).
- Access to blockchain RPC endpoints for online operations
- Platform cross-compile tooling for iOS/Android builds (optional): `rustup` targets, plus `cargo-ndk` + the Android NDK for Android

## Building

```bash
make            # cargo build --release (the FFI native library)
make test       # cargo test
make dart-native # build + stage the lib for the local Dart client
```

Or directly with cargo:

```bash
cd rust && cargo build --release --locked && cargo test --locked
```

Release builds produce `liblibwallet.so`, `liblibwallet.dylib`, `libwallet.dll` or `liblibwallet.a` in the Cargo release directory. The library exports the C entry points `LibwalletInit`, `LibwalletRequest`, `LibwalletSetEventCallback`, `LibwalletDestroy`, and `LibwalletFree`.

## Mobile Platform Support

Native libraries for iOS and Android are cross-compiled with cargo (see `.github/workflows/build.yml`):

- **Android**: `cargo-ndk` builds `liblibwallet.so` for arm64-v8a / x86_64 / armeabi-v7a (16 KB page aligned for Android 15+).
- **iOS**: `cargo build --target aarch64-apple-ios` (device) plus the simulator targets, wrapped into an `.xcframework` by `dart/ios/libwallet.podspec` at pod install time.

## Crate Layout

The Rust crate under [rust/](rust/) is organized as:

| Area | Description |
|------|-------------|
| `src/lib.rs` | The C FFI boundary (init / request / event callback / free) |
| `src/handlers/` | Request handlers per object/action (wallet, account, transaction, network, token, swap, web3, …) |
| `src/models/` | Persisted object types (wallet, account, transaction, network, token, …) |
| `src/db.rs`, `src/env.rs` | SQLite storage + environment/config/cache |
| `src/tss.rs`, `src/sign.rs`, `src/reshare.rs` | Threshold signing (ECDSA & EdDSA), key reshare |
| `src/evm.rs`, `src/bitcoin.rs`, `src/solana.rs`, `src/solana_spl.rs` | Chain-specific transaction building |
| `src/rpc.rs`, `src/rest.rs`, `src/walletconnect.rs` | Node RPC, REST, and WalletConnect transports |

## Database

Native wallet records, configuration, cache and transaction history live in SQLite (`sql.db`). Device-bound keys may depend on platform storage outside the database. See [secret storage](docs/secret-storage.md) before designing backup or migration.

## Dart / Flutter

A Dart client is published on pub.dev as [`libwallet`](https://pub.dev/packages/libwallet). It communicates with the native library via direct FFI (no sockets), using `NativeCallable.listener` for native→Dart callbacks. Source lives in [dart/](dart/).

```yaml
dependencies:
  libwallet: ^0.5.0
```

```dart
import 'package:libwallet/libwallet.dart';

Future<int> walletCount(String dataDir) async {
  final client = LibwalletClient.initialize(dataDir);
  try {
    await client.ready;
    final wallets = await client.wallets.list();
    return wallets.length;
  } finally {
    client.dispose();
  }
}
```

The Dart package's build hook downloads the matching native binary from the GitHub Release for the target platform at install time — no Rust toolchain needed for consumers.

## Security: follow the Wallet Security Framework

**Every app built on libwallet should follow Coinspect's [Wallet Security Framework](https://github.com/coinspect/wallet-security-framework) and be run through their [wallet security testing dApp](https://wsf.tools) before it ships.** libwallet enforces per-origin dApp permissions, user approval for every privileged request, chain-id and EIP-55 checks, refusing `eth_sign`, and key sealing; the connect and signing dialogs, warnings, lock screens and seed-phrase screens are the app's job. [docs/wallet-security-framework.md](docs/wallet-security-framework.md) maps every check to libwallet or to the app, lists what your app must build, and records the known gaps.

## Key handling

The [standard threshold wallet](docs/key-handling.md) uses a device share, a password share and a remote share. Any two can sign. Different wallet types require different recovery material.

| Wallet type | Recovery requirements |
| --- | --- |
| Standard 2-of-3 MPC | Keep the wallet backup, password and access to the remote share. A device-bound share cannot be opened on a replacement device. Restore with the two available shares and reshare to the new device. For custom committees retain enough independent shares to meet `Threshold + 1`. |
| Imported mnemonic | Keep the original phrase, any BIP-39 passphrase, chain and derivation paths. Re-import with the same settings to recreate addresses. |
| Imported private key | Keep an independent backup of the original key and the network and address format. This account has no HD chain code. |
| External signer | Keep the device or its own recovery material and the account paths. Imported public data lets the host track accounts. Signing requires the signer. |

See [secret storage](docs/secret-storage.md) for the scope of each platform's vault.

## Wallet recovery

`client.recovery` (or the `Recovery:*` requests) brings funds over from another wallet: open a recovery phrase, private key, Ethereum keystore or Bitfi in memory, scan the addresses it may have used across Bitcoin-family chains, Ethereum, Solana and Tron, and sweep what it finds into the user's own accounts. See [docs/wallet-recovery.md](docs/wallet-recovery.md).

## Browser (WASM)

Use the [endpoint matrix](docs/endpoints.md) to select the browser request paths. Browser Max previews the spendable amount and the fee before confirmation. To sign Solana swaps and SPL transfers, see [docs/solana-signing.md](docs/solana-signing.md).

The web wallet also has a no-login page for [recovering a Bitfi wallet](web/recover/bitfi.html) from its salt and secret phrase. Nothing is saved: closing the window forgets them.

## Managed Release

Use two separate pushes. The first pushes the release commit to `master` for testing. The second pushes the version tag and starts both publication jobs. Run the commands from the repository root, replacing `X.Y.Z` with the intended version.

### 1. Prepare the package

1. Check the [existing GitHub tags](https://github.com/KarpelesLab/libwallet/tags) and [pub.dev versions](https://pub.dev/packages/libwallet/versions). Choose a version unused on both. A GitHub tag may exist even if Dart publication failed.
2. Run `(cd dart && dart run tools/bump_version.dart X.Y.Z)` to update `dart/pubspec.yaml` and `dart/lib/src/version.dart`. Add the release notes to `dart/CHANGELOG.md`.
3. Set the package version in `rust/Cargo.toml`. Run `(cd rust && cargo check && cargo test --locked)`. Review the `libwallet` version in `rust/Cargo.lock` and investigate any unrelated dependency changes.
4. Check the Dart package with a freshly built local library. See [building from source](dart/README.md#building-from-source) for platform-specific staging.

```bash
make dart-native
(
  cd dart &&
  flutter pub get &&
  dart run tools/bump_version.dart --check &&
  dart analyze lib test hook &&
  flutter test --concurrency=1 &&
  dart pub publish --dry-run
)
```

**Check the archive layout even when the dry run passes.** Keep only the build entry point `dart/hook/build.dart` in `hook/`. Put helper libraries in `dart/lib/src/`. Pub.dev rejected the extra `hook/native_asset.dart` in 0.5.18 during upload. Local analysis and packaging had accepted that file. The [layout regression test](dart/test/native_asset_test.dart) runs in the host suite. Keep development binaries and repository tools out of the package via [`.pubignore`](dart/.pubignore). The publish job generates `native_checksums.json` after GitHub hosts the binaries.

Inspect the dry-run file list after Flutter tests. Exclude the generated `build/native_assets/` directory, locally staged iOS archives and the XCFramework. The Dart package downloads its native binaries at build time. Only the checksums belong in the published package.

### 2. Push and verify the release commit

Commit any fixes separately. Review the five release files and push the version commit to `master`.

```bash
git add -- dart/pubspec.yaml dart/lib/src/version.dart dart/CHANGELOG.md rust/Cargo.toml rust/Cargo.lock
git diff --cached --check
git diff --cached
git commit -m "release X.Y.Z"
release_commit=$(git rev-parse HEAD)
git push origin master
gh run list --branch master --commit "$release_commit"
```

**Wait for Tests, Build, Dart Tests and Deploy Wallet to Pages to succeed on that exact commit.** Use `gh run watch RUN_ID --exit-status` for each unfinished run. Queued, running and cancelled jobs do not confirm success. If a fix changes the commit, push it and verify the new SHA before tagging.

### 3. Tag the tested commit and verify both publications

```bash
git tag vX.Y.Z "$release_commit"
git push origin vX.Y.Z
gh run list --commit "$release_commit"
```

Watch the two runs for the tag. [Build](.github/workflows/build.yml) publishes ten GitHub assets covering Android arm64, arm and x64, iOS device and both simulators, macOS arm64 and x64, Linux x64 and Windows x64. [Publish Dart](.github/workflows/publish-dart.yml) waits for all ten, records their SHA-256 digests and publishes to pub.dev. Check `gh release view vX.Y.Z` and the [pub.dev version list](https://pub.dev/packages/libwallet/versions). Verify the published archive's `native_checksums.json` matches the GitHub assets.

If publishing fails, read `gh run view RUN_ID --log-failed` and check pub.dev before retrying. For a transient failure with unchanged sources, rerun the failed tag job. If the package needs a source fix after GitHub has published a release, preserve the existing tag and assets, fix the package, and start again with a fresh patch version. A branch push alone cannot publish through [pub.dev's tag-based automation](https://dart.dev/tools/pub/automated-publishing).

## License

Copyright 2025 Karpeles Lab Inc - See [LICENCE.md](LICENCE.md) for details.

This library is provided under the Karpeles Lab Non-Commercial License, which allows free use for:
- Personal projects
- Educational institutions
- Small projects with fewer than 10,000 monthly active users

For commercial use or projects exceeding the user limit, contact mark@klb.jp for licensing options.
