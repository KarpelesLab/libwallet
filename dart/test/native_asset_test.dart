import 'dart:io';
import 'dart:typed_data';

import 'package:libwallet/src/native_asset.dart';
import 'package:test/test.dart';

// A small ELF64 with one program header. Android NDK builds include an
// NT_VERSION note whose owner is "Android".
Uint8List library({required bool android, int machine = 62}) {
  final data = ByteData(144)
    ..setUint32(0, 0x7f454c46)
    ..setUint8(4, 2)
    ..setUint8(5, 1)
    ..setUint16(16, 3, Endian.little)
    ..setUint16(18, machine, Endian.little)
    ..setUint64(32, 64, Endian.little)
    ..setUint16(54, 56, Endian.little)
    ..setUint16(56, 1, Endian.little)
    ..setUint32(64, android ? 4 : 1, Endian.little)
    ..setUint64(72, 120, Endian.little)
    ..setUint64(96, 24, Endian.little)
    ..setUint32(120, 8, Endian.little)
    ..setUint32(124, 4, Endian.little)
    ..setUint32(128, 1, Endian.little);
  return data.buffer.asUint8List()..setRange(132, 139, 'Android'.codeUnits);
}

void main() {
  test('pub.dev hook directory contains only the build entry point', () {
    // pub publish --dry-run does not catch extra helper files in hook/.
    final hooks = Directory('hook').listSync().whereType<File>();
    expect(hooks.map((file) => file.uri.pathSegments.last), ['build.dart']);
  });

  late Directory root;
  File stage(String name, Uint8List data) =>
      File.fromUri(root.uri.resolve('testserver/$name'))
        ..writeAsBytesSync(data);

  setUp(() {
    root = Directory.systemTemp.createTempSync('libwallet-assets-');
    Directory.fromUri(root.uri.resolve('testserver/')).createSync();
  });
  tearDown(() => root.deleteSync(recursive: true));

  test('Android ignores the Linux developer build and other ABIs', () {
    final linux = stage('liblibwallet.so', library(android: false));
    expect(localAsset(root.uri, 'linux-x64', 'so')?.path, linux.path);
    expect(localAsset(root.uri, 'android-x64', 'so'), isNull);
    final ndk = stage('liblibwallet-android-x64.so', library(android: true));
    expect(localAsset(root.uri, 'android-x64', 'so')?.path, ndk.path);
    expect(localAsset(root.uri, 'android-arm64', 'so'), isNull);
  });

  test('rejects renamed host, wrong ABI and truncated local binaries', () {
    for (final bytes in [
      library(android: false),
      library(android: true, machine: 183),
      Uint8List(12),
    ]) {
      stage('liblibwallet-android-x64.so', bytes);
      expect(() => localAsset(root.uri, 'android-x64', 'so'), throwsStateError);
    }
  });

  test('bundled names match the runtime loader', () {
    expect(bundledName('windows-x64', 'dll', '1'), 'libwallet.dll');
    expect(bundledName('linux-x64', 'so', '1'), 'liblibwallet.so');
    expect(bundledName('macos-arm64', 'dylib', '1'), 'liblibwallet.dylib');
    expect(bundledName('android-arm64', 'so', '1.2.3'),
        'liblibwallet-android-arm64-v1.2.3.so');
  });
}
