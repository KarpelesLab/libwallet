import 'dart:io';
import 'dart:typed_data';

/// The runtime opens the desktop library by its conventional name. Android
/// also includes the ABI and package version to distinguish parallel installs.
String bundledName(String target, String extension, String version) {
  if (target.startsWith('android-')) {
    return 'liblibwallet-$target-v$version.so';
  }
  return extension == 'dll' ? 'libwallet.dll' : 'liblibwallet.$extension';
}

/// Prefer a platform-qualified developer build. An unqualified desktop build
/// from make dart-native must never be bundled into an Android APK.
File? localAsset(Uri root, String target, String extension) {
  final android = target.startsWith('android-');
  var file = File.fromUri(
    root.resolve('testserver/liblibwallet-$target.$extension'),
  );
  if (!file.existsSync() && !android) {
    final name = bundledName(target, extension, '');
    file = File.fromUri(root.resolve('testserver/$name'));
  }
  if (!file.existsSync()) return null;
  if (extension == 'so') {
    final handle = file.openSync();
    try {
      if (!_matchesElf(handle, target)) {
        throw StateError('Expected a $target shared library at ${file.path}');
      }
    } finally {
      handle.closeSync();
    }
  }
  return file;
}

// Check the ELF class, byte order, shared object type and machine. The NDK
// linker adds an Android identification note even to a stripped library.
// Check the note in the program headers so a renamed Linux x64 build cannot
// be mistaken for an Android emulator library of the same architecture.
bool _matchesElf(RandomAccessFile file, String target) {
  final (elfClass, machine) = switch (target.split('-').last) {
    'arm' => (1, 40),
    'arm64' => (2, 183),
    'x86' => (1, 3),
    'x64' => (2, 62),
    'riscv64' => (2, 243),
    _ => (0, 0),
  };
  const le = Endian.little;
  final h = ByteData.sublistView(file.readSync(64));
  if (machine == 0 ||
      h.lengthInBytes < 64 ||
      h.getUint32(0) != 0x7f454c46 ||
      h.getUint8(4) != elfClass ||
      h.getUint8(5) != 1 ||
      h.getUint16(16, le) != 3 ||
      h.getUint16(18, le) != machine) {
    return false;
  }
  final wide = elfClass == 2;
  final start = wide ? h.getUint64(32, le) : h.getUint32(28, le);
  final stride = h.getUint16(wide ? 54 : 42, le);
  final count = h.getUint16(wide ? 56 : 44, le);
  final length = file.lengthSync();
  if (start <= 0 ||
      stride != (wide ? 56 : 32) ||
      count == 0 ||
      start > length - stride * count) {
    return false;
  }
  var android = false;
  for (var i = 0; i < count; i++) {
    file.setPositionSync(start + stride * i);
    final p = ByteData.sublistView(file.readSync(stride));
    if (p.getUint32(0, le) != 4) continue; // PT_NOTE
    final offset = wide ? p.getUint64(8, le) : p.getUint32(4, le);
    final size = wide ? p.getUint64(32, le) : p.getUint32(16, le);
    if (offset < 0 || size < 0 || offset > length - size) return false;
    for (var pos = 0; pos + 12 <= size;) {
      file.setPositionSync(offset + pos);
      final note = ByteData.sublistView(file.readSync(12));
      final namesz = note.getUint32(0, le);
      final descsz = note.getUint32(4, le);
      pos += 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3);
      if (pos > size) break;
      if (namesz == 8 &&
          descsz >= 4 &&
          note.getUint32(8, le) == 1 &&
          String.fromCharCodes(file.readSync(8)) == 'Android\x00') {
        android = true;
        break;
      }
    }
  }
  return android == target.startsWith('android-');
}
