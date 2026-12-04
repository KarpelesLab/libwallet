import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io' show Platform;

import 'package:ffi/ffi.dart';

import '../events/events.dart';
import '../version.dart';
import 'response.dart';
import 'transport.dart';

// C function signatures from the Go c-shared library
typedef _LibwalletInitC = UintPtr Function(Pointer<Utf8> dataDir);
typedef _LibwalletInitDart = int Function(Pointer<Utf8> dataDir);

typedef _ResponseCallbackC = Void Function(
    Pointer<Utf8> responseJson, UintPtr userData);

typedef _EventCallbackC = Void Function(
    Pointer<Utf8> eventJson, UintPtr userData);

typedef _LibwalletRequestC = Void Function(
  UintPtr handle,
  Pointer<Utf8> requestJson,
  Pointer<NativeFunction<_ResponseCallbackC>> cb,
  UintPtr userData,
);
typedef _LibwalletRequestDart = void Function(
  int handle,
  Pointer<Utf8> requestJson,
  Pointer<NativeFunction<_ResponseCallbackC>> cb,
  int userData,
);

typedef _LibwalletSetEventCallbackC = Void Function(
  UintPtr handle,
  Pointer<NativeFunction<_EventCallbackC>> cb,
  UintPtr userData,
);
typedef _LibwalletSetEventCallbackDart = void Function(
  int handle,
  Pointer<NativeFunction<_EventCallbackC>> cb,
  int userData,
);

typedef _LibwalletDestroyC = Void Function(UintPtr handle);
typedef _LibwalletDestroyDart = void Function(int handle);

typedef _LibwalletFreeC = Void Function(Pointer<Utf8> ptr);
typedef _LibwalletFreeDart = void Function(Pointer<Utf8> ptr);

/// FFI-based transport that communicates with the Go library via direct function calls.
///
/// Uses [NativeCallable.listener] to receive callbacks from Go goroutines,
/// which are safely posted to Dart's event loop.
class FfiTransport implements Transport {
  final int _handle;
  final _LibwalletRequestDart _requestFn;
  final _LibwalletFreeDart _freeFn;
  final _LibwalletDestroyDart _destroyFn;

  final StreamController<LibwalletEvent> _eventController =
      StreamController<LibwalletEvent>.broadcast();

  // Pending requests: userData (int) → StreamController for responses
  final Map<int, StreamController<LibwalletResponse>> _pending = {};
  int _nextId = 1; // start at 1, 0 reserved for events

  // NativeCallable instances (must be kept alive)
  late final NativeCallable<_ResponseCallbackC> _responseCallable;
  late final NativeCallable<_EventCallbackC> _eventCallable;

  bool _disposed = false;

  late final _LibwalletSetEventCallbackDart _setEventCallbackFn;
  bool _eventsInitialized = false;

  FfiTransport._({
    required int handle,
    required _LibwalletRequestDart requestFn,
    required _LibwalletFreeDart freeFn,
    required _LibwalletDestroyDart destroyFn,
    required _LibwalletSetEventCallbackDart setEventCallbackFn,
  })  : _handle = handle,
        _requestFn = requestFn,
        _freeFn = freeFn,
        _destroyFn = destroyFn,
        _setEventCallbackFn = setEventCallbackFn {
    // Create NativeCallable.listener for response callback.
    // This is safe to call from any Go goroutine.
    _responseCallable =
        NativeCallable<_ResponseCallbackC>.listener(_onResponse);

    // Create NativeCallable.listener for event callback.
    _eventCallable = NativeCallable<_EventCallbackC>.listener(_onEvent);
  }

  /// Initialize the event bridge. Called lazily on first access to [events].
  void _initEvents() {
    if (_eventsInitialized || _disposed) return;
    _eventsInitialized = true;
    _setEventCallbackFn(
        _handle, _eventCallable.nativeFunction, 0);
  }

  /// Initialize the Go library and create an FFI transport.
  static FfiTransport initialize(String dataDir, {DynamicLibrary? library}) {
    final lib = library ?? _loadDefaultLibrary();

    // Symbol names: on iOS we look up the snake_case bridges defined
    // in dart/ios/Classes/LibwalletBridge.m, which statically forward
    // to the underlying Go-exported `Libwallet*` symbols. The bridge
    // gives the linker a real static reference from app source code,
    // which is what keeps the symbols in the host binary's export
    // trie under default visibility — Apple's new linker (ld-prime,
    // Xcode 15+) drops force-loaded symbols from the export trie
    // unless something app-side references them, and dart:ffi has
    // no way to look up symbols outside the export trie. See the
    // bridge file for the full background.
    //
    // On every other platform the Go-exported names are reachable
    // directly: macOS / Linux / Windows ship as a c-shared dylib
    // that we dlopen (its export trie is whatever Go emits), and
    // Android's c-shared .so is bundled by Gradle the same way.
    final initSym = Platform.isIOS ? 'libwallet_init' : 'LibwalletInit';
    final requestSym = Platform.isIOS ? 'libwallet_request' : 'LibwalletRequest';
    final setEventCbSym = Platform.isIOS
        ? 'libwallet_set_event_callback'
        : 'LibwalletSetEventCallback';
    final destroySym = Platform.isIOS ? 'libwallet_destroy' : 'LibwalletDestroy';
    final freeSym = Platform.isIOS ? 'libwallet_free' : 'LibwalletFree';

    final init =
        lib.lookupFunction<_LibwalletInitC, _LibwalletInitDart>(initSym);
    final request = lib
        .lookupFunction<_LibwalletRequestC, _LibwalletRequestDart>(requestSym);
    final setEventCb = lib.lookupFunction<_LibwalletSetEventCallbackC,
        _LibwalletSetEventCallbackDart>(setEventCbSym);
    final destroy = lib
        .lookupFunction<_LibwalletDestroyC, _LibwalletDestroyDart>(destroySym);
    final free =
        lib.lookupFunction<_LibwalletFreeC, _LibwalletFreeDart>(freeSym);

    final dataDirPtr = dataDir.toNativeUtf8();
    final handle = init(dataDirPtr);
    malloc.free(dataDirPtr);

    if (handle == 0) {
      throw const LibwalletException(
          message: 'Failed to initialize libwallet', code: '-1');
    }

    return FfiTransport._(
      handle: handle,
      requestFn: request,
      freeFn: free,
      destroyFn: destroy,
      setEventCallbackFn: setEventCb,
    );
  }

  static DynamicLibrary _loadDefaultLibrary() {
    // iOS: the bridge symbols are statically linked into the host binary
    // (see ios/Classes/LibwalletBridge.m); no .dylib to dlopen.
    if (Platform.isIOS) return DynamicLibrary.process();

    // Android: hook/build.dart ships .so files named with both ABI and
    // package version, e.g. liblibwallet-android-arm64-v0.4.16.so. The
    // unversioned name doesn't exist in the APK, so we have to construct
    // the actual filename per-ABI.
    if (Platform.isAndroid) {
      final abi = switch (Abi.current()) {
        Abi.androidArm64 => 'arm64',
        Abi.androidArm => 'arm',
        Abi.androidX64 => 'x64',
        Abi.androidIA32 => 'ia32',
        final other => throw UnsupportedError(
            'libwallet has no Android binary for $other'),
      };
      return DynamicLibrary.open(
          'liblibwallet-android-$abi-v$libwalletPackageVersion.so');
    }

    // macOS / Linux / Windows desktop builds: the c-shared dylib is
    // co-located with the executable (or on the loader path) under the
    // platform-conventional extension.
    if (Platform.isMacOS) return DynamicLibrary.open('liblibwallet.dylib');
    if (Platform.isLinux) return DynamicLibrary.open('liblibwallet.so');
    if (Platform.isWindows) return DynamicLibrary.open('libwallet.dll');

    throw UnsupportedError(
        'libwallet has no default library loader for ${Platform.operatingSystem}');
  }

  @override
  Stream<LibwalletEvent> get events {
    _initEvents();
    return _eventController.stream;
  }

  @override
  Stream<LibwalletResponse> send(String path, String verb,
      [Map<String, dynamic>? params]) {
    // Guard against use-after-dispose: the Go handle has been destroyed, so
    // calling into it would be a use-after-free. Surface a clean error instead.
    if (_disposed) {
      throw const LibwalletException(message: 'Transport closed', code: '-1');
    }

    final id = _nextId++;
    final controller = StreamController<LibwalletResponse>();
    _pending[id] = controller;

    final reqJson = jsonEncode({
      'path': path,
      'verb': verb,
      if (params != null) 'params': params,
    });

    final reqPtr = reqJson.toNativeUtf8();
    try {
      _requestFn(_handle, reqPtr, _responseCallable.nativeFunction, id);
    } finally {
      // The request may carry a private key, password or mnemonic: wipe the
      // native copy (including its NUL terminator) before freeing it.
      final len = reqPtr.length + 1;
      reqPtr.cast<Uint8>().asTypedList(len).fillRange(0, len, 0);
      malloc.free(reqPtr);
    }

    return controller.stream;
  }

  @override
  Future<dynamic> request(String path, String verb,
      [Map<String, dynamic>? params]) async {
    await for (final resp in send(path, verb, params)) {
      if (resp.isProgress) continue;
      if (resp.isError) throw LibwalletException.fromResponse(resp);
      return resp.data;
    }
    return null;
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;

    // Clean up pending requests
    for (final controller in _pending.values) {
      controller.addError(
        const LibwalletException(message: 'Transport closed', code: '-1'),
      );
      controller.close();
    }
    _pending.clear();
    _eventController.close();

    // Destroy the Go handle (closes event bridge FD, which causes the
    // event reader goroutine to exit). It may fire one last callback,
    // which is safely ignored by the _disposed guard above.
    _destroyFn(_handle);

    // Do NOT close NativeCallable instances here. Go goroutines may still
    // be delivering in-flight callbacks on native threads. Closing the
    // NativeCallable while a native thread is invoking it causes a VM crash
    // ("Callback invoked after it has been deleted"). Instead, we rely on
    // the _disposed guard to ignore late callbacks, and let the Dart VM
    // clean up the NativeCallable instances on isolate shutdown.
  }

  /// Response callback — called from Go goroutine via NativeCallable.listener
  void _onResponse(Pointer<Utf8> jsonPtr, int userData) {
    final String jsonStr;
    try {
      jsonStr = jsonPtr.toDartString();
    } catch (e) {
      _failPending(userData, e);
      return;
    } finally {
      _freeFn(jsonPtr); // Free the C string allocated by Go
    }

    if (_disposed) return; // Ignore callbacks after dispose

    final LibwalletResponse resp;
    try {
      final json = jsonDecode(jsonStr) as Map<String, dynamic>;
      resp = LibwalletResponse.fromJson(json);
    } catch (e) {
      // A malformed envelope must not leave the request's stream open forever.
      _failPending(userData, e);
      return;
    }

    final controller = _pending[userData];
    if (controller == null) return;

    controller.add(resp);

    // Close stream on final response (not progress)
    if (!resp.isProgress) {
      _pending.remove(userData);
      controller.close();
    }
  }

  /// Complete request [id]'s stream with [error], if it is still pending.
  void _failPending(int id, Object error) {
    if (_disposed) return;
    final controller = _pending.remove(id);
    if (controller == null) return;
    controller.addError(LibwalletException(
        message: 'Malformed response from libwallet: $error', code: '-1'));
    controller.close();
  }

  /// Event callback — called from Go goroutine via NativeCallable.listener
  void _onEvent(Pointer<Utf8> jsonPtr, int userData) {
    final String jsonStr;
    try {
      jsonStr = jsonPtr.toDartString();
    } catch (_) {
      return; // Undecodable event: no request to fail, drop it
    } finally {
      _freeFn(jsonPtr);
    }

    if (_disposed) return; // Ignore callbacks after dispose

    // Events from BroadcastJson have {"result":"event","event":"...","data":{...}}
    final LibwalletEvent event;
    try {
      final json = jsonDecode(jsonStr) as Map<String, dynamic>;
      if (json['result'] != 'event') return;
      event = LibwalletEvent.fromJson(json);
    } catch (_) {
      return; // Malformed event: no request to fail, drop it
    }
    if (!_eventController.isClosed) {
      _eventController.add(event);
    }
    // Ignore non-event messages on the event channel (e.g., responses to
    // the dummy jsonclient requests — the event FD also receives those)
  }
}
