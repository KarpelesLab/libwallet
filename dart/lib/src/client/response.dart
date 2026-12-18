import 'dart:convert';

/// A response from the libwallet JSON-RPC socket.
class LibwalletResponse {
  final String? queryId;
  final String result;
  final String? status;
  final dynamic data;
  final String? error;
  final dynamic code;

  /// Technical details of an error, when libwallet supplies them (see
  /// [LibwalletException.details]).
  final Map<String, dynamic>? details;
  final String? requestId;
  final double? time;

  const LibwalletResponse({
    this.queryId,
    required this.result,
    this.status,
    this.data,
    this.error,
    this.code,
    this.details,
    this.requestId,
    this.time,
  });

  factory LibwalletResponse.fromJson(Map<String, dynamic> json) {
    return LibwalletResponse(
      queryId: json['query_id'] as String?,
      result: json['result'] as String? ?? '',
      status: json['status'] as String?,
      data: json['data'],
      error: json['error'] as String?,
      code: json['code'],
      details: json['details'] is Map
          ? Map<String, dynamic>.from(json['details'] as Map)
          : null,
      requestId: json['request_id'] as String?,
      time: (json['time'] as num?)?.toDouble(),
    );
  }

  bool get isSuccess => result == 'success' || status == 'success';
  bool get isError => error != null;
  bool get isProgress => result == 'progress';
  bool get isEvent => result == 'event';
}

/// Exception thrown when libwallet returns an error response.
///
/// When libwallet declines to sign a transaction because a safety check on
/// it failed, [isSecurityRefusal] is true and [details] says exactly what was
/// refused. Such an error is not a network problem and retrying the same
/// request will not help: show the [message], and offer the user a "copy
/// details" action that puts [supportReport] on the clipboard so your support
/// team can reproduce the case.
class LibwalletException implements Exception {
  /// What went wrong, in English. For a security refusal it names the values
  /// involved (amounts, addresses).
  final String message;
  final String code;
  final String? token;

  /// Technical details of the error, when libwallet supplies them.
  ///
  /// For a security refusal: `kind` (`"security_refusal"`), `rule` (a stable
  /// id such as `solana.sol_transfer_foreign`), `reason`, `libwallet` (the
  /// library version), the values the check looked at, the quote being
  /// executed and `transaction` (the unsigned transaction that was refused).
  ///
  /// Holds public data only (addresses, amounts, the unsigned transaction),
  /// never keys or passwords. It does identify the user's wallet address.
  final Map<String, dynamic>? details;

  const LibwalletException({
    required this.message,
    required this.code,
    this.token,
    this.details,
  });

  factory LibwalletException.fromResponse(LibwalletResponse resp) {
    return LibwalletException(
      message: resp.error ?? 'Unknown error',
      code: resp.code?.toString() ?? '0',
      token: resp.status,
      details: resp.details,
    );
  }

  /// True when libwallet refused to sign a transaction for the user's
  /// safety, as opposed to failing to reach a server or being given bad
  /// input.
  bool get isSecurityRefusal => details?['kind'] == 'security_refusal';

  /// The stable id of the safety check that failed, e.g.
  /// `solana.sol_transfer_foreign`; null when this is not a security
  /// refusal. Branch on this, not on [message].
  String? get rule => isSecurityRefusal ? details!['rule'] as String? : null;

  /// Everything about this error as one block of text, for a "copy details"
  /// button or a support ticket: the message and code, then [details] as
  /// indented JSON.
  ///
  /// Safe to share with support: no keys or passwords. It contains the
  /// user's wallet address, so tell the user what they are copying.
  String get supportReport {
    final b = StringBuffer()
      ..writeln('libwallet error report')
      ..writeln('Error: $message')
      ..writeln('Code: $code');
    if (token != null) b.writeln('Status: $token');
    final d = details;
    if (d != null) {
      if (d['rule'] != null) b.writeln('Rule: ${d['rule']}');
      if (d['libwallet'] != null) b.writeln('libwallet: ${d['libwallet']}');
      b
        ..writeln('Details:')
        ..writeln(const JsonEncoder.withIndent('  ').convert(d));
    }
    return b.toString().trimRight();
  }

  @override
  String toString() => 'LibwalletException($code): $message';
}

/// Represents either a progress update or a completed result.
sealed class ProgressOr<T> {
  const ProgressOr();
}

/// A progress update during a long-running operation — a single fraction
/// between 0.0 (just started) and 1.0 (complete). The Go side reports
/// fine-grained progress (e.g. one tick per safe prime found during ECDSA
/// pre-param generation) mapped into a smooth 0..1 range so consumers can
/// bind it directly to a progress bar without worrying about phases.
class Progress<T> extends ProgressOr<T> {
  /// Progress fraction in the range `[0.0, 1.0]`.
  final double fraction;

  const Progress(this.fraction);
}

/// The completed result of a long-running operation.
class Complete<T> extends ProgressOr<T> {
  final T value;

  const Complete(this.value);
}
