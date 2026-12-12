/// One reason a password falls short of the password policy.
class PasswordReason {
  /// Stable code: `too_short`, `common`, `common_variant`, `repeated`,
  /// `sequence`, `keyboard` or `personal`.
  final String code;

  /// English text to show the user.
  final String message;

  const PasswordReason({required this.code, required this.message});

  factory PasswordReason.fromJson(Map<String, dynamic> json) => PasswordReason(
    code: (json['Code'] as String?) ?? '',
    message: (json['Message'] as String?) ?? '',
  );
}

/// Result of `Password:check`: whether a NEW password passes the policy
/// that wallet creation, key shares and vault entries enforce.
class PasswordCheck {
  /// The password is accepted ([reasons] is empty).
  final bool ok;

  /// Why it is refused, in order.
  final List<PasswordReason> reasons;

  /// Advisory strength, 0 (trivial) to 4 (strong), for a meter.
  final int strength;

  const PasswordCheck({
    required this.ok,
    this.reasons = const [],
    this.strength = 0,
  });

  factory PasswordCheck.fromJson(Map<String, dynamic> json) => PasswordCheck(
    ok: (json['Ok'] as bool?) ?? false,
    reasons: ((json['Reasons'] as List?) ?? const [])
        .map((e) => PasswordReason.fromJson(e as Map<String, dynamic>))
        .toList(),
    strength: (json['Strength'] as num?)?.toInt() ?? 0,
  );
}
