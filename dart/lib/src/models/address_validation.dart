/// Result of `Address:validate`: an address checked with the EIP-55 rule
/// every libwallet EVM signer applies.
///
/// A mixed-case address must be its exact EIP-55 checksum, else it is
/// refused ([valid] false: mistyped or altered). An all-lowercase or
/// all-uppercase address is accepted but carries no checksum: [warning]
/// is then the `recipient_no_checksum` warning.
class AddressValidation {
  /// Whether a signer would accept the address.
  final bool valid;

  /// The EIP-55 spelling of the address; null when [valid] is false.
  final String? checksummed;

  /// The `recipient_no_checksum` warning (`code`, `severity`, `message`,
  /// `field`) for an address written without a checksum, else null.
  final Map<String, dynamic>? warning;

  /// Why the address is refused, when [valid] is false.
  final String? error;

  const AddressValidation({
    required this.valid,
    this.checksummed,
    this.warning,
    this.error,
  });

  factory AddressValidation.fromJson(Map<String, dynamic> json) {
    final w = json['warning'];
    return AddressValidation(
      valid: json['valid'] == true,
      checksummed: json['checksummed'] as String?,
      warning: w is Map ? Map<String, dynamic>.from(w) : null,
      error: json['error'] as String?,
    );
  }

  /// The [warning]'s code, or empty.
  String get warningCode => warning?['code'] as String? ?? '';

  /// True for a valid address written without an EIP-55 checksum.
  bool get hasNoChecksum => valid && warning != null;
}
