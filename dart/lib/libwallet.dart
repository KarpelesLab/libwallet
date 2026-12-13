/// Pure Dart client for the libwallet cryptocurrency wallet library.
///
/// Calls the Rust library via FFI and receives callbacks through
/// `NativeCallable.listener`.
///
/// ## Quick Start
///
/// ```dart
/// import 'package:libwallet/libwallet.dart';
///
/// final client = LibwalletClient.initialize('/path/to/data');
/// await client.ready;
///
/// // Check connectivity
/// await client.info.ping();
///
/// // List wallets
/// final wallets = await client.wallets.list();
///
/// // Create a wallet with progress tracking
/// await for (final event in client.wallets.create(
///   name: 'My Wallet',
///   keys: [
///     KeyDescription.storeKey(storeKey),
///     KeyDescription.remoteKey(remoteKey),
///     KeyDescription.password('my-password'),
///   ],
/// )) {
///   switch (event) {
///     case Progress(:final fraction):
///       print('Progress: ${(fraction * 100).toStringAsFixed(1)}%');
///     case Complete(:final value):
///       print('Created wallet: ${value.id}');
///   }
/// }
///
/// // Listen for requests (connect / sign prompts from dApps)
/// client.pendingRequests.listen((req) {
///   // route to your approval UI
/// });
///
/// client.dispose();
/// ```
library;

// Client
export 'src/client/libwallet_client.dart' show LibwalletClient;
export 'src/client/response.dart'
    show LibwalletException, ProgressOr, Progress, Complete;

// Models
export 'src/models/amount.dart' show Amount;
export 'src/models/wallet.dart' show Wallet, WalletKey;
export 'src/models/account.dart' show Account;
export 'src/models/network.dart' show Network, NetworkType;
export 'src/models/asset.dart' show Asset, FiatQuote;
export 'src/models/transaction.dart' show Transaction, TransactionValidation;
export 'src/models/contact.dart' show Contact;
export 'src/models/token.dart' show Token, DiscoveredToken;
export 'src/models/curated_token.dart' show CuratedToken;
export 'src/models/token_allowance.dart'
    show
        TokenAllowance,
        TokenAllowanceKind,
        TokenAllowances,
        TokenAllowanceScan,
        RevokeTransaction;
export 'src/models/nft.dart' show Nft, NftAttribute;
export 'src/models/crash.dart' show Crash;
export 'src/models/key_description.dart' show KeyDescription, SigningKey;
export 'src/models/onboarding.dart' show OnboardingState;
export 'src/models/request_event.dart'
    show
        PendingRequest,
        ConnectRequest,
        TransactionSignRequest,
        MessageSignRequest,
        AddNetworkRequest,
        ChainSwitchRequest,
        WatchAssetRequest,
        TxSignEffect,
        TxSignBalanceChange,
        TxSignWarning,
        TxSignBitcoinIO,
        TypedDataSummary,
        TypedDataToken,
        UnknownPendingRequest;
export 'src/models/web3_connection.dart' show Web3Connection;
export 'src/models/origin_check.dart'
    show
        OriginCheck,
        OriginClassification,
        OriginLookalike,
        ConnectDisclosure,
        TrustedOrigin,
        PhishingListStatus;
export 'src/models/name_resolution.dart' show NameResolution, ReverseName;
export 'src/models/recipient_check.dart'
    show RecipientCheck, RecipientLookalike;
export 'src/models/password_check.dart' show PasswordCheck, PasswordReason;
export 'src/models/signed_message.dart' show SignedMessage;
export 'src/models/remote_key_session.dart'
    show RemoteKeySession, RemoteKeyValidation;
export 'src/models/wallet_backup.dart' show WalletBackupEntry;
export 'src/models/wallet_secret.dart' show WalletSecret;
export 'src/models/private_key_inspection.dart' show PrivateKeyInspection;
export 'src/models/account_private_key.dart' show AccountPrivateKey;
export 'src/models/device_transfer.dart'
    show DeviceTransferSession, DeviceShareEntry, DeviceTransferImportResult;
export 'src/models/nft_listing.dart' show NftListing;
export 'src/models/rpc_test.dart' show RpcTestResult;
export 'src/models/transaction_simulation.dart'
    show
        TransactionSimulation,
        Effect,
        BalanceChange,
        BitcoinIO,
        Warning,
        WarningSeverity;
export 'src/models/max_sendable_result.dart'
    show MaxSendableResult, ReservedAmount;
export 'src/models/swap_quote.dart'
    show
        SwapQuote,
        SwapTokenRef,
        SwapRouteHop,
        SwapResult,
        SwapCloseAccount,
        ApprovalPreview,
        SwapAvailability,
        QuoteAttempt,
        SwapError;
export 'src/models/unsigned_transaction.dart'
    show UnsignedTransaction, EvmAccessListEntry;
export 'src/models/address_validation.dart' show AddressValidation;
export 'src/models/wc_session.dart'
    show
        WcClaimedPeer,
        WcConnectionState,
        WcConnectionStatus,
        WcSession,
        WcSessionProposal,
        WcSessionRequest;
export 'src/api/ledger_api.dart'
    show
        LedgerApi,
        LedgerLink,
        LedgerDevice,
        LedgerDevices,
        LedgerInfo,
        LedgerStatus,
        LedgerFirmwareUpdate,
        LedgerApp,
        LedgerKeys,
        LedgerImportResult,
        LedgerSignedTransaction;
export 'src/api/catcard_api.dart'
    show
        CatCardApi,
        CatCardLink,
        CatCardDevice,
        CatCardDevices,
        CatCardInfo,
        CatCardHostInfo,
        CatCardChainInfo,
        CatCardSignedMessage,
        CatCardPairing,
        CatCardWaiting,
        CatCardKeys,
        CatCardImportResult,
        CatCardSignedTransaction;
export 'src/api/airgap_api.dart'
    show
        AirgapApi,
        AirgapDecoder,
        AirgapProgress,
        AirgapKey,
        AirgapExport,
        AirgapImportResult,
        AirgapSignRequest,
        AirgapSignedTransaction;

// Events
export 'src/events/events.dart'
    show
        LibwalletEvent,
        RequestEvent,
        BalancesChangedEvent,
        TxHistoryUpdatedEvent,
        OnlineStatusEvent,
        LogEvent,
        JsEvent,
        UnknownEvent;

// Transport (for advanced use)
export 'src/client/transport.dart' show Transport;
export 'src/client/ffi_transport.dart' show FfiTransport;

// API classes (for type access, usually accessed via client.xxx)
export 'src/api/info_api.dart' show InfoApi, WalletInfo, VersionInfo;
export 'src/version.dart' show libwalletPackageVersion;
export 'src/api/lifecycle_api.dart' show LifecycleApi;
export 'src/api/spot_api.dart' show SpotApi, SpotStatus;
export 'src/api/name_api.dart' show NameApi;
export 'src/api/recipient_api.dart' show RecipientApi;
export 'src/api/password_api.dart' show PasswordApi;
export 'src/api/store_key_api.dart' show StoreKeyApi, StoreKeyPair;
export 'src/api/vault_api.dart'
    show VaultApi, VaultEntry, VaultPolicy, VaultCapabilities;
export 'src/api/remote_key_api.dart' show RemoteKeyApi;
export 'src/api/wallet_api.dart' show WalletApi, CreateAgentWalletResult;
export 'src/models/probe_activity.dart' show ProbeActivityRow, ChainMigration;
export 'src/api/wallet_key_api.dart' show WalletKeyApi, WalletKeyCheck;
export 'src/api/keytool_api.dart'
    show
        KeyToolApi,
        KeyToolSession,
        KeyToolKey,
        KeyToolAddress,
        KeyToolImport,
        KeyToolSignature,
        KeyToolVerification;
export 'src/api/recovery_api.dart'
    show
        RecoveryApi,
        RecoverySource,
        RecoverySession,
        RecoveryChain,
        RecoveryLayout,
        RecoveredAddress,
        RecoveredAsset,
        RecoverySweep,
        RecoveredKeys;
export 'src/api/network_api.dart' show NetworkApi;
export 'src/api/account_api.dart'
    show
        AccountApi,
        AccountSendReceipt,
        NextAddress,
        HdAddress,
        AddressListing,
        AddressFormat,
        AddressFormatsResult,
        BitcoinOutput,
        BitcoinUTXO,
        BitcoinUTXOList,
        PreparedBitcoinOutput,
        PreparedBitcoinTransaction;
export 'src/api/asset_api.dart' show AssetApi;
export 'src/api/nft_api.dart' show NftApi;
export 'src/api/transaction_api.dart' show TransactionApi;
export 'src/api/token_api.dart' show TokenApi;
export 'src/api/contact_api.dart' show ContactApi;
export 'src/api/web3_api.dart' show Web3Api;
export 'src/api/web3_connection_api.dart' show Web3ConnectionApi;
export 'src/api/request_api.dart' show RequestApi;
export 'src/api/wallet_connect_api.dart' show WalletConnectApi;
export 'src/api/clawdwallet_api.dart' show ClawdWalletApi;
export 'src/api/contracts_api.dart' show ContractsApi, ContractLabel;
export 'src/models/agent_identity.dart' show AgentIdentity;
export 'src/exceptions/pairing.dart'
    show
        PairingException,
        PairingURLMalformedException,
        PairingAgentUnreachableException,
        PairingTokenInvalidException,
        PairingTokenExpiredException,
        PairingTokenConsumedException,
        PairingBadRequestException,
        PairingIdentityMismatchException;
export 'src/api/crash_api.dart' show CrashApi;
