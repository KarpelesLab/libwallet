import 'package:test/test.dart';
import 'package:libwallet/libwallet.dart';

void main() {
  group('PasswordCheck', () {
    test('parses a refused password', () {
      final r = PasswordCheck.fromJson({
        'Ok': false,
        'Reasons': [
          {
            'Code': 'common',
            'Message': 'This is one of the most common passwords.',
          },
        ],
        'Strength': 0,
      });
      expect(r.ok, isFalse);
      expect(r.reasons.single.code, 'common');
      expect(r.reasons.single.message, contains('common'));
      expect(r.strength, 0);
    });

    test('parses an accepted password', () {
      final r = PasswordCheck.fromJson({
        'Ok': true,
        'Reasons': [],
        'Strength': 4,
      });
      expect(r.ok, isTrue);
      expect(r.reasons, isEmpty);
      expect(r.strength, 4);
    });
  });

  group('NameResolution', () {
    test('parses the Names:resolve reply, which has no network field', () {
      final r = NameResolution.fromJson({
        'name': 'vitalik.eth',
        'address': '0xd8da6bf26964af9d7eed9e03e53415d37aa96045',
      });
      expect(r.name, 'vitalik.eth');
      expect(r.address, '0xd8da6bf26964af9d7eed9e03e53415d37aa96045');
      expect(r.network, 'ethereum');
      expect(
        NameResolution.fromJson({
          'name': 'bonfida.sol',
          'address': 'x',
        }).network,
        'solana',
      );
    });
  });

  group('RecipientCheck', () {
    test('parses a lookalike first-time recipient', () {
      final r = RecipientCheck.fromJson({
        'address': '0x1a2b000000000000000000000000000000009f8e',
        'chain': 'evm',
        'isContact': false,
        'isOwnAccount': false,
        'sentCount': 0,
        'sentBefore': false,
        'firstTime': true,
        'lookalikes': [
          {
            'address': '0x1a2b3c4d5e6f708192a3b4c5d6e7f80912ab9f8e',
            'source': 'contact',
            'id': 'ct-1',
            'name': 'Alice',
            'prefixMatch': 4,
            'suffixMatch': 4,
          },
        ],
        'denylisted': false,
        'historyCovered': true,
        'warnings': [
          {
            'code': 'recipient_lookalike',
            'severity': 'warn',
            'message': 'x',
            'field': 'to',
          },
          {
            'code': 'recipient_first_time',
            'severity': 'info',
            'message': 'y',
            'field': 'to',
          },
        ],
      });
      expect(r.firstTime, isTrue);
      expect(r.isLookalike, isTrue);
      expect(r.lookalikes.single.name, 'Alice');
      expect(r.lookalikes.single.prefixMatch, 4);
      expect(r.warnings.map((w) => w.code), [
        'recipient_lookalike',
        'recipient_first_time',
      ]);
      expect(r.contactName, isNull);
    });

    test('parses a contact', () {
      final r = RecipientCheck.fromJson({
        'address': 'x',
        'chain': 'solana',
        'isContact': true,
        'contact': {'id': 'ct-2', 'name': 'Bob'},
        'sentCount': 3,
        'lastSent': '2026-01-01T00:00:00Z',
      });
      expect(r.isContact, isTrue);
      expect(r.contactName, 'Bob');
      expect(r.sentCount, 3);
      expect(r.lookalikes, isEmpty);
    });
  });

  group('ReverseName', () {
    test('verified and unverified', () {
      final v = ReverseName.fromJson({
        'address': '0xab',
        'chain': 'evm',
        'name': 'a.eth',
        'status': 'verified',
      });
      expect(v.isVerified, isTrue);
      final u = ReverseName.fromJson({
        'address': '0xab',
        'chain': 'evm',
        'name': null,
        'status': 'unverified',
      });
      expect(u.isVerified, isFalse);
      expect(u.name, isNull);
    });
  });

  group('SwapCloseAccount', () {
    test('parses a closed account', () {
      final c = SwapCloseAccount.fromJson({
        'status': 'closed',
        'signature': '5CloseSig',
        'accounts': ['GwcW'],
        'burned': '1',
        'rentRecovered': '2039280',
      });
      expect(c.isClosed, isTrue);
      expect(c.signature, '5CloseSig');
      expect(c.accounts, ['GwcW']);
      expect(c.burned, BigInt.one);
      expect(c.rentRecovered, BigInt.from(2039280));
    });

    test('parses a skip reason', () {
      final c = SwapCloseAccount.fromJson({
        'status': 'skipped',
        'reason': 'hardware wallet',
      });
      expect(c.isClosed, isFalse);
      expect(c.reason, 'hardware wallet');
      expect(c.burned, BigInt.zero);
    });
  });

  group('CuratedToken', () {
    test('only an explicit boolean true marks a token verified', () {
      expect(CuratedToken.fromJson({'verified': true}).verified, isTrue);
      expect(CuratedToken.fromJson({'verified': false}).verified, isFalse);
      expect(CuratedToken.fromJson({'verified': 'true'}).verified, isFalse);
      expect(CuratedToken.fromJson({}).verified, isFalse);
    });
  });

  group('Wallet', () {
    test('fromJson parses wallet', () {
      final w = Wallet.fromJson({
        'Id': 'wlt-abc123',
        'Name': 'My Wallet',
        'Curve': 'secp256k1',
        'Threshold': 1,
        'Gen': 0,
        'Pubkey': 'base64pubkey',
        'Chaincode': 'base64cc',
        'Created': '2024-01-01T00:00:00Z',
        'Modified': '2024-01-01T00:00:00Z',
        'Keys': [
          {
            'Id': 'wkey-1',
            'Wallet': 'wlt-abc123',
            'Type': 'StoreKey',
            'Key': 'pubkey1',
            'Gen': 0,
          },
          {
            'Id': 'wkey-2',
            'Wallet': 'wlt-abc123',
            'Type': 'Password',
            'Key': '',
            'Gen': 0,
          },
        ],
      });
      expect(w.id, 'wlt-abc123');
      expect(w.name, 'My Wallet');
      expect(w.curve, 'secp256k1');
      expect(w.keys, hasLength(2));
      expect(w.keys[0].isStoreKey, true);
      expect(w.keys[1].isPassword, true);
      expect(w.isUnsafe, false);
    });

    test('isUnsafe when all keys are Password', () {
      final w = Wallet.fromJson({
        'Id': 'wlt-abc',
        'Name': 'Unsafe',
        'Curve': 'secp256k1',
        'Threshold': 1,
        'Gen': 0,
        'Pubkey': '',
        'Chaincode': '',
        'Created': '2024-01-01T00:00:00Z',
        'Modified': '2024-01-01T00:00:00Z',
        'Keys': [
          {
            'Id': 'wkey-1',
            'Wallet': 'wlt-abc',
            'Type': 'Password',
            'Key': '',
            'Gen': 0,
          },
          {
            'Id': 'wkey-2',
            'Wallet': 'wlt-abc',
            'Type': 'Password',
            'Key': '',
            'Gen': 0,
          },
          {
            'Id': 'wkey-3',
            'Wallet': 'wlt-abc',
            'Type': 'Password',
            'Key': '',
            'Gen': 0,
          },
        ],
      });
      expect(w.isUnsafe, true);
    });
  });

  group('Account', () {
    test('fromJson parses account', () {
      final a = Account.fromJson({
        'Id': 'acct-xyz',
        'Wallet': 'wlt-abc',
        'Name': 'Main',
        'Index': 0,
        'Type': 'ethereum',
        'Path': 'm/44/60/0/0',
        'Address': '0x1234567890abcdef',
        'URI': 'ethereum:0x1234567890abcdef',
        'Pubkey': 'pubkey',
        'Chaincode': 'cc',
        'Created': '2024-01-01T00:00:00Z',
        'Updated': '2024-01-01T00:00:00Z',
      });
      expect(a.id, 'acct-xyz');
      expect(a.type, 'ethereum');
      expect(a.address, '0x1234567890abcdef');
    });
  });

  group('Network', () {
    test('fromJson parses network', () {
      final n = Network.fromJson({
        'Id': 'net-eth',
        'Type': 'evm',
        'ChainId': '1',
        'Name': 'Ethereum',
        'RPC': 'https://eth.example.com',
        'CurrencySymbol': 'ETH',
        'CurrencyDecimals': 18,
        'BlockExplorer': 'https://etherscan.io',
        'TestNet': false,
        'Priority': 100,
        'Created': '2024-01-01T00:00:00Z',
        'Updated': '2024-01-01T00:00:00Z',
      });
      expect(n.type, NetworkType.evm);
      expect(n.currencySymbol, 'ETH');
      expect(n.testNet, false);
    });

    test('NetworkType.fromString handles unknown', () {
      expect(NetworkType.fromString('evm'), NetworkType.evm);
      expect(NetworkType.fromString('bitcoin'), NetworkType.bitcoin);
      expect(NetworkType.fromString('solana'), NetworkType.solana);
      expect(NetworkType.fromString('tron'), NetworkType.tron);
      expect(NetworkType.fromString('foo'), NetworkType.unknown);
    });

    Network mk(NetworkType t, String chainId, String resolved) => Network(
      id: 'net-x',
      type: t,
      chainId: chainId,
      name: '',
      rpc: '',
      currencySymbol: '',
      currencyDecimals: 18,
      blockExplorer: 'auto',
      resolvedBlockExplorer: resolved,
      testNet: false,
      priority: 0,
      created: DateTime.parse('2024-01-01T00:00:00Z'),
      updated: DateTime.parse('2024-01-01T00:00:00Z'),
    );

    group('addressUrl/transactionUrl', () {
      test('EVM mainnet', () {
        final n = mk(NetworkType.evm, '1', 'https://etherscan.io');
        expect(n.addressUrl('0xabc'), 'https://etherscan.io/address/0xabc');
        expect(n.transactionUrl('0xdead'), 'https://etherscan.io/tx/0xdead');
      });

      test('Solana mainnet (no cluster suffix)', () {
        final n = mk(
          NetworkType.solana,
          'mainnet',
          'https://explorer.solana.com',
        );
        expect(n.addressUrl('Aaa'), 'https://explorer.solana.com/address/Aaa');
        expect(n.transactionUrl('sig'), 'https://explorer.solana.com/tx/sig');
      });

      test('Solana devnet appends ?cluster=devnet', () {
        final n = mk(
          NetworkType.solana,
          'devnet',
          'https://explorer.solana.com',
        );
        expect(
          n.addressUrl('Aaa'),
          'https://explorer.solana.com/address/Aaa?cluster=devnet',
        );
        expect(
          n.transactionUrl('sig'),
          'https://explorer.solana.com/tx/sig?cluster=devnet',
        );
      });

      test('Solana mainnet-beta alias is bare', () {
        final n = mk(
          NetworkType.solana,
          'mainnet-beta',
          'https://explorer.solana.com',
        );
        expect(n.addressUrl('Aaa'), 'https://explorer.solana.com/address/Aaa');
      });

      test('Tron uses tronscan\'s /transaction/ route', () {
        final n = mk(NetworkType.tron, 'mainnet', 'https://tronscan.org/#');
        expect(n.addressUrl('TAbc'), 'https://tronscan.org/#/address/TAbc');
        expect(
          n.transactionUrl('ab12'),
          'https://tronscan.org/#/transaction/ab12',
        );
      });

      test('No resolved explorer returns empty (host hides link)', () {
        final n = mk(NetworkType.bitcoin, 'bitcoin', '');
        expect(n.addressUrl('addr'), '');
        expect(n.transactionUrl('hash'), '');
      });

      test('fromJson reads ResolvedBlockExplorer', () {
        final n = Network.fromJson({
          'Id': 'net-sol',
          'Type': 'solana',
          'ChainId': 'devnet',
          'Name': 'Solana Devnet',
          'RPC': '',
          'CurrencySymbol': 'SOL',
          'CurrencyDecimals': 9,
          'BlockExplorer': 'auto',
          'ResolvedBlockExplorer': 'https://explorer.solana.com',
          'TestNet': true,
          'Priority': 0,
          'Created': '2024-01-01T00:00:00Z',
          'Updated': '2024-01-01T00:00:00Z',
        });
        expect(n.resolvedBlockExplorer, 'https://explorer.solana.com');
        expect(
          n.addressUrl('Aaa'),
          'https://explorer.solana.com/address/Aaa?cluster=devnet',
        );
      });
    });
  });

  group('KeyDescription', () {
    test('factory constructors', () {
      final sk = KeyDescription.storeKey('pub123');
      expect(sk.type, 'StoreKey');
      expect(sk.key, 'pub123');

      final rk = KeyDescription.remoteKey('remote123');
      expect(rk.type, 'RemoteKey');

      final pw = KeyDescription.password('secret');
      expect(pw.type, 'Password');
      expect(pw.key, 'secret');
    });

    test('toJson includes Id when present', () {
      final kd = KeyDescription(type: 'StoreKey', key: 'k', id: 'wkey-1');
      final json = kd.toJson();
      expect(json['Id'], 'wkey-1');
      expect(json['Type'], 'StoreKey');
    });

    test('toJson omits Id when null', () {
      final kd = KeyDescription.password('pass');
      expect(kd.toJson().containsKey('Id'), false);
    });
  });

  group('Contact', () {
    test('fromJson parses contact', () {
      final c = Contact.fromJson({
        'Id': 'ct-1',
        'Name': 'Alice',
        'Address': '0xabc',
        'Type': 'ethereum',
        'Flags': ['erc20'],
        'Memo': 'friend',
        'Created': '2024-01-01T00:00:00Z',
        'Updated': '2024-01-01T00:00:00Z',
      });
      expect(c.name, 'Alice');
      expect(c.flags, ['erc20']);
    });
  });

  group('Events', () {
    test('RequestEvent from JSON', () {
      final e = LibwalletEvent.fromJson({
        'result': 'event',
        'event': 'request',
        'data': {'request_id': 'req-123'},
      });
      expect(e, isA<RequestEvent>());
      expect((e as RequestEvent).requestId, 'req-123');
    });

    test('OnlineStatusEvent from JSON', () {
      final e = LibwalletEvent.fromJson({
        'result': 'event',
        'event': 'online_status',
        'data': {'online': true},
      });
      expect(e, isA<OnlineStatusEvent>());
      expect((e as OnlineStatusEvent).isOnline, true);
    });

    test('JsEvent from JSON', () {
      final e = LibwalletEvent.fromJson({
        'result': 'event',
        'event': 'js:chainChanged',
        'data': {'chainId': '0x89'},
      });
      expect(e, isA<JsEvent>());
      expect((e as JsEvent).jsEventName, 'chainChanged');
    });

    test('UnknownEvent for unrecognized events', () {
      final e = LibwalletEvent.fromJson({
        'result': 'event',
        'event': 'custom_event',
        'data': {},
      });
      expect(e, isA<UnknownEvent>());
    });
  });

  group('MessageSignRequest', () {
    test('SIWE fields and typed-data summary', () {
      final req = PendingRequest.fromJson({
        'Id': 'r1',
        'Type': 'message_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'eth_signTypedData_v4',
          'chain': 'evm',
          'isSiwe': true,
          'siweFields': {'domain': 'dapp.example', 'chainid': '1'},
          'typedDataSummary': {
            'protocol': 'permit2_permit_single',
            'title': 'Permit2: allow X to spend unlimited USDC',
            'spender': '0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD',
            'spenderLabel': 'Uniswap: Universal Router',
            'deadline': '1704069000',
            'deadlineTime': '2024-01-01T00:30:00Z',
            'deadlineField': 'sigDeadline',
            'tokens': [
              {
                'token': '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
                'amount': '1500000',
                'amountFormatted': '1.5',
                'symbol': 'USDC',
                'decimals': 6,
                'unlimited': true,
              }
            ],
          },
          'warnings': [
            {
              'code': 'eip712_unlimited_amount',
              'severity': 'warn',
              'message': 'Grants an unlimited amount of USDC',
              'field': 'amount',
            }
          ],
        },
      });
      expect(req, isA<MessageSignRequest>());
      final m = req as MessageSignRequest;
      expect(m.isSiwe, true);
      expect(m.siweFields['domain'], 'dapp.example');
      final s = m.typedDataSummary!;
      expect(s.protocol, 'permit2_permit_single');
      expect(s.spenderLabel, 'Uniswap: Universal Router');
      expect(s.deadlineTime, '2024-01-01T00:30:00Z');
      expect(s.tokens.single.symbol, 'USDC');
      expect(s.tokens.single.decimals, 6);
      expect(s.tokens.single.amountFormatted, '1.5');
      expect(s.tokens.single.unlimited, true);
      expect(s.offer, isEmpty);
      expect(m.warnings.single.code, 'eip712_unlimited_amount');
    });
  });

  group('Pending request enrichment', () {
    test('EVM approvals preserve decimal wei and both fee caps', () {
      // Rust includes the normalized call in both parts of the prompt.
      final tx = {
        'type': 'evm',
        'from': '0x1111111111111111111111111111111111111111',
        'to': '0x2222222222222222222222222222222222222222',
        'network': 'evm.1',
        'value': '1',
        'maxFeePerGas': '16',
        'maxPriorityFeePerGas': '1',
      };
      final req = PendingRequest.fromJson({
        'Id': 'r1',
        'Type': 'transaction_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Transaction': tx,
        'Value': {
          'chain': 'evm',
          'method': 'eth_sendTransaction',
          'evmTransaction': tx,
        },
      }) as TransactionSignRequest;
      for (final parsed in [req.transaction!, req.evmTransaction!]) {
        expect(parsed.value!.value, BigInt.one);
        expect(parsed.value!.exp, 0);
        expect(parsed.maxFeePerGas, '16');
        expect(parsed.maxPriorityFeePerGas, '1');
      }
      final large = Transaction.fromJson({...tx, 'value': '9007199254740993'});
      expect(large.value!.value, BigInt.parse('9007199254740993'));
      final row = Transaction.fromJson({
        ...tx,
        'value': {'v': '12', 'e': 2},
      });
      expect(row.value!.exp, 2);
    });

    test('transaction_sign: simulation fields and effectsUnavailable', () {
      final ok = PendingRequest.fromJson({
        'Id': 'r1',
        'Type': 'transaction_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'eth_sendTransaction',
          'chain': 'evm',
          'from': '0x1111111111111111111111111111111111111111',
          'networkId': 'evm.1',
          'networkName': 'Ethereum',
          'network': {
            'Id': 'evm.1',
            'Type': 'evm',
            'ChainId': '1',
            'Name': 'Ethereum',
            'CurrencySymbol': 'ETH',
            'CurrencyDecimals': 18,
            'Created': '2026-01-01T00:00:00Z',
            'Updated': '2026-01-01T00:00:00Z',
          },
          'simulated': true,
          'decodedMethod': 'native_transfer',
          'decodedArgs': {'amount': '1'},
          'effects': [
            {'type': 'native_transfer', 'from': '0xaa', 'to': '0xbb', 'amount': '1'}
          ],
          'willRevert': false,
          'feeAmount': '21000000000000',
          'feeDecimals': 18,
          'feeSymbol': 'ETH',
        },
      }) as TransactionSignRequest;
      expect(ok.simulated, true);
      expect(ok.effectsUnavailable, '');
      expect(ok.network!.chainId, '1');
      expect(ok.networkName, 'Ethereum');
      expect(ok.effects.single.isNative, true);
      expect(ok.feeAmount, '21000000000000');

      final none = PendingRequest.fromJson({
        'Id': 'r2',
        'Type': 'transaction_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'eth_sendTransaction',
          'chain': 'evm',
          'effectsUnavailable': 'simulation timed out after 2500 ms',
          'warnings': [
            {'code': 'simulation_unavailable', 'severity': 'warn', 'message': 'x', 'field': ''}
          ],
        },
      }) as TransactionSignRequest;
      expect(none.simulated, false);
      expect(none.effectsUnavailable, contains('timed out'));
      expect(none.effects, isEmpty);
      expect(none.warnings.single.code, 'simulation_unavailable');
      expect(none.evmAccessList, isEmpty);
      expect(none.accessListAddresses, 0);

      final key = '0x${'ab' * 32}';
      final al = PendingRequest.fromJson({
        'Id': 'r5',
        'Type': 'transaction_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'eth_sendTransaction',
          'chain': 'evm',
          'evmTransaction': {
            'type': 'evm',
            'to': '0x2222222222222222222222222222222222222222',
            'accessList': [
              {'address': '0x3333333333333333333333333333333333333333', 'storageKeys': [key, key]},
              {'address': '0x4444444444444444444444444444444444444444', 'storageKeys': []},
            ],
          },
          'accessListAddresses': 2,
          'accessListStorageKeys': 2,
        },
      }) as TransactionSignRequest;
      expect(al.accessListAddresses, 2);
      expect(al.accessListStorageKeys, 2);
      expect(al.evmAccessList.first.storageKeys, [key, key]);
      expect(al.evmAccessList.last.address, '0x4444444444444444444444444444444444444444');

      final tx = UnsignedTransaction(
        type: 'evm',
        to: '0x2222222222222222222222222222222222222222',
        accessList: [EvmAccessListEntry(address: '0x3333333333333333333333333333333333333333', storageKeys: [key])],
      );
      expect(tx.toJson()['accessList'], [
        {'address': '0x3333333333333333333333333333333333333333', 'storageKeys': [key]}
      ]);
      expect(tx.withKeys(const []).toJson()['accessList'], isNotNull);
      expect(const UnsignedTransaction(type: 'evm', to: '0x', accessList: []).toJson().containsKey('accessList'), false);
    });

    test('chain_switch: network objects without timestamps', () {
      final req = PendingRequest.fromJson({
        'Id': 'r3',
        'Type': 'chain_switch',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'wallet_switchEthereumChain',
          'requestedMethod': 'wallet_switchEthereumChain',
          'requestedFamily': 'evm',
          'targetNetworkId': 'evm.100',
          'targetNetwork': {'Id': 'evm.100', 'Type': 'evm', 'ChainId': '100', 'Name': 'Gnosis'},
          'currentNetwork': {'Id': 'net-1', 'Type': 'evm', 'ChainId': '1', 'Name': 'Ethereum'},
          'isNewNetwork': true,
          'candidateAccounts': [],
        },
      }) as ChainSwitchRequest;
      expect(req.targetNetworkId, 'evm.100');
      expect(req.targetNetwork!.chainId, '100');
      expect(req.targetNetwork!.created.millisecondsSinceEpoch, 0);
      expect(req.currentNetwork!.name, 'Ethereum');
      expect(req.isNewNetwork, true);
      expect(req.candidateNetworks, isEmpty);
    });

    test('add_network: registry facts and warnings', () {
      final req = PendingRequest.fromJson({
        'Id': 'r4',
        'Type': 'add_network',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'wallet_addEthereumChain',
          'network': {'Id': 'evm.100', 'Type': 'evm', 'ChainId': '100', 'Name': 'Gnosis', 'CurrencySymbol': 'BNB'},
          'isKnown': true,
          'knownName': 'Gnosis',
          'alreadyExists': false,
          'warnings': [
            {'code': 'network_symbol_mismatch', 'severity': 'warn', 'message': 'x', 'field': 'network.CurrencySymbol'}
          ],
        },
      }) as AddNetworkRequest;
      expect(req.network!.currencySymbol, 'BNB');
      expect(req.isKnown, true);
      expect(req.nameMismatch, false);
      expect(req.warnings.single.code, 'network_symbol_mismatch');
    });

    test('message_sign: structured view and from', () {
      final req = PendingRequest.fromJson({
        'Id': 'r5',
        'Type': 'message_sign',
        'Status': 'pending',
        'Host': 'https://dapp.example',
        'Value': {
          'method': 'eth_signTypedData_v4',
          'chain': 'evm',
          'from': '0x1111111111111111111111111111111111111111',
          'structuredPrimaryType': 'PermitSingle',
          'structuredDomain': {'name': 'Permit2', 'chainId': 1},
          'structuredData': {'primaryType': 'PermitSingle', 'message': {}},
          'verifyingContractLabel': 'Uniswap: Permit2',
        },
      }) as MessageSignRequest;
      expect(req.from, '0x1111111111111111111111111111111111111111');
      expect(req.structuredPrimaryType, 'PermitSingle');
      expect(req.structuredDomain!['name'], 'Permit2');
      expect(req.structuredData!['primaryType'], 'PermitSingle');
      expect(req.verifyingContractLabel, 'Uniswap: Permit2');
    });
  });

  group('AddressValidation', () {
    test('valid, no checksum, invalid', () {
      final ok = AddressValidation.fromJson({
        'valid': true,
        'checksummed': '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
        'warning': null,
      });
      expect(ok.valid, true);
      expect(ok.hasNoChecksum, false);
      final low = AddressValidation.fromJson({
        'valid': true,
        'checksummed': '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
        'warning': {'code': 'recipient_no_checksum', 'severity': 'info', 'message': 'x', 'field': 'to'},
      });
      expect(low.hasNoChecksum, true);
      expect(low.warningCode, 'recipient_no_checksum');
      final bad = AddressValidation.fromJson({
        'valid': false,
        'checksummed': null,
        'warning': null,
        'error': 'bad EIP-55 checksum',
      });
      expect(bad.valid, false);
      expect(bad.checksummed, isNull);
      expect(bad.error, contains('checksum'));
    });
  });

  group('Asset', () {
    Asset assetWithKey(String key) => Asset(
      id: 'a',
      key: key,
      name: '',
      symbol: '',
      amount: Amount.zero(),
      type: 'fungible',
      network: '',
      testNet: false,
      created: DateTime.parse('2024-01-01T00:00:00Z'),
      updated: DateTime.parse('2024-01-01T00:00:00Z'),
    );

    test('fromJson accepts the empty timestamps of computed assets', () {
      // Live (non-persisted) assets — Account:nativeAsset, the native and
      // ERC-20 entries of Asset:list — serialize Created/Updated as "".
      final a = Asset.fromJson({
        'key': 'solana.mainnet.NATIVE',
        'name': 'Solana',
        'symbol': 'SOL',
        'amount': {'v': '1500000000', 'e': 9, 'f': 1.5},
        'type': 'fungible',
        'network': 'solana.mainnet',
        'Created': '',
        'Updated': '',
      });
      expect(a.isNative, isTrue);
      expect(a.symbol, 'SOL');
    });

    test('isNative is true for the .NATIVE suffix', () {
      // The Asset.type field is "fungible" for BOTH native and tokens,
      // so hosts can't branch on it. The .NATIVE suffix on Asset.key
      // is libwallet's canonical native-vs-token signal.
      expect(assetWithKey('evm.1.NATIVE').isNative, isTrue);
      expect(assetWithKey('solana.mainnet.NATIVE').isNative, isTrue);
      expect(assetWithKey('bitcoin.bitcoin.NATIVE').isNative, isTrue);
    });

    test('isNative is false for tokens', () {
      expect(
        assetWithKey(
          'evm.1.0xA0b86991C6218B36c1d19D4A2e9Eb0cE3606eB48',
        ).isNative,
        isFalse,
      );
      expect(
        assetWithKey(
          'solana.mainnet.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        ).isNative,
        isFalse,
      );
      expect(assetWithKey('').isNative, isFalse);
      // "NATIVE" must be the trailing segment — a key that contains
      // it elsewhere is still a token.
      expect(assetWithKey('evm.1.NATIVE-extra').isNative, isFalse);
    });

    test('tokenAddress returns the address for tokens, null for native', () {
      expect(
        assetWithKey(
          'evm.1.0xA0b86991C6218B36c1d19D4A2e9Eb0cE3606eB48',
        ).tokenAddress,
        '0xA0b86991C6218B36c1d19D4A2e9Eb0cE3606eB48',
      );
      expect(
        assetWithKey(
          'solana.mainnet.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        ).tokenAddress,
        'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      );
      expect(assetWithKey('evm.1.NATIVE').tokenAddress, isNull);
      expect(assetWithKey('').tokenAddress, isNull);
      expect(assetWithKey('no-dots').tokenAddress, isNull);
    });
  });

  group('ConnectRequest origin fields', () {
    test('parses classification, warnings and disclosure', () {
      final r = PendingRequest.fromJson({
        'Id': 'req-1',
        'Type': 'connect',
        'Status': 'pending',
        'Host': 'https://xn--80ak6aa92e.com',
        'Value': {
          'method': 'eth_requestAccounts',
          'family': 'evm',
          'origin': 'https://xn--80ak6aa92e.com',
          'originUnicode': 'https://аррӏе.com',
          'originClassification': 'lookalike',
          'originTrusted': false,
          'lookalikeOf': {'origin': 'https://apple.example', 'name': 'Apple'},
          'originWarnings': [
            {'code': 'punycode', 'severity': 'warn', 'message': 'm'},
          ],
          'disclosure': {
            'accountRead': true,
            'requestSignatures': true,
            'requestTransactions': true,
            'text': 'This site will be able to see ...',
          },
        },
      }) as ConnectRequest;
      expect(r.origin, 'https://xn--80ak6aa92e.com');
      expect(r.originUnicode, 'https://аррӏе.com');
      expect(r.originClassification, OriginClassification.lookalike);
      expect(r.originTrusted, isFalse);
      expect(r.knownName, isNull);
      expect(r.lookalikeOf!.name, 'Apple');
      expect(r.originWarnings.single.code, 'punycode');
      expect(r.disclosure!.requestTransactions, isTrue);
    });

    test('defaults for an older core', () {
      final r = PendingRequest.fromJson({
        'Id': 'req-2',
        'Type': 'connect',
        'Host': 'https://dapp.example',
        'Value': {'method': 'eth_requestAccounts'},
      }) as ConnectRequest;
      expect(r.origin, 'https://dapp.example');
      expect(r.originClassification, OriginClassification.unknown);
      expect(r.originWarnings, isEmpty);
      expect(r.disclosure, isNull);
    });

    test('OriginCheck parses a phishing verdict', () {
      final c = OriginCheck.fromJson({
        'origin': 'https://evil.example',
        'originUnicode': 'https://evil.example',
        'host': 'evil.example',
        'hostUnicode': 'evil.example',
        'classification': 'phishing',
        'phishing': {'type': 'blocklist', 'match': 'evil.example'},
        'secureContext': true,
        'allowed': false,
        'warnings': [
          {'code': 'phishing', 'severity': 'block', 'message': 'm'},
        ],
      });
      expect(c.classification, OriginClassification.phishing);
      expect(c.phishingMatch, 'evil.example');
      expect(c.allowed, isFalse);
      expect(c.warnings.single.isBlocking, isTrue);
    });
  });

  group('WcConnectionStatus', () {
    test('parses the wc:connection states', () {
      final r = WcConnectionStatus.fromJson(
          {'state': 'reconnecting', 'attempt': 2, 'delayMs': 1500});
      expect(r.state, WcConnectionState.reconnecting);
      expect(r.attempt, 2);
      expect(r.delay, const Duration(milliseconds: 1500));

      final c = WcConnectionStatus.fromJson({'state': 'connected', 'attempt': 0});
      expect(c.state, WcConnectionState.connected);
      expect(c.delay, isNull);
      expect(WcConnectionStatus.fromJson({'state': 'stopped'}).state,
          WcConnectionState.stopped);
      expect(WcConnectionStatus.fromJson({'state': 'later'}).state,
          WcConnectionState.unknown);
    });
  });
}
