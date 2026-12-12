#!/usr/bin/env node
// Runs the web wallet's private-key setup in the built WASM module, the way
// web/app.js does it: Wallet:inspectPrivateKey to detect the key and show its
// addresses, inspect again with ReturnKey for the canonical key the vault
// stores, then (at every unlock) Wallet:importPrivateKey of that canonical key
// sealed with an in-memory password, and the index-0 accounts of its curve
// (Ethereum and Bitcoin for secp256k1, Solana for ed25519).
// Covers hex, WIF (compressed, uncompressed, Electrum-prefixed), base64, a
// Solana keypair (base58 and id.json) and an Ethereum keystore, and the
// single-key Bitcoin account: its own addresses, and a prepared send
// spending a P2PKH and a P2WPKH coin of the key, change back to the key.
//   node web/tools/test-privkey-import.mjs [pkg dir, default web/pkg]
// Expects the glue already patched by inject-entropy.mjs.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openSession } from '../examples/solana-sign.mjs';

const pkg = resolve(process.argv[2] || 'web/pkg');
const wasm = await import(pathToFileURL(`${pkg}/libwallet.js`).href);
await wasm.default({ module_or_path: readFileSync(`${pkg}/libwallet_bg.wasm`) });
const request = openSession(wasm);

const results = [];
async function test(name, run) {
  try {
    await run();
    results.push(true);
    console.log(`ok    ${name}`);
  } catch (err) {
    results.push(false);
    console.log(`FAIL  ${name}\n      ${err.stack || err.message}`);
  }
}

const SEAL = 'session-seal-password';

// What app.js does from the import screen to the dashboard. `choose` picks the
// reading among the inspect candidates (the UI's curve / form / encoding).
async function setUp(input, { password, choose } = {}) {
  const info = await request('Wallet:inspectPrivateKey', 'POST', { PrivateKey: input, ...(password ? { Password: password } : {}) });
  assert.ok(!info.Key, 'detection never returns the key');
  const cand = choose ? info.Candidates.find(choose) : info.Candidates[0];
  assert.ok(cand, 'a candidate was chosen');
  const r = await request('Wallet:inspectPrivateKey', 'POST', {
    PrivateKey: input, Curve: cand.Curve, Encoding: cand.Encoding,
    ...(cand.Curve === 'ed25519' ? { Format: cand.KeyType } : {}),
    ...(password ? { Password: password } : {}),
    ReturnKey: true,
  });
  const doc = {
    v: 1, kind: 'privkey', curve: r.Curve, key: r.Key, format: r.KeyType, source: r.Format,
    ...(r.Curve === 'secp256k1' && ['p2wpkh', 'p2pkh', 'p2wpkh-p2sh'].includes(r.ScriptType) ? { script: r.ScriptType } : {}),
  };
  // The vault round trip: encrypted, decrypted, recognised as a key document.
  const blob = wasm.encrypt_blob(JSON.stringify(doc), 'vault password');
  const plain = wasm.decrypt_blob(blob, 'vault password');
  assert.ok(plain.startsWith('{'));
  const back = JSON.parse(plain);
  assert.match(back.key, /^[0-9a-f]{64}$/);
  // Unlock: import the canonical key, create the curve's account.
  const w = await request('Wallet:importPrivateKey', 'POST', {
    Name: 'walletcore', Curve: back.curve, PrivateKey: back.key, Encoding: 'hex',
    ...(back.curve === 'ed25519' ? { Format: back.format } : {}),
    Keys: [{ Type: 'Password', Key: SEAL }],
  });
  const keys = [{ Type: 'Password', Id: w.Keys[0].Id, Key: SEAL }];
  const type = back.curve === 'ed25519' ? 'solana' : 'ethereum';
  const acct = await request('Account', 'POST', { Name: '', Wallet: w.Id, Type: type, Index: 0, Keys: keys });
  const btc = back.curve === 'secp256k1'
    ? await request('Account', 'POST', { Name: '', Wallet: w.Id, Type: 'bitcoin', Index: 0, Keys: keys, ...(back.script ? { Script: back.script } : {}) })
    : null;
  return { info, cand, doc: back, wallet: w, keys, acct, btc };
}

const KEY = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d';
const WIF_C = 'KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617';
const WIF_U = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ';
const hexToBytes = h => Uint8Array.from(h.match(/../g), b => parseInt(b, 16));

let evmOfKey;

await test('hex: ambiguous, secp256k1 by default, EVM address matches inspect', async () => {
  const { info, cand, doc, acct, keys } = await setUp(`0x${KEY}`);
  assert.equal(info.Format, 'hex');
  assert.equal(info.Ambiguous, true);
  assert.deepEqual(info.Curves, ['secp256k1', 'ed25519']);
  assert.equal(cand.Curve, 'secp256k1');
  assert.equal(doc.key, KEY);
  assert.equal(acct.Address, info.Addresses.EVM);
  assert.equal(info.Addresses.BitcoinP2PKH, '1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK');
  evmOfKey = acct.Address;
  // The sealed key signs (the send path's unlock is the same Keys).
  const sig = await request('Account:signMessage', 'POST', { Id: acct.Id, Message: btoa('hi'), Keys: keys });
  assert.match(sig.signature, /^0x[0-9a-f]{130}$/i);
});

await test('hex chosen as Solana: seed by default, scalar on request', async () => {
  const seed = await setUp(KEY, { choose: c => c.Curve === 'ed25519' && c.KeyType === 'seed' });
  assert.equal(seed.doc.format, 'seed');
  assert.equal(seed.acct.Address, seed.cand.Addresses.Solana);
  const scalar = await setUp(KEY, { choose: c => c.Curve === 'ed25519' && c.KeyType === 'scalar' });
  assert.equal(scalar.doc.format, 'scalar');
  assert.equal(scalar.acct.Address, scalar.cand.Addresses.Solana);
  assert.notEqual(seed.acct.Address, scalar.acct.Address);
});

await test('WIF compressed, Electrum-prefixed and base64: same key, same EVM address', async () => {
  for (const input of [WIF_C, `p2wpkh:${WIF_C}`, btoa(String.fromCharCode(...hexToBytes(KEY)))]) {
    const { info, doc, acct } = await setUp(input);
    assert.equal(doc.key, KEY, input);
    assert.equal(acct.Address, evmOfKey, input);
    if (input.startsWith('p2wpkh:')) assert.equal(info.ScriptType, 'p2wpkh');
  }
});

await test('WIF uncompressed: flagged, uncompressed BTC address reported, EVM unaffected', async () => {
  const { info, acct } = await setUp(WIF_U);
  assert.equal(info.Format, 'wif');
  assert.equal(info.Compressed, false);
  assert.equal(info.Ambiguous, false);
  assert.equal(info.Addresses.BitcoinP2PKHUncompressed, '1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S');
  assert.equal(acct.Address, evmOfKey);
});

await test('Solana keypair (base58 and id.json): not ambiguous, address from the keypair', async () => {
  // Make a keypair with the wallet itself: import a seed, export it.
  const seedHex = '07'.repeat(32);
  const { wallet, keys, acct } = await setUp(seedHex, { choose: c => c.Curve === 'ed25519' && c.KeyType === 'seed' });
  const exp = await request('Wallet:exportSecret', 'POST', { Id: wallet.Id, Keys: keys });
  assert.equal(exp.format, 'keypair');
  for (const input of [exp.privateKey]) {
    const r = await setUp(input);
    assert.equal(r.info.Format, 'solana-keypair');
    assert.equal(r.info.Ambiguous, false);
    assert.equal(r.acct.Address, acct.Address);
    assert.equal(r.doc.key, seedHex);
  }
  // id.json: the same 64 bytes as a JSON array.
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = 0n;
  for (const ch of exp.privateKey) n = n * 58n + BigInt(alphabet.indexOf(ch));
  const bytes = [];
  for (let i = 0; i < 64; i++) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  const r = await setUp(JSON.stringify(bytes));
  assert.equal(r.acct.Address, acct.Address);
  // A tampered keypair is refused.
  bytes[63] ^= 1;
  await assert.rejects(request('Wallet:inspectPrivateKey', 'POST', { PrivateKey: JSON.stringify(bytes) }), /does not match/);
});

// Web3 Secret Storage Definition test vector (pbkdf2), with its address.
const KEYSTORE = JSON.stringify({
  address: '008aeeda4d805471df9b2a5b0f38a0c3bcba786b',
  crypto: {
    cipher: 'aes-128-ctr', cipherparams: { iv: '6087dab2f9fdbbfaddc31a909735c1e6' },
    ciphertext: '5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46',
    kdf: 'pbkdf2',
    kdfparams: { c: 262144, dklen: 32, prf: 'hmac-sha256', salt: 'ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd' },
    mac: '517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2',
  },
  id: '3198bc9c-6672-5ab3-d995-4942343ae5b6', version: 3,
});

await test('keystore: needs its password, wrong one refused, vault stores the decrypted key', async () => {
  const pending = await request('Wallet:inspectPrivateKey', 'POST', { PrivateKey: KEYSTORE });
  assert.equal(pending.NeedsPassword, true);
  assert.equal(pending.ClaimedAddress, '0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b');
  await assert.rejects(request('Wallet:inspectPrivateKey', 'POST', { PrivateKey: KEYSTORE, Password: 'nope' }), /wrong password/);
  const { info, doc, acct } = await setUp(KEYSTORE, { password: 'testpassword' });
  assert.equal(info.Format, 'keystore');
  assert.equal(doc.source, 'keystore');
  assert.equal(doc.key, '7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d');
  assert.equal(acct.Address.toLowerCase(), '0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b');
});

await test('garbage and out-of-range keys are refused', async () => {
  for (const bad of ['', 'hello', '0x1234', '00'.repeat(32).replace(/^/, 'p2wpkh:')]) {
    await assert.rejects(request('Wallet:inspectPrivateKey', 'POST', { PrivateKey: bad }));
  }
  await assert.rejects(request('Wallet:importPrivateKey', 'POST', {
    Curve: 'secp256k1', PrivateKey: '00'.repeat(32), Keys: [{ Type: 'Password', Key: SEAL }],
  }), /range/);
});

// --- The single-key Bitcoin account ---------------------------------------

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58decode(str) {
  let n = 0n;
  for (const ch of str) n = n * 58n + BigInt(B58.indexOf(ch));
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const ch of str) { if (ch !== '1') break; out.unshift(0); }
  return Uint8Array.from(out);
}
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const sha256d = b => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
const le = (n, bytes) => toHex(Uint8Array.from({ length: bytes }, (_, i) => Number((BigInt(n) >> BigInt(8 * i)) & 0xffn)));

await test('Bitcoin: the key\'s own account, P2WPKH shown unless the WIF says otherwise', async () => {
  const { info, btc } = await setUp(`0x${KEY}`);
  assert.equal(btc.Address, info.Addresses.BitcoinP2WPKH);
  assert.equal(btc.Chaincode, '', 'a single key: no chain code, no HD');
  const formats = (await request('Account:addressFormats', 'POST', { Id: btc.Id, Network: 'bitcoin.bitcoin' })).formats;
  assert.deepEqual(formats.map(f => [f.kind, f.address, f.path, f.default]), [
    ['p2wpkh', info.Addresses.BitcoinP2WPKH, 'm', true],
    ['p2sh:p2wpkh', info.Addresses.BitcoinP2SHP2WPKH, 'm', false],
    ['p2pkh', info.Addresses.BitcoinP2PKH, 'm', false],
  ]);
  const legacy = await setUp(`p2pkh:${WIF_C}`);
  assert.equal(legacy.doc.script, 'p2pkh');
  assert.equal(legacy.btc.Address, '1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK');
  const wrapped = await setUp(`p2wpkh-p2sh:${WIF_C}`);
  assert.equal(wrapped.btc.Address, wrapped.info.Addresses.BitcoinP2SHP2WPKH);
  // An uncompressed WIF: the account is the compressed key's, as signed.
  const unc = await setUp(WIF_U);
  assert.equal(unc.btc.Address, info.Addresses.BitcoinP2WPKH);
});

await test('Bitcoin: a P2PKH and a P2WPKH coin of the key spent in one prepared send, change back to the key', async () => {
  const { info, btc, keys } = await setUp(`0x${KEY}`);
  const h160 = toHex(b58decode(info.Addresses.BitcoinP2PKH).slice(1, 21));
  // The P2PKH coin's previous transaction (its amount is checked against it).
  const prevHex = '01000000' + '01' + '99'.repeat(32) + '00000000' + '0151' + 'ffffffff'
    + '01' + le(70000, 8) + '19' + `76a914${h160}88ac` + '00000000';
  const prevId = toHex(sha256d(Buffer.from(prevHex, 'hex')).reverse());
  const UTXOs = [
    { txo: `${prevId}:0`, amount_sats: 70000, script: 'p2pkh', height: 3 },
    { txo: `${'22'.repeat(32)}:1`, amount_sats: 50000, height: 4 }, // the primary kind
  ];
  const to = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
  const plan = await request('Account:prepareTransaction', 'POST', {
    Id: btc.Id, Transaction: { ChainId: 'bitcoin', To: to, Amount: 100000, FeeRate: 2, UTXOs, PrevTxs: { [prevId]: prevHex } },
  });
  const tx = plan.Transaction;
  assert.deepEqual(tx.UTXOs.map(u => [u.script, u.path, u.address]), [
    ['p2pkh', 'm', info.Addresses.BitcoinP2PKH],
    ['p2wpkh', 'm', info.Addresses.BitcoinP2WPKH],
  ]);
  const fee = (11 + 2 * 31 + 148 + 68) * 2;
  assert.deepEqual([plan.Amount, plan.Fee, plan.Change, plan.Total], [100000, fee, 120000 - 100000 - fee, 120000]);
  assert.deepEqual([tx.Outputs[1].address, tx.Outputs[1].path], [btc.Address, 'm']);
  assert.equal(tx.PrevTxs[prevId], prevHex);

  const signed = await request('Account:signTransaction', 'POST', { Id: btc.Id, Keys: keys, Transaction: tx });
  const raw = signed.raw.slice(2);
  assert.match(raw, /^0200000000010/, 'a segwit transaction');
  assert.ok(raw.includes(toHex(Buffer.from(prevId, 'hex').reverse())) && raw.includes('22'.repeat(32)), 'both coins spent');
  assert.ok(raw.includes(le(120000 - 100000 - fee, 8) + '16' + `0014${h160}`), 'change to the key\'s P2WPKH');
  // Without the proof, or with another amount, the P2PKH coin is not signed.
  const { PrevTxs, ...bare } = tx;
  await assert.rejects(request('Account:signTransaction', 'POST', { Id: btc.Id, Keys: keys, Transaction: bare }), /previous transaction/);
  // An HD path is not this account's.
  await assert.rejects(request('Account:prepareTransaction', 'POST', {
    Id: btc.Id, Transaction: { ChainId: 'bitcoin', To: to, Amount: 1000, FeeRate: 2, UTXOs: [{ ...UTXOs[1], path: 'm/0/0' }] },
  }), /single key/);
});

const failed = results.filter(ok => !ok).length;
console.log(failed ? `\n${failed} of ${results.length} failed` : `\nprivate-key import: all ${results.length} passed`);
process.exit(failed ? 1 : 0);
