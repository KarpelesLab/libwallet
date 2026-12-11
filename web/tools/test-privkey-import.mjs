#!/usr/bin/env node
// Runs the web wallet's private-key setup in the built WASM module, the way
// web/app.js does it: Wallet:inspectPrivateKey to detect the key and show its
// addresses, inspect again with ReturnKey for the canonical key the vault
// stores, then (at every unlock) Wallet:importPrivateKey of that canonical key
// sealed with an in-memory password, and the index-0 account of its curve.
// Covers hex, WIF (compressed, uncompressed, Electrum-prefixed), base64, a
// Solana keypair (base58 and id.json) and an Ethereum keystore.
//   node web/tools/test-privkey-import.mjs [pkg dir, default web/pkg]
// Expects the glue already patched by inject-entropy.mjs.

import assert from 'node:assert/strict';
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
  const doc = { v: 1, kind: 'privkey', curve: r.Curve, key: r.Key, format: r.KeyType, source: r.Format };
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
  return { info, cand, doc: back, wallet: w, keys, acct };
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

const failed = results.filter(ok => !ok).length;
console.log(failed ? `\n${failed} of ${results.length} failed` : `\nprivate-key import: all ${results.length} passed`);
process.exit(failed ? 1 : 0);
