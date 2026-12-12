#!/usr/bin/env node
// Runs the KeyTool request API (memory-only keys, docs/keytool.md) in the
// built WASM module: open a session, import a mnemonic, a WIF, a Solana
// keypair and a keystore, list their addresses (BIP-84/86 known answers),
// look keys up by address, export and re-import, sign and verify messages
// (EVM personal_sign, Bitcoin signed message, BIP-322, Solana), then close
// and check the session is gone.
//   node web/tools/test-keytool.mjs [pkg dir, default web/pkg]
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
const kt = (action, params = {}) => request(`KeyTool:${action}`, 'POST', params);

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

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const KEY = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d';
const WIF_C = 'KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617';

const { Session } = await kt('open');

await test('session ids are 256-bit hex', async () => {
  assert.match(Session, /^[0-9a-f]{64}$/);
});

await test('mnemonic standard paths: BIP-84 / BIP-86 / EVM / Solana known answers', async () => {
  const r = await kt('import', { Session, Type: 'mnemonic', Mnemonic: ABANDON });
  assert.equal(r.Keys.length, 7);
  const by = path => r.Keys.find(k => k.Source.Path === path);
  assert.equal(by("m/84'/0'/0'/0/0").Addresses['bitcoin:p2wpkh'], 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  assert.equal(by("m/86'/0'/0'/0/0").Addresses['bitcoin:p2tr'], 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
  assert.equal(by("m/44'/60'/0'/0/0").Addresses.evm, '0x9858EfFD232B4033E47d90003D41EC34EcaEda94');
  assert.equal(by("m/44'/501'/0'/0'").Addresses.solana, 'HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk');
  const found = await kt('lookup', { Session, Address: 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr' });
  assert.equal(found.Key, by("m/86'/0'/0'/0/0").Id);
  assert.equal(found.Kind, 'p2tr');
  const all = await kt('addresses', { Session, Key: by("m/84'/0'/0'/0/0").Id });
  const tb = all.Keys[0].Addresses.find(a => a.Chain === 'bitcoin-testnet' && a.Kind === 'p2wpkh');
  assert.match(tb.Address, /^tb1q/);
  assert.match(tb.Script, /^0014[0-9a-f]{40}$/);
});

await test('an ambiguous hex key is not imported until its curve is chosen', async () => {
  const r = await kt('import', { Session, Key: KEY });
  assert.equal(r.Ambiguous, true);
  assert.equal(r.Keys.length, 0);
  assert.ok(r.Candidates.length > 1);
  const k = await kt('import', { Session, Key: KEY, Curve: 'secp256k1', Label: 'hex key' });
  assert.equal(k.Keys[0].Label, 'hex key');
  // The same key as a WIF is the same held key.
  const w = await kt('import', { Session, Key: WIF_C });
  assert.deepEqual(w.Existing, [k.Keys[0].Id]);
});

await test('export: WIF, keystore (decrypts on re-import), Solana keypair', async () => {
  const id = (await kt('import', { Session, Key: WIF_C })).Keys[0].Id;
  assert.equal((await kt('export', { Session, Key: id, Format: 'wif' })).Key, WIF_C);
  assert.equal((await kt('export', { Session, Key: id, Format: 'hex' })).Key, KEY);
  const ks = (await kt('export', { Session, Key: id, Format: 'keystore', Password: 'pw', ScryptN: 4096 })).Key;
  assert.equal(JSON.parse(ks).version, 3);
  const { Session: other } = await kt('open');
  const back = await kt('import', { Session: other, Key: ks, Password: 'pw' });
  const orig = (await kt('list', { Session })).Keys.find(k => k.Id === id);
  assert.equal(back.Keys[0].PublicKey, orig.PublicKey);
  const sol = (await kt('generate', { Session, Curve: 'ed25519' })).Key;
  const kp = (await kt('export', { Session, Key: sol.Id, Format: 'solana' })).Key;
  assert.equal((await kt('import', { Session: other, Key: kp })).Keys[0].Addresses.solana, sol.Addresses.solana);
  assert.equal((await kt('close', { Session: other })).Closed, true);
});

await test('messages: EVM known vector, Bitcoin, BIP-322 taproot, Solana', async () => {
  const evmKey = (await kt('import', { Session, Key: '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318', Curve: 'secp256k1' })).Keys[0];
  const e = await kt('signMessage', { Session, Key: evmKey.Id, Scheme: 'evm', Message: 'Some data' });
  assert.equal(e.Signature, '0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c');
  assert.equal((await kt('verifyMessage', { Scheme: 'evm', Message: 'Some data', Signature: e.Signature, Address: e.Address })).Valid, true);

  const b = await kt('signMessage', { Session, Address: '1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK', Scheme: 'bitcoin', Message: 'hello' });
  assert.equal((await kt('verifyMessage', { Scheme: 'bitcoin', Message: 'hello', Signature: b.Signature, Address: b.Address })).Valid, true);
  assert.equal((await kt('verifyMessage', { Scheme: 'bitcoin', Message: 'hellO', Signature: b.Signature, Address: b.Address })).Valid, false);

  const tr = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
  const t = await kt('signMessage', { Session, Address: tr, Scheme: 'bip322', Message: 'Hello World' });
  assert.equal((await kt('verifyMessage', { Scheme: 'bip322', Message: 'Hello World', Signature: t.Signature, Address: tr })).Valid, true);
  // BIP-322's own P2WPKH vector.
  assert.equal((await kt('verifyMessage', {
    Scheme: 'bip322', Message: 'Hello World', Address: 'bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l',
    Signature: 'AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=',
  })).Valid, true);

  const sol = 'HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk';
  const s = await kt('signMessage', { Session, Address: sol, Scheme: 'solana', Message: 'gm' });
  assert.equal((await kt('verifyMessage', { Scheme: 'solana', Message: 'gm', Signature: s.Signature, Address: sol })).Valid, true);
});

await test('remove and close forget keys; errors carry no key material', async () => {
  const g = (await kt('generate', { Session, Curve: 'secp256k1' })).Key;
  assert.equal((await kt('remove', { Session, Key: g.Id })).Removed, true);
  await assert.rejects(kt('export', { Session, Key: g.Id, Format: 'hex' }), /no key/);
  await assert.rejects(kt('import', { Session, Key: 'not-a-secret-zz' }), err => !err.message.includes('not-a-secret'));
  assert.equal((await kt('close', { Session })).Closed, true);
  await assert.rejects(kt('list', { Session }), /not found/);
});

const failed = results.filter(ok => !ok).length;
console.log(failed ? `\n${failed} of ${results.length} failed` : `\nkeytool: all ${results.length} passed`);
process.exit(failed ? 1 : 0);
