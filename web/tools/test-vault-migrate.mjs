#!/usr/bin/env node
// The web wallet's vault KDF upgrade (web/vault-upgrade.mjs, called by
// app.js on unlock) against the built WASM, with localStorage simulated by a
// Map: an old PBKDF2 vault is re-sealed as Argon2id under the same password,
// the old blob is kept as a backup until the next unlock, and a failure at
// any step leaves a vault that opens. Also times the Argon2id KDF.
//   node web/tools/test-vault-migrate.mjs [pkg dir, default web/pkg]
// Expects the glue already patched by inject-entropy.mjs.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { upgradeVaultBlob } from '../vault-upgrade.mjs';

const pkg = resolve(process.argv[2] || 'web/pkg');
const wasm = await import(pathToFileURL(`${pkg}/libwallet.js`).href);
await wasm.default({ module_or_path: readFileSync(`${pkg}/libwallet_bg.wasm`) });

const M = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const PW = 'correct horse battery staple';
// Written by the PBKDF2-only build (encrypt_blob(M, PW)), byte for byte;
// the same fixture as walletcore's legacy_pbkdf2_vault_still_opens_and_upgrades.
const LEGACY = 'TFcxZkMZzopLjpJ9zRIxet7o0jMPJi9thL1NW1mhqCzUcT1zA49QjlDN9qtfvGRiKEZgSI9S5vxhPGH2MExwAIbbyxqfEI/moHFJWqnz4ewNoslCKJlEHav2qcxDTa+/bwziExMBOfEp3LnV6V8AYGL6E9rSeJ2WuUH2fDyMhWJmndBqT6IlKfcscVZBWBxSE1hmZZLp2Pk=';
const KEY = 'libwallet.vault.v1';
const BACKUP = 'libwallet.vault.v1.backup';

// A Storage over a Map. `fail(n)` makes the n-th next setItem throw (as a
// full quota would); `corrupt(n)` makes it store something else.
function memStorage(init = {}) {
  const map = new Map(Object.entries(init));
  let failAt = 0, corruptAt = 0;
  return {
    map,
    getItem: k => (map.has(k) ? map.get(k) : null),
    setItem(k, v) {
      if (failAt && --failAt === 0) throw new Error('QuotaExceededError');
      if (corruptAt && --corruptAt === 0) v = v.slice(0, -4) + 'AAA=';
      map.set(k, String(v));
    },
    removeItem: k => void map.delete(k),
    fail(n) { failAt = n; },
    corrupt(n) { corruptAt = n; },
  };
}
const quiet = { warn() {}, error() {} };
const unlock = (storage, pw = PW) => {
  // What app.js's tryUnlock does: decrypt what is stored, then upgrade.
  const blob = storage.getItem(KEY);
  const plain = wasm.decrypt_blob(blob, pw);
  return { plain, status: upgradeVaultBlob({ storage, wasm, key: KEY, backupKey: BACKUP, blob, pw, plain, log: quiet }) };
};

// ── Formats ────────────────────────────────────────────────────────────────
assert.equal(wasm.blob_current_version(), 2);
assert.equal(wasm.blob_version(LEGACY), 1);
assert.equal(wasm.decrypt_blob(LEGACY, PW), M, 'an old PBKDF2 vault still opens');
assert.throws(() => wasm.decrypt_blob(LEGACY, PW + '!'), /wrong password/);
assert.throws(() => wasm.blob_version('bm90IGEgdmF1bHQ='), /unrecognised/);

let t = performance.now();
const fresh = wasm.encrypt_blob(M, PW);
const encMs = performance.now() - t;
assert.equal(wasm.blob_version(fresh), 2, 'new vaults are Argon2id');
assert.equal(Buffer.from(fresh, 'base64').subarray(0, 3).toString(), 'LW2');
t = performance.now();
assert.equal(wasm.decrypt_blob(fresh, PW), M);
const decMs = performance.now() - t;
t = performance.now();
assert.throws(() => wasm.decrypt_blob(fresh, 'wrong password'), /wrong password/);
const wrongMs = performance.now() - t;
t = performance.now();
wasm.decrypt_blob(LEGACY, PW);
const pbkdfMs = performance.now() - t;
assert.throws(() => wasm.encrypt_blob(M, '12345678'), /password policy/, 'the policy still applies to new vaults');
assert.equal(wasm.upgrade_blob(fresh, PW), undefined, 'a current vault needs no upgrade');
assert.throws(() => wasm.upgrade_blob(LEGACY, 'nope nope nope'), /wrong password/);

// ── Happy path: upgrade, backup kept, dropped at the next unlock ──────────
{
  const s = memStorage({ [KEY]: LEGACY, 'libwallet.vault.kind.v1': 'mnemonic' });
  t = performance.now();
  const first = unlock(s);
  const upgradeMs = performance.now() - t;
  assert.equal(first.plain, M);
  assert.equal(first.status, 'upgraded');
  assert.equal(wasm.blob_version(s.getItem(KEY)), 2, 'the stored vault is now Argon2id');
  assert.equal(wasm.decrypt_blob(s.getItem(KEY), PW), M, 'and opens with the same password');
  assert.equal(s.getItem(BACKUP), LEGACY, 'the old blob is kept as a backup');
  assert.equal(s.getItem('libwallet.vault.kind.v1'), 'mnemonic', 'other keys untouched');

  const second = unlock(s);
  assert.equal(second.plain, M);
  assert.equal(second.status, 'current');
  assert.equal(s.getItem(BACKUP), null, 'the backup goes at the next successful unlock');
  assert.equal(wasm.blob_version(s.getItem(KEY)), 2);
  assert.equal(unlock(s).status, 'current', 'and stays current');
  console.log(`  one-time upgrade on unlock: ${upgradeMs.toFixed(0)} ms (PBKDF2 unlock + re-seal + verify)`);
}

// A wrong password never reaches the upgrade (decrypt throws first) and
// changes nothing.
{
  const s = memStorage({ [KEY]: LEGACY });
  assert.throws(() => unlock(s, 'wrong password'));
  assert.equal(s.getItem(KEY), LEGACY);
  assert.equal(s.getItem(BACKUP), null);
}

// (A pre-policy weak password upgrading is covered in walletcore's tests.)

// ── Failures: the vault always opens afterwards ────────────────────────────
const opens = s => wasm.decrypt_blob(s.getItem(KEY), PW) === M;

{ // The backup can't be written: nothing changes.
  const s = memStorage({ [KEY]: LEGACY });
  s.fail(1);
  assert.equal(unlock(s).status, 'skipped');
  assert.equal(s.getItem(KEY), LEGACY);
  assert.equal(s.getItem(BACKUP), null);
}
{ // The backup reads back wrong: nothing else is touched.
  const s = memStorage({ [KEY]: LEGACY });
  s.corrupt(1);
  assert.equal(unlock(s).status, 'skipped');
  assert.equal(s.getItem(KEY), LEGACY);
}
{ // The new blob can't be written: the old one stays.
  const s = memStorage({ [KEY]: LEGACY });
  s.fail(2);
  assert.equal(unlock(s).status, 'rolled-back');
  assert.equal(s.getItem(KEY), LEGACY);
  assert.ok(opens(s));
  // A later unlock retries and succeeds.
  assert.equal(unlock(s).status, 'upgraded');
  assert.ok(opens(s));
}
{ // The new blob is stored corrupted: it doesn't verify, the old one goes back.
  const s = memStorage({ [KEY]: LEGACY });
  s.corrupt(2);
  assert.equal(unlock(s).status, 'rolled-back');
  assert.equal(s.getItem(KEY), LEGACY);
  assert.equal(s.getItem(BACKUP), LEGACY);
  assert.ok(opens(s));
}
{ // Even the rollback fails: the old blob is still under the backup key.
  const s = memStorage({ [KEY]: LEGACY });
  s.corrupt(2);
  const status = (() => { const blob = s.getItem(KEY); const plain = wasm.decrypt_blob(blob, PW);
    const real = s.setItem; let n = 0;
    s.setItem = (k, v) => { if (++n === 3) throw new Error('QuotaExceededError'); return real(k, v); };
    return upgradeVaultBlob({ storage: s, wasm, key: KEY, backupKey: BACKUP, blob, pw: PW, plain, log: quiet }); })();
  assert.equal(status, 'restore-failed');
  assert.equal(s.getItem(BACKUP), LEGACY, 'the old vault survives under the backup key');
  assert.equal(wasm.decrypt_blob(s.getItem(BACKUP), PW), M);
}
{ // The stored vault changed between the read and the upgrade (another tab):
  // nothing is written.
  const s = memStorage({ [KEY]: LEGACY });
  const plain = wasm.decrypt_blob(LEGACY, PW);
  s.map.set(KEY, fresh);
  assert.equal(upgradeVaultBlob({ storage: s, wasm, key: KEY, backupKey: BACKUP, blob: LEGACY, pw: PW, plain, log: quiet }), 'skipped');
  assert.equal(s.getItem(KEY), fresh);
  assert.equal(s.getItem(BACKUP), null);
}
{ // A current vault that isn't the stored one doesn't drop the backup.
  const s = memStorage({ [KEY]: LEGACY, [BACKUP]: LEGACY });
  assert.equal(upgradeVaultBlob({ storage: s, wasm, key: KEY, backupKey: BACKUP, blob: fresh, pw: PW, plain: M, log: quiet }), 'current');
  assert.equal(s.getItem(BACKUP), LEGACY);
}
{ // A key-vault document (JSON instead of a phrase) in a new vault.
  const doc = JSON.stringify({ v: 1, kind: 'privkey', curve: 'secp256k1', key: '11'.repeat(32) });
  const s = memStorage();
  s.setItem(KEY, wasm.encrypt_blob(doc, PW));
  assert.equal(unlock(s).plain, doc);
  assert.equal(unlock(s).status, 'current');
}

// ── Timing ─────────────────────────────────────────────────────────────────
console.log(`  Argon2id 64 MiB t=3 in wasm: encrypt ${encMs.toFixed(0)} ms, decrypt ${decMs.toFixed(0)} ms, wrong password ${wrongMs.toFixed(0)} ms (PBKDF2 v1 decrypt: ${pbkdfMs.toFixed(0)} ms)`);
// A browser tab should finish an unlock in a few seconds even on a slow
// machine; this machine is not slow, so a large margin still flags a
// regression (e.g. a debug build or the wrong parameters).
assert.ok(decMs < 5000, `Argon2id unlock took ${decMs} ms`);
assert.ok(decMs > pbkdfMs / 4, 'Argon2id is not trivially cheap (parameters really applied)');

console.log('vault migration (PBKDF2 → Argon2id): ok');
