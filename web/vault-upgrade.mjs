// Vault KDF upgrade for the browser wallet (web/app.js), kept in its own
// module so web/tools/test-vault-migrate.mjs runs exactly this code against
// the built WASM.
//
// A vault blob carries its format version (walletcore: 1 = PBKDF2-SHA256
// 210k, 2 = Argon2id 64 MiB t=3). After a successful unlock of an older blob,
// upgradeVaultBlob re-seals it with the current KDF under the same password
// and swaps it in, without ever leaving storage without a blob that opens:
//
//   1. the old blob is written to `backupKey` and read back (abort if not
//      identical: nothing else has been touched);
//   2. the new blob is written to `key`, read back, decrypted with the same
//      password, and the plaintext compared with the one that just unlocked;
//   3. on any mismatch or storage error the old blob is written back to
//      `key` (it is also still under `backupKey`).
//
// The backup is removed only by a later call that finds `key` already
// current, i.e. the next successful unlock of the upgraded vault.
//
// `storage` is a Storage (getItem/setItem/removeItem); `wasm` the libwallet
// module (blob_version, blob_current_version, upgrade_blob, decrypt_blob).
// Returns what happened: 'current' (nothing to do; a leftover backup was
// dropped), 'upgraded', 'skipped' (unknown format, upgrade failed or no
// backup could be kept: nothing changed), 'rolled-back' (the new blob didn't
// verify; the old one is back), or 'restore-failed' (the old blob could not
// be written back to `key`; it is still under `backupKey`). Never throws.

export function upgradeVaultBlob({ storage, wasm, key, backupKey, blob, pw, plain, log = console }) {
  try {
    if (wasm.blob_version(blob) >= wasm.blob_current_version()) {
      // A current vault just opened: the pre-upgrade copy has served its turn.
      // Only drop it when the blob that opened is the one stored.
      if (storage.getItem(backupKey) != null && storage.getItem(key) === blob) storage.removeItem(backupKey);
      return 'current';
    }
  } catch (err) {
    log.warn('vault: unknown format, not upgraded:', err?.message || err);
    return 'skipped';
  }

  let next;
  try { next = wasm.upgrade_blob(blob, pw); }
  catch (err) { log.warn('vault: upgrade failed, keeping the old format:', err?.message || err); return 'skipped'; }
  if (!next) return 'current';

  try {
    if (storage.getItem(key) !== blob) throw new Error('the stored vault changed since it was read');
    storage.setItem(backupKey, blob);
    if (storage.getItem(backupKey) !== blob) throw new Error('backup did not read back');
  } catch (err) {
    log.warn('vault: could not keep a backup, not upgraded:', err?.message || err);
    return 'skipped';
  }

  let ok = false;
  try {
    storage.setItem(key, next);
    const back = storage.getItem(key);
    ok = back === next && wasm.blob_version(back) === wasm.blob_current_version() && wasm.decrypt_blob(back, pw) === plain;
  } catch (err) {
    log.warn('vault: upgraded blob failed to store or verify:', err?.message || err);
  }
  if (ok) return 'upgraded';

  try {
    storage.setItem(key, blob);
    if (storage.getItem(key) !== blob) throw new Error('old vault did not read back');
    log.warn('vault: upgrade rolled back, still on the old format');
    return 'rolled-back';
  } catch (err) {
    log.error(`vault: could not restore the old vault; it is kept under localStorage "${backupKey}":`, err?.message || err);
    return 'restore-failed';
  }
}
