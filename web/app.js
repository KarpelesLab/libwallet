// ============================================================================
// libwallet — client-side wallet logic
//
// State machine of screens:
//   loading → (wasm-error) | onboarding | unlock → dashboard
//
// The signing/derivation core is a Rust→WASM module produced separately by CI
// (`wasm-pack build --target web`) and served from ./pkg/libwallet.js. We load
// it via dynamic import so a 404 during local preview yields a friendly screen
// instead of a hard module-load failure. No part of the crypto is stubbed here.
//
// Security invariants:
//   - The plaintext mnemonic lives only in the `session.mnemonic` variable and,
//     while the unlock screen previews a passphrase, in `peek.vaultMnemonic`
//     (dropped the moment the wallet unlocks, after a minute unused, when the
//     page is hidden or blurred, or the password is edited). Neither touches
//     localStorage.
//   - The password is never stored; it is used transiently for encrypt/decrypt.
//   - localStorage holds only the encrypted vault blob and non-secret settings.
//   - The BIP-39 passphrase is NOT in the vault, encrypted or otherwise: it is
//     a second factor, typed at each unlock, so a stolen vault + password still
//     doesn't reconstruct the seed. It lives in `session.passphrase` only.
//   - A wallet set up from a private key stores, encrypted the same way, a
//     small JSON document instead of a phrase ({"v":1,"kind":"privkey",...},
//     the key in canonical hex — a keystore's DECRYPTED key, so its password
//     is never needed again). Plaintext starting with '{' is such a document;
//     anything else is a mnemonic, so existing vaults read as before. While
//     unlocked the key lives only inside libwallet's in-memory wallet, sealed
//     with `session.wcKey`; `session.privkey` holds non-secret facts about it.
// ============================================================================

import { upgradeVaultBlob } from './vault-upgrade.mjs';

// ---- Configuration (easy to change) ---------------------------------------

const STORAGE = {
  vault:    'libwallet.vault.v1',   // encrypted mnemonic or key document (base64 from encrypt_blob; the blob carries its own format version)
  vaultBackup: 'libwallet.vault.v1.backup', // the pre-upgrade blob after a KDF upgrade, until the next unlock (see upgradeVault)
  vaultKind: 'libwallet.vault.kind.v1', // non-secret: 'privkey' for a key vault, else a phrase
  settings: 'libwallet.settings.v1' // non-secret: { autoLockMinutes }
};

// Physical-access protections (WSC 3.x / WSR PHYS): auto-lock, wrong-password
// backoff, clipboard clearing. Everything here is kept in memory only.
const AUTOLOCK_DEFAULT_MIN = 5;
const AUTOLOCK_CHOICES = [1, 2, 5, 10, 15];   // WSC 3.4: 15 minutes at most
const UNLOCK_FREE_ATTEMPTS = 3;               // wrong passwords before the backoff starts
const UNLOCK_BASE_DELAY_MS = 1000;            // then 1 s, 2 s, 4 s … doubling
const UNLOCK_MAX_DELAY_MS = 5 * 60 * 1000;    // up to 5 minutes
const CLIPBOARD_CLEAR_MS = 60 * 1000;         // a copied phrase / key is wiped after this

// The dashboard's mainnets. RPC endpoints and explorer bases come from
// libwallet's Network model (loadChainMeta → chainExplorers).
const NETWORK  = { evm: 'evm.1', bitcoin: 'bitcoin.bitcoin', solana: 'solana.mainnet' };
const DECIMALS = { evm: 18, bitcoin: 8, solana: 9 };
const SYMBOL   = { evm: 'ETH', bitcoin: 'BTC', solana: 'SOL' };

const CHAIN_META = {
  evm:     { name: 'Ethereum',    tag: 'EVM · secp256k1', badge: 'Ξ' },
  bitcoin: { name: 'Bitcoin',     tag: 'BTC · secp256k1', badge: '₿' },
  solana:  { name: 'Solana',      tag: 'SOL · ed25519',   badge: '◎' }
};

// ---- In-memory session (cleared on lock / reload) -------------------------

const session = {
  mnemonic:  null,   // string, only while unlocked (walletcore path)
  passphrase: null,  // BIP-39 passphrase for this session; never persisted
  mpc:       false,  // true when the dashboard is backed by the MPC committee
  hw:        null,   // { device } when the dashboard is backed by a hardware wallet
  privkey:   null,   // { curve, format, source, compressed, script } for a private-key vault (no secret)
  addresses: null,   // { evm, bitcoin, solana }
  accounts:  null,   // chain → {id, address, ...}
};

let wasm = null;         // the loaded module namespace
let chainExplorers = {}; // chain → block-explorer base URL (from the Network model)
let onboardDraft = { mnemonic: null, passphrase: '', words: 12, key: null }; // phrase + passphrase (or a key document), held until the password step

// ---- Tiny DOM helpers ------------------------------------------------------

const $  = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const el = (tag, cls, html) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (html != null) n.innerHTML = html;
  return n;
};
const short = (s, head = 10, tail = 8) =>
  s && s.length > head + tail + 1 ? `${s.slice(0, head)}…${s.slice(-tail)}` : s;
// HTML-escape for both text and (quoted) attribute contexts. Everything that
// isn't a literal in this file — backend/RPC responses, chain data, addresses,
// error messages, localStorage contents — goes through this before innerHTML.
const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ESC_MAP[c]);
// What a broadcast may return as a transaction id: a 32-byte hex hash (EVM /
// Bitcoin) or a base58 signature (Solana). Anything else is shown as plain text.
const TX_ID_RE = /^(?:(?:0x)?[0-9a-fA-F]{64}|[1-9A-HJ-NP-Za-km-z]{43,88})$/;

// ============================================================================
// Boot
// ============================================================================

// Frame-buster. GitHub Pages can't send X-Frame-Options / CSP frame-ancestors
// (and frame-ancestors is ignored in a <meta> CSP), so refuse to run at all
// when embedded: a framing page could otherwise overlay or clickjack the
// unlock / send / reveal-phrase UI. Nothing is wired and the WASM never loads.
function isFramed() {
  try { return window.top !== window.self; } catch { return true; }
}

// The frame check and boot() run at the very end of this file: boot() wires
// everything synchronously, and the module-level state it touches (autoLock,
// unlockThrottle, …) must be initialised first.

async function boot() {
  wireStaticEvents();
  try {
    // Dynamic import → catchable if pkg/ is missing during local preview.
    const mod = await import('./pkg/libwallet.js');
    if (typeof mod.default === 'function') await mod.default(); // init()
    wasm = mod;
  } catch (err) {
    console.error(err);
    $('#wasmErrDetail').textContent = String(err && err.message || err);
    return showScreen('wasm-error');
  }
  route();
}

// Decide the first real screen once wasm is ready.
function route() {
  // An on-device MPC wallet is the primary wallet — it takes priority over the
  // walletcore vault. Present its unlock screen (passkey / password) instead of
  // a fresh keygen or the walletcore password prompt.
  if (localStorage.getItem(BK_MPC_LS)) {
    prepareMpcUnlock();
    return showScreen('mpc-unlock');
  }
  if (localStorage.getItem(STORAGE.vault)) {
    applyVaultKindUi();
    showScreen('unlock');
    setTimeout(() => $('#pwUnlock')?.focus(), 60);
  } else {
    showScreen('onboarding');
    goStep('choose');
  }
}

// ============================================================================
// Screen + step management
// ============================================================================

const VAULT_SCREENS = new Set(['onboarding', 'unlock', 'wasm-error', 'loading']);

function showScreen(name) {
  $$('.screen').forEach(s => s.classList.remove('active'));
  $(`#screen-${name}`)?.classList.add('active');
  // Guilloché backdrop only behind the vault-style screens.
  $('#vaultBg').hidden = !VAULT_SCREENS.has(name);
  // Lock indicator only on the dashboard.
  $('#lockState').classList.toggle('show', name === 'dashboard');
}

// "Console mode": reach the Backend (on-device MPC) tab WITHOUT a walletcore
// wallet. The dashboard's account/send/settings tabs need a derived session, so
// hide them (and the lock control) and show a way back to onboarding. The
// Backend tab runs its own independent libwallet session (backendOpen).
function setConsoleMode(on) {
  ['accounts', 'send', 'settings'].forEach(t => {
    const b = $(`.tabs button[data-tab="${t}"]`);
    if (b) b.style.display = on ? 'none' : '';
  });
  const ls = $('#lockState');
  if (ls) ls.style.display = on ? 'none' : '';
  $('#bkBackToSetup')?.classList.toggle('hidden', !on);
  $('#lgBackToSetup')?.classList.toggle('hidden', !on);
}

// The hardware-wallet area works without a walletcore wallet too: same console
// mode, landing on the Hardware tab with `device` selected.
function openHardwareArea(device) {
  setConsoleMode(true);
  showScreen('dashboard');
  $$('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.tab === 'ledger'));
  $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === 'ledger'));
  backendOpen();
  hardwareSelect(device || 'ledger');
}

function openBackendConsole() {
  setConsoleMode(true);
  showScreen('dashboard');
  $$('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.tab === 'backend'));
  $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === 'backend'));
  backendOpen();
}

// Onboarding is a multi-step card flow inside one screen.
function goStep(step) {
  $$('#screen-onboarding [data-step]').forEach(c => c.classList.toggle('hidden', c.dataset.step !== step));
  if (step === 'create') { renderSeed(); resetCreatePassphrase(); }
  if (step === 'import') { resetImportPassphrase(); keyReset(); setImportMode('phrase'); }
  if (step === 'password') {
    $('#pwStepWhat').textContent = onboardDraft.key
      ? 'This password encrypts your private key on this device.'
      : 'This password encrypts your phrase on this device.';
  }
}

// A key vault has no BIP-39 passphrase: hide that field (and its peek) on the
// unlock screen. The marker is non-secret — it only says which kind of secret
// the encrypted vault holds.
function isKeyVault() {
  return localStorage.getItem(STORAGE.vaultKind) === 'privkey';
}

function applyVaultKindUi() {
  const key = isKeyVault();
  $('#passphraseUnlockRow').classList.toggle('hidden', key);
  if (key) { $('#passphraseUnlock').value = ''; peekHide($('#unlockPeek')); }
  $('#unlockSubtitle').textContent = key
    ? 'Enter your password to unlock this wallet.'
    : 'Enter your password to unlock this wallet. Add your passphrase only if you set one.';
}

// Parse a decrypted key-vault document, refusing anything malformed rather
// than importing a key we didn't write.
function parseKeyVault(plain) {
  const d = JSON.parse(plain);
  if (!d || d.v !== 1 || d.kind !== 'privkey') throw new Error('unknown vault document');
  if (d.curve !== 'secp256k1' && d.curve !== 'ed25519') throw new Error('bad curve');
  if (!/^[0-9a-f]{64}$/.test(d.key || '')) throw new Error('bad key');
  if (d.curve === 'ed25519' && d.format !== 'seed' && d.format !== 'scalar') throw new Error('bad key form');
  if (d.script != null && !BTC_KEY_SCRIPTS.includes(d.script)) throw new Error('bad script type');
  return d;
}

// An Electrum WIF's script prefix, kept (non-secret) in a key vault: the kind of
// Bitcoin address the key's wallet shows and takes change at. Without one it is
// P2WPKH; the key's coins at its other addresses are found and spent either way.
const BTC_KEY_SCRIPTS = ['p2wpkh', 'p2pkh', 'p2wpkh-p2sh'];

// The passphrase is never stored, so there is nothing to check a typo against
// later. On a new wallet the only defence is typing it twice; on an import the
// balance peek is the better one — you recognise your own funds.
function resetCreatePassphrase() {
  $('#createPassphrase').value = $('#createPassphraseConfirm').value = '';
  $('#createPassphraseConfirmRow').classList.add('hidden');
  $('#createErr').textContent = '';
}

function resetImportPassphrase() {
  $('#importPassphrase').value = '';
  peekHide($('#importPeek'));
}

// ============================================================================
// Onboarding — create
// ============================================================================

function generatePhrase() {
  onboardDraft.mnemonic = wasm.generate_mnemonic(onboardDraft.words);
  return onboardDraft.mnemonic;
}

function renderSeed() {
  if (!onboardDraft.mnemonic) generatePhrase();
  const words = onboardDraft.mnemonic.trim().split(/\s+/);
  const grid = $('#seedGrid');
  grid.innerHTML = '';
  words.forEach((w, i) => {
    const cell = el('div', 'seed-word');
    cell.innerHTML = `<span class="n">${i + 1}</span><span class="w">${esc(w)}</span>`;
    grid.appendChild(cell);
  });
  // Re-seal the cover and reset the confirmation on every (re)render.
  $('#sealCover').classList.remove('lifted');
  $('#savedConfirm').checked = false;
  $('#createContinue').disabled = true;
}

// ============================================================================
// Onboarding — finish (encrypt + store)
// ============================================================================

async function finishSetup() {
  const pw = $('#pwNew').value;
  const confirm = $('#pwConfirm').value;
  const passphrase = onboardDraft.passphrase || ''; // settled on the create/import step
  const errEl = $('#pwErr');
  errEl.textContent = '';

  // libwallet's password policy (8+ characters, not a common or trivial
  // password). encrypt_blob enforces it too; asking first shows every reason.
  let verdict;
  try { verdict = await passwordCheck(pw); }
  catch (err) { errEl.textContent = 'Could not check the password: ' + (err.message || err); return; }
  if (!verdict.Ok) { errEl.textContent = passwordReasons(verdict); return; }
  if (pw !== confirm) { errEl.textContent = 'Passwords do not match.'; return; }
  const keyDoc = onboardDraft.key;
  if (!onboardDraft.mnemonic && !keyDoc) { errEl.textContent = 'Nothing to save — start over.'; return; }

  try {
    // The vault holds the phrase alone. Keeping the passphrase out of it is the
    // point of having one: this device never stores the whole seed. A key
    // wallet stores its key document instead (see the header).
    const blob = wasm.encrypt_blob(keyDoc ? JSON.stringify(keyDoc) : onboardDraft.mnemonic, pw);
    localStorage.setItem(STORAGE.vault, blob);
    localStorage.setItem(STORAGE.vaultKind, keyDoc ? 'privkey' : 'mnemonic');
    localStorage.removeItem(STORAGE.vaultBackup); // a stale one would belong to another wallet
  } catch (err) {
    errEl.textContent = 'Could not encrypt the ' + (keyDoc ? 'key' : 'phrase') + ': ' + (err.message || err);
    return;
  }

  // Move straight into an unlocked session; wipe the draft.
  const mnemonic = onboardDraft.mnemonic;
  onboardDraft = { mnemonic: null, passphrase: '', words: 12, key: null };
  $('#pwNew').value = $('#pwConfirm').value = '';
  if (keyDoc) {
    unlockWithKey(keyDoc);
    toast('ok', 'Wallet created', 'Your private key is encrypted and stored on this device.');
    return;
  }
  unlockWith(mnemonic, passphrase);
  toast('ok', 'Wallet created', passphrase
    ? 'Your phrase is encrypted on this device — your passphrase is not. You will be asked for it at every unlock.'
    : 'Your phrase is encrypted and stored on this device.');
}

// ============================================================================
// Unlock / lock
// ============================================================================

// The password unwraps the vault; the passphrase (which nothing here can
// validate — every value is a valid wallet) rides along into the session.
function tryUnlock(pw, passphrase) {
  const errEl = $('#unlockErr');
  errEl.textContent = '';
  const blob = localStorage.getItem(STORAGE.vault);
  if (!blob) return route();
  let mnemonic;
  try {
    mnemonic = vaultDecrypt(blob, pw);
  } catch (err) {
    errEl.textContent = err.message;
    return;
  }
  upgradeVault(blob, pw, mnemonic);
  if (mnemonic.startsWith('{')) {
    let doc;
    try { doc = parseKeyVault(mnemonic); }
    catch { errEl.textContent = 'This wallet\'s stored key is unreadable.'; return; }
    localStorage.setItem(STORAGE.vaultKind, 'privkey');
    $('#pwUnlock').value = '';
    $('#passphraseUnlock').value = '';
    peekHide($('#unlockPeek'));
    peekForgetVault();
    return void unlockWithKey(doc);
  }
  $('#pwUnlock').value = '';
  $('#passphraseUnlock').value = '';
  peekHide($('#unlockPeek'));
  peekForgetVault();
  unlockWith(mnemonic, passphrase);
}

// Derive addresses and enter the dashboard for a known-good mnemonic.
// `passphrase` is the BIP-39 passphrase ('' = none) and must reach every later
// derivation and signature, or the wallet would sign with a key that doesn't
// belong to the address it shows.
async function unlockWith(mnemonic, passphrase = '') {
  session.mnemonic = mnemonic;
  session.passphrase = passphrase;
  session.privkey = null;
  session.mpc = false;   // walletcore path: not MPC-backed
  session.hw = null;
  try {
    session.addresses = wasm.derive_addresses(mnemonic, passphrase);
  } catch (err) {
    session.mnemonic = null;
    session.passphrase = null;
    toast('error', 'Derivation failed', err.message || String(err));
    return;
  }
  // Register the seed as 1-of-1 model wallets (secp256k1 + ed25519) so the
  // walletcore wallet uses the SAME agnostic handlers as the committee wallet —
  // Account:balance / signAndSendTransaction / Transaction:simulate. The seed is
  // its single key; nothing here does client-side chain RPC.
  backendOpen();
  await loadChainMeta();
  session.accounts = await importWalletcoreWallet(mnemonic, passphrase);
  session.addresses = {
    evm: session.accounts.evm.address,
    bitcoin: session.accounts.bitcoin.address,
    solana: session.accounts.solana.address,
  };
  enterWalletDashboard();
}

// Enter the dashboard for a wallet set up from a private key. The key is
// imported as a 1-of-1 libwallet wallet sealed with session.wcKey, exactly like
// the mnemonic path; only the chains its curve can serve get an account.
async function unlockWithKey(doc) {
  session.mnemonic = null;
  session.passphrase = null;
  session.mpc = false;
  session.hw = null;
  session.privkey = { curve: doc.curve, format: doc.format || '', source: doc.source || '', compressed: doc.compressed ?? null, script: doc.script || null };
  backendOpen();
  await loadChainMeta();
  try {
    session.accounts = await importKeyWallet(doc);
  } catch (err) {
    session.privkey = null;
    session.wcKey = null;
    toast('error', 'Could not open the key', err.message || String(err));
    return;
  }
  session.addresses = Object.fromEntries(Object.entries(session.accounts).map(([c, a]) => [c, a.address]));
  enterWalletDashboard();
}

// Shared tail of every software-wallet unlock.
function enterWalletDashboard() {
  // A real wallet: restore all tabs (in case console mode hid them) and default
  // back to the Accounts tab. Clear any MPC guards (re-enable Send, show reveal).
  setConsoleMode(false);
  applyMpcGuards();
  $$('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.tab === 'accounts'));
  $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === 'accounts'));
  renderAccounts();
  onSendChainChange();
  showScreen('dashboard');
  refreshAllBalances();
}

function lock() {
  // A hardware-wallet session has nothing to lock: disconnect it.
  if (session.hw) return hwDisconnect();
  clearSendForm();
  // Nothing secret stays on screen or on the clipboard: a revealed phrase or
  // key (modal), the passphrase preview's unwrapped vault, a copied secret.
  closeModal();
  peekForgetVault();
  clearSecretClipboard();
  // MPC-backed session: locking returns to the MPC unlock screen (passkey /
  // password), not the walletcore password prompt. Drop the in-session unlock
  // material and restored wallet handles so nothing can sign until re-unlocked.
  if (session.mpc) {
    session.mpc = false;
    session.privkey = null;
    session.mnemonic = null;
    session.passphrase = null;
    session.addresses = null;
    session.accounts = null;
    session.wcKey = null;
    dropBackendUnlockMaterial();
    if (localStorage.getItem(BK_MPC_LS)) {
      prepareMpcUnlock();
      return showScreen('mpc-unlock');
    }
    // No stored record (e.g. persistence failed): fall back to onboarding.
    showScreen('onboarding');
    return goStep('choose');
  }
  session.mnemonic = null;
  session.passphrase = null;
  session.privkey = null;
  session.addresses = null;
  session.accounts = null;
  session.wcKey = null;
  dropBackendUnlockMaterial();
  applyVaultKindUi();
  showScreen('unlock');
  setTimeout(() => $('#pwUnlock')?.focus(), 60);
}

// Forget everything that can unlock or sign for the backend's wallets: the
// restored wallet handles, the share password (plain-password wallets), the
// passkey-2FA record with its password (password mode), the passkey handle.
// An MPC unlock rebuilds all of it from the stored record and what the user
// enters again.
function dropBackendUnlockMaterial() {
  backend.wallet = null;
  backend.walletEd = null;
  backend.password = null;
  if (backend.mpc) backend.mpc.password = null;
  backend.mpc = null;
  backend.passkey = null;
  backend.accounts = [];
}

// ============================================================================
// Auto-lock (inactivity, hidden tab)
// ============================================================================
//
// Locks exactly like the Lock button after `autoLockMinutes` without input,
// and at once when the tab comes back after being hidden for that long
// (background timers are throttled, so the visibility check is what makes it
// immediate). Hardware sessions hold no secret and are left alone, so a long
// firmware update isn't cut off; the developer console without a wallet has
// nothing to lock.

const autoLock = { minutes: AUTOLOCK_DEFAULT_MIN, last: Date.now(), hiddenAt: null, timer: null };

function loadSettings() {
  try { return JSON.parse(localStorage.getItem(STORAGE.settings)) || {}; } catch { return {}; }
}

function saveSettings(patch) {
  try { localStorage.setItem(STORAGE.settings, JSON.stringify({ ...loadSettings(), ...patch })); } catch {}
}

function isWalletUnlocked() {
  return !session.hw && !!(session.mpc || session.mnemonic || session.privkey || session.wcKey || session.accounts);
}

function autoLockCheck() {
  if (!isWalletUnlocked()) return;
  const limit = autoLock.minutes * 60 * 1000;
  const now = Date.now();
  const idle = now - autoLock.last;
  const hidden = autoLock.hiddenAt == null ? 0 : now - autoLock.hiddenAt;
  if (idle < limit && hidden < limit) return;
  lock();
  toast('ok', 'Wallet locked', `Locked after ${autoLock.minutes} minute${autoLock.minutes === 1 ? '' : 's'} without activity.`);
}

function wireAutoLock() {
  const saved = Number(loadSettings().autoLockMinutes);
  autoLock.minutes = AUTOLOCK_CHOICES.includes(saved) ? saved : AUTOLOCK_DEFAULT_MIN;
  const sel = $('#autoLockMin');
  if (sel) {
    sel.value = String(autoLock.minutes);
    sel.onchange = () => {
      const m = Number(sel.value);
      if (!AUTOLOCK_CHOICES.includes(m)) return;
      autoLock.minutes = m;
      saveSettings({ autoLockMinutes: m });
    };
  }
  const active = () => { autoLock.last = Date.now(); };
  for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll']) {
    document.addEventListener(ev, active, { capture: true, passive: true });
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { autoLock.hiddenAt = Date.now(); return; }
    autoLockCheck();          // back after too long: lock before anything shows
    autoLock.hiddenAt = null;
  });
  autoLock.timer = setInterval(autoLockCheck, 15 * 1000);
}

// ============================================================================
// Wrong-password backoff (walletcore vault)
// ============================================================================
//
// Every place that tries the vault password (unlock, the passphrase preview,
// the reveal re-check) goes through vaultDecrypt: after UNLOCK_FREE_ATTEMPTS
// wrong passwords each further one opens a doubling wait during which nothing
// is tried. Kept in memory only (never in localStorage / sessionStorage), so a
// reload starts over: this slows someone at the keyboard, not an attacker who
// copies the encrypted vault (that is what the KDF is for).

const unlockThrottle = { failures: 0, until: 0 };

function unlockBackoffMs(failures) {
  if (failures < UNLOCK_FREE_ATTEMPTS) return 0;
  return Math.min(UNLOCK_BASE_DELAY_MS * 2 ** Math.min(failures - UNLOCK_FREE_ATTEMPTS, 20), UNLOCK_MAX_DELAY_MS);
}

function throttleText(ms) {
  const s = Math.ceil(ms / 1000);
  return `Too many wrong passwords: try again in ${s < 90 ? s + ' s' : Math.ceil(s / 60) + ' min'}.`;
}

// Decrypt the vault blob with `pw`, or throw an Error whose message is ready
// to show (wrong password, or the wait still to run).
function vaultDecrypt(blob, pw) {
  const wait = unlockThrottle.until - Date.now();
  if (wait > 0) throw Object.assign(new Error(throttleText(wait)), { throttled: true });
  try {
    const plain = wasm.decrypt_blob(blob, pw);
    unlockThrottle.failures = 0;
    unlockThrottle.until = 0;
    return plain;
  } catch {
    unlockThrottle.failures++;
    const delay = unlockBackoffMs(unlockThrottle.failures);
    unlockThrottle.until = Date.now() + delay;
    throw new Error(delay > 0 ? 'Wrong password. ' + throttleText(delay) : 'Wrong password. Try again.');
  }
}

// ============================================================================
// Vault KDF upgrade
// ============================================================================
//
// Vaults written before Argon2id (format 1: PBKDF2-SHA256, 210k rounds) are
// re-sealed as the current format on the first successful unlock, with the
// same password. Anyone who copies the localStorage blob can guess offline,
// where the backoff above doesn't reach: the KDF is the defence that counts.
//
// The vault must never be lost: see vault-upgrade.mjs for the order of the
// writes (backup first, new blob verified after a read-back, rollback on any
// mismatch). STORAGE.vaultBackup keeps the old blob until the next successful
// unlock. Best effort: a failure leaves the vault on the old KDF and the
// unlock goes on. Tested by web/tools/test-vault-migrate.mjs.
function upgradeVault(blob, pw, plain) {
  upgradeVaultBlob({ storage: localStorage, wasm, key: STORAGE.vault, backupKey: STORAGE.vaultBackup, blob, pw, plain });
}

// ============================================================================
// Password policy (libwallet Password:check)
// ============================================================================

// A private libwallet session just for Password:check: it has no wallets and
// no network, and doesn't log to the backend tape.
let pwCheckHandle = null;

async function passwordCheck(pw) {
  if (pwCheckHandle == null) pwCheckHandle = wasm.libwallet_init();
  const raw = await wasm.libwallet_request(pwCheckHandle, JSON.stringify({ path: 'Password:check', verb: 'POST', params: { Password: pw } }));
  const env = JSON.parse(raw);
  if (env.result === 'error') throw new Error(env.error || 'password check failed');
  return env.data; // { Ok, Reasons: [{ Code, Message }], Strength: 0..4 }
}

function passwordReasons(verdict) {
  return (verdict.Reasons || []).map(r => r.Message).join(' ');
}

function removeWallet() {
  clearSendForm();
  localStorage.removeItem(STORAGE.vault);
  localStorage.removeItem(STORAGE.vaultKind);
  localStorage.removeItem(STORAGE.vaultBackup);
  session.mnemonic = null;
  session.passphrase = null;
  session.privkey = null;
  session.accounts = null;
  session.wcKey = null;
  peekForgetVault();
  session.addresses = null;
  closeModal();
  route();
  toast('ok', 'Wallet removed', 'The encrypted vault was cleared from this browser.');
}

// ============================================================================
// Dashboard — accounts
// ============================================================================

function renderAccounts() {
  const list = $('#assetList');
  list.innerHTML = '';
  for (const chain of ['evm', 'bitcoin', 'solana']) {
    const addr = session.addresses[chain];
    const m = CHAIN_META[chain];
    if (!addr && session.privkey) {
      // A single private key serves one curve (see keyMissingNote).
      const none = el('div', 'asset');
      none.dataset.chain = chain;
      none.innerHTML = `
        <div class="asset-head">
          <div class="asset-name">
            <span class="chain-badge">${m.badge}</span>
            <span class="meta"><span class="n">${m.name}</span><br><span class="t">${esc(keyMissingNote(chain))}</span></span>
          </div>
        </div>`;
      list.appendChild(none);
      continue;
    }
    if (!addr) {
      // A hardware wallet only has the chains whose keys were read from it.
      const none = el('div', 'asset');
      none.dataset.chain = chain;
      none.innerHTML = `
        <div class="asset-head">
          <div class="asset-name">
            <span class="chain-badge">${m.badge}</span>
            <span class="meta"><span class="n">${m.name}</span><br><span class="t">Not added from your device yet</span></span>
          </div>
          <button class="btn ghost sm" type="button" data-hw-add>Add</button>
        </div>`;
      list.appendChild(none);
      continue;
    }
    const card = el('div', 'asset');
    card.dataset.chain = chain;
    card.innerHTML = `
      <div class="asset-head">
        <div class="asset-name">
          <span class="chain-badge">${m.badge}</span>
          <span class="meta"><span class="n">${m.name}</span><br><span class="t">${m.tag}</span></span>
        </div>
        <div class="balance"><span class="loading" data-bal="${chain}">—</span></div>
      </div>
      <div class="addr-row">
        <span class="addr" title="${esc(addr)}">${esc(addr)}</span>
        <button class="copy" type="button" data-copy="${esc(addr)}">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none"><rect x="9" y="9" width="11" height="11" rx="2" stroke="currentColor" stroke-width="1.8"/><path d="M5 15V5a2 2 0 012-2h10" stroke="currentColor" stroke-width="1.8"/></svg>
          Copy
        </button>
        <button class="copy" type="button" data-receive="${chain}">Receive</button>
      </div>`;
    list.appendChild(card);
  }
}

// Why a private-key wallet has no account on `chain`.
function keyMissingNote(chain) {
  return session.privkey?.curve === 'ed25519'
    ? 'Not part of this wallet — it holds a Solana key'
    : 'Not part of this wallet — it holds an EVM key';
}

function setBalance(chain, text, isLoading) {
  const node = $(`[data-bal="${chain}"]`);
  if (!node) return;
  if (isLoading) { node.className = 'loading'; node.textContent = 'Loading…'; return; }
  node.className = '';
  node.innerHTML = `<span class="amt">${text}</span><span class="sym"> ${SYMBOL[chain]}</span>`;
}

// Chain balances now come from libwallet (Account:balance → rpc::call_async in
// Rust, endpoint resolved from the Network model) — the browser makes no chain
// RPC of its own. Both wallet types resolve through model accounts: the MPC
// wallet's committee accounts, or address-only view accounts for the walletcore
// path (see ensureViewAccounts). session.accounts maps chain → {id, address}.
async function refreshAllBalances() {
  if (!session.accounts) return;
  const chains = ['evm', 'bitcoin', 'solana'].filter(c => session.accounts[c]);
  chains.forEach(c => setBalance(c, null, true));
  await Promise.allSettled(chains.map(fetchChainBalance));
}

async function fetchChainBalance(chain) {
  const acct = session.accounts[chain];
  if (!acct) { setBalance(chain, 'unavailable'); return; }
  try {
    const r = await backendRequest('Account:balance', 'POST', { Id: acct.id, Network: NETWORK[chain] });
    const raw = BigInt(r.balance ?? r.Balance ?? '0');
    if (session.accounts?.[chain] === acct) setBalance(chain, formatUnits(raw, DECIMALS[chain], 6));
  } catch {
    if (session.accounts?.[chain] === acct) setBalance(chain, 'unavailable');
  }
}

// Import a BIP-39 mnemonic as 1-of-1 model wallets — secp256k1 (EVM + Bitcoin)
// and ed25519 (Solana) — so the walletcore wallet is signed by the SAME agnostic
// handlers as the committee wallet (Account:signAndSendTransaction etc.), with
// the seed as its single key. Returns the chain → {id, address} account map.
// session.wcKey is the in-memory seal password that unlocks the seed at sign
// time (never persisted; the encrypted mnemonic vault stays the reload source).
// The passphrase is sealed into the share alongside the entropy, so the model's
// accounts derive — and sign — for exactly the addresses the UI displayed.
async function importWalletcoreWallet(mnemonic, passphrase = '') {
  if (!session.wcKey) {
    const b = crypto.getRandomValues(new Uint8Array(32));
    session.wcKey = Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
  }
  const pw = session.wcKey;
  const [wSecp, wEd] = [
    await backendRequest('Wallet:importMnemonic', 'POST',
      { Name: 'walletcore', Curve: 'secp256k1', Mnemonic: mnemonic, Passphrase: passphrase, Keys: [{ Type: 'Password', Key: pw }] }),
    await backendRequest('Wallet:importMnemonic', 'POST',
      { Name: 'walletcore', Curve: 'ed25519', Mnemonic: mnemonic, Passphrase: passphrase, Keys: [{ Type: 'Password', Key: pw }] }),
  ];
  backend.wallet = wSecp;
  backend.walletEd = wEd;
  // A mnemonic wallet's accounts derive from the seed at the standard paths
  // (MetaMask / BIP-84 / Phantom), so the create needs the seal key to unlock
  // it — exactly the addresses derive_addresses() showed during import.
  const keysFor = w => [{ Type: 'Password', Id: w.Keys[0].Id, Key: pw }];
  const [evm, btc, sol] = await Promise.all([
    backendRequest('Account', 'POST', { Name: '', Wallet: wSecp.Id, Type: 'ethereum', Index: 0, Keys: keysFor(wSecp) }),
    backendRequest('Account', 'POST', { Name: '', Wallet: wSecp.Id, Type: 'bitcoin', Index: 0, Keys: keysFor(wSecp) }),
    backendRequest('Account', 'POST', { Name: '', Wallet: wEd.Id, Type: 'solana', Index: 0, Keys: keysFor(wEd) }),
  ]);
  return {
    evm:     { id: evm.Id, address: evm.Address },
    bitcoin: { id: btc.Id, address: btc.Address },
    solana:  { id: sol.Id, address: sol.Address },
  };
}

// Import a private-key vault document as a 1-of-1 model wallet sealed with
// session.wcKey (the same in-memory seal as importWalletcoreWallet). The key is
// canonical hex, so it re-decodes exactly as it did at setup. secp256k1 gets an
// Ethereum account and a Bitcoin one; ed25519 gets a Solana account. Index 0 is
// the key's own address. The Bitcoin account of an imported key is a single-key
// account: libwallet lists and spends the coins at the key's own P2WPKH,
// P2SH-P2WPKH and P2PKH addresses (no HD children — a bare key has no chain
// code) and returns change to its primary address, P2WPKH unless the WIF's
// Electrum prefix said otherwise (doc.script).
async function importKeyWallet(doc) {
  if (!session.wcKey) {
    const b = crypto.getRandomValues(new Uint8Array(32));
    session.wcKey = Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
  }
  const pw = session.wcKey;
  const w = await backendRequest('Wallet:importPrivateKey', 'POST', {
    Name: 'walletcore', Curve: doc.curve, PrivateKey: doc.key, Encoding: 'hex',
    ...(doc.curve === 'ed25519' ? { Format: doc.format } : {}),
    Keys: [{ Type: 'Password', Key: pw }],
  });
  const keys = [{ Type: 'Password', Id: w.Keys[0].Id, Key: pw }];
  if (doc.curve === 'ed25519') {
    backend.wallet = null;
    backend.walletEd = w;
    const sol = await backendRequest('Account', 'POST', { Name: '', Wallet: w.Id, Type: 'solana', Index: 0, Keys: keys });
    return { solana: { id: sol.Id, address: sol.Address } };
  }
  backend.wallet = w;
  backend.walletEd = null;
  const [evm, btc] = await Promise.all([
    backendRequest('Account', 'POST', { Name: '', Wallet: w.Id, Type: 'ethereum', Index: 0, Keys: keys }),
    backendRequest('Account', 'POST', {
      Name: '', Wallet: w.Id, Type: 'bitcoin', Index: 0, Keys: keys,
      ...(doc.script ? { Script: doc.script } : {}),
    }),
  ]);
  return {
    evm:     { id: evm.Id, address: evm.Address },
    bitcoin: { id: btc.Id, address: btc.Address },
  };
}

// ============================================================================
// Passphrase peek — live addresses + balances while the passphrase is typed
// ============================================================================
//
// A BIP-39 passphrase never fails: a typo silently derives a DIFFERENT wallet,
// and a wrong wallet looks exactly like a right one you haven't funded yet. The
// only honest confirmation is the money, so while the passphrase is being typed
// we derive its addresses locally (wasm, no network) and look up their
// balances — the user recognises their own funds before committing.
//
// Two limits are deliberate:
//   - Nothing is queried until typing settles. Every balance lookup tells our
//     RPC provider that someone is asking about that address, so the prefixes
//     of a passphrase must never each become a query.
//   - Nothing happens while the passphrase box is empty: with no passphrase
//     there is nothing to disambiguate, and the vault's Argon2id KDF isn't
//     worth spending on a preview nobody asked for.

const PEEK_DEBOUNCE_MS = 450;
const PEEK_CHAINS = ['evm', 'bitcoin', 'solana'];

// The memoised unwrap is plaintext key material while the wallet is still
// locked, so it is short-lived: dropped after this long without being used,
// when the page is hidden or loses focus, and as soon as the password changes.
const PEEK_VAULT_IDLE_MS = 60 * 1000;

const peek = {
  timer: null,
  seq: 0,              // stamps each attempt; a stale result is dropped
  views: new Map(),    // "chain:address" → Promise<view-account id>
  vaultPw: null,       // memoised vault unwrap: editing the passphrase must not
  vaultMnemonic: null, // re-run the vault KDF for a password that hasn't changed
  vaultUsed: 0,        // Date.now() of its last use
  vaultTimer: null     // drops it once idle
};

// Unwrap the vault for `pw`, memoised. Returns null when the password is wrong
// or absent — which is not an error here, just "nothing to preview yet".
function peekVaultMnemonic(pw) {
  // Checked on use too: a background tab's timers may run late.
  if (peek.vaultPw !== null && Date.now() - peek.vaultUsed >= PEEK_VAULT_IDLE_MS) peekForgetVault();
  if (peek.vaultPw !== null && peek.vaultPw === pw) { peekTouchVault(); return peek.vaultMnemonic; }
  const blob = localStorage.getItem(STORAGE.vault);
  let m = null;
  // Through the backoff: a wrong password here is a guess like any other.
  // Inside the wait nothing is tried, and nothing is memoised either, so the
  // same password is tried once the wait is over.
  if (blob && pw) {
    try { m = vaultDecrypt(blob, pw); }
    catch (err) { if (err.throttled) return null; m = null; }
  }
  if (m && m.startsWith('{')) m = null; // a key vault: no phrase to preview
  peek.vaultPw = pw;
  peek.vaultMnemonic = m;
  peekTouchVault();
  return m;
}

function peekTouchVault() {
  peek.vaultUsed = Date.now();
  clearTimeout(peek.vaultTimer);
  peek.vaultTimer = setTimeout(peekForgetVault, PEEK_VAULT_IDLE_MS);
}

// Drop the memoised plaintext (on unlock, lock, idle, page hidden or blurred,
// a password edit, or when the vault goes away).
function peekForgetVault() {
  clearTimeout(peek.vaultTimer);
  peek.vaultTimer = null;
  peek.vaultPw = null;
  peek.vaultMnemonic = null;
}

function peekHide(root) {
  clearTimeout(peek.timer);
  peek.seq++;                  // invalidate anything already in flight
  root.classList.add('hidden');
  root.innerHTML = '';
}

function peekShow(root, html) {
  root.innerHTML = html;
  root.classList.remove('hidden');
}

// Addresses are known the moment the passphrase is derived; only the balance
// column is still pending, so only it reads as pending.
function peekRender(root, addresses) {
  const rows = PEEK_CHAINS.map(chain => {
    const addr = addresses[chain];
    return `<div class="peek-row" data-chain="${chain}">
        <span class="chain-badge">${CHAIN_META[chain].badge}</span>
        <span class="peek-addr" title="${esc(addr)}">${esc(short(addr, 10, 8))}</span>
        <span class="peek-bal dim" data-peek="${chain}">…</span>
      </div>`;
  }).join('');
  peekShow(root, `<div class="peek-head">
      <span class="t">This passphrase opens</span>
      <span class="s" data-peek-state>checking…</span>
    </div>${rows}`);
}

function peekState(root, text, cls) {
  const n = root.querySelector('[data-peek-state]');
  if (n) { n.className = 's' + (cls ? ' ' + cls : ''); n.textContent = text; }
}

function peekBal(root, chain, text, dim, sym = true) {
  const n = root.querySelector(`[data-peek="${chain}"]`);
  if (!n) return;
  n.className = 'peek-bal' + (dim ? ' dim' : '');
  n.innerHTML = sym ? `${text}<span class="sym"> ${SYMBOL[chain]}</span>` : text;
}

// A watch-only account is all Account:balance needs — no wallet, no key
// material — so a preview costs one row in the in-memory DB and nothing else.
// Cached per address so the same passphrase typed twice doesn't create a second.
function peekViewAccount(chain, address) {
  const key = `${chain}:${address}`;
  let p = peek.views.get(key);
  if (!p) {
    p = backendRequest('Account:createView', 'POST',
      { Type: chain === 'evm' ? 'ethereum' : chain, Address: address })
      .then(a => a.Id)
      .catch(err => { peek.views.delete(key); throw err; });
    peek.views.set(key, p);
  }
  return p;
}

async function peekBalances(root, seq, addresses) {
  let funded = 0, failed = 0;
  await Promise.allSettled(PEEK_CHAINS.map(async chain => {
    try {
      const id = await peekViewAccount(chain, addresses[chain]);
      const r = await backendRequest('Account:balance', 'POST', { Id: id });
      if (seq !== peek.seq) return;             // the user has typed on since
      const raw = BigInt(r.balance ?? r.Balance ?? '0');
      if (raw > 0n) funded++;
      peekBal(root, chain, formatUnits(raw, DECIMALS[chain], 6), raw === 0n);
    } catch {
      failed++;
      if (seq === peek.seq) peekBal(root, chain, 'unavailable', true, false);
    }
  }));
  if (seq !== peek.seq) return;
  if (funded) peekState(root, 'funds found', 'live');
  else if (failed === PEEK_CHAINS.length) peekState(root, 'no connection', 'warn');
  else peekState(root, 'empty wallet', 'warn');
}

// Schedule a peek of `passphrase` into `root`. `mnemonicFor` yields the phrase
// (the onboarding draft, or the vault unwrapped with whatever password is
// typed) and may return null when it isn't available yet — `pending` says so.
function peekUpdate(root, passphrase, mnemonicFor, pending) {
  clearTimeout(peek.timer);
  const seq = ++peek.seq;
  if (!passphrase) return peekHide(root);
  peek.timer = setTimeout(() => {
    if (seq !== peek.seq) return;
    const mnemonic = mnemonicFor();
    if (!mnemonic) return peekShow(root, `<div class="peek-note">${esc(pending)}</div>`);
    let addresses;
    try {
      addresses = wasm.derive_addresses(mnemonic, passphrase);
    } catch (err) {
      return peekShow(root, `<div class="peek-note">Could not derive: ${bkEsc(err.message || String(err))}</div>`);
    }
    peekRender(root, addresses);
    backendOpen();
    peekBalances(root, seq, addresses);
  }, PEEK_DEBOUNCE_MS);
}

// ============================================================================
// Onboarding — import a private key
// ============================================================================
//
// Detection is libwallet's (Wallet:inspectPrivateKey): local, stateless, no
// network. It runs once typing settles, never per keystroke. A keystore is only
// decrypted on an explicit click (its KDF can take seconds). A key loaded from a
// file is held in memory and never put on screen; a binary file must be a raw
// 32- or 64-byte key and is hex-encoded before it reaches libwallet.

const KEY_DETECT_MS = 350;
const KEY_FILE_MAX = 64 * 1024;
const KEY_FORMAT_NAMES = {
  hex: 'Hex private key', wif: 'WIF private key', keystore: 'Ethereum keystore file',
  'json-array': 'JSON byte array', base64: 'Base64 private key', base58: 'Base58 private key',
  'solana-keypair': 'Solana keypair',
};
const KEY_ENCODING_NAMES = { hex: 'Hex', base58: 'Base58', base64: 'Base64', json: 'JSON array', wif: 'WIF', keystore: 'Keystore' };

const keyDraft = {
  file: null,      // { name, text } when the key came from a file (never shown)
  info: null,      // last Wallet:inspectPrivateKey reply (holds no key)
  password: null,  // the keystore password that decrypted `info`
  curve: null,     // user's curve choice when ambiguous
  kind: 'seed',    // ed25519 seed (Solana tools' export) or raw scalar
  encoding: null,  // user's encoding choice when ambiguous
  timer: null,
  seq: 0,
};

function setImportMode(mode) {
  $$('#importMode button').forEach(b => b.classList.toggle('on', b.dataset.mode === mode));
  $('#importPhrasePanel').classList.toggle('hidden', mode !== 'phrase');
  $('#importKeyPanel').classList.toggle('hidden', mode !== 'key');
  $('#importEyebrow').textContent = mode === 'key' ? 'Import · private key' : 'Import · recovery phrase';
  if (mode === 'key') peekHide($('#importPeek'));
  else keyReset();
}

const importMode = () => ($('#importMode button.on')?.dataset.mode) || 'phrase';

// Forget everything about the key being imported.
function keyReset() {
  clearTimeout(keyDraft.timer);
  keyDraft.seq++;
  Object.assign(keyDraft, { file: null, info: null, password: null, curve: null, kind: 'seed', encoding: null });
  $('#importKey').value = '';
  $('#importKey').disabled = false;
  $('#importKeyPassword').value = '';
  $('#importKeyFile').value = '';
  $('#importKeyFileNote').classList.add('hidden');
  $('#importKeyClear').classList.add('hidden');
  $('#importKeyErr').textContent = '';
  keyRender();
}

const keyInput = () => keyDraft.file ? keyDraft.file.text : $('#importKey').value.trim();

// The input changed: drop what was detected for the old one, detect anew
// once typing settles.
function keyChanged() {
  clearTimeout(keyDraft.timer);
  const seq = ++keyDraft.seq;
  keyDraft.info = null;
  keyDraft.password = null;
  keyDraft.encoding = null;
  $('#importKeyErr').textContent = '';
  keyRender();
  if (!keyInput()) return;
  keyDraft.timer = setTimeout(() => keyDetect(seq), KEY_DETECT_MS);
}

async function keyDetect(seq, password) {
  const input = keyInput();
  if (!input) return;
  backendOpen();
  try {
    const info = await backendRequest('Wallet:inspectPrivateKey', 'POST',
      password == null ? { PrivateKey: input } : { PrivateKey: input, Password: password });
    if (seq !== keyDraft.seq) return;
    keyDraft.info = info;
    keyDraft.password = password ?? null;
    $('#importKeyErr').textContent = '';
  } catch (err) {
    if (seq !== keyDraft.seq) return;
    keyDraft.info = null;
    $('#importKeyErr').textContent = password == null
      ? 'Not a key format this wallet recognises: ' + (err.message || String(err))
      : (/wrong password/i.test(err.message || '') ? 'Wrong keystore password.' : (err.message || String(err)));
  }
  keyRender();
}

async function keyDecrypt() {
  const pw = $('#importKeyPassword').value;
  if (!pw) { $('#importKeyErr').textContent = 'Enter the keystore password.'; return; }
  const btn = $('#importKeyDecrypt');
  btn.disabled = true; btn.textContent = 'Decrypting…';
  await new Promise(r => setTimeout(r, 30)); // let the label paint: the KDF blocks the page
  const seq = ++keyDraft.seq;
  try { await keyDetect(seq, pw); }
  finally { btn.disabled = false; btn.textContent = 'Decrypt keystore'; }
}

// The reading the user has chosen (or the default): first the curve (the
// detected default, secp256k1 for an ambiguous raw key), then for ed25519 the
// seed/scalar form (seed by default, as Solana tools export), then the encoding.
function keySelection() {
  const info = keyDraft.info;
  const all = info?.Candidates || [];
  if (!all.length) return null;
  const curves = [...new Set(all.map(c => c.Curve))];
  const curve = curves.includes(keyDraft.curve) ? keyDraft.curve : info.Curve;
  let list = all.filter(c => c.Curve === curve);
  const kinds = [...new Set(list.map(c => c.KeyType))];
  if (curve === 'ed25519') {
    const kind = kinds.includes(keyDraft.kind) ? keyDraft.kind : kinds[0];
    list = list.filter(c => c.KeyType === kind);
  }
  const encodings = [...new Set(list.map(c => c.Encoding))];
  const cand = list.find(c => c.Encoding === keyDraft.encoding) || list[0];
  return { cand, curves, kinds, encodings };
}

function keyRow(label, addr, chain) {
  const bal = chain ? `<span class="peek-bal dim" data-kpeek="${chain}">…</span>` : '';
  return `<div class="peek-row"${chain ? ` data-chain="${chain}"` : ''}>
      <span class="peek-lbl">${esc(label)}</span>
      <span class="peek-addr" title="${esc(addr)}">${esc(addr)}</span>${bal}
    </div>`;
}

function keyRender() {
  const info = keyDraft.info;
  const sel = keySelection();
  const needsPw = !!info?.NeedsPassword || (info?.Format === 'keystore');
  $('#importKeyPwRow').classList.toggle('hidden', !needsPw);
  $('#importKeyCurveRow').classList.toggle('hidden', !(sel && sel.curves.length > 1));
  $('#importKeyKindRow').classList.toggle('hidden', !(sel && sel.cand.Curve === 'ed25519' && sel.kinds.length > 1));
  $('#importKeyEncRow').classList.toggle('hidden', !(sel && sel.encodings.length > 1));
  if (sel) {
    $$('#importKeyCurve button').forEach(b => b.classList.toggle('on', b.dataset.curve === sel.cand.Curve));
    $$('#importKeyKind button').forEach(b => b.classList.toggle('on', b.dataset.kind === sel.cand.KeyType));
    $('#importKeyEnc').innerHTML = sel.encodings.map(e =>
      `<button type="button" data-enc="${esc(e)}" class="${e === sel.cand.Encoding ? 'on' : ''}">${esc(KEY_ENCODING_NAMES[e] || e)}</button>`).join('');
  }

  const root = $('#importKeyInfo');
  const warn = $('#importKeyWarn');
  warn.classList.add('hidden');
  warn.innerHTML = '';
  if (!info) { root.classList.add('hidden'); root.innerHTML = ''; return; }
  if (info.NeedsPassword) {
    const claimed = info.ClaimedAddress ? keyRow('File says', info.ClaimedAddress) : '';
    root.innerHTML = `<div class="peek-head"><span class="t">${esc(KEY_FORMAT_NAMES.keystore)}</span><span class="s warn">password needed</span></div>${claimed}`;
    root.classList.remove('hidden');
    return;
  }
  if (!sel) { root.classList.add('hidden'); root.innerHTML = ''; return; }
  const c = sel.cand;
  const a = c.Addresses || {};
  const fmt = KEY_FORMAT_NAMES[c.Format] || c.Format;
  const what = c.Curve === 'ed25519'
    ? (c.KeyType === 'seed' ? 'Solana · ed25519 seed' : 'Solana · ed25519 raw scalar')
    : 'EVM + Bitcoin · secp256k1';
  let rows = '';
  if (c.Curve === 'secp256k1') {
    rows += keyRow('EVM', a.EVM, 'evm');
    // The Bitcoin account shows (and takes change at) the WIF's own script
    // type, P2WPKH by default; it finds and spends the coins at all three.
    const btc = [['p2wpkh', 'BTC P2WPKH', a.BitcoinP2WPKH], ['p2wpkh-p2sh', 'BTC P2SH-P2WPKH', a.BitcoinP2SHP2WPKH], ['p2pkh', 'BTC P2PKH', a.BitcoinP2PKH]];
    const primary = BTC_KEY_SCRIPTS.includes(info.ScriptType) ? info.ScriptType : 'p2wpkh';
    btc.sort((x, y) => (y[0] === primary) - (x[0] === primary));
    for (const [, label, addr] of btc) if (addr) rows += keyRow(label, addr);
    if (a.BitcoinP2PKHUncompressed) rows += keyRow('BTC uncompr.', a.BitcoinP2PKHUncompressed);
  } else {
    rows += keyRow('Solana', a.Solana, 'solana');
  }
  root.innerHTML = `<div class="peek-head">
      <span class="t">${esc(fmt)} · ${esc(what)}</span>
      <span class="s" data-kpeek-state>${sel.curves.length > 1 || sel.encodings.length > 1 || sel.kinds.length > 1 ? 'check this is your address' : 'detected'}</span>
    </div>${rows}`;
  root.classList.remove('hidden');

  const notes = [];
  if (c.Curve === 'secp256k1' && info.Compressed === false) {
    notes.push('<strong>This WIF is uncompressed.</strong> Your EVM address is unaffected, and this wallet\'s Bitcoin account uses the compressed addresses above, but Bitcoin sent to the uncompressed address <span class="mono">' + esc(short(a.BitcoinP2PKHUncompressed || '', 8, 6)) + '</span> can only be spent with this uncompressed WIF — keep it, or sweep those coins in a wallet that supports uncompressed keys.');
  }
  if (notes.length) {
    warn.innerHTML = notes.map(n => `<div>${n}</div>`).join('<div style="height:8px"></div>');
    warn.classList.remove('hidden');
  }
  keyPeekSchedule(c);
}

// Balance of the account the import would create (EVM or Solana), once the
// detection has settled — the same watch-only lookup as the passphrase peek.
function keyPeekSchedule(cand) {
  const seq = keyDraft.seq;
  const chain = cand.Curve === 'ed25519' ? 'solana' : 'evm';
  const addr = chain === 'solana' ? cand.Addresses?.Solana : cand.Addresses?.EVM;
  if (!addr) return;
  setTimeout(async () => {
    if (seq !== keyDraft.seq || keySelection()?.cand !== cand) return;
    const node = () => $(`#importKeyInfo [data-kpeek="${chain}"]`);
    try {
      const id = await peekViewAccount(chain, addr);
      const r = await backendRequest('Account:balance', 'POST', { Id: id });
      if (seq !== keyDraft.seq || !node()) return;
      const raw = BigInt(r.balance ?? r.Balance ?? '0');
      node().className = 'peek-bal' + (raw === 0n ? ' dim' : '');
      node().innerHTML = `${esc(formatUnits(raw, DECIMALS[chain], 6))}<span class="sym"> ${SYMBOL[chain]}</span>`;
      const st = $('#importKeyInfo [data-kpeek-state]');
      if (st && raw > 0n) { st.className = 's live'; st.textContent = 'funds found'; }
    } catch {
      if (seq === keyDraft.seq && node()) { node().className = 'peek-bal dim'; node().textContent = 'unavailable'; }
    }
  }, PEEK_DEBOUNCE_MS);
}

// A key file: text (keystore JSON, id.json, a pasted key saved to disk) or a
// raw binary 32/64-byte key. Held in memory only, never displayed.
async function keyLoadFile(file) {
  const err = $('#importKeyErr');
  err.textContent = '';
  if (!file) return;
  if (file.size > KEY_FILE_MAX) { err.textContent = 'That file is too large to be a private key.'; return; }
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text;
  const printable = bytes.length > 0 && bytes.every(b => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127));
  if (printable) {
    text = new TextDecoder().decode(bytes).trim();
  } else if (bytes.length === 32 || bytes.length === 64) {
    text = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  } else {
    bytes.fill(0);
    err.textContent = 'A binary key file must hold exactly 32 or 64 bytes.';
    return;
  }
  bytes.fill(0);
  keyDraft.file = { name: file.name, text };
  $('#importKey').value = '';
  $('#importKey').disabled = true;
  const note = $('#importKeyFileNote');
  note.textContent = `Key loaded from ${file.name} (not shown).`;
  note.classList.remove('hidden');
  $('#importKeyClear').classList.remove('hidden');
  keyChanged();
}

// Continue: ask libwallet for the chosen reading's canonical key (a keystore's
// decrypted key) and keep it as the vault document until the password step.
async function keyContinue() {
  const err = $('#importKeyErr');
  err.textContent = '';
  const input = keyInput();
  if (!input) { err.textContent = 'Enter or load a private key.'; return; }
  if (!keyDraft.info) {
    clearTimeout(keyDraft.timer);
    await keyDetect(++keyDraft.seq);
    if (!keyDraft.info) return;
  }
  if (keyDraft.info.NeedsPassword) { err.textContent = 'Decrypt the keystore with its password first.'; return; }
  const sel = keySelection();
  if (!sel) { err.textContent = 'Not a key format this wallet recognises.'; return; }
  const c = sel.cand;
  let r;
  try {
    r = await backendRequest('Wallet:inspectPrivateKey', 'POST', {
      PrivateKey: input, Curve: c.Curve, Encoding: c.Encoding,
      ...(c.Curve === 'ed25519' ? { Format: c.KeyType } : {}),
      ...(keyDraft.password != null ? { Password: keyDraft.password } : {}),
      ReturnKey: true,
    });
  } catch (e) { err.textContent = e.message || String(e); return; }
  onboardDraft.mnemonic = null;
  onboardDraft.passphrase = '';
  onboardDraft.key = {
    v: 1, kind: 'privkey', curve: r.Curve, key: r.Key, format: r.KeyType, source: r.Format,
    ...(r.Compressed != null ? { compressed: r.Compressed } : {}),
    ...(r.Curve === 'secp256k1' && BTC_KEY_SCRIPTS.includes(r.ScriptType) ? { script: r.ScriptType } : {}),
  };
  keyReset();
  goStep('password');
}

// ============================================================================
// Dashboard — send
// ============================================================================

let currentSendChain = 'evm';
let maxPlan = null;
let sendRevision = 0;

// A private-key wallet has accounts on some chains only: disable the others in
// the Send chooser (and move off a disabled choice). Other sessions keep every
// chain selectable, as before.
function syncSendChains() {
  const sel = $('#sendChain');
  for (const o of sel.options) o.disabled = !!session.privkey && !session.addresses?.[o.value];
  if (sel.selectedOptions[0]?.disabled) sel.value = [...sel.options].find(o => !o.disabled)?.value || 'evm';
}

function onSendChainChange() {
  syncSendChains();
  currentSendChain = $('#sendChain').value;
  const addr = session.addresses?.[currentSendChain] || '';
  $('#sendCard').dataset.chain = currentSendChain;
  $('#sendFromAddr').textContent = short(addr, 12, 10);
  $('#sendFromAddr').title = addr;
  $('#amountLabel').textContent = `Amount (${SYMBOL[currentSendChain]})`;
  clearSendForm();
}

function clearSendForm() {
  $('#sendTo').value = '';
  $('#sendAmount').value = '';
  invalidateSend();
}

function setSendBusy(busy) {
  $('#sendMax').disabled = $('#sendSubmit').disabled = busy;
  $('#sendSubmit').textContent = busy ? 'Preparing…' : 'Review & send';
}

// A Max quote belongs to this account, chain and recipient. Edits also
// retire in-flight requests so a late response cannot overwrite new input.
function invalidateSend(editingAmount = false) {
  sendRevision++;
  if (maxPlan && !editingAmount) $('#sendAmount').value = '';
  maxPlan = null;
  setSendBusy(false);
  $('#sendErr').textContent = '';
  $('#feeNote').textContent = currentSendChain === 'solana'
    ? 'Enter a recipient first. Max leaves room for the network fee and rent reserves.'
    : 'Enter a recipient first. Max subtracts the network fee from your available balance.';
}

async function prepareSendForm(max) {
  const chain = currentSendChain;
  const to = $('#sendTo').value.trim();
  if (max) {
    invalidateSend();
    $('#sendAmount').value = '';
  }
  const err = $('#sendErr');
  err.textContent = '';
  if (!to) { err.textContent = 'Enter a recipient address.'; $('#sendTo').focus(); return; }
  const amount = $('#sendAmount').value.trim();
  if (!max && !amount) { err.textContent = 'Enter an amount greater than zero.'; return; }

  if (maxPlan && (maxPlan.to !== to || maxPlan.chain !== chain || maxPlan.amount !== amount)) {
    invalidateSend();
    err.textContent = 'The payment changed. Enter an amount or select Max again.';
    return;
  }
  const revision = ++sendRevision;
  setSendBusy(true);
  try {
    const plan = maxPlan || await prepareSend(chain, to, max ? null : amount);
    if (revision !== sendRevision) return;
    if (max) {
      maxPlan = plan;
      $('#sendAmount').value = plan.amount;
      $('#feeNote').textContent = plan.feeNote;
    } else {
      confirmSend(plan);
    }
  } catch (e) {
    if (revision === sendRevision) err.textContent = e.message || String(e);
  } finally {
    if (revision === sendRevision) setSendBusy(false);
  }
}

// EVM: the core's Address:validate, the EIP-55 rule every EVM signer applies.
// A mixed-case address with a wrong checksum (a mistyped or altered character)
// is refused here; an all-lowercase/uppercase one carries no checksum and comes
// back with a warning for the confirm sheet. Returns that check (EVM) or null.
async function validateSendAddress(chain, to) {
  if (chain === 'evm') {
    if (!/^0x[0-9a-fA-F]{40}$/.test(to)) throw new Error('That is not a valid EVM address.');
    const check = await backendRequest('Address:validate', 'POST', { Address: to, Chain: 'evm' });
    if (!check.valid) {
      throw new Error(/checksum/i.test(check.error || '')
        ? 'This address has a bad checksum: a character was mistyped or altered. Copy it again from the source and check it.'
        : 'That is not a valid EVM address.');
    }
    return check;
  }
  if (chain === 'solana' && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(to)) throw new Error('That is not a valid Solana address.');
  if (chain === 'bitcoin') {
    // The shape check of Recipient:check (bech32/bech32m, base58check length):
    // without it a malformed address reached the confirm sheet with Sign
    // enabled, and only the signer refused it.
    try { await backendRequest('Recipient:check', 'POST', { Address: to, Chain: 'bitcoin' }); }
    catch (e) { if (/^not a bitcoin address/i.test(e.message || '')) throw new Error('That is not a valid Bitcoin address.'); }
  }
  return null;
}

// Load per-chain block-explorer bases from the Network model (no explorer URLs
// baked into the client). Call once the wasm session is open.
async function loadChainMeta() {
  for (const [chain, id] of Object.entries(NETWORK)) {
    try {
      const n = await backendRequest('Network', 'GET', { Id: id });
      chainExplorers[chain] = (n.ResolvedBlockExplorer || '').replace(/\/+$/, '');
    } catch { chainExplorers[chain] = ''; }
  }
}

function explorerUrl(chain, id) {
  const base = chainExplorers[chain] || '';
  return base ? `${base}/tx/${id}` : '';
}

async function signingKeys(wallet) {
  if (session.mpc) return mpcCommitteeKeys(wallet);
  return (wallet.Keys || [])
    .filter(k => k.Type === 'Password')
    .map(k => ({ Type: 'Password', Id: k.Id, Key: session.wcKey }));
}

// Rust does all chain I/O. A null requested amount asks its planner for Max.
// Keep the reviewed inputs and outputs (including any change) for both the
// software and device paths. Bitcoin amounts in this API are JSON numbers.
async function planBitcoin(acct, to, requested) {
  const plan = await backendRequest('Account:prepareTransaction', 'POST', {
    Id: acct.id, Network: NETWORK.bitcoin,
    Transaction: { To: to, Amount: requested?.toString() ?? 'max' },
  });
  const tx = plan.Transaction;
  const payees = tx.Outputs.filter(o => !o.change);
  if (!Number.isSafeInteger(plan.Total) || !Number.isSafeInteger(plan.Amount) || !Number.isSafeInteger(plan.Fee)
      || !tx.UTXOs.length || tx.Fee !== plan.Fee || payees.length !== 1
      || payees[0].address !== to || payees[0].amount !== plan.Amount) {
    throw new Error('Could not verify the Bitcoin payment and fee.');
  }
  return { tx, base: BigInt(plan.Amount), fee: BigInt(plan.Fee) };
}

// The native EVM preview reports the transfer in ETH and the fee cap in
// wei. Solana reports both in lamports. The account signer sends a plain
// SOL transfer, so preview it without a priority fee.
async function planTransfer(chain, acct, to, requested) {
  const decimals = DECIMALS[chain];
  const evm = chain === 'evm';
  const sim = await backendRequest('Transaction:simulate', 'POST', {
    Network: NETWORK[chain],
    Transaction: {
      type: 'transfer', from: acct.id, to, asset: 'NATIVE',
      amount: { v: requested?.toString() ?? 'MAX', e: decimals },
      ...(evm ? { format: 'eip1559' } : { priorityLevel: 'none' }),
    },
  });
  if (sim.willRevert) throw new Error(sim.revertReason || 'The transfer would fail.');
  const digits = v => typeof v === 'string' && /^\d+$/.test(v);
  if (sim.willRevert !== false || sim.chain !== chain || sim.decodedMethod !== 'native_transfer'
      || sim.decodedArgs?.to !== to || typeof sim.decodedArgs.amount !== 'string'
      || sim.fee?.e !== decimals || !digits(sim.fee.v)) {
    throw new Error('Could not verify the payment and network fee.');
  }
  const base = toBaseUnits(sim.decodedArgs.amount, evm ? decimals : 0);
  const fee = BigInt(sim.fee.v);
  const tx = { to, value: base.toString() };
  if (evm) {
    const { gasLimit: gas, gasPrice: maxFeePerGas, maxPriorityFeePerGas } = sim;
    if (!Number.isSafeInteger(gas) || gas < 21000 || !digits(maxFeePerGas) || !digits(maxPriorityFeePerGas)
        || BigInt(maxPriorityFeePerGas) > BigInt(maxFeePerGas) || fee !== BigInt(gas) * BigInt(maxFeePerGas)) {
      throw new Error('Could not verify the gas limit and fee cap.');
    }
    Object.assign(tx, { gas, maxFeePerGas, maxPriorityFeePerGas });
  }
  return { tx, base, fee, warnings: sim.warnings };
}

async function prepareSend(chain, to, input) {
  const acct = session.accounts?.[chain];
  if (!acct) throw new Error(session.hw ? `Add a ${CHAIN_META[chain].name} account from your device first (Hardware tab).` : `No account for ${chain}.`);
  const decimals = DECIMALS[chain];
  const requested = input === null ? null : toBaseUnits(input, decimals);
  if (requested === 0n) throw new Error('Enter an amount greater than zero.');
  const addrCheck = await validateSendAddress(chain, to);
  const { tx, base, fee, warnings } = chain === 'bitcoin'
    ? await planBitcoin(acct, to, requested)
    : await planTransfer(chain, acct, to, requested);
  if (base <= 0n || fee <= 0n || (requested !== null && requested !== base)) {
    throw new Error('Could not verify the payment and network fee.');
  }
  const amount = formatUnits(base, decimals, decimals);
  const display = n => `${formatUnits(n, decimals, decimals)} ${SYMBOL[chain]}`;
  const feeLabel = chain === 'evm' ? 'Maximum fee' : 'Network fee';
  const rows = [
    ['Network', CHAIN_META[chain].name],
    ['Amount', display(base)],
    ['To', to], // in full: the row wraps it (WSC 4.20)
    [feeLabel, display(fee)],
    [chain === 'evm' ? 'Maximum total' : 'Total', display(base + fee)],
  ];
  if (chain === 'evm') rows.push(['Gas limit', String(tx.gas)]);
  if (addrCheck?.warning) rows.push(['⚠ Address', 'No checksum (all lower/upper case): a typo cannot be detected. Double-check it.']);
  for (const w of warnings || []) {
    if (w.code === 'recipient_is_contract' || w.code === 'recipient_new_account') rows.push(['⚠ Recipient', w.message]);
  }

  const request = { Id: acct.id, Network: NETWORK[chain], Transaction: tx };
  return {
    chain, to, amount, rows, hw: !!session.hw,
    feeNote: `${feeLabel} ${display(fee)}.` + (chain === 'solana' ? ' Max also leaves rent reserves.' : ''),
    broadcast: async () => {
      if (session.accounts?.[chain] !== acct) throw new Error('The account changed. Review the payment again.');
      if (session.hw) {
        const id = await hwSignAndSend(acct, request);
        return { id, url: explorerUrl(chain, id) };
      }
      // Runs in the confirm-modal click so any committee biometric inside
      // signingKeys has transient activation.
      const wallet = chain === 'solana' ? backend.walletEd : backend.wallet;
      const keys = await signingKeys(wallet);
      const r = await backendRequest('Account:signAndSendTransaction', 'POST', { ...request, Keys: keys });
      const id = r.hash ?? r.txid ?? r.signature ?? r.Hash ?? r.Txid ?? r.Signature;
      return { id, url: explorerUrl(chain, id) };
    },
  };
}

// --- Confirm modal + broadcast --------------------------------------------

function confirmSend(p) {
  // Row values include chain data (e.g. a contract's revert reason) — escape.
  const rows = p.rows.map(([k, v]) => `<div class="kv"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join('');
  openModal(`
    <div class="card-pad stack" style="--gap:18px">
      <div class="eyebrow">${p.hw ? 'Confirm · signed on your hardware wallet' : 'Confirm · signed on this device'}</div>
      <h2 class="title">Review transaction</h2>
      <div id="confirmRecipient" class="stack" style="--gap:10px"></div>
      <div class="panel" style="padding:4px 16px">${rows}</div>
      <div class="err-inline" id="confirmErr"></div>
      <div class="btn-row">
        <button class="btn subtle" type="button" data-close>Cancel</button>
        <button class="btn primary grow" type="button" id="confirmBroadcast" disabled>${p.hw ? 'Continue on device' : 'Sign &amp; broadcast'}</button>
      </div>
    </div>`);

  // Recipient checks (Recipient:check): denylisted blocks the send; a
  // lookalike of a known address (address poisoning) must be acknowledged;
  // a first-time recipient gets a notice. The button stays disabled until
  // the check answers (enabled anyway if it fails: it is advisory).
  const recipientBox = (color, title, body) =>
    `<div class="panel" style="padding:12px 16px;border:2px solid ${color};color:var(--text)">
       <div style="font-weight:700;color:${color}">${title}</div><div style="margin-top:4px">${body}</div></div>`;
  const box = $('#confirmRecipient');
  const btn = $('#confirmBroadcast');
  const recipientReady = (ok) => { btn.disabled = !ok; };
  backendRequest('Recipient:check', 'POST', { Address: p.to, Chain: p.chain }).then((r) => {
    if (!box.isConnected) return;
    if (r.denylisted) {
      box.innerHTML = recipientBox('var(--danger)', 'Known malicious address',
        `This recipient is on the list of known scam addresses${r.denylistLabel ? ` (${esc(r.denylistLabel)})` : ''}. Sending is blocked.`);
      recipientReady(false);
      return;
    }
    let html = '';
    for (const l of r.lookalikes || []) {
      const what = l.source === 'contact' ? `your contact ${esc(l.name || '')}`
        : l.source === 'account' ? 'one of your own accounts' : 'an address you sent to before';
      html += recipientBox('var(--danger)', 'Possible address poisoning',
        `This address looks like ${what} but is <b>different</b>:<br>
         <code style="word-break:break-all">${esc(r.address)}</code> (this one)<br>
         <code style="word-break:break-all">${esc(l.address)}</code> (known)<br>
         Scammers send dust from lookalike addresses so they show up in your history. Compare every character.`);
    }
    if (html) {
      html += `<label style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="confirmLookalikeOk" /> I compared the whole address and want to send to it</label>`;
    }
    if (r.firstTime) {
      html += recipientBox('var(--warn)', 'First-time recipient',
        r.historyCovered ? 'You have not sent to this address before and it is not a saved contact. Check it carefully.'
          : 'This address is not a saved contact, and this browser keeps no send history. Check it carefully.');
    }
    box.innerHTML = html;
    const ack = $('#confirmLookalikeOk');
    if (ack) {
      recipientReady(false);
      ack.onchange = () => recipientReady(ack.checked);
    } else {
      recipientReady(true);
    }
  }).catch(() => recipientReady(true));

  btn.onclick = async () => {
    const cerr = $('#confirmErr');
    cerr.textContent = '';
    btn.disabled = true; btn.textContent = p.hw ? 'Waiting for your device…' : 'Broadcasting…';
    try {
      const { id, url } = await p.broadcast();
      closeModal();
      clearSendForm();
      // `id` is whatever the RPC node returned and `url` is built from it:
      // link only a well-formed tx id on an https explorer, else plain text.
      const txId = String(id ?? '');
      if (TX_ID_RE.test(txId) && /^https:\/\//.test(url || '')) {
        toast('ok', 'Transaction sent',
          `<a href="${esc(url)}" target="_blank" rel="noopener">${esc(short(txId, 14, 12))} ↗</a>`, true);
      } else {
        toast('ok', 'Transaction sent', short(txId, 14, 12));
      }
      setTimeout(refreshAllBalances, 2500);
    } catch (e) {
      // A hardware flow may have replaced (or closed) this modal meanwhile.
      const msg = e.code === 4001 ? 'Cancelled on the device.' : (e.message || String(e));
      if ($('#confirmBroadcast') === btn) {
        cerr.textContent = msg;
        btn.disabled = false; btn.textContent = p.hw ? 'Continue on device' : 'Sign & broadcast';
      } else if (msg !== 'Cancelled.') {
        toast('error', 'Not sent', msg);
      }
    }
  };
}

// ============================================================================
// Reveal recovery phrase (re-confirm with password)
// ============================================================================

function openReveal() {
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow" style="color:var(--warn)">Sensitive</div>
      <h2 class="title">${isKeyVault() ? 'Reveal private key' : 'Reveal recovery phrase'}</h2>
      <p class="subtitle">Confirm your password. Make sure nobody can see your screen.</p>
      <input class="input" id="revealPw" type="password" placeholder="Password" autocomplete="current-password" />
      <div class="err-inline" id="revealErr"></div>
      <div class="btn-row">
        <button class="btn subtle" type="button" data-close>Cancel</button>
        <button class="btn primary grow" type="button" id="revealGo">Reveal</button>
      </div>
    </div>`);
  setTimeout(() => $('#revealPw')?.focus(), 60);

  $('#revealGo').onclick = () => {
    const pw = $('#revealPw').value;
    const blob = localStorage.getItem(STORAGE.vault);
    let phrase;
    try { phrase = vaultDecrypt(blob, pw); }
    catch (err) { $('#revealErr').textContent = err.message; return; }
    if (phrase.startsWith('{')) {
      let doc;
      try { doc = parseKeyVault(phrase); } catch { $('#revealErr').textContent = 'The stored key is unreadable.'; return; }
      return void showRevealedKey(doc);
    }
    showRevealed(phrase);
  };
}

// A key wallet's backup is its private key. Shown in the form other wallets
// import (Wallet:exportSecret on the unlocked wallet: 0x-hex + WIF for
// secp256k1, the base58 keypair for a Solana seed), falling back to the
// stored hex if the session can't produce it.
async function showRevealedKey(doc) {
  let main = (doc.curve === 'secp256k1' ? '0x' : '') + doc.key;
  let label = doc.curve === 'secp256k1' ? 'Hex (MetaMask and most EVM wallets)' : (doc.format === 'seed' ? 'Ed25519 seed, hex' : 'Ed25519 raw scalar, hex');
  let wif = '';
  const wallet = doc.curve === 'ed25519' ? backend.walletEd : backend.wallet;
  if (wallet && session.wcKey) {
    try {
      const r = await backendRequest('Wallet:exportSecret', 'POST', {
        Id: wallet.Id, Keys: [{ Type: 'Password', Id: wallet.Keys[0].Id, Key: session.wcKey }],
      });
      if (r.privateKey) {
        main = r.privateKey;
        if (r.format === 'keypair') label = 'Solana keypair, base58 (Phantom, Solflare)';
        else if (r.format === 'scalar') label = 'Ed25519 raw scalar, hex (libwallet only)';
      }
      wif = r.wif || '';
    } catch { /* keep the stored form */ }
  }
  const fromKeystore = doc.source === 'keystore'
    ? '<p class="note">Imported from a keystore file: this is its decrypted key. The keystore\'s password is not needed to restore it.</p>'
    : '';
  const wifRow = wif
    ? `<div><div class="field-label">WIF (Bitcoin wallets)</div><div class="panel mono" style="word-break:break-all">${esc(wif)}</div></div>`
    : '';
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow">Private key</div>
      <div class="panel warn" style="font-size:12.5px">Anyone with this key controls your funds. Never share it or type it into a website.</div>
      ${fromKeystore}
      ${secretBlur(`<div><div class="field-label">${esc(label)}</div><div class="panel mono" style="word-break:break-all">${esc(main)}</div></div>
      ${wifRow}`)}
      <div class="btn-row">
        <button class="btn ghost" type="button" id="revealToggle" aria-pressed="false">Show</button>
        <button class="btn ghost grow" type="button" id="revealCopy">Copy key</button>
        <button class="btn primary grow" type="button" data-close>Done</button>
      </div>
    </div>`);
  wireSecretBlur();
  $('#revealCopy').onclick = () => copySecret(main, $('#revealCopy'), 'Copy key', 'private key');
}

function showRevealed(phrase) {
  const words = phrase.trim().split(/\s+/);
  const grid = words.map((w, i) =>
    `<div class="seed-word"><span class="n">${i + 1}</span><span class="w">${esc(w)}</span></div>`).join('');
  // With a passphrase in play these words restore a different wallet on their
  // own, so back up the pair or the backup is worthless.
  const ppNote = session.passphrase
    ? `<div class="panel warn" style="font-size:12.5px">This wallet also uses a <strong>BIP-39 passphrase</strong>, which is not shown here and is stored nowhere. These words alone restore a different, empty wallet — you need both.</div>`
    : '';
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow">Recovery phrase</div>
      <div class="panel warn" style="font-size:12.5px">Anyone with these words controls your funds. Never share or type them into a website.</div>
      ${ppNote}
      ${secretBlur(`<div class="seed-grid">${grid}</div>`)}
      <div class="btn-row">
        <button class="btn ghost" type="button" id="revealToggle" aria-pressed="false">Show</button>
        <button class="btn ghost grow" type="button" id="revealCopy">Copy phrase</button>
        <button class="btn primary grow" type="button" data-close>Done</button>
      </div>
    </div>`);
  wireSecretBlur();
  $('#revealCopy').onclick = () => copySecret(phrase, $('#revealCopy'), 'Copy phrase', 'recovery phrase');
}

// A revealed secret starts blurred (shoulder-surfing, screen sharing,
// screenshots): it shows while pressed and held, or after "Show" is clicked.
function secretBlur(inner) {
  return `<div class="secret-blur" id="revealSecret">
    <div class="secret-body">${inner}</div>
    <div class="secret-hint">Hold to reveal · or click Show</div>
  </div>`;
}

function wireSecretBlur() {
  const box = $('#revealSecret');
  const toggle = $('#revealToggle');
  if (!box || !toggle) return;
  const peekOn = e => { e.preventDefault(); box.classList.add('peeking'); };
  const peekOff = () => box.classList.remove('peeking');
  box.addEventListener('pointerdown', peekOn);
  for (const ev of ['pointerup', 'pointerleave', 'pointercancel']) box.addEventListener(ev, peekOff);
  toggle.onclick = () => {
    const shown = box.classList.toggle('shown');
    toggle.textContent = shown ? 'Hide' : 'Show';
    toggle.setAttribute('aria-pressed', String(shown));
  };
}

// ============================================================================
// Modal + toast primitives
// ============================================================================

function openModal(html) {
  $('#modalBox').innerHTML = html;
  $('#modalScrim').classList.add('open');
}
function closeModal() {
  $('#modalScrim').classList.remove('open');
  $('#modalBox').innerHTML = '';
}

// `title` and `detail` are rendered as TEXT. Pass detailIsHtml = true only for
// markup built in this file from already-escaped values.
function toast(kind, title, detail, detailIsHtml = false) {
  const t = el('div', `toast ${kind}`);
  const icon = kind === 'ok'
    ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M20 6L9 17l-5-5" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`
    : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M12 8v5m0 3h.01M12 3l9 16H3l9-16z" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  t.innerHTML = `<span class="ic">${icon}</span><div class="body"><div class="t"></div></div>`;
  $('.t', t).textContent = title;
  if (detail) {
    const d = el('div', 'd');
    if (detailIsHtml) d.innerHTML = detail; else d.textContent = detail;
    $('.body', t).appendChild(d);
  }
  $('#toasts').appendChild(t);
  setTimeout(() => { t.style.transition = 'opacity .4s, transform .4s'; t.style.opacity = '0'; t.style.transform = 'translateY(8px)'; setTimeout(() => t.remove(), 400); }, kind === 'error' ? 8000 : 6000);
}

// ============================================================================
// Number formatting (BigInt-based — no float drift)
// ============================================================================

// Decimal string → integer base units (BigInt). Throws on malformed input.
function toBaseUnits(amountStr, decimals) {
  const s = String(amountStr).trim();
  if (!/^\d*\.?\d*$/.test(s) || s === '' || s === '.') throw new Error('Invalid amount.');
  let [whole, frac = ''] = s.split('.');
  if (frac.length > decimals) throw new Error(`Too many decimal places (max ${decimals}).`);
  frac = frac.padEnd(decimals, '0');
  return BigInt((whole || '0') + frac);
}

// Integer base units (BigInt) → human decimal string, trimmed, capped display.
function formatUnits(units, decimals, maxFrac = 8) {
  const neg = units < 0n;
  let v = neg ? -units : units;
  const base = 10n ** BigInt(decimals);
  const whole = v / base;
  let frac = (v % base).toString().padStart(decimals, '0').slice(0, maxFrac).replace(/0+$/, '');
  const out = frac ? `${whole}.${frac}` : `${whole}`;
  return neg ? '-' + out : out;
}

// ============================================================================
// Clipboard
// ============================================================================

async function copyText(text, btn, restore) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Fallback for insecure contexts.
    const ta = el('textarea'); ta.value = text; document.body.appendChild(ta);
    ta.select(); try { document.execCommand('copy'); } catch {} ta.remove();
  }
  if (btn) {
    const label = btn.querySelector('svg') ? null : restore;
    btn.classList.add('done');
    const original = btn.innerHTML;
    if (btn.classList.contains('copy')) btn.innerHTML = btn.innerHTML.replace('Copy', 'Copied');
    else btn.textContent = 'Copied';
    setTimeout(() => { btn.classList.remove('done'); btn.innerHTML = original; if (label) btn.textContent = label; }, 1400);
  }
}


// Copy a recovery phrase or private key: warn first, then wipe the clipboard
// after CLIPBOARD_CLEAR_MS if it still holds what we put there (checked where
// the browser lets us read it back without a prompt; otherwise it is simply
// overwritten). Locking clears it at once. Clipboard managers and synced
// clipboards may already have kept a copy: the warning says so.
const clip = { secret: null, timer: null, retry: false };

async function copySecret(text, btn, restore, what) {
  const ok = confirm(`Copy your ${what} to the clipboard?\n\n` +
    `Any app or website you paste into can read it, and clipboard history or sync may keep a copy. ` +
    `This wallet clears the clipboard after ${CLIPBOARD_CLEAR_MS / 1000} seconds.`);
  if (!ok) return;
  await copyText(text, btn, restore);
  clip.secret = text;
  clearTimeout(clip.timer);
  clip.timer = setTimeout(clearSecretClipboard, CLIPBOARD_CLEAR_MS);
  toast('ok', 'Copied', `Paste it now: the clipboard is cleared in ${CLIPBOARD_CLEAR_MS / 1000} seconds.`);
}

async function clearSecretClipboard() {
  clearTimeout(clip.timer);
  clip.timer = null;
  const ours = clip.secret;
  if (ours == null) return;
  let current;                     // undefined: we can't read it, so overwrite
  try {
    const perm = await navigator.permissions?.query({ name: 'clipboard-read' });
    if (perm && perm.state === 'granted') current = await navigator.clipboard.readText();
  } catch { current = undefined; }
  if (current !== undefined && current !== ours) { clip.secret = null; return; } // the user copied something else since
  try {
    await navigator.clipboard.writeText('');
    clip.secret = null;
  } catch {
    // Writing needs the page focused (e.g. it is in a background tab): try
    // again as soon as it is.
    if (!clip.retry) {
      clip.retry = true;
      window.addEventListener('focus', () => { clip.retry = false; clearSecretClipboard(); }, { once: true });
    }
  }
}

// ============================================================================
// Password strength (libwallet Password:check, advisory meter)
// ============================================================================

// The meter and the reasons come from the same policy that finishSetup and
// encrypt_blob enforce. Length counts more than character classes.
let strengthSeq = 0;
async function renderStrength(pw) {
  const wrap = $('#strengthWrap');
  const seq = ++strengthSeq;
  if (!pw) { wrap.hidden = true; return; }
  let v;
  try { v = await passwordCheck(pw); } catch { return; }
  if (seq !== strengthSeq) return; // typed on since
  wrap.hidden = false;
  const score = Math.max(0, Math.min(4, Number(v.Strength) || 0));
  const pct = [8, 30, 55, 78, 100][score];
  const colors = ['#F0616D', '#F0616D', '#E7B44C', '#8E96FF', '#35C88E'];
  const notes  = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];
  $('#strengthFill').style.width = pct + '%';
  $('#strengthFill').style.background = colors[score];
  $('#strengthNote').textContent = v.Ok ? notes[score] : `${notes[score]} · ${passwordReasons(v)}`;
}

// ============================================================================
// Static event wiring
// ============================================================================

function wireStaticEvents() {
  // WASM load error → retry (was an inline onclick; the CSP forbids those)
  $('#btnWasmRetry').addEventListener('click', () => location.reload());

  // Topbar lock
  $('#btnLock').onclick = lock;
  wireAutoLock();

  // --- Onboarding: choose ---
  $$('#screen-onboarding [data-go]').forEach(b => b.onclick = () => {
    const go = b.dataset.go;
    onboardDraft.mnemonic = null; // fresh phrase each time create is entered
    onboardDraft.key = null;
    goStep(go);
    if (go === 'import') setTimeout(() => $('#importPhrase').focus(), 60);
  });
  $$('#screen-onboarding [data-back]').forEach(b => b.onclick = () => goStep(b.dataset.back));

  // Developer entry: open the on-device MPC backend console (passkeys / TSS)
  // without first creating a walletcore wallet; and the way back.
  $('#openBackendConsole').onclick = openBackendConsole;
  $$('#screen-onboarding [data-hw]').forEach(b => { b.onclick = () => openHardwareArea(b.dataset.hw); });
  $$('#hwDevice [data-hw]').forEach(b => { b.onclick = () => hardwareSelect(b.dataset.hw); });
  $('#lgBackToSetup').onclick = () => { setConsoleMode(false); showScreen('onboarding'); goStep('hardware'); };
  $('#bkBackToSetup').onclick = () => { setConsoleMode(false); showScreen('onboarding'); goStep('choose'); };

  // --- Create: word count toggle ---
  $$('#wordCount button').forEach(b => b.onclick = () => {
    $$('#wordCount button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
    onboardDraft.words = Number(b.dataset.words);
    onboardDraft.mnemonic = null;
    renderSeed();
  });

  // --- Create: reveal cover ---
  const lift = () => $('#sealCover').classList.add('lifted');
  $('#sealCover').onclick = lift;
  $('#sealCover').onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); lift(); } };

  $('#copySeed').onclick  = () => copySecret(onboardDraft.mnemonic || '', $('#copySeed'), 'Copy phrase', 'recovery phrase');
  $('#regenSeed').onclick = () => { onboardDraft.mnemonic = null; renderSeed(); };
  $('#savedConfirm').onchange = e => $('#createContinue').disabled = !e.target.checked;

  // A new wallet has no funds to recognise, so a mistyped passphrase can't be
  // caught by a balance — the only defence is typing it twice.
  $('#createPassphrase').oninput = () => {
    $('#createPassphraseConfirmRow').classList.toggle('hidden', !$('#createPassphrase').value);
    $('#createErr').textContent = '';
  };
  $('#createContinue').onclick = () => {
    const pp = $('#createPassphrase').value;
    if (pp && pp !== $('#createPassphraseConfirm').value) {
      $('#createErr').textContent = 'Passphrases do not match.';
      return;
    }
    onboardDraft.passphrase = pp;
    goStep('password');
  };

  // --- Import ---
  // The phrase as libwallet wants it: single-spaced and lowercase.
  const importPhraseValue = () =>
    $('#importPhrase').value.trim().replace(/\s+/g, ' ').toLowerCase();

  // Peek as soon as there is a valid phrase AND a passphrase to disambiguate.
  const importPeek = () => peekUpdate(
    $('#importPeek'), $('#importPassphrase').value,
    () => {
      const phrase = importPhraseValue();
      try { return wasm.validate_mnemonic(phrase) ? phrase : null; } catch { return null; }
    },
    'Enter a valid recovery phrase to preview this passphrase.');
  $('#importPassphrase').oninput = importPeek;
  $('#importPhrase').oninput = () => { if ($('#importPassphrase').value) importPeek(); };

  // --- Import: private key ---
  $$('#importMode button').forEach(b => b.onclick = () => {
    setImportMode(b.dataset.mode);
    setTimeout(() => $(b.dataset.mode === 'key' ? '#importKey' : '#importPhrase').focus(), 30);
  });
  $('#importKey').oninput = keyChanged;
  $('#importKeyFileBtn').onclick = () => $('#importKeyFile').click();
  $('#importKeyFile').onchange = e => keyLoadFile(e.target.files?.[0]);
  $('#importKeyClear').onclick = () => { keyReset(); $('#importKey').focus(); };
  const keyArea = $('#importKey');
  keyArea.addEventListener('dragover', e => { e.preventDefault(); keyArea.classList.add('dropping'); });
  keyArea.addEventListener('dragleave', () => keyArea.classList.remove('dropping'));
  keyArea.addEventListener('drop', e => {
    e.preventDefault();
    keyArea.classList.remove('dropping');
    const f = e.dataTransfer?.files?.[0];
    if (f) keyLoadFile(f);
  });
  $('#importKeyDecrypt').onclick = keyDecrypt;
  $('#importKeyPassword').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); keyDecrypt(); } };
  $$('#importKeyCurve button').forEach(b => b.onclick = () => { keyDraft.curve = b.dataset.curve; keyDraft.encoding = null; keyRender(); });
  $$('#importKeyKind button').forEach(b => b.onclick = () => { keyDraft.kind = b.dataset.kind; keyRender(); });
  $('#importKeyEnc').addEventListener('click', e => {
    const b = e.target.closest('[data-enc]');
    if (b) { keyDraft.encoding = b.dataset.enc; keyRender(); }
  });

  $('#importContinue').onclick = () => {
    if (importMode() === 'key') return void keyContinue();
    const phrase = importPhraseValue();
    const err = $('#importErr');
    err.textContent = '';
    if (!phrase) { err.textContent = 'Enter your recovery phrase.'; return; }
    let ok = false;
    try { ok = wasm.validate_mnemonic(phrase); } catch (e) { err.textContent = e.message || String(e); return; }
    if (!ok) { err.textContent = 'That phrase is not a valid BIP-39 mnemonic.'; return; }
    onboardDraft.mnemonic = phrase;
    onboardDraft.key = null;
    onboardDraft.passphrase = $('#importPassphrase').value;
    goStep('password');
  };

  // --- Password step ---
  $('#pwNew').oninput = e => renderStrength(e.target.value);
  $('#finishSetup').onclick = finishSetup;
  $('#pwConfirm').onkeydown = e => { if (e.key === 'Enter') finishSetup(); };

  // Show/hide password toggles
  $$('[data-toggle]').forEach(b => b.onclick = () => {
    const input = $('#' + b.dataset.toggle);
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    b.textContent = show ? 'Hide' : 'Show';
  });

  // --- Unlock ---
  $('#unlockForm').onsubmit = e => {
    e.preventDefault();
    tryUnlock($('#pwUnlock').value, $('#passphraseUnlock').value);
  };
  // Live preview: the passphrase drives it, and the password is only consulted
  // (an expensive unwrap) once there is a passphrase worth previewing.
  const unlockPeek = () => peekUpdate(
    $('#unlockPeek'), $('#passphraseUnlock').value,
    () => peekVaultMnemonic($('#pwUnlock').value),
    'Enter your password to preview this passphrase.');
  $('#passphraseUnlock').oninput = unlockPeek;
  // On change (the password field left), not on input: every unwrap goes
  // through the wrong-password backoff, and the prefixes of a password being
  // typed are not guesses — a pause while typing must not count as one.
  $('#pwUnlock').onchange = () => { if ($('#passphraseUnlock').value) unlockPeek(); };
  // Any edit of the password (cleared, retyped) drops the unwrap made with the
  // old one; so does leaving the page (hidden, switched away from, unloaded).
  $('#pwUnlock').addEventListener('input', peekForgetVault);
  window.addEventListener('blur', peekForgetVault);
  window.addEventListener('pagehide', peekForgetVault);
  document.addEventListener('visibilitychange', () => { if (document.hidden) peekForgetVault(); });
  $('#forgetFromUnlock').onclick = () => confirmRemove();

  // --- MPC unlock (on-device committee wallet) ---
  // The button handler runs WebAuthn directly in this click task (no setTimeout)
  // so the passkey derivation keeps its transient user activation.
  $('#mpcUnlockBtn').onclick = mpcUnlock;
  $('#mpcForget').onclick = mpcForget;
  $('#mpcUnlockPw').onkeydown = e => { if (e.key === 'Enter') mpcUnlock(); };

  // --- Dashboard: tabs ---
  $$('.tabs button').forEach(b => b.onclick = () => {
    $$('.tabs button').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
    $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === b.dataset.tab));
    if (b.dataset.tab === 'backend') backendOpen();
    if (b.dataset.tab === 'ledger') { backendOpen(); hardwareSelect(hardware.device); }
  });

  wireBackendEvents();

  // --- Dashboard: accounts ---
  $('#refreshBalances').onclick = refreshAllBalances;
  $('#revealPhrase').onclick = openReveal;
  // MPC-backed dashboards forget the on-device committee record (its own
  // confirm + onboarding fallback); walletcore wallets clear the vault.
  $('#removeWallet').onclick = () => session.hw ? hwDisconnect() : session.mpc ? mpcForget() : confirmRemove();

  // Copy buttons (event delegation for dynamically-rendered addresses)
  $('#assetList').addEventListener('click', e => {
    const rc = e.target.closest('[data-receive]');
    if (rc) return void openReceive(rc.dataset.receive);
    if (e.target.closest('[data-hw-add]')) {
      $$('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.tab === 'ledger'));
      $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === 'ledger'));
      return void hardwareSelect(hardware.device);
    }
    const btn = e.target.closest('[data-copy]');
    if (btn) copyText(btn.dataset.copy, btn);
  });

  // --- Dashboard: send ---
  $('#sendChain').onchange = onSendChainChange;
  $('#sendTo').oninput = () => invalidateSend();
  $('#sendAmount').oninput = () => invalidateSend(true);
  $('#sendMax').onclick = () => prepareSendForm(true);
  $('#sendSubmit').onclick = () => prepareSendForm(false);

  // --- Modal dismiss ---
  $('#modalScrim').addEventListener('click', e => {
    if (e.target.id === 'modalScrim' || e.target.closest('[data-close]')) closeModal();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
}

// ============================================================================
// Backend demo — the REAL libwallet request API, running in-browser via WASM.
//
// This is fully additive and independent of the walletcore wallet above: it
// opens its own in-memory libwallet session (SQLite DB + TSS engine + handlers,
// all compiled to WASM) and drives it with the same {path,verb,params} request
// contract the Dart client uses. Nothing here touches the persistent vault.
//
// Request shapes below are mirrored from dart/lib/src/api/*.dart:
//   Info:version            → info_api.dart      version()
//   Wallet (POST)           → wallet_api.dart    create()  (1-of-3 committee)
//   Wallet (GET)            → wallet_api.dart    list()
//   Network (GET)           → network_api.dart   list()
//   Account (POST)          → account_api.dart   create()
//   Account/<id>:signMessage→ account_api.dart   signMessage()
// ============================================================================

const backend = {
  handle:   null,   // libwallet session handle (u32)
  ready:    false,
  wallet:   null,   // last created Wallet object (has .Keys for signing) — secp256k1 primary (EVM + BTC)
  walletEd: null,   // paired ed25519 Wallet from the same committee (Solana); set by Wallet:multiCreate
  password: null,   // share password for the created wallet (session-only)
  passkey:  null,   // {credentialId,salt} when the wallet's shares are passkey-PRF-sealed
  mpc: null,        // {credentialId,saltFirst,mode,saltSecond,password} for a passkey-2FA committee:
                    //   mode 'password' → [Password(prf.first), Password(password), RemoteKey]
                    //   mode 'passkey'  → [Password(prf.first), Password(prf.second), RemoteKey] (no password)
  accounts: [],     // derived Account objects
  clientId: null,   // configured Sec-ClientId (Info:setWalletInfo), for RemoteKey 2FA
  rk: {             // RemoteKey 2FA creation flow state
    session:  null, // session id from RemoteKey:new, consumed by RemoteKey:validate
    resource: null, // "crwsv-…" RemoteKey resource from RemoteKey:validate
    passkeyCredId: null // rawId of the passkey enrolled against this RemoteKey (reused for dual-PRF create)
  }
};

// Fixed Client ID (AtOnline appId) — the app registered on the server for this
// wallet's origin (karpeleslab.github.io). It selects the WalletSign 2FA
// email/SMS branding AND the WebAuthn RP-ID/origin the server issues, so passkey
// (Role B) verification only succeeds when the wallet is served from that
// origin. Applied automatically; NOT user-overridable.
const BK_CLIENT_ID = 'oaap-fz65wz-jaoj-b5hf-wonj-do54q5au';

// localStorage key for the persisted on-device MPC wallet. We store the
// backend's OWN encrypted backup blob (from Wallet:backup) — the committee
// shares stay sealed inside it exactly as the backend wrote them — plus the
// non-secret WebAuthn material (credentialId + PRF salts + mode) needed to
// re-derive the passkey secrets at unlock. The password is NEVER stored.
const BK_MPC_LS = 'libwallet.mpc.wallet';

// Persist the current backend wallet so it survives a reload. Backs it up via
// the backend's Wallet:backup (returns an ARRAY [{filename,data}]) and records
// the passkey material from backend.mpc (if any). No-ops without a wallet.
async function saveMpcWallet() {
  if (!backend.wallet) return;
  try {
    // Back up BOTH curves of the committee (secp256k1 primary + paired ed25519).
    const ids = [backend.wallet.Id, backend.walletEd?.Id].filter(Boolean);
    const wallets = [];
    for (const id of ids) {
      const arr = await backendRequest('Wallet:backup', 'POST', { Id: id });
      const entry = Array.isArray(arr) ? arr[0] : arr;
      if (entry && entry.data) wallets.push({ walletId: id, filename: entry.filename, data: entry.data });
    }
    if (!wallets.length) return;
    const rec = {
      wallets,                                  // [{walletId,filename,data}, …] — secp first, ed second
      primaryId: backend.wallet.Id,
      // Cache the derived on-chain addresses so unlock skips re-deriving. Set at
      // create time (session.addresses = await deriveMpcAddresses()) before this
      // runs; null-safe for any legacy caller that hasn't populated them.
      addresses: session.addresses || null,
      mpc: backend.mpc ? {
        credentialId: bufToB64url(backend.mpc.credentialId),
        saltFirst: bufToB64url(backend.mpc.saltFirst),
        saltSecond: backend.mpc.saltSecond ? bufToB64url(backend.mpc.saltSecond) : null,
        mode: backend.mpc.mode,
      } : null,
    };
    try { localStorage.setItem(BK_MPC_LS, JSON.stringify(rec)); } catch {}
  } catch (e) {
    // Persistence is best-effort; a backup failure must not break wallet create.
    bkLog('err', 'saveMpcWallet: ' + (e.message || e));
  }
}

// Read the persisted MPC record (or null if absent/corrupt).
function readMpcRecord() {
  try { return JSON.parse(localStorage.getItem(BK_MPC_LS)); }
  catch { return null; }
}

// Derive the committee's on-chain addresses (index 0) via Account:create. The
// secp256k1 wallet yields the EVM + Bitcoin addresses; the paired ed25519 wallet
// (if any) yields Solana. Account POST returns the created Account object with an
// .Address field (see backendCreateAccount / backendAccountCardHtml, which read
// a.Address). Deterministic for a given wallet + type + index.
async function deriveMpcAddresses() {
  const wid = backend.wallet.Id;
  const [evm, btc] = await Promise.all([
    backendRequest('Account', 'POST', { Name: '', Wallet: wid, Type: 'ethereum', Index: 0 }),
    backendRequest('Account', 'POST', { Name: '', Wallet: wid, Type: 'bitcoin', Index: 0 }),
  ]);
  let sol = null;
  if (backend.walletEd) sol = await backendRequest('Account', 'POST', { Name: '', Wallet: backend.walletEd.Id, Type: 'solana', Index: 0 });
  // Capture the created Account Ids alongside the addresses: committee send
  // (Account:signTransaction) needs the account Id. Deterministic per
  // wallet+type+index, so this is re-derivable on every unlock (not persisted).
  session.mpcAccounts = {
    evm:     { id: evm.Id, address: evm.Address },
    bitcoin: { id: btc.Id, address: btc.Address },
    solana:  sol ? { id: sol.Id, address: sol.Address } : null,
  };
  // session.accounts is the unified chain → {id, address} map used by balance
  // and preview (same shape for both wallet types); for MPC it is the committee
  // accounts, so balance/preview and committee send share the same account Ids.
  session.accounts = session.mpcAccounts;
  return { evm: evm.Address, bitcoin: btc.Address, solana: sol ? sol.Address : null };
}

// Enter the REAL dashboard (Accounts/Send/Settings) backed by the MPC committee.
// Reuses renderAccounts / refreshAllBalances by populating session.addresses —
// always derived live from the restored wallet.
async function enterMpcDashboard() {
  session.mnemonic = null;      // MPC has no single mnemonic
  session.privkey = null;
  session.passphrase = null;    // (nor a BIP-39 passphrase)
  session.mpc = true;           // dashboard is backed by the MPC committee
  session.hw = null;
  // Always derive: this populates session.mpcAccounts (the Account Ids committee
  // send needs), which the cached record does not carry. Display the freshly
  // derived addresses, never the record's cached copy: localStorage is shared
  // with every other site on this origin, so a cached address is not trusted
  // to be the one this wallet actually controls.
  await loadChainMeta();
  session.addresses = await deriveMpcAddresses();
  setConsoleMode(false);        // all wallet tabs visible
  applyMpcGuards();
  // Default to the Accounts tab.
  $$('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.tab === 'accounts'));
  $$('.tabpane').forEach(p => p.classList.toggle('on', p.dataset.pane === 'accounts'));
  renderAccounts();
  onSendChainChange();
  showScreen('dashboard');
  refreshAllBalances();
}

// Only a software wallet has a locally stored secret to reveal.
function applyMpcGuards() {
  const mpc = !!session.mpc;
  // --- Settings: reveal recovery phrase is walletcore-only ---
  const reveal = $('#revealPhrase');
  if (reveal) {
    reveal.classList.toggle('hidden', mpc || !!session.hw);
    reveal.textContent = session.privkey ? 'Reveal private key' : 'Reveal recovery phrase';
  }
}

// Prepare the MPC unlock screen for the stored wallet: password-mode wallets
// (and legacy plain-password wallets with no passkey material) show a password
// field; passkey-mode wallets hide it. Adjust the button copy accordingly.
function prepareMpcUnlock() {
  const rec = readMpcRecord();
  const pwRow = $('#mpcUnlockPwRow');
  const pw = $('#mpcUnlockPw');
  const btn = $('#mpcUnlockBtn');
  const err = $('#mpcUnlockErr');
  if (err) err.textContent = '';
  if (pw) pw.value = '';
  // rec.mpc null → a plain-password wallet (no passkey); rec.mpc.mode
  // 'password' → passkey seals share 1, a password seals share 2.
  const needsPw = !rec || !rec.mpc || rec.mpc.mode === 'password';
  const hasPasskey = !!(rec && rec.mpc);
  if (pwRow) pwRow.classList.toggle('hidden', !needsPw);
  if (pw) pw.disabled = !needsPw;
  if (btn) btn.textContent = hasPasskey ? 'Unlock with passkey' : 'Unlock';
}

// Restore + unlock the persisted MPC wallet. Wired to #mpcUnlockBtn and runs in
// the click task so WebAuthn keeps its transient user activation.
async function mpcUnlock() {
  const err = $('#mpcUnlockErr');
  const btn = $('#mpcUnlockBtn');
  err.textContent = '';
  const rec = readMpcRecord();
  if (!rec) { err.textContent = 'No stored wallet to unlock.'; return; }

  // Password-mode (and plain-password) wallets require a non-empty password
  // BEFORE we touch WebAuthn / the backend.
  const needsPw = !rec.mpc || rec.mpc.mode === 'password';
  const pwValue = $('#mpcUnlockPw').value || '';
  if (needsPw && !pwValue) { err.textContent = 'Enter your password.'; return; }

  btn.disabled = true; btn.textContent = 'Unlocking…';
  try {
    // 1. Ensure the backend session is open.
    if (backend.handle == null) backendOpen();
    // 2. Restore the sealed wallet blob(s) into the in-memory DB. Newer records
    //    hold BOTH curves in rec.wallets; older single-wallet records carry a
    //    top-level walletId/filename/data (backward compat).
    const wallets = rec.wallets || (rec.walletId ? [{ walletId: rec.walletId, filename: rec.filename, data: rec.data }] : []);
    const primaryId = rec.primaryId || rec.walletId;
    for (const wj of wallets) {
      await backendRequest('Wallet:restore', 'POST', { files: [{ filename: wj.filename, data: wj.data }] });
    }
    // 3. Load both restored wallet objects (each carries .Keys for signing).
    backend.wallet = await backendRequest('Wallet', 'GET', { Id: primaryId });
    const otherId = wallets.map(w => w.walletId).find(id => id && id !== primaryId);
    backend.walletEd = otherId ? await backendRequest('Wallet', 'GET', { Id: otherId }) : null;
    // 4. Rebuild the in-session unlock material from the record.
    backend.passkey = null;
    if (rec.mpc) {
      backend.mpc = {
        credentialId: new Uint8Array(b64urlToBuf(rec.mpc.credentialId)),
        saltFirst: new Uint8Array(b64urlToBuf(rec.mpc.saltFirst)),
        saltSecond: rec.mpc.saltSecond ? new Uint8Array(b64urlToBuf(rec.mpc.saltSecond)) : null,
        mode: rec.mpc.mode,
        password: (rec.mpc.mode === 'password' ? (pwValue || null) : null),
      };
      backend.password = null;
      // 5. Validate the unlock now so a wrong passkey/password fails clearly:
      //    derive the passkey secret(s) once (one biometric gesture). This is
      //    the same derivation signMessage uses, so success proves the passkey.
      try {
        await passkeyDeriveTwo(
          backend.mpc.credentialId,
          backend.mpc.saltFirst,
          backend.mpc.saltSecond ?? backend.mpc.saltFirst
        );
      } catch {
        throw new Error('Passkey/wallet unlock failed');
      }
    } else {
      // Plain-password wallet: no passkey material. Accept the password (it can
      // only be validated by actually signing).
      backend.mpc = null;
      backend.password = pwValue;
    }
    // 6. Reset derived accounts and surface the restored wallet in the console.
    backend.accounts = [];
    $('#bkAccountList').innerHTML = '';
    $('#bkCreateAccount').disabled = false;
    refreshSignAccounts();
    // Land in the real MPC dashboard (Accounts/Send/Settings), not the console.
    // Addresses are derived on the spot from the restored wallet.
    await enterMpcDashboard();
    toast('ok', 'Wallet unlocked', 'Your on-device MPC wallet was restored and is ready to sign.');
  } catch (e) {
    err.textContent = e.message || String(e);
  } finally {
    btn.disabled = false;
    prepareMpcUnlock(); // restores the correct button label
  }
}

// Forget the persisted MPC wallet and fall back to onboarding.
function mpcForget() {
  if (!confirm('Forget this wallet on this device? You can only restore it from its backup or recovery material.')) return;
  localStorage.removeItem(BK_MPC_LS);
  backend.wallet = null;
  backend.walletEd = null;
  backend.mpc = null;
  // Clear any live MPC dashboard session too (when forgotten from the dashboard).
  session.mpc = false;
  session.mnemonic = null;
  session.passphrase = null;
  session.addresses = null;
  session.accounts = null;
  clearSendForm();
  showScreen('onboarding');
  goStep('choose');
}

// UTF-8 string → standard base64 (for Account:signMessage Message param).
function b64utf8(str) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(str)));
}

// Backend-pane alias of esc(): also escapes quotes, since it is used inside
// attribute values (title="…", data-copy="…", value="…").
function bkEsc(s) {
  return esc(s);
}

function bkStatus(kind, text) {
  const pill = $('#bkStatus');
  pill.className = 'bk-status' + (kind ? ' ' + kind : '');
  $('#bkStatusText').textContent = text;
}

// Append one line to the event tape. kind ∈ req|res|evt|err.
function bkLog(kind, msg) {
  const log = $('#bkLog');
  const row = el('div', 'row ' + kind);
  const tag = { req: 'request', res: 'result', evt: 'event', err: 'error' }[kind] || kind;
  row.innerHTML = `<span class="tag">${tag}</span><span class="msg">${bkEsc(msg)}</span>`;
  log.appendChild(row);
  log.scrollTop = log.scrollHeight;
  // Cap the tape so a long session doesn't grow unbounded.
  while (log.childElementCount > 200) log.removeChild(log.firstChild);
}

// Core call: serialise {path,verb,params}, dispatch (async), parse the
// envelope. Logs both sides to the tape. Throws on an error envelope.
async function backendRequest(path, verb = 'GET', params) {
  if (backend.handle == null) throw new Error('Backend session not initialised.');
  const reqObj = { path, verb };
  if (params !== undefined) reqObj.params = params;
  bkLog('req', `${verb} ${path}`);
  const raw = await wasm.libwallet_request(backend.handle, JSON.stringify(reqObj));
  let env;
  try { env = JSON.parse(raw); }
  catch { bkLog('err', 'unparseable response'); throw new Error('Backend returned invalid JSON.'); }
  if (env.result === 'error') {
    bkLog('err', `${env.code || ''} ${env.error || 'error'}`.trim());
    const e = new Error(env.error || 'Backend error'); e.code = env.code; e.details = env.details; throw e;
  }
  bkLog('res', `${path} · ${typeof env.data === 'object' ? 'ok' : String(env.data)}`);
  return env.data;
}

// Lazily open the session the first time the tab is shown.
function backendOpen() {
  if (backend.ready || backend.handle != null) return;
  try {
    backend.handle = wasm.libwallet_init();
  } catch (err) {
    bkStatus('err', 'init failed');
    bkLog('err', 'libwallet_init: ' + (err.message || err));
    return;
  }
  // Stream backend-emitted events (e.g. wallet:created) onto the tape.
  try {
    wasm.libwallet_set_event_callback(backend.handle, json => {
      let name = 'event';
      try { const e = JSON.parse(json); name = e.event || 'event'; } catch {}
      bkLog('evt', name + ' · ' + json);
      if (name === 'ledger:progress') { try { ledgerProgress(JSON.parse(json).data); } catch {} }
      if (name === 'airgap:sign') { try { airgapSignEvent(JSON.parse(json).data); } catch {} }
      if (name === 'catcard:pair' || name === 'catcard:waiting') { try { catcardEvent(name, JSON.parse(json).data); } catch {} }
    });
  } catch { /* callback wiring is best-effort */ }

  backend.ready = true;
  bkStatus('live', 'session #' + backend.handle);
  bkLog('evt', 'session opened · in-memory DB');

  // Prove the real backend answers, then show the seeded state.
  loadBackendVersion();
  backendListNetworks();
  backendListWallets();

  // Apply the fixed Tibane Client ID (Info:setWalletInfo). Not overridable.
  applyClientId();
}

// Reflect whether a Client ID is configured (gates the RemoteKey 2FA flow).
function bkClientIdState(set) {
  const pill = $('#bkClientIdState');
  pill.className = 'bk-status' + (set ? ' live' : '');
  $('#bkClientIdStateText').textContent = set ? 'set' : 'not set';
  $('#bkRkSend').disabled = !set;
}

// Info:setWalletInfo {ClientId} — register the fixed Tibane Client ID (it
// selects the WalletSign 2FA branding). Not user-overridable.
async function applyClientId() {
  const err = $('#bkClientIdErr');
  err.textContent = '';
  try {
    await backendRequest('Info:setWalletInfo', 'POST', { ClientId: BK_CLIENT_ID });
    backend.clientId = BK_CLIENT_ID;
    bkClientIdState(true);
  } catch (e) {
    err.textContent = e.message || String(e);
    bkClientIdState(false);
  }
}

// Step 1 — RemoteKey:new {email|number}: start a 2FA session. Routes SMS vs
// email on whether the value contains '@'.
async function backendRkSend() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!backend.clientId) { err.textContent = 'Set a Client ID above first.'; return; }
  const target = $('#bkRkTarget').value.trim();
  if (!target) { err.textContent = 'Enter an email or phone number.'; return; }
  const params = target.includes('@') ? { email: target } : { number: target };
  const btn = $('#bkRkSend');
  btn.disabled = true; btn.textContent = 'Sending…';
  bkStatus('busy', 'RemoteKey:new…');
  try {
    const data = await backendRequest('RemoteKey:new', 'POST', params);
    // The WalletSign backend owns the response shape; the session identifier is
    // passed verbatim to validate. Be forgiving about its exact key.
    backend.rk.session = (data && (data.session ?? data.Session)) ?? data;
    $('#bkRkStep2').classList.remove('hidden');
    bkStatus('live', 'code sent · #' + backend.handle);
    toast('ok', 'Code sent', 'Enter the verification code you received.');
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'RemoteKey:new failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Send code';
  }
}

// Step 2 — RemoteKey:validate {session, code}: verify the 2FA code. On success
// the response carries {RemoteKey: "crws-…:crwsv-…"}.
async function backendRkVerify() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!backend.rk.session) { err.textContent = 'Request a code first.'; return; }
  const code = $('#bkRkCode').value.trim();
  if (!code) { err.textContent = 'Enter the verification code.'; return; }
  const btn = $('#bkRkVerify');
  btn.disabled = true; btn.textContent = 'Verifying…';
  bkStatus('busy', 'RemoteKey:validate…');
  try {
    const data = await backendRequest('RemoteKey:validate', 'POST', { session: backend.rk.session, code });
    const resource = (data && (data.RemoteKey ?? data.remoteKey)) ?? data;
    if (!resource) throw new Error('No RemoteKey in response.');
    backend.rk.resource = resource;
    $('#bkRkStep3').classList.remove('hidden');
    bkStatus('live', '2FA verified · #' + backend.handle);
    toast('ok', '2FA verified', 'RemoteKey issued — name your wallet and create it.');
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'RemoteKey:validate failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Verify';
  }
}

// Step 3 — Wallet POST with two local Password shares + one RemoteKey share.
async function backendRkCreate() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!backend.rk.resource) { err.textContent = 'Verify the 2FA code first.'; return; }
  const name = $('#bkRkName').value.trim() || 'Browser 2FA wallet';
  const pw = $('#bkRkPw').value;
  if (pw.length < 8) { err.textContent = 'Password must be at least 8 characters.'; return; }
  const btn = $('#bkRkCreate');
  btn.disabled = true; btn.textContent = 'Running keygen…';
  bkStatus('busy', 'TSS keygen (2FA)…');
  // Defer so the button state paints before the local keygen work.
  setTimeout(async () => {
    try {
      const keys = [
        { Type: 'Password',  Key: pw },
        { Type: 'Password',  Key: pw },
        { Type: 'RemoteKey', Key: backend.rk.resource }
      ];
      // multiCreate builds a PAIR of committees (secp256k1 + ed25519) from the
      // SAME key shares — one committee, two curves (EVM/BTC + Solana).
      const pair = await backendRequest('Wallet:multiCreate', 'POST', { Name: name, Keys: keys });
      const w = pair.secp256k1 ?? pair.Secp256k1;
      const wEd = pair.ed25519 ?? pair.Ed25519;
      backend.wallet = w;
      backend.walletEd = wEd || null;
      backend.password = pw;
      backend.accounts = [];
      $('#bkAccountList').innerHTML = '';
      $('#bkCreateAccount').disabled = false;
      refreshSignAccounts();

      bkStatus('live', '2FA wallet created · #' + backend.handle);
      toast('ok', '2FA wallet created', 'Self-custody wallet with a server-held RemoteKey share.');
      backendListWallets();
      // Derive addresses BEFORE the backup so the record captures them, then land
      // in the real MPC dashboard (not the Backend console).
      session.addresses = await deriveMpcAddresses();
      await saveMpcWallet();
      await enterMpcDashboard();
    } catch (e) {
      err.textContent = e.message || String(e);
      bkStatus('err', '2FA keygen failed');
    } finally {
      btn.disabled = false; btn.textContent = 'Create wallet';
    }
  }, 30);
}

// Step 3 (passkey) — build a three-factor committee sealed by ONE passkey plus
// the verified RemoteKey. DEFAULT (three distinct factors):
//   [Password(prf.first), Password(<entered password>), RemoteKey(resource)]
// OPT-OUT ("No password", #bkRkNoPassword checked, weaker):
//   [Password(prf.first), Password(prf.second), RemoteKey(resource)]
// where prf.first/second come from one biometric (two distinct PRF salts). The
// RemoteKey (from the 2FA verify) authorizes the server-held share. All WebAuthn
// runs directly in this click task (no setTimeout).
async function backendRkCreatePasskey() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!passkeyAvailable()) { err.textContent = 'Passkeys are unavailable in this browser.'; return; }
  if (!backend.rk.resource) { err.textContent = 'Verify the 2FA first.'; return; }
  const name = $('#bkRkName').value.trim() || 'Browser 2FA wallet';
  const noPassword = !!($('#bkRkNoPassword') && $('#bkRkNoPassword').checked);
  const pw = $('#bkRkPw').value;
  if (!noPassword && pw.length < 8) { err.textContent = 'Password must be at least 8 characters (or check “No password”).'; return; }
  const btn = $('#bkRkCreatePasskey');
  btn.disabled = true; btn.textContent = 'Waiting for passkey…';
  bkStatus('busy', 'passkey keygen (2FA)…');
  try {
    // Reuse the passkey enrolled against this RemoteKey; if the user never
    // enrolled one, register a fresh PRF-capable passkey now.
    let credId = backend.rk.passkeyCredId;
    if (!credId) credId = await passkeyRegisterLocal(name);
    // Share 1 is always the passkey's prf.first (one biometric gesture).
    const saltFirst = bkRandBytes(32);
    let secret1Hex, secret2Hex, saltSecond = null;
    if (noPassword) {
      // Weaker: both local shares from the same passkey, two distinct salts.
      saltSecond = bkRandBytes(32);
      ({ secret1Hex, secret2Hex } = await passkeyDeriveTwo(credId, saltFirst, saltSecond));
    } else {
      // Default: passkey seals share 1, the entered password seals share 2.
      ({ secret1Hex } = await passkeyDeriveTwo(credId, saltFirst, saltFirst));
    }
    btn.textContent = 'Running keygen…'; bkStatus('busy', 'TSS keygen (2FA)…');
    const share2Key = noPassword ? secret2Hex : pw;
    const keys = [
      { Type: 'Password',  Key: secret1Hex },
      { Type: 'Password',  Key: share2Key },
      { Type: 'RemoteKey', Key: backend.rk.resource }
    ];
    // multiCreate builds a PAIR of committees (secp256k1 + ed25519) from the
    // SAME key shares — one committee, two curves (EVM/BTC + Solana).
    const pair = await backendRequest('Wallet:multiCreate', 'POST', { Name: name, Keys: keys });
    const w = pair.secp256k1 ?? pair.Secp256k1;
    const wEd = pair.ed25519 ?? pair.Ed25519;
    backend.wallet = w;
    backend.walletEd = wEd || null;
    backend.password = null;
    backend.passkey = null;
    // Keep the credential, salt(s) and (for the default) the password so signing
    // can re-derive both local-share secrets.
    backend.mpc = {
      credentialId: credId,
      saltFirst,
      mode: noPassword ? 'passkey' : 'password',
      saltSecond: noPassword ? saltSecond : null,
      password: noPassword ? null : pw
    };
    backend.accounts = [];
    $('#bkAccountList').innerHTML = '';
    $('#bkCreateAccount').disabled = false;
    refreshSignAccounts();

    bkStatus('live', '2FA wallet created · #' + backend.handle);
    toast('ok', 'Passkey 2FA wallet created', noPassword
      ? 'One passkey seals two local shares; a server-held RemoteKey is the third.'
      : 'Passkey + password + RemoteKey — three distinct factors.');
    backendListWallets();
    // Derive addresses BEFORE the backup so the record captures them, then land
    // in the real MPC dashboard (not the Backend console).
    session.addresses = await deriveMpcAddresses();
    await saveMpcWallet();
    await enterMpcDashboard();
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'passkey 2FA keygen failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Create with passkey (2 shares + RemoteKey)';
  }
}

// Passkey verify — replaces the code path (steps 1+2). The passkey itself
// names the wallet identity (a discoverable credential), so no email or phone
// is sent: RemoteKey:passkeyBegin{op:'create'} → credentials.get →
// RemoteKey:passkeyFinish → the same {RemoteKey:"crws-…:crwsv-…"} resource a
// code gives. The WebAuthn call runs directly in this click task (user
// activation, no setTimeout).
async function backendRkPasskeyVerify() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!passkeyAvailable()) { err.textContent = 'Passkeys are unavailable in this browser.'; return; }
  if (!backend.clientId) { err.textContent = 'Set a Client ID above first.'; return; }
  const btn = $('#bkRkPasskeyVerify');
  btn.disabled = true; btn.textContent = 'Waiting for passkey…';
  bkStatus('busy', 'passkey verify…');
  try {
    const resource = await passkeyAuthorize({ op: 'create' });
    backend.rk.session = null;
    backend.rk.resource = resource;

    $('#bkRkStep3').classList.remove('hidden');   // skip the code step
    bkStatus('live', '2FA verified · #' + backend.handle);
    toast('ok', 'Verified with passkey', 'RemoteKey issued — name your wallet and create it.');
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'passkey verify failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Use passkey';
  }
}

// One passkey authorization against the WalletSign backend. `op` is
// {op:'create'}, {op:'sign', key, hash, il?, curve?} or
// {op:'reshare', key, threshold, count, curve?}: the operation is bound into
// the challenge, so the assertion can approve nothing else. Resolves to the
// RemoteKey ("crws-…:crwsv-…"). Must be called from a user gesture.
async function passkeyAuthorize(op) {
  const beginData = await backendRequest('RemoteKey:passkeyBegin', 'POST', op);
  const asr = await navigator.credentials.get({ publicKey: decodeRequestOptions(beginData.publicKey ?? beginData) });
  const fin = await backendRequest('RemoteKey:passkeyFinish', 'POST', {
    id: bufToB64url(asr.rawId),
    clientDataJSON: bufToB64url(asr.response.clientDataJSON),
    authenticatorData: bufToB64url(asr.response.authenticatorData),
    signature: bufToB64url(asr.response.signature),
    userHandle: asr.response.userHandle ? bufToB64url(asr.response.userHandle) : undefined
  });
  const resource = (fin && (fin.RemoteKey ?? fin.remoteKey)) ?? fin;
  if (!resource || typeof resource !== 'string') throw new Error('No RemoteKey in response.');
  return resource;
}

// Enroll a passkey for a just-verified RemoteKey (crwsv from a code verify), so
// future logins can skip the code. RemoteKey:passkeyRegisterBegin →
// credentials.create → passkeyRegisterFinish. Runs in the click task.
async function backendRkEnrollPasskey() {
  const err = $('#bkRkErr');
  err.textContent = '';
  if (!passkeyAvailable()) { err.textContent = 'Passkeys are unavailable in this browser.'; return; }
  if (!backend.rk.resource) { err.textContent = 'Verify by code once first, then enroll a passkey.'; return; }
  const btn = $('#bkRkEnroll');
  btn.disabled = true; btn.textContent = 'Waiting for passkey…';
  bkStatus('busy', 'passkey enroll…');
  try {
    const beginData = await backendRequest('RemoteKey:passkeyRegisterBegin', 'POST', { key: backend.rk.resource });
    const cred = await navigator.credentials.create({ publicKey: decodeCreationOptions(beginData.publicKey ?? beginData) });
    await backendRequest('RemoteKey:passkeyRegisterFinish', 'POST', {
      key: backend.rk.resource, id: cred.id,
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      attestationObject: bufToB64url(cred.response.attestationObject),
      transports: cred.response.getTransports?.()
    });
    // Remember this credential so "Create with passkey" can reuse the SAME
    // (PRF-capable) passkey to seal the two local shares.
    backend.rk.passkeyCredId = new Uint8Array(cred.rawId);
    bkStatus('live', 'passkey enrolled · #' + backend.handle);
    toast('ok', 'Passkey enrolled', 'Next time verify with your device, no code.');
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'passkey enroll failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Enroll a passkey (skip the code next time)';
  }
}

// Spot:status — start the in-browser spotlib client and report whether it has
// connected to the KLB Spot relay. Sync backend call; the connection completes
// on the browser event loop, so a first check may read offline — check again.
async function backendSpotStatus() {
  const err = $('#bkSpotErr');
  const out = $('#bkSpotOut');
  const pill = $('#bkSpotStateText');
  err.textContent = '';
  const btn = $('#bkSpotStatus');
  btn.disabled = true; btn.textContent = 'Checking…';
  try {
    const s = await backendRequest('Spot:status', 'GET');
    const online = !!s.online;
    pill.textContent = online ? 'online' : 'connecting…';
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="kv"><span class="k">Online</span><span class="v">${online ? 'yes' : 'not yet'}</span></div>
      <div class="kv"><span class="k">Target id</span><span class="v mono">${bkEsc(s.target_id || '')}</span></div>
      <div class="kv"><span class="k">Connections</span><span class="v">${bkEsc((s.connections && s.connections.online) || 0)} / ${bkEsc((s.connections && s.connections.total) || 0)}</span></div>`;
  } catch (e) {
    pill.textContent = 'error';
    err.textContent = e.message || String(e);
  } finally {
    btn.disabled = false; btn.textContent = 'Check Spot status';
  }
}

// Experimental — Wallet:initiateKeygen: leader-side distributed FROST keygen
// over the KLB Spot network. Real multi-party ceremony; needs the live fleet and
// a paired agent/wdrone or it times out. Peers come from Crypto/WalletSign:newAgent.
async function backendInitiateKeygen() {
  const err = $('#bkAkErr');
  const out = $('#bkAkOut');
  err.textContent = '';
  const remote_key = $('#bkAkRemoteKey').value.trim();
  const name = $('#bkAkName').value.trim() || 'Agent wallet';
  const me_moniker = $('#bkAkMoniker').value.trim();
  let peers;
  try {
    peers = JSON.parse($('#bkAkPeers').value);
  } catch (e) {
    err.textContent = 'Peers JSON: ' + (e.message || String(e));
    return;
  }
  if (!remote_key) { err.textContent = 'Enter a RemoteKey.'; return; }
  if (!Array.isArray(peers) || peers.length === 0) { err.textContent = 'Peers must be a non-empty JSON array.'; return; }
  const btn = $('#bkAkRun');
  btn.disabled = true; btn.textContent = 'Running keygen…';
  bkStatus('busy', 'keygen ceremony…');
  try {
    const data = await backendRequest('Wallet:initiateKeygen', 'POST', {
      remote_key, name, curve: 'ed25519', me_moniker, peers
    });
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="panel" style="padding:4px 16px">
        <div class="kv"><span class="k">Wallet id</span><span class="v">${bkEsc(data.wlt_id || '')}</span></div>
        <div class="kv"><span class="k">Solana</span><span class="v">${bkEsc(data.solana_address || '')}</span></div>
        <div class="kv"><span class="k">Pubkey</span><span class="v">${bkEsc(data.pubkey || '')}</span></div>
      </div>`;
    bkStatus('live', 'keygen done · #' + backend.handle);
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'keygen failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Run keygen';
  }
}

// Experimental — Wallet:joinSign: joiner-side distributed FROST signature over the
// KLB Spot network. Same live-fleet requirement as initiateKeygen.
async function backendJoinSign() {
  const err = $('#bkAsErr');
  const out = $('#bkAsOut');
  err.textContent = '';
  const wlt_id = $('#bkAsWallet').value.trim();
  const remote_key = $('#bkAsRemoteKey').value.trim();
  const digest = $('#bkAsDigest').value.trim();
  let peers;
  try {
    peers = JSON.parse($('#bkAsPeers').value);
  } catch (e) {
    err.textContent = 'Peers JSON: ' + (e.message || String(e));
    return;
  }
  if (!wlt_id) { err.textContent = 'Enter a wallet id.'; return; }
  if (!remote_key) { err.textContent = 'Enter a RemoteKey.'; return; }
  if (!digest) { err.textContent = 'Enter a digest.'; return; }
  if (!Array.isArray(peers) || peers.length === 0) { err.textContent = 'Peers must be a non-empty JSON array.'; return; }
  const btn = $('#bkAsRun');
  btn.disabled = true; btn.textContent = 'Running sign…';
  bkStatus('busy', 'sign ceremony…');
  try {
    const data = await backendRequest('Wallet:joinSign', 'POST', {
      wlt_id, remote_key, curve: 'ed25519', digest, peers
    });
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="panel" style="padding:4px 16px">
        <div class="kv"><span class="k">Signature</span><span class="v mono">${bkEsc(data.signature || '')}</span></div>
      </div>`;
    bkStatus('live', 'sign done · #' + backend.handle);
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'sign failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Run sign';
  }
}

async function loadBackendVersion() {
  try {
    const v = await backendRequest('Info:version', 'GET');
    const rows = [
      ['version', v.version || '(dev build — untagged)'],
      ['gitTag', v.gitTag || '—'],
      ['dateTag', v.dateTag || '—']
    ];
    $('#bkVersion').innerHTML = rows
      .map(([k, val]) => `<div class="kv"><span class="k">${k}</span><span class="v">${bkEsc(val)}</span></div>`)
      .join('');
    bkStatus('live', 'Info:version ✓ · #' + backend.handle);
  } catch (e) {
    $('#bkVersion').innerHTML = `<div class="kv"><span class="k">Info:version failed</span><span class="v">${bkEsc(e.message)}</span></div>`;
  }
}

async function backendListNetworks() {
  try {
    const nets = await backendRequest('Network', 'GET') || [];
    $('#bkNetworks').textContent = nets.length
      ? nets.map(n => `${(n.Type || '').padEnd(8)} ${(n.ChainId || '').padEnd(14)} ${n.Name || ''}  ${n.CurrencySymbol || ''}${n.TestNet ? '  · testnet' : ''}`).join('\n')
      : '(no networks)';
  } catch (e) {
    $('#bkNetworks').textContent = 'Network list failed: ' + e.message;
  }
}

async function backendListWallets() {
  const list = $('#bkWalletList');
  try {
    const wallets = await backendRequest('Wallet', 'GET') || [];
    if (!wallets.length) { list.innerHTML = `<p class="subtitle">No wallets yet — generate one above.</p>`; return; }
    list.innerHTML = wallets.map(w => backendWalletCardHtml(w)).join('');
  } catch (e) {
    list.innerHTML = `<p class="err-inline">Wallet list failed: ${bkEsc(e.message)}</p>`;
  }
}

function backendWalletCardHtml(w) {
  return `
    <div class="asset" data-chain="evm">
      <div class="asset-head">
        <div class="asset-name">
          <span class="chain-badge">W</span>
          <span class="meta"><span class="n">${bkEsc(w.Name || 'Wallet')}</span><br><span class="t">${bkEsc(w.Curve || '')} · ${bkEsc(w.Protocol || '')} · ${bkEsc(w.Threshold + 1)}-of-${(w.Keys || []).length}</span></span>
        </div>
      </div>
      <div class="panel" style="padding:4px 16px">
        <div class="kv"><span class="k">Id</span><span class="v">${bkEsc(w.Id)}</span></div>
        <div class="kv"><span class="k">Pubkey</span><span class="v">${bkEsc(short(w.Pubkey || '', 14, 12))}</span></div>
        <div class="kv"><span class="k">Key shares</span><span class="v">${bkEsc((w.Keys || []).map(k => k.Type).join(' · '))}</span></div>
      </div>
    </div>`;
}

// ── Passkey device share (WebAuthn PRF) ──────────────────────────────────────
// A passkey's PRF extension returns a stable 32-byte secret, gated by a
// biometric/PIN user-verification gesture and never leaving the authenticator.
// We use hex(that secret) as the committee's share password (Type:Password), so
// the device-custody share is passwordless + hardware-backed, and re-derived per
// signature. NOTE: navigator.credentials.create/get need transient user
// activation, so they must run directly in the click task (no setTimeout).

const PASSKEY_RP_NAME = 'Tibane Wallet';

function passkeyAvailable() {
  return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
}
function bkRandBytes(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; }
function bkBufToHex(buf) { return [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join(''); }

// --- WebAuthn base64url codec + server-JSON option marshalling -------------
// The RemoteKey passkey proxies exchange WebAuthn options/responses as JSON with
// binary fields base64url-encoded; navigator.credentials wants ArrayBuffers.
function b64urlToBuf(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
  const bin = atob(s + pad);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b.buffer;
}
function bufToB64url(buf) {
  const b = new Uint8Array(buf); let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
// Turn the server's *JSON* options into real WebAuthn options (ArrayBuffers).
// Prefer the native parsers when present; else decode the known binary fields.
function decodeCreationOptions(o) {
  if (window.PublicKeyCredential?.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(o);
  const opts = { ...o, challenge: b64urlToBuf(o.challenge), user: { ...o.user, id: b64urlToBuf(o.user.id) } };
  if (Array.isArray(o.excludeCredentials)) opts.excludeCredentials = o.excludeCredentials.map(c => ({ ...c, id: b64urlToBuf(c.id) }));
  return opts;
}
function decodeRequestOptions(o) {
  if (window.PublicKeyCredential?.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(o);
  const opts = { ...o, challenge: b64urlToBuf(o.challenge) };
  if (Array.isArray(o.allowCredentials)) opts.allowCredentials = o.allowCredentials.map(c => ({ ...c, id: b64urlToBuf(c.id) }));
  return opts;
}

// Register a new passkey with PRF enabled, then derive its secret for a fresh
// salt. Returns {credentialId:Uint8Array, salt:Uint8Array, secretHex}. Throws if
// the platform/authenticator can't do PRF (caller falls back to a password).
async function passkeyCreateAndDerive(walletName) {
  const salt = bkRandBytes(32);
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: PASSKEY_RP_NAME, id: location.hostname },
    user: { id: bkRandBytes(16), name: walletName || 'wallet', displayName: walletName || 'wallet' },
    challenge: bkRandBytes(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
    timeout: 60000,
    extensions: { prf: {} },
  }});
  const ext = cred.getClientExtensionResults();
  if (!ext.prf || ext.prf.enabled === false) {
    throw new Error('This device/browser has no passkey PRF support — use a password.');
  }
  const secretHex = await passkeyDerive(cred.rawId, salt);
  return { credentialId: new Uint8Array(cred.rawId), salt, secretHex };
}

// Derive the PRF secret for an existing credential + salt (biometric gesture).
async function passkeyDerive(credentialId, salt) {
  const assertion = await navigator.credentials.get({ publicKey: {
    challenge: bkRandBytes(32),
    allowCredentials: [{ type: 'public-key', id: credentialId }],
    userVerification: 'required',
    timeout: 60000,
    extensions: { prf: { eval: { first: salt } } },
  }});
  const prf = assertion.getClientExtensionResults()?.prf?.results?.first;
  if (!prf) throw new Error('Passkey did not return a PRF secret (unsupported here).');
  return bkBufToHex(prf);
}

// Derive TWO PRF secrets from one credential in a single user-verification
// gesture (prf.eval {first, second}). Returns { secret1Hex, secret2Hex }.
async function passkeyDeriveTwo(credentialId, salt1, salt2) {
  const asr = await navigator.credentials.get({ publicKey: {
    challenge: bkRandBytes(32),
    allowCredentials: [{ type: 'public-key', id: credentialId }],
    userVerification: 'required',
    timeout: 60000,
    extensions: { prf: { eval: { first: salt1, second: salt2 } } },
  }});
  const r = asr.getClientExtensionResults()?.prf?.results;
  if (!r?.first || !r?.second) throw new Error('Passkey did not return two PRF secrets (unsupported here).');
  return { secret1Hex: bkBufToHex(r.first), secret2Hex: bkBufToHex(r.second) };
}
// Register a passkey with PRF enabled and return its rawId (Uint8Array). Used
// when the user hasn't enrolled one for the RemoteKey yet.
async function passkeyRegisterLocal(name) {
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: PASSKEY_RP_NAME, id: location.hostname },
    user: { id: bkRandBytes(16), name: name || 'wallet', displayName: name || 'wallet' },
    challenge: bkRandBytes(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }],
    authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
    timeout: 60000, extensions: { prf: {} },
  }});
  const ext = cred.getClientExtensionResults();
  if (!ext.prf || ext.prf.enabled === false) throw new Error('This device/browser has no passkey PRF support.');
  return new Uint8Array(cred.rawId);
}

async function backendCreateWallet() {
  const name = $('#bkWalletName').value.trim() || 'Browser TSS wallet';
  const usePasskey = !!($('#bkPasskey') && $('#bkPasskey').checked);
  const pw = $('#bkWalletPw').value;
  const err = $('#bkWalletErr');
  err.textContent = '';
  if (!usePasskey && pw.length < 8) { err.textContent = 'Enter a share password (8+ characters).'; return; }

  const btn = $('#bkCreateWallet');
  btn.disabled = true;
  try {
    // The device share's secret: the passkey PRF (biometric) or the password.
    let shareSecret = pw;
    let passkey = null;
    if (usePasskey) {
      btn.textContent = 'Waiting for passkey…'; bkStatus('busy', 'passkey…');
      const pk = await passkeyCreateAndDerive(name);        // must be in this click task
      shareSecret = pk.secretHex;
      passkey = { credentialId: pk.credentialId, salt: pk.salt };
    }
    btn.textContent = 'Running keygen…'; bkStatus('busy', 'TSS keygen…');
    // A modern TSS wallet is inherently multi-party: the backend mandates a
    // ≥3-share committee (threshold 1 → 1-of-3). Three local Password shares
    // sealed with the same secret (password, or the passkey PRF output) — an
    // all-local, server-free committee.
    const keys = [
      { Type: 'Password', Key: shareSecret },
      { Type: 'Password', Key: shareSecret },
      { Type: 'Password', Key: shareSecret },
    ];
    // multiCreate builds a PAIR of committees (secp256k1 + ed25519) from the
    // SAME key shares — one committee, two curves (EVM/BTC + Solana).
    const pair = await backendRequest('Wallet:multiCreate', 'POST', { Name: name, Keys: keys });
    const w = pair.secp256k1 ?? pair.Secp256k1;
    const wEd = pair.ed25519 ?? pair.Ed25519;
    backend.wallet = w;
    backend.walletEd = wEd || null;
    backend.password = usePasskey ? null : pw;
    backend.passkey = passkey;
    backend.accounts = [];
    $('#bkAccountList').innerHTML = '';
    $('#bkCreateAccount').disabled = false;
    refreshSignAccounts();

    bkStatus('live', 'wallet created · #' + backend.handle);
    toast('ok', usePasskey ? 'Passkey wallet created' : 'Real wallet created',
      usePasskey
        ? 'Shares sealed with your device passkey (WebAuthn PRF) — no password.'
        : 'TSS keygen ran in your browser (' + w.Curve + ' / ' + w.Protocol + ').');
    backendListWallets();
    // Derive addresses BEFORE the backup so the record captures them, then land
    // in the real MPC dashboard (not the Backend console).
    session.addresses = await deriveMpcAddresses();
    await saveMpcWallet();
    await enterMpcDashboard();
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', usePasskey ? 'passkey/keygen failed' : 'keygen failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Generate wallet';
  }
}

async function backendCreateAccount() {
  const err = $('#bkAccountErr');
  err.textContent = '';
  if (!backend.wallet) { err.textContent = 'Create a wallet first.'; return; }
  const type = $('#bkAccountType').value;
  try {
    // No Index: the backend picks the next free one for this wallet/type, so a
    // deleted account's index is never reissued (counting accounts would).
    const a = await backendRequest('Account', 'POST', {
      Name: '', Wallet: backend.wallet.Id, Type: type
    });
    backend.accounts.push(a);
    $('#bkAccountList').insertAdjacentHTML('beforeend', backendAccountCardHtml(a));
    refreshSignAccounts();
    toast('ok', 'Address derived', `${type} · ${short(a.Address, 8, 8)}`);
  } catch (e) {
    err.textContent = e.message || String(e);
  }
}

function backendAccountCardHtml(a) {
  const chain = a.Type === 'ethereum' ? 'evm' : (a.Type === 'solana' ? 'solana' : 'bitcoin');
  const badge = a.Type === 'ethereum' ? 'Ξ' : (a.Type === 'solana' ? '◎' : '₿');
  return `
    <div class="asset" data-chain="${chain}">
      <div class="asset-head">
        <div class="asset-name">
          <span class="chain-badge">${badge}</span>
          <span class="meta"><span class="n">${bkEsc(a.Name || a.Type)}</span><br><span class="t">${bkEsc(a.Type)} · ${bkEsc(a.Path || '')}</span></span>
        </div>
      </div>
      <div class="addr-row">
        <span class="addr" title="${bkEsc(a.Address)}">${bkEsc(a.Address)}</span>
        <button class="copy" type="button" data-copy="${bkEsc(a.Address)}">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none"><rect x="9" y="9" width="11" height="11" rx="2" stroke="currentColor" stroke-width="1.8"/><path d="M5 15V5a2 2 0 012-2h10" stroke="currentColor" stroke-width="1.8"/></svg>
          Copy
        </button>
      </div>
    </div>`;
}

// Only Ethereum (secp256k1 EIP-191) accounts are offered for signMessage —
// the personal_sign path returns a clean 0x signature.
function refreshSignAccounts() {
  const sel = $('#bkSignAccount');
  const signable = backend.accounts.filter(a => a.Type === 'ethereum');
  if (!signable.length) {
    sel.innerHTML = '<option value="">Derive an Ethereum account first</option>';
    $('#bkSignBtn').disabled = true;
    return;
  }
  sel.innerHTML = signable
    .map(a => `<option value="${bkEsc(a.Id)}">${bkEsc(a.Type)} · ${bkEsc(short(a.Address, 10, 8))}</option>`)
    .join('');
  $('#bkSignBtn').disabled = false;
}

// Re-derive `wallet`'s committee Password shares and return the `Keys` array
// expected by Account:signMessage / Account:signTransaction. Single source of
// truth for committee-secret derivation (used by backendSignMessage and by the
// MPC EVM send broadcast). Runs a WebAuthn `get` (biometric) for passkey-backed
// wallets, so callers MUST invoke it inside a user-gesture task (button click)
// so the transient activation is valid.
async function mpcCommitteeKeys(wallet) {
  const pwShares = (wallet.Keys || []).filter(k => k.Type === 'Password');
  if (backend.mpc) {
    // Passkey-2FA committee: two local Password shares mapped IN ORDER to
    // [share1secret, share2secret]. Share 1 is always the passkey's prf.first;
    // share 2 is the passkey's prf.second (mode 'passkey') or the stored
    // password (mode 'password'). The committee was created as
    // [Password(prf.first), Password(share2), RemoteKey] and Wallet:create
    // preserves Keys order, so index 0→share1, 1→share2. The `?? share1secret`
    // guard handles wallets with more/fewer than two Password shares.
    let share1secret, share2secret;
    if (backend.mpc.mode === 'passkey') {
      // Both secrets from one biometric (two distinct PRF salts).
      const r = await passkeyDeriveTwo(backend.mpc.credentialId, backend.mpc.saltFirst, backend.mpc.saltSecond);
      share1secret = r.secret1Hex; share2secret = r.secret2Hex;
    } else {
      // Passkey unlocks share 1; the stored password unlocks share 2.
      const r = await passkeyDeriveTwo(backend.mpc.credentialId, backend.mpc.saltFirst, backend.mpc.saltFirst);
      share1secret = r.secret1Hex; share2secret = backend.mpc.password;
    }
    const order = [share1secret, share2secret];
    return pwShares.map((k, i) => ({ Type: 'Password', Id: k.Id, Key: order[i] ?? share1secret }));
  }
  // Single-secret wallet: the passkey PRF (biometric) or the create-time
  // password unlocks every Password share with the same secret.
  let secret;
  if (backend.passkey) {
    secret = await passkeyDerive(backend.passkey.credentialId, backend.passkey.salt);
  } else {
    secret = backend.password;
  }
  return pwShares.map(k => ({ Type: 'Password', Id: k.Id, Key: secret }));
}

async function backendSignMessage() {
  const err = $('#bkSignErr');
  err.textContent = '';
  const accountId = $('#bkSignAccount').value;
  const message = $('#bkSignMsg').value;
  if (!accountId) { err.textContent = 'Choose an account to sign with.'; return; }
  if (!message) { err.textContent = 'Enter a message.'; return; }
  if (!backend.wallet) { err.textContent = 'Create a wallet first.'; return; }
  if (!backend.mpc && !backend.passkey && !backend.password) { err.textContent = 'No unlock material for this wallet in this session.'; return; }

  const btn = $('#bkSignBtn');
  btn.disabled = true;
  try {
    // Reconstruct the signing committee's Password shares via the shared
    // derivation (single implementation, see mpcCommitteeKeys). All WebAuthn
    // happens in this click task (transient activation).
    if (backend.mpc || backend.passkey) { btn.textContent = 'Waiting for passkey…'; bkStatus('busy', 'passkey…'); }
    const keys = await mpcCommitteeKeys(backend.wallet);
    btn.textContent = 'Signing…'; bkStatus('busy', 'TSS sign…');
    const res = await backendRequest(`Account/${accountId}:signMessage`, 'POST', {
      Message: b64utf8(message), Keys: keys
    });
    const out = $('#bkSignOut');
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="panel" style="padding:4px 16px;margin-top:4px">
        <div class="kv"><span class="k">Message</span><span class="v">${bkEsc(message)}</span></div>
        <div class="kv"><span class="k">Signature</span><span class="v" style="max-width:100%">${bkEsc(res.signature || JSON.stringify(res))}</span></div>
      </div>`;
    bkStatus('live', 'signed · #' + backend.handle);
    toast('ok', 'Message signed', (backend.passkey || backend.mpc) ? 'TSS signature unlocked with your device passkey.' : 'Real EIP-191 TSS signature produced in-browser.');
  } catch (e) {
    err.textContent = e.message || String(e);
    bkStatus('err', 'sign failed');
  } finally {
    btn.disabled = false; btn.textContent = 'Sign message';
  }
}

async function backendRunRaw() {
  const out = $('#bkRawOut');
  let reqObj;
  try { reqObj = JSON.parse($('#bkRawReq').value); }
  catch (e) { out.textContent = '// invalid JSON: ' + e.message; return; }
  try {
    const data = await backendRequest(reqObj.path, reqObj.verb || 'GET', reqObj.params);
    out.textContent = JSON.stringify(data, null, 2);
  } catch (e) {
    out.textContent = '// error ' + (e.code ? '(' + e.code + ') ' : '') + (e.message || String(e));
  }
}

function wireBackendEvents() {
  $('#bkCreateWallet').onclick  = backendCreateWallet;
  $('#bkRkSend').onclick        = backendRkSend;
  $('#bkRkVerify').onclick      = backendRkVerify;
  $('#bkRkCreate').onclick      = backendRkCreate;
  $('#bkRkCreatePasskey').onclick = backendRkCreatePasskey;
  $('#bkRkPasskeyVerify').onclick = backendRkPasskeyVerify;
  $('#bkRkEnroll').onclick      = backendRkEnrollPasskey;
  $('#bkSpotStatus').onclick    = backendSpotStatus;
  $('#bkAkRun').onclick         = backendInitiateKeygen;
  $('#bkAsRun').onclick         = backendJoinSign;
  $('#bkListWallets').onclick   = backendListWallets;
  $('#bkCreateAccount').onclick = backendCreateAccount;
  $('#bkSignBtn').onclick       = backendSignMessage;
  $('#bkRawRun').onclick        = backendRunRaw;
  $('#bkLogClear').onclick      = () => { $('#bkLog').innerHTML = ''; };

  // Passkey toggle: greys out the password field when on; disable + note when
  // the browser lacks WebAuthn entirely.
  const pk = $('#bkPasskey');
  if (pk) {
    if (!passkeyAvailable()) {
      pk.checked = false; pk.disabled = true;
      $('#bkPasskeyAvail').textContent = '(passkeys unavailable in this browser)';
    } else {
      pk.onchange = () => { $('#bkWalletPw').disabled = pk.checked; };
    }
  }

  // RemoteKey passkey affordances: disable + note when WebAuthn is unavailable.
  if (!passkeyAvailable()) {
    const pv = $('#bkRkPasskeyVerify'), en = $('#bkRkEnroll'), cp = $('#bkRkCreatePasskey'), note = $('#bkRkPasskeyAvail');
    if (pv) pv.disabled = true;
    if (en) en.disabled = true;
    if (cp) cp.disabled = true;
    if (note) note.textContent = '(passkeys unavailable)';
  }

  // Delegated copy for dynamically-rendered addresses in the backend pane.
  $('[data-pane="backend"]').addEventListener('click', e => {
    const btn = e.target.closest('[data-copy]');
    if (btn) copyText(btn.dataset.copy, btn);
  });
}

// Confirm-remove modal (used from both unlock and dashboard).
function confirmRemove() {
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow" style="color:var(--danger)">Irreversible</div>
      <h2 class="title">Remove this wallet?</h2>
      <p class="subtitle">The encrypted vault will be deleted from this browser. You can only get it back with your ${isKeyVault() ? 'private key' : 'recovery phrase'} — make sure you have it written down.</p>
      <div class="btn-row">
        <button class="btn subtle" type="button" data-close>Keep wallet</button>
        <button class="btn danger grow" type="button" id="confirmRemoveGo">Remove wallet</button>
      </div>
    </div>`);
  $('#confirmRemoveGo').onclick = removeWallet;
}


// ============================================================================
// Ledger hardware wallets — device, apps, firmware, accounts, send.
//
// Everything goes through the libwallet backend's Ledger:* routes (WebHID
// inside the wasm). The device runs one app at a time, so each operation first
// makes sure the right one is open (ledgerEnsureApp) — quitting another app,
// opening the one needed, and offering to install it when it is missing.
// ============================================================================

const LEDGER_APPS = { ethereum: 'Ethereum', bitcoin: 'Bitcoin', solana: 'Solana', tron: 'Tron' };
const LEDGER_DECIMALS = { ethereum: 18, bitcoin: 8, solana: 9 };
const LEDGER_SYMBOL = { ethereum: 'ETH', bitcoin: 'BTC', solana: 'SOL' };
// Symbol of a hardware account: a chain-pinned Bitcoin-family account
// (Account.Chain) is shown under its own coin.
const CHAIN_SYMBOL = { litecoin: 'LTC', dogecoin: 'DOGE', 'bitcoin-cash': 'BCH', bitcoin: 'BTC' };
function accountSymbol(a) { return CHAIN_SYMBOL[a.Chain] || LEDGER_SYMBOL[a.Type] || a.Type; }
const ledger = { wired: false, connected: false, busy: false, wallet: null, accounts: [], update: null, installed: null };
const sleep = ms => new Promise(r => setTimeout(r, ms));

function ledgerState(kind, text) {
  $('#lgState').className = 'bk-status' + (kind ? ' ' + kind : '');
  $('#lgStateText').textContent = text;
}

function ledgerEnable() {
  const on = ledger.connected && !ledger.busy;
  ['#lgRefresh', '#lgGenuine', '#lgAppsList', '#lgInstallOther'].forEach(id => { $(id).disabled = !on; });
  $$('[data-lg-add]').forEach(b => { b.disabled = !on; });
  $$('#lgNeeded button, #lgInstalled button, #lgAccounts button').forEach(b => { b.disabled = !on; });
  $('#lgConnect').disabled = ledger.busy;
}

// Run one user action: serialise them (the device does one thing at a time),
// reflect busy state, and put a failure where the user is looking.
async function ledgerRun(errSel, fn) {
  if (ledger.busy) return;
  ledger.busy = true; ledgerEnable();
  $(errSel).textContent = '';
  try { return await fn(); }
  catch (e) {
    $(errSel).textContent = e.code === 4001 ? 'Cancelled on the device.' : (e.message || String(e));
  } finally {
    ledger.busy = false; ledgerEnable();
    $('#lgProgress').classList.add('hidden');
  }
}

function ledgerProgress(d) {
  if (!d) return;
  const what = { install: 'Installing', uninstall: 'Removing', genuine: 'Checking', firmware: 'Updating firmware', flash: 'Flashing' }[d.op] || 'Working';
  let text = `${what}${d.app ? ' ' + d.app : ''}…`;
  if (d.type === 'permissionRequested') text = 'Allow the manager on your device to continue.';
  if (d.type === 'warning' && d.message) text = d.message;
  $('#lgProgress').classList.remove('hidden');
  $('#lgProgressText').textContent = text;
  if (d.type === 'progress' && typeof d.progress === 'number') $('#lgProgressBar').value = d.progress;
}

// Wait for the device to come back (it reconnects when an app opens or
// closes), optionally until it runs `wantApp` ('' = the dashboard).
async function ledgerWait(wantApp, tries = 20) {
  let last;
  for (let i = 0; i < tries; i++) {
    await sleep(750);
    try {
      const info = await backendRequest('Ledger:info', 'POST', {});
      if (wantApp == null || (wantApp === '' ? info.dashboard : info.app.name === wantApp)) return info;
    } catch (e) { last = e; }
  }
  throw last || new Error('The device did not come back. Unlock it and try again.');
}

async function ledgerEnsureDashboard() {
  const info = await backendRequest('Ledger:info', 'POST', {});
  if (info.dashboard) return;
  await backendRequest('Ledger:quitApp', 'POST', {});
  await ledgerWait('');
}

function ledgerConfirm(title, text, action) {
  return new Promise(resolve => {
    openModal(`
      <div class="card-pad stack" style="--gap:18px">
        <div class="eyebrow">Ledger</div>
        <h2 class="title">${esc(title)}</h2>
        <p class="subtitle">${esc(text)}</p>
        <div class="btn-row">
          <button class="btn subtle" type="button" id="lgNo">Not now</button>
          <button class="btn primary grow" type="button" id="lgYes">${esc(action)}</button>
        </div>
      </div>`);
    $('#lgNo').onclick = () => { closeModal(); resolve(false); };
    $('#lgYes').onclick = () => { closeModal(); resolve(true); };
  });
}

// Make sure `name` is the app running on the device. A missing app is offered
// for installation rather than reported as an error.
async function ledgerEnsureApp(name) {
  const info = await backendRequest('Ledger:info', 'POST', {});
  if (info.app.name === name) return;
  if (!info.dashboard) {
    await backendRequest('Ledger:quitApp', 'POST', {});
    await ledgerWait('');
  }
  try {
    await backendRequest('Ledger:openApp', 'POST', { Name: name });
  } catch (e) {
    if (e.code !== 404) throw e;
    const ok = await ledgerConfirm(`Install the ${name} app?`,
      `Your device does not have the ${name} app, which is needed for this. It can be installed now; your device will ask you to allow it.`,
      `Install ${name}`);
    if (!ok) throw new Error(`The ${name} app is not installed on the device.`);
    await backendRequest('Ledger:installApp', 'POST', { Name: name });
    ledger.installed = null;
    toast('ok', `${name} app installed`);
    await backendRequest('Ledger:openApp', 'POST', { Name: name });
  }
  await ledgerWait(name);
}

function ledgerKv(rows) {
  return rows.map(([k, v]) => `<div class="kv"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join('');
}

async function ledgerRefresh() {
  const info = await backendRequest('Ledger:info', 'POST', {});
  ledger.connected = true;
  ledgerState('live', info.dashboard ? 'connected' : `${info.app.name} app open`);
  const rows = [['Running', info.dashboard ? 'Dashboard' : `${info.app.name} ${info.app.version}`]];
  $('#lgFirmware').classList.add('hidden');
  ledger.update = null;
  if (info.dashboard) {
    // Firmware details and the update check are only available from the dashboard.
    try {
      const st = await backendRequest('Ledger:status', 'POST', {});
      if (st.model) rows.push(['Model', st.model]);
      rows.push(['Firmware', st.firmware + (st.bootloader ? ' (bootloader)' : st.updater ? ' (updating)' : '')]);
      if (st.bootloader || st.updater) {
        $('#lgFirmware').classList.remove('hidden');
        $('#lgFirmwareText').textContent = 'A firmware update is in progress on this device.';
        $('#lgFirmwareBtn').classList.add('hidden');
        $('#lgFirmwareContinue').classList.remove('hidden');
      } else if (st.update) {
        ledger.update = st.update;
        rows.push(['Update available', st.update.version]);
        $('#lgFirmware').classList.remove('hidden');
        $('#lgFirmwareText').textContent = `Firmware ${st.update.version} is available. Have your 24-word recovery phrase at hand before updating, and keep the device connected until it finishes.`;
        $('#lgFirmwareBtn').classList.remove('hidden');
        $('#lgFirmwareContinue').classList.add('hidden');
      } else if (!st.updateError) {
        rows.push(['Update', 'Up to date']);
      }
    } catch (e) { rows.push(['Firmware', 'unavailable: ' + (e.message || e)]); }
  } else {
    rows.push(['Firmware', 'Close the app on the device to see firmware details']);
  }
  $('#lgInfo').innerHTML = ledgerKv(rows);
  $('#lgInfo').classList.remove('hidden');
  ledgerRenderNeeded();
}

function ledgerRenderNeeded() {
  const have = ledger.installed && new Set(ledger.installed.map(a => a.name));
  $('#lgNeeded').innerHTML = Object.values(LEDGER_APPS).map(name => {
    const state = !have ? 'Unknown' : have.has(name) ? 'Installed' : 'Not installed';
    const action = have && have.has(name) ? '' : `<button class="btn ghost sm" type="button" data-lg-install="${esc(name)}">Install</button>`;
    return `<div class="kv"><span class="k">${esc(name)}</span><span class="v">${esc(state)} ${action}</span></div>`;
  }).join('');
  $$('[data-lg-install]').forEach(b => { b.onclick = () => ledgerInstall(b.dataset.lgInstall); });
  ledgerEnable();
}

function ledgerInstall(name) {
  return ledgerRun('#lgAppsErr', async () => {
    await ledgerEnsureDashboard();
    await backendRequest('Ledger:installApp', 'POST', { Name: name });
    if (ledger.installed && !ledger.installed.some(a => a.name === name)) ledger.installed.push({ name });
    toast('ok', `${name} app installed`);
    ledgerRenderNeeded(); ledgerRenderInstalled();
  });
}

function ledgerRenderInstalled() {
  if (!ledger.installed) return;
  $('#lgInstalled').classList.remove('hidden');
  $('#lgInstalled').innerHTML = ledger.installed.length
    ? ledger.installed.map(a => `<div class="kv"><span class="k">${esc(a.displayName || a.name)}${a.version ? ' ' + esc(a.version) : ''}</span><span class="v"><button class="btn ghost sm" type="button" data-lg-remove="${esc(a.name)}">Remove</button></span></div>`).join('')
    : '<div class="kv"><span class="k">No apps installed</span></div>';
  $$('[data-lg-remove]').forEach(b => {
    b.onclick = () => ledgerRun('#lgAppsErr', async () => {
      const name = b.dataset.lgRemove;
      if (!(await ledgerConfirm(`Remove the ${name} app?`, 'Removing an app does not affect your funds: your keys stay on the device and the app can be installed again.', 'Remove'))) return;
      await ledgerEnsureDashboard();
      await backendRequest('Ledger:uninstallApp', 'POST', { Name: name });
      ledger.installed = ledger.installed.filter(a => a.name !== name);
      ledgerRenderNeeded(); ledgerRenderInstalled();
    });
  });
  ledgerEnable();
}

async function ledgerLoadCatalog() {
  try {
    const list = await backendRequest('Ledger:catalog', 'POST', {});
    $('#lgCatalog').innerHTML = list.map(a => `<option value="${esc(a.name)}"></option>`).join('');
  } catch { /* the catalog is a convenience */ }
}

function ledgerRenderAccounts() {
  $('#lgAccounts').innerHTML = ledger.accounts.map(a => `
    <div class="kv">
      <span class="k">${esc(accountSymbol(a))} · <span data-lg-bal="${esc(a.Id)}">…</span></span>
      <span class="v">${esc(a.Address)} <button class="btn ghost sm" type="button" data-lg-verify="${esc(a.Id)}">Verify on device</button></span>
    </div>`).join('');
  $$('[data-lg-verify]').forEach(b => {
    b.onclick = () => ledgerRun('#lgAcctErr', async () => {
      const a = ledger.accounts.find(x => x.Id === b.dataset.lgVerify);
      await ledgerEnsureApp(LEDGER_APPS[a.Type]);
      toast('ok', 'Check the address on your device');
      await backendRequest('Ledger:showAddress', 'POST', { Account: a.Id });
      toast('ok', 'Address confirmed', a.Address);
    });
  });
  ledgerEnable();
  ledger.accounts.forEach(async a => {
    const cell = $(`[data-lg-bal="${CSS.escape(a.Id)}"]`);
    try {
      const r = await backendRequest('Account:balance', 'POST', { Id: a.Id });
      const dec = LEDGER_DECIMALS[a.Type] ?? 0;
      if (cell) cell.textContent = formatUnits(BigInt(r.balance ?? r.Balance ?? '0'), dec, 6);
    } catch { if (cell) cell.textContent = 'balance unavailable'; }
  });
}

function ledgerAddAccounts(app) {
  return ledgerRun('#lgAcctErr', async () => {
    await ledgerEnsureApp(app);
    const keys = await backendRequest('Ledger:getKeys', 'POST', {});
    const params = { Keys: keys.keys, Name: 'Ledger' };
    if (keys.master_fingerprint) params.MasterFingerprint = keys.master_fingerprint;
    if (ledger.wallet) params.Wallet = ledger.wallet;
    const res = await backendRequest('Ledger:import', 'POST', params);
    ledger.wallet = res.wallet.Id;
    for (const a of res.accounts) if (!ledger.accounts.some(x => x.Id === a.Id)) ledger.accounts.push(a);
    ledgerRenderAccounts();
    toast('ok', res.accounts.length ? `${app} account added` : `${app} account already added`);
    await hwSyncSession();
  });
}

// Firmware update. Step 1 installs the updater and the device reboots; older
// models then need their MCU / bootloader flashed while in bootloader mode,
// where the device shows up as a different USB product — hence the explicit
// "reconnect & continue" step with the browser's device picker.
function ledgerFirmwareStart() {
  return ledgerRun('#lgErr', async () => {
    if (!ledger.update) return;
    if (!(await ledgerConfirm(`Update firmware to ${ledger.update.version}?`,
      'Make sure you have your 24-word recovery phrase. Do not unplug the device during the update. Apps may need to be reinstalled afterwards.',
      'Update'))) return;
    await ledgerEnsureDashboard();
    const r = await backendRequest('Ledger:firmwareUpdate', 'POST', { Update: ledger.update.handle });
    ledger.connected = false;
    ledgerState('busy', 'restarting');
    $('#lgFirmwareBtn').classList.add('hidden');
    $('#lgFirmwareContinue').classList.remove('hidden');
    $('#lgFirmwareText').textContent = r.flashMcu
      ? 'The device is restarting in bootloader mode. When it is back, press "Reconnect & continue update" and select it again.'
      : 'The device is installing the update and will restart. When it is back, press "Reconnect & continue update".';
  });
}

function ledgerFirmwareContinue() {
  return ledgerRun('#lgErr', async () => {
    await backendRequest('Ledger:info', 'POST', { Request: true }).catch(() => {});
    // Flash for as long as the device keeps coming back in bootloader mode.
    for (let i = 0; i < 4; i++) {
      const st = await backendRequest('Ledger:status', 'POST', {});
      if (!st.bootloader) break;
      await backendRequest('Ledger:firmwareFlash', 'POST', ledger.update ? { Update: ledger.update.handle } : {});
      await sleep(4000);
    }
    await ledgerRefresh();
  });
}

function ledgerInit() {
  if (ledger.wired) return;
  ledger.wired = true;
  if (!('hid' in navigator)) {
    $('#lgIntro').textContent = 'This browser cannot talk to USB devices (WebHID). Use Chrome, Edge or another Chromium browser on a computer.';
    $('#lgConnect').disabled = true;
    ledgerState('err', 'unsupported browser');
    return;
  }
  ledgerRenderNeeded();
  // The picker needs the click's user activation: request the device first.
  $('#lgConnect').onclick = () => ledgerRun('#lgErr', async () => {
    await backendRequest('Ledger:info', 'POST', { Request: true });
    await ledgerRefresh();
    ledgerLoadCatalog();
  });
  $('#lgRefresh').onclick = () => ledgerRun('#lgErr', ledgerRefresh);
  $('#lgGenuine').onclick = () => ledgerRun('#lgErr', async () => {
    await ledgerEnsureDashboard();
    const r = await backendRequest('Ledger:genuineCheck', 'POST', {});
    if (r.genuine) toast('ok', 'Device is genuine'); else toast('error', 'Genuine check failed', 'The manufacturer did not vouch for this device.');
  });
  $('#lgAppsList').onclick = () => ledgerRun('#lgAppsErr', async () => {
    await ledgerEnsureDashboard();
    toast('ok', 'Allow the listing on your device');
    ledger.installed = await backendRequest('Ledger:apps', 'POST', {});
    ledgerRenderNeeded(); ledgerRenderInstalled();
  });
  $('#lgInstallOther').onclick = () => {
    const name = $('#lgAppName').value.trim();
    if (name) ledgerInstall(name).then(() => { $('#lgAppName').value = ''; });
  };
  $$('[data-lg-add]').forEach(b => { b.onclick = () => ledgerAddAccounts(b.dataset.lgAdd); });
  $('#lgFirmwareBtn').onclick = ledgerFirmwareStart;
  $('#lgFirmwareContinue').onclick = ledgerFirmwareContinue;
}


// ============================================================================
// Hardware wallets — the device switcher, and air-gapped signers over QR.
//
// Each device kind is a profile: Ledger talks USB (the section above); the
// others are air-gapped and share one flow through libwallet's Airgap:* routes
// — read the key export (camera, file or paste), then for a send show the
// unsigned request as an animated QR and read the device's answer back. A new
// QR device is one more entry in HW_PROFILES.
// ============================================================================

const HW_PROFILES = {
  ledger: { usb: true },
  keystone: {
    name: 'Keystone', transport: 'ur', files: false,
    importHelp: 'On the Keystone, open the menu and choose "Connect Software Wallet", then show its QR code to your camera. Other signers that speak UR (crypto-account, crypto-hdkey) work the same way.',
  },
  catcard: {
    name: 'CatCard · Coldcard', transport: 'bbqr', files: true,
    importHelp: 'Air-gapped: On a Q1, export the wallet as a QR code (Advanced → Export Wallet) and show it to your camera. On boards without a screen for QR, export to the microSD card and upload the file here.',
  },
};
// Airgap Transaction shapes differ per chain (see docs): amounts in base units.
const QR_DECIMALS = { ethereum: 18, bitcoin: 8, solana: 9 };
const hardware = { device: 'ledger', wired: false, busy: false, wallets: {}, accounts: {} };

function hardwareSelect(device) {
  if (!HW_PROFILES[device]) device = 'ledger';
  hardware.device = device;
  $$('#hwDevice [data-hw]').forEach(b => b.classList.toggle('on', b.dataset.hw === device));
  const usb = !!HW_PROFILES[device].usb;
  $('#hwLedger').classList.toggle('hidden', !usb);
  $('#hwQr').classList.toggle('hidden', usb);
  if (usb) { ledgerInit(); hwSyncSession(); return; }
  qrInit();
  const p = HW_PROFILES[device];
  $('#qrDeviceName').textContent = p.name;
  $('#qrImportHelp').textContent = p.importHelp;
  $('#qrScanKeys').classList.toggle('hidden', !navigator.mediaDevices?.getUserMedia);
  $('#ccUsb').classList.toggle('hidden', device !== 'catcard' || !('hid' in navigator));
  hwSyncSession();
  qrRenderAccounts();
}

async function qrRun(errSel, fn) {
  if (hardware.busy) return;
  hardware.busy = true;
  $(errSel).textContent = '';
  try { return await fn(); }
  catch (e) { $(errSel).textContent = e.message || String(e); }
  finally { hardware.busy = false; }
}

// --- Camera -----------------------------------------------------------------
// One video frame as base64 luminance, scaled down so a frame stays small.
function qrFrameLuma(video, canvas) {
  const scale = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
  const w = Math.max(1, Math.round(video.videoWidth * scale)), h = Math.max(1, Math.round(video.videoHeight * scale));
  canvas.width = w; canvas.height = h;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(video, 0, 0, w, h);
  const rgba = ctx.getImageData(0, 0, w, h).data;
  let bin = '';
  for (let i = 0; i < rgba.length; i += 4) {
    bin += String.fromCharCode((rgba[i] * 77 + rgba[i + 1] * 150 + rgba[i + 2] * 29) >> 8);
  }
  return { Width: w, Height: h, Luma: btoa(bin) };
}

// Scan (possibly animated) QR codes into a libwallet decoder context until the
// payload is complete. Resolves with the decoder id, or null when cancelled.
// Codes are read by the browser's detector where it has one, else by libwallet
// (anyd, in the wasm) from the frame's pixels — so this works in every browser
// that has a camera.
async function qrScan(title) {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error('This browser has no camera access. Paste the text or upload the file instead.');
  const detector = 'BarcodeDetector' in window ? new BarcodeDetector({ formats: ['qr_code'] }) : null;
  const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
  const { Id: decoderId } = await backendRequest('Airgap:decoderNew', 'POST', {});
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow">Camera</div>
      <h2 class="title">${esc(title)}</h2>
      <video id="qrVideo" playsinline muted style="width:100%;border-radius:12px;background:#000"></video>
      <progress id="qrScanBar" max="100" value="0" style="width:100%"></progress>
      <div class="err-inline" id="qrScanErr"></div>
      <button class="btn subtle" type="button" data-close>Cancel</button>
    </div>`);
  const video = $('#qrVideo');
  video.srcObject = stream;
  await video.play();
  const grab = el('canvas');
  const seen = new Set();
  const progress = p => {
    if (p && $('#qrScanBar')) $('#qrScanBar').value = p.percent ?? 0;
    return !!(p && p.complete);
  };
  try {
    // The modal closing (Cancel, backdrop) ends the scan.
    while ($('#qrVideo') === video) {
      try {
        if (detector) {
          let codes = [];
          try { codes = await detector.detect(video); } catch { /* frame not ready */ }
          for (const c of codes) {
            const text = c.rawValue;
            if (!text || seen.has(text)) continue;
            seen.add(text);
            if (progress(await backendRequestQuiet('Airgap:decoderFeed', { Id: decoderId, Part: text }))) { closeModal(); return decoderId; }
          }
        } else if (video.videoWidth) {
          const r = await backendRequestQuiet('Airgap:scanFrame', { ...qrFrameLuma(video, grab), Id: decoderId });
          if (progress(r.progress)) { closeModal(); return decoderId; }
        }
      } catch (e) { if ($('#qrScanErr')) $('#qrScanErr').textContent = e.message || String(e); }
      await sleep(detector ? 120 : 60);
    }
    return null;
  } finally {
    stream.getTracks().forEach(t => t.stop());
  }
}

// A backend call that stays off the event tape (one per camera frame).
async function backendRequestQuiet(path, params) {
  const env = JSON.parse(await wasm.libwallet_request(backend.handle, JSON.stringify({ path, verb: 'POST', params })));
  if (env.result === 'error') { const e = new Error(env.error || 'Backend error'); e.code = env.code; e.details = env.details; throw e; }
  return env.data;
}

// A file from the device: a binary PSBT becomes base64 (what libwallet takes
// as a raw payload); anything else is text (JSON export, BBQr/UR frames, xpub).
async function qrReadFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length >= 5 && bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74 && bytes[4] === 0xff) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }
  return new TextDecoder().decode(bytes).trim();
}

// --- Accounts ---------------------------------------------------------------
function qrAccountsOf(device) { return hardware.accounts[device] || (hardware.accounts[device] = []); }

async function qrImport(source) {
  const p = HW_PROFILES[hardware.device];
  const res = await backendRequest('Airgap:importKeys', 'POST', { ...source, Name: p.name });
  hardware.wallets[hardware.device] = res.wallet.Id;
  const list = qrAccountsOf(hardware.device);
  for (const a of res.accounts) list.push(a);
  qrRenderAccounts();
  await hwSyncSession();
  const skipped = (res.skipped || []).length;
  toast('ok', `${res.accounts.length} account${res.accounts.length === 1 ? '' : 's'} added`, skipped ? `${skipped} key${skipped === 1 ? '' : 's'} not supported` : '');
}

function qrRenderAccounts() {
  const list = qrAccountsOf(hardware.device);
  $('#qrAccounts').innerHTML = list.map(a => `
    <div class="kv">
      <span class="k">${esc(accountSymbol(a))} · <span data-qr-bal="${esc(a.Id)}">…</span></span>
      <span class="v">${esc(a.Address)}</span>
    </div>`).join('');
  list.forEach(async a => {
    const cell = $(`[data-qr-bal="${CSS.escape(a.Id)}"]`);
    try {
      const r = await backendRequest('Account:balance', 'POST', { Id: a.Id });
      if (cell) cell.textContent = formatUnits(BigInt(r.balance ?? r.Balance ?? '0'), QR_DECIMALS[a.Type] ?? 0, 6);
    } catch { if (cell) cell.textContent = 'balance unavailable'; }
  });
}

// --- Send -------------------------------------------------------------------
// Draw one QR code (rows of '0'/'1') on a canvas, with a quiet zone.
function qrDraw(canvas, code) {
  const quiet = 4, n = code.size + 2 * quiet;
  const scale = Math.max(2, Math.floor(360 / n));
  canvas.width = canvas.height = n * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  code.rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) if (row[x] === '1') ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
  });
}

// Show an unsigned request as an (animated) QR for the device and take its
// signed answer back — by camera, file or paste — then broadcast. Resolves with
// the transaction id (or, for a message request, the signature); rejects with
// "Cancelled." when the user backs out.
function qrSignFlow(profile, req, codes) {
  return new Promise((resolve, reject) => {
    const canScan = !!navigator.mediaDevices?.getUserMedia;
    const psbt = req.payload && req.payload.psbt;
    // A message or typed-data request carries its scheme; a transaction does not.
    const what = req.payload && req.payload.scheme ? 'message' : 'transaction';
    let timer = null, scanning = false, settled = false;
    const finish = (fn, v) => { if (settled) return; settled = true; clearInterval(timer); fn(v); };
    const submit = async source => {
      // The route waiting on this request (see airgapSignEvent) takes it from here.
      const out = await backendRequest('Airgap:submitSignature', 'POST', { ...source, RequestId: req.request_id });
      finish(resolve, String((out.type === 'message' ? out.signature : out.id) ?? ''));
    };
    const show = error => {
      openModal(`
        <div class="card-pad stack" style="--gap:16px">
          <div class="eyebrow">${esc(profile.name)} · step 1 of 2</div>
          <h2 class="title">Scan with your device</h2>
          <canvas id="qrCanvas" style="width:100%;max-width:360px;margin:0 auto;border-radius:10px"></canvas>
          <p class="subtitle">${codes.length > 1 ? `Animated QR · ${codes.length} frames. ` : ''}Review and approve the ${what} on the device, then bring its answer back.</p>
          <div class="err-inline" id="qrReqErr">${esc(error || '')}</div>
          <div class="btn-row wrap">
            ${canScan ? '<button class="btn primary grow" type="button" id="qrAnswerScan">Scan the signed answer</button>' : ''}
            <label class="btn subtle" for="qrAnswerFile">Upload signed file</label>
            <input type="file" id="qrAnswerFile" class="hidden" />
            ${profile.files && psbt ? '<button class="btn subtle" type="button" id="qrPsbtSave">Save .psbt for microSD</button>' : ''}
          </div>
          <textarea class="textarea mono" id="qrAnswerText" spellcheck="false" placeholder="…or paste the signed answer" style="min-height:64px"></textarea>
          <div class="btn-row">
            <button class="btn subtle" type="button" data-close>Cancel</button>
            <button class="btn subtle grow" type="button" id="qrAnswerPaste">Send pasted answer</button>
          </div>
        </div>`);
      const canvas = $('#qrCanvas');
      let frame = 0;
      qrDraw(canvas, codes[0]);
      clearInterval(timer);
      timer = setInterval(() => {
        // The modal going away (Cancel, backdrop) while not scanning = cancelled.
        if ($('#qrCanvas') !== canvas) { if (!scanning) finish(reject, new Error('Cancelled.')); return; }
        frame = (frame + 1) % codes.length;
        qrDraw(canvas, codes[frame]);
      }, 280);
      // A failed answer keeps the request on screen, with the reason.
      const guard = fn => async () => { try { await fn(); } catch (e) { if (!settled) show(e.message || String(e)); } };
      if (canScan) $('#qrAnswerScan').onclick = guard(async () => {
        scanning = true;
        let decoderId;
        try { decoderId = await qrScan('Scan the signed answer'); } finally { scanning = false; }
        if (decoderId) await submit({ DecoderId: decoderId }); else show();
      });
      $('#qrAnswerFile').onchange = guard(async e => { const f = e.target.files[0]; if (f) await submit({ Payload: await qrReadFile(f) }); });
      $('#qrAnswerPaste').onclick = guard(async () => {
        const t = $('#qrAnswerText').value.trim();
        if (!t) throw new Error('Paste the signed answer first.');
        await submit({ Payload: t });
      });
      if ($('#qrPsbtSave')) $('#qrPsbtSave').onclick = () => {
        const bin = atob(psbt), bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
        const link = el('a'); link.href = url; link.download = 'unsigned.psbt'; link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      };
    };
    show();
  });
}

function qrInit() {
  if (hardware.wired) return;
  hardware.wired = true;
  $('#qrScanKeys').onclick = () => qrRun('#qrKeysErr', async () => {
    const decoderId = await qrScan('Scan the key export');
    if (decoderId) await qrImport({ DecoderId: decoderId });
  });
  $('#qrKeysFile').onchange = e => qrRun('#qrKeysErr', async () => {
    const f = e.target.files[0];
    e.target.value = '';
    if (f) await qrImport({ Payload: await qrReadFile(f) });
  });
  $('#qrKeysImport').onclick = () => qrRun('#qrKeysErr', async () => {
    const t = $('#qrKeysText').value.trim();
    if (!t) throw new Error('Paste the export first.');
    await qrImport({ Payload: t });
    $('#qrKeysText').value = '';
  });
  // The WebHID picker needs the click's user activation.
  $('#ccConnect').onclick = () => qrRun('#ccErr', async () => {
    const info = await backendRequest('CatCard:info', 'POST', { Request: true });
    $('#ccState').className = 'bk-status live';
    $('#ccStateText').textContent = info.unlocked ? 'connected' : 'locked';
    $('#ccInfo').innerHTML = ledgerKv([['Board', String(info.board ?? '')], ['Firmware', String(info.firmware ?? '')], ['Unlocked', info.unlocked ? 'yes' : 'no — enter the PIN on the device']]);
    $('#ccInfo').classList.remove('hidden');
    $('#ccAdd').disabled = false;
  });
  $('#ccAdd').onclick = () => qrRun('#ccErr', async () => {
    const keys = await backendRequest('CatCard:getKeys', 'POST', {});
    const params = { Keys: keys.keys, Name: 'CatCard' };
    if (keys.master_fingerprint) params.MasterFingerprint = keys.master_fingerprint;
    if (hardware.wallets.catcardUsb) params.Wallet = hardware.wallets.catcardUsb;
    const res = await backendRequest('CatCard:import', 'POST', params);
    hardware.wallets.catcardUsb = res.wallet.Id;
    const list = qrAccountsOf('catcard');
    for (const a of res.accounts) if (!list.some(x => x.Id === a.Id)) list.push({ ...a, usb: true });
    qrRenderAccounts();
    await hwSyncSession();
    toast('ok', `${res.accounts.length} account${res.accounts.length === 1 ? '' : 's'} added`);
  });
}

// CatCard USB events: the pairing code to compare, and "waiting for the person
// at the device".
function catcardEvent(name, d) {
  if (name === 'catcard:waiting') {
    toast('ok', d.for === 'signature' ? 'Approve the transaction on your CatCard' : 'Choose the account to share on your CatCard');
    return;
  }
  const answer = accept => { closeModal(); backendRequest('CatCard:pairResponse', 'POST', { Id: d.id, Accept: accept }).catch(() => {}); };
  openModal(`
    <div class="card-pad stack" style="--gap:18px">
      <div class="eyebrow">CatCard · pairing</div>
      <h2 class="title mono" style="letter-spacing:0.12em">${esc(d.code)}</h2>
      <p class="subtitle">Check that your CatCard shows the same code, then confirm on both. If the codes differ, cancel: something is between this page and your device.</p>
      <div class="btn-row">
        <button class="btn subtle" type="button" id="ccPairNo">Cancel</button>
        <button class="btn primary grow" type="button" id="ccPairYes">The codes match</button>
      </div>
    </div>`);
  $('#ccPairNo').onclick = () => answer(false);
  $('#ccPairYes').onclick = () => answer(true);
}


// ============================================================================
// Hardware wallet as the session wallet.
//
// Once a device's accounts are read, the dashboard is the same one a software
// wallet gets — Accounts with balances, Send, Receive — backed by those
// accounts. Only signing differs: it happens on the device (hwSignAndSend).
// The Hardware tab stays for the device itself: adding accounts, apps, firmware.
// ============================================================================

const HW_CHAIN = { ethereum: 'evm', bitcoin: 'bitcoin', solana: 'solana' };
const HW_NAMES = { ledger: 'Ledger', keystone: 'Keystone', catcard: 'CatCard · Coldcard' };

function hwAccountList(device) {
  return device === 'ledger' ? ledger.accounts : qrAccountsOf(device);
}

// Make the selected device's accounts the session's (first account per chain).
// A device with no accounts yet leaves the current session alone.
async function hwSyncSession() {
  const device = hardware.device;
  const list = hwAccountList(device);
  if (!list.length) return;
  const first = !session.hw;
  const accounts = {};
  for (const a of list) {
    const chain = HW_CHAIN[a.Type];
    // A Litecoin/Dogecoin/BCH-pinned account is not the Bitcoin slot.
    if (a.Type === 'bitcoin' && a.Chain && a.Chain !== 'bitcoin') continue;
    if (chain && !accounts[chain]) accounts[chain] = { id: a.Id, address: a.Address, type: a.Type, usb: !!a.usb };
  }
  session.hw = { device };
  session.mpc = false;
  session.privkey = null;
  session.mnemonic = null;
  session.passphrase = null;
  session.accounts = accounts;
  session.addresses = Object.fromEntries(Object.entries(accounts).map(([c, a]) => [c, a.address]));
  await loadChainMeta();
  setConsoleMode(false);   // Accounts / Send / Settings tabs alongside Hardware
  applyMpcGuards();
  renderAccounts();
  onSendChainChange();
  refreshAllBalances();
  if (first) toast('ok', `${HW_NAMES[device]} wallet ready`, 'Balances, Send and Receive are on the Accounts and Send tabs.');
}

// Forget the hardware session (nothing is stored; the device is untouched).
function hwDisconnect() {
  clearSendForm();
  session.hw = null;
  session.addresses = null;
  session.accounts = null;
  ledger.accounts = []; ledger.wallet = null;
  hardware.accounts = {}; hardware.wallets = {};
  if (ledger.wired) ledgerRenderAccounts();
  if (hardware.wired) qrRenderAccounts();
  showScreen('onboarding');
  goStep('choose');
}

// Sign the reviewed transaction from a hardware account and return the
// transaction id. This is the same generic route a software wallet uses
// (minus the Keys): libwallet sees the account is on a hardware wallet and
// has the device sign. USB devices are driven from inside that call; an
// air-gapped one makes it emit `airgap:sign` (see airgapSignEvent) and wait.
async function hwSignAndSend(acct, request) {
  const device = session.hw.device;
  if (device === 'ledger') {
    await ledgerEnsureApp(LEDGER_APPS[acct.type]);
    toast('ok', 'Review the transaction on your Ledger');
  } else if (acct.usb) {
    toast('ok', 'Review the transaction on your CatCard');
  }
  const p = HW_PROFILES[device];
  const params = { ...request };
  // Small frames scan reliably from a laptop screen.
  if (!p.usb && !acct.usb) Object.assign(params, { Transport: p.transport, MaxFragmentLen: 120, MaxPartLen: 300 });
  const r = await backendRequest('Account:signAndSendTransaction', 'POST', params);
  if ($('#qrCanvas')) closeModal();
  return String(r.hash ?? r.txid ?? r.signature ?? r.id ?? '');
}

// `airgap:sign`: a generic signing route is waiting on an air-gapped signer.
// Show its request as a QR code and take the answer back; submitting hands it
// to the waiting route, cancelling fails that route.
async function airgapSignEvent(d) {
  const req = d.request;
  const p = HW_PROFILES[session.hw?.device] || HW_PROFILES.keystone;
  try {
    const { codes } = await backendRequest('Airgap:qr', 'POST', { Parts: req.parts });
    await qrSignFlow(p, req, codes);
  } catch {
    backendRequest('Airgap:cancelSign', 'POST', { RequestId: req.request_id }).catch(() => {});
  }
}

// Receive: the account's address as text and as a QR code. A hardware wallet
// that can show addresses gets "Verify on device" — the check that this page
// is displaying the device's own address.
async function openReceive(chain) {
  const acct = session.accounts?.[chain];
  const addr = session.addresses?.[chain];
  if (!addr) return;
  const m = CHAIN_META[chain];
  const device = session.hw?.device;
  const canVerify = !!session.hw && (device === 'ledger' || acct?.usb);
  openModal(`
    <div class="card-pad stack" style="--gap:16px">
      <div class="eyebrow">Receive · ${esc(m.name)}</div>
      <canvas id="rcCanvas" style="width:100%;max-width:260px;margin:0 auto;border-radius:10px"></canvas>
      <div class="panel mono" style="word-break:break-all;text-align:center">${esc(addr)}</div>
      <div class="err-inline" id="rcErr"></div>
      <div class="btn-row wrap">
        <button class="btn subtle" type="button" data-close>Close</button>
        ${canVerify ? '<button class="btn subtle" type="button" id="rcVerify">Verify on device</button>' : ''}
        <button class="btn primary grow" type="button" id="rcCopy">Copy address</button>
      </div>
    </div>`);
  $('#rcCopy').onclick = () => copyText(addr, $('#rcCopy'), 'Copy address');
  if (canVerify) $('#rcVerify').onclick = async () => {
    const btn = $('#rcVerify');
    btn.disabled = true;
    try {
      if (device === 'ledger') {
        await ledgerEnsureApp(LEDGER_APPS[acct.type]);
        // ledgerEnsureApp may have replaced this modal to offer an app install.
        if (!$('#rcErr')) return openReceive(chain);
      }
      toast('ok', 'Compare the address with the one on your device');
      await backendRequest(device === 'ledger' ? 'Ledger:showAddress' : 'CatCard:showAddress', 'POST', { Account: acct.id });
      toast('ok', 'Address confirmed on the device');
    } catch (e) {
      if ($('#rcErr')) $('#rcErr').textContent = e.code === 4001 ? 'Not confirmed on the device.' : (e.message || String(e));
    } finally { btn.disabled = false; }
  };
  try {
    const { codes } = await backendRequest('Airgap:qr', 'POST', { Text: addr, Ecc: 'M' });
    if ($('#rcCanvas')) qrDraw($('#rcCanvas'), codes[0]);
  } catch { $('#rcCanvas')?.remove(); }
}

// ============================================================================
// Start (last, once every module-level binding above is initialised)
// ============================================================================

if (isFramed()) {
  const msg = document.createElement('p');
  msg.textContent = 'For your security, this wallet cannot run inside a frame. ';
  const open = document.createElement('a');
  open.href = location.href;
  open.target = '_blank';
  open.rel = 'noopener noreferrer';
  open.textContent = 'Open it in its own tab.';
  msg.append(open);
  document.body.replaceChildren(msg);
} else {
  boot();
}
