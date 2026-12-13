// Key tool: private keys held in this tab's memory only (docs/keytool.md).
//
// Privacy rules this file keeps:
// - Nothing is persisted: no localStorage, sessionStorage, IndexedDB or cookies.
// - Secrets never go into a URL, the page title or the console (this file logs
//   nothing). Exported keys stay in a local variable and reach the DOM only when
//   the user reveals them; secret inputs are cleared once a request is sent.
// - Everything shown comes in through textContent / attributes, never innerHTML.
// - Offline by default. The transaction panes (tx-*.mjs) have online buttons
//   (fetch coins, fill, broadcast, …) that work only once the user turns the
//   network on, after a confirmation naming the hosts; nothing fetches on its own.
// - The KeyTool session opens on load and closes (wiping its keys) on pagehide
//   and on "Forget everything".

import { MODCHAIN_HOST, customRpcHosts } from './tx-common.mjs';

const $ = id => document.getElementById(id);
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function button(className, text, onClick) {
  const b = el('button', className, text);
  b.type = 'button';
  if (onClick) b.addEventListener('click', onClick);
  return b;
}
const paint = () => new Promise(resolve => setTimeout(resolve, 30)); // let a label repaint before a blocking KDF

// --- Frame protection --------------------------------------------------------
// The wallet's rule: a meta CSP can't set frame-ancestors, so refuse to run
// framed. Nothing is wired and the WASM never loads.
function isFramed() {
  try { return window.top !== window.self; } catch { return true; }
}

// --- The engine ----------------------------------------------------------------

let wasm = null;
let handle = null;
let session = null;
let keys = [];             // KeyTool:list Keys (public data only)
let addrs = new Map();     // key id -> KeyTool:addresses entries
const openDetails = new Set(); // key ids whose "all addresses" is open
const keyListeners = new Set(); // called with the key list after every change

async function call(path, params = {}) {
  if (handle == null) throw new Error('The key engine is still loading.');
  const reply = JSON.parse(await wasm.libwallet_request(handle, JSON.stringify({ path, verb: 'POST', params })));
  if (reply.result === 'error') {
    const err = new Error(reply.error || 'The request failed.');
    err.code = reply.code;
    throw err;
  }
  return reply.data;
}

/** A KeyTool request in the open session. */
function kt(action, params = {}) {
  if (!session) return Promise.reject(new Error('No key session is open. Reload the page.'));
  return call(`KeyTool:${action}`, { Session: session, ...params });
}

async function openSession() {
  session = (await call('KeyTool:open')).Session;
  if (!session) throw new Error('The key engine returned no session.');
  $('fatal').textContent = '';
  $('keyLoading').hidden = true;
  $('keyWorkspace').hidden = false;
}

function closeSession() {
  $('keyWorkspace').hidden = true;
  $('keyLoading').hidden = false;
  if (!session) return;
  const params = { Session: session };
  session = null;
  wasm.libwallet_request(handle, JSON.stringify({ path: 'KeyTool:close', verb: 'POST', params })).catch(() => {});
}

// --- Network: offline by default ---------------------------------------------
// Every request that goes online first calls requireOnline(): the user has to
// have turned the network on. The hosts the page may reach are the CSP's
// connect-src (index.html), listed in tx-common.mjs.

const ONLINE_FEATURES = true;
const net = { online: false };
const netListeners = new Set();

function setOnline(on) {
  const was = net.online;
  net.online = !!on && ONLINE_FEATURES;
  $('netState').classList.toggle('online', net.online);
  $('netLabel').textContent = net.online
    ? 'Online — only the requests you start, to the node each pane names'
    : 'Offline — nothing leaves this page';
  $('netToggle').textContent = net.online ? 'Go offline' : 'Go online';
  $('netToggle').setAttribute('aria-pressed', String(net.online));
  $('netToggle').disabled = !ONLINE_FEATURES;
  $('netHint').hidden = ONLINE_FEATURES;
  if (was !== net.online) for (const listener of netListeners) listener(net.online);
}

function requireOnline(what) {
  if (!net.online) throw new Error(`${what} needs the network. Turn it on at the top of the page first.`);
}

async function toggleNetwork() {
  if (net.online) return setOnline(false);
  const custom = customRpcHosts();
  const ok = await confirmAction(
    'Going online lets this page send the requests you start, when you press a button marked “online” ' +
    `(coins, fees, nonce, blockhash, balances, broadcasting), to: ${MODCHAIN_HOST} for Bitcoin-family chains and Solana; ` +
    'the chosen EVM chain’s public node (named in the EVM pane, e.g. api.mycryptoapi.com for Ethereum)' +
    `${custom.length ? `; and the custom node${custom.length > 1 ? 's' : ''} you set: ${custom.join(', ')}` : ''}. ` +
    'That node sees the addresses you ask about, together, and your IP address. Keys never leave the page.',
    'Go online', 'btn primary grow');
  if (ok) setOnline(true);
}

// --- Small helpers -----------------------------------------------------------

async function copyText(text, btn) {
  const original = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
    btn.classList.add('done');
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = original; btn.classList.remove('done'); }, 1400);
}

/** Run `work` with `btn` disabled and relabeled; errors go to `errorEl`. */
async function busy(btn, label, errorEl, work) {
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  if (errorEl) errorEl.textContent = '';
  await paint();
  try {
    return await work();
  } catch (err) {
    if (errorEl) errorEl.textContent = err.message || String(err);
    return undefined;
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

function hideSecret(id) {
  const input = $(id);
  input.type = 'password';
  const reveal = document.querySelector(`[data-reveal="${id}"]`);
  if (reveal) reveal.textContent = 'Show';
}

let confirmResolve = null;
function confirmAction(text, okLabel, okClass = 'btn danger grow') {
  $('confirmText').textContent = text;
  $('confirmOk').textContent = okLabel;
  $('confirmOk').className = okClass;
  $('confirmDialog').showModal();
  $('confirmCancel').focus();
  return new Promise(resolve => { confirmResolve = resolve; });
}
function confirmDone(ok) {
  const resolve = confirmResolve;
  confirmResolve = null;
  if ($('confirmDialog').open) $('confirmDialog').close();
  if (resolve) resolve(ok);
}

// --- Naming things -----------------------------------------------------------

const CHAIN_NAMES = {
  evm: 'EVM', tron: 'Tron', bitcoin: 'Bitcoin', 'bitcoin-testnet': 'Bitcoin testnet / signet',
  litecoin: 'Litecoin', dogecoin: 'Dogecoin', 'bitcoin-cash': 'Bitcoin Cash', monacoin: 'Monacoin',
  zcash: 'Zcash (transparent)', solana: 'Solana',
};
const KIND_NAMES = {
  p2wpkh: 'Native SegWit (P2WPKH)', 'p2sh:p2wpkh': 'Nested SegWit (P2SH-P2WPKH)', p2pkh: 'Legacy (P2PKH)',
  p2pukh: 'Legacy, uncompressed key (P2PKH)', p2tr: 'Taproot (P2TR)', evm: 'Ethereum and every EVM chain',
  tron: 'Tron', solana: 'Solana',
};
const FORMAT_NAMES = {
  hex: 'hex', wif: 'WIF', keystore: 'Ethereum keystore', 'json-array': 'JSON byte array', base64: 'base64',
  base58: 'base58', 'solana-keypair': 'Solana keypair', bip39: 'recovery phrase',
  address: 'an address', pubkey: 'a public key', xonly: 'an x-only public key', 'solana-address': 'a Solana address',
};
const CANDIDATE_ADDRESS_NAMES = {
  EVM: 'EVM', BitcoinP2WPKH: 'Bitcoin native SegWit', BitcoinP2SHP2WPKH: 'Bitcoin nested SegWit',
  BitcoinP2PKH: 'Bitcoin legacy', BitcoinP2PKHUncompressed: 'Bitcoin legacy, uncompressed key', Solana: 'Solana',
};

const chainName = chain => CHAIN_NAMES[chain] || chain;
const keyName = k => k.Label || `Key ${k.Id}`;

function keyTypeName(curve, keyType) {
  if (keyType === 'watch') return curve === 'secp256k1' ? 'secp256k1, watch-only' : 'Ed25519, watch-only';
  if (curve === 'secp256k1') return 'secp256k1';
  return keyType === 'scalar' ? 'Ed25519 raw scalar' : 'Ed25519 seed';
}

function describeSource(src = {}) {
  const fmt = FORMAT_NAMES[src.Format] || src.Format;
  const hint = src.Hint ? `, for ${src.Hint.replace(':', ' ')}` : '';
  switch (src.Type) {
    case 'privateKey': return `Imported private key (${fmt}${src.Encoding && src.Encoding !== src.Format ? `, ${src.Encoding}` : ''})${hint}`;
    case 'mnemonic': return `From a recovery phrase, path ${src.Path}${hint}`;
    case 'xprv': return `From an extended key (${src.Format}), path ${src.Path}${hint}`;
    case 'generated': return 'Generated in this page';
    case 'watch': {
      const origin = src.Bip32 ? ` (origin ${src.Bip32.Fingerprint}/${src.Bip32.Path.replace(/^m\/?/, '')})` : '';
      return src.Path
        ? `Watch-only, from an extended public key (${src.Format}), path ${src.Path}${origin}${hint}`
        : `Watch-only, from ${fmt}: no secret, someone else signs`;
    }
    default: return src.Type || 'Unknown source';
  }
}

// --- Tabs ----------------------------------------------------------------------

function wireTabs(list, onSelect) {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const select = tab => {
    for (const t of tabs) {
      const on = t === tab;
      t.classList.toggle('on', on);
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute('aria-controls')).hidden = !on;
    }
    if (onSelect) onSelect(tab);
  };
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', event => {
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      const target = tabs[(next + tabs.length) % tabs.length];
      target.focus();
      select(target);
    });
  });
  return select;
}

// --- Adding keys -----------------------------------------------------------------

function setAddMode(mode) {
  for (const b of $('addMode').querySelectorAll('button')) {
    const on = b.dataset.mode === mode;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  }
  for (const pane of document.querySelectorAll('[data-mode-pane]')) pane.hidden = pane.dataset.modePane !== mode;
  $('addStatus').textContent = '';
}

/** After an import: refresh, say what happened, point at the keys. */
async function added(reply) {
  await refreshKeys();
  const fresh = reply.Added || [];
  const existing = reply.Existing || [];
  const parts = [];
  if (fresh.length) parts.push(fresh.length === 1 ? `Added ${fresh[0]}.` : `Added ${fresh.length} keys.`);
  if (existing.length) parts.push(existing.length === 1 ? `${existing[0]} was already here.` : `${existing.length} were already here.`);
  $('addStatus').textContent = parts.join(' ');
  highlight([...fresh, ...existing]);
}

function highlight(ids) {
  let first = null;
  for (const id of ids) {
    const card = document.querySelector(`.kt-key[data-key="${CSS.escape(id)}"]`);
    if (!card) continue;
    first = first || card;
    card.classList.add('found');
    setTimeout(() => card.classList.remove('found'), 2500);
  }
  if (first) first.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

// Private key: typed, or loaded from a file and never put on screen.
const KEY_FILE_MAX = 64 * 1024;
const pk = { file: null };

const pkInput = () => (pk.file ? pk.file.text : $('pkKey').value.trim());

function pkReadingsReset() {
  $('pkCandidates').hidden = true;
  $('pkCandidateList').replaceChildren();
  $('pkError').textContent = '';
}

function pkClear() {
  pk.file = null;
  $('pkKey').value = '';
  $('pkKey').disabled = false;
  $('pkPassword').value = '';
  $('pkLabel').value = '';
  $('pkFile').value = '';
  $('pkFileRow').hidden = true;
  $('pkFileNote').textContent = '';
  $('pkPwRow').hidden = true;
  $('pkClaimed').textContent = '';
  hideSecret('pkKey');
  hideSecret('pkPassword');
  pkReadingsReset();
}

async function pkLoadFile(file) {
  $('pkError').textContent = '';
  if (!file) return;
  if (file.size > KEY_FILE_MAX) { $('pkError').textContent = 'That file is too large to be a private key.'; return; }
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text;
  const printable = bytes.length > 0 && bytes.every(b => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127));
  if (printable) {
    text = new TextDecoder().decode(bytes).trim();
  } else if (bytes.length === 32 || bytes.length === 64) {
    text = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  } else {
    bytes.fill(0);
    $('pkError').textContent = 'A binary key file must hold exactly 32 or 64 bytes.';
    return;
  }
  bytes.fill(0);
  pk.file = { name: file.name, text };
  $('pkKey').value = '';
  $('pkKey').disabled = true;
  $('pkFileNote').textContent = `Key loaded from ${file.name} (not shown).`;
  $('pkFileRow').hidden = false;
  $('pkFile').value = '';
  $('pkPwRow').hidden = true;
  pkReadingsReset();
}

async function pkImport(narrow = {}) {
  const Key = pkInput();
  if (!Key) { $('pkError').textContent = 'Enter or load a private key.'; return; }
  const params = { Type: 'privateKey', Key, Label: $('pkLabel').value.trim(), ...narrow };
  const password = $('pkPassword').value;
  if (!$('pkPwRow').hidden) {
    if (!password) { $('pkError').textContent = 'Enter the keystore’s password.'; $('pkPassword').focus(); return; }
    params.Password = password;
  }
  const label = params.Password ? 'Decrypting…' : 'Importing…';
  const reply = await busy($('pkSubmit'), label, $('pkError'), () => kt('import', params));
  if (!reply) return;
  if (reply.NeedsPassword) {
    $('pkPwRow').hidden = false;
    $('pkClaimed').textContent = reply.ClaimedAddress
      ? `This keystore says it holds the key for ${reply.ClaimedAddress}.`
      : 'This keystore is encrypted.';
    $('pkPassword').focus();
    return;
  }
  if (reply.Ambiguous) { pkCandidates(reply.Candidates || []); return; }
  pkClear();
  await added(reply);
}

function pkCandidates(candidates) {
  const list = candidates.map(c => {
    const card = el('div', 'kt-cand');
    card.setAttribute('role', 'listitem');
    const head = el('div', 'kt-cand-head');
    head.append(el('span', '', `${keyTypeName(c.Curve, c.KeyType)}, read as ${FORMAT_NAMES[c.Format] || c.Format}`));
    // A candidate's fields go back as they are (Format: its input format, KeyType: seed / scalar).
    const narrow = { Curve: c.Curve, Encoding: c.Encoding, Format: c.Format, KeyType: c.KeyType };
    head.append(button('btn primary sm', 'Import this one', () => pkImport(narrow)));
    card.append(head);
    for (const [name, address] of Object.entries(c.Addresses || {})) {
      if (!address) continue;
      const row = el('div', 'kt-addr-row');
      row.append(el('span', 'kt-addr-kind', CANDIDATE_ADDRESS_NAMES[name] || name), el('p', 'kt-addr', address));
      card.append(row);
    }
    return card;
  });
  $('pkCandidateList').replaceChildren(...list);
  $('pkCandidates').hidden = false;
  $('pkCandidatesTitle').focus();
}

// Recovery phrase.
function parsePaths(text) {
  return text.split('\n').map(line => line.trim()).filter(Boolean).map(line => {
    const [Path, curve, ...rest] = line.split(/\s+/);
    if (rest.length || (curve && !['ed25519', 'secp256k1'].includes(curve.toLowerCase()))) {
      throw new Error(`Can't read the path line “${line}”: a path, then optionally ed25519 or secp256k1.`);
    }
    return curve ? { Path, Curve: curve.toLowerCase() } : { Path };
  });
}

async function mnImport() {
  const err = $('mnError');
  const Mnemonic = $('mnPhrase').value.trim().split(/\s+/).join(' ').toLowerCase();
  if (!Mnemonic) { err.textContent = 'Enter the recovery phrase.'; return; }
  const params = { Type: 'mnemonic', Mnemonic, Passphrase: $('mnPassphrase').value, Label: $('mnLabel').value.trim() };
  try {
    if ($('mnModeCustom').checked) {
      params.Paths = parsePaths($('mnPaths').value);
      if (!params.Paths.length) throw new Error('Enter at least one path, or use the standard set.');
    } else {
      const index = Number($('mnIndex').value || 0);
      if (!Number.isInteger(index) || index < 0 || index > 0x7fffffff) throw new Error('The address index is a whole number from 0.');
      params.Index = index;
    }
  } catch (e) {
    err.textContent = e.message;
    return;
  }
  const reply = await busy($('mnSubmit'), 'Deriving…', err, () => kt('import', params));
  if (!reply) return;
  for (const id of ['mnPhrase', 'mnPassphrase', 'mnLabel']) $(id).value = '';
  hideSecret('mnPhrase');
  hideSecret('mnPassphrase');
  await added(reply);
}

// Extended private key.
async function xpImport() {
  const err = $('xpError');
  const Key = $('xpKey').value.trim();
  if (!Key) { err.textContent = 'Enter the extended private key.'; return; }
  const params = { Type: 'xprv', Key, Label: $('xpLabel').value.trim() };
  const paths = $('xpPaths').value.split('\n').map(p => p.trim()).filter(Boolean);
  if (paths.length) params.Paths = paths;
  const reply = await busy($('xpSubmit'), 'Deriving…', err, () => kt('import', params));
  if (!reply) return;
  for (const id of ['xpKey', 'xpLabel']) $(id).value = '';
  hideSecret('xpKey');
  await added(reply);
}

// Watch-only: an address, a public key or an extended public key.
const looksExtended = v => /^\[|^[xyztuv]pub/i.test(v.trim());
const looks32 = v => /^(0x)?[0-9a-f]{64}$/i.test(v.trim());

function watchInputChanged() {
  const v = $('wKey').value;
  $('wXpubRow').hidden = !looksExtended(v);
  $('wCurveRow').hidden = !looks32(v);
  $('wError').textContent = '';
}

/** KeyTool:import parameters of the watch-only form's values. */
function watchParams({ key, label = '', curve = '', paths = '', branch = '0', start = 0, count = 5, origin = '' }) {
  const Key = String(key || '').trim();
  if (!Key) throw new Error('Enter an address, a public key or an extended public key.');
  const params = { Type: 'watch', Key, Label: String(label).trim() };
  if (looks32(Key) && curve) params.Curve = curve;
  if (looksExtended(Key)) {
    const list = String(paths).split('\n').map(p => p.trim()).filter(Boolean);
    if (list.length) params.Paths = list;
    else params.Range = { Branch: String(branch), Start: Number(start) || 0, Count: Number(count) || 1 };
    if (String(origin).trim() && !Key.startsWith('[')) params.Origin = String(origin).trim();
  }
  return params;
}

async function watchImport() {
  const err = $('wError');
  let params;
  try {
    params = watchParams({
      key: $('wKey').value, label: $('wLabel').value, curve: $('wCurve').value, paths: $('wPaths').value,
      branch: $('wBranch').value, start: $('wStart').value, count: $('wCount').value, origin: $('wOrigin').value,
    });
  } catch (e) { err.textContent = e.message; return; }
  const reply = await busy($('wSubmit'), 'Adding…', err, () => kt('import', params));
  if (!reply) return;
  for (const id of ['wKey', 'wLabel', 'wPaths', 'wOrigin']) $(id).value = '';
  watchInputChanged();
  await added(reply);
}

async function generate() {
  const reply = await busy($('genSubmit'), 'Generating…', $('genError'),
    () => kt('generate', { Curve: $('genCurve').value, Label: $('genLabel').value.trim() }));
  if (!reply) return;
  $('genLabel').value = '';
  await added({ Added: [reply.Key.Id] });
}

// --- Held keys -----------------------------------------------------------------

async function refreshKeys() {
  if (!session) { keys = []; addrs = new Map(); }
  else {
    keys = (await kt('list')).Keys;
    addrs = new Map((await kt('addresses')).Keys.map(k => [k.Id, k.Addresses]));
  }
  renderKeys();
  for (const listener of keyListeners) listener(keys);
}

function renderKeys() {
  $('keyList').replaceChildren(...keys.map(keyCard));
  $('keysEmpty').hidden = keys.length > 0;
  $('keyCount').textContent = keys.length ? `${keys.length} ${keys.length === 1 ? 'key' : 'keys'} in memory` : '';
  for (const id of [...openDetails]) if (!addrs.has(id)) openDetails.delete(id);
}

function addressRow(kindLabel, address, title) { // title: a function, so a renamed key shows its new label
  const row = el('div', 'kt-addr-row');
  const btns = el('div', 'kt-addr-btns');
  const copy = button('copy', 'Copy');
  copy.setAttribute('aria-label', `Copy ${kindLabel} address`);
  copy.addEventListener('click', () => copyText(address, copy));
  const qr = button('copy', 'QR', () => openQr(address, title()));
  qr.setAttribute('aria-label', `Show ${kindLabel} address as a QR code`);
  btns.append(copy, qr);
  row.append(el('span', 'kt-addr-kind', kindLabel), el('p', 'kt-addr', address), btns);
  return row;
}

function keyCard(k) {
  const card = el('article', 'kt-key');
  card.dataset.key = k.Id;
  const all = addrs.get(k.Id) || [];

  const head = el('div', 'kt-key-head');
  const label = el('input', 'input');
  label.type = 'text';
  label.value = k.Label || '';
  label.placeholder = 'Add a label';
  label.maxLength = 80;
  label.autocomplete = 'off';
  label.spellcheck = false;
  label.setAttribute('aria-label', `Label of key ${k.Id}`);
  label.addEventListener('change', () => setLabel(k, label));
  label.addEventListener('keydown', event => { if (event.key === 'Enter') label.blur(); });
  const tags = el('div', 'kt-tags');
  tags.append(el('span', 'kt-tag id', k.Id), el('span', 'kt-tag', keyTypeName(k.Curve, k.KeyType)));
  if (k.Watch) {
    card.classList.add('watch');
    tags.append(el('span', 'kt-tag warn', 'watch-only: no secret'));
  }
  if (k.Curve === 'secp256k1' && k.Compressed === false) tags.append(el('span', 'kt-tag warn', 'uncompressed'));
  if (k.Curve === 'secp256k1' && k.Compressed == null && !k.Watch) tags.append(el('span', 'kt-tag', 'compression unknown'));
  if (k.XOnly) tags.append(el('span', 'kt-tag', 'x-only (Taproot)'));
  head.append(label, tags);
  card.append(head, el('p', 'kt-source', describeSource(k.Source)));

  // The main addresses, then every one grouped by chain.
  const main = el('div', 'stack gap-6');
  for (const [chainKind, address] of Object.entries(k.Addresses || {})) {
    const entry = all.find(a => a.Address === address);
    const [chain] = chainKind.split(':');
    const kind = entry ? entry.Kind : chainKind.slice(chain.length + 1) || chain;
    const kindLabel = kind === chain || chain === 'evm' ? chainName(chain) : `${chainName(chain)} · ${KIND_NAMES[kind] || kind}`;
    main.append(addressRow(kindLabel, address, () => `${keyName(k)} · ${kindLabel}`));
  }
  card.append(main);

  const details = el('details', 'kt-addrs');
  details.open = openDetails.has(k.Id);
  details.append(el('summary', '', k.PublicKey ? `All ${all.length} addresses and the public key` : 'The address (its public key isn’t known)'));
  details.addEventListener('toggle', () => { if (details.open) openDetails.add(k.Id); else openDetails.delete(k.Id); });
  const byChain = new Map();
  for (const a of all) {
    if (!byChain.has(a.Chain)) byChain.set(a.Chain, []);
    byChain.get(a.Chain).push(a);
  }
  for (const [chain, list] of byChain) {
    const group = el('section', 'kt-chain');
    group.append(el('h3', '', chainName(chain)));
    for (const a of list) {
      const kindLabel = KIND_NAMES[a.Kind] || a.Label || a.Kind;
      group.append(addressRow(kindLabel, a.Address, () => `${keyName(k)} · ${chainName(chain)} · ${kindLabel}`));
    }
    details.append(group);
  }
  const pub = el('section', 'kt-chain');
  if (k.PublicKey) {
    pub.append(el('h3', '', k.XOnly ? 'Public key (x-only)' : 'Public key'), el('p', 'kt-addr', k.PublicKey));
    details.append(pub);
  }
  card.append(details);

  const actions = el('div', 'kt-actions');
  // A watch-only key has no secret to export.
  if (!k.Watch) actions.append(button('btn ghost sm', 'Export…', () => openExport(k)));
  actions.append(button('btn subtle sm', 'Remove', () => removeKey(k)));
  card.append(actions);
  return card;
}

async function setLabel(k, input) {
  try {
    const updated = await kt('setLabel', { Key: k.Id, Label: input.value.trim() });
    Object.assign(k, updated);
    input.value = updated.Label || '';
    for (const listener of keyListeners) listener(keys);
  } catch (err) {
    input.value = k.Label || '';
    $('lookupResult').className = 'kt-hint bad';
    $('lookupResult').textContent = err.message;
  }
}

async function removeKey(k) {
  const ok = await confirmAction(k.Watch
    ? `Remove the watch-only ${keyName(k)} (${k.Id})?`
    : `Remove ${keyName(k)} (${k.Id})? Its secret is wiped from memory. Export it first if you still need it.`, 'Remove key');
  if (!ok) return;
  try {
    await kt('remove', { Key: k.Id });
  } finally {
    await refreshKeys();
  }
}

async function lookup() {
  const value = $('lookupInput').value.trim();
  const out = $('lookupResult');
  out.className = 'kt-hint';
  out.textContent = '';
  if (!value) return;
  const isPubKey = /^(0x)?([0-9a-fA-F]{64}|[0-9a-fA-F]{66}|[0-9a-fA-F]{130})$/.test(value);
  try {
    const r = await kt('lookup', isPubKey ? { PublicKey: value } : { Address: value });
    if (!r.Found) { out.textContent = 'No key in this page controls it.'; return; }
    const k = keys.find(x => x.Id === r.Key);
    const where = [r.Chain && chainName(r.Chain), r.Kind && KIND_NAMES[r.Kind]].filter(Boolean).join(' · ');
    out.className = 'kt-hint good';
    const who = k && k.Label ? `${k.Label} (${r.Key})` : `Key ${r.Key}`;
    out.textContent = `${who}${where ? `: ${where}` : ''}`;
    highlight([r.Key]);
  } catch (err) {
    out.className = 'kt-hint bad';
    out.textContent = err.message;
  }
}

// --- QR code of an address ---------------------------------------------------
// The QR modules come from libwallet (Airgap:qr), as in the wallet's Receive.

function qrDraw(canvas, code) {
  const quiet = 4;
  const n = code.size + 2 * quiet;
  const scale = Math.max(2, Math.floor(360 / n));
  canvas.width = canvas.height = n * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  code.rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) if (row[x] === '1') ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
  });
}

let qrAddress = '';
async function openQr(address, title) {
  qrAddress = address;
  $('qrTitle').textContent = title;
  $('qrAddress').textContent = address;
  const canvas = $('qrCanvas');
  canvas.hidden = false;
  canvas.width = canvas.height = 0;
  $('qrDialog').showModal();
  $('qrClose').focus();
  try {
    const { codes } = await call('Airgap:qr', { Text: address, Ecc: 'M' });
    if (qrAddress === address) qrDraw(canvas, codes[0]);
  } catch {
    canvas.hidden = true;
  }
}

// --- Export ------------------------------------------------------------------

const exp = { key: null, secret: null, shown: false, fileName: null };

function exportFormats(k) {
  if (k.Curve === 'secp256k1') {
    return [
      ['wif', 'WIF — Bitcoin-family wallets, Electrum'],
      ['hex', 'Hex — MetaMask and most EVM wallets'],
      ['keystore', 'Ethereum keystore file (password-encrypted JSON)'],
    ];
  }
  if (k.KeyType === 'seed') {
    return [
      ['solana', 'Solana keypair, base58 — Phantom, Solflare'],
      ['solana-json', 'Solana keypair, JSON array — solana-keygen id.json'],
      ['hex', 'Hex — the 32-byte seed'],
    ];
  }
  return [['hex', 'Hex — the 32-byte raw scalar']];
}

function exportForget() {
  exp.secret = null;
  exp.shown = false;
  exp.fileName = null;
  $('exportOut').hidden = true;
  $('exportSecret').textContent = 'Hidden. Reveal it only where nobody can see your screen.';
  $('exportSecret').classList.remove('shown');
  $('exportReveal').textContent = 'Reveal';
  $('exportReveal').setAttribute('aria-expanded', 'false');
  $('exportSave').hidden = true;
  $('exportError').textContent = '';
}

function exportOptions() {
  const format = $('exportFormat').value;
  $('exportWifOpts').hidden = format !== 'wif';
  $('exportKsOpts').hidden = format !== 'keystore';
  exportForget();
}

function openExport(k) {
  exp.key = k;
  exportForget();
  $('exportTitle').textContent = `Export ${keyName(k)} (${k.Id})`;
  $('exportFormat').replaceChildren(...exportFormats(k).map(([value, text]) => {
    const option = el('option', '', text);
    option.value = value;
    return option;
  }));
  $('exportChain').value = 'bitcoin';
  $('exportScript').value = '';
  $('exportCompressed').checked = k.Compressed !== false;
  $('exportPassword').value = '';
  $('exportPassword2').value = '';
  $('exportScrypt').value = '';
  hideSecret('exportPassword');
  exportOptions();
  $('exportDialog').showModal();
  $('exportFormat').focus();
}

async function runExport() {
  const k = exp.key;
  if (!k) return;
  const Format = $('exportFormat').value;
  const params = { Key: k.Id, Format };
  if (Format === 'wif') {
    params.Chain = $('exportChain').value;
    params.Compressed = $('exportCompressed').checked;
    if ($('exportScript').value) params.ScriptType = $('exportScript').value;
  }
  if (Format === 'keystore') {
    const pw = $('exportPassword').value;
    if (!pw) { $('exportError').textContent = 'Choose a password for the keystore.'; return; }
    if (pw !== $('exportPassword2').value) { $('exportError').textContent = 'The two passwords differ.'; return; }
    params.Password = pw;
    if ($('exportScrypt').value) params.ScryptN = Number($('exportScrypt').value);
  }
  exportForget();
  const reply = await busy($('exportRun'), Format === 'keystore' ? 'Encrypting…' : 'Exporting…', $('exportError'),
    () => kt('export', params));
  if (!reply) return;
  $('exportPassword').value = '';
  $('exportPassword2').value = '';
  exp.secret = reply.Key;
  const addr = k.Addresses || {};
  if (Format === 'keystore') exp.fileName = `keystore-${(addr.evm || k.Id).replace(/^0x/, '').toLowerCase()}.json`;
  if (Format === 'solana-json') exp.fileName = `${addr.solana || k.Id}.json`;
  $('exportSave').hidden = !exp.fileName;
  $('exportOut').hidden = false;
  $('exportReveal').focus();
}

function toggleReveal() {
  if (!exp.secret) return;
  exp.shown = !exp.shown;
  const out = $('exportSecret');
  out.textContent = exp.shown ? exp.secret : 'Hidden. Reveal it only where nobody can see your screen.';
  out.classList.toggle('shown', exp.shown);
  $('exportReveal').textContent = exp.shown ? 'Hide' : 'Reveal';
  $('exportReveal').setAttribute('aria-expanded', String(exp.shown));
}

function saveExport() {
  if (!exp.secret || !exp.fileName) return;
  const url = URL.createObjectURL(new Blob([exp.secret], { type: 'application/json' }));
  const a = el('a');
  a.href = url;
  a.download = exp.fileName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function closeExport() {
  exportForget();
  exp.key = null;
  $('exportPassword').value = '';
  $('exportPassword2').value = '';
  if ($('exportDialog').open) $('exportDialog').close();
}

// --- Messages ----------------------------------------------------------------

const SIGNABLE = new Set(['evm', 'solana', 'bitcoin', 'bitcoin-testnet', 'litecoin', 'dogecoin', 'bitcoin-cash', 'monacoin', 'zcash']);

function defaultScheme(chain, kind) {
  if (chain === 'evm') return 'evm';
  if (chain === 'solana') return 'solana';
  return kind === 'p2tr' ? 'bip322' : 'bitcoin';
}

function renderSignOptions() {
  const select = $('signAddress');
  const previous = select.value;
  // Watch-only keys can't sign.
  const signers = keys.filter(k => !k.Watch);
  const groups = signers.map(k => {
    const group = el('optgroup');
    group.label = `${keyName(k)} (${k.Id})`;
    for (const a of addrs.get(k.Id) || []) {
      if (!SIGNABLE.has(a.Chain)) continue;
      const kind = a.Chain === 'evm' || a.Chain === 'solana' ? '' : ` ${a.Kind}`;
      const option = el('option', '', `${chainName(a.Chain)}${kind} · ${a.Address}`);
      option.value = a.Address;
      option.dataset.chain = a.Chain;
      option.dataset.kind = a.Kind;
      option.dataset.key = k.Id;
      group.append(option);
    }
    return group;
  });
  select.replaceChildren(...groups);
  if (!signers.length) {
    const none = el('option', '', 'Add a key first');
    none.value = '';
    select.append(none);
  }
  if (previous && [...select.options].some(o => o.value === previous)) select.value = previous;
  else signAddressChanged();
  select.disabled = !signers.length;
  $('signSubmit').disabled = !signers.length;
}

function signAddressChanged() {
  const option = $('signAddress').selectedOptions[0];
  if (!option || !option.value) { $('signAddressHint').textContent = ''; return; }
  const { chain, kind, key } = option.dataset;
  $('signScheme').value = defaultScheme(chain, kind);
  $('signAddressHint').textContent = `Key ${key} · ${chainName(chain)}${chain === kind ? '' : ` · ${KIND_NAMES[kind] || kind}`}`;
  $('signOut').hidden = true;
}

let lastSigned = null;
async function signMessage() {
  const Address = $('signAddress').value;
  if (!Address) { $('signError').textContent = 'Add a key first.'; return; }
  const params = { Address, Scheme: $('signScheme').value, Message: $('signMessage').value, MessageEncoding: $('signEncoding').value };
  $('signOut').hidden = true;
  const reply = await busy($('signSubmit'), 'Signing…', $('signError'), () => kt('signMessage', params));
  if (!reply) return;
  lastSigned = { ...params, Address: reply.Address, Signature: reply.Signature, Chain: reply.Chain || '' };
  $('signSignature').value = reply.Signature;
  const where = [reply.Chain && chainName(reply.Chain), reply.Kind && (KIND_NAMES[reply.Kind] || reply.Kind)].filter(Boolean).join(' · ');
  $('signMeta').textContent = `Signed by ${reply.Address}${where ? ` (${where})` : ''} with key ${reply.Key}.`;
  $('signOut').hidden = false;
}

function signToVerify() {
  if (!lastSigned) return;
  $('verScheme').value = lastSigned.Scheme;
  $('verEncoding').value = lastSigned.MessageEncoding;
  $('verAddress').value = lastSigned.Address;
  $('verMessage').value = lastSigned.Message;
  $('verSignature').value = lastSigned.Signature;
  $('verChain').value = [...$('verChain').options].some(o => o.value === lastSigned.Chain) ? lastSigned.Chain : '';
  verSchemeChanged();
  $('verResult').hidden = true;
  $('verAddress').focus();
  $('formVerify').scrollIntoView({ block: 'start', behavior: 'smooth' });
}

function verSchemeChanged() {
  $('verChainRow').hidden = $('verScheme').value !== 'bitcoin';
}

async function verifyMessage() {
  const result = $('verResult');
  result.hidden = true;
  const params = {
    Scheme: $('verScheme').value, Address: $('verAddress').value.trim(), Message: $('verMessage').value,
    MessageEncoding: $('verEncoding').value, Signature: $('verSignature').value.trim(),
  };
  if (params.Scheme === 'bitcoin' && $('verChain').value) params.Chain = $('verChain').value;
  if (!params.Address || !params.Signature) { $('verError').textContent = 'Enter the address and the signature.'; return; }
  const reply = await busy($('verSubmit'), 'Checking…', $('verError'), () => call('KeyTool:verifyMessage', params));
  if (!reply) return;
  result.className = `kt-verdict ${reply.Valid ? 'good' : 'bad'}`;
  const on = reply.Chains && reply.Chains.length ? ` (${reply.Chains.map(chainName).join(', ')})` : '';
  if (reply.Valid) result.textContent = `Valid: ${reply.Address} signed this message${on}.`;
  else if (reply.Signer) result.textContent = `Not valid for ${reply.Address}. This signature was made by ${reply.Signer}.`;
  else result.textContent = `Not valid: ${reply.Address} didn't sign this message.`;
  result.hidden = false;
}

// --- Transactions ----------------------------------------------------
// Each chain pane has four slots (data-slot="form" | "review" | "output" |
// "online"). TX_PANES maps a chain to its module, which exports mount(slots, api)
// and reset(). It is loaded the first time its tab shows; reset() runs on
// "Forget everything".

const TX_PANES = {
  bitcoin: () => import('./tx-bitcoin.mjs'),
  evm: () => import('./tx-evm.mjs'),
  solana: () => import('./tx-solana.mjs'),
};
const txMounted = new Map(); // chain -> module

const txApi = {
  call, kt, requireOnline, net,
  keys: () => keys,
  addresses: id => addrs.get(id) || [],
  onKeysChanged: listener => { keyListeners.add(listener); return () => keyListeners.delete(listener); },
  onNetChanged: listener => { netListeners.add(listener); return () => netListeners.delete(listener); },
  refreshKeys,
};

async function mountTx(chain) {
  if (!TX_PANES[chain] || txMounted.has(chain)) return;
  const pane = document.querySelector(`[data-tx-pane="${chain}"]`);
  const slots = Object.fromEntries([...pane.querySelectorAll('[data-slot]')].map(s => [s.dataset.slot, s]));
  try {
    const mod = await TX_PANES[chain]();
    txMounted.set(chain, mod);
    await mod.mount(slots, txApi);
  } catch (err) {
    slots.form.replaceChildren(el('p', 'err-inline', `This part of the page didn’t load: ${err.message || err}`));
  }
}

// --- Forget everything -------------------------------------------------------

function clearUi() {
  keys = [];
  addrs = new Map();
  openDetails.clear();
  renderKeys();
  for (const listener of keyListeners) listener(keys);
  pkClear();
  for (const form of document.querySelectorAll('.kt form')) form.reset();
  for (const id of ['mnPhrase', 'mnPassphrase', 'xpKey']) hideSecret(id);
  $('mnPathsRow').hidden = true;
  $('mnIndexRow').hidden = false;
  for (const id of ['mnError', 'xpError', 'genError', 'signError', 'verError', 'addStatus', 'lookupResult']) $(id).textContent = '';
  $('signOut').hidden = true;
  $('signSignature').value = '';
  lastSigned = null;
  $('verResult').hidden = true;
  verSchemeChanged();
  closeExport();
  if ($('qrDialog').open) $('qrDialog').close();
  confirmDone(false);
  for (const mod of txMounted.values()) { try { mod.reset?.(); } catch { /* keep clearing */ } }
  setOnline(false);
}

async function forgetAll() {
  const ok = await confirmAction('Forget every key in this page? Their secrets are wiped from memory. Export any you still need first.', 'Forget everything');
  if (!ok) return;
  closeSession();
  clearUi();
  try {
    await openSession();
    $('addStatus').textContent = 'Everything was forgotten. This is a fresh, empty session.';
  } catch (err) {
    $('fatal').textContent = `Couldn’t open a new key session: ${err.message}. Reload the page.`;
  }
}

// --- Wiring --------------------------------------------------------------------

function wire() {
  wireTabs($('mainTabs'), tab => {
    if (tab.id === 'tab-tx') mountTx($('txTabs').querySelector('[aria-selected="true"]').dataset.chain);
  });
  wireTabs($('txTabs'), tab => mountTx(tab.dataset.chain));

  document.addEventListener('click', event => {
    const reveal = event.target.closest('[data-reveal]');
    if (!reveal) return;
    const input = $(reveal.dataset.reveal);
    const hidden = input.type === 'password';
    input.type = hidden ? 'text' : 'password';
    reveal.textContent = hidden ? 'Hide' : 'Show';
  });
  // A file dropped outside the drop zone would open in this tab and lose the session.
  window.addEventListener('dragover', event => event.preventDefault());
  window.addEventListener('drop', event => event.preventDefault());

  $('netToggle').addEventListener('click', toggleNetwork);
  for (const b of $('addMode').querySelectorAll('button')) b.addEventListener('click', () => setAddMode(b.dataset.mode));

  for (const [form, run] of [['formPrivateKey', () => pkImport()], ['formMnemonic', mnImport], ['formXprv', xpImport],
    ['formGenerate', generate], ['formWatch', watchImport], ['formLookup', lookup], ['formSign', signMessage], ['formVerify', verifyMessage],
    ['exportForm', runExport]]) {
    $(form).addEventListener('submit', event => { event.preventDefault(); run(); });
  }

  // Private key input, file pick and drop.
  $('pkKey').addEventListener('input', () => { $('pkPwRow').hidden = true; pkReadingsReset(); });
  $('pkFileBtn').addEventListener('click', () => $('pkFile').click());
  $('pkFile').addEventListener('change', event => pkLoadFile(event.target.files?.[0]));
  $('pkFileClear').addEventListener('click', () => { pkClear(); $('pkKey').focus(); });
  for (const zone of [$('pkDrop'), $('pkKey')]) {
    zone.addEventListener('dragover', event => { event.preventDefault(); zone.classList.add('dropping'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('dropping'));
    zone.addEventListener('drop', event => {
      event.preventDefault();
      zone.classList.remove('dropping');
      const file = event.dataTransfer?.files?.[0];
      if (file) pkLoadFile(file);
    });
  }

  for (const radio of document.querySelectorAll('input[name="mnPathMode"]')) {
    radio.addEventListener('change', () => {
      const custom = $('mnModeCustom').checked;
      $('mnPathsRow').hidden = !custom;
      $('mnIndexRow').hidden = custom;
    });
  }

  $('wKey').addEventListener('input', watchInputChanged);
  $('signAddress').addEventListener('change', signAddressChanged);
  $('signCopy').addEventListener('click', () => copyText($('signSignature').value, $('signCopy')));
  $('signToVerify').addEventListener('click', signToVerify);
  $('verScheme').addEventListener('change', verSchemeChanged);
  keyListeners.add(renderSignOptions);

  $('qrClose').addEventListener('click', () => $('qrDialog').close());
  $('qrCopy').addEventListener('click', () => copyText(qrAddress, $('qrCopy')));

  $('exportFormat').addEventListener('change', exportOptions);
  for (const id of ['exportChain', 'exportScript', 'exportCompressed', 'exportScrypt']) $(id).addEventListener('change', exportForget);
  $('exportReveal').addEventListener('click', toggleReveal);
  $('exportCopy').addEventListener('click', () => { if (exp.secret) copyText(exp.secret, $('exportCopy')); });
  $('exportSave').addEventListener('click', saveExport);
  $('exportClose').addEventListener('click', closeExport);
  $('exportDialog').addEventListener('close', closeExport); // Escape too

  $('confirmOk').addEventListener('click', () => confirmDone(true));
  $('confirmCancel').addEventListener('click', () => confirmDone(false));
  $('confirmDialog').addEventListener('close', event => {
    // close() queues the event. A second prompt may already be using
    // this dialog when the previous prompt's close event arrives.
    if (!event.currentTarget.open) confirmDone(false);
  });

  $('forgetAll').addEventListener('click', forgetAll);

  // Leaving the page ends the session. If the browser keeps the page in its
  // back/forward cache, coming back starts a fresh one.
  window.addEventListener('pagehide', () => { closeSession(); clearUi(); });
  window.addEventListener('pageshow', async event => {
    if (!event.persisted || session || handle == null) return;
    try { await openSession(); } catch (err) { $('fatal').textContent = `Couldn’t open a key session: ${err.message}`; }
  });
}

// --- Start ---------------------------------------------------------------------

if (isFramed()) {
  const msg = document.createElement('p');
  msg.textContent = 'For your security, the key tool cannot run inside a frame. ';
  const open = document.createElement('a');
  open.href = location.href;
  open.target = '_blank';
  open.rel = 'noopener noreferrer';
  open.textContent = 'Open it in its own tab.';
  msg.append(open);
  document.body.replaceChildren(msg);
} else {
  wire();
  setOnline(false);
  renderKeys();
  renderSignOptions();
  verSchemeChanged();
  try {
    wasm = await import('../pkg/libwallet.js');
    await wasm.default();
    handle = wasm.libwallet_init();
    await openSession();
  } catch (err) {
    $('fatal').textContent = `This page couldn’t load its key engine: ${err.message || err}`;
  }
}
