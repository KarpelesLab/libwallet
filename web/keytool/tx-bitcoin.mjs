// Bitcoin-family transactions in the key tool (docs/keytool.md, "Bitcoin
// family"): coins of several held keys in one transaction, full coin control,
// several recipients, OP_RETURN, fee rate or absolute fee, RBF, an explicit
// change destination, output order, anti-fee-sniping; then sign, or go
// through a PSBT. Offline unless the user turns the network on and presses a
// button marked "online".
//
// The request payloads are built by the pure functions exported at the top
// (planParams, parseCoins, …) so they can be checked outside the browser.

import {
  MODCHAIN_HOST, toBase, bothUnits, el, button, input, textarea, select, setOptions, checkbox, field, row, stack,
  errorLine, hint, note, subhead, details, buttons, busy, copyText, outBlock, kvList, warningList, mono, keyName,
  keyLabel, rpcChooser, parseJson, lines, bytesToBase64,
} from './tx-common.mjs';

// --- Chains --------------------------------------------------------------------

export const BTC_CHAINS = [
  { id: 'bitcoin', name: 'Bitcoin', symbol: 'BTC', rbf: true },
  { id: 'bitcoin-testnet', name: 'Bitcoin testnet / signet', symbol: 'tBTC', rbf: true },
  { id: 'litecoin', name: 'Litecoin', symbol: 'LTC', rbf: true },
  { id: 'dogecoin', name: 'Dogecoin', symbol: 'DOGE', rbf: false },
  { id: 'bitcoin-cash', name: 'Bitcoin Cash', symbol: 'BCH', rbf: false },
  { id: 'monacoin', name: 'Monacoin', symbol: 'MONA', rbf: false },
];
const DECIMALS = 8;
const chainInfo = id => BTC_CHAINS.find(c => c.id === id) || BTC_CHAINS[0];

const KIND_NAMES = {
  p2wpkh: 'Native SegWit', 'p2sh:p2wpkh': 'Nested SegWit', p2pkh: 'Legacy', p2pukh: 'Legacy, uncompressed', p2tr: 'Taproot',
};
// Neutral facts rather than problems: shown as notes.
const NEUTRAL = new Set(['common_ownership', 'foreign_inputs']);

// --- Pure payload builders (tested in Node) ----------------------------------------

const TXO = /^[0-9a-fA-F]{64}:\d+$/;

/** Amount text in `unit` ('coin' or 'base') → satoshi digits. */
export function satsOf(text, unit, what = 'Amount') {
  const s = String(text ?? '').trim();
  if (!s) throw new Error(`${what} is empty.`);
  if (unit === 'base') {
    if (!/^\d+$/.test(s)) throw new Error(`${what}: “${s}” is not a whole number of satoshi.`);
    return s.replace(/^0+(?=\d)/, '');
  }
  try { return toBase(s, DECIMALS); } catch (e) { throw new Error(`${what}: ${e.message}`); }
}

const CONFIRMED_WORDS = new Set(['confirmed', 'conf', 'c']);
const UNCONFIRMED_WORDS = new Set(['unconfirmed', 'unconf', 'mempool', 'u']);

/**
 * A coin's confirmation fields, read from what a node or explorer gives:
 * `height` (0 or less: unconfirmed), `confirmations`, `confirmed`, or
 * Esplora's `status: {confirmed, block_height}`. Returns only the fields
 * that were given (none: unknown); throws on a malformed one.
 */
export function confirmationFields(c, what = 'Coin') {
  const out = {};
  const int = (v, name, min) => {
    const n = typeof v === 'string' && /^-?\d+$/.test(v.trim()) ? Number(v) : v;
    if (!Number.isSafeInteger(n) || n < min) throw new Error(`${what}: “${name}” must be a whole number${min === 0 ? ' (0 or more)' : ''}.`);
    return n;
  };
  if (c.height !== undefined && c.height !== null) out.height = int(c.height, 'height', -1);
  if (c.confirmations !== undefined && c.confirmations !== null) out.confirmations = int(c.confirmations, 'confirmations', 0);
  if (c.confirmed !== undefined && c.confirmed !== null) {
    if (typeof c.confirmed !== 'boolean') throw new Error(`${what}: “confirmed” must be true or false.`);
    out.confirmed = c.confirmed;
  }
  const st = c.status;
  if (st && typeof st === 'object') {
    if (typeof st.confirmed === 'boolean' && out.confirmed === undefined) out.confirmed = st.confirmed;
    if (st.block_height != null && out.height === undefined) out.height = int(st.block_height, 'status.block_height', 0);
  }
  const said = [out.confirmed, out.confirmations === undefined ? undefined : out.confirmations > 0, out.height === undefined ? undefined : out.height > 0]
    .filter(v => v !== undefined);
  if (said.some(v => v !== said[0])) throw new Error(`${what}: its confirmed / confirmations / height disagree.`);
  return out;
}

/**
 * Whether a coin (or a preview input) is confirmed: {state: 'confirmed' |
 * 'unconfirmed' | 'unknown', label}. `tip` (the chain's height, if known)
 * turns a height into a number of confirmations.
 */
export function coinConfirmation(c, tip) {
  const f = (() => { try { return confirmationFields(c); } catch { return {}; } })();
  const known = f.confirmed ?? (f.confirmations !== undefined ? f.confirmations > 0 : f.height !== undefined ? f.height > 0 : undefined);
  if (known === undefined) return { state: 'unknown', label: 'confirmation unknown' };
  if (!known) return { state: 'unconfirmed', label: 'unconfirmed' };
  const t = Number(tip);
  if (f.height > 0 && Number.isSafeInteger(t) && t > 0) {
    if (f.height > t) return { state: 'confirmed', label: `height ${f.height} (above the tip ${t}?)` };
    const n = t - f.height + 1;
    return { state: 'confirmed', label: `${n} confirmation${n === 1 ? '' : 's'}` };
  }
  if (f.confirmations > 0) return { state: 'confirmed', label: `${f.confirmations} confirmation${f.confirmations === 1 ? '' : 's'}` };
  if (f.height > 0) return { state: 'confirmed', label: `height ${f.height}` };
  return { state: 'confirmed', label: 'confirmed' };
}

/**
 * Coins the user pasted: lines `txid:vout amount [address] [state]`, or a
 * JSON list of coins (or {UTXOs}). `state` is a block height (digits,
 * 0 = unconfirmed), `conf=N` (confirmations), or the word `confirmed` /
 * `unconfirmed`; JSON coins carry `height`, `confirmations`, `confirmed`
 * or Esplora's `status`. `owner` (a held address) is used for lines
 * without one; `resolve(address)` → {key} or null names the held key.
 * A coin that says nothing of its confirmation is unknown, unless
 * `confirmed` ('yes' / 'no') says what the user knows of such coins.
 */
export function parseCoins(text, { unit = 'base', owner = '', confirmed = 'unknown', resolve = () => null } = {}) {
  const src = String(text || '').trim();
  if (!src) throw new Error('Paste one coin per line, or a JSON list.');
  const assume = coin => {
    if (coin.height === undefined && coin.confirmations === undefined && coin.confirmed === undefined) {
      if (confirmed === 'yes' || confirmed === true) coin.confirmed = true;
      else if (confirmed === 'no') coin.confirmed = false;
    }
    return coin;
  };
  if (src.startsWith('[') || src.startsWith('{')) {
    const j = parseJson(src, 'Coins');
    const list = Array.isArray(j) ? j : j.UTXOs || j.Coins;
    if (!Array.isArray(list)) throw new Error('Coins: a JSON list of coins, or {"UTXOs": […]}.');
    return list.map((c, i) => {
      if (!c || typeof c !== 'object') throw new Error(`Coin ${i + 1}: an object expected.`);
      const txo = c.txo ?? (c.txid !== undefined && c.vout !== undefined ? `${c.txid}:${c.vout}` : '');
      if (!TXO.test(String(txo))) throw new Error(`Coin ${i + 1}: “txo” must be txid:vout.`);
      const amount = c.amount_sats ?? c.amount ?? c.value;
      if (!/^\d+$/.test(String(amount ?? ''))) throw new Error(`Coin ${i + 1}: “amount_sats” must be a whole number of satoshi.`);
      const coin = { ...c, txo: String(txo).toLowerCase(), amount_sats: String(amount) };
      for (const k of ['amount', 'value', 'txid', 'vout', 'status', 'height', 'confirmations', 'confirmed']) delete coin[k];
      Object.assign(coin, confirmationFields(c, `Coin ${i + 1}`));
      if (!coin.key) {
        const who = coin.address && resolve(coin.address);
        if (who) coin.key = who.key;
        else if (!coin.script_pubkey) throw new Error(`Coin ${i + 1}: no held key owns ${coin.address || 'it'}.`);
      }
      return assume(coin);
    });
  }
  return lines(src).map((line, i) => {
    const parts = line.split(/[\s,;]+/).filter(Boolean);
    const [txo, amount, ...rest] = parts;
    if (!TXO.test(txo || '')) throw new Error(`Line ${i + 1}: start with txid:vout.`);
    const sats = satsOf(amount, unit, `Line ${i + 1}`);
    let address = owner;
    const given = {};
    for (const p of rest) {
      const low = p.toLowerCase();
      const kv = /^(h|height|c|conf|confs|confirmations)=(-?\d+)$/.exec(low);
      if (/^\d+$/.test(p)) given.height = Number(p);
      else if (kv) given[kv[1].startsWith('h') ? 'height' : 'confirmations'] = Number(kv[2]);
      else if (CONFIRMED_WORDS.has(low)) given.confirmed = true;
      else if (UNCONFIRMED_WORDS.has(low)) given.confirmed = false;
      else address = p;
    }
    if (!address) throw new Error(`Line ${i + 1}: which address holds this coin? Add it to the line or choose one above.`);
    const who = resolve(address);
    if (!who) throw new Error(`Line ${i + 1}: ${address} is not an address of a key in this page.`);
    const coin = { txo: txo.toLowerCase(), amount_sats: sats, key: who.key, address, ...confirmationFields(given, `Line ${i + 1}`) };
    return assume(coin);
  });
}

/**
 * Previous transactions as PrevTxs ({txid: hex}): a JSON object as it is,
 * or raw hex one per line, each keyed by `txidOf(hex)` (KeyTool:btcTxid,
 * offline; signed or not).
 */
export async function prevTxsFrom(text, txidOf) {
  const src = String(text || '').trim();
  if (!src) return {};
  if (src.startsWith('{')) {
    const j = parseJson(src, 'Previous transactions');
    if (!j || Array.isArray(j) || typeof j !== 'object') throw new Error('Previous transactions: {"txid": "raw hex", …}.');
    const out = {};
    for (const [id, raw] of Object.entries(j)) {
      if (!/^[0-9a-fA-F]{64}$/.test(id) || typeof raw !== 'string') throw new Error('Previous transactions: {"txid": "raw hex", …}.');
      out[id.toLowerCase()] = raw.trim().replace(/^0x/i, '').toLowerCase();
    }
    return out;
  }
  const out = {};
  for (const raw of lines(src)) {
    const hex = raw.replace(/^0x/i, '').toLowerCase();
    if (!/^([0-9a-f]{2})+$/.test(hex)) throw new Error('Previous transactions: raw hex, one per line.');
    out[await txidOf(hex)] = hex;
  }
  return out;
}

/**
 * The KeyTool:btcPlan parameters for a form state:
 * {chain, unit, coins: [{coin, mode: auto|spend|never}], confirmedOnly,
 *  outputs: [{address, amount, max}], opReturn: {mode: none|text|hex, value},
 *  fee: {mode: rate|fee, value}, rbf, change: {mode: held|address|none, key, script, address},
 *  order, antiFeeSniping, height, locktime, version, prevTxs, online, rpc}
 */
export function planParams(s) {
  const Tx = { ChainId: s.chain, UTXOs: s.coins.map(c => c.coin) };
  if (!Tx.UTXOs.length) throw new Error('Add the coins to spend first (paste them, or fetch them online).');
  const spend = s.coins.filter(c => c.mode === 'spend').map(c => c.coin.txo);
  const never = s.coins.filter(c => c.mode === 'never').map(c => c.coin.txo);
  if (spend.length) Tx.Inputs = spend;
  if (never.length) Tx.Exclude = never;
  if (s.confirmedOnly) Tx.ConfirmedOnly = true;

  const outs = [];
  let maxes = 0;
  s.outputs.forEach((o, i) => {
    const address = String(o.address || '').trim();
    if (!address && !String(o.amount || '').trim() && !o.max) return; // an empty row
    if (!address) throw new Error(`Recipient ${i + 1}: enter the address.`);
    if (o.max) { maxes++; outs.push({ address, amount: 'max' }); return; }
    const amount = satsOf(o.amount, s.unit, `Recipient ${i + 1}`);
    if (amount === '0') throw new Error(`Recipient ${i + 1}: the amount is zero.`);
    outs.push({ address, amount });
  });
  if (maxes > 1) throw new Error('Only one recipient can take the maximum.');
  const op = s.opReturn || { mode: 'none' };
  if (op.mode === 'text' && op.value) outs.push({ text: op.value });
  if (op.mode === 'hex' && op.value) {
    const hex = op.value.trim().replace(/^0x/i, '');
    if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new Error('OP_RETURN data: hex, an even number of digits.');
    outs.push({ data: hex.toLowerCase() });
  }
  if (!outs.some(o => o.address)) throw new Error('Add at least one recipient.');
  Tx.Outputs = outs;

  if (s.fee.mode === 'fee') {
    Tx.Fee = satsOf(s.fee.value, s.unit, 'Fee');
  } else {
    const r = String(s.fee.value ?? '').trim();
    if (!/^(\d+\.?\d*|\.\d+)$/.test(r) || Number(r) <= 0) throw new Error('Fee rate: a positive number of sat/vB, like 2 or 1.5.');
    Tx.FeeRate = Number(r);
  }
  Tx.RBF = !!s.rbf;

  if (!maxes) {
    const c = s.change || {};
    if (c.mode === 'held') {
      if (!c.key || !c.script) throw new Error('Choose the change address.');
      Tx.Change = { key: c.key, script: c.script };
    } else if (c.mode === 'address') {
      if (!String(c.address || '').trim()) throw new Error('Enter the change address.');
      Tx.Change = { address: c.address.trim() };
    } else if (c.mode === 'none') {
      Tx.Change = 'none';
    } else {
      throw new Error('Choose where the change goes: one of your addresses, another address, or none (the rest is fee).');
    }
  }

  const params = { Tx, Order: s.order || 'random' };
  if (String(s.version ?? '').trim()) Tx.Version = intIn(s.version, 'Version', 1, 0xffffffff);
  if (String(s.locktime ?? '').trim()) Tx.Locktime = intIn(s.locktime, 'Locktime', 0, 0xffffffff);
  if (s.prevTxs && Object.keys(s.prevTxs).length) Tx.PrevTxs = s.prevTxs;
  if (Tx.Locktime === undefined) {
    if (!s.antiFeeSniping) params.AntiFeeSniping = false;
    else if (String(s.height ?? '').trim()) params.Height = intIn(s.height, 'Tip height', 1, 0x7fffffff);
  }
  if (s.online) {
    params.Online = true;
    Object.assign(params, s.rpc || {});
  }
  return params;
}

function intIn(text, what, min, max) {
  const s = String(text).trim();
  if (!/^\d+$/.test(s)) throw new Error(`${what}: a whole number.`);
  const n = Number(s);
  if (n < min || n > max) throw new Error(`${what}: ${min} to ${max}.`);
  return n;
}

/** The KeyTool:btcUtxos parameters. */
export function utxoParams({ chain, from, spacingSeconds, rpc }) {
  if (!from.length) throw new Error('Tick the keys whose coins to fetch.');
  const p = { ChainId: chain, From: from, ...(rpc || {}) };
  const sp = String(spacingSeconds ?? '').trim();
  if (sp && sp !== '0') {
    if (!/^\d+(\.\d+)?$/.test(sp) || Number(sp) > 600) throw new Error('Spacing: 0 to 600 seconds.');
    p.SpacingMs = Math.round(Number(sp) * 1000);
  }
  return p;
}

/** A PSBT the user pasted or loaded: base64 or hex, whitespace dropped. */
export function psbtText(text) {
  const s = String(text || '').replace(/\s+/g, '');
  if (!s) throw new Error('Paste a PSBT (base64 or hex), or load a .psbt file.');
  return s;
}

// --- The pane ----------------------------------------------------------------------

let api = null;
let slots = null;
let ui = null;       // the controls of the current build
let state = null;    // coins, outputs, last plan

function freshState() {
  return { coins: [], plan: null, preview: null, signed: null, outputs: 0 };
}

export async function mount(s, a) {
  slots = s;
  api = a;
  build();
  api.onKeysChanged(() => { if (ui) keysChanged(); });
  if (api.onNetChanged) api.onNetChanged(() => ui && ui.rpc.render());
}

export function reset() {
  if (!slots) return;
  build();
}

/** A watch-only key: held without its secret (someone else signs). */
const isWatch = k => !!(k && k.Watch);
const watchOf = id => isWatch(api.keys().find(k => k.Id === id));
const WATCH_LABEL = 'watch-only (someone else signs)';
const keyText = k => `${keyName(k)}${isWatch(k) ? ' · watch-only' : ''}`;

/**
 * A watch-only address (no public key) is spent from its script when its
 * type says how large the spend is: P2WPKH, P2PKH (a compressed key) and
 * P2TR (key path). A P2SH one may hide any script: listed, not spendable.
 */
const ADDRESS_ONLY_KINDS = new Set(['p2wpkh', 'p2pkh', 'p2tr']);
const addressOnly = k => isWatch(k) && !k.PublicKey;

/**
 * Every held address on the chain that a transaction can spend from:
 * [{key, keyObj, kind, address}]. With `own`, watch-only keys are left out
 * (change).
 */
function heldAddresses(chain, { own = false } = {}) {
  const out = [];
  for (const k of api.keys()) {
    if (k.Curve !== 'secp256k1') continue;
    if (own && isWatch(k)) continue;
    for (const a of api.addresses(k.Id)) {
      if (a.Chain !== chain || (addressOnly(k) && !ADDRESS_ONLY_KINDS.has(a.Kind))) continue;
      out.push({ key: k.Id, keyObj: k, kind: a.Kind, address: a.Address });
    }
  }
  return out;
}

/** The held key of an address, on any Bitcoin-family chain. */
function resolveAddress(address) {
  const a = String(address || '').trim();
  const lower = a.toLowerCase();
  for (const k of api.keys()) {
    for (const e of api.addresses(k.Id)) {
      if (e.Address === a || e.Address === lower) return { key: k.Id, kind: e.Kind, chain: e.Chain };
    }
  }
  return null;
}

const chainOf = () => ui.chain.value;
const symbol = () => chainInfo(chainOf()).symbol;
const unit = () => ui.unit.value;
const amountText = sats => bothUnits(String(sats), DECIMALS, symbol(), 'sat');

function build() {
  state = freshState();
  ui = {};
  const form = el('div', 'stack gap-18');

  // Chain and units
  ui.chain = select(BTC_CHAINS.map(c => [c.id, c.name]), { value: 'bitcoin' });
  ui.unit = select([['coin', 'BTC'], ['base', 'satoshi']], { value: 'coin' });
  ui.chain.addEventListener('change', chainChanged);
  ui.unit.addEventListener('change', () => { refreshUnitLabels(); refreshAmountHints(); });
  form.append(row(field('Chain', ui.chain, null, { grow: true }), field('Amounts typed in', ui.unit)));

  form.append(buildCoins(), buildOutputs(), buildFee(), buildChange(), buildAdvanced());

  ui.planErr = errorLine();
  ui.planBtn = button('btn primary block', 'Review transaction', plan);
  form.append(ui.planErr, ui.planBtn);

  ui.review = el('div', 'stack gap-14');
  ui.output = el('div', 'stack gap-14');
  ui.psbt = buildPsbt();
  ui.rpc = rpcChooser('bitcoin', () => MODCHAIN_HOST, api);

  slots.form.replaceChildren(form);
  slots.review.replaceChildren(ui.review);
  slots.output.replaceChildren(ui.output, ui.psbt);
  const online = el('div', 'stack gap-8');
  online.append(subhead('Node'), ui.rpc.node);
  slots.online.replaceChildren(online);
  chainChanged();
}

// --- Coins ---------------------------------------------------------------------------

function buildCoins() {
  const sec = el('section', 'stack gap-12 kt-sub');
  sec.append(subhead('Coins to spend'),
    note('Coins of several keys can go into one transaction, each input signed by the key that holds it. Add them by pasting, or fetch them from a node.'));

  // Paste
  ui.coinText = textarea({ rows: 4, placeholder: 'txid:vout amount [address] [height | conf=N | confirmed | unconfirmed]\n…or a JSON list of coins' });
  ui.coinOwner = select([]);
  ui.coinConfirmed = select([
    ['unknown', 'Unknown (shown as such; “confirmed only” skips them)'],
    ['yes', 'Confirmed: I checked'],
    ['no', 'Unconfirmed'],
  ], { value: 'unknown' });
  ui.coinErr = errorLine();
  ui.coinUnitHint = hint('');
  const addBtn = button('btn ghost sm', 'Add coins', addPasted);
  const paste = details('Paste coins (offline)',
    stack(12,
      field('Coins', ui.coinText, ui.coinUnitHint),
      field('Address of lines that name none', ui.coinOwner),
      field('Coins that don’t say whether they are confirmed', ui.coinConfirmed,
        'A height (0 = unconfirmed), conf=N or the word confirmed / unconfirmed on a line, or height / confirmations / confirmed in JSON, says it per coin.'),
      ui.coinErr, addBtn));
  paste.open = true;

  // Fetch online
  ui.fetchKeys = el('div', 'stack gap-6');
  ui.fetchSpacing = input({ mono: true, inputMode: 'decimal', placeholder: '0', cls: 'kt-num' });
  ui.fetchErr = errorLine();
  ui.fetchBtn = button('btn ghost sm', 'Fetch coins (online)', fetchCoins);
  const fetch = details('Fetch coins from the node (online)',
    stack(12,
      el('p', 'kt-note', 'Lists the unspent coins of every address of the ticked keys on this chain.'),
      ui.fetchKeys,
      field('Space the lookups (seconds)', ui.fetchSpacing,
        'All the addresses are asked of one node, which can link them as one owner. With spacing, each address is asked on its own, in a random order, a random 0 to 2× this apart: the node still sees one IP address, but not one burst of addresses.', { optional: true }),
      ui.fetchErr, ui.fetchBtn));

  // Prev txs
  ui.prevTxs = textarea({ rows: 3, placeholder: 'raw transaction hex, one per line, or {"txid": "hex", …}' });
  const prev = details('Previous transactions of legacy inputs',
    stack(8, field('Previous transactions', ui.prevTxs,
      'Legacy (non-SegWit) inputs are signed only once their previous transaction proves the amount. Not needed for SegWit, Taproot or Bitcoin Cash.')));

  // List
  ui.confirmedOnly = checkbox('Spend confirmed coins only');
  ui.coinList = el('div', 'stack gap-12');
  ui.coinTotal = hint('');
  const clear = button('btn subtle sm', 'Remove all coins', () => { state.coins = []; renderCoins(); });
  sec.append(paste, fetch, prev, ui.confirmedOnly.label,
    hint('Each coin: Auto lets the planner choose (largest first); Spend forces it in, and then only the coins marked Spend are used; Don’t spend leaves it out.'),
    ui.coinList, ui.coinTotal, clear);
  return sec;
}

function refreshCoinOwners() {
  const held = heldAddresses(chainOf());
  const prev = ui.coinOwner.value;
  setOptions(ui.coinOwner, [['', 'Each line names its address'],
    ...held.map(h => ({ value: h.address, text: `${KIND_NAMES[h.kind] || h.kind} · ${h.address}`, group: keyText(h.keyObj) }))]);
  if ([...ui.coinOwner.options].some(o => o.value === prev)) ui.coinOwner.value = prev;
}

function refreshFetchKeys() {
  const ticked = new Set([...ui.fetchKeys.querySelectorAll('input:checked')].map(b => b.value));
  const keys = api.keys().filter(k => k.Curve === 'secp256k1');
  if (!keys.length) { ui.fetchKeys.replaceChildren(hint('Add a secp256k1 key (or a watch-only entry) on the Keys tab first.')); return; }
  ui.fetchKeys.replaceChildren(...keys.map(k => {
    const spendable = !addressOnly(k) || api.addresses(k.Id).some(a => ADDRESS_ONLY_KINDS.has(a.Kind));
    const c = checkbox(keyText(k) + (spendable ? '' : ' (P2SH address only: listed, not spendable)'), ticked.has(k.Id));
    c.box.value = k.Id;
    return c.label;
  }));
}

function addPasted() {
  ui.coinErr.textContent = '';
  try {
    const coins = parseCoins(ui.coinText.value, {
      unit: unit(), owner: ui.coinOwner.value, confirmed: ui.coinConfirmed.value, resolve: resolveAddress,
    });
    const n = mergeCoins(coins);
    ui.coinText.value = '';
    ui.coinErr.textContent = '';
    ui.coinUnitHint.textContent = `${n} coin${n === 1 ? '' : 's'} added.`;
  } catch (e) {
    ui.coinErr.textContent = e.message;
  }
}

function mergeCoins(coins) {
  let added = 0;
  for (const coin of coins) {
    const at = state.coins.findIndex(c => c.coin.txo === coin.txo);
    if (at >= 0) state.coins[at].coin = coin;
    else { state.coins.push({ coin, mode: 'auto' }); added++; }
  }
  renderCoins();
  return added;
}

async function fetchCoins() {
  const from = [...ui.fetchKeys.querySelectorAll('input:checked')].map(b => b.value);
  await busy(ui.fetchBtn, 'Fetching…', ui.fetchErr, async () => {
    const params = utxoParams({ chain: chainOf(), from, spacingSeconds: ui.fetchSpacing.value, rpc: ui.rpc.params() });
    api.requireOnline('Fetching coins');
    const reply = await api.kt('btcUtxos', params);
    const n = mergeCoins(reply.UTXOs || []);
    ui.coinUnitHint.textContent = `${reply.UTXOs.length} coin${reply.UTXOs.length === 1 ? '' : 's'} from ${hostOf(reply.Rpc)} (${n} new).`;
  });
}

const hostOf = url => { try { return new URL(url).host; } catch { return 'the node'; } };

function renderCoins() {
  const groups = new Map();
  for (const entry of state.coins) {
    const id = entry.coin.key || '';
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id).push(entry);
  }
  const nodes = [];
  let total = 0n;
  for (const [id, list] of groups) {
    const box = el('div', 'kt-coin-group');
    const sum = list.reduce((s, e) => s + BigInt(e.coin.amount_sats), 0n);
    total += sum;
    const head = el('div', 'kt-coin-head');
    head.append(el('strong', '', id ? keyLabel(api, id) : 'No key named'));
    if (watchOf(id)) head.append(el('span', 'kt-tag warn', WATCH_LABEL));
    head.append(el('span', 'kt-hint', `${list.length} coin${list.length === 1 ? '' : 's'} · ${amountText(sum)}`));
    const all = button('btn subtle sm', 'Spend all of this key', () => { for (const e of list) e.mode = 'spend'; renderCoins(); });
    head.append(all);
    box.append(head);
    for (const entry of list) box.append(coinRow(entry));
    nodes.push(box);
  }
  ui.coinList.replaceChildren(...nodes);
  ui.coinTotal.textContent = state.coins.length ? `${state.coins.length} coins · ${amountText(total)}` : 'No coins yet.';
  refreshChangeOptions();
}

function coinRow(entry) {
  const c = entry.coin;
  const r = el('div', `kt-coin ${entry.mode}`);
  const mode = select([['auto', 'Auto'], ['spend', 'Spend'], ['never', 'Don’t spend']], { value: entry.mode });
  mode.setAttribute('aria-label', `Coin ${c.txo}`);
  mode.addEventListener('change', () => { entry.mode = mode.value; r.className = `kt-coin ${entry.mode}`; });
  const remove = button('copy', 'Remove', () => { state.coins = state.coins.filter(e => e !== entry); renderCoins(); });
  const conf = coinConfirmation(c, ui.height && ui.height.value.trim());
  const top = el('div', 'kt-coin-top');
  top.append(mode, el('span', 'kt-coin-amt', amountText(c.amount_sats)), remove);
  const meta = el('div', 'kt-coin-meta');
  meta.append(mono(c.txo));
  if (c.address) meta.append(mono(c.address));
  const tags = el('div', 'kt-tags');
  if (c.script) tags.append(el('span', 'kt-tag', KIND_NAMES[c.script] || c.script));
  tags.append(el('span', `kt-tag${conf.state === 'confirmed' ? '' : ' warn'}`, conf.label));
  meta.append(tags);
  r.append(top, meta);
  return r;
}

// --- Outputs ---------------------------------------------------------------------------

function buildOutputs() {
  const sec = el('section', 'stack gap-12 kt-sub');
  ui.outList = el('div', 'stack gap-12');
  const add = button('btn ghost sm', 'Add a recipient', () => addOutput());
  ui.opMode = select([['none', 'No data output'], ['text', 'Text'], ['hex', 'Hex data']], { value: 'none' });
  ui.opValue = input({ mono: true, placeholder: 'up to 80 bytes' });
  ui.opHint = hint('');
  const opField = field('OP_RETURN', ui.opValue, ui.opHint);
  const sync = () => {
    opField.hidden = ui.opMode.value === 'none';
    const v = ui.opValue.value;
    const bytes = ui.opMode.value === 'text' ? new TextEncoder().encode(v).length : Math.ceil(v.trim().replace(/^0x/i, '').length / 2);
    ui.opHint.textContent = `${bytes} of 80 bytes. Data outputs are public and permanent.`;
    ui.opHint.className = `kt-hint${bytes > 80 ? ' bad' : ''}`;
  };
  ui.opMode.addEventListener('change', sync);
  ui.opValue.addEventListener('input', sync);
  sync();
  sec.append(subhead('Recipients'), ui.outList, add, field('Data output (OP_RETURN)', ui.opMode, null), opField);
  addOutput();
  return sec;
}

function addOutput() {
  const box = el('div', 'kt-recipient stack gap-8');
  const n = ++state.outputs;
  const address = input({ mono: true, placeholder: 'Address' });
  const amount = input({ mono: true, inputMode: 'decimal', placeholder: '0.001' });
  const conv = hint('');
  const max = checkbox('Send the maximum (everything left after the fee; no change)');
  const remove = button('btn subtle sm', 'Remove', () => { box.remove(); refreshMax(); });
  const update = () => {
    amount.disabled = max.box.checked;
    if (max.box.checked) { conv.textContent = 'All the chosen coins less the other outputs and the fee.'; conv.className = 'kt-hint'; return; }
    amountHint(amount, conv);
  };
  amount.addEventListener('input', update);
  max.box.addEventListener('change', () => {
    if (max.box.checked) for (const other of ui.outList.querySelectorAll('[data-max]')) if (other !== max.box) other.checked = false;
    for (const b of ui.outList.querySelectorAll('[data-max]')) b.dispatchEvent(new Event('sync'));
    refreshMax();
  });
  max.box.dataset.max = '1';
  max.box.addEventListener('sync', update);
  const amountField = field(`Amount`, amount, conv, { grow: true });
  amountField.querySelector('label').dataset.unitLabel = '1';
  box.append(field(`Recipient ${n}`, address), amountField, max.label, remove);
  box._read = () => ({ address: address.value, amount: amount.value, max: max.box.checked });
  box._update = update;
  ui.outList.append(box);
  refreshUnitLabels();
  update();
}

function amountHint(inputEl, hintEl) {
  const v = inputEl.value.trim();
  hintEl.className = 'kt-hint';
  if (!v) { hintEl.textContent = ''; return; }
  try {
    hintEl.textContent = `= ${amountText(satsOf(v, unit()))}`;
  } catch (e) {
    hintEl.textContent = e.message;
    hintEl.className = 'kt-hint bad';
  }
}

function refreshUnitLabels() {
  const u = unit() === 'base' ? 'satoshi' : symbol();
  for (const l of document.querySelectorAll('[data-unit-label]')) {
    const base = l.dataset.base || l.firstChild.textContent;
    l.dataset.base = base;
    l.firstChild.textContent = `${base} (${u})`;
  }
}

function refreshAmountHints() {
  for (const box of ui.outList.children) box._update?.();
  feeHint();
}

function refreshMax() {
  const hasMax = [...ui.outList.querySelectorAll('[data-max]')].some(b => b.checked);
  ui.changeBox.hidden = hasMax;
  ui.changeMaxNote.hidden = !hasMax;
}

// --- Fee ---------------------------------------------------------------------------------

function buildFee() {
  const sec = el('section', 'stack gap-12 kt-sub');
  ui.feeMode = select([['rate', 'Fee rate (sat/vB)'], ['fee', 'Absolute fee']], { value: 'rate' });
  ui.feeValue = input({ mono: true, inputMode: 'decimal', placeholder: '2' });
  ui.feeHint = hint('');
  ui.feeValue.addEventListener('input', feeHint);
  ui.feeMode.addEventListener('change', feeHint);
  ui.priority = select([['low', 'Low (slow)'], ['medium', 'Medium'], ['high', 'High (next blocks)']], { value: 'medium' });
  ui.feeErr = errorLine();
  ui.feeBtn = button('btn ghost sm', 'Ask the node for a rate (online)', askFeeRate);
  ui.rbf = checkbox('Replace-by-fee: the fee can be raised later', true);
  sec.append(subhead('Fee'),
    row(field('Fee is', ui.feeMode), field('Value', ui.feeValue, ui.feeHint, { grow: true })),
    details('Fee rate from the node (online)', stack(8, field('Priority', ui.priority), ui.feeErr, ui.feeBtn)),
    ui.rbf.label);
  return sec;
}

function feeHint() {
  if (!ui.feeHint) return;
  const v = ui.feeValue.value.trim();
  ui.feeHint.className = 'kt-hint';
  if (ui.feeMode.value === 'rate') {
    ui.feeValue.placeholder = '2';
    ui.feeHint.textContent = 'Satoshi per virtual byte; decimals allowed. The rate paid is never below it.';
    return;
  }
  ui.feeValue.placeholder = unit() === 'base' ? '500' : '0.000005';
  if (!v) { ui.feeHint.textContent = `The whole fee, in ${unit() === 'base' ? 'satoshi' : symbol()}.`; return; }
  try { ui.feeHint.textContent = `= ${amountText(satsOf(v, unit(), 'Fee'))}`; } catch (e) { ui.feeHint.textContent = e.message; ui.feeHint.className = 'kt-hint bad'; }
}

async function askFeeRate() {
  await busy(ui.feeBtn, 'Asking…', ui.feeErr, async () => {
    const params = { ChainId: chainOf(), Priority: ui.priority.value, ...ui.rpc.params() };
    api.requireOnline('A fee estimate');
    const r = await api.call('KeyTool:btcFeeRate', params);
    ui.feeMode.value = 'rate';
    ui.feeValue.value = String(r.FeeRate);
    feeHint();
    ui.feeErr.textContent = '';
    ui.feeHint.textContent = `${r.FeeRate} sat/vB for about ${r.Target} blocks, from ${hostOf(r.Rpc)}.`;
  });
}

// --- Change -----------------------------------------------------------------------------

function buildChange() {
  const sec = el('section', 'stack gap-12 kt-sub');
  ui.change = select([]);
  ui.changeAddr = input({ mono: true, placeholder: 'Change address' });
  ui.changeAddrField = field('Change address', ui.changeAddr, 'Any address of this chain. If no key here holds it, make sure it is yours.');
  ui.changeHint = hint('');
  ui.change.addEventListener('change', changeChanged);
  ui.changeBox = stack(8, field('Change goes to', ui.change, ui.changeHint), ui.changeAddrField);
  ui.changeMaxNote = hint('A recipient takes the maximum: there is no change.');
  ui.changeMaxNote.hidden = true;
  sec.append(subhead('Change'), ui.changeBox, ui.changeMaxNote);
  return sec;
}

function refreshChangeOptions() {
  if (!ui.change) return;
  const prev = ui.change.value;
  const spentFrom = new Set(state.coins.map(c => c.coin.address).filter(Boolean));
  const held = heldAddresses(chainOf(), { own: true });
  setOptions(ui.change, [
    ['', 'Choose where the change goes'],
    ...held.map(h => ({
      value: `held|${h.key}|${h.kind}`,
      text: `${KIND_NAMES[h.kind] || h.kind} · ${h.address}${spentFrom.has(h.address) ? ' (has coins listed: reuse)' : ''}`,
      group: keyName(h.keyObj),
    })),
    { value: 'address', text: 'Another address…', group: 'Other' },
    { value: 'none', text: 'No change: what is left goes to the fee', group: 'Other' },
  ]);
  if ([...ui.change.options].some(o => o.value === prev)) ui.change.value = prev;
  changeChanged();
}

function changeChanged() {
  const v = ui.change.value;
  ui.changeAddrField.hidden = v !== 'address';
  ui.changeHint.className = 'kt-hint';
  if (!v) ui.changeHint.textContent = 'Required. Nothing is sent back to an address you spend from unless you choose it.';
  else if (v === 'none') ui.changeHint.textContent = 'Everything not paid to a recipient becomes fee. Check the fee in the review.';
  else if (v.startsWith('held')) {
    const reuse = ui.change.selectedOptions[0]?.textContent.includes('(has coins listed');
    ui.changeHint.textContent = reuse
      ? 'This address holds coins in the list: sending change back to it links them on chain. A fresh address is more private.'
      : 'One of your keys’ addresses.';
    if (reuse) ui.changeHint.className = 'kt-hint bad';
  } else ui.changeHint.textContent = '';
}

// --- Advanced -----------------------------------------------------------------------------

function buildAdvanced() {
  ui.order = select([['random', 'Random (default)'], ['bip69', 'BIP-69 (sorted)'], ['as-given', 'As given']], { value: 'random' });
  ui.afs = checkbox('Anti-fee-sniping: lock to the current block height', true);
  ui.height = input({ mono: true, inputMode: 'numeric', placeholder: 'e.g. 875000', cls: 'kt-num' });
  ui.height.addEventListener('change', () => renderCoins());
  ui.tipErr = errorLine();
  ui.tipBtn = button('btn ghost sm', 'Ask the node for the tip height (online)', askTipHeight);
  ui.useNode = checkbox('Ask the node for the tip height and missing previous transactions (online)');
  ui.locktime = input({ mono: true, inputMode: 'numeric', placeholder: 'from anti-fee-sniping, or 0', cls: 'kt-num' });
  ui.version = input({ mono: true, inputMode: 'numeric', placeholder: '2', cls: 'kt-num' });
  const sec = details('Advanced: order, anti-fee-sniping, locktime, version',
    stack(12,
      field('Input and output order', ui.order, 'Random hides which output is the change. “As given” keeps your order (inputs as marked Spend, outputs as listed).'),
      ui.afs.label,
      field('Tip height', ui.height, 'Offline, anti-fee-sniping needs the current height; without it the locktime stays 0. It also turns coins’ heights into confirmations.', { optional: true }),
      ui.tipErr, ui.tipBtn,
      ui.useNode.label,
      row(field('Locktime', ui.locktime, 'Overrides anti-fee-sniping.', { optional: true }), field('Version', ui.version, null, { optional: true }))));
  const wrap = el('section', 'kt-sub');
  wrap.append(sec);
  return wrap;
}

async function askTipHeight() {
  await busy(ui.tipBtn, 'Asking…', ui.tipErr, async () => {
    const params = { ChainId: chainOf(), ...ui.rpc.params() };
    api.requireOnline('The tip height');
    const r = await api.kt('btcTipHeight', params);
    ui.height.value = String(r.Height);
    ui.tipErr.textContent = '';
    renderCoins();
  });
}

// --- Chain and keys changing ---------------------------------------------------------------

function chainChanged() {
  const info = chainInfo(chainOf());
  setOptions(ui.unit, [['coin', info.symbol], ['base', 'satoshi']]);
  ui.rbf.box.checked = info.rbf;
  if (ui.height) ui.height.value = ''; // a tip height is one chain's
  if (state.coins.length) {
    state.coins = [];
    ui.coinUnitHint.textContent = 'The coin list was cleared: coins belong to one chain.';
  } else ui.coinUnitHint.textContent = '';
  if (!ui.coinUnitHint.textContent) ui.coinUnitHint.textContent = `Amounts in ${unit() === 'base' ? 'satoshi' : info.symbol} (as chosen above); JSON amounts are satoshi.`;
  clearResults();
  keysChanged();
  refreshUnitLabels();
  refreshAmountHints();
}

function keysChanged() {
  refreshCoinOwners();
  refreshFetchKeys();
  renderCoins();
  refreshPsbtKeys();
}

function clearResults() {
  state.plan = null;
  ui.review.replaceChildren();
  ui.output.replaceChildren();
}

// --- Plan, review, sign ------------------------------------------------------------------------

function readPrevTxs() {
  return prevTxsFrom(ui.prevTxs.value, async hex => (await api.kt('btcTxid', { ChainId: chainOf(), Raw: hex })).Txid);
}

/** The form, as planParams reads it. */
async function readState() {
  const c = ui.change.value;
  const [mode, key, script] = c.startsWith('held') ? c.split("|") : [c];
  const online = ui.useNode.box.checked;
  return {
    chain: chainOf(),
    unit: unit(),
    coins: state.coins,
    confirmedOnly: ui.confirmedOnly.box.checked,
    outputs: [...ui.outList.children].map(b => b._read()),
    opReturn: { mode: ui.opMode.value, value: ui.opValue.value },
    fee: { mode: ui.feeMode.value, value: ui.feeValue.value },
    rbf: ui.rbf.box.checked,
    change: { mode: mode || '', key, script, address: ui.changeAddr.value },
    order: ui.order.value,
    antiFeeSniping: ui.afs.box.checked,
    height: ui.height.value,
    locktime: ui.locktime.value,
    version: ui.version.value,
    prevTxs: await readPrevTxs(),
    online,
    rpc: online ? ui.rpc.params() : undefined,
  };
}

async function plan() {
  clearResults();
  await busy(ui.planBtn, 'Planning…', ui.planErr, async () => {
    const params = planParams(await readState());
    if (params.Online) api.requireOnline('Asking the node for the tip height');
    const reply = await api.kt('btcPlan', params);
    state.plan = reply.Plan;
    renderReview(reply, params);
  });
}

function renderReview(reply, params) {
  const pv = reply.Preview;
  const box = el('div', 'kt-review stack gap-14');
  box.append(subhead('Review'));
  const lockNote = reply.Height
    ? `${pv.Locktime} (anti-fee-sniping at height ${reply.Height})`
    : pv.Locktime ? String(pv.Locktime) : params.AntiFeeSniping === false ? '0 (anti-fee-sniping off)' : '0 (anti-fee-sniping needs the tip height)';
  box.append(previewNode(pv, { lockNote }));
  const actErr = errorLine();
  const sign = button('btn primary', 'Sign', () => signPlan(sign, actErr));
  const psbt = button('btn ghost', 'Export as PSBT', () => exportPsbt(psbt, actErr));
  const copyPlan = button('btn subtle sm', 'Copy the plan (JSON)', () => copyText(JSON.stringify(state.plan, null, 2), copyPlan));
  box.append(buttons(sign, psbt, copyPlan), actErr);
  ui.review.replaceChildren(box);
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

/** A preview (btcPlan, btcPreview, btcPsbtSign): summary, inputs, outputs, warnings. */
function previewNode(pv, { lockNote } = {}) {
  const wrap = el('div', 'stack gap-12');
  const keys = (pv.Keys || []).filter(id => !watchOf(id)).map(id => keyLabel(api, id)).join(', ');
  const others = (pv.Keys || []).filter(watchOf).map(id => keyLabel(api, id)).join(', ');
  const fee = pv.Fee == null ? 'unknown (input amounts not known)' : `${amountText(pv.Fee)}`;
  wrap.append(kvList([
    ['Chain', chainInfo(pv.ChainId).name],
    ['Txid', pv.Txid, { mono: true }],
    ['Fee', fee],
    ['Fee rate', pv.FeeRate == null ? '' : `${pv.FeeRate} sat/vB${pv.SizeIsEstimate ? ' (at most this size)' : ''}`],
    ['Size', `${pv.VSize} vB · ${pv.Weight} WU${pv.SizeIsEstimate ? ' (estimate)' : ''}`],
    ['Replace-by-fee', pv.RBF ? 'on' : 'off'],
    ['Locktime', lockNote || String(pv.Locktime)],
    ['Version', String(pv.Version)],
    ['Total in', pv.TotalIn == null ? '' : amountText(pv.TotalIn)],
    ['Total out', amountText(pv.TotalOut)],
    ['Signed by', keys || 'no key here'],
    ['Someone else signs', others ? `${others} (watch-only)` : ''],
    ['Complete', pv.Complete ? 'yes, fully signed' : ''],
  ]));
  wrap.append(el('h4', 'kt-h4', `Inputs (${pv.Inputs.length})`));
  // A plan's inputs say whether they are confirmed; a raw transaction's or
  // PSBT's never do, so "unknown" is only worth showing for a plan.
  const unknownConf = (pv.Warnings || []).some(w => w.code === 'confirmation_unknown');
  const ins = el('ol', 'kt-io');
  for (const i of pv.Inputs) {
    const li = el('li');
    const head = el('div', 'kt-io-head');
    head.append(el('span', 'kt-io-amt', i.amount_sats == null ? 'amount unknown' : amountText(i.amount_sats)),
      i.watch_only
        ? el('span', 'kt-tag warn', `${keyLabel(api, i.key)}: ${i.signer || WATCH_LABEL}`)
        : el('span', `kt-tag${i.key ? ' id' : ' warn'}`, i.key ? `signed by ${keyLabel(api, i.key)}` : 'not held here'));
    li.append(head, mono(i.txo));
    if (i.address) li.append(mono(i.address));
    const tags = el('div', 'kt-tags');
    if (i.script) tags.append(el('span', 'kt-tag', KIND_NAMES[i.script] || i.script));
    if (i.sighash && i.sighash !== 'ALL' && i.sighash !== 'DEFAULT') tags.append(el('span', 'kt-tag warn', i.sighash));
    if (i.signed) tags.append(el('span', 'kt-tag', 'signed'));
    if (i.confirmed === false) tags.append(el('span', 'kt-tag warn', 'unconfirmed'));
    else if (i.confirmed === undefined && unknownConf) tags.append(el('span', 'kt-tag warn', 'confirmation unknown'));
    if (!i.amount_verified) tags.append(el('span', 'kt-tag warn', 'amount not proven'));
    li.append(tags);
    ins.append(li);
  }
  wrap.append(ins);
  wrap.append(el('h4', 'kt-h4', `Outputs (${pv.Outputs.length})`));
  const outs = el('ol', 'kt-io');
  for (const o of pv.Outputs) {
    const li = el('li');
    const head = el('div', 'kt-io-head');
    const kind = o.kind === 'change' ? (o.key ? `change to ${keyLabel(api, o.key)}` : 'change') : o.kind === 'data' ? 'data (OP_RETURN)' : o.key ? `payment to ${keyLabel(api, o.key)}` : 'payment';
    head.append(el('span', 'kt-io-amt', amountText(o.amount)), el('span', `kt-tag${o.kind === 'change' ? ' id' : ''}`, kind));
    li.append(head);
    if (o.address) li.append(mono(o.address));
    if (o.text !== undefined) li.append(el('span', 'kt-hint', `Text: ${o.text}`));
    else if (o.data !== undefined) li.append(mono(`Data: ${o.data}`));
    outs.append(li);
  }
  wrap.append(outs);
  const w = warningList(pv.Warnings, NEUTRAL);
  if (w) wrap.append(w);
  return wrap;
}

async function signPlan(btn, errEl) {
  if (!state.plan) return;
  await busy(btn, 'Signing…', errEl, async () => {
    const reply = await api.kt('btcSign', { Plan: state.plan });
    if (reply.Partial) { showPartial(reply); return; }
    showSigned(reply.Signed, reply.Preview, 'Signed transaction');
  });
}

/**
 * btcSign of a plan with watch-only inputs: a PSBT with the inputs held here
 * signed, for the co-signer to finish. Loaded into the PSBT workbench.
 */
function showPartial(reply) {
  setPsbt(reply.Psbt);
  const lines = [
    ...(reply.SignedInputs || []).map(s => `Input ${s.input}: signed by ${keyLabel(api, s.key)}`),
    ...(reply.UnsignedInputs || []).map(u => `Input ${u.input}: ${keyLabel(api, u.key)}, ${u.signer || WATCH_LABEL}`),
  ];
  showPsbt(reply, 'Partly signed PSBT: hand it to the co-signer', lines, reply.Preview);
  ui.psbt.open = true;
  const box = el('div', 'kt-result stack gap-8');
  box.append(subhead('Not finished yet'),
    note('Some inputs belong to watch-only keys: their owner signs them. The inputs held here are signed in the PSBT below; send it to the co-signer, then combine and finalize what comes back.'));
  ui.output.replaceChildren(box);
  ui.psbt.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

/** A signed network transaction: raw, txid, size, fee, broadcast. */
function showSigned(signed, preview, title) {
  const box = el('div', 'kt-result stack gap-12');
  box.append(subhead(title));
  box.append(kvList([
    ['Fee', signed.Fee == null ? '' : `${amountText(signed.Fee)} · ${signed.FeeRate} sat/vB`],
    ['Size', `${signed.VSize} vB · ${signed.Weight} WU`],
  ]));
  box.append(outBlock('Transaction id', signed.Txid));
  box.append(outBlock('Raw transaction (hex)', signed.Raw, { rows: true }));
  if (signed.Wtxid && signed.Wtxid !== signed.Txid) box.append(outBlock('Witness id (wtxid)', signed.Wtxid));
  if (preview) {
    const d = details('What it does', previewNode(preview));
    box.append(d);
  }
  box.append(broadcastNode(signed.Raw));
  ui.output.replaceChildren(box);
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function broadcastNode(raw) {
  const err = errorLine();
  const result = el('div');
  const btn = button('btn ghost', 'Broadcast (online)', () => busy(btn, 'Broadcasting…', err, async () => {
    const params = { ChainId: chainOf(), Raw: raw, ...ui.rpc.params() };
    api.requireOnline('Broadcasting');
    const r = await api.call('KeyTool:btcBroadcast', params);
    result.replaceChildren(el('p', 'kt-hint good', `Sent through ${hostOf(r.Rpc)}.`), outBlock('Transaction id', r.Txid));
  }));
  return stack(8, hint('Or copy the raw transaction and broadcast it from anywhere.'), btn, err, result);
}

async function exportPsbt(btn, errEl) {
  if (!state.plan) return;
  await busy(btn, 'Exporting…', errEl, async () => {
    const reply = await api.call('KeyTool:btcPsbt', { Plan: state.plan });
    setPsbt(reply.Psbt);
    showPsbt(reply, 'Unsigned PSBT');
    ui.psbt.open = true;
  });
}

// --- PSBT workbench --------------------------------------------------------------------------------

function buildPsbt() {
  const d = el('details', 'kt-more kt-psbt');
  d.append(el('summary', '', 'PSBT: import, sign, combine, finalize'));
  ui.psbtList = el('div', 'stack gap-12');
  ui.psbtKeys = el('div', 'stack gap-6');
  ui.psbtAllow = input({ mono: true, placeholder: 'e.g. NONE, SINGLE|ANYONECANPAY' });
  ui.psbtExtract = checkbox('Extract the network transaction when finalized', true);
  ui.psbtErr = errorLine();
  ui.psbtOut = el('div', 'stack gap-12');
  const btn = (text, run) => { const b = button('btn ghost sm', text, () => busy(b, `${text}…`, ui.psbtErr, run)); return b; };
  d.append(stack(12,
    note('Paste a PSBT (base64 or hex) or load a .psbt file, from this page or another wallet. Signing here signs only the inputs a key in this page holds.'),
    ui.psbtList,
    button('btn subtle sm', 'Add another PSBT (to combine)', () => addPsbtEntry()),
    field('Sign with', ui.psbtKeys, 'None ticked: every secp256k1 key in this page that an input needs. Watch-only entries never sign: their inputs are left for their owner.'),
    details('Advanced', field('Also allow sighash types', ui.psbtAllow, 'Comma-separated. By default only sighash types that commit to the whole transaction are signed.', { optional: true })),
    ui.psbtExtract.label,
    buttons(btn('Review', psbtReview), btn('Sign', psbtSign), btn('Combine', psbtCombine), btn('Finalize', psbtFinalize), btn('Extract', psbtExtractOnly)),
    ui.psbtErr, ui.psbtOut));
  addPsbtEntry();
  return d;
}

function addPsbtEntry(value = '') {
  const box = el('div', 'stack gap-6');
  const n = ui.psbtList.children.length + 1;
  const t = textarea({ rows: 3, placeholder: 'cHNidP8B… or 70736274ff…' });
  t.value = value;
  const file = el('input');
  file.type = 'file';
  file.accept = '.psbt,.txt,application/octet-stream,text/plain';
  file.hidden = true;
  file.addEventListener('change', async () => {
    const f = file.files?.[0];
    file.value = '';
    if (!f) return;
    if (f.size > 4 * 1024 * 1024) { ui.psbtErr.textContent = 'That file is too large for a PSBT.'; return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    const magic = bytes.length > 5 && bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74 && bytes[4] === 0xff;
    t.value = magic ? bytesToBase64(bytes) : new TextDecoder().decode(bytes).trim();
  });
  const load = button('copy', 'Load file', () => file.click());
  const btns = el('div', 'kt-addr-btns');
  btns.append(load);
  if (n > 1) btns.append(button('copy', 'Remove', () => box.remove()));
  const head = el('div', 'section-head');
  const label = el('label', 'field-label', n === 1 ? 'PSBT' : `PSBT ${n}`);
  t.id = `ktbtc-psbt-${Math.random().toString(36).slice(2)}`;
  label.htmlFor = t.id;
  head.append(label, btns);
  box.append(head, t, file);
  box._text = t;
  ui.psbtList.append(box);
}

const psbtTexts = () => [...ui.psbtList.children].map(b => b._text.value.trim()).filter(Boolean);
const firstPsbt = () => psbtText(psbtTexts()[0]);
function setPsbt(value) {
  while (ui.psbtList.children.length > 1) ui.psbtList.lastChild.remove();
  ui.psbtList.firstChild._text.value = value;
}

function refreshPsbtKeys() {
  if (!ui.psbtKeys) return;
  const ticked = new Set([...ui.psbtKeys.querySelectorAll('input:checked')].map(b => b.value));
  const keys = api.keys().filter(k => k.Curve === 'secp256k1' && !isWatch(k));
  if (!keys.length) { ui.psbtKeys.replaceChildren(hint('No secp256k1 key that can sign in this page (watch-only entries can’t).')); return; }
  ui.psbtKeys.replaceChildren(...keys.map(k => {
    const c = checkbox(keyName(k), ticked.has(k.Id));
    c.box.value = k.Id;
    return c.label;
  }));
}

/** KeyTool:btcPsbtSign parameters. */
export function psbtSignParams({ psbt, keys = [], allow = '', chain }) {
  const p = { Psbt: psbtText(psbt), ChainId: chain };
  if (keys.length) p.Keys = keys;
  const allowList = String(allow).split(',').map(s => s.trim()).filter(Boolean);
  if (allowList.length) p.AllowSighash = allowList;
  return p;
}

async function psbtReview() {
  const r = await api.kt('btcPreview', { ChainId: chainOf(), Psbt: firstPsbt() });
  ui.psbtOut.replaceChildren(subhead('PSBT review'), previewNode(r.Preview));
}

async function psbtSign() {
  const keys = [...ui.psbtKeys.querySelectorAll('input:checked')].map(b => b.value);
  const r = await api.kt('btcPsbtSign', psbtSignParams({ psbt: firstPsbt(), keys, allow: ui.psbtAllow.value, chain: chainOf() }));
  setPsbt(r.Psbt);
  const n = (r.Signed || []).length;
  showPsbt(r, n ? `Signed ${n} input${n === 1 ? '' : 's'}` : 'Nothing to sign with the keys here',
    (r.Signed || []).map(s => `Input ${s.input}: ${keyLabel(api, s.key)}`), r.Preview);
}

async function psbtCombine() {
  const all = psbtTexts();
  if (all.length < 2) throw new Error('Add the other PSBTs to combine (at least two).');
  const r = await api.call('KeyTool:btcPsbtCombine', { Psbts: all.map(psbtText) });
  setPsbt(r.Psbt);
  showPsbt(r, `Combined ${all.length} PSBTs`);
}

async function psbtFinalize() {
  const r = await api.call('KeyTool:btcPsbtFinalize', { Psbt: firstPsbt(), Extract: ui.psbtExtract.box.checked });
  setPsbt(r.Psbt);
  showPsbt(r, `Finalized ${r.Finalized} input${r.Finalized === 1 ? '' : 's'}`);
  if (r.Signed) showSigned(r.Signed, null, 'Network transaction from the PSBT');
}

async function psbtExtractOnly() {
  const r = await api.call('KeyTool:btcPsbtExtract', { Psbt: firstPsbt() });
  showSigned(r.Signed, null, 'Network transaction from the PSBT');
}

function showPsbt(r, title, lines = [], preview = null) {
  const bytes = Uint8Array.from((r.PsbtHex || '').match(/../g) || [], h => parseInt(h, 16));
  const nodes = [subhead(title)];
  if (lines.length) {
    const ul = el('ul', 'kt-plain');
    for (const l of lines) ul.append(el('li', '', l));
    nodes.push(ul);
  }
  nodes.push(outBlock('PSBT (base64)', r.Psbt, { rows: true, save: { name: 'transaction.psbt', data: bytes } }));
  if (r.PsbtHex) nodes.push(details('PSBT as hex', outBlock('PSBT (hex)', r.PsbtHex, { rows: true })));
  if (preview) nodes.push(details('What it does', previewNode(preview)));
  ui.psbtOut.replaceChildren(...nodes);
}
