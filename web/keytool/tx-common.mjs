// Shared pieces of the key tool's transaction panes (tx-bitcoin.mjs,
// tx-evm.mjs, tx-solana.mjs): DOM builders, exact unit conversion, result
// blocks with a copy button, warnings, and the per-chain RPC choice.
//
// Nothing here touches the DOM when imported (the payload builders of the
// panes are tested in Node), every string reaches the page through
// textContent or an attribute, and nothing is logged.

// --- Hosts this page may reach -------------------------------------------------
// The page's Content-Security-Policy (index.html, connect-src) lists exactly
// these. A static page can't widen its own CSP, so a custom RPC URL must be
// on one of them (loopback: your own node). Keep the two lists in step.

/** The modchain endpoint the Bitcoin family and Solana use by default. */
export const MODCHAIN_HOST = 'rpc.modchain.net';

/**
 * EVM chains offered in the picker, with the chain registry's default public
 * RPC host (`txbuild/evm/online.rs` default_rpc: the first https URL that
 * needs no key). Other chain ids work offline; online they need a custom RPC
 * on an allowed host.
 */
export const EVM_CHAINS = [
  { id: 1, name: 'Ethereum', symbol: 'ETH', host: 'api.mycryptoapi.com' },
  { id: 10, name: 'OP Mainnet', symbol: 'ETH', host: 'mainnet.optimism.io' },
  { id: 8453, name: 'Base', symbol: 'ETH', host: 'mainnet.base.org' },
  { id: 42161, name: 'Arbitrum One', symbol: 'ETH', host: 'arb1.arbitrum.io' },
  { id: 137, name: 'Polygon', symbol: 'POL', host: 'polygon.drpc.org' },
  { id: 56, name: 'BNB Smart Chain', symbol: 'BNB', host: 'bsc-dataseed1.bnbchain.org' },
  { id: 43114, name: 'Avalanche C-Chain', symbol: 'AVAX', host: 'api.avax.network' },
  { id: 100, name: 'Gnosis', symbol: 'XDAI', host: 'rpc.gnosischain.com' },
  { id: 59144, name: 'Linea', symbol: 'ETH', host: 'rpc.linea.build' },
  { id: 534352, name: 'Scroll', symbol: 'ETH', host: 'rpc.scroll.io' },
  { id: 324, name: 'zkSync Era', symbol: 'ETH', host: 'mainnet.era.zksync.io' },
  { id: 130, name: 'Unichain', symbol: 'ETH', host: 'mainnet.unichain.org' },
  { id: 11155111, name: 'Sepolia (testnet)', symbol: 'ETH', host: 'rpc.sepolia.org' },
  { id: 17000, name: 'Holesky (testnet)', symbol: 'ETH', host: 'rpc.holesky.ethpandaops.io' },
  { id: 84532, name: 'Base Sepolia (testnet)', symbol: 'ETH', host: 'sepolia.base.org' },
];

/** Every https host the CSP allows, besides loopback. */
export const ALLOWED_HOSTS = [MODCHAIN_HOST, ...new Set(EVM_CHAINS.map(c => c.host))];

const LOOPBACK = new Set(['127.0.0.1', 'localhost']);

/**
 * Check a custom RPC URL against what the page may reach. Returns the URL
 * (trimmed) or throws an Error saying why it can't be used here.
 */
export function checkRpcUrl(text) {
  const raw = String(text || '').trim();
  let url;
  try { url = new URL(raw); } catch { throw new Error('The RPC address is not a URL (https://…).'); }
  if (url.username || url.password) throw new Error('Put no user name or password in the RPC address.');
  const host = url.hostname.toLowerCase();
  if (LOOPBACK.has(host)) {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('The RPC address must be http(s).');
    return raw;
  }
  if (url.protocol !== 'https:') throw new Error('Only https is allowed, except for a node on this computer (127.0.0.1 or localhost).');
  if (!ALLOWED_HOSTS.includes(host) || (url.port && url.port !== '443')) {
    throw new Error(`This page can only reach ${MODCHAIN_HOST}, the listed EVM chains' public nodes and a node on this computer ` +
      '(127.0.0.1 or localhost): its security policy blocks every other host. For another node, use the Dart or native API, ' +
      'or serve this page yourself with that host added to connect-src.');
  }
  return raw;
}

// Custom RPC URLs, per pane, so the "go online" confirmation can name them.
const customRpc = new Map();
export const customRpcHosts = () => [...new Set([...customRpc.values()].map(u => { try { return new URL(u).host; } catch { return u; } }))];

// --- Exact units ---------------------------------------------------------------
// Amounts are strings of digits all the way; no floats.

/** "1.5" with 8 decimals → "150000000". Throws on anything that isn't a plain decimal. */
export function toBase(text, decimals) {
  const s = String(text ?? '').trim();
  if (!/^(\d+\.?\d*|\.\d+)$/.test(s)) throw new Error(`“${s}” is not an amount (digits, one dot).`);
  const [int, frac = ''] = s.split('.');
  if (frac.length > decimals) throw new Error(`“${s}” has more than ${decimals} decimals.`);
  return (int + frac.padEnd(decimals, '0')).replace(/^0+(?=\d)/, '') || '0';
}

/** "150000000" with 8 decimals → "1.5". */
export function fromBase(digits, decimals) {
  const s = String(digits ?? '').trim();
  if (!/^\d+$/.test(s)) throw new Error(`“${s}” is not a whole number.`);
  const padded = s.padStart(decimals + 1, '0');
  const int = padded.slice(0, padded.length - decimals).replace(/^0+(?=\d)/, '');
  const frac = decimals ? padded.slice(padded.length - decimals).replace(/0+$/, '') : '';
  return frac ? `${int}.${frac}` : int;
}

/** A whole number of base units, from digits (or 0x hex when allowed). */
export function wholeNumber(text, what, { hex = false } = {}) {
  const s = String(text ?? '').trim();
  if (/^\d+$/.test(s)) return s.replace(/^0+(?=\d)/, '');
  if (hex && /^0x[0-9a-f]+$/i.test(s)) return BigInt(s).toString();
  throw new Error(`${what}: “${s}” is not a whole number.`);
}

/** Digits grouped by thousands, for reading. */
export const group = digits => String(digits).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');

/** "1.5 BTC · 150 000 000 sat" (base units grouped). */
export function bothUnits(base, decimals, symbol, baseName) {
  return `${fromBase(base, decimals)} ${symbol} · ${group(base)} ${baseName}`;
}

// --- DOM builders ----------------------------------------------------------------

let uid = 0;
export const nextId = prefix => `${prefix}-${++uid}`;

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

export function button(className, text, onClick) {
  const b = el('button', className, text);
  b.type = 'button';
  if (onClick) b.addEventListener('click', onClick);
  return b;
}

const NO_AUTOFILL = { autocomplete: 'off', spellcheck: false };

/** An <input>; `opts` sets attributes and properties (mono adds the class). */
export function input(opts = {}) {
  const { mono, cls, ...rest } = opts;
  const i = el('input', `input${mono ? ' mono' : ''}${cls ? ` ${cls}` : ''}`);
  i.type = 'text';
  Object.assign(i, NO_AUTOFILL, rest);
  i.setAttribute('autocapitalize', 'off');
  i.setAttribute('autocorrect', 'off');
  return i;
}

export function textarea(opts = {}) {
  const { mono = true, rows = 3, ...rest } = opts;
  const t = el('textarea', `input textarea${mono ? ' mono' : ''}`);
  t.rows = rows;
  Object.assign(t, NO_AUTOFILL, rest);
  return t;
}

/** A <select> of [value, text] pairs (or {value, text, group}). */
export function select(options = [], opts = {}) {
  const s = el('select', `input${opts.mono ? ' mono' : ''}`);
  setOptions(s, options);
  if (opts.value !== undefined) s.value = opts.value;
  return s;
}

export function setOptions(selectEl, options) {
  const groups = new Map();
  const nodes = [];
  for (const o of options) {
    const [value, text, groupLabel, disabled] = Array.isArray(o) ? o : [o.value, o.text, o.group, o.disabled];
    const opt = el('option', '', text);
    opt.value = value;
    if (disabled) opt.disabled = true;
    if (groupLabel) {
      if (!groups.has(groupLabel)) {
        const g = el('optgroup');
        g.label = groupLabel;
        groups.set(groupLabel, g);
        nodes.push(g);
      }
      groups.get(groupLabel).append(opt);
    } else nodes.push(opt);
  }
  selectEl.replaceChildren(...nodes);
}

export function checkbox(text, checked = false) {
  const label = el('label', 'kt-check');
  const box = el('input');
  box.type = 'checkbox';
  box.checked = checked;
  label.append(box, document.createTextNode(` ${text}`));
  return { label, box };
}

/** A labelled field: label, control, optional hint. Returns the wrapper. */
export function field(labelText, control, hint, { optional = false, grow = false } = {}) {
  const wrap = el('div', `stack gap-6${grow ? ' grow' : ''}`);
  if (!control.id) control.id = nextId('kttx');
  const label = el('label', 'field-label', labelText);
  label.htmlFor = control.id;
  if (optional) label.append(' ', el('span', 'kt-opt', 'optional'));
  wrap.append(label, control);
  if (hint) {
    const h = typeof hint === 'string' ? el('p', 'kt-hint', hint) : hint;
    if (!h.id) h.id = nextId('kttx-hint');
    control.setAttribute('aria-describedby', h.id);
    wrap.append(h);
  }
  return wrap;
}

export const row = (...children) => { const r = el('div', 'kt-row'); r.append(...children); return r; };
export const stack = (gap, ...children) => { const s = el('div', `stack gap-${gap}`); s.append(...children); return s; };
export const errorLine = () => { const p = el('p', 'err-inline'); p.setAttribute('role', 'alert'); return p; };
export const hint = (text, cls = '') => el('p', `kt-hint${cls ? ` ${cls}` : ''}`, text);
export const note = text => el('p', 'kt-note', text);

/** A section heading inside a pane. */
export function subhead(text) {
  return el('h3', 'kt-h3', text);
}

/** A collapsible "advanced" block. */
export function details(summary, ...children) {
  const d = el('details', 'kt-more');
  d.append(el('summary', '', summary), ...children);
  return d;
}

/** A row of buttons that wraps. */
export function buttons(...list) {
  const r = el('div', 'kt-btns');
  r.append(...list.filter(Boolean));
  return r;
}

// --- Busy buttons, copying, files -------------------------------------------------

const paint = () => new Promise(resolve => setTimeout(resolve, 30));

/** Run `work` with `btn` disabled and relabelled; errors go to `errorEl`. */
export async function busy(btn, label, errorEl, work) {
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  if (errorEl) errorEl.textContent = '';
  await paint();
  try {
    return await work();
  } catch (err) {
    if (errorEl) errorEl.textContent = (err && err.message) || String(err);
    return undefined;
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

export async function copyText(text, btn) {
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

/** Offer `data` (string or bytes) as a download. */
export function saveFile(name, data, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = el('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const bytesToBase64 = bytes => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
export const base64ToBytes = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));

/**
 * A result: a title, a copy button (and an optional save button), and the
 * value in a wrapped monospace block.
 */
export function outBlock(title, value, { save, rows } = {}) {
  const wrap = el('div', 'kt-out');
  const head = el('div', 'section-head');
  head.append(el('span', 'field-label', title));
  const btns = el('div', 'kt-addr-btns');
  const copy = button('copy', 'Copy');
  copy.setAttribute('aria-label', `Copy ${title}`);
  copy.addEventListener('click', () => copyText(String(value), copy));
  btns.append(copy);
  if (save) btns.append(button('copy', 'Save', () => saveFile(save.name, save.data ?? String(value), save.type)));
  head.append(btns);
  const pre = el('pre', `kt-mono-out${rows ? ' tall' : ''}`, String(value));
  pre.tabIndex = 0;
  wrap.append(head, pre);
  return wrap;
}

/** Key/value lines. `pairs`: [label, value, {mono}]; empty values are skipped. */
export function kvList(pairs) {
  const dl = el('dl', 'kt-kv');
  for (const [k, v, opts = {}] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    const dt = el('dt', '', k);
    const dd = el('dd', opts.mono ? 'mono' : '', typeof v === 'string' || typeof v === 'number' ? String(v) : null);
    if (v instanceof Node) dd.append(v);
    dl.append(dt, dd);
  }
  return dl;
}

/**
 * Warnings: [{code?, message}] or strings. `neutral` codes are shown as
 * notes rather than warnings.
 */
export function warningList(list, neutral = new Set()) {
  const items = (list || []).map(w => (typeof w === 'string' ? { message: w } : w));
  if (!items.length) return null;
  const ul = el('ul', 'kt-warns');
  for (const w of items) {
    const li = el('li', neutral.has(w.code) ? 'note' : 'warn', w.message);
    if (w.code) li.dataset.code = w.code;
    ul.append(li);
  }
  return ul;
}

/** A monospace span that wraps anywhere (addresses, txids). */
export const mono = text => el('span', 'kt-mono', text);

// --- Keys ------------------------------------------------------------------------

export const keyName = k => (k.Label ? `${k.Label} (${k.Id})` : `Key ${k.Id}`);

/** Label of a key id, from the current key list. */
export function keyLabel(api, id) {
  const k = api.keys().find(x => x.Id === id);
  return k ? keyName(k) : id;
}

// --- The node a pane uses ---------------------------------------------------------

/**
 * The "online" slot's node choice: the default host (a string, or a function
 * of the pane's state), or a custom URL. Returns {node, params(), reset()}.
 * `params()` gives {Rpc} for a valid custom URL, {} for the default, and
 * throws for a URL the page can't reach.
 */
export function rpcChooser(paneKey, defaultHost, api) {
  const node = el('div', 'stack gap-8 kt-rpc');
  const head = el('p', 'kt-note');
  const box = checkbox('Use another node (custom RPC URL)');
  const url = input({ mono: true, placeholder: 'https://… or http://127.0.0.1:8332/' });
  const urlField = field('RPC URL', url, 'Only the hosts this page’s security policy allows: the defaults above and a node on this computer (127.0.0.1, localhost).');
  urlField.hidden = true;
  const err = errorLine();
  const net = hint('');
  const render = () => {
    const host = typeof defaultHost === 'function' ? defaultHost() : defaultHost;
    head.textContent = box.box.checked
      ? 'Online requests of this pane go to the node below. It sees the addresses you ask about, together, and your IP address.'
      : host
        ? `Online requests of this pane go to ${host}. It sees the addresses you ask about, together, and your IP address.`
        : 'No default node is known for this chain: give one below to use it online.';
    urlField.hidden = !box.box.checked;
    net.textContent = api.net.online ? 'The network is on: buttons marked “online” contact this node when you press them.' : 'The network is off: online buttons do nothing until you turn it on at the top of the page.';
  };
  const sync = () => {
    err.textContent = '';
    if (!box.box.checked || !url.value.trim()) { customRpc.delete(paneKey); return; }
    try { customRpc.set(paneKey, checkRpcUrl(url.value)); } catch (e) { customRpc.delete(paneKey); err.textContent = e.message; }
  };
  box.box.addEventListener('change', () => { render(); sync(); });
  url.addEventListener('input', sync);
  node.append(head, box.label, urlField, err, net);
  render();
  return {
    node,
    render,
    params() {
      if (!box.box.checked) return {};
      if (!url.value.trim()) throw new Error('Enter the custom RPC URL, or untick “Use another node”.');
      return { Rpc: checkRpcUrl(url.value) };
    },
    reset() {
      box.box.checked = false;
      url.value = '';
      customRpc.delete(paneKey);
      err.textContent = '';
      render();
    },
  };
}

/** Parse a JSON text the user pasted, with a readable error. */
export function parseJson(text, what) {
  try { return JSON.parse(text); } catch (e) { throw new Error(`${what}: not valid JSON (${e.message}).`); }
}

/** Lines of a textarea, trimmed, blanks and # comments dropped. */
export const lines = text => String(text || '').split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
