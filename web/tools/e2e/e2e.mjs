#!/usr/bin/env node
// Headless-Chrome smoke test of the browser wallet (web/index.html, app.js)
// and the KeyTool page (web/keytool/), driven over the DevTools protocol with
// no dependency beyond Node (>= 22: global WebSocket and fetch) and Chrome.
//
//   node web/tools/e2e/e2e.mjs [--chrome PATH] [--web DIR] [--artifacts DIR] [--only NAME,…] [--verbose] [--no-sandbox]
//
// It serves web/ (with a built web/pkg) from a small static server of its own
// bound to 127.0.0.1 on a free port, starts Chrome headless with a fresh
// profile in a temporary directory, runs the scenarios below, then stops
// Chrome by the process group it started (never by name: other Chrome
// instances on the machine are left alone), closes the server and deletes
// the temporary directory. Exit code 0 when every check passed.
//
// --no-sandbox (or E2E_NO_SANDBOX=1) starts Chrome without its sandbox: for CI
// runners whose kernel refuses it the user namespaces it needs (Ubuntu 24.04's
// AppArmor restriction). Never the default.
//
// Everything is offline: every request that isn't to the local server is
// failed or answered locally through Fetch (WebSockets blocked by Network),
// and the URLs are reported. Each scenario runs in its own browser context,
// so localStorage starts empty.
//
// Scenarios:
//   wallet   private-key onboarding (keystore file, id.json drop, ambiguous
//            hex key → EVM), reload + unlock, wrong-password delay, send
//            confirm Recipient:check warnings (own-account lookalike,
//            denylisted, first-time), blurred reveal, clipboard clearing on
//            lock, auto-lock.
//   migrate  an old PBKDF2 (v1) vault is re-sealed as Argon2id on unlock;
//            the backup is kept, then dropped at the next unlock.
//   create   a new phrase wallet with a passphrase; the unlock preview's
//            unwrapped vault is short-lived (idle, blur, hide, password edit).
//   solkey   a Solana private-key wallet; tour: the other screens, framing.
//   keytool  three keys imported, an EVM EIP-1559 transfer and a Solana
//            transfer with a separate fee payer built and signed offline,
//            and the go-online confirmation naming its hosts.
//   kt-types EIP-7702 delegation (confirmations, chain id 0, authorization
//            only) and EIP-4844 blob transactions, offline.
//   kt-watch watch-only EVM sender (build unsigned, attach the owner's
//            signature) and Solana fee payer (add its signature).
// Across all: no CSP violation, no uncaught exception, no request off the
// local server unless a scenario expects it.

import { spawn } from 'node:child_process';
import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

// ── Options ─────────────────────────────────────────────────────────────────

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : def; };
const WEB = resolve(opt('--web', new URL('../..', import.meta.url).pathname));
const ARTIFACTS = opt('--artifacts', null);
const ONLY = opt('--only', '').split(',').filter(Boolean);
const VERBOSE = args.includes('--verbose');
const NO_SANDBOX = args.includes('--no-sandbox') || process.env.E2E_NO_SANDBOX === '1';

function findChrome() {
  const env = opt('--chrome', process.env.CHROME);
  if (env) return env;
  for (const name of ['google-chrome-stable', 'google-chrome', 'chromium', 'chromium-browser', 'chrome']) {
    for (const dir of (process.env.PATH || '').split(':')) {
      if (dir && existsSync(join(dir, name))) return join(dir, name);
    }
  }
  throw new Error('No Chrome found: pass --chrome PATH or set CHROME.');
}

if (!existsSync(join(WEB, 'pkg', 'libwallet_bg.wasm'))) {
  console.error(`No ${join(WEB, 'pkg', 'libwallet_bg.wasm')}: build the wasm first (see web/tools/e2e/README.md).`);
  process.exit(2);
}

// ── Fixtures ────────────────────────────────────────────────────────────────

// web3.js's account example: hex key and its address.
const HEX_KEY = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const HEX_KEY_EVM = '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23';
// Web3 Secret Storage test vector (pbkdf2), as in test-privkey-import.mjs.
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
const KEYSTORE_PW = 'testpassword';
const KEYSTORE_EVM = '0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b';
// A PBKDF2 (format 1) vault of MNEMONIC under LEGACY_PW, as in test-vault-migrate.mjs.
const LEGACY = 'TFcxZkMZzopLjpJ9zRIxet7o0jMPJi9thL1NW1mhqCzUcT1zA49QjlDN9qtfvGRiKEZgSI9S5vxhPGH2MExwAIbbyxqfEI/moHFJWqnz4ewNoslCKJlEHav2qcxDTa+/bwziExMBOfEp3LnV6V8AYGL6E9rSeJ2WuUH2fDyMhWJmndBqT6IlKfcscVZBWBxSE1hmZZLp2Pk=';
const LEGACY_PW = 'correct horse battery staple';
const LEGACY_EVM = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94'; // abandon … about, m/44'/60'/0'/0/0
const VAULT_PW = 'e2e smoke vault Passw0rd!';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b) break; s = '1' + s; }
  return s;
}
// Ed25519 public key of a 32-byte seed, with Node's own crypto.
function edPub(seed) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  return createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(-32);
}
const solAddr = seedHex => b58(edPub(Buffer.from(seedHex, 'hex')));

// ── Processes ───────────────────────────────────────────────────────────────

const TMP = mkdtempSync(join(tmpdir(), 'libwallet-e2e-'));
const children = [];

// The static server: web/ as GitHub Pages serves it (index.html for a
// directory, a redirect to add its slash), with the MIME types module scripts
// and wasm streaming need, and nothing outside WEB.
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.wasm': 'application/wasm', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8', '.txt': 'text/plain; charset=utf-8',
};

function serve(port) {
  const server = createHttpServer((req, res) => {
    const reply = (status, headers, body) => { res.writeHead(status, { 'Cache-Control': 'no-store', ...headers }); res.end(req.method === 'HEAD' ? undefined : body); };
    if (req.method !== 'GET' && req.method !== 'HEAD') return reply(405, { Allow: 'GET, HEAD' }, '');
    let path;
    try { path = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { return reply(400, {}, 'bad request'); }
    let file = resolve(WEB, '.' + path);
    if (file !== WEB && !file.startsWith(WEB + sep)) return reply(404, {}, 'not found');
    try {
      if (statSync(file).isDirectory()) {
        if (!path.endsWith('/')) return reply(301, { Location: path + '/' }, '');
        file = join(file, 'index.html');
      }
      const body = readFileSync(file);
      reply(200, { 'Content-Type': MIME[extname(file).toLowerCase()] || 'application/octet-stream' }, body);
    } catch {
      reply(404, { 'Content-Type': 'text/plain' }, 'not found');
    }
  });
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(port, '127.0.0.1', () => ok(server)); });
}

// Started in its own process group (detached), so the group can be stopped
// as a whole by the recorded pid: Chrome's helpers included, nothing else.
function start(cmd, argv, logName) {
  const out = openSync(join(TMP, logName), 'a');
  const child = spawn(cmd, argv, { detached: true, stdio: ['ignore', out, out] });
  children.push(child);
  return child;
}

async function stopAll() {
  for (const child of children.reverse()) {
    if (child.exitCode != null || child.signalCode != null) continue;
    const gone = new Promise(r => child.once('exit', r));
    try { process.kill(-child.pid, 'SIGTERM'); } catch { /* already gone */ }
    const t = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } }, 5000);
    await gone;
    clearTimeout(t);
  }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── CDP client ──────────────────────────────────────────────────────────────

class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Set();
    this.ws.addEventListener('message', ev => {
      const m = JSON.parse(ev.data);
      if (m.id != null && this.pending.has(m.id)) {
        const { ok, fail, method } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) fail(new Error(`${method}: ${m.error.message}`)); else ok(m.result);
      } else if (m.method) {
        for (const l of this.listeners) l(m);
      }
    });
  }
  open() { return new Promise((ok, fail) => { this.ws.addEventListener('open', ok, { once: true }); this.ws.addEventListener('error', fail, { once: true }); }); }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    return new Promise((ok, fail) => {
      this.pending.set(id, { ok, fail, method });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  close() { try { this.ws.close(); } catch { /* closed */ } }
}

// Injected before any page script: a settable clock skew for the auto-lock
// test (Date.now only), and CSP violations echoed to the console.
const INIT_SCRIPT = `(() => {
  const realNow = Date.now.bind(Date);
  let skew = 0;
  Object.defineProperty(window, '__e2eSkew', { get: () => skew, set: v => { skew = Number(v) || 0; } });
  Date.now = () => realNow() + skew;
  document.addEventListener('securitypolicyviolation', e =>
    console.warn('[e2e-csp]', e.violatedDirective, e.blockedURI || '-', (e.sourceFile || '') + ':' + e.lineNumber, e.sample || ''));
})();`;

// Page-side helpers prepended to every evaluated snippet.
const H = `
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const set = (e, v) => { if (!e) throw new Error('no element to set'); e.value = v; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); };
const shown = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
const btn = (root, t) => [...(root || document).querySelectorAll('button')].find(b => b.textContent.trim() === t);
const byLabel = (root, t) => {
  const ls = [...(root || document).querySelectorAll('label.field-label')].filter(l => (l.firstChild?.textContent || '').trim() === t);
  const l = ls.find(shown) || ls[0];
  const c = l && document.getElementById(l.htmlFor);
  if (!c) throw new Error('no field labelled ' + t + ' (labels: ' + [...(root || document).querySelectorAll('label.field-label')].map(l => l.textContent.trim()).join(', ') + ')');
  return c;
};
const outOf = (root, t) => [...root.querySelectorAll('.kt-out')].find(o => o.querySelector('.field-label')?.textContent === t)?.querySelector('pre')?.textContent;
`;

class Page {
  constructor(cdp, name, origin) {
    this.cdp = cdp; this.name = name; this.origin = origin;
    this.logs = []; this.csp = []; this.exceptions = []; this.blocked = []; this.sockets = []; this.dialogs = [];
    this.stubs = [];
  }
  async open() {
    const { browserContextId } = await this.cdp.send('Target.createBrowserContext', { disposeOnDetach: true });
    this.ctx = browserContextId;
    const { targetId } = await this.cdp.send('Target.createTarget', { url: 'about:blank', browserContextId });
    this.targetId = targetId;
    const { sessionId } = await this.cdp.send('Target.attachToTarget', { targetId, flatten: true });
    this.sid = sessionId;
    this.off = this.cdp.on(m => { if (m.sessionId === this.sid) this.event(m).catch(e => this.logs.push('handler error ' + e.message)); });
    const s = (m, p) => this.send(m, p);
    await s('Runtime.enable'); await s('Log.enable'); await s('Page.enable'); await s('DOM.enable');
    await s('Network.enable');
    try { await s('Network.setBlockedURLs', { urls: ['ws://*', 'wss://*'] }); } catch { /* reported via webSocketCreated */ }
    await s('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
    await s('Page.addScriptToEvaluateOnNewDocument', { source: INIT_SCRIPT });
    await s('Emulation.setFocusEmulationEnabled', { enabled: true });
    await this.cdp.send('Browser.grantPermissions', {
      origin: this.origin, browserContextId, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'],
    });
  }
  send(method, params) { return this.cdp.send(method, params, this.sid); }
  async event(m) {
    const p = m.params;
    switch (m.method) {
      case 'Fetch.requestPaused': {
        const url = p.request.url;
        if (url.startsWith(this.origin + '/')) return this.send('Fetch.continueRequest', { requestId: p.requestId });
        for (const stub of this.stubs) {
          const r = stub(p.request);
          if (r) {
            this.blocked.push({ url, stubbed: true });
            return this.send('Fetch.fulfillRequest', {
              requestId: p.requestId, responseCode: r.status || 200,
              responseHeaders: [
                { name: 'Content-Type', value: r.type || 'application/json' },
                { name: 'Access-Control-Allow-Origin', value: '*' },
                { name: 'Access-Control-Allow-Methods', value: 'POST, OPTIONS' },
                { name: 'Access-Control-Allow-Headers', value: 'Content-Type' },
              ],
              body: Buffer.from(r.body || '').toString('base64'),
            });
          }
        }
        this.blocked.push({ url });
        return this.send('Fetch.failRequest', { requestId: p.requestId, errorReason: 'BlockedByClient' });
      }
      case 'Network.webSocketCreated': this.sockets.push(p.url); break;
      case 'Page.javascriptDialogOpening':
        this.dialogs.push({ type: p.type, message: p.message });
        return this.send('Page.handleJavaScriptDialog', { accept: true });
      case 'Runtime.consoleAPICalled': {
        const text = p.args.map(a => a.value ?? a.description ?? '').join(' ');
        this.logs.push(`console.${p.type} ${text}`);
        if (text.startsWith('[e2e-csp]')) this.csp.push(text);
        break;
      }
      case 'Runtime.exceptionThrown': {
        const d = p.exceptionDetails;
        this.exceptions.push(d.exception?.description || d.text);
        break;
      }
      case 'Log.entryAdded': {
        const e = p.entry;
        this.logs.push(`log.${e.level} ${e.source} ${e.text} ${e.url || ''}`);
        if (/Content Security Policy/i.test(e.text)) this.csp.push(e.text);
        break;
      }
    }
  }
  async ev(expr) {
    const r = await this.send('Runtime.evaluate', { expression: `(async () => { ${H}\n${expr} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  }
  async until(expr, what, ms = 20000) {
    const t = Date.now();
    let last;
    while (Date.now() - t < ms) {
      try { last = await this.ev(expr); if (last) return last; } catch (e) { last = e.message; }
      await sleep(120);
    }
    throw new Error(`timed out waiting for ${what}${last ? ` (last: ${String(last).slice(0, 200)})` : ''}`);
  }
  async goto(url) {
    await this.send('Page.navigate', { url });
    await this.until(`return document.readyState === 'complete' && location.href === ${JSON.stringify(url)}`, `load ${url}`);
  }
  async reload() {
    await this.ev(`window.__e2eReloaded = 1; return 1`);
    await this.send('Page.reload', { ignoreCache: false });
    await this.until(`return !window.__e2eReloaded && document.readyState === 'complete'`, 'reload');
  }
  async mouse(type, x, y) {
    await this.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', buttons: type === 'mousePressed' ? 1 : 0, clickCount: 1, pointerType: 'mouse' });
  }
  async setFile(selector, path) {
    const { root } = await this.send('DOM.getDocument', { depth: 0 });
    const { nodeId } = await this.send('DOM.querySelector', { nodeId: root.nodeId, selector });
    await this.send('DOM.setFileInputFiles', { nodeId, files: [path] });
  }
  async shot(file) {
    if (!ARTIFACTS) return;
    try {
      const r = await this.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
      writeFileSync(join(ARTIFACTS, file), Buffer.from(r.data, 'base64'));
    } catch { /* best effort */ }
  }
  async close() {
    this.off?.();
    try { await this.cdp.send('Target.closeTarget', { targetId: this.targetId }); } catch { /* gone */ }
    try { await this.cdp.send('Target.disposeBrowserContext', { browserContextId: this.ctx }); } catch { /* gone */ }
  }
}

// ── Results ─────────────────────────────────────────────────────────────────

const results = [];
function scenarioRecorder(name) {
  const rec = { name, checks: [], error: null };
  results.push(rec);
  const check = (ok, what, detail) => {
    rec.checks.push({ ok: !!ok, what, ...(detail !== undefined ? { detail } : {}) });
    console.log(`  ${ok ? 'ok  ' : 'FAIL'}  ${what}${!ok && detail !== undefined ? ` — ${typeof detail === 'string' ? detail : JSON.stringify(detail)}` : ''}`);
    return !!ok;
  };
  return { rec, check };
}

async function runScenario(cdp, origin, name, body, { allowBlocked = () => false } = {}) {
  if (ONLY.length && !ONLY.includes(name)) return;
  console.log(`\n${name}`);
  const { rec, check } = scenarioRecorder(name);
  const page = new Page(cdp, name, origin);
  const t0 = Date.now();
  try {
    await page.open();
    await body(page, check);
  } catch (err) {
    rec.error = err.message;
    console.log(`  FAIL  ${err.message}`);
    await page.shot(`${name}-error.png`);
  }
  // The checks every scenario shares.
  check(page.csp.length === 0, 'no CSP violation', page.csp);
  check(page.exceptions.length === 0, 'no uncaught exception', page.exceptions);
  const unexpected = page.blocked.filter(b => !b.stubbed && !allowBlocked(b.url)).map(b => b.url);
  check(unexpected.length === 0, 'no request off the local server', [...new Set(unexpected)]);
  check(page.sockets.length === 0, 'no WebSocket opened', page.sockets);
  rec.blocked = [...new Set(page.blocked.map(b => (b.stubbed ? 'stubbed ' : 'blocked ') + b.url))];
  rec.ms = Date.now() - t0;
  console.log(`  (${(rec.ms / 1000).toFixed(1)} s)`);
  if (VERBOSE || rec.error || rec.checks.some(c => !c.ok)) rec.logs = page.logs.filter(l => !l.startsWith('log.verbose')).slice(-60);
  await page.close();
}

// ── Scenario: the wallet, from private-key onboarding to auto-lock ──────────

// Keep the real wasm planner and signer in the loop. The test node answers
// only these methods, including intercepting the signed test transactions.
function sendNode(page) {
  const calls = [];
  const results = {
    eth_getBalance: '0x' + (10n ** 18n + 1n).toString(16),
    eth_gasPrice: '0x77359400', eth_maxPriorityFeePerGas: '0x3b9aca00',
    eth_call: '0x', eth_estimateGas: '0x5208', eth_getCode: '0x',
    eth_getTransactionCount: '0x77777777', eth_sendRawTransaction: '0x' + '11'.repeat(32),
    estimatesmartfee: { feerate: '0.00002000' }, sendrawtransaction: '22'.repeat(32),
    getBalance: { value: 1000000000 }, getMinimumBalanceForRentExemption: 890880,
    getAccountInfo: { value: null }, getLatestBlockhash: { value: { blockhash: b58(Buffer.alloc(32, 7)) } },
    simulateTransaction: { value: { err: null } }, sendTransaction: b58(Buffer.alloc(64, 9)),
  };
  page.stubs.push(req => {
    if (!req.url.startsWith('https://rpc.modchain.net/')) return;
    if (req.method === 'OPTIONS') return {};
    if (!req.postData) return;
    const { method, params, id } = JSON.parse(req.postData);
    calls.push({ method, params });
    let result = results[method];
    if (method === 'modchain_assets') {
      const txo = params[0].startsWith('bc1q') ? [{ txo: 'ab'.repeat(32) + ':0', amt: '0.01', height: 5 }] : [];
      result = { assets: [{ asset: 'NATIVE', txo }] };
    }
    const answer = result === undefined ? { error: { code: -32601, message: 'method unavailable' } } : { result };
    return { body: JSON.stringify({ jsonrpc: '2.0', id, ...answer }) };
  });
  return { calls, results };
}

async function fillMax(page) {
  await page.ev(`$('#sendMax').click(); return 1`);
  return page.until(`return !$('#sendMax').disabled && {
    amount: $('#sendAmount').value, note: $('#feeNote').textContent, error: $('#sendErr').textContent,
  }`, 'Max quote');
}

async function signMax(page, check, node, { amount, symbol, fee, total, method }) {
  const quote = await fillMax(page);
  if (quote.error) throw new Error(`${symbol} Max: ${quote.error}`);
  check(quote.amount === amount && quote.note.includes(fee + ' ' + symbol), `${symbol} Max fills the spendable amount and shows the fee`, quote);
  const start = node.calls.length;
  await page.ev(`$('#sendSubmit').click(); return 1`);
  const rows = await page.until(`if ($('#sendErr').textContent) return { error: $('#sendErr').textContent };
    if (!$('#confirmBroadcast') || $('#confirmBroadcast').disabled) return null;
    return Object.fromEntries($$('#modalBox .kv').map(r => [r.querySelector('.k').textContent, r.querySelector('.v').textContent]));`, 'Max review');
  if (rows.error) throw new Error(rows.error);
  check(rows.Amount === amount + ' ' + symbol && (rows['Maximum fee'] ?? rows['Network fee']) === fee + ' ' + symbol
    && (rows['Maximum total'] ?? rows.Total) === total + ' ' + symbol, `${symbol} review shows the exact amount, fee and total`, rows);
  await page.ev(`$('#confirmBroadcast').click(); return 1`);
  const reply = await page.until(`return $('#confirmErr')?.textContent || (!$('#modalScrim.open') && 'ok')`, 'test broadcast');
  if (reply !== 'ok') throw new Error(`${symbol} test broadcast: ${reply}`);
  const calls = node.calls.slice(start);
  const sent = calls.filter(c => c.method === method);
  check(sent.length === 1 && !calls.some(c => ['eth_estimateGas', 'eth_gasPrice', 'eth_maxPriorityFeePerGas',
    'estimatesmartfee', 'modchain_assets', 'simulateTransaction'].includes(c.method)),
    `${symbol} signs once without repricing the reviewed plan`, calls.map(c => c.method));
  return sent[0].params[0];
}

async function walletScenario(page, check, origin) {
  await page.goto(origin + '/');
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding screen');

  // Import → Private key.
  await page.ev(`$('[data-go="import"]').click(); return 1`);
  await page.ev(`$('#importMode button[data-mode="key"]').click(); return 1`);
  await page.until(`return shown($('#importKey'))`, 'private-key panel');

  // A keystore file, through the file input: password asked, then decrypted.
  const ksFile = join(TMP, 'keystore.json');
  writeFileSync(ksFile, KEYSTORE);
  await page.setFile('#importKeyFile', ksFile);
  await page.until(`return shown($('#importKeyPwRow')) && /password needed/.test($('#importKeyInfo').textContent)`, 'keystore detected');
  check(await page.ev(`return $('#importKey').disabled && /keystore\\.json/.test($('#importKeyFileNote').textContent)`), 'keystore file loaded, not shown');
  check(await page.ev(`return $('#importKeyInfo').textContent.toLowerCase().includes('${KEYSTORE_EVM.slice(2)}')`), 'keystore claimed address shown');
  await page.ev(`set($('#importKeyPassword'), 'wrong one'); $('#importKeyDecrypt').click(); return 1`);
  await page.until(`return /Wrong keystore password/.test($('#importKeyErr').textContent)`, 'wrong keystore password refused', 60000);
  await page.ev(`set($('#importKeyPassword'), ${JSON.stringify(KEYSTORE_PW)}); $('#importKeyDecrypt').click(); return 1`);
  const ksAddr = await page.until(`return $('#importKeyInfo .peek-row[data-chain="evm"] .peek-addr')?.textContent`, 'keystore decrypted', 60000);
  check(ksAddr.toLowerCase() === KEYSTORE_EVM, 'keystore decrypts to its address', ksAddr);
  await page.ev(`$('#importKeyClear').click(); return 1`);
  await page.until(`return !$('#importKey').disabled && $('#importKeyInfo').classList.contains('hidden')`, 'key cleared');

  // A Solana id.json dropped on the key box.
  const seed = Buffer.alloc(32, 0x22);
  const idJson = JSON.stringify([...seed, ...edPub(seed)]);
  await page.ev(`const dt = new DataTransfer(); dt.items.add(new File([${JSON.stringify(idJson)}], 'id.json', { type: 'application/json' }));
    $('#importKey').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true })); return 1`);
  const dropAddr = await page.until(`return $('#importKeyInfo .peek-row[data-chain="solana"] .peek-addr')?.textContent`, 'id.json detected');
  check(dropAddr === solAddr('22'.repeat(32)), 'dropped id.json reads as its Solana keypair', { shown: dropAddr, expected: solAddr('22'.repeat(32)) });
  await page.ev(`$('#importKeyClear').click(); return 1`);
  await page.until(`return !$('#importKey').disabled`, 'key cleared');

  // An ambiguous 64-hex key: both readings offered; pick EVM.
  await page.ev(`set($('#importKey'), '${HEX_KEY}'); return 1`);
  await page.until(`return shown($('#importKeyCurveRow'))`, 'curve chooser');
  await page.ev(`$('#importKeyCurve button[data-curve="ed25519"]').click(); return 1`);
  const edShown = await page.until(`return $('#importKeyInfo .peek-row[data-chain="solana"] .peek-addr')?.textContent`, 'ed25519 reading');
  check(!!edShown, 'ambiguous key: ed25519 reading shows a Solana address', edShown);
  await page.ev(`$('#importKeyCurve button[data-curve="secp256k1"]').click(); return 1`);
  const evmShown = await page.until(`return $('#importKeyInfo .peek-row[data-chain="evm"] .peek-addr')?.textContent`, 'secp256k1 reading');
  check(evmShown === HEX_KEY_EVM, 'ambiguous key: EVM reading shows the expected address', evmShown);
  check(await page.ev(`return /check this is your address/.test($('#importKeyInfo').textContent)`), 'ambiguity flagged to the user');
  await page.ev(`$('#importContinue').click(); return 1`);
  await page.until(`return shown($('[data-step="password"]'))`, 'password step');
  check(await page.ev(`return /private key/.test($('#pwStepWhat').textContent)`), 'password step says it encrypts a private key');
  await page.ev(`set($('#pwNew'), ${JSON.stringify(VAULT_PW)}); set($('#pwConfirm'), ${JSON.stringify(VAULT_PW)}); $('#finishSetup').click(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'dashboard after setup', 60000);
  const dashAddr = await page.ev(`return $('#assetList [data-chain="evm"] .addr').textContent`);
  check(dashAddr === HEX_KEY_EVM, 'dashboard shows the inspected EVM address', dashAddr);
  check(await page.ev(`return /EVM key/.test($('#assetList [data-chain="solana"]').textContent)`), 'Solana card says the wallet holds an EVM key');
  const stored = await page.ev(`return { kind: localStorage.getItem('libwallet.vault.kind.v1'), magic: atob(localStorage.getItem('libwallet.vault.v1')).slice(0, 3), backup: localStorage.getItem('libwallet.vault.v1.backup') }`);
  check(stored.kind === 'privkey' && stored.magic === 'LW2' && stored.backup == null, 'vault stored as an Argon2id (LW2) key vault', stored);
  check(await page.ev(`return /private key/i.test($('#revealPhrase').textContent)`), 'reveal button names the private key', await page.ev(`return $('#revealPhrase').textContent.trim()`));

  // Reload: password asked (no passphrase field for a key vault).
  await page.reload();
  await page.until(`return $('#screen-unlock.active')`, 'unlock screen after reload');
  check(await page.ev(`return $('#passphraseUnlockRow').classList.contains('hidden')`), 'key vault: no passphrase field on unlock');

  // Wrong-password delay: three wrong passwords, then a doubling wait during
  // which nothing is tried (not even the right password).
  const unlockWith = pw => page.ev(`set($('#pwUnlock'), ${JSON.stringify(pw)}); $('#unlockForm').requestSubmit(); return $('#unlockErr').textContent`);
  const errs = [];
  for (let i = 0; i < 3; i++) errs.push(await unlockWith('not the password ' + i));
  check(errs.slice(0, 2).every(e => e === 'Wrong password. Try again.') && /^Wrong password\. Too many wrong passwords: try again in 1 s/.test(errs[2]),
    'two wrong passwords free, the third starts a 1 s wait', errs);
  const throttled = await unlockWith(VAULT_PW);
  check(/^Too many wrong passwords/.test(throttled) && await page.ev(`return !!$('#screen-unlock.active')`), 'right password refused during the wait', throttled);
  await sleep(1200);
  const fourth = await unlockWith('not the password 3');
  check(/try again in 2 s/.test(fourth), 'next wrong password doubles the wait', fourth);
  await sleep(2200);
  await unlockWith(VAULT_PW);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')?.textContent === '${HEX_KEY_EVM}'`, 'dashboard after unlock', 60000);
  check(true, 'right password after the delay unlocks; same EVM address');

  // ── Send confirm: Recipient:check ──
  const node = sendNode(page);
  const own = HEX_KEY_EVM.toLowerCase();
  const body = own.slice(2);
  const bump = c => ((parseInt(c, 16) + 1) % 16).toString(16);
  const lookalike = '0x' + body.slice(0, 6) + [...body.slice(6, 34)].map(bump).join('') + body.slice(34);
  const openConfirm = async to => {
    await page.ev(`$('.tabs button[data-tab="send"]').click(); set($('#sendChain'), 'evm'); set($('#sendTo'), '${to}'); set($('#sendAmount'), '0.001'); $('#sendSubmit').click(); return 1`);
    await page.until(`if ($('#sendErr').textContent) throw new Error($('#sendErr').textContent); return $('#modalScrim.open') && $('#confirmBroadcast')`, 'confirm sheet');
    await page.until(`return $('#confirmRecipient').textContent.trim() || !$('#confirmBroadcast').disabled`, 'recipient check');
  };
  const closeConfirm = () => page.ev(`$('#modalBox [data-close]').click(); return 1`);

  await openConfirm(lookalike);
  const la = await page.ev(`return { text: $('#confirmRecipient').textContent, disabled: $('#confirmBroadcast').disabled, ack: !!$('#confirmLookalikeOk'),
    to: [...$$('#modalBox .kv')].find(r => r.querySelector('.k').textContent === 'To')?.querySelector('.v').textContent }`);
  check(/Possible address poisoning/.test(la.text) && /one of your own accounts/.test(la.text), 'lookalike of an own account: warning shown', la.text);
  check(la.text.includes(lookalike) && la.text.toLowerCase().includes(own), 'lookalike warning shows both addresses in full');
  check(la.to === lookalike, 'confirm sheet shows the full recipient', la.to);
  check(la.disabled && la.ack, 'Sign disabled until the lookalike is acknowledged');
  await page.ev(`$('#confirmLookalikeOk').click(); return 1`);
  check(await page.ev(`return !$('#confirmBroadcast').disabled`), 'acknowledging enables Sign');
  await page.ev(`$('#confirmLookalikeOk').click(); return 1`);
  check(await page.ev(`return $('#confirmBroadcast').disabled`), 'un-ticking disables Sign again');
  // On a phone, the warning and the full address fit the sheet's width.
  await page.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 800, deviceScaleFactor: 1, mobile: true });
  await sleep(300);
  const overflow = await page.ev(`const W = document.documentElement.clientWidth;
    return [...$$('#modalBox *')].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > W + 0.5)
      .slice(0, 5).map(e => e.tagName + '.' + e.className + ' ' + Math.round(e.getBoundingClientRect().right));`);
  check(overflow.length === 0, 'confirm sheet fits a 375 px screen', overflow);
  await page.send('Emulation.clearDeviceMetricsOverride');
  await closeConfirm();

  // Denylist one address through the Backend tab's raw request, on the same session.
  const bad = '0x' + 'de'.repeat(20);
  await page.ev(`$('.tabs button[data-tab="backend"]').click();
    set($('#bkRawReq'), JSON.stringify({ path: 'Recipient:setDenylist', verb: 'POST', params: { Addresses: [{ Address: '${bad}', Label: 'e2e scam' }] } }));
    $('#bkRawRun').click(); return 1`);
  await page.until(`return /"count": 1/.test($('#bkRawOut').textContent)`, 'denylist set');
  await openConfirm(bad);
  await sleep(300);
  const dl = await page.ev(`return { text: $('#confirmRecipient').textContent, disabled: $('#confirmBroadcast').disabled }`);
  check(/Known malicious address/.test(dl.text) && /e2e scam/.test(dl.text), 'denylisted recipient: blocked message with its label', dl.text);
  check(dl.disabled, 'denylisted recipient: Sign stays disabled');
  await closeConfirm();

  const fresh = '0x' + '5a'.repeat(20);
  await openConfirm(fresh);
  const ft = await page.ev(`return { text: $('#confirmRecipient').textContent, disabled: $('#confirmBroadcast').disabled }`);
  check(/First-time recipient/.test(ft.text) && !ft.disabled, 'first-time recipient: notice, Sign enabled', ft);
  check(await page.ev(`return /No checksum/.test($('#modalBox').textContent)`), 'all-lowercase address: no-checksum warning');
  await closeConfirm();

  await fillMax(page);
  await page.ev(`set($('#sendTo'), '${own}'); return 1`);
  check(await page.ev(`return !$('#sendAmount').value && !$('#feeNote').textContent.includes(' ETH')`), 'changing recipient clears the Max quote');
  const balance = node.results.eth_getBalance;
  node.results.eth_getBalance = '0x1';
  const insufficient = await fillMax(page);
  check(!insufficient.amount && /fee/i.test(insufficient.error), 'Max refuses a balance below the fee', insufficient);
  node.results.eth_getBalance = balance;
  await page.ev(`set($('#sendTo'), '${fresh}'); return 1`);
  const eth = await signMax(page, check, node, {
    amount: '0.999958000000000001', symbol: 'ETH', fee: '0.000042', total: '1.000000000000000001', method: 'eth_sendRawTransaction',
  });
  const [chainId, , tip, cap, gas, to, value] = rlp(Buffer.from(eth.slice(4), 'hex')).v;
  check(eth.startsWith('0x02') && chainId[0] === 1 && '0x' + to.toString('hex') === fresh
    && tip.readUInt32BE() === 1000000000 && cap.readUInt32BE() === 2000000000 && gas.readUInt16BE() === 21000
    && value.readBigUInt64BE() === 999958000000000001n, 'Ethereum signs the reviewed wei amount, gas and fee caps');

  // Bitcoin: a malformed address never reaches an enabled Sign button.
  await page.ev(`$('.tabs button[data-tab="send"]').click(); set($('#sendChain'), 'bitcoin'); set($('#sendTo'), 'bc1q-not-an-address'); set($('#sendAmount'), '0.0001'); $('#sendErr').textContent = ''; $('#sendSubmit').click(); return 1`);
  const btcBad = await page.until(`if ($('#sendErr').textContent) return { err: $('#sendErr').textContent };
    const b = $('#confirmBroadcast'); if (!b) return null; await new Promise(r => setTimeout(r, 400));
    return { sheet: true, disabled: $('#confirmBroadcast').disabled, text: $('#confirmRecipient').textContent.trim() }`, 'bitcoin malformed address');
  check(btcBad.err || btcBad.disabled, 'bitcoin: malformed address refused before signing', btcBad);
  if (btcBad.sheet) await closeConfirm();
  // …while real ones (P2WPKH, P2TR, P2PKH) do.
  for (const a of ['bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297', '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2']) {
    await page.ev(`set($('#sendTo'), '${a}'); $('#sendErr').textContent = ''; $('#sendSubmit').click(); return 1`);
    const r = await page.until(`if ($('#sendErr').textContent) return { err: $('#sendErr').textContent };
      const b = $('#confirmBroadcast'); return b && ($('#confirmRecipient').textContent.trim() || !b.disabled) ? { disabled: b.disabled } : null`, 'bitcoin confirm');
    check(!r.err && !r.disabled, `bitcoin: ${a.slice(0, 6)}… reaches an enabled Sign`, r);
    if (!r.err) await closeConfirm();
  }
  await page.ev(`set($('#sendTo'), 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'); return 1`);
  const btc = Buffer.from(await signMax(page, check, node, {
    amount: '0.0099978', symbol: 'BTC', fee: '0.0000022', total: '0.01', method: 'sendrawtransaction',
  }), 'hex');
  // One SegWit input with empty scriptSig, followed by the single output.
  check(btc[6] === 1 && btc.subarray(7, 39).equals(Buffer.alloc(32, 0xab)) && btc[48] === 1
    && btc.readBigUInt64LE(49) === 999780n, 'Bitcoin signs the reviewed coin and output, leaving the 220 sat fee');
  await page.ev(`set($('#sendChain'), 'evm'); return 1`);

  // ── Reveal: blurred until held or shown ──
  await page.ev(`$('.tabs button[data-tab="accounts"]').click(); $('#revealPhrase').click(); return 1`);
  await page.until(`return $('#revealPw')`, 'reveal password prompt');
  await page.ev(`set($('#revealPw'), ${JSON.stringify(VAULT_PW)}); $('#revealGo').click(); return 1`);
  await page.until(`return $('#revealSecret')`, 'revealed key', 60000);
  const filter = () => page.ev(`return getComputedStyle($('#revealSecret .secret-body')).filter`);
  await sleep(300);
  check(/blur/.test(await filter()), 'revealed key starts blurred', await filter());
  check(await page.ev(`return $('#revealSecret').textContent.includes('0x${HEX_KEY}')`), 'revealed key is the imported key');
  const box = await page.ev(`const r = $('#revealSecret').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }`);
  await page.mouse('mouseMoved', box.x, box.y);
  await page.mouse('mousePressed', box.x, box.y);
  await sleep(300);
  check(await filter() === 'none', 'held: unblurred', await filter());
  await page.mouse('mouseReleased', box.x, box.y);
  await sleep(300);
  check(/blur/.test(await filter()), 'released: blurred again', await filter());
  await page.ev(`$('#revealToggle').click(); return 1`);
  await sleep(300);
  check(await filter() === 'none' && await page.ev(`return $('#revealToggle').textContent === 'Hide'`), 'Show: unblurred until Hide');

  // ── Clipboard: copied key cleared on lock ──
  await page.ev(`$('#revealCopy').click(); return 1`);
  await page.until(`return (await navigator.clipboard.readText()) === '0x${HEX_KEY}'`, 'key on the clipboard', 5000).then(
    () => check(true, 'copy puts the key on the clipboard'),
    e => check(false, 'copy puts the key on the clipboard', e.message));
  check(page.dialogs.some(d => /clears the clipboard after 60 seconds/.test(d.message)), 'copy warns first (confirm dialog)', page.dialogs.map(d => d.message));
  await page.ev(`$('#btnLock').click(); return 1`);
  await page.until(`return $('#screen-unlock.active')`, 'locked');
  check(await page.ev(`return !$('#modalScrim').classList.contains('open') && !$('#revealSecret')`), 'lock closes the revealed key');
  await page.until(`return (await navigator.clipboard.readText()) === ''`, 'clipboard cleared', 5000).then(
    () => check(true, 'lock clears the copied key from the clipboard'),
    e => check(false, 'lock clears the copied key from the clipboard', e.message));

  // A secret copied, then something else copied: locking leaves the latter.
  await unlockWith(VAULT_PW);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'unlocked again', 60000);
  await page.ev(`$('#revealPhrase').click(); return 1`);
  await page.until(`return $('#revealPw')`, 'reveal password prompt');
  await page.ev(`set($('#revealPw'), ${JSON.stringify(VAULT_PW)}); $('#revealGo').click(); return 1`);
  await page.until(`return $('#revealCopy')`, 'revealed key', 60000);
  await page.ev(`$('#revealCopy').click(); return 1`);
  await page.until(`return (await navigator.clipboard.readText()) === '0x${HEX_KEY}'`, 'key on the clipboard', 5000);
  await page.ev(`await navigator.clipboard.writeText('something else'); $('#btnLock').click(); return 1`);
  await page.until(`return $('#screen-unlock.active')`, 'locked');
  await sleep(500);
  check(await page.ev(`return (await navigator.clipboard.readText()) === 'something else'`), 'lock leaves a clipboard the user has changed since');

  // ── Auto-lock: 1 minute, then the clock jumps ──
  await unlockWith(VAULT_PW);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'unlocked again', 60000);
  await page.ev(`$('.tabs button[data-tab="settings"]').click(); set($('#autoLockMin'), '1'); return 1`);
  check(await page.ev(`return JSON.parse(localStorage.getItem('libwallet.settings.v1')).autoLockMinutes === 1`), 'auto-lock setting saved');
  // Activity now, then 30 s more on the clock: one 15 s check passes, unlocked.
  await page.mouse('mouseMoved', 5, 5);
  await page.ev(`window.__e2eSkew = 30 * 1000; return 1`);
  await sleep(16000);
  check(await page.ev(`return !!$('#screen-dashboard.active')`), 'not locked before the minute');
  // Then past the minute: the next check locks.
  await page.ev(`window.__e2eSkew = 75 * 1000; return 1`);
  await page.until(`return $('#screen-unlock.active')`, 'auto-locked', 20000);
  check(true, 'locked once a minute passed without activity');
  check(await page.ev(`return [...$$('#toasts .toast')].some(t => /Locked after 1 minute without activity/.test(t.textContent))`), 'auto-lock toast');

  // A tab hidden for longer than the limit locks the moment it is shown again
  // (document.hidden emulated in the page: headless tabs stay visible).
  await page.ev(`window.__e2eSkew = 0; return 1`);
  await unlockWith(VAULT_PW);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'unlocked again', 60000);
  await page.mouse('mouseMoved', 6, 6);
  const shownAgain = await page.ev(`
    let hidden = true;
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
    document.dispatchEvent(new Event('visibilitychange'));
    window.__e2eSkew = 70 * 1000;
    hidden = false;
    document.dispatchEvent(new Event('visibilitychange'));
    const locked = !!$('#screen-unlock.active');
    delete document.hidden;
    return locked;`);
  check(shownAgain, 'tab hidden past the limit: locked as soon as it is shown');
  await page.ev(`window.__e2eSkew = 0; return 1`);
}

// ── Scenario: old PBKDF2 vault upgraded on unlock ───────────────────────────

async function migrateScenario(page, check, origin) {
  await page.goto(origin + '/');
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding screen');
  await page.ev(`localStorage.setItem('libwallet.vault.v1', ${JSON.stringify(LEGACY)}); return 1`);
  await page.reload();
  await page.until(`return $('#screen-unlock.active')`, 'unlock screen');
  check(await page.ev(`return !$('#passphraseUnlockRow').classList.contains('hidden')`), 'phrase vault: passphrase field offered');
  // Passphrase typed first, then the password with pauses: the preview must
  // not try each prefix of the password (each would count as a wrong one).
  await page.ev(`set($('#passphraseUnlock'), 'some passphrase'); return 1`);
  for (let i = 1; i <= 4; i++) {
    await page.ev(`const e = $('#pwUnlock'); e.value = ${JSON.stringify(LEGACY_PW)}.slice(0, ${i * 3}); e.dispatchEvent(new Event('input', { bubbles: true })); return 1`);
    await sleep(700);
  }
  await page.ev(`set($('#passphraseUnlock'), ''); return 1`);
  const unlock = () => page.ev(`set($('#pwUnlock'), ${JSON.stringify(LEGACY_PW)}); $('#unlockForm').requestSubmit(); return 1`);
  await unlock();
  const lockedOut = await page.ev(`return $('#unlockErr').textContent`);
  check(!lockedOut, 'typing the password slowly after a passphrase does not count wrong passwords', lockedOut);
  if (lockedOut) { await sleep(5000); await unlock(); }
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'dashboard', 60000);
  check(await page.ev(`return $('#assetList [data-chain="evm"] .addr').textContent`) === LEGACY_EVM, 'old vault opens to its wallet');
  const after = await page.ev(`const v = localStorage.getItem('libwallet.vault.v1'); return { magic: atob(v).slice(0, 3), v, backup: localStorage.getItem('libwallet.vault.v1.backup') }`);
  check(after.magic === 'LW2', 'vault re-sealed as Argon2id (LW2)', after.magic);
  check(after.backup === LEGACY, 'old blob kept as backup until the next unlock');
  await page.ev(`$('#btnLock').click(); return 1`);
  await page.until(`return $('#screen-unlock.active')`, 'locked');
  await unlock();
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'dashboard again', 60000);
  const second = await page.ev(`return { v: localStorage.getItem('libwallet.vault.v1'), backup: localStorage.getItem('libwallet.vault.v1.backup') }`);
  check(second.v === after.v && second.backup == null, 'next unlock opens the new vault and drops the backup', second.backup ? 'backup still there' : 'vault changed');
  check(await page.ev(`return $('#assetList [data-chain="evm"] .addr').textContent`) === LEGACY_EVM, 'upgraded vault opens to the same wallet');
}

// ── Scenario: a new phrase wallet with a passphrase ─────────────────────────

async function createScenario(page, check, origin) {
  await page.goto(origin + '/');
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding screen');
  await page.ev(`$('[data-go="create"]').click(); return 1`);
  await page.until(`return $$('#seedGrid .seed-word').length === 12`, 'twelve words');
  check(await page.ev(`return !$('#sealCover').classList.contains('lifted') && $('#createContinue').disabled`), 'words sealed, Continue disabled');
  await page.ev(`$('#sealCover').click(); $('#savedConfirm').click(); return 1`);
  check(await page.ev(`return $('#sealCover').classList.contains('lifted') && !$('#createContinue').disabled`), 'cover lifted, Continue enabled once saved');
  const words = await page.ev(`return $$('#seedGrid .seed-word .w').map(w => w.textContent).join(' ')`);
  await page.ev(`set($('#createPassphrase'), 'e2e passphrase'); set($('#createPassphraseConfirm'), 'e2e typo'); $('#createContinue').click(); return 1`);
  check(await page.ev(`return /do not match/.test($('#createErr').textContent)`), 'passphrase typed twice must match');
  await page.ev(`set($('#createPassphraseConfirm'), 'e2e passphrase'); $('#createContinue').click(); return 1`);
  await page.until(`return shown($('[data-step="password"]'))`, 'password step');
  await page.ev(`set($('#pwNew'), 'password'); set($('#pwConfirm'), 'password'); $('#finishSetup').click(); return 1`);
  await page.until(`return $('#pwErr').textContent`, 'weak password refused');
  check(true, 'a common password is refused', await page.ev(`return $('#pwErr').textContent`));
  await page.ev(`set($('#pwNew'), ${JSON.stringify(VAULT_PW)}); set($('#pwConfirm'), ${JSON.stringify(VAULT_PW)}); $('#finishSetup').click(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="solana"] .addr')`, 'dashboard', 60000);
  const addrs = await page.ev(`return ['evm', 'bitcoin', 'solana'].map(c => $('#assetList [data-chain="' + c + '"] .addr').textContent)`);
  check(addrs.every(Boolean), 'three accounts', addrs);
  check(await page.ev(`return localStorage.getItem('libwallet.vault.kind.v1') === 'mnemonic'`), 'phrase vault marker');

  await page.reload();
  await page.until(`return $('#screen-unlock.active')`, 'unlock screen');
  check(await page.ev(`return !$('#passphraseUnlockRow').classList.contains('hidden')`), 'phrase vault: passphrase field shown');
  await page.ev(`set($('#pwUnlock'), ${JSON.stringify(VAULT_PW)}); set($('#passphraseUnlock'), 'e2e passphrase'); return 1`);
  const peeked = await page.until(`return $('#unlockPeek .peek-row[data-chain="evm"] .peek-addr')?.title`, 'passphrase preview', 60000);
  check(peeked === addrs[0], 'passphrase preview shows the wallet\'s EVM address', peeked);

  // The preview keeps the unwrapped vault only briefly. With the vault blob
  // set aside, a preview can only come from that memo: 'addr' means it was
  // still held, 'pending' that it was dropped.
  const vaultBlob = await page.ev(`return localStorage.getItem('libwallet.vault.v1')`);
  let n = 0;
  const peekNow = async () => {
    await page.ev(`$('#unlockPeek').innerHTML = ''; set($('#passphraseUnlock'), 'e2e memo probe ${++n}'); return 1`);
    return page.until(`const r = $('#unlockPeek'); return r.querySelector('.peek-row[data-chain="evm"] .peek-addr') ? 'addr' : /Enter your password/.test(r.textContent) ? 'pending' : null`, 'preview', 60000);
  };
  const hideBlob = () => page.ev(`localStorage.removeItem('libwallet.vault.v1'); return 1`);
  // Blob back, and the password re-entered (its edit drops the memo of the blobless try).
  const rearm = async () => {
    await page.ev(`localStorage.setItem('libwallet.vault.v1', ${JSON.stringify(vaultBlob)}); set($('#pwUnlock'), ${JSON.stringify(VAULT_PW)}); return 1`);
    return peekNow();
  };
  await hideBlob();
  check(await peekNow() === 'addr', 'unlock preview: the unwrapped vault is memoised while in use');
  await page.ev(`window.__e2eSkew = 61 * 1000; return 1`);
  check(await peekNow() === 'pending', 'unlock preview: dropped after a minute unused');
  await page.ev(`window.__e2eSkew = 0; return 1`);
  for (const [what, js] of [
    ['the window loses focus', `window.dispatchEvent(new Event('blur'));`],
    ['the page is hidden', `let hidden = true; Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
      document.dispatchEvent(new Event('visibilitychange')); hidden = false; delete document.hidden;`],
    ['the page is left (pagehide)', `window.dispatchEvent(new Event('pagehide'));`],
    ['the password is cleared and retyped', `const e = $('#pwUnlock'); e.value = ''; e.dispatchEvent(new Event('input', { bubbles: true }));
      e.value = ${JSON.stringify(VAULT_PW)}; e.dispatchEvent(new Event('input', { bubbles: true }));`],
  ]) {
    const armed = await rearm();
    await hideBlob();
    await page.ev(`${js} return 1`);
    const after = await peekNow();
    check(armed === 'addr' && after === 'pending', `unlock preview: dropped when ${what}`, { armed, after });
  }
  await page.ev(`localStorage.setItem('libwallet.vault.v1', ${JSON.stringify(vaultBlob)}); set($('#pwUnlock'), ${JSON.stringify(VAULT_PW)}); set($('#passphraseUnlock'), 'e2e passphrase'); return 1`);
  await page.ev(`$('#unlockForm').requestSubmit(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="solana"] .addr')`, 'dashboard after unlock', 60000);
  const again = await page.ev(`return ['evm', 'bitcoin', 'solana'].map(c => $('#assetList [data-chain="' + c + '"] .addr').textContent)`);
  check(JSON.stringify(again) === JSON.stringify(addrs), 'same passphrase: same addresses after reload', again);

  await page.ev(`$('#revealPhrase').click(); return 1`);
  await page.until(`return $('#revealPw')`, 'reveal prompt');
  await page.ev(`set($('#revealPw'), ${JSON.stringify(VAULT_PW)}); $('#revealGo').click(); return 1`);
  await page.until(`return $('#revealSecret')`, 'revealed phrase', 60000);
  const revealed = await page.ev(`return { words: $$('#revealSecret .seed-word .w').map(w => w.textContent).join(' '), pp: /BIP-39 passphrase/.test($('#modalBox').textContent) }`);
  check(revealed.words === words, 'revealed words are the ones shown at creation');
  check(revealed.pp, 'reveal warns the passphrase is needed too');
  await page.ev(`$('#btnLock').click(); return 1`);
  await page.until(`return $('#screen-unlock.active')`, 'locked');
  await page.ev(`set($('#pwUnlock'), ${JSON.stringify(VAULT_PW)}); set($('#passphraseUnlock'), ''); $('#unlockForm').requestSubmit(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="evm"] .addr')`, 'dashboard without passphrase', 60000);
  check(await page.ev(`return $('#assetList [data-chain="evm"] .addr').textContent`) !== addrs[0], 'no passphrase: a different wallet');
}

// ── Scenario: a Solana (Ed25519) private key wallet ─────────────────────────

async function solkeyScenario(page, check, origin) {
  const seedHex = '5c'.repeat(32);
  const want = solAddr(seedHex);
  await page.goto(origin + '/');
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding screen');
  await page.ev(`$('[data-go="import"]').click(); $('#importMode button[data-mode="key"]').click(); return 1`);
  await page.ev(`set($('#importKey'), '${seedHex}'); return 1`);
  await page.until(`return shown($('#importKeyCurveRow'))`, 'curve chooser');
  await page.ev(`$('#importKeyCurve button[data-curve="ed25519"]').click(); return 1`);
  const shownAddr = await page.until(`return $('#importKeyInfo .peek-row[data-chain="solana"] .peek-addr')?.textContent`, 'Solana reading');
  check(shownAddr === want, 'ed25519 seed reading shows its Solana address', { shownAddr, want });
  await page.ev(`$('#importContinue').click(); return 1`);
  await page.until(`return shown($('[data-step="password"]'))`, 'password step');
  await page.ev(`set($('#pwNew'), ${JSON.stringify(VAULT_PW)}); set($('#pwConfirm'), ${JSON.stringify(VAULT_PW)}); $('#finishSetup').click(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('#assetList [data-chain="solana"] .addr')`, 'dashboard', 60000);
  check(await page.ev(`return $('#assetList [data-chain="solana"] .addr').textContent`) === want, 'dashboard shows the Solana address');
  check(await page.ev(`return /Solana key/.test($('#assetList [data-chain="evm"]').textContent)`), 'EVM card says the wallet holds a Solana key');
  await page.ev(`$('.tabs button[data-tab="send"]').click(); return 1`);
  const send = await page.ev(`return { value: $('#sendChain').value, disabled: [...$('#sendChain').options].filter(o => o.disabled).map(o => o.value), from: $('#sendFromAddr').title }`);
  check(send.value === 'solana' && send.disabled.join() === 'evm,bitcoin' && send.from === want, 'Send offers Solana only, from the key', send);
  const node = sendNode(page);
  await page.ev(`set($('#sendTo'), '${solAddr('6d'.repeat(32))}'); set($('#sendAmount'), '0.001'); $('#sendSubmit').click(); return 1`);
  await page.until(`return $('#modalScrim.open') && $('#confirmBroadcast') && ($('#confirmRecipient').textContent.trim() || !$('#confirmBroadcast').disabled)`, 'confirm sheet');
  check(await page.ev(`return /First-time recipient/.test($('#confirmRecipient').textContent) && !$('#confirmBroadcast').disabled`), 'Solana send reaches the confirm sheet');
  await page.ev(`$('#modalBox [data-close]').click(); return 1`);
  const sol = await signMax(page, check, node, {
    amount: '0.99821324', symbol: 'SOL', fee: '0.000005', total: '0.99821824', method: 'sendTransaction',
  });
  // The native transfer's final eight bytes are the lamport amount.
  const wire = [...sol].reduce((n, c) => n * 58n + BigInt(B58.indexOf(c)), 0n);
  check(Buffer.from(wire.toString(16).slice(-16), 'hex').readBigUInt64LE() === 998213240n,
    'Solana signs the reviewed lamports after fee and both rent reserves');
  await page.ev(`$('.tabs button[data-tab="accounts"]').click(); $('#revealPhrase').click(); return 1`);
  await page.until(`return $('#revealPw')`, 'reveal prompt');
  await page.ev(`set($('#revealPw'), ${JSON.stringify(VAULT_PW)}); $('#revealGo').click(); return 1`);
  await page.until(`return $('#revealSecret')`, 'revealed key', 60000);
  const keypair = b58(Buffer.concat([Buffer.from(seedHex, 'hex'), edPub(Buffer.from(seedHex, 'hex'))]));
  const rv = await page.ev(`return $('#revealSecret').textContent`);
  check(rv.includes(keypair) && /Solana keypair, base58/.test(rv), 'reveal gives the base58 keypair Phantom imports');
  await page.ev(`$('#modalBox [data-close]').click(); return 1`);

  // Receive: the address and its QR code.
  await page.ev(`$('#assetList [data-receive="solana"]').click(); return 1`);
  await page.until(`return $('#modalScrim.open') && $('#modalBox').textContent.includes('${want}')`, 'receive sheet');
  await sleep(300);
  check(await page.ev(`const c = $('#rcCanvas'); return !!c && c.width > 0`), 'receive sheet draws a QR code');
  await page.ev(`$('#modalBox [data-close]').click(); return 1`);

  // Remove: names what is needed to restore, clears the vault.
  await page.ev(`$('#removeWallet').click(); return 1`);
  await page.until(`return $('#confirmRemoveGo')`, 'remove confirmation');
  const removeText = await page.ev(`return $('#modalBox').textContent`);
  check(/your private key/.test(removeText), 'remove confirmation names the private key (not a phrase)', removeText.replace(/\s+/g, ' ').trim());
  await page.ev(`$('#confirmRemoveGo').click(); return 1`);
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding after remove');
  check(await page.ev(`return ['libwallet.vault.v1', 'libwallet.vault.kind.v1', 'libwallet.vault.v1.backup'].every(k => localStorage.getItem(k) == null)`), 'remove clears the vault');
}

// ── Scenario: every other screen opens cleanly ──────────────────────────────

async function tourScenario(page, check, origin) {
  await page.goto(origin + '/');
  await page.until(`return $('#screen-onboarding.active')`, 'onboarding screen');
  await page.ev(`$('[data-go="hardware"]').click(); return 1`);
  await page.until(`return shown($('[data-step="hardware"]'))`, 'hardware step');
  for (const hw of ['ledger', 'keystone', 'catcard']) {
    await page.ev(`$('[data-step="hardware"] [data-hw="${hw}"]').click(); return 1`);
    await page.until(`return $('#screen-dashboard.active') && $('.tabpane.on[data-pane="ledger"]')`, `${hw} area`);
    await sleep(400);
    check(await page.ev(`return shown($('#lgBackToSetup')) && !shown($('.tabs button[data-tab="send"]'))`), `${hw}: console mode, way back shown`);
    await page.ev(`$('#lgBackToSetup').click(); return 1`);
    await page.until(`return $('#screen-onboarding.active')`, 'back to setup');
  }
  await page.ev(`$('[data-back="choose"]') ? $$('[data-back]').find(shown)?.click() : 0; return 1`);
  await page.until(`return shown($('#openBackendConsole'))`, 'choose step');
  await page.ev(`$('#openBackendConsole').click(); return 1`);
  await page.until(`return $('#screen-dashboard.active') && $('.tabpane.on[data-pane="backend"]')`, 'backend console');
  await sleep(500);
  check(await page.ev(`return shown($('#bkBackToSetup'))`), 'backend console opens');
  await page.ev(`$('#bkBackToSetup').click(); return 1`);
  await page.until(`return $('#screen-onboarding.active')`, 'back to setup');

  // Framed: refuses to run.
  await page.goto(origin + '/tools/e2e/README.md');
  await page.ev(`const f = document.createElement('iframe'); f.src = '/'; f.id = 'framed'; document.body.append(f); return 1`);
  const framed = await page.until(`const d = $('#framed').contentDocument; return d && d.readyState === 'complete' && d.body && d.body.textContent.trim()`, 'framed wallet');
  check(/cannot run inside a frame/.test(framed) && await page.ev(`return !$('#framed').contentDocument.querySelector('#screen-onboarding')`), 'framed: refuses to run', framed.slice(0, 120));
}

// ── Scenario: KeyTool, offline signing ──────────────────────────────────────

// Document load can finish before the dynamic import and KeyTool:open.
async function ktReady(page) {
  const result = await page.until(`return $('#fatal').textContent || shown($('#pkSubmit'))`, 'key tool ready');
  if (result !== true) throw new Error(result);
}

// Import a 64-hex private key on the Keys tab, picking the reading `reading`
// (a RegExp source matched against the candidate's heading).
async function ktImportKey(page, hex, reading) {
  await page.ev(`$('#tab-keys').click(); $('#addMode button[data-mode="privateKey"]').click(); return 1`);
  await page.ev(`$('#pkError').textContent = ''; $('#addStatus').textContent = ''; set($('#pkKey'), '${hex}'); $('#pkSubmit').click(); return 1`);
  await page.until(`return shown($('#pkCandidates')) || /Added|already/.test($('#addStatus').textContent) || $('#pkError').textContent`, 'import reply');
  const err = await page.ev(`return $('#pkError').textContent`);
  if (err) throw new Error(`import ${hex.slice(0, 4)}…: ${err}`);
  if (await page.ev(`return shown($('#pkCandidates'))`)) {
    const picked = await page.ev(`const c = [...$$('.kt-cand')].find(c => ${reading}.test(c.querySelector('.kt-cand-head span').textContent));
      if (!c) return [...$$('.kt-cand-head span')].map(s => s.textContent).join(' | ');
      btn(c, 'Import this one').click(); return true`);
    if (picked !== true) throw new Error(`no ${reading} reading: ${picked}`);
  }
  await page.until(`return /Added|already/.test($('#addStatus').textContent)`, 'key added');
}

// Add a watch-only entry (an address or a public key) on the Keys tab.
async function ktWatch(page, key) {
  await page.ev(`$('#tab-keys').click(); $('#addMode button[data-mode="watch"]').click(); $('#wError').textContent = ''; $('#addStatus').textContent = '';
    set($('#wKey'), ${JSON.stringify(key)}); $('#wSubmit').click(); return 1`);
  await page.until(`return /Added|already/.test($('#addStatus').textContent) || $('#wError').textContent`, 'watch-only reply');
  const err = await page.ev(`return $('#wError').textContent`);
  if (err) throw new Error(`watch ${key}: ${err}`);
}

// The libwallet wasm in Node, for what an "other signer" computes outside the
// page: a KeyTool session of its own (keys imported there never reach the page).
let nodeKeyTool = null;
async function otherSigner() {
  if (nodeKeyTool) return nodeKeyTool;
  const wasm = await import(pathToFileURL(join(WEB, 'pkg', 'libwallet.js')).href);
  await wasm.default({ module_or_path: readFileSync(join(WEB, 'pkg', 'libwallet_bg.wasm')) });
  const handle = wasm.libwallet_init();
  const call = async (action, params) => {
    const reply = JSON.parse(await wasm.libwallet_request(handle, JSON.stringify({ path: `KeyTool:${action}`, verb: 'POST', params })));
    if (reply.result === 'error') throw new Error(`${action}: ${reply.error}`);
    return reply.data;
  };
  const { Session } = await call('open', {});
  nodeKeyTool = (action, params = {}) => call(action, { Session, ...params });
  return nodeKeyTool;
}

// The items of an RLP list (Buffers, or arrays for nested lists).
function rlp(b, i = 0) {
  const p = b[i];
  const len = (at, n) => Number(BigInt('0x' + (b.subarray(at, at + n).toString('hex') || '0')));
  if (p < 0x80) return { v: b.subarray(i, i + 1), end: i + 1 };
  if (p < 0xb8) return { v: b.subarray(i + 1, i + 1 + p - 0x80), end: i + 1 + p - 0x80 };
  if (p < 0xc0) { const n = p - 0xb7, l = len(i + 1, n); return { v: b.subarray(i + 1 + n, i + 1 + n + l), end: i + 1 + n + l }; }
  const [start, l] = p < 0xf8 ? [i + 1, p - 0xc0] : [i + 1 + (p - 0xf7), len(i + 1, p - 0xf7)];
  const items = [];
  for (let j = start; j < start + l;) { const r = rlp(b, j); items.push(r.v); j = r.end; }
  return { v: items, end: start + l };
}
// "r, s, yParity" of a signed typed (EIP-2718) transaction.
function typedTxSignature(raw) {
  const items = rlp(Buffer.from(raw.slice(4), 'hex')).v;
  const [y, r, sig] = items.slice(-3);
  const word = x => '0x' + x.toString('hex').padStart(64, '0');
  return `${word(r)}, ${word(sig)}, ${y.length ? y[0] : 0}`;
}
// An Ed25519 signature of `message` by a 32-byte seed, with Node's own crypto.
function edSign(seedHex, message) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]);
  return b58(sign(null, message, createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })));
}

async function keytoolScenario(page, check, origin) {
  await page.goto(origin + '/keytool/');
  await ktReady(page);
  // Three keys: one secp256k1, two Ed25519 seeds (sender and fee payer).
  for (const [hex, reading] of [['11'.repeat(32), /^secp256k1/], ['22'.repeat(32), /^Ed25519 seed/], ['33'.repeat(32), /^Ed25519 seed/]]) {
    await ktImportKey(page, hex, reading);
  }
  await page.until(`return $$('.kt-key').length === 3`, 'three keys listed');
  const sol2 = solAddr('22'.repeat(32)), sol3 = solAddr('33'.repeat(32));
  const listed = await page.ev(`return $('#keyList').textContent`);
  check(listed.includes(sol2) && listed.includes(sol3), 'Ed25519 keys show their Solana addresses', { sol2, sol3 });

  // EVM: EIP-1559 transfer on chain 1, signed offline.
  await page.ev(`$('#tab-tx').click(); $('#txtab-evm').click(); return 1`);
  await page.until(`return byLabel($('#txEvm'), 'Nonce')`, 'EVM form');
  await page.ev(`const f = $('#txEvm');
    set(byLabel(f, 'Type'), 'eip1559');
    set(byLabel(f, 'To'), '0x${'ab'.repeat(20)}'); set(byLabel(f, 'Value (ETH)'), '0.01');
    set(byLabel(f, 'Nonce'), '7'); set(byLabel(f, 'Gas limit'), '21000');
    set(byLabel(f, 'Max fee (gwei)'), '30'); set(byLabel(f, 'Priority fee (gwei)'), '1.5');
    btn(f, 'Sign').click(); return 1`);
  const evm = await page.until(`const f = $('#txEvm'); const raw = outOf(f, 'Raw transaction (hex)');
    const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
    return raw ? { raw, hash: outOf(f, 'Transaction hash'), review: f.querySelector('.kt-review')?.innerText } : (e ? { err: e } : null)`, 'EVM signed');
  check(!evm.err && /^0x02f8/.test(evm.raw || ''), 'EVM EIP-1559 transaction signed offline (0x02…)', evm.err || (evm.raw || '').slice(0, 20));
  check(/Ethereum Mainnet \(1\)/.test(evm.review || '') && /0\.01 ETH/.test(evm.review || ''), 'EVM review names the chain and value', (evm.review || '').slice(0, 300));

  // Solana: transfer from key 2, fee paid by key 3.
  await page.ev(`$('#txtab-solana').click(); return 1`);
  await page.until(`return byLabel($('#txSolana'), 'Fee payer')`, 'Solana form');
  await page.ev(`const f = $('#txSolana');
    set(byLabel(f, 'Fee payer'), '${sol3}');
    set(byLabel(f, 'From'), '${sol2}'); set(byLabel(f, 'To'), '${solAddr('44'.repeat(32))}'); set(byLabel(f, 'Amount (SOL)'), '0.001');
    set(byLabel(f, 'Recent blockhash'), '${b58(Buffer.alloc(32, 7))}');
    btn(f, 'Build and sign').click(); return 1`);
  const sol = await page.until(`const f = $('#txSolana'); const tx = outOf(f, 'Transaction (base64)');
    const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
    return tx ? { tx, text: f.querySelector('.kt-result')?.innerText || f.innerText, send: btn(f, 'Send (online)')?.disabled } : (e ? { err: e } : null)`, 'Solana signed');
  check(!sol.err && !!sol.tx, 'Solana transfer built and signed offline', sol.err);
  check(sol.text && sol.text.includes(sol2) && sol.text.includes(sol3) && /Fee payer\s+\S*/.test(sol.text), 'both signers named', (sol.text || '').slice(0, 400));
  check(sol.send === false, 'fully signed: Send enabled (it still needs going online)');
  const feePayerFirst = await page.ev(`const kv = [...$$('#txSolana .kt-kv > *, #txSolana dt, #txSolana dd')].map(e => e.textContent); return $('#txSolana').innerText.match(/Fee payer\\s*\\n?\\s*(\\S+)/)?.[1]`);
  check(feePayerFirst === sol3, 'fee payer is the separate key', feePayerFirst);

  // Someone else pays: partly signed, Send disabled, the missing signer named.
  const other = solAddr('55'.repeat(32));
  await page.ev(`const f = $('#txSolana'); set(byLabel(f, 'Fee payer'), 'other'); set(byLabel(f, 'Fee payer address'), '${other}');
    btn(f, 'Build and sign').click(); return 1`);
  const part = await page.until(`const f = $('#txSolana'); const r = f.querySelector('.kt-result');
    return r && /Missing signers/.test(r.innerText) ? { text: r.innerText, send: btn(f, 'Send (online)')?.disabled } : null`, 'partly signed');
  check(part.text.includes(other) && part.send === true, 'other fee payer: partly signed, Send disabled, missing signer named', part.text.slice(0, 300));

  // At phone width the signed results fit (long base64 and hashes wrap).
  await page.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 800, deviceScaleFactor: 1, mobile: true });
  const wide = [];
  for (const tab of ['txtab-evm', 'txtab-solana']) {
    await page.ev(`$('#${tab}').click(); return 1`);
    await sleep(300);
    wide.push(...await page.ev(`const W = document.documentElement.clientWidth;
      return [...$$('#panel-tx *')].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > W + 0.5)
        .slice(0, 5).map(e => '${tab} ' + e.tagName + '.' + e.className + ' ' + Math.round(e.getBoundingClientRect().right));`));
  }
  check(wide.length === 0, 'signed EVM and Solana results fit a 375 px screen', wide);
  await page.send('Emulation.clearDeviceMetricsOverride');

  // A custom node for the EVM pane: a host off the CSP is refused, a local
  // one accepted and named in the go-online confirmation below.
  await page.ev(`$('#txtab-evm').click(); const f = $('#txEvm');
    const box = [...f.querySelectorAll('label')].find(l => /Use another node/.test(l.textContent)).querySelector('input');
    box.click(); set(byLabel(f, 'RPC URL'), 'https://rpc.example.org/'); return 1`);
  check(await page.ev(`return /security policy blocks/.test($('#txEvm .kt-rpc').textContent)`), 'custom RPC off the CSP refused');
  await page.ev(`set(byLabel($('#txEvm'), 'RPC URL'), 'http://127.0.0.1:8545/'); return 1`);

  // Go online: the confirmation names the hosts; Cancel keeps the page offline.
  await page.ev(`$('#netToggle').click(); return 1`);
  await page.until(`return $('#confirmDialog').open`, 'go-online confirmation');
  const text = await page.ev(`return $('#confirmText').textContent`);
  check(/rpc\.modchain\.net/.test(text) && /api\.mycryptoapi\.com/.test(text), 'go-online dialog names rpc.modchain.net and the EVM node', text);
  check(/custom node you set: 127\.0\.0\.1:8545/.test(text), 'go-online dialog names the custom node', text);
  const reopened = await page.ev(`
    const dialog = $('#confirmDialog');
    const closed = new Promise(resolve => dialog.addEventListener('close', resolve, { once: true }));
    $('#confirmCancel').click();
    const offline = !dialog.open && /Offline/.test($('#netLabel').textContent);
    $('#netToggle').click();
    await closed;
    return { offline, open: dialog.open };
  `);
  check(reopened.offline, 'Cancel keeps the page offline');
  check(reopened.open, 'the previous close event leaves the next confirmation open');
  await page.ev(`$('#confirmOk').click(); return 1`);
  check(await page.ev(`return /Online/.test($('#netLabel').textContent) && $('#netToggle').textContent === 'Go offline'`), 'confirming turns the network on');
  await page.ev(`$('#netToggle').click(); return 1`);
  check(await page.ev(`return /Offline/.test($('#netLabel').textContent)`), 'Go offline turns it off without asking');
}

// ── Scenario: KeyTool, EIP-7702 delegations and EIP-4844 blobs ──────────────

async function ktTypesScenario(page, check, origin) {
  await page.goto(origin + '/keytool/');
  await ktReady(page);
  const node = await otherSigner();
  const a1 = (await node('import', { Key: '11'.repeat(32), Curve: 'secp256k1' })).Keys[0].Addresses.evm;
  const a2 = (await node('import', { Key: '66'.repeat(32), Curve: 'secp256k1' })).Keys[0].Addresses.evm;
  await ktImportKey(page, '11'.repeat(32), /^secp256k1/);
  await ktImportKey(page, '66'.repeat(32), /^secp256k1/);
  await page.until(`return $$('.kt-key').length === 2`, 'two keys listed');
  const delegate = '0x' + '5e'.repeat(20);

  await page.ev(`$('#tab-tx').click(); $('#txtab-evm').click(); return 1`);
  await page.until(`return byLabel($('#txEvm'), 'Nonce')`, 'EVM form');
  await page.ev(`const f = $('#txEvm');
    set(byLabel(f, 'From'), byLabel(f, 'From').options[0].value);
    set(byLabel(f, 'Type'), 'eip7702');
    set(byLabel(f, 'To'), '${a1}'); set(byLabel(f, 'Nonce'), '7'); set(byLabel(f, 'Gas limit'), '100000');
    set(byLabel(f, 'Max fee (gwei)'), '30'); set(byLabel(f, 'Priority fee (gwei)'), '1.5');
    set(byLabel(f, 'Account delegated (held key)'), [...byLabel(f, 'Account delegated (held key)').options].find(o => o.textContent.includes('${a1}')).value);
    set(byLabel(f, 'Action'), 'delegate');
    set(byLabel(f, 'Delegate contract'), '${delegate}'); return 1`);
  const danger = await page.ev(`const d = $('#txEvm .kt-danger'); return d && { shown: shown(d), text: d.innerText }`);
  check(danger?.shown && danger.text.includes(a1) && danger.text.includes(delegate) && /on chain 1\b/.test(danger.text),
    'EIP-7702: the red box names the account, the delegate and the chain', danger?.text);
  check(await page.ev(`const d = $('#txEvm .kt-danger'); return getComputedStyle(d).borderColor !== getComputedStyle($('#txEvm')).borderColor`), 'EIP-7702: the box has its own (red) edge');

  // The confirmations: what is ticked, what the result is.
  const boxes = `const d = $('#txEvm .kt-danger'); const [del, any] = [...d.querySelectorAll('label.kt-check')];`;
  const ticked = () => page.ev(`${boxes} return { del: del.querySelector('input').checked, any: any.querySelector('input').checked, anyShown: shown(any) }`);
  const tick = which => page.ev(`${boxes} const b = (${which === 'any' ? 'any' : 'del'}).querySelector('input'); if (!b.checked) b.click(); return 1`);
  const outcome = async () => {
    await page.ev(`const f = $('#txEvm'); f.querySelectorAll('.err-inline').forEach(e => e.textContent = ''); $('#txEvmOutput').querySelectorAll('.kt-result').forEach(e => e.remove()); btn(f, 'Sign').click(); return 1`);
    return page.until(`const f = $('#txEvm'); const raw = outOf(f, 'Raw transaction (hex)');
      const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
      return raw ? { raw, review: f.querySelector('.kt-review')?.innerText } : (e ? { err: e } : null)`, 'EVM sign outcome');
  };

  const unconfirmed = await outcome();
  check(!unconfirmed.raw && !!unconfirmed.err, 'EIP-7702: Sign without the confirmation is refused', unconfirmed.err || unconfirmed.raw?.slice(0, 12));

  // Each change to what the box shows clears the ticks.
  const changes = [
    ['the delegate', `set(byLabel(f, 'Delegate contract'), '0x' + '5f'.repeat(20)); set(byLabel(f, 'Delegate contract'), '${delegate}');`],
    ['the chain', `set(byLabel(f, 'Chain'), '10'); set(byLabel(f, 'Chain'), '1');`],
    ['the action', `set(byLabel(f, 'Action'), 'revoke'); set(byLabel(f, 'Action'), 'delegate');`],
    ['the key', `const s = byLabel(f, 'Account delegated (held key)'); const was = s.value; set(s, [...s.options].find(o => o.value !== was).value); set(s, was);`],
  ];
  for (const [what, js] of changes) {
    await tick('del');
    const before = await ticked();
    await page.ev(`const f = $('#txEvm'); ${js} return 1`);
    const after = await ticked();
    check(before.del && !after.del, `EIP-7702: changing ${what} clears the confirmation`, { before, after });
  }

  // Chain id 0: a second confirmation.
  await page.ev(`${boxes} const f = $('#txEvm'); [...f.querySelectorAll('label.kt-check')].find(l => /Valid on every chain/.test(l.textContent)).querySelector('input').click(); return 1`);
  const anyState = await ticked();
  const anyText = await page.ev(`return $('#txEvm .kt-danger').innerText`);
  check(anyState.anyShown && /EVERY EVM chain/.test(anyText), 'chain id 0: the box says every chain and asks a second confirmation', anyText);
  await tick('del');
  const anyOnlyOne = await outcome();
  check(!anyOnlyOne.raw && !!anyOnlyOne.err, 'chain id 0: refused with only the delegation confirmed', anyOnlyOne.err || 'signed');
  await tick('any');
  const anySigned = await outcome();
  check(/^0x04f[89]/.test(anySigned.raw || '') && /EVERY chain/.test(anySigned.review || ''), 'chain id 0: signed once both are confirmed; the review says every chain', anySigned.err || (anySigned.review || '').slice(0, 300));
  await page.ev(`const f = $('#txEvm'); [...f.querySelectorAll('label.kt-check')].find(l => /Valid on every chain/.test(l.textContent)).querySelector('input').click(); return 1`);
  check(!(await ticked()).del, 'leaving chain id 0 clears the confirmation');

  // On chain 1, confirmed: an offline type-4 transaction.
  await tick('del');
  const signed = await outcome();
  check(!signed.err && /^0x04f[89]/.test(signed.raw || ''), 'EIP-7702: signed offline once confirmed (0x04…)', signed.err || (signed.raw || '').slice(0, 20));
  const reviewBox = await page.ev(`const d = $('#txEvm .kt-review .kt-danger'); return d && d.innerText`);
  check(!!reviewBox && reviewBox.includes(a1) && reviewBox.toLowerCase().includes(delegate) && /chain 1\b/.test(reviewBox) && /Signed\s+yes/.test(reviewBox),
    'EIP-7702 review: the authorization in a red box (account, delegate, chain, signed)', reviewBox);

  // Sign this authorization only (for a sponsor): nonce required, confirmation required.
  const solo = async () => {
    await page.ev(`const f = $('#txEvm'); f.querySelectorAll('.err-inline').forEach(e => e.textContent = ''); btn(f, 'Sign this authorization only (for a sponsor)').click(); return 1`);
    return page.until(`const f = $('#txEvm'); const o = outOf(f, 'Signed authorization (for the sponsor’s authorizationList)');
      const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
      return o ? { out: o } : (e ? { err: e } : null)`, 'authorization outcome');
  };
  const noNonce = await solo();
  check(/nonce/i.test(noNonce.err || ''), 'authorization only: asks for the nonce', noNonce);
  await page.ev(`set(byLabel($('#txEvm'), 'Authorization nonce'), '3'); return 1`);
  await page.ev(`set(byLabel($('#txEvm'), 'Account delegated (held key)'), [...byLabel($('#txEvm'), 'Account delegated (held key)').options].find(o => o.textContent.includes('${a2}')).value); return 1`);
  const notConfirmed = await solo();
  check(!notConfirmed.out && !!notConfirmed.err, 'authorization only: refused without the confirmation (cleared by the key change)', notConfirmed);
  await tick('del');
  const auth = await solo();
  let entry = null;
  try { entry = JSON.parse(auth.out); } catch { /* checked below */ }
  check(entry && String(entry.chainId) === '1' && entry.address?.toLowerCase() === delegate && String(entry.nonce) === '3' && entry.r && entry.s && entry.yParity != null,
    'authorization only: a signed {chainId, address, nonce, yParity, r, s} entry', auth.err || auth.out);

  // The delegated account's key removed: the box now names another account,
  // so the tick given for the old one goes.
  check((await ticked()).del, 'confirmation still ticked before the key is removed');
  await page.ev(`$('#tab-keys').click(); btn([...$$('.kt-key')].find(c => c.textContent.includes('${a2}')), 'Remove').click(); return 1`);
  await page.until(`return $('#confirmDialog').open`, 'remove confirmation');
  await page.ev(`$('#confirmOk').click(); return 1`);
  await page.until(`return $$('.kt-key').length === 1`, 'key removed');
  await page.ev(`$('#tab-tx').click(); $('#txtab-evm').click(); return 1`);
  const afterRemove = await ticked();
  const removedText = await page.ev(`return $('#txEvm .kt-danger').innerText`);
  check(!afterRemove.del && removedText.includes(a1) && !removedText.includes(a2), 'removing the delegated account\'s key clears the confirmation', { afterRemove, removedText });

  // EIP-4844: blob hashes from the caller, a type-3 transaction offline.
  const vh = '0x01' + 'ab'.repeat(31);
  await page.ev(`const f = $('#txEvm'); set(byLabel(f, 'Type'), 'eip4844'); set(byLabel(f, 'To'), '${a2}');
    set(byLabel(f, 'Blob versioned hashes'), '0x02' + 'ab'.repeat(31)); set(byLabel(f, 'Max fee per blob gas (gwei)'), '2'); return 1`);
  const badHash = await outcome();
  check(!badHash.raw && /versioned hash/i.test(badHash.err || ''), 'EIP-4844: a hash not starting 0x01 is refused', badHash.err);
  await page.ev(`set(byLabel($('#txEvm'), 'Blob versioned hashes'), '${vh}'); return 1`);
  const blob = await outcome();
  check(!blob.err && /^0x03f[89]/.test(blob.raw || ''), 'EIP-4844: signed offline (0x03…)', blob.err || (blob.raw || '').slice(0, 20));
  check(/Blob fee at most/.test(blob.review || '') && /Blobs \(1\)/.test(blob.review || ''), 'EIP-4844 review: blob fee and the blob listed', (blob.review || '').slice(0, 400));
  check(blob.raw && blob.raw.includes(vh.slice(2)), 'EIP-4844: the versioned hash is in the transaction');
}

// ── Scenario: KeyTool, watch-only EVM sender and Solana fee payer ───────────

async function ktWatchScenario(page, check, origin) {
  // Hold the engine fetch until we can verify the loading state, even on
  // a fast machine with the module already in Chrome's cache.
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: `
    const originalFetch = window.fetch;
    window.fetch = async function (...args) {
      if (String(args[0]?.url ?? args[0]).endsWith('/libwallet_bg.wasm')) {
        await new Promise(resolve => { window.releaseKeyEngine = resolve; });
      }
      return originalFetch.apply(window, args);
    };
  ` });
  await page.send('Page.navigate', { url: origin + '/keytool/' });
  await page.until(`return !!window.releaseKeyEngine`, 'delayed key engine');
  check(await page.ev(`return shown($('#keyLoading')) && !shown($('#pkSubmit')) && !shown($('#mainTabs'))`),
    'key inputs and watch-only controls wait for a session');
  await page.ev(`window.releaseKeyEngine(); return true`);
  await ktReady(page);
  const node = await otherSigner();
  const owner = (await node('import', { Key: '11'.repeat(32), Curve: 'secp256k1' })).Keys[0];
  const stranger = (await node('import', { Key: '66'.repeat(32), Curve: 'secp256k1' })).Keys[0];

  // EVM: the owner's address, watch-only.
  await ktWatch(page, owner.Addresses.evm);
  await page.until(`return $$('.kt-key').length === 1`, 'watch-only key listed');
  const card = await page.ev(`const c = $('.kt-key'); const cs = getComputedStyle(c); return { watch: c.classList.contains('watch'), border: cs.borderTopStyle, tag: c.textContent.includes('watch-only: no secret') }`);
  check(card.watch && card.border === 'dashed' && card.tag, 'watch-only card: .watch, a dashed edge, tagged', card);

  await page.ev(`$('#tab-tx').click(); $('#txtab-evm').click(); return 1`);
  await page.until(`return byLabel($('#txEvm'), 'Nonce')`, 'EVM form');
  const from = await page.ev(`const s = byLabel($('#txEvm'), 'From'); return { text: s.selectedOptions[0]?.textContent, sign: btn($('#txEvm'), 'Build unsigned (watch-only)') ? 'build' : 'sign' }`);
  check(/watch-only/.test(from.text || '') && from.text.includes(owner.Addresses.evm) && from.sign === 'build', 'watch-only sender offered; Sign reads "Build unsigned"', from);
  await page.ev(`const f = $('#txEvm');
    set(byLabel(f, 'Type'), 'eip1559');
    set(byLabel(f, 'To'), '0x${'ab'.repeat(20)}'); set(byLabel(f, 'Value (ETH)'), '0.02');
    set(byLabel(f, 'Nonce'), '4'); set(byLabel(f, 'Gas limit'), '21000');
    set(byLabel(f, 'Max fee (gwei)'), '20'); set(byLabel(f, 'Priority fee (gwei)'), '1');
    btn(f, 'Build unsigned (watch-only)').click(); return 1`);
  const built = await page.until(`const f = $('#txEvm'); const h = outOf(f, 'Signing hash');
    const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
    return h ? { hash: h, spec: byLabel(f, 'Transaction spec').value, from: byLabel(f, 'Signer address').value, raw: outOf(f, 'Raw transaction (hex)') } : (e ? { err: e } : null)`, 'unsigned build');
  check(!built.err && /^0x[0-9a-f]{64}$/.test(built.hash || '') && !built.raw, 'watch-only: built unsigned, signing hash shown, nothing signed', built.err || built.hash);
  check(built.from === owner.Addresses.evm && /"from"/.test(built.spec || ''), 'watch-only: "Attach a signature" filled with the spec and the signer');

  // The owner signs the same transaction elsewhere (here: the wasm in Node).
  const spec = JSON.parse(built.spec);
  const theirs = await node('evmSign', { Tx: { ...spec, key: owner.Id } });
  check(theirs.Signed.signingHash === built.hash, 'the owner\'s signing hash is the one shown', { page: built.hash, owner: theirs.Signed.signingHash });
  const wrong = await node('evmSign', { Tx: { ...spec, key: stranger.Id, from: stranger.Addresses.evm } });
  const attach = async sig => {
    await page.ev(`const f = $('#txEvm'); f.querySelectorAll('.err-inline').forEach(e => e.textContent = ''); $('#txEvmOutput').querySelectorAll('.kt-result').forEach(e => e.remove());
      set(byLabel(f, 'Signature'), ${JSON.stringify(sig)}); btn(f, 'Attach the signature').click(); return 1`);
    return page.until(`const f = $('#txEvm'); const raw = outOf(f, 'Raw transaction (hex)');
      const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
      return raw ? { raw } : (e ? { err: e } : null)`, 'attach outcome');
  };
  const refused = await attach(typedTxSignature(wrong.Signed.raw));
  check(!refused.raw && !!refused.err, 'a signature by another key is refused', refused.err || 'accepted');
  const accepted = await attach(typedTxSignature(theirs.Signed.raw));
  check(accepted.raw === theirs.Signed.raw, 'the owner\'s signature attached: the raw transaction the owner signed', accepted.err || accepted.raw?.slice(0, 20));

  // Solana: a watch-only fee payer leaves its slot empty; its signature is added.
  const payerSeed = '77'.repeat(32), payer = solAddr(payerSeed);
  await ktImportKey(page, '22'.repeat(32), /^Ed25519 seed/);
  await ktWatch(page, payer);
  const sender = solAddr('22'.repeat(32));
  await page.until(`return $$('.kt-key').length === 3`, 'three entries listed');
  check(await page.ev(`return $$('.kt-key.watch').length === 2`), 'both watch-only entries styled as such');
  await page.ev(`$('#tab-tx').click(); $('#txtab-solana').click(); return 1`);
  await page.until(`return byLabel($('#txSolana'), 'Fee payer')`, 'Solana form');
  await page.ev(`const f = $('#txSolana');
    set(byLabel(f, 'Fee payer'), '${payer}');
    set(byLabel(f, 'From'), '${sender}'); set(byLabel(f, 'To'), '${solAddr('44'.repeat(32))}'); set(byLabel(f, 'Amount (SOL)'), '0.002');
    set(byLabel(f, 'Recent blockhash'), '${b58(Buffer.alloc(32, 9))}');
    btn(f, 'Build and sign').click(); return 1`);
  const part = await page.until(`const f = $('#txSolana'); const r = $('#txSolanaOutput .kt-result');
    const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
    return r ? { text: r.innerText, message: outOf(r, 'Message to sign (base64)'),
      rows: [...f.querySelectorAll('.kt-more .kt-row')].map(row => [...row.querySelectorAll('input')].map(i => i.value)) } : (e ? { err: e } : null)`, 'Solana build');
  check(!part.err && /Partly signed: 1 signature missing/.test(part.text || '') && part.text.includes(payer) && /watch-only/.test(part.text),
    'watch-only fee payer: partly signed, its slot left empty and named', part.err || (part.text || '').slice(0, 400));
  check((part.rows || []).some(r => r[0] === payer && r[1] === ''), 'its row under "Signatures made elsewhere" is pre-filled', part.rows);
  const message = Buffer.from(part.message || '', 'base64');
  const addSig = async sig => {
    await page.ev(`const f = $('#txSolana'); f.querySelectorAll('.err-inline').forEach(e => e.textContent = '');
      const row = [...f.querySelectorAll('.kt-more .kt-row')].find(r => r.querySelector('input')?.value === '${payer}');
      set(row.querySelectorAll('input')[1], ${JSON.stringify(sig)}); btn(f, 'Add the signatures').click(); return 1`);
    return page.until(`const f = $('#txSolana'); const r = [...f.querySelectorAll('.kt-more .kt-result')].find(r => /With the added signatures/.test(r.textContent));
      const e = [...f.querySelectorAll('.err-inline')].map(e => e.textContent).filter(Boolean).join(' ');
      return r ? { text: r.innerText, send: btn(r, 'Send (online)')?.disabled } : (e ? { err: e } : null)`, 'add signatures');
  };
  const badSol = await addSig(edSign('78'.repeat(32), message));
  check(!badSol.text && !!badSol.err, 'Solana: a signature by another key is refused', badSol.err || 'accepted');
  const goodSol = await addSig(edSign(payerSeed, message));
  check(/Fully signed/.test(goodSol.text || '') && goodSol.send === false, 'Solana: the owner\'s signature completes the transaction (Send enabled)', goodSol.err || (goodSol.text || '').slice(0, 300));
}

// ── Main ────────────────────────────────────────────────────────────────────

let exitCode = 1;
let cdp;
let server;
const cleanup = async () => {
  cdp?.close();
  await stopAll();
  // Chrome's own log, for a failed run in CI.
  if (ARTIFACTS && exitCode !== 0) { try { writeFileSync(join(ARTIFACTS, 'chrome.log'), readFileSync(join(TMP, 'chrome.log'))); } catch { /* none */ } }
  if (server) { server.closeAllConnections?.(); await new Promise(r => server.close(r)); server = null; }
  try { rmSync(TMP, { recursive: true, force: true }); } catch { /* best effort */ }
};
for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, async () => { await cleanup(); process.exit(130); });

try {
  if (ARTIFACTS) mkdirSync(ARTIFACTS, { recursive: true });
  server = await serve(0);
  const origin = `http://127.0.0.1:${server.address().port}`;

  const profile = join(TMP, 'profile');
  const chrome = findChrome();
  start(chrome, [
    '--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-extensions', '--disable-sync',
    '--disable-background-networking', '--disable-component-update', '--disable-default-apps', '--mute-audio',
    '--password-store=basic', '--use-mock-keychain', '--js-flags=--max-old-space-size=768',
    '--window-size=1280,900', ...(NO_SANDBOX ? ['--no-sandbox'] : []), 'about:blank',
  ], 'chrome.log');
  let devtools;
  for (let i = 0; !devtools; i++) {
    try { const [p, path] = readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').trim().split('\n'); devtools = `ws://127.0.0.1:${p}${path}`; }
    catch { if (i > 150) throw new Error(`Chrome did not start (${chrome}); see its log`); await sleep(100); }
  }
  cdp = new Cdp(devtools);
  await cdp.open();
  console.log(`chrome ${(await cdp.send('Browser.getVersion')).product}${NO_SANDBOX ? ' (no sandbox)' : ''} · serving ${WEB} at ${origin}`);

  // The wallet looks up balances (and, during a key import, the key's balance)
  // on rpc.modchain.net: those requests are failed here, never sent.
  const balances = { allowBlocked: url => url.startsWith('https://rpc.modchain.net/') };
  await runScenario(cdp, origin, 'wallet', (p, c) => walletScenario(p, c, origin), balances);
  await runScenario(cdp, origin, 'migrate', (p, c) => migrateScenario(p, c, origin), balances);
  await runScenario(cdp, origin, 'create', (p, c) => createScenario(p, c, origin), balances);
  await runScenario(cdp, origin, 'solkey', (p, c) => solkeyScenario(p, c, origin), balances);
  await runScenario(cdp, origin, 'tour', (p, c) => tourScenario(p, c, origin), balances);
  await runScenario(cdp, origin, 'keytool', (p, c) => keytoolScenario(p, c, origin));
  await runScenario(cdp, origin, 'kt-types', (p, c) => ktTypesScenario(p, c, origin));
  await runScenario(cdp, origin, 'kt-watch', (p, c) => ktWatchScenario(p, c, origin));

  const failed = results.filter(r => r.error || r.checks.some(c => !c.ok));
  for (const r of results) {
    if (r.blocked?.length) console.log(`\n${r.name}: requests stopped offline:\n  ${r.blocked.join('\n  ')}`);
    if (r.logs && (r.error || r.checks.some(c => !c.ok))) console.log(`\n${r.name}: last console lines:\n  ${r.logs.join('\n  ')}`);
  }
  if (ARTIFACTS) writeFileSync(join(ARTIFACTS, 'results.json'), JSON.stringify(results, null, 2));
  const total = results.reduce((n, r) => n + r.checks.length, 0);
  const bad = results.reduce((n, r) => n + r.checks.filter(c => !c.ok).length + (r.error ? 1 : 0), 0);
  console.log(`\n${failed.length ? 'FAILED' : 'PASSED'}: ${results.length} scenarios, ${total} checks, ${bad} failures`);
  exitCode = failed.length ? 1 : 0;
} catch (err) {
  console.error('e2e:', err.message);
  for (const f of ['chrome.log']) {
    try { console.error(`--- ${f}\n` + readFileSync(join(TMP, f), 'utf8').split('\n').slice(-20).join('\n')); } catch { /* none */ }
  }
} finally {
  await cleanup();
}
process.exit(exitCode);
