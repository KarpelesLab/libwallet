#!/usr/bin/env node
// Checks web/index.html's connect-src against the hosts the browser wallet
// actually talks to.
//   node web/tools/check-csp.mjs [pkg dir]
//
// The wallet page (web/app.js) does no networking of its own: every request
// comes from the WASM build (libwallet's handlers: chain RPC, the backend's
// REST API, Spot relays, the Ledger manager), so the hosts are Rust constants
// and dependency constants. CONNECT below is the list; each entry names where
// in the code it comes from, and the check fails when:
//   - connect-src isn't exactly 'self' + CONNECT;
//   - an entry's evidence is gone from its source (the host moved: update
//     the list and the CSP together);
//   - a Rust (non-test) string literal names an https:// or wss:// host that
//     is neither in CONNECT nor in NOT_FETCHED_BY_WEB with a reason, i.e. a
//     new endpoint appeared without anyone deciding whether the page needs it;
//   - web/app.js (or a module it imports) calls the network itself;
//   - with a pkg dir: a dependency host isn't in the built .wasm any more.
//     (The .wasm also holds the EVM chain registry's RPC URLs, http and wss,
//     as data: the web wallet's networks never pick from it — non-mainnet EVM
//     "auto" RPC is not ported — so they aren't listed.)
//
// User-added networks with arbitrary RPC hosts are not a web wallet feature
// (no UI adds a Network, and the WASM database lives only as long as the tab),
// so there is no wildcard: a custom host would be blocked by the CSP and the
// request fail. Anyone adding such a feature must either list the hosts here
// or show the user why the host is blocked, as web/keytool/ does.

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const root = resolve(new URL('../..', import.meta.url).pathname);
const rel = p => join(root, p);

// Every connect-src source besides 'self' (which serves the .wasm itself).
const CONNECT = [
  {
    source: 'https://rpc.modchain.net',
    why: 'chain RPC of the default networks: Ethereum, the Bitcoin family, Solana and Tron mainnet (models/network.rs modchain_rpc)',
    evidence: [['rust/src/models/network.rs', 'https://rpc.modchain.net/api/']],
  },
  {
    source: 'https://www.atonline.com',
    why: 'libwallet backend REST (rest.rs DEFAULT_HOST: quotes, coin info, RemoteKey/passkeys) and Spot host discovery (spotlib Spot:connect)',
    evidence: [['rust/src/rest.rs', 'pub const DEFAULT_HOST: &str = "https://www.atonline.com";']],
    wasm: ['www.atonline.com', '/_special/rest/', 'Spot:connect'],
  },
  {
    source: 'wss://*.g-dns.net',
    // The relay hosts are DATA: www.atonline.com's Spot:connect answers with
    // the list (today always <base32 ip>.g-dns.net names), and spotlib dials
    // wss://<host>. Nothing in the code pins the domain, so if the backend
    // ever hands out another one, Spot breaks in the page until it's listed
    // here and in the CSP.
    // Because a g-dns.net name encodes an arbitrary IP, this wildcard admits
    // any IP: the real boundary is the relays' TLS certificate key, not the
    // host list. The fix is a fixed browser-facing relay hostname on the
    // Spot side (raised with the Spot team); then pin it here and in the CSP.
    why: 'Spot relays (MPC committee, RemoteKey): the hosts Spot:connect returns, all <base32 ip>.g-dns.net names',
    wasm: ['Spot:connect'],
  },
  {
    source: 'https://manager.api.live.ledger.com',
    why: 'Ledger app catalog / firmware info for the hardware tab (lsdk manager API)',
    wasm: ['https://manager.api.live.ledger.com/api'],
  },
  {
    source: 'wss://scriptrunner.api.live.ledger.com',
    why: 'Ledger HSM script runner: app install / uninstall, firmware update, genuine check (lsdk hsm)',
    wasm: ['wss://scriptrunner.api.live.ledger.com/update'],
  },
];

// https/wss hosts in Rust string literals that the web wallet never fetches.
const NOT_FETCHED_BY_WEB = {
  'https://explorer.solana.com': 'block explorer link (navigation, not connect-src)',
  'https://tronscan.org': 'block explorer link',
  'https://nile.tronscan.org': 'block explorer link',
  'https://shasta.tronscan.org': 'block explorer link',
  'https://www.blockexplorer.com': 'block explorer link',
  'https://trudie-xvrnf4-fast-devnet.helius-rpc.com': 'Solana devnet RPC: devnet is not a seeded network and the web wallet cannot add one',
  'https://nile.trongrid.io': 'Tron Nile testnet: not seeded, the web wallet has no Tron UI',
  'https://api.shasta.trongrid.io': 'Tron Shasta testnet: not seeded, the web wallet has no Tron UI',
  'https://gateway.liquify.com': 'THORChain node (cross-chain swaps): no swap UI in the web wallet',
  'https://wallet.monaparty.me': 'Counterparty / Monacoin API: not in the web wallet',
  'wss://relay.walletconnect.org': 'WalletConnect relay (walletconnect.rs DEFAULT_RELAY_URL): WalletConnect is native-only (the walletconnect/wcmanager modules and WalletConnect:* handlers are cfg(not(wasm32)))',
};

const errors = [];
const fail = msg => errors.push(msg);

// ── The CSP ────────────────────────────────────────────────────────────────
const html = readFileSync(rel('web/index.html'), 'utf8');
const meta = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
if (!meta) throw new Error('web/index.html: no CSP meta tag');
const directives = Object.fromEntries(meta[1].split(';').map(d => d.trim()).filter(Boolean)
  .map(d => { const [name, ...vals] = d.split(/\s+/); return [name, vals]; }));
const connect = directives['connect-src'] || [];
const want = ["'self'", ...CONNECT.map(c => c.source)];
for (const s of connect) if (!want.includes(s)) fail(`connect-src allows ${s}, which no code path of the web wallet needs (or add it to CONNECT with its reason)`);
for (const s of want) if (!connect.includes(s)) fail(`connect-src lacks ${s} (${CONNECT.find(c => c.source === s)?.why || 'the page itself'})`);
for (const s of connect) if (/^(https?:|wss?:|\*)$/.test(s)) fail(`connect-src has the scheme-wide source ${s}`);
if (directives['default-src']?.join(' ') !== "'none'") fail("default-src must stay 'none'");

// ── Evidence in the sources ────────────────────────────────────────────────
for (const c of CONNECT) {
  for (const [file, text] of c.evidence || []) {
    if (!readFileSync(rel(file), 'utf8').includes(text)) fail(`${c.source}: ${file} no longer contains ${JSON.stringify(text)}`);
  }
}

// ── Every https/wss literal in the Rust sources is accounted for ───────────
const walk = d => readdirSync(d).flatMap(f => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
const allowedHost = (scheme, host) => CONNECT.some(c => {
  const m = c.source.match(/^(\w+):\/\/(\*\.)?(.+)$/);
  return m[1] === scheme && (m[2] ? host.endsWith('.' + m[3]) : host === m[3]);
});
for (const file of walk(rel('rust/src')).filter(f => f.endsWith('.rs') && !/\/tests?(\.rs$|\/)/.test(f))) {
  let src = readFileSync(file, 'utf8');
  const testMod = src.search(/#\[cfg\(test\)\]\s*\n\s*mod /);
  if (testMod >= 0) src = src.slice(0, testMod);
  src = src.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n');
  for (const lit of src.matchAll(/"(?:[^"\\\n]|\\.)*"/g)) {
    for (const u of lit[0].matchAll(/\b(https|wss):\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g)) {
      const origin = `${u[1]}://${u[2].toLowerCase()}`;
      if (!allowedHost(u[1], u[2].toLowerCase()) && !(origin in NOT_FETCHED_BY_WEB)) {
        fail(`${file.slice(root.length + 1)}: ${origin} is neither allowed by the CSP nor listed as unused by the web wallet (web/tools/check-csp.mjs)`);
      }
    }
  }
}

// ── The page's own scripts don't fetch ─────────────────────────────────────
const NET_API = /\bfetch\s*\(|new\s+WebSocket\b|\bEventSource\b|\bXMLHttpRequest\b|\bsendBeacon\b/;
const pageScripts = ['web/app.js', ...[...readFileSync(rel('web/app.js'), 'utf8').matchAll(/^import .* from '\.\/([^']+)'/gm)].map(m => `web/${m[1]}`)];
for (const f of pageScripts) {
  readFileSync(rel(f), 'utf8').split('\n').forEach((line, i) => {
    if (!/^\s*\/\//.test(line) && NET_API.test(line)) fail(`${f}:${i + 1} talks to the network directly; list its hosts in check-csp.mjs and the CSP`);
  });
}

// ── The built .wasm ────────────────────────────────────────────────────────
const pkg = process.argv[2] && resolve(process.argv[2]);
if (pkg) {
  const wasmFile = join(pkg, 'libwallet_bg.wasm');
  if (!existsSync(wasmFile)) throw new Error(`${wasmFile}: not built`);
  const bin = readFileSync(wasmFile).toString('latin1');
  for (const c of CONNECT) for (const text of c.wasm || []) {
    if (!bin.includes(text)) fail(`${c.source}: the built wasm no longer contains ${JSON.stringify(text)}`);
  }
}

if (errors.length) {
  for (const e of errors) console.error('check-csp: ' + e);
  process.exit(1);
}
console.log(`check-csp: connect-src = 'self' ${CONNECT.map(c => c.source).join(' ')}: ok${pkg ? ' (wasm checked)' : ''}`);
