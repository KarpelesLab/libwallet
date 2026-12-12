#!/usr/bin/env node
// Checks that the key tool page (web/keytool) may reach exactly the hosts
// its online requests default to: each EVM chain in its picker
// (tx-common.mjs EVM_CHAINS) names the host of the endpoint the built WASM's
// chain registry gives (KeyTool:evmDefaultRpc), and index.html's CSP
// connect-src lists exactly ALLOWED_HOSTS (plus 'self' and loopback). A
// static page can't widen its own CSP, so a registry change that moves a
// chain's default endpoint would otherwise break that chain's online
// requests in the page without anyone noticing.
//   node web/tools/check-keytool-hosts.mjs [pkg dir, default web/pkg] [--write]
// --write rewrites the hosts in tx-common.mjs and the CSP in index.html to
// match the registry (review the diff: a new host is a new party the page
// talks to). Expects the glue already patched by inject-entropy.mjs.

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { openSession } from '../examples/solana-sign.mjs';

const args = process.argv.slice(2);
const write = args.includes('--write');
const pkg = resolve(args.find(a => !a.startsWith('--')) || 'web/pkg');
const here = dirname(fileURLToPath(import.meta.url));
const commonPath = resolve(here, '../keytool/tx-common.mjs');
const htmlPath = resolve(here, '../keytool/index.html');

const wasm = await import(pathToFileURL(`${pkg}/libwallet.js`).href);
await wasm.default({ module_or_path: readFileSync(`${pkg}/libwallet_bg.wasm`) });
const request = openSession(wasm);
// The registry lookup is offline: nothing here may touch the network.
globalThis.fetch = () => { throw new Error('network access attempted'); };

const { EVM_CHAINS, MODCHAIN_HOST } = await import(pathToFileURL(commonPath).href);
const LOOPBACK = ['http://127.0.0.1:*', 'http://localhost:*', 'https://127.0.0.1:*', 'https://localhost:*'];

const { Rpcs } = await request('KeyTool:evmDefaultRpc', 'POST', { ChainIds: EVM_CHAINS.map(c => c.id) });
const problems = [];
const registryHost = new Map();
for (const c of EVM_CHAINS) {
  const r = Rpcs.find(x => x.ChainId === c.id);
  if (!r || !r.Rpc) { problems.push(`chain ${c.id} (${c.name}): the registry has no default RPC; drop it from EVM_CHAINS`); continue; }
  const u = new URL(r.Rpc);
  if (u.protocol !== 'https:' || (u.port && u.port !== '443')) { problems.push(`chain ${c.id}: default RPC ${r.Rpc} is not https on 443`); continue; }
  registryHost.set(c.id, u.hostname.toLowerCase());
  if (u.hostname.toLowerCase() !== c.host) problems.push(`chain ${c.id} (${c.name}): EVM_CHAINS says ${c.host}, the registry's default is ${u.hostname}`);
}

const expectedHosts = [MODCHAIN_HOST, ...new Set(EVM_CHAINS.map(c => registryHost.get(c.id) || c.host))];
const expectedSrc = ["'self'", ...expectedHosts.map(h => `https://${h}`), ...LOOPBACK];
const html = readFileSync(htmlPath, 'utf8');
// The CSP meta tag's connect-src (not the comment above it that names it).
const m = /(http-equiv="Content-Security-Policy"\s+content="[^"]*?connect-src )([^;"]*)/.exec(html);
if (!m) problems.push('index.html: no connect-src in the Content-Security-Policy');
else {
  const have = m[2].trim().split(/\s+/);
  const missing = expectedSrc.filter(s => !have.includes(s));
  const extra = have.filter(s => !expectedSrc.includes(s));
  if (missing.length) problems.push(`index.html connect-src lacks ${missing.join(' ')}`);
  if (extra.length) problems.push(`index.html connect-src has ${extra.join(' ')}, which no request of the page defaults to`);
}

if (write && problems.length) {
  let common = readFileSync(commonPath, 'utf8');
  for (const [id, host] of registryHost) {
    common = common.replace(new RegExp(`(\\{ id: ${id}, [^\\n]*host: ')[^']*(')`), `$1${host}$2`);
  }
  writeFileSync(commonPath, common);
  if (m) writeFileSync(htmlPath, html.replace(m[0], `${m[1]}${expectedSrc.join(' ')}`));
  console.log(`rewrote ${commonPath} and ${htmlPath}:\n  ${problems.join('\n  ')}\nreview the diff, then run again without --write`);
  process.exit(0);
}
if (problems.length) {
  console.log(`keytool hosts out of step with the chain registry:\n  ${problems.join('\n  ')}\n` +
    'fix web/keytool/tx-common.mjs EVM_CHAINS and the CSP in web/keytool/index.html (or run with --write)');
  process.exit(1);
}
console.log(`keytool hosts: ${EVM_CHAINS.length} EVM chains and the CSP match the registry (${expectedHosts.length} hosts)`);
