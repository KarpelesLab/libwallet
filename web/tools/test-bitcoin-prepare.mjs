#!/usr/bin/env node
// Runs the Bitcoin-family "prepare, show, then sign" flow in the built WASM
// module, the way a browser calls it: coin control, the four chains, and the
// refusal of a transaction edited after it was prepared. Offline: the coins
// and the fee rate are supplied, so no node is asked.
//   node web/tools/test-bitcoin-prepare.mjs [pkg dir, default web/pkg]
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

const results = [];
async function test(name, run) {
  try {
    await run();
    results.push(true);
    console.log(`ok    ${name}`);
  } catch (err) {
    results.push(false);
    console.log(`FAIL  ${name}\n      ${err.message}`);
  }
}
const refused = (promise, pattern) => assert.rejects(promise, err => pattern.test(err.message) || assert.fail(err.message));

const secrets = ['passwordone', 'passwordtwo', 'passwordthree'];
const wallet = await request('Wallet', 'POST', { Name: 'w', Curve: 'secp256k1', Keys: secrets.map(Key => ({ Type: 'Password', Key })) });
const keys = [0, 2].map(i => ({ Type: 'Password', Id: wallet.Keys[i].Id, Key: secrets[i] }));
const account = await request('Account', 'POST', { Wallet: wallet.Id, Type: 'bitcoin', Index: 0, Keys: keys });

const txo = (byte, vout) => `${byte.repeat(32)}:${vout}`;
const coins = script => [
  { txo: txo('11', 0), amount_sats: 80000, path: 'm/0/0', script, height: 5 },
  { txo: txo('22', 1), amount_sats: 50000, path: 'm/1/2', script, height: 6 },
  { txo: txo('33', 0), amount_sats: 9000, path: 'm/0/7', script, height: 0 },
];
const prepare = Transaction => request('Account:prepareTransaction', 'POST', { Id: account.Id, Transaction });
// The account's own address on a chain, to pay to.
const addressOn = async chain =>
  (await request('Account:addressFormats', 'POST', { Id: account.Id, Network: `bitcoin.${chain}` })).formats.find(f => f.default).address;

await test('account paths route to the same async handlers as flat requests', async () => {
  const Transaction = { ChainId: 'bitcoin', To: await addressOn('bitcoin'), Amount: 30000, FeeRate: 2, UTXOs: coins('p2wpkh') };
  const plan = await request(`Account/${account.Id}:prepareTransaction`, 'POST', { Transaction });
  assert.deepEqual(plan, await prepare(Transaction));
  const signed = await request(`Account/${account.Id}:signTransaction`, 'POST', { Keys: keys, Transaction: plan.Transaction });
  assert.match(signed.raw, /^0x/);
  for (const action of ['balance', 'prepareTransaction', 'listUTXOs', 'signAndSendTransaction']) {
    await refused(request(`Account/missing:${action}`, 'POST', {}), /account not found/i);
  }
});

await test('plans a send: one input, change, fee', async () => {
  const plan = await prepare({ ChainId: 'bitcoin', To: await addressOn('bitcoin'), Amount: 30000, FeeRate: 2, UTXOs: coins('p2wpkh') });
  const tx = plan.Transaction;
  assert.equal(tx.UTXOs.length, 1);
  assert.equal(tx.UTXOs[0].txo, txo('11', 0));
  assert.match(tx.UTXOs[0].address, /^bc1q/);
  const fee = (11 + 62 + 68) * 2;
  assert.deepEqual([plan.Amount, plan.Fee, plan.Change, plan.Total, plan.Available], [30000, fee, 80000 - 30000 - fee, 80000, 139000]);
  assert.equal(tx.Outputs[1].path, 'm/1/3');
  assert.equal(tx.Fee, fee);
});

await test('coin control: chosen inputs, excluded inputs, confirmed only, max', async () => {
  const base = { ChainId: 'bitcoin', To: await addressOn('bitcoin'), FeeRate: 2, UTXOs: coins('p2wpkh') };
  const chosen = await prepare({ ...base, Amount: 30000, Inputs: [txo('33', 0), txo('22', 1)] });
  assert.deepEqual(chosen.Transaction.UTXOs.map(u => u.txo), [txo('33', 0), txo('22', 1)]);
  const excluded = await prepare({ ...base, Amount: 30000, Exclude: [txo('11', 0)] });
  assert.deepEqual(excluded.Transaction.UTXOs.map(u => u.txo), [txo('22', 1)]);
  const max = await prepare({ ...base, Amount: 'max', ConfirmedOnly: true });
  assert.equal(max.Transaction.UTXOs.length, 2);
  assert.equal(max.Transaction.Outputs.length, 1);
  assert.equal(max.Amount + max.Fee, 130000);
  await refused(prepare({ ...base, Amount: 30000, Inputs: [txo('44', 0)] }), /not a spendable output/);
  await refused(prepare({ ...base, Amount: 30000, Inputs: [txo('33', 0)] }), /insufficient funds/);
});

for (const [ChainId, script, prefix] of [['bitcoin', 'p2wpkh', /^bc1q/], ['litecoin', 'p2wpkh', /^ltc1q/], ['dogecoin', 'p2pkh', /^D/], ['bitcoin-cash', 'p2pkh', /^(bitcoincash:)?q/]]) {
  await test(`${ChainId}: the prepared transaction signs as prepared`, async () => {
    const to = await addressOn(ChainId);
    assert.match(to, prefix);
    const plan = await prepare({ ChainId, To: to, Amount: 60000, FeeRate: 3, UTXOs: coins(script), Inputs: [txo('22', 1), txo('11', 0)] });
    if (ChainId === 'dogecoin') {
      // Legacy inputs: their amounts are not covered by the signature, so they
      // are signed only against their previous transactions (Transaction.PrevTxs),
      // which these made-up coins don't have.
      await refused(request('Account:signTransaction', 'POST', { Id: account.Id, Keys: keys, Transaction: plan.Transaction }), /previous transaction/);
      return;
    }
    const signed = await request('Account:signTransaction', 'POST', { Id: account.Id, Keys: keys, Transaction: plan.Transaction });
    assert.match(signed.raw, /^0x0[12]000000/);
    // Both inputs, in the planned order (txids are little-endian on the wire).
    const raw = signed.raw.slice(2);
    assert.ok(raw.indexOf('22'.repeat(32)) > 0 && raw.indexOf('22'.repeat(32)) < raw.indexOf('11'.repeat(32)));
    const edited = structuredClone(plan.Transaction);
    edited.Outputs[0].amount += 1;
    await refused(request('Account:signTransaction', 'POST', { Id: account.Id, Keys: keys, Transaction: edited }), /Transaction\.Fee/);
    // An address of another chain is not planned.
    const other = await addressOn(ChainId === 'dogecoin' ? 'litecoin' : 'dogecoin');
    await refused(prepare({ ChainId, To: other, Amount: 60000, FeeRate: 3, UTXOs: coins(script) }), /invalid .* address/);
  });
}

const failed = results.filter(ok => !ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
