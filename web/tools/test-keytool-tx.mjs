#!/usr/bin/env node
// Runs the KeyTool transaction requests (docs/keytool.md, "Transactions") in
// the built WASM module, offline: an EIP-1559 transaction signed from a held
// key (ethers.js vector), a Solana transfer with a separate fee payer signed
// by two held keys (@solana/web3.js vector), and a Bitcoin transaction
// spending coins of two different held keys, signed directly and through a
// PSBT. `fetch` is disabled throughout: nothing here may touch the network.
//   node web/tools/test-keytool-tx.mjs [pkg dir, default web/pkg]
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
const kt = (action, params = {}) => request(`KeyTool:${action}`, 'POST', params);

// Offline means offline.
globalThis.fetch = () => {
  throw new Error('network access attempted by an offline KeyTool request');
};

const results = [];
async function test(name, run) {
  try {
    await run();
    results.push(true);
    console.log(`ok    ${name}`);
  } catch (err) {
    results.push(false);
    console.log(`FAIL  ${name}\n      ${err.stack || err.message}`);
  }
}

const hex = b => Buffer.from(b).toString('hex');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58(bytes) {
  let n = BigInt('0x' + (hex(bytes) || '0'));
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = '1' + out;
  }
  return out;
}
const fill = (b, n = 32) => new Uint8Array(n).fill(b);

const { Session } = await kt('open');
const importHex = async (key, curve, format) =>
  (await kt('import', { Session, Key: key, Curve: curve, ...(format ? { Format: format } : {}) })).Keys[0];

await test('EVM: EIP-1559 transaction from a held key (ethers.js random-2)', async () => {
  const k = await importHex('a248ca1e9bd9c10fb163baefd567da6658f7419f3b7ec8bb13800ef2c546cdc9', 'secp256k1');
  const tx = {
    chainId: '0xac9f74e3', type: 'eip1559', nonce: 15, gasLimit: '0x331bce0f90',
    maxFeePerGas: '0x58e8d1dda1', maxPriorityFeePerGas: '0x91bcff',
    to: '0xD0F118AFa9C2c9cc50F10d94cCC1cbDda2758b36', value: '0x91e32e2f5a', data: '0xe0d1a7227d34c2ca72e3c0',
    accessList: [{ address: '0x032f5546f1B932555cB43e2b16C844d118078430', storageKeys: [] }],
  };
  const signed = await kt('evmSign', { Session, Tx: { ...tx, key: k.Id } });
  assert.equal(
    signed.Signed.raw,
    '0x02f89884ac9f74e30f8391bcff8558e8d1dda185331bce0f9094d0f118afa9c2c9cc50f10d94ccc1cbdda2758b368591e32e2f5a8be0d1a7227d34c2ca72e3c0d7d694032f5546f1b932555cb43e2b16c844d118078430c001a0e97853a3f394ebb19b1a152324c7f3f7ffde2e2a0dfa295dc61f8788dcfebe00a02f0c9626e967c4494ccd02f4e60c840ecce64216438f051efa95f0b8f196f7c9',
  );
  assert.equal(signed.Signed.from, k.Addresses.evm);
  assert.equal(signed.Preview.from, k.Addresses.evm);
  assert.equal(signed.Rpc, undefined);
  // named by address, the same bytes
  const byAddr = await kt('evmSign', { Session, Tx: { ...tx, key: k.Addresses.evm } });
  assert.equal(byAddr.Signed.raw, signed.Signed.raw);
  // prepare gives the hash an external signer signs
  const p = await kt('evmPrepare', { Session, Tx: { ...tx, key: k.Id } });
  assert.equal(p.Unsigned.signingHash, signed.Signed.signingHash);
});

await test('Solana: transfer with a separate fee payer, two held signers (web3.js vector)', async () => {
  const a = await importHex(hex(fill(1)), 'ed25519', 'seed');
  const b = await importHex(hex(fill(2)), 'ed25519', 'seed');
  const spec = {
    feePayer: b.Addresses.solana,
    recentBlockhash: b58(fill(7)),
    instructions: [{ type: 'transfer', from: a.Addresses.solana, to: b58(fill(0x33)), lamports: 42 }],
  };
  const expected =
    '02ba9848e877b02d22951924830f321dc2f934848f8fcbe044ab31ccf7d034ddc7d43b350931521b02d96837ab4bcd36d530438c1e51826e569c170e766a01500d2d9bfd129128a38af5ac7ef547eb5c23b23cbdf348a214e9ecbd408d3926af79e6c381b6fca6b6b74297aa21ee980fa2e187c7cf384bd9acce62a539fb007a08020001048139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c33333333333333333333333333333333333333333333333333333333333333330000000000000000000000000000000000000000000000000000000000000000070707070707070707070707070707070707070707070707070707070707070701030201020c020000002a00000000000000';
  const out = await kt('solBuild', { Session, Tx: { ...spec, signers: [a.Id, b.Addresses.solana] } });
  assert.equal(hex(Buffer.from(out.Transaction.transaction, 'base64')), expected);
  assert.equal(out.Transaction.complete, true);
  assert.deepEqual(out.Transaction.signedBy.map(s => s.key), [a.Id, b.Id]);
  // partly signed, then completed by the other key
  const part = await kt('solBuild', { Session, Tx: spec, Signers: [a.Id] });
  assert.deepEqual(part.Transaction.missingSigners, [b.Addresses.solana]);
  const done = await kt('solSign', { Session, Transaction: part.Transaction.transaction, Signers: [b.Id] });
  assert.equal(hex(Buffer.from(done.Transaction.transaction, 'base64')), expected);
});

await test('Bitcoin: one transaction spending coins of two held keys, direct and through a PSBT', async () => {
  const k1 = await importHex(hex(fill(0x11)), 'secp256k1');
  const k2 = await importHex(hex(fill(0x22)), 'secp256k1');
  const txo = n => `${n.toString(16).padStart(2, '0').repeat(32)}:${n}`;
  const tx = {
    ChainId: 'bitcoin',
    UTXOs: [
      { txo: txo(1), amount_sats: 60000, key: k1.Id, script: 'p2wpkh', height: 100 },
      { txo: txo(2), amount_sats: 70000, address: k2.Addresses['bitcoin:p2tr'], height: 100 },
    ],
    Outputs: [{ address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', amount: 100000 }],
    FeeRate: 2,
  };
  await assert.rejects(kt('btcPlan', { Session, Tx: tx }), /Change required/);
  tx.Change = { key: k1.Addresses['bitcoin:p2wpkh'], script: 'p2wpkh' };
  const { Plan, Preview } = await kt('btcPlan', { Session, Tx: tx, Height: 800000 });
  assert.equal(Plan.Inputs.length, 2);
  assert.deepEqual(new Set(Plan.Inputs.map(i => i.key)), new Set([k1.Id, k2.Id]));
  assert.ok(Plan.Locktime >= 799901 && Plan.Locktime <= 800000, `anti-fee-sniping locktime ${Plan.Locktime}`);
  assert.ok(Preview.Warnings.some(w => w.code === 'common_ownership'));
  const change = Plan.Outputs.find(o => o.kind === 'change');
  assert.equal(change.address, k1.Addresses['bitcoin:p2wpkh']);

  const signed = await kt('btcSign', { Session, Plan });
  assert.match(signed.Signed.Txid, /^[0-9a-f]{64}$/);
  assert.equal(signed.Signed.Fee, Plan.Fee);
  assert.ok(signed.Signed.FeeRate >= 2);

  const psbt = await kt('btcPsbt', { Plan });
  const s1 = await kt('btcPsbtSign', { Session, Psbt: psbt.Psbt, Keys: [k1.Id] });
  const s2 = await kt('btcPsbtSign', { Session, Psbt: psbt.Psbt, Keys: [k2.Addresses['bitcoin:p2tr']] });
  const both = await kt('btcPsbtCombine', { Psbts: [s1.Psbt, s2.Psbt] });
  const fin = await kt('btcPsbtFinalize', { Psbt: both.Psbt, Extract: true });
  assert.equal(fin.Signed.Txid, signed.Signed.Txid);
});

assert.equal((await kt('close', { Session })).Closed, true);

const failed = results.filter(ok => !ok).length;
console.log(failed ? `\n${failed} of ${results.length} failed` : `\nkeytool-tx: all ${results.length} passed`);
process.exit(failed ? 1 : 0);
