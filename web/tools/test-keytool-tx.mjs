#!/usr/bin/env node
// Runs the KeyTool transaction requests (docs/keytool.md, "Transactions") in
// the built WASM module, offline: an EIP-1559 transaction signed from a held
// key (ethers.js vector), a Solana transfer with a separate fee payer signed
// by two held keys and a v0 transaction with a lookup table (@solana/web3.js
// vectors), and a Bitcoin transaction
// spending coins of two different held keys, signed directly and through a
// PSBT, and one shared with a watch-only xpub's owner. `fetch` is disabled throughout: nothing here may touch the network.
//   node web/tools/test-keytool-tx.mjs [pkg dir, default web/pkg]
// Expects the glue already patched by inject-entropy.mjs.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openSession } from '../examples/solana-sign.mjs';
import { parseCoins, confirmationFields, coinConfirmation, prevTxsFrom, planParams } from '../keytool/tx-bitcoin.mjs';
import { solSpec } from '../keytool/tx-solana.mjs';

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

await test('Solana: offline v0 build with one lookup table, from the page form (web3.js vector)', async () => {
  const a = await importHex(hex(fill(1)), 'ed25519', 'seed');
  const b = await importHex(hex(fill(2)), 'ed25519', 'seed');
  const A = a.Addresses.solana;
  const ataA = 'E4VbB7La8Gwfj9RuJHoAk7uZMkKNJsozVQmLh3HhByjR';
  const ataR = '4HmXCC1ZUwewRgZReE8Y5kk9aBqqZ6VnutFDvumMquwc';
  const table = [b58(fill(0x66)), b58(fill(0x33)), ataR, ataA, b58(fill(0x44)), b58(fill(0x55)),
    '11111111111111111111111111111111', 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', A];
  const form = {
    feePayer: b.Addresses.solana, blockhashMode: 'recent', recentBlockhash: b58(fill(7)), version: 'v0',
    tables: [{ account: b58(fill(0x99)), addresses: table.join('\n') }],
    instructions: [
      { type: 'transfer', from: A, to: b58(fill(0x33)), amount: '0.001' },
      { type: 'tokenTransfer', owner: A, to: b58(fill(0x55)), mint: b58(fill(0x44)), amount: '1.5', decimals: '6', tokenProgram: 'spl-token', createAta: true },
    ],
  };
  // ALT_TX in rust/src/txbuild/solana/tests.rs (@solana/web3.js 1.99.0, compileToV0Message)
  const expected = '02a44897f0474122fd66114828520c07fec3234fac30b2d58f1b7ce3b6366be422861b0fe9395c058163d6f08961a747e58b227467529b324ba94edf775c73db0b185e317d750adb98711e3d627e1e8072be548733b4502ac907909960a9913bced0b8ebf37b41656e83220d512d0ad5af535f3262bf784c8418f91e3284c48c0580020003058139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3948a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c00000000000000000000000000000000000000000000000000000000000000008c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f85906ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9070707070707070707070707070707070707070707070707070707070707070703020201050c0200000040420f0000000000030600060809020401010404070906010a0c60e31600000000000601999999999999999999999999999999999999999999999999999999999999999903010203020504';
  const out = await kt('solBuild', { Session, Tx: solSpec(form) });
  assert.equal(hex(Buffer.from(out.Transaction.transaction, 'base64')), expected);
  assert.equal(out.Transaction.preview.version, 0);
  assert.equal(out.Transaction.preview.instructions[0].info.to, b58(fill(0x33)));
  // Empty addresses: refused offline, left for prepare to fetch.
  const empty = { ...form, tables: [{ account: b58(fill(0x99)), addresses: '' }] };
  assert.throws(() => solSpec(empty), /addresses are empty/);
  assert.deepEqual(solSpec(empty, { forPrepare: true }).addressLookupTables, [{ account: b58(fill(0x99)) }]);
  assert.equal(solSpec({ ...form, version: 'legacy' }).addressLookupTables, undefined);
  // Inspecting the message resolves the lookups only with the table given.
  const bare = await kt('solInspect', { Transaction: out.Transaction.message });
  assert.match(bare.Transaction.preview.instructions[0].info.to, /^lookup:/);
  const resolved = await kt('solInspect', { Transaction: out.Transaction.message, AddressLookupTables: solSpec(form).addressLookupTables });
  assert.equal(resolved.Transaction.preview.instructions[0].info.to, b58(fill(0x33)));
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

/** The unsigned network serialization of a plan (no scriptSig, no witness). */
function unsignedRaw(plan) {
  const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
  const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
  const parts = [u32(plan.Version), Buffer.from([plan.Inputs.length])];
  for (const i of plan.Inputs) {
    const [id, vout] = i.txo.split(':');
    parts.push(Buffer.from(id, 'hex').reverse(), u32(Number(vout)), Buffer.from([0]), u32(i.sequence));
  }
  parts.push(Buffer.from([plan.Outputs.length]));
  for (const o of plan.Outputs) {
    const spk = Buffer.from(o.script_pubkey, 'hex');
    parts.push(u64(o.amount), Buffer.from([spk.length]), spk);
  }
  parts.push(u32(plan.Locktime));
  return Buffer.concat(parts).toString('hex');
}

await test('Bitcoin: btcTxid keys previous transactions offline, signed or not', async () => {
  const k1 = await importHex(hex(fill(0x11)), 'secp256k1');
  const txo = n => `${n.toString(16).padStart(2, '0').repeat(32)}:${n}`;
  const { Plan } = await kt('btcPlan', {
    Session,
    Tx: {
      ChainId: 'bitcoin', FeeRate: 2,
      UTXOs: [{ txo: txo(3), amount_sats: 90000, key: k1.Id, script: 'p2wpkh', confirmed: true }],
      Outputs: [{ address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', amount: 40000 }],
      Change: { key: k1.Id, script: 'p2tr' },
    },
  });
  const signed = await kt('btcSign', { Session, Plan });
  const raw = unsignedRaw(Plan);
  const u = await kt('btcTxid', { ChainId: 'bitcoin', Raw: raw });
  assert.equal(u.Txid, signed.Signed.Txid, 'a native segwit input leaves the txid as it was unsigned');
  assert.deepEqual(u.UnsignedInputs, [0]);
  const s = await kt('btcTxid', { Raw: signed.Signed.Raw });
  assert.equal(s.Txid, signed.Signed.Txid);
  assert.equal(s.Wtxid, signed.Signed.Wtxid);
  assert.equal(s.Segwit, true);
  // the page's reader: hex lines keyed by btcTxid, or a JSON object as it is
  const txidOf = async h => (await kt('btcTxid', { ChainId: 'bitcoin', Raw: h })).Txid;
  const prev = await prevTxsFrom(`${raw}\n0x${signed.Signed.Raw.toUpperCase()}`, txidOf);
  assert.deepEqual(prev, { [u.Txid]: signed.Signed.Raw.toLowerCase() }, 'one txid; the later line wins');
  assert.deepEqual(await prevTxsFrom(JSON.stringify({ [u.Txid.toUpperCase()]: raw }), txidOf), { [u.Txid]: raw });
  await assert.rejects(prevTxsFrom('nothex', txidOf), /raw hex/);
  await assert.rejects(kt('btcTxid', { Raw: raw + '00' }), /transaction/);
});

await test('Bitcoin: online-only requests stay online (btcTipHeight, evmBlockNumber, solSlot)', async () => {
  await assert.rejects(kt('btcTipHeight', { ChainId: 'bitcoin' }), /network access attempted|fetch|network/i);
  await assert.rejects(kt('evmBlockNumber', { ChainId: 1 }), /network access attempted|fetch|network/i);
  await assert.rejects(kt('solSlot', {}), /network access attempted|fetch|network/i);
  const d = await kt('evmDefaultRpc', { ChainIds: [1, 8453] });
  assert.ok(d.Rpcs.every(r => r.Rpc.startsWith('https://')), JSON.stringify(d));
});

await test('Bitcoin: pasted coins carry their confirmation, or it stays unknown', async () => {
  const k1 = await importHex(hex(fill(0x11)), 'secp256k1');
  const addr = k1.Addresses['bitcoin:p2wpkh'];
  const resolve = a => (a === addr ? { key: k1.Id } : null);
  const id = n => n.toString(16).padStart(2, '0').repeat(32);
  const coins = parseCoins([
    `${id(1)}:0 1000 ${addr}`,
    `${id(2)}:0 2000 ${addr} 812000`,
    `${id(3)}:0 3000 ${addr} 0`,
    `${id(4)}:0 4000 ${addr} conf=3`,
    `${id(5)}:0 5000 ${addr} unconfirmed`,
    `${id(6)}:0 6000 ${addr} confirmed`,
  ].join('\n'), { resolve });
  assert.deepEqual(coins.map(c => [c.height, c.confirmations, c.confirmed]), [
    [undefined, undefined, undefined], [812000, undefined, undefined], [0, undefined, undefined],
    [undefined, 3, undefined], [undefined, undefined, false], [undefined, undefined, true],
  ]);
  assert.deepEqual(coins.map(c => coinConfirmation(c).state), ['unknown', 'confirmed', 'unconfirmed', 'confirmed', 'unconfirmed', 'confirmed']);
  assert.equal(coinConfirmation(coins[1], '812009').label, '10 confirmations');
  assert.equal(coinConfirmation(coins[0], '812009').label, 'confirmation unknown');
  // the user's say for coins that say nothing
  assert.equal(parseCoins(`${id(1)}:0 1000 ${addr}`, { resolve, confirmed: 'yes' })[0].confirmed, true);
  assert.equal(parseCoins(`${id(1)}:0 1000 ${addr} 7`, { resolve, confirmed: 'no' })[0].confirmed, undefined, 'a coin that says keeps its own');
  // JSON: node, explorer (Esplora status) and plain fields
  const j = parseCoins(JSON.stringify([
    { txo: `${id(7)}:1`, amount_sats: 7000, address: addr, confirmations: 0 },
    { txid: id(8), vout: 2, value: 8000, address: addr, status: { confirmed: true, block_height: 800000 } },
    { txo: `${id(9)}:0`, amount: '9000', key: k1.Id, script: 'p2wpkh' },
  ]), { resolve });
  assert.deepEqual(j.map(c => [c.txo.slice(-2), c.amount_sats, c.height, c.confirmations, c.confirmed]), [
    ['…:1'.slice(-2), '7000', undefined, 0, undefined], [':2', '8000', 800000, undefined, true], [':0', '9000', undefined, undefined, undefined],
  ]);
  assert.throws(() => parseCoins(JSON.stringify([{ txo: `${id(7)}:1`, amount_sats: 1, key: 'x', confirmed: 'yes' }])), /true or false/);
  assert.throws(() => confirmationFields({ confirmed: false, confirmations: 2 }), /disagree/);

  // through the planner: ConfirmedOnly never takes an unknown coin for confirmed
  const state = {
    chain: 'bitcoin', unit: 'base', confirmedOnly: true,
    coins: [{ coin: coins[0], mode: 'auto' }],
    outputs: [{ address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', amount: '500' }],
    fee: { mode: 'rate', value: '1' }, change: { mode: 'none' }, antiFeeSniping: false,
  };
  state.coins[0].coin = { ...coins[0], amount_sats: '100000' };
  await assert.rejects(kt('btcPlan', { Session, ...planParams(state) }), /unknown/);
  state.confirmedOnly = false;
  const { Plan, Preview } = await kt('btcPlan', { Session, ...planParams(state) });
  assert.equal(Plan.Inputs[0].confirmed, undefined);
  assert.equal(Plan.Inputs[0].height, undefined);
  assert.ok(Preview.Warnings.some(w => w.code === 'confirmation_unknown'));
  state.coins[0].coin = { ...coins[5], amount_sats: '100000' };
  state.confirmedOnly = true;
  const ok = await kt('btcPlan', { Session, ...planParams(state) });
  assert.equal(ok.Plan.Inputs[0].confirmed, true);
  assert.ok(!ok.Preview.Warnings.some(w => w.code === 'confirmation_unknown' || w.code === 'unconfirmed_inputs'));
});

await test('Dogecoin: a change under the 0.01 DOGE dust limit is left to the fee', async () => {
  const k1 = await importHex(hex(fill(0x11)), 'secp256k1');
  const { Keys } = await kt('addresses', { Session, Key: k1.Id, Chains: ['dogecoin'] });
  const doge = Keys[0].Addresses.find(a => a.Kind === 'p2pkh').Address;
  const plan = async amount => (await kt('btcPlan', {
    Session,
    Tx: {
      ChainId: 'dogecoin', FeeRate: 1, Change: { key: k1.Id, script: 'p2pkh' },
      UTXOs: [{ txo: `${'0d'.repeat(32)}:0`, amount_sats: 100000000, key: k1.Id, script: 'p2pkh', confirmed: true }],
      Outputs: [{ address: doge, amount }],
    },
  })).Plan;
  const p = await plan(99000000);
  assert.equal(p.Outputs.length, 1, '1 DOGE less the fee is under 0.01 DOGE of change: left to the fee');
  assert.equal(p.Fee, 1000000);
  assert.equal((await plan(98000000)).Outputs.length, 2);
});

await test('Bitcoin: a held key and a watch-only xpub child, co-signed through a PSBT', async () => {
  const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const zpub = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
  const mine = await importHex(hex(fill(0x11)), 'secp256k1');
  const w = (await kt('import', { Session, Type: 'watch', Key: `[73c5da0a/84'/0'/0']${zpub}`, Range: { Count: 1 }, Label: 'theirs' })).Keys[0];
  assert.equal(w.Watch, true);
  assert.equal(w.KeyType, 'watch');
  assert.equal(w.Addresses['bitcoin:p2wpkh'], 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  assert.deepEqual(w.Source.Bip32, { Fingerprint: '73c5da0a', Path: "m/84'/0'/0'/0/0" });
  await assert.rejects(kt('export', { Session, Key: w.Id, Format: 'hex' }), /watch-only/);
  const txo = n => `${n.toString(16).padStart(2, '0').repeat(32)}:0`;
  const { Plan, Preview } = await kt('btcPlan', {
    Session,
    Tx: {
      ChainId: 'bitcoin', FeeRate: 2, Change: { key: mine.Id, script: 'p2wpkh' },
      UTXOs: [
        { txo: txo(0x31), amount_sats: 40000, key: mine.Id, script: 'p2wpkh', confirmed: true },
        { txo: txo(0x32), amount_sats: 50000, address: w.Addresses['bitcoin:p2wpkh'], confirmed: true },
      ],
      Outputs: [{ address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', amount: 85000 }],
    },
  });
  const wi = Plan.Inputs.findIndex(i => i.key === w.Id);
  assert.deepEqual(Plan.Inputs[wi].bip32, { fingerprint: '73c5da0a', path: "m/84'/0'/0'/0/0" });
  assert.equal(Preview.Inputs[wi].watch_only, true);
  assert.equal(Preview.Inputs[wi].signer, 'watch-only (someone else signs)');
  assert.ok(Preview.Warnings.some(x => x.code === 'watch_only_inputs'));
  // signing here: a PSBT with only the held input signed
  const part = await kt('btcSign', { Session, Plan });
  assert.equal(part.Partial, true);
  assert.deepEqual(part.SignedInputs, [{ input: 1 - wi, key: mine.Id }]);
  assert.deepEqual(part.UnsignedInputs.map(u => [u.input, u.key]), [[wi, w.Id]]);
  await assert.rejects(kt('btcPsbtSign', { Session, Psbt: part.Psbt, Keys: [w.Id] }), /watch-only/);
  // the owner, in a session of their own, completes it
  const other = (await kt('open')).Session;
  await kt('import', { Session: other, Type: 'mnemonic', Mnemonic: ABANDON, Path: "m/84'/0'/0'/0/0" });
  const done = await kt('btcPsbtSign', { Session: other, Psbt: part.Psbt, ChainId: 'bitcoin' });
  assert.equal(done.Signed.length, 1);
  assert.equal(done.Preview.Complete, false, 'signed, not yet finalized');
  const fin = await kt('btcPsbtFinalize', { Psbt: done.Psbt, Extract: true });
  assert.equal(fin.Finalized, 2);
  assert.equal(fin.Signed.Fee, Plan.Fee);
  assert.equal(fin.Signed.Txid, Preview.Txid);
  await kt('close', { Session: other });
});

assert.equal((await kt('close', { Session })).Closed, true);

const failed = results.filter(ok => !ok).length;
console.log(failed ? `\n${failed} of ${results.length} failed` : `\nkeytool-tx: all ${results.length} passed`);
process.exit(failed ? 1 : 0);
