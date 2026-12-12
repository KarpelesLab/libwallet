// Solana transactions in the key tool (docs/keytool.md, "Solana"): a fee
// payer (any held Ed25519 key, or someone else), a list of instructions to
// add, remove and reorder, a recent blockhash or a durable nonce; build a
// signed or partly signed transaction, sign an existing one, add signatures
// made elsewhere, inspect anything. Legacy or v0 messages; a v0 message loads
// accounts from address lookup tables, whose addresses are pasted or fetched.
// Prepare, simulate, send and fetching a table are online and only run when
// pressed.

import {
  MODCHAIN_HOST, toBase, fromBase, group, el, button, input, textarea, select, setOptions, checkbox, field, row, stack,
  errorLine, hint, note, subhead, details, buttons, busy, outBlock, kvList, warningList, mono, keyName, keyLabel,
  rpcChooser, lines,
} from './tx-common.mjs';

const SOL_DECIMALS = 9;

export const INSTRUCTIONS = {
  transfer: 'SOL transfer',
  tokenTransfer: 'Token transfer',
  memo: 'Memo',
  computeUnitLimit: 'Compute unit limit',
  computeUnitPrice: 'Compute unit price (priority fee)',
  raw: 'Raw instruction',
};

// --- Pure payload builders (tested in Node) ----------------------------------------

const t = v => String(v ?? '').trim();
const need = (v, what) => { if (!t(v)) throw new Error(`${what} is empty.`); return t(v); };

/** One instruction of the form, {type, ...text fields} → the engine's instruction spec. */
export function instructionSpec(ix, n) {
  const at = `Instruction ${n} (${INSTRUCTIONS[ix.type] || ix.type})`;
  try {
    switch (ix.type) {
      case 'transfer':
        return { type: 'transfer', from: need(ix.from, 'From'), to: need(ix.to, 'To'), lamports: toBase(need(ix.amount, 'Amount'), SOL_DECIMALS) };
      case 'tokenTransfer': {
        const out = { type: 'tokenTransfer', owner: need(ix.owner, 'Owner'), to: need(ix.to, 'Recipient wallet'), mint: need(ix.mint, 'Mint') };
        const amount = need(ix.amount, 'Amount');
        if (t(ix.decimals)) {
          if (!/^\d+$/.test(t(ix.decimals)) || Number(t(ix.decimals)) > 19) throw new Error('Decimals: 0 to 19.');
          out.decimals = Number(t(ix.decimals));
          toBase(amount, out.decimals); // exact, or an error now
        } else toBase(amount, 19);
        out.amount = amount;
        if (ix.tokenProgram) out.tokenProgram = ix.tokenProgram;
        out.createRecipientAta = !!ix.createAta;
        return out;
      }
      case 'memo':
        return { type: 'memo', text: need(ix.text, 'Text') };
      case 'computeUnitLimit': {
        const u = need(ix.units, 'Units');
        if (!/^\d+$/.test(u) || Number(u) > 1_400_000) throw new Error('Units: 0 to 1 400 000.');
        return { type: 'computeUnitLimit', units: Number(u) };
      }
      case 'computeUnitPrice': {
        const p = need(ix.microLamports, 'Price');
        if (!/^\d+$/.test(p)) throw new Error('Price: a whole number of micro-lamports per compute unit.');
        return { type: 'computeUnitPrice', microLamports: p };
      }
      case 'raw': {
        const accounts = lines(ix.accounts).map(l => {
          const [pubkey, ...flags] = l.split(/[\s,]+/);
          const f = new Set(flags.map(x => x.toLowerCase()));
          return { pubkey, signer: f.has('signer') || f.has('s'), writable: f.has('writable') || f.has('w') };
        });
        return { type: 'raw', programId: need(ix.programId, 'Program id'), accounts, data: t(ix.data), encoding: ix.encoding || 'hex' };
      }
      default:
        throw new Error('unknown instruction');
    }
  } catch (e) {
    throw new Error(`${at}: ${e.message}`);
  }
}

/**
 * Lookup tables of the form, [{account, addresses: text, one per line}] → the
 * spec's addressLookupTables. `forPrepare` leaves out empty address lists
 * (prepare fetches them).
 */
export function tablesSpec(tables, { forPrepare = false } = {}) {
  const seen = new Set();
  return (tables || []).map((tb, i) => {
    const at = `Lookup table ${i + 1}`;
    const account = t(tb.account);
    if (!account) throw new Error(`${at}: the table address is empty.`);
    if (seen.has(account)) throw new Error(`${at}: ${account} is listed twice.`);
    seen.add(account);
    const addresses = lines(tb.addresses).map(l => l.trim()).filter(Boolean);
    if (addresses.length > 256) throw new Error(`${at}: ${addresses.length} addresses (a table holds at most 256).`);
    if (addresses.length) return { account, addresses };
    if (forPrepare) return { account };
    throw new Error(`${at}: the addresses are empty: paste them (one per line, index 0 first), or fetch them online.`);
  });
}

/**
 * The engine's message spec for a form state:
 * {feePayer, blockhashMode: recent|nonce, recentBlockhash, nonce: {account, authority, value},
 *  version: legacy|v0, tables: [{account, addresses}], instructions: [{type, …}]}.
 * `forPrepare` allows a missing blockhash / nonce value / table addresses.
 */
export function solSpec(s, { forPrepare = false } = {}) {
  const spec = { feePayer: need(s.feePayer, 'Fee payer'), instructions: [] };
  if (s.blockhashMode === 'nonce') {
    spec.nonce = { account: need(s.nonce.account, 'Nonce account'), authority: need(s.nonce.authority, 'Nonce authority') };
    if (t(s.nonce.value)) spec.nonce.value = t(s.nonce.value);
    else if (!forPrepare) throw new Error('Nonce value is empty: enter the nonce account’s current value, or fetch it online.');
  } else if (t(s.recentBlockhash)) spec.recentBlockhash = t(s.recentBlockhash);
  else if (!forPrepare) throw new Error('Recent blockhash is empty: enter one, or fetch it online.');
  spec.instructions = s.instructions.map((ix, i) => instructionSpec(ix, i + 1));
  if (!spec.instructions.length) throw new Error('Add at least one instruction.');
  if (s.version === 'v0') {
    spec.version = 'v0';
    const tables = tablesSpec(s.tables, { forPrepare });
    if (tables.length) spec.addressLookupTables = tables;
  }
  return spec;
}

/** The Signers parameter: auto (left out), the selected keys, or none ([]). */
export function signersParam(mode, selected) {
  if (mode === 'none') return { Signers: [] };
  if (mode === 'selected') {
    if (!selected.length) throw new Error('Tick the keys to sign with, or choose another signing option.');
    return { Signers: selected };
  }
  return {};
}

// --- The pane ------------------------------------------------------------------------------

let api = null;
let slots = null;
let ui = null;

export async function mount(s, a) {
  slots = s;
  api = a;
  build();
  api.onKeysChanged(() => { if (ui) refreshKeys(); });
  if (api.onNetChanged) api.onNetChanged(() => ui && ui.rpc.render());
}

export function reset() {
  if (slots) build();
}

const solText = lamports => `${fromBase(String(lamports), SOL_DECIMALS)} SOL · ${group(lamports)} lamports`;
const heldSol = () => api.keys().filter(k => k.Addresses?.solana);

function build() {
  ui = { list: [] };
  const form = el('div', 'stack gap-18');

  // Held addresses as suggestions for every address field.
  ui.datalist = el('datalist');
  ui.datalist.id = `ktsol-held-${Math.random().toString(36).slice(2)}`;

  ui.payer = select([]);
  ui.payerOther = input({ mono: true, placeholder: 'Fee payer address (base58)' });
  ui.payerOtherField = field('Fee payer address', ui.payerOther, 'Someone else pays: the transaction is partly signed until they sign it.');
  ui.payer.addEventListener('change', () => { ui.payerOtherField.hidden = ui.payer.value !== 'other'; });
  form.append(ui.datalist, field('Fee payer', ui.payer, 'Pays the fee and signs first. It can be a different key from the sender.'), ui.payerOtherField);

  // Instructions
  ui.ixList = el('ol', 'kt-ix-list');
  ui.addType = select(Object.entries(INSTRUCTIONS));
  const add = button('btn ghost sm', 'Add', () => addInstruction(ui.addType.value));
  const adder = el('div', 'kt-adder');
  adder.append(ui.addType, add);
  ui.addType.setAttribute('aria-label', 'Instruction to add');
  form.append(stack(12, subhead('Instructions'), ui.ixList, adder));

  // Message version and lookup tables
  ui.version = select([['legacy', 'Legacy'], ['v0', 'v0 (address lookup tables)']], { value: 'legacy' });
  ui.version.addEventListener('change', versionChanged);
  ui.tables = [];
  ui.tableList = el('ol', 'kt-ix-list');
  ui.tableAdd = button('btn ghost sm', 'Add a lookup table', () => addTable());
  ui.v0Box = stack(12,
    note('Signers, the fee payer and programs stay in the message; every other account a table holds is loaded from the first table that has it. A table with none of them is left out.'),
    ui.tableList, ui.tableAdd);
  form.append(stack(12, subhead('Message'), field('Format', ui.version), ui.v0Box));

  // Blockhash / nonce
  ui.bhMode = select([['recent', 'Recent blockhash (expires in about a minute)'], ['nonce', 'Durable nonce (never expires)']], { value: 'recent' });
  ui.blockhash = input({ mono: true, placeholder: 'base58' });
  ui.nonceAccount = input({ mono: true, placeholder: 'Nonce account' });
  ui.nonceAuthority = input({ mono: true, placeholder: 'Nonce authority' });
  ui.nonceValue = input({ mono: true, placeholder: 'Current nonce value (base58)' });
  for (const i of [ui.nonceAccount, ui.nonceAuthority]) i.setAttribute('list', ui.datalist.id);
  ui.bhRecent = field('Recent blockhash', ui.blockhash);
  ui.bhNonce = stack(12,
    note('AdvanceNonceAccount goes first, and the nonce value stands in for the blockhash.'),
    field('Nonce account', ui.nonceAccount), field('Nonce authority', ui.nonceAuthority), field('Nonce value', ui.nonceValue));
  ui.bhMode.addEventListener('change', bhChanged);
  ui.prepErr = errorLine();
  ui.prepBtn = button('btn ghost sm', 'Fetch the blockhash, nonce, token details and empty lookup tables (online)', prepare);
  ui.prepOut = el('div', 'stack gap-6');
  form.append(stack(12, subhead('Blockhash'), field('Anchor', ui.bhMode), ui.bhRecent, ui.bhNonce,
    hint('Online, the node fills what is empty: the blockhash or nonce value, rents, each token’s decimals and program, and (v0) the addresses of lookup tables. It sees every address in the transaction.'),
    ui.prepBtn, ui.prepErr, ui.prepOut));

  // Signers
  ui.signMode = select([['auto', 'Every key here the transaction needs'], ['selected', 'Only the keys ticked below'], ['none', 'Nobody (unsigned)']], { value: 'auto' });
  ui.signKeys = el('div', 'stack gap-6');
  ui.signMode.addEventListener('change', () => { ui.signKeys.hidden = ui.signMode.value !== 'selected'; });
  form.append(stack(12, subhead('Sign with'), field('Signers', ui.signMode), ui.signKeys));

  ui.err = errorLine();
  ui.buildBtn = button('btn primary block', 'Build and sign', buildTx);
  form.append(ui.err, ui.buildBtn);

  ui.review = el('div', 'stack gap-14');
  ui.output = el('div', 'stack gap-14');
  ui.tools = buildTools();
  ui.rpc = rpcChooser('solana', () => MODCHAIN_HOST, api);
  slots.form.replaceChildren(form);
  slots.review.replaceChildren(ui.review);
  slots.output.replaceChildren(ui.output, ui.tools);
  const online = el('div', 'stack gap-8');
  online.append(subhead('Node'), ui.rpc.node);
  slots.online.replaceChildren(online);

  refreshKeys();
  bhChanged();
  versionChanged();
  ui.signKeys.hidden = true;
  addInstruction('transfer');
}

function versionChanged() {
  ui.v0Box.hidden = ui.version.value !== 'v0';
}

// --- Lookup tables ---------------------------------------------------------------------------

function addTable() {
  const card = el('li', 'kt-ix');
  const entry = { card };
  const head = el('div', 'kt-ix-head');
  const remove = button('copy', 'Remove', () => { ui.tables = ui.tables.filter(x => x !== entry); card.remove(); });
  const btns = el('div', 'kt-addr-btns');
  btns.append(remove);
  head.append(el('strong', '', 'Lookup table'), btns);
  entry.account = input({ mono: true, placeholder: 'Table address (base58)' });
  entry.addresses = textarea({ rows: 4, placeholder: 'The table’s addresses, one per line, index 0 first' });
  const err = errorLine();
  entry.info = hint('');
  const fetchBtn = button('btn ghost sm', 'Fetch the addresses (online)', () => busy(fetchBtn, 'Asking the node…', err, () => fetchTable(entry)));
  card.append(head, field('Table', entry.account), field('Addresses', entry.addresses, 'Empty: Fetch, or the online fill above, reads them from the node.'), fetchBtn, err, entry.info);
  entry.read = () => ({ account: entry.account.value, addresses: entry.addresses.value });
  ui.tables.push(entry);
  ui.tableList.append(card);
  return entry;
}

async function fetchTable(entry) {
  const Account = entry.account.value.trim();
  if (!Account) throw new Error('Enter the table address first.');
  const params = { Account, ...ui.rpc.params() };
  api.requireOnline('Fetching the lookup table');
  const r = await api.call('KeyTool:solLookupTable', params);
  const tb = r.Table;
  entry.addresses.value = tb.addresses.join('\n');
  const state = tb.active ? 'active' : `being deactivated since slot ${tb.deactivationSlot}`;
  const auth = tb.authority ? `authority ${tb.authority}` : 'frozen (no authority)';
  entry.info.textContent = `${tb.addresses.length} addresses · ${state} · ${auth}`;
  entry.info.className = tb.active ? 'kt-hint' : 'kt-hint bad';
}

/** Tables with addresses, to resolve a v0 message's lookups when inspecting or signing. */
function knownTables() {
  if (ui.version.value !== 'v0') return {};
  const tables = ui.tables.map(x => x.read()).filter(x => t(x.account) && t(x.addresses));
  return tables.length ? { AddressLookupTables: tablesSpec(tables) } : {};
}

function bhChanged() {
  ui.bhRecent.hidden = ui.bhMode.value !== 'recent';
  ui.bhNonce.hidden = ui.bhMode.value !== 'nonce';
}

function refreshKeys() {
  const keys = heldSol();
  ui.datalist.replaceChildren(...keys.map(k => { const o = el('option', '', keyName(k)); o.value = k.Addresses.solana; return o; }));
  const prev = ui.payer.value;
  setOptions(ui.payer, [...keys.map(k => [k.Addresses.solana, `${keyName(k)} · ${k.Addresses.solana}${k.Watch ? ' · watch-only' : ''}`]), ['other', 'Someone else (an address)']]);
  if ([...ui.payer.options].some(o => o.value === prev)) ui.payer.value = prev;
  ui.payerOtherField.hidden = ui.payer.value !== 'other';
  const ticked = new Set([...ui.signKeys.querySelectorAll('input:checked')].map(b => b.value));
  // Watch-only keys never sign here: their slots are left for their owner.
  const signers = keys.filter(k => !k.Watch);
  ui.signKeys.replaceChildren(...(signers.length ? signers.map(k => {
    const c = checkbox(keyName(k), ticked.has(k.Id));
    c.box.value = k.Id;
    return c.label;
  }) : [hint('No Ed25519 key that can sign in this page (watch-only entries can’t).')]));
  for (const ix of ui.list) ix.refresh?.();
}

// --- Instruction cards ---------------------------------------------------------------------

function addInstruction(type) {
  const card = el('li', 'kt-ix');
  const entry = { type, card, inputs: {} };
  const head = el('div', 'kt-ix-head');
  const title = el('strong', '', INSTRUCTIONS[type]);
  const up = button('copy', '↑', () => move(entry, -1));
  const down = button('copy', '↓', () => move(entry, 1));
  const remove = button('copy', 'Remove', () => { ui.list = ui.list.filter(x => x !== entry); card.remove(); });
  up.setAttribute('aria-label', 'Move up');
  down.setAttribute('aria-label', 'Move down');
  const btns = el('div', 'kt-addr-btns');
  btns.append(up, down, remove);
  head.append(title, btns);
  card.append(head);
  const addr = (name, label, h) => {
    const i = input({ mono: true, placeholder: 'base58' });
    i.setAttribute('list', ui.datalist.id);
    entry.inputs[name] = i;
    return field(label, i, h);
  };
  const text = (name, label, opts = {}, h) => { const i = input({ mono: true, ...opts }); entry.inputs[name] = i; return field(label, i, h); };
  const held = heldSol();
  switch (type) {
    case 'transfer': {
      const conv = hint('');
      card.append(addr('from', 'From'), addr('to', 'To'), text('amount', 'Amount (SOL)', { inputMode: 'decimal', placeholder: '0.01' }, conv));
      if (held[0]) entry.inputs.from.value = held[0].Addresses.solana;
      entry.inputs.amount.addEventListener('input', () => amountHint(entry.inputs.amount, conv, SOL_DECIMALS, solText));
      break;
    }
    case 'tokenTransfer': {
      const conv = hint('');
      const program = select([['', 'From the mint (online)'], ['spl-token', 'SPL Token'], ['spl-token-2022', 'Token-2022']], { value: 'spl-token' });
      const ata = checkbox('Create the recipient’s token account if missing (you pay its rent)', true);
      entry.inputs.tokenProgram = program;
      entry.inputs.createAta = ata.box;
      card.append(addr('owner', 'Owner (sender wallet)'), addr('to', 'Recipient wallet', 'A wallet address, never a token account: its associated token account is derived.'),
        addr('mint', 'Mint'),
        row(text('amount', 'Amount (tokens)', { inputMode: 'decimal', placeholder: '1.5' }, conv),
          text('decimals', 'Decimals', { inputMode: 'numeric', placeholder: 'e.g. 6', cls: 'kt-num' })),
        field('Token program', program), ata.label);
      if (held[0]) entry.inputs.owner.value = held[0].Addresses.solana;
      const upd = () => {
        const d = entry.inputs.decimals.value.trim();
        if (!/^\d+$/.test(d)) { conv.textContent = entry.inputs.amount.value.trim() ? 'Base units shown once the decimals are known (offline they are required).' : ''; conv.className = 'kt-hint'; return; }
        amountHint(entry.inputs.amount, conv, Number(d), b => `${group(b)} base units`);
      };
      entry.inputs.amount.addEventListener('input', upd);
      entry.inputs.decimals.addEventListener('input', upd);
      break;
    }
    case 'memo':
      card.append(text('text', 'Text', { placeholder: 'Public and permanent' }));
      break;
    case 'computeUnitLimit':
      card.append(text('units', 'Units', { inputMode: 'numeric', placeholder: '200000' }));
      break;
    case 'computeUnitPrice': {
      const conv = hint('Micro-lamports per compute unit: the priority fee is units × price ÷ 1 000 000 lamports.');
      card.append(text('microLamports', 'Price (micro-lamports per unit)', { inputMode: 'numeric', placeholder: '1000' }, conv));
      break;
    }
    case 'raw': {
      const enc = select([['hex', 'hex'], ['base58', 'base58'], ['base64', 'base64']], { value: 'hex' });
      entry.inputs.encoding = enc;
      const accts = textarea({ rows: 3, placeholder: 'pubkey [signer] [writable]\none account per line, in order' });
      entry.inputs.accounts = accts;
      const data = textarea({ rows: 2, placeholder: 'instruction data' });
      entry.inputs.data = data;
      card.append(addr('programId', 'Program id'), field('Accounts', accts), row(field('Data', data, null, { grow: true }), field('Encoding', enc)));
      break;
    }
    default:
  }
  entry.read = () => {
    const out = { type };
    for (const [name, i] of Object.entries(entry.inputs)) out[name] = i.type === 'checkbox' ? i.checked : i.value;
    return out;
  };
  ui.list.push(entry);
  ui.ixList.append(card);
}

function amountHint(inputEl, hintEl, decimals, fmt) {
  const v = inputEl.value.trim();
  hintEl.className = 'kt-hint';
  if (!v) { hintEl.textContent = ''; return; }
  try { hintEl.textContent = `= ${fmt(toBase(v, decimals))}`; } catch (e) { hintEl.textContent = e.message; hintEl.className = 'kt-hint bad'; }
}

function move(entry, by) {
  const i = ui.list.indexOf(entry);
  const j = i + by;
  if (j < 0 || j >= ui.list.length) return;
  ui.list.splice(i, 1);
  ui.list.splice(j, 0, entry);
  ui.ixList.replaceChildren(...ui.list.map(x => x.card));
  entry.card.querySelector(by < 0 ? 'button' : 'button + button')?.focus();
}

// --- Build, prepare ----------------------------------------------------------------------------

function readState() {
  return {
    feePayer: ui.payer.value === 'other' ? ui.payerOther.value : ui.payer.value,
    blockhashMode: ui.bhMode.value,
    version: ui.version.value,
    tables: ui.tables.map(x => x.read()),
    recentBlockhash: ui.blockhash.value,
    nonce: { account: ui.nonceAccount.value, authority: ui.nonceAuthority.value, value: ui.nonceValue.value },
    instructions: ui.list.map(x => x.read()),
  };
}

const selectedSigners = () => [...ui.signKeys.querySelectorAll('input:checked')].map(b => b.value);

async function buildTx() {
  await busy(ui.buildBtn, 'Building…', ui.err, async () => {
    const Tx = solSpec(readState());
    const r = await api.kt('solBuild', { Tx, ...signersParam(ui.signMode.value, selectedSigners()) });
    showTx(r.Transaction, 'Transaction');
  });
}

async function prepare() {
  await busy(ui.prepBtn, 'Asking the node…', ui.prepErr, async () => {
    const Tx = solSpec(readState(), { forPrepare: true });
    const params = { Tx, ...ui.rpc.params() };
    api.requireOnline('Fetching the blockhash');
    const r = await api.call('KeyTool:solPrepare', params);
    if (r.Tx.recentBlockhash) ui.blockhash.value = r.Tx.recentBlockhash;
    if (r.Tx.nonce?.value) ui.nonceValue.value = r.Tx.nonce.value;
    // Lookup table addresses, by position.
    (r.Tx.addressLookupTables || []).forEach((tb, i) => {
      const entry = ui.tables[i];
      if (entry && entry.account.value.trim() === tb.account && tb.addresses && !entry.addresses.value.trim()) entry.addresses.value = tb.addresses.join('\n');
    });
    // Token decimals and programs, by position.
    r.Tx.instructions.forEach((ix, i) => {
      const entry = ui.list[i];
      if (!entry || entry.type !== ix.type || ix.type !== 'tokenTransfer') return;
      if (ix.decimals !== undefined) entry.inputs.decimals.value = String(ix.decimals);
      if (ix.tokenProgram) {
        const v = ix.tokenProgram;
        entry.inputs.tokenProgram.value = [...entry.inputs.tokenProgram.options].some(o => o.value === v) ? v : entry.inputs.tokenProgram.value;
      }
      entry.inputs.decimals.dispatchEvent(new Event('input'));
    });
    const host = (() => { try { return new URL(r.Rpc).host; } catch { return 'the node'; } })();
    const notes = (r.Notes || []).map(n => el('li', '', typeof n === 'string' ? n : JSON.stringify(n)));
    const ul = el('ul', 'kt-plain');
    ul.append(...notes);
    ui.prepOut.replaceChildren(hint(`Filled from ${host}.`, 'good'), ...(notes.length ? [ul] : []));
  });
}

/** The engine's output: a transaction with its state and preview. */
function showTx(o, title, target = ui.output) {
  const box = el('div', 'kt-result stack gap-12');
  box.append(subhead(title));
  const status = o.complete ? 'Fully signed: ready to send.' : `Partly signed: ${o.missingSigners.length} signature${o.missingSigners.length === 1 ? '' : 's'} missing.`;
  box.append(el('p', `kt-verdict ${o.complete ? 'good' : 'warnbox'}`, status));
  if (o.missingSigners?.length) {
    const ul = el('ul', 'kt-plain');
    for (const m of o.missingSigners) {
      const li = el('li');
      const k = api.keys().find(x => x.Addresses?.solana === m);
      const why = !k ? ' — not held here' : k.Watch ? ` — ${keyName(k)} is watch-only: its owner signs the message` : ` — ${keyName(k)} is here: tick it under “Sign with”`;
      li.append(mono(m), document.createTextNode(why));
      ul.append(li);
    }
    box.append(el('h4', 'kt-h4', 'Missing signers'), ul);
  }
  // Watch-only signers the message still needs (listed by the engine, or held here as watch-only).
  const watchMissing = [...new Set([...(o.watchOnly || []).map(w => w.pubkey),
    ...(o.missingSigners || []).filter(m => api.keys().some(k => k.Watch && k.Addresses?.solana === m))])]
    .filter(m => (o.missingSigners || []).includes(m));
  if (watchMissing.length) {
    box.append(note(`${watchMissing.length === 1 ? 'A signer is' : 'Some signers are'} watch-only here: their slots are left empty. Have each owner sign the message below with their Ed25519 key (any wallet or tool that signs raw message bytes), then add the signatures under “Signatures made elsewhere”; each is checked against its signer before it goes in.`),
      outBlock('Message to sign (base64)', o.message, { rows: true }));
    prefillSigRows(watchMissing);
  }
  box.append(kvList([
    ['Signature (transaction id)', o.signature, { mono: true }],
    ['Signed by', (o.signedBy || []).map(s => `${keyLabel(api, s.key)} (${s.pubkey})`).join('; ')],
    ['Keys not needed', (o.unusedKeys || []).map(k => keyLabel(api, k)).join(', ')],
  ]));
  box.append(outBlock('Transaction (base64)', o.transaction, { rows: true }));
  box.append(details('Other encodings: base58, message',
    stack(12, outBlock('Transaction (base58)', o.transactionBase58, { rows: true }),
      outBlock('Message to sign (base64)', o.message, { rows: true }), outBlock('Message (base58)', o.messageBase58, { rows: true }))));
  if (o.preview) box.append(previewNode(o.preview));
  const w = warningList(o.warnings);
  if (w) box.append(w);
  box.append(sendNode(o));
  target.replaceChildren(box);
  ui.existing.value = o.transaction;
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

/** solInspect / build preview: instructions, signers, fee. */
function previewNode(p) {
  const wrap = el('div', 'stack gap-12');
  const nonce = p.durableNonce && p.durableNonce.account ? `durable nonce of ${p.durableNonce.account}` : '';
  wrap.append(kvList([
    ['Fee payer', p.feePayer, { mono: true }],
    ['Blockhash', p.recentBlockhash, { mono: true }],
    ['Anchor', nonce],
    ['Fee', p.fee ? `${solText(p.fee.total)} (base ${group(p.fee.base)}, priority ${group(p.fee.priority)})` : ''],
    ['Compute units', p.fee ? `${group(p.fee.computeUnitLimit)}${p.fee.computeUnitLimitIsDefault ? ' (default)' : ''} at ${group(p.fee.computeUnitPrice)} µlamports` : ''],
    ['Size', p.size ? `${p.size} bytes of 1232` : ''],
    ['Message', String(p.version)],
    ['Lookup tables', (p.addressLookupTables || []).map(l => `${l.account} (${l.writable.length} writable, ${l.readonly.length} read-only${l.resolved ? '' : ', not resolved'})`).join('; ')],
  ]));
  const ol = el('ol', 'kt-io');
  for (const ix of p.instructions || []) {
    const li = el('li');
    const head = el('div', 'kt-io-head');
    head.append(el('strong', '', ix.program && ix.type && ix.type !== 'raw' ? `${ix.program} · ${ix.type}` : `Program ${ix.programId}`));
    li.append(head);
    const info = ix.info || {};
    const pairs = Object.entries(info).filter(([k]) => k !== 'accounts').map(([k, v]) => {
      const text = typeof v === 'string' || typeof v === 'number' ? String(v) : JSON.stringify(v);
      return [k, text, { mono: true }];
    });
    if (info.lamports !== undefined) pairs.unshift(['amount', solText(info.lamports)]);
    if (pairs.length) li.append(kvList(pairs));
    if (ix.data) li.append(mono(`data ${ix.data}`));
    ol.append(li);
  }
  wrap.append(el('h4', 'kt-h4', `Instructions (${(p.instructions || []).length})`), ol);
  if (p.signers?.length) {
    const ul = el('ul', 'kt-plain');
    for (const s of p.signers) {
      const li = el('li');
      li.append(mono(s.pubkey), document.createTextNode(` — ${s.status}`));
      ul.append(li);
    }
    wrap.append(el('h4', 'kt-h4', 'Signers'), ul);
  }
  const w = warningList(p.warnings);
  if (w) wrap.append(w);
  return wrap;
}

function sendNode(o) {
  const err = errorLine();
  const result = el('div', 'stack gap-8');
  const sim = button('btn ghost sm', 'Simulate (online)', () => busy(sim, 'Simulating…', err, async () => {
    const params = { Transaction: o.transaction, SigVerify: !!o.complete, ...ui.rpc.params() };
    api.requireOnline('Simulating');
    const r = await api.call('KeyTool:solSimulate', params);
    const s = r.Simulation || {};
    const nodes = [el('p', `kt-hint ${s.ok ? 'good' : 'bad'}`, s.ok ? `Simulation succeeded (${s.unitsConsumed ?? '?'} compute units, fee ${r.Fee != null ? solText(r.Fee) : 'unknown'}).` : `Simulation failed: ${JSON.stringify(s.err)}`)];
    if (s.logs?.length) nodes.push(details('Logs', outBlock('Logs', s.logs.join('\n'), { rows: true })));
    result.replaceChildren(...nodes);
  }));
  const send = button('btn ghost sm', 'Send (online)', () => busy(send, 'Sending…', err, async () => {
    const params = { Transaction: o.transaction, ...ui.rpc.params() };
    api.requireOnline('Sending');
    const r = await api.call('KeyTool:solSend', params);
    result.replaceChildren(el('p', 'kt-hint good', 'Sent.'), outBlock('Signature', r.Signature));
  }));
  send.disabled = !o.complete;
  return stack(8, hint(o.complete ? 'Or copy the transaction and send it from anywhere.' : 'Send needs every signature: hand the transaction (or the message) to the missing signers first.'),
    buttons(sim, send), err, result);
}

// --- An existing transaction -----------------------------------------------------------------------

function buildTools() {
  const d = el('details', 'kt-more');
  ui.toolsBox = d;
  d.append(el('summary', '', 'An existing transaction: inspect, sign, add signatures'));
  ui.existing = textarea({ rows: 4, placeholder: 'Transaction or message, base64 or base58' });
  ui.sigRows = el('div', 'stack gap-8');
  ui.toolErr = errorLine();
  ui.toolOut = el('div', 'stack gap-12');
  const b = (text, run) => { const x = button('btn ghost sm', text, () => busy(x, `${text}…`, ui.toolErr, run)); return x; };
  d.append(stack(12,
    field('Transaction', ui.existing, 'Filled in by Build. Signing uses the “Sign with” choice above; with v0 chosen, the lookup tables above resolve looked-up accounts.'),
    buttons(b('Inspect', inspect), b('Sign with keys here', signExisting)),
    subhead('Signatures made elsewhere'),
    ui.sigRows,
    button('btn subtle sm', 'Add a signature row', addSigRow),
    b('Add the signatures', addSignatures),
    ui.toolErr, ui.toolOut));
  addSigRow();
  return d;
}

/** Put `pubkeys` in the signature rows (reusing empty ones), and open the tools. */
function prefillSigRows(pubkeys) {
  const have = new Set([...ui.sigRows.children].map(r => r._read().Pubkey));
  for (const pk of pubkeys) {
    if (have.has(pk)) continue;
    let row = [...ui.sigRows.children].find(r => !r._read().Pubkey && !r._read().Signature);
    if (!row) { addSigRow(); row = ui.sigRows.lastElementChild; }
    row._setPubkey(pk);
    have.add(pk);
  }
  if (ui.toolsBox) ui.toolsBox.open = true;
}

function addSigRow() {
  const r = el('div', 'kt-row');
  const pk = input({ mono: true, placeholder: 'Signer public key (base58)' });
  const sig = input({ mono: true, placeholder: 'Signature (base58, base64 or hex)' });
  r.append(field('Signer', pk, null, { grow: true }), field('Signature', sig, null, { grow: true }));
  r._read = () => ({ Pubkey: pk.value.trim(), Signature: sig.value.trim() });
  r._setPubkey = v => { pk.value = v; };
  ui.sigRows.append(r);
}

const existing = () => {
  const v = ui.existing.value.replace(/\s+/g, '');
  if (!v) throw new Error('Paste a transaction (base64 or base58).');
  return v;
};

async function inspect() {
  const r = await api.call('KeyTool:solInspect', { Transaction: existing(), ...knownTables() });
  showTx(r.Transaction, 'Inspected transaction', ui.toolOut);
}

async function signExisting() {
  const r = await api.kt('solSign', { Transaction: existing(), ...signersParam(ui.signMode.value, selectedSigners()), ...knownTables() });
  showTx(r.Transaction, 'Signed here', ui.toolOut);
}

async function addSignatures() {
  const Signatures = [...ui.sigRows.children].map(r => r._read()).filter(s => s.Pubkey || s.Signature);
  if (!Signatures.length) throw new Error('Enter a signer and its signature.');
  if (Signatures.some(s => !s.Pubkey || !s.Signature)) throw new Error('Each row needs both the signer and the signature.');
  const r = await api.call('KeyTool:solAddSignatures', { Transaction: existing(), Signatures, ...knownTables() });
  showTx(r.Transaction, 'With the added signatures', ui.toolOut);
}
