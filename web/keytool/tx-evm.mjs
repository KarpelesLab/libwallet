// EVM transactions in the key tool (docs/keytool.md, "EVM"): any chain id,
// legacy / EIP-2930 / EIP-1559 / EIP-4844 (blob hashes given) / EIP-7702
// (set code: delegations, signed here only after an explicit confirmation), a call builder (ABI signature, ERC-20
// transfer / approve, raw calldata), access list; preview, sign, prepare for
// an external signer and attach its signature, preview any raw transaction.
// Fill and broadcast are online and only run when pressed.

import {
  EVM_CHAINS, toBase, fromBase, wholeNumber, group, el, button, input, textarea, select, setOptions, field, row, stack,
  errorLine, hint, note, subhead, details, buttons, busy, outBlock, kvList, warningList, keyName, rpcChooser,
  parseJson, lines, checkbox,
} from './tx-common.mjs';

const NATIVE_DECIMALS = 18;
const GWEI = 9;

// --- Pure payload builders (tested in Node) ----------------------------------------

/** A chain id typed as decimal or 0x hex → decimal string. */
export function chainIdOf(text) {
  const s = String(text ?? '').trim();
  if (!s) throw new Error('Chain id: choose a chain or enter its id.');
  const id = wholeNumber(s, 'Chain id', { hex: true });
  if (id === '0') throw new Error('Chain id 0 would sign a transaction valid on every chain.');
  return id;
}

/** ABI arguments: a JSON array, or one per line (JSON values where they parse, else the text). */
export function abiArgs(text) {
  const src = String(text || '').trim();
  if (!src) return [];
  if (src.startsWith('[')) {
    const a = parseJson(src, 'Arguments');
    if (!Array.isArray(a)) throw new Error('Arguments: a JSON array.');
    return a;
  }
  return lines(src).map(l => {
    if (/^[[{"]/.test(l) || l === 'true' || l === 'false') {
      try { return JSON.parse(l); } catch { return l; }
    }
    return l;
  });
}

const opt = v => String(v ?? '').trim();

/** The types whose fee is maxFeePerGas + maxPriorityFeePerGas. */
export const dynamicFee = t => t === 'eip1559' || t === 'eip4844' || t === 'eip7702';
export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

/**
 * The authorizationList of an EIP-7702 form state:
 * {mode: none|delegate|revoke, authorityKey, delegate, nonce, anyChain, presigned (JSON text)}.
 * Pre-signed entries go first, as given; then the one a held key signs here
 * (the engine signs it only with the confirmation flags).
 */
export function authorizationList(a, chainId) {
  const list = [];
  if (opt(a?.presigned)) {
    const pre = parseJson(a.presigned, 'Signed authorizations');
    const arr = Array.isArray(pre) ? pre : [pre];
    for (const e of arr) {
      if (!e || typeof e !== 'object' || e.r == null || e.s == null || (e.yParity ?? e.v) == null) {
        throw new Error('Signed authorizations: each {chainId, address, nonce, yParity, r, s}.');
      }
    }
    list.push(...arr);
  }
  if (a && a.mode && a.mode !== 'none') {
    if (!a.authorityKey) throw new Error('Choose the key whose account is delegated.');
    let address = ZERO_ADDRESS;
    if (a.mode === 'delegate') {
      address = opt(a.delegate);
      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new Error('Delegate: the contract address, 0x + 40 hex digits.');
      if (/^0x0{40}$/.test(address)) throw new Error('Delegate: the zero address revokes; choose “Revoke” for that.');
    }
    const e = { chainId: a.anyChain ? 0 : Number(chainId), address, key: a.authorityKey };
    if (opt(a.nonce)) e.nonce = Number(wholeNumber(a.nonce, 'Authorization nonce'));
    list.push(e);
  }
  if (!list.length) throw new Error('An EIP-7702 transaction carries at least one authorization.');
  return list;
}

/** The confirmation flags of evmSign / evmSignAuthorization: only what was ticked. */
export function confirmFlags(a) {
  const f = {};
  if (a?.confirmDelegation) f.ConfirmDelegation = true;
  if (a?.confirmAnyChain) f.ConfirmAnyChain = true;
  return f;
}

/** BlobSidecar parameter: go-ethereum's {blobs, commitments, proofs} JSON, or nothing. */
export function blobSidecar(text) {
  if (!opt(text)) return {};
  const sc = parseJson(text, 'Blob sidecar');
  if (!sc || !Array.isArray(sc.blobs) || !Array.isArray(sc.commitments) || !Array.isArray(sc.proofs ?? sc.cellProofs)) {
    throw new Error('Blob sidecar: {blobs, commitments, proofs}, 0x hex each.');
  }
  return { BlobSidecar: { blobs: sc.blobs, commitments: sc.commitments, proofs: sc.proofs ?? sc.cellProofs, ...(sc.version != null ? { version: sc.version } : {}) } };
}

/**
 * The engine's Tx spec for a form state:
 * {key, chainId, type, nonce, gas, gasPrice, maxFee, maxPriority (gwei),
 *  to, value (native coin), call: {mode: none|abi|erc20Transfer|erc20Approve|raw,
 *  signature, args, recipient, amount, decimals, max, data}, accessList (JSON text),
 *  blob: {hashes (one per line), maxFeePerBlobGas (gwei)}, auth: see authorizationList}
 * Empty nonce / gas / fees are left out (Fill completes them).
 */
export function evmSpec(s) {
  const tx = { chainId: chainIdOf(s.chainId) };
  if (s.key) tx.key = s.key;
  if (s.type) tx.type = s.type;
  if (opt(s.nonce)) tx.nonce = Number(wholeNumber(s.nonce, 'Nonce'));
  if (opt(s.gas)) tx.gas = Number(wholeNumber(s.gas, 'Gas limit'));
  const gwei = (v, what) => { try { return toBase(v, GWEI); } catch (e) { throw new Error(`${what}: ${e.message}`); } };
  if (dynamicFee(s.type)) {
    if (opt(s.maxFee)) tx.maxFeePerGas = gwei(s.maxFee, 'Max fee');
    if (opt(s.maxPriority)) tx.maxPriorityFeePerGas = gwei(s.maxPriority, 'Priority fee');
  } else if (opt(s.gasPrice)) {
    tx.gasPrice = gwei(s.gasPrice, 'Gas price');
  }
  const c = s.call || { mode: 'none' };
  const to = opt(s.to);
  if (c.mode === 'erc20Transfer' || c.mode === 'erc20Approve') {
    if (!to) throw new Error('Enter the token contract address.');
    if (!opt(c.recipient)) throw new Error(c.mode === 'erc20Transfer' ? 'Enter the token recipient.' : 'Enter the spender.');
    const decimals = opt(c.decimals);
    if (decimals && (!/^\d+$/.test(decimals) || Number(decimals) > 77)) throw new Error('Token decimals: 0 to 77.');
    const amount = c.mode === 'erc20Approve' && c.max ? 'max' : opt(c.amount);
    if (!amount) throw new Error('Enter the token amount.');
    if (amount !== 'max') toBase(amount, decimals ? Number(decimals) : 77); // a plain decimal
    tx.to = to;
    tx.call = c.mode === 'erc20Transfer'
      ? { kind: 'erc20Transfer', to: opt(c.recipient), amount }
      : { kind: 'erc20Approve', spender: opt(c.recipient), amount };
    if (decimals) tx.call.decimals = Number(decimals);
  } else {
    if (to) tx.to = to;
    if (c.mode === 'abi') {
      if (!opt(c.signature)) throw new Error('Enter the function signature, like transfer(address,uint256).');
      tx.call = { kind: 'abi', signature: opt(c.signature), args: abiArgs(c.args) };
    } else if (c.mode === 'raw' && opt(c.data)) {
      const d = opt(c.data);
      if (!/^(0x)?([0-9a-fA-F]{2})*$/.test(d)) throw new Error('Calldata: hex, an even number of digits.');
      tx.data = d.startsWith('0x') ? d : `0x${d}`;
    }
  }
  if (opt(s.value)) {
    let wei;
    try { wei = toBase(s.value, NATIVE_DECIMALS); } catch (e) { throw new Error(`Value: ${e.message}`); }
    if (wei !== '0') tx.value = wei;
  }
  if (opt(s.accessList)) {
    const al = parseJson(s.accessList, 'Access list');
    if (!Array.isArray(al)) throw new Error('Access list: a JSON array of {address, storageKeys}.');
    tx.accessList = al;
  }
  if (s.type === 'eip4844') {
    if (!tx.to) throw new Error('A blob transaction needs a recipient: it cannot deploy a contract.');
    const hashes = lines(s.blob?.hashes);
    if (!hashes.length) throw new Error('Blob versioned hashes: one or more, one per line (0x01…).');
    for (const h of hashes) if (!/^0x01[0-9a-fA-F]{62}$/.test(h)) throw new Error(`Blob versioned hash ${h}: 0x01 + 31 bytes.`);
    tx.blobVersionedHashes = hashes;
    if (opt(s.blob?.maxFeePerBlobGas)) tx.maxFeePerBlobGas = gwei(s.blob.maxFeePerBlobGas, 'Max fee per blob gas');
  }
  if (s.type === 'eip7702') {
    if (!tx.to) throw new Error('A set-code transaction needs a recipient: it cannot deploy a contract.');
    tx.authorizationList = authorizationList(s.auth, tx.chainId);
  }
  return tx;
}

/** Preview options: function signatures (one per line) and a balance (native coin). */
export function previewOptions({ signatures, balance }) {
  const p = {};
  const sigs = lines(signatures);
  if (sigs.length) p.Signatures = sigs;
  if (opt(balance)) p.Balance = toBase(balance, NATIVE_DECIMALS);
  return p;
}

// --- The pane ------------------------------------------------------------------------------

let api = null;
let slots = null;
let ui = null;
let lastTx = null; // the spec of the last review / sign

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

const chain = () => EVM_CHAINS.find(c => String(c.id) === ui.chain.value);
const symbol = () => chain()?.symbol || 'native coin';
const weiText = (wei, decimals = NATIVE_DECIMALS, sym = symbol()) => `${fromBase(String(wei), decimals)} ${sym} · ${group(wei)} wei`;
const gweiText = wei => `${fromBase(String(wei), GWEI)} gwei`;

function build() {
  ui = {};
  lastTx = null;
  const form = el('div', 'stack gap-18');

  ui.key = select([]);
  ui.chain = select([...EVM_CHAINS.map(c => [String(c.id), `${c.name} (${c.id})`]), ['custom', 'Another chain id…']], { value: '1' });
  ui.chainId = input({ mono: true, inputMode: 'numeric', placeholder: 'e.g. 31337 or 0x7a69' });
  ui.chainIdField = field('Chain id', ui.chainId, 'Offline, any chain id works. Online, a chain not listed needs a custom RPC on a host this page may reach.');
  ui.type = select([['eip1559', 'EIP-1559 (type 2)'], ['legacy', 'Legacy (type 0, EIP-155)'], ['eip2930', 'EIP-2930 (type 1, access list)'],
    ['eip7702', 'EIP-7702 (type 4, set code: delegation)'], ['eip4844', 'EIP-4844 (type 3, blobs)']], { value: 'eip1559' });
  ui.chain.addEventListener('change', chainChanged);
  ui.type.addEventListener('change', typeChanged);
  ui.keyHint = hint('');
  ui.key.addEventListener('change', keyChanged);
  form.append(field('From', ui.key, ui.keyHint),
    row(field('Chain', ui.chain, null, { grow: true }), field('Type', ui.type)), ui.chainIdField);

  // Recipient, value, call
  ui.callMode = select([['none', 'Plain transfer'], ['erc20Transfer', 'ERC-20 transfer'], ['erc20Approve', 'ERC-20 approve'],
    ['abi', 'Contract call (function signature)'], ['raw', 'Raw calldata (hex)']], { value: 'none' });
  ui.to = input({ mono: true, placeholder: '0x…' });
  ui.value = input({ mono: true, inputMode: 'decimal', placeholder: '0' });
  ui.valueHint = hint('');
  ui.value.addEventListener('input', valueHint);
  const toField = field('To', ui.to, 'Leave empty to deploy a contract (with the init code as calldata).');
  ui.toFieldLabel = toField.querySelector('label');
  ui.toFieldHint = toField.querySelector('.kt-hint');
  ui.valueField = field('Value', ui.value, ui.valueHint);
  ui.valueLabel = ui.valueField.querySelector('label');

  ui.erc20Recipient = input({ mono: true, placeholder: '0x…' });
  ui.erc20Amount = input({ mono: true, inputMode: 'decimal', placeholder: '1.5' });
  ui.erc20Decimals = input({ mono: true, inputMode: 'numeric', placeholder: 'e.g. 6 or 18', cls: 'kt-num' });
  ui.erc20Hint = hint('');
  ui.approveMax = el('label', 'kt-check');
  ui.approveMaxBox = el('input');
  ui.approveMaxBox.type = 'checkbox';
  ui.approveMax.append(ui.approveMaxBox, ' Unlimited (2^256 − 1): the spender can move all your tokens, now and later');
  for (const i of [ui.erc20Amount, ui.erc20Decimals]) i.addEventListener('input', erc20Hint);
  ui.approveMaxBox.addEventListener('change', () => { ui.erc20Amount.disabled = ui.approveMaxBox.checked; erc20Hint(); });
  ui.erc20RecipientField = field('Recipient', ui.erc20Recipient);
  ui.erc20 = stack(12, ui.erc20RecipientField,
    row(field('Amount', ui.erc20Amount, ui.erc20Hint, { grow: true }),
      field('Token decimals', ui.erc20Decimals, 'Needed offline; Fill reads them from the token.', { optional: true })),
    ui.approveMax);

  ui.abiSig = input({ mono: true, placeholder: 'transfer(address,uint256)' });
  ui.abiArgs = textarea({ rows: 3, placeholder: 'One argument per line, or a JSON array' });
  ui.abi = stack(12, field('Function signature', ui.abiSig), field('Arguments', ui.abiArgs, 'Numbers as decimal text, arrays and tuples as JSON.', { optional: true }));
  ui.rawData = textarea({ rows: 3, placeholder: '0x…' });
  ui.raw = stack(12, field('Calldata', ui.rawData));
  ui.callMode.addEventListener('change', callChanged);
  form.append(field('What', ui.callMode), toField, ui.erc20, ui.abi, ui.raw, ui.valueField);
  ui.setCode = buildSetCode();
  ui.blob = buildBlob();
  form.append(ui.setCode, ui.blob);

  // Nonce, gas, fees
  ui.nonce = input({ mono: true, inputMode: 'numeric', placeholder: 'e.g. 0', cls: 'kt-num' });
  ui.gas = input({ mono: true, inputMode: 'numeric', placeholder: '21000', cls: 'kt-num' });
  ui.maxFee = input({ mono: true, inputMode: 'decimal', placeholder: 'gwei' });
  ui.maxPriority = input({ mono: true, inputMode: 'decimal', placeholder: 'gwei' });
  ui.gasPrice = input({ mono: true, inputMode: 'decimal', placeholder: 'gwei' });
  ui.feeHint = hint('');
  for (const i of [ui.gas, ui.maxFee, ui.maxPriority, ui.gasPrice]) i.addEventListener('input', feeHint);
  ui.fees1559 = row(field('Max fee (gwei)', ui.maxFee, null, { grow: true }), field('Priority fee (gwei)', ui.maxPriority, null, { grow: true }));
  ui.feesLegacy = field('Gas price (gwei)', ui.gasPrice);
  ui.fillErr = errorLine();
  ui.fillBtn = button('btn ghost sm', 'Fill nonce, gas and fees (online)', fill);
  ui.fillOut = hint('');
  form.append(stack(12, subhead('Nonce, gas and fees'),
    row(field('Nonce', ui.nonce), field('Gas limit', ui.gas)), ui.fees1559, ui.feesLegacy, ui.feeHint,
    hint('Fill asks the node for what is empty (never overriding what you typed): the pending nonce, the fees, a gas estimate + 20% and the token’s decimals.'),
    ui.fillBtn, ui.fillErr, ui.fillOut));

  // Advanced
  ui.accessList = textarea({ rows: 3, placeholder: '[{"address": "0x…", "storageKeys": ["0x…"]}]' });
  ui.sigs = textarea({ rows: 2, placeholder: 'transfer(address,uint256)' });
  ui.balance = input({ mono: true, inputMode: 'decimal', placeholder: 'e.g. 0.25' });
  form.append(details('Advanced: access list, preview hints',
    stack(12,
      field('Access list', ui.accessList, 'EIP-2930 and EIP-1559 only.', { optional: true }),
      field('Function signatures to decode', ui.sigs, 'One per line: the preview names a call by them.', { optional: true }),
      field('Your balance (native coin)', ui.balance, 'The preview then checks the value plus the maximum fee against it.', { optional: true }))));

  ui.err = errorLine();
  ui.previewBtn = button('btn ghost', 'Preview', () => run(ui.previewBtn, 'Checking…', preview));
  ui.signBtn = button('btn primary', 'Sign', () => run(ui.signBtn, senderIsWatch() ? 'Building…' : 'Signing…', sign));
  ui.prepareBtn = button('btn subtle sm', 'Prepare unsigned (external signer)', () => run(ui.prepareBtn, 'Preparing…', prepare));
  form.append(ui.err, buttons(ui.signBtn, ui.previewBtn, ui.prepareBtn));

  ui.review = el('div', 'stack gap-14');
  ui.output = el('div', 'stack gap-14');
  ui.tools = buildTools();
  ui.rpc = rpcChooser('evm', () => chain()?.host, api);
  ui.balanceErr = errorLine();
  ui.balanceOut = hint('');
  ui.balanceBtn = button('btn ghost sm', 'Balance of the sender (online)', balance);

  slots.form.replaceChildren(form);
  slots.review.replaceChildren(ui.review);
  slots.output.replaceChildren(ui.output, ui.tools);
  const online = el('div', 'stack gap-8');
  online.append(subhead('Node'), ui.rpc.node, ui.balanceBtn, ui.balanceErr, ui.balanceOut);
  slots.online.replaceChildren(online);

  refreshKeys();
  chainChanged();
  typeChanged();
  callChanged();
}

function refreshKeys() {
  const prev = ui.key.value;
  // A watch-only sender (an EVM address, a public key): built here, signed by its owner.
  const keys = api.keys().filter(k => k.Curve === 'secp256k1' && (!k.Watch || k.Addresses?.evm));
  setOptions(ui.key, keys.length
    ? keys.map(k => [k.Id, `${keyName(k)} · ${k.Addresses?.evm || ''}${k.Watch ? ' · watch-only' : ''}`])
    : [['', 'Add a secp256k1 key on the Keys tab first']]);
  if (keys.some(k => k.Id === prev)) ui.key.value = prev;
  keyChanged();
  refreshAuthKeys();
  authChanged();
}

/** A watch-only sender: Sign builds the transaction unsigned, for its owner. */
const senderIsWatch = () => !!api.keys().find(k => k.Id === ui.key.value)?.Watch;

function keyChanged() {
  const watch = senderIsWatch();
  ui.signBtn.textContent = watch ? 'Build unsigned (watch-only)' : 'Sign';
  ui.keyHint.textContent = watch ? 'Watch-only: no secret here. The transaction is built unsigned; its owner signs the signing hash, and you attach the signature below.' : '';
}

function chainChanged() {
  ui.chainIdField.hidden = ui.chain.value !== 'custom';
  ui.valueLabel.textContent = `Value (${symbol()})`;
  valueHint();
  ui.rpc?.render();
}

function typeChanged() {
  const t = ui.type.value;
  ui.fees1559.hidden = !dynamicFee(t);
  ui.feesLegacy.hidden = dynamicFee(t);
  ui.setCode.hidden = t !== 'eip7702';
  ui.blob.hidden = t !== 'eip4844';
  feeHint();
  authChanged();
}

// --- EIP-7702: delegation ---------------------------------------------------------------

function buildSetCode() {
  ui.authKey = select([]);
  ui.authMode = select([['delegate', 'Delegate the account to a contract'], ['revoke', 'Revoke its delegation (zero address)'],
    ['none', 'None of mine (only signed ones below)']], { value: 'delegate' });
  ui.delegate = input({ mono: true, placeholder: '0x… the contract whose code the account will run' });
  ui.authNonce = input({ mono: true, inputMode: 'numeric', placeholder: 'empty: the sender’s, tx nonce + 1', cls: 'kt-num' });
  ui.anyChain = checkbox('Valid on every chain (chain id 0)');
  ui.authPresigned = textarea({ rows: 3, placeholder: '[{"chainId": 1, "address": "0x…", "nonce": 0, "yParity": 1, "r": "0x…", "s": "0x…"}]' });
  ui.danger = el('div', 'kt-danger stack gap-8');
  ui.dangerText = el('p', 'kt-danger-text');
  ui.dangerDelegate = el('p', 'kt-mono kt-danger-addr');
  ui.confirmDelegation = checkbox('');
  ui.confirmAnyChain = checkbox('I understand this authorization is valid on EVERY EVM chain, and anyone can submit it there');
  ui.danger.append(el('strong', '', 'Delegation hands over this account'), ui.dangerText, ui.dangerDelegate, ui.confirmDelegation.label, ui.confirmAnyChain.label);
  ui.authSoloErr = errorLine();
  ui.authSoloBtn = button('btn subtle sm', 'Sign this authorization only (for a sponsor)', signAuthorizationOnly);
  ui.authSoloOut = el('div', 'stack gap-8');
  // a confirmation stands for what was shown: any change clears it
  for (const c of [ui.authKey, ui.authMode, ui.delegate, ui.anyChain.box, ui.chain, ui.chainId]) {
    c.addEventListener(c.tagName === 'SELECT' || c.type === 'checkbox' ? 'change' : 'input', () => {
      clearConfirmations();
      authChanged();
    });
  }
  return stack(12, subhead('Authorizations (EIP-7702)'),
    row(field('Account delegated (held key)', ui.authKey, null, { grow: true }), field('Action', ui.authMode)),
    field('Delegate contract', ui.delegate, 'From then on its code runs whenever the account is called, and can move everything the account holds.'),
    row(field('Authorization nonce', ui.authNonce, 'The account’s current nonce; + 1 when it also sends this transaction (the default then).', { optional: true })),
    ui.anyChain.label,
    ui.danger,
    field('Signed authorizations', ui.authPresigned, 'Signed elsewhere, carried as is (their signatures are checked).', { optional: true }),
    ui.authSoloBtn, ui.authSoloErr, ui.authSoloOut);
}

function refreshAuthKeys() {
  const prev = ui.authKey.value;
  const keys = api.keys().filter(k => k.Curve === 'secp256k1' && !k.Watch);
  setOptions(ui.authKey, keys.length ? keys.map(k => [k.Id, `${keyName(k)} · ${k.Addresses?.evm || ''}`]) : [['', 'No secp256k1 key with its secret']]);
  if (keys.some(k => k.Id === prev)) ui.authKey.value = prev;
  else if (keys.some(k => k.Id === ui.key.value)) ui.authKey.value = ui.key.value;
  // The account shown changed under a ticked confirmation (its key removed): untick.
  if (ui.authKey.value !== prev) clearConfirmations();
}

function clearConfirmations() {
  ui.confirmDelegation.box.checked = false;
  ui.confirmAnyChain.box.checked = false;
}

function authChanged() {
  if (!ui.setCode) return;
  const mode = ui.authMode.value;
  const authority = api.keys().find(k => k.Id === ui.authKey.value)?.Addresses?.evm || 'the account';
  const delegate = opt(ui.delegate.value);
  const any = ui.anyChain.box.checked;
  const chainText = any ? 'on EVERY EVM chain (chain id 0)' : `on chain ${ui.chain.value === 'custom' ? opt(ui.chainId.value) || '?' : ui.chain.value}`;
  ui.delegate.disabled = mode !== 'delegate';
  ui.authNonce.disabled = mode === 'none';
  ui.anyChain.label.hidden = mode === 'none';
  ui.danger.hidden = mode === 'none' || ui.type.value !== 'eip7702';
  ui.danger.classList.toggle('revoke', mode === 'revoke');
  ui.confirmAnyChain.label.hidden = !any;
  if (mode === 'revoke') {
    ui.dangerText.textContent = `This clears the delegation of ${authority} ${chainText}: it becomes a plain account again.`;
    ui.dangerDelegate.textContent = '';
    ui.confirmDelegation.label.hidden = true;
  } else {
    ui.dangerText.textContent = `Signing this authorization lets the contract below control ${authority} ${chainText}: its code can move every coin and token the account holds, now and later, until the delegation is revoked. Only for a contract you have checked and trust.`;
    ui.dangerDelegate.textContent = `Delegate: ${delegate || '(enter the contract address)'}`;
    ui.confirmDelegation.label.hidden = false;
    ui.confirmDelegation.label.lastChild.textContent = ` I trust the contract ${delegate || '…'} with everything ${authority} holds`;
  }
}

const authState = () => ({
  mode: ui.authMode.value, authorityKey: ui.authKey.value, delegate: ui.delegate.value, nonce: ui.authNonce.value,
  anyChain: ui.anyChain.box.checked, presigned: ui.authPresigned.value,
  confirmDelegation: ui.confirmDelegation.box.checked, confirmAnyChain: ui.confirmAnyChain.box.checked,
});

async function signAuthorizationOnly() {
  await busy(ui.authSoloBtn, 'Signing…', ui.authSoloErr, async () => {
    const a = authState();
    if (a.mode === 'none') throw new Error('Choose Delegate or Revoke first.');
    if (!opt(a.nonce)) throw new Error('Authorization nonce: the account’s current nonce (+ 1 if it also sends the transaction).');
    const [entry] = authorizationList({ ...a, presigned: '' }, chainIdOf(ui.chain.value === 'custom' ? ui.chainId.value : ui.chain.value));
    const { key, ...Authorization } = entry;
    const r = await api.kt('evmSignAuthorization', { Key: key, Authorization, ...confirmFlags(a) });
    const w = warningList(r.Warnings);
    ui.authSoloOut.replaceChildren(...[w, outBlock('Signed authorization (for the sponsor’s authorizationList)', JSON.stringify(r.Authorization, null, 2), { rows: true })].filter(Boolean));
  });
}

// --- EIP-4844: blobs --------------------------------------------------------------------

function buildBlob() {
  ui.blobHashes = textarea({ rows: 2, placeholder: '0x01… one versioned hash per line' });
  ui.blobFee = input({ mono: true, inputMode: 'decimal', placeholder: 'gwei' });
  ui.blobSidecar = textarea({ rows: 3, placeholder: '{"blobs": ["0x…"], "commitments": ["0x…"], "proofs": ["0x…"]}' });
  return stack(12, subhead('Blobs (EIP-4844)'),
    note('This page has no KZG library: the blobs’ versioned hashes, commitments and proofs are computed elsewhere. The transaction signed here names the blobs by their hashes; nodes take it with the blobs (the sidecar) only.'),
    field('Blob versioned hashes', ui.blobHashes),
    field('Max fee per blob gas (gwei)', ui.blobFee, 'Fill asks the node (twice the blob base fee).', { optional: true }),
    field('Blob sidecar (JSON)', ui.blobSidecar, 'go-ethereum’s form. Needed to broadcast: it gives the network form. Checked against the hashes; the proofs are the node’s to verify.', { optional: true }));
}

function callChanged() {
  const m = ui.callMode.value;
  const erc20 = m === 'erc20Transfer' || m === 'erc20Approve';
  ui.erc20.hidden = !erc20;
  ui.abi.hidden = m !== 'abi';
  ui.raw.hidden = m !== 'raw';
  ui.approveMax.hidden = m !== 'erc20Approve';
  if (m !== 'erc20Approve') { ui.approveMaxBox.checked = false; ui.erc20Amount.disabled = false; }
  ui.erc20RecipientField.querySelector('label').textContent = m === 'erc20Approve' ? 'Spender' : 'Recipient';
  ui.toFieldLabel.textContent = erc20 ? 'Token contract' : m === 'abi' || m === 'raw' ? 'Contract' : 'To';
  ui.toFieldHint.textContent = erc20 ? 'The token’s contract: the transaction goes to it, with no value.' : 'Leave empty to deploy a contract (with the init code as calldata).';
  ui.valueField.hidden = erc20;
  erc20Hint();
}

function valueHint() {
  const v = ui.value.value.trim();
  ui.valueHint.className = 'kt-hint';
  if (!v) { ui.valueHint.textContent = ''; return; }
  try { ui.valueHint.textContent = `= ${weiText(toBase(v, NATIVE_DECIMALS))}`; } catch (e) { ui.valueHint.textContent = e.message; ui.valueHint.className = 'kt-hint bad'; }
}

function erc20Hint() {
  const v = ui.erc20Amount.value.trim();
  const d = ui.erc20Decimals.value.trim();
  ui.erc20Hint.className = 'kt-hint';
  if (ui.approveMaxBox.checked) { ui.erc20Hint.textContent = 'Unlimited.'; ui.erc20Hint.className = 'kt-hint bad'; return; }
  if (!v || !/^\d+$/.test(d)) { ui.erc20Hint.textContent = v ? 'In whole tokens; base units shown once the decimals are known.' : ''; return; }
  try { ui.erc20Hint.textContent = `= ${group(toBase(v, Number(d)))} base units`; } catch (e) { ui.erc20Hint.textContent = e.message; ui.erc20Hint.className = 'kt-hint bad'; }
}

function feeHint() {
  ui.feeHint.className = 'kt-hint';
  try {
    const gas = ui.gas.value.trim();
    const price = dynamicFee(ui.type.value) ? ui.maxFee.value.trim() : ui.gasPrice.value.trim();
    const parts = [];
    for (const [label, i] of dynamicFee(ui.type.value) ? [['max fee', ui.maxFee], ['priority', ui.maxPriority]] : [['gas price', ui.gasPrice]]) {
      if (i.value.trim()) parts.push(`${label} ${group(toBase(i.value, GWEI))} wei`);
    }
    if (gas && price && /^\d+$/.test(gas)) {
      const cost = (BigInt(gas) * BigInt(toBase(price, GWEI))).toString();
      parts.push(`at most ${weiText(cost)} in fees`);
    }
    ui.feeHint.textContent = parts.join(' · ');
  } catch (e) {
    ui.feeHint.textContent = e.message;
    ui.feeHint.className = 'kt-hint bad';
  }
}

function readState() {
  const m = ui.callMode.value;
  return {
    key: ui.key.value,
    chainId: ui.chain.value === 'custom' ? ui.chainId.value : ui.chain.value,
    type: ui.type.value,
    nonce: ui.nonce.value, gas: ui.gas.value,
    maxFee: ui.maxFee.value, maxPriority: ui.maxPriority.value, gasPrice: ui.gasPrice.value,
    to: ui.to.value,
    value: m === 'erc20Transfer' || m === 'erc20Approve' ? '' : ui.value.value,
    call: {
      mode: m, signature: ui.abiSig.value, args: ui.abiArgs.value, recipient: ui.erc20Recipient.value,
      amount: ui.erc20Amount.value, decimals: ui.erc20Decimals.value, max: ui.approveMaxBox.checked, data: ui.rawData.value,
    },
    accessList: ui.accessList.value,
    blob: { hashes: ui.blobHashes.value, maxFeePerBlobGas: ui.blobFee.value },
    auth: authState(),
  };
}

/** What evmSign / evmAttachSignature take beyond Tx: the confirmations, the blob sidecar. */
const signExtras = () => ({
  ...(ui.type.value === 'eip7702' ? confirmFlags(authState()) : {}),
  ...(ui.type.value === 'eip4844' ? blobSidecar(ui.blobSidecar.value) : {}),
});

const specOf = () => {
  const s = readState();
  if (!s.key) throw new Error('Add a secp256k1 key on the Keys tab first.');
  return evmSpec(s);
};
const hints = () => previewOptions({ signatures: ui.sigs.value, balance: ui.balance.value });

function run(btn, label, work) {
  return busy(btn, label, ui.err, work);
}

async function preview() {
  const Tx = specOf();
  const r = await api.kt('evmPreview', { Tx, ...hints() });
  lastTx = Tx;
  showReview(r.Preview, 'Preview');
}

async function sign() {
  const Tx = specOf();
  const r = await api.kt('evmSign', { Tx, ...hints(), ...signExtras() });
  lastTx = r.Tx;
  if (r.WatchOnly) {
    showReview(r.Preview, 'Unsigned transaction (watch-only sender)');
    showUnsigned(r, r.From);
    return;
  }
  showReview(r.Preview, 'What you signed');
  showSigned(r.Signed);
}

async function prepare() {
  const Tx = specOf();
  const r = await api.kt('evmPrepare', { Tx, ...hints() });
  lastTx = r.Tx;
  showReview(r.Preview, 'Unsigned transaction');
  showUnsigned(r, r.Tx.from);
}

/** An unsigned transaction for an external signer; the attach form is filled in. */
function showUnsigned(r, from) {
  const box = el('div', 'kt-result stack gap-12');
  box.append(subhead('For an external signer'),
    note(`Sign the signing hash (or the unsigned transaction) with ${from ? `the key of ${from}` : 'the other signer'}, then paste its signature under “Attach a signature”.`),
    outBlock('Signing hash', r.Unsigned.signingHash),
    outBlock('Unsigned transaction (hex)', r.Unsigned.unsigned, { rows: true }),
    outBlock('Transaction spec (JSON)', JSON.stringify(r.Tx, null, 2), { rows: true }));
  ui.output.replaceChildren(box);
  ui.attachTx.value = JSON.stringify(r.Tx, null, 2);
  if (from) ui.attachFrom.value = from;
  ui.tools.open = true;
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

/**
 * KeyTool:evmAttachSignature parameters of a pasted signature: hex r ‖ s ‖ v
 * (or r ‖ s), or r, s and yParity / v separated by commas or spaces, or a
 * JSON object {r, s, yParity | v}.
 */
export function signatureParams(text) {
  const t = String(text || '').trim();
  if (!t) throw new Error('Paste the signature.');
  let parts = null;
  if (t.startsWith('{')) {
    const o = parseJson(t, 'Signature');
    parts = [o.r, o.s, o.yParity ?? o.v];
    if (parts[0] == null || parts[1] == null) throw new Error('Signature: {r, s, yParity} or {r, s, v}');
  } else if (/[\s,]/.test(t)) {
    parts = t.split(/[\s,]+/).filter(Boolean);
    if (parts.length < 2 || parts.length > 3) throw new Error('Signature: r, s and yParity (or v)');
  }
  if (!parts) return { Signature: t };
  const out = { R: String(parts[0]), S: String(parts[1]) };
  if (parts[2] != null) {
    const n = Number(parts[2]);
    if (!Number.isSafeInteger(n) || n < 0) throw new Error('Signature: yParity (0/1) or v must be a number');
    if (n <= 1) out.YParity = n; else out.V = n;
  }
  return out;
}

async function fill() {
  await busy(ui.fillBtn, 'Asking the node…', ui.fillErr, async () => {
    const Tx = specOf();
    const params = { Tx, ...ui.rpc.params() };
    api.requireOnline('Filling the nonce, gas and fees');
    const r = await api.kt('evmFill', params);
    const t = r.Tx;
    if (t.nonce !== undefined) ui.nonce.value = String(t.nonce);
    if (t.gas !== undefined) ui.gas.value = String(t.gas);
    if (t.type) ui.type.value = t.type;
    typeChanged();
    if (t.maxFeePerGas) ui.maxFee.value = fromBase(t.maxFeePerGas, GWEI);
    if (t.maxPriorityFeePerGas) ui.maxPriority.value = fromBase(t.maxPriorityFeePerGas, GWEI);
    if (t.gasPrice) ui.gasPrice.value = fromBase(t.gasPrice, GWEI);
    if (t.maxFeePerBlobGas) ui.blobFee.value = fromBase(t.maxFeePerBlobGas, GWEI);
    const mine = (t.authorizationList || []).find(a => a.key && a.nonce !== undefined);
    if (mine && !opt(ui.authNonce.value)) ui.authNonce.value = String(mine.nonce);
    if (t.call && t.call.decimals !== undefined) { ui.erc20Decimals.value = String(t.call.decimals); erc20Hint(); }
    feeHint();
    const host = (() => { try { return new URL(r.Rpc).host; } catch { return 'the node'; } })();
    ui.fillOut.textContent = `Filled ${(r.Filled || []).join(', ') || 'nothing'} from ${host}. Balance of ${r.From}: ${weiText(r.Balance)}.`;
    showReview(r.Preview, 'Preview');
  });
}

async function balance() {
  await busy(ui.balanceBtn, 'Asking…', ui.balanceErr, async () => {
    if (!ui.key.value) throw new Error('Add a secp256k1 key first.');
    const params = { ChainId: Number(chainIdOf(ui.chain.value === 'custom' ? ui.chainId.value : ui.chain.value)), Key: ui.key.value, ...ui.rpc.params() };
    api.requireOnline('A balance lookup');
    const r = await api.kt('evmBalance', params);
    ui.balanceOut.textContent = `${r.Address}: ${r.Formatted} ${r.Symbol || ''} (${group(r.Balance)} wei)`;
    ui.balance.value = fromBase(r.Balance, NATIVE_DECIMALS);
  });
}

/** An evm preview (TxPreview). */
function previewNode(p) {
  const dec = p.nativeDecimals ?? NATIVE_DECIMALS;
  const sym = p.nativeSymbol || 'native coin';
  const wrap = el('div', 'stack gap-12');
  const fees = dynamicFee(p.type)
    ? `max ${gweiText(p.maxFeePerGas || '0')}, priority ${gweiText(p.maxPriorityFeePerGas || '0')}`
    : p.gasPrice ? gweiText(p.gasPrice) : '';
  wrap.append(kvList([
    ['Chain', `${p.chainName || 'unknown chain'} (${p.chainId})`],
    ['Type', p.type],
    ['From', p.from, { mono: true }],
    ['To', p.to || (p.contractAddress ? `new contract ${p.contractAddress}` : 'contract creation'), { mono: true }],
    ['Value', `${p.valueFormatted} ${sym} · ${group(p.value)} wei`],
    ['Nonce', String(p.nonce)],
    ['Gas limit', group(p.gas)],
    ['Fees per gas', fees],
    ['Fee at most', p.maxFeeCost ? `${fromBase(p.maxFeeCost, dec)} ${sym}` : ''],
    ['Blob fee at most', p.maxBlobFeeCost ? `${fromBase(p.maxBlobFeeCost, dec)} ${sym} (${group(p.blobGas)} blob gas × ${gweiText(p.maxFeePerBlobGas)})` : ''],
    ['Total at most', p.maxTotalCost ? `${fromBase(p.maxTotalCost, dec)} ${sym}` : ''],
    ['Hash', p.hash, { mono: true }],
    ['Signing hash', p.signingHash, { mono: true }],
    ['Explorer', p.explorerUrl, { mono: true }],
  ]));
  if (p.call) {
    const c = el('div', 'kt-call stack gap-6');
    c.append(el('strong', '', p.call.signature || `Unknown function ${p.call.selector}`));
    for (const a of p.call.args || []) {
      const v = typeof a.value === 'string' ? a.value : JSON.stringify(a.value);
      c.append(el('div', 'kt-mono', `${a.name ? `${a.name} ` : ''}(${a.type}): ${v}`));
    }
    wrap.append(c);
  }
  if (p.data && p.data !== '0x') wrap.append(details('Calldata', outBlock('Calldata (hex)', p.data, { rows: true })));
  if (p.accessList?.length) wrap.append(details('Access list', outBlock('Access list', JSON.stringify(p.accessList, null, 2), { rows: true })));
  for (const a of p.authorizations || []) {
    const box = el('div', `kt-danger stack gap-6${a.revocation ? ' revoke' : ''}`);
    const chainText = a.chainId === '0' ? 'EVERY chain' : `chain ${a.chainId}`;
    box.append(el('strong', '', a.revocation ? 'Revokes a delegation' : 'Delegates an account'),
      kvList([
        ['Account', a.authority || '(signed when the transaction is)', { mono: true }],
        [a.revocation ? 'Delegate' : 'To the code of', a.revocation ? 'none (zero address)' : a.address, { mono: true }],
        ['Valid on', chainText],
        ['Nonce', String(a.nonce)],
        ['Signed', a.signed ? 'yes' : 'not yet'],
      ]));
    wrap.append(box);
  }
  if (p.blobVersionedHashes?.length) wrap.append(details(`Blobs (${p.blobVersionedHashes.length})`, outBlock('Versioned hashes', p.blobVersionedHashes.join('\n'), { rows: true })));
  const w = warningList(p.warnings);
  if (w) wrap.append(w);
  return wrap;
}

function showReview(p, title) {
  const box = el('div', 'kt-review stack gap-12');
  box.append(subhead(title), previewNode(p));
  ui.review.replaceChildren(box);
}

function showSigned(s) {
  const box = el('div', 'kt-result stack gap-12');
  box.append(subhead('Signed transaction'),
    kvList([['From', s.from, { mono: true }], ['Chain id', String(s.chainId)], ['Type', s.type]]),
    outBlock('Transaction hash', s.hash),
    outBlock('Raw transaction (hex)', s.raw, { rows: true }),
    ...(s.networkRaw ? [outBlock('Network form, with the blobs (hex): the one to broadcast', s.networkRaw, { rows: true })] : []),
    broadcastNode(s.networkRaw || s.raw, s.chainId));
  ui.output.replaceChildren(box);
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function broadcastNode(raw, chainId) {
  const err = errorLine();
  const result = el('div');
  const btn = button('btn ghost', 'Broadcast (online)', () => busy(btn, 'Broadcasting…', err, async () => {
    const params = { Raw: raw, ...(chainId ? { ChainId: Number(chainId) } : {}), ...ui.rpc.params() };
    api.requireOnline('Broadcasting');
    const r = await api.call('KeyTool:evmBroadcast', params);
    result.replaceChildren(el('p', 'kt-hint good', 'Sent.'), outBlock('Transaction hash', r.Hash));
  }));
  return stack(8, hint('Or copy the raw transaction and broadcast it from anywhere. The node’s chain id is checked first.'), btn, err, result);
}

// --- Attach a signature, preview a raw transaction -------------------------------------------------

function buildTools() {
  const d = el('details', 'kt-more');
  d.append(el('summary', '', 'Attach an external signature · preview any raw transaction'));
  ui.attachTx = textarea({ rows: 4, placeholder: 'The transaction spec (JSON), as “Prepare unsigned” gives it' });
  ui.attachSig = textarea({ rows: 2, placeholder: '0x… r ‖ s ‖ v (65 bytes), r ‖ s (64 bytes), or r, s, yParity' });
  ui.attachFrom = input({ mono: true, placeholder: '0x… the expected signer' });
  ui.attachErr = errorLine();
  ui.attachBtn = button('btn ghost sm', 'Attach the signature', attach);
  ui.rawTx = textarea({ rows: 3, placeholder: '0x02f8… signed or unsigned' });
  ui.rawErr = errorLine();
  ui.rawBtn = button('btn ghost sm', 'Preview', previewRaw);
  ui.rawSend = button('btn subtle sm', 'Broadcast it (online)', sendRaw);
  ui.rawOut = el('div', 'stack gap-12');
  d.append(stack(14,
    subhead('Attach a signature'),
    field('Transaction spec', ui.attachTx, 'Filled in by “Prepare unsigned”; edit only if you know why.'),
    field('Signature', ui.attachSig),
    field('Signer address', ui.attachFrom, 'Checked against the signature when given.', { optional: true }),
    ui.attachErr, ui.attachBtn,
    subhead('Preview a raw transaction'),
    field('Raw transaction', ui.rawTx), ui.rawErr, buttons(ui.rawBtn, ui.rawSend), ui.rawOut));
  return d;
}

async function attach() {
  await busy(ui.attachBtn, 'Attaching…', ui.attachErr, async () => {
    const Tx = parseJson(ui.attachTx.value.trim() || 'null', 'Transaction spec');
    if (!Tx || typeof Tx !== 'object') throw new Error('Paste the transaction spec (JSON) first, or use “Prepare unsigned”.');
    const params = { Tx, ...signatureParams(ui.attachSig.value), ...(Tx.blobVersionedHashes ? blobSidecar(ui.blobSidecar.value) : {}) };
    if (ui.attachFrom.value.trim()) params.From = ui.attachFrom.value.trim();
    const r = await api.kt('evmAttachSignature', params);
    showReview(r.Preview, 'Signed with the external signature');
    showSigned(r.Signed);
  });
}

async function previewRaw() {
  await busy(ui.rawBtn, 'Reading…', ui.rawErr, async () => {
    const Raw = ui.rawTx.value.trim();
    if (!Raw) throw new Error('Paste a raw transaction (hex).');
    const r = await api.kt('evmPreview', { Raw: Raw.startsWith('0x') ? Raw : `0x${Raw}`, ...hints() });
    ui.rawOut.replaceChildren(previewNode(r.Preview));
  });
}

async function sendRaw() {
  await busy(ui.rawSend, 'Broadcasting…', ui.rawErr, async () => {
    const Raw = ui.rawTx.value.trim();
    if (!Raw) throw new Error('Paste a signed raw transaction (hex).');
    const params = { Raw: Raw.startsWith('0x') ? Raw : `0x${Raw}`, ...ui.rpc.params() };
    api.requireOnline('Broadcasting');
    const r = await api.call('KeyTool:evmBroadcast', params);
    ui.rawOut.replaceChildren(el('p', 'kt-hint good', `Sent on chain ${r.ChainId}.`), outBlock('Transaction hash', r.Hash));
  });
}

