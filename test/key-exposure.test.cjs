// The rules for when an address's public key counts as visible to others.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// The module as a webview loads it.
const K = (() => {
  const self = {};
  new Function('self', 'module', fs.readFileSync(path.join(__dirname, '..', 'js', 'key-exposure.js'), 'utf8'))(self, undefined);
  return self.KeyExposure;
})();

const LEGACY = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT';
const SEGWIT = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const TAPROOT = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const TAPROOT_TEST = 'tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c';

test('a Taproot address is exposed with no mark; other types are not', () => {
  assert.equal(K.reason({}, TAPROOT), 'taproot');
  assert.equal(K.reason({}, TAPROOT.toUpperCase()), 'taproot');
  assert.equal(K.reason({}, TAPROOT_TEST), 'taproot');
  assert.equal(K.reason({}, SEGWIT), null);
  assert.equal(K.reason({}, LEGACY), null);
  // A longer witness program that starts bc1p is not a Taproot address.
  assert.equal(K.isTaproot(TAPROOT + 'qq'), false);
  assert.equal(K.isTaproot(undefined), false);
});

test('an Esplora answer shows a spend on chain or in the mempool', () => {
  const answer = (chain, pool) => ({ chain_stats: { spent_txo_count: chain }, mempool_stats: { spent_txo_count: pool } });
  assert.equal(K.spentInEsplora(answer(0, 0)), false);
  assert.equal(K.spentInEsplora(answer(2, 0)), true);
  assert.equal(K.spentInEsplora(answer(0, 1)), true);
  assert.equal(K.spentInEsplora({ chain_stats: {}, mempool_stats: {} }), null);
  assert.equal(K.spentInEsplora({ chain_stats: { spent_txo_count: '3' }, mempool_stats: { spent_txo_count: 0 } }), null);
  assert.equal(K.spentInEsplora(null), null);
});

test('a BlockCypher answer shows a spend by its total sent', () => {
  assert.equal(K.spentInBlockcypher({ total_sent: 0 }), false);
  assert.equal(K.spentInBlockcypher({ total_sent: 5000 }), true);
  assert.equal(K.spentInBlockcypher({ balance: 5000 }), null);
  assert.equal(K.spentInBlockcypher({ total_sent: -1 }), null);
});

test('a mark is recorded once and keeps its first reason', () => {
  const marks = {};
  assert.equal(K.record(marks, SEGWIT, 'signed'), true);
  assert.equal(K.record(marks, SEGWIT, 'spent'), false);
  assert.equal(K.reason(marks, SEGWIT), 'signed');
  assert.equal(K.record(marks, LEGACY, 'spent'), true);
  assert.deepEqual(marks, { [SEGWIT]: 'signed', [LEGACY]: 'spent' });
});

test('nothing is recorded for a Taproot address, an unknown reason or no address', () => {
  const marks = {};
  assert.equal(K.record(marks, TAPROOT, 'spent'), false);
  assert.equal(K.record(marks, SEGWIT, 'taproot'), false);
  assert.equal(K.record(marks, SEGWIT, 'seen'), false);
  assert.equal(K.record(marks, '', 'spent'), false);
  assert.deepEqual(marks, {});
});

test('stored marks are read back, and anything else in storage is dropped', () => {
  assert.deepEqual(K.parse(JSON.stringify({ [SEGWIT]: 'spent', [LEGACY]: 'signed' })), { [SEGWIT]: 'spent', [LEGACY]: 'signed' });
  assert.deepEqual(K.parse(JSON.stringify({ [SEGWIT]: 'spent', [LEGACY]: 'nope', x: 1 })), { [SEGWIT]: 'spent' });
  assert.deepEqual(K.parse(null), {});
  assert.deepEqual(K.parse('not json'), {});
  assert.deepEqual(K.parse('["spent"]'), {});
});

test('a name inherited from Object is not a mark', () => {
  assert.equal(K.reason({}, 'constructor'), null);
  assert.equal(K.reason({}, 'toString'), null);
});

test('each reason has its own explanation, and an unknown one has none', () => {
  const texts = ['taproot', 'spent', 'signed'].map(K.explain);
  texts.forEach((t) => assert.ok(t.length > 20));
  assert.equal(new Set(texts).size, 3);
  assert.equal(K.explain('constructor'), '');
});

// The page functions that keep the marks (js/freewallet-desktop.js), run with
// stand-ins for storage and the address list.
function pageWith(stored) {
  const app = fs.readFileSync(path.join(__dirname, '..', 'js', 'freewallet-desktop.js'), 'utf8');
  const code = ['noteKeyExposure', 'noteBroadcast', 'keyExposureMark'].map((name) => {
    const start = app.indexOf('function ' + name + '(');
    assert.notEqual(start, -1, name);
    return app.slice(start, app.indexOf('\n}\n', start) + 3);
  }).join('\n');
  const saved = {};
  const ctx = vm.createContext({
    KeyExposure: K, JSON, redraws: 0, listShown: true,
    ls: { setItem: (k, v) => { saved[k] = v; } },
    escapeHtml: (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;'),
  });
  vm.runInContext('function $(sel){ return { length: (sel === ".address-list" && listShown) ? 1 : 0 }; } function updateAddressList(){ redraws++; }', ctx);
  ctx.FW = { KEY_EXPOSURE: K.parse(stored || null), SIGNED_BY: {} };
  vm.runInContext(code, ctx);
  return { ctx, saved };
}

test('a new mark is stored and the address list is drawn again; a repeat does neither', () => {
  const { ctx, saved } = pageWith();
  vm.runInContext(`noteKeyExposure('${SEGWIT}', 'spent')`, ctx);
  assert.deepEqual(JSON.parse(saved.walletExposure), { [SEGWIT]: 'spent' });
  assert.equal(ctx.redraws, 1);
  delete saved.walletExposure;
  vm.runInContext(`noteKeyExposure('${SEGWIT}', 'signed')`, ctx);
  assert.equal(saved.walletExposure, undefined);
  assert.equal(ctx.redraws, 1);
});

test('a broadcast marks the address that signed that transaction, once', () => {
  const { ctx, saved } = pageWith();
  ctx.FW.SIGNED_BY = { aa: SEGWIT, bb: LEGACY };
  vm.runInContext("noteBroadcast('cc')", ctx);
  assert.equal(saved.walletExposure, undefined);
  vm.runInContext("noteBroadcast('aa')", ctx);
  assert.deepEqual(JSON.parse(saved.walletExposure), { [SEGWIT]: 'spent' });
  assert.equal(JSON.stringify(ctx.FW.SIGNED_BY), JSON.stringify({ bb: LEGACY }));
});

test('the list shows the mark for an exposed address only, with its reason as the tooltip', () => {
  const { ctx } = pageWith(JSON.stringify({ [SEGWIT]: 'signed' }));
  assert.equal(vm.runInContext(`keyExposureMark('${LEGACY}')`, ctx), '');
  const signed = vm.runInContext(`keyExposureMark('${SEGWIT}')`, ctx);
  assert.match(signed, /Public key exposed/);
  assert.ok(signed.includes(K.explain('signed')));
  assert.ok(vm.runInContext(`keyExposureMark('${TAPROOT}')`, ctx).includes(K.explain('taproot').replace(/"/g, '&quot;')));
});
