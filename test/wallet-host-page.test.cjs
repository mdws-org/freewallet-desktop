// The page functions that hand work to the shell (js/freewallet-desktop.js),
// run with a stand-in shell and the page's real crypto code.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const C = require('crypto-js');

const root = path.join(__dirname, '..');
const app = fs.readFileSync(path.join(root, 'js', 'freewallet-desktop.js'), 'utf8');
const self = { CryptoJS: C };
new Function('self', 'module', 'require', 'process', fs.readFileSync(path.join(root, 'js', 'wallet-crypto.js'), 'utf8'))(self, undefined, require, process);

function appFunction(name) {
    const start = app.indexOf('function ' + name + '(');
    assert.notEqual(start, -1, name + ' not found');
    return app.slice(start, app.indexOf('\n}\n', start) + 3);
}
function store() {
    const m = new Map();
    return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => { m.set(k, String(v)); }, removeItem: (k) => { m.delete(k); } };
}
const NAMES = ['readVault', 'storeVaultRecord', 'readV1Wallet', 'rebuildVaultFromV1Host', 'migrateWalletToV2', 'recoverVaultFromV1Backup',
    'isValidWalletPassword', 'checkWalletPassword', 'hostOpenWallet', 'hostUnlockWallet', 'hostChangeWalletPassword', 'discardV1Backup', 'validateNewWalletPassword'];
function page(active, reply) {
    const calls = [];
    const host = (name) => (...args) => { calls.push([name, ...args]); return reply(name, ...args); };
    const WalletHost = { active, once: (work) => { calls.push(['once']); work(); } };
    for (const n of ['open', 'create', 'checkPassword', 'setPassword']) WalletHost[n] = host(n);
    const ctx = { ls: store(), ss: store(), FW: {}, WalletCrypto: self.WalletCrypto, WalletHost, JSON, Promise, console: { log() {} }, parseInt };
    vm.createContext(ctx);
    vm.runInContext(NAMES.map(appFunction).join('\n\n'), ctx);
    return { ctx, calls, run: (code) => vm.runInContext(code, ctx) };
}
const SEED = '000102030405060708090a0b0c0d0e0f';
const settle = () => new Promise((r) => setTimeout(r, 0));

test('a legacy wallet that had a password is decrypted by the page and handed to the shell to write', async () => {
    const p = page(true, () => Promise.resolve({ record: '{"written":"by the shell"}' }));
    const pw = 'the real legacy pw 5';
    p.ctx.ls.setItem('walletEncrypted', 1);
    p.ctx.ls.setItem('wallet', C.AES.encrypt(SEED, pw).toString());
    p.ctx.ls.setItem('walletKeys', C.AES.encrypt('{"1imp":"legwif"}', pw).toString());
    p.ctx.ls.setItem('walletPassword', C.AES.encrypt(pw, pw).toString());

    assert.equal(p.run('migrateWalletToV2("not the password", null, rebuildVaultFromV1Host)'), false);
    assert.deepEqual(p.calls, [], 'a wrong legacy password reaches the shell with nothing');

    assert.equal(await p.run(`migrateWalletToV2(${JSON.stringify(pw)}, null, rebuildVaultFromV1Host)`), true);
    assert.deepEqual(p.calls, [['create', pw, SEED, '{"1imp":"legwif"}']]);
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"written":"by the shell"}');
    assert.equal(p.ctx.ss.getItem('wallet'), null, 'the page keeps no copy of the seed');
    assert.ok(p.ctx.ls.getItem('wallet'), 'the legacy copy stays until the next unlock');
});

test('a legacy wallet without a password is written under the new one, and a shell refusal writes nothing', async () => {
    const p = page(true, () => Promise.resolve({ record: '{"r":2}' }));
    p.ctx.ls.setItem('wallet', C.AES.encrypt(SEED, 'generated').toString());
    p.ctx.ls.setItem('walletPassword', 'generated');
    assert.equal(await p.run('migrateWalletToV2(null, "a new password 12", rebuildVaultFromV1Host)'), true);
    assert.deepEqual(p.calls, [['create', 'a new password 12', SEED, '{}']]);

    const refused = page(true, () => Promise.reject('no-random'));
    refused.ctx.ls.setItem('wallet', C.AES.encrypt(SEED, 'generated').toString());
    refused.ctx.ls.setItem('walletPassword', 'generated');
    assert.equal(await refused.run('migrateWalletToV2(null, "a new password 12", rebuildVaultFromV1Host)'), false);
    assert.equal(refused.ctx.ls.getItem('walletVault'), null);
});

test('under the shell the wallet password is checked by the shell, behind the double-press guard', async () => {
    let answer = true;
    const p = page(true, () => Promise.resolve(answer));
    p.ctx.ls.setItem('walletVault', '{"stored":1}');
    p.ctx.out = [];
    p.run('checkWalletPassword("pw", function(){ out.push("yes"); }, function(){ out.push("no"); })');
    await settle();
    answer = false;
    p.run('checkWalletPassword("pw2", function(){ out.push("yes"); }, function(){ out.push("no"); })');
    await settle();
    assert.deepEqual(p.calls, [['once'], ['checkPassword', 'pw', '{"stored":1}'], ['once'], ['checkPassword', 'pw2', '{"stored":1}']]);
    assert.deepEqual(Array.from(p.ctx.out), ['yes', 'no']);
});

test('outside the shell the page checks the password itself and the shell is not asked', () => {
    const p = page(false, () => { throw new Error('the shell was asked'); });
    const mk = self.WalletCrypto.makeCrypto('a password 12', 50000);
    p.ctx.ls.setItem('walletVault', JSON.stringify({ v: 2, crypto: mk.descriptor }));
    p.ctx.out = [];
    p.run('checkWalletPassword("a password 12", function(){ out.push("yes"); }, function(){ out.push("no"); })');
    p.run('checkWalletPassword("a password 13", function(){ out.push("yes"); }, function(){ out.push("no"); })');
    assert.deepEqual(Array.from(p.ctx.out), ['yes', 'no']);
    assert.deepEqual(p.calls, []);
});

test('unlock under the shell stores a re-keyed record, and maps each refusal to the page message', async () => {
    let reply = () => Promise.resolve({ record: '{"rekeyed":1}' });
    const p = page(true, (...a) => reply(...a));
    p.ctx.ls.setItem('walletVault', '{"stored":1}');
    assert.deepEqual({ ...(await p.run('hostUnlockWallet("pw", "UNREADABLE", "UNDECRYPTABLE")')) }, { err: false, rebuilt: false });
    assert.deepEqual(p.calls, [['open', 'pw', '{"stored":1}']]);
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"rekeyed":1}');

    reply = () => Promise.resolve({ record: null });
    assert.deepEqual({ ...(await p.run('hostUnlockWallet("pw", "UNREADABLE", "UNDECRYPTABLE")')) }, { err: false, rebuilt: false });
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"rekeyed":1}', 'no record came back, so the stored one stays');

    reply = () => Promise.reject('wrong-password');
    assert.deepEqual({ ...(await p.run('hostUnlockWallet("pw", "UNREADABLE", "UNDECRYPTABLE")')) }, { err: 'Invalid password', rebuilt: false });
    // A proven password whose record does not decrypt, with no legacy copy to rebuild from.
    reply = () => Promise.reject('damaged');
    assert.deepEqual({ ...(await p.run('hostUnlockWallet("pw", "UNREADABLE", "UNDECRYPTABLE")')) }, { err: 'UNDECRYPTABLE', rebuilt: false });
    // A record that is not JSON never reaches the shell.
    p.ctx.ls.setItem('walletVault', '{');
    p.calls.length = 0;
    assert.deepEqual({ ...(await p.run('hostUnlockWallet("pw", "UNREADABLE", "UNDECRYPTABLE")')) }, { err: 'UNREADABLE', rebuilt: false });
    assert.deepEqual(p.calls, []);
});

test('an unreadable record is rebuilt under the shell from the legacy copy when the password opens that copy', async () => {
    const p = page(true, () => Promise.resolve({ record: '{"rebuilt":1}' }));
    const pw = 'the real legacy pw 5';
    p.ctx.ls.setItem('walletVault', '{');
    p.ctx.ls.setItem('wallet', C.AES.encrypt(SEED, pw).toString());
    p.ctx.ls.setItem('walletPassword', C.AES.encrypt(pw, pw).toString());
    assert.deepEqual({ ...(await p.run(`hostUnlockWallet(${JSON.stringify(pw)}, "UNREADABLE", "UNDECRYPTABLE")`)) }, { err: false, rebuilt: true });
    assert.deepEqual(p.calls, [['create', pw, SEED, '{}']]);
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"rebuilt":1}');
});

test('change password under the shell: current password first, then the new-password rules, then the change', async () => {
    let current = true;
    const p = page(true, (name) => Promise.resolve(name === 'checkPassword' ? current : '{"changed":1}'));
    p.ctx.ls.setItem('walletVault', '{"stored":1}');
    current = false;
    assert.equal((await p.run('hostChangeWalletPassword("old", "a new password 12", "a new password 12")')).err, 'Current password is not correct');
    current = true;
    assert.match((await p.run('hostChangeWalletPassword("old", "short", "short")')).err, /at least 12 characters/);
    assert.match((await p.run('hostChangeWalletPassword("old", "a new password 12", "a new password 13")')).err, /do not match/);
    assert.equal(p.calls.filter((c) => c[0] === 'setPassword').length, 0);
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"stored":1}');
    assert.equal((await p.run('hostChangeWalletPassword("old", "a new password 12", "a new password 12")')).err, false);
    assert.deepEqual(p.calls[p.calls.length - 1], ['setPassword', 'old', 'a new password 12', '{"stored":1}']);
    assert.equal(p.ctx.ls.getItem('walletVault'), '{"changed":1}');
});
