// js/wallet-host.js: the page's side of the wallet the shell holds. These run
// it against a stand-in for the shell's commands.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const src = fs.readFileSync(path.join(root, 'js', 'wallet-host.js'), 'utf8');
const vectors = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'vault-vectors.json'), 'utf8'));

function load(reply) {
    const calls = [];
    const self = {
        console: { log() {} },
        __TAURI_INTERNALS__: {
            invoke: (cmd, args) => {
                calls.push([cmd, args]);
                return reply ? reply(cmd, args) : Promise.resolve(null);
            },
        },
    };
    new Function('self', src)(self);
    return { H: self.WalletHost, calls };
}
const OPENED = { account: { public_key: '02aa', chain: 'bb' }, imported: ['1Imported'], record: null, autopay: false };
const settle = () => new Promise((r) => setTimeout(r, 0));

test('without the shell the host is inactive', () => {
    const self = {};
    new Function('self', src)(self);
    assert.equal(self.WalletHost.active, false);
    assert.equal(load().H.active, true);
});

test('open sends the password and the stored record and mirrors what came back', async () => {
    const { H, calls } = load(() => Promise.resolve(Object.assign({}, OPENED, { record: '{"new":1}', autopay: true })));
    assert.equal(H.session.unlocked, false);
    const r = await H.open('pw', '{"stored":1}');
    assert.deepEqual(calls, [['vault_open', { password: 'pw', record: '{"stored":1}' }]]);
    assert.equal(r.record, '{"new":1}');
    assert.equal(H.session.unlocked, true);
    assert.equal(H.session.autopay, true);
    assert.deepEqual(H.session.account, OPENED.account);
    assert.deepEqual(H.session.imported, ['1Imported']);
});

test('a refused open leaves the session locked and gives the reason', async () => {
    const { H } = load(() => Promise.reject('wrong-password'));
    await assert.rejects(H.open('pw', '{}'), (e) => e === 'wrong-password');
    assert.equal(H.session.unlocked, false);
    assert.equal(H.session.account, null);
});

test('create sends the seed once and keeps no copy of it', async () => {
    const { H, calls } = load(() => Promise.resolve(Object.assign({}, OPENED, { imported: [], record: '{"r":1}' })));
    await H.create('pw', 'a1b2', '{"k":"v"}');
    assert.deepEqual(calls, [['vault_create', { password: 'pw', seedHex: 'a1b2', importedJson: '{"k":"v"}' }]]);
    assert.equal(H.session.unlocked, true);
    assert.ok(!JSON.stringify(H.session).includes('a1b2'));
});

test('commands reach the shell one at a time, in the order they were made', async () => {
    const release = [];
    const started = [];
    const { H } = load((cmd) => { started.push(cmd); return new Promise((r) => release.push(r)); });
    H.lock();
    H.setAutopay(false);
    H.status();
    await settle();
    assert.deepEqual(started, ['vault_lock']);
    release.shift()(null);
    await settle();
    assert.deepEqual(started, ['vault_lock', 'vault_set_autopay']);
    release.shift()(null);
    await settle();
    assert.deepEqual(started, ['vault_lock', 'vault_set_autopay', 'vault_status']);
});

test('a lock made after an unlock reaches the shell after it', async () => {
    const release = [];
    const started = [];
    const { H } = load((cmd) => { started.push(cmd); return new Promise((r) => release.push(r)); });
    H.open('pw', '{}');
    H.lock();
    await settle();
    assert.deepEqual(started, ['vault_open']);
    release.shift()(OPENED);
    await settle();
    assert.deepEqual(started, ['vault_open', 'vault_lock']);
});

test('a failed command does not hold up the ones behind it', async () => {
    let n = 0;
    const { H } = load(() => (n++ === 0 ? Promise.reject('locked') : Promise.resolve({ unlocked: false, autopay: false })));
    const first = H.importKey('a key', false).catch((e) => e);
    const second = H.status();
    assert.equal(await first, 'locked');
    assert.deepEqual(await second, { unlocked: false, autopay: false });
});

test('lock drops the account at once, before the shell answers', async () => {
    const { H, calls } = load((cmd) => (cmd === 'vault_open' ? Promise.resolve(OPENED) : new Promise(() => {})));
    await H.open('pw', '{}');
    H.lock();
    assert.equal(H.session.unlocked, false);
    assert.equal(H.session.account, null);
    assert.deepEqual(H.session.imported, []);
    await settle();
    assert.equal(calls[1][0], 'vault_lock');
});

test('a private key or the seed is asked for with the password typed for that view', async () => {
    const { H, calls } = load((cmd) => Promise.resolve(cmd === 'vault_reveal_seed' ? '5eed' : 'the key'));
    assert.equal(await H.revealKey('pw', true, 7, '1A'), 'the key');
    assert.equal(await H.revealSeed('pw 2'), '5eed');
    assert.deepEqual(calls, [
        ['vault_reveal_key', { password: 'pw', testnet: true, index: 7, address: '1A' }],
        ['vault_reveal_seed', { password: 'pw 2' }],
    ]);
});

test('a refusal to show a secret reaches the caller with its reason', async () => {
    const { H } = load(() => Promise.reject('wrong-password'));
    assert.equal(await H.revealKey('no', false, 0, '1A').catch((e) => e), 'wrong-password');
    assert.equal(await H.revealSeed('no').catch((e) => e), 'wrong-password');
});

test('nothing the shell showed stays in the host afterwards', async () => {
    const { H } = load((cmd) => Promise.resolve(cmd === 'vault_open' ? OPENED : 'a secret value'));
    await H.open('pw', '{}');
    await H.revealKey('pw', false, 0, '1A');
    await H.revealSeed('pw');
    const held = (value, seen = new Set()) => {
        if (typeof value === 'string') return value.includes('a secret value');
        if (!value || (typeof value !== 'object' && typeof value !== 'function') || seen.has(value)) return false;
        seen.add(value);
        return Object.keys(value).some((k) => held(value[k], seen));
    };
    assert.equal(held(H), false);
    // The loan the page had before: no way left to read a key between calls.
    for (const name of ['withKey', 'key', 'withSeed', 'seed']) assert.equal(name in H, false, name);
});

test('Auto-BTCpay is turned on with the password and the two limits, and stays off when the shell refuses', async () => {
    const ok = load(() => Promise.resolve(null));
    await ok.H.setAutopay(true, 'a password 12', 1000000, 5000000);
    assert.deepEqual(ok.calls, [['vault_set_autopay', { on: true, password: 'a password 12', perPayment: 1000000, perDay: 5000000 }]]);
    assert.equal(ok.H.session.autopay, true);
    await ok.H.setAutopay(false);
    assert.deepEqual(ok.calls[1], ['vault_set_autopay', { on: false }]);
    assert.equal(ok.H.session.autopay, false);

    for (const why of ['locked', 'wrong-password', 'limits']) {
        const refused = load(() => Promise.reject(why));
        await assert.rejects(refused.H.setAutopay(true, 'x', 1, 2), (e) => e === why);
        assert.equal(refused.H.session.autopay, false);
    }
});

test('at page start the wallet is locked and the shell is asked whether Auto-BTCpay is on', async () => {
    const { H, calls } = load((cmd) => Promise.resolve(cmd === 'vault_status' ? { unlocked: false, autopay: true } : null));
    await H.init();
    assert.deepEqual(calls.map((c) => c[0]), ['vault_lock', 'vault_status']);
    assert.equal(H.session.autopay, true);
    assert.equal(H.session.unlocked, false);
});

test('reset locks and turns Auto-BTCpay off', async () => {
    const { H, calls } = load(() => Promise.resolve(null));
    await H.reset();
    assert.deepEqual(calls, [['vault_lock', {}], ['vault_set_autopay', { on: false }]]);
});

test('import, remove, change password and check pass their arguments and give back the answer', async () => {
    const { H, calls } = load((cmd) => Promise.resolve(cmd === 'vault_check_password' ? true : cmd === 'vault_import_key' ? { address: '1A', record: '{"r":2}' } : '{"r":1}'));
    // The key goes as typed; the address it belongs to comes back.
    assert.deepEqual(await H.importKey('p2wpkh:key', true), { address: '1A', record: '{"r":2}' });
    assert.deepEqual(H.session.imported, ['1A']);
    await H.importKey('p2wpkh:key', true);
    assert.deepEqual(H.session.imported, ['1A']);
    assert.equal(await H.removeKey('1A'), '{"r":1}');
    assert.deepEqual(H.session.imported, []);
    assert.equal(await H.setPassword('old', 'new', '{"s":1}'), '{"r":1}');
    assert.equal(await H.checkPassword('pw', '{"s":1}'), true);
    assert.deepEqual(calls, [
        ['vault_import_key', { key: 'p2wpkh:key', testnet: true }],
        ['vault_import_key', { key: 'p2wpkh:key', testnet: true }],
        ['vault_remove_key', { address: '1A' }],
        ['vault_set_password', { currentPassword: 'old', newPassword: 'new', record: '{"s":1}' }],
        ['vault_check_password', { password: 'pw', record: '{"s":1}' }],
    ]);
});

test('once: a second press while the first is under way does nothing', async () => {
    let release;
    const { H } = load(() => Promise.resolve(null));
    let runs = 0;
    const work = () => { runs++; return new Promise((r) => { release = r; }); };
    H.once(work);
    H.once(work);
    assert.equal(runs, 1);
    assert.equal(H.isBusy(), true);
    release();
    await settle();
    assert.equal(H.isBusy(), false);
    H.once(work);
    assert.equal(runs, 2);
    release();
});

// The page shows addresses from the account's public key alone. The bundled
// bitcore-lib must give, from that key, the addresses it gives from the seed.
test('addresses derived from the public account node are the ones the seed gives', () => {
    const ctx = { console, setTimeout, clearTimeout, Uint8Array, ArrayBuffer, crypto: require('node:crypto').webcrypto };
    ctx.window = ctx; ctx.self = ctx; ctx.global = ctx;
    vm.createContext(ctx);
    vm.runInContext(fs.readFileSync(path.join(root, 'js', 'bitcore-lib.min.js'), 'utf8'), ctx);
    vm.runInContext("var bc = require('bitcore-lib');", ctx);
    const app = fs.readFileSync(path.join(root, 'js', 'freewallet-desktop.js'), 'utf8');
    const start = app.indexOf('function accountAddressPublicKey(');
    assert.notEqual(start, -1);
    vm.runInContext(app.slice(start, app.indexOf('\n}\n', start) + 3), ctx);
    let checked = 0;
    for (const w of vectors.wallets) {
        for (const c of w.children) {
            ctx.args = { account: { public_key: w.account_pubkey, chain: w.account_chain }, index: c.index };
            const got = vm.runInContext("(function(){ var k = accountAddressPublicKey(args.account, args.index, bc.Networks.livenet); return [k.toBuffer().toString('hex'), bc.Address(k, bc.Networks.livenet).toString()]; })()", ctx);
            assert.equal(got[0], c.pubkey, 'public key ' + c.index + ' of ' + w.seed);
            assert.equal(got[1], c.address_mainnet, 'address ' + c.index + ' of ' + w.seed);
            checked++;
        }
    }
    assert.ok(checked >= 60);
});

test('an unlock that a lock overtook leaves the page locked, as the shell is', async () => {
    const release = [];
    const { H } = load(() => new Promise((r) => release.push(r)));
    for (const start of [() => H.open('pw', '{}'), () => H.create('pw', 'a1b2', null)]) {
        const pending = start();
        H.lock();
        await settle();
        release.shift()(OPENED);
        await pending;
        assert.equal(H.session.unlocked, false);
        assert.equal(H.session.account, null);
        assert.deepEqual(H.session.imported, []);
        release.shift()(null);
        await settle();
    }
    // An unlock made after the lock still opens.
    const later = H.open('pw', '{}');
    await settle();
    release.shift()(OPENED);
    await later;
    assert.equal(H.session.unlocked, true);
});

test('once: work that throws does not block the next press', async () => {
    const { H } = load();
    assert.throws(() => H.once(() => { throw new Error('bad legacy data'); }), /bad legacy data/);
    assert.equal(H.isBusy(), false);
    let ran = 0;
    H.once(() => { ran++; return Promise.resolve(); });
    assert.equal(ran, 1);
});
