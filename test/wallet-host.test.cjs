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
    const first = H.importKey('1A', 'key').catch((e) => e);
    const second = H.status();
    assert.equal(await first, 'locked');
    assert.deepEqual(await second, { unlocked: false, autopay: false });
});

test('lock drops the account and any key on loan at once, before the shell answers', async () => {
    const { H, calls } = load((cmd) => (cmd === 'vault_open' ? Promise.resolve(OPENED) : new Promise(() => {})));
    await H.open('pw', '{}');
    H.lock();
    assert.equal(H.session.unlocked, false);
    assert.equal(H.session.account, null);
    assert.deepEqual(H.session.imported, []);
    await settle();
    assert.equal(calls[1][0], 'vault_lock');
});

test('a key is on loan only while the function it was fetched for runs', async () => {
    const { H, calls } = load((cmd) => Promise.resolve(cmd === 'vault_reveal_key' ? 'the key' : OPENED));
    assert.equal(H.key('1A'), false);
    let seen = null, other = null;
    await H.withKey(true, 7, '1A', () => { seen = H.key('1A'); other = H.key('1B'); });
    assert.deepEqual(calls, [['vault_reveal_key', { testnet: true, index: 7, address: '1A' }]]);
    assert.equal(seen, 'the key');
    assert.equal(other, false);
    assert.equal(H.key('1A'), false);
});

test('a lock while a key or the seed is on loan takes it back', async () => {
    const { H } = load((cmd) => Promise.resolve(cmd === 'vault_reveal_seed' ? '5eed' : 'the key'));
    let key = null, seed = null;
    await H.withKey(false, 0, '1A', () => { H.lock(); key = H.key('1A'); });
    await H.withSeed(() => { H.lock(); seed = H.seed(); });
    assert.equal(key, false);
    assert.equal(seed, null);
});

test('a key is taken back when the function throws, and the function still runs when no key came', async () => {
    const { H } = load(() => Promise.resolve('the key'));
    await H.withKey(false, 0, '1A', () => { throw new Error('boom'); }).catch(() => {});
    assert.equal(H.key('1A'), false);

    const refused = load(() => Promise.reject('locked'));
    let ran = false, seen = null;
    await refused.H.withKey(false, 0, '1A', () => { ran = true; seen = refused.H.key('1A'); });
    assert.equal(ran, true);
    assert.equal(seen, false);
});

test('the seed is on loan the same way', async () => {
    const { H, calls } = load(() => Promise.resolve('5eed'));
    assert.equal(H.seed(), null);
    let seen = null;
    await H.withSeed(() => { seen = H.seed(); });
    assert.equal(calls[0][0], 'vault_reveal_seed');
    assert.equal(seen, '5eed');
    assert.equal(H.seed(), null);
});

test('Auto-BTCpay is mirrored, and put back when the shell refuses to turn it on', async () => {
    const ok = load(() => Promise.resolve(null));
    await ok.H.setAutopay(true);
    assert.deepEqual(ok.calls, [['vault_set_autopay', { on: true }]]);
    assert.equal(ok.H.session.autopay, true);
    await ok.H.setAutopay(false);
    assert.equal(ok.H.session.autopay, false);

    const refused = load(() => Promise.reject('locked'));
    await refused.H.setAutopay(true);
    assert.equal(refused.H.session.autopay, false);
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
    const { H, calls } = load((cmd) => Promise.resolve(cmd === 'vault_check_password' ? true : '{"r":1}'));
    assert.equal(await H.importKey('1A', 'key'), '{"r":1}');
    assert.deepEqual(H.session.imported, ['1A']);
    assert.equal(await H.removeKey('1A'), '{"r":1}');
    assert.deepEqual(H.session.imported, []);
    assert.equal(await H.setPassword('old', 'new', '{"s":1}'), '{"r":1}');
    assert.equal(await H.checkPassword('pw', '{"s":1}'), true);
    assert.deepEqual(calls, [
        ['vault_import_key', { address: '1A', wif: 'key' }],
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
