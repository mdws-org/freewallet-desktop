// The password dialogs ask the shell for their keys before their synchronous
// password code runs (withWalletKeys in js/freewallet-desktop.js).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'js', f), 'utf8');
const app = read('freewallet-desktop.js');
const backupUi = read('wallet-backup-ui.js');

function appFunction(name) {
    const start = app.indexOf('function ' + name + '(');
    assert.notEqual(start, -1, name + ' not found');
    return app.slice(start, app.indexOf('\n}\n', start) + 3);
}

const STORED = { v: 2, iter: 310000, salt: 'aa', verifier: 'bb' };

// withWalletKeys with a stand-in WalletCrypto that records what it is asked.
function load(host) {
    const log = [];
    let release;
    const gate = new Promise((r) => { release = r; });
    const context = {
        FW: {},
        readVault: () => ({ crypto: STORED }),
        WalletCrypto: {
            HOST_DERIVATION: host,
            prepare: (password, descriptor, fresh) => { log.push(['prepare', password, descriptor, fresh]); return gate; },
            forget: () => { log.push(['forget']); },
        },
    };
    vm.runInNewContext(appFunction('withWalletKeys'), context);
    return { run: context.withWalletKeys, log, release, FW: context.FW };
}
const settle = () => new Promise((r) => setTimeout(r, 0));

test('where the page derives by itself the password code runs at once, with nothing prepared', () => {
    const { run, log } = load(false);
    let ran = 0;
    run([['pw', true]], () => { ran++; });
    assert.equal(ran, 1);
    assert.deepEqual(log, []);
});

test('under the shell each request is prepared, then the password code runs once, then the keys are dropped', async () => {
    const { run, log, release, FW } = load(true);
    const other = { v: 2, iter: 600000, salt: 'cc', verifier: 'dd' };
    run([['current', false], ['new', true, null], ['backup', false, other]], () => { log.push(['fn']); });
    assert.deepEqual(log.map((l) => l[0]), ['prepare', 'prepare', 'prepare']);
    assert.deepEqual(log[0].slice(1), ['current', STORED, false]);
    assert.deepEqual(log[1].slice(1), ['new', null, true]);
    assert.deepEqual(log[2].slice(1), ['backup', other, false]);
    // Nothing runs until the shell has answered.
    await settle();
    assert.equal(log.length, 3);
    release();
    await settle();
    assert.deepEqual(log.slice(3), [['fn'], ['forget']]);
    assert.equal(!!FW.DERIVING_KEYS, false);
});

test('a second press while keys are being derived does nothing', async () => {
    const { run, log, release } = load(true);
    let first = 0, second = 0;
    run([['pw', false]], () => { first++; });
    run([['pw', false]], () => { second++; });
    assert.equal(log.filter((l) => l[0] === 'prepare').length, 1);
    release();
    await settle();
    assert.equal(first, 1);
    assert.equal(second, 0);
    // Once it has finished, the next press works.
    run([['pw', false]], () => { second++; });
    await settle();
    assert.equal(second, 1);
});

// The body of each dialog button handler in a source file.
function actions(src) {
    const out = [];
    const open = 'action: function(dialog){';
    for (let at = src.indexOf(open); at !== -1; at = src.indexOf(open, at + 1)) {
        let depth = 0, i = at + open.length - 1;
        do {
            if (src[i] === '{') depth++;
            if (src[i] === '}') depth--;
            i++;
        } while (depth > 0);
        out.push(src.slice(at, i));
    }
    return out;
}

test('the backup dialogs ask the shell for their backup keys before their password code runs', () => {
    const uses = /WalletBackup\.(?:create|open)\(/;
    const found = actions(backupUi).filter((body) => uses.test(body));
    // Backup export and backup import.
    assert.equal(found.length, 2);
    for (const body of found) {
        const asks = body.indexOf('withWalletKeys(');
        assert.notEqual(asks, -1, 'no withWalletKeys in: ' + body.slice(0, 200));
        assert.ok(asks < body.search(uses), 'password code runs before the keys are asked for: ' + body.slice(0, 200));
    }
});

// The page's own password code derives the record's keys and decrypts the
// wallet into the page. Under the shell none of it may run: each button hands
// the password to the shell and returns before reaching it.
test('under the shell every wallet password button leaves before the page password code', () => {
    const pageCode = /isValidWalletPassword\(|changeWalletPassword\(|decryptWallet\(|upgradeWalletKdf\(|ok = migrate\(\)/;
    const found = actions(app).filter((body) => pageCode.test(body));
    // Migration, unlock or change, Auto-BTCpay.
    assert.equal(found.length, 3);
    for (const body of found) {
        const gate = body.indexOf('if(WalletHost.active){');
        assert.notEqual(gate, -1, 'no shell branch in: ' + body.slice(0, 200));
        const leaves = body.indexOf('return;\n                }\n', gate);
        assert.notEqual(leaves, -1, 'the shell branch does not return: ' + body.slice(0, 200));
        assert.ok(leaves < body.search(pageCode), 'page password code is reached under the shell: ' + body.slice(0, 200));
        assert.ok(!pageCode.test(body.slice(gate, leaves)), 'page password code inside the shell branch');
        // A second press while the shell is still answering does nothing.
        assert.ok(body.slice(gate, leaves).includes('WalletHost.once('), 'the shell branch is not guarded against a second press');
    }
});

test('replacing the wallet from a backup checks the current password through checkWalletPassword', () => {
    const found = actions(backupUi).filter((body) => body.includes('current_wallet_password'));
    assert.equal(found.length, 1);
    assert.ok(found[0].includes('checkWalletPassword('));
    assert.ok(!/isValidWalletPassword\(|withWalletKeys\(/.test(found[0]));
});

test('no page code outside the password functions reads the seed or the record keys under the shell', () => {
    // Every function that reads ss wallet or FW.WALLET_ENCKEY / FW.WALLET_KEYS
    // for use is either one the shell branches above never reach, or returns
    // early under the shell.
    const readers = ['getPrivateKey', 'walletAddressPublicKey', 'getWalletPassphrase', 'isWalletUnlocked', 'keepKeysForBtcpay', 'btcpaySeeds', 'hasBtcpayKeys'];
    for (const name of readers) {
        const body = appFunction(name);
        const gate = body.indexOf('WalletHost.active');
        assert.notEqual(gate, -1, name + ' has no shell branch');
        const reads = body.search(/getWallet\(\)|ss\.getItem\('(?:wallet|btcpayWallet)'\)|FW\.WALLET_KEYS|FW\.WALLET_ENCKEY/);
        assert.ok(reads === -1 || gate < reads, name + ' reads a secret before its shell branch');
    }
    for (const name of ['removeWalletAddress', 'addWalletPrivkey']) {
        const body = appFunction(name);
        const gate = body.indexOf('if(WalletHost.active){');
        assert.notEqual(gate, -1, name + ' has no shell branch');
        assert.ok(gate < body.indexOf('persistWallet('), name + ' writes the record itself under the shell');
    }
});
