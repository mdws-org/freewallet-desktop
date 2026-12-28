// Viewing a private key or the passphrase, and importing a private key, in the
// page (js/freewallet-desktop.js). Under the shell the page asks for the
// wallet password before either view and sends a key to import as typed; a
// stand-in shell answers here. Outside the shell the page's own import is
// compared with what the 2.2.1 release filed the same keys under
// (src-tauri/tests/data/import-vectors.json, from tools/make-import-vectors.cjs).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { root, fromTree, page } = require('./sign-harness.cjs');

const data = (file) => JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', file), 'utf8'));
const KEYS = data('sign-vectors.json').keys;
const IMPORTS = data('import-vectors.json');
const FUNCTIONS = ['getWalletPassphrase', 'dialogViewPrivateKey', 'dialogPassphrase', 'dialogSecretPassword', 'addImportedAddress', 'importPrivateKeys',
    'hostImportedKey', 'addWalletPrivkey'];
const settle = () => new Promise((r) => setTimeout(r, 5));
// Values made inside the page's context, as plain values of this one
const plain = (value) => JSON.parse(JSON.stringify(value));

// The page's functions with the dialogs and the stores replaced by recorders.
// opts.invoke makes it a page under the shell.
function secretsPage(opts = {}) {
    const p = page(Object.assign({ functions: FUNCTIONS, hostless: !opts.invoke }, opts));
    vm.runInContext(fromTree('js/bip39.min.js'), p, { filename: 'bip39.min.js' });
    p.seen = { messages: [], dialogs: [], keys: [], passphrases: [], records: [], persisted: 0, parsed: 0, walletReads: 0 };
    vm.runInContext(`
        var localStorage = { setItem: function(){} }, console = { log: function(){} };
        var BootstrapDialog = { show: function(options){ seen.dialogs.push(options); } };
        var unlocked = true;
        function isWalletUnlocked(){ return unlocked; }
        function dialogCheckLocked(){ return !unlocked; }
        function dialogMessage(title, message, error){ seen.messages.push([title, message, error]); }
        function showPrivateKey(address, key){ seen.keys.push([address, key]); }
        function showWalletPassphrase(passphrase){ seen.passphrases.push(passphrase); }
        function storeVaultRecord(record){ seen.records.push(record); }
        function persistWallet(){ seen.persisted++; }
        function getWallet(){ seen.walletReads++; return '00112233445566778899aabbccddeeff'; }
        function addWalletAddress(network, address, label, type, index){ FW.WALLET_ADDRESSES.push({ address: address, network: FW.WALLET_NETWORK, label: label, type: type, index: index }); }
        (function(){ var real = bc.PrivateKey.fromWIF; bc.PrivateKey.fromWIF = function(){ seen.parsed++; return real.apply(this, arguments); }; })();
    `, p);
    return p;
}

// Press Ok in a password dialog the page opened (the last one unless told
// which), with a password typed.
function pressOk(p, password, which) {
    const options = p.seen.dialogs[which === undefined ? p.seen.dialogs.length - 1 : which];
    const dialog = { closed: 0, close() { this.closed++; }, getModalBody: () => ({ find: () => ({ val: () => password, focus() {} }) }) };
    options.buttons.find((b) => b.label === 'Ok').action(dialog);
    return dialog;
}

function shell(answer) {
    const calls = [];
    return { calls, invoke: (cmd, args) => { calls.push([cmd, args]); try { return Promise.resolve(answer(cmd, args)); } catch (e) { return Promise.reject(e); } } };
}

const legacy = KEYS[0].address_mainnet, segwit = KEYS[0].segwit_mainnet;

test('under the shell the private key view asks for the password and shows the key only for the right one', async () => {
    const s = shell((cmd, a) => { if (a.password !== 'right') throw 'wrong-password'; return 'the key'; });
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: legacy, index: 4 }, { address: segwit, index: 5 }] });
    p.args = [legacy];
    vm.runInContext('dialogViewPrivateKey(args[0])', p);
    // Nothing is asked of the shell, and nothing shown, before a password is typed.
    assert.equal(p.seen.dialogs.length, 1);
    assert.equal(p.seen.dialogs[0].cssClass, 'btc-wallet-password');
    assert.deepEqual(plain(s.calls), []);
    assert.deepEqual(plain(p.seen.keys), []);

    const wrong = pressOk(p, 'wrong');
    await settle();
    assert.deepEqual(plain(s.calls), [['vault_reveal_key', { password: 'wrong', testnet: false, index: 4, address: legacy }]]);
    assert.deepEqual(plain(p.seen.messages), [[null, 'Invalid password', true]]);
    assert.deepEqual(plain(p.seen.keys), []);
    assert.equal(wrong.closed, 0, 'the prompt stays for another try');

    const right = pressOk(p, 'right');
    await settle();
    assert.deepEqual(plain(p.seen.keys), [[legacy, 'the key']]);
    assert.equal(right.closed, 1);

    // A second view asks again: the first answer was not kept.
    vm.runInContext('dialogViewPrivateKey(args[0])', p);
    assert.equal(p.seen.dialogs.length, 2);
    assert.equal(s.calls.length, 2);
    assert.equal(p.seen.keys.length, 1);
    // The page has no key of its own to give, and does not look for one.
    assert.deepEqual(plain(p.FW.WALLET_KEYS), {});
    assert.equal(vm.runInContext("getPrivateKey('mainnet', args[0], true)", p), false);
    assert.equal(p.seen.walletReads, 0);
});

test('under the shell a segwit address shows its key with the import prefix, as the release does', async () => {
    const s = shell(() => 'the key');
    const taproot = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: segwit, index: 5 }, { address: taproot, index: 6 }] });
    for (const address of [segwit, taproot]) {
        p.args = [address];
        vm.runInContext('dialogViewPrivateKey(args[0])', p);
        pressOk(p, 'pw');
        await settle();
    }
    assert.deepEqual(plain(p.seen.keys), [[segwit, 'p2wpkh:the key'], [taproot, 'the key']]);
    assert.deepEqual(s.calls.map((c) => c[1].index), [5, 6]);
});

test('under the shell a locked wallet is told so and is not asked for a password', () => {
    const s = shell(() => 'the key');
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: legacy, index: 0 }] });
    p.args = [legacy];
    vm.runInContext('unlocked = false; dialogViewPrivateKey(args[0]); dialogPassphrase()', p);
    assert.equal(p.seen.dialogs.length, 0);
    assert.deepEqual(plain(s.calls), []);
    assert.equal(p.seen.messages.length, 1);
});

test('each refusal of the shell has its own words, and none shows a secret', async () => {
    for (const [reason, text] of [['locked', 'Your wallet is locked.'], ['unknown-address', 'This wallet has no key for that address.'], ['no-random', 'The wallet could not show it (no-random).']]) {
        const s = shell(() => { throw reason; });
        const p = secretsPage({ invoke: s.invoke, addresses: [{ address: legacy, index: 0 }] });
        p.args = [legacy];
        vm.runInContext('dialogViewPrivateKey(args[0]); dialogPassphrase()', p);
        for (const which of [0, 1]) {
            pressOk(p, 'pw', which);
            await settle();
        }
        assert.deepEqual(plain(p.seen.messages), [[null, text, true], [null, text, true]], reason);
        assert.equal(p.seen.keys.length + p.seen.passphrases.length, 0, reason);
    }
});

test('under the shell the passphrase view asks for the password and shows the words of the seed it gets', async () => {
    // BIP39's first published test vector.
    const s = shell((cmd, a) => { if (a.password !== 'right') throw 'wrong-password'; return '00000000000000000000000000000000'; });
    const p = secretsPage({ invoke: s.invoke });
    p.FW.WALLET_FORMAT = 1;
    vm.runInContext('dialogPassphrase()', p);
    assert.deepEqual(plain(s.calls), []);
    const wrong = pressOk(p, 'wrong');
    await settle();
    assert.deepEqual(plain(p.seen.passphrases), []);
    assert.deepEqual(plain(p.seen.messages), [[null, 'Invalid password', true]]);
    assert.equal(wrong.closed, 0, 'the prompt stays for another try');
    assert.equal(pressOk(p, 'right').closed, 0);
    await settle();
    assert.deepEqual(s.calls.map((c) => c[0] + ' ' + c[1].password), ['vault_reveal_seed wrong', 'vault_reveal_seed right']);
    assert.deepEqual(plain(p.seen.passphrases), ['abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about']);
    // A second view asks again: the first answer was not kept.
    vm.runInContext('dialogPassphrase()', p);
    assert.equal(p.seen.dialogs.length, 2);
    assert.equal(s.calls.length, 2);
    assert.equal(p.seen.passphrases.length, 1);
    assert.deepEqual(plain(p.FW.WALLET_KEYS), {});
    // With no seed handed over, the page under the shell has no passphrase to give.
    assert.equal(vm.runInContext('getWalletPassphrase()', p), false);
    assert.equal(p.seen.walletReads, 0);
});

test('a second press of Ok while the shell is answering asks it once', async () => {
    let release;
    const s = shell(() => new Promise((r) => { release = r; }));
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: legacy, index: 0 }] });
    p.args = [legacy];
    vm.runInContext('dialogViewPrivateKey(args[0])', p);
    pressOk(p, 'pw');
    pressOk(p, 'pw');
    await settle();
    assert.equal(s.calls.length, 1);
    release('the key');
    await settle();
    // Commands queue behind one another, so a second request would go out only now.
    assert.equal(s.calls.length, 1);
    assert.equal(p.seen.keys.length, 1);
});

test('under the shell keys to import go to the shell as typed, and the page lists the addresses it answers with', async () => {
    const answers = { 'key one': 'addr 1', 'p2wpkh:key two': 'addr 2', 'key one again': 'addr 1' };
    const s = shell((cmd, a) => {
        if (cmd === 'vault_remove_key') return 'record without ' + a.address;
        if (!(a.key in answers)) throw 'malformed';
        return { address: answers[a.key], record: 'record after ' + a.key };
    });
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: 'own', index: 0, type: 1, network: 2 }] });
    p.FW.WALLET_NETWORK = 2;
    const done = new Promise((resolve) => { p.done = (bad, failed) => resolve([bad, failed]); });
    p.args = [['key one', 'not a key', 'p2wpkh:key two', 'key one again']];
    vm.runInContext('importPrivateKeys(args[0], done)', p);
    assert.deepEqual(await done, [1, false]);
    assert.deepEqual(plain(s.calls), [
        ['vault_import_key', { key: 'key one', testnet: true }],
        ['vault_import_key', { key: 'not a key', testnet: true }],
        ['vault_import_key', { key: 'p2wpkh:key two', testnet: true }],
        ['vault_import_key', { key: 'key one again', testnet: true }],
    ]);
    assert.deepEqual(plain(p.FW.WALLET_ADDRESSES.slice(1)), [
        { address: 'addr 1', network: 2, label: 'Imported Address #1', type: 2, index: null },
        { address: 'addr 2', network: 2, label: 'Imported Address #2', type: 2, index: null },
    ]);
    assert.deepEqual(plain(p.seen.records), ['record after key one', 'record after p2wpkh:key two', 'record after key one again']);
    assert.deepEqual(plain(p.WalletHost.session.imported), ['addr 1', 'addr 2']);
    // The page read no key, kept none and wrote no record of its own.
    assert.deepEqual(plain(p.FW.WALLET_KEYS), {});
    assert.equal(p.seen.parsed, 0);
    assert.equal(p.seen.persisted, 0);
    assert.equal(vm.runInContext("addWalletPrivkey('" + KEYS[0].wif_mainnet + "')", p), false);
    assert.equal(p.seen.parsed, 0);
});

test('under the shell a key for an address the wallet already lists as its own is handed back', async () => {
    const s = shell((cmd, a) => (cmd === 'vault_remove_key' ? 'record without ' + a.address : { address: 'own', record: 'record with own' }));
    const p = secretsPage({ invoke: s.invoke, addresses: [{ address: 'own', index: 0, type: 1, network: 1 }] });
    const done = new Promise((resolve) => { p.done = (bad, failed) => resolve([bad, failed]); });
    p.args = [['key of own']];
    vm.runInContext('importPrivateKeys(args[0], done)', p);
    assert.deepEqual(await done, [0, false]);
    assert.deepEqual(s.calls.map((c) => c[0]), ['vault_import_key', 'vault_remove_key']);
    assert.deepEqual(plain(s.calls[1][1]), { address: 'own' });
    assert.equal(p.FW.WALLET_ADDRESSES.length, 1);
    assert.equal(p.FW.WALLET_ADDRESSES[0].type, 1);
    assert.deepEqual(plain(p.seen.records), ['record with own', 'record without own']);
    assert.deepEqual(plain(p.WalletHost.session.imported), []);
});

test('under the shell a key the wallet could not store is reported with the reason, and the rest are still tried', async () => {
    let n = 0;
    const s = shell(() => { if (n++ === 0) throw 'locked'; return { address: 'addr 2', record: 'r2' }; });
    const p = secretsPage({ invoke: s.invoke });
    const done = new Promise((resolve) => { p.done = (bad, failed) => resolve([bad, failed]); });
    p.args = [['key one', 'key two']];
    vm.runInContext('importPrivateKeys(args[0], done)', p);
    assert.deepEqual(await done, [0, 'locked']);
    assert.equal(s.calls.length, 2);
    assert.deepEqual(plain(p.FW.WALLET_ADDRESSES.map((a) => a.address)), ['addr 2']);
});

test('outside the shell the page files a key under the address the 2.2.1 release gave it', async () => {
    assert.equal(IMPORTS.made_from, 'v2.2.1');
    assert.equal(IMPORTS.cases.length, KEYS.length * 8);
    for (const c of IMPORTS.cases) {
        const p = secretsPage();
        p.FW.WALLET_NETWORK = c.network === 'testnet' ? 2 : 1;
        const wif = KEYS[c.key]['wif_' + c.wif];
        const done = new Promise((resolve) => { p.done = (bad, failed) => resolve([bad, failed]); });
        p.args = [[(c.prefix ? 'p2wpkh:' : '') + wif, 'not a key']];
        vm.runInContext('importPrivateKeys(args[0], done)', p);
        assert.deepEqual(await done, [1, false]);
        const name = `key ${c.key} ${c.wif} prefix ${c.prefix} on ${c.network}`;
        assert.deepEqual(plain(p.FW.WALLET_ADDRESSES.map((a) => [a.address, a.type, a.label])), [[c.address, 2, 'Imported Address #1']], name);
        assert.deepEqual(plain(p.FW.WALLET_KEYS), { [c.address]: wif }, name);
        assert.equal(p.seen.persisted, 1, name);
    }
});
