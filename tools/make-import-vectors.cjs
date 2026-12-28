// Writes src-tauri/tests/data/import-vectors.json: the address the 2.2.1
// release files an imported private key under, made by running that release's
// own addWalletPrivkey (read from the v2.2.1 tag) on the keys of
// src-tauri/tests/data/sign-vectors.json: each in its mainnet and its testnet
// form, with and without the 'p2wpkh:' prefix, in a mainnet and in a testnet
// wallet. The shell's import (src-tauri/src/wallet.rs) and the page's own path
// (test/secrets-page.test.cjs) are tested against this file.
// Run: node tools/make-import-vectors.cjs
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');
const { root, page } = require('../test/sign-harness.cjs');

const TAG = 'v2.2.1';
const fromTag = (file) => execFileSync('git', ['-C', root, 'show', TAG + ':' + file], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const KEYS = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'sign-vectors.json'), 'utf8')).keys;

const p = page({ read: fromTag, hostless: true, functions: ['addWalletPrivkey'] });
vm.runInContext(`
    var localStorage = { setItem: function(){} }, console = { log: function(){} };
    function addWalletAddress(network, address, label, type){ FW.WALLET_ADDRESSES.push({ address: address, network: FW.WALLET_NETWORK, type: type, label: label }); }
    function persistWallet(){}
    function importOne(typed, network){
        FW.WALLET_ADDRESSES = []; FW.WALLET_KEYS = {}; FW.WALLET_NETWORK = network;
        var address = addWalletPrivkey(typed);
        return JSON.stringify({ address: address || null, kept: address ? FW.WALLET_KEYS[address] : null });
    }
`, p);

const cases = [];
KEYS.forEach((k, key) => {
    for (const wif of ['mainnet', 'testnet']) {
        for (const prefix of [false, true]) {
            for (const network of ['mainnet', 'testnet']) {
                p.args = [(prefix ? 'p2wpkh:' : '') + k['wif_' + wif], network === 'testnet' ? 2 : 1];
                const got = JSON.parse(vm.runInContext('importOne(args[0], args[1])', p));
                if (got.address && got.kept !== k['wif_' + wif]) throw new Error('the release kept something other than the key without its prefix');
                cases.push({ key, wif, prefix, network, address: got.address });
            }
        }
    }
});

const out = { comment: 'Made by tools/make-import-vectors.cjs from the ' + TAG + " tag's addWalletPrivkey. key is an index into sign-vectors.json keys; wif says which of its two forms was typed.", made_from: TAG, cases };
fs.writeFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'import-vectors.json'), JSON.stringify(out, null, 1) + '\n');
const count = (f) => cases.filter(f).length;
console.log('cases', cases.length, 'with an address', count((c) => c.address), 'uncompressed with prefix', count((c) => c.prefix && !KEYS[c.key].compressed), 'of those with an address', count((c) => c.prefix && !KEYS[c.key].compressed && c.address));
