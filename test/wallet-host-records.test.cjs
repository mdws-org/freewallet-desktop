// A record the shell's Rust code wrote must open with the page's own code
// (js/wallet-crypto.js), which is what the 2.x app runs: a wallet made or
// re-keyed by 3.0 stays readable by 2.2.1. The records are written by the
// ignored Rust test write_records_for_the_page.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const records = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'rust-written-vaults.json'), 'utf8'));
const self = { CryptoJS: require('crypto-js') };
new Function('self', 'module', 'require', 'process', fs.readFileSync(path.join(root, 'js', 'wallet-crypto.js'), 'utf8'))(self, undefined, require, process);
const W = self.WalletCrypto;

test('the page opens records the shell wrote', () => {
    assert.ok(records.length >= 2);
    for (const r of records) {
        const v = JSON.parse(r.record);
        assert.equal(v.v, 2);
        assert.equal(v.crypto.iter, 600000);
        assert.equal(W.needsUpgrade(v.crypto), false);
        const keyset = W.verifyPassword(r.password, v.crypto);
        assert.ok(keyset, 'the password verifies');
        assert.equal(W.decrypt(v.wallet, keyset), r.seed);
        assert.equal(W.decrypt(v.keys, keyset), r.keys_json);
        assert.equal(W.verifyPassword(r.password + 'x', v.crypto), null);
    }
});
