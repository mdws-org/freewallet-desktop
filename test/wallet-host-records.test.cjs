// A record the shell's Rust code wrote must open with the page's own blob code
// (js/wallet-crypto.js) from the Argon2id bytes for its password: the two sides
// agree on the descriptor, on how the 96 derived bytes are split, and on the
// encrypted blobs. The records are written by the ignored Rust test
// write_records_for_the_page. The page has no Argon2id, so a stand-in for the
// shell derives with Node's; the PBKDF2-only page code of 2.x cannot open
// these records.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const nodeCrypto = require('node:crypto');

const root = path.join(__dirname, '..');
const records = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'rust-written-vaults.json'), 'utf8'));
const src = fs.readFileSync(path.join(root, 'js', 'wallet-crypto.js'), 'utf8');

function argon2id(args) {
    return nodeCrypto.argon2Sync('argon2id', {
        message: Buffer.from(args.password, 'utf8'), nonce: Buffer.from(args.saltHex, 'hex'),
        parallelism: args.lanes, tagLength: 96, memory: args.memoryKib, passes: args.passes,
    }).toString('hex');
}

// The page code as a webview loads it, with or without the shell's invoke.
function load(host) {
    const self = { CryptoJS: require('crypto-js') };
    if (host) self.__TAURI_INTERNALS__ = { invoke: host };
    new Function('self', 'module', 'require', 'process', src)(self, undefined, undefined, undefined);
    return self.WalletCrypto;
}

test('the page opens records the shell wrote, from the shell\'s Argon2id bytes', async () => {
    assert.ok(records.length >= 2);
    for (const r of records) {
        const W = load((cmd, args) => {
            assert.equal(cmd, 'derive_wallet_key_argon2id');
            return Promise.resolve(argon2id(args));
        });
        const v = JSON.parse(r.record);
        assert.equal(v.v, 2);
        assert.deepEqual({ kdf: v.crypto.kdf, m: v.crypto.m, t: v.crypto.t, p: v.crypto.p, iter: v.crypto.iter }, { kdf: 'argon2id', m: 65536, t: 3, p: 1, iter: undefined });
        assert.equal(W.validParams(v.crypto), true);
        assert.equal(W.needsUpgrade(v.crypto), false);
        await W.prepare(r.password, v.crypto);
        const keyset = W.verifyPassword(r.password, v.crypto);
        assert.ok(keyset, 'the password verifies');
        assert.equal(W.decrypt(v.wallet, keyset), r.seed);
        assert.equal(W.decrypt(v.keys, keyset), r.keys_json);
        W.forget();
        await W.prepare(r.password + 'x', v.crypto);
        assert.equal(W.verifyPassword(r.password + 'x', v.crypto), null);
    }
});

test('page code with no shell cannot judge a password for these records', () => {
    const W = load(null);
    for (const r of records) {
        const v = JSON.parse(r.record);
        assert.equal(W.derivable(r.password, v.crypto), false);
        assert.equal(W.verifyPassword(r.password, v.crypto), null);
    }
});
