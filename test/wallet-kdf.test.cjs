// Key derivation speed and the round-count upgrade.
//
// js/wallet-crypto.js derives wallet keys with PBKDF2-HMAC-SHA256. Where Node's
// crypto module is present (NW.js, and this test) it uses the native
// pbkdf2Sync; elsewhere it uses crypto-js. Both must give the same bytes, since
// a wallet written by one has to open with the other.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const C = require('crypto-js');

// js/wallet-crypto.js is a classic script with a UMD wrapper; load it as CommonJS.
const WalletCrypto = (function () {
    const src = fs.readFileSync(path.join(__dirname, '..', 'js', 'wallet-crypto.js'), 'utf8');
    const m = { exports: {} };
    new Function('module', 'exports', 'require', src)(m, m.exports, require);
    return m.exports;
})();

const hex = (wa) => wa.toString(C.enc.Hex);

// What every released build computes: crypto-js PBKDF2, 768 bits, split in three.
function referenceKeys(password, saltHex, iter) {
    const dk = C.PBKDF2(password, C.enc.Hex.parse(saltHex), { keySize: 24, iterations: iter, hasher: C.algo.SHA256 });
    const w = dk.words;
    return {
        enc: hex(C.lib.WordArray.create(w.slice(0, 8))),
        mac: hex(C.lib.WordArray.create(w.slice(8, 16))),
        verifier: C.SHA256(C.lib.WordArray.create(w.slice(16, 24))).toString(C.enc.Hex),
    };
}

test('the first key block matches the published PBKDF2-HMAC-SHA256 vectors', () => {
    // password "password", salt "salt", 32 bytes (RFC 7914 section 11 and the
    // widely used RFC 6070 SHA-256 equivalents).
    const salt = Buffer.from('salt').toString('hex');
    assert.equal(hex(WalletCrypto.deriveKeys('password', salt, 1).enc),
        '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    assert.equal(hex(WalletCrypto.deriveKeys('password', salt, 4096).enc),
        'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a');
});

test('derived keys equal the crypto-js derivation, non-ASCII password included', () => {
    for (const pw of ['plain password 1', 'pässwörd ✓ 日本 1', '']) {
        const salt = '00112233445566778899aabbccddeeff';
        const got = WalletCrypto.deriveKeys(pw, salt, 50000);
        const want = referenceKeys(pw, salt, 50000);
        assert.equal(hex(got.enc), want.enc);
        assert.equal(hex(got.mac), want.mac);
        assert.equal(got.verifier, want.verifier);
    }
});

test('new wallets use 600,000 rounds where the native derivation is present', () => {
    assert.equal(WalletCrypto.PBKDF2_ITERATIONS, 600000);
    assert.equal(WalletCrypto.makeCrypto('a new wallet pw 1').descriptor.iter, 600000);
});

test('600,000 rounds derive in under a second', () => {
    const t = Date.now();
    WalletCrypto.deriveKeys('timing pw 1', '00112233445566778899aabbccddeeff', 600000);
    const ms = Date.now() - t;
    assert.ok(ms < 1000, `took ${ms} ms`);
});

test('a wallet made by a released build still opens, and a new one opens there', () => {
    const pw = 'cross version pw 1';
    // Released build -> this build: a 310k descriptor built with crypto-js alone.
    const salt = 'aabbccddeeff00112233445566778899';
    const old = { v: 2, kdf: 'pbkdf2-sha256', iter: 310000, salt, verifier: referenceKeys(pw, salt, 310000).verifier };
    const keyset = WalletCrypto.verifyPassword(pw, old);
    assert.ok(keyset);
    assert.equal(hex(keyset.enc), referenceKeys(pw, salt, 310000).enc);
    assert.equal(WalletCrypto.verifyPassword('wrong pw 1', old), null);
    // This build -> released build: crypto-js alone reproduces the new verifier.
    const made = WalletCrypto.makeCrypto(pw);
    const ref = referenceKeys(pw, made.descriptor.salt, made.descriptor.iter);
    assert.equal(made.descriptor.verifier, ref.verifier);
    assert.equal(hex(made.keyset.enc), ref.enc);
    assert.equal(hex(made.keyset.mac), ref.mac);
});

test('needsUpgrade is true only for a valid descriptor below the target', () => {
    const base = WalletCrypto.makeCrypto('upgrade pw 1', 310000).descriptor;
    assert.equal(WalletCrypto.needsUpgrade(base), true);
    assert.equal(WalletCrypto.needsUpgrade(WalletCrypto.makeCrypto('upgrade pw 1').descriptor), false);
    assert.equal(WalletCrypto.needsUpgrade(Object.assign({}, base, { iter: 10 })), false);
    assert.equal(WalletCrypto.needsUpgrade(null), false);
});

// --- upgradeWalletKdf in js/freewallet-desktop.js, run against mock storage ---

function extract(src, name) {
    const lines = src.split('\n');
    const start = lines.findIndex(l => new RegExp('^function ' + name + '\\s*\\(').test(l));
    if (start === -1) throw new Error('function not found: ' + name);
    for (let i = start + 1; i < lines.length; i++) {
        if (lines[i] === '}') return lines.slice(start, i + 1).join('\n');
    }
    throw new Error('no closing brace for: ' + name);
}

function mockStorage() {
    const o = {};
    return {
        getItem: (k) => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : null),
        setItem: (k, v) => { o[k] = String(v); },
        removeItem: (k) => { delete o[k]; },
    };
}

const appSrc = fs.readFileSync(path.join(__dirname, '..', 'js', 'freewallet-desktop.js'), 'utf8');

function newEnv() {
    const names = ['readVault', 'storeVaultRecord', 'writeVault', 'decryptWallet', 'discardV1Backup', 'getWallet',
                   'isValidWalletPassword', 'upgradeWalletKdf'];
    const sandbox = { ls: mockStorage(), ss: mockStorage(), WalletCrypto, JSON, Error,
                      FW: { WALLET_ENCKEY: null, WALLET_KEYS: {}, WALLET_ENCRYPTED: 0 } };
    vm.createContext(sandbox);
    vm.runInContext(names.map(n => extract(appSrc, n)).join('\n\n'), sandbox);
    return sandbox;
}

// A wallet stored at `iter` rounds, then locked and unlocked the way the
// password dialog does it.
function unlockedWalletAt(iter, pw, seed, keys) {
    const env = newEnv();
    const mk = WalletCrypto.makeCrypto(pw, iter);
    env.FW.WALLET_ENCKEY = mk.keyset;
    env.ss.setItem('wallet', seed);
    env.FW.WALLET_KEYS = keys;
    vm.runInContext('writeVault(' + JSON.stringify(mk.descriptor) + ')', env);
    env.FW.WALLET_ENCKEY = null; env.FW.WALLET_KEYS = {}; env.ss.removeItem('wallet');
    env.__pw = pw;
    assert.equal(vm.runInContext('decryptWallet(isValidWalletPassword(__pw))', env), true);
    return env;
}

test('unlocking a 310,000-round wallet re-saves it at 600,000 rounds', () => {
    const pw = 'old rounds pw 1', seed = 'deadbeefcafefeed0011223344556677', keys = { '1imported': 'L1privkeywif' };
    const env = unlockedWalletAt(310000, pw, seed, keys);
    const before = JSON.parse(env.ls.getItem('walletVault'));
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), true);
    const after = JSON.parse(env.ls.getItem('walletVault'));
    assert.equal(after.crypto.iter, 600000);
    assert.notEqual(after.crypto.salt, before.crypto.salt);
    // A fresh session opens the upgraded vault with the same password and gets
    // the same seed and imported keys back.
    env.FW.WALLET_ENCKEY = null; env.FW.WALLET_KEYS = {}; env.ss.removeItem('wallet');
    assert.equal(vm.runInContext('isValidWalletPassword("wrong pw 1")', env), false);
    assert.equal(vm.runInContext('decryptWallet(isValidWalletPassword(__pw))', env), true);
    assert.equal(env.ss.getItem('wallet'), seed);
    assert.deepEqual(JSON.parse(JSON.stringify(env.FW.WALLET_KEYS)), keys);
});

test('a wallet already at the target is left byte-for-byte alone', () => {
    const env = unlockedWalletAt(600000, 'new rounds pw 1', '00112233445566778899aabbccddeeff', {});
    const before = env.ls.getItem('walletVault');
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
});

test('a wrong password or a locked wallet upgrades nothing', () => {
    const env = unlockedWalletAt(310000, 'right pw 1', '00112233445566778899aabbccddeeff', {});
    const before = env.ls.getItem('walletVault');
    assert.equal(vm.runInContext('upgradeWalletKdf("not the pw 1")', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
    env.FW.WALLET_ENCKEY = null; env.ss.removeItem('wallet');
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
});

test('a write that does not read back leaves the old vault and session key in place', () => {
    const pw = 'write fails pw 1', seed = '00112233445566778899aabbccddeeff';
    const env = unlockedWalletAt(310000, pw, seed, { a: 'b' });
    const before = env.ls.getItem('walletVault');
    const keyBefore = env.FW.WALLET_ENCKEY;
    // Storage that keeps a truncated record for the next vault write only.
    const realSet = env.ls.setItem;
    let failNext = true;
    env.ls.setItem = (k, v) => {
        if (k === 'walletVault' && failNext) { failNext = false; return realSet(k, String(v).slice(0, 40)); }
        return realSet(k, v);
    };
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
    assert.equal(env.FW.WALLET_ENCKEY, keyBefore);
    env.FW.WALLET_ENCKEY = null; env.ss.removeItem('wallet');
    assert.equal(vm.runInContext('decryptWallet(isValidWalletPassword(__pw))', env), true);
    assert.equal(env.ss.getItem('wallet'), seed);
});

test('a written record that parses but does not decrypt is rolled back', () => {
    const pw = 'bad blob pw 1', seed = '00112233445566778899aabbccddeeff';
    const env = unlockedWalletAt(310000, pw, seed, { a: 'b' });
    const before = env.ls.getItem('walletVault');
    const keyBefore = env.FW.WALLET_ENCKEY;
    // Storage that flips one ciphertext character of the keys blob on the next vault write.
    const realSet = env.ls.setItem;
    let failNext = true;
    env.ls.setItem = (k, v) => {
        if (k === 'walletVault' && failNext) {
            failNext = false;
            const rec = JSON.parse(v), blob = JSON.parse(rec.keys);
            blob.ct = (blob.ct[0] === 'A' ? 'B' : 'A') + blob.ct.slice(1);
            rec.keys = JSON.stringify(blob);
            return realSet(k, JSON.stringify(rec));
        }
        return realSet(k, v);
    };
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
    assert.equal(env.FW.WALLET_ENCKEY, keyBefore);
});

test('without Node\'s crypto the default stays 310,000, nothing is upgraded, and the bytes are the same', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'js', 'wallet-crypto.js'), 'utf8');
    const m = { exports: {} };
    const noCrypto = (name) => { if (name === 'crypto') throw new Error('no crypto module'); return require(name); };
    new Function('module', 'exports', 'require', src)(m, m.exports, noCrypto);
    const Pure = m.exports;
    assert.equal(Pure.PBKDF2_ITERATIONS, 310000);
    const d = Pure.makeCrypto('pure js pw 1', 50000).descriptor;
    assert.equal(Pure.needsUpgrade(d), false);
    assert.equal(Pure.needsUpgrade(Object.assign({}, d, { iter: 310000 })), false);
    // The pure-JS build and the native build open each other's descriptors.
    assert.ok(WalletCrypto.verifyPassword('pure js pw 1', d));
    assert.ok(Pure.verifyPassword('pure js pw 1', WalletCrypto.makeCrypto('pure js pw 1', 50000).descriptor));
});

test('a password with a lone surrogate is refused the same way by both derivations', () => {
    const salt = '00112233445566778899aabbccddeeff';
    assert.throws(() => referenceKeys('bad \ud800 pw 1', salt, 50000));
    assert.throws(() => WalletCrypto.deriveKeys('bad \ud800 pw 1', salt, 50000));
});

test('storage that throws on the write leaves the old vault, the old key, and no exception', () => {
    const pw = 'quota pw 1', seed = '00112233445566778899aabbccddeeff';
    const env = unlockedWalletAt(310000, pw, seed, { a: 'b' });
    const before = env.ls.getItem('walletVault');
    const keyBefore = env.FW.WALLET_ENCKEY;
    const realSet = env.ls.setItem;
    let failNext = true;
    env.ls.setItem = (k, v) => {
        if (k === 'walletVault' && failNext) { failNext = false; throw new Error('QuotaExceededError'); }
        return realSet(k, v);
    };
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
    assert.equal(env.ls.getItem('walletVault'), before);
    assert.equal(env.FW.WALLET_ENCKEY, keyBefore);
    // With no vault at all the function reports false and does not throw.
    env.ls.removeItem('walletVault');
    assert.equal(vm.runInContext('upgradeWalletKdf(__pw)', env), false);
});
