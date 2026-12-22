// Key derivation through the shell's native command.
//
// Under the Tauri shell the page has no Node crypto. js/wallet-crypto.js asks
// the shell to derive ahead of time (WalletCrypto.prepare, asynchronous) and
// the synchronous password code then uses that result. These tests load the
// script the way a webview does (no require, no process) with a stand-in for
// the shell's invoke that derives with Node's pbkdf2Sync.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const nodeCrypto = require('node:crypto');
const C = require('crypto-js');

const src = fs.readFileSync(path.join(__dirname, '..', 'js', 'wallet-crypto.js'), 'utf8');
const hex = (wa) => wa.toString(C.enc.Hex);
const SALT = '000102030405060708090a0b0c0d0e0f';
const PASSWORD = 'correct horse battery staple';

function nodeDerive(password, saltHex, iterations) {
    return nodeCrypto.pbkdf2Sync(Buffer.from(password, 'utf8'), Buffer.from(saltHex, 'hex'), iterations, 96, 'sha256').toString('hex');
}

// What every released build computes from the 96 derived bytes.
function referenceKeys(password, saltHex, iter) {
    const dk = nodeDerive(password, saltHex, iter);
    return {
        enc: dk.slice(0, 64),
        mac: dk.slice(64, 128),
        verifier: nodeCrypto.createHash('sha256').update(Buffer.from(dk.slice(128), 'hex')).digest('hex'),
    };
}
function descriptor(password, saltHex, iter) {
    return { v: 2, kdf: 'pbkdf2-sha256', iter, salt: saltHex, verifier: referenceKeys(password, saltHex, iter).verifier };
}

// Load the script as a webview would. host is the shell's invoke, or absent.
// pure counts the crypto-js PBKDF2 runs the loaded script makes.
function load(host) {
    const lib = Object.assign({}, C);
    const counter = { pure: 0 };
    lib.PBKDF2 = function () { counter.pure++; return C.PBKDF2.apply(C, arguments); };
    const self = { CryptoJS: lib };
    if (host) self.__TAURI_INTERNALS__ = { invoke: host };
    new Function('self', 'module', 'require', 'process', src)(self, undefined, undefined, undefined);
    return { W: self.WalletCrypto, counter };
}

function shell(reply) {
    const calls = [];
    const host = (cmd, args) => {
        calls.push({ cmd, args });
        return reply ? reply(cmd, args) : Promise.resolve(nodeDerive(args.password, args.saltHex, args.iterations));
    };
    const { W, counter } = load(host);
    return { W, counter, calls };
}

test('the default round count is 600k with the shell or Node and 310k with neither', () => {
    assert.equal(shell().W.PBKDF2_ITERATIONS, 600000);
    assert.equal(shell().W.HOST_DERIVATION, true);
    const plain = load(null).W;
    assert.equal(plain.PBKDF2_ITERATIONS, 310000);
    assert.equal(plain.HOST_DERIVATION, false);
    const m = { exports: {} };
    new Function('module', 'exports', 'require', src)(m, m.exports, require);
    assert.equal(m.exports.PBKDF2_ITERATIONS, 600000);
    assert.equal(m.exports.HOST_DERIVATION, false);
});

test('a prepared password is verified with the shell\'s bytes and no crypto-js derivation', async () => {
    const { W, counter, calls } = shell();
    const d = descriptor(PASSWORD, SALT, 600000);
    await W.prepare(PASSWORD, d);
    assert.deepEqual(calls, [{ cmd: 'derive_wallet_key', args: { password: PASSWORD, saltHex: SALT, iterations: 600000 } }]);
    const keys = W.verifyPassword(PASSWORD, d);
    const want = referenceKeys(PASSWORD, SALT, 600000);
    assert.equal(hex(keys.enc), want.enc);
    assert.equal(hex(keys.mac), want.mac);
    assert.equal(counter.pure, 0);
    // The prepared keys open what the reference keys sealed, and the reverse.
    const blob = W.encrypt('seed words', keys);
    assert.equal(W.decrypt(blob, W.verifyPassword(PASSWORD, d)), 'seed words');
});

test('without prepare the password is still verified, by crypto-js', () => {
    const { W, counter, calls } = shell();
    const d = descriptor(PASSWORD, SALT, 50000);
    const keys = W.verifyPassword(PASSWORD, d);
    assert.equal(hex(keys.enc), referenceKeys(PASSWORD, SALT, 50000).enc);
    assert.equal(counter.pure, 1);
    assert.equal(calls.length, 0);
});

test('a prepared password does not open the vault for a different one', async () => {
    const { W } = shell();
    const d = descriptor(PASSWORD, SALT, 50000);
    await W.prepare('not the password', d);
    assert.equal(W.verifyPassword('not the password', d), null);
    assert.equal(W.verifyPassword(PASSWORD + ' ', d), null);
    assert.notEqual(W.verifyPassword(PASSWORD, d), null);
});

test('a vault below the default is prepared for its upgrade: one derivation for it, one for a new salt', async () => {
    const { W, counter, calls } = shell();
    const d = descriptor(PASSWORD, SALT, 310000);
    assert.equal(W.needsUpgrade(d), true);
    assert.equal(W.needsUpgrade(descriptor(PASSWORD, SALT, 600000)), false);
    await W.prepare(PASSWORD, d);
    assert.equal(calls.length, 2);
    const fresh = calls.find((c) => c.args.iterations === 600000).args;
    assert.match(fresh.saltHex, /^[0-9a-f]{32}$/);
    assert.notEqual(fresh.saltHex, SALT);
    assert.notEqual(W.verifyPassword(PASSWORD, d), null);
    const mk = W.makeCrypto(PASSWORD);
    assert.equal(mk.descriptor.iter, 600000);
    assert.equal(mk.descriptor.salt, fresh.saltHex);
    assert.equal(mk.descriptor.verifier, referenceKeys(PASSWORD, fresh.saltHex, 600000).verifier);
    assert.equal(hex(mk.keyset.enc), referenceKeys(PASSWORD, fresh.saltHex, 600000).enc);
    // The new descriptor verifies from the same prepared bytes.
    assert.notEqual(W.verifyPassword(PASSWORD, mk.descriptor), null);
    assert.equal(counter.pure, 0);
});

test('a prepared new salt is used for one key only', async () => {
    const { W, calls } = shell();
    await W.prepare(PASSWORD, null, true);
    assert.equal(calls.length, 1);
    const first = W.makeCrypto(PASSWORD, 600000);
    assert.equal(first.descriptor.salt, calls[0].args.saltHex);
    // Same password and round count again: a second key must not share the salt.
    const second = W.makeCrypto(PASSWORD, 600000);
    assert.notEqual(second.descriptor.salt, first.descriptor.salt);
    assert.equal(second.descriptor.verifier, referenceKeys(PASSWORD, second.descriptor.salt, 600000).verifier);
});

test('a new salt prepared for one password is not used for another', async () => {
    const { W, calls } = shell();
    await W.prepare(PASSWORD, null, true);
    const other = W.makeCrypto('another password', 600000);
    assert.notEqual(other.descriptor.salt, calls[0].args.saltHex);
    assert.equal(other.descriptor.verifier, referenceKeys('another password', other.descriptor.salt, 600000).verifier);
    // The salt is still there for the password it was prepared for.
    assert.equal(W.makeCrypto(PASSWORD, 600000).descriptor.salt, calls[0].args.saltHex);
});

test('bytes prepared at one round count are not used for another', async () => {
    const { W, counter } = shell();
    await W.prepare(PASSWORD, descriptor(PASSWORD, SALT, 50000));
    const d = descriptor(PASSWORD, SALT, 60000);
    const keys = W.verifyPassword(PASSWORD, d);
    assert.equal(hex(keys.enc), referenceKeys(PASSWORD, SALT, 60000).enc);
    assert.equal(counter.pure, 1);
});

test('bytes prepared for one salt are not used for another', async () => {
    const { W, counter } = shell();
    await W.prepare(PASSWORD, descriptor(PASSWORD, SALT, 50000));
    const otherSalt = 'f0e0d0c0b0a090807060504030201000';
    const keys = W.verifyPassword(PASSWORD, descriptor(PASSWORD, otherSalt, 50000));
    assert.equal(hex(keys.enc), referenceKeys(PASSWORD, otherSalt, 50000).enc);
    assert.equal(counter.pure, 1);
});

test('forget drops what was prepared', async () => {
    const { W, counter } = shell();
    const d = descriptor(PASSWORD, SALT, 50000);
    await W.prepare(PASSWORD, d);
    W.forget();
    assert.notEqual(W.verifyPassword(PASSWORD, d), null);
    assert.equal(counter.pure, 1);
});

test('a shell that fails or answers with anything but 96 bytes of hex is ignored', async () => {
    const d = descriptor(PASSWORD, SALT, 50000);
    const replies = [
        () => Promise.reject(new Error('no such command')),
        () => Promise.resolve('abcd'),
        () => Promise.resolve('z'.repeat(192)),
        () => Promise.resolve(undefined),
        () => Promise.resolve('a'.repeat(194)),
        () => Promise.resolve('A'.repeat(192)),
        () => Promise.resolve({ hex: 'a'.repeat(192) }),
        () => { throw new Error('invoke threw'); },
    ];
    for (const reply of replies) {
        const { W, counter } = shell(reply);
        await W.prepare(PASSWORD, d);
        assert.notEqual(W.verifyPassword(PASSWORD, d), null);
        assert.equal(counter.pure, 1);
    }
});

test('prepare asks the shell for nothing it could not use', async () => {
    const { W, calls } = shell();
    await W.prepare('lone \ud800 surrogate', descriptor(PASSWORD, SALT, 50000));
    await W.prepare(PASSWORD, { v: 2, iter: 5000000, salt: SALT, verifier: 'x' });
    await W.prepare(PASSWORD, { v: 2, iter: 50000, salt: 'short', verifier: 'x' });
    await W.prepare(12345, descriptor(PASSWORD, SALT, 50000));
    assert.equal(calls.length, 0);
    // With no shell there is nothing to ask, and the password still verifies.
    const plain = load(null);
    const d = descriptor(PASSWORD, SALT, 50000);
    await plain.W.prepare(PASSWORD, d, true);
    assert.notEqual(plain.W.verifyPassword(PASSWORD, d), null);
    assert.equal(plain.counter.pure, 1);
});
