// Key derivation through the shell's native command.
//
// Under the Tauri shell the page has no Node crypto. js/wallet-crypto.js asks
// the shell to derive ahead of time (WalletCrypto.prepare, asynchronous) and
// the synchronous password code then uses that result. These tests load the
// script the way a webview does (no require, no process) with a stand-in for
// the shell's invoke that derives with Node's pbkdf2Sync and argon2Sync.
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

function nodeArgon2id(password, saltHex, m, t, p) {
    return nodeCrypto.argon2Sync('argon2id', {
        message: Buffer.from(password, 'utf8'), nonce: Buffer.from(saltHex, 'hex'), parallelism: p, tagLength: 96, memory: m, passes: t,
    }).toString('hex');
}

// What the shell answers: PBKDF2 or Argon2id bytes, by command.
function hostReply(cmd, args) {
    return Promise.resolve(cmd === 'derive_wallet_key_argon2id'
        ? nodeArgon2id(args.password, args.saltHex, args.memoryKib, args.passes, args.lanes)
        : nodeDerive(args.password, args.saltHex, args.iterations));
}

const ARGON2 = { m: 65536, t: 3, p: 1 };
const argon2Vectors = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'src-tauri', 'tests', 'data', 'argon2-vectors.json'), 'utf8')).cases;

function argon2Keys(password, saltHex, cost) {
    return splitKeys(nodeArgon2id(password, saltHex, cost.m, cost.t, cost.p));
}
function argon2Descriptor(password, saltHex, cost) {
    return { v: 2, kdf: 'argon2id', m: cost.m, t: cost.t, p: cost.p, salt: saltHex, verifier: argon2Keys(password, saltHex, cost).verifier };
}

// What every released build computes from the 96 derived bytes.
function referenceKeys(password, saltHex, iter) {
    return splitKeys(nodeDerive(password, saltHex, iter));
}
function splitKeys(dk) {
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
        return reply ? reply(cmd, args) : hostReply(cmd, args);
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
    // The second call is for the key a PBKDF2 record would be upgraded to.
    assert.equal(calls.length, 2);
    assert.deepEqual(calls[0], { cmd: 'derive_wallet_key', args: { password: PASSWORD, saltHex: SALT, iterations: 600000 } });
    assert.equal(calls[1].cmd, 'derive_wallet_key_argon2id');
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

test('a PBKDF2 vault is prepared for its upgrade: one derivation for it, one Argon2id for a new salt', async () => {
    const { W, counter, calls } = shell();
    const d = descriptor(PASSWORD, SALT, 310000);
    assert.equal(W.needsUpgrade(d), true);
    assert.equal(W.needsUpgrade(descriptor(PASSWORD, SALT, 600000)), true);
    assert.equal(W.needsUpgrade(argon2Descriptor(PASSWORD, SALT, { m: 19456, t: 3, p: 1 })), true);
    assert.equal(W.needsUpgrade(argon2Descriptor(PASSWORD, SALT, { m: 65536, t: 2, p: 1 })), true);
    assert.equal(W.needsUpgrade(argon2Descriptor(PASSWORD, SALT, ARGON2)), false);
    await W.prepare(PASSWORD, d);
    assert.equal(calls.length, 2);
    const fresh = calls.find((c) => c.cmd === 'derive_wallet_key_argon2id').args;
    assert.deepEqual({ m: fresh.memoryKib, t: fresh.passes, p: fresh.lanes }, ARGON2);
    assert.match(fresh.saltHex, /^[0-9a-f]{32}$/);
    assert.notEqual(fresh.saltHex, SALT);
    assert.notEqual(W.verifyPassword(PASSWORD, d), null);
    const mk = W.makeCrypto(PASSWORD);
    const want = argon2Keys(PASSWORD, fresh.saltHex, ARGON2);
    assert.deepEqual(mk.descriptor, { v: 2, kdf: 'argon2id', m: 65536, t: 3, p: 1, salt: fresh.saltHex, verifier: want.verifier });
    assert.equal(hex(mk.keyset.enc), want.enc);
    assert.equal(hex(mk.keyset.mac), want.mac);
    // The new descriptor verifies from the same prepared bytes.
    assert.notEqual(W.verifyPassword(PASSWORD, mk.descriptor), null);
    assert.equal(counter.pure, 0);
});

test('a prepared new salt is used for one key only', async () => {
    const { W, calls } = shell();
    await W.prepare(PASSWORD, null, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].cmd, 'derive_wallet_key_argon2id');
    const first = W.makeCrypto(PASSWORD);
    assert.equal(first.descriptor.salt, calls[0].args.saltHex);
    // Same password again: a second key must not share the salt, and the page
    // has no Argon2id of its own to make one with.
    assert.throws(() => W.makeCrypto(PASSWORD), /could not be derived/);
});

test('a new salt prepared for one password is not used for another', async () => {
    const { W, calls } = shell();
    await W.prepare(PASSWORD, null, true);
    assert.throws(() => W.makeCrypto('another password'), /could not be derived/);
    // Nor for a key of another kind under the same password.
    assert.notEqual(W.makeCrypto(PASSWORD, 50000).descriptor.salt, calls[0].args.saltHex);
    // The salt is still there for the password it was prepared for.
    assert.equal(W.makeCrypto(PASSWORD).descriptor.salt, calls[0].args.saltHex);
});

test('an explicit round count still makes a PBKDF2 key under the shell', () => {
    const { W } = shell();
    const mk = W.makeCrypto(PASSWORD, 50000);
    assert.equal(mk.descriptor.kdf, 'pbkdf2-sha256');
    assert.equal(mk.descriptor.verifier, referenceKeys(PASSWORD, mk.descriptor.salt, 50000).verifier);
});

test('Node\'s Argon2id gives the reference library\'s bytes', () => {
    assert.equal(argon2Vectors.length, 6);
    for (const c of argon2Vectors) {
        const k = argon2Keys(c.password, c.salt, c);
        assert.deepEqual(k, { enc: c.enc, mac: c.mac, verifier: c.verifier }, c.name);
    }
});

test('an Argon2id descriptor verifies from the shell\'s bytes, split as the reference outputs are', async () => {
    for (const c of argon2Vectors) {
        const { W, counter, calls } = shell();
        const d = { v: 2, kdf: 'argon2id', m: c.m, t: c.t, p: c.p, salt: c.salt, verifier: c.verifier };
        assert.equal(W.validParams(d), true, c.name);
        // Before the shell has derived it the page cannot judge the password.
        assert.equal(W.derivable(c.password, d), false);
        assert.equal(W.verifyPassword(c.password, d), null);
        await W.prepare(c.password, d);
        assert.deepEqual(calls[0], { cmd: 'derive_wallet_key_argon2id', args: { password: c.password, saltHex: c.salt, memoryKib: c.m, passes: c.t, lanes: c.p } });
        assert.equal(W.derivable(c.password, d), true);
        const keys = W.verifyPassword(c.password, d);
        assert.equal(hex(keys.enc), c.enc, c.name);
        assert.equal(hex(keys.mac), c.mac, c.name);
        assert.equal(W.derivable(c.password + 'x', d), false);
        assert.equal(counter.pure, 0);
    }
});

test('a wrong password for an Argon2id descriptor is refused once derived', async () => {
    const { W } = shell();
    const d = argon2Descriptor(PASSWORD, SALT, { m: 19456, t: 2, p: 1 });
    await W.prepare('not the password', d);
    assert.equal(W.derivable('not the password', d), true);
    assert.equal(W.verifyPassword('not the password', d), null);
});

test('Argon2id costs outside the shell\'s bounds, unknown names and mixed descriptors are invalid', () => {
    const { W } = shell();
    const ok = argon2Descriptor(PASSWORD, SALT, { m: 19456, t: 2, p: 1 });
    assert.equal(W.validParams(ok), true);
    assert.equal(W.validParams({ ...ok, m: 1048576, t: 16, p: 4 }), true);
    for (const patch of [
        { m: 19455 }, { m: 1048577 }, { m: 65536.5 }, { m: '65536' }, { m: undefined },
        { t: 0 }, { t: 17 }, { p: 0 }, { p: 5 },
        { iter: 600000 }, { kdf: 'argon2i' }, { kdf: 'scrypt' }, { kdf: 'pbkdf2-sha256' }, { kdf: null },
    ]) {
        assert.equal(W.validParams({ ...ok, ...patch }), false, JSON.stringify(patch));
    }
    const pbkdf2 = descriptor(PASSWORD, SALT, 50000);
    assert.equal(W.validParams(pbkdf2), true);
    assert.equal(W.validParams({ ...pbkdf2, m: 65536 }), false);
    assert.equal(W.validParams({ ...pbkdf2, kdf: 'argon2id' }), false);
    assert.equal(W.validParams({ ...pbkdf2, kdf: 'scrypt' }), false);
    assert.equal(W.validParams({ ...pbkdf2, kdf: null }), false);
    // A descriptor from before the kdf field was written is PBKDF2.
    assert.equal(W.validParams({ v: 2, iter: 50000, salt: SALT, verifier: pbkdf2.verifier }), true);
});

test('an Argon2id answer that fails leaves the password unjudged, not wrong', async () => {
    const { W } = shell(() => Promise.reject(new Error('no such command')));
    const d = argon2Descriptor(PASSWORD, SALT, { m: 19456, t: 2, p: 1 });
    await W.prepare(PASSWORD, d);
    assert.equal(W.derivable(PASSWORD, d), false);
    assert.equal(W.verifyPassword(PASSWORD, d), null);
    await W.prepare(PASSWORD, null, true);
    assert.throws(() => W.makeCrypto(PASSWORD), /could not be derived/);
});

// The backup module as a webview loads it, over a WalletCrypto under the shell.
function backupOver(W) {
    const self = { WalletCrypto: W };
    new Function('self', 'module', 'require', fs.readFileSync(path.join(__dirname, '..', 'js', 'wallet-backup.js'), 'utf8'))(self, undefined, undefined);
    return self.WalletBackup;
}

test('under the shell a backup is keyed with Argon2id, says format 2, and opens again', async () => {
    const { W, calls } = shell();
    const B = backupOver(W);
    const inner = W.makeCrypto('the wallet password 1', 50000);
    const vault = JSON.stringify({ v: 2, crypto: inner.descriptor, wallet: W.encrypt('00'.repeat(32), inner.keyset), keys: W.encrypt('{}', inner.keyset) });
    const entries = { walletVault: vault };
    // Without the shell's derivation there is no key to write the file with.
    assert.throws(() => B.create(entries, 'backup password 22'), /could not be derived/);
    await W.prepare('backup password 22', null, true);
    const text = B.create(entries, 'backup password 22');
    W.forget();
    const file = JSON.parse(text);
    assert.equal(file.v, 2);
    assert.deepEqual({ kdf: file.kdf.kdf, m: file.kdf.m, t: file.kdf.t, p: file.kdf.p, iter: file.kdf.iter }, { kdf: 'argon2id', m: 65536, t: 3, p: 1, iter: undefined });
    assert.equal(file.kdf.verifier, argon2Keys('backup password 22', file.kdf.salt, ARGON2).verifier);

    const head = B.readHeader(text);
    assert.equal(head.ok, true);
    // Not derived yet: the file is not called wrong-password.
    assert.equal(B.open(text, 'backup password 22').error, 'kdf');
    await W.prepare('backup password 22', head.header.kdf);
    const opened = B.open(text, 'backup password 22');
    assert.equal(opened.ok, true);
    assert.deepEqual(opened.entries, entries);
    W.forget();
    await W.prepare('not the password 22', head.header.kdf);
    assert.equal(B.open(text, 'not the password 22').error, 'password');
    assert.ok(calls.every((c) => c.cmd === 'derive_wallet_key_argon2id'));

    // The format number and the derivation must agree.
    assert.equal(B.readHeader(JSON.stringify({ ...file, v: 1 })).error, 'format');
    assert.equal(B.readHeader(JSON.stringify({ ...file, kdf: { ...inner.descriptor } })).error, 'format');
    assert.equal(B.readHeader(JSON.stringify({ ...file, kdf: { ...file.kdf, m: 1048577 } })).error, 'format');
    assert.equal(B.readHeader(JSON.stringify({ ...file, v: 3 })).error, 'version');
});

test('a wallet record under Argon2id is accepted inside a backup', async () => {
    const { W } = shell();
    const B = backupOver(W);
    await W.prepare('the wallet password 1', null, true);
    const inner = W.makeCrypto('the wallet password 1');
    assert.equal(inner.descriptor.kdf, 'argon2id');
    const vault = JSON.stringify({ v: 2, crypto: inner.descriptor, wallet: W.encrypt('00'.repeat(32), inner.keyset), keys: W.encrypt('{}', inner.keyset) });
    assert.equal(B.validateEntries({ walletVault: vault }), null);
    const bad = JSON.stringify({ ...JSON.parse(vault), crypto: { ...inner.descriptor, m: 1 } });
    assert.match(B.validateEntries({ walletVault: bad }), /not a valid encrypted wallet/);
});

test('a PBKDF2 backup, as 2.2.x writes it, still opens under the shell', async () => {
    const plain = load(null).W;
    const writer = backupOver(plain);
    const inner = plain.makeCrypto('the wallet password 1', 50000);
    const vault = JSON.stringify({ v: 2, crypto: inner.descriptor, wallet: plain.encrypt('00'.repeat(32), inner.keyset), keys: plain.encrypt('{}', inner.keyset) });
    const text = writer.create({ walletVault: vault }, 'backup password 22');
    assert.equal(JSON.parse(text).v, 1);
    assert.equal(JSON.parse(text).kdf.kdf, 'pbkdf2-sha256');

    const { W, counter } = shell();
    const B = backupOver(W);
    const head = B.readHeader(text);
    assert.equal(head.ok, true);
    await W.prepare('backup password 22', head.header.kdf);
    const opened = B.open(text, 'backup password 22');
    assert.equal(opened.ok, true);
    assert.equal(JSON.parse(opened.entries.walletVault).crypto.iter, 50000);
    assert.equal(counter.pure, 0);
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
