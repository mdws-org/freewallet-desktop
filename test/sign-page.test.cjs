// The page's signing functions (js/freewallet-desktop.js) under the shell: the
// page builds, a stand-in shell signs. Expected results are what the 2.2.1
// release signs the same transactions to (test/vectors/sign-transactions.json,
// written by tools/make-sign-tx-vectors.cjs from the v2.2.1 tag).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { root, libraries, page } = require('./sign-harness.cjs');

const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', 'sign-transactions.json'), 'utf8'));
const KEYS = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'sign-vectors.json'), 'utf8')).keys;
const L = libraries();
const B = L.bitcoinjs6.Buffer, J = L.bitcoinjs6;
const OWN = { 0: V.roles.own_even, 1: V.roles.own_odd };
const indexOf = (role) => (role === 'own_even' ? 0 : role === 'own_odd' ? 1 : null);

// A stand-in for the shell's wallet commands, signing with the bundled
// libraries (the Rust signer is tested against the same libraries in
// src-tauri/src/sign.rs). Schnorr signatures use zero randomness so that a
// whole transaction can be compared. opts.imported: {address: key index}.
function shell(opts = {}) {
    const calls = [];
    const keyFor = (args) => {
        if (opts.locked) throw 'locked';
        if (args.address && opts.imported && args.address in opts.imported) return KEYS[opts.imported[args.address]];
        if (typeof args.index !== 'number') throw 'unknown-address';
        return KEYS[OWN[args.index]];
    };
    const invoke = (cmd, args) => new Promise((resolve) => {
        calls.push([cmd, JSON.parse(JSON.stringify(args))]);
        if (opts.answer && cmd in opts.answer) return resolve(opts.answer[cmd](args, () => invoke.real(cmd, args)));
        resolve(invoke.real(cmd, args));
    });
    invoke.real = (cmd, args) => {
        const k = keyFor(args), secret = B.from(k.key, 'hex');
        if (cmd === 'vault_public_key') return k.public_key;
        if (cmd === 'vault_sign_message') return 'signed by the shell: ' + k.public_key + ' ' + args.message;
        if (cmd !== 'vault_sign') throw new Error('the page asked the shell for ' + cmd);
        return args.digests.map((d) => {
            const digest = B.from(d, 'hex');
            assert.equal(digest.length, 32);
            if (args.kind === 'ecdsa') return B.from(L.bitcoinjs.ECPair.fromPrivateKey(secret, { compressed: k.compressed }).sign(digest)).toString('hex');
            const key = args.kind === 'taproot' ? B.from(k.taproot_key, 'hex') : secret;
            assert.ok(args.kind === 'taproot' || args.kind === 'schnorr', 'kind ' + args.kind);
            return B.from(J.ecc.signSchnorr(digest, key, B.alloc(32))).toString('hex');
        });
    };
    return { invoke, calls, opts };
}

// Run one of the page's signing functions and resolve with what its callback got.
function run(p, fn, c, extra) {
    return new Promise((resolve, reject) => {
        const answers = [];
        p.done = (signed) => {
            answers.push(signed);
            // a second answer would arrive within a few turns
            if (answers.length === 1) setTimeout(() => resolve({ signed, answers, error: vm.runInContext('signErrorText()', p) }), 100);
        };
        setTimeout(() => reject(new Error(fn + ' gave no answer: ' + c.name)), 4000).unref();
        p.args = [c.network, c.source, c.destination, c.unsigned];
        vm.runInContext("NETWORK = bc.Networks[args[0]=='testnet' ? 'testnet' : 'livenet']", p);
        vm.runInContext(`${fn}(args[0], args[1], args[2], args[3], done)` + (extra || ''), p);
    });
}
function shellPage(c, opts = {}) {
    const index = indexOf(c.role);
    const s = shell(Object.assign({ imported: index === null ? { [c.source]: c.key } : {} }, opts));
    const p = page({ invoke: s.invoke, addresses: index === null ? [{ address: c.source, index: 0, type: 2 }].map((a) => ({ address: a.address })) : [{ address: c.source, index }] });
    p.utxos[c.source] = c.utxos || [];
    Object.assign(p.parents, c.parents || {});
    return { p, s };
}
const fnOf = (c) => (c.kind === 'p2sh' ? 'signP2SHTransaction' : 'signTransaction');
const byKind = (kind, name) => V.cases.find((c) => c.kind === kind && (!name || c.name.includes(name)));

// Sign the reveal of an envelope case and resolve with every answer its callback got.
function reveal(p, e) {
    return new Promise((resolve) => {
        const answers = [];
        p.env = e.env;
        p.args = [e.network, e.source];
        p.done = (error, signed) => {
            answers.push({ error, signed });
            if (answers.length === 1) setTimeout(() => resolve({ error, signed, answers, text: vm.runInContext('signErrorText()', p) }), 100);
        };
        vm.runInContext("FW.SIGN_ERROR = ''; signTaprootEnvelopeReveal(args[0], args[1], env, done)", p);
    });
}

test('under the shell every kind of transaction is signed to the bytes 2.2.1 signs it to, and no private key is asked for', async () => {
    for (const c of V.cases) {
        const { p, s } = shellPage(c);
        const r = await run(p, fnOf(c), c);
        assert.equal(r.signed, c.signed, c.name + ' / ' + c.role + ' / ' + c.network);
        assert.equal(r.answers.length, 1, 'one answer');
        const cmds = s.calls.map((x) => x[0]);
        assert.deepEqual([...new Set(cmds)].sort(), ['vault_public_key', 'vault_sign'], c.name);
        for (const [cmd, args] of s.calls) {
            assert.equal(args.testnet, c.network === 'testnet', cmd + ' network');
            assert.equal(args.address, c.source, cmd + ' address');
            assert.equal(args.index, indexOf(c.role), cmd + ' index');
        }
        const kinds = s.calls.filter((x) => x[0] === 'vault_sign').map((x) => x[1].kind).sort();
        const inputs = J.Transaction.fromHex(c.unsigned).ins.length;
        const asked = s.calls.filter((x) => x[0] === 'vault_sign').reduce((n, x) => n + x[1].digests.length, 0);
        assert.equal(asked, inputs, 'one digest for each input');
        if (c.kind !== 'taproot') assert.deepEqual(kinds, ['ecdsa']);
        else assert.deepEqual(kinds, c.types.some((t) => t !== 'p2tr') ? ['ecdsa', 'taproot'] : ['taproot']);
    }
});

test('under the shell an envelope reveal is signed to the bytes 2.2.1 signs it to, with the plain key or the output key as the source needs', async () => {
    for (const e of V.envelopes) {
        const { p, s } = shellPage(e);
        p.env = e.env;
        const got = await new Promise((resolve) => {
            p.done = (error, reveal) => resolve({ error, reveal });
            p.args = [e.network, e.source];
            vm.runInContext('signTaprootEnvelopeReveal(args[0], args[1], env, done)', p);
        });
        assert.equal(got.error, false, e.name);
        assert.deepEqual(JSON.parse(JSON.stringify(got.reveal)), e.signed, e.name + ' / ' + e.role);
        const signs = s.calls.filter((x) => x[0] === 'vault_sign');
        assert.equal(signs.length, 1);
        assert.equal(signs[0][1].kind, e.kind);
        assert.equal(signs[0][1].digests.length, 1);
        assert.ok(!s.calls.some((x) => x[0] === 'vault_reveal_key'));
    }
});

test('under the shell a message is signed by the shell, with the key of its address', async () => {
    for (const m of V.messages) {
        const { p, s } = shellPage(m);
        p.args = [m.network, m.source, m.message];
        const got = await new Promise((resolve) => { p.done = (sig, why) => resolve({ sig, why }); vm.runInContext('signMessageThen(args[0], args[1], args[2], done)', p); });
        assert.equal(got.sig, 'signed by the shell: ' + KEYS[m.key].public_key + ' ' + m.message);
        assert.deepEqual(s.calls, [['vault_sign_message', { testnet: m.network === 'testnet', index: indexOf(m.role), address: m.source, message: m.message }]]);
        // A signature lets its holder recover the key, so the address is marked
        assert.equal(JSON.stringify(p.exposed), JSON.stringify([[m.source, 'signed']]));
    }
    const m = V.messages[0];
    for (const [opts, why] of [[{ locked: true }, 'locked'], [{ answer: { vault_sign_message: () => { throw 'unknown-address'; } } }, 'unknown-address']]) {
        const { p } = shellPage(m, opts);
        p.args = [m.network, m.source, m.message];
        const got = await new Promise((resolve) => { p.done = (sig, w) => resolve({ sig, w }); vm.runInContext('signMessageThen(args[0], args[1], args[2], done)', p); });
        assert.deepEqual(got, { sig: false, w: why });
        assert.equal(p.exposed.length, 0, 'nothing was signed, so nothing is marked');
    }
});

test('a signature the shell refuses ends the send with one false answer and a short reason', async () => {
    const paths = [byKind('ecdsa', 'bitcore'), byKind('ecdsa', 'legacy source, segwit payee'), byKind('ecdsa', 'segwit source'), byKind('taproot', 'all three'), byKind('p2sh')];
    const refusals = [
        [{ locked: true }, 'Error signing transaction! The wallet is locked.'],
        [{ answer: { vault_public_key: () => { throw 'unknown-address'; } } }, 'Error signing transaction! This wallet has no key for that address.'],
        [{ answer: { vault_sign: () => { throw 'locked'; } } }, 'Error signing transaction! The wallet is locked.'],
        [{ answer: { vault_sign: () => { throw 'malformed'; } } }, 'Error signing transaction! The signature was refused.'],
    ];
    for (const c of paths) {
        for (const [opts, text] of refusals) {
            const { p } = shellPage(c, opts);
            const r = await run(p, fnOf(c), c);
            assert.deepEqual(r.answers, [false], c.name);
            assert.equal(r.error, text, c.name);
        }
    }
    for (const e of [V.envelopes.find((x) => x.kind === 'schnorr'), V.envelopes.find((x) => x.kind === 'taproot')]) {
        for (const [opts, text] of refusals) {
            const { p } = shellPage(e, opts);
            const r = await reveal(p, e);
            assert.equal(r.answers.length, 1, e.name);
            assert.equal(r.signed, false, e.name);
            assert.ok(r.error, e.name);
            assert.equal(r.text, text, e.name);
        }
    }
});

test('a signature that does not match the digest and key is not put in a transaction', async () => {
    const other = KEYS[V.roles.payee];
    const bad = {
        'by another key': (args, real) => args.digests.map((d) => B.from(args.kind === 'ecdsa'
            ? L.bitcoinjs.ECPair.fromPrivateKey(B.from(other.key, 'hex')).sign(B.from(d, 'hex'))
            : J.ecc.signSchnorr(B.from(d, 'hex'), B.from(other.key, 'hex'), B.alloc(32))).toString('hex')),
        'for another digest': (args, real) => { const made = real(); return made.length > 1 ? made.reverse() : [made[0].replace(/^../, (x) => (x === '00' ? '01' : '00'))]; },
        'too few': (args, real) => real().slice(1),
        'too many': (args, real) => real().concat(real()),
        'wrong length': (args, real) => real().map((s) => s + '00'),
        'not a list': () => 'ok',
    };
    const paths = [byKind('ecdsa', 'bitcore'), byKind('ecdsa', 'legacy source, segwit payee'), byKind('ecdsa', 'segwit source'), byKind('taproot', 'taproot inputs'), byKind('taproot', 'all three'), byKind('p2sh')];
    for (const c of paths) {
        for (const [what, answer] of Object.entries(bad)) {
            const { p } = shellPage(c, { answer: { vault_sign: answer } });
            const r = await run(p, fnOf(c), c);
            assert.deepEqual(r.answers, [false], c.name + ': ' + what);
            assert.match(r.error, /^Error signing transaction! (The transaction could not be prepared for signing|The signature was refused)\.$/);
        }
    }
    // The plain key's signature where the output key's is needed, and the reverse
    for (const e of V.envelopes) {
        const { p } = shellPage(e, { answer: { vault_sign: (args) => { const k = KEYS[e.key]; return [B.from(J.ecc.signSchnorr(B.from(args.digests[0], 'hex'), B.from(args.kind === 'taproot' ? k.key : k.taproot_key, 'hex'), B.alloc(32))).toString('hex')]; } } });
        p.env = e.env;
        p.args = [e.network, e.source];
        const got = await new Promise((resolve) => { p.done = (error, reveal) => resolve({ error, reveal }); vm.runInContext('signTaprootEnvelopeReveal(args[0], args[1], env, done)', p); });
        assert.equal(got.reveal, false, e.name);
        assert.match(String(got.error), /signature check failed/);
    }
    // An envelope reveal takes exactly one signature, of 64 bytes, for its own digest
    for (const e of [V.envelopes.find((x) => x.kind === 'schnorr'), V.envelopes.find((x) => x.kind === 'taproot')]) {
        const k = KEYS[e.key], secret = B.from(e.kind === 'taproot' ? k.taproot_key : k.key, 'hex');
        const wrong = {
            'for another digest': () => [B.from(J.ecc.signSchnorr(B.alloc(32, 9), secret, B.alloc(32))).toString('hex')],
            'none': () => [],
            'two': (args, real) => real().concat(real()),
            'wrong length': (args, real) => real().map((s) => s + '00'),
            'not a list': () => 'ok',
        };
        for (const [what, answer] of Object.entries(wrong)) {
            const { p } = shellPage(e, { answer: { vault_sign: answer } });
            const r = await reveal(p, e);
            assert.equal(r.answers.length, 1, e.name + ': ' + what);
            assert.equal(r.signed, false, e.name + ': ' + what);
        }
    }
    const t = byKind('taproot', 'taproot inputs');
    const { p } = shellPage(t, { answer: { vault_sign: (args) => args.digests.map((d) => B.from(J.ecc.signSchnorr(B.from(d, 'hex'), B.from(KEYS[t.key].key, 'hex'), B.alloc(32))).toString('hex')) } });
    assert.deepEqual((await run(p, 'signTransaction', t)).answers, [false], 'a Taproot input signed with the untweaked key');
});

test('a public key the shell gives in the wrong form, or of another key, signs nothing', async () => {
    for (const c of [byKind('ecdsa', 'bitcore'), byKind('ecdsa', 'segwit source'), byKind('taproot', 'taproot inputs'), byKind('p2sh')]) {
        for (const pub of [KEYS[V.roles.payee].public_key, 'zz', '', KEYS[c.key].public_key.slice(2)]) {
            const { p, s } = shellPage(c, { answer: { vault_public_key: () => pub } });
            const r = await run(p, fnOf(c), c);
            // The key of another address builds another address's transaction, which the shell's own key cannot sign
            assert.deepEqual(r.answers, [false], c.name + ' with public key ' + pub.slice(0, 8));
        }
    }
});

test('a transaction whose inputs cannot be looked up is answered with false, not left waiting', async () => {
    const legacy = byKind('ecdsa', 'bitcore'), taproot = byKind('taproot', 'taproot inputs');
    for (const c of [legacy, taproot]) {
        const { p } = shellPage(c);
        delete p.parents[Object.keys(p.parents)[0]];
        const r = await run(p, 'signTransaction', c);
        assert.deepEqual(r.answers, [false], c.name);
        assert.equal(r.error, 'Error signing transaction! The transaction could not be prepared for signing.');
    }
});

test('the reason for a failure does not carry over to the next signature', async () => {
    // One page: refused while the shell is locked, then signed once it is not
    for (const c of [byKind('ecdsa', 'segwit source'), byKind('p2sh')]) {
        const { p, s } = shellPage(c, { locked: true });
        assert.equal((await run(p, fnOf(c), c)).error, 'Error signing transaction! The wallet is locked.');
        assert.equal(Object.keys(p.FW.SIGNED_BY).length, 0, 'a refused signature is not remembered');
        s.opts.locked = false;
        const r = await run(p, fnOf(c), c);
        assert.equal(r.signed, c.signed);
        // signTransaction remembers which address signed, for the mark made at broadcast; signing alone marks nothing
        if (fnOf(c) === 'signTransaction') assert.equal(JSON.stringify(p.FW.SIGNED_BY), JSON.stringify({ [c.signed]: c.source }));
        assert.equal(p.exposed.length, 0);
        assert.equal(r.error, 'Error signing transaction!');
    }
});

test('outside the shell the page signs with its own key as before and the shell is never asked', async () => {
    for (const c of V.cases) {
        const k = KEYS[c.key];
        const p = page({ keys: { [c.source]: c.network === 'testnet' ? k.wif_testnet : k.wif_mainnet } });
        assert.equal(p.WalletHost.active, false);
        p.utxos[c.source] = c.utxos || [];
        Object.assign(p.parents, c.parents || {});
        const r = await run(p, fnOf(c), c);
        if (c.kind !== 'taproot') {
            assert.equal(r.signed, c.signed, c.name);
            continue;
        }
        // Fresh randomness in each Taproot signature: same transaction apart from those
        const blank = (hex) => { const tx = J.Transaction.fromHex(hex); tx.ins.forEach((i) => { if (i.witness.length === 1) i.witness = [B.alloc(64)]; }); return tx.toHex(); };
        assert.equal(blank(r.signed), blank(c.signed), c.name);
        assert.notEqual(r.signed, c.signed);
    }
    // An envelope reveal, signed by the page's own key
    for (const e of V.envelopes) {
        const ek = KEYS[e.key];
        const ep = page({ keys: { [e.source]: e.network === 'testnet' ? ek.wif_testnet : ek.wif_mainnet } });
        vm.runInContext("NETWORK = bc.Networks['" + (e.network === 'testnet' ? 'testnet' : 'livenet') + "']", ep);
        const r = await reveal(ep, e);
        assert.equal(r.error, false, e.name);
        const blank = (hex) => { const tx = J.Transaction.fromHex(hex); tx.ins[0].witness[0] = B.alloc(64); return tx.toHex(); };
        assert.equal(blank(r.signed.hex), blank(e.signed.hex), e.name);
        assert.equal(r.signed.commitTxid, e.signed.commitTxid);
    }
    const m = V.messages[0], k = KEYS[m.key];
    const p = page({ keys: { [m.source]: k.wif_mainnet } });
    p.args = [m.network, m.source, m.message];
    // The page's own signature: 65 bytes, a header for a compressed key (the nonce is fresh each time)
    const own = Buffer.from(vm.runInContext('signMessage(args[0], args[1], args[2])', p), 'base64');
    assert.equal(own.length, 65);
    assert.ok(own[0] >= 31 && own[0] <= 34);
    p.done = null;
    const viaThen = await new Promise((resolve) => { p.done = (sig, why) => resolve({ sig, why }); vm.runInContext('signMessageThen(args[0], args[1], args[2], done)', p); });
    assert.equal(Buffer.from(viaThen.sig, 'base64').length, 65);
    const got = await new Promise((resolve) => { p.done = (sig, why) => resolve({ sig, why }); vm.runInContext('signMessageThen(args[0], "1NoKeyForThisOne", args[2], done)', p); });
    assert.deepEqual(got, { sig: false, why: 'unknown-address' });
});

test('WalletHost sends the signing commands in the shape the shell takes', async () => {
    const s = shell();
    const p = page({ invoke: s.invoke });
    await vm.runInContext('WalletHost.publicKey(1, 0, "addr")', p);
    await vm.runInContext('WalletHost.sign(0, 1, "addr", "taproot", ["' + '11'.repeat(32) + '"])', p);
    await vm.runInContext('WalletHost.signMessage(true, null, "addr", 42)', p).catch(() => {});
    assert.deepEqual(s.calls, [
        ['vault_public_key', { testnet: true, index: 0, address: 'addr' }],
        ['vault_sign', { testnet: false, index: 1, address: 'addr', kind: 'taproot', digests: ['11'.repeat(32)] }],
        ['vault_sign_message', { testnet: true, index: null, address: 'addr', message: '42' }],
    ]);
});
