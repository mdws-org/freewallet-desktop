// The page's signing functions (js/freewallet-desktop.js). Under the shell the
// page hands over the unsigned transaction with every transaction it spends
// from and takes back what a stand-in shell returns; that the shell signs to
// the bytes of the 2.2.1 release is tested in src-tauri/src/tx.rs against the
// same file (test/vectors/sign-transactions.json, written by
// tools/make-sign-tx-vectors.cjs from the v2.2.1 tag). Outside the shell the
// page signs with its own key, to those bytes.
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

// A stand-in for the shell's wallet commands. It signs nothing: a transaction
// request is answered with the 2.2.1 signature of the case in hand (opts.signed),
// so a test can tell the page used the answer. opts.answer replaces a command.
function shell(opts = {}) {
    const calls = [];
    const invoke = (cmd, args) => new Promise((resolve) => {
        calls.push([cmd, JSON.parse(JSON.stringify(args))]);
        if (opts.locked) throw 'locked';
        if (opts.answer && cmd in opts.answer) return resolve(opts.answer[cmd](args));
        if (cmd === 'vault_public_key') return resolve(opts.publicKey);
        if (cmd === 'vault_sign_message') return resolve('signed by the shell: ' + args.address + ' ' + args.message);
        if (cmd === 'vault_sign_transaction') return resolve(opts.signed);
        throw new Error('the page asked the shell for ' + cmd);
    });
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
    const s = shell(Object.assign({ signed: { transaction: c.signed, reveal: null }, publicKey: KEYS[c.key].public_key }, opts));
    const p = page({ invoke: s.invoke, addresses: index === null ? [{ address: c.source }] : [{ address: c.source, index }] });
    p.utxos[c.source] = c.utxos || [];
    Object.assign(p.parents, c.parents || {});
    return { p, s };
}
const fnOf = (c) => (c.kind === 'p2sh' ? 'signP2SHTransaction' : 'signTransaction');
const byKind = (kind, name) => V.cases.find((c) => c.kind === kind && (!name || c.name.includes(name)));
const SENDS = V.cases.filter((c) => c.kind !== 'p2sh');
const vsize = (hex) => J.Transaction.fromHex(hex).virtualSize();

// Sign the reveal of an envelope case with the page's own key and resolve with every answer its callback got.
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

// A compose result for an envelope case, as the API returns it, and the parents of its commit.
function composed(e) {
    const commit = J.Transaction.fromHex(e.env.commitHex);
    const parents = {};
    commit.ins.forEach((input) => { parents[B.from(input.hash).reverse().toString('hex')] = 'aa'; });
    const r = { rawtransaction: e.env.commitHex, reveal_rawtransaction: e.env.revealHex, envelope_script: e.env.envelopeScript, reveal_control_block: e.env.controlBlock,
        reveal_pubkey: e.env.revealPubkey, reveal_lock_scripts: [e.env.lockScript], reveal_inputs_values: [e.env.value] };
    return { r, parents };
}
function envelope(p, e, r) {
    return new Promise((resolve) => {
        const answers = [];
        p.args = [e.network, e.source, r];
        p.done = (commit, signed) => {
            answers.push({ commit, signed });
            if (answers.length === 1) setTimeout(() => resolve({ commit, signed, answers, text: vm.runInContext('signErrorText()', p) }), 100);
        };
        vm.runInContext('signTaprootEnvelope(args[0], args[1], args[2], done)', p);
    });
}

test('under the shell the page hands over the unsigned transaction with every parent, and uses the transaction it gets back', async () => {
    for (const c of SENDS) {
        const { p, s } = shellPage(c);
        p.FW.COMPOSED[c.unsigned] = 'send: asset=XCP, quantity=1';
        const r = await run(p, 'signTransaction', c);
        assert.equal(r.signed, c.signed, c.name + ' / ' + c.role + ' / ' + c.network);
        assert.equal(r.answers.length, 1, 'one answer');
        assert.equal(s.calls.length, 1, 'one request: no public key, no digest, no private key is asked for');
        const [cmd, args] = s.calls[0];
        assert.equal(cmd, 'vault_sign_transaction');
        assert.deepEqual(Object.keys(args), ['request']);
        const q = args.request;
        assert.deepEqual(Object.keys(q).sort(), ['address', 'envelope', 'index', 'page_says', 'parents', 'testnet', 'unsigned']);
        assert.equal(q.unsigned, c.unsigned, 'the transaction as it was composed');
        assert.deepEqual([q.testnet, q.address, q.index, q.envelope, q.page_says], [c.network === 'testnet', c.source, indexOf(c.role), null, 'send: asset=XCP, quantity=1']);
        // One parent for each transaction an input spends from
        const spent = [...new Set(J.Transaction.fromHex(c.unsigned).ins.map((i) => B.from(i.hash).reverse().toString('hex')))];
        assert.deepEqual(q.parents.slice().sort(), spent.map((txid) => c.parents[txid]).sort(), c.name);
        // Which address signed is remembered for the mark made at broadcast; signing alone marks nothing
        assert.equal(JSON.stringify(p.FW.SIGNED_BY), JSON.stringify({ [c.signed]: c.source }));
        assert.equal(p.exposed.length, 0);
    }
    // Nothing composed by the page: no words of the page's go along
    const c = SENDS[0], { p, s } = shellPage(c);
    await run(p, 'signTransaction', c);
    assert.equal(s.calls[0][1].request.page_says, null);
});

test('under the shell the two transactions of a Taproot envelope are one request', async () => {
    for (const e of V.envelopes) {
        const { r, parents } = composed(e);
        const { p, s } = shellPage(e, { signed: { transaction: e.env.commitHex, reveal: e.signed.hex } });
        Object.assign(p.parents, parents);
        const got = await envelope(p, e, r);
        assert.equal(got.answers.length, 1, e.name);
        assert.equal(got.commit, e.env.commitHex);
        assert.deepEqual(JSON.parse(JSON.stringify(got.signed)), { hex: e.signed.hex, txid: e.signed.txid, commitTxid: e.signed.commitTxid }, e.name);
        assert.equal(s.calls.length, 1);
        const q = s.calls[0][1].request;
        assert.equal(s.calls[0][0], 'vault_sign_transaction');
        assert.equal(q.unsigned, r.rawtransaction);
        assert.deepEqual(q.envelope, { script: r.envelope_script, reveal: r.reveal_rawtransaction });
        assert.equal(q.parents.length, Object.keys(parents).length);
        assert.equal(JSON.stringify(p.FW.SIGNED_BY), JSON.stringify({ [e.env.commitHex]: e.source }));
    }
    // Refused, or answered without a reveal: one false answer
    const e = V.envelopes[0], { r, parents } = composed(e);
    for (const [answer, text] of [[() => { throw 'envelope-mismatch'; }, 'Error signing transaction! The two transactions of this Taproot envelope do not match each other.'],
        [() => { throw 'cancelled'; }, 'Error signing transaction! Signing was cancelled.'],
        [() => ({ transaction: e.env.commitHex, reveal: null }), 'Error signing transaction! The transaction could not be prepared for signing.'],
        [() => ({ transaction: e.env.commitHex, reveal: 'zz' }), 'Error signing transaction! The transaction could not be prepared for signing.']]) {
        const { p } = shellPage(e, { answer: { vault_sign_transaction: answer } });
        Object.assign(p.parents, parents);
        const got = await envelope(p, e, r);
        assert.deepEqual(got.answers, [{ commit: false, signed: undefined }]);
        assert.equal(got.text, text);
        assert.equal(Object.keys(p.FW.SIGNED_BY).length, 0);
    }
});

test('what the page asked the API to compose is kept by the transaction it got back', () => {
    const { p } = shellPage(SENDS[0]);
    p.o = { result: { rawtransaction: '0200aa' } };
    p.data = { endpoint: '/v2/addresses/bc1qsource/compose/order', params: { give_asset: 'XCP', give_quantity: 1000, get_asset: 'BTC', expiration: 0, exact_fee: 500, nothing: null, list: ['a'], blank: '' } };
    vm.runInContext('noteComposed(data, o)', p);
    assert.equal(JSON.stringify(p.FW.COMPOSED), JSON.stringify({ '0200aa': 'order: give_asset=XCP, give_quantity=1000, get_asset=BTC, expiration=0, exact_fee=500' }));
    // Not a compose request, or no transaction in the answer: nothing is kept
    for (const [data, o] of [[{ endpoint: '/v2/bitcoin/transactions/abcd', params: {} }, { result: { rawtransaction: '0200bb' } }],
        [{ endpoint: '/v2/addresses/x/compose/send', params: {} }, { error: 'no' }], [{ endpoint: '/v2/addresses/x/compose/send' }, { result: 'text' }], [{}, null]]) {
        p.data = data; p.o = o;
        vm.runInContext('noteComposed(data, o)', p);
    }
    assert.deepEqual(Object.keys(p.FW.COMPOSED), ['0200aa']);
    // The list does not grow without end
    for (let n = 0; n < 45; n++) {
        p.o = { result: { rawtransaction: 'tx' + n } };
        p.data = { endpoint: '/v2/addresses/x/compose/send', params: { quantity: n } };
        vm.runInContext('noteComposed(data, o)', p);
    }
    assert.ok(Object.keys(p.FW.COMPOSED).length <= 20);
    assert.equal(p.FW.COMPOSED.tx44, 'send: quantity=44');
});

test('the size for the fee is worked out without a signature and is never under the signed size', () => {
    const { p } = shellPage(SENDS[0]);
    let checked = 0;
    for (const c of SENDS) {
        // An estimate takes every input to be of the source's kind, as the API composes them
        if (c.types && c.types.some((t) => t !== 'p2tr')) continue;
        p.args = [c.unsigned, c.source, KEYS[c.key].public_key.length / 2];
        const estimate = vm.runInContext('estimateSignedSize(args[0], args[1], args[2])', p);
        const inputs = J.Transaction.fromHex(c.unsigned).ins.length;
        assert.ok(estimate >= vsize(c.signed), c.name + ': ' + estimate + ' is under ' + vsize(c.signed));
        assert.ok(estimate <= vsize(c.signed) + 2 * inputs, c.name + ': ' + estimate + ' is far over ' + vsize(c.signed));
        checked++;
    }
    assert.equal(checked, 16);
});

test('under the shell a message is signed by the shell, with the key of its address', async () => {
    for (const m of V.messages) {
        const { p, s } = shellPage(m);
        p.args = [m.network, m.source, m.message];
        const got = await new Promise((resolve) => { p.done = (sig, why) => resolve({ sig, why }); vm.runInContext('signMessageThen(args[0], args[1], args[2], done)', p); });
        assert.equal(got.sig, 'signed by the shell: ' + m.source + ' ' + m.message);
        assert.deepEqual(s.calls, [['vault_sign_message', { testnet: m.network === 'testnet', index: indexOf(m.role), address: m.source, message: m.message }]]);
        // A signature lets its holder recover the key, so the address is marked
        assert.equal(JSON.stringify(p.exposed), JSON.stringify([[m.source, 'signed']]));
    }
    const m = V.messages[0];
    for (const [opts, why] of [[{ locked: true }, 'locked'], [{ answer: { vault_sign_message: () => { throw 'unknown-address'; } } }, 'unknown-address'],
        [{ answer: { vault_sign_message: () => { throw 'cancelled'; } } }, 'cancelled']]) {
        const { p } = shellPage(m, opts);
        p.args = [m.network, m.source, m.message];
        const got = await new Promise((resolve) => { p.done = (sig, w) => resolve({ sig, w }); vm.runInContext('signMessageThen(args[0], args[1], args[2], done)', p); });
        assert.deepEqual(got, { sig: false, w: why });
        assert.equal(p.exposed.length, 0, 'nothing was signed, so nothing is marked');
    }
});

test('a transaction the shell does not sign ends the send with one false answer and the reason', async () => {
    const refusals = {
        'locked': 'The wallet is locked.',
        'unknown-address': 'This wallet has no key for that address.',
        'cancelled': 'Signing was cancelled.',
        'over-limit': 'This payment is over the Auto-BTCpay limits, so it waits for you to pay it by hand.',
        'not-a-transaction': 'The transaction could not be read.',
        'not-your-address': 'The source address does not belong to the signing key.',
        'input-not-yours': 'The transaction spends an output that does not belong to the signing key.',
        'parent-mismatch': 'A transaction this one spends from could not be checked.',
        'unknown-data': 'Frogwallet does not recognise the Counterparty data in this transaction, so it did not sign it.',
        'unknown-output': 'The transaction has an output Frogwallet cannot explain, so it did not sign it.',
        'fee-too-high': 'The fee is above what Frogwallet signs (0.01 BTC, or 1,000 satoshis per virtual byte).',
        'envelope-mismatch': 'The two transactions of this Taproot envelope do not match each other.',
        'signing': 'The signature was refused.',
        'malformed': 'The signature was refused.',
    };
    for (const c of [byKind('ecdsa', 'bitcore'), byKind('ecdsa', 'segwit source'), byKind('taproot', 'taproot inputs')]) {
        for (const [word, text] of Object.entries(refusals)) {
            const { p } = shellPage(c, { answer: { vault_sign_transaction: () => { throw word; } } });
            const r = await run(p, 'signTransaction', c);
            assert.deepEqual(r.answers, [false], c.name + ': ' + word);
            assert.equal(r.error, 'Error signing transaction! ' + text, c.name);
            assert.equal(p.FW.SIGN_REFUSAL, word);
            assert.equal(Object.keys(p.FW.SIGNED_BY).length, 0, 'a refused signature is not remembered');
        }
        // An answer that is not a signed transaction
        for (const answer of [null, {}, { transaction: 5 }, 'ok']) {
            const { p } = shellPage(c, { answer: { vault_sign_transaction: () => answer } });
            const r = await run(p, 'signTransaction', c);
            assert.deepEqual(r.answers, [false], c.name);
            assert.equal(r.error, 'Error signing transaction! The transaction could not be prepared for signing.');
        }
    }
});

test('under the shell the P2SH data encoding is not signed, and the shell is not asked', async () => {
    for (const c of V.cases.filter((x) => x.kind === 'p2sh')) {
        const { p, s } = shellPage(c);
        const r = await run(p, 'signP2SHTransaction', c);
        assert.deepEqual(r.answers, [false]);
        assert.equal(r.error, 'Error signing transaction! Frogwallet does not sign the P2SH data encoding.');
        assert.equal(s.calls.length, 0);
    }
});

test('a transaction whose inputs cannot be looked up is answered with false, not left waiting, and the shell is not asked', async () => {
    for (const c of [byKind('ecdsa', 'bitcore'), byKind('ecdsa', 'segwit source'), byKind('taproot', 'taproot inputs')]) {
        const { p, s } = shellPage(c);
        delete p.parents[Object.keys(p.parents)[0]];
        const r = await run(p, 'signTransaction', c);
        assert.deepEqual(r.answers, [false], c.name);
        assert.equal(r.error, 'Error signing transaction! The transaction could not be prepared for signing.');
        assert.equal(s.calls.length, 0);
    }
    const c = SENDS[0], { p, s } = shellPage(c);
    p.args = ['mainnet', c.source, c.destination, 'not hex'];
    const r = await new Promise((resolve) => { p.done = resolve; vm.runInContext('signTransaction(args[0], args[1], args[2], args[3], done)', p); });
    assert.equal(r, false);
    assert.equal(s.calls.length, 0);
});

test('the reason for a failure does not carry over to the next signature', async () => {
    // One page: refused while the shell is locked, then signed once it is not
    const c = byKind('ecdsa', 'segwit source');
    const { p, s } = shellPage(c, { locked: true });
    assert.equal((await run(p, 'signTransaction', c)).error, 'Error signing transaction! The wallet is locked.');
    s.opts.locked = false;
    const r = await run(p, 'signTransaction', c);
    assert.equal(r.signed, c.signed);
    assert.equal(r.error, 'Error signing transaction!');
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
    const s = shell({ answer: { vault_set_autopay: () => null, vault_autopay_limits: () => ({ per_payment: 1, per_day: 2, spent_today: 0 }) }, signed: { transaction: 'aa', reveal: null } });
    const p = page({ invoke: s.invoke });
    await vm.runInContext('WalletHost.publicKey(1, 0, "addr")', p);
    p.request = { testnet: false, index: 1, address: 'addr', unsigned: '02', parents: ['01'], envelope: null, page_says: null };
    assert.equal(JSON.stringify(await vm.runInContext('WalletHost.signTransaction(request)', p)), '{"transaction":"aa","reveal":null}');
    await vm.runInContext('WalletHost.signMessage(true, null, "addr", 42)', p);
    await vm.runInContext('WalletHost.setAutopay(true, "a password", 1000000, 5000000)', p);
    assert.equal(p.WalletHost.session.autopay, true);
    assert.equal(JSON.stringify(await vm.runInContext('WalletHost.autopayLimits()', p)), '{"per_payment":1,"per_day":2,"spent_today":0}');
    await vm.runInContext('WalletHost.setAutopay(false)', p);
    assert.equal(p.WalletHost.session.autopay, false);
    assert.deepEqual(s.calls, [
        ['vault_public_key', { testnet: true, index: 0, address: 'addr' }],
        ['vault_sign_transaction', { request: { testnet: false, index: 1, address: 'addr', unsigned: '02', parents: ['01'], envelope: null, page_says: null } }],
        ['vault_sign_message', { testnet: true, index: null, address: 'addr', message: '42' }],
        ['vault_set_autopay', { on: true, password: 'a password', perPayment: 1000000, perDay: 5000000 }],
        ['vault_autopay_limits', {}],
        ['vault_set_autopay', { on: false }],
    ]);
    assert.equal(typeof p.WalletHost.sign, 'undefined', 'there is no command that signs a bare digest');
    // Turning it on is refused: it stays off, and the page is told why
    const refused = shell({ answer: { vault_set_autopay: () => { throw 'wrong-password'; } } });
    const q = page({ invoke: refused.invoke });
    await assert.rejects(vm.runInContext('WalletHost.setAutopay(true, "x", 1, 2)', q), (e) => e === 'wrong-password');
    assert.equal(q.WalletHost.session.autopay, false);
});
