// Writes test/vectors/sign-transactions.json: fixed unsigned transactions and
// what the 2.2.1 release signs them to, made by running that release's own
// page code (read from the v2.2.1 tag) with keys from
// src-tauri/tests/data/sign-vectors.json. test/sign-page.test.cjs and the
// in-app check sign the same transactions through the shell and compare.
//
// ECDSA signatures are deterministic, so those results are compared whole.
// The release draws fresh randomness for a Taproot signature; here its
// FWTaproot functions are called with the randomness fixed at zero, and the
// result is checked to differ from the release's page function only in those
// signatures. Message signatures are not recorded: the release's message
// library draws a fresh nonce for each. Run: node tools/make-sign-tx-vectors.cjs
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { root, libraries, page } = require('../test/sign-harness.cjs');

const TAG = 'v2.2.1';
const fromTag = (file) => execFileSync('git', ['-C', root, 'show', TAG + ':' + file], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const KEYS = JSON.parse(fs.readFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'sign-vectors.json'), 'utf8')).keys;

const L = libraries(fromTag);
const B = L.bitcoinjs6.Buffer, J = L.bitcoinjs6, T = L.FWTaproot;
const zeroAux = () => B.alloc(32);
// The bundles check a list is an Array of their own realm
const list = (items) => require('node:vm').runInContext('Array', L).from(items);

// Which key plays which part: two of the wallet's own (one whose Taproot key
// is negated, one whose is not), and two imported (one uncompressed).
const compressed = KEYS.map((k, i) => ({ k, i })).filter((x) => x.k.compressed);
const ROLES = {
    own_even: compressed.find((x) => !x.k.odd_y).i,
    own_odd: compressed.find((x) => x.k.odd_y).i,
    imported: compressed.filter((x) => x.k.odd_y)[1].i,
    imported_uncompressed: KEYS.findIndex((k) => !k.compressed),
    payee: compressed.filter((x) => !x.k.odd_y)[1].i,
};

function scripts(keyIndex, network) {
    const k = KEYS[keyIndex], net = J.networks[network === 'testnet' ? 'testnet' : 'bitcoin'], pub = B.from(k.public_key, 'hex');
    const out = { p2pkh: J.payments.p2pkh({ pubkey: pub, network: net }) };
    if (k.compressed) {
        out.p2wpkh = J.payments.p2wpkh({ pubkey: pub, network: net });
        out.p2tr = { output: T.outputScriptFromPubkey(pub, network), address: T.addressFromPubkey(pub, network) };
    }
    return out;
}
// A transaction that pays one output of each kind to a key, to spend from.
function parent(keyIndex, network, mark) {
    const s = scripts(keyIndex, network), tx = new J.Transaction();
    tx.version = 2;
    tx.addInput(B.alloc(32, mark), 0, 0xffffffff);
    tx.addOutput(B.from(s.p2pkh.output), 60000 + mark);
    if (s.p2wpkh) {
        tx.addOutput(B.from(s.p2wpkh.output), 70000 + mark);
        tx.addOutput(B.from(s.p2tr.output), 80000 + mark);
    }
    return tx;
}
function spend(inputs, outputs, sequence) {
    const tx = new J.Transaction();
    tx.version = 2;
    inputs.forEach(([p, vout], n) => tx.addInput(B.from(p.getHash()), vout, n === 0 && sequence ? sequence : 0xffffffff));
    outputs.forEach(([script, value]) => tx.addOutput(B.from(script), value));
    return tx.toHex();
}
const DATA = B.from('6a2a' + '5a'.repeat(42), 'hex');

async function main() {
    const cases = [];
    const sign221 = (network, keyIndex, source, destination, unsigned, utxos, parents, fn) => new Promise((resolve, reject) => {
        const k = KEYS[keyIndex];
        const p = page({ read: fromTag, hostless: true, keys: { [source]: network === 'testnet' ? k.wif_testnet : k.wif_mainnet } });
        p.utxos[source] = utxos;
        Object.assign(p.parents, parents);
        p.out = (hex) => (hex ? resolve(hex) : reject(new Error('2.2.1 did not sign ' + source)));
        setTimeout(() => reject(new Error('2.2.1 gave no answer for ' + source)), 5000).unref();
        p.args = [network, source, destination, unsigned];
        // The page signs the first part of a two-part send, which sets the network, before it signs a P2SH second part
        require('node:vm').runInContext("NETWORK = bc.Networks[args[0]=='testnet' ? 'testnet' : 'livenet']", p);
        try { require('node:vm').runInContext(`${fn}(args[0], args[1], args[2], args[3], out)`, p); } catch (e) { reject(e); }
    });
    const add = async (name, role, network, kind, make) => {
        const keyIndex = ROLES[role], s = scripts(keyIndex, network), payee = scripts(ROLES.payee, network);
        const a = parent(keyIndex, network, 1 + cases.length * 2), b = parent(keyIndex, network, 2 + cases.length * 2);
        const c = { name, role, key: keyIndex, network, kind, utxos: [], parents: { [a.getId()]: a.toHex(), [b.getId()]: b.toHex() } };
        Object.assign(c, make({ s, payee, a, b, c }));
        cases.push(c);
    };
    const change = (s, kind) => [s[kind].output, 20000];

    for (const [role, network] of [['own_even', 'mainnet'], ['own_odd', 'testnet'], ['imported', 'testnet'], ['imported_uncompressed', 'mainnet'], ['imported_uncompressed', 'testnet']]) {
        await add('legacy source, legacy payee (bitcore)', role, network, 'ecdsa', ({ s, payee, a, b }) => ({
            source: s.p2pkh.address, destination: payee.p2pkh.address,
            unsigned: spend([[a, 0], [b, 0]], [[payee.p2pkh.output, 10000], [DATA, 0], change(s, 'p2pkh')], 0xfffffffd),
        }));
        await add('legacy source, segwit payee (bitcoinjs builder)', role, network, 'ecdsa', ({ s, payee, a, b }) => ({
            source: s.p2pkh.address, destination: payee.p2wpkh.address,
            utxos: [{ txid: a.getId(), vout: 0, value: a.outs[0].value }, { txid: b.getId(), vout: 0, value: b.outs[0].value }],
            unsigned: spend([[a, 0], [b, 0]], [[payee.p2wpkh.output, 10000], [DATA, 0], change(s, 'p2pkh')]),
        }));
    }
    for (const [role, network] of [['own_even', 'mainnet'], ['own_odd', 'testnet'], ['imported', 'testnet']]) {
        await add('segwit source (bitcoinjs builder)', role, network, 'ecdsa', ({ s, payee, a, b }) => ({
            source: s.p2wpkh.address, destination: payee.p2pkh.address,
            utxos: [{ txid: a.getId(), vout: 1, value: a.outs[1].value }, { txid: b.getId(), vout: 1, value: b.outs[1].value }],
            unsigned: spend([[a, 1], [b, 1]], [[payee.p2pkh.output, 10000], [DATA, 0], change(s, 'p2wpkh')]),
        }));
    }
    for (const [role, network] of [['own_even', 'mainnet'], ['own_odd', 'testnet'], ['own_even', 'testnet']]) {
        await add('taproot source, taproot inputs', role, network, 'taproot', ({ s, payee, a, b }) => ({
            source: s.p2tr.address, destination: payee.p2tr.address,
            unsigned: spend([[a, 2], [b, 2]], [[payee.p2tr.output, 10000], [DATA, 0], change(s, 'p2tr')], 0xfffffffd),
        }));
        await add('taproot source, inputs of all three kinds', role, network, 'taproot', ({ s, payee, a, b }) => ({
            source: s.p2tr.address, destination: payee.p2wpkh.address,
            unsigned: spend([[a, 2], [a, 1], [b, 0], [b, 2]], [[payee.p2wpkh.output, 10000], change(s, 'p2tr')]),
        }));
    }
    // The second transaction of a two-part P2SH send: each input's script holds the script it redeems.
    for (const [role, network] of [['own_even', 'mainnet'], ['imported_uncompressed', 'testnet']]) {
        await add('p2sh data transaction', role, network, 'p2sh', ({ s, a, b }) => {
            const redeem = (n) => B.from(J.script.compile(list([B.alloc(60, n), J.opcodes.OP_DROP, B.from(KEYS[ROLES[role]].public_key, 'hex'), J.opcodes.OP_CHECKSIGVERIFY, J.opcodes.OP_1])));
            const tx = new J.Transaction();
            tx.version = 2;
            tx.addInput(B.from(a.getHash()), 0, 0xffffffff, B.from(J.script.compile(list([redeem(1)]))));
            tx.addInput(B.from(b.getHash()), 0, 0xffffffff, B.from(J.script.compile(list([redeem(2)]))));
            tx.addOutput(DATA, 0);
            return { source: s.p2pkh.address, destination: s.p2pkh.address, unsigned: tx.toHex() };
        });
    }

    for (const c of cases) {
        const k = KEYS[c.key], wif = c.network === 'testnet' ? k.wif_testnet : k.wif_mainnet;
        const viaPage = await sign221(c.network, c.key, c.source, c.destination, c.unsigned, c.utxos, c.parents, c.kind === 'p2sh' ? 'signP2SHTransaction' : 'signTransaction');
        if (c.kind !== 'taproot') {
            c.signed = viaPage;
            continue;
        }
        // The release's page function, apart from the Taproot signatures it draws randomness for
        const fixed = T.signTransaction(c.unsigned, T.prevoutsFromParents(c.unsigned, c.parents), wif, c.network, { auxRand: zeroAux });
        const blank = (hex) => {
            const tx = J.Transaction.fromHex(hex);
            tx.ins.forEach((input) => { if (input.witness.length === 1) input.witness = [B.alloc(64)]; });
            return tx.toHex();
        };
        if (blank(viaPage) !== blank(fixed.hex)) throw new Error('2.2.1 page and FWTaproot disagree on ' + c.name);
        c.signed = fixed.hex;
        c.types = fixed.types;
    }

    // The reveal of a Taproot envelope, for a Segwit source (the plain key signs) and a Taproot source (its output key signs)
    const envelopes = [];
    for (const [role, network, kind] of [['own_even', 'testnet', 'p2wpkh'], ['own_odd', 'testnet', 'p2wpkh'], ['own_even', 'mainnet', 'p2tr'], ['own_odd', 'testnet', 'p2tr'], ['imported', 'testnet', 'p2wpkh']]) {
        const k = KEYS[ROLES[role]], s = scripts(ROLES[role], network), net = J.networks[network === 'testnet' ? 'testnet' : 'bitcoin'];
        const xonly = kind === 'p2tr' ? B.from(s.p2tr.output).subarray(2) : T.toXOnly(B.from(k.public_key, 'hex'));
        const data = B.from('434e545250525459' + '1e'.repeat(120), 'hex');
        const script = B.from(J.script.compile(list([J.opcodes.OP_FALSE, J.opcodes.OP_IF, data.subarray(0, 80), data.subarray(80), J.opcodes.OP_ENDIF, xonly, J.opcodes.OP_CHECKSIG])));
        const p = J.payments.p2tr({ internalPubkey: xonly, scriptTree: { output: script }, redeem: { output: script, redeemVersion: 0xc0 }, network: net });
        const commit = new J.Transaction();
        commit.version = 2;
        commit.addInput(B.alloc(32, 100 + envelopes.length), 0, 0xffffffff);
        commit.addOutput(B.from(p.output), 330);
        commit.addOutput(B.from(s[kind].output), 40000);
        const reveal = new J.Transaction();
        reveal.version = 2;
        reveal.addInput(B.alloc(32), 0, 0xffffffff);
        reveal.addOutput(B.from('6a08434e545250525459', 'hex'), 0);
        const env = {
            revealHex: reveal.toHex(), commitHex: commit.toHex(), envelopeScript: script.toString('hex'), controlBlock: B.from(p.witness[1]).toString('hex'),
            revealPubkey: B.from(xonly).toString('hex'), lockScript: B.from(p.output).toString('hex'), value: 330,
        };
        const signed = T.signEnvelopeReveal(env, network === 'testnet' ? k.wif_testnet : k.wif_mainnet, network, { auxRand: zeroAux });
        envelopes.push({ name: 'envelope reveal, ' + kind + ' source', role, key: ROLES[role], network, source: s[kind].address, kind: kind === 'p2tr' ? 'taproot' : 'schnorr', env, signed });
    }

    const messages = [];
    for (const [role, network, text] of [['own_even', 'mainnet', 'FreeWallet'], ['own_odd', 'testnet', 'a longer message, with punctuation: 100% \u00e9\u00e8 \u2713'], ['imported_uncompressed', 'mainnet', 'x'.repeat(300)]]) {
        const k = KEYS[ROLES[role]], source = scripts(ROLES[role], network).p2pkh.address;
        // No expected signature: the release draws a fresh nonce for each one
        messages.push({ role, key: ROLES[role], network, source, message: text });
    }

    const out = { made_from: TAG, roles: ROLES, cases, envelopes, messages };
    fs.writeFileSync(path.join(root, 'test', 'vectors', 'sign-transactions.json'), JSON.stringify(out, null, 1) + '\n');
    console.log('cases', cases.length, 'envelopes', envelopes.length, 'messages', messages.length);
}
main().catch((e) => { console.error(e); process.exit(1); });
