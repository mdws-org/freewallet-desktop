// Loads the page's signing code the way index.html does (plain scripts on one
// realm, the shipped bundles) so it can be run outside the app: by
// test/sign-page.test.cjs on the working tree, and by
// tools/make-sign-tx-vectors.cjs on the 2.2.1 release.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');

const root = path.join(__dirname, '..');
const fromTree = (file) => fs.readFileSync(path.join(root, file), 'utf8');

const LIBS = ['js/buffer.min.js', 'js/bitcoinjs-lib.min.js', 'js/bitcore-lib.min.js', 'js/bitcore-message.min.js', 'js/bitcoinjs6.min.js'];
const PAGE_FUNCTIONS = ['addressIndex', 'hostSignTransaction', 'noteComposed', 'signTaprootEnvelope', 'estimateSignedSize', 'noteSignError', 'signErrorText', 'getPrivateKey', 'isBech32',
    'signTransaction', 'signTransactionNow', 'signTaprootEnvelopeReveal', 'signTaprootTransaction', 'signP2SHTransaction', 'signP2SHTransactionNow',
    'signMessage', 'signMessageThen'];

function realm() {
    const ctx = { console: { log() {} }, setTimeout, clearTimeout, setImmediate, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, Promise, crypto: crypto.webcrypto };
    ctx.window = ctx; ctx.self = ctx; ctx.global = ctx; ctx.globalThis = ctx;
    vm.createContext(ctx);
    return ctx;
}

// Only the libraries: for building fixtures and for the stand-in shell.
function libraries(read = fromTree) {
    const ctx = realm();
    for (const f of LIBS) vm.runInContext(read(f), ctx, { filename: f });
    vm.runInContext(read('js/util.taproot.js') + '\nthis.FWTaproot = FWTaproot;', ctx, { filename: 'util.taproot.js' });
    return ctx;
}

// The page: libraries, the key helpers and the signing functions of
// js/freewallet-desktop.js. opts.read gives a file's text (default: the
// working tree); opts.invoke, when given, is the shell (WalletHost is then
// active); opts.keys are private keys the page itself holds, by address.
function page(opts = {}) {
    const read = opts.read || fromTree;
    const ctx = libraries(read);
    vm.runInContext(fromTree('node_modules/async/dist/async.min.js'), ctx, { filename: 'async.min.js' });
    // util.generic.js adds helpers to these page globals as it loads
    vm.runInContext('function Storage(){}; var $ = { trim: function(s){ return String(s).trim(); } };', ctx);
    vm.runInContext(read('js/util.generic.js'), ctx, { filename: 'util.generic.js' });
    vm.runInContext(read('js/util.bitcore.js'), ctx, { filename: 'util.bitcore.js' });
    if (opts.invoke) ctx.__TAURI_INTERNALS__ = { invoke: opts.invoke };
    if (opts.hostless) ctx.WalletHost = { active: false };
    else vm.runInContext(read('js/wallet-host.js'), ctx, { filename: 'wallet-host.js' });
    const app = read('js/freewallet-desktop.js');
    const code = PAGE_FUNCTIONS.concat(opts.functions || []).map((name) => {
        const start = app.indexOf('function ' + name + '(');
        return start === -1 ? '' : app.slice(start, app.indexOf('\n}\n', start) + 3);
    }).join('\n\n');
    ctx.FW = { WALLET_ADDRESSES: opts.addresses || [], WALLET_KEYS: opts.keys || {}, WALLET_NETWORK: 1, SIGNED_BY: {}, COMPOSED: {} };
    // What the signing functions report of an address's key becoming visible: [address, why]
    ctx.exposed = [];
    ctx.utxos = {};
    ctx.parents = {};
    vm.runInContext(`
        var bc = require('bitcore-lib'), NETWORK = bc.Networks.livenet;
        // A seed no fixture address comes from: the keys under test are given by address
        function getWallet(){ return '00112233445566778899aabbccddeeff'; }
        function isHardwareWallet(){ return false; }
        function noteKeyExposure(address, why){ exposed.push([address, why]); }
        function getUTXOs(network, address, callback){ setTimeout(function(){ callback(utxos[address] || []); }, 0); }
        function getTx(network, txid, callback){ setTimeout(function(){ callback(parents[txid] ? { hex: parents[txid] } : null); }, 0); }
    `, ctx);
    vm.runInContext(code, ctx, { filename: 'freewallet-desktop.js (signing functions)' });
    return ctx;
}

module.exports = { root, fromTree, libraries, page, PAGE_FUNCTIONS };
