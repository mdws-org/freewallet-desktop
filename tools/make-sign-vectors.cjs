// Writes src-tauri/tests/data/sign-vectors.json: the signatures the page's own
// libraries (the bundled bitcoinjs-lib 4, bitcore-lib, bitcoinjs-lib 6 and
// js/util.taproot.js) make for fixed keys and digests. The shell's Rust signer
// is tested against this file. Run: node tools/make-sign-vectors.cjs
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const root = path.join(__dirname, '..');
const ctx = { console, setTimeout, clearTimeout, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, crypto: crypto.webcrypto };
ctx.window = ctx; ctx.self = ctx; ctx.global = ctx; ctx.globalThis = ctx;
vm.createContext(ctx);
for (const f of ['bitcore-lib.min.js', 'bitcore-message.min.js', 'bitcoinjs-lib.min.js', 'bitcoinjs6.min.js'])
  vm.runInContext(fs.readFileSync(path.join(root, 'js', f), 'utf8'), ctx, { filename: f });
vm.runInContext(fs.readFileSync(path.join(root, 'js', 'util.taproot.js'), 'utf8') + '\nthis.FWTaproot = FWTaproot;', ctx);

ctx.describe = vm.runInContext(`(function (keyHex, compressed, digests, aux, messages) {
  var bc = require('bitcore-lib'), Message = require('bitcore-message'), B = bitcoinjs6.Buffer;
  var key = B.from(keyHex, 'hex');
  var pair4 = bitcoinjs.ECPair.fromPrivateKey(bitcoinjs.Buffer ? bitcoinjs.Buffer.from(keyHex, 'hex') : key, { compressed: compressed });
  var core = new bc.PrivateKey({ bn: bc.crypto.BN.fromBuffer(bc.deps.Buffer.from(keyHex, 'hex')), compressed: compressed, network: bc.Networks.livenet });
  var pub33 = B.from(bitcoinjs6.ecc.pointFromScalar(key, true));
  var out = {
    key: keyHex,
    compressed: compressed,
    public_key: B.from(pair4.publicKey).toString('hex'),
    wif_mainnet: core.toWIF(),
    wif_testnet: new bc.PrivateKey({ bn: core.bn, compressed: compressed, network: bc.Networks.testnet }).toWIF(),
    address_mainnet: core.toAddress(bc.Networks.livenet).toString(),
    address_testnet: core.toPublicKey().toAddress(bc.Networks.testnet).toString(),
    segwit_mainnet: compressed ? bitcoinjs.payments.p2wpkh({ pubkey: pair4.publicKey, network: bitcoinjs.networks.bitcoin }).address : null,
    segwit_testnet: compressed ? bitcoinjs.payments.p2wpkh({ pubkey: pair4.publicKey, network: bitcoinjs.networks.testnet }).address : null,
    odd_y: pub33[0] === 3,
    taproot_key: B.from(FWTaproot.tweakPrivateKey(key, pub33)).toString('hex'),
    taproot_output_key: B.from(FWTaproot.outputScriptFromPubkey(pub33, 'mainnet')).slice(2).toString('hex'),
    digests: [],
    messages: []
  };
  digests.forEach(function (hex) {
    var h4 = (bitcoinjs.Buffer || B).from(hex, 'hex'), h = B.from(hex, 'hex'), hc = bc.deps.Buffer.from(hex, 'hex');
    var v4 = B.from(pair4.sign(h4)).toString('hex');
    var s = bc.crypto.ECDSA.sign(hc, core);
    var core64 = s.r.toBuffer({ size: 32 }).toString('hex') + s.s.toBuffer({ size: 32 }).toString('hex');
    // The legacy path signs the byte-reversed digest in little-endian mode.
    var rev = bc.deps.Buffer.from(hex, 'hex').reverse();
    var sl = bc.crypto.ECDSA.sign(rev, core, 'little');
    var little64 = sl.r.toBuffer({ size: 32 }).toString('hex') + sl.s.toBuffer({ size: 32 }).toString('hex');
    if (v4 !== core64 || v4 !== little64) throw new Error('the bundled libraries disagree on an ECDSA signature for ' + hex);
    var a = B.from(aux, 'hex');
    out.digests.push({
      digest: hex,
      ecdsa: v4,
      schnorr: B.from(bitcoinjs6.ecc.signSchnorr(h, key, a)).toString('hex'),
      taproot: B.from(bitcoinjs6.ecc.signSchnorr(h, B.from(out.taproot_key, 'hex'), a)).toString('hex')
    });
  });
  messages.forEach(function (text) {
    out.messages.push({ text: text, digest: Message(text).magicHash().toString('hex') });
  });
  return JSON.stringify(out);
})`, ctx);

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const aux = sha('freewallet sign vector aux');
const digests = [0, 1, 2, 3, 4, 5].map((i) => sha('freewallet sign vector digest ' + i)).concat(['00'.repeat(31) + '01', 'ff'.repeat(32)]);
const messages = ['FreeWallet app check', '', 'x'.repeat(300), 'h\u00e9llo \u2603'];
const keys = [];
// Compressed keys until both an even-Y and an odd-Y public key are covered
// (BIP340 negates the secret for odd Y), then two uncompressed keys, as an
// imported private key can be.
for (let i = 0, even = 0, odd = 0; even < 3 || odd < 3; i++) {
  const k = JSON.parse(ctx.describe(sha('freewallet sign vector key ' + i), true, digests, aux, messages));
  if (k.odd_y ? odd++ < 3 : even++ < 3) keys.push(k);
}
for (const i of [100, 101]) keys.push(JSON.parse(ctx.describe(sha('freewallet sign vector key ' + i), false, digests, aux, messages)));

const out = { comment: 'Made by tools/make-sign-vectors.cjs from the bundled signing libraries. Test keys only.', aux, keys };
fs.writeFileSync(path.join(root, 'src-tauri', 'tests', 'data', 'sign-vectors.json'), JSON.stringify(out, null, 1) + '\n');
console.log('keys', keys.length, 'odd', keys.filter((k) => k.odd_y).length, 'uncompressed', keys.filter((k) => !k.compressed).length, 'digests each', digests.length);
