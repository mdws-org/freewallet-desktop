#!/usr/bin/env node
/*
 * Cross-shell check: the Tauri build derives the same addresses as the NW.js
 * build and imports a backup the NW.js build exported. Throwaway seeds and
 * profiles only; never point it at a real wallet.
 *
 *   node app-check.mjs nwjs <FreeWallet.app (NW.js)> <empty work dir> <out.json>
 *       Starts a copy of the NW.js build on a fresh profile in the work dir,
 *       creates a wallet from a fresh throwaway seed, derives m/0'/0/0..2,
 *       exports a backup of it, and writes all of that to out.json.
 *
 *   node app-check.mjs tauri <Frogwallet.app (Tauri, built with --features test-hooks)> <out.json>
 *       Starts the Tauri build with FW_TEST_SCRIPT, which derives the same
 *       addresses with the page's libraries, checks that the fs plugin refuses
 *       paths the user did not pick, saves the NW.js backup with
 *       BackupFileIO.save and reads it back with BackupFileIO.open (the test
 *       build's dialog stand-in picks FW_TEST_PICK and grants it the way a pick
 *       does), imports it with the app's own import code, reloads, unlocks with
 *       the wallet password, and compares. Exits 1 on any mismatch.
 *
 *   node app-check.mjs art <Frogwallet.app (Tauri, built with --features test-hooks)>
 *       Shows a remote image, a missing remote image and a plain-http image
 *       through the page's artwork code and checks, from webview snapshots,
 *       that the sandboxed viewer frame drew the first, left the second blank
 *       and that the third was never framed. Needs network access.
 *
 *   node app-check.mjs servers <Frogwallet.app (Tauri, built with --features test-hooks)>
 *       Stores custom plain-http server settings, reloads, and checks that the
 *       app uses its built-in https servers anyway, that the Settings page shows
 *       the built-in notice in place of the server fields, that saving server
 *       settings writes nothing, and that a BTC balance lookup makes no
 *       plain-http request, that none of the app's own pages is refused and
 *       that no script error is raised
 *       (counted from the page's policy violations, with a deliberate plain-http
 *       request afterwards to show the count works).
 *       Needs network access.
 */
import { execFileSync, spawn } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync, mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const WALLET_PASS = 'throwaway wallet 1';
const BACKUP_PASS = 'throwaway backup 2';
const SIGN_MESSAGE = 'FreeWallet app check';
const REFERENCE_VERSION = '2.2.1';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The test window is never in front, and App Nap would throttle its page timers.
const TAURI_ARGS = process.platform === 'darwin' ? ['-NSAppSleepDisabled', 'YES'] : [];
// On a locked build host the window is never visible, and WebKit can suspend a
// hidden page that sits idle for a few seconds (the test build's WebKit
// switches in test_hooks.rs do not always prevent it). A page with a running
// interval that calls into the app was never suspended in testing (an empty
// interval was), so each test script keeps one; its "hb" lines are dropped.
const HEARTBEAT = "setInterval(function () { window.__TAURI_INTERNALS__.invoke('test_report', { text: 'hb' }); }, 1000);";

// Whether a Bitcoin signed-message signature (base64, 65 bytes: a header byte,
// r, s) is valid for a message under a compressed secp256k1 public key (hex).
// The bundled bitcore-message cannot say: its verify() throws on every
// signature with the bundled bitcore-lib.
function messageSignatureVerifies(message, signatureBase64, publicKeyHex) {
  const sig = Buffer.from(signatureBase64 || '', 'base64');
  const point = Buffer.from(publicKeyHex || '', 'hex');
  if (sig.length !== 65 || point.length !== 33) return false;
  // The header names a compressed key: 31 to 34.
  if (sig[0] < 31 || sig[0] > 34) return false;
  const magic = Buffer.from('Bitcoin Signed Message:\n');
  const text = Buffer.from(message);
  if (text.length >= 253) throw new Error('message too long for this check');
  const once = createHash('sha256').update(Buffer.concat([Buffer.from([magic.length]), magic, Buffer.from([text.length]), text])).digest();
  // SubjectPublicKeyInfo for an EC key on secp256k1 holding the compressed point.
  const spki = Buffer.concat([Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex'), point]);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  // verify hashes its input once more: the signed digest is the double hash.
  return verifySignature('sha256', once, { key, dsaEncoding: 'ieee-p1363' }, sig.subarray(1));
}

// The program to start: inside a macOS .app bundle, or the binary itself (a Linux test build).
function appBinary(app) {
  return existsSync(join(app, 'Contents/Info.plist')) ? macosBinary(app) : app;
}

function macosBinary(app) {
  const plist = readFileSync(join(app, 'Contents/Info.plist'), 'utf8');
  const exe = /<key>CFBundleExecutable<\/key>\s*<string>([^<]+)<\/string>/.exec(plist)[1];
  return join(app, 'Contents/MacOS', exe);
}

// Runs in the NW.js page: a new wallet from a fresh seed, its first addresses,
// and a backup export, through the app's own functions.
const NW_EXPR = `(function(){
  var words = new Mnemonic(128).toWords().join(' ');
  resetWallet();
  createWallet(words, false, ${JSON.stringify(WALLET_PASS)});
  var bc = require('bitcore-lib'), net = bc.Networks.livenet;
  var root = bc.HDPrivateKey.fromSeed(Mnemonic.fromWords(words.split(' ')).toHex(), net);
  var addrs = [0, 1, 2].map(function(i){ return bc.Address(root.derive("m/0'/0/" + i).publicKey, net).toString(); });
  var backup = WalletBackup.create(WalletBackup.collect(ls), ${JSON.stringify(BACKUP_PASS)}, { app: backupAppVersion() });
  // What this page signs and shows for the first address, and every address it
  // derived, for the Tauri build to match from the wallet it holds outside the page.
  var sig = signMessage('mainnet', addrs[0], ${JSON.stringify(SIGN_MESSAGE)}).toString();
  var wif0 = getPrivateKey('mainnet', addrs[0]);
  var taproot = null;
  try { addNewWalletAddress('mainnet', 'taproot'); taproot = FW.WALLET_ADDRESSES[FW.WALLET_ADDRESSES.length - 1].address; } catch (e) {}
  var addressList = FW.WALLET_ADDRESSES.map(function(a){ return a.address; }).join(',');
  return { words: words, version: backupAppVersion(), isNwjs: is_nwjs(), addrs: addrs,
    walletAddress: ls.getItem('walletAddress'), backup: backup, sig: sig, wif0: wif0, taproot: taproot, addressList: addressList };
})()`;

// Sign one fixed transaction through the page's own signing function, with the
// two lookups it makes answered from the case.
// Runs in both builds.
const SIGN_CASE = `function (c, done) {
  var realUtxos = getUTXOs, realTx = getTx, over = false;
  getUTXOs = function (n, a, cb) { setTimeout(function () { cb(c.utxos); }, 0); };
  getTx = function (n, id, cb) { setTimeout(function () { cb(c.parents[id] ? { hex: c.parents[id] } : null); }, 0); };
  var end = function (signed) {
    if (over) return;
    over = true;
    getUTXOs = realUtxos; getTx = realTx;
    done(signed);
  };
  setTimeout(function () { end('timeout'); }, 15000);
  try { window[c.fn]('mainnet', c.source, c.destination, c.unsigned, end); } catch (e) { end('threw ' + e); }
}`;

// Runs in the NW.js page after NW_EXPR: fixed transactions that spend made-up
// outputs of the new wallet's own addresses, one for each way the page signs,
// each signed by this build; and the reveal of a Taproot envelope for a Segwit
// and a Taproot source. The Tauri build signs the same ones through its shell.
const NW_SIGN = `function (r, done) {
  var signCase = ${SIGN_CASE};
  var J = bitcoinjs6, B = J.Buffer, net = J.networks.bitcoin;
  var script = function (a) {
    try { var w = J.address.fromBech32(a); return B.concat([B.from([w.version ? 0x50 + w.version : 0, w.data.length]), B.from(w.data)]); }
    catch (e) { return B.from(J.address.toOutputScript(a, net)); }
  };
  var segwits = FW.WALLET_ADDRESSES.filter(function (a) { return a.address.indexOf('bc1q') === 0; });
  var legacy = r.addrs[0], legacy2 = r.addrs[1], segwit = segwits[0].address, segwit2 = segwits[1].address, taproot = r.taproot;
  // What this build's private key dialog shows for a Segwit and a Taproot address.
  r.keyViews = [segwit, taproot].filter(Boolean).map(function (a) { return { address: a, shown: getPrivateKey('mainnet', a, true) }; });
  var n = 0;
  var parent = function (address) {
    var tx = new J.Transaction();
    tx.version = 2;
    tx.addInput(B.alloc(32, ++n), 0, 0xffffffff);
    tx.addOutput(script(address), 50000 + n);
    tx.addOutput(script(address), 60000 + n);
    return tx;
  };
  // 42 bytes that are no Counterparty message: the release signs them, Frogwallet refuses.
  var filler = B.from('6a2a' + new Array(43).join('5a'), 'hex');
  var arc4 = function (key, bytes) {
    var s = [], i, j = 0, k, swap, out = B.alloc(bytes.length);
    for (i = 0; i < 256; i++) s[i] = i;
    for (i = 0; i < 256; i++) { j = (j + s[i] + key[i % key.length]) & 255; swap = s[i]; s[i] = s[j]; s[j] = swap; }
    i = j = 0;
    for (k = 0; k < bytes.length; k++) {
      i = (i + 1) & 255; j = (j + s[i]) & 255; swap = s[i]; s[i] = s[j]; s[j] = swap;
      out[k] = bytes[k] ^ s[(s[i] + s[j]) & 255];
    }
    return out;
  };
  // The data output of a Counterparty message, hidden the way Counterparty hides it: with the first input's transaction id.
  var hidden = function (txid, message) {
    var d = arc4(B.from(txid, 'hex'), B.concat([B.from('CNTRPRTY'), message]));
    return B.concat([B.from([0x6a, d.length]), d]);
  };
  var cases = [];
  // The API composes version 2 with a replaceable first input. The release rebuilt such a
  // transaction before signing it (version 1 on its bitcore path, final sequence numbers on
  // its builder path); Frogwallet signs it as composed. A shape gives a case the release's own form.
  var add = function (name, source, destination, message, shape) {
    var a = parent(source), b = parent(source), tx = new J.Transaction(), parents = {};
    tx.version = (shape && shape.version) || 2;
    tx.addInput(B.from(a.getHash()), 0, shape && shape.final ? 0xffffffff : 0xfffffffd);
    tx.addInput(B.from(b.getHash()), 1, 0xffffffff);
    tx.addOutput(script(destination), 10000);
    if (message) tx.addOutput(message === filler ? filler : hidden(a.getId(), message), 0);
    tx.addOutput(script(source), 20000);
    parents[a.getId()] = a.toHex();
    parents[b.getId()] = b.toHex();
    cases.push({ name: name, fn: 'signTransaction', source: source, destination: destination, unsigned: tx.toHex(), parents: parents,
      fee: a.outs[0].value + b.outs[1].value - 30000,
      utxos: [{ txid: a.getId(), vout: 0, value: a.outs[0].value }, { txid: b.getId(), vout: 1, value: b.outs[1].value }] });
  };
  add('legacy', legacy, legacy2);
  add('legacy to segwit', legacy2, segwit);
  add('segwit', segwit, legacy);
  add('segwit 2', segwit2, segwit);
  if (taproot) add('taproot', taproot, segwit);
  // A BTCpay (message type 11) for a made-up order match, and a data output that is no message.
  add('btcpay', segwit, legacy2, B.concat([B.from([11]), B.alloc(32, 0xaa), B.alloc(32, 0xbb)]));
  add('unknown data', segwit, legacy, filler);
  // In the form the release signs without rebuilding: the two builds must agree to the byte.
  add('legacy v1', legacy, legacy2, null, { version: 1 });
  add('segwit final', segwit, legacy, null, { final: true });
  // The second part of a two-part P2SH send: each input's script holds the script it redeems
  (function () {
    var a = parent(legacy), b = parent(legacy), tx = new J.Transaction();
    tx.version = 2;
    [a, b].forEach(function (p, i) {
      var redeem = B.from(J.script.compile([B.alloc(60, i + 1), J.opcodes.OP_DROP, J.opcodes.OP_1]));
      tx.addInput(B.from(p.getHash()), 0, 0xffffffff, B.from(J.script.compile([redeem])));
    });
    tx.addOutput(filler, 0);
    cases.push({ name: 'p2sh', fn: 'signP2SHTransaction', source: legacy, destination: legacy, unsigned: tx.toHex(), parents: {}, utxos: [] });
  })();
  var envelopes = [];
  var envelope = function (name, source, xonly, wif) {
    // A broadcast (message type 30) with made-up contents.
    var payload = B.from('1e' + new Array(128).join('01'), 'hex');
    var leaf = B.from(J.script.compile([J.opcodes.OP_FALSE, J.opcodes.OP_IF, payload.slice(0, 80), payload.slice(80), J.opcodes.OP_ENDIF, xonly, J.opcodes.OP_CHECKSIG]));
    var p = J.payments.p2tr({ internalPubkey: xonly, scriptTree: { output: leaf }, redeem: { output: leaf, redeemVersion: 0xc0 }, network: net });
    var commit = new J.Transaction(), reveal = new J.Transaction();
    var from = parent(source), parents = {};
    parents[from.getId()] = from.toHex();
    commit.version = 2;
    commit.addInput(B.from(from.getHash()), 0, 0xffffffff);
    commit.addOutput(B.from(p.output), 330);
    commit.addOutput(script(source), 40000);
    reveal.version = 2;
    reveal.addInput(B.from(commit.getHash()), 0, 0xffffffff);
    reveal.addOutput(B.from('6a08434e545250525459', 'hex'), 0);
    var env = { revealHex: reveal.toHex(), commitHex: commit.toHex(), envelopeScript: leaf.toString('hex'), controlBlock: B.from(p.witness[1]).toString('hex'),
      revealPubkey: B.from(xonly).toString('hex'), lockScript: B.from(p.output).toString('hex'), value: 330 };
    // The same two transactions as the API's compose answer gives them, with the commit's parent.
    var composed = { rawtransaction: env.commitHex, reveal_rawtransaction: env.revealHex, envelope_script: env.envelopeScript, reveal_control_block: env.controlBlock,
      reveal_pubkey: env.revealPubkey, reveal_lock_scripts: [env.lockScript], reveal_inputs_values: [env.value] };
    envelopes.push({ name: name, source: source, env: env, r: composed, parents: parents, fee: from.outs[0].value - 40000, signed: FWTaproot.signEnvelopeReveal(env, wif, 'mainnet') });
  };
  var wifOf = function (address) { return new CWPrivateKey(getPrivateKey('mainnet', address)).getWIF(); };
  envelope('segwit', segwit, B.from(require('bitcore-lib').PrivateKey.fromWIF(wifOf(segwit)).toPublicKey().toBuffer()).slice(1), wifOf(segwit));
  if (taproot) envelope('taproot', taproot, script(taproot).slice(2), wifOf(taproot));
  var i = 0;
  var next = function () {
    if (i === cases.length) { r.signCases = cases; r.signEnvelopes = envelopes; done(r); return; }
    signCase(cases[i], function (signed) { cases[i].signed = signed; i++; next(); });
  };
  next();
}`;

async function nwjs(app, profile, out) {
  // The NW.js build has no test hook and its Chromium does not open a debugging
  // port, so a copy of the app gets one extra page script that runs NW_EXPR and
  // writes the result with Node's fs. The wallet code in the copy is untouched.
  const copy = join(profile, 'FreeWallet-check.app');
  rmSync(copy, { recursive: true, force: true });
  execFileSync('/bin/cp', ['-R', app, copy]);
  const page = join(copy, 'Contents/Resources/app.nw');
  writeFileSync(join(page, 'fw-check.js'), `setTimeout(function () {
  var fs = require('fs'), out = process.env.FW_NW_OUT;
  var fail = function (e) { fs.writeFileSync(out, JSON.stringify({ error: String(e && e.stack || e) })); nw.App.quit(); };
  try {
    (${NW_SIGN})(${NW_EXPR}, function (r) {
      try { fs.writeFileSync(out, JSON.stringify(r), { mode: 0o600 }); } catch (e) { fail(e); return; }
      nw.App.quit();
    });
  } catch (e) { fail(e); }
}, 5000);\n`);
  const index = join(page, 'index.html');
  writeFileSync(index, readFileSync(index, 'utf8').replace('</body>', '<script src="fw-check.js"></script>\n</body>'));
  rmSync(out, { force: true });
  const child = spawn(macosBinary(copy), [`--user-data-dir=${join(profile, 'data')}`], { stdio: 'ignore', env: { ...process.env, FW_NW_OUT: out } });
  try {
    for (let i = 0; i < 90 && !existsSync(out); i++) await sleep(1000);
    if (!existsSync(out)) throw new Error('the NW.js build wrote no result');
    await sleep(500);
  } finally {
    child.kill();
    rmSync(copy, { recursive: true, force: true });
  }
  const r = JSON.parse(readFileSync(out, 'utf8'));
  if (r.error) throw new Error(r.error);
  const unsigned = r.signCases.filter((c) => typeof c.signed !== 'string' || !/^[0-9a-f]+$/.test(c.signed)).map((c) => c.name + ': ' + c.signed);
  if (unsigned.length) throw new Error('the NW.js build did not sign: ' + unsigned.join('; '));
  console.log(`nwjs version=${r.version} isNwjs=${r.isNwjs} addrs=${r.addrs.join(',')} selected=${r.walletAddress} backupBytes=${r.backup.length}`
    + ` signed=${r.signCases.map((c) => c.name).join(',')} envelopes=${r.signEnvelopes.map((e) => e.name).join(',')}`);
}

// Runs in the Tauri page after each load (FW_TEST_SCRIPT). Phase 1 checks and
// imports, then reloads the way the import dialog does; phase 2 unlocks and
// uses the wallet, removes it and reloads; phase 3 checks that the wallet is
// gone, makes it again from its words, removes it and reloads; phase 4 checks
// that it is gone, stores it in the legacy format, migrates it, removes it and
// reloads; phase 5 checks that it is gone.
function tauriScript(params) {
  return `(function (P) {
  function rep(t) { window.__TAURI_INTERNALS__.invoke('test_report', { text: String(t) }); }
  rep('load phase=' + sessionStorage.getItem('fwTestPhase'));
  ${HEARTBEAT}
  // What the page itself holds of the wallet's secrets.
  var held = function () { return 'seed=' + (ss.getItem('wallet') !== null) + ' key=' + (FW.WALLET_ENCKEY !== null) + ' keys=' + Object.keys(FW.WALLET_KEYS).length; };
  var signCase = ${SIGN_CASE};
  // A signed transaction with its 64-byte Taproot signatures zeroed: each of those uses fresh randomness.
  var blank = function (hex) {
    var tx = bitcoinjs6.Transaction.fromHex(hex);
    tx.ins.forEach(function (input) { if (input.witness.length && input.witness[0].length === 64) input.witness[0] = bitcoinjs6.Buffer.alloc(64); });
    return tx.toHex();
  };
  // Whether every input of a signed Taproot spend carries a signature that verifies under the key in the output it spends.
  var taprootVerifies = function (c, signed) {
    var J = bitcoinjs6, B = J.Buffer, tx = J.Transaction.fromHex(signed), pre = FWTaproot.prevoutsFromParents(c.unsigned, c.parents),
      scripts = pre.map(function (p) { return B.from(p.script); }), values = pre.map(function (p) { return p.value; });
    return tx.ins.every(function (input, i) {
      return input.witness.length === 1 && J.ecc.verifySchnorr(B.from(tx.hashForWitnessV1(i, scripts, values, 0)), scripts[i].slice(2), B.from(input.witness[0]));
    });
  };
  // A transaction with its signatures taken out.
  var bare = function (hex) {
    var tx = bitcoinjs6.Transaction.fromHex(hex);
    tx.ins.forEach(function (input) { input.script = bitcoinjs6.Buffer.alloc(0); input.witness = []; });
    return tx.toHex();
  };
  // Whether every input of a signed legacy or Segwit spend carries a SIGHASH_ALL signature that
  // verifies under a public key that hashes to the output it spends.
  var ecdsaVerifies = function (c, signed) {
    var J = bitcoinjs6, B = J.Buffer, tx = J.Transaction.fromHex(signed), pre = FWTaproot.prevoutsFromParents(c.unsigned, c.parents);
    return tx.ins.every(function (input, i) {
      var script = B.from(pre[i].script), segwit = script.length === 22, parts = segwit ? input.witness : J.script.decompile(input.script);
      if (!parts || parts.length !== 2) return false;
      var sig = J.script.signature.decode(B.from(parts[0])), pub = B.from(parts[1]), hash = B.from(J.crypto.hash160(pub));
      var pays = B.concat([B.from('76a914', 'hex'), hash, B.from('88ac', 'hex')]);
      if (!(segwit ? script.slice(2).equals(hash) : script.equals(pays))) return false;
      var digest = segwit ? tx.hashForWitnessV0(i, pays, pre[i].value, 1) : tx.hashForSignature(i, script, 1);
      return sig.hashType === 1 && J.ecc.verify(B.from(digest), pub, B.from(sig.signature));
    });
  };
  // What the shell signed first for each case: ECDSA signatures are deterministic, so a second signature is the same bytes.
  var first = {};
  var revealVerifies = function (e, hex) {
    var J = bitcoinjs6, B = J.Buffer, tx = J.Transaction.fromHex(hex),
      h = tx.hashForWitnessV1(0, [B.from(e.env.lockScript, 'hex')], [e.env.value], 0, FWTaproot.tapleafHash(B.from(e.env.envelopeScript, 'hex'), 0xc0));
    return tx.ins[0].witness.length === 3 && J.ecc.verifySchnorr(B.from(h), B.from(e.env.revealPubkey, 'hex'), B.from(tx.ins[0].witness[0]));
  };
  // View the private key of a Segwit and of a Taproot address of the new
  // wallet through the app's dialog, typing the password into its prompt, and
  // report each against the text the NW.js build's dialog showed.
  var keyViews = function (password, next) {
    // A hidden page's CSS transitions never end; dialogs open and close without them.
    var still = document.createElement('style');
    still.textContent = '.fade{transition:none!important}.modal.fade .modal-dialog{transition:none!important}';
    document.head.appendChild(still);
    var box = '.dialog-view-privkey .btc-wallet-blackbox', k = 0;
    var wait = function (cond, then) {
      var t0 = Date.now(), i = setInterval(function () {
        var ok = cond();
        if (!ok && Date.now() - t0 < 20000) return;
        clearInterval(i);
        then(ok);
      }, 50);
    };
    var view = function () {
      if (k === P.keyViews.length) { next(); return; }
      var v = P.keyViews[k++];
      dialogViewPrivateKey(v.address);
      wait(function () { return $('.btc-wallet-password .btn-success').length === 1; }, function (asked) {
        $('.btc-wallet-password [name="wallet_password"]').last().val(password);
        $('.btc-wallet-password .btn-success').last().click();
        wait(function () { return $(box).length > 0; }, function (shown) {
          var text = shown ? $(box).last().text() : '';
          rep('private key view ' + k + ' asked=' + asked + ' same=' + (text === v.shown) + ' prefix=' + (text.indexOf('p2wpkh:') === 0));
          $.each(BootstrapDialog.dialogs, function (id, d) { try { d.close(); } catch (e) {} });
          wait(function () { return $(box).length === 0 && $('.btc-wallet-password').length === 0; }, view);
        });
      });
    };
    view();
  };
  // Sign every fixed transaction and envelope the NW.js build signed, through
  // the shell, and report each against that build's result.
  var signChecks = function (next) {
    // What the page asks of the shell meanwhile: whole transactions to sign, and no private key.
    var asked = { revealKey: 0, signTransaction: 0 }, real = {};
    Object.keys(asked).forEach(function (name) {
      real[name] = WalletHost[name];
      WalletHost[name] = function () { asked[name]++; return real[name].apply(WalletHost, arguments); };
    });
    var i = 0, j = 0;
    var envelopes = function () {
      if (j === P.signEnvelopes.length) { finish(); return; }
      var e = P.signEnvelopes[j++];
      // The commit and its reveal go to the shell as one request, with the commit's parent.
      var realTx = getTx;
      getTx = function (n, id, cb) { setTimeout(function () { cb(e.parents[id] ? { hex: e.parents[id] } : null); }, 0); };
      signTaprootEnvelope('mainnet', e.source, e.r, function (commit, reveal) {
        getTx = realTx;
        if (!commit || !reveal) rep('sign envelope ' + e.name + ' not signed: ' + signErrorText());
        else {
          var made = bitcoinjs6.Transaction.fromHex(commit);
          rep('sign envelope ' + e.name + ' same=' + (blank(reveal.hex) === blank(e.signed.hex) && reveal.commitTxid === e.signed.commitTxid)
            + ' verifies=' + revealVerifies(e, reveal.hex) + ' fresh=' + (reveal.hex !== e.signed.hex)
            + ' commit=' + (made.getId() === e.signed.commitTxid && made.ins.every(function (input) { return input.witness.length > 0; })));
        }
        envelopes();
      });
    };
    var cases = function () {
      if (i === P.signCases.length) { envelopes(); return; }
      var c = P.signCases[i++];
      signCase(c, function (signed) {
        if (typeof signed !== 'string') rep('sign tx ' + c.name + ' not signed: ' + signErrorText());
        else if (c.name === 'taproot') rep('sign tx taproot same=' + (blank(signed) === blank(c.signed)) + ' verifies=' + taprootVerifies(c, signed) + ' fresh=' + (signed !== c.signed));
        else {
          first[c.name] = signed;
          // Signed as composed, with signatures that verify; and where the release signed that same transaction, the same bytes.
          rep('sign tx ' + c.name + ' composed=' + (bare(signed) === bare(c.unsigned)) + ' verifies=' + ecdsaVerifies(c, signed)
            + ' release=' + (signed === c.signed ? 'same' : (bare(c.signed) === bare(c.unsigned) ? 'differs' : 'rebuilt')));
        }
        cases();
      });
    };
    var finish = function () {
      Object.keys(asked).forEach(function (name) { WalletHost[name] = real[name]; });
      rep('sign keys shown=' + asked.revealKey + ' shell asked=' + asked.signTransaction + ' page ' + held());
      // Locked, nothing is signed and the send is told why; unlocked again, it signs.
      lockWallet();
      signCase(P.signCases[0], function (signed) {
        rep('locked sign=' + signed + ' text=' + signErrorText());
        hostOpenWallet(P.walletPass).then(function (reason) {
          signCase(P.signCases[0], function (signed) {
            rep('reopened sign same=' + (!reason && typeof signed === 'string' && signed === first[P.signCases[0].name]) + ' text=' + signErrorText());
            next();
          });
        });
      });
    };
    cases();
  };
  setTimeout(function () {
    try {
      if (!sessionStorage.getItem('fwTestPhase')) {
        rep('ui title=' + document.title + ' isNwjs=' + is_nwjs() + ' host=' + (BackupFileIO.host() ? 'tauri' : 'none') + ' isNW=' + BackupFileIO.isNW() + ' version=' + nw.App.manifest.version);
        var bc = require('bitcore-lib'), net = bc.Networks.livenet;
        var root = bc.HDPrivateKey.fromSeed(Mnemonic.fromWords(P.words.split(' ')).toHex(), net);
        for (var i = 0; i < 3; i++) rep('addr ' + i + ' ' + bc.Address(root.derive("m/0'/0/" + i).publicKey, net).toString());
        var fs = window.__TAURI__.fs;
        Promise.allSettled([fs.writeTextFile(P.probe, 'x'), fs.readTextFile(P.probe), fs.readTextFile('/etc/hosts')]).then(function (r) {
          rep('scope write=' + r[0].status + ' read=' + r[1].status + ' readEtc=' + r[2].status);
          BackupFileIO.save(WalletBackup.fileName(), P.backup, function (e, where) {
            rep('saved ' + (e ? 'error ' + e.message : where));
            BackupFileIO.open(function (e, text, name) {
              if (e) { rep('error open ' + e.message); rep('done'); return; }
              var h = WalletBackup.readHeader(text);
              var res = WalletBackup.open(text, P.backupPass);
              var hadWallet = WalletBackup.hasWallet(ls);
              rep('backup same=' + (text === P.backup) + ' header=' + h.ok + ' open=' + res.ok + ' hadWallet=' + hadWallet);
              // The import replaces whatever wallet the app's storage holds, so it never runs over one.
              if (hadWallet) { rep('error the app storage already holds a wallet; not importing over it'); rep('done'); return; }
              sessionStorage.setItem('fwTestPhase', '2');
              try { importBackupEntries(res.entries); } catch (e) { rep('error import ' + e); }
              rep('reloading');
              setTimeout(function () { window.location.reload(); }, 1500);
            });
          });
        });
      } else if (sessionStorage.getItem('fwTestPhase') === '5') {
        sessionStorage.removeItem('fwTestPhase');
        rep('removed legacy hasWallet=' + WalletBackup.hasWallet(ls));
        rep('done');
      } else if (sessionStorage.getItem('fwTestPhase') === '4') {
        rep('removed again hasWallet=' + WalletBackup.hasWallet(ls));
        // The same wallet as the pre-2.2 format stored it, with a password:
        // the page decrypts it and the shell writes the record.
        var seedHex = Mnemonic.fromWords(P.words.split(' ')).toHex();
        ls.setItem('walletEncrypted', 1);
        ls.setItem('wallet', CryptoJS.AES.encrypt(seedHex, P.walletPass).toString());
        ls.setItem('walletKeys', CryptoJS.AES.encrypt('{}', P.walletPass).toString());
        ls.setItem('walletPassword', CryptoJS.AES.encrypt(P.walletPass, P.walletPass).toString());
        seedHex = null;
        var gone = function () {
          sessionStorage.setItem('fwTestPhase', '5');
          window.__TAURI_INTERNALS__.invoke('test_report', { text: 'resetting legacy' }).then(function () {
            resetWallet();
            window.location.reload();
          });
        };
        Promise.resolve(migrateWalletToV2(P.walletPass, null, rebuildVaultFromV1Host)).then(function (migrated) {
          var net = require('bitcore-lib').Networks.livenet, k = walletAddressPublicKey(0, net);
          rep('legacy migrated=' + migrated + ' unlocked=' + isWalletUnlocked() + ' addr0 same=' + (!!k && require('bitcore-lib').Address(k, net).toString() === P.addrs[0])
            + ' iter=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto) + ' page ' + held());
          lockWallet();
          hostOpenWallet(P.walletPass).then(function (reason) {
            rep('legacy reopen open=' + (!reason && isWalletUnlocked()) + ' legacy copy gone=' + (ls.getItem('wallet') === null && ls.getItem('walletPassword') === null));
            gone();
          });
        }, function (e) { rep('error legacy ' + e); gone(); });
      } else if (sessionStorage.getItem('fwTestPhase') === '3') {
        // A fresh load: nothing started before the reset is still running.
        rep('removed hasWallet=' + WalletBackup.hasWallet(ls));
        WalletHost.status().then(function (st) {
          rep('shell after reset unlocked=' + st.unlocked + ' autopay=' + st.autopay);
          // A new wallet from the same words: the shell makes the record, and
          // the page derives every address from the account's public key.
          resetWallet();
          var again = function () {
            sessionStorage.setItem('fwTestPhase', '4');
            window.__TAURI_INTERNALS__.invoke('test_report', { text: 'resetting again' }).then(function () {
              resetWallet();
              window.location.reload();
            });
          };
          createWallet(P.words, false, P.walletPass, function () {
            var taproot = null;
            try { addNewWalletAddress('mainnet', 'taproot'); taproot = FW.WALLET_ADDRESSES[FW.WALLET_ADDRESSES.length - 1].address; } catch (e) { rep('error taproot ' + e); }
            var list = FW.WALLET_ADDRESSES.map(function (a) { return a.address; }).join(',');
            var kinds = ['1', 'bc1q', 'bc1p', 'tb1q'].map(function (prefix) {
              return FW.WALLET_ADDRESSES.filter(function (a) { return a.address.indexOf(prefix) === 0; }).length;
            });
            kinds.push(FW.WALLET_ADDRESSES.filter(function (a) { return /^[mn]/.test(a.address); }).length);
            rep('created kinds legacy,segwit,taproot,testnet segwit,testnet legacy=' + kinds.join(','));
            rep('created addresses=' + FW.WALLET_ADDRESSES.length + ' same=' + (list === P.addressList) + ' taproot same=' + (taproot === P.taproot)
              + ' unlocked=' + isWalletUnlocked() + ' iter=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto) + ' page ' + held());
            // The current password as the backup dialog checks it before replacing a wallet.
            // The second check waits for the first to be over: a check made
            // while one is under way is dropped, as a second button press is.
            var checkPassword = function () {
              checkWalletPassword(P.walletPass, function () {
                setTimeout(function () {
                  checkWalletPassword('not ' + P.walletPass, function () { rep('check password right=true wrong=true'); again(); },
                    function () { rep('check password right=true wrong=false'); again(); });
                }, 300);
              }, function () { rep('check password right=false'); again(); });
            };
            try { keyViews(P.walletPass, function () { signChecks(checkPassword); }); } catch (e) { rep('error sign checks ' + e); checkPassword(); }
          });
        });
      } else {
        // Unlock through the app's own password dialog, the way a person does,
        // counting the key derivations the page makes in JS meanwhile.
        var pure = 0, realPbkdf2 = CryptoJS.PBKDF2;
        CryptoJS.PBKDF2 = function () { pure++; return realPbkdf2.apply(CryptoJS, arguments); };
        // The page is hidden while the screen is locked, and a hidden page's CSS
        // transitions never end, so a dialog would neither finish opening nor be
        // removed on close. Dialogs here open and close without transitions.
        var still = document.createElement('style');
        still.textContent = '.fade{transition:none!important}.modal.fade .modal-dialog{transition:none!important}';
        document.head.appendChild(still);
        // Close the message dialogs an attempt leaves, never the password dialog.
        var closeDialogs = function () {
          $.each(BootstrapDialog.dialogs, function (id, d) {
            if (d && d.options && d.options.cssClass !== 'btc-wallet-password') { try { d.close(); } catch (e) {} }
          });
        };
        // Press Ok in one of the app's password dialogs. A dialog left from the
        // step before is closed first, and stays in the page for a moment after
        // that, so this waits for it to go, opens a new one, waits for its Ok
        // button, fills it, presses, and waits until isDone() or a refusal.
        var pressDialog = function (openDialog, fill, isDone, done) {
          $.each(BootstrapDialog.dialogs, function (id, d) {
            if (d && d.options && d.options.cssClass === 'btc-wallet-password') { try { d.close(); } catch (e) {} }
          });
          var waited = 0, opened = false, ready = setInterval(function () {
            waited += 100;
            if (!opened) {
              if (($('.btc-wallet-password').length || isPasswordDialogOpen()) && waited < 10000) return;
              opened = true;
              openDialog();
              return;
            }
            if ($('.btc-wallet-password .btn-success').length !== 1) {
              if (waited < 20000) return;
              rep('error no password dialog');
            }
            clearInterval(ready);
            var before = pure, t0 = Date.now();
            fill();
            $('.btc-wallet-password .btn-success').last().click();
            var poll = setInterval(function () {
              var ok = isDone();
              // A refusal leaves things as they were: that is over once the
              // derivation has ended and the page has had time to show its error.
              var refused = !WalletHost.isBusy() && Date.now() - t0 > 1500;
              if (!ok && !refused && Date.now() - t0 < 60000) return;
              clearInterval(poll);
              var ms = Date.now() - t0;
              if (!ok) rep('refused dialogs=' + $('.btc-wallet-password').length + ' message=' + $('.bootstrap-dialog-message').last().text().slice(0, 80));
              closeDialogs();
              setTimeout(function () { done(ok, pure - before, ms); }, 300);
            }, 50);
          }, 100);
        };
        var unlockByDialog = function (password, done) {
          pressDialog(function () { dialogPassword(false); },
            function () { $('[name="wallet_password"]').val(password); },
            isWalletUnlocked, done);
        };
        var finishUnlock = function () {
          CryptoJS.PBKDF2 = realPbkdf2;
          // Phase 1 refused to import over a stored wallet, so the wallet here is the
          // one this check imported. The app's address refresh, still running with the wallet open, would
          // write the wallet back after a reset, so reload at once and look again
          // from the fresh page. The reset waits for the last report to be
          // delivered: a reload drops reports still on their way.
          sessionStorage.setItem('fwTestPhase', '3');
          window.__TAURI_INTERNALS__.invoke('test_report', { text: 'resetting' }).then(function () {
            resetWallet();
            window.location.reload();
          });
        };
        var addr0 = P.addrs[0];
        // Run next once the shell has answered everything asked of it so far.
        var drained = function (next) { WalletHost.status().then(function () { setTimeout(next, 50); }); };
        var until = function (cond, next) {
          var t0 = Date.now(), i = setInterval(function () {
            var ok = cond();
            if (!ok && Date.now() - t0 < 15000) return;
            clearInterval(i);
            next(ok);
          }, 50);
        };
        // Open one of the app's views of a secret, type a password into the
        // prompt it opens first, and say whether the secret was shown and
        // whether it is the expected one.
        var viewByDialog = function (open, password, selector, expected, next) {
          // A view closed just before is gone from the page before the next is read.
          until(function () { return $(selector).length === 0; }, function (gone) {
            if (!gone) rep('error an earlier view is still open: ' + selector);
            viewNow(open, password, selector, expected, next);
          });
        };
        var viewNow = function (open, password, selector, expected, next) {
          pressDialog(open,
            function () { $('.btc-wallet-password [name="wallet_password"]').last().val(password); },
            function () { return $(selector).length > 0; },
            function (shown) {
              var same = shown && $(selector).last().text() === expected;
              closeDialogs();
              setTimeout(function () { next(shown, same); }, 300);
            });
        };
        // What the shell answers when asked to show a secret: 'shown', or its refusal.
        var answer = function (asked, isRight) {
          return asked.then(function (secret) { return isRight ? isRight(secret) : 'shown'; }, function (e) { return e; });
        };
        rep('shell host=' + WalletHost.active + ' stored=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto));
        unlockByDialog('not ' + P.walletPass, function (open, n) {
          rep('wrong password open=' + open + ' pure=' + n);
          unlockByDialog(P.walletPass, function (open, n, ms) {
            if (!open) { rep('error the wallet did not unlock'); finishUnlock(); return; }
            rep('unlock open=' + open + ' page ' + held());
            rep('unlock pure=' + n);
            rep('unlock ms=' + ms);
            rep('imported addr0=' + getWalletAddress(0) + ' selected=' + ls.getItem('walletAddress'));
            // Sign a message: the shell signs it, and the signature goes out
            // with the first address's public key, for tauri() to verify.
            signMessageThen('mainnet', addr0, P.message, function (sig, why) {
              rep('signature ' + sig + (why ? ' ' + why : ''));
              rep('message signed page ' + held());
            });
            try { rep('pubkey0 ' + walletAddressPublicKey(0, window.bc.Networks.livenet).toString()); } catch (e) { rep('error pubkey ' + e); }
            // The shell shows a key or the seed for the wallet password only.
            answer(WalletHost.revealKey('not ' + P.walletPass, false, 0, addr0)).then(function (wrong) {
              answer(WalletHost.revealKey(P.walletPass, false, 0, addr0), function (wif) { return wif === P.wif0; }).then(function (right) {
                rep('reveal key wrong=' + wrong + ' right same=' + right);
              });
            });
            answer(WalletHost.revealSeed('not ' + P.walletPass)).then(function (wrong) { rep('reveal seed wrong=' + wrong); });
            drained(function () {
              rep('after sign page ' + held());
              // Each view asks for the password: a wrong one shows nothing, the right one the same as the NW.js build.
              var keyBox = '.dialog-view-privkey .btc-wallet-blackbox', wordsBox = '.dialog-view-passphrase .btc-wallet-passphrase';
              viewByDialog(function () { dialogViewPrivateKey(addr0); }, 'not ' + P.walletPass, keyBox, P.wif0, function (shown) {
                rep('private key dialog wrong password shown=' + shown);
                viewByDialog(function () { dialogViewPrivateKey(addr0); }, P.walletPass, keyBox, P.wif0, function (shown, same) {
                  rep('private key dialog same=' + same);
                  viewByDialog(function () { dialogPassphrase(); }, 'not ' + P.walletPass, wordsBox, P.words, function (shown) {
                    rep('passphrase dialog wrong password shown=' + shown);
                    viewByDialog(function () { dialogPassphrase(); }, P.walletPass, wordsBox, P.words, function (shown, same) {
                      rep('passphrase dialog same=' + same + ' page ' + held());
                      afterViews();
                    });
                  });
                });
              });
            });
          });
        });
        var afterViews = function () {
          // Store the wallet the way a pure-JS build of the page writes it, at
          // 310,000 PBKDF2 rounds, lock, and unlock: the shell must open the
          // page's record and re-key it under Argon2id.
          WalletHost.revealSeed(P.walletPass).then(function (seed) {
            var old = WalletCrypto.makeCrypto(P.walletPass, 310000);
            ls.setItem('walletVault', JSON.stringify({ v: 2, crypto: old.descriptor,
              wallet: WalletCrypto.encrypt(seed, old.keyset), keys: WalletCrypto.encrypt('{}', old.keyset) }));
          }, function (e) { rep('error no seed for the downgrade: ' + e); });
          drained(function () {
            lockWallet();
            rep('downgraded iter=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto) + ' locked=' + !isWalletUnlocked());
            unlockByDialog(P.walletPass, function (open, n, ms) {
              rep('upgrade open=' + open + ' iter=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto) + ' pure=' + n + ' addr0 same=' + (getWalletAddress(0) === addr0));
              rep('upgrade ms=' + ms);
              // And the other way: the page's own code opens the record the
              // shell wrote, from the Argon2id bytes the shell derives for it.
              WalletHost.revealSeed(P.walletPass).then(function (seed) {
                var v = readVault();
                return WalletCrypto.prepare(P.walletPass, v.crypto).then(function () {
                  var k = WalletCrypto.verifyPassword(P.walletPass, v.crypto);
                  WalletCrypto.forget();
                  rep('page opens shell record=' + (!!k && WalletCrypto.decrypt(v.wallet, k) === seed && WalletCrypto.decrypt(v.keys, k) === '{}'));
                });
              }, function (e) { rep('error no seed to compare: ' + e); });
              drained(function () {
                lockWallet();
                unlockByDialog(P.walletPass, function (open, n) {
                  rep('reopen open=' + open + ' pure=' + n + ' addr0 same=' + (getWalletAddress(0) === addr0));
                  changePassword();
                });
              });
            });
          });
        };
        var changePassword = function () {
          var salt = readVault().crypto.salt;
          pressDialog(function () { dialogPassword(true); }, function () {
            $('[name="wallet_current_password"]').val('not ' + P.walletPass);
            $('[name="wallet_password"]').val(P.newPass);
            $('[name="wallet_confirm_password"]').val(P.newPass);
          }, function () { return readVault().crypto.salt !== salt; }, function (changed) {
            rep('change with wrong current ok=' + changed);
            pressDialog(function () { dialogPassword(true); }, function () {
              $('[name="wallet_current_password"]').val(P.walletPass);
              $('[name="wallet_password"]').val(P.newPass);
              $('[name="wallet_confirm_password"]').val(P.newPass);
            }, function () { return readVault().crypto.salt !== salt; }, function (changed, n) {
              rep('change ok=' + changed + ' iter=' + (function (c) { return c.kdf === 'argon2id' ? 'argon2id/' + c.m + '/' + c.t + '/' + c.p : c.iter; })(readVault().crypto) + ' pure=' + n);
              lockWallet();
              unlockByDialog(P.walletPass, function (open) {
                rep('old password open=' + open);
                unlockByDialog(P.newPass, function (open, n) {
                  rep('new password open=' + open + ' pure=' + n + ' addr0 same=' + (getWalletAddress(0) === addr0));
                  exportBackup();
                });
              });
            });
          });
        };
        var exportBackup = function () {
          // A backup written under the shell is keyed with Argon2id by the
          // shell's own command, and opens again only with its password.
          var whenDerived = function (fn) {
            var t = setInterval(function () { if (!FW.DERIVING_KEYS) { clearInterval(t); fn(); } }, 50);
          };
          var made = null, head = { ok: false }, res = null, wrong = null;
          withWalletKeys([[P.backupPass, true, null]], function () {
            try { made = WalletBackup.create(WalletBackup.collect(ls), P.backupPass, { app: backupAppVersion() }); } catch (e) { rep('error backup ' + e.message); }
          });
          whenDerived(function () {
            if (made) head = WalletBackup.readHeader(made);
            var kdf = head.ok ? head.header.kdf : null;
            withWalletKeys([[P.backupPass, false, kdf]], function () { if (made) res = WalletBackup.open(made, P.backupPass); });
            whenDerived(function () {
              withWalletKeys([['not ' + P.backupPass, false, kdf]], function () { if (made) wrong = WalletBackup.open(made, 'not ' + P.backupPass); });
              whenDerived(function () {
                var k = kdf || {};
                rep('shell backup v=' + (head.ok ? head.header.v : 'none') + ' kdf=' + k.kdf + '/' + k.m + '/' + k.t + '/' + k.p
                  + ' open=' + !!(res && res.ok) + ' same=' + !!(res && res.ok && res.entries.walletVault === ls.getItem('walletVault'))
                  + ' wrong=' + (wrong ? wrong.error : 'none'));
                importKey();
              });
            });
          });
        };
        var importKey = function () {
          // A private key made here for the test, typed plain and with the
          // segwit prefix beside a line that is no key: the shell files each
          // under the address the page's libraries give that key, keeps it
          // across a lock, and drops it with its address.
          var key = new window.bc.PrivateKey(), wif = key.toWIF(), a = key.toAddress(window.bc.Networks.livenet).toString(),
            b = bitcoinjs.payments.p2wpkh({ pubkey: key.toPublicKey().toBuffer(), network: bitcoinjs.networks.bitcoin }).address;
          var kept = function (x) { return WalletHost.session.imported.indexOf(x) !== -1; };
          var listed = function (x) { return FW.WALLET_ADDRESSES.some(function (i) { return i.address === x && i.type == 2; }); };
          importPrivateKeys([wif, 'not a key', 'p2wpkh:' + wif], function (bad, failed) {
            rep('import stored=' + (kept(a) && listed(a)) + ' segwit=' + (kept(b) && listed(b)) + ' bad=' + bad + ' failed=' + failed + ' page ' + held());
            lockWallet();
            unlockByDialog(P.newPass, function () {
              answer(WalletHost.revealKey(P.newPass, false, null, a), function (k) { return k === wif; }).then(function (same) {
                rep('import kept=' + (kept(a) && kept(b)) + ' key same=' + same);
              });
              // Unlocked with an imported key in the record: still none in the page.
              drained(function () { rep('unlocked with import page ' + held()); });
              drained(function () {
                removeWalletAddress(a);
                removeWalletAddress(b);
                until(function () { return !kept(a) && !kept(b); }, function () {
                  drained(function () {
                    lockWallet();
                    unlockByDialog(P.newPass, function (open) {
                      rep('import removed=' + (open && !kept(a) && !kept(b)));
                      autoBtcpayKeys();
                    });
                  });
                });
              });
            });
          });
        };
        var autoBtcpayKeys = function () {
          // Enable Auto-BTCpay, which checks the password and leaves the wallet
          // locked with keys still available for signing, and the seed not.
          pressDialog(function () { dialogEnableBtcpay(); },
            function () { $('[name="wallet_password"]').val(P.newPass); },
            function () { return WalletHost.session.autopay && !isWalletUnlocked(); },
            function (on, n) {
              // Locked, the shell shows no key and no seed, even for the right password.
              answer(WalletHost.revealKey(P.newPass, false, 0, addr0)).then(function (key) {
                rep('btcpay on=' + on + ' locked=' + !isWalletUnlocked() + ' key=' + key + ' pure=' + n + ' page ' + held());
              });
              answer(WalletHost.revealSeed(P.newPass)).then(function (seed) { rep('btcpay seed=' + seed); });
              // Locked with Auto-BTCpay on, the shell signs a BTCpay inside the limits and counts it,
              // and signs nothing else; off, it signs nothing.
              var pay = P.signCases.filter(function (c) { return c.name === 'btcpay'; })[0];
              var limits = function () { return WalletHost.autopayLimits().then(function (l) { return l || {}; }, function () { return {}; }); };
              drained(function () {
                limits().then(function (before) {
                  signCase(pay, function (signed) {
                    rep('btcpay locked=' + !isWalletUnlocked() + ' signed=' + (typeof signed === 'string' && bare(signed) === bare(pay.unsigned) && ecdsaVerifies(pay, signed)) + ' page ' + held());
                    limits().then(function (after) {
                      rep('btcpay limits ' + after.per_payment + '/' + after.per_day + ' counted=' + (after.spent_today - before.spent_today === 10000 + pay.fee));
                      signCase(P.signCases[0], function (signed) {
                        rep('btcpay locked other sign=' + signed + ' text=' + signErrorText());
                        disableBtcpayAutopay();
                        answer(WalletHost.revealKey(P.newPass, false, 0, addr0)).then(function (key) { rep('btcpay off key=' + key); });
                        drained(function () {
                          signCase(pay, function (signed) {
                            rep('btcpay off sign=' + signed + ' text=' + signErrorText());
                            finishUnlock();
                          });
                        });
                      });
                    });
                  });
                });
              });
            });
        };
      }
    } catch (e) { rep('error ' + e); rep('done'); }
  }, 4000);
})(${JSON.stringify(params)});`;
}

// What the shell build reports for the transactions it does not sign.
const SIGN_REPORT = {
  taproot: 'sign tx taproot same=true verifies=true fresh=true',
  'legacy v1': 'sign tx legacy v1 composed=true verifies=true release=same',
  'segwit final': 'sign tx segwit final composed=true verifies=true release=same',
  'unknown data': 'sign tx unknown data not signed: Error signing transaction! Frogwallet does not recognise the Counterparty data in this transaction, so it did not sign it.',
  p2sh: 'sign tx p2sh not signed: Error signing transaction! Frogwallet does not sign the P2SH data encoding.',
};
const btc = (sats) => `${Math.floor(sats / 1e8)}.${String(sats % 1e8).padStart(8, '0')} BTC`;

async function tauri(app, nwResult) {
  const r = JSON.parse(readFileSync(nwResult, 'utf8'));
  // What the Tauri build must match is the release, not whatever NW.js build was at hand.
  if (r.version !== REFERENCE_VERSION || r.isNwjs !== true) throw new Error(`the reference result is from version ${r.version}, not the ${REFERENCE_VERSION} NW.js release`);
  const views = (r.keyViews || []).map((v) => typeof v.shown === 'string' && v.shown.startsWith('p2wpkh:'));
  if (views.length !== 2 || views[0] !== true || views[1] !== false) throw new Error('the reference result has no private key views for a Segwit and a Taproot address; make it again with this script');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fw-app-check-')));
  const savePath = join(dir, 'freewallet-backup.json');
  let saved = null;
  const probe = join(dir, 'unpicked.txt');
  const script = join(dir, 'test.js');
  writeFileSync(script, tauriScript({ words: r.words, backup: r.backup, backupPass: BACKUP_PASS, walletPass: WALLET_PASS, newPass: 'throwaway wallet 3', probe,
    addrs: r.addrs, sig: r.sig, wif0: r.wif0, taproot: r.taproot, addressList: r.addressList, message: SIGN_MESSAGE,
    signCases: r.signCases, signEnvelopes: r.signEnvelopes, keyViews: r.keyViews }), { mode: 0o600 });
  const lines = [];
  // FW_TEST_APPROVE answers the shell's "Sign this?" box, whose text the test build prints.
  const child = spawn(appBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script, FW_TEST_PICK: savePath, FW_TEST_APPROVE: 'sign' }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out; got: ' + lines.join(' | '))), Number(process.env.FW_CHECK_TIMEOUT_MS) || 600000);
      let buf = '';
      child.stdout.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          if (!line.startsWith('FWTEST ') || line === 'FWTEST hb') continue;
          lines.push(line.slice(7));
          console.log(line);
          if (line.startsWith('FWTEST saved /')) saved = line.slice('FWTEST saved '.length);
          if (line === 'FWTEST done') { clearTimeout(timer); resolve(); }
        }
      });
    });
    if (saved) lines.push('saved mode=' + (statSync(saved).mode & 0o777).toString(8) + ' samePath=' + (saved === savePath));
    // The signing nonce is random, so the two builds' signatures differ; each
    // must verify under the public key the page derived for the first address.
    const sig = (lines.find((l) => l.startsWith('signature ')) || '').slice(10);
    const pub = (lines.find((l) => l.startsWith('pubkey0 ')) || '').slice(8);
    lines.push('sign verifies=' + messageSignatureVerifies(SIGN_MESSAGE, sig, pub) + ' nwjs verifies=' + messageSignatureVerifies(SIGN_MESSAGE, r.sig, pub)
      + ' other message=' + messageSignatureVerifies(SIGN_MESSAGE + '.', sig, pub));
  } finally {
    child.kill();
    rmSync(dir, { recursive: true, force: true });
  }
  const want = [
    ...r.addrs.map((a, i) => `addr ${i} ${a}`),
    'scope write=rejected read=rejected readEtc=rejected',
    'saved mode=600 samePath=true',
    'backup same=true header=true open=true hadWallet=false',
    'shell host=true stored=600000',
    'wrong password open=false pure=0',
    'unlock open=true page seed=false key=false keys=0',
    'unlock pure=0',
    'message signed page seed=false key=false keys=0',
    'reveal key wrong=wrong-password right same=true',
    'reveal seed wrong=wrong-password',
    'sign verifies=true nwjs verifies=true other message=false',
    ...r.signCases.map((c) => SIGN_REPORT[c.name] || `sign tx ${c.name} composed=true verifies=true release=rebuilt`),
    ...r.signEnvelopes.map((e) => `sign envelope ${e.name} same=true verifies=true fresh=true commit=true`),
    // Every transaction but the P2SH one reaches the shell, which is never asked for a key
    `sign keys shown=0 shell asked=${r.signCases.length - 1 + r.signEnvelopes.length} page seed=false key=false keys=0`,
    'locked sign=false text=Error signing transaction! The wallet is locked.',
    'reopened sign same=true text=Error signing transaction!',
    // What the shell's box said before it signed: a payment, a BTCpay, an envelope
    ...r.signCases.filter((c) => c.name === 'segwit' || c.name === 'taproot').map((c) => `box Sign this transaction? | From: ${c.source} | Bitcoin payment, with no Counterparty data. |  | Bitcoin out: 0.00010000 BTC to ${c.destination} | Fee: ${btc(c.fee)} | Change: 0.00020000 BTC back to your address`),
    ...r.signCases.filter((c) => c.name === 'btcpay').map((c) => `box Sign this transaction? | From: ${c.source} | Counterparty: BTCpay, the bitcoin side of an order match | Order match: ${'aa'.repeat(32)}_${'bb'.repeat(32)} | The wallet cannot check that this order match is real. |  | Bitcoin out: 0.00010000 BTC to ${c.destination} | Fee: ${btc(c.fee)} | Change: 0.00020000 BTC back to your address`),
    ...r.signEnvelopes.map((e) => `box Sign this transaction? | From: ${e.source} | Counterparty: Broadcast | The wallet did not check the details. |  | Bitcoin out: none to other addresses | Fee: ${btc(e.fee)} | Change: 0.00040000 BTC back to your address |  | This signs two transactions: a commit, and the reveal that spends it.`),
    'btcpay locked=true signed=true page seed=false key=false keys=0',
    'btcpay limits 1000000/5000000 counted=true',
    'btcpay locked other sign=false text=Error signing transaction! The wallet is locked.',
    'btcpay off sign=false text=Error signing transaction! The wallet is locked.',
    'after sign page seed=false key=false keys=0',
    'private key dialog wrong password shown=false',
    'private key dialog same=true',
    'passphrase dialog wrong password shown=false',
    'passphrase dialog same=true page seed=false key=false keys=0',
    'private key view 1 asked=true same=true prefix=true',
    'private key view 2 asked=true same=true prefix=false',
    'downgraded iter=310000 locked=true',
    'upgrade open=true iter=argon2id/65536/3/1 pure=0 addr0 same=true',
    'page opens shell record=true',
    'reopen open=true pure=0 addr0 same=true',
    'change with wrong current ok=false',
    'change ok=true iter=argon2id/65536/3/1 pure=0',
    'old password open=false',
    'new password open=true pure=0 addr0 same=true',
    'shell backup v=2 kdf=argon2id/65536/3/1 open=true same=true wrong=password',
    'import stored=true segwit=true bad=1 failed=false page seed=false key=false keys=0',
    'import kept=true key same=true',
    'unlocked with import page seed=false key=false keys=0',
    'import removed=true',
    'btcpay on=true locked=true key=locked pure=0 page seed=false key=false keys=0',
    'btcpay seed=locked',
    'btcpay off key=locked',
    'shell after reset unlocked=false autopay=false',
    `created addresses=${r.addressList.split(',').length} same=true taproot same=true unlocked=true iter=argon2id/65536/3/1 page seed=false key=false keys=0`,
    'created kinds legacy,segwit,taproot,testnet segwit,testnet legacy=10,10,1,10,10',
    'check password right=true wrong=false',
    'legacy migrated=true unlocked=true addr0 same=true iter=argon2id/65536/3/1 page seed=false key=false keys=0',
    'legacy reopen open=true legacy copy gone=true',
    'removed again hasWallet=false',
    'removed legacy hasWallet=false',
    'removed hasWallet=false',
    `imported addr0=${r.addrs[0]} selected=${r.walletAddress}`,
  ];
  const names = r.signCases.map((c) => c.name).join(',') + ' / ' + r.signEnvelopes.map((e) => e.name).join(',');
  if (names !== 'legacy,legacy to segwit,segwit,segwit 2,taproot,btcpay,unknown data,legacy v1,segwit final,p2sh / segwit,taproot') want.push('every signing case from the NW.js build (got ' + names + ')');
  const missing = want.filter((w) => !lines.includes(w));
  if (!lines.some((l) => l.startsWith('box Sign this message? | With: ') && l.includes(' | Message: | ' + SIGN_MESSAGE + ' | '))) missing.push('the box for a signed message, with its text');
  // A transaction the shell refuses, or is not asked about, puts no box on the screen
  const boxes = lines.filter((l) => l.startsWith('box Sign this transaction?')).length;
  const signedOnScreen = r.signCases.length - 2 + r.signEnvelopes.length + 1;
  if (boxes !== signedOnScreen) missing.push(`one box for each transaction signed while unlocked (${signedOnScreen}, got ${boxes})`);
  for (const l of lines.filter((l) => l.startsWith('error '))) missing.push('no error reported (got: ' + l + ')');
  if (!lines.some((l) => /^ui .* host=tauri isNW=false /.test(l))) missing.push('ui host=tauri isNW=false');
  // Derived in JS, this unlock takes far longer than five seconds.
  const unlockMs = Number((lines.find((l) => l.startsWith('unlock ms=')) || '').slice(10) || NaN);
  if (!(unlockMs < 5000)) missing.push('unlock ms under 5000 (got ' + unlockMs + ')');
  if (missing.length) {
    console.log('FAIL, missing:\n  ' + missing.join('\n  '));
    process.exit(1);
  }
  console.log('PASS: same addresses, signed transactions and keys as the NW.js build, backup imported, unpicked paths refused');
}

// Artwork check. A remote image, a missing remote image and a plain-http image
// go through the page's own showAssetArtwork() inside the artwork markup of
// html/balances.html. The page reports what it framed; the webview snapshots
// (test_snapshot) show what the sandboxed frame actually drew, which the page
// itself cannot see.
const ART_BASE = 'https://raw.githubusercontent.com/mdws-org/freewallet-desktop/master/images/';
const ART_FILE = 'freewallet-icon-180.png';

function artScript(params) {
  return `(function (P) {
  if (window.__fwArt) return; window.__fwArt = 1;
  var T = window.__TAURI_INTERNALS__;
  function rep(t) { T.invoke('test_report', { text: String(t) }); }
  rep("load");
  ${HEARTBEAT}
  function cip(url) { return { images: [{ type: 'large', data: url, name: 'fixture' }], audio: [], video: [], description: '' }; }
  setTimeout(function () {
    try {
      // The fixture reuses the balances page's ids, so that page must not be in the document.
      $('#main-content-panel').empty();
      var box = $('<div id="fwtest-art" style="position:fixed;left:0;top:0;width:360px;background:#fff;z-index:2147483647"></div>').appendTo('body');
      FW.NFT_DATA = false;
      function run(name, url, next) {
        box.html(P.markup);
        showAssetArtwork(cip(url));
        var f = $('#artwork-frame iframe');
        rep(name + ' frames=' + f.length + (f.length ? ' sandbox=' + JSON.stringify(f.attr('sandbox')) + ' src=' + f.attr('src') : ''));
        if (!f.length) { next(); return; }
        var waited = 0;
        (function poll() {
          if ($('#artwork-loader').is(':visible') && waited < 20000) { waited += 250; setTimeout(poll, 250); return; }
          setTimeout(function () {
            var r = f[0].getBoundingClientRect();
            rep(name + ' loaded=' + !$('#artwork-loader').is(':visible') + ' rect=' + [r.left, r.top, r.width, r.height].map(Math.round).join(',') + ' inner=' + window.innerWidth);
            T.invoke('test_snapshot', { path: P.dir + '/' + name + '.tiff' }).then(
              function () { rep(name + ' snapshot'); next(); },
              function (e) { rep(name + ' snapshot error ' + e); next(); });
          }, 1500);
        })();
      }
      run('art', P.art, function () { run('missing', P.missing, function () { run('plain', P.plain, function () { rep('done'); }); }); });
    } catch (e) { rep('error ' + e); rep('done'); }
  }, 4000);
})(${JSON.stringify(params)});`;
}

// Pixels of an image file as {w, h, px(x, y) -> [r, g, b]}, via sips -> BMP.
function readPixels(file, dir) {
  const bmp = join(dir, `${Date.now()}-${Math.random().toString(36).slice(2)}.bmp`);
  execFileSync('/usr/bin/sips', ['-s', 'format', 'bmp', file, '--out', bmp], { stdio: 'ignore' });
  const b = readFileSync(bmp);
  const off = b.readUInt32LE(10), w = b.readInt32LE(18), hRaw = b.readInt32LE(22), bpp = b.readUInt16LE(28);
  const h = Math.abs(hRaw), bytes = bpp / 8, stride = Math.ceil((w * bytes) / 4) * 4;
  if (bpp !== 24 && bpp !== 32) throw new Error(`unexpected BMP depth ${bpp}`);
  return {
    w, h,
    px(x, y) {
      const row = hRaw > 0 ? h - 1 - y : y, i = off + row * stride + x * bytes;
      const a = bpp === 32 ? b[i + 3] / 255 : 1;
      // Composite on white, the way the page shows a transparent image.
      return [b[i + 2], b[i + 1], b[i]].map((c) => Math.round(c * a + 255 * (1 - a)));
    },
  };
}

// Mean colour and share of non-white pixels over the middle 80% of a box.
function regionStats(img, x0, y0, w, h) {
  let n = 0, ink = 0;
  const sum = [0, 0, 0];
  for (let y = Math.round(y0 + h * 0.1); y < y0 + h * 0.9; y++)
    for (let x = Math.round(x0 + w * 0.1); x < x0 + w * 0.9; x++) {
      const p = img.px(x, y);
      p.forEach((c, k) => (sum[k] += c));
      if (Math.max(...p.map((c) => 255 - c)) > 30) ink++;
      n++;
    }
  return { mean: sum.map((s) => Math.round(s / n)), ink: ink / n };
}

async function art(app) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fw-art-check-')));
  const lines = [];
  const results = [];
  try {
    const local = readFileSync(new URL(`../../images/${ART_FILE}`, import.meta.url));
    const remote = Buffer.from(await (await fetch(ART_BASE + ART_FILE)).arrayBuffer());
    if (!local.equals(remote)) throw new Error('the remote test image differs from images/' + ART_FILE);
    writeFileSync(join(dir, 'source.png'), local);
    const balances = readFileSync(new URL('../../html/balances.html', import.meta.url), 'utf8');
    const markup = balances.slice(balances.indexOf('<div id="digitalArtInfo"'), balances.indexOf('<!-- Extended Information from JSON -->'));
    if (!markup.includes('id="artwork-frame"')) throw new Error('no #artwork-frame in html/balances.html');
    const script = join(dir, 'test.js');
    writeFileSync(script, artScript({
      dir, markup,
      art: ART_BASE + ART_FILE,
      missing: ART_BASE + 'fw-art-check-missing.png',
      plain: ART_BASE.replace('https:', 'http:') + ART_FILE,
    }), { mode: 0o600 });
    const child = spawn(appBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
    try {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timed out; got: ' + lines.join(' | '))), 120000);
        let buf = '';
        child.stdout.on('data', (d) => {
          buf += d;
          let i;
          while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i);
            buf = buf.slice(i + 1);
            if (!line.startsWith('FWTEST ') || line === 'FWTEST hb') continue;
            lines.push(line.slice(7));
            console.log(line);
            if (line === 'FWTEST done') { clearTimeout(timer); resolve(); }
          }
        });
      });
    } finally {
      child.kill();
    }
    const source = readPixels(join(dir, 'source.png'), dir);
    const want = regionStats(source, 0, 0, source.w, source.h);
    console.log(`source mean=${want.mean} ink=${want.ink.toFixed(3)}`);
    for (const name of ['art', 'missing']) {
      const m = lines.map((l) => new RegExp(`^${name} loaded=true rect=(\\d+),(\\d+),(\\d+),(\\d+) inner=(\\d+)$`).exec(l)).find(Boolean);
      if (!m || !lines.includes(`${name} snapshot`)) { results.push(`${name}: no load or no snapshot`); continue; }
      const shot = readPixels(join(dir, `${name}.tiff`), dir);
      const s = shot.w / Number(m[5]);
      const got = regionStats(shot, m[1] * s, m[2] * s, m[3] * s, m[4] * s);
      const diff = Math.max(...got.mean.map((c, k) => Math.abs(c - want.mean[k])));
      console.log(`${name} scale=${s} mean=${got.mean} ink=${got.ink.toFixed(3)} maxChannelDiff=${diff}`);
      if (name === 'art' && !(diff <= 20 && got.ink > want.ink * 0.8)) results.push(`art: the frame does not show the image (diff ${diff}, ink ${got.ink.toFixed(3)})`);
      if (name === 'missing' && !(got.ink < 0.01)) results.push(`missing: the frame is not blank (ink ${got.ink.toFixed(3)})`);
    }
    const viewer = 'fwart://localhost/view?src=' + encodeURIComponent(ART_BASE + ART_FILE);
    if (!lines.includes(`art frames=1 sandbox="" src=${viewer}`)) results.push('art: not framed through the viewer with an empty sandbox');
    if (!lines.includes('plain frames=0')) results.push('plain: an http image was framed');
  } catch (e) {
    results.push('error ' + e.message);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  if (results.length) {
    console.log('FAIL:\n  ' + results.join('\n  '));
    process.exit(1);
  }
  console.log('PASS: remote artwork drawn in the sandboxed viewer frame, missing image blank, http not framed');
}

// Servers check. Phase 1 stores custom plain-http server settings and reloads;
// phase 2 reads what the app uses.
const CUSTOM_SERVERS = {
  mainnet: { host: 'node.example.org', port: 4000, user: 'u', pass: 'p', ssl: false, api_host: 'explorer.example.org', api_ssl: false },
  testnet: { host: '127.0.0.1', port: 14000, user: 'u', pass: 'p', ssl: false, api_host: '127.0.0.1', api_ssl: false },
};

// One read-only request to each host the shell allows that no balance lookup reaches.
const OTHER_REQUESTS = [
  'https://xcp.finance/api/XCP',
  'https://mempool.space/testnet4/api/blocks/tip/height',
  'https://arweave.net/info',
  'https://tokenscan.io/api/network',
  'https://testnet.tokenscan.io/api/network',
];

function serversScript(params) {
  return `(function (P) {
  function rep(t) { window.__TAURI_INTERNALS__.invoke('test_report', { text: String(t) }); }
  var refused = [], own = [], outside = [], errors = [];
  window.addEventListener('error', function (e) { errors.push(e.message); });
  document.addEventListener('securitypolicyviolation', function (e) {
    if (e.blockedURI.indexOf(location.origin + '/') === 0) own.push(e.blockedURI);
    if (e.blockedURI.indexOf('http:') === 0 && e.blockedURI.indexOf('http://ipc.localhost') !== 0) refused.push(e.blockedURI);
    if (e.blockedURI.indexOf('https:') === 0) outside.push(e.blockedURI);
  });
  rep('load phase=' + sessionStorage.getItem('fwTestPhase'));
  ${HEARTBEAT}
  setTimeout(function () {
    try {
      if (!sessionStorage.getItem('fwTestPhase')) {
        if (ls.getItem('serverInfo')) { rep('error the app storage already holds server settings; not replacing them'); rep('done'); return; }
        ls.setItem('serverInfo', P.custom);
        sessionStorage.setItem('fwTestPhase', '2');
        rep('reloading');
        setTimeout(function () { window.location.reload(); }, 500);
        return;
      }
      sessionStorage.removeItem('fwTestPhase');
      var m = FW.WALLET_SERVER_INFO.mainnet, t = FW.WALLET_SERVER_INFO.testnet;
      rep('servers builtIn=' + builtInServersOnly() + ' cp=' + (m.ssl ? 'https' : 'http') + '://' + m.host + ':' + m.port
        + ' api=' + getExplorerAPI('mainnet') + ' testnetApi=' + getExplorerAPI('testnet') + ' testnetSsl=' + t.ssl
        + ' stored=' + (ls.getItem('serverInfo') === P.custom));
      rep('save wrote=' + saveServerInfo(ls, { mainnet: {}, testnet: {} }) + ' stored=' + (ls.getItem('serverInfo') === P.custom));
      // The page's own script runs from a ready callback, after loadPage's callback.
      loadPage('settings', function () { setTimeout(function () {
        var shown = $('#servers fieldset').filter(function () { return this.style.display !== 'none'; }).length;
        var notice = $('#servers-built-in');
        rep('settings fieldsets=' + $('#servers fieldset').length + ' shown=' + shown + ' notice=' + (notice.length === 1 && notice.css('display') !== 'none'));
        // Press Save with a changed host, the way the page's own form does.
        $('#mainnet-cp-host').val('changed.example.org');
        $('#settings-form').submit();
        rep('submit host=' + FW.WALLET_SERVER_INFO.mainnet.host + ' stored=' + (ls.getItem('serverInfo') === P.custom));
        var finished = false, sources = ['blockcypher', 'blockstream', 'chain.so'], answered = [];
        function finish(bal) {
          if (finished) return;
          finished = true;
          rep('balance type=' + typeof bal + ' sources=' + answered.join(','));
          rep('refused http=' + refused.length + (refused.length ? ' ' + refused.join(',') : ''));
          rep('refused own=' + own.length + (own.length ? ' ' + own.join(',') : ''));
          rep('refused https=' + outside.length + (outside.length ? ' ' + outside.join(',') : ''));
          rep('page errors=' + errors.length + (errors.length ? ' ' + errors.join(' | ') : ''));
          var before = refused.length, beforeOutside = outside.length;
          $.when($.get('http://example.org/fw-servers-check'), $.get('https://example.org/fw-servers-check')).always(function () {
            setTimeout(function () {
              rep('control counted=' + (refused.length === before + 1) + ' https=' + (outside.length === beforeOutside + 1));
              // Phase 1 refused to start over stored settings, so whatever is stored now is this check's.
              ls.removeItem('serverInfo');
              rep('cleaned stored=' + (ls.getItem('serverInfo') !== null));
              rep('done');
            }, 500);
          });
        }
        // Ask every source in turn, so each one's request is made, then the hosts no
        // balance lookup reaches, then the app's own chain.
        function others() {
          var left = P.others.length;
          P.others.forEach(function (url) {
            $.get(url).always(function () { if (--left === 0) { rep('others asked=' + P.others.length); updateBTCBalance(P.address, finish); } });
          });
        }
        (function next(i) {
          if (i === sources.length) { others(); return; }
          getBTCBalance(P.address, sources[i], function () { answered.push(sources[i]); next(i + 1); });
        })(0);
        setTimeout(function () { finish('timeout'); }, 60000);
      }, 1000); });
    } catch (e) { rep('error ' + e); rep('done'); }
  }, 4000);
})(${JSON.stringify(params)});`;
}

async function servers(app) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fw-servers-check-')));
  const script = join(dir, 'test.js');
  // The address is the well-known burn address: a balance lookup for it names no wallet.
  writeFileSync(script, serversScript({ custom: JSON.stringify(CUSTOM_SERVERS), address: '1BitcoinEaterAddressDontSendf59kuE', others: OTHER_REQUESTS }), { mode: 0o600 });
  const lines = [];
  const child = spawn(appBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out; got: ' + lines.join(' | '))), 150000);
      let buf = '';
      child.stdout.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          if (!line.startsWith('FWTEST ') || line === 'FWTEST hb') continue;
          lines.push(line.slice(7));
          console.log(line);
          if (line === 'FWTEST done') { clearTimeout(timer); resolve(); }
        }
      });
    });
  } finally {
    child.kill();
    rmSync(dir, { recursive: true, force: true });
  }
  const want = [
    'servers builtIn=true cp=https://cp20-api.tokenscan.io:4001 api=https://cp20.tokenscan.io testnetApi=https://cp20-testnet.tokenscan.io testnetSsl=true stored=true',
    'save wrote=false stored=true',
    'settings fieldsets=2 shown=0 notice=true',
    'submit host=cp20-api.tokenscan.io stored=true',
    'balance type=number sources=blockcypher,blockstream,chain.so',
    'refused http=0',
    'others asked=5',
    'refused own=0',
    'refused https=0',
    'page errors=0',
    'control counted=true https=true',
    'cleaned stored=false',
  ];
  const missing = want.filter((w) => !lines.includes(w));
  if (missing.length) {
    console.log('FAIL, missing:\n  ' + missing.join('\n  '));
    process.exit(1);
  }
  console.log('PASS: built-in https servers used despite stored custom settings, Settings shows the notice, no plain-http request');
}

const [cmd, ...args] = process.argv.slice(2);
if (cmd === 'nwjs') await nwjs(...args);
else if (cmd === 'tauri') await tauri(...args);
else if (cmd === 'art') await art(...args);
else if (cmd === 'servers') await servers(...args);
else { console.error('usage: app-check.mjs nwjs <app> <profile> <out.json> | tauri <app> <out.json> | art <app> | servers <app>'); process.exit(2); }
