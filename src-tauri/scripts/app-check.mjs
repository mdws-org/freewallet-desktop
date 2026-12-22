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
 *   node app-check.mjs tauri <FreeWallet.app (Tauri, built with --features test-hooks)> <out.json>
 *       Starts the Tauri build with FW_TEST_SCRIPT, which derives the same
 *       addresses with the page's libraries, checks that the fs plugin refuses
 *       paths the user did not pick, saves the NW.js backup with
 *       BackupFileIO.save and reads it back with BackupFileIO.open (the test
 *       build's dialog stand-in picks FW_TEST_PICK and grants it the way a pick
 *       does), imports it with the app's own import code, reloads, unlocks with
 *       the wallet password, and compares. Exits 1 on any mismatch.
 *
 *   node app-check.mjs art <FreeWallet.app (Tauri, built with --features test-hooks)>
 *       Shows a remote image, a missing remote image and a plain-http image
 *       through the page's artwork code and checks, from webview snapshots,
 *       that the sandboxed viewer frame drew the first, left the second blank
 *       and that the third was never framed. Needs network access.
 *
 *   node app-check.mjs servers <FreeWallet.app (Tauri, built with --features test-hooks)>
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
import { existsSync, readFileSync, writeFileSync, mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const WALLET_PASS = 'throwaway wallet 1';
const BACKUP_PASS = 'throwaway backup 2';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The test window is never in front, and App Nap would throttle its page timers.
const TAURI_ARGS = ['-NSAppSleepDisabled', 'YES'];
// On a locked build host the window is never visible, and WebKit can suspend a
// hidden page that sits idle for a few seconds (the test build's WebKit
// switches in test_hooks.rs do not always prevent it). A page with a running
// interval that calls into the app was never suspended in testing (an empty
// interval was), so each test script keeps one; its "hb" lines are dropped.
const HEARTBEAT = "setInterval(function () { window.__TAURI_INTERNALS__.invoke('test_report', { text: 'hb' }); }, 1000);";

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
  return JSON.stringify({ words: words, version: backupAppVersion(), isNwjs: is_nwjs(), addrs: addrs,
    walletAddress: ls.getItem('walletAddress'), backup: backup });
})()`;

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
  try { fs.writeFileSync(out, ${NW_EXPR}, { mode: 0o600 }); }
  catch (e) { fs.writeFileSync(out, JSON.stringify({ error: String(e) })); }
  nw.App.quit();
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
  console.log(`nwjs version=${r.version} isNwjs=${r.isNwjs} addrs=${r.addrs.join(',')} selected=${r.walletAddress} backupBytes=${r.backup.length}`);
}

// Runs in the Tauri page after each load (FW_TEST_SCRIPT). Phase 1 checks and
// imports, then reloads the way the import dialog does; phase 2 unlocks, removes
// the wallet and reloads; phase 3 checks that the wallet is gone.
function tauriScript(params) {
  return `(function (P) {
  function rep(t) { window.__TAURI_INTERNALS__.invoke('test_report', { text: String(t) }); }
  rep('load phase=' + sessionStorage.getItem('fwTestPhase'));
  ${HEARTBEAT}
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
      } else if (sessionStorage.getItem('fwTestPhase') === '3') {
        // A fresh load: nothing started before the reset is still running.
        sessionStorage.removeItem('fwTestPhase');
        rep('removed hasWallet=' + WalletBackup.hasWallet(ls));
        rep('done');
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
              var refused = !FW.DERIVING_KEYS && Date.now() - t0 > 1500;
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
        rep('derive host=' + WalletCrypto.HOST_DERIVATION + ' default=' + WalletCrypto.PBKDF2_ITERATIONS + ' stored=' + readVault().crypto.iter);
        unlockByDialog('not ' + P.walletPass, function (open, n) {
          rep('wrong password open=' + open + ' pure=' + n);
          unlockByDialog(P.walletPass, function (open, n, ms) {
            if (!open) { rep('error the wallet did not unlock'); finishUnlock(); return; }
            var seed = ss.getItem('wallet'), keys = JSON.stringify(FW.WALLET_KEYS);
            var same = function () { return ss.getItem('wallet') === seed && JSON.stringify(FW.WALLET_KEYS) === keys; };
            rep('unlock key=' + open + ' decrypt=' + (seed !== null));
            rep('unlock pure=' + n);
            rep('unlock ms=' + ms);
            rep('imported addr0=' + getWalletAddress(0) + ' selected=' + ls.getItem('walletAddress'));
            // Put the vault back at the round count a pure-JS build writes, lock,
            // and unlock again: the vault must come back at the default.
            var old = WalletCrypto.makeCrypto(P.walletPass, 310000);
            FW.WALLET_ENCKEY = old.keyset;
            writeVault(old.descriptor);
            lockWallet();
            rep('downgraded iter=' + readVault().crypto.iter + ' locked=' + !isWalletUnlocked());
            unlockByDialog(P.walletPass, function (open, n, ms) {
              rep('upgrade open=' + open + ' iter=' + readVault().crypto.iter + ' pure=' + n + ' same=' + same());
              rep('upgrade ms=' + ms);
              lockWallet();
              unlockByDialog(P.walletPass, function (open, n) {
                rep('reopen open=' + open + ' pure=' + n + ' same=' + same());
                // Change the password through its dialog, then open with the new one.
                var salt = readVault().crypto.salt;
                pressDialog(function () { dialogPassword(true); }, function () {
                  $('[name="wallet_current_password"]').val(P.walletPass);
                  $('[name="wallet_password"]').val(P.newPass);
                  $('[name="wallet_confirm_password"]').val(P.newPass);
                }, function () { return readVault().crypto.salt !== salt; }, function (changed, n) {
                  rep('change ok=' + changed + ' iter=' + readVault().crypto.iter + ' pure=' + n);
                  lockWallet();
                  unlockByDialog(P.newPass, function (open, n) {
                    rep('new password open=' + open + ' pure=' + n + ' same=' + same());
                    // Enable Auto-BTCpay, which checks the password and stashes the seed.
                    pressDialog(function () { dialogEnableBtcpay(); },
                      function () { $('[name="wallet_password"]').val(P.newPass); },
                      function () { return ss.getItem('btcpayWallet') !== null; },
                      function (stashed, n) {
                        rep('btcpay stashed=' + (stashed && ss.getItem('btcpayWallet') === seed) + ' pure=' + n);
                        ss.removeItem('btcpayWallet');
                        ss.removeItem('btcpayKeys');
                        finishUnlock();
                      });
                  });
                });
              });
            });
          });
        });
      }
    } catch (e) { rep('error ' + e); rep('done'); }
  }, 4000);
})(${JSON.stringify(params)});`;
}

async function tauri(app, nwResult) {
  const r = JSON.parse(readFileSync(nwResult, 'utf8'));
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fw-app-check-')));
  const savePath = join(dir, 'freewallet-backup.json');
  let saved = null;
  const probe = join(dir, 'unpicked.txt');
  const script = join(dir, 'test.js');
  writeFileSync(script, tauriScript({ words: r.words, backup: r.backup, backupPass: BACKUP_PASS, walletPass: WALLET_PASS, newPass: 'throwaway wallet 3', probe }), { mode: 0o600 });
  const lines = [];
  const child = spawn(macosBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script, FW_TEST_PICK: savePath }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out; got: ' + lines.join(' | '))), 600000);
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
  } finally {
    child.kill();
    rmSync(dir, { recursive: true, force: true });
  }
  const want = [
    ...r.addrs.map((a, i) => `addr ${i} ${a}`),
    'scope write=rejected read=rejected readEtc=rejected',
    'saved mode=600 samePath=true',
    'backup same=true header=true open=true hadWallet=false',
    'derive host=true default=600000 stored=600000',
    'wrong password open=false pure=0',
    'unlock key=true decrypt=true',
    'unlock pure=0',
    'downgraded iter=310000 locked=true',
    'upgrade open=true iter=600000 pure=0 same=true',
    'reopen open=true pure=0 same=true',
    'change ok=true iter=600000 pure=0',
    'new password open=true pure=0 same=true',
    'btcpay stashed=true pure=0',
    'removed hasWallet=false',
    `imported addr0=${r.addrs[0]} selected=${r.walletAddress}`,
  ];
  const missing = want.filter((w) => !lines.includes(w));
  if (!lines.some((l) => /^ui .* host=tauri isNW=false /.test(l))) missing.push('ui host=tauri isNW=false');
  // Derived in JS, this unlock takes far longer than five seconds.
  const unlockMs = Number((lines.find((l) => l.startsWith('unlock ms=')) || '').slice(10) || NaN);
  if (!(unlockMs < 5000)) missing.push('unlock ms under 5000 (got ' + unlockMs + ')');
  if (missing.length) {
    console.log('FAIL, missing:\n  ' + missing.join('\n  '));
    process.exit(1);
  }
  console.log('PASS: same addresses as the NW.js build, backup imported, unpicked paths refused');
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
    const child = spawn(macosBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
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
        rep('settings fieldsets=' + $('#servers fieldset').length + ' shown=' + shown + ' notice=' + (notice.length === 1 && notice.css('display') !== 'none')
          + ' donations=' + ($('#donations').length !== 1 ? 'missing' : $('#donations').css('display') === 'none' ? 'hidden' : 'shown'));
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
  const child = spawn(macosBinary(app), TAURI_ARGS, { env: { ...process.env, FW_TEST_SCRIPT: script }, stdio: ['ignore', 'pipe', 'inherit'], detached: true });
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
    'settings fieldsets=2 shown=0 notice=true donations=hidden',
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
