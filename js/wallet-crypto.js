/*
 * FreeWallet at-rest encryption (format v2).
 *
 * Replaces the original scheme, in which a wallet was encrypted with
 * CryptoJS.AES.encrypt(data, passphrase) -- OpenSSL "Salted__" with a single
 * round of MD5 -- and the passphrase itself was written to localStorage next to
 * the ciphertext (as AES(password, password) when a user password was set, or
 * in cleartext for the default no-password wallet). Anyone with read access to
 * localStorage could recover the password offline with no work factor.
 *
 * v2 derives an AES key from the user's password with PBKDF2-SHA256 and a
 * per-wallet random salt, encrypts with AES-CBC under that derived key and a
 * random IV, and stores only a verifier that proves a password without storing
 * it or anything decryptable back into it.
 *
 * Key derivation produces 768 bits: bits[0:256] are the AES-CBC key (never
 * stored), bits[256:512] are the HMAC-SHA256 key used to authenticate each blob
 * (encrypt-then-MAC), and bits[512:768] are hashed with SHA-256 to form the
 * stored verifier. The three segments are independent outputs of the KDF, so the
 * verifier reveals nothing about either key beyond what brute-forcing the
 * password would, and the MAC gives integrity that raw AES-CBC lacks: a tampered
 * or wrong-key blob is rejected by a constant-time MAC check before any decrypt,
 * rather than relying on PKCS#7 padding or a JSON.parse failure to notice.
 *
 * Iterations are stored per wallet (walletCrypto.iter) so the work factor can be
 * raised on a later re-encryption without locking out existing wallets. Where
 * Node's crypto module is present (NW.js) the derivation is native and the
 * default is OWASP's 600k for SHA-256. Under the Tauri shell the shell derives
 * (src-tauri/src/kdf.rs) and the default is the same; that call is
 * asynchronous, so the page asks for it ahead of the synchronous password code
 * (see prepare). With neither, the derivation is pure JS and the default stays
 * at 310k. See PBKDF2_ITERATIONS.
 *
 * Under the Tauri shell a new key is derived with Argon2id instead (64 MiB, 3
 * passes, 1 lane), which only the shell can run: the descriptor then carries
 * kdf "argon2id" with m, t and p in place of iter. The page makes such a key
 * for a backup file; the wallet record's own key is made in the shell
 * (src-tauri/src/vault.rs). A PBKDF2 descriptor stays readable everywhere.
 */
(function (root, factory) {
  var C = (typeof require === 'function') ? require('crypto-js') : root.CryptoJS;
  var mod = factory(C);
  if (typeof module === 'object' && module.exports) {
    module.exports = mod;
  } else {
    root.WalletCrypto = mod;
  }
})(typeof self !== 'undefined' ? self : this, function (CryptoJS) {
  'use strict';

  // Node's native PBKDF2, when this runs under Node or NW.js. It computes the
  // same bytes as crypto-js about 35 times faster and, like it, synchronously.
  var nodeCrypto = null, NodeBuffer = null;
  try {
    if (typeof process !== 'undefined' && process.versions && process.versions.node &&
        typeof require === 'function') {
      var nc = require('crypto'), nb = require('buffer').Buffer;
      if (nc && typeof nc.pbkdf2Sync === 'function' && nb && typeof nb.from === 'function') {
        nodeCrypto = nc;
        NodeBuffer = nb;
      }
    }
  } catch (e) {
    nodeCrypto = null;
  }

  // The Tauri shell's command bridge, when the page runs under it.
  var hostInvoke = null;
  try {
    var internals = (typeof self !== 'undefined' && self) ? self.__TAURI_INTERNALS__ : null;
    if (!nodeCrypto && internals && typeof internals.invoke === 'function') {
      hostInvoke = function (cmd, args) { return internals.invoke(cmd, args); };
    }
  } catch (e) {
    hostInvoke = null;
  }

  // A string with a lone surrogate has no UTF-8 form: crypto-js throws on it and
  // Buffer would silently substitute U+FFFD. Such a password takes the crypto-js
  // path, so both builds refuse it the same way.
  function hasUtf8Form(s) {
    try { encodeURIComponent(s); return true; } catch (e) { return false; }
  }

  // Measured PBKDF2-SHA256 cost for the 768 bits derived here (Apple Silicon,
  // Node): crypto-js ~1.6s at 310k and ~3.2s at 600k; native ~0.05s at 310k and
  // ~0.1s at 600k. With a native derivation (Node's, or the Tauri shell's) the
  // default is 600k. Without one, 310k keeps a cold unlock near a second on
  // fast machines and a few seconds on slow ones. Stored per wallet, so a
  // wallet can be raised later.
  var NATIVE_ITERATIONS = 600000;
  var PURE_JS_ITERATIONS = 310000;
  var PBKDF2_ITERATIONS = (nodeCrypto || hostInvoke) ? NATIVE_ITERATIONS : PURE_JS_ITERATIONS;
  var SALT_BYTES = 16;
  var IV_BYTES = 16;
  var KDF_BITS = 768; // 256-bit AES key || 256-bit MAC key || 256-bit verifier source
  // The KDF parameters are read back from storage, which the threat model treats
  // as attacker-writable. An unbounded iteration count would let a written blob
  // make the honest user's unlock block forever (a lockout, with no benefit to an
  // offline attacker), so read-path parameters are range-checked before use.
  var MIN_ITERATIONS = 50000;
  var MAX_ITERATIONS = 2000000;

  var PBKDF2 = 'pbkdf2-sha256';
  var ARGON2ID = 'argon2id';
  // The Argon2id cost a new key gets under the shell (memory in KiB, passes,
  // lanes), and the bounds on a stored one. They are the shell's own
  // (src-tauri/src/vault.rs), which refuses anything outside them.
  var ARGON2_MEMORY_KIB = 65536;
  var ARGON2_PASSES = 3;
  var ARGON2_LANES = 1;
  var ARGON2_MIN_MEMORY_KIB = 19456;
  var ARGON2_MAX_MEMORY_KIB = 1048576;
  var ARGON2_MAX_PASSES = 16;
  var ARGON2_MAX_LANES = 4;

  function intIn(n, low, high) {
    return Number.isInteger(n) && n >= low && n <= high;
  }

  // The derivation a descriptor names and its cost: {kdf, iter} or
  // {kdf, m, t, p}, or null when it names none this code accepts (an unknown
  // name, a cost out of bounds, or the other derivation's fields present). A
  // descriptor with no kdf field is PBKDF2.
  function costOf(d) {
    if (!d) return null;
    var name = (d.kdf === undefined) ? PBKDF2 : d.kdf;
    if (name === PBKDF2) {
      return (d.m === undefined && d.t === undefined && d.p === undefined && intIn(d.iter, MIN_ITERATIONS, MAX_ITERATIONS))
        ? { kdf: PBKDF2, iter: d.iter } : null;
    }
    if (name === ARGON2ID) {
      return (d.iter === undefined && intIn(d.m, ARGON2_MIN_MEMORY_KIB, ARGON2_MAX_MEMORY_KIB) &&
              intIn(d.t, 1, ARGON2_MAX_PASSES) && intIn(d.p, 1, ARGON2_MAX_LANES))
        ? { kdf: ARGON2ID, m: d.m, t: d.t, p: d.p } : null;
    }
    return null;
  }

  function sameCost(a, b) {
    return a.kdf === b.kdf && a.iter === b.iter && a.m === b.m && a.t === b.t && a.p === b.p;
  }

  // The cost a new key gets: Argon2id where the shell derives, PBKDF2 elsewhere.
  function defaultCost() {
    return hostInvoke ? { kdf: ARGON2ID, m: ARGON2_MEMORY_KIB, t: ARGON2_PASSES, p: ARGON2_LANES }
                      : { kdf: PBKDF2, iter: PBKDF2_ITERATIONS };
  }

  // Whether a key at this cost is weaker than a new one would be.
  function weaker(cost) {
    var d = defaultCost();
    if (d.kdf === ARGON2ID)
      return cost.kdf === PBKDF2 || cost.m < d.m || cost.t < d.t;
    return cost.kdf === PBKDF2 && cost.iter < d.iter;
  }

  // A stored KDF descriptor is only usable if its parameters are well-formed and
  // within sane bounds. Rejecting here turns a hostile or corrupt blob into a
  // clean "wrong password" rather than an unbounded synchronous stall.
  function validParams(descriptor) {
    return !!descriptor &&
      descriptor.v === 2 &&
      costOf(descriptor) !== null &&
      typeof descriptor.salt === 'string' &&
      /^[0-9a-fA-F]{32}$/.test(descriptor.salt) &&
      typeof descriptor.verifier === 'string';
  }

  function randomHex(bytes) {
    return CryptoJS.lib.WordArray.random(bytes).toString(CryptoJS.enc.Hex);
  }

  // Derivations the shell has already made for the password code that is about
  // to run: {password, salt, cost, hex, fresh}. fresh marks a salt chosen here
  // for a key that does not exist yet; makeCrypto takes it once.
  var prepared = [];

  function findPrepared(password, saltHex, cost) {
    for (var i = 0; i < prepared.length; i++) {
      var p = prepared[i];
      if (p.password === password && p.salt === saltHex && sameCost(p.cost, cost)) return p;
    }
    return null;
  }

  // Ask the shell for one derivation and keep the answer. Resolves either way:
  // a failed or malformed answer keeps nothing. deriveKeys then derives PBKDF2
  // in JS, and has no Argon2id key to give.
  function hostDerive(password, saltHex, cost, fresh) {
    return new Promise(function (resolve) {
      var done = function (dk) {
        if (typeof dk === 'string' && /^[0-9a-f]{192}$/.test(dk)) {
          prepared.push({ password: password, salt: saltHex, cost: cost, hex: dk, fresh: fresh });
        }
        resolve();
      };
      try {
        (cost.kdf === ARGON2ID
          ? hostInvoke('derive_wallet_key_argon2id', { password: password, saltHex: saltHex, memoryKib: cost.m, passes: cost.t, lanes: cost.p })
          : hostInvoke('derive_wallet_key', { password: password, saltHex: saltHex, iterations: cost.iter }))
          .then(done, function () { resolve(); });
      } catch (e) {
        resolve();
      }
    });
  }

  // Under the Tauri shell, derive ahead of the synchronous password code: for
  // an existing descriptor, so verifyPassword(password, descriptor) is
  // immediate, and for a new salt at the default cost when a new key is coming
  // (wantFresh, or the descriptor is due an upgrade), so makeCrypto(password)
  // is. Returns a promise that always resolves. Elsewhere it resolves at once,
  // having done nothing. Call forget() when the password code has run.
  function prepare(password, descriptor, wantFresh) {
    var jobs = [];
    if (hostInvoke && typeof password === 'string' && hasUtf8Form(password)) {
      var existing = validParams(descriptor) ? costOf(descriptor) : null;
      if (existing) {
        jobs.push(hostDerive(password, descriptor.salt.toLowerCase(), existing, false));
      }
      if (wantFresh || (existing && weaker(existing))) {
        jobs.push(hostDerive(password, randomHex(SALT_BYTES), defaultCost(), true));
      }
    }
    return Promise.all(jobs).then(function () {});
  }

  function forget() {
    prepared = [];
  }

  // Derive the AES key, the MAC key, and the verifier from a password and stored
  // KDF params. Returns a keyset {enc, mac} plus the hex verifier, or null for
  // an Argon2id key the shell has not derived (prepare): the page cannot. The
  // password leaves the page only for the shell's derivation.
  function deriveKeysAt(password, saltHex, cost) {
    var iterations = cost.iter;
    var dk, ready = findPrepared(password, String(saltHex).toLowerCase(), cost);
    if (ready) {
      dk = CryptoJS.enc.Hex.parse(ready.hex);
    } else if (cost.kdf === ARGON2ID) {
      return null;
    } else if (nodeCrypto && typeof password === 'string' && hasUtf8Form(password)) {
      // crypto-js reads a string password as UTF-8, so the same bytes go in.
      var buf = nodeCrypto.pbkdf2Sync(NodeBuffer.from(password, 'utf8'), NodeBuffer.from(saltHex, 'hex'),
                                      iterations, KDF_BITS / 8, 'sha256');
      dk = CryptoJS.enc.Hex.parse(buf.toString('hex'));
    } else {
      dk = CryptoJS.PBKDF2(password, CryptoJS.enc.Hex.parse(saltHex), {
        keySize: KDF_BITS / 32,
        iterations: iterations,
        hasher: CryptoJS.algo.SHA256
      });
    }
    var words = dk.words;
    var encKey = CryptoJS.lib.WordArray.create(words.slice(0, 8));       // bits[0:256]
    var macKey = CryptoJS.lib.WordArray.create(words.slice(8, 16));      // bits[256:512]
    var verifierSrc = CryptoJS.lib.WordArray.create(words.slice(16, 24)); // bits[512:768]
    var verifier = CryptoJS.SHA256(verifierSrc).toString(CryptoJS.enc.Hex);
    return { enc: encKey, mac: macKey, verifier: verifier };
  }

  // The PBKDF2 keys for a round count.
  function deriveKeys(password, saltHex, iterations) {
    return deriveKeysAt(password, saltHex, { kdf: PBKDF2, iter: iterations });
  }

  // Build a fresh KDF descriptor for a new password, at the default cost or,
  // when a round count is given, PBKDF2 at that count. Returns the descriptor
  // to store (walletCrypto) and the live keyset {enc, mac} to use this session.
  // Throws when the default is Argon2id and the shell has not derived the key
  // (prepare with wantFresh).
  function makeCrypto(password, iterations) {
    var cost = iterations ? { kdf: PBKDF2, iter: iterations } : defaultCost();
    var saltHex = null;
    for (var i = 0; i < prepared.length && !saltHex; i++) {
      var p = prepared[i];
      if (p.fresh && p.password === password && sameCost(p.cost, cost)) {
        p.fresh = false;
        saltHex = p.salt;
      }
    }
    if (!saltHex) saltHex = randomHex(SALT_BYTES);
    var d = deriveKeysAt(password, saltHex, cost);
    if (!d) throw new Error('the key could not be derived');
    var descriptor = (cost.kdf === ARGON2ID)
      ? { v: 2, kdf: ARGON2ID, m: cost.m, t: cost.t, p: cost.p, salt: saltHex, verifier: d.verifier }
      : { v: 2, kdf: PBKDF2, iter: cost.iter, salt: saltHex, verifier: d.verifier };
    return { descriptor: descriptor, keyset: { enc: d.enc, mac: d.mac } };
  }

  // Constant-time-ish comparison of two equal-length hex strings.
  function hexEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  // Check a password against a stored walletCrypto descriptor. On success returns
  // the live keyset {enc, mac}; on failure returns null. No throw, no oracle.
  // An Argon2id key the shell has not derived also gives null: see derivable.
  function verifyPassword(password, descriptor) {
    if (!validParams(descriptor)) return null;
    var d = deriveKeysAt(password, descriptor.salt, costOf(descriptor));
    return (d && hexEqual(d.verifier, descriptor.verifier)) ? { enc: d.enc, mac: d.mac } : null;
  }

  // Whether verifyPassword can judge this password against this descriptor:
  // always for PBKDF2, and for Argon2id only once the shell has derived the
  // key (prepare). False tells "cannot check here" apart from "wrong password".
  function derivable(password, descriptor) {
    if (!validParams(descriptor)) return false;
    var cost = costOf(descriptor);
    return cost.kdf !== ARGON2ID || !!findPrepared(password, descriptor.salt.toLowerCase(), cost);
  }

  // Whether a stored descriptor should be re-keyed at the current default: it is
  // valid and weaker than a new key would be. Never true where the derivation is
  // pure JS, so a slow build never raises its own unlock time.
  function needsUpgrade(descriptor) {
    return !!(nodeCrypto || hostInvoke) && validParams(descriptor) && weaker(costOf(descriptor));
  }

  // HMAC-SHA256 over the IV and ciphertext, hex. This authenticates exactly the
  // bytes stored, so any tampering or a wrong key is caught before decryption.
  function macTag(macKey, ivHex, ctB64) {
    return CryptoJS.HmacSHA256(ivHex + '|' + ctB64, macKey).toString(CryptoJS.enc.Hex);
  }

  // Encrypt a UTF-8 string under a keyset. Returns a self-describing,
  // authenticated blob (encrypt-then-MAC).
  function encrypt(plaintext, keyset) {
    var iv = CryptoJS.lib.WordArray.random(IV_BYTES);
    var enc = CryptoJS.AES.encrypt(plaintext, keyset.enc, {
      iv: iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7
    });
    var ivHex = iv.toString(CryptoJS.enc.Hex);
    var ctB64 = enc.ciphertext.toString(CryptoJS.enc.Base64);
    return JSON.stringify({ v: 2, iv: ivHex, ct: ctB64, mac: macTag(keyset.mac, ivHex, ctB64) });
  }

  // Decrypt a v2 blob. Verifies the MAC in constant time first and returns null
  // on any mismatch (wrong key or tampering) or malformed input, before touching
  // the ciphertext; otherwise returns the UTF-8 plaintext.
  function decrypt(blob, keyset) {
    try {
      var o = (typeof blob === 'string') ? JSON.parse(blob) : blob;
      if (!o || o.v !== 2 || !o.iv || !o.ct || !o.mac) return null;
      if (!hexEqual(o.mac, macTag(keyset.mac, o.iv, o.ct))) return null;
      var params = CryptoJS.lib.CipherParams.create({
        ciphertext: CryptoJS.enc.Base64.parse(o.ct)
      });
      var pt = CryptoJS.AES.decrypt(params, keyset.enc, {
        iv: CryptoJS.enc.Hex.parse(o.iv), mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7
      });
      var s = pt.toString(CryptoJS.enc.Utf8);
      return s.length ? s : null;
    } catch (e) {
      return null;
    }
  }

  function isV2Blob(blob) {
    if (typeof blob !== 'string') return false;
    if (blob.charAt(0) !== '{') return false;
    try { var o = JSON.parse(blob); return o && o.v === 2 && !!o.iv && !!o.ct && !!o.mac; } catch (e) { return false; }
  }

  // --- v1 (legacy) read path, used only during migration -------------------

  // Decrypt a legacy CryptoJS.AES.encrypt(data, passphrase) string.
  function decryptV1(cipher, password) {
    try {
      var pt = CryptoJS.AES.decrypt(cipher, String(password)).toString(CryptoJS.enc.Utf8);
      return pt.length ? pt : null;
    } catch (e) {
      return null;
    }
  }

  // A convenience wallet (walletEncrypted=0) stored its auto-generated password
  // in cleartext, so migration can read it directly with no user prompt.
  function legacyConveniencePassword(storedWalletPassword) {
    return storedWalletPassword;
  }

  // A user-encrypted wallet (walletEncrypted=1) stored AES(password, password)
  // and nothing that recovers the password on its own -- the user must type it.
  // This mirrors the original isValidWalletPassword: decrypt the stored blob
  // with the candidate and check that it round-trips to the candidate.
  function legacyVerify(candidate, storedWalletPassword) {
    return decryptV1(storedWalletPassword, candidate) === candidate;
  }

  return {
    PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
    HOST_DERIVATION: !!hostInvoke,
    prepare: prepare,
    forget: forget,
    deriveKeys: deriveKeys,
    makeCrypto: makeCrypto,
    verifyPassword: verifyPassword,
    derivable: derivable,
    needsUpgrade: needsUpgrade,
    encrypt: encrypt,
    decrypt: decrypt,
    isV2Blob: isV2Blob,
    validParams: validParams,
    decryptV1: decryptV1,
    legacyConveniencePassword: legacyConveniencePassword,
    legacyVerify: legacyVerify,
    hexEqual: hexEqual
  };
});
