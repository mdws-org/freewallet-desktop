// The page's side of the wallet held by the desktop shell.
//
// Under the shell the stored wallet record is opened outside the page: the page
// sends the password and the record, and gets back the account's public key
// (enough to show addresses) and, when one was written, a new record to store.
// The seed, the imported private keys and the record's keys stay in the shell.
// WalletHost sends those commands and mirrors, for the page's synchronous code,
// what the shell last reported: whether the wallet is unlocked, whether
// Auto-BTCpay is on, and the account's public key.
//
// Signatures are made in the shell: the page builds a transaction, sends the
// digests to sign for one address (sign) or the text of a message
// (signMessage), and gets signatures back. publicKey gives the key the page
// needs to build with.
//
// The page still shows the passphrase and private keys. For those it borrows
// one secret for the length of one function call (withKey, withSeed) and holds
// no copy afterwards.
(function (root) {
    'use strict';

    var internals = root.__TAURI_INTERNALS__,
        active = !!internals && typeof internals.invoke === 'function',
        session = { unlocked: false, autopay: false, account: null, imported: [] },
        tail = Promise.resolve(),
        loanedKeys = {},
        loanedSeed = null,
        locks = 0,
        busy = false;

    function nothing() {}

    // Commands run one at a time in the order they were made: the shell runs
    // each on its own thread, so a lock sent after an unlock could otherwise
    // land first.
    function call(cmd, args) {
        var run = function () { return internals.invoke(cmd, args || {}); },
            sent = tail.then(run);
        tail = sent.then(nothing, nothing);
        return sent;
    }

    // The answer to an unlock sets the session, unless a lock was made while
    // the unlock was under way: that lock reaches the shell next and the page
    // stays locked with it.
    function opening() {
        var before = locks;
        return function (r) {
            return before === locks ? opened(r) : r;
        };
    }

    function opened(r) {
        session.unlocked = true;
        session.autopay = !!r.autopay;
        session.account = r.account;
        session.imported = r.imported.slice();
        return r;
    }

    function forgetSession() {
        session.unlocked = false;
        session.account = null;
        session.imported = [];
        loanedKeys = {};
        loanedSeed = null;
    }

    var WalletHost = {
        active: active,
        session: session,

        // Open the stored record. Resolves to { account, imported, record,
        // autopay }; record is a re-keyed record to store, or null. Rejects
        // with 'wrong-password', 'malformed' or 'damaged'.
        open: function (password, record) {
            return call('vault_open', { password: password, record: record || '' }).then(opening());
        },

        // Make and open a wallet record for a seed. importedJson carries the
        // imported keys of a wallet brought over from the legacy format.
        create: function (password, seedHex, importedJson) {
            return call('vault_create', { password: password, seedHex: seedHex, importedJson: importedJson || null }).then(opening());
        },

        // Whether a password opens a record. Changes nothing.
        checkPassword: function (password, record) {
            return call('vault_check_password', { password: password, record: record || '' });
        },

        // Each of these resolves to the record to store.
        setPassword: function (currentPassword, newPassword, record) {
            return call('vault_set_password', { currentPassword: currentPassword, newPassword: newPassword, record: record || '' });
        },
        importKey: function (address, wif) {
            return call('vault_import_key', { address: address, wif: wif }).then(function (record) {
                if (session.imported.indexOf(address) === -1) session.imported.push(address);
                return record;
            });
        },
        removeKey: function (address) {
            return call('vault_remove_key', { address: address }).then(function (record) {
                session.imported = session.imported.filter(function (a) { return a !== address; });
                return record;
            });
        },

        lock: function () {
            locks++;
            forgetSession();
            return call('vault_lock');
        },

        // Keep keys available for Auto-BTCpay after a lock, or stop keeping them.
        setAutopay: function (on) {
            var before = session.autopay;
            session.autopay = !!on;
            return call('vault_set_autopay', { on: !!on }).then(nothing, function (e) {
                session.autopay = on ? false : before;
                console.log('wallet host: Auto-BTCpay not changed:', e);
            });
        },

        status: function () {
            return call('vault_status');
        },

        // Page start: nothing is unlocked, and the shell says whether
        // Auto-BTCpay was left on (it outlives a page reload, as it did when
        // the page kept it in session storage).
        init: function () {
            WalletHost.lock().then(nothing, nothing);
            return WalletHost.status().then(function (s) { session.autopay = !!s.autopay; }, nothing);
        },

        reset: function () {
            WalletHost.lock().then(nothing, nothing);
            return WalletHost.setAutopay(false);
        },

        // Whether the shell signs: unlocked, or locked with Auto-BTCpay on.
        canSign: function () {
            return session.unlocked || session.autopay;
        },

        // The public key (hex) of one address: the wallet's own by its index,
        // an imported one by the address itself.
        publicKey: function (testnet, index, address) {
            return call('vault_public_key', { testnet: !!testnet, index: index, address: address });
        },

        // Signatures (hex, 64 bytes each) by the key of one address for
        // 32-byte digests (hex), in order. kind: 'ecdsa', 'schnorr' (BIP340
        // with the key as it is) or 'taproot' (BIP340 with the key tweaked for
        // its Taproot output).
        sign: function (testnet, index, address, kind, digests) {
            return call('vault_sign', { testnet: !!testnet, index: index, address: address, kind: kind, digests: digests });
        },

        // A Bitcoin signed message (base64) for a text.
        signMessage: function (testnet, index, address, message) {
            return call('vault_sign_message', { testnet: !!testnet, index: index, address: address, message: String(message) });
        },

        // Run fn with the private key of one address on loan, to show it: key(address)
        // returns it while fn runs and false at any other time. fn runs even
        // when the shell gave no key, so the caller's own error path reports it.
        withKey: function (testnet, index, address, fn) {
            return call('vault_reveal_key', { testnet: !!testnet, index: index, address: address }).then(function (wif) {
                loanedKeys[address] = wif;
            }, function (e) {
                console.log('wallet host: no key:', e);
            }).then(function () {
                try {
                    fn();
                } finally {
                    delete loanedKeys[address];
                }
            });
        },
        key: function (address) {
            return Object.prototype.hasOwnProperty.call(loanedKeys, address) ? loanedKeys[address] : false;
        },

        // The same for the seed (hex), for the passphrase dialog.
        withSeed: function (fn) {
            return call('vault_reveal_seed').then(function (seed) {
                loanedSeed = seed;
            }, function (e) {
                console.log('wallet host: no seed:', e);
            }).then(function () {
                try {
                    fn();
                } finally {
                    loanedSeed = null;
                }
            });
        },
        seed: function () {
            return loanedSeed;
        },

        // Run work (a function returning a promise) unless an earlier one is
        // still under way, so a second press of a dialog's button does nothing.
        once: function (work) {
            if (busy) return;
            busy = true;
            var done = function () { busy = false; };
            try {
                work().then(done, done);
            } catch (e) {
                done();
                throw e;
            }
        },
        isBusy: function () {
            return busy;
        }
    };

    root.WalletHost = WalletHost;
})(self);
