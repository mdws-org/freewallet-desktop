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
// Signatures are made in the shell: the page builds a transaction and sends
// it with the transactions its inputs spend (signTransaction), or sends the
// text of a message (signMessage), and gets the signed result back. publicKey gives the key the page
// needs to build with.
//
// The page shows the passphrase and a private key when the user asks to view
// one. It asks for the wallet password each time and sends it with the request
// (revealSeed, revealKey); the shell answers only for the right password. A
// private key to import is sent as typed (importKey): the shell reads it and
// says which address it belongs to.
(function (root) {
    'use strict';

    var internals = root.__TAURI_INTERNALS__,
        active = !!internals && typeof internals.invoke === 'function',
        session = { unlocked: false, autopay: false, account: null, imported: [] },
        tail = Promise.resolve(),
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
        // Add a private key as the user typed it (wallet import format, with
        // 'p2wpkh:' in front for its segwit address). Resolves to { address,
        // record }: the address the shell filed it under on that network, and
        // the record to store. Rejects with 'malformed' for text that is not
        // a key.
        importKey: function (key, testnet) {
            return call('vault_import_key', { key: String(key), testnet: !!testnet }).then(function (r) {
                if (session.imported.indexOf(r.address) === -1) session.imported.push(r.address);
                return r;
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

        // Auto-BTCpay. On: the shell keeps the keys after a lock and, while
        // locked, signs only a BTCpay inside the two limits (satoshis: the
        // most for one payment, the most in 24 hours). Takes the wallet
        // password as just typed; rejects with 'wrong-password', 'locked' or
        // 'limits'. Off needs nothing and drops keys kept for a locked wallet.
        setAutopay: function (on, password, perPayment, perDay) {
            var before = session.autopay;
            if (on) {
                return call('vault_set_autopay', { on: true, password: String(password), perPayment: perPayment, perDay: perDay }).then(function () {
                    session.autopay = true;
                });
            }
            session.autopay = false;
            return call('vault_set_autopay', { on: false }).then(nothing, function (e) {
                session.autopay = before;
                console.log('wallet host: Auto-BTCpay not changed:', e);
            });
        },

        // The limits and what the last 24 hours used of them ({per_payment,
        // per_day, spent_today}, satoshis), or null while Auto-BTCpay is off.
        autopayLimits: function () {
            return call('vault_autopay_limits');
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

        // Sign a transaction with the key of one address. request is
        // {testnet, index, address, unsigned, parents, envelope, page_says}:
        // the unsigned transaction and every transaction it spends from (hex),
        // for a Taproot envelope its {script, reveal}, and the page's words
        // for what it composed. The shell reads the transaction, shows what it
        // does in a box of its own and signs if the person agrees; locked with
        // Auto-BTCpay on it signs a BTCpay inside the limits and asks nobody.
        // Resolves to {transaction, reveal} (signed, hex). Rejects with
        // 'cancelled', 'locked', 'over-limit', 'unknown-address' or the reason
        // the transaction was refused.
        signTransaction: function (request) {
            return call('vault_sign_transaction', { request: request });
        },

        // A Bitcoin signed message (base64) for a text, once the shell has shown
        // the text in a box of its own and the person agreed ('cancelled' if not).
        signMessage: function (testnet, index, address, message) {
            return call('vault_sign_message', { testnet: !!testnet, index: index, address: address, message: String(message) });
        },

        // The private key of one address (wallet import format), to show it.
        // password is the wallet password as just typed. Rejects with
        // 'wrong-password', 'locked' or 'unknown-address'. Nothing here keeps
        // the answer.
        revealKey: function (password, testnet, index, address) {
            return call('vault_reveal_key', { password: String(password), testnet: !!testnet, index: index, address: address });
        },

        // The same for the seed (hex), for the passphrase dialog.
        revealSeed: function (password) {
            return call('vault_reveal_seed', { password: String(password) });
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
