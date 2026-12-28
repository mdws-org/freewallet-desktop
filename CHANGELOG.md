# Changelog

Releases of this fork. Upstream is jdogresorg/freewallet-desktop; its releases are merged in as noted below.

## 3.0.0 - unreleased

3.0 is a new application named Frogwallet. The wallet's pages run inside a Rust shell (Tauri) in place of NW.js, and the wallet's secrets live in the shell. The 2.x line keeps the FreeWallet name. Frogwallet stores its data separately from FreeWallet: to move a wallet, restore it from its passphrase or from a 2.x backup file.

- The passphrase and the private keys are held by the Rust shell and are never given to the page. The page asks the shell for addresses, signatures and encrypted records.
- The shell signs whole transactions, never a bare digest. Before it signs, it reads the transaction: every input must spend an output of the signing address, the Counterparty data must be a message type it knows, and every output must be a payment, data, or change to the source address. A fee over 0.01 BTC or over 1,000 satoshis per virtual byte is refused.
- A dialog drawn by the shell shows what will be signed (the source, the Counterparty message, each bitcoin payment, the fee and the change) and nothing is signed until it is answered. A send shows its asset, quantity, recipient and memo as read from the transaction. Other message types are shown by name. The dialog has three buttons, "Don't sign", "Sign" and "Cancel": the Return key presses "Don't sign", and only a press of "Sign" signs.
- Sign Message shows the address and the text in the same kind of dialog before signing.
- Auto-BTCpay has two limits, set when it is enabled: the most for one payment (0.01 BTC by default) and the most in 24 hours (0.05 BTC by default), each counting the payment and its fee. A locked wallet signs only a BTCpay inside those limits. An order match over the limits waits to be paid by hand.
- Showing a private key or the passphrase asks for the wallet password every time.
- The wallet key and the backup key are derived with Argon2id (64 MiB, 3 passes). A wallet stored under PBKDF2 is re-saved under Argon2id at its next unlock. A backup written by 3.0 cannot be opened by 2.x; a 2.x backup opens in 3.0.
- The address list marks an address whose public key is visible (a Taproot address, an address that has sent, an address that signed a message here), and the add-address and Sign Message dialogs say when an action will show a key.
- The donation code is removed: the setting, the list of causes, the Donate button and the bounty panel.
- The shell connects only over HTTPS and only to a fixed list of hosts.
- The transaction is signed exactly as the Counterparty API composed it. 2.x rebuilt some transactions before signing (version 1, final sequence numbers).
- Not signed under the shell: the P2SH data encoding, a Taproot envelope funded from a legacy address, and a Counterparty message type the wallet does not know.
- Platforms: macOS on Apple Silicon. A Linux `.deb` is built by CI as a beta. There is no Windows build.

## 2.2.2 - unreleased

- The Bitcoin balance lookup no longer falls back to the CoinDaddy indexd server, which was reached over plain HTTP and so sent the address unencrypted. The three HTTPS sources (BlockCypher, Blockstream, chain.so) remain, tried in that order.
- A website or link in asset information written without a scheme now opens as `https://`. An explicit `http://` link is unchanged.

## 2.2.1 - 2026-12-22

- Unlocking the wallet no longer freezes the window for a second or more. The password check now uses the runtime's native PBKDF2 and gives the same result as before, so every existing wallet and backup file opens unchanged.
- New wallets, password changes and backup files use 600,000 PBKDF2 rounds, up from 310,000. An existing wallet is re-saved at 600,000 the next time its password unlocks it; the new record is checked before it replaces the old one. Version 2.2.0 can still open a wallet written at 600,000 rounds, more slowly.

## 2.2.0 - 2026-12-21

- Reducing an asset description to text no longer fetches images named in it. The description was parsed into a detached element, which still loads an `<img>`.
- A `https://youtube.com/embed/` video (without `www`) plays; the frame policy listed only `www.youtube.com`, so it was blocked.
- The Automatic Donation System is off by default, and the agreement dialog at first start is gone. A wallet donates only after a setting other than Disabled is chosen in Settings, Preferences. An install that was on the old default (Enabled, never changed) stops donating; a percentage setting chosen earlier is kept.
- Merged upstream FreeWallet 2.1.0 (jdogresorg/freewallet-desktop `662b09c`): Taproot addresses and sends, bitcoinjs-lib 6.1.8, text-only tooltips, hardware wallet, DEX, MPMA and dispenser fixes, SoChain v3 balance lookups. Upstream's own entry is under Upstream releases below.

## 2.1.3 - 2026-11-06

- Settings, on the Wallet tab, can export the wallet to an encrypted backup file and import one. The file holds the wallet record, still encrypted under the wallet password, plus address labels and wallet settings, encrypted again under a backup password chosen at export (PBKDF2-SHA256, 310,000 iterations, a new salt for each export, AES-CBC with HMAC-SHA256). The backup password follows the wallet password rules: at least 12 characters, including a number. Restoring needs the backup password to open the file and the wallet password to unlock the wallet. The passphrase is never written to the file in readable form, and restoring from the passphrase still works without either password.
- The welcome screen can import a backup file in place of creating a wallet or entering a passphrase.
- An import checks the password and the file's integrity before reading anything from it, accepts only the wallet entries a backup is made of, and does not replace a wallet already on the device until the replacement is confirmed. Cached balances, history and pending Auto-BTCpay orders of the replaced wallet are removed.
- NW.js runtime 0.119.2 (Chromium 156, Node 26.12.1), up from 0.92.0 (Chromium 129, Node 22.7).

## 2.1.2

The first release signed with a Developer ID and notarized by Apple. Gatekeeper opens it without the Open Anyway steps. Apple Silicon only.

- The application is signed with the hardened runtime. NW.js needs two entitlements under it, `com.apple.security.cs.allow-jit` and `com.apple.security.cs.allow-unsigned-executable-memory`, which are applied to the main executable and to each helper application.
- After a page reload, bitcore loads again instead of failing with "More than one instance of bitcore-lib found", which left key derivation broken until the application was restarted.
- Asset artwork, audio and video fall back to the first listed entry when the preferred formats are missing. Before, the fallback produced nothing.

## 2.1.1

Same code as 2.1.0 plus the in-app update check for this fork. Apple Silicon only; the bundle has an ad-hoc signature, so follow the Open Anyway steps in the README to open it.

- The update check reads this fork's latest GitHub release instead of upstream's version file, and Download Now opens that release's page. A user-initiated check that cannot reach the release list now says so.
- A 2.1.0 install still checks upstream, so it does not learn about this release from inside the application. Download it from the releases page.

## 2.1.0

First release of the fork. Apple Silicon only. The bundle has an ad-hoc signature, so follow the Open Anyway steps in the README to open it.

### Wallet encryption

- The wallet is encrypted at rest with a PBKDF2-derived key (SHA-256, 310,000 iterations, per-wallet salt) and a stored verifier. The password itself is no longer stored in any form. The previous format derived its key with one round of MD5 and kept the password beside the ciphertext, which allowed an offline guess-check with no work factor.
- A wallet password is required. A new or changed password must have at least 12 characters, including a number.
- An existing wallet is re-encrypted the first time it is unlocked after installing this build. A wallet that already had a password keeps it, even a shorter one. A wallet that had none must choose one. The previous copy is retained until that unlock succeeds, and if the re-encrypted copy is damaged before then, the wallet is rebuilt from the retained copy.
- The password can be changed under Settings, on the Wallet tab. The change asks for the current password.
- The application never opens a wallet without the password, and a damaged wallet record can no longer lead to the create-wallet screen.

### Auto-BTCpay

- Auto-BTCpay keeps a copy of the wallet seed and imported keys in the application's session memory for as long as it is enabled, including when the wallet is locked, until Auto-BTCpay is disabled, the wallet is logged out, or the application is closed. The order form states this where auto-pay is chosen, and so does the dialog that asks for the password at launch.
- Disabling Auto-BTCpay from that dialog now disables it for every order and discards the copy. Before, the button only closed the dialog.
- A manually paid order no longer leaves a copy of the seed in session memory.
- During an automatic payment for a locked wallet, every other action now sees a locked wallet. Before, the interface treated the wallet as unlocked for the length of the network call.
- The password and payment prompts related to BTCpay wait until any open password dialog has been answered instead of opening on top of it.

### Interface security

- Data rendered in the interface is escaped. The fixes cover the high-severity CodeQL findings for cross-site scripting, sanitization, URL scheme checks and regular-expression denial of service.
- Media embedded from token descriptions is limited to an allowlist of hosts and loaded in a sandboxed frame.
- The application page declares a Content-Security-Policy that pins a hash for every inline script and allows no other inline or evaluated script.

### Build

- Native Apple Silicon build on NW.js 0.92.0. The Intel bundle can be built with `node build.js --all` but is not tested or published.
- The application contains its runtime dependencies only. Build tooling is no longer bundled.
- Continuous integration builds the bundle on every push, verifies its identity, contents and signature, runs the wallet tests, and attaches a disk image to the run. A `v*` tag publishes that image as a release.

## Upstream releases

The entries below are the upstream changelog, kept as upstream wrote it.

Version 2.1.0 - November 30th, 2026
- Updated the Taproot library to bitcoinjs-lib 6.1.8 and made tooltips text-only to close Bootstrap XSS paths.
- Fixed fee estimation opening the hardware wallet signer early (#203).
- Stopped MPMA sends from hardware wallet addresses before a transaction is created (#124).
- Preloaded balances for every wallet address (#39).
- Updated the runtime to NW.js v0.121.0.
- Updated jQuery, Bootstrap, CryptoJS, Highcharts, jQuery UI, Moment, async, bootstrap-select, and tiny-secp256k1.
- Added Taproot addresses, sending to and from Taproot, and the Counterparty Taproot data encoding.
- Fixed DEX divisibility, duplicate BTCpay and pair errors (#87, #89, #104, #194, #231).
- Fixed MPMA divisibility, fee estimates for long descriptions, and lost descriptions on lock (#49, #190, #197, #242, #257).
- Fixed dispenser close, dispenser prices, stale block data, Verify decoding and URI dialogs (#222, #224, #263, #268, #273, #275).
- Fixed Tor fallbacks, broadcast error messages and the Exchange table paging (#40, #45, #270).
- Moved balance lookups to SoChain v3 and testnet lookups to testnet4 (#274).
- macOS build is a notarized universal app for Apple Silicon and Intel.
- Windows builds are unsigned with published SHA-256 checksums and also install on Windows on ARM.
- Dropped the linux32 build because NW.js no longer ships it.

Version 2.0.4 - August 1st, 2025
- migrated `get_running_info` to v2 API
- migrated `getrawtransaction` and `get_unspent_utxos` to v2 API
- fixed issue with `off by one satoshi` problem in dispensers
- fixed issue with dispenser form not working with quantities over 999

Version 2.0.3 - Febuary 3rd, 2025
- Revert to using nwjs.io v0.92.0 for builds (fixes right-click issues)

Version 2.0.2 - January 31st, 2025
- updates to allow signing of txs generated by counterparty-core 10.9+ (https://github.com/jdogresorg/freewallet-desktop/commit/95c92feb00a129fee1bbcd6493c784398a7ba9ab)
- updates to prevent calls to cp 2.0 API unless have values for required fields (https://github.com/jdogresorg/freewallet-desktop/commit/0d074fa910b8f9f479426f9153962e335fa0a4b6)

Version 2.0.1 - October 31st, 2024
- Fix ‘auto-convert BTC send to dispense` functionality
- Add back support for “fair mints”
- Clarify that API errors are coming from the CP API

Version 2.0.0 - October 31st, 2024
- Add `tag` as required field to /compose/destroy
- Updates to detect BTC payment to dispenser
- Updated MPMA sends support new memo format (https://github.com/CounterpartyXCP/counterparty-core/issues/2568)
- Re-enable form submit button after fee estimation failures
- Updates to support creating CP 2.0 `dispense` transactions
- update buy from dispenser form to use `dispense` instead of `send`
- Updated default servers for counterparty 2.0 APIs and Explorer
