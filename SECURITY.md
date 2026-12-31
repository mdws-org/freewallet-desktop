# Security policy

## Reporting a vulnerability

Report a vulnerability privately through GitHub private vulnerability reporting: open the [Security tab](https://github.com/mdws-org/freewallet-desktop/security) of this repository and choose "Report a vulnerability", or go straight to the [new advisory form](https://github.com/mdws-org/freewallet-desktop/security/advisories/new). Do not open a public issue for a vulnerability.

This repository is a fork of [jdogresorg/freewallet-desktop](https://github.com/jdogresorg/freewallet-desktop) maintained by one person. There is no response-time commitment. A problem that also affects upstream FreeWallet should be reported to upstream as well, because this fork cannot fix upstream's builds.

## Scope

In scope is what this fork releases: the macOS Apple Silicon (arm64) application published on the [releases page](https://github.com/mdws-org/freewallet-desktop/releases), built from the `master` branch by `.github/workflows/macos-arm64.yml`. That application is an NW.js app (runtime 0.119.2) and is made of:

- `index.html`, `uri-schemes.html`, `css/`, `html/`, `images/`, `js/`, `misc/` and `hardware/`, the directories `build.js` copies into the bundle;
- the runtime npm dependencies in `package.json`, installed into the bundle with `npm install --omit=dev`;
- the prebuilt JavaScript bundles committed under `js/` and `hardware/trezor/`, including the libraries that derive keys and sign transactions (listed under Known risks below).

Out of scope:

- The `v3` branch and its `src-tauri/` Rust code. No release has been published from it. It comes into scope with its first release.
- The Intel (x64) bundle that `node build.js --all` produces, which this repository does not test or publish.
- `vendor-src/`, `tools/`, `test/` and `tests/`. They are used to build and test the app and are not copied into it.
- The dmg attached to each CI run. It is build output, not a release. A vulnerability found in one is still worth reporting if it is also in a release.
- Builds published by upstream, and the third-party servers the wallet talks to (Counterparty API, block explorers, price sources). Hardware wallet firmware belongs to its vendor.

## Checks that run

- `.github/workflows/macos-arm64.yml`, on every push and pull request: the unit tests (`npm test`), the app build, and a check of the built bundle: CPU architecture, bundle identifier, the bundled crypto-js major version (4.x), absence of build tooling (nw-builder), `codesign --verify`, and that no Mach-O file in the bundle loads a library from `/opt/homebrew`, `/usr/local` or `/Users`.
- `.github/workflows/scorecard.yml`: OpenSSF Scorecard, weekly and on every push to `master`, with results published to the Scorecard API and uploaded to code scanning.
- CodeQL code scanning, configured as a repository setting.
- Dependabot alerts, and the version updates configured in `.github/dependabot.yml` (npm at the root and in `vendor-src/`, GitHub Actions, and Cargo on the `v3` branch).
- GitHub secret scanning with push protection.

`node build.cjs --verify` in `vendor-src/` rebuilds `js/bitcoinjs6.min.js` from the pinned lockfile and fails unless the result is byte-identical to the committed file. It is run by hand when that bundle changes, and CI does not run it.

## Known risks

These are known and accepted for the releases this fork publishes. Each lists what uses the affected code.

### elliptic in the prebuilt signing bundles

The wallet derives keys and signs with three prebuilt bundles inherited from upstream, each of which embeds an old copy of [elliptic](https://github.com/indutny/elliptic):

| Bundle | Library | elliptic copy | Used by |
|---|---|---|---|
| `js/bitcore-lib.min.js` | bitcore-lib 0.13.19 | 3.0.3 (and 6.3.1 inside its Node `crypto` shims) | HD key derivation from the passphrase, address derivation, message signing (`signMessage`, `CWPrivateKey.prototype.signMessage`) |
| `js/bitcoinjs-lib.min.js` | bitcoinjs-lib with the tiny-secp256k1 JavaScript backend | 6.5.1 | nothing that signs: it parses and builds transactions and addresses |
| `hardware/trezor/app.js` | Trezor Connect host bundle | 6.5.2 | hardware wallet import and signing windows; the device holds the key and signs |

Transaction signing does not use elliptic. Taproot (P2TR) goes through `js/bitcoinjs6.min.js`, built from `vendor-src/` with bitcoinjs-lib 6.1.8 and `@bitcoinerlab/secp256k1` 1.2.0, which uses `@noble/curves`; the browserify module list for that bundle contains no elliptic. Legacy (p2pkh and bare multisig), segwit (p2wpkh) and P2SH-data transactions are still parsed, hashed and serialized by the two older bundles, and `js/util.signer.js` hands the ECDSA step to the same `bitcoinjs6.ecc`. `tests/signing-ecdsa.test.cjs` checks that the signed transactions are byte for byte what the older bundles produced and that neither older bundle's signing function is called.

Every one of these elliptic copies is older than elliptic 6.6.1. The advisories that matter for signing are [GHSA-vjh7-7g9h-fjfh](https://github.com/advisories/GHSA-vjh7-7g9h-fjfh) (private key extraction when signing a malformed input, fixed in 6.6.1) and [GHSA-848j-6mx2-7j84](https://github.com/advisories/GHSA-848j-6mx2-7j84) (incorrect signatures when the RFC 6979 nonce has leading zeros, no fixed release). Both are in elliptic's own `ec.sign()`. The one signing path left on elliptic is message signing: bitcore-message picks a random nonce (`ECDSA.signRandomK`) and bitcore-lib's own ECDSA code computes the signature, with elliptic supplying curve arithmetic. Its output differs on every call, so it could not be held to the old bytes and was left as it is. Key and address derivation also use elliptic's curve arithmetic. No call from these paths into elliptic's `ec.sign()` was found. That reading was done on minified code and is not a proof.

Dependabot does not see these copies, because no manifest lists them. Updating them means rebuilding the upstream bundles from source, which this fork has not done.

### elliptic 6.6.1 in `vendor-src/`

`vendor-src/package-lock.json` holds elliptic 6.6.1 ([GHSA-848j-6mx2-7j84](https://github.com/advisories/GHSA-848j-6mx2-7j84), no fixed release). It is a development dependency, pulled in by browserify through its Node `crypto` shims (`crypto-browserify`, `browserify-sign`, `create-ecdh`). It runs only while `build.cjs` builds the bundle, it is not included in `js/bitcoinjs6.min.js`, and `vendor-src/` is not copied into the app. Removing it would mean replacing browserify, which would change the committed bundle.

### terser 5.37.0 in `vendor-src/`

[GHSA-6jpm-p5cq-9q44](https://github.com/advisories/GHSA-6jpm-p5cq-9q44) (terser copies the `sourcesContent` of an input source map into its output) is fixed in terser 5.51.3. `build.cjs` passes terser no input source map, so the affected path is not reached. Updating terser changes the minified code of `js/bitcoinjs6.min.js`, the Taproot signing bundle, so the update is left to a change that rebuilds and reviews that bundle.

### Bootstrap 3.4.1

The interface uses Bootstrap 3.4.1, the last 3.x release. These advisories have no fixed 3.x release:

- [GHSA-q58r-hwc8-rm9j](https://github.com/advisories/GHSA-q58r-hwc8-rm9j), cross-site scripting through the tooltip and popover components;
- [GHSA-vxmc-5x29-h64v](https://github.com/advisories/GHSA-vxmc-5x29-h64v), cross-site scripting through the button plugin's `data-loading-text` attribute.

The app uses the affected components as follows:

- Tooltips: every tooltip is initialised with `html: false` (in each page under `html/` and in `js/freewallet-desktop.js`). Bootstrap 3.4.1 applies options passed in code over `data-*` attributes, so a `data-html` attribute cannot turn HTML on. Some titles are set at run time (the field templates under `html/fields/`, the lock button). With `html: false` every title is inserted as text.
- Popover: not used.
- Button plugin and `data-loading-text`: not used.
- Collapse: only the navigation bar toggle in `index.html`, whose `data-target` is a fixed selector.

Moving to Bootstrap 4 or 5 is not a drop-in change: the markup under `html/` and the Bootstrap 3 plugins the app loads (bootstrap-select, bootstrap-dialog, bootstrap-validator, bootstrap-3-typeahead, eonasdan-bootstrap-datetimepicker) would have to change with it.

### BlockTrail API keys in upstream history

A BlockTrail API key is in upstream history, in `hardware/trezor/app.js` and `hardware/trezor/index.js` at upstream commit `4d1fee9` (2018-03-29). It is not present at the current `master`. It belongs to the upstream author's account on a service that no longer operates, so this fork cannot rotate it, and the history is not rewritten.
