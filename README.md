# FreeWallet Desktop

FreeWallet is a free wallet for Bitcoin and Counterparty.

## Fork of jdogresorg/freewallet-desktop

This repository continues [jdogresorg/freewallet-desktop](https://github.com/jdogresorg/freewallet-desktop), written by Jeremy Johnson. It is maintained in the [mdws-org](https://github.com/mdws-org) organization and is not affiliated with that project, which did not produce this build and cannot support it.

Forked from upstream commit `fdb7f2f` (2025-07-31).

Changes in this fork:

- A native Apple Silicon build, replacing a build script that targeted Intel only and could not run under current versions of Node.
- Build tooling is no longer copied into the packaged application.
- Continuous integration builds a macOS bundle on every push, then checks its bundle identifier, confirms it excludes build tooling, and confirms that no part of it loads a library from outside the bundle other than the system frameworks.
- Security fixes to the encryption that protects the wallet on disk, and to the escaping of data rendered in the interface. An existing wallet is re-encrypted the first time you unlock it after installing this build, and the previous copy is retained until that unlock succeeds. If the re-encrypted copy is damaged before that first unlock, the wallet is rebuilt from the retained copy.
- A wallet password is required. A new or changed password must have at least 12 characters, including a number. A wallet that already had a password keeps it through the re-encryption, even a shorter one: unlocking checks the password against the stored wallet and applies no other rule. The password can be changed under Settings, on the Wallet tab, and the change asks for the current password.
- Auto-BTCpay keeps a copy of the wallet seed and imported keys in the application's session memory while it is enabled, including while the wallet is locked, until Auto-BTCpay is disabled, the wallet is logged out, or the application is closed. The order form states this where auto-pay is chosen.

Code in this repository is written with AI assistance and reviewed by one maintainer. It has had no independent security audit. The dmg attached to each CI run is build output, not a reviewed release.

This software is provided as is, with no warranty and no support commitment. Back up your passphrase before you install it.

## Install

Releases are on the [releases page](https://github.com/mdws-org/freewallet-desktop/releases); each carries the dmg, its sha256, and the build's verification log. CI also attaches a dmg to each run on the [Actions tab](https://github.com/mdws-org/freewallet-desktop/actions). What changed in each release is in [CHANGELOG.md](CHANGELOG.md).

From 2.1.2, the release dmg is signed with a Developer ID (Benjamin Meadows, team CY9SLX2KFM) and notarized by Apple, so Gatekeeper opens it without a warning. Drag the app to your Applications folder before you open it. Do not open it from the mounted disk image: macOS runs a downloaded app from a temporary read-only location, and the wallet can fail to find its data directory.

Releases 2.1.0 and 2.1.1, and the dmgs attached to CI runs, carry only an ad-hoc signature, and Gatekeeper refuses to open them. Install 2.1.2 or later instead.

## Build it yourself

Install the dependencies and build the application:

```shell
npm install
node build.js
```

`node build.js` produces an Apple Silicon bundle in `builds/osx-arm64`. `node build.js --all` also produces an Intel bundle, which this repository does not test or publish.

## Frogwallet 3.0 (in development)

The `v3` branch holds the next version, named Frogwallet: the same pages inside a Rust shell (Tauri v2, in `src-tauri`) that holds the wallet's secrets and reads a transaction before it signs it. It has not been released. To build it, install Rust and Node 22, then:

```shell
cd src-tauri
npm install --ignore-scripts
npm run build:app
```

On macOS this produces `src-tauri/target/release/bundle/macos/Frogwallet.app`. On Linux, install the WebKitGTK 4.1 development packages listed in `.github/workflows/shell.yml` and build a package with `node scripts/stage.mjs && node node_modules/@tauri-apps/cli/tauri.js build --bundles deb --config gen/csp.conf.json`. The Linux build is a beta. `cargo test --locked` in `src-tauri` runs the shell's tests and `npm test` at the top level runs the page's.

## Report a problem

Open an issue on [this repository](https://github.com/mdws-org/freewallet-desktop/issues). Do not report problems with this fork to the upstream project.

For a security vulnerability, report it privately through [GitHub private vulnerability reporting](https://github.com/mdws-org/freewallet-desktop/security/advisories/new). Do not open a public issue.

## License

FreeWallet is free and open-source software, licensed under MIT. See [LICENSE](LICENSE).

Copyright (c) Jeremy Johnson and FreeWallet contributors.
