// Writes src-tauri/tests/data/vault-vectors.json: what the page's own code
// (the bundled bitcore-lib and js/wallet-crypto.js) produces for fixed inputs.
// The shell's Rust code is tested against this file. Run: node tools/make-vault-vectors.cjs
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const root = path.join(__dirname, '..');
const ctx = { console, setTimeout, clearTimeout, Uint8Array, ArrayBuffer, crypto: crypto.webcrypto };
ctx.window = ctx; ctx.self = ctx; ctx.global = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'js', 'bitcore-lib.min.js'), 'utf8'), ctx);

// One wallet: the account node m/0'/0 and three of its addresses' keys.
ctx.describe = vm.runInContext(`(function (seedHex, indexes) {
  var bc = require('bitcore-lib'), live = bc.Networks.livenet, test = bc.Networks.testnet;
  var master = bc.HDPrivateKey.fromSeed(seedHex, live);
  var account = master.derive("m/0'/0");
  var out = {
    seed: seedHex,
    master_key: master.privateKey.bn.toBuffer({ size: 32 }).toString('hex'),
    account_pubkey: account.publicKey.toBuffer().toString('hex'),
    account_chain: account._buffers.chainCode.toString('hex'),
    children: []
  };
  (indexes || [0, 1, 7, 250]).forEach(function (i) {
    var d = master.derive("m/0'/0/" + i);
    out.children.push({
      index: i,
      key: d.privateKey.bn.toBuffer({ size: 32 }).toString('hex'),
      pubkey: d.publicKey.toBuffer().toString('hex'),
      wif_mainnet: d.privateKey.toWIF(),
      wif_testnet: bc.HDPrivateKey.fromSeed(seedHex, test).derive("m/0'/0/" + i).privateKey.toWIF(),
      address_mainnet: bc.Address(d.publicKey, live).toString()
    });
  });
  return JSON.stringify(out);
})`, ctx);

const seedFor = (i) => crypto.createHash('sha256').update('freewallet vault vector ' + i).digest('hex').slice(0, 32);
const wallets = [];
// Ordinary seeds, then seeds whose master key begins with a zero byte: the
// bundled bitcore hashes that key without its leading zeros when it derives
// m/0', which is not what BIP32 says, and the shell has to do the same.
for (let i = 0; i < 12; i++) wallets.push(JSON.parse(ctx.describe(seedFor(i))));
const masterKey = (seedHex) => crypto.createHmac('sha512', 'Bitcoin seed').update(Buffer.from(seedHex, 'hex')).digest('hex').slice(0, 64);
let short = 0;
for (let i = 1000; short < 4; i++) {
  if (!masterKey(seedFor(i)).startsWith('00')) continue;
  const w = JSON.parse(ctx.describe(seedFor(i)));
  if (!w.master_key.startsWith('00')) throw new Error('bitcore disagrees about the master key of seed ' + i);
  w.short_master_key = true;
  wallets.push(w);
  short++;
}
// An address whose own private key begins with a zero byte.
ctx.shortChild = vm.runInContext(`(function (seedHex) {
  var bc = require('bitcore-lib');
  var account = bc.HDPrivateKey.fromSeed(seedHex, bc.Networks.livenet).derive("m/0'/0");
  for (var i = 0; i < 5000; i++) {
    if (account.derive(i).privateKey.bn.toBuffer({ size: 32 })[0] === 0) return i;
  }
  return -1;
})`, ctx);
const shortIndex = ctx.shortChild(seedFor(0));
if (shortIndex < 0) throw new Error('no address key with a leading zero byte in 5000');
const withShortChild = JSON.parse(ctx.describe(seedFor(0), [shortIndex]));
withShortChild.short_child_key = true;
wallets.push(withShortChild);
// A 32-byte seed, as a BIP39 24-word wallet stores.
wallets.push(JSON.parse(ctx.describe(crypto.createHash('sha256').update('freewallet vault vector long').digest('hex'))));

// Vault records written by the page's own code.
const self = { CryptoJS: require('crypto-js') };
new Function('self', 'module', 'require', 'process', fs.readFileSync(path.join(root, 'js', 'wallet-crypto.js'), 'utf8'))(self, undefined, undefined, undefined);
const W = self.WalletCrypto;
const vaults = [
  { password: 'correct horse battery staple 1', iter: 50000, wallet: wallets[0].seed, keys: {} },
  { password: 'pässwörd ☃ 12 chars', iter: 60000, wallet: wallets[12].seed,
    keys: { [wallets[1].children[0].address_mainnet]: wallets[1].children[0].wif_mainnet } },
].map((v) => {
  const mk = W.makeCrypto(v.password, v.iter);
  const keysJson = JSON.stringify(v.keys);
  return {
    password: v.password,
    seed: v.wallet,
    keys_json: keysJson,
    record: JSON.stringify({
      v: 2,
      crypto: mk.descriptor,
      wallet: W.encrypt(v.wallet, mk.keyset),
      keys: W.encrypt(keysJson, mk.keyset),
    }),
  };
});

const file = path.join(root, 'src-tauri', 'tests', 'data', 'vault-vectors.json');
fs.writeFileSync(file, JSON.stringify({ wallets, vaults }, null, 1) + '\n');
console.log('wrote', path.relative(root, file), wallets.length, 'wallets,', vaults.length, 'vaults,', wallets.filter((w) => w.short_master_key).length, 'with a short master key');
