//! The wallet's stored record and its key derivation, as the page's own code
//! does them, so that a wallet written by either side opens on the other.
//!
//! The record (localStorage `walletVault`, written by js/freewallet-desktop.js
//! `writeVault`) is `{v, crypto, wallet, keys}`: `crypto` is the password
//! descriptor (the key derivation, its salt and cost, and a verifier), and
//! `wallet` and `keys` are
//! AES-256-CBC blobs with an HMAC-SHA256 tag over the stored IV and ciphertext
//! strings (js/wallet-crypto.js). `wallet` holds the seed as hex; `keys` holds
//! the imported private keys as a JSON object of address to WIF.
//!
//! Addresses come from the seed by the bundled bitcore-lib's `derive`, which
//! differs from BIP32 in one place: when it derives a hardened child it hashes
//! the parent private key without its leading zero bytes. One wallet in 256 has
//! such a master key, and its addresses exist only under that rule, so `child`
//! follows it.

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::{ops::Reduce, sec1::ToEncodedPoint};
use k256::{ProjectivePoint, Scalar, U256};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The Argon2id cost a new key gets: memory in KiB, passes, lanes. A stored
/// key derived any other way, or at a lower memory or pass count, is replaced.
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_PASSES: u32 = 3;
pub const ARGON2_LANES: u32 = 1;
// The Argon2id costs a stored record may ask for. The floor is the lowest
// setting worth accepting; the ceiling keeps a crafted record from asking this
// process for more memory or time than a wallet would ever have been given.
const ARGON2_MIN_MEMORY_KIB: u32 = 19_456;
const ARGON2_MAX_MEMORY_KIB: u32 = 1_048_576;
const ARGON2_MAX_PASSES: u32 = 16;
const ARGON2_MAX_LANES: u32 = 4;
const PBKDF2: &str = "pbkdf2-sha256";
const ARGON2ID: &str = "argon2id";
// The bounds js/wallet-crypto.js applies to a stored round count.
const MIN_ITERATIONS: u32 = 50_000;
const MAX_ITERATIONS: u32 = 2_000_000;
const SALT_BYTES: usize = 16;
const IV_BYTES: usize = 16;
const HARDENED: u32 = 0x8000_0000;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// The record or one of its parts is not in the stored format.
    Malformed,
    /// The password does not match the record's verifier.
    WrongPassword,
    /// The password matches but a blob fails its tag or does not decrypt.
    Damaged,
    /// The operating system gave no random bytes.
    NoRandom,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub v: u32,
    #[serde(default = "kdf_name")]
    pub kdf: String,
    /// PBKDF2 only: the round count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iter: Option<u32>,
    /// Argon2id only: memory in KiB, passes, lanes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub m: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<u32>,
    pub salt: String,
    pub verifier: String,
}

fn kdf_name() -> String {
    PBKDF2.to_string()
}

/// A key derivation and its cost, as one descriptor states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    Pbkdf2 { iterations: u32 },
    Argon2id { memory_kib: u32, passes: u32, lanes: u32 },
}

/// The cost a new key gets.
pub const DEFAULT_KDF: Kdf = Kdf::Argon2id { memory_kib: ARGON2_MEMORY_KIB, passes: ARGON2_PASSES, lanes: ARGON2_LANES };

/// The derivation a descriptor names, or None when it names none this code
/// accepts: an unknown name, a cost out of bounds, or the other derivation's
/// fields present.
pub fn kdf_of(d: &Descriptor) -> Option<Kdf> {
    match (d.kdf.as_str(), d.iter, d.m, d.t, d.p) {
        (PBKDF2, Some(iterations), None, None, None) if (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) => {
            Some(Kdf::Pbkdf2 { iterations })
        }
        (ARGON2ID, None, Some(memory_kib), Some(passes), Some(lanes)) => argon2id_cost(memory_kib, passes, lanes),
        _ => None,
    }
}

/// An Argon2id cost, or None when it is outside what a stored record may ask.
pub fn argon2id_cost(memory_kib: u32, passes: u32, lanes: u32) -> Option<Kdf> {
    ((ARGON2_MIN_MEMORY_KIB..=ARGON2_MAX_MEMORY_KIB).contains(&memory_kib)
        && (1..=ARGON2_MAX_PASSES).contains(&passes)
        && (1..=ARGON2_MAX_LANES).contains(&lanes))
    .then_some(Kdf::Argon2id { memory_kib, passes, lanes })
}

#[derive(Serialize, Deserialize)]
struct Blob {
    v: u32,
    iv: String,
    ct: String,
    mac: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    v: u32,
    crypto: Descriptor,
    wallet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keys: Option<String>,
}

/// The keys a password gives for one descriptor. Neither is ever stored.
pub struct Keys {
    enc: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

/// What a record holds once its password has opened it.
pub struct Opened {
    pub descriptor: Descriptor,
    pub keys: Keys,
    /// The seed, as the hex string the page stores.
    pub seed_hex: Zeroizing<String>,
    /// The imported private keys: a JSON object of address to WIF.
    pub imported_json: Zeroizing<String>,
}

fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub(crate) fn random(buf: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(buf).map_err(|_| VaultError::NoRandom)
}

/// The 96 bytes a password gives under a salt and a derivation: the
/// encryption key, the tag key, and the bytes the verifier is the hash of.
pub fn derive_bytes(password: &str, salt: &[u8], kdf: Kdf) -> Result<Zeroizing<[u8; 96]>, VaultError> {
    let mut out = Zeroizing::new([0u8; 96]);
    match kdf {
        Kdf::Pbkdf2 { iterations } => pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, out.as_mut()),
        Kdf::Argon2id { memory_kib, passes, lanes } => {
            let params = Params::new(memory_kib, passes, lanes, Some(96)).map_err(|_| VaultError::Malformed)?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password.as_bytes(), salt, out.as_mut())
                .map_err(|_| VaultError::Malformed)?;
        }
    }
    Ok(out)
}

/// The keys and the verifier for a password under a salt and a derivation.
fn derive_keys(password: &str, salt: &[u8], kdf: Kdf) -> Result<(Keys, String), VaultError> {
    let out = derive_bytes(password, salt, kdf)?;
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    enc.copy_from_slice(&out[0..32]);
    mac.copy_from_slice(&out[32..64]);
    Ok((Keys { enc, mac }, to_hex(&Sha256::digest(&out[64..96]))))
}

/// The derivation of a descriptor in the stored format, or None.
fn usable(d: &Descriptor) -> Option<Kdf> {
    (d.v == 2 && d.salt.len() == SALT_BYTES * 2 && d.salt.bytes().all(|b| b.is_ascii_hexdigit())).then(|| kdf_of(d)).flatten()
}

/// Equal without an early exit, so a near miss takes as long as a far one.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

fn tag(mac_key: &[u8; 32], iv_hex: &str, ct_b64: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key).expect("HMAC takes a key of any length");
    mac.update(iv_hex.as_bytes());
    mac.update(b"|");
    mac.update(ct_b64.as_bytes());
    mac
}

/// The plaintext of one blob, or None when its tag or its contents are wrong.
fn open_blob(blob_json: &str, keys: &Keys) -> Option<Zeroizing<String>> {
    let blob: Blob = serde_json::from_str(blob_json).ok()?;
    if blob.v != 2 {
        return None;
    }
    let stored_tag = hex::decode(&blob.mac).ok()?;
    tag(&keys.mac, &blob.iv, &blob.ct).verify_slice(&stored_tag).ok()?;
    let iv = hex::decode(&blob.iv).ok().filter(|iv| iv.len() == IV_BYTES)?;
    let ciphertext = BASE64.decode(&blob.ct).ok()?;
    let plain = cbc::Decryptor::<Aes256>::new(keys.enc.as_slice().into(), iv.as_slice().into())
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .ok()?;
    let plain = Zeroizing::new(plain);
    let text = std::str::from_utf8(&plain).ok()?;
    (!text.is_empty()).then(|| Zeroizing::new(text.to_string()))
}

fn seal_blob(plaintext: &str, keys: &Keys) -> Result<String, VaultError> {
    let mut iv = [0u8; IV_BYTES];
    random(&mut iv)?;
    let ciphertext = cbc::Encryptor::<Aes256>::new(keys.enc.as_slice().into(), iv.as_slice().into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    let iv_hex = to_hex(&iv);
    let ct_b64 = BASE64.encode(ciphertext);
    let mac = to_hex(&tag(&keys.mac, &iv_hex, &ct_b64).finalize().into_bytes());
    serde_json::to_string(&Blob { v: 2, iv: iv_hex, ct: ct_b64, mac }).map_err(|_| VaultError::Malformed)
}

/// Whether a seed is one the page could have stored: 16 to 64 bytes of hex.
pub fn valid_seed(seed_hex: &str) -> bool {
    (32..=128).contains(&seed_hex.len()) && seed_hex.len() % 2 == 0 && seed_hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether imported keys are in the stored shape: a JSON object of strings.
pub fn valid_imported(imported_json: &str) -> bool {
    serde_json::from_str::<std::collections::BTreeMap<String, String>>(imported_json).is_ok()
}

/// Open a stored record with its password.
pub fn open(record_json: &str, password: &str) -> Result<Opened, VaultError> {
    let record: Record = serde_json::from_str(record_json).map_err(|_| VaultError::Malformed)?;
    let kdf = usable(&record.crypto).filter(|_| record.v == 2).ok_or(VaultError::Malformed)?;
    let salt = hex::decode(&record.crypto.salt).map_err(|_| VaultError::Malformed)?;
    let (keys, verifier) = derive_keys(password, &salt, kdf)?;
    if !same(verifier.as_bytes(), record.crypto.verifier.to_ascii_lowercase().as_bytes()) {
        return Err(VaultError::WrongPassword);
    }
    let seed_hex = open_blob(&record.wallet, &keys).ok_or(VaultError::Damaged)?;
    let imported_json = match &record.keys {
        Some(blob) => open_blob(blob, &keys).ok_or(VaultError::Damaged)?,
        None => Zeroizing::new("{}".to_string()),
    };
    if !valid_seed(&seed_hex) || !valid_imported(&imported_json) {
        return Err(VaultError::Damaged);
    }
    Ok(Opened { descriptor: record.crypto, keys, seed_hex, imported_json })
}

/// Whether a password is the one these keys were derived from.
pub fn matches(descriptor: &Descriptor, keys: &Keys, password: &str) -> bool {
    let (Some(kdf), Ok(salt)) = (usable(descriptor), hex::decode(&descriptor.salt)) else { return false };
    let Ok((derived, _)) = derive_keys(password, &salt, kdf) else { return false };
    same(derived.enc.as_slice(), keys.enc.as_slice()) & same(derived.mac.as_slice(), keys.mac.as_slice())
}

/// Write a record under keys already derived for `descriptor`, then open what
/// was written with those keys and compare: a record is returned only if it
/// holds exactly the seed and keys given.
pub fn seal_with(descriptor: &Descriptor, keys: &Keys, seed_hex: &str, imported_json: &str) -> Result<String, VaultError> {
    let wallet = seal_blob(seed_hex, keys)?;
    let imported = seal_blob(imported_json, keys)?;
    let wallet_back = open_blob(&wallet, keys).ok_or(VaultError::Damaged)?;
    let imported_back = open_blob(&imported, keys).ok_or(VaultError::Damaged)?;
    if wallet_back.as_str() != seed_hex || imported_back.as_str() != imported_json {
        return Err(VaultError::Damaged);
    }
    serde_json::to_string(&Record { v: 2, crypto: descriptor.clone(), wallet, keys: Some(imported) })
        .map_err(|_| VaultError::Malformed)
}

/// A descriptor for a derivation, salt and verifier.
fn descriptor_for(kdf: Kdf, salt: &[u8], verifier: String) -> Descriptor {
    let (name, iter, m, t, p) = match kdf {
        Kdf::Pbkdf2 { iterations } => (PBKDF2, Some(iterations), None, None, None),
        Kdf::Argon2id { memory_kib, passes, lanes } => (ARGON2ID, None, Some(memory_kib), Some(passes), Some(lanes)),
    };
    Descriptor { v: 2, kdf: name.to_string(), iter, m, t, p, salt: to_hex(salt), verifier }
}

/// A new descriptor and its keys for a password: a random salt at the default
/// cost.
pub fn new_keys(password: &str) -> Result<(Descriptor, Keys), VaultError> {
    new_keys_with(password, DEFAULT_KDF)
}

fn new_keys_with(password: &str, kdf: Kdf) -> Result<(Descriptor, Keys), VaultError> {
    let mut salt = [0u8; SALT_BYTES];
    random(&mut salt)?;
    let (keys, verifier) = derive_keys(password, &salt, kdf)?;
    Ok((descriptor_for(kdf, &salt, verifier), keys))
}

/// Whether a stored key is weaker than a new one would be: derived by PBKDF2,
/// or by Argon2id with less memory or fewer passes than the default.
pub fn needs_upgrade(descriptor: &Descriptor) -> bool {
    !matches!(kdf_of(descriptor), Some(Kdf::Argon2id { memory_kib, passes, .. }) if memory_kib >= ARGON2_MEMORY_KIB && passes >= ARGON2_PASSES)
}

/// One node of the key tree: a private key and its chain code.
pub struct Node {
    key: Zeroizing<[u8; 32]>,
    chain: [u8; 32],
}

fn scalar(bytes: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(bytes.into())
}

fn public_of(key: &[u8; 32]) -> [u8; 33] {
    let point = (ProjectivePoint::GENERATOR * scalar(key)).to_affine().to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(point.as_bytes());
    out
}

fn split(digest: &[u8]) -> ([u8; 32], [u8; 32]) {
    let (mut left, mut right) = ([0u8; 32], [0u8; 32]);
    left.copy_from_slice(&digest[0..32]);
    right.copy_from_slice(&digest[32..64]);
    (left, right)
}

fn master(seed: &[u8]) -> Node {
    let mut mac = Hmac::<Sha512>::new_from_slice(b"Bitcoin seed").expect("HMAC takes a key of any length");
    mac.update(seed);
    let (key, chain) = split(&mac.finalize().into_bytes());
    Node { key: Zeroizing::new(key), chain }
}

/// The child bitcore-lib's `derive` gives. A hardened child hashes the parent
/// key without its leading zero bytes (see the module note); an ordinary child
/// hashes the parent's public key, as BIP32 does.
fn child(parent: &Node, index: u32, hardened: bool) -> Node {
    let mut mac = Hmac::<Sha512>::new_from_slice(&parent.chain).expect("HMAC takes a key of any length");
    if hardened {
        let first = parent.key.iter().position(|b| *b != 0).unwrap_or(31);
        mac.update(&[0]);
        mac.update(&parent.key[first..]);
        mac.update(&(index | HARDENED).to_be_bytes());
    } else {
        mac.update(&public_of(&parent.key));
        mac.update(&index.to_be_bytes());
    }
    let (left, chain) = split(&mac.finalize().into_bytes());
    let sum = scalar(&left) + scalar(&parent.key);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&sum.to_bytes());
    Node { key, chain }
}

/// The node every wallet address hangs from, m/0'/0.
pub fn account(seed_hex: &str) -> Option<Node> {
    if !valid_seed(seed_hex) {
        return None;
    }
    let seed = Zeroizing::new(hex::decode(seed_hex).ok()?);
    Some(child(&child(&master(&seed), 0, true), 0, false))
}

impl Node {
    pub fn public_key_hex(&self) -> String {
        to_hex(&public_of(&self.key))
    }

    pub fn chain_hex(&self) -> String {
        to_hex(&self.chain)
    }

    /// The private key of the address at `index`, in wallet import format.
    pub fn address_wif(&self, index: u32, testnet: bool) -> Option<Zeroizing<String>> {
        (index < HARDENED).then(|| wif(&child(self, index, false).key, testnet))
    }

    #[cfg(test)]
    fn address_node(&self, index: u32) -> Node {
        child(self, index, false)
    }
}

/// A private key in wallet import format, for a compressed public key.
fn wif(key: &[u8; 32], testnet: bool) -> Zeroizing<String> {
    let mut payload = Zeroizing::new([0u8; 34]);
    payload[0] = if testnet { 0xef } else { 0x80 };
    payload[1..33].copy_from_slice(key);
    payload[33] = 0x01;
    Zeroizing::new(bs58::encode(payload.as_slice()).with_check().into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    // Written by tools/make-vault-vectors.cjs from the page's own libraries.
    const VECTORS: &str = include_str!("../tests/data/vault-vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("vector file parses")
    }

    fn text<'a>(v: &'a Value, field: &str) -> &'a str {
        v[field].as_str().unwrap_or_else(|| panic!("vector field {field}"))
    }

    // The key and chain code inside a published extended private key.
    fn published(xprv: &str) -> (String, String) {
        let raw = bs58::decode(xprv).with_check(None).into_vec().expect("a valid extended key");
        (to_hex(&raw[46..78]), to_hex(&raw[13..45]))
    }

    fn seeded(seed_hex: &str) -> Node {
        master(&hex::decode(seed_hex).unwrap())
    }

    fn parts(node: &Node) -> (String, String) {
        (to_hex(node.key.as_slice()), node.chain_hex())
    }

    // The test vectors published in BIP32 (bip-0032.mediawiki).
    #[test]
    fn follows_the_published_bip32_vectors_except_where_bitcore_does_not() {
        // Vector 1.
        let m = seeded("000102030405060708090a0b0c0d0e0f");
        assert_eq!(parts(&m), published("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"));
        let m0h = child(&m, 0, true);
        assert_eq!(parts(&m0h), published("xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"));
        assert_eq!(parts(&child(&m0h, 1, false)), published("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"));

        // Vector 2.
        let m = seeded("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542");
        assert_eq!(parts(&m), published("xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"));
        assert_eq!(parts(&child(&m, 0, false)), published("xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt"));

        // Vector 4: a child key that begins with a zero byte keeps it.
        let m = seeded("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678");
        assert_eq!(parts(&m), published("xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv"));
        let m0h = child(&m, 0, true);
        assert_eq!(parts(&m0h), published("xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G"));
        assert!(parts(&m0h).0.starts_with("00"));

        // Vector 3: the master key begins with a zero byte. BIP32 hashes it at
        // its full 32 bytes; bitcore-lib's derive drops the zero (the vector
        // was added for bitpay/bitcore-lib#47), and the wallet's addresses are
        // the ones bitcore-lib gives.
        let m = seeded("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be");
        assert_eq!(parts(&m), published("xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"));
        assert!(parts(&m).0.starts_with("00"));
        assert_ne!(parts(&child(&m, 0, true)), published("xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"));
    }

    #[test]
    fn derives_the_account_and_address_keys_bitcore_does() {
        let v = vectors();
        let wallets = v["wallets"].as_array().unwrap();
        assert!(wallets.len() >= 16);
        for w in wallets {
            let seed = text(w, "seed");
            let node = account(seed).unwrap();
            assert_eq!(node.public_key_hex(), text(w, "account_pubkey"), "account key of {seed}");
            assert_eq!(node.chain_hex(), text(w, "account_chain"), "account chain of {seed}");
            for c in w["children"].as_array().unwrap() {
                let index = c["index"].as_u64().unwrap() as u32;
                let address = node.address_node(index);
                assert_eq!(to_hex(address.key.as_slice()), text(c, "key"), "key {index} of {seed}");
                assert_eq!(to_hex(&public_of(&address.key)), text(c, "pubkey"), "public key {index} of {seed}");
                assert_eq!(node.address_wif(index, false).unwrap().as_str(), text(c, "wif_mainnet"));
                assert_eq!(node.address_wif(index, true).unwrap().as_str(), text(c, "wif_testnet"));
            }
        }
    }

    #[test]
    fn the_vectors_include_master_keys_that_begin_with_a_zero_byte() {
        let v = vectors();
        let short: Vec<_> = v["wallets"].as_array().unwrap().iter().filter(|w| text(w, "master_key").starts_with("00")).collect();
        assert!(short.len() >= 4);
        for w in short {
            let seed = hex::decode(text(w, "seed")).unwrap();
            assert_eq!(to_hex(master(&seed).key.as_slice()), text(w, "master_key"));
        }
    }

    #[test]
    fn opens_the_records_the_page_writes() {
        let v = vectors();
        let vaults = v["vaults"].as_array().unwrap();
        assert!(vaults.len() >= 2);
        for vault in vaults {
            let opened = open(text(vault, "record"), text(vault, "password")).expect("the record opens");
            assert_eq!(opened.seed_hex.as_str(), text(vault, "seed"));
            assert_eq!(opened.imported_json.as_str(), text(vault, "keys_json"));
        }
    }

    #[test]
    fn refuses_a_wrong_password_and_a_changed_record() {
        let v = vectors();
        let vault = &v["vaults"][0];
        let (record, password) = (text(vault, "record"), text(vault, "password"));
        assert_eq!(open(record, "not the password").err(), Some(VaultError::WrongPassword));
        assert_eq!(open("{", password).err(), Some(VaultError::Malformed));
        assert_eq!(open("{}", password).err(), Some(VaultError::Malformed));

        // One character of the seed's ciphertext changed: the tag no longer matches.
        let mut parsed: Value = serde_json::from_str(record).unwrap();
        let mut blob: Value = serde_json::from_str(parsed["wallet"].as_str().unwrap()).unwrap();
        let ct = blob["ct"].as_str().unwrap().to_string();
        let swapped = if ct.starts_with('A') { "B" } else { "A" };
        blob["ct"] = Value::String(format!("{swapped}{}", &ct[1..]));
        parsed["wallet"] = Value::String(blob.to_string());
        assert_eq!(open(&parsed.to_string(), password).err(), Some(VaultError::Damaged));

        // The tag changed and the ciphertext left alone: still refused.
        let mut parsed: Value = serde_json::from_str(record).unwrap();
        let mut blob: Value = serde_json::from_str(parsed["wallet"].as_str().unwrap()).unwrap();
        let mac = blob["mac"].as_str().unwrap().to_string();
        let swapped = if mac.starts_with('0') { "1" } else { "0" };
        blob["mac"] = Value::String(format!("{swapped}{}", &mac[1..]));
        parsed["wallet"] = Value::String(blob.to_string());
        assert_eq!(open(&parsed.to_string(), password).err(), Some(VaultError::Damaged));

        // Round counts and salts the page itself refuses.
        for (field, value) in [("iter", Value::from(49_999)), ("iter", Value::from(2_000_001)), ("salt", Value::from("abcd")), ("v", Value::from(1))] {
            let mut parsed: Value = serde_json::from_str(record).unwrap();
            parsed["crypto"][field] = value;
            assert_eq!(open(&parsed.to_string(), password).err(), Some(VaultError::Malformed), "{field}");
        }
    }

    #[test]
    fn a_record_written_here_opens_again_and_only_with_its_password() {
        let v = vectors();
        let seed = text(&v["wallets"][3], "seed");
        let imported = r#"{"1BoatSLRHtKNngkdXEeobR76b53LETtpyT":"not a real key"}"#;
        let (descriptor, keys) = new_keys("a new password 9").unwrap();
        assert_eq!(kdf_of(&descriptor), Some(DEFAULT_KDF));
        let record = seal_with(&descriptor, &keys, seed, imported).unwrap();
        let stored: Value = serde_json::from_str(&record).unwrap();
        assert_eq!(stored["crypto"]["kdf"], "argon2id");
        assert_eq!((stored["crypto"]["m"].as_u64(), stored["crypto"]["t"].as_u64(), stored["crypto"]["p"].as_u64()), (Some(65_536), Some(3), Some(1)));
        assert!(stored["crypto"].get("iter").is_none());
        let opened = open(&record, "a new password 9").unwrap();
        assert_eq!(opened.seed_hex.as_str(), seed);
        assert_eq!(opened.imported_json.as_str(), imported);
        assert_eq!(opened.descriptor, descriptor);
        assert_eq!(open(&record, "a new password 8").err(), Some(VaultError::WrongPassword));

        // The same contents sealed twice differ: each blob gets its own IV.
        assert_ne!(seal_with(&descriptor, &keys, seed, imported).unwrap(), record);
        // A second key for the same password has its own salt.
        assert_ne!(new_keys("a new password 9").unwrap().0.salt, descriptor.salt);
    }

    fn argon2_vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/argon2-vectors.json")).unwrap()
    }

    fn number(v: &Value, field: &str) -> u32 {
        v[field].as_u64().unwrap() as u32
    }

    #[test]
    fn argon2id_keys_match_the_reference_library() {
        let v = argon2_vectors();
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 6);
        for case in cases {
            let kdf = argon2id_cost(number(case, "m"), number(case, "t"), number(case, "p")).expect("an accepted cost");
            let salt = hex::decode(text(case, "salt")).unwrap();
            let (keys, verifier) = derive_keys(text(case, "password"), &salt, kdf).unwrap();
            assert_eq!(to_hex(keys.enc.as_slice()), text(case, "enc"), "{}", text(case, "name"));
            assert_eq!(to_hex(keys.mac.as_slice()), text(case, "mac"), "{}", text(case, "name"));
            assert_eq!(verifier, text(case, "verifier"), "{}", text(case, "name"));
        }
    }

    #[test]
    fn a_record_under_a_reference_argon2id_key_opens() {
        let v = argon2_vectors();
        let case = &v["cases"][3];
        let wallets = vectors();
        let seed = text(&wallets["wallets"][0], "seed");
        let kdf = argon2id_cost(number(case, "m"), number(case, "t"), number(case, "p")).unwrap();
        let salt = hex::decode(text(case, "salt")).unwrap();
        let (keys, verifier) = derive_keys(text(case, "password"), &salt, kdf).unwrap();
        let descriptor = descriptor_for(kdf, &salt, verifier);
        assert_eq!(descriptor.verifier, text(case, "verifier"));
        let record = seal_with(&descriptor, &keys, seed, "{}").unwrap();
        assert_eq!(open(&record, text(case, "password")).unwrap().seed_hex.as_str(), seed);
        assert_eq!(open(&record, "another password").err(), Some(VaultError::WrongPassword));
    }

    #[test]
    fn refuses_argon2id_costs_and_mixed_descriptors_out_of_bounds() {
        let (descriptor, keys) = new_keys_with("a new password 9", Kdf::Argon2id { memory_kib: 19_456, passes: 2, lanes: 1 }).unwrap();
        let v = vectors();
        let seed = text(&v["wallets"][0], "seed");
        let record = seal_with(&descriptor, &keys, seed, "{}").unwrap();
        assert!(open(&record, "a new password 9").is_ok());
        let changes = [
            ("m", Value::from(19_455)),
            ("m", Value::from(1_048_577)),
            ("m", Value::Null),
            ("t", Value::from(0)),
            ("t", Value::from(17)),
            ("p", Value::from(0)),
            ("p", Value::from(5)),
            ("iter", Value::from(600_000)),
            ("kdf", Value::from("pbkdf2-sha256")),
            ("kdf", Value::from("argon2i")),
            ("kdf", Value::from("scrypt")),
        ];
        for (field, value) in changes {
            let mut parsed: Value = serde_json::from_str(&record).unwrap();
            parsed["crypto"][field] = value.clone();
            assert_eq!(open(&parsed.to_string(), "a new password 9").err(), Some(VaultError::Malformed), "{field}={value}");
        }
        // A PBKDF2 record that also carries an Argon2id field is refused too.
        let mut parsed: Value = serde_json::from_str(text(&v["vaults"][0], "record")).unwrap();
        assert!(open(&parsed.to_string(), text(&v["vaults"][0], "password")).is_ok());
        parsed["crypto"]["m"] = Value::from(65_536);
        assert_eq!(open(&parsed.to_string(), text(&v["vaults"][0], "password")).err(), Some(VaultError::Malformed));
        // So is one that names a derivation this code does not have.
        let mut parsed: Value = serde_json::from_str(text(&v["vaults"][0], "record")).unwrap();
        parsed["crypto"]["kdf"] = Value::from("scrypt");
        assert_eq!(open(&parsed.to_string(), text(&v["vaults"][0], "password")).err(), Some(VaultError::Malformed));
    }

    #[test]
    fn upgrade_is_due_for_pbkdf2_and_for_argon2id_below_the_default() {
        let pbkdf2 = |iterations| descriptor_for(Kdf::Pbkdf2 { iterations }, &[0u8; 16], String::new());
        let argon2id = |memory_kib, passes, lanes| descriptor_for(Kdf::Argon2id { memory_kib, passes, lanes }, &[0u8; 16], String::new());
        assert!(needs_upgrade(&pbkdf2(310_000)));
        assert!(needs_upgrade(&pbkdf2(600_000)));
        assert!(needs_upgrade(&pbkdf2(2_000_000)));
        assert!(needs_upgrade(&argon2id(19_456, 3, 1)));
        assert!(needs_upgrade(&argon2id(65_536, 2, 1)));
        assert!(!needs_upgrade(&argon2id(65_536, 3, 1)));
        assert!(!needs_upgrade(&argon2id(131_072, 4, 2)));
    }

    #[test]
    fn refuses_seeds_and_key_lists_the_page_could_not_have_stored() {
        assert!(account("zz").is_none());
        assert!(account("00").is_none());
        assert!(!valid_seed(&"0".repeat(31)));
        assert!(valid_seed(&"0".repeat(32)));
        assert!(!valid_imported("[]"));
        assert!(!valid_imported(r#"{"a":1}"#));
        assert!(valid_imported("{}"));
    }
}
