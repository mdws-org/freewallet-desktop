//! Signatures made on this side of the bridge.
//!
//! The page builds each transaction and computes the digests to sign; this
//! signs them with a key the wallet holds, so the key stays here. Three kinds
//! of signature are made, the same three the page's own libraries make:
//!
//! - ECDSA over a 32-byte digest, with the RFC 6979 nonce and the low S value,
//!   as 64 bytes (r then s). Legacy and segwit inputs.
//! - BIP340 Schnorr over a 32-byte digest with the key as it is. The reveal of
//!   a Taproot envelope whose leaf names the plain key.
//! - BIP340 Schnorr with the key tweaked as BIP341 says for an output with no
//!   script tree. Taproot key-path inputs.
//!
//! and the Bitcoin signed-message format for "Sign Message".

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::{sec1::ToEncodedPoint, PrimeField};
use k256::schnorr::SigningKey as SchnorrKey;
use k256::{NonZeroScalar, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A private key and whether its public key is used in compressed form.
pub struct Key {
    pub secret: Zeroizing<[u8; 32]>,
    pub compressed: bool,
}

/// Read a private key in wallet import format, mainnet or testnet.
pub fn key_of_wif(wif: &str) -> Option<Key> {
    let raw = Zeroizing::new(bs58::decode(wif).with_check(None).into_vec().ok()?);
    let compressed = match raw.len() {
        33 => false,
        34 if raw[33] == 0x01 => true,
        _ => return None,
    };
    if raw[0] != 0x80 && raw[0] != 0xef {
        return None;
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&raw[1..33]);
    // Zero and values at or above the group order are not keys.
    SigningKey::from_slice(secret.as_slice()).ok()?;
    Some(Key { secret, compressed })
}

/// The public key, 33 bytes compressed or 65 uncompressed.
pub fn public_key(key: &Key) -> Option<Vec<u8>> {
    let d = NonZeroScalar::try_from(key.secret.as_slice()).ok()?;
    Some((ProjectivePoint::GENERATOR * *d).to_affine().to_encoded_point(key.compressed).as_bytes().to_vec())
}

/// ECDSA over a digest: r then s, 32 bytes each, with the recovery id.
fn ecdsa_recoverable(secret: &[u8; 32], digest: &[u8; 32]) -> Option<([u8; 64], u8)> {
    let key = SigningKey::from_slice(secret).ok()?;
    let (signature, recovery) = key.sign_prehash_recoverable(digest).ok()?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&signature.to_bytes());
    Some((out, recovery.to_byte()))
}

pub fn ecdsa(secret: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]> {
    ecdsa_recoverable(secret, digest).map(|(signature, _)| signature)
}

/// BIP340 Schnorr over a message with the given auxiliary randomness.
pub fn schnorr(secret: &[u8; 32], message: &[u8], aux: &[u8; 32]) -> Option<[u8; 64]> {
    let key = SchnorrKey::from_bytes(secret).ok()?;
    Some(key.sign_raw(message, aux).ok()?.to_bytes())
}

fn tagged(tag: &str) -> Sha256 {
    let t = Sha256::digest(tag.as_bytes());
    Sha256::new().chain_update(t).chain_update(t)
}

/// The private key for a Taproot output key (BIP341): the key, negated when
/// its public key has odd Y, plus H_TapTweak(x-only public key || merkle root).
/// The wallet's own addresses have no script tree, so no merkle root.
pub fn taproot_key(secret: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> Option<Zeroizing<[u8; 32]>> {
    let d = NonZeroScalar::try_from(secret.as_slice()).ok()?;
    let point = (ProjectivePoint::GENERATOR * *d).to_affine().to_encoded_point(true);
    let d = if point.as_bytes()[0] == 0x03 { -*d } else { *d };
    let mut hash = tagged("TapTweak").chain_update(&point.as_bytes()[1..33]);
    if let Some(root) = merkle_root {
        hash.update(root);
    }
    let tweak = Option::<Scalar>::from(Scalar::from_repr(hash.finalize()))?;
    let sum = d + tweak;
    if bool::from(sum.is_zero()) {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&sum.to_bytes());
    Some(out)
}

fn compact_size(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => [&[0xfd][..], &(n as u16).to_le_bytes()].concat(),
        _ => [&[0xfe][..], &(n as u32).to_le_bytes()].concat(),
    }
}

/// The digest a signed message is made over: double SHA-256 of the magic
/// prefix and the text, each with its length in front.
pub fn message_digest(text: &str) -> [u8; 32] {
    const MAGIC: &[u8] = b"Bitcoin Signed Message:\n";
    let mut data = compact_size(MAGIC.len());
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&compact_size(text.len()));
    data.extend_from_slice(text.as_bytes());
    Sha256::digest(Sha256::digest(&data)).into()
}

/// A Bitcoin signed message: base64 of a header byte (27, plus the recovery
/// id, plus 4 for a compressed key) and the 64-byte signature.
pub fn message(key: &Key, text: &str) -> Option<String> {
    if u32::try_from(text.len()).is_err() {
        return None;
    }
    let (signature, recovery) = ecdsa_recoverable(&key.secret, &message_digest(text))?;
    let mut out = vec![27 + recovery + if key.compressed { 4 } else { 0 }];
    out.extend_from_slice(&signature);
    Some(BASE64.encode(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    use serde_json::Value;

    // Written by tools/make-sign-vectors.cjs from the page's own libraries.
    const VECTORS: &str = include_str!("../tests/data/sign-vectors.json");
    // https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
    const BIP340: &str = include_str!("../tests/data/bip340-test-vectors.csv");
    // https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
    const BIP341: &str = include_str!("../../test/vectors/bip341-wallet-test-vectors.json");

    fn bytes32(hex_text: &str) -> [u8; 32] {
        hex::decode(hex_text).expect("hex").try_into().expect("32 bytes")
    }

    fn keys() -> Vec<Value> {
        let v: Value = serde_json::from_str(VECTORS).expect("vector file parses");
        v["keys"].as_array().expect("keys").clone()
    }

    fn text(v: &Value) -> &str {
        v.as_str().expect("string")
    }

    #[test]
    fn ecdsa_equals_the_bundled_libraries_for_every_key_and_digest() {
        let mut checked = 0;
        for k in keys() {
            let secret = bytes32(text(&k["key"]));
            for d in k["digests"].as_array().unwrap() {
                let made = ecdsa(&secret, &bytes32(text(&d["digest"]))).expect("signs");
                assert_eq!(hex::encode(made), text(&d["ecdsa"]), "key {} digest {}", k["key"], d["digest"]);
                checked += 1;
            }
        }
        assert!(checked >= 64);
    }

    #[test]
    fn ecdsa_equals_the_bip143_p2wpkh_example() {
        // BIP143, "Native P2WPKH": the private key of the second input, its
        // sigHash, and the r and s of the signature in the signed transaction.
        let secret = bytes32("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9");
        let digest = bytes32("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");
        let made = ecdsa(&secret, &digest).expect("signs");
        assert_eq!(
            hex::encode(made),
            "3609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee"
        );
    }

    #[test]
    fn schnorr_equals_the_published_bip340_vectors() {
        let mut checked = 0;
        for line in BIP340.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            if f[1].is_empty() {
                continue; // verification-only rows carry no secret key
            }
            let made = schnorr(&bytes32(f[1]), &hex::decode(f[4]).unwrap(), &bytes32(f[3])).expect("signs");
            assert_eq!(hex::encode_upper(made), f[5], "row {}", f[0]);
            checked += 1;
        }
        assert!(checked >= 8, "rows with a secret key: {checked}");
    }

    #[test]
    fn schnorr_and_the_taproot_key_equal_the_bundled_library() {
        let v: Value = serde_json::from_str(VECTORS).unwrap();
        let aux = bytes32(text(&v["aux"]));
        let (mut odd, mut even) = (0, 0);
        for k in keys().iter().filter(|k| k["compressed"].as_bool().unwrap()) {
            let secret = bytes32(text(&k["key"]));
            let tweaked = taproot_key(&secret, None).expect("tweaks");
            assert_eq!(hex::encode(tweaked.as_slice()), text(&k["taproot_key"]));
            // The tweaked key signs for the output key in the address.
            let output = SchnorrKey::from_bytes(tweaked.as_slice()).unwrap().verifying_key().to_bytes();
            assert_eq!(hex::encode(output), text(&k["taproot_output_key"]));
            if k["odd_y"].as_bool().unwrap() { odd += 1 } else { even += 1 }
            for d in k["digests"].as_array().unwrap() {
                let digest = bytes32(text(&d["digest"]));
                assert_eq!(hex::encode(schnorr(&secret, &digest, &aux).unwrap()), text(&d["schnorr"]));
                assert_eq!(hex::encode(schnorr(&tweaked, &digest, &aux).unwrap()), text(&d["taproot"]));
            }
        }
        assert!(odd >= 3 && even >= 3, "odd {odd} even {even}");
    }

    #[test]
    fn taproot_key_and_signature_equal_the_published_bip341_vectors() {
        let v: Value = serde_json::from_str(BIP341).unwrap();
        let mut with_root = 0;
        let spends = v["keyPathSpending"][0]["inputSpending"].as_array().unwrap();
        for s in spends {
            let secret = bytes32(text(&s["given"]["internalPrivkey"]));
            let root = s["given"]["merkleRoot"].as_str().map(bytes32);
            with_root += root.is_some() as u32;
            let tweaked = taproot_key(&secret, root.as_ref()).expect("tweaks");
            assert_eq!(hex::encode(tweaked.as_slice()), text(&s["intermediary"]["tweakedPrivkey"]));
            // The published witnesses were made with all-zero auxiliary randomness.
            let made = schnorr(&tweaked, &bytes32(text(&s["intermediary"]["sigHash"])), &[0u8; 32]).unwrap();
            let witness = text(&s["expected"]["witness"][0]);
            assert_eq!(hex::encode(made), &witness[..128]);
        }
        assert!(spends.len() >= 7 && with_root >= 3);
    }

    #[test]
    fn signed_messages_recover_to_the_key_and_carry_the_right_header() {
        for k in keys() {
            let key = Key { secret: Zeroizing::new(bytes32(text(&k["key"]))), compressed: k["compressed"].as_bool().unwrap() };
            let public = public_key(&key).unwrap();
            assert_eq!(hex::encode(&public), text(&k["public_key"]));
            for m in k["messages"].as_array().unwrap() {
                let digest = message_digest(text(&m["text"]));
                assert_eq!(hex::encode(digest), text(&m["digest"]), "digest of {:?}", m["text"]);
                let raw = BASE64.decode(message(&key, text(&m["text"])).unwrap()).unwrap();
                assert_eq!(raw.len(), 65);
                let flags = raw[0] - 27;
                assert_eq!(flags >= 4, key.compressed);
                let signature = Signature::from_slice(&raw[1..]).unwrap();
                let recovered = VerifyingKey::recover_from_prehash(&digest, &signature, RecoveryId::from_byte(flags & 3).unwrap()).unwrap();
                assert_eq!(recovered.to_encoded_point(key.compressed).as_bytes(), public.as_slice());
                // The library's own signature for the same message has the same form.
                let theirs = BASE64.decode(text(&m["bitcore_signature"])).unwrap();
                assert_eq!((theirs[0] - 27) >= 4, key.compressed);
            }
        }
    }

    #[test]
    fn wallet_import_format_is_read_for_both_networks_and_both_key_forms() {
        for k in keys() {
            for name in ["wif_mainnet", "wif_testnet"] {
                let key = key_of_wif(text(&k[name])).expect("reads");
                assert_eq!(hex::encode(key.secret.as_slice()), text(&k["key"]));
                assert_eq!(key.compressed, k["compressed"].as_bool().unwrap());
            }
        }
        let good = keys()[0]["wif_mainnet"].as_str().unwrap().to_string();
        let mut bad = good.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'1' { b'2' } else { b'1' };
        assert!(key_of_wif(std::str::from_utf8(&bad).unwrap()).is_none(), "a changed checksum is refused");
        assert!(key_of_wif("").is_none());
        assert!(key_of_wif(&good[..good.len() - 2]).is_none());
        // A well-formed encoding of zero, which is not a key.
        let mut zero = vec![0x80u8];
        zero.extend_from_slice(&[0u8; 32]);
        zero.push(1);
        assert!(key_of_wif(&bs58::encode(zero).with_check().into_string()).is_none());
        // Another version byte.
        let mut other = vec![0x05u8];
        other.extend_from_slice(&bytes32(text(&keys()[0]["key"])));
        other.push(1);
        assert!(key_of_wif(&bs58::encode(other).with_check().into_string()).is_none());
    }
}
