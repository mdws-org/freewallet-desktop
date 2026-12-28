//! Addresses of single keys: what an imported private key is filed under.
//!
//! The wallet's own addresses are derived by the page from the account's
//! public key. An imported key never reaches the page, so its address is
//! worked out here: pay-to-public-key-hash for a plain key, and BIP173 native
//! segwit for a key typed with the `p2wpkh:` prefix.

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

pub(crate) fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

/// The pay-to-public-key-hash address of a public key, in the form given
/// (33 bytes compressed or 65 uncompressed).
pub fn p2pkh(public_key: &[u8], testnet: bool) -> String {
    let mut payload = [0u8; 21];
    payload[0] = if testnet { 0x6f } else { 0x00 };
    payload[1..].copy_from_slice(&hash160(public_key));
    bs58::encode(payload).with_check().into_string()
}

/// The native segwit (version 0) address of a compressed public key.
pub fn p2wpkh(public_key: &[u8; 33], testnet: bool) -> String {
    let mut data = vec![0u8];
    data.extend(to_five_bits(&hash160(public_key)));
    bech32(if testnet { "tb" } else { "bc" }, &data)
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GENERATORS: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut check: u32 = 1;
    for value in values {
        let top = check >> 25;
        check = ((check & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                check ^= generator;
            }
        }
    }
    check
}

/// BIP173 encoding of five-bit values under a lower-case prefix.
fn bech32(prefix: &str, data: &[u8]) -> String {
    let expanded = prefix.bytes().map(|b| b >> 5).chain([0]).chain(prefix.bytes().map(|b| b & 31));
    let check = polymod(expanded.chain(data.iter().copied()).chain([0u8; 6])) ^ 1;
    let checksum = (0..6).map(|i| ((check >> (5 * (5 - i))) & 31) as u8);
    let body: String = data.iter().copied().chain(checksum).map(|v| CHARSET[usize::from(v)] as char).collect();
    format!("{prefix}1{body}")
}

/// Bytes regrouped into five-bit values, the last padded with zero bits.
fn to_five_bits(bytes: &[u8]) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::with_capacity(bytes.len() * 8 / 5 + 1));
    for &byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    // The key whose private key is 1: the example key of BIP173, and the
    // subject of widely published address examples.
    const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G_UNCOMPRESSED: &str =
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    #[test]
    fn matches_the_published_examples() {
        let g: [u8; 33] = hex::decode(G).unwrap().try_into().unwrap();
        // BIP173, "Examples": the P2WPKH address of this key on each network.
        assert_eq!(p2wpkh(&g, false), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(p2wpkh(&g, true), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
        assert_eq!(p2pkh(&g, false), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert_eq!(p2pkh(&hex::decode(G_UNCOMPRESSED).unwrap(), false), "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");
    }

    #[test]
    fn matches_the_addresses_the_bundled_libraries_give() {
        let v: Value = serde_json::from_str(include_str!("../tests/data/sign-vectors.json")).unwrap();
        let (mut segwit, mut uncompressed) = (0, 0);
        for k in v["keys"].as_array().unwrap() {
            let public = hex::decode(k["public_key"].as_str().unwrap()).unwrap();
            assert_eq!(p2pkh(&public, false), k["address_mainnet"].as_str().unwrap());
            assert_eq!(p2pkh(&public, true), k["address_testnet"].as_str().unwrap());
            match <[u8; 33]>::try_from(public.as_slice()) {
                Ok(compressed) => {
                    assert_eq!(p2wpkh(&compressed, false), k["segwit_mainnet"].as_str().unwrap());
                    assert_eq!(p2wpkh(&compressed, true), k["segwit_testnet"].as_str().unwrap());
                    segwit += 1;
                }
                Err(_) => uncompressed += 1,
            }
        }
        assert!(segwit >= 6 && uncompressed >= 2);
    }
}
