//! Password stretching for the page: PBKDF2-HMAC-SHA256 and Argon2id.
//!
//! The page has no native PBKDF2 under this shell, and the JavaScript one takes
//! seconds at the round count the wallet uses. The page sends the password, the
//! stored salt and the stored round count; this returns the 96 derived bytes as
//! hex, the same bytes js/wallet-crypto.js derives itself (32 for the AES key,
//! 32 for the MAC key, 32 for the verifier source).
//!
//! The page has no Argon2id at all. For a backup file's key it sends the
//! password, the salt and the cost, and gets the same 96 bytes from the
//! derivation the wallet record uses (vault::derive_bytes).

use crate::vault;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const KEY_BYTES: usize = 96;
const SALT_BYTES: usize = 16;
// The bounds js/wallet-crypto.js applies to a stored round count.
const MIN_ITERATIONS: u32 = 50_000;
const MAX_ITERATIONS: u32 = 2_000_000;

fn stretch(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2_hmac::<Sha256>(password, salt, iterations, out);
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The derived bytes as lowercase hex, or an error naming the rejected input.
pub fn derive(password: &str, salt_hex: &str, iterations: u32) -> Result<String, &'static str> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("iterations");
    }
    let salt = from_hex(salt_hex).filter(|s| s.len() == SALT_BYTES).ok_or("salt")?;
    let mut out = [0u8; KEY_BYTES];
    stretch(password.as_bytes(), &salt, iterations, &mut out);
    Ok(to_hex(&out))
}

/// The Argon2id bytes as lowercase hex, or an error naming the rejected input.
pub fn derive_argon2id(password: &str, salt_hex: &str, memory_kib: u32, passes: u32, lanes: u32) -> Result<String, &'static str> {
    let kdf = vault::argon2id_cost(memory_kib, passes, lanes).ok_or("cost")?;
    let salt = from_hex(salt_hex).filter(|s| s.len() == SALT_BYTES).ok_or("salt")?;
    let out = vault::derive_bytes(password, &salt, kdf).map_err(|_| "cost")?;
    Ok(to_hex(out.as_slice()))
}

#[tauri::command(async)]
pub fn derive_wallet_key(password: String, salt_hex: String, iterations: u32) -> Result<String, String> {
    derive(&password, &salt_hex, iterations).map_err(str::to_string)
}

#[tauri::command(async)]
pub fn derive_wallet_key_argon2id(password: String, salt_hex: String, memory_kib: u32, passes: u32, lanes: u32) -> Result<String, String> {
    derive_argon2id(&password, &salt_hex, memory_kib, passes, lanes).map_err(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stretched(password: &str, salt: &[u8], iterations: u32, len: usize) -> String {
        let mut out = vec![0u8; len];
        stretch(password.as_bytes(), salt, iterations, &mut out);
        to_hex(&out)
    }

    // RFC 7914 section 11, the PBKDF2-HMAC-SHA-256 test vectors.
    #[test]
    fn matches_the_rfc_7914_vectors() {
        assert_eq!(
            stretched("passwd", b"salt", 1, 64),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
             49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
        assert_eq!(
            stretched("Password", b"NaCl", 80000, 64),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
             a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
        );
    }

    // Outputs of Node's crypto.pbkdf2Sync for the wallet's own shape: a UTF-8
    // password, a 16-byte salt, 96 bytes out.
    #[test]
    fn matches_node_for_the_wallet_shape() {
        assert_eq!(
            derive("correct horse battery staple", "000102030405060708090a0b0c0d0e0f", 600_000).unwrap(),
            "ef177144eec9420cbc1093d2a8b344a92bc506d0d4ec9c028dd19f8324d8c1e6\
             0dfdc1b0fa4770d8351f72180401ea727d02dfd1d37e753361e8425f304d3293\
             473ce89a73f25c6f17342f913353a661f16217ac543dfe9e8df4d57d10299ac3"
        );
        assert_eq!(
            derive("p\u{e4}ssw\u{f6}rd \u{2713}", "FFEEDDCCBBAA99887766554433221100", 50_000).unwrap(),
            "cba2a5bf1c15a5ce66670f74b4713a8b1b05a54e0c87cbd1455267929ad09b8a\
             3b95c31f913dc4638702317f6c9a7c5c15683e9e32735a7e082d3b55ad4ba7ca\
             61c5def2cb5d350e338ad81681a103c8a95526dde1c6cae48d227bb31a8acdc6"
        );
    }

    #[test]
    fn refuses_round_counts_and_salts_the_wallet_would_refuse() {
        let salt = "000102030405060708090a0b0c0d0e0f";
        assert_eq!(derive("x", salt, 49_999), Err("iterations"));
        assert_eq!(derive("x", salt, 2_000_001), Err("iterations"));
        assert_eq!(derive("x", salt, 0), Err("iterations"));
        assert_eq!(derive("x", "0001", 50_000), Err("salt"));
        assert_eq!(derive("x", &salt[1..], 50_000), Err("salt"));
        assert_eq!(derive("x", "zz0102030405060708090a0b0c0d0e0f", 50_000), Err("salt"));
        assert_eq!(derive("x", &format!("{salt}00"), 50_000), Err("salt"));
        assert!(derive("x", salt, 50_000).is_ok());
        assert!(derive("x", salt, 2_000_000).is_ok());
    }

    #[test]
    fn argon2id_bytes_match_the_reference_library() {
        use sha2::Digest;
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/data/argon2-vectors.json")).unwrap();
        for case in v["cases"].as_array().unwrap() {
            let n = |f: &str| case[f].as_u64().unwrap() as u32;
            let s = |f: &str| case[f].as_str().unwrap();
            let out = derive_argon2id(s("password"), s("salt"), n("m"), n("t"), n("p")).unwrap();
            assert_eq!(out.len(), 192);
            assert_eq!(&out[0..64], s("enc"), "{}", s("name"));
            assert_eq!(&out[64..128], s("mac"), "{}", s("name"));
            assert_eq!(to_hex(&Sha256::digest(from_hex(&out[128..]).unwrap())), s("verifier"), "{}", s("name"));
        }
    }

    #[test]
    fn refuses_argon2id_costs_and_salts_a_record_could_not_hold() {
        let salt = "000102030405060708090a0b0c0d0e0f";
        assert_eq!(derive_argon2id("x", salt, 19_455, 2, 1), Err("cost"));
        assert_eq!(derive_argon2id("x", salt, 1_048_577, 2, 1), Err("cost"));
        assert_eq!(derive_argon2id("x", salt, 19_456, 0, 1), Err("cost"));
        assert_eq!(derive_argon2id("x", salt, 19_456, 17, 1), Err("cost"));
        assert_eq!(derive_argon2id("x", salt, 19_456, 2, 0), Err("cost"));
        assert_eq!(derive_argon2id("x", salt, 19_456, 2, 5), Err("cost"));
        assert_eq!(derive_argon2id("x", "0001", 19_456, 2, 1), Err("salt"));
        assert!(derive_argon2id("x", salt, 19_456, 2, 1).is_ok());
    }
}
