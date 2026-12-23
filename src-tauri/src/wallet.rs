//! The open wallet, held on this side of the bridge.
//!
//! The page sends a password and the stored record; this opens the record
//! (vault.rs), keeps the seed, the imported keys and the record's keys here,
//! and answers with what the page needs to show addresses: the public key and
//! chain code of the account node, and the addresses of the imported keys. The
//! page gets back a record only when one has to be stored: after a create, a
//! password change, a key import or removal, or a re-key at a higher round
//! count.
//!
//! Signing happens here (sign.rs): the page sends the digests of the
//! transaction it built, or the text of a message, and gets signatures back.
//!
//! `vault_reveal_seed` and `vault_reveal_key` hand a secret to the page, which
//! still shows the passphrase and private keys: it asks for one when it needs
//! it and drops it afterwards.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::sign;
use crate::vault::{self, Descriptor, Keys, VaultError};

struct Session {
    descriptor: Descriptor,
    keys: Keys,
    seed_hex: Zeroizing<String>,
    imported_json: Zeroizing<String>,
    /// The user has unlocked the wallet and not locked it since.
    unlocked: bool,
    /// Auto-BTCpay is on: keys stay available for signing while locked.
    autopay: bool,
}

#[derive(Default)]
pub struct Wallet(Mutex<Option<Session>>);

#[derive(Serialize)]
pub struct Account {
    public_key: String,
    chain: String,
}

#[derive(Serialize)]
pub struct Opened {
    account: Account,
    /// Addresses of the imported private keys.
    imported: Vec<String>,
    /// A record to store in place of the one sent, when this call wrote one.
    record: Option<String>,
    /// Whether Auto-BTCpay is on for this wallet.
    autopay: bool,
}

#[derive(Serialize)]
pub struct Status {
    unlocked: bool,
    autopay: bool,
}

fn reason(e: VaultError) -> String {
    match e {
        VaultError::Malformed => "malformed",
        VaultError::WrongPassword => "wrong-password",
        VaultError::Damaged => "damaged",
        VaultError::NoRandom => "no-random",
    }
    .to_string()
}

fn imported_map(imported_json: &str) -> BTreeMap<String, String> {
    serde_json::from_str(imported_json).unwrap_or_default()
}

fn account_of(seed_hex: &str) -> Result<Account, String> {
    let node = vault::account(seed_hex).ok_or("malformed")?;
    Ok(Account { public_key: node.public_key_hex(), chain: node.chain_hex() })
}

impl Wallet {
    fn with<T>(&self, f: impl FnOnce(&mut Option<Session>) -> Result<T, String>) -> Result<T, String> {
        let mut guard = self.0.lock().map_err(|_| "state".to_string())?;
        f(&mut guard)
    }

    /// Open a stored record. A record below the default round count is
    /// re-keyed under the same password and returned for the page to store.
    pub fn open(&self, password: &str, record: &str) -> Result<Opened, String> {
        let opened = vault::open(record, password).map_err(reason)?;
        let account = account_of(&opened.seed_hex)?;
        let imported = imported_map(&opened.imported_json).into_keys().collect();
        let (descriptor, keys, new_record) = if vault::needs_upgrade(&opened.descriptor) {
            let (descriptor, keys) = vault::new_keys(password, vault::DEFAULT_ITERATIONS).map_err(reason)?;
            let written = vault::seal_with(&descriptor, &keys, &opened.seed_hex, &opened.imported_json).map_err(reason)?;
            (descriptor, keys, Some(written))
        } else {
            (opened.descriptor, opened.keys, None)
        };
        self.with(|session| {
            // Auto-BTCpay stays on across an unlock of the same wallet only.
            let autopay = session.as_ref().is_some_and(|s| s.autopay && s.seed_hex.as_str() == opened.seed_hex.as_str());
            *session = Some(Session {
                descriptor,
                keys,
                seed_hex: opened.seed_hex,
                imported_json: opened.imported_json,
                unlocked: true,
                autopay,
            });
            Ok(Opened { account, imported, record: new_record, autopay })
        })
    }

    /// Make a wallet record from a seed and a password, and open it. A wallet
    /// carried over from the legacy storage format brings its imported keys.
    pub fn create(&self, password: &str, seed_hex: &str, imported_json: Option<&str>) -> Result<Opened, String> {
        let imported_json = Zeroizing::new(imported_json.unwrap_or("{}").to_string());
        if password.is_empty() || !vault::valid_seed(seed_hex) || !vault::valid_imported(&imported_json) {
            return Err("malformed".to_string());
        }
        let seed_hex = Zeroizing::new(seed_hex.to_string());
        let account = account_of(&seed_hex)?;
        let imported = imported_map(&imported_json).into_keys().collect();
        let (descriptor, keys) = vault::new_keys(password, vault::DEFAULT_ITERATIONS).map_err(reason)?;
        let record = vault::seal_with(&descriptor, &keys, &seed_hex, &imported_json).map_err(reason)?;
        self.with(|session| {
            *session = Some(Session { descriptor, keys, seed_hex, imported_json, unlocked: true, autopay: false });
            Ok(Opened { account, imported, record: Some(record), autopay: false })
        })
    }

    /// Re-write the wallet under a new password and return the new record.
    /// The wallet must be unlocked, and the current password must open the
    /// stored record: an open session alone is not proof of it.
    pub fn set_password(&self, current_password: &str, new_password: &str, record: &str) -> Result<String, String> {
        if new_password.is_empty() {
            return Err("malformed".to_string());
        }
        self.status().and_then(|s| if s.unlocked { Ok(()) } else { Err("locked".to_string()) })?;
        let opened = vault::open(record, current_password).map_err(reason)?;
        let (descriptor, keys) = vault::new_keys(new_password, vault::DEFAULT_ITERATIONS).map_err(reason)?;
        let written = vault::seal_with(&descriptor, &keys, &opened.seed_hex, &opened.imported_json).map_err(reason)?;
        self.with(|session| {
            let s = session.as_mut().filter(|s| s.unlocked).ok_or("locked")?;
            s.descriptor = descriptor;
            s.keys = keys;
            s.seed_hex = opened.seed_hex;
            s.imported_json = opened.imported_json;
            Ok(written)
        })
    }

    /// Change the imported keys of the unlocked wallet and return the record
    /// that holds the result.
    fn rewrite_imported(&self, change: impl FnOnce(&mut BTreeMap<String, String>)) -> Result<String, String> {
        self.with(|session| {
            let s = session.as_mut().filter(|s| s.unlocked).ok_or("locked")?;
            let mut map = imported_map(&s.imported_json);
            change(&mut map);
            let json = Zeroizing::new(serde_json::to_string(&map).map_err(|_| "malformed")?);
            let record = vault::seal_with(&s.descriptor, &s.keys, &s.seed_hex, &json).map_err(reason)?;
            s.imported_json = json;
            Ok(record)
        })
    }

    /// Add an imported private key and return the record that now holds it.
    pub fn import_key(&self, address: &str, wif: &str) -> Result<String, String> {
        if address.is_empty() || wif.is_empty() {
            return Err("malformed".to_string());
        }
        self.rewrite_imported(|map| {
            map.insert(address.to_string(), wif.to_string());
        })
    }

    /// Drop the imported key of an address and return the record without it.
    pub fn remove_key(&self, address: &str) -> Result<String, String> {
        self.rewrite_imported(|map| {
            map.remove(address);
        })
    }

    /// Lock. With Auto-BTCpay on the keys stay for signing; otherwise they go.
    pub fn lock(&self) -> Result<(), String> {
        self.with(|session| {
            match session.as_mut() {
                Some(s) if s.autopay => s.unlocked = false,
                _ => *session = None,
            }
            Ok(())
        })
    }

    /// Turn Auto-BTCpay on (the wallet must be unlocked) or off.
    pub fn set_autopay(&self, on: bool) -> Result<(), String> {
        self.with(|session| {
            if on {
                session.as_mut().filter(|s| s.unlocked).ok_or("locked")?.autopay = true;
            } else if session.as_ref().is_some_and(|s| !s.unlocked) {
                *session = None;
            } else if let Some(s) = session.as_mut() {
                s.autopay = false;
            }
            Ok(())
        })
    }

    pub fn status(&self) -> Result<Status, String> {
        self.with(|session| {
            Ok(Status {
                unlocked: session.as_ref().is_some_and(|s| s.unlocked),
                autopay: session.as_ref().is_some_and(|s| s.autopay),
            })
        })
    }

    /// The seed as hex, only while unlocked.
    pub fn reveal_seed(&self) -> Result<String, String> {
        self.with(|session| Ok(session.as_ref().filter(|s| s.unlocked).ok_or("locked")?.seed_hex.to_string()))
    }

    /// The private key of one address, in wallet import format: an imported
    /// key by its address, or the key at `index` of the account. Available
    /// while unlocked, and while locked with Auto-BTCpay on.
    pub fn reveal_key(&self, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<String, String> {
        self.with(|session| Ok(address_wif(session, testnet, index, address)?.to_string()))
    }

    /// The public key of one address as hex: 33 bytes, or 65 for an imported
    /// key whose address is that of the uncompressed form.
    pub fn public_key(&self, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<String, String> {
        self.with(|session| {
            let key = address_key(session, testnet, index, address)?;
            Ok(hex::encode(sign::public_key(&key).ok_or("malformed")?))
        })
    }

    /// Sign 32-byte digests (hex) with the key of one address. `kind` is
    /// "ecdsa" (64 bytes, r then s), "schnorr" (BIP340, the key as it is) or
    /// "taproot" (BIP340, the key tweaked for an output with no script tree).
    /// Nothing is returned unless every digest was signed.
    pub fn sign(&self, testnet: bool, index: Option<u32>, address: Option<&str>, kind: &str, digests: &[String]) -> Result<Vec<String>, String> {
        if digests.len() > MAX_DIGESTS {
            return Err("malformed".into());
        }
        let digests: Vec<[u8; 32]> = digests
            .iter()
            .map(|d| hex::decode(d).ok().and_then(|b| b.try_into().ok()).ok_or("malformed"))
            .collect::<Result<_, _>>()?;
        self.with(|session| {
            let key = address_key(session, testnet, index, address)?;
            let secret = match kind {
                "ecdsa" | "schnorr" => key.secret.clone(),
                "taproot" => sign::taproot_key(&key.secret, None).ok_or("malformed")?,
                _ => return Err("malformed".into()),
            };
            // BIP340 keys are x-only: an address of an uncompressed key has none.
            if kind != "ecdsa" && !key.compressed {
                return Err("malformed".into());
            }
            digests
                .iter()
                .map(|digest| {
                    let signature = if kind == "ecdsa" {
                        sign::ecdsa(&secret, digest)
                    } else {
                        let mut aux = [0u8; 32];
                        vault::random(&mut aux).map_err(reason)?;
                        sign::schnorr(&secret, digest, &aux)
                    };
                    Ok(hex::encode(signature.ok_or("malformed")?))
                })
                .collect()
        })
    }

    /// A Bitcoin signed message (base64) for a text, by the key of one address.
    pub fn sign_message(&self, testnet: bool, index: Option<u32>, address: Option<&str>, message: &str) -> Result<String, String> {
        self.with(|session| {
            let key = address_key(session, testnet, index, address)?;
            sign::message(&key, message).ok_or_else(|| "malformed".to_string())
        })
    }
}

/// The most digests one call signs: more inputs than a standard transaction can hold.
const MAX_DIGESTS: usize = 2500;

/// The private key of one address in wallet import format: an imported key by
/// its address, or the key at `index` of the account. Available while
/// unlocked, and while locked with Auto-BTCpay on.
fn address_wif(session: &Option<Session>, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<Zeroizing<String>, String> {
    let s = session.as_ref().filter(|s| s.unlocked || s.autopay).ok_or("locked")?;
    if let Some(wif) = address.and_then(|a| imported_map(&s.imported_json).remove(a)) {
        return Ok(Zeroizing::new(wif));
    }
    let index = index.ok_or("unknown-address")?;
    let node = vault::account(&s.seed_hex).ok_or("malformed")?;
    Ok(node.address_wif(index, testnet).ok_or("malformed")?)
}

fn address_key(session: &Option<Session>, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<sign::Key, String> {
    sign::key_of_wif(&address_wif(session, testnet, index, address)?).ok_or_else(|| "malformed".to_string())
}

#[tauri::command(async)]
pub fn vault_open(wallet: State<'_, Wallet>, password: String, record: String) -> Result<Opened, String> {
    wallet.open(&password, &record)
}

/// Whether a password opens a record. The open wallet, if any, is untouched.
#[tauri::command(async)]
pub fn vault_check_password(password: String, record: String) -> bool {
    vault::open(&record, &password).is_ok()
}

#[tauri::command(async)]
pub fn vault_create(wallet: State<'_, Wallet>, password: String, seed_hex: String, imported_json: Option<String>) -> Result<Opened, String> {
    wallet.create(&password, &seed_hex, imported_json.as_deref())
}

#[tauri::command(async)]
pub fn vault_set_password(wallet: State<'_, Wallet>, current_password: String, new_password: String, record: String) -> Result<String, String> {
    wallet.set_password(&current_password, &new_password, &record)
}

#[tauri::command(async)]
pub fn vault_import_key(wallet: State<'_, Wallet>, address: String, wif: String) -> Result<String, String> {
    wallet.import_key(&address, &wif)
}

#[tauri::command(async)]
pub fn vault_remove_key(wallet: State<'_, Wallet>, address: String) -> Result<String, String> {
    wallet.remove_key(&address)
}

#[tauri::command(async)]
pub fn vault_lock(wallet: State<'_, Wallet>) -> Result<(), String> {
    wallet.lock()
}

#[tauri::command(async)]
pub fn vault_set_autopay(wallet: State<'_, Wallet>, on: bool) -> Result<(), String> {
    wallet.set_autopay(on)
}

#[tauri::command(async)]
pub fn vault_status(wallet: State<'_, Wallet>) -> Result<Status, String> {
    wallet.status()
}

#[tauri::command(async)]
pub fn vault_reveal_seed(wallet: State<'_, Wallet>) -> Result<String, String> {
    wallet.reveal_seed()
}

#[tauri::command(async)]
pub fn vault_reveal_key(wallet: State<'_, Wallet>, testnet: bool, index: Option<u32>, address: Option<String>) -> Result<String, String> {
    wallet.reveal_key(testnet, index, address.as_deref())
}

#[tauri::command(async)]
pub fn vault_public_key(wallet: State<'_, Wallet>, testnet: bool, index: Option<u32>, address: Option<String>) -> Result<String, String> {
    wallet.public_key(testnet, index, address.as_deref())
}

#[tauri::command(async)]
pub fn vault_sign(
    wallet: State<'_, Wallet>,
    testnet: bool,
    index: Option<u32>,
    address: Option<String>,
    kind: String,
    digests: Vec<String>,
) -> Result<Vec<String>, String> {
    wallet.sign(testnet, index, address.as_deref(), &kind, &digests)
}

#[tauri::command(async)]
pub fn vault_sign_message(wallet: State<'_, Wallet>, testnet: bool, index: Option<u32>, address: Option<String>, message: String) -> Result<String, String> {
    wallet.sign_message(testnet, index, address.as_deref(), &message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../tests/data/vault-vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn text<'a>(v: &'a Value, field: &str) -> &'a str {
        v[field].as_str().unwrap()
    }

    fn stored_iter(record: &str) -> u64 {
        serde_json::from_str::<Value>(record).unwrap()["crypto"]["iter"].as_u64().unwrap()
    }

    #[test]
    fn opening_a_page_record_gives_the_account_and_upgrades_a_low_round_count() {
        let v = vectors();
        let (vault, wallet_vector) = (&v["vaults"][0], &v["wallets"][0]);
        let wallet = Wallet::default();
        assert_eq!(wallet.open("wrong", text(vault, "record")).err().as_deref(), Some("wrong-password"));
        assert!(!wallet.status().unwrap().unlocked);

        let opened = wallet.open(text(vault, "password"), text(vault, "record")).unwrap();
        assert_eq!(opened.account.public_key, text(wallet_vector, "account_pubkey"));
        assert_eq!(opened.account.chain, text(wallet_vector, "account_chain"));
        assert!(opened.imported.is_empty());
        assert!(wallet.status().unwrap().unlocked);
        assert_eq!(wallet.reveal_seed().unwrap(), text(vault, "seed"));

        // The vector record is at 50,000 rounds: a new one at the default comes
        // back, opens with the same password and holds the same wallet.
        let upgraded = opened.record.expect("an upgraded record");
        assert_eq!(stored_iter(&upgraded), 600_000);
        let again = Wallet::default();
        let reopened = again.open(text(vault, "password"), &upgraded).unwrap();
        assert!(reopened.record.is_none(), "a record at the default is not written again");
        assert_eq!(again.reveal_seed().unwrap(), text(vault, "seed"));
    }

    #[test]
    fn keys_come_out_by_index_and_by_imported_address() {
        let v = vectors();
        // The second vault holds one imported key.
        let vault = &v["vaults"][1];
        let wallet_vector = v["wallets"].as_array().unwrap().iter().find(|w| text(w, "seed") == text(vault, "seed")).unwrap();
        let wallet = Wallet::default();
        let opened = wallet.open(text(vault, "password"), text(vault, "record")).unwrap();
        let imported: BTreeMap<String, String> = serde_json::from_str(text(vault, "keys_json")).unwrap();
        assert_eq!(opened.imported, imported.keys().cloned().collect::<Vec<_>>());
        let (address, wif) = imported.iter().next().unwrap();
        assert_eq!(&wallet.reveal_key(false, None, Some(address)).unwrap(), wif);
        for c in wallet_vector["children"].as_array().unwrap() {
            let index = c["index"].as_u64().unwrap() as u32;
            assert_eq!(wallet.reveal_key(false, Some(index), None).unwrap(), text(c, "wif_mainnet"));
            assert_eq!(wallet.reveal_key(true, Some(index), Some("an address that was not imported")).unwrap(), text(c, "wif_testnet"));
        }
        assert_eq!(wallet.reveal_key(false, None, Some("an address that was not imported")).err().as_deref(), Some("unknown-address"));
    }

    #[test]
    fn create_change_password_and_import_each_return_a_record_that_holds_the_wallet() {
        let v = vectors();
        let wallet_vector = &v["wallets"][2];
        let seed = text(wallet_vector, "seed");
        let wallet = Wallet::default();
        assert!(wallet.create("", seed, None).is_err());
        assert!(wallet.create("a password 12", "zz", None).is_err());
        assert!(wallet.create("a password 12", seed, Some("[]")).is_err());

        let created = wallet.create("a password 12", seed, None).unwrap();
        assert_eq!(created.account.public_key, text(wallet_vector, "account_pubkey"));
        let record = created.record.unwrap();
        assert_eq!(stored_iter(&record), 600_000);

        // The current password must open the stored record.
        assert_eq!(wallet.set_password("not the password", "another password 34", &record).err().as_deref(), Some("wrong-password"));
        let changed = wallet.set_password("a password 12", "another password 34", &record).unwrap();
        assert_eq!(Wallet::default().open("a password 12", &changed).err().as_deref(), Some("wrong-password"));
        assert!(Wallet::default().open("a password 12", &record).is_ok(), "the first record still opens with the first password");

        let with_key = wallet.import_key("1ExampleAddress", "an imported key").unwrap();
        let check = Wallet::default();
        let opened = check.open("another password 34", &with_key).unwrap();
        assert_eq!(opened.imported, vec!["1ExampleAddress".to_string()]);
        assert_eq!(check.reveal_seed().unwrap(), seed);
        assert_eq!(check.reveal_key(false, None, Some("1ExampleAddress")).unwrap(), "an imported key");

        // Removing the key gives a record without it; the seed is untouched.
        let without = wallet.remove_key("1ExampleAddress").unwrap();
        let check = Wallet::default();
        assert!(check.open("another password 34", &without).unwrap().imported.is_empty());
        assert_eq!(check.reveal_seed().unwrap(), seed);

        // A wallet carried over from the legacy format brings its keys.
        let carried = Wallet::default();
        let opened = carried.create("a password 12", seed, Some(r#"{"1Carried":"a carried key"}"#)).unwrap();
        assert_eq!(opened.imported, vec!["1Carried".to_string()]);
        let check = Wallet::default();
        check.open("a password 12", &opened.record.unwrap()).unwrap();
        assert_eq!(check.reveal_key(false, None, Some("1Carried")).unwrap(), "a carried key");
    }

    #[test]
    fn a_locked_wallet_gives_nothing_unless_auto_btcpay_is_on() {
        let v = vectors();
        let seed = text(&v["wallets"][4], "seed");
        let wallet = Wallet::default();
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("a password 12", "x", "{}").err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_autopay(true).err().as_deref(), Some("locked"));

        wallet.create("a password 12", seed, None).unwrap();
        wallet.lock().unwrap();
        assert!(!wallet.status().unwrap().unlocked);
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.import_key("a", "b").err().as_deref(), Some("locked"));
        assert_eq!(wallet.remove_key("a").err().as_deref(), Some("locked"));

        // Auto-BTCpay: keys for signing stay after a lock, the seed does not come out.
        let record = wallet.create("a password 12", seed, None).unwrap().record.unwrap();
        wallet.set_autopay(true).unwrap();
        wallet.lock().unwrap();
        let status = wallet.status().unwrap();
        assert!(!status.unlocked && status.autopay);
        assert!(wallet.reveal_key(false, Some(0), None).is_ok());
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("a password 12", "x", &record).err().as_deref(), Some("locked"));

        // Unlocking again keeps Auto-BTCpay on; turning it off while locked drops the keys.
        assert!(wallet.open("a password 12", &record).unwrap().autopay);
        assert!(wallet.status().unwrap().autopay);
        wallet.lock().unwrap();
        wallet.set_autopay(false).unwrap();
        assert_eq!(wallet.reveal_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert!(!wallet.status().unwrap().autopay);

        // Auto-BTCpay does not carry over to a different wallet.
        wallet.open("a password 12", &record).unwrap();
        wallet.set_autopay(true).unwrap();
        wallet.lock().unwrap();
        let other = Wallet::default().create("a password 12", text(&v["wallets"][5], "seed"), None).unwrap().record.unwrap();
        assert!(!wallet.open("a password 12", &other).unwrap().autopay);
        assert!(!wallet.status().unwrap().autopay);
    }

    #[test]
    fn signs_with_the_key_of_an_address_and_never_while_locked() {
        use k256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaKey};
        use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
        let v = vectors();
        let w = &v["wallets"][0];
        let seed = text(w, "seed");
        let signs: Value = serde_json::from_str(include_str!("../tests/data/sign-vectors.json")).unwrap();
        let digest = signs["keys"][0]["digests"][0]["digest"].as_str().unwrap().to_string();
        let digests = vec![digest.clone(), "11".repeat(32)];
        let raw = |hex_text: &str| -> [u8; 32] { hex::decode(hex_text).unwrap().try_into().unwrap() };

        let wallet = Wallet::default();
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa", &digests).err().as_deref(), Some("locked"));
        assert_eq!(wallet.public_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.sign_message(false, Some(0), None, "m").err().as_deref(), Some("locked"));

        wallet.create("a password 12", seed, None).unwrap();
        for child in w["children"].as_array().unwrap() {
            let index = Some(child["index"].as_u64().unwrap() as u32);
            let secret = raw(text(child, "key"));
            // The same key on either network: each signature verifies under
            // the address's public key, has a low s, and is made again the same.
            let public = EcdsaKey::from_sec1_bytes(&hex::decode(text(child, "pubkey")).unwrap()).unwrap();
            for testnet in [false, true] {
                assert_eq!(wallet.public_key(testnet, index, None).unwrap(), text(child, "pubkey"));
                let made = wallet.sign(testnet, index, None, "ecdsa", &digests).unwrap();
                assert_eq!(made.len(), 2);
                assert_eq!(made, wallet.sign(!testnet, index, None, "ecdsa", &digests).unwrap());
                for (m, d) in made.iter().zip(&digests) {
                    let signature = EcdsaSignature::from_slice(&hex::decode(m).unwrap()).unwrap();
                    assert!(public.verify_prehash(&raw(d), &signature).is_ok());
                    assert!(signature.normalize_s().is_none());
                }
            }
            // Schnorr signatures use fresh randomness, so they are verified:
            // the plain key's under its own x-only key, the Taproot one under
            // the output key.
            let plain = VerifyingKey::from_bytes(&hex::decode(&text(child, "pubkey")[2..]).unwrap()).unwrap();
            let tweaked = sign::taproot_key(&secret, None).unwrap();
            let output = *k256::schnorr::SigningKey::from_bytes(tweaked.as_slice()).unwrap().verifying_key();
            for (kind, key) in [("schnorr", plain), ("taproot", output)] {
                let first = wallet.sign(false, index, None, kind, &digests).unwrap();
                let second = wallet.sign(false, index, None, kind, &digests).unwrap();
                assert_ne!(first, second, "{kind} signatures use fresh randomness");
                for (m, d) in first.iter().zip(&digests) {
                    let signature = Signature::try_from(hex::decode(m).unwrap().as_slice()).unwrap();
                    assert!(key.verify_prehash(&raw(d), &signature).is_ok(), "{kind} verifies");
                }
                let other = if kind == "schnorr" { output } else { plain };
                let signature = Signature::try_from(hex::decode(&first[0]).unwrap().as_slice()).unwrap();
                assert!(other.verify_prehash(&raw(&digests[0]), &signature).is_err(), "{kind} is not the other kind");
            }
        }

        // Refusals: an unknown kind, a digest that is not 32 bytes, too many
        // digests, an address the wallet has no key for. One bad digest in a
        // list means no signature at all.
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa-der", &digests).err().as_deref(), Some("malformed"));
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa", &[digest.clone(), "11".repeat(31)]).err().as_deref(), Some("malformed"));
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa", &["zz".repeat(32)]).err().as_deref(), Some("malformed"));
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa", &vec![digest.clone(); 2501]).err().as_deref(), Some("malformed"));
        assert_eq!(wallet.sign(false, Some(0), None, "ecdsa", &vec![digest.clone(); 2500]).unwrap().len(), 2500);
        assert_eq!(wallet.sign(false, None, Some("1NotInThisWallet"), "ecdsa", &digests).err().as_deref(), Some("unknown-address"));
        assert_eq!(wallet.public_key(false, None, None).err().as_deref(), Some("unknown-address"));
        assert_eq!(wallet.sign(false, Some(0x8000_0000), None, "ecdsa", &digests).err().as_deref(), Some("malformed"));
        assert!(wallet.sign(false, Some(0), None, "ecdsa", &[]).unwrap().is_empty());

        // An imported key signs by its address, in the key form its address
        // has; an uncompressed one makes no Schnorr signature.
        for k in signs["keys"].as_array().unwrap().iter().filter(|k| k["odd_y"].as_bool().unwrap()).take(1).chain(signs["keys"].as_array().unwrap().iter().filter(|k| !k["compressed"].as_bool().unwrap())) {
            let address = k["address_mainnet"].as_str().unwrap();
            wallet.import_key(address, k["wif_mainnet"].as_str().unwrap()).unwrap();
            assert_eq!(wallet.public_key(false, Some(0), Some(address)).unwrap(), k["public_key"].as_str().unwrap());
            let made = wallet.sign(false, None, Some(address), "ecdsa", &[digest.clone()]).unwrap();
            assert_eq!(made[0], k["digests"][0]["ecdsa"].as_str().unwrap());
            let compressed = k["compressed"].as_bool().unwrap();
            assert_eq!(wallet.sign(false, None, Some(address), "taproot", &[digest.clone()]).is_ok(), compressed);
            assert_eq!(wallet.sign(false, None, Some(address), "schnorr", &[digest.clone()]).is_ok(), compressed);
            let message = wallet.sign_message(false, None, Some(address), "FreeWallet app check").unwrap();
            let header = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &message).unwrap()[0];
            assert_eq!(header >= 31, compressed);
        }

        // Locked: nothing. Locked with Auto-BTCpay on: signatures, as the
        // payments it makes need them.
        let before = wallet.sign(false, Some(1), None, "ecdsa", &digests).unwrap();
        wallet.lock().unwrap();
        assert_eq!(wallet.sign(false, Some(1), None, "ecdsa", &digests).err().as_deref(), Some("locked"));
        assert_eq!(wallet.sign(false, Some(1), None, "taproot", &digests).err().as_deref(), Some("locked"));
        assert_eq!(wallet.public_key(false, Some(1), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.sign_message(false, Some(1), None, "m").err().as_deref(), Some("locked"));
        wallet.create("a password 12", seed, None).unwrap();
        wallet.set_autopay(true).unwrap();
        wallet.lock().unwrap();
        assert_eq!(wallet.sign(false, Some(1), None, "ecdsa", &digests).unwrap(), before);
        wallet.set_autopay(false).unwrap();
        assert_eq!(wallet.sign(false, Some(1), None, "ecdsa", &digests).err().as_deref(), Some("locked"));
    }

    // Writes the records test/wallet-host-records.test.cjs opens with
    // the page's own code. Run by hand when the stored format is touched:
    // cargo test --features test-hooks write_records_for_the_page -- --ignored
    #[test]
    #[ignore]
    fn write_records_for_the_page() {
        let v = vectors();
        let mut out = Vec::new();
        for (i, password) in ["a password 12", "pässwörd ünïcode 34"].iter().enumerate() {
            let seed = text(&v["wallets"][i], "seed");
            let wallet = Wallet::default();
            wallet.create(password, seed, None).unwrap();
            let record = wallet.import_key("1ExampleAddress", "an imported key").unwrap();
            out.push(serde_json::json!({ "password": password, "seed": seed, "keys_json": r#"{"1ExampleAddress":"an imported key"}"#, "record": record }));
        }
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/rust-written-vaults.json");
        std::fs::write(path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    }
}
