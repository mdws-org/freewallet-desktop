//! The open wallet, held on this side of the bridge.
//!
//! The page sends a password and the stored record; this opens the record
//! (vault.rs), keeps the seed, the imported keys and the record's keys here,
//! and answers with what the page needs to show addresses: the public key and
//! chain code of the account node, and the addresses of the imported keys. The
//! page gets back a record only when one has to be stored: after a create, a
//! password change, a key import, or a re-key at a higher round count.
//!
//! `vault_reveal_seed` and `vault_reveal_key` hand a secret to the page. The
//! page still signs and still shows the passphrase and private keys, so it
//! asks for one when it needs it and drops it afterwards.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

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
            let autopay = session.as_ref().is_some_and(|s| s.autopay);
            *session = Some(Session {
                descriptor,
                keys,
                seed_hex: opened.seed_hex,
                imported_json: opened.imported_json,
                unlocked: true,
                autopay,
            });
            Ok(Opened { account, imported, record: new_record })
        })
    }

    /// Make a new wallet from a seed and a password, and open it.
    pub fn create(&self, password: &str, seed_hex: &str) -> Result<Opened, String> {
        if password.is_empty() || !vault::valid_seed(seed_hex) {
            return Err("malformed".to_string());
        }
        let seed_hex = Zeroizing::new(seed_hex.to_ascii_lowercase());
        let account = account_of(&seed_hex)?;
        let (descriptor, keys) = vault::new_keys(password, vault::DEFAULT_ITERATIONS).map_err(reason)?;
        let record = vault::seal_with(&descriptor, &keys, &seed_hex, "{}").map_err(reason)?;
        self.with(|session| {
            *session = Some(Session {
                descriptor,
                keys,
                seed_hex,
                imported_json: Zeroizing::new("{}".to_string()),
                unlocked: true,
                autopay: false,
            });
            Ok(Opened { account, imported: Vec::new(), record: Some(record) })
        })
    }

    /// Re-write the open wallet under a new password. The caller has verified
    /// the current one by opening the wallet with it.
    pub fn set_password(&self, new_password: &str) -> Result<String, String> {
        if new_password.is_empty() {
            return Err("malformed".to_string());
        }
        self.with(|session| {
            let s = session.as_mut().filter(|s| s.unlocked).ok_or("locked")?;
            let (descriptor, keys) = vault::new_keys(new_password, vault::DEFAULT_ITERATIONS).map_err(reason)?;
            let record = vault::seal_with(&descriptor, &keys, &s.seed_hex, &s.imported_json).map_err(reason)?;
            s.descriptor = descriptor;
            s.keys = keys;
            Ok(record)
        })
    }

    /// Add an imported private key and return the record that now holds it.
    pub fn import_key(&self, address: &str, wif: &str) -> Result<String, String> {
        if address.is_empty() || wif.is_empty() {
            return Err("malformed".to_string());
        }
        self.with(|session| {
            let s = session.as_mut().filter(|s| s.unlocked).ok_or("locked")?;
            let mut map = imported_map(&s.imported_json);
            map.insert(address.to_string(), wif.to_string());
            let json = Zeroizing::new(serde_json::to_string(&map).map_err(|_| "malformed")?);
            let record = vault::seal_with(&s.descriptor, &s.keys, &s.seed_hex, &json).map_err(reason)?;
            s.imported_json = json;
            Ok(record)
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
        self.with(|session| {
            let s = session.as_ref().filter(|s| s.unlocked || s.autopay).ok_or("locked")?;
            if let Some(wif) = address.and_then(|a| imported_map(&s.imported_json).remove(a)) {
                return Ok(wif);
            }
            let index = index.ok_or("unknown-address")?;
            let node = vault::account(&s.seed_hex).ok_or("malformed")?;
            Ok(node.address_wif(index, testnet).ok_or("malformed")?.to_string())
        })
    }
}

#[tauri::command(async)]
pub fn vault_open(wallet: State<'_, Wallet>, password: String, record: String) -> Result<Opened, String> {
    wallet.open(&password, &record)
}

#[tauri::command(async)]
pub fn vault_create(wallet: State<'_, Wallet>, password: String, seed_hex: String) -> Result<Opened, String> {
    wallet.create(&password, &seed_hex)
}

#[tauri::command(async)]
pub fn vault_set_password(wallet: State<'_, Wallet>, new_password: String) -> Result<String, String> {
    wallet.set_password(&new_password)
}

#[tauri::command(async)]
pub fn vault_import_key(wallet: State<'_, Wallet>, address: String, wif: String) -> Result<String, String> {
    wallet.import_key(&address, &wif)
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
        assert!(wallet.create("", seed).is_err());
        assert!(wallet.create("a password 12", "zz").is_err());

        let created = wallet.create("a password 12", seed).unwrap();
        assert_eq!(created.account.public_key, text(wallet_vector, "account_pubkey"));
        let record = created.record.unwrap();
        assert_eq!(stored_iter(&record), 600_000);

        let changed = wallet.set_password("another password 34").unwrap();
        assert_eq!(Wallet::default().open("a password 12", &changed).err().as_deref(), Some("wrong-password"));
        assert_eq!(Wallet::default().open("a password 12", &record).err(), None, "the first record still opens with the first password");

        let with_key = wallet.import_key("1ExampleAddress", "an imported key").unwrap();
        let check = Wallet::default();
        let opened = check.open("another password 34", &with_key).unwrap();
        assert_eq!(opened.imported, vec!["1ExampleAddress".to_string()]);
        assert_eq!(check.reveal_seed().unwrap(), seed);
        assert_eq!(check.reveal_key(false, None, Some("1ExampleAddress")).unwrap(), "an imported key");
    }

    #[test]
    fn a_locked_wallet_gives_nothing_unless_auto_btcpay_is_on() {
        let v = vectors();
        let seed = text(&v["wallets"][4], "seed");
        let wallet = Wallet::default();
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("x").err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_autopay(true).err().as_deref(), Some("locked"));

        wallet.create("a password 12", seed).unwrap();
        wallet.lock().unwrap();
        assert!(!wallet.status().unwrap().unlocked);
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.import_key("a", "b").err().as_deref(), Some("locked"));

        // Auto-BTCpay: keys for signing stay after a lock, the seed does not come out.
        let record = wallet.create("a password 12", seed).unwrap().record.unwrap();
        wallet.set_autopay(true).unwrap();
        wallet.lock().unwrap();
        let status = wallet.status().unwrap();
        assert!(!status.unlocked && status.autopay);
        assert!(wallet.reveal_key(false, Some(0), None).is_ok());
        assert_eq!(wallet.reveal_seed().err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("x").err().as_deref(), Some("locked"));

        // Unlocking again keeps Auto-BTCpay on; turning it off while locked drops the keys.
        wallet.open("a password 12", &record).unwrap();
        assert!(wallet.status().unwrap().autopay);
        wallet.lock().unwrap();
        wallet.set_autopay(false).unwrap();
        assert_eq!(wallet.reveal_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert!(!wallet.status().unwrap().autopay);
    }
}
