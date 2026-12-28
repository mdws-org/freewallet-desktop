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
//! Signing happens here. The page sends the unsigned transaction; it is read
//! and checked (tx.rs), the person at the screen is shown what it does in a
//! box the shell draws (approve.rs) and presses Sign, and the signed
//! transaction goes back. "Sign Message" shows its text the same way. A locked
//! wallet with Auto-BTCpay on signs one thing with nobody asked: a BTCpay
//! inside the limits set under the password (autopay.rs).
//!
//! `vault_reveal_seed` and `vault_reveal_key` hand a secret to the page to
//! show in its passphrase and private key dialogs. Each call takes the wallet
//! password, typed for that view, and gives nothing unless it is the password
//! the open wallet was unlocked with.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::address;
use crate::approve::{self, Notice};
use crate::autopay::{self, Limits};
use crate::counterparty::Message;
use crate::sign;
use crate::tx;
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

/// The open wallet, and the file the Auto-BTCpay limits are kept in.
#[derive(Default)]
pub struct Wallet(Mutex<Option<Session>>, OnceLock<PathBuf>);

/// Shows a box and answers whether the person pressed Sign.
pub type Ask<'a> = &'a dyn Fn(&Notice) -> bool;

/// A transaction to sign, as the page sends it.
#[derive(serde::Deserialize)]
pub struct ToSign {
    pub testnet: bool,
    pub index: Option<u32>,
    /// The source address.
    pub address: String,
    pub unsigned: String,
    /// The transactions the inputs spend from, as hex: one for every input.
    #[serde(default)]
    pub parents: Vec<String>,
    pub envelope: Option<tx::Envelope>,
    /// The page's description, shown for a message the wallet does not decode.
    pub page_says: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct SignedTransaction {
    pub transaction: String,
    pub reveal: Option<String>,
}

/// The Auto-BTCpay limits, for the page to show.
#[derive(Serialize)]
pub struct AutopayLimits {
    per_payment: u64,
    per_day: u64,
    spent_today: u64,
}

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
pub struct Imported {
    /// The address the key was filed under.
    address: String,
    /// The record that now holds the key.
    record: String,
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
    /// Where the Auto-BTCpay limits are kept. Set once, when the app starts.
    pub fn keep_limits_in(&self, file: PathBuf) {
        let _ = self.1.set(file);
    }

    fn limits_file(&self) -> Option<&Path> {
        self.1.get().map(PathBuf::as_path)
    }

    fn with<T>(&self, f: impl FnOnce(&mut Option<Session>) -> Result<T, String>) -> Result<T, String> {
        let mut guard = self.0.lock().map_err(|_| "state".to_string())?;
        f(&mut guard)
    }

    /// Open a stored record. A record whose key is weaker than a new one
    /// would be is re-keyed under the same password and returned for the page
    /// to store.
    pub fn open(&self, password: &str, record: &str) -> Result<Opened, String> {
        let opened = vault::open(record, password).map_err(reason)?;
        let account = account_of(&opened.seed_hex)?;
        let imported = imported_map(&opened.imported_json).into_keys().collect();
        let (descriptor, keys, new_record) = if vault::needs_upgrade(&opened.descriptor) {
            let (descriptor, keys) = vault::new_keys(password).map_err(reason)?;
            let written = vault::seal_with(&descriptor, &keys, &opened.seed_hex, &opened.imported_json).map_err(reason)?;
            (descriptor, keys, Some(written))
        } else {
            (opened.descriptor, opened.keys, None)
        };
        self.with(|session| {
            // Auto-BTCpay is on when this wallet's limits file says so: it
            // stays on across an unlock and a restart, for the same wallet only.
            let autopay = self.limits_file().and_then(|file| Limits::load(file, &autopay::file_key(&opened.seed_hex))).is_some_and(|limits| limits.on);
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
        let (descriptor, keys) = vault::new_keys(password).map_err(reason)?;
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
        let (descriptor, keys) = vault::new_keys(new_password).map_err(reason)?;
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

    /// Add a private key as typed: wallet import format, with `p2wpkh:` in
    /// front for its native segwit address. Returns the address it is filed
    /// under, on the network asked for, and the record that now holds it.
    pub fn import_key(&self, typed: &str, testnet: bool) -> Result<Imported, String> {
        let typed = Zeroizing::new(typed.trim().to_string());
        let (wif, segwit) = match typed.strip_prefix("p2wpkh:") {
            Some(rest) => (rest, true),
            None => (typed.as_str(), false),
        };
        let key = sign::key_of_wif(wif).ok_or("malformed")?;
        let public = sign::public_key(&key).ok_or("malformed")?;
        let address = if segwit {
            // A segwit address commits to the compressed key only.
            address::p2wpkh(public.as_slice().try_into().map_err(|_| "malformed")?, testnet)
        } else {
            address::p2pkh(&public, testnet)
        };
        let record = self.rewrite_imported(|map| {
            map.insert(address.clone(), wif.to_string());
        })?;
        Ok(Imported { address, record })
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

    /// Turn Auto-BTCpay on, with its two limits in satoshis: the wallet must
    /// be unlocked and `password` must be its password. The payments already
    /// counted in the last 24 hours stay counted.
    pub fn enable_autopay(&self, password: &str, per_payment: u64, per_day: u64) -> Result<(), String> {
        self.with(|session| {
            let key = autopay::file_key(&confirmed(session, password)?.seed_hex);
            let file = self.limits_file().ok_or("limits")?;
            let mut limits = Limits::new(per_payment, per_day).ok_or("limits")?;
            if let Some(before) = Limits::load(file, &key) {
                limits.signed = before.signed;
            }
            limits.store(file, &key).ok_or("limits")?;
            session.as_mut().ok_or("locked")?.autopay = true;
            Ok(())
        })
    }

    /// Turn Auto-BTCpay off. A locked wallet then keeps no keys.
    pub fn disable_autopay(&self) -> Result<(), String> {
        self.with(|session| {
            if let (Some(s), Some(file)) = (session.as_ref(), self.limits_file()) {
                let key = autopay::file_key(&s.seed_hex);
                if let Some(mut limits) = Limits::load(file, &key) {
                    limits.on = false;
                    limits.store(file, &key).ok_or("limits")?;
                }
            }
            if session.as_ref().is_some_and(|s| !s.unlocked) {
                *session = None;
            } else if let Some(s) = session.as_mut() {
                s.autopay = false;
            }
            Ok(())
        })
    }

    /// The limits and what the last 24 hours used of them, while Auto-BTCpay is on.
    pub fn autopay_limits(&self, now: u64) -> Result<Option<AutopayLimits>, String> {
        self.with(|session| {
            let Some(s) = session.as_ref().filter(|s| s.autopay) else { return Ok(None) };
            let limits = self.limits_file().and_then(|file| Limits::load(file, &autopay::file_key(&s.seed_hex)));
            Ok(limits.map(|l| AutopayLimits { per_payment: l.per_payment, per_day: l.per_day, spent_today: l.spent_since(now) }))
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

    /// The seed as hex, to show as the passphrase: only while unlocked, and
    /// only for the wallet's password.
    pub fn reveal_seed(&self, password: &str) -> Result<String, String> {
        self.with(|session| Ok(confirmed(session, password)?.seed_hex.to_string()))
    }

    /// The private key of one address in wallet import format, to show: an
    /// imported key by its address, or the key at `index` of the account. Only
    /// while unlocked, and only for the wallet's password.
    pub fn reveal_key(&self, password: &str, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<String, String> {
        self.with(|session| {
            confirmed(session, password)?;
            Ok(address_wif(session, testnet, index, address)?.to_string())
        })
    }

    /// The public key of one address as hex: 33 bytes, or 65 for an imported
    /// key whose address is that of the uncompressed form.
    pub fn public_key(&self, testnet: bool, index: Option<u32>, address: Option<&str>) -> Result<String, String> {
        self.with(|session| {
            let key = address_key(session, testnet, index, address)?;
            Ok(hex::encode(sign::public_key(&key).ok_or("malformed")?))
        })
    }

    /// Sign a transaction after reading it. Unlocked, `ask` shows what it does
    /// and nothing is signed unless it answers yes. Locked with Auto-BTCpay
    /// on, nobody is asked: only a BTCpay within both limits is signed, and it
    /// is counted before the signature is made.
    pub fn sign_transaction(&self, ask: Ask, now: u64, request: &ToSign) -> Result<SignedTransaction, String> {
        let (key, unlocked) = self.with(|session| {
            let key = address_key(session, request.testnet, request.index, Some(&request.address))?;
            Ok((key, session.as_ref().is_some_and(|s| s.unlocked)))
        })?;
        let read = tx::read(&key, &request.address, request.testnet, &request.unsigned, &request.parents, request.envelope.as_ref())
            .map_err(|refusal| refusal.code().to_string())?;
        if unlocked {
            if !ask(&approve::transaction(&read, request.page_says.as_deref())) {
                return Err("cancelled".to_string());
            }
            // Locked while the box was open: the answer no longer counts.
            self.with(|session| session.as_ref().filter(|s| s.unlocked).map(|_| ()).ok_or_else(|| "locked".to_string()))?;
        } else {
            if !matches!(read.message, Some(Message::Btcpay { .. })) || read.is_envelope() {
                return Err("locked".to_string());
            }
            self.with(|session| {
                let s = session.as_ref().filter(|s| s.autopay).ok_or("locked")?;
                let file_key = autopay::file_key(&s.seed_hex);
                let file = self.limits_file().ok_or("over-limit")?;
                let mut limits = Limits::load(file, &file_key).ok_or("over-limit")?;
                if !limits.allow(now, read.bitcoin_out()) {
                    return Err("over-limit".to_string());
                }
                limits.store(file, &file_key).ok_or_else(|| "over-limit".to_string())
            })?;
        }
        let signed = tx::sign(&read, &key, || {
            let mut aux = [0u8; 32];
            vault::random(&mut aux).ok().map(|_| aux)
        })
        .map_err(|refusal| refusal.code().to_string())?;
        Ok(SignedTransaction { transaction: signed.transaction, reveal: signed.reveal })
    }

    /// A Bitcoin signed message (base64) for a text, by the key of one
    /// address, once `ask` has shown the text and been answered yes. Never
    /// while locked.
    pub fn sign_message(&self, ask: Ask, testnet: bool, index: Option<u32>, address: Option<&str>, message: &str) -> Result<String, String> {
        let key = self.with(|session| {
            session.as_ref().filter(|s| s.unlocked).ok_or("locked")?;
            address_key(session, testnet, index, address)
        })?;
        let shown = address.map(str::to_string).or_else(|| {
            let public = sign::public_key(&key)?;
            Some(address::p2pkh(&public, testnet))
        });
        if !ask(&approve::message(shown.as_deref().unwrap_or_default(), message)) {
            return Err("cancelled".to_string());
        }
        self.with(|session| session.as_ref().filter(|s| s.unlocked).map(|_| ()).ok_or_else(|| "locked".to_string()))?;
        sign::message(&key, message).ok_or_else(|| "malformed".to_string())
    }
}

/// The unlocked session, once `password` is shown to be the one its keys were
/// derived from. Locked with Auto-BTCpay on is not unlocked.
fn confirmed<'a>(session: &'a Option<Session>, password: &str) -> Result<&'a Session, String> {
    let s = session.as_ref().filter(|s| s.unlocked).ok_or("locked")?;
    if !vault::matches(&s.descriptor, &s.keys, password) {
        return Err("wrong-password".to_string());
    }
    Ok(s)
}

/// The private key of one address in wallet import format, for signing here:
/// an imported key by its address, or the key at `index` of the account.
/// Available while unlocked, and while locked with Auto-BTCpay on.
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
pub fn vault_import_key(wallet: State<'_, Wallet>, key: String, testnet: bool) -> Result<Imported, String> {
    wallet.import_key(&Zeroizing::new(key), testnet)
}

#[tauri::command(async)]
pub fn vault_remove_key(wallet: State<'_, Wallet>, address: String) -> Result<String, String> {
    wallet.remove_key(&address)
}

#[tauri::command(async)]
pub fn vault_lock(wallet: State<'_, Wallet>) -> Result<(), String> {
    wallet.lock()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Turn Auto-BTCpay on (with the wallet password and the two limits, in
/// satoshis) or off.
#[tauri::command(async)]
pub fn vault_set_autopay(wallet: State<'_, Wallet>, on: bool, password: Option<String>, per_payment: Option<u64>, per_day: Option<u64>) -> Result<(), String> {
    if !on {
        return wallet.disable_autopay();
    }
    wallet.enable_autopay(password.as_deref().unwrap_or_default(), per_payment.ok_or("limits")?, per_day.ok_or("limits")?)
}

#[tauri::command(async)]
pub fn vault_autopay_limits(wallet: State<'_, Wallet>) -> Result<Option<AutopayLimits>, String> {
    wallet.autopay_limits(now())
}

#[tauri::command(async)]
pub fn vault_status(wallet: State<'_, Wallet>) -> Result<Status, String> {
    wallet.status()
}

#[tauri::command(async)]
pub fn vault_reveal_seed(wallet: State<'_, Wallet>, password: String) -> Result<String, String> {
    wallet.reveal_seed(&Zeroizing::new(password))
}

#[tauri::command(async)]
pub fn vault_reveal_key(wallet: State<'_, Wallet>, password: String, testnet: bool, index: Option<u32>, address: Option<String>) -> Result<String, String> {
    wallet.reveal_key(&Zeroizing::new(password), testnet, index, address.as_deref())
}

#[tauri::command(async)]
pub fn vault_public_key(wallet: State<'_, Wallet>, testnet: bool, index: Option<u32>, address: Option<String>) -> Result<String, String> {
    wallet.public_key(testnet, index, address.as_deref())
}

/// The label of the one button that means "sign".
const SIGN_BUTTON: &str = "Sign";

/// Whether the answer to the box is a press of the Sign button. Every other
/// answer leaves the transaction unsigned: the other two buttons, a closed
/// window, Escape, and any result the dialog library reports for a box that
/// went away without a button being pressed.
#[cfg_attr(feature = "test-hooks", allow(dead_code))]
fn pressed_sign(answer: &tauri_plugin_dialog::MessageDialogResult) -> bool {
    matches!(answer, tauri_plugin_dialog::MessageDialogResult::Custom(label) if label == SIGN_BUTTON)
}

/// The box the shell draws before it signs. The first button is the one the
/// Return key presses, and it does not sign, so a key held down does not sign.
/// Sign sits in the second place of three because the dialog library reports a
/// box that was closed as a press of its last button.
#[cfg(not(feature = "test-hooks"))]
fn ask_in_a_box(app: &tauri::AppHandle) -> impl Fn(&Notice) -> bool + '_ {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    move |notice: &Notice| {
        let answer = app
            .dialog()
            .message(notice.body.clone())
            .title(notice.title.clone())
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::YesNoCancelCustom("Don't sign".to_string(), SIGN_BUTTON.to_string(), "Cancel".to_string()))
            .blocking_show_with_result();
        pressed_sign(&answer)
    }
}

/// In a test build nobody is at the screen: FW_TEST_APPROVE answers ("sign",
/// anything else cancels), and the text of the box is reported.
#[cfg(feature = "test-hooks")]
fn ask_in_a_box(_app: &tauri::AppHandle) -> impl Fn(&Notice) -> bool + '_ {
    |notice: &Notice| {
        println!("FWTEST box {} | {}", notice.title, notice.body.replace('\n', " | "));
        std::env::var("FW_TEST_APPROVE").is_ok_and(|answer| answer == "sign")
    }
}

#[tauri::command(async)]
pub fn vault_sign_transaction(app: tauri::AppHandle, wallet: State<'_, Wallet>, request: ToSign) -> Result<SignedTransaction, String> {
    wallet.sign_transaction(&ask_in_a_box(&app), now(), &request)
}

#[tauri::command(async)]
pub fn vault_sign_message(app: tauri::AppHandle, wallet: State<'_, Wallet>, testnet: bool, index: Option<u32>, address: Option<String>, message: String) -> Result<String, String> {
    wallet.sign_message(&ask_in_a_box(&app), testnet, index, address.as_deref(), &message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn only_a_press_of_sign_signs() {
        use tauri_plugin_dialog::MessageDialogResult as Answer;
        assert!(pressed_sign(&Answer::Custom("Sign".to_string())));
        for other in [
            Answer::Custom("Don't sign".to_string()),
            Answer::Custom("Cancel".to_string()),
            Answer::Custom("sign".to_string()),
            Answer::Custom(String::new()),
            Answer::Cancel,
            Answer::Ok,
            Answer::Yes,
            Answer::No,
        ] {
            assert!(!pressed_sign(&other), "{other:?} must not sign");
        }
    }

    const VECTORS: &str = include_str!("../tests/data/vault-vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn text<'a>(v: &'a Value, field: &str) -> &'a str {
        v[field].as_str().unwrap()
    }

    /// A limits file of its own for one test.
    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("frogwallet-wallet-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder.join("autopay.json")
    }

    fn sign_vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/sign-vectors.json")).unwrap()
    }

    /// The derivation a record names, as "argon2id m/t/p" or "pbkdf2-sha256 rounds".
    fn stored_kdf(record: &str) -> String {
        let c = &serde_json::from_str::<Value>(record).unwrap()["crypto"];
        match c["kdf"].as_str().unwrap() {
            "argon2id" => format!("argon2id {}/{}/{}", c["m"], c["t"], c["p"]),
            name => format!("{name} {}", c["iter"]),
        }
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
        assert_eq!(wallet.reveal_seed(text(vault, "password")).unwrap(), text(vault, "seed"));

        // The vector record is PBKDF2 at 50,000 rounds: a new one under
        // Argon2id comes back, opens with the same password and holds the same
        // wallet.
        assert_eq!(stored_kdf(text(vault, "record")), "pbkdf2-sha256 50000");
        let upgraded = opened.record.expect("an upgraded record");
        assert_eq!(stored_kdf(&upgraded), "argon2id 65536/3/1");
        let again = Wallet::default();
        let reopened = again.open(text(vault, "password"), &upgraded).unwrap();
        assert!(reopened.record.is_none(), "a record at the default is not written again");
        assert_eq!(again.reveal_seed(text(vault, "password")).unwrap(), text(vault, "seed"));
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
        let password = text(vault, "password");
        assert_eq!(&wallet.reveal_key(password, false, None, Some(address)).unwrap(), wif);
        for c in wallet_vector["children"].as_array().unwrap() {
            let index = c["index"].as_u64().unwrap() as u32;
            assert_eq!(wallet.reveal_key(password, false, Some(index), None).unwrap(), text(c, "wif_mainnet"));
            assert_eq!(wallet.reveal_key(password, true, Some(index), Some("an address that was not imported")).unwrap(), text(c, "wif_testnet"));
        }
        assert_eq!(wallet.reveal_key(password, false, None, Some("an address that was not imported")).err().as_deref(), Some("unknown-address"));
    }

    #[test]
    fn a_secret_is_shown_only_for_the_password_the_wallet_was_unlocked_with() {
        let v = vectors();
        let w = &v["wallets"][3];
        let seed = text(w, "seed");
        let wallet = Wallet::default();
        wallet.create("a password 12", seed, None).unwrap();
        // One imported key beside the wallet's own.
        let signs = sign_vectors();
        let key = text(&signs["keys"][0], "wif_mainnet");
        let made = wallet.import_key(key, false).unwrap();
        let (record, imported) = (made.record, Some(made.address.as_str()));
        for wrong in ["", "a password 1", "a password 12 ", "A password 12", "another password 34"] {
            assert_eq!(wallet.reveal_seed(wrong).err().as_deref(), Some("wrong-password"), "{wrong:?}");
            assert_eq!(wallet.reveal_key(wrong, false, Some(0), None).err().as_deref(), Some("wrong-password"), "{wrong:?}");
            assert_eq!(wallet.reveal_key(wrong, false, None, imported).err().as_deref(), Some("wrong-password"), "{wrong:?}");
        }
        assert_eq!(wallet.reveal_key("a password 12", false, None, imported).unwrap(), key);
        assert_eq!(wallet.reveal_seed("a password 12").unwrap(), seed);
        assert_eq!(wallet.reveal_key("a password 12", false, Some(0), None).unwrap(), text(&w["children"][0], "wif_mainnet"));

        // After a change of password only the new one shows anything.
        wallet.set_password("a password 12", "another password 34", &record).unwrap();
        assert_eq!(wallet.reveal_seed("a password 12").err().as_deref(), Some("wrong-password"));
        assert_eq!(wallet.reveal_key("a password 12", false, Some(0), None).err().as_deref(), Some("wrong-password"));
        assert_eq!(wallet.reveal_key("a password 12", false, None, imported).err().as_deref(), Some("wrong-password"));
        assert_eq!(wallet.reveal_seed("another password 34").unwrap(), seed);
        assert_eq!(wallet.reveal_key("another password 34", false, Some(0), None).unwrap(), text(&w["children"][0], "wif_mainnet"));
        assert_eq!(wallet.reveal_key("another password 34", false, None, imported).unwrap(), key);

        // Locked, the right password shows nothing either, Auto-BTCpay on or off.
        wallet.keep_limits_in(scratch("views"));
        wallet.enable_autopay("another password 34", 1_000_000, 5_000_000).unwrap();
        wallet.lock().unwrap();
        assert_eq!(wallet.reveal_seed("another password 34").err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_key("another password 34", false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_key("another password 34", false, None, imported).err().as_deref(), Some("locked"));
        assert!(wallet.public_key(false, None, imported).is_ok(), "Auto-BTCpay still signs with an imported key");
        assert!(wallet.public_key(false, Some(0), None).is_ok(), "Auto-BTCpay still signs");
        wallet.disable_autopay().unwrap();
        assert_eq!(wallet.reveal_key("another password 34", false, Some(0), None).err().as_deref(), Some("locked"));
    }

    #[test]
    fn an_imported_key_is_filed_under_the_address_the_2_2_1_release_gave_it() {
        let v = vectors();
        let signs = sign_vectors();
        let imports: Value = serde_json::from_str(include_str!("../tests/data/import-vectors.json")).unwrap();
        let wallet = Wallet::default();
        wallet.create("a password 12", text(&v["wallets"][1], "seed"), None).unwrap();
        let (mut filed, mut refused) = (Vec::new(), 0);
        for c in imports["cases"].as_array().unwrap() {
            let k = &signs["keys"][c["key"].as_u64().unwrap() as usize];
            let wif = text(k, &format!("wif_{}", text(c, "wif")));
            let (prefix, testnet) = (c["prefix"].as_bool().unwrap(), text(c, "network") == "testnet");
            // As typed, with the space and line end a pasted key can carry.
            let typed = format!("  {}{wif}\n", if prefix { "p2wpkh:" } else { "" });
            if prefix && !k["compressed"].as_bool().unwrap() {
                // The release filed this under a segwit address made from the
                // uncompressed key, which no standard transaction can spend from.
                assert_eq!(wallet.import_key(&typed, testnet).err().as_deref(), Some("malformed"));
                refused += 1;
                continue;
            }
            let made = wallet.import_key(&typed, testnet).unwrap();
            assert_eq!(made.address, text(c, "address"), "key {} {} prefix {prefix} on {}", c["key"], text(c, "wif"), text(c, "network"));
            assert_eq!(wallet.reveal_key("a password 12", testnet, None, Some(&made.address)).unwrap(), wif, "kept without the prefix");
            assert_eq!(wallet.public_key(testnet, None, Some(&made.address)).unwrap(), text(k, "public_key"));
            // And it signs by that address, as the page's libraries sign with that key.
            let expected = sign::message(&sign::key_of_wif(wif).unwrap(), "by this address").unwrap();
            assert_eq!(wallet.sign_message(&|_| true, testnet, None, Some(&made.address), "by this address").unwrap(), expected);
            filed.push(made.address);
        }
        assert_eq!((filed.len(), refused), (56, 8));
        filed.sort();
        filed.dedup();
        assert_eq!(filed.len(), 6 * 4 + 2 * 2, "each key has one address per network and form");

        // The last record written holds every key filed, and nothing else.
        let k = &signs["keys"][0];
        let last = wallet.import_key(text(k, "wif_mainnet"), false).unwrap();
        let check = Wallet::default();
        assert_eq!(check.open("a password 12", &last.record).unwrap().imported, filed);
        // Text that is not a key is refused and stores nothing: an address, a
        // key with another prefix, a key with a wrong checksum.
        let damaged = text(k, "wif_mainnet").replacen(|c: char| c.is_ascii_digit(), "A", 1);
        for bad in ["", "p2wpkh:", "not a key", text(k, "address_mainnet"), &format!("p2pkh:{}", text(k, "wif_mainnet")), &damaged] {
            assert_eq!(wallet.import_key(bad, false).err().as_deref(), Some("malformed"), "{bad:?}");
        }
        let after = wallet.import_key(text(k, "wif_mainnet"), false).unwrap();
        assert_eq!(Wallet::default().open("a password 12", &after.record).unwrap().imported, filed);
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
        assert_eq!(stored_kdf(&record), "argon2id 65536/3/1");

        // The current password must open the stored record.
        assert_eq!(wallet.set_password("not the password", "another password 34", &record).err().as_deref(), Some("wrong-password"));
        let changed = wallet.set_password("a password 12", "another password 34", &record).unwrap();
        assert_eq!(Wallet::default().open("a password 12", &changed).err().as_deref(), Some("wrong-password"));
        assert!(Wallet::default().open("a password 12", &record).is_ok(), "the first record still opens with the first password");

        let signs = sign_vectors();
        let key = &signs["keys"][0];
        let with_key = wallet.import_key(text(key, "wif_mainnet"), false).unwrap();
        assert_eq!(with_key.address, text(key, "address_mainnet"));
        let check = Wallet::default();
        let opened = check.open("another password 34", &with_key.record).unwrap();
        assert_eq!(opened.imported, vec![with_key.address.clone()]);
        assert_eq!(check.reveal_seed("another password 34").unwrap(), seed);
        assert_eq!(check.reveal_key("another password 34", false, None, Some(&with_key.address)).unwrap(), text(key, "wif_mainnet"));

        // Removing the key gives a record without it; the seed is untouched.
        let without = wallet.remove_key(&with_key.address).unwrap();
        let check = Wallet::default();
        assert!(check.open("another password 34", &without).unwrap().imported.is_empty());
        assert_eq!(check.reveal_seed("another password 34").unwrap(), seed);

        // A wallet carried over from the legacy format brings its keys.
        let carried = Wallet::default();
        let opened = carried.create("a password 12", seed, Some(r#"{"1Carried":"a carried key"}"#)).unwrap();
        assert_eq!(opened.imported, vec!["1Carried".to_string()]);
        let check = Wallet::default();
        check.open("a password 12", &opened.record.unwrap()).unwrap();
        assert_eq!(check.reveal_key("a password 12", false, None, Some("1Carried")).unwrap(), "a carried key");
    }

    #[test]
    fn a_locked_wallet_gives_nothing_unless_auto_btcpay_is_on() {
        let v = vectors();
        let seed = text(&v["wallets"][4], "seed");
        let wallet = Wallet::default();
        let file = scratch("locked");
        wallet.keep_limits_in(file.clone());
        assert_eq!(wallet.reveal_seed("a password 12").err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("a password 12", "x", "{}").err().as_deref(), Some("locked"));
        assert_eq!(wallet.enable_autopay("a password 12", 1_000_000, 5_000_000).err().as_deref(), Some("locked"));

        wallet.create("a password 12", seed, None).unwrap();
        wallet.lock().unwrap();
        assert!(!wallet.status().unwrap().unlocked);
        assert_eq!(wallet.reveal_seed("a password 12").err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_key("a password 12", false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.public_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.import_key(text(&sign_vectors()["keys"][0], "wif_mainnet"), false).err().as_deref(), Some("locked"));
        assert_eq!(wallet.remove_key("a").err().as_deref(), Some("locked"));
        assert_eq!(wallet.enable_autopay("a password 12", 1_000_000, 5_000_000).err().as_deref(), Some("locked"));

        // Turning Auto-BTCpay on takes the password and two limits that make sense.
        let record = wallet.create("a password 12", seed, None).unwrap().record.unwrap();
        assert_eq!(wallet.enable_autopay("not the password", 1_000_000, 5_000_000).err().as_deref(), Some("wrong-password"));
        assert_eq!(wallet.enable_autopay("a password 12", 0, 5_000_000).err().as_deref(), Some("limits"));
        assert_eq!(wallet.enable_autopay("a password 12", 5_000_001, 5_000_000).err().as_deref(), Some("limits"));
        assert!(!wallet.status().unwrap().autopay && !file.exists());
        assert!(wallet.autopay_limits(0).unwrap().is_none());

        // On: keys for signing stay after a lock, the seed does not come out.
        wallet.enable_autopay("a password 12", 1_000_000, 5_000_000).unwrap();
        let limits = wallet.autopay_limits(1_800_000_000).unwrap().unwrap();
        assert_eq!((limits.per_payment, limits.per_day, limits.spent_today), (1_000_000, 5_000_000, 0));
        wallet.lock().unwrap();
        let status = wallet.status().unwrap();
        assert!(!status.unlocked && status.autopay);
        assert!(wallet.public_key(false, Some(0), None).is_ok());
        assert_eq!(wallet.reveal_key("a password 12", false, Some(0), None).err().as_deref(), Some("locked"));
        assert_eq!(wallet.import_key(text(&sign_vectors()["keys"][0], "wif_mainnet"), false).err().as_deref(), Some("locked"));
        assert_eq!(wallet.remove_key("a").err().as_deref(), Some("locked"));
        assert_eq!(wallet.reveal_seed("a password 12").err().as_deref(), Some("locked"));
        assert_eq!(wallet.set_password("a password 12", "x", &record).err().as_deref(), Some("locked"));
        assert_eq!(wallet.enable_autopay("a password 12", 9_000_000, 9_000_000).err().as_deref(), Some("locked"), "the limits do not change while locked");

        // Unlocking again keeps Auto-BTCpay on; turning it off while locked drops the keys.
        assert!(wallet.open("a password 12", &record).unwrap().autopay);
        assert!(wallet.status().unwrap().autopay);
        wallet.lock().unwrap();
        wallet.disable_autopay().unwrap();
        assert_eq!(wallet.public_key(false, Some(0), None).err().as_deref(), Some("locked"));
        assert!(!wallet.status().unwrap().autopay);
        assert!(!wallet.open("a password 12", &record).unwrap().autopay, "off stays off at the next unlock");

        // On again, it is on after the app starts again: the next unlock of
        // this wallet finds it in the limits file. Another wallet does not.
        wallet.enable_autopay("a password 12", 1_000_000, 5_000_000).unwrap();
        let restarted = Wallet::default();
        restarted.keep_limits_in(file.clone());
        assert!(!restarted.status().unwrap().autopay, "nothing is kept before the first unlock");
        assert!(restarted.open("a password 12", &record).unwrap().autopay);
        restarted.lock().unwrap();
        assert!(restarted.public_key(false, Some(0), None).is_ok());
        let other = Wallet::default().create("a password 12", text(&v["wallets"][5], "seed"), None).unwrap().record.unwrap();
        assert!(!wallet.open("a password 12", &other).unwrap().autopay);
        assert!(!wallet.status().unwrap().autopay);
        wallet.lock().unwrap();
        assert_eq!(wallet.public_key(false, Some(0), None).err().as_deref(), Some("locked"));
        // Without a place for the limits, it cannot be turned on.
        let nowhere = Wallet::default();
        nowhere.create("a password 12", seed, None).unwrap();
        assert_eq!(nowhere.enable_autopay("a password 12", 1_000_000, 5_000_000).err().as_deref(), Some("limits"));
    }

    /// A wallet, the key of its first address, that key's Segwit address and its script.
    fn signing_wallet(name: &str) -> (Wallet, sign::Key, String, String, PathBuf) {
        let v = vectors();
        let w = &v["wallets"][0];
        let wallet = Wallet::default();
        let file = scratch(name);
        wallet.keep_limits_in(file.clone());
        wallet.create("a password 12", text(w, "seed"), None).unwrap();
        let key = sign::key_of_wif(text(&w["children"][0], "wif_mainnet")).unwrap();
        let (address, script) = tx::tests::own_segwit(&key);
        (wallet, key, address, script, file)
    }

    fn request(address: &str, unsigned: String, parents: Vec<String>) -> ToSign {
        ToSign { testnet: false, index: Some(0), address: address.to_string(), unsigned, parents, envelope: None, page_says: None }
    }

    /// A BTCpay that pays `pay` satoshis with a fee of 10,000.
    fn btcpay(key: &sign::Key, address: &str, script: &str, pay: u64) -> ToSign {
        let message = [&[11u8][..], &[0xaa; 32], &[0xbb; 32]].concat();
        let outputs = vec![tx::tests::out(pay, tx::tests::STRANGER), tx::tests::data_output(key, &message), tx::tests::out(1_000_000 - pay - 10_000, script)];
        let (unsigned, parents) = tx::tests::spending(key, outputs);
        request(address, unsigned, parents)
    }

    #[test]
    fn a_transaction_is_signed_only_after_the_box_is_answered_yes() {
        use std::cell::RefCell;
        let (wallet, key, address, script, _) = signing_wallet("box");
        let (unsigned, parents) = tx::tests::spending(&key, vec![tx::tests::out(50_000, tx::tests::STRANGER), tx::tests::out(949_000, &script)]);
        let payment = request(&address, unsigned.clone(), parents.clone());
        let shown: RefCell<Vec<Notice>> = RefCell::new(Vec::new());
        let answer = |yes: bool| {
            let shown = &shown;
            move |notice: &Notice| {
                shown.borrow_mut().push(notice.clone());
                yes
            }
        };

        // No: nothing is signed. The box said what the transaction does.
        assert_eq!(wallet.sign_transaction(&answer(false), 0, &payment).err().as_deref(), Some("cancelled"));
        let expected = format!(
            "From: {address}\nBitcoin payment, with no Counterparty data.\n\nBitcoin out: 0.00050000 BTC to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\nFee: 0.00001000 BTC\nChange: 0.00949000 BTC back to your address"
        );
        assert_eq!(*shown.borrow(), vec![Notice { title: "Sign this transaction?".to_string(), body: expected }]);

        // Yes: the transaction that was shown, signed by the key of the address.
        let signed = wallet.sign_transaction(&answer(true), 0, &payment).unwrap();
        let read = tx::read(&key, &address, false, &unsigned, &parents, None).unwrap();
        assert_eq!(signed.transaction, tx::sign(&read, &key, || Some([7; 32])).unwrap().transaction);
        assert_eq!(signed.reveal, None);
        assert_eq!(shown.borrow().len(), 2);

        // A transaction that is refused is refused before anyone is asked.
        let unknown = tx::tests::spending(&key, vec![tx::tests::data_output(&key, &[99, 1, 2, 3]), tx::tests::out(999_000, &script)]);
        assert_eq!(wallet.sign_transaction(&answer(true), 0, &request(&address, unknown.0, unknown.1)).err().as_deref(), Some("unknown-data"));
        assert_eq!(wallet.sign_transaction(&answer(true), 0, &request(&address, unsigned.clone(), Vec::new())).err().as_deref(), Some("parent-mismatch"));
        let mut elsewhere = request(&address, unsigned.clone(), parents.clone());
        elsewhere.index = Some(1);
        assert_eq!(wallet.sign_transaction(&answer(true), 0, &elsewhere).err().as_deref(), Some("not-your-address"));
        assert_eq!(shown.borrow().len(), 2);

        // Locked while the box was open: the yes does not count.
        let locks = |_: &Notice| {
            wallet.lock().unwrap();
            true
        };
        assert_eq!(wallet.sign_transaction(&locks, 0, &payment).err().as_deref(), Some("locked"));
        // Locked: nobody is asked and nothing is signed.
        assert_eq!(wallet.sign_transaction(&answer(true), 0, &payment).err().as_deref(), Some("locked"));
        assert_eq!(wallet.sign_message(&answer(true), false, Some(0), None, "m").err().as_deref(), Some("locked"));
        assert_eq!(shown.borrow().len(), 2);
    }

    #[test]
    fn the_box_shows_a_classic_send_every_payment_and_an_envelope_once() {
        use std::cell::RefCell;
        let (wallet, key, address, script, _) = signing_wallet("box-kinds");
        let shown: RefCell<Vec<Notice>> = RefCell::new(Vec::new());
        let yes = |notice: &Notice| {
            shown.borrow_mut().push(notice.clone());
            true
        };
        let stranger = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

        // A classic send: 5 base units of XCP (asset id 1) to the address of the first output.
        let classic = [&[0u8, 0, 0, 0][..], &1u64.to_be_bytes(), &5u64.to_be_bytes()].concat();
        let (unsigned, parents) = tx::tests::spending(&key, vec![tx::tests::out(600, tx::tests::STRANGER), tx::tests::data_output(&key, &classic), tx::tests::out(998_400, &script)]);
        wallet.sign_transaction(&yes, 0, &request(&address, unsigned, parents)).unwrap();
        assert_eq!(
            shown.borrow()[0].body,
            format!("From: {address}\nSends: 0.00000005 XCP\nTo: {stranger}\n\nBitcoin out: 0.00000600 BTC to {stranger}\nFee: 0.00001000 BTC\nChange: 0.00998400 BTC back to your address")
        );

        // Two payments: each has its own line.
        let other = format!("0014{}", "22".repeat(20));
        let (unsigned, parents) = tx::tests::spending(&key, vec![tx::tests::out(50_000, tx::tests::STRANGER), tx::tests::out(30_000, &other), tx::tests::out(919_000, &script)]);
        wallet.sign_transaction(&yes, 0, &request(&address, unsigned, parents)).unwrap();
        let body = shown.borrow()[1].body.clone();
        let out_lines: Vec<&str> = body.lines().filter(|line| line.starts_with("Bitcoin out: ")).collect();
        assert_eq!(out_lines.len(), 2, "{body}");
        assert_eq!(out_lines[0], format!("Bitcoin out: 0.00050000 BTC to {stranger}"));
        assert!(out_lines[1].starts_with("Bitcoin out: 0.00030000 BTC to bc1q") && !out_lines[1].ends_with(stranger), "{body}");

        // An envelope: one box for the commit and the reveal, and both come back signed.
        let (commit, parents, envelope) = tx::tests::enveloped(&key, &[30, 1, 2]);
        let mut both = request(&address, commit, parents);
        both.envelope = Some(envelope);
        let signed = wallet.sign_transaction(&yes, 0, &both).unwrap();
        assert_eq!(shown.borrow().len(), 3);
        assert!(shown.borrow()[2].body.ends_with("\n\nThis signs two transactions: a commit, and the reveal that spends it."), "{}", shown.borrow()[2].body);
        assert!(signed.reveal.is_some_and(|reveal| reveal != both.envelope.as_ref().unwrap().reveal));
        assert_ne!(signed.transaction, both.unsigned);
    }

    #[test]
    fn a_message_is_signed_only_after_its_text_is_shown_and_answered_yes() {
        use std::cell::RefCell;
        let (wallet, key, _, _, _) = signing_wallet("message");
        let legacy = text(&vectors()["wallets"][0]["children"][0], "address_mainnet").to_string();
        let shown: RefCell<Vec<Notice>> = RefCell::new(Vec::new());
        let answer = |yes: bool| {
            let shown = &shown;
            move |notice: &Notice| {
                shown.borrow_mut().push(notice.clone());
                yes
            }
        };
        assert_eq!(wallet.sign_message(&answer(false), false, Some(0), Some(&legacy), "I agree to nothing").err().as_deref(), Some("cancelled"));
        assert_eq!(wallet.sign_message(&answer(true), false, Some(0), Some(&legacy), "I agree to nothing").unwrap(), sign::message(&key, "I agree to nothing").unwrap());
        assert_eq!(shown.borrow().len(), 2);
        assert_eq!(shown.borrow()[0], approve::message(&legacy, "I agree to nothing"));
        // With no address given, the box names the legacy address of the key.
        wallet.sign_message(&answer(true), false, Some(0), None, "m").unwrap();
        assert!(shown.borrow()[2].body.starts_with(&format!("With: {legacy}\n")));
        assert_eq!(wallet.sign_message(&answer(true), false, None, Some("1NotInThisWallet"), "m").err().as_deref(), Some("unknown-address"));
        // Locked while the box was open: the yes does not count.
        wallet.enable_autopay("a password 12", 100_000, 250_000).unwrap();
        let locks = |_: &Notice| {
            wallet.lock().unwrap();
            true
        };
        assert_eq!(wallet.sign_message(&locks, false, Some(0), Some(&legacy), "m").err().as_deref(), Some("locked"));
        // Locked with Auto-BTCpay on, a message is still not signed.
        assert_eq!(wallet.sign_message(&answer(true), false, Some(0), Some(&legacy), "m").err().as_deref(), Some("locked"));
        assert_eq!(shown.borrow().len(), 3);
    }

    #[test]
    fn locked_with_auto_btcpay_on_only_a_btcpay_inside_the_limits_is_signed() {
        let (wallet, key, address, script, file) = signing_wallet("autopay");
        let nobody = |_: &Notice| -> bool { panic!("nobody is asked while the wallet is locked") };
        let now = 1_800_000_000;
        wallet.enable_autopay("a password 12", 100_000, 250_000).unwrap();
        wallet.lock().unwrap();

        // Not a BTCpay: a payment, another Counterparty message, an envelope.
        let (unsigned, parents) = tx::tests::spending(&key, vec![tx::tests::out(50_000, tx::tests::STRANGER), tx::tests::out(949_000, &script)]);
        assert_eq!(wallet.sign_transaction(&nobody, now, &request(&address, unsigned, parents)).err().as_deref(), Some("locked"));
        let broadcast = tx::tests::spending(&key, vec![tx::tests::data_output(&key, &[30, 1, 2, 3]), tx::tests::out(999_000, &script)]);
        assert_eq!(wallet.sign_transaction(&nobody, now, &request(&address, broadcast.0, broadcast.1)).err().as_deref(), Some("locked"));

        // A BTCpay in a Taproot envelope, small enough for the limits.
        let (commit, parents, envelope) = tx::tests::enveloped(&key, &[&[11u8][..], &[0xaa; 32], &[0xbb; 32]].concat());
        let mut enveloped = request(&address, commit, parents);
        enveloped.envelope = Some(envelope);
        assert_eq!(wallet.sign_transaction(&nobody, now, &enveloped).err().as_deref(), Some("locked"));

        // A BTCpay counts as its payment plus its fee. 90,000 + 10,000 is at
        // the limit for one payment; one satoshi more is over it.
        assert_eq!(wallet.sign_transaction(&nobody, now, &btcpay(&key, &address, &script, 90_001)).err().as_deref(), Some("over-limit"));
        let first = wallet.sign_transaction(&nobody, now, &btcpay(&key, &address, &script, 90_000)).unwrap();
        let paid = btcpay(&key, &address, &script, 90_000);
        let read = tx::read(&key, &address, false, &paid.unsigned, &paid.parents, None).unwrap();
        assert_eq!(first.transaction, tx::sign(&read, &key, || Some([7; 32])).unwrap().transaction);
        // The second fits in the 24 hours; the third would pass 250,000.
        wallet.sign_transaction(&nobody, now + 60, &btcpay(&key, &address, &script, 90_000)).unwrap();
        assert_eq!(wallet.sign_transaction(&nobody, now + 120, &btcpay(&key, &address, &script, 40_001)).err().as_deref(), Some("over-limit"));
        wallet.sign_transaction(&nobody, now + 120, &btcpay(&key, &address, &script, 40_000)).unwrap();
        assert_eq!(wallet.sign_transaction(&nobody, now + 180, &btcpay(&key, &address, &script, 1_000)).err().as_deref(), Some("over-limit"));
        // A refused payment was not counted, and a transaction that is refused
        // for what it is does not count either.
        assert_eq!(wallet.autopay_limits(now + 180).unwrap().unwrap().spent_today, 250_000);
        // 24 hours after the first payment there is room again.
        wallet.sign_transaction(&nobody, now + autopay::DAY, &btcpay(&key, &address, &script, 90_000)).unwrap();

        // What was paid is still counted after the app starts again.
        let record = {
            let fresh = Wallet::default();
            fresh.create("a password 12", text(&vectors()["wallets"][0], "seed"), None).unwrap().record.unwrap()
        };
        let restarted = Wallet::default();
        restarted.keep_limits_in(file.clone());
        restarted.open("a password 12", &record).unwrap();
        restarted.lock().unwrap();
        assert_eq!(restarted.sign_transaction(&nobody, now + autopay::DAY + 1, &btcpay(&key, &address, &script, 90_000)).err().as_deref(), Some("over-limit"));

        // New limits under the password keep what was already paid.
        wallet.open("a password 12", &record).unwrap();
        wallet.enable_autopay("a password 12", 100_000, 1_000_000).unwrap();
        assert_eq!(wallet.autopay_limits(now + autopay::DAY + 1).unwrap().unwrap().spent_today, 250_000);
        wallet.lock().unwrap();
        wallet.sign_transaction(&nobody, now + autopay::DAY + 1, &btcpay(&key, &address, &script, 90_000)).unwrap();

        // A limits file that was edited, or is gone, allows nothing.
        let text_of_file = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text_of_file.replace("\"per_day\":1000000", "\"per_day\":9000000")).unwrap();
        assert_ne!(std::fs::read_to_string(&file).unwrap(), text_of_file);
        assert_eq!(wallet.sign_transaction(&nobody, now + autopay::DAY + 2, &btcpay(&key, &address, &script, 1_000)).err().as_deref(), Some("over-limit"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(wallet.sign_transaction(&nobody, now + autopay::DAY + 2, &btcpay(&key, &address, &script, 1_000)).err().as_deref(), Some("over-limit"));
        // Off: locked means locked.
        wallet.disable_autopay().unwrap();
        assert_eq!(wallet.sign_transaction(&nobody, now + autopay::DAY + 2, &btcpay(&key, &address, &script, 1_000)).err().as_deref(), Some("locked"));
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
            let key = &sign_vectors()["keys"][i];
            let made = wallet.import_key(text(key, "wif_mainnet"), false).unwrap();
            let keys_json = serde_json::json!({ made.address.clone(): text(key, "wif_mainnet") }).to_string();
            out.push(serde_json::json!({ "password": password, "seed": seed, "keys_json": keys_json, "record": made.record }));
        }
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/rust-written-vaults.json");
        std::fs::write(path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    }
}
