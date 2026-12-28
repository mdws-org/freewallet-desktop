//! The limits Auto-BTCpay signs within while the wallet is locked.
//!
//! With Auto-BTCpay on, the wallet pays the bitcoin side of an order match
//! with nobody at the screen. Two limits, set under the wallet password, bound
//! what that can cost: the most for one payment, and the most in any 24 hours.
//! The limits and the payments of the last 24 hours are kept in a file in the
//! app's data folder, not in the page's storage, so a script in the page
//! cannot put back an older copy. The file carries an HMAC under a key made
//! from the wallet seed: a file that was edited, or that belongs to another
//! wallet, counts as no file.

use std::path::Path;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Seconds in the window the daily limit covers.
pub const DAY: u64 = 24 * 60 * 60;
/// The most that can ever be set: all the bitcoin there will be.
const MOST: u64 = 2_100_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub on: bool,
    /// Satoshis: the most for one payment, and for all payments in 24 hours.
    pub per_payment: u64,
    pub per_day: u64,
    /// Payments signed while locked: the time in seconds, and satoshis.
    pub signed: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    limits: Limits,
    mac: String,
}

/// The key the file's HMAC is made with, from the wallet seed.
pub fn file_key(seed_hex: &str) -> [u8; 32] {
    Sha256::new().chain_update(b"frogwallet auto-btcpay limits v1").chain_update(seed_hex.as_bytes()).finalize().into()
}

fn mac_of(key: &[u8; 32], limits: &Limits) -> Option<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(&serde_json::to_vec(limits).ok()?);
    Some(mac.finalize().into_bytes().to_vec())
}

impl Limits {
    /// New limits. `None` unless one payment is more than nothing and fits in a day.
    pub fn new(per_payment: u64, per_day: u64) -> Option<Limits> {
        (per_payment > 0 && per_payment <= per_day && per_day <= MOST).then(|| Limits { on: true, per_payment, per_day, signed: Vec::new() })
    }

    /// What was signed in the 24 hours before `now`. A payment dated after
    /// `now` counts too: a clock set back must not empty the total.
    pub fn spent_since(&self, now: u64) -> u64 {
        self.signed.iter().filter(|(time, _)| *time > now.saturating_sub(DAY)).fold(0u64, |sum, (_, sats)| sum.saturating_add(*sats))
    }

    /// Count a payment of `sats` at `now` if both limits allow it.
    pub fn allow(&mut self, now: u64, sats: u64) -> bool {
        if !self.on || sats > self.per_payment || self.spent_since(now).saturating_add(sats) > self.per_day {
            return false;
        }
        self.signed.retain(|(time, _)| *time > now.saturating_sub(DAY));
        self.signed.push((now, sats));
        true
    }

    /// The limits in `path`, when the file is whole and was written for this key.
    pub fn load(path: &Path, key: &[u8; 32]) -> Option<Limits> {
        let stored: Stored = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
        mac.update(&serde_json::to_vec(&stored.limits).ok()?);
        mac.verify_slice(&hex::decode(&stored.mac).ok()?).ok()?;
        Some(stored.limits)
    }

    /// Write the limits to `path`, by way of a second file so that a crash
    /// leaves the old file or the new one.
    pub fn store(&self, path: &Path, key: &[u8; 32]) -> Option<()> {
        let stored = Stored { limits: self.clone(), mac: hex::encode(mac_of(key, self)?) };
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).ok()?;
        }
        let draft = path.with_extension("json.new");
        std::fs::write(&draft, serde_json::to_vec(&stored).ok()?).ok()?;
        std::fs::rename(&draft, path).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("frogwallet-autopay-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder.join("autopay.json")
    }

    #[test]
    fn limits_must_be_more_than_nothing_and_one_payment_must_fit_in_a_day() {
        assert!(Limits::new(1_000_000, 5_000_000).is_some());
        assert!(Limits::new(5_000_000, 5_000_000).is_some());
        assert!(Limits::new(0, 5_000_000).is_none());
        assert!(Limits::new(5_000_001, 5_000_000).is_none());
        assert!(Limits::new(1, MOST + 1).is_none());
    }

    #[test]
    fn a_payment_over_either_limit_is_not_counted() {
        let mut limits = Limits::new(1_000_000, 2_500_000).unwrap();
        let now = 1_800_000_000;
        assert!(!limits.allow(now, 1_000_001));
        assert!(limits.allow(now, 1_000_000));
        assert!(limits.allow(now + 10, 1_000_000));
        assert!(!limits.allow(now + 20, 500_001), "the third payment would pass the daily limit");
        assert!(limits.allow(now + 20, 500_000));
        assert_eq!(limits.spent_since(now + 30), 2_500_000);
        assert!(!limits.allow(now + 30, 1));
        // The first payment leaves the window 24 hours after it was made.
        assert!(!limits.allow(now + DAY - 1, 1));
        assert!(limits.allow(now + DAY, 1_000_000));
        assert_eq!(limits.signed.len(), 3);
    }

    #[test]
    fn a_clock_set_back_does_not_empty_the_total() {
        let mut limits = Limits::new(1_000_000, 1_000_000).unwrap();
        assert!(limits.allow(1_800_000_000, 1_000_000));
        assert!(!limits.allow(1_700_000_000, 1));
    }

    #[test]
    fn limits_that_are_off_allow_nothing() {
        let mut limits = Limits::new(1_000_000, 5_000_000).unwrap();
        limits.on = false;
        assert!(!limits.allow(1_800_000_000, 1));
    }

    #[test]
    fn the_file_is_read_back_only_whole_and_only_for_its_wallet() {
        let path = scratch("file");
        let key = file_key("00112233");
        let mut limits = Limits::new(1_000_000, 5_000_000).unwrap();
        assert!(limits.allow(1_800_000_000, 250_000));
        assert!(Limits::load(&path, &key).is_none(), "no file yet");
        limits.store(&path, &key).unwrap();
        assert_eq!(Limits::load(&path, &key), Some(limits.clone()));
        assert!(Limits::load(&path, &file_key("00112234")).is_none(), "another wallet's key");
        // A higher limit written into the file by hand is not believed.
        let edited = std::fs::read_to_string(&path).unwrap().replace("5000000", "9000000");
        assert!(edited.contains("9000000"));
        std::fs::write(&path, edited).unwrap();
        assert!(Limits::load(&path, &key).is_none());
        // Nor is the list of payments emptied by hand.
        limits.store(&path, &key).unwrap();
        let emptied = std::fs::read_to_string(&path).unwrap().replace("[[1800000000,250000]]", "[]");
        assert!(emptied.contains("\"signed\":[]"));
        std::fs::write(&path, emptied).unwrap();
        assert!(Limits::load(&path, &key).is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
