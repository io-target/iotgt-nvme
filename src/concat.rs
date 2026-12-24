//! Secure channel concatenation: the TLS PSKs that DH-HMAC-CHAP exchanges
//! generated ([`crate::dhchap::concat_psk`]), kept for the TLS handshakes
//! that follow.
//!
//! A host that connects with `nvme connect --concat` authenticates on a
//! plaintext admin queue, derives a TLS PSK from the exchange, and
//! connects again over TLS with it, under an `NVMe1G...` identity. Kernel
//! nvmet puts its copy of the key into the `.nvme` keyring with a timeout
//! of one hour (`nvme_tls_psk_refresh`). This target writes to no kernel
//! keyring: its copy lives in a [`GeneratedPsks`] table, one per port,
//! for the same hour. The admin thread fills it at the end of an exchange
//! and the control thread reads it at a TLS handshake, as every queue does
//! at its Connect, so a mutex guards it; none of that is the IO path. A PSK stands for the DH-HMAC-CHAP key that
//! authenticated its host, so a change of that key ends it early
//! ([`GeneratedPsks::withdraw`]).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// How long a generated PSK is served: the kernel's `key_set_timeout` of
/// a generated key, 3600 s, as TP8018 suggests.
pub const LIFETIME: Duration = Duration::from_secs(3600);

/// How many generated PSKs one host may have at one subsystem with one
/// hash: one per controller that connected with `--concat` within the
/// hour, so far more than a host with a few paths needs. The table's
/// size is then bounded by the number of configured hosts, whatever a
/// host that repeats the exchange does.
pub const MAX_PER_HOST: usize = 64;

/// The part of a generated identity before its digest, which names the
/// hash, the host and the subsystem: what [`MAX_PER_HOST`] counts by.
fn owner(identity: &str) -> &str {
    identity
        .rsplit_once(' ')
        .map_or(identity, |(owner, _)| owner)
}

/// A generated PSK and when it stops being served.
struct Entry {
    key: Zeroizing<Vec<u8>>,
    expires: Instant,
}

/// The generated TLS PSKs of one port, by identity. Keys are zeroized
/// when they are dropped or replaced, and `Debug` prints none of them.
#[derive(Default)]
pub struct GeneratedPsks {
    entries: Mutex<HashMap<String, Entry>>,
}

impl GeneratedPsks {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores `key` under `identity` for [`LIFETIME`] from `now`, in place
    /// of a key already there, and drops every entry that has expired.
    /// When the identity's host already has [`MAX_PER_HOST`] keys for
    /// the subsystem and hash, the one that would expire first goes: a
    /// controller still using it keeps its connections, and generates a
    /// new key at its next reset, as the Linux host does at every reset.
    ///
    /// Stores nothing and returns false when `current`, which says whether
    /// the host still has the DH-HMAC-CHAP key of the exchange, is false.
    /// It runs under the table's lock: a [`withdraw`](Self::withdraw) that
    /// follows the key's change cannot come between it and the insert.
    pub fn insert_if(
        &self,
        identity: String,
        key: Zeroizing<Vec<u8>>,
        now: Instant,
        current: impl FnOnce() -> bool,
    ) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !current() {
            return false;
        }
        entries.retain(|_, entry| entry.expires > now);
        let same_owner = |other: &&String| owner(other) == owner(&identity) && **other != identity;
        if entries.keys().filter(same_owner).count() >= MAX_PER_HOST {
            let oldest = entries
                .iter()
                .filter(|(other, _)| same_owner(other))
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(other, _)| other.clone());
            if let Some(oldest) = oldest {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            identity,
            Entry {
                key,
                expires: now + LIFETIME,
            },
        );
        true
    }

    /// Drops every key of the host `hostnqn`, at any subsystem and with
    /// any hash. Call it after the host's DH-HMAC-CHAP key has changed.
    pub fn withdraw(&self, hostnqn: &str) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        // `NVMe1G<hh> <hostnqn> <subsysnqn> <digest>`
        entries.retain(|identity, _| identity.split(' ').nth(1) != Some(hostnqn));
    }

    /// Drops the key under `identity`, if there is one.
    pub fn remove(&self, identity: &str) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.remove(identity);
    }

    /// The key stored under exactly `identity`, unless it has expired at
    /// `now`. Drops every entry that has expired, so no key outlives its
    /// hour by more than the time to the next handshake or exchange.
    pub fn lookup(&self, identity: &str, now: Instant) -> Option<Zeroizing<Vec<u8>>> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, entry| entry.expires > now);
        entries.get(identity).map(|entry| entry.key.clone())
    }

    /// How many keys the table holds, expired ones included until the
    /// next insert or lookup.
    fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl fmt::Debug for GeneratedPsks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedPsks")
            .field("keys", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "NVMe1G01 host subsys digest";
    const KEY: [u8; 32] = [0xA5; 32];

    fn key(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }

    impl GeneratedPsks {
        /// An insert for a host whose key has not changed.
        fn insert(&self, identity: String, key: Zeroizing<Vec<u8>>, now: Instant) {
            assert!(self.insert_if(identity, key, now, || true));
        }
    }

    #[test]
    fn a_key_is_served_for_one_hour_and_not_after() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        table.insert(ID.to_owned(), key(&KEY), t0);
        assert_eq!(LIFETIME, Duration::from_secs(3600));
        let last = t0 + LIFETIME - Duration::from_millis(1);
        assert_eq!(table.lookup(ID, t0).as_deref(), Some(&KEY.to_vec()));
        assert_eq!(table.lookup(ID, last).as_deref(), Some(&KEY.to_vec()));
        // Another key, which expires with it and is never asked for.
        table.insert("other".to_owned(), key(&KEY), t0);
        assert!(table.lookup(ID, t0 + LIFETIME).is_none());
        // Every expired key went with that lookup.
        assert_eq!(table.len(), 0);
        assert!(table.lookup(ID, t0).is_none());
    }

    #[test]
    fn a_key_is_found_by_its_exact_identity_only() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        table.insert(ID.to_owned(), key(&KEY), t0);
        for other in [
            "NVMe1G01 host subsys diges",
            "NVMe1G01 host subsys digest2",
            "NVMe1G02 host subsys digest",
            "NVMe1R01 host subsys digest",
        ] {
            assert!(table.lookup(other, t0).is_none(), "{other}");
        }
    }

    #[test]
    fn an_insert_replaces_a_key_and_drops_the_expired_ones() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        table.insert("old".to_owned(), key(&KEY), t0);
        table.insert(ID.to_owned(), key(&KEY), t0 + Duration::from_secs(10));
        assert_eq!(table.len(), 2);
        // The same identity again: the new key, and a new hour.
        let later = t0 + LIFETIME;
        table.insert(ID.to_owned(), key(&[0x5A; 32]), later);
        assert_eq!(table.len(), 1, "\"old\" expired at this insert");
        assert_eq!(
            table.lookup(ID, later + LIFETIME - Duration::from_secs(1)),
            Some(key(&[0x5A; 32]))
        );
    }

    #[test]
    fn a_host_keeps_its_newest_keys_only() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        let at = |i: usize| t0 + Duration::from_secs(u64::try_from(i).unwrap());
        let id = |i: usize| format!("NVMe1G01 host subsys digest{i}");
        // Another host, another subsystem and another hash of the same
        // host are not counted with it.
        let others = [
            "NVMe1G01 host2 subsys digest0",
            "NVMe1G01 host subsys2 digest0",
            "NVMe1G02 host subsys digest0",
        ];
        for other in others {
            table.insert(other.to_owned(), key(&KEY), t0);
        }
        for i in 0..MAX_PER_HOST + 2 {
            table.insert(id(i), key(&KEY), at(i));
        }
        let now = at(MAX_PER_HOST + 2);
        assert_eq!(table.len(), MAX_PER_HOST + others.len());
        assert!(table.lookup(&id(0), now).is_none(), "the oldest went");
        assert!(table.lookup(&id(1), now).is_none());
        assert!(table.lookup(&id(2), now).is_some());
        assert!(table.lookup(&id(MAX_PER_HOST + 1), now).is_some());
        for other in others {
            assert!(table.lookup(other, now).is_some(), "{other}");
        }
        // The same identity again takes no other key's place.
        table.insert(id(2), key(&KEY), now);
        assert_eq!(table.len(), MAX_PER_HOST + others.len());
        assert!(table.lookup(&id(3), now).is_some());
    }

    #[test]
    fn a_removed_key_is_gone() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        table.insert(ID.to_owned(), key(&KEY), t0);
        table.remove(ID);
        table.remove("never there");
        assert!(table.lookup(ID, t0).is_none());
    }

    #[test]
    fn a_withdrawn_host_loses_all_its_keys_and_no_other_host_does() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        let gone = [ID, "NVMe1G02 host subsys digest", "NVMe1G01 host subsys2 d"];
        let kept = ["NVMe1G01 host2 subsys digest", "NVMe1G01 other host digest"];
        for id in gone.iter().chain(&kept) {
            table.insert((*id).to_owned(), key(&KEY), t0);
        }
        table.withdraw("host");
        for id in gone {
            assert!(table.lookup(id, t0).is_none(), "{id}");
        }
        for id in kept {
            assert!(table.lookup(id, t0).is_some(), "{id}");
        }
    }

    #[test]
    fn a_key_is_not_stored_when_its_check_fails() {
        let table = GeneratedPsks::new();
        let t0 = Instant::now();
        assert!(!table.insert_if(ID.to_owned(), key(&KEY), t0, || false));
        assert!(table.lookup(ID, t0).is_none());
    }

    #[test]
    fn debug_prints_no_key_bytes() {
        let table = GeneratedPsks::new();
        table.insert(ID.to_owned(), key(&KEY), Instant::now());
        let shown = format!("{table:?}");
        assert_eq!(shown, "GeneratedPsks { keys: 1 }");
    }
}
