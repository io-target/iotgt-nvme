//! Where the TLS handshake gets a PSK from: the [`PskStore`] trait, the
//! secret type, and an in-memory store for tests. The store that reads
//! the kernel keyring is [`super::keyring::KeyringStore`].

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::Mutex;

use zeroize::Zeroizing;

/// A pre-shared key. The bytes are zeroed when it drops, and `Debug`
/// prints none of them.
#[derive(Clone)]
pub struct Psk(Zeroizing<Vec<u8>>);

impl Psk {
    /// A PSK with these bytes (copied; the caller's copy is its own to
    /// clear).
    pub fn new(key: &[u8]) -> Self {
        // One allocation of the exact size, so no copy is left behind
        // by a reallocation.
        Psk(Zeroizing::new(key.to_vec()))
    }

    /// The key bytes, for the TLS library only.
    pub(super) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl From<Zeroizing<Vec<u8>>> for Psk {
    fn from(key: Zeroizing<Vec<u8>>) -> Self {
        Psk(key)
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Psk(<{} bytes>)", self.0.len())
    }
}

/// A source of retained PSKs, asked once per TLS handshake that offers
/// an `R` identity. A generated PSK (`G`) is not asked for here: it is
/// in the port's [`GeneratedPsks`](crate::concat::GeneratedPsks).
pub trait PskStore: Send + Sync {
    /// The PSK stored under exactly this identity (the whole
    /// `NVMe<v>R<hh> <hostnqn> <subsysnqn>[ <digest>]` string), or
    /// `None` when there is none. An error means the store could not
    /// be asked; the handshake is refused either way. Neither result
    /// may carry key bytes in its text.
    fn lookup(&self, identity: &str) -> io::Result<Option<Psk>>;
}

/// A [`PskStore`] in memory, for tests: no keyring and no root needed.
#[doc(hidden)]
#[derive(Default)]
pub struct MemoryPskStore {
    keys: Mutex<HashMap<String, Psk>>,
}

impl MemoryPskStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `key` under `identity`, replacing any key already there.
    pub fn insert(&self, identity: &str, key: &[u8]) {
        self.keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(identity.to_owned(), Psk::new(key));
    }
}

impl fmt::Debug for MemoryPskStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("MemoryPskStore")
            .field("keys", &keys.len())
            .finish()
    }
}

impl PskStore for MemoryPskStore {
    fn lookup(&self, identity: &str) -> io::Result<Option<Psk>> {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        Ok(keys.get(identity).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0xA5; 32];

    #[test]
    fn debug_prints_no_key_bytes() {
        let shown = format!("{:?}", Psk::new(&KEY));
        assert_eq!(shown, "Psk(<32 bytes>)");
        let store = MemoryPskStore::new();
        store.insert("NVMe0R01 host subsys", &KEY);
        let shown = format!("{store:?}");
        assert!(!shown.contains("165") && !shown.to_lowercase().contains("a5"));
    }

    #[test]
    fn memory_store_finds_a_key_by_its_exact_identity_only() {
        let store = MemoryPskStore::new();
        store.insert("NVMe0R01 host subsys", &KEY);
        let found = store.lookup("NVMe0R01 host subsys").unwrap().unwrap();
        assert_eq!(found.expose(), KEY);
        // Neither a prefix nor an extension of a stored identity matches.
        assert!(store.lookup("NVMe0R01 host subsy").unwrap().is_none());
        assert!(store.lookup("NVMe0R01 host subsys2").unwrap().is_none());
        assert!(store.lookup("NVMe0R02 host subsys").unwrap().is_none());
    }

    #[test]
    fn memory_store_sees_a_key_added_after_a_miss() {
        let store = MemoryPskStore::new();
        assert!(store.lookup("NVMe0R01 host subsys").unwrap().is_none());
        store.insert("NVMe0R01 host subsys", &KEY);
        assert!(store.lookup("NVMe0R01 host subsys").unwrap().is_some());
    }
}
