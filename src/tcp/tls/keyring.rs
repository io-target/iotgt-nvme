//! The PSK store of a running target: `psk` keys in the kernel keyring
//! named by `--tls-keyring`, as nvme-cli inserts them.
//!
//! The keyring is found and made reachable once, at startup, in the
//! process that serves ([`KeyringStore::open`]); keys are searched for and read at every
//! handshake, so a key added while the target runs is found without a
//! restart. What is fixed at startup is the keyring itself, by its
//! serial: the target holds a link to it, so it lives on even when it
//! is unlinked from where it was found, and a keyring made later under
//! the same name is a different one that this target does not see
//! until it is restarted.
//!
//! Nothing here writes a key or a keyring; the only change made is
//! linking the keyring into this process's own process keyring.

use std::ffi::{CStr, CString, c_int, c_long};
use std::io;

use zeroize::Zeroizing;

use super::psk::{Psk, PskStore};

const KEYCTL_DESCRIBE: c_int = 6;
const KEYCTL_LINK: c_int = 8;
const KEYCTL_GET_KEYRING_ID: c_int = 0;
const KEYCTL_UNLINK: c_int = 9;
const KEYCTL_SEARCH: c_int = 10;
const KEYCTL_READ: c_int = 11;
const KEY_SPEC_PROCESS_KEYRING: c_long = -2;
const KEY_SPEC_USER_KEYRING: c_long = -4;

/// The key type nvme-cli and the kernel use for TLS PSKs.
const PSK_TYPE: &CStr = c"psk";
/// The key type of a keyring.
const KEYRING_TYPE: &CStr = c"keyring";
/// Largest key payload read. A PSK is 32 or 48 bytes.
const PAYLOAD_MAX: usize = 256;
/// Largest key description read: an identity is at most 8 + 3 spaces
/// + two 223-byte NQNs + a 64-byte digest, after `type;uid;gid;perm;`.
const DESCRIPTION_MAX: usize = 1024;

/// A key or keyring serial number.
type Serial = i32;

fn serial_arg(serial: Serial) -> c_long {
    c_long::from(serial)
}

/// `keyctl(2)`. The result is the call's non-negative return value.
///
/// # Safety
/// Every argument that the operation `op` takes as a pointer must be
/// valid for what the kernel does with it (a NUL-terminated string to
/// read, or a buffer to write whose length is the next argument).
unsafe fn keyctl(op: c_int, a: c_long, b: c_long, c: c_long, d: c_long) -> io::Result<c_long> {
    // SAFETY: the caller's contract covers the pointer arguments.
    let rc = unsafe { libc::syscall(libc::SYS_keyctl, op, a, b, c, d) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Serial of the key of `key_type` that `ring` holds under
/// `description` (`KEYCTL_SEARCH`).
fn search(ring: c_long, key_type: &CStr, description: &CStr) -> io::Result<Serial> {
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let serial = unsafe {
        keyctl(
            KEYCTL_SEARCH,
            ring,
            key_type.as_ptr() as c_long,
            description.as_ptr() as c_long,
            0,
        )
    }?;
    Serial::try_from(serial).map_err(|_| io::Error::other("key serial out of range"))
}

/// `KEYCTL_LINK`: link `key` into `ring`.
fn link(key: c_long, ring: c_long) -> io::Result<()> {
    // SAFETY: KEYCTL_LINK takes two serials and no pointer.
    unsafe { keyctl(KEYCTL_LINK, key, ring, 0, 0) }.map(drop)
}

/// A key's `type;uid;gid;perm;description` (`KEYCTL_DESCRIBE`).
fn describe(serial: Serial) -> io::Result<Vec<u8>> {
    let mut text = vec![0u8; DESCRIPTION_MAX];
    // SAFETY: the buffer is writable for the length passed.
    let len = unsafe {
        keyctl(
            KEYCTL_DESCRIBE,
            serial_arg(serial),
            text.as_mut_ptr() as c_long,
            c_long::try_from(text.len()).expect("a small constant"),
            0,
        )
    }?;
    // The length counts the terminating NUL and may exceed the buffer.
    let len = usize::try_from(len).unwrap_or(0);
    if len == 0 || len > text.len() {
        return Err(io::Error::other("key description too long"));
    }
    text.truncate(len - 1);
    Ok(text)
}

/// The description of a `psk` key from its [`describe`] text; `None`
/// for a key of another type.
fn psk_description(described: &[u8]) -> Option<&[u8]> {
    let mut fields = described.splitn(5, |&b| b == b';');
    if fields.next() != Some(PSK_TYPE.to_bytes()) {
        return None;
    }
    // uid, gid and permissions, then the description, which may itself
    // hold a ';'.
    fields.nth(3)
}

/// A key's payload (`KEYCTL_READ`), in memory that is zeroed on drop.
fn read_payload(serial: Serial) -> io::Result<Psk> {
    let mut payload = Zeroizing::new(vec![0u8; PAYLOAD_MAX]);
    // SAFETY: the buffer is writable for the length passed.
    let len = unsafe {
        keyctl(
            KEYCTL_READ,
            serial_arg(serial),
            payload.as_mut_ptr() as c_long,
            c_long::try_from(payload.len()).expect("a small constant"),
            0,
        )
    }?;
    let len = usize::try_from(len).unwrap_or(0);
    if len > payload.len() {
        return Err(io::Error::other(format!(
            "key payload of {len} bytes is too long for a PSK"
        )));
    }
    // Shrinks in place: the allocation, and with it the zeroing on
    // drop, still covers the whole buffer.
    payload.truncate(len);
    Ok(Psk::from(payload))
}

/// Most members of the keyring that one lookup examines for the
/// exact identity, after the kernel's search returned a key whose
/// description only starts with it ([`KeyringStore::find`]). The scan
/// runs on the control thread for a peer that has shown no key yet, so
/// it is bounded: one `KEYCTL_DESCRIBE` per member examined.
const SCAN_MAX: usize = 1024;

/// Most keys a keyring may hold for its members to be listed: 4 MiB
/// of serials, more than root's default key quota allows.
const MEMBERS_MAX: usize = 1 << 20;

/// Serials a keyring holds, at most `max` of them, and how many it
/// holds in all (`KEYCTL_READ` on the keyring).
///
/// The kernel copies all the serials or, when the buffer is too small
/// for all, none of them, and returns the size of the whole either way
/// (`keyctl_read_key`). So a keyring of more than `max` keys is read
/// again into a buffer of that size, and more than once if it grew in
/// between.
fn keyring_members(ring: c_long, max: usize) -> io::Result<(Vec<Serial>, usize)> {
    let mut capacity = max;
    while capacity <= MEMBERS_MAX {
        let mut members = vec![0 as Serial; capacity];
        let bytes = size_of_val(members.as_slice());
        // SAFETY: the buffer is writable for the byte length passed.
        let len = unsafe {
            keyctl(
                KEYCTL_READ,
                ring,
                members.as_mut_ptr() as c_long,
                c_long::try_from(bytes).map_err(|_| io::Error::other("keyring too large"))?,
                0,
            )
        }?;
        let total = usize::try_from(len).unwrap_or(0) / size_of::<Serial>();
        if total <= capacity {
            members.truncate(total.min(max));
            return Ok((members, total));
        }
        // Strictly larger than before, so the loop ends.
        capacity = total;
    }
    Err(io::Error::other(format!(
        "the keyring holds {capacity} keys, too many to look through for the exact \
         identity; keep fewer keys in the keyring"
    )))
}

/// The first key that `exact` accepts by its [`describe`] text, among
/// the members of `top` and of the keyrings nested in it: the kernel's
/// search looks into those too. `list` gives the members of a keyring,
/// at most as many as asked for, and their full number
/// ([`keyring_members`]).
///
/// `ENOKEY` when all were examined and none is it. When some were not,
/// because there are more than [`SCAN_MAX`] in all or a nested keyring
/// cannot be listed, the answer is not known, and that is an error: the
/// lookup fails closed.
fn exact_member(
    top: c_long,
    list: impl Fn(c_long, usize) -> io::Result<(Vec<Serial>, usize)>,
    describe: impl Fn(Serial) -> io::Result<Vec<u8>>,
    exact: impl Fn(&[u8]) -> bool,
) -> io::Result<Serial> {
    let too_many = || format!("the keyring holds more than {SCAN_MAX} keys; keep fewer keys in it");
    let mut rings = vec![top];
    let mut examined = 0;
    let mut unknown = None;
    let mut next = 0;
    while let Some(&ring) = rings.get(next) {
        next += 1;
        if examined == SCAN_MAX {
            unknown.get_or_insert(too_many());
            break;
        }
        let (members, total) = match list(ring, SCAN_MAX - examined) {
            Ok(listed) => listed,
            Err(e) if ring == top => return Err(e),
            // A revoked keyring holds no key to use.
            Err(e) if is_no_key(&e) => continue,
            Err(e) => {
                unknown.get_or_insert(format!("a keyring nested in it cannot be listed: {e}"));
                continue;
            }
        };
        examined += members.len();
        if total > members.len() {
            unknown.get_or_insert(too_many());
        }
        for &key in &members {
            let Ok(described) = describe(key) else {
                continue;
            };
            if exact(&described) {
                return Ok(key);
            }
            // A keyring linked in two places is looked into once.
            if is_keyring(&described) && !rings.contains(&serial_arg(key)) {
                rings.push(serial_arg(key));
            }
        }
    }
    Err(match unknown {
        None => io::Error::from_raw_os_error(libc::ENOKEY),
        Some(why) => io::Error::other(format!(
            "another key's identity starts with this one, and the exact identity is not \
             among the {examined} keys examined: {why}"
        )),
    })
}

/// Whether a key's [`describe`] text is that of a keyring.
fn is_keyring(described: &[u8]) -> bool {
    described.split(|&b| b == b';').next() == Some(KEYRING_TYPE.to_bytes())
}

/// Whether the kernel has the `psk` key type, which the
/// `nvme-keyring` module registers ([`key_type_registered`]).
pub fn psk_type_registered() -> io::Result<bool> {
    key_type_registered(PSK_TYPE)
}

/// Whether the kernel has the key type `key_type` registered: for
/// `psk`, whether the `nvme-keyring` module is loaded.
///
/// A search cannot tell: `KEYCTL_SEARCH` answers `ENOKEY` for a type
/// the kernel does not have (`key_type_lookup`) as for a key that is
/// not there. `add_key(2)` can, before it makes anything: it answers
/// `ENODEV` for an unknown type, and for a known one goes on to the
/// type's check of the payload (`__key_create_or_update`), which for
/// `psk` and `user` refuses an empty one with `EINVAL`
/// (`user_preparse`). So an empty payload is offered, to the process
/// keyring, which the caller may always write: no key is made and no
/// privilege is needed. Should a type take the empty payload, the key
/// is unlinked again at once.
fn key_type_registered(key_type: &CStr) -> io::Result<bool> {
    // SAFETY: add_key(2) with two NUL-terminated strings and no
    // payload (a null pointer with length 0).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            key_type.as_ptr(),
            c"iotgt-nvme: key type probe".as_ptr(),
            std::ptr::null::<u8>(),
            0usize,
            KEY_SPEC_PROCESS_KEYRING,
        )
    };
    if rc >= 0 {
        // SAFETY: KEYCTL_UNLINK takes two serials and no pointer.
        let _ = unsafe { keyctl(KEYCTL_UNLINK, rc, KEY_SPEC_PROCESS_KEYRING, 0, 0) };
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENODEV) => Ok(false),
        Some(libc::EINVAL) => Ok(true),
        _ => Err(err),
    }
}

/// Whether a key's [`describe`] text is that of a keyring called
/// `name` that belongs to root or to the user `euid`.
///
/// The owner matters because the name alone proves nothing: any user
/// can make a keyring of any name, let everybody view it, and put a
/// `psk` key with a secret of their own into it. A keyring of root's
/// or of the target's own user is one that only they could have made.
fn is_trusted_keyring(described: &[u8], name: &str, euid: u32) -> bool {
    // `type;uid;gid;perm;description`, where the description may
    // itself hold a ';'.
    let fields: Vec<&[u8]> = described.splitn(5, |&b| b == b';').collect();
    let [key_type, uid, _gid, _perm, description] = fields[..] else {
        return false;
    };
    let uid = std::str::from_utf8(uid).ok().and_then(|u| u.parse().ok());
    key_type == KEYRING_TYPE.to_bytes()
        && uid.is_some_and(|uid: u32| uid == 0 || uid == euid)
        && description == name.as_bytes()
}

/// Serial of the first keyring listed in `/proc/keys` that
/// [`is_trusted_keyring`] accepts by what `describe` says of it.
///
/// Only the serial, the first field of a line, is taken from the text,
/// and only as a key to ask the kernel about. The rest of a line proves
/// nothing: the kernel prints descriptions unescaped
/// (`proc_keys_show` in its `security/keys/proc.c`), so any user can
/// put a newline into one, followed by a line that names any serial,
/// owner and keyring. They need not be UTF-8 either.
fn keyring_in_proc_keys(
    proc_keys: &[u8],
    name: &str,
    euid: u32,
    describe: impl Fn(Serial) -> io::Result<Vec<u8>>,
) -> Option<Serial> {
    proc_keys
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let serial = line.split(|&b| b == b' ').next()?;
            // Serials are printed as unsigned hex.
            u32::from_str_radix(std::str::from_utf8(serial).ok()?, 16).ok()
        })
        .map(u32::cast_signed)
        .find(|&serial| describe(serial).is_ok_and(|d| is_trusted_keyring(&d, name, euid)))
}

/// The effective uid of this process.
fn euid() -> u32 {
    // SAFETY: geteuid(2) takes nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether a search or a read failed because there is no key to use.
///
/// A revoked or expired key is none. Before Linux 7.4 a search also
/// answers `EKEYREVOKED` or `EKEYEXPIRED` when it finds nothing and some
/// other key of the type in the keyring is revoked or expired
/// (`keyring_search_iterator` in the kernel's `security/keys/keyring.c`
/// looked at a key's state before its description). A key replaced by
/// `keyctl revoke` stays in its keyring for minutes.
fn is_no_key(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOKEY | libc::EKEYREVOKED | libc::EKEYEXPIRED)
    )
}

/// Where [`KeyringStore::open`] found the keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// Under the caller's user keyring (`@u`), or `@u` itself: a
    /// keyring of this user.
    UserKeyring,
    /// By name in `/proc/keys`: `.nvme`, for root.
    ProcKeys,
}

/// PSKs from a kernel keyring.
#[derive(Debug)]
pub struct KeyringStore {
    name: String,
    ring: Serial,
    found: Found,
}

impl KeyringStore {
    /// Find the keyring called `name`, make it reachable from this
    /// process, and check that it can be searched.
    ///
    /// The keys nvme-cli inserts grant "read" to their possessor only,
    /// so even uid 0 reads one only through a keyring of its own.
    /// Hence the links:
    ///
    /// - A keyring under the caller's user keyring (`@u`) is found by a
    ///   search there. `@u` grants its owner every permission, so it
    ///   is linked into the process keyring; through it the named
    ///   keyring is possessed and can be linked there itself; then
    ///   `@u` is unlinked again, unless it is itself the keyring asked
    ///   for (`_uid.<uid>`). This needs no privilege and does not
    ///   depend on the session keyring the target was started in.
    /// - Otherwise the keyring is looked up by name in `/proc/keys` and
    ///   linked into the process keyring. That is the path of `.nvme`,
    ///   which grants uid 0 the link. Only a keyring owned by root or
    ///   by this process's effective uid is taken there, by what
    ///   `KEYCTL_DESCRIBE` says of it: a keyring of the same name that
    ///   another user made is not.
    ///
    /// No key needs to exist yet.
    fn locate(name: &str) -> io::Result<Self> {
        let c_name =
            CString::new(name).map_err(|_| io::Error::other("the keyring name holds a NUL"))?;
        let (ring, found) = match search(KEY_SPEC_USER_KEYRING, KEYRING_TYPE, &c_name) {
            Ok(ring) => (ring, Found::UserKeyring),
            Err(_) => {
                let proc_keys = std::fs::read("/proc/keys")?;
                let ring =
                    keyring_in_proc_keys(&proc_keys, name, euid(), describe).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "no keyring of that name under the user keyring, and none \
                             owned by root or by this user in /proc/keys",
                        )
                    })?;
                (ring, Found::ProcKeys)
            }
        };
        let store = KeyringStore {
            name: name.to_owned(),
            ring,
            found,
        };
        store.possess()?;
        // The search every handshake does, for an identity no key has:
        // "no such key" is the answer of a keyring that can be searched.
        // It is also the answer of a kernel without the `psk` key type,
        // which is why the startup checks ask about the type by itself
        // ([`psk_type_registered`]).
        match store.find(c"iotgt-nvme: startup check of the keyring") {
            Ok(_) => {}
            Err(e) if is_no_key(&e) => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("search: {e}"))),
        }
        Ok(store)
    }

    /// The keyring called `name`, found, linked into the process
    /// keyring of the calling thread and searched once
    /// ([`Self::locate`] says how). The link is what every later
    /// lookup reads keys through, so this is called in the process
    /// that serves, on the thread that does the handshakes.
    pub fn open(name: &str) -> io::Result<Self> {
        let store = Self::locate(name)?;
        tracing::info!(
            keyring = name,
            serial = format_args!("{:08x}", store.ring),
            found = ?store.found,
            "TLS PSK keyring linked into the process keyring",
        );
        Ok(store)
    }

    /// Whether [`Self::open`] would succeed, with nothing kept: the
    /// keyring is linked as `open` links it, searched, and unlinked
    /// again.
    pub fn check(name: &str) -> io::Result<()> {
        let store = Self::locate(name)?;
        // SAFETY: KEYCTL_UNLINK takes two serials and no pointer.
        let _ = unsafe {
            keyctl(
                KEYCTL_UNLINK,
                serial_arg(store.ring),
                KEY_SPEC_PROCESS_KEYRING,
                0,
                0,
            )
        };
        Ok(())
    }

    /// Link the keyring into the process keyring of the calling thread.
    /// Linking what is already linked changes nothing.
    fn possess(&self) -> io::Result<()> {
        let annotate = |what: &str| {
            let what = what.to_owned();
            move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"))
        };
        match self.found {
            Found::UserKeyring => {
                link(KEY_SPEC_USER_KEYRING, KEY_SPEC_PROCESS_KEYRING)
                    .map_err(annotate("link the user keyring into the process keyring"))?;
                let linked = link(serial_arg(self.ring), KEY_SPEC_PROCESS_KEYRING)
                    .map_err(annotate("link the keyring into the process keyring"));
                // A search of `@u` for its own name finds `@u`: then
                // this link is the one the keys are read through.
                // SAFETY: KEYCTL_GET_KEYRING_ID takes a serial and a flag.
                let user = unsafe { keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0, 0, 0) };
                if !user.is_ok_and(|user| user == libc::c_long::from(self.ring)) {
                    // SAFETY: KEYCTL_UNLINK takes two serials and no pointer.
                    let _ = unsafe {
                        keyctl(
                            KEYCTL_UNLINK,
                            KEY_SPEC_USER_KEYRING,
                            KEY_SPEC_PROCESS_KEYRING,
                            0,
                            0,
                        )
                    };
                }
                linked
            }
            Found::ProcKeys => link(serial_arg(self.ring), KEY_SPEC_PROCESS_KEYRING)
                .map_err(annotate("link the keyring into the process keyring")),
        }
    }

    /// Serial of the `psk` key whose description is exactly
    /// `identity`; `ENOKEY` when there is none.
    ///
    /// The kernel cannot be asked for an exact match: the `psk` type
    /// sets its own comparison for every search of it
    /// (`nvme_tls_psk_match_preparse` in the kernel's
    /// `drivers/nvme/common/keyring.c`: an iteration over the keyring
    /// with a `memcmp()` over the length of the searched string), so
    /// `KEYCTL_SEARCH` returns the first key whose description starts
    /// with `identity`. nvmet finds a version 1 key without its digest
    /// that way; here an identity that is a prefix of another key's
    /// must not get that key.
    ///
    /// So the key returned is checked, and only when it is a longer
    /// one are the keyring's members, and those of the keyrings nested
    /// in it, examined for the exact one: at
    /// most [`SCAN_MAX`] of them. In a keyring that holds more, an
    /// exact key that is not among those examined is not found, and
    /// the lookup is an error ([`exact_member`]): the handshake is
    /// refused, never served with the longer key.
    fn find(&self, identity: &CStr) -> io::Result<Serial> {
        let key = search(serial_arg(self.ring), PSK_TYPE, identity)?;
        let exact = |described: &[u8]| psk_description(described) == Some(identity.to_bytes());
        if describe(key).is_ok_and(|d| exact(&d)) {
            return Ok(key);
        }
        exact_member(serial_arg(self.ring), keyring_members, describe, exact)
    }

    fn find_and_read(&self, identity: &CStr) -> io::Result<Psk> {
        read_payload(self.find(identity)?)
    }
}

impl PskStore for KeyringStore {
    fn lookup(&self, identity: &str) -> io::Result<Option<Psk>> {
        let identity =
            CString::new(identity).map_err(|_| io::Error::other("the identity holds a NUL"))?;
        let psk = match self.find_and_read(&identity) {
            // A process keyring belongs to the thread that made it and
            // the threads started after: a thread that has none of its
            // own yet takes possession here, once.
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                self.possess()?;
                self.find_and_read(&identity)
            }
            other => other,
        };
        match psk {
            Ok(psk) => Ok(Some(psk)),
            Err(e) if is_no_key(&e) => Ok(None),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("keyring {}: {e}", self.name),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys as `KEYCTL_DESCRIBE` tells them: a root shell with
    /// nvme-keyring loaded, where uid 1000 has made two keyrings
    /// viewable by everybody.
    const KEYS: &[(u32, &str)] = &[
        (0x0218_a4ce, "user;0;0;0b0b0000;invocation_id"),
        (0x0e7b_1c9d, "keyring;0;0;1f0b0000;.nvme"),
        (0x1a2b_3c4d, "keyring;0;65534;1f3f0000;_uid.0"),
        (0x2c0f_fee0, "keyring;1000;1000;3f3f3f3f;my keys"),
        (0x29a1_b2c3, "keyring;1000;1000;3f3f3f3f;tls-psks"),
        (0x30b2_c3d4, "keyring;0;0;3f010000;tls-psks"),
        (0xf1e2_d3c4, "keyring;0;0;1f030000;.nvme2"),
        (0x3d4e_5f60, "psk;0;0;3b010000;NVMe0R01 keyring .nvme"),
    ];

    fn describe_key(serial: Serial) -> io::Result<Vec<u8>> {
        KEYS.iter()
            .find(|(s, _)| s.cast_signed() == serial)
            .map(|(_, d)| d.as_bytes().to_vec())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOKEY))
    }

    /// The keyring found among [`KEYS`] in the text /proc/keys has for
    /// them (`proc_keys_show`), after the lines `before`.
    fn find_after(before: &[u8], name: &str, euid: u32) -> Option<Serial> {
        let mut text = before.to_vec();
        for (serial, described) in KEYS {
            let f: Vec<&str> = described.splitn(5, ';').collect();
            text.extend_from_slice(
                format!(
                    "{serial:08x} I--Q---     1 perm {} {:>5} {:>5} {:<9} {}: 1\n",
                    f[3], f[1], f[2], f[0], f[4]
                )
                .as_bytes(),
            );
        }
        keyring_in_proc_keys(&text, name, euid, describe_key)
    }

    fn find_keyring(name: &str, euid: u32) -> Option<Serial> {
        find_after(b"", name, euid)
    }

    #[test]
    fn a_keyring_is_found_by_its_name_in_proc_keys() {
        assert_eq!(find_keyring(".nvme", 0), Some(0x0e7b_1c9d));
        assert_eq!(find_keyring("_uid.0", 0), Some(0x1a2b_3c4d));
        // A description may hold spaces.
        assert_eq!(find_keyring("my keys", 1000), Some(0x2c0f_fee0));
        // A serial with the top bit set is a negative key serial.
        assert_eq!(
            find_keyring(".nvme2", 0),
            Some(0xf1e2_d3c4_u32.cast_signed())
        );
        // Not a keyring of that name: a prefix, a key of another type.
        assert_eq!(find_keyring(".nvm", 0), None);
        assert_eq!(find_keyring("invocation_id", 0), None);
        assert_eq!(find_keyring("missing", 0), None);
    }

    /// Anybody can make a keyring of any name, show it to everybody
    /// and put a `psk` key of their own into it. A target takes a
    /// keyring from /proc/keys only when root or its own user owns it.
    #[test]
    fn another_users_keyring_of_the_same_name_is_not_taken() {
        // Root: uid 1000's `tls-psks` comes first and is passed over.
        assert_eq!(find_keyring("tls-psks", 0), Some(0x30b2_c3d4));
        assert_eq!(find_keyring("my keys", 0), None);
        // Another ordinary user: root's, not uid 1000's.
        assert_eq!(find_keyring("tls-psks", 1001), Some(0x30b2_c3d4));
        assert_eq!(find_keyring("my keys", 1001), None);
        // Its owner: the first of the two it may take.
        assert_eq!(find_keyring("tls-psks", 1000), Some(0x29a1_b2c3));
        // Root's keyrings are taken by any user (whether they can then
        // be linked is the keyring's permissions).
        assert_eq!(find_keyring(".nvme", 1000), Some(0x0e7b_1c9d));
        // Nor is a description that cannot be read as one.
        assert!(!is_trusted_keyring(
            b"keyring;x;0;1f0b0000;.nvme",
            ".nvme",
            0
        ));
        assert!(!is_trusted_keyring(b"keyring;0;0;1f0b0000", ".nvme", 0));
    }

    /// A line of /proc/keys that says it is root's `.nvme`, forged
    /// through a newline in another user's key description, is not
    /// believed: the serial it names is another user's keyring, or no
    /// key at all. The real one is found after it.
    #[test]
    fn a_forged_line_of_proc_keys_is_not_believed() {
        let forged = b"01000000 I--Q---     1 perm 3f3f3f3f  1000  1000 user      \xff x\n\
            29a1b2c3 I------     1 perm 1f0b0000     0     0 keyring   .nvme: 2\n\
            01234567 I------     1 perm 1f0b0000     0     0 keyring   .nvme: 2: 90\n";
        assert_eq!(find_after(forged, ".nvme", 0), Some(0x0e7b_1c9d));
        assert_eq!(keyring_in_proc_keys(forged, ".nvme", 0, describe_key), None);
    }

    /// What [`exact_member`] says of a tree of keyrings: `rings` has the
    /// members of each, all other serials are `psk` keys with their
    /// serial as identity. `Err(errno)` is a keyring that cannot be
    /// listed.
    fn exact_in(rings: &[(Serial, Result<Vec<Serial>, i32>)], key: Serial) -> io::Result<Serial> {
        let ring = |serial: Serial| rings.iter().find(|(s, _)| *s == serial);
        exact_member(
            1,
            |serial, max| {
                let (_, members) = ring(Serial::try_from(serial).unwrap()).expect("a keyring");
                let mut members = members.clone().map_err(io::Error::from_raw_os_error)?;
                let total = members.len();
                members.truncate(max);
                Ok((members, total))
            },
            |serial| {
                let key_type = if ring(serial).is_some() {
                    "keyring"
                } else {
                    "psk"
                };
                Ok(format!("{key_type};0;0;3f010000;{serial}").into_bytes())
            },
            |described| psk_description(described) == Some(key.to_string().as_bytes()),
        )
    }

    /// The scan for the exact identity looks at a bounded number of
    /// keys. Where the keyring holds more and none of those examined
    /// is the one, the answer is an error, never "no such key" and
    /// never the key the prefix search returned.
    #[test]
    fn the_scan_for_an_exact_identity_is_bounded_and_fails_closed() {
        let max = Serial::try_from(SCAN_MAX).unwrap();
        let first = 100;
        // The whole keyring was examined: found, or no such key.
        let full = [(1, Ok((first..first + max).collect()))];
        assert_eq!(exact_in(&full, first + max - 1).unwrap(), first + max - 1);
        assert!(is_no_key(&exact_in(&full, 99).unwrap_err()));
        assert!(is_no_key(&exact_in(&[(1, Ok(vec![]))], 99).unwrap_err()));
        // One more key than is examined, in the keyring or in a nested
        // one: found among those examined, or an error that says why.
        let over = [(1, Ok((first..=first + max).collect()))];
        let nested = [
            (1, Ok(vec![2])),
            (2, Ok((first..first + max).collect::<Vec<_>>())),
        ];
        for rings in [&over[..], &nested[..]] {
            assert_eq!(exact_in(rings, first).unwrap(), first);
            let err = exact_in(rings, first + max).unwrap_err();
            assert!(!is_no_key(&err), "{err}");
            assert!(err.to_string().contains("more than 1024 keys"), "{err}");
        }
    }

    /// The kernel's search looks into nested keyrings, so the scan does.
    #[test]
    fn the_scan_for_an_exact_identity_looks_into_nested_keyrings() {
        // 3 is linked in two places.
        let tree = [
            (1, Ok(vec![10, 2, 3])),
            (2, Ok(vec![20, 3])),
            (3, Ok(vec![30])),
        ];
        for key in [10, 20, 30] {
            assert_eq!(exact_in(&tree, key).unwrap(), key);
        }
        assert!(is_no_key(&exact_in(&tree, 40).unwrap_err()));
        // A nested keyring that cannot be listed: a key elsewhere is
        // still found, and otherwise the answer is not known. A revoked
        // one holds no key.
        let hidden = |errno| [(1, Ok(vec![2, 3])), (2, Err(errno)), (3, Ok(vec![30]))];
        assert_eq!(exact_in(&hidden(libc::EACCES), 30).unwrap(), 30);
        let err = exact_in(&hidden(libc::EACCES), 40).unwrap_err();
        assert!(!is_no_key(&err), "{err}");
        assert!(is_no_key(
            &exact_in(&hidden(libc::EKEYREVOKED), 40).unwrap_err()
        ));
        // The keyring itself: the error as it is, which `lookup` acts on.
        let err = exact_in(&[(1, Err(libc::EACCES))], 40).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
    }

    /// `add_key(2)` with a payload, or none for a keyring.
    fn add_key(key_type: &CStr, description: &[u8], payload: &[u8], ring: c_long) -> Serial {
        let description = CString::new(description).unwrap();
        let (data, len) = if payload.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (payload.as_ptr(), payload.len())
        };
        // SAFETY: add_key(2) with NUL-terminated strings and a payload
        // valid for its length.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                key_type.as_ptr(),
                description.as_ptr(),
                data,
                len,
                ring,
            )
        };
        assert!(
            rc > 0,
            "add_key {description:?}: {}",
            io::Error::last_os_error()
        );
        Serial::try_from(rc).unwrap()
    }

    /// `KEYCTL_READ` copies nothing into a buffer that is too small
    /// for the whole keyring, so the members of a larger one still have
    /// to be real serials. In the process keyring of this test's
    /// thread, which goes away with it.
    #[test]
    fn the_members_examined_of_a_larger_keyring_are_real_keys() {
        let ring = add_key(KEYRING_TYPE, b"members", &[], KEY_SPEC_PROCESS_KEYRING);
        let mut keys: Vec<Serial> = (0..6)
            .map(|i| add_key(c"user", format!("k{i}").as_bytes(), b"x", serial_arg(ring)))
            .collect();
        keys.sort_unstable();
        for max in [3, 6, 16] {
            let (mut members, total) = keyring_members(serial_arg(ring), max).unwrap();
            assert_eq!((members.len(), total), (max.min(6), 6));
            members.sort_unstable();
            members.dedup();
            assert_eq!(members.len(), max.min(6));
            assert!(members.iter().all(|m| keys.contains(m)), "{members:?}");
        }
    }

    /// The kernel prints key descriptions to /proc/keys as they are:
    /// one may hold bytes that are not UTF-8, and a newline followed by
    /// what looks like the line of another key. Neither stops the
    /// lookup nor is believed. Everything is made in the process
    /// keyring of this test's thread.
    #[test]
    fn descriptions_in_proc_keys_neither_break_nor_fool_the_lookup() {
        let pid = std::process::id();
        let real = format!("iotgt-real-{pid}");
        let forged = format!("iotgt-forged-{pid}");
        let ring = add_key(KEYRING_TYPE, real.as_bytes(), &[], KEY_SPEC_PROCESS_KEYRING);
        let mut odd = format!(
            "x\n{ring:08x} I------     1 perm 1f0b0000     0     0 keyring   {forged}: 1\n"
        )
        .into_bytes();
        odd.push(0xff);
        add_key(c"user", &odd, b"x", KEY_SPEC_PROCESS_KEYRING);
        let proc_keys = std::fs::read("/proc/keys").unwrap();
        assert!(
            String::from_utf8_lossy(&proc_keys).contains(&format!("keyring   {forged}: 1\n")),
            "the forged line is there"
        );

        let err = KeyringStore::open(&forged).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert_eq!(KeyringStore::open(&real).unwrap().ring, ring);
    }

    /// Before Linux 7.4 a search answers `EKEYREVOKED` or `EKEYEXPIRED`
    /// for a key it does not find when another key of the type in the
    /// keyring is revoked or expired.
    #[test]
    fn a_dead_key_counts_as_no_key() {
        for errno in [libc::ENOKEY, libc::EKEYREVOKED, libc::EKEYEXPIRED] {
            assert!(is_no_key(&io::Error::from_raw_os_error(errno)), "{errno}");
        }
        for errno in [libc::EACCES, libc::EINVAL] {
            assert!(!is_no_key(&io::Error::from_raw_os_error(errno)), "{errno}");
        }
        assert!(!is_no_key(&io::Error::other("the keyring holds 9 keys")));
    }

    /// The user keyring itself may hold the keys: it is found by its own
    /// name, and stays linked in the process keyring, without which its
    /// keys could not be read.
    #[test]
    fn the_user_keyring_itself_can_be_the_keyring() {
        let store = KeyringStore::open(&format!("_uid.{}", euid())).unwrap();
        assert_eq!(store.found, Found::UserKeyring);
        let (linked, _) = keyring_members(KEY_SPEC_PROCESS_KEYRING, 16).unwrap();
        assert_eq!(linked, [store.ring]);
    }

    /// The probe that tells a missing `psk` key type (no
    /// `nvme-keyring` module) from a keyring without the key: `user`
    /// is a type every kernel with keys has, the other one none.
    #[test]
    fn a_key_type_is_told_from_one_the_kernel_does_not_have() {
        assert!(key_type_registered(c"user").unwrap());
        assert!(!key_type_registered(c"iotgt-no-such-type").unwrap());
        // Nothing was added to the process keyring by asking.
        let (members, total) = keyring_members(KEY_SPEC_PROCESS_KEYRING, 16).unwrap();
        assert_eq!((members.len(), total), (0, 0));
    }

    #[test]
    fn a_psk_description_is_the_fifth_field_of_a_psk_key() {
        assert_eq!(
            psk_description(b"psk;0;0;3b010000;NVMe0R01 host subsys"),
            Some(&b"NVMe0R01 host subsys"[..])
        );
        // A description may hold the separator.
        assert_eq!(
            psk_description(b"psk;0;0;3b010000;NVMe0R01 ho;st subsys"),
            Some(&b"NVMe0R01 ho;st subsys"[..])
        );
        assert_eq!(
            psk_description(b"user;0;0;3b010000;NVMe0R01 host subsys"),
            None
        );
        assert_eq!(psk_description(b"psk;0;0"), None);
    }

    /// Against the real keyring of the user that runs the test. Not
    /// run by default: it needs the `psk` key type (the `nvme-keyring`
    /// module), and it makes a keyring under the user keyring, which it
    /// removes again. Run with
    /// `cargo test --lib keyring -- --ignored`.
    #[test]
    #[ignore = "makes a keyring under the caller's user keyring; needs nvme-keyring"]
    fn keys_of_a_user_keyring_are_found_by_exact_identity() {
        const KEYCTL_REVOKE: c_int = 3;
        const KEYCTL_CLEAR: c_int = 7;
        let name = format!("iotgt-nvme-test-{}", std::process::id());
        assert!(key_type_registered(PSK_TYPE).unwrap(), "nvme-keyring");
        assert!(KeyringStore::open(&name).is_err(), "no such keyring yet");
        assert!(KeyringStore::check(&name).is_err(), "no such keyring yet");
        let ring = add_key(KEYRING_TYPE, name.as_bytes(), &[], KEY_SPEC_USER_KEYRING);
        // The check leaves no link behind in the process keyring.
        KeyringStore::check(&name).expect("an empty keyring passes the check");
        let (linked, _) = keyring_members(KEY_SPEC_PROCESS_KEYRING, 16).unwrap();
        assert!(!linked.contains(&ring), "{linked:?}");
        let store = KeyringStore::open(&name).expect("an empty keyring opens");

        let short = "NVMe0R01 nqn.host nqn.subsys:vol1";
        let long = "NVMe0R01 nqn.host nqn.subsys:vol10";
        assert!(store.lookup(short).unwrap().is_none());
        // Added after the store was opened, the longer identity first,
        // so a prefix search for the shorter one finds the wrong key.
        add_key(PSK_TYPE, long.as_bytes(), &[0x22; 32], serial_arg(ring));
        assert!(
            store.lookup(short).unwrap().is_none(),
            "a prefix is no match"
        );
        let old = add_key(PSK_TYPE, short.as_bytes(), &[0x11; 48], serial_arg(ring));
        assert_eq!(store.lookup(short).unwrap().unwrap().expose(), [0x11; 48]);
        assert_eq!(store.lookup(long).unwrap().unwrap().expose(), [0x22; 32]);
        // A revoked key is no key, and does not get in the way of others.
        // SAFETY: KEYCTL_REVOKE takes a serial.
        unsafe { keyctl(KEYCTL_REVOKE, serial_arg(old), 0, 0, 0) }.unwrap();
        assert!(store.lookup(short).unwrap().is_none(), "a revoked key");
        assert!(store.lookup("NVMe0R01 nobody").unwrap().is_none());
        KeyringStore::check(&name).expect("a revoked key does not fail the check");
        let store = KeyringStore::open(&name).expect("nor the start");
        // An exact key in a nested keyring, the longer one beside it.
        let nested = add_key(KEYRING_TYPE, b"nested", &[], serial_arg(ring));
        add_key(PSK_TYPE, short.as_bytes(), &[0x33; 32], serial_arg(nested));
        assert_eq!(store.lookup(short).unwrap().unwrap().expose(), [0x33; 32]);
        // From a thread with no process keyring of its own.
        std::thread::scope(|s| {
            s.spawn(|| assert_eq!(store.lookup(long).unwrap().unwrap().expose(), [0x22; 32]));
        });

        // SAFETY: KEYCTL_CLEAR and KEYCTL_UNLINK take serials only.
        unsafe {
            keyctl(KEYCTL_CLEAR, serial_arg(ring), 0, 0, 0).unwrap();
            keyctl(KEYCTL_UNLINK, serial_arg(ring), KEY_SPEC_USER_KEYRING, 0, 0).unwrap();
        }
    }
}
