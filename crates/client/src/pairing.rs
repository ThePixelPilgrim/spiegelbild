//! Pairing: the device joins its server once, with the code a person
//! types, and keeps what it learned in its pairing record.
//!
//! [`pair`] makes the device's key if there is none (it is made here and
//! never sent: the server learns its public part from the handshake),
//! tries the code's addresses, each with the server key the code names
//! under `spiegelbild-pair/1`, drives the device's pairing machine
//! ([`DevicePairing`]) over the one stream, and on success writes the
//! record. The reason a pairing failed is given for the screen
//! ([`PairingFailed`]).
//!
//! **The addresses** are tried IPv6 first, then IPv4, each in the order of
//! the code, one after another; each attempt has the connect deadline
//! ([`Settings::connect_within`], 30 seconds) for its handshake and as much
//! again for its exchange. For a code with the most addresses (8) none of
//! which can be reached, `pair` so gives up after at most 8 × 30 seconds,
//! 4 minutes, beside a pending record to settle (see [`pair`] for the
//! whole bound). The next address is tried only when one did not answer or
//! did not prove the code's key; a server that proved it gives the answer.
//!
//! **A pairing the server makes and the phone does not hear of** (the
//! answer lost, the server's look-up done after its deadline, the record
//! not written, the phone gone between the answer and the record) must not
//! lock the phone's key out. So before the request is sent, a *pending*
//! record is written: the code's server key and addresses, no names.
//! - A definite "not paired" (the server's answer, or a pairing refused
//!   before anything was sent) deletes it; success replaces it with the
//!   full record; any other end (timed out, lost, a fault, a crash) leaves
//!   it.
//! - **A key that went out in a pairing request and was not confirmed is
//!   never used for another pairing.** Whenever a pending record is
//!   deleted after the request may have been sent (a settling connection
//!   refused, or the server's "no such offer" after the request), the key
//!   is deleted with it, the key first, then the record, each flushed, so
//!   that the next pairing makes a new key. The server may then keep a
//!   device the phone does not know of (a look-up that finished after all),
//!   which its operator can revoke; the phone is never locked out. A key is
//!   used again only if it never went out: no pending record was written
//!   for it, or the pending record was removed before anything was sent (a
//!   pairing refused, busy or failing before the request; no address
//!   reached). A record whose key is gone (a crash between the two) is
//!   removed too when it is next read.
//! - [`pair`] and [`connect_paired`](crate::connect_paired), finding a
//!   pending record, first try one sync connection with its key at its
//!   addresses (`pair`: when the code names the record's server, at the
//!   code's addresses first, then the record's; the server may have moved).
//!   Admitted: the server did pair this key, and the record becomes a full
//!   one without names (the server's operator knows them), with the
//!   addresses among which one worked. Refused as not paired: the pending
//!   record and its key are deleted, and `pair` goes on with the code it
//!   was given, under a new key. Anything else leaves it pending
//!   ([`PairingFailed::Unsettled`]). A code that names another server is
//!   the person's word for that server: `pair` deletes the pending record
//!   and its key without asking the old server and pairs with the code,
//!   under a new key. The
//!   settling connection is a sync connection like any other: on the
//!   server it counts as the device's one connection, and an older one of
//!   the same device is closed.
//!
//! **The pairing record** is the file `pairing` beside the key, plain text
//! a person can read:
//!
//! ```text
//! pending                                           (only while pending)
//! server <64 hex digits: the server's public key>
//! address <an address of the server, IPv6 first>   (one line each)
//! person <the person's name, as the operator gave it>   (when known)
//! device <the device's name, as the operator gave it>   (when known)
//! ```
//!
//! It is written whole or not at all (beside it, flushed, renamed into
//! place, its directory flushed; no hard link, which Android forbids), with
//! mode `0600`. Like the key, it must lie in a directory excluded from
//! backup on Android (the app's no-backup directory).
//!
//! **A phone is paired with one archive at a time**: a device that has a
//! full record and a good key is not paired again
//! ([`PairingFailed::AlreadyPaired`]); nothing is sent then.
//!
//! **A valid code repairs what is damaged**: a file in the record's place
//! that is no record, or a key cut short or open to others (beside a
//! record, full or pending, or alone), is removed with the key and the
//! record, and the code pairs under a new key. A record or a key that
//! cannot be read for an error of permission or of input or output is
//! [`PairingFailed::Storage`] and is kept; trying again does not help
//! while it stays so, and its way on is to remove the pairing.
//! [`forget`] removes the record and the key, so
//! that a phone revoked on the server, or one to be paired with another
//! archive, pairs anew with a new key. A key with no record (a crash
//! before the pending record was written) pairs anew with the same key.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use spiegelbild_transport::quinn::{self, ConnectionError, ReadError, VarInt};
use spiegelbild_transport::{ConnectFailed, DeviceEnd, KeyError, Protocol, PublicKey};
use spiegelbild_wire::{CodeError, DevicePairing, Handle, PairingCode, PairingOutcome, close};

use crate::connection::{Closed, Connection, Event, NotConnected, Settings, Source, connect_at};
use crate::identity::{self, Identity};

/// The name of the pairing record in the device's directory.
const RECORD_FILE: &str = "pairing";

/// The start and end of the names the record is written under before it is
/// renamed into place: `.pairing.<process>.<number>.part`, one name for
/// each writer, so that two writes at once each stay whole.
const RECORD_PART: (&str, &str) = (".pairing.", ".part");

/// The number of the next part file of the record in this process.
static PART_NUMBER: AtomicU64 = AtomicU64::new(0);

/// The most bytes of the server's answer read at once.
const CHUNK: usize = 4 * 1024;

/// How long a pairing or a settlement waits for a connection it closes to
/// end, at most.
const CLOSING: Duration = Duration::from_secs(1);

/// The longest a legitimate holder holds the device's directory with
/// `settings`, `c` being [`Settings::connect_within`] and `a` the most
/// addresses of a code, [`PairingCode::MAX_ADDRESSES`] (a record the app
/// wrote names at most as many): a [`pair`] whose code names `a` addresses
/// beside the `a` others of a pending record settles it at all `2a`, each
/// within `c`, the last refusing, and then pairs at its `a`, each within
/// `c`, the last answering, with one exchange within `c` and [`CLOSING`]:
/// (3`a` + 1) × `c` + [`CLOSING`], 751 seconds (about 12.5 minutes) with the
/// defaults. A settling [`connect_paired`](crate::connect_paired) holds it
/// at most `a` × `c`, and [`forget`] for the removal of a few files. The
/// default [`Settings::wait_for_directory`] is longer, which a test holds.
#[cfg(test)]
pub(crate) fn longest_hold(settings: &Settings) -> Duration {
    let most = u32::try_from(PairingCode::MAX_ADDRESSES).expect("a few addresses");
    settings.connect_within * (3 * most + 1) + CLOSING
}

/// Declares a fieldless enum and, for the tests, `ALL`: every variant,
/// listed by the declaration itself, so that none can be left out.
macro_rules! listed {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis enum $name {
            $($(#[$variant_meta])* $variant),*
        }

        #[cfg(test)]
        impl $name {
            /// Every variant, in the order of the declaration.
            pub(crate) const ALL: &'static [$name] = &[$($name::$variant),*];
        }
    };
}

/// What the device keeps of its pairing: the server's key and addresses,
/// and the names the operator gave the device when the device heard them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    server: PublicKey,
    addresses: Vec<SocketAddr>,
    kind: RecordKind,
}

/// What a pairing record says of its pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordKind {
    /// Not settled: the request may have reached the server, and no answer
    /// was heard. It has no names.
    Pending,
    /// Paired, settled after its answer was lost: the names are not known
    /// (the server's operator knows them).
    Settled,
    /// Paired, with the names the operator gave.
    Named { person: String, device: String },
}

/// The pairing record cannot be read, or is no pairing record.
#[derive(Debug)]
pub(crate) struct RecordError {
    path: PathBuf,
    why: String,
    fault: RecordFault,
}

/// What is wrong with a pairing record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordFault {
    /// It was read, and is no pairing record.
    NotARecord,
    /// It could not be read; the kind of the error.
    Unreadable(io::ErrorKind),
}

listed! {
    /// A file of the pairing that this phone keeps, reads and writes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StoredFile {
        /// The device's key.
        Key,
        /// The pairing record.
        Record,
        /// The directory they lie in.
        Directory,
    }
}

/// Why this phone cannot keep its pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageFault {
    /// The phone's storage is full; the system's words.
    Full(String),
    /// A file could not be written, or the directory not made or read,
    /// for another reason (a permission, an error of input or output);
    /// which, and the system's words.
    File(StoredFile, String),
    /// The key or the record is there and the app may not read it (a
    /// permission, an error of input or output): which, and the system's
    /// words. Trying again does not help while it stays so; removing the
    /// pairing does.
    Unreadable(StoredFile, String),
}

impl StorageFault {
    pub(crate) fn of(file: StoredFile, error: &io::Error) -> StorageFault {
        if error.kind() == io::ErrorKind::StorageFull {
            StorageFault::Full(error.to_string())
        } else {
            StorageFault::File(file, error.to_string())
        }
    }

    fn of_key(error: KeyError) -> StorageFault {
        match error {
            KeyError::Io { ref error, .. } | KeyError::NotFlushed { ref error, .. } => {
                StorageFault::of(StoredFile::Key, error)
            }
            other @ (KeyError::OthersCanRead { .. }
            | KeyError::NotAKey { .. }
            | KeyError::Exists { .. }) => StorageFault::File(StoredFile::Key, other.to_string()),
        }
    }
}

impl StorageFault {
    /// The step that helps, as its sentence tells it.
    pub fn way_on(&self) -> WayOn {
        match self {
            StorageFault::Full(_) | StorageFault::File(..) => WayOn::TryAgain,
            // Trying again does not help while the app may not read it.
            StorageFault::Unreadable(..) => WayOn::RemovePairing,
        }
    }
}

impl fmt::Display for StorageFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageFault::Full(why) => write!(
                f,
                "This phone cannot keep its pairing: {why}. Free some space and try again."
            ),
            StorageFault::Unreadable(file, why) => {
                let file = file.in_words();
                write!(
                    f,
                    "This phone cannot read {file}: {why}. Check the phone's storage. If this \
                     stays so, remove the pairing in the app and pair again with a pairing code."
                )
            }
            StorageFault::File(file, why) => {
                let file = file.in_words();
                write!(
                    f,
                    "This phone cannot read or write {file}: {why}. Check the phone's storage, \
                     then try again."
                )
            }
        }
    }
}

impl StoredFile {
    /// The file, as a part of a sentence for the person.
    fn in_words(self) -> &'static str {
        match self {
            StoredFile::Key => "the key this app keeps",
            StoredFile::Record => "the pairing kept on this phone",
            StoredFile::Directory => "the folder of this app's pairing",
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the pairing record {} cannot be read: {}",
            self.path.display(),
            self.why
        )
    }
}

impl std::error::Error for RecordError {}

impl Record {
    /// The record in `dir`, pending or full; `None` when there is none. A
    /// file that is there and cannot be read is an error, never "not
    /// paired".
    pub(crate) fn load(dir: &Path) -> Result<Option<Record>, RecordError> {
        let path = dir.join(RECORD_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(RecordError {
                    path,
                    why: error.to_string(),
                    fault: RecordFault::Unreadable(error.kind()),
                });
            }
        };
        // Bytes that are no text were read, and are no record.
        match String::from_utf8(bytes)
            .ok()
            .as_deref()
            .and_then(Record::parse)
        {
            Some(record) => Ok(Some(record)),
            None => Err(RecordError {
                path,
                why: "it is not a pairing record".into(),
                fault: RecordFault::NotARecord,
            }),
        }
    }

    /// The server's public key, which the device pins.
    pub fn server(&self) -> PublicKey {
        self.server
    }

    /// The server's addresses, IPv6 first.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The person's name as the operator gave it; `None` for a pairing
    /// settled after its answer was lost (the server's operator knows it).
    pub fn person(&self) -> Option<&str> {
        match &self.kind {
            RecordKind::Named { person, .. } => Some(person),
            RecordKind::Pending | RecordKind::Settled => None,
        }
    }

    /// The device's name as the operator gave it; `None` as for
    /// [`person`](Record::person).
    pub fn device(&self) -> Option<&str> {
        match &self.kind {
            RecordKind::Named { device, .. } => Some(device),
            RecordKind::Pending | RecordKind::Settled => None,
        }
    }

    /// Whether the pairing is not settled: the request may have reached
    /// the server, and no answer was heard.
    pub fn is_pending(&self) -> bool {
        match self.kind {
            RecordKind::Pending => true,
            RecordKind::Settled | RecordKind::Named { .. } => false,
        }
    }

    /// The names as far as the record knows them.
    fn names(&self) -> Names {
        match &self.kind {
            RecordKind::Named { person, device } => Names::Known {
                person: person.clone(),
                device: device.clone(),
            },
            RecordKind::Pending | RecordKind::Settled => Names::Unknown,
        }
    }

    fn text(&self) -> String {
        let mut text = String::new();
        match &self.kind {
            RecordKind::Pending => text.push_str("pending\n"),
            RecordKind::Settled | RecordKind::Named { .. } => {}
        }
        text.push_str(&format!("server {}\n", self.server));
        for address in &self.addresses {
            text.push_str(&format!("address {address}\n"));
        }
        match &self.kind {
            RecordKind::Named { person, device } => {
                text.push_str(&format!("person {person}\ndevice {device}\n"));
            }
            RecordKind::Pending | RecordKind::Settled => {}
        }
        text
    }

    fn parse(text: &str) -> Option<Record> {
        let body = text.strip_suffix('\n')?;
        let mut lines = body.split('\n').peekable();
        let pending = lines.next_if_eq(&"pending");
        let (mut server, mut addresses, mut person, mut device) = (None, Vec::new(), None, None);
        for line in lines {
            let (word, rest) = line.split_once(' ')?;
            match word {
                "server" if server.is_none() => server = Some(PublicKey::from_hex(rest)?),
                "address" => addresses.push(rest.parse().ok()?),
                "person" if person.is_none() && good_name(rest) => person = Some(rest.to_string()),
                "device" if device.is_none() && good_name(rest) => device = Some(rest.to_string()),
                _ => return None,
            }
        }
        let kind = match (pending, person, device) {
            (Some(_), None, None) => RecordKind::Pending,
            (None, None, None) => RecordKind::Settled,
            (None, Some(person), Some(device)) => RecordKind::Named { person, device },
            // One name without the other, or names on a pending record.
            (Some(_), _, _) | (None, Some(_), None) | (None, None, Some(_)) => return None,
        };
        if addresses.is_empty() {
            return None;
        }
        Some(Record {
            server: server?,
            addresses,
            kind,
        })
    }

    /// Writes the record into `dir` whole or not at all, beside it under a
    /// name of this write's own, made anew with mode `0600`; a file a dead
    /// writer left under that name is removed first.
    fn write(&self, dir: &Path) -> io::Result<()> {
        let number = PART_NUMBER.fetch_add(1, Ordering::Relaxed);
        let (start, end) = RECORD_PART;
        let part = dir.join(format!("{start}{}.{number}{end}", std::process::id()));
        let make = || {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&part)
        };
        let mut file = match make() {
            // Left by a writer that died, in a process that had this one's
            // number: no writer of this process has the name.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                remove_if_there(&part)?;
                make()?
            }
            other => other?,
        };
        file.write_all(self.text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&part, dir.join(RECORD_FILE))?;
        File::open(dir)?.sync_all()
    }

    /// This record settled: full, without the names it does not know.
    fn settled(&self) -> Record {
        Record {
            kind: RecordKind::Settled,
            ..self.clone()
        }
    }
}

/// Whether a name can stand on its line of the record.
fn good_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_control)
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Removes the record in `dir` and flushes the directory.
fn remove_record(dir: &Path) -> io::Result<()> {
    remove_if_there(&dir.join(RECORD_FILE))?;
    File::open(dir)?.sync_all()
}

/// The name of the file in the device's directory that is locked while a
/// pairing, a settlement or a `forget` is under way there. It is never
/// removed: a second locker would then lock another file of that name.
const LOCK_FILE: &str = "pairing.lock";

/// How often a call that waits for the directory looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(50);

/// The device's directory, held: no other pairing, settlement or `forget`
/// runs there, in this process or another, until it is dropped.
///
/// It is the exclusive lock of [`LOCK_FILE`] by [`File::try_lock`], which
/// is `flock` on Unix (Android included) and `LockFileEx` on Windows. Both
/// lock for the open file, not the process: every holder opens the file
/// anew, so two threads or tasks of one process exclude each other as two
/// processes do, and no lock of the process's own is needed beside it. A
/// holder that dies lets go with its process. It is never waited for on a
/// thread: a call that finds it held looks again every [`LOOK_AGAIN`],
/// awaiting between, so that a holder on the same runtime goes on.
///
/// **Dropped, it is let go at once**, guaranteed: when [`pair`],
/// [`forget`] or the settling part of
/// [`connect_paired`](crate::connect_paired) return, the directory is
/// free. The drop unlocks the file before it closes it. Closing alone is
/// not enough: a lock belongs to the open file, and a process that another
/// thread of the app starts in the meantime has that open file too until
/// it runs its program, so the lock would outlive the holder until then.
///
/// `File::try_lock` reaches Android only in newer toolchains: the std of
/// 1.92 leaves Android out and gives "unsupported" at run time, and the
/// std of 1.101, which builds this workspace, lists it. No installed
/// source shows an earlier stable that does, so the crate's
/// `rust-version` is 1.101.
pub(crate) struct Held {
    file: File,
}

impl Drop for Held {
    fn drop(&mut self) {
        // Let go of the open file, which a child process may share for a
        // moment; an error leaves it to the close, as before.
        let _ = self.file.unlock();
    }
}

/// How a wait for the directory ended.
pub(crate) enum Waited {
    /// The directory is held.
    Held(Held),
    /// Another still held it when the wait's bound was reached.
    TimedOut,
}

impl Held {
    fn open(dir: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))
    }

    /// Holds `dir`, waiting while another holds it, at most `within`.
    pub(crate) async fn wait(dir: &Path, within: Duration) -> io::Result<Waited> {
        let file = Held::open(dir)?;
        let until = tokio::time::Instant::now() + within;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Waited::Held(Held { file })),
                Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < until => {
                    tokio::time::sleep(LOOK_AGAIN).await;
                }
                Err(TryLockError::WouldBlock) => return Ok(Waited::TimedOut),
                Err(TryLockError::Error(error)) => return Err(error),
            }
        }
    }

    /// Holds `dir` if no other holds it.
    pub(crate) fn try_now(dir: &Path) -> io::Result<Option<Held>> {
        let file = Held::open(dir)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Held { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }
}

/// Forgets the pairing kept in `dir`: the key first, then the record,
/// pending or full, each flushed, and the part files their writers left.
/// The phone then pairs anew with a new key, with another archive or with
/// the same one (where the operator may revoke the old device). Run again
/// after a crash between the two, it finishes; a record left without its
/// key is removed when it is next read.
///
/// It waits while a pairing or a settlement is under way in `dir` (see
/// [`pair`]), at most [`Settings::wait_for_directory`], then gives
/// [`ForgetFailed::PairingUnderWay`]; it holds the directory while it
/// removes. A file it cannot remove is [`ForgetFailed::Directory`].
///
/// **It must run on a tokio runtime**: it awaits the directory with the
/// runtime's timer. It takes at most [`Settings::wait_for_directory`] (15
/// minutes by default) and the removal of a few files; it sends nothing.
pub async fn forget(dir: &Path, settings: Settings) -> Result<(), ForgetFailed> {
    // `StorageFault::of` tells only `Full` and `File`; whatever it tells,
    // the way on is to try again.
    let storage = |error: io::Error| match StorageFault::of(StoredFile::Directory, &error) {
        StorageFault::Full(why) => ForgetFailed::Full(why),
        StorageFault::File(_, why) | StorageFault::Unreadable(_, why) => {
            ForgetFailed::Directory(why)
        }
    };
    if !dir.try_exists().map_err(storage)? {
        return Ok(());
    }
    let _held = match Held::wait(dir, settings.wait_for_directory)
        .await
        .map_err(storage)?
    {
        Waited::Held(held) => held,
        Waited::TimedOut => return Err(ForgetFailed::PairingUnderWay),
    };
    // Every state goes to unpaired, a record or key that cannot be read
    // too; in the unpaired one, the part files a writer left are removed.
    match State::read(dir) {
        State::Unpaired
        | State::KeyNeverSent(_)
        | State::Pending { .. }
        | State::PendingKeyLost(_)
        | State::Paired { .. }
        | State::PairedKeyLost(_)
        | State::DamagedRecord
        | State::DamagedKey
        | State::Unreadable { .. } => State::discard(dir).map(drop).map_err(storage),
    }
}

/// What the screen shows of the pairing kept in a directory: read by
/// [`status`], without connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Not paired: pair with a pairing code. The states `Unpaired`,
    /// `KeyNeverSent` and `DamagedKey` (no record), and a record, pending
    /// or full, whose key is gone (`PendingKeyLost` and `PairedKeyLost`
    /// with the key gone: a crash inside [`forget`]).
    NotPaired,
    /// A pairing whose answer the phone did not hear: the next
    /// [`pair`] or [`connect_paired`](crate::connect_paired) settles it.
    /// The state `Pending`.
    Pending,
    /// Paired, with a key the app can use. The state `Paired`.
    Paired(Names),
    /// A pairing that cannot be used and that a valid pairing code repairs
    /// ([`pair`] removes it and pairs under a new key): a file in the
    /// record's place that is no record (the state `DamagedRecord`), or a
    /// record, pending or full, whose key is damaged (`PendingKeyLost` and
    /// `PairedKeyLost` with the key damaged).
    PairWithCode,
    /// A pairing whose key or record the app may not read (the state
    /// `Unreadable`): pairing does not help while it stays so; removing the
    /// pairing ([`forget`]) does, and then a pairing code.
    RemovePairing,
}

/// The names the operator gave a paired phone, as far as it knows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Names {
    /// The person's and the device's name.
    Known { person: String, device: String },
    /// Not known: an earlier pairing was settled after its answer was lost
    /// (the server's operator knows them).
    Unknown,
}

/// The status of the pairing kept in `dir`, for the screen: read without
/// connecting, waiting for nothing and changing nothing. A record whose key
/// is gone or cannot be used is never shown as paired.
pub fn status(dir: &Path) -> Status {
    match State::read(dir) {
        State::Unpaired | State::KeyNeverSent(_) | State::DamagedKey => Status::NotPaired,
        // A crash inside `forget`: nothing is left to use.
        State::PendingKeyLost(KeyLost::Gone) | State::PairedKeyLost(KeyLost::Gone) => {
            Status::NotPaired
        }
        State::Pending { .. } => Status::Pending,
        State::Paired { record, .. } => Status::Paired(record.names()),
        // A valid code repairs it.
        State::PendingKeyLost(KeyLost::Damaged)
        | State::PairedKeyLost(KeyLost::Damaged)
        | State::DamagedRecord => Status::PairWithCode,
        State::Unreadable { .. } => Status::RemovePairing,
    }
}

/// [`forget`], by a caller that holds the directory.
pub(crate) fn discard(dir: &Path) -> io::Result<()> {
    if !dir.try_exists()? {
        return Ok(());
    }
    remove_if_there(&dir.join(identity::KEY_FILE))?;
    File::open(dir)?.sync_all()?;
    let key_part = (format!("{}.", identity::KEY_FILE), ".part");
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let part_of = |(start, end): (&str, &str)| name.starts_with(start) && name.ends_with(end);
        if part_of((key_part.0.as_str(), key_part.1)) || part_of(RECORD_PART) {
            remove_if_there(&dir.join(name))?;
        }
    }
    remove_record(dir)
}

/// Why a device was not paired, for the person to act on. Its `Display` is
/// a sentence for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingFailed {
    /// The code was mistyped, or is not one this app reads.
    BadCode(CodeError),
    /// The device has a full pairing record already.
    AlreadyPaired,
    /// No address of the code answered.
    Unreachable,
    /// Something answered at an address of the code, and did not prove the
    /// server key the code names; no address had the server.
    SomebodyElse,
    /// The server took no offer with the code: it is used up, wrong or too
    /// old (the server does not tell them apart).
    NoSuchOffer,
    /// The server has as many pairings under way as it takes.
    Busy,
    /// The pairing ran out of time before an answer was heard. The server
    /// may have paired the device: the record stays pending, and the next
    /// `pair` or `connect_paired` settles it.
    TimedOut,
    /// The server failed on the pairing.
    ServerFault,
    /// The server and the device did not understand each other.
    ServerError,
    /// The connection broke off during the pairing.
    Lost,
    /// The server ended the connection during the pairing, with nothing
    /// wrong (it stops, say); its reason. The server may have paired the
    /// device: the record stays pending.
    Ended(String),
    /// The device cannot keep its key or its record.
    Storage(StorageFault),
    /// The transport cannot be set up on this device.
    Unworkable(String),
    /// A pending record of an earlier pairing could not be settled: its
    /// server could not be reached, was busy or failed. Nothing was sent
    /// with the code. Why the settling connection failed.
    Unsettled(SettleFailed),
    /// Another pairing, settlement or [`forget`] held the device's
    /// directory for longer than [`Settings::wait_for_directory`]; nothing
    /// was done.
    PairingUnderWay,
}

impl fmt::Display for PairingFailed {
    /// Whole sentences in plain words for the person, each saying what to
    /// do.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairingFailed::BadCode(error) => {
                // The code's sentence is a part of one: it gets its capital.
                let error = error.to_string();
                let mut chars = error.chars();
                if let Some(first) = chars.next() {
                    write!(f, "{}{}", first.to_uppercase(), chars.as_str())?;
                }
                f.write_str(".")
            }
            PairingFailed::AlreadyPaired => f.write_str(
                "This phone is already paired with a server. A phone is paired with one \
                 archive at a time: remove the pairing in the app first, then type the new \
                 pairing code.",
            ),
            PairingFailed::Unreachable => f.write_str(
                "The server did not answer at any address in the pairing code. Check that \
                 the server is running and that the phone is in a network it can be reached \
                 from, then try again.",
            ),
            PairingFailed::SomebodyElse => f.write_str(
                "Somebody else answered at the server's address: it is not the server that \
                 made this pairing code. Check that the phone is in the right network, or \
                 make a new code on the server.",
            ),
            PairingFailed::NoSuchOffer => f.write_str(
                "The server did not take this pairing code: it is used up, wrong or too old. \
                 Make a new code on the server and type it in.",
            ),
            PairingFailed::Busy => {
                f.write_str("The server is busy with other pairings. Try again in a moment.")
            }
            PairingFailed::TimedOut => f.write_str(
                "The server did not answer in time. Try again in a moment: the app first \
                 finds out whether the server paired this phone after all.",
            ),
            PairingFailed::ServerFault => f.write_str(
                "The server failed during the pairing. Try again later: the app first \
                 finds out whether the server paired this phone after all.",
            ),
            PairingFailed::ServerError => f.write_str(
                "The server answered in a way this app does not understand. Update the app \
                 and the server.",
            ),
            PairingFailed::Lost => f.write_str(
                "The connection to the server broke off during the pairing. Try again: the \
                 app first finds out whether the pairing went through.",
            ),
            PairingFailed::Ended(why) => {
                f.write_str("The server ended the connection during the pairing")?;
                if !why.is_empty() {
                    write!(f, ": {why}")?;
                }
                f.write_str(
                    ". Try again: the app first finds out whether the pairing went through.",
                )
            }
            PairingFailed::Storage(fault) => fault.fmt(f),
            PairingFailed::Unworkable(why) => write!(
                f,
                "This app cannot pair on this phone: {why}. Check that the app may use the \
                 network, then try again."
            ),
            PairingFailed::Unsettled(why) => {
                let cause = match why {
                    SettleFailed::NoAddress => {
                        return f.write_str(
                            "An earlier pairing is not settled yet: the pairing kept on this \
                             phone names no address. Remove the pairing in the app, then pair \
                             again with a pairing code.",
                        );
                    }
                    // Only `pair` with a code of the pending record's own
                    // server gives it: a code of a server set up anew names
                    // another key.
                    SettleFailed::NotTheServer => {
                        return f.write_str(
                            "Something else answers at the server's addresses, so the earlier \
                             pairing could not be checked. Check that this phone is in the \
                             right network, then try again.",
                        );
                    }
                    SettleFailed::Busy => "the server was busy when the app asked it",
                    SettleFailed::ServerFault(_) => "the server had a fault when the app asked it",
                    SettleFailed::Ended(_) => {
                        "the server ended the connection when the app asked it"
                    }
                    SettleFailed::Replaced => {
                        "another connection of this phone took the place of the one that asked"
                    }
                    SettleFailed::Unworkable(_) => {
                        "the app could not set up a connection to ask the server"
                    }
                    SettleFailed::Unreachable(_) => "the server could not be reached",
                };
                write!(
                    f,
                    "An earlier pairing is not settled yet: {cause}. Check that the server is \
                     running, then try again later."
                )
            }
            PairingFailed::PairingUnderWay => f.write_str(
                "Another part of the app is still busy with the pairing of this phone, so \
                 nothing was done. Try again in a moment; close the app and open it again if \
                 this stays so.",
            ),
        }
    }
}

impl std::error::Error for PairingFailed {}

/// Why [`forget`] did not remove the pairing, for the person to act on.
/// Its `Display` is a sentence for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgetFailed {
    /// The phone's storage is full; the system's words. (Removing takes
    /// no room, but a part file left by a writer is looked for.)
    Full(String),
    /// The key, the record or their directory could not be removed or
    /// read; the system's words. Never "remove the pairing": that is what
    /// failed.
    Directory(String),
    /// A pairing or a settlement held the device's directory for longer
    /// than [`Settings::wait_for_directory`]; nothing was removed.
    PairingUnderWay,
}

impl fmt::Display for ForgetFailed {
    /// Whole sentences in plain words for the person, each saying what to
    /// do.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForgetFailed::Full(why) => StorageFault::Full(why.clone()).fmt(f),
            ForgetFailed::Directory(why) => {
                StorageFault::File(StoredFile::Directory, why.clone()).fmt(f)
            }
            ForgetFailed::PairingUnderWay => f.write_str(
                "Another part of the app is still busy with the pairing of this phone, so the \
                 pairing was not removed. Try again in a moment; close the app and open it \
                 again if this stays so.",
            ),
        }
    }
}

impl std::error::Error for ForgetFailed {}

impl ForgetFailed {
    /// The step that helps, as its sentence tells it.
    pub fn way_on(&self) -> WayOn {
        match self {
            ForgetFailed::Full(_) | ForgetFailed::Directory(_) | ForgetFailed::PairingUnderWay => {
                WayOn::TryAgain
            }
        }
    }
}

/// The step that helps after a failure, for the app to offer as a button:
/// no reason is a bare error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayOn {
    /// The same step later.
    TryAgain,
    /// Pair, with the same code or a new one: the same code may be used
    /// again while it is valid (10 minutes from when the server made it)
    /// and no phone paired with it.
    PairingCode,
    /// Remove the pairing ([`forget`]), then pair.
    RemovePairing,
    /// The person who runs the server must act: a new pairing code is
    /// needed, or the phone was revoked.
    AskOperator,
    /// The app (and the server) must be updated: they do not understand
    /// each other, or the code is of a newer version.
    UpdateApp,
    /// Nothing needs to be done.
    Nothing,
    /// Either of two steps, both true: the same step later (the phone is
    /// in a wrong network, say), or removing the pairing and pairing anew
    /// (the server was set up anew). The app offers both, trying again
    /// first.
    TryAgainOrRemovePairing,
    /// Remove the pairing ([`forget`]), then pair with a new pairing code
    /// from the person who runs the server: the server does not accept
    /// this phone any more.
    RemovePairingThenAskOperator,
}

impl PairingFailed {
    /// The step that helps, as its sentence tells it.
    pub fn way_on(&self) -> WayOn {
        match self {
            // A code without an address is made anew on the server.
            PairingFailed::BadCode(CodeError::NoAddress) => WayOn::AskOperator,
            // A code of a newer version.
            PairingFailed::BadCode(
                CodeError::NewerVersion
                | CodeError::UnknownKind(_)
                | CodeError::UnknownCount(_)
                | CodeError::UnknownTrailer,
            ) => WayOn::UpdateApp,
            PairingFailed::BadCode(
                CodeError::NotACode
                | CodeError::BadCharacter(_)
                | CodeError::Mistyped
                | CodeError::TooShort
                | CodeError::TooLong
                | CodeError::TooManyAddresses(_),
            ) => WayOn::PairingCode,
            PairingFailed::AlreadyPaired => WayOn::RemovePairing,
            PairingFailed::NoSuchOffer | PairingFailed::SomebodyElse => WayOn::AskOperator,
            PairingFailed::Unreachable
            | PairingFailed::Busy
            | PairingFailed::TimedOut
            | PairingFailed::ServerFault
            | PairingFailed::Lost
            | PairingFailed::Ended(_)
            | PairingFailed::Unworkable(_)
            | PairingFailed::PairingUnderWay => WayOn::TryAgain,
            PairingFailed::Storage(fault) => fault.way_on(),
            PairingFailed::ServerError => WayOn::UpdateApp,
            PairingFailed::Unsettled(SettleFailed::NoAddress) => WayOn::RemovePairing,
            // The same code would meet the same answer: the network is
            // what to check.
            PairingFailed::Unsettled(
                SettleFailed::NotTheServer
                | SettleFailed::Busy
                | SettleFailed::Unreachable(_)
                | SettleFailed::Ended(_)
                | SettleFailed::Replaced
                | SettleFailed::ServerFault(_)
                | SettleFailed::Unworkable(_),
            ) => WayOn::TryAgain,
        }
    }
}

/// What a pairing came to.
#[must_use = "an earlier pairing completed instead must be told to the person"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paired {
    /// Paired with the code given.
    New(Record),
    /// An earlier pairing, whose outcome the phone had not learned, was
    /// completed; the code given was not used, and its offer stays open on
    /// the server until it is used or too old. **The app must tell the
    /// person so**: the phone is paired with the archive of that earlier
    /// code, not by the code just typed, and the record has no names.
    Earlier(Record),
}

/// How a pending record was settled.
pub(crate) enum Settled {
    /// The server took the key: the connection, and whether the full
    /// record was written.
    Paired(Connection, io::Result<Record>),
    /// The server refused the key: the key and the pending record are
    /// deleted, or the error that kept them.
    NotPaired(io::Result<()>),
    /// Not settled; why the connection failed.
    Unsettled(SettleFailed),
}

/// Why a settling connection failed: exactly the ends a settlement can
/// meet short of an answer (see [`settle`]). The pending record stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettleFailed {
    /// The pending record names no address.
    NoAddress,
    /// Something answered at an address and did not prove the server's
    /// key; no address had the server.
    NotTheServer,
    /// The server is busy.
    Busy,
    /// No address could be reached; why the last could not.
    Unreachable(String),
    /// The server ended the connection before the session, with nothing
    /// wrong; its reason.
    Ended(String),
    /// Another connection of this phone took the settling one's place.
    Replaced,
    /// The server failed before the session; its words.
    ServerFault(String),
    /// The settings or the transport cannot work; nothing was sent.
    Unworkable(String),
}

impl From<SettleFailed> for Closed {
    /// The same reason, as a connection gives it.
    fn from(failed: SettleFailed) -> Closed {
        match failed {
            SettleFailed::NoAddress => Closed::BadRecord,
            SettleFailed::NotTheServer => Closed::NotTheServer,
            SettleFailed::Busy => Closed::Busy,
            SettleFailed::Unreachable(why) => Closed::Unreachable(why),
            SettleFailed::Ended(why) => Closed::Ended(why),
            SettleFailed::Replaced => Closed::Replaced,
            SettleFailed::ServerFault(why) => Closed::ServerFault(why),
            SettleFailed::Unworkable(why) => Closed::Unworkable(why),
        }
    }
}

/// Settles the pending record `record` of `dir` with one sync connection
/// with its key: at the addresses `also` (those of a new code of the same
/// server, which may have moved), IPv6 first, and then at the record's
/// own that `also` does not name. Admitted at one of `also` that the
/// record does not name, the full record keeps the addresses of `also`;
/// else its own. Refused, the key went out in a request the server did
/// not confirm: it is deleted with the record.
pub(crate) async fn settle(
    identity: &Identity,
    record: &Record,
    also: &[SocketAddr],
    dir: &Path,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Settled {
    let also = ipv6_first(also);
    let mut addresses = also.clone();
    addresses.extend(
        ipv6_first(record.addresses())
            .into_iter()
            .filter(|at| !also.contains(at)),
    );
    let Some((&first, rest)) = addresses.split_first() else {
        return Settled::Unsettled(SettleFailed::NoAddress);
    };
    match connect_any(identity, record.server(), first, rest, source, settings).await {
        Ok((connection, at)) => {
            let settled = if record.addresses().contains(&at) {
                record.settled()
            } else {
                Record {
                    addresses: also,
                    ..record.settled()
                }
            };
            let written = settled.write(dir).map(|()| settled);
            Settled::Paired(connection, written)
        }
        Err(NotConnected::Refused) => Settled::NotPaired(discard(dir)),
        Err(NotConnected::NotTheServer) => Settled::Unsettled(SettleFailed::NotTheServer),
        Err(NotConnected::Busy) => Settled::Unsettled(SettleFailed::Busy),
        Err(NotConnected::Unreachable(why)) => Settled::Unsettled(SettleFailed::Unreachable(why)),
        Err(NotConnected::Ended(why)) => Settled::Unsettled(SettleFailed::Ended(why)),
        Err(NotConnected::Replaced) => Settled::Unsettled(SettleFailed::Replaced),
        Err(NotConnected::ServerFault(why)) => Settled::Unsettled(SettleFailed::ServerFault(why)),
        Err(NotConnected::Unworkable(why)) => Settled::Unsettled(SettleFailed::Unworkable(why)),
    }
}

/// Connects to the server of `record`: its addresses, IPv6 first, one
/// after another. The next is tried when one cannot be reached or did not
/// prove the server's key; any other answer stands.
pub(crate) async fn connect_to(
    identity: &Identity,
    record: &Record,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Result<Connection, Closed> {
    let addresses = ipv6_first(record.addresses());
    // A record that names no address is no pairing record.
    let Some((&first, rest)) = addresses.split_first() else {
        return Err(Closed::BadRecord);
    };
    connect_any(identity, record.server(), first, rest, source, settings)
        .await
        .map(|(connection, _)| connection)
        .map_err(Closed::from)
}

/// Connects to the server `server` at `first` and then at `rest`, in
/// their order, one after another; the connection and the address that
/// gave it. The next is tried when one cannot be reached or did not prove
/// the server's key; any other answer stands. At least one address is
/// tried: with none answering, `NotTheServer` if any address gave it,
/// else why the last could not be reached.
async fn connect_any(
    identity: &Identity,
    server: PublicKey,
    first: SocketAddr,
    rest: &[SocketAddr],
    source: Arc<dyn Source>,
    settings: Settings,
) -> Result<(Connection, SocketAddr), NotConnected> {
    let attempt = |at| connect_at(identity, server, at, source.clone(), settings);
    let mut missed = match Missed::of(attempt(first).await) {
        Ok(missed) => missed,
        Err(answer) => return answer.map(|connection| (connection, first)),
    };
    for &at in rest {
        match Missed::of(attempt(at).await) {
            Ok(now) => missed = missed.then(now),
            Err(answer) => return answer.map(|connection| (connection, at)),
        }
    }
    Err(missed.into())
}

/// The most telling failure of the addresses tried so far, one after
/// another.
enum Missed {
    /// None could be reached; why the last could not.
    Unreachable(String),
    /// Something answered at one and did not prove the server's key.
    NotTheServer,
}

impl Missed {
    /// An attempt that missed, so that the next address is tried; or its
    /// answer, which stands. (It passes every other answer on as it is.)
    fn of(
        attempt: Result<Connection, NotConnected>,
    ) -> Result<Missed, Result<Connection, NotConnected>> {
        match attempt {
            Err(NotConnected::NotTheServer) => Ok(Missed::NotTheServer),
            Err(NotConnected::Unreachable(why)) => Ok(Missed::Unreachable(why)),
            answer => Err(answer),
        }
    }

    /// The most telling of this and the miss after it: something that
    /// answered says more.
    fn then(self, now: Missed) -> Missed {
        match (self, now) {
            (Missed::NotTheServer, _) | (_, Missed::NotTheServer) => Missed::NotTheServer,
            (Missed::Unreachable(_), Missed::Unreachable(why)) => Missed::Unreachable(why),
        }
    }
}

impl From<Missed> for NotConnected {
    fn from(missed: Missed) -> NotConnected {
        match missed {
            Missed::Unreachable(why) => NotConnected::Unreachable(why),
            Missed::NotTheServer => NotConnected::NotTheServer,
        }
    }
}

/// A source with no pictures: a settling connection offers none.
struct Nothing;

impl Source for Nothing {
    fn read(&self, _: Handle, _: u64, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("no picture is offered"))
    }
}

/// Closes `connection` and waits a moment for its end.
async fn close_quietly(mut connection: Connection) {
    connection.close();
    let _ = tokio::time::timeout(CLOSING, async {
        while let Some(event) = connection.next().await {
            if matches!(event, Event::Closed(_)) {
                return;
            }
        }
    })
    .await;
}

/// Pairs the device whose identity is kept in `dir` with the code `code`
/// as typed: see the module's doc. The code is
/// read first: a mistyped code is told as such whatever is pending. Gives
/// the record written: [`Paired::New`] with the names the operator gave
/// the device, or [`Paired::Earlier`], without names, when an earlier
/// pairing whose outcome the phone had not learned was completed instead;
/// the code is not used then, and the app must tell the person.
///
/// **It must run on a tokio runtime**, whose tasks and timer carry the
/// connections. With `c` the connect deadline
/// ([`Settings::connect_within`], 30 seconds by default), `n` addresses in
/// the code (at most 8) and `m` more in a pending record of the same
/// server (at most 8), it takes at most [`Settings::wait_for_directory`]
/// (`w`) for the directory, then (`n` + `m`) × `c` to settle the pending
/// record (each address within `c`), then (`n` + 1) × `c` to pair (each
/// address within `c`, and the exchange with the one that answers within
/// `c`), and a second to close: `w` + (2`n` + `m` + 1) × `c` + 1 second,
/// with the defaults and 8 addresses each 15 minutes + 751 seconds, about
/// 27.5 minutes in the worst case. A server that answers ends it at once.
///
/// It holds the directory from start to end, so that a second `pair`, a
/// [`connect_paired`](crate::connect_paired) or a [`forget`] cannot act on
/// a record or a key while a request with that key may be under way. A
/// second `pair` waits for the first and then finds it paired, or settles
/// what it left; `forget` waits too. The wait is bounded by the first
/// call's own bound after its wait, (2`n` + `m` + 1) × `c` + 1 second, at
/// most 751 seconds (about 12.5 minutes) with the defaults; the default
/// `w`, 15 minutes, is longer. A holder in another process that hangs
/// without dying (its lock dies with it) could hold it longer: the wait
/// ends after `w` with [`PairingFailed::PairingUnderWay`], nothing done.
pub async fn pair(code: &str, dir: &Path, settings: Settings) -> Result<Paired, PairingFailed> {
    let code: PairingCode = code.parse().map_err(PairingFailed::BadCode)?;
    let storage =
        |error: io::Error| PairingFailed::Storage(StorageFault::of(StoredFile::Directory, &error));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(storage)?;
    let _held = match Held::wait(dir, settings.wait_for_directory)
        .await
        .map_err(storage)?
    {
        Waited::Held(held) => held,
        Waited::TimedOut => return Err(PairingFailed::PairingUnderWay),
    };
    pair_held(code, dir, settings).await
}

/// [`pair`], by a caller that holds `dir`: one move after another from
/// the state the directory is in, until the pairing is done or failed.
async fn pair_held(
    code: PairingCode,
    dir: &Path,
    settings: Settings,
) -> Result<Paired, PairingFailed> {
    let storage =
        |error: io::Error| PairingFailed::Storage(StorageFault::of(StoredFile::Directory, &error));
    let server = PublicKey::from_bytes(*code.server_key());
    let mut state = State::read(dir);
    loop {
        state = match state {
            State::Unpaired => State::make_key(dir)?,
            State::KeyNeverSent(identity) => return request(identity, &code, dir, settings).await,
            State::Pending { record, identity } => match CodeNames::of(&record, server) {
                // An earlier pairing with the code's server: settled first,
                // at the record's addresses and the code's.
                CodeNames::RecordsServer => {
                    match settle(
                        &identity,
                        &record,
                        code.addresses(),
                        dir,
                        Arc::new(Nothing),
                        settings,
                    )
                    .await
                    {
                        Settled::Paired(connection, written) => {
                            close_quietly(connection).await;
                            return written.map(Paired::Earlier).map_err(storage);
                        }
                        Settled::NotPaired(forgotten) => {
                            forgotten.map_err(storage)?;
                            State::Unpaired
                        }
                        Settled::Unsettled(why) => return Err(PairingFailed::Unsettled(why)),
                    }
                }
                // An earlier pairing with another server: the code names
                // the server the person wants now. The key went out, so it
                // goes with the record, and the code pairs under a new key.
                CodeNames::AnotherServer => State::discard(dir).map_err(storage)?,
            },
            // A crash inside `forget`, a key or a record damaged: the
            // valid code repairs it. What is there goes, and the code
            // pairs under a new key; a damaged key is never sent.
            State::PendingKeyLost(_)
            | State::PairedKeyLost(_)
            | State::DamagedKey
            | State::DamagedRecord => State::discard(dir).map_err(storage)?,
            State::Paired { .. } => return Err(PairingFailed::AlreadyPaired),
            State::Unreadable { what, fault } => {
                return Err(PairingFailed::Storage(StorageFault::Unreadable(
                    what, fault,
                )));
            }
        };
    }
}

/// Which server a code names, beside a pending record.
enum CodeNames {
    /// The pending record's own server.
    RecordsServer,
    /// Another server.
    AnotherServer,
}

impl CodeNames {
    fn of(record: &Record, server: PublicKey) -> CodeNames {
        if record.server() == server {
            CodeNames::RecordsServer
        } else {
            CodeNames::AnotherServer
        }
    }
}

listed! {
    /// What a key that is not there to be used is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum KeyLost {
        /// There is no key file.
        Gone,
        /// The key file does not hold a whole key, or others than the app
        /// may read it.
        Damaged,
    }
}

/// The state the device's directory is in, as its files say: every state
/// a pairing, interrupted anywhere, can leave. Read in one place
/// ([`State::read`]); [`pair`], [`connect_paired`](crate::connect_paired)
/// and [`forget`] decide by it.
#[derive(Debug)]
pub(crate) enum State {
    /// No key and no record: never paired.
    Unpaired,
    /// A key and no record: the key never went out in a request.
    KeyNeverSent(Identity),
    /// A pending record and its key: the request may have reached the
    /// server, and no answer was heard.
    Pending { record: Record, identity: Identity },
    /// A pending record whose key is gone or cannot be used.
    PendingKeyLost(KeyLost),
    /// A full record and a good key.
    Paired { record: Record, identity: Identity },
    /// A full record whose key is gone or cannot be used.
    PairedKeyLost(KeyLost),
    /// A file in the record's place that is no pairing record.
    DamagedRecord,
    /// No record, and a key that cannot be used.
    DamagedKey,
    /// The key or the record is there, and the app may not read it (a
    /// permission, an error of input or output): nothing is known of the
    /// pairing. The files are kept; [`forget`] removes them.
    Unreadable { what: StoredFile, fault: String },
}

listed! {
    /// The name of a [`State`] without its data, for the test that walks
    /// every state; [`State::kind`] names one for each state.
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum StateKind {
        Unpaired,
        KeyNeverSent,
        Pending,
        PendingKeyLost,
        Paired,
        PairedKeyLost,
        DamagedRecord,
        DamagedKey,
        Unreadable,
    }
}

impl State {
    /// Its kind.
    #[cfg(test)]
    pub(crate) fn kind(&self) -> StateKind {
        match self {
            State::Unpaired => StateKind::Unpaired,
            State::KeyNeverSent(_) => StateKind::KeyNeverSent,
            State::Pending { .. } => StateKind::Pending,
            State::PendingKeyLost(_) => StateKind::PendingKeyLost,
            State::Paired { .. } => StateKind::Paired,
            State::PairedKeyLost(_) => StateKind::PairedKeyLost,
            State::DamagedRecord => StateKind::DamagedRecord,
            State::DamagedKey => StateKind::DamagedKey,
            State::Unreadable { .. } => StateKind::Unreadable,
        }
    }

    /// The state of `dir`, read without changing anything. A record or a
    /// key that cannot be read for an error of permission or of input or
    /// output is [`State::Unreadable`]: it says nothing about the pairing.
    pub(crate) fn read(dir: &Path) -> State {
        let record = match Record::load(dir) {
            Ok(record) => record,
            Err(error) => {
                return match error.fault {
                    RecordFault::NotARecord => State::DamagedRecord,
                    RecordFault::Unreadable(_) => State::Unreadable {
                        what: StoredFile::Record,
                        fault: error.why,
                    },
                };
            }
        };
        let unreadable = |error: String| State::Unreadable {
            what: StoredFile::Key,
            fault: error,
        };
        let key = match Identity::load(dir) {
            Ok(identity) => Ok(identity),
            Err(KeyError::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound => {
                Err(KeyLost::Gone)
            }
            Err(KeyError::OthersCanRead { .. } | KeyError::NotAKey { .. }) => Err(KeyLost::Damaged),
            // An error of permission or of input or output says nothing
            // about the key: it is kept.
            Err(KeyError::Io { error, .. } | KeyError::NotFlushed { error, .. }) => {
                return unreadable(error.to_string());
            }
            Err(error @ KeyError::Exists { .. }) => return unreadable(error.to_string()),
        };
        match (record, key) {
            (None, Err(KeyLost::Gone)) => State::Unpaired,
            (None, Ok(identity)) => State::KeyNeverSent(identity),
            (None, Err(KeyLost::Damaged)) => State::DamagedKey,
            (Some(record), key) => match (&record.kind, key) {
                (RecordKind::Pending, Ok(identity)) => State::Pending { record, identity },
                (RecordKind::Settled | RecordKind::Named { .. }, Ok(identity)) => {
                    State::Paired { record, identity }
                }
                (RecordKind::Pending, Err(lost)) => State::PendingKeyLost(lost),
                (RecordKind::Settled | RecordKind::Named { .. }, Err(lost)) => {
                    State::PairedKeyLost(lost)
                }
            },
        }
    }

    /// From any state to [`State::Unpaired`]: the key, then the record,
    /// each flushed (see [`discard`]).
    pub(crate) fn discard(dir: &Path) -> io::Result<State> {
        discard(dir)?;
        Ok(State::Unpaired)
    }

    /// From [`State::Unpaired`] to [`State::KeyNeverSent`]: a key is made.
    fn make_key(dir: &Path) -> Result<State, PairingFailed> {
        Identity::load_or_make(dir)
            .map(State::KeyNeverSent)
            .map_err(|error| PairingFailed::Storage(StorageFault::of_key(error)))
    }
}

/// From [`State::KeyNeverSent`]: the pairing with `code`, under the key
/// `identity`. A pending record is written before anything is sent; the
/// move ends paired, unpaired with the key kept (nothing sent),
/// [`State::Unpaired`] (the key went out and the server said no), or
/// pending.
async fn request(
    identity: Identity,
    code: &PairingCode,
    dir: &Path,
    settings: Settings,
) -> Result<Paired, PairingFailed> {
    let storage =
        |error: io::Error| PairingFailed::Storage(StorageFault::of(StoredFile::Directory, &error));
    let server = PublicKey::from_bytes(*code.server_key());
    let end = DeviceEnd::new(identity.keys(), server, Protocol::Pairing)
        .map_err(|error| PairingFailed::Unworkable(error.to_string()))?;
    let addresses = ipv6_first(code.addresses());
    let pending = Record {
        server,
        addresses: addresses.clone(),
        kind: RecordKind::Pending,
    };
    // Before anything is sent.
    pending.write(dir).map_err(storage)?;
    let mut unanswered = Unanswered::NoAnswer;
    for &at in &addresses {
        match attempt(&end, code, at, settings).await {
            Attempt::NoAnswer => {}
            Attempt::NotTheServer => unanswered = Unanswered::SomebodyElse,
            // Nothing sent: the pending record goes, and the key, which
            // never went out, stays.
            Attempt::Answered(Request::NotSent(failed)) => {
                remove_record(dir).map_err(storage)?;
                return Err(failed);
            }
            Attempt::Answered(Request::MayHaveGoneOut(result)) => {
                return match result {
                    Ok((person, device)) => {
                        let record = Record {
                            kind: RecordKind::Named { person, device },
                            ..pending
                        };
                        record.write(dir).map_err(storage)?;
                        Ok(Paired::New(record))
                    }
                    // A definite "not paired" after the request went out:
                    // the key goes with the record, never to be sent again.
                    Err(PairingFailed::NoSuchOffer) => {
                        discard(dir).map_err(storage)?;
                        Err(PairingFailed::NoSuchOffer)
                    }
                    // The server may have paired the key: it stays pending.
                    Err(failed) => Err(failed),
                };
            }
        }
    }
    // Nothing was sent: the key stays.
    remove_record(dir).map_err(storage)?;
    Err(match unanswered {
        Unanswered::NoAnswer => PairingFailed::Unreachable,
        Unanswered::SomebodyElse => PairingFailed::SomebodyElse,
    })
}

/// The most telling failure of the code's addresses tried so far, none of
/// which gave an answer.
enum Unanswered {
    /// None answered.
    NoAnswer,
    /// Something answered at one and did not prove the code's key.
    SomebodyElse,
}

/// The addresses, IPv6 first, each kind in the order given.
pub(crate) fn ipv6_first(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut sorted = addresses.to_vec();
    sorted.sort_by_key(|address| address.is_ipv4());
    sorted
}

/// How one address of the code answered.
enum Attempt {
    /// No answer in time, no socket, or a connection that broke off before
    /// the server took it: the next address is tried.
    NoAnswer,
    /// The peer did not prove the code's key.
    NotTheServer,
    /// The server gave its answer; whether the request went out.
    Answered(Request),
}

/// Whether the request went out to a server that answered, and the answer.
enum Request {
    /// The server answered before it took the connection: nothing was
    /// sent, and the answer is why not.
    NotSent(PairingFailed),
    /// The server took the connection, and the request may have reached
    /// it: the names, or why not.
    MayHaveGoneOut(Result<(String, String), PairingFailed>),
}

async fn attempt(
    end: &DeviceEnd,
    code: &PairingCode,
    at: SocketAddr,
    settings: Settings,
) -> Attempt {
    let unspecified = match at.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let Ok(endpoint) = quinn::Endpoint::client(SocketAddr::new(unspecified, 0)) else {
        return Attempt::NoAnswer;
    };
    let within = settings.connect_within;
    let connected = match tokio::time::timeout(within, end.connect(&endpoint, at)).await {
        Err(_) => return Attempt::NoAnswer,
        Ok(Ok(connected)) => connected,
        Ok(Err(failed)) => {
            return match failed {
                ConnectFailed::NotTheServer => Attempt::NotTheServer,
                // The server proved its key and took no pairing: no offer
                // is open.
                ConnectFailed::Refused => not_sent(PairingFailed::NoSuchOffer),
                ConnectFailed::Busy => not_sent(PairingFailed::Busy),
                ConnectFailed::ServerFault => not_sent(PairingFailed::ServerFault),
                // Closed before the grant, so nothing was sent: the server
                // stops, or (not for a pairing, which no server replaces)
                // took a newer connection.
                ConnectFailed::Ended(why) => not_sent(PairingFailed::Ended(why)),
                ConnectFailed::Replaced => not_sent(PairingFailed::Lost),
                ConnectFailed::Lost(_) => Attempt::NoAnswer,
            };
        }
    };
    let connection = connected.connection.clone();
    let answered = tokio::time::timeout(within, exchange(connected, code, settings)).await;
    connection.close(VarInt::from_u32(close::DONE), b"");
    // The close reaches the server before the endpoint goes.
    let _ = tokio::time::timeout(CLOSING, endpoint.wait_idle()).await;
    Attempt::Answered(Request::MayHaveGoneOut(
        answered.unwrap_or(Err(PairingFailed::TimedOut)),
    ))
}

/// An answer before the server took the connection: nothing was sent.
fn not_sent(failed: PairingFailed) -> Attempt {
    Attempt::Answered(Request::NotSent(failed))
}

/// The exchange on the one stream: the request, then the server's answer.
async fn exchange(
    connected: spiegelbild_transport::Connected,
    code: &PairingCode,
    settings: Settings,
) -> Result<(String, String), PairingFailed> {
    let spiegelbild_transport::Connected {
        mut send, mut recv, ..
    } = connected;
    let mut machine = DevicePairing::new(code, settings.limits);
    // The request before anything of the server is read.
    let request = machine.take_bytes();
    if let Err(error) = send.write_all(&request).await {
        return Err(match error {
            quinn::WriteError::ConnectionLost(error) => lost(error),
            _ => PairingFailed::Lost,
        });
    }
    let _ = send.finish();
    let outcome = loop {
        if let Some(outcome) = machine.outcome() {
            break outcome.clone();
        }
        match recv.read_chunk(CHUNK, true).await {
            Ok(Some(chunk)) => machine.received(&chunk.bytes),
            Ok(None) | Err(ReadError::Reset(_)) => machine.ended(),
            Err(ReadError::ConnectionLost(error)) => return Err(lost(error)),
            Err(_) => return Err(PairingFailed::Lost),
        }
    };
    match outcome {
        PairingOutcome::Paired { person, device } => {
            // A name the record cannot hold on its line is no name an
            // operator gives.
            if [&person, &device]
                .iter()
                .any(|name| name.is_empty() || name.chars().any(char::is_control))
            {
                return Err(PairingFailed::ServerError);
            }
            Ok((person, device))
        }
        PairingOutcome::NotPaired(_) => Err(PairingFailed::NoSuchOffer),
        PairingOutcome::Failed(_) => Err(PairingFailed::ServerError),
    }
}

/// Why the pairing failed, from how the connection was closed.
fn lost(error: ConnectionError) -> PairingFailed {
    let ConnectionError::ApplicationClosed(closed) = error else {
        return PairingFailed::Lost;
    };
    match u32::try_from(closed.error_code.into_inner()) {
        Ok(close::TIMED_OUT) => PairingFailed::TimedOut,
        Ok(close::BUSY) => PairingFailed::Busy,
        Ok(close::SERVER_FAULT) => PairingFailed::ServerFault,
        Ok(close::REFUSED) => PairingFailed::NoSuchOffer,
        Ok(close::PROTOCOL) => PairingFailed::ServerError,
        Ok(close::DONE) => {
            PairingFailed::Ended(String::from_utf8_lossy(&closed.reason).into_owned())
        }
        _ => PairingFailed::Lost,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty directory below the build directory, never under /tmp.
    fn fresh_dir(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().join("unit-tmp").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn record(port: u16) -> Record {
        Record {
            server: PublicKey::from_bytes([port as u8; 32]),
            addresses: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            kind: RecordKind::Named {
                person: "anna".into(),
                device: "phone".into(),
            },
        }
    }

    /// Every `Closed`, with reasons such as the server, quinn and the
    /// file system give.
    fn every_closed() -> Vec<Closed> {
        use spiegelbild_wire::ProtocolError;
        vec![
            Closed::Done,
            Closed::NotTheServer,
            Closed::Refused,
            Closed::Busy,
            Closed::Unreachable("no answer within 500 ms".into()),
            Closed::Lost("timed out".into()),
            Closed::Ended("the server stops".into()),
            Closed::Replaced,
            Closed::ServerFault(
                "the server cannot read the entry of this phone in its registry now; try again later"
                    .into(),
            ),
            Closed::ServerFault(
                "the server cannot read its registry at the moment; try again later".into(),
            ),
            Closed::ServerFault("the server cannot take this connection now".into()),
            Closed::ServerError(ProtocolError::UnknownType(0x7f)),
            Closed::ServerError(ProtocolError::WrongFirst {
                expected: 3,
                got: 5,
            }),
            Closed::DeviceError(ProtocolError::UnexpectedMessage.to_string()),
            Closed::Unworkable("a read must take at least one byte".into()),
            Closed::Storage(StorageFault::Unreadable(
                StoredFile::Key,
                "Permission denied (os error 13)".into(),
            )),
            Closed::Storage(StorageFault::File(
                StoredFile::Directory,
                "Input/output error (os error 5)".into(),
            )),
            Closed::NotPaired,
            Closed::BadRecord,
            Closed::PairingUnderWay,
            Closed::PairingBroken,
            Closed::EarlierPairingRefused,
        ]
        .into_iter()
        .chain(connection_errors().into_iter().flat_map(|error| {
            [
                crate::connection::closed_by(error.clone()),
                Closed::from(crate::connection::connect_failed(ConnectFailed::from(error))),
            ]
        }))
        .collect()
    }

    /// Every kind of `ConnectionError` quinn gives, as the server or the
    /// network bring them about.
    fn connection_errors() -> Vec<quinn::ConnectionError> {
        use quinn::{ConnectionError as E, TransportErrorCode, VarInt};
        vec![
            E::VersionMismatch,
            E::TransportError(TransportErrorCode::PROTOCOL_VIOLATION.into()),
            E::ConnectionClosed(quinn::ConnectionClose {
                error_code: TransportErrorCode::INTERNAL_ERROR,
                frame_type: None,
                reason: b"gone"[..].into(),
            }),
            E::ApplicationClosed(quinn::ApplicationClose {
                error_code: VarInt::from_u32(97),
                reason: b"whatever"[..].into(),
            }),
            E::Reset,
            E::TimedOut,
            E::LocallyClosed,
            E::CidsExhausted,
        ]
    }

    /// Every `SettleFailed`, with reasons as above.
    fn every_settle_failed() -> Vec<SettleFailed> {
        vec![
            SettleFailed::NoAddress,
            SettleFailed::NotTheServer,
            SettleFailed::Busy,
            SettleFailed::Unreachable("no answer within 500 ms".into()),
            SettleFailed::Ended("the server stops".into()),
            SettleFailed::Replaced,
            SettleFailed::ServerFault("the server failed before the session began".into()),
            SettleFailed::Unworkable("a read must take at least one byte".into()),
        ]
    }

    /// Every `PairingFailed`, with reasons as above.
    fn every_pairing_failed() -> Vec<PairingFailed> {
        let mut all = vec![
            PairingFailed::BadCode(spiegelbild_wire::CodeError::Mistyped),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::BadCharacter('*')),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::NoAddress),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::NotACode),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::NewerVersion),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::UnknownKind(3)),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::TooShort),
            PairingFailed::BadCode(spiegelbild_wire::CodeError::TooLong),
            PairingFailed::AlreadyPaired,
            PairingFailed::Unreachable,
            PairingFailed::SomebodyElse,
            PairingFailed::NoSuchOffer,
            PairingFailed::Busy,
            PairingFailed::TimedOut,
            PairingFailed::ServerFault,
            PairingFailed::ServerError,
            PairingFailed::Lost,
            PairingFailed::Ended("the server stops".into()),
            PairingFailed::Storage(StorageFault::Full(
                "No space left on device (os error 28)".into(),
            )),
            PairingFailed::Storage(StorageFault::File(
                StoredFile::Key,
                "Permission denied (os error 13)".into(),
            )),
            PairingFailed::Storage(StorageFault::File(
                StoredFile::Record,
                "Input/output error (os error 5)".into(),
            )),
            PairingFailed::Storage(StorageFault::File(
                StoredFile::Directory,
                "Read-only file system (os error 30)".into(),
            )),
            PairingFailed::Storage(StorageFault::Unreadable(
                StoredFile::Key,
                "Permission denied (os error 13)".into(),
            )),
            PairingFailed::Storage(StorageFault::Unreadable(
                StoredFile::Record,
                "Input/output error (os error 5)".into(),
            )),
            PairingFailed::Unworkable("no socket".into()),
            PairingFailed::PairingUnderWay,
        ];
        all.extend(
            every_settle_failed()
                .into_iter()
                .map(PairingFailed::Unsettled),
        );
        all
    }

    /// Every `ForgetFailed`, with reasons as above.
    fn every_forget_failed() -> Vec<ForgetFailed> {
        vec![
            ForgetFailed::PairingUnderWay,
            ForgetFailed::Full("No space left on device (os error 28)".into()),
            ForgetFailed::Directory("Permission denied (os error 13)".into()),
        ]
    }

    #[test]
    fn a_failed_removal_never_says_to_remove_the_pairing() {
        // Removing the pairing is what failed: the way on is something
        // else.
        for failed in every_forget_failed() {
            assert_ne!(failed.way_on(), WayOn::RemovePairing, "{failed:?}");
            let sentence = failed.to_string();
            assert!(
                !sentence.to_lowercase().contains("remove the pairing"),
                "{failed:?}: {sentence}"
            );
        }
    }

    #[test]
    fn every_sentence_of_the_library_is_whole_plain_and_says_what_to_do() {
        let sentences = every_closed()
            .into_iter()
            .map(|closed| (format!("{closed:?}"), closed.to_string()))
            .chain(
                every_pairing_failed()
                    .into_iter()
                    .map(|failed| (format!("{failed:?}"), failed.to_string())),
            )
            .chain(
                every_forget_failed()
                    .into_iter()
                    .map(|failed| (format!("{failed:?}"), failed.to_string())),
            );
        for (debug, sentence) in sentences {
            for form in [
                "{",
                "Some(",
                "Err(",
                "peer",
                "protocol",
                "handshake",
                "prove",
            ] {
                assert!(
                    !sentence.contains(form),
                    "{debug}: {sentence:?} has {form:?}"
                );
            }
            // The system's own words in a reason are kept as they are.
            let own = sentence.replace("No space left on device", "");
            assert!(!own.contains("device"), "{debug}: {sentence:?} says device");
            assert!(
                !sentence
                    .replace("one archive at a time", "")
                    .contains("archive"),
                "{debug}: {sentence:?} says archive"
            );
            assert!(
                sentence.chars().next().is_some_and(char::is_uppercase),
                "{debug}: {sentence:?} begins without a capital"
            );
            assert!(sentence.ends_with('.'), "{debug}: {sentence:?}");
            assert!(
                sentence.matches(". ").count() >= 1 || sentence.contains(": "),
                "{debug}: {sentence:?} says nothing to do"
            );
            assert!(
                sentence.to_lowercase().matches("try again later").count() <= 1,
                "{debug}: {sentence:?} gives its advice twice"
            );
            if let Some(code) = sentence.find("code")
                && !matches!(debug.as_str(), d if d.starts_with("BadCode"))
            {
                assert!(
                    sentence[..code].ends_with("pairing "),
                    "{debug}: {sentence:?} says the code before the pairing code"
                );
            }
        }
    }

    #[test]
    fn a_bad_record_an_empty_reason_and_a_replaced_connection_say_what_fits_them() {
        // A record that names no address is not helped by waiting.
        let bad = PairingFailed::Unsettled(SettleFailed::NoAddress).to_string();
        assert!(!bad.to_lowercase().contains("try again"), "{bad}");
        assert!(bad.contains("Remove the pairing in the app"), "{bad}");
        // No reason, no colon part.
        for sentence in [
            Closed::Ended(String::new()).to_string(),
            PairingFailed::Ended(String::new()).to_string(),
        ] {
            assert!(!sentence.contains(": ."), "{sentence}");
            assert!(!sentence.contains(":  "), "{sentence}");
            assert!(
                sentence.starts_with("The server ended the connection"),
                "{sentence}"
            );
        }
        assert_eq!(
            Closed::Ended(String::new()).to_string(),
            "The server ended the connection. Try again later."
        );
        let replaced = Closed::Replaced.to_string();
        assert!(
            replaced.ends_with(
                "Nothing needs to be done; if this keeps happening, two parts of the app are \
                 connecting at once."
            ),
            "{replaced}"
        );
    }

    #[test]
    fn sentences_say_the_step_that_helps_and_no_new_code_where_nothing_was_sent() {
        for failed in [
            PairingFailed::Unsettled(SettleFailed::NoAddress).to_string(),
            Closed::BadRecord.to_string(),
        ] {
            assert!(!failed.contains("new pairing code"), "{failed}");
            assert!(failed.contains("pairing code"), "{failed}");
        }
        assert_eq!(
            Closed::EarlierPairingRefused.to_string(),
            "This phone is not paired: the earlier pairing did not go through. Pair it with a \
             pairing code."
        );
        assert_eq!(
            Closed::NotTheServer.to_string(),
            "Somebody else answered at the server's addresses. Check that this phone is in the \
             right network and try again; if the server was set up anew, remove the pairing in \
             the app and pair again with a pairing code from it."
        );
    }

    /// What a sentence says for the way on it names: phrases that only
    /// the sentences of that way have.
    fn says(way: WayOn) -> &'static [&'static str] {
        match way {
            WayOn::TryAgain => &["try again"],
            WayOn::PairingCode => &[
                "pair it with a pairing code",
                "pair it first, with a pairing code",
                "pair again with a pairing code: the app then",
                "type it again",
                "a pairing code begins with",
                "which no pairing code has",
                "is cut short",
                "is too long",
            ],
            // Any sentence that says to remove the pairing, in whatever
            // words follow.
            WayOn::RemovePairing => &["remove the pairing in the app"],
            WayOn::AskOperator => &["on the server", "whoever runs the server"],
            WayOn::UpdateApp => &["update the app"],
            WayOn::Nothing => &["nothing needs to be done"],
            // A way that names two steps has no phrase of its own: its
            // sentence has the phrases of both (see `steps`).
            WayOn::TryAgainOrRemovePairing | WayOn::RemovePairingThenAskOperator => &[],
        }
    }

    /// The single steps `way` names: itself, or both of a way that names
    /// two, in the order of [`EVERY_WAY`].
    fn steps(way: WayOn) -> Vec<WayOn> {
        match way {
            WayOn::TryAgainOrRemovePairing => vec![WayOn::TryAgain, WayOn::RemovePairing],
            WayOn::RemovePairingThenAskOperator => vec![WayOn::RemovePairing, WayOn::AskOperator],
            WayOn::TryAgain
            | WayOn::PairingCode
            | WayOn::RemovePairing
            | WayOn::AskOperator
            | WayOn::UpdateApp
            | WayOn::Nothing => vec![way],
        }
    }

    const EVERY_WAY: [WayOn; 8] = [
        WayOn::TryAgain,
        WayOn::PairingCode,
        WayOn::RemovePairing,
        WayOn::AskOperator,
        WayOn::UpdateApp,
        WayOn::Nothing,
        WayOn::TryAgainOrRemovePairing,
        WayOn::RemovePairingThenAskOperator,
    ];

    /// The single steps whose phrases `sentence` has.
    fn ways_said(sentence: &str) -> Vec<WayOn> {
        let sentence = sentence.to_lowercase();
        EVERY_WAY
            .into_iter()
            .filter(|way| says(*way).iter().any(|phrase| sentence.contains(phrase)))
            .collect()
    }

    #[test]
    fn every_reason_names_a_way_on_that_its_sentence_tells() {
        let ways = every_closed()
            .into_iter()
            .map(|closed| (format!("{closed:?}"), closed.to_string(), closed.way_on()))
            .chain(
                every_pairing_failed()
                    .into_iter()
                    .map(|failed| (format!("{failed:?}"), failed.to_string(), failed.way_on())),
            )
            .chain(
                every_forget_failed()
                    .into_iter()
                    .map(|failed| (format!("{failed:?}"), failed.to_string(), failed.way_on())),
            );
        let mut wrong = Vec::new();
        for (debug, sentence, way) in ways {
            // The phrases of the steps its way names, and of no other.
            let said = ways_said(&sentence);
            if said != steps(way) {
                wrong.push(format!(
                    "{debug}: {way:?}, and the sentence says {said:?}: {sentence:?}"
                ));
            }
            if way == WayOn::Nothing {
                assert!(
                    matches!(debug.as_str(), "Done" | "Replaced"),
                    "{debug}: no step, though it needs one"
                );
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // A way that names two steps only where both are true.
        for (debug, way) in every_closed()
            .into_iter()
            .map(|closed| (format!("{closed:?}"), closed.way_on()))
            .chain(
                every_pairing_failed()
                    .into_iter()
                    .map(|failed| (format!("{failed:?}"), failed.way_on())),
            )
        {
            match way {
                WayOn::TryAgainOrRemovePairing => {
                    assert_eq!(debug, "NotTheServer", "{debug}: {way:?}")
                }
                WayOn::RemovePairingThenAskOperator => {
                    assert_eq!(debug, "Refused", "{debug}: {way:?}")
                }
                WayOn::TryAgain
                | WayOn::PairingCode
                | WayOn::RemovePairing
                | WayOn::AskOperator
                | WayOn::UpdateApp
                | WayOn::Nothing => {}
            }
        }
        // The ways the app must show as they are.
        for (failed, way) in [
            (PairingFailed::AlreadyPaired, WayOn::RemovePairing),
            (PairingFailed::NoSuchOffer, WayOn::AskOperator),
            (PairingFailed::Unreachable, WayOn::TryAgain),
            (PairingFailed::PairingUnderWay, WayOn::TryAgain),
            (PairingFailed::ServerError, WayOn::UpdateApp),
            (
                PairingFailed::BadCode(spiegelbild_wire::CodeError::NewerVersion),
                WayOn::UpdateApp,
            ),
            (
                PairingFailed::Storage(StorageFault::Unreadable(StoredFile::Record, "x".into())),
                WayOn::RemovePairing,
            ),
            (
                PairingFailed::Storage(StorageFault::Full("x".into())),
                WayOn::TryAgain,
            ),
            (
                PairingFailed::Storage(StorageFault::File(StoredFile::Directory, "x".into())),
                WayOn::TryAgain,
            ),
            (
                PairingFailed::Unsettled(SettleFailed::Busy),
                WayOn::TryAgain,
            ),
            // The same code again meets the same answer: the network is
            // what to check.
            (
                PairingFailed::Unsettled(SettleFailed::NotTheServer),
                WayOn::TryAgain,
            ),
            (
                PairingFailed::BadCode(spiegelbild_wire::CodeError::NoAddress),
                WayOn::AskOperator,
            ),
        ] {
            assert_eq!(failed.way_on(), way, "{failed:?}");
        }
        for (closed, way) in [
            // Revoked, or another phone in its place: the pairing goes,
            // and a new code comes from the server's operator.
            (Closed::Refused, WayOn::RemovePairingThenAskOperator),
            // A wrong network, or a server set up anew: both are true.
            (Closed::NotTheServer, WayOn::TryAgainOrRemovePairing),
            (Closed::NotPaired, WayOn::PairingCode),
            (Closed::BadRecord, WayOn::PairingCode),
            // The offer it paired with is used up: a new code is needed.
            (Closed::PairingBroken, WayOn::AskOperator),
            (
                Closed::ServerError(spiegelbild_wire::ProtocolError::Truncated),
                WayOn::UpdateApp,
            ),
            (Closed::DeviceError("x".into()), WayOn::UpdateApp),
            (Closed::EarlierPairingRefused, WayOn::PairingCode),
            (Closed::Replaced, WayOn::Nothing),
            (Closed::Done, WayOn::Nothing),
            (Closed::ServerFault("x".into()), WayOn::TryAgain),
        ] {
            assert_eq!(closed.way_on(), way, "{closed:?}");
        }
    }

    #[test]
    fn an_unsettled_pairing_says_once_who_asked() {
        assert_eq!(
            PairingFailed::Unsettled(SettleFailed::Unworkable("no socket".into())).to_string(),
            "An earlier pairing is not settled yet: the app could not set up a connection to \
             ask the server. Check that the server is running, then try again later."
        );
        for why in every_settle_failed() {
            let sentence = PairingFailed::Unsettled(why.clone()).to_string();
            assert!(
                sentence.matches("the app").count() <= 1,
                "{why:?}: {sentence}"
            );
        }
    }

    #[test]
    fn an_unsettled_pairing_names_its_cause_truly() {
        for why in every_settle_failed() {
            let sentence = PairingFailed::Unsettled(why.clone()).to_string();
            let unreachable = matches!(why, SettleFailed::Unreachable(_));
            assert_eq!(
                sentence.contains("could not be reached"),
                unreachable,
                "{why:?}: {sentence}"
            );
        }
    }

    #[test]
    fn a_record_that_names_no_address_is_told_so_when_it_is_settled() {
        let no_address = Record {
            addresses: Vec::new(),
            ..record(3000)
        };
        let dir = fresh_dir("pairing-no-address");
        let identity = Identity::load_or_make(&dir).unwrap();
        let settled = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(settle(
                &identity,
                &no_address,
                &[],
                &dir,
                Arc::new(Nothing),
                Settings::default(),
            ));
        let Settled::Unsettled(why) = settled else {
            panic!("settled");
        };
        assert_eq!(why, SettleFailed::NoAddress);
        let sentence = PairingFailed::Unsettled(why).to_string();
        assert!(sentence.contains("names no address"), "{sentence}");
    }

    #[test]
    fn the_directory_is_free_once_its_holder_is_dropped_while_another_thread_starts_a_process() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        let dir = fresh_dir("pairing-held-fork");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let Waited::Held(held) = runtime
            .block_on(Held::wait(&dir, Duration::from_secs(20)))
            .unwrap()
        else {
            panic!("the directory is free");
        };
        // Another thread of the app starts a process while the directory
        // is held. Until the child runs its program, it has this process's
        // open files, the lock file among them; here it lingers there.
        let (mut told, mut tells) = UnixStream::pair().unwrap();
        let starter = std::thread::spawn(move || {
            let mut command = std::process::Command::new("true");
            // SAFETY: the closure runs in the child between fork and exec
            // and calls only write and nanosleep, which are safe there.
            unsafe {
                command.pre_exec(move || {
                    told.write_all(b"x")?;
                    std::thread::sleep(Duration::from_secs(3));
                    Ok(())
                });
            }
            command.status().unwrap()
        });
        let mut byte = [0u8; 1];
        tells.read_exact(&mut byte).unwrap();
        // The pairing ends: its holder is dropped while the child lingers.
        drop(held);
        let free = Held::try_now(&dir).unwrap();
        assert!(
            free.is_some(),
            "the directory is still held after its holder was dropped"
        );
        drop(free);
        assert!(starter.join().unwrap().success());
    }

    #[test]
    fn the_default_wait_for_the_directory_outlasts_the_longest_a_holder_holds_it_by_default() {
        let settings = Settings::default();
        // (3 × 8 + 1) × 30 seconds, and a second to close.
        assert_eq!(longest_hold(&settings), Duration::from_secs(751));
        assert!(
            settings.wait_for_directory > longest_hold(&settings),
            "a pairing waits {:?} behind one that may take {:?}",
            settings.wait_for_directory,
            longest_hold(&settings)
        );
    }

    #[test]
    fn a_part_file_a_dead_writer_left_under_this_name_is_replaced() {
        let dir = fresh_dir("pairing-dead-writer-part");
        let (start, end) = RECORD_PART;
        let next = PART_NUMBER.load(Ordering::Relaxed);
        for number in next..next + 1000 {
            let name = format!("{start}{}.{number}{end}", std::process::id());
            fs::write(dir.join(name), b"half a record").unwrap();
        }
        record(3000).write(&dir).expect("written");
        assert_eq!(Record::load(&dir).unwrap().unwrap(), record(3000));
    }

    #[test]
    fn two_writers_at_once_each_write_a_whole_record() {
        let dir = fresh_dir("pairing-two-writers");
        let writers: Vec<_> = [1000u16, 2000]
            .into_iter()
            .map(|port| {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        record(port).write(&dir).expect("written whole");
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().expect("no writer failed");
        }
        let kept = Record::load(&dir).unwrap().unwrap();
        assert!(kept == record(1000) || kept == record(2000), "{kept:?}");
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != RECORD_FILE)
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    listed! {
        /// How a settlement of a pending record ends.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Settlement {
            /// The server took the key; the answer was lost.
            Taken,
            /// The server never took the key.
            Refused,
        }
    }

    listed! {
        /// How a file in the record's place is no record.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum RecordDamage {
            /// Text, and no pairing record.
            Garbled,
            /// Bytes that are no text (not UTF-8).
            NotText,
        }
    }

    listed! {
        /// Which record lies beside a file the app may not read.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Beside {
            /// A full record.
            Full,
            /// A pending record.
            Pending,
        }
    }

    /// One state of the walk as it is built: every state, a key lost in
    /// each way, both ends of a settlement, each file unreadable beside a
    /// full and a pending record.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Build {
        Unpaired,
        KeyNeverSent,
        Pending(Settlement),
        PendingKeyLost(KeyLost),
        Paired,
        PairedKeyLost(KeyLost),
        DamagedRecord(RecordDamage),
        DamagedKey,
        Unreadable(StoredFile, Beside),
    }

    impl Build {
        /// Every build of every state kind.
        fn all() -> Vec<Build> {
            StateKind::ALL
                .iter()
                .flat_map(|kind| -> Vec<Build> {
                    match kind {
                        StateKind::Unpaired => vec![Build::Unpaired],
                        StateKind::KeyNeverSent => vec![Build::KeyNeverSent],
                        StateKind::Pending => Settlement::ALL
                            .iter()
                            .copied()
                            .map(Build::Pending)
                            .collect(),
                        StateKind::PendingKeyLost => KeyLost::ALL
                            .iter()
                            .copied()
                            .map(Build::PendingKeyLost)
                            .collect(),
                        StateKind::Paired => vec![Build::Paired],
                        StateKind::PairedKeyLost => KeyLost::ALL
                            .iter()
                            .copied()
                            .map(Build::PairedKeyLost)
                            .collect(),
                        StateKind::DamagedRecord => RecordDamage::ALL
                            .iter()
                            .copied()
                            .map(Build::DamagedRecord)
                            .collect(),
                        StateKind::DamagedKey => vec![Build::DamagedKey],
                        StateKind::Unreadable => StoredFile::ALL
                            .iter()
                            .filter(|file| match file {
                                StoredFile::Key | StoredFile::Record => true,
                                // A directory that cannot be read fails
                                // every call before its state is read.
                                StoredFile::Directory => false,
                            })
                            .flat_map(|file| {
                                Beside::ALL
                                    .iter()
                                    .map(|beside| Build::Unreadable(*file, *beside))
                            })
                            .collect(),
                    }
                })
                .collect()
        }

        fn kind(self) -> StateKind {
            match self {
                Build::Unpaired => StateKind::Unpaired,
                Build::KeyNeverSent => StateKind::KeyNeverSent,
                Build::Pending(_) => StateKind::Pending,
                Build::PendingKeyLost(_) => StateKind::PendingKeyLost,
                Build::Paired => StateKind::Paired,
                Build::PairedKeyLost(_) => StateKind::PairedKeyLost,
                Build::DamagedRecord(_) => StateKind::DamagedRecord,
                Build::DamagedKey => StateKind::DamagedKey,
                Build::Unreadable(..) => StateKind::Unreadable,
            }
        }

        /// Whether `state`, read, is this build with its detail.
        fn is(self, state: &State) -> bool {
            match (self, state) {
                (Build::PendingKeyLost(lost), State::PendingKeyLost(read))
                | (Build::PairedKeyLost(lost), State::PairedKeyLost(read)) => lost == *read,
                (Build::Unreadable(file, _), State::Unreadable { what, .. }) => file == *what,
                (build, state) => build.kind() == state.kind(),
            }
        }

        /// What the screen shows of it: never paired where the key is gone
        /// or cannot be used.
        fn status(self, device: &str) -> Status {
            match self {
                Build::Unpaired | Build::KeyNeverSent | Build::DamagedKey => Status::NotPaired,
                // A crash inside `forget`: nothing to use.
                Build::PendingKeyLost(KeyLost::Gone) | Build::PairedKeyLost(KeyLost::Gone) => {
                    Status::NotPaired
                }
                Build::Pending(_) => Status::Pending,
                Build::Paired => Status::Paired(Names::Known {
                    person: "anna".into(),
                    device: device.into(),
                }),
                // A valid code repairs it.
                Build::PendingKeyLost(KeyLost::Damaged)
                | Build::PairedKeyLost(KeyLost::Damaged)
                | Build::DamagedRecord(_) => Status::PairWithCode,
                // Only removing the pairing gets on.
                Build::Unreadable(..) => Status::RemovePairing,
            }
        }

        /// A device name for its offer.
        fn name(self) -> String {
            let name: String = format!("{self:?}")
                .to_lowercase()
                .chars()
                .map(|c| if c.is_alphanumeric() { c } else { '-' })
                .collect();
            name.trim_end_matches('-').to_string()
        }
    }

    /// Builds `build` in `dir` for the server `server` at `at`, whose
    /// registry is `layout`; an offer for `device` is open there.
    fn build(
        build: Build,
        dir: &Path,
        server: PublicKey,
        at: SocketAddr,
        layout: &spiegelbild_archive::Layout,
        device: &str,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let record = |pending: bool| {
            let names = if pending {
                String::from("pending\n")
            } else {
                String::new()
            };
            let tail = if pending {
                ""
            } else {
                "person anna\ndevice old\n"
            };
            fs::write(
                dir.join(RECORD_FILE),
                format!("{names}server {server}\naddress {at}\n{tail}"),
            )
            .unwrap();
        };
        let lose_key = |lost: KeyLost| match lost {
            KeyLost::Gone => {}
            KeyLost::Damaged => {
                fs::write(dir.join(identity::KEY_FILE), b"half a key").unwrap();
                fs::set_permissions(
                    dir.join(identity::KEY_FILE),
                    fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        };
        let unreadable = |file: &str| {
            fs::set_permissions(dir.join(file), fs::Permissions::from_mode(0o000)).unwrap();
        };
        match build {
            Build::Unpaired => {}
            Build::KeyNeverSent => {
                Identity::load_or_make(dir).unwrap();
            }
            Build::Pending(settlement) => {
                let key = Identity::load_or_make(dir).unwrap().public();
                match settlement {
                    Settlement::Taken => {
                        let secret = spiegelbild_wire::Secret::new([0x5A; 16]);
                        let now = std::time::SystemTime::now();
                        spiegelbild_server::enrol(
                            layout,
                            "anna",
                            &format!("{device}-earlier"),
                            &secret,
                            now,
                        )
                        .unwrap();
                        spiegelbild_server::pair(layout, &secret, &key, now).unwrap();
                    }
                    Settlement::Refused => {}
                }
                record(true);
            }
            Build::PendingKeyLost(lost) => {
                record(true);
                lose_key(lost);
            }
            Build::Paired => {}
            Build::PairedKeyLost(lost) => {
                record(false);
                lose_key(lost);
            }
            Build::DamagedRecord(damage) => {
                Identity::load_or_make(dir).unwrap();
                let bytes: &[u8] = match damage {
                    RecordDamage::Garbled => b"server nonsense\n",
                    RecordDamage::NotText => b"pending\nserver \xff\xfe\n",
                };
                fs::write(dir.join(RECORD_FILE), bytes).unwrap();
            }
            Build::DamagedKey => lose_key(KeyLost::Damaged),
            Build::Unreadable(file, beside) => {
                // A record and a key, one the app may not read.
                record(match beside {
                    Beside::Full => false,
                    Beside::Pending => true,
                });
                Identity::load_or_make(dir).unwrap();
                unreadable(match file {
                    StoredFile::Key => identity::KEY_FILE,
                    StoredFile::Record => RECORD_FILE,
                    StoredFile::Directory => unreachable!("not built"),
                });
            }
        }
    }

    /// Whether this user reads a file of mode 0000 in `dir` (root does):
    /// the unreadable state cannot be built then.
    fn reads_mode_0000(dir: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let probe = dir.join("probe-0000");
        fs::write(&probe, b"x").unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
        let reads = fs::read(&probe).is_ok();
        fs::remove_file(&probe).unwrap();
        reads
    }

    #[test]
    fn from_every_state_a_valid_code_of_a_reachable_server_ends_paired() {
        let builds = Build::all();
        let root = fresh_dir("pairing-walk").join("archive");
        let layout = spiegelbild_archive::Layout::open(&root).unwrap();
        let secrets: Vec<_> = builds
            .iter()
            .enumerate()
            .map(|(n, build)| {
                let secret = spiegelbild_wire::Secret::new([n as u8 + 1; 16]);
                let device = build.name();
                spiegelbild_server::enrol(
                    &layout,
                    "anna",
                    &device,
                    &secret,
                    std::time::SystemTime::now(),
                )
                .unwrap();
                (secret, device)
            })
            .collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let server = spiegelbild_server::serve(
                &root,
                "127.0.0.1:0".parse().unwrap(),
                spiegelbild_server::Settings::default(),
                Arc::new(std::time::SystemTime::now),
                Arc::new(|_| {}),
            )
            .unwrap();
            let wait = Duration::from_secs(20);
            let mut skipped = Vec::new();
            for (&one, (secret, device)) in builds.iter().zip(&secrets) {
                let dir = fresh_dir(&format!("pairing-walk-{device}"));
                let code = PairingCode::new(
                    secret.clone(),
                    *server.key().as_bytes(),
                    vec![server.addr()],
                )
                .unwrap()
                .to_string();
                if one.kind() == StateKind::Unreadable && reads_mode_0000(&dir) {
                    skipped.push(one);
                    continue;
                }
                build(one, &dir, server.key(), server.addr(), &layout, device);
                if one == Build::Paired {
                    // Paired by a pairing of its own, with its offer.
                    let paired = tokio::time::timeout(wait, pair(&code, &dir, Settings::default()))
                        .await
                        .expect("in time");
                    assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
                }
                if one == Build::Pending(Settlement::Taken) {
                    // Paired behind the server's back: wait until its gate
                    // has read it, by a connection that settles nothing.
                    let identity = Identity::load(&dir).unwrap();
                    tokio::time::timeout(wait, async {
                        loop {
                            let at = server.addr();
                            match crate::connect(&identity, server.key(), at, Arc::new(Nothing), Settings::default()).await {
                                Ok(connection) => return close_quietly(connection).await,
                                Err(Closed::Refused) => tokio::time::sleep(LOOK_AGAIN).await,
                                Err(other) => panic!("{one:?}: {other:?}"),
                            }
                        }
                    })
                    .await
                    .expect("the gate knows the key in time");
                }
                let state = State::read(&dir);
                assert!(one.is(&state), "{one:?}: read {state:?}");
                assert_eq!(status(&dir), one.status(device), "{one:?}");
                let key_before = Identity::load(&dir).ok().map(|key| key.public());
                if let Build::Unreadable(file, _) = one {
                    // Trying again does not help; removing the pairing
                    // does, and then the code pairs.
                    let failed = tokio::time::timeout(wait, pair(&code, &dir, Settings::default()))
                        .await
                        .expect("in time")
                        .expect_err("not paired over a file it may not read");
                    assert!(
                        matches!(
                            failed,
                            PairingFailed::Storage(StorageFault::Unreadable(what, _)) if what == file
                        ),
                        "{failed:?}"
                    );
                    assert_eq!(failed.way_on(), WayOn::RemovePairing, "{failed}");
                    tokio::time::timeout(wait, forget(&dir, Settings::default()))
                        .await
                        .expect("in time")
                        .expect("forgotten");
                    assert_eq!(State::read(&dir).kind(), StateKind::Unpaired);
                }
                // A valid code of the reachable server.
                let paired = tokio::time::timeout(wait, pair(&code, &dir, Settings::default()))
                    .await
                    .expect("in time");
                match (one, &paired) {
                    (Build::Paired, Err(PairingFailed::AlreadyPaired))
                    | (Build::Pending(Settlement::Taken), Ok(Paired::Earlier(_))) => {}
                    (Build::Pending(Settlement::Taken) | Build::Paired, other) => {
                        panic!("{one:?}: {other:?}")
                    }
                    (_, Ok(Paired::New(record))) => {
                        assert_eq!(record.device(), Some(device.as_str()))
                    }
                    other => panic!("{one:?}: {other:?}"),
                }
                // A key that went out and was refused is never used again.
                if one == Build::Pending(Settlement::Refused) {
                    let key_after = Identity::load(&dir).unwrap().public();
                    assert_ne!(Some(key_after), key_before, "a new key");
                }
                assert_eq!(State::read(&dir).kind(), StateKind::Paired);
                let names = match (one, &paired) {
                    (_, Ok(Paired::Earlier(_))) => Names::Unknown,
                    (Build::Paired, _) | (_, Ok(Paired::New(_))) | (_, Err(_)) => Names::Known {
                        person: "anna".into(),
                        device: device.clone(),
                    },
                };
                assert_eq!(status(&dir), Status::Paired(names), "{one:?}");
                let connected = tokio::time::timeout(
                    wait,
                    crate::connect_paired(&dir, Arc::new(Nothing), Settings::default()),
                )
                .await
                .expect("in time");
                let connection = connected.unwrap_or_else(|why| panic!("{one:?}: {why}"));
                close_quietly(connection).await;
            }
            tokio::time::timeout(wait, server.stop())
                .await
                .expect("stopped");
            // Said, so that a run as a user who reads every file does not
            // pass unseen.
            eprintln!(
                "skipped {} of {} builds, as this user reads a file of mode 0000: {skipped:?}",
                skipped.len(),
                builds.len()
            );
        });
    }
}
