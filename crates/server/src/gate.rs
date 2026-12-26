//! Which key may connect, and as what: the judge of the transport over the
//! device registry.
//!
//! **The gate answers from memory.** The transport asks the judge inside
//! the handshake, on the runtime's thread, for any peer on the network;
//! reading the registry there would let a stranger make the server read
//! every device file per attempt. So the gate holds a snapshot of the
//! registry (key → device, revoked or not), read when the server starts and
//! again every [`REFRESH`] by a thread of its own, off the runtime;
//! [`Judge::judge`] only looks into it, under a lock held for a look-up.
//!
//! - **Before the first snapshot** nobody is admitted, and nobody is told
//!   "refused" either: the server does not know. Every sync key passes the
//!   handshake and is closed with [`close::SERVER_FAULT`] before its grant;
//!   no pairing is taken.
//! - **A device file that is no device's file** leaves that one file's
//!   device out of the snapshot (its key is refused); the others are read
//!   as usual. Each bad file is reported once, while it stays bad.
//! - **A device file that cannot be read** (or its person's directory: an
//!   error of input or output, a wrong owner, too many open files) says
//!   nothing about the device. A device the last snapshot knew as paired
//!   keeps its entry, marked as a fault: like a key in a stale snapshot it
//!   passes the handshake and is closed with [`close::SERVER_FAULT`] before
//!   its grant, and its open connection is closed so too, not refused. A
//!   key read revoked stays refused.
//! - **A snapshot that met a device file or a person's directory it could
//!   not read is incomplete**: a key it does not know may be that device's
//!   (one whose file was unreadable from the first read, which no earlier
//!   snapshot knew), so such a key is answered as a fault, not refused.
//!   Nothing is granted to it. A complete snapshot refuses unknown keys.
//!   Its being incomplete is told once ([`Gate::incomplete_news`]) while it
//!   stays so.
//! - **A snapshot older than [`MOST_AGE`]** admits nobody, and a timer on
//!   the runtime that does no input or output ([`Gate::sweep_stale`])
//!   closes every open connection with [`close::SERVER_FAULT`]: so a directory
//!   of the devices that cannot be read, a read that hangs, or a refresh
//!   thread that died cannot keep a revoked device admitted. It is a fault of
//!   the server, not a refusal: a key paired in the old snapshot passes the
//!   handshake and is closed with [`close::SERVER_FAULT`] before its grant,
//!   so that no device is told it is not paired; a key unknown to it is a
//!   fault too (it may have been paired since), and a key read revoked
//!   stays refused. Its going stale is told once to the sink.
//! - **A read that fails as a whole** (the directory of the devices cannot
//!   be listed) leaves the snapshot as it was, marked incomplete: a key it
//!   does not know may have been paired since, and is answered as a fault.
//! - **A revocation** reaches the open connections with the refresh: every
//!   connection whose key the new snapshot no longer accepts is closed with
//!   [`close::REFUSED`] at once; nothing waits for it to end.
//! - **One connection per device** (rule `one_connection`): a new
//!   connection of a device takes the older one's place, inside the gate's
//!   lock, so that the takeover adds nothing to the count of places, and
//!   closes it with [`close::REPLACED`] once it has that place. Only older
//!   connections are closed (taken in before it): of two admissions of one
//!   device at once, the newest wins.
//! - **The cap**: at most as many sync connections hold a place as the gate
//!   was made with; one more is [`Away::Busy`].
//! - **Pairing**: any key is accepted under `spiegelbild-pair/1` exactly
//!   while the snapshot, fresh enough, says an offer is open at the time of
//!   the server's clock as of its read; offers that cannot be read open
//!   none (the error is reported once while it stays). An offer made by the
//!   operator's command in another process is so seen within about a
//!   second (the next refresh); a pairing refreshes the snapshot itself
//!   before it answers, so that the device it paired is known to the gate
//!   before its first sync connection comes, and a refresh begun before
//!   another one that was taken is not taken.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_transport::{Judge, PublicKey, Verdict, Verdicts, quinn};
use spiegelbild_wire::close;

use crate::registry::{self, RegistryError, Standing};
use crate::serve::{Clock, Note};

/// How often the registry is read while the server runs.
pub(crate) const REFRESH: Duration = Duration::from_millis(500);

/// The oldest a snapshot may be and still admit anyone.
pub(crate) const MOST_AGE: Duration = Duration::from_secs(5);

/// What the gate knows of the registry, and when it was read. Whether a
/// pairing offer is open joins it with the pairing, read by the same
/// refresh.
struct Snapshot {
    /// By the bytes of the key.
    devices: BTreeMap<[u8; 32], Known>,
    /// An offer is open: any key may pair.
    pairing: bool,
    completeness: Completeness,
    read_at: Instant,
    /// Whether its growing too old was told.
    stale: Telling,
}

/// Whether a snapshot read every device file and person's directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Completeness {
    Complete,
    /// The last read could not list the devices at all (that error was
    /// told): this is the snapshot before it, and a key it does not know
    /// may have been paired since.
    Unlisted,
    /// A device file or a person's directory could not be read: a key
    /// this snapshot does not know may be that device's. Whether that was
    /// told since the registry was last complete.
    Incomplete(Telling),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Telling {
    Untold,
    Told,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Known {
    Paired(DeviceId),
    Revoked,
    /// Paired as far as an earlier snapshot knew, and its file (or its
    /// person's directory) cannot be read now.
    Fault(DeviceId),
}

impl Snapshot {
    fn of(
        devices: Vec<registry::Device>,
        pairing: bool,
        completeness: Completeness,
        read_at: Instant,
    ) -> Snapshot {
        let mut known = BTreeMap::new();
        for device in devices {
            let key = *device.key.as_bytes();
            // A key that is revoked under any name is refused under all.
            let this = match device.standing {
                Standing::Revoked => Known::Revoked,
                Standing::Paired => Known::Paired(device.id),
            };
            known
                .entry(key)
                .and_modify(|was| {
                    if this == Known::Revoked {
                        *was = Known::Revoked;
                    }
                })
                .or_insert(this);
        }
        Snapshot {
            devices: known,
            pairing,
            completeness,
            read_at,
            stale: Telling::Untold,
        }
    }

    fn fresh(&self) -> bool {
        self.read_at.elapsed() <= MOST_AGE
    }

    fn pairing_open(&self) -> bool {
        self.pairing && self.fresh()
    }

    fn look(&self, key: &PublicKey) -> Look<'_> {
        match self.devices.get(key.as_bytes()) {
            Some(Known::Paired(id)) if self.fresh() => Look::Fresh(id),
            Some(Known::Paired(_)) => Look::Stale,
            Some(Known::Fault(_)) => Look::EntryFault,
            Some(Known::Revoked) => Look::No,
            // A key unknown to a snapshot that could not read every device
            // may be the unreadable device's, and one unknown to a snapshot
            // too old may have been paired since: nothing says it is not
            // paired.
            None if self.completeness != Completeness::Complete || !self.fresh() => Look::Unknown,
            None => Look::No,
        }
    }

    /// Keeps, as faults, the devices `last` knew as paired (or as faults)
    /// whose file or person's directory is among `unreadable` and that
    /// this snapshot does not know: a file the server cannot read says
    /// nothing about the device. A key `last` knew as revoked stays
    /// revoked while it is not read again.
    fn keep_faults(&mut self, last: &Snapshot, devices: &Path, unreadable: &BTreeSet<PathBuf>) {
        for (key, known) in &last.devices {
            if self.devices.contains_key(key) {
                continue;
            }
            match known {
                Known::Paired(id) | Known::Fault(id) => {
                    let person = devices.join(id.person());
                    let file = person.join(id.device());
                    if unreadable.contains(&file) || unreadable.contains(&person) {
                        self.devices.insert(*key, Known::Fault(id.clone()));
                    }
                }
                Known::Revoked if self.completeness != Completeness::Complete => {
                    self.devices.insert(*key, Known::Revoked);
                }
                Known::Revoked => {}
            }
        }
    }
}

/// A read of the registry, not yet taken by the gate.
pub(crate) struct Read {
    /// The directory of the devices.
    devices: PathBuf,
    listing: Result<(Vec<registry::Device>, Vec<RegistryError>), RegistryError>,
    /// Whether an offer is open, or why that cannot be read.
    pairing: Result<bool, RegistryError>,
    read_at: Instant,
}

impl Read {
    /// Reads the registry, with `now` the time of the offers; no lock is
    /// taken.
    pub(crate) fn of(layout: &Layout, now: SystemTime) -> Read {
        let read_at = Instant::now();
        Read {
            devices: layout.registry().join("devices"),
            listing: registry::list_readable(layout),
            pairing: registry::is_pairing_open(layout, now),
            read_at,
        }
    }
}

/// What a snapshot says of a key.
enum Look<'a> {
    /// Paired, in a snapshot fresh enough.
    Fresh(&'a DeviceId),
    /// Paired, in a snapshot too old to admit anyone.
    Stale,
    /// Paired as far as the server last knew; its file cannot be read now.
    EntryFault,
    /// Not known, and the snapshot cannot say it is not paired: it could
    /// not read every device, or is too old.
    Unknown,
    /// Not paired, or revoked.
    No,
}

/// What the gate says to a sync connection after its handshake.
#[must_use = "a connection taken in is served, and one turned away is closed with `Away::close`"]
pub(crate) enum Taken {
    /// Taken in, with a place counted against the cap: a free one, or the
    /// place of the device's older connection, which
    /// [`Ticket::close_older`] then closes.
    In { device: DeviceId, ticket: Ticket },
    /// Not taken in: closed before its grant ([`Away::close`]).
    Away(Away),
}

/// Why a sync connection is not taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a connection turned away is closed with `Away::close`, so that it is told why"]
pub(crate) enum Away {
    /// Paired in a snapshot too old: a fault of the server, not a refusal.
    Stale,
    /// Paired as far as the last snapshot knew, and its file cannot be
    /// read now: a fault of the server, not a refusal.
    EntryFault,
    /// Not known to a snapshot that cannot say it is not paired (it could
    /// not read every device, is too old, or there is none yet): a fault of
    /// the server, not a refusal. It may be a stranger: nothing is said of
    /// an entry of its own.
    Fault,
    /// The server has as many sync connections as it takes.
    Busy,
    /// Not paired, or revoked.
    Refused,
}

impl Away {
    /// Closes `connection`, before its grant, with the code and reason
    /// this answer has.
    pub(crate) fn close(self, connection: &quinn::Connection) {
        match self {
            Away::Refused => refuse(connection),
            // It never had a stream or the wide window.
            Away::Busy => connection.close(
                quinn::VarInt::from_u32(close::BUSY),
                b"the server has as many connections as it takes",
            ),
            // Its file cannot be read now, which says nothing about the
            // device.
            Away::EntryFault => close_as_fault(connection, ENTRY_FAULT),
            // Paired as far as the server last knew, or the server cannot
            // tell: it may be a stranger, with no entry of its own.
            Away::Fault | Away::Stale => close_as_fault(connection, REGISTRY_FAULT),
        }
    }
}

struct Open {
    key: PublicKey,
    device: DeviceId,
    connection: quinn::Connection,
    place: Place,
}

/// Whether an open connection holds one of the places counted against the
/// cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// It holds one.
    Held,
    /// It holds none: its device's newer connection took its place.
    TakenOver,
}

/// What the gate knows of the registry.
enum Registry {
    /// Never read: every sync key is a fault of the server. Whether a read
    /// that could not list the devices was told.
    Unread(Telling),
    /// The last snapshot taken.
    Read(Snapshot),
}

struct State {
    registry: Registry,
    /// The sync connections open, by a number of their own: a later one
    /// has a higher number.
    open: BTreeMap<u64, Open>,
    next: u64,
    /// The places taken, and the most there are.
    placed: usize,
    most: usize,
    /// The bad files reported and still bad.
    reported: BTreeSet<PathBuf>,
}

/// The gate of the server: see the module's doc.
pub(crate) struct Gate {
    state: Mutex<State>,
}

/// A connection the gate knows of, until this is dropped.
pub(crate) struct Ticket {
    gate: Arc<Gate>,
    number: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.gate.lock();
        match state.open.remove(&self.number).map(|open| open.place) {
            Some(Place::Held) => state.placed -= 1,
            Some(Place::TakenOver) | None => {}
        }
    }
}

fn refuse(connection: &quinn::Connection) {
    connection.close(
        quinn::VarInt::from_u32(close::REFUSED),
        b"this device is not paired with the server, or was revoked",
    );
}

fn path_of(error: &RegistryError) -> Option<PathBuf> {
    match error {
        RegistryError::Io { path, .. } | RegistryError::NoSuchDevice { path } => Some(path.clone()),
        RegistryError::EmptyName { .. }
        | RegistryError::NotClean { .. }
        | RegistryError::TooLong { .. }
        | RegistryError::NameTaken { .. }
        | RegistryError::OfferOpen { .. }
        | RegistryError::UnknownDevice { .. }
        | RegistryError::HasPictures { .. }
        | RegistryError::Revoked { .. }
        | RegistryError::NothingToReplace { .. } => None,
    }
}

/// The path that could not be read, where `error` says the server could
/// not read it (not that what it read is no device's file, nor that it is
/// gone).
fn unreadable_path(error: &RegistryError) -> Option<PathBuf> {
    match error {
        RegistryError::Io { path, source }
            if !matches!(
                source.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::NotFound
            ) =>
        {
            Some(path.clone())
        }
        // Read, but no device's file; or gone.
        RegistryError::Io { .. } | RegistryError::NoSuchDevice { .. } => None,
        RegistryError::EmptyName { .. }
        | RegistryError::NotClean { .. }
        | RegistryError::TooLong { .. }
        | RegistryError::NameTaken { .. }
        | RegistryError::OfferOpen { .. }
        | RegistryError::UnknownDevice { .. }
        | RegistryError::HasPictures { .. }
        | RegistryError::Revoked { .. }
        | RegistryError::NothingToReplace { .. } => None,
    }
}

/// The reason given to a phone whose entry the server cannot read now.
const ENTRY_FAULT: &[u8] =
    b"the server cannot read the entry of this phone in its registry now; try again later";

/// The reason given to a phone the server cannot tell from its registry
/// now: it may be a stranger.
const REGISTRY_FAULT: &[u8] = b"the server cannot read its registry at the moment; try again later";

fn close_as_fault(connection: &quinn::Connection, reason: &[u8]) {
    connection.close(quinn::VarInt::from_u32(close::SERVER_FAULT), reason);
}

impl Gate {
    /// A gate that has read nothing yet: every sync key is a fault of the
    /// server, and no pairing is taken. It takes at most `most` sync
    /// connections.
    pub(crate) fn new(most: usize) -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new(State {
                registry: Registry::Unread(Telling::Untold),
                open: BTreeMap::new(),
                next: 0,
                placed: 0,
                most,
                reported: BTreeSet::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is whole after every step taken under the lock, so a
        // panic elsewhere leaves nothing half done in it.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reads the registry and takes what it says: see [`Gate::take_read`].
    pub(crate) fn refresh(&self, layout: &Layout, now: SystemTime) -> Vec<RegistryError> {
        self.take_read(Read::of(layout, now))
    }

    /// Takes what a read of the registry says; closes the open
    /// connections whose key it no longer accepts. Gives back the errors
    /// not reported before: each bad file once while it stays bad, and a
    /// directory of the devices that cannot be read once while it stays so
    /// (the snapshot is then left as it was, marked incomplete, and ages).
    pub(crate) fn take_read(&self, read: Read) -> Vec<RegistryError> {
        let (devices, bad) = match read.listing {
            Ok(listing) => listing,
            Err(error) => {
                let mut state = self.lock();
                // Told once while it stays so. The snapshot kept says
                // nothing of a device paired since.
                let first = match &mut state.registry {
                    Registry::Unread(telling) => {
                        std::mem::replace(telling, Telling::Told) == Telling::Untold
                    }
                    Registry::Read(snapshot) => {
                        std::mem::replace(&mut snapshot.completeness, Completeness::Unlisted)
                            != Completeness::Unlisted
                    }
                };
                return if first { vec![error] } else { Vec::new() };
            }
        };
        // A device file or a person's directory that cannot be read.
        let completeness = if bad.iter().any(|error| unreadable_path(error).is_some()) {
            Completeness::Incomplete(Telling::Untold)
        } else {
            Completeness::Complete
        };
        // Offers that cannot be read open no pairing: it fails closed.
        let (pairing, bad) = match read.pairing {
            Ok(open) => (open, bad),
            Err(error) => (false, bad.into_iter().chain([error]).collect()),
        };
        // The map is built before the lock is taken.
        let mut snapshot = Snapshot::of(devices, pairing, completeness, read.read_at);
        let bad_paths: BTreeSet<PathBuf> = bad.iter().filter_map(path_of).collect();
        let unreadable: BTreeSet<PathBuf> = bad.iter().filter_map(unreadable_path).collect();
        let mut state = self.lock();
        // A read begun before the one taken last says less: a pairing
        // refreshes the snapshot beside the refresh thread, and what it
        // read must not be undone by a read the thread began before it.
        match &state.registry {
            Registry::Read(taken) if taken.read_at > read.read_at => return Vec::new(),
            Registry::Read(last) => {
                snapshot.keep_faults(last, &read.devices, &unreadable);
                // Told while it stays incomplete.
                if let (Completeness::Incomplete(now), Completeness::Incomplete(was)) =
                    (&mut snapshot.completeness, last.completeness)
                {
                    *now = was;
                }
            }
            Registry::Unread(_) => {}
        }
        let new: Vec<RegistryError> = bad
            .into_iter()
            .filter(|error| path_of(error).is_none_or(|path| !state.reported.contains(&path)))
            .collect();
        state.reported = bad_paths;
        for open in state.open.values() {
            match snapshot.look(&open.key) {
                Look::Fresh(_) => {}
                // A read stale when it arrives says nothing against a
                // paired key: the server is behind, which is its fault.
                Look::EntryFault => close_as_fault(&open.connection, ENTRY_FAULT),
                Look::Unknown | Look::Stale => close_as_fault(&open.connection, REGISTRY_FAULT),
                Look::No => refuse(&open.connection),
            }
        }
        state.registry = Registry::Read(snapshot);
        new
    }

    /// Whether the last snapshot, fresh enough, says an offer is open; for
    /// the tests.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn pairing_open(&self) -> bool {
        match &self.lock().registry {
            Registry::Read(snapshot) => snapshot.pairing_open(),
            Registry::Unread(_) => false,
        }
    }

    /// True the first time the snapshot is found incomplete since it was
    /// last complete, for the caller to tell.
    pub(crate) fn incomplete_news(&self) -> bool {
        let mut state = self.lock();
        match &mut state.registry {
            Registry::Read(Snapshot {
                completeness: Completeness::Incomplete(telling),
                ..
            }) => std::mem::replace(telling, Telling::Told) == Telling::Untold,
            // A read that could not list the devices told its error.
            Registry::Read(Snapshot {
                completeness: Completeness::Complete | Completeness::Unlisted,
                ..
            })
            | Registry::Unread(_) => false,
        }
    }

    /// Closes every open connection as a fault of the server when the
    /// snapshot is too old (or there is none): no input or output, for a
    /// timer on the runtime. True the first time a snapshot is found too
    /// old since it was read, for the caller to tell.
    pub(crate) fn sweep_stale(&self) -> bool {
        let mut state = self.lock();
        let state = &mut *state;
        let snapshot = match &mut state.registry {
            Registry::Read(snapshot) => snapshot,
            // Never read: told as unreadable, and nothing is open.
            Registry::Unread(_) => return false,
        };
        if snapshot.fresh() {
            return false;
        }
        for open in state.open.values() {
            close_as_fault(&open.connection, REGISTRY_FAULT);
        }
        std::mem::replace(&mut snapshot.stale, Telling::Told) == Telling::Untold
    }

    /// Takes a sync connection of `key` in: its device, and a ticket that
    /// keeps the connection known to the gate, so that a revocation ends
    /// it. The key is looked at again (the registry may have changed since
    /// the handshake, or the snapshot grown too old). Nothing is closed
    /// here: an older connection of the device is closed by
    /// [`Ticket::close_older`].
    pub(crate) fn take(self: &Arc<Gate>, key: &PublicKey, connection: &quinn::Connection) -> Taken {
        let mut state = self.lock();
        let look = match &state.registry {
            Registry::Read(snapshot) => snapshot.look(key),
            // Never read: nothing says the key is not paired.
            Registry::Unread(_) => Look::Unknown,
        };
        let device = match look {
            Look::Fresh(device) => device.clone(),
            Look::Stale => return Taken::Away(Away::Stale),
            Look::EntryFault => return Taken::Away(Away::EntryFault),
            Look::Unknown => return Taken::Away(Away::Fault),
            Look::No => return Taken::Away(Away::Refused),
        };
        // A device that reconnects (a phone that changed networks) takes
        // the place of its older connection; any other takes a free one.
        let state = &mut *state;
        let older = state
            .open
            .values_mut()
            .find(|open| open.device == device && open.place == Place::Held);
        match older {
            Some(older) => older.place = Place::TakenOver,
            None if state.placed < state.most => state.placed += 1,
            None => return Taken::Away(Away::Busy),
        }
        let number = state.next;
        state.next += 1;
        state.open.insert(
            number,
            Open {
                key: *key,
                device: device.clone(),
                connection: connection.clone(),
                place: Place::Held,
            },
        );
        Taken::In {
            device,
            ticket: Ticket {
                gate: self.clone(),
                number,
            },
        }
    }
}

impl Ticket {
    /// Closes the older open connections of this ticket's device, with
    /// [`close::REPLACED`] (rule `one_connection`): those with a lower number
    /// only, so that two admissions of one device at once cannot close each
    /// other; the newest wins.
    pub(crate) fn close_older(&self) {
        let state = self.gate.lock();
        let Some(this) = state.open.get(&self.number) else {
            return;
        };
        for (number, open) in &state.open {
            if *number < self.number && open.device == this.device {
                open.connection.close(
                    quinn::VarInt::from_u32(close::REPLACED),
                    b"a newer connection of this device took its place",
                );
            }
        }
    }
}

impl Judge for Gate {
    fn judge(&self, key: &PublicKey) -> Verdicts {
        let state = self.lock();
        // A paired key in a snapshot too old, and any key before the first
        // read, passes the handshake, to be told of the server's fault
        // before its grant, not refused.
        let (look, pairing_open) = match &state.registry {
            Registry::Read(snapshot) => (snapshot.look(key), snapshot.pairing_open()),
            Registry::Unread(_) => (Look::Unknown, false),
        };
        let sync = match look {
            Look::Fresh(_) | Look::Stale | Look::EntryFault | Look::Unknown => Verdict::Accept,
            Look::No => Verdict::Refuse,
        };
        // Any key may pair while an offer is open, in a snapshot fresh
        // enough.
        let pairing = if pairing_open {
            Verdict::Accept
        } else {
            Verdict::Refuse
        };
        Verdicts { sync, pairing }
    }
}

/// The thread that reads the registry every [`REFRESH`] until `stop` is
/// sent or dropped, or, for tests, `read_for` has passed. What it cannot
/// read is given to `report`, each once, as [`Note::RegistryUnreadable`],
/// and the registry's becoming incomplete as [`Note::RegistryIncomplete`];
/// a `report` that panics does not end the thread.
pub(crate) fn watch(
    gate: Arc<Gate>,
    layout: Arc<Layout>,
    clock: Clock,
    report: impl Fn(Note) + Send + 'static,
    stop: mpsc::Receiver<()>,
    read_for: Option<Duration>,
) -> std::io::Result<thread::JoinHandle<()>> {
    let started = Instant::now();
    thread::Builder::new()
        .name("spiegelbild-gate".into())
        .spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(REFRESH) {
                if read_for.is_some_and(|read_for| started.elapsed() > read_for) {
                    return;
                }
                for error in gate.refresh(&layout, clock()) {
                    let note = Note::RegistryUnreadable(error);
                    let _ = catch_unwind(AssertUnwindSafe(|| report(note)));
                }
                if gate.incomplete_news() {
                    let _ = catch_unwind(AssertUnwindSafe(|| report(Note::RegistryIncomplete)));
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::SystemTime;

    use super::*;

    /// An empty directory below the build directory, never under /tmp.
    fn fresh_dir(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().join("unit-tmp").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn paired(layout: &Layout, person: &str, device: &str, key: [u8; 32]) {
        let secret = spiegelbild_wire::Secret::new([key[0]; 16]);
        let now = SystemTime::now();
        registry::enrol(layout, person, device, &secret, now).unwrap();
        registry::pair(layout, &secret, &PublicKey::from_bytes(key), now).unwrap();
    }

    const KEY: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [9; 32];

    #[test]
    fn a_gate_that_never_read_the_registry_answers_every_sync_key_as_a_fault() {
        let gate = Gate::new(64);
        let key = PublicKey::from_bytes(KEY);
        let verdicts = gate.judge(&key);
        // Through the handshake, so that it is not told "refused", and
        // taken as a fault of the server: nothing is granted.
        assert_eq!(verdicts.sync, Verdict::Accept);
        assert_eq!(verdicts.pairing, Verdict::Refuse);
        let connections = connections(1);
        assert!(matches!(
            gate.take(&key, &connections.server_side[0]),
            Taken::Away(Away::Fault)
        ));
    }

    #[test]
    fn a_paired_key_is_accepted_for_sync_and_nothing_for_pairing() {
        let root = fresh_dir("gate-paired");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let verdicts = gate.judge(&PublicKey::from_bytes(KEY));
        assert_eq!(verdicts.sync, Verdict::Accept);
        assert_eq!(verdicts.pairing, Verdict::Refuse);
        let other = gate.judge(&PublicKey::from_bytes([8; 32]));
        assert_eq!(other.sync, Verdict::Refuse);
    }

    #[test]
    fn a_stray_file_is_reported_once_and_freezes_no_key() {
        let root = fresh_dir("gate-stray");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let stray = layout.registry().join("devices").join("anna").join("stray");
        fs::write(&stray, b"not a device\n").unwrap();
        assert_eq!(
            gate.refresh(&layout, SystemTime::now()).len(),
            1,
            "the first time"
        );
        assert!(
            gate.refresh(&layout, SystemTime::now()).is_empty(),
            "not reported again"
        );
        // A device revoked while the stray file stays.
        registry::revoke(&layout, "anna", "phone").unwrap();
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Accept
        );
        // Gone, and back: reported again.
        fs::remove_file(&stray).unwrap();
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        fs::write(&stray, b"not a device\n").unwrap();
        assert_eq!(
            gate.refresh(&layout, SystemTime::now()).len(),
            1,
            "reported again"
        );
    }

    #[test]
    fn a_device_whose_file_is_bad_is_refused_and_the_others_are_not() {
        let root = fresh_dir("gate-bad-file");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let file = layout.registry().join("devices").join("anna").join("phone");
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("{text}Revoked\n")).unwrap();
        assert_eq!(gate.refresh(&layout, SystemTime::now()).len(), 1);
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Accept
        );
    }

    /// Changes the snapshot the gate took.
    fn change_snapshot(gate: &Gate, change: impl FnOnce(&mut Snapshot)) {
        match &mut gate.lock().registry {
            Registry::Read(snapshot) => change(snapshot),
            Registry::Unread(_) => panic!("the gate never read the registry"),
        }
    }

    fn age(gate: &Gate) {
        let old = Instant::now()
            .checked_sub(MOST_AGE + Duration::from_millis(100))
            .unwrap();
        change_snapshot(gate, |snapshot| snapshot.read_at = old);
    }

    #[test]
    fn a_snapshot_too_old_lets_a_paired_key_through_the_handshake_only_to_be_told_of_the_fault() {
        let root = fresh_dir("gate-stale");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        registry::revoke(&layout, "ben", "phone").unwrap();
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        age(&gate);
        // Through the handshake, so that it is not told "refused".
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Accept
        );
        // A key the old snapshot does not know may have been paired since:
        // a fault too, and nothing is granted to it.
        let stranger = PublicKey::from_bytes([8; 32]);
        assert_eq!(gate.judge(&stranger).sync, Verdict::Accept);
        let connections = connections(2);
        assert!(matches!(
            gate.take(&stranger, &connections.server_side[0]),
            Taken::Away(Away::Fault)
        ));
        // The paired key, as paired in a snapshot too old.
        assert!(matches!(
            gate.take(&PublicKey::from_bytes(KEY), &connections.server_side[1]),
            Taken::Away(Away::Stale)
        ));
        // A key read revoked stays refused.
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Refuse
        );
    }

    #[test]
    fn a_read_that_fails_as_a_whole_makes_unknown_keys_a_fault_and_a_revoked_one_stays_refused() {
        let root = fresh_dir("gate-listing-fails");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        registry::revoke(&layout, "ben", "phone").unwrap();
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let stranger = PublicKey::from_bytes([8; 32]);
        assert_eq!(gate.judge(&stranger).sync, Verdict::Refuse, "complete");
        // The directory of the devices cannot be listed: the read says
        // nothing of a device paired since.
        let devices = layout.registry().join("devices");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&devices, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&devices).is_ok() {
            fs::set_permissions(&devices, fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("skipped: a directory of mode 000 can still be read by this user");
            return;
        }
        let errors = gate.refresh(&layout, SystemTime::now());
        fs::set_permissions(&devices, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(gate.judge(&stranger).sync, Verdict::Accept);
        let connections = connections(1);
        assert!(matches!(
            gate.take(&stranger, &connections.server_side[0]),
            Taken::Away(Away::Fault)
        ));
        // A key read paired stays admitted; one read revoked stays refused.
        assert!(matches!(
            gate.take(&PublicKey::from_bytes(KEY), &connections.server_side[0]),
            Taken::In { .. }
        ));
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Refuse
        );
        // Readable again: complete, and an unknown key is refused.
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert_eq!(gate.judge(&stranger).sync, Verdict::Refuse);
    }

    #[test]
    fn a_snapshot_going_stale_is_told_once_until_it_is_read_again() {
        let root = fresh_dir("gate-stale-told");
        let layout = Layout::open(&root).unwrap();
        let gate = Gate::new(64);
        assert!(
            !gate.sweep_stale(),
            "never read: told as unreadable instead"
        );
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert!(!gate.sweep_stale(), "fresh");
        age(&gate);
        assert!(gate.sweep_stale(), "told the first time");
        assert!(!gate.sweep_stale(), "not told again");
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert!(!gate.sweep_stale(), "fresh again");
        age(&gate);
        assert!(gate.sweep_stale(), "told again after a read");
    }

    #[test]
    fn a_report_that_panics_does_not_end_the_refresh() {
        let root = fresh_dir("gate-report-panics");
        let layout = Arc::new(Layout::open(&root).unwrap());
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        let (reported, reports) = mpsc::channel();
        let (stop, stopped) = mpsc::channel::<()>();
        let report = move |note: Note| {
            let _ = reported.send(format!("{note:?}"));
            panic!("a sink that panics");
        };
        let clock: Clock = Arc::new(SystemTime::now);
        let thread = watch(gate.clone(), layout.clone(), clock, report, stopped, None).unwrap();
        let devices = layout.registry().join("devices").join("anna");
        fs::write(devices.join("stray-1"), b"x\n").unwrap();
        let wait = Duration::from_secs(10);
        assert!(reports.recv_timeout(wait).is_ok(), "the first report");
        fs::write(devices.join("stray-2"), b"x\n").unwrap();
        assert!(
            reports.recv_timeout(wait).is_ok(),
            "a report after the panic"
        );
        drop(stop);
        thread.join().unwrap();
    }

    /// A judge that takes every key under sync.
    struct AnyKey;

    impl Judge for AnyKey {
        fn judge(&self, _: &PublicKey) -> Verdicts {
            Verdicts {
                sync: Verdict::Accept,
                pairing: Verdict::Refuse,
            }
        }
    }

    /// Real connections over the loopback, seen from the server, for the
    /// gate to hold; what they need is kept alive with them.
    struct Connections {
        server_side: Vec<quinn::Connection>,
        kept: (
            quinn::Endpoint,
            quinn::Endpoint,
            Vec<spiegelbild_transport::Connected>,
        ),
        runtime: tokio::runtime::Runtime,
    }

    fn connections(n: usize) -> Connections {
        use spiegelbild_transport::{DeviceEnd, KeyPair, Protocol, ServerEnd};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (server_side, kept) = runtime.block_on(async {
            let server = KeyPair::generate().unwrap();
            let end = ServerEnd::new(
                &server,
                Arc::new(AnyKey),
                &spiegelbild_wire::Limits::default(),
            )
            .unwrap();
            let endpoint = end.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let accepting = {
                let endpoint = endpoint.clone();
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    while got.len() < n {
                        let incoming = endpoint.accept().await.unwrap();
                        // The first attempt is answered with a Retry.
                        if let Ok(admitted) = end.admit(incoming).await {
                            admitted.grant();
                            got.push(admitted.connection);
                        }
                    }
                    got
                })
            };
            let device = KeyPair::generate().unwrap();
            let device_end = DeviceEnd::new(&device, server.public(), Protocol::Sync).unwrap();
            let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let mut devices = Vec::new();
            for _ in 0..n {
                devices.push(device_end.connect(&client, addr).await.unwrap());
            }
            let got = tokio::time::timeout(Duration::from_secs(20), accepting)
                .await
                .expect("the connections within 20 seconds")
                .unwrap();
            (got, (endpoint, client, devices))
        });
        Connections {
            server_side,
            kept,
            runtime,
        }
    }

    fn ticket(taken: Taken) -> Ticket {
        match taken {
            Taken::In { ticket, .. } => ticket,
            Taken::Away(away) => panic!("{away:?}"),
        }
    }

    #[test]
    fn of_two_admissions_of_one_device_at_once_the_newest_wins() {
        let root = fresh_dir("gate-newest-wins");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let connections = connections(2);
        let [older, newer] = &connections.server_side[..] else {
            unreachable!()
        };
        let key = PublicKey::from_bytes(KEY);
        let older_ticket = ticket(gate.take(&key, older));
        let newer_ticket = ticket(gate.take(&key, newer));
        // The newer one is through first; the older comes after it.
        newer_ticket.close_older();
        older_ticket.close_older();
        assert!(older.close_reason().is_some(), "the older is closed");
        assert!(
            newer.close_reason().is_none(),
            "the newer stays open: {:?}",
            newer.close_reason()
        );
    }

    #[test]
    fn a_device_that_takes_its_own_place_over_adds_nothing_to_the_count() {
        let root = fresh_dir("gate-place-over");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        let gate = Gate::new(1);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let connections = connections(4);
        let c = &connections.server_side;
        let (anna, ben) = (PublicKey::from_bytes(KEY), PublicKey::from_bytes(OTHER));
        let first = ticket(gate.take(&anna, &c[0]));
        // Anna's phone reconnects at the cap: it takes its own place over.
        let second = ticket(gate.take(&anna, &c[1]));
        second.close_older();
        // Before and after the older one is let go, there is no place for
        // another device: the takeover added none.
        assert!(matches!(gate.take(&ben, &c[2]), Taken::Away(Away::Busy)));
        drop(first);
        assert!(matches!(gate.take(&ben, &c[2]), Taken::Away(Away::Busy)));
        drop(second);
        let _ben = ticket(gate.take(&ben, &c[3]));
    }

    #[test]
    fn while_an_offer_is_open_any_key_is_accepted_for_pairing_and_none_after_it_ends() {
        let root = fresh_dir("gate-pairing-open");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let now = SystemTime::now();
        registry::enrol(
            &layout,
            "anna",
            "tablet",
            &spiegelbild_wire::Secret::new([3; 16]),
            now,
        )
        .unwrap();
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, now).is_empty());
        assert!(gate.pairing_open());
        let stranger = PublicKey::from_bytes([8; 32]);
        assert_eq!(gate.judge(&stranger).pairing, Verdict::Accept);
        assert_eq!(gate.judge(&stranger).sync, Verdict::Refuse);
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).pairing,
            Verdict::Accept
        );
        // Ten minutes and a second later, by the clock given.
        let later = now + Duration::from_secs(10 * 60 + 1);
        assert!(gate.refresh(&layout, later).is_empty());
        assert!(!gate.pairing_open());
        assert_eq!(gate.judge(&stranger).pairing, Verdict::Refuse);
    }

    #[test]
    fn a_snapshot_too_old_takes_no_pairing() {
        let root = fresh_dir("gate-pairing-stale");
        let layout = Layout::open(&root).unwrap();
        let now = SystemTime::now();
        registry::enrol(
            &layout,
            "anna",
            "tablet",
            &spiegelbild_wire::Secret::new([3; 16]),
            now,
        )
        .unwrap();
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, now).is_empty());
        age(&gate);
        assert!(!gate.pairing_open());
        let stranger = PublicKey::from_bytes([8; 32]);
        assert_eq!(gate.judge(&stranger).pairing, Verdict::Refuse);
    }

    #[test]
    fn offers_that_cannot_be_read_open_no_pairing_and_are_reported_once() {
        let root = fresh_dir("gate-pairing-unreadable");
        let layout = Layout::open(&root).unwrap();
        let now = SystemTime::now();
        registry::enrol(
            &layout,
            "anna",
            "tablet",
            &spiegelbild_wire::Secret::new([3; 16]),
            now,
        )
        .unwrap();
        let offers = layout.registry().join("offers");
        fs::write(offers.join("stray"), b"not an offer\n").unwrap();
        let gate = Gate::new(64);
        assert_eq!(gate.refresh(&layout, now).len(), 1, "the first time");
        assert!(gate.refresh(&layout, now).is_empty(), "not again");
        assert!(!gate.pairing_open(), "fails closed");
        fs::remove_file(offers.join("stray")).unwrap();
        assert!(gate.refresh(&layout, now).is_empty());
        assert!(gate.pairing_open());
    }

    #[test]
    fn a_read_begun_before_another_does_not_undo_what_the_later_one_took() {
        let root = fresh_dir("gate-later-read-wins");
        let layout = Layout::open(&root).unwrap();
        let now = SystemTime::now();
        let gate = Gate::new(64);
        let early = Read::of(&layout, now);
        // The device is paired between the two reads.
        paired(&layout, "anna", "phone", KEY);
        let late = Read::of(&layout, now);
        assert!(gate.take_read(late).is_empty());
        assert!(gate.take_read(early).is_empty());
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Accept
        );
    }

    /// Makes `file` unreadable (mode 000); false where this user can still
    /// read it (root), for the test to skip.
    fn unreadable(file: &std::path::Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(file).is_ok() {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
            eprintln!("skipped: a file of mode 000 can still be read by this user");
            return false;
        }
        true
    }

    /// The code the device's side of connection `n` was closed with.
    fn close_code(connections: &Connections, n: usize) -> Option<u32> {
        let device = connections.kept.2[n].connection.clone();
        let closed = connections.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), device.closed())
                .await
                .expect("closed within 20 seconds")
        });
        match closed {
            quinn::ConnectionError::ApplicationClosed(close) => {
                u32::try_from(close.error_code.into_inner()).ok()
            }
            _ => None,
        }
    }

    /// The code and reason the device's side of connection `n` was closed
    /// with.
    fn close_reason(connections: &Connections, n: usize) -> (u64, String) {
        let device = connections.kept.2[n].connection.clone();
        let closed = connections.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), device.closed())
                .await
                .expect("closed within 20 seconds")
        });
        match closed {
            quinn::ConnectionError::ApplicationClosed(close) => (
                close.error_code.into_inner(),
                String::from_utf8_lossy(&close.reason).into_owned(),
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_key_the_gate_does_not_know_is_told_of_the_registry_and_not_of_an_entry_of_its_own() {
        let root = fresh_dir("gate-stranger-reason");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        age(&gate);
        let connections = connections(2);
        let stranger = PublicKey::from_bytes([8; 32]);
        let Taken::Away(away) = gate.take(&stranger, &connections.server_side[0]) else {
            panic!("taken in");
        };
        away.close(&connections.server_side[0]);
        let (code, reason) = close_reason(&connections, 0);
        assert_eq!(code, u64::from(close::SERVER_FAULT));
        assert!(!reason.contains("entry of this phone"), "{reason}");
        assert_eq!(
            reason,
            "the server cannot read its registry at the moment; try again later"
        );
    }

    #[test]
    fn a_read_that_is_stale_when_it_arrives_closes_a_paired_connection_as_a_fault() {
        let root = fresh_dir("gate-stale-on-arrival");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let connections = connections(1);
        let open = &connections.server_side[0];
        let _ticket = ticket(gate.take(&PublicKey::from_bytes(KEY), open));
        // A read that took longer than the most age: begun long ago, and
        // still newer than the one taken (moved back further).
        let old = Instant::now()
            .checked_sub(MOST_AGE + Duration::from_millis(100))
            .unwrap();
        change_snapshot(&gate, |snapshot| {
            snapshot.read_at = old.checked_sub(Duration::from_millis(1)).unwrap()
        });
        let mut read = Read::of(&layout, SystemTime::now());
        read.read_at = old;
        assert!(gate.take_read(read).is_empty());
        // Nothing says the device is not paired: a fault, not refused.
        assert_eq!(close_code(&connections, 0), Some(close::SERVER_FAULT));
    }

    #[test]
    fn a_known_device_whose_file_cannot_be_read_any_more_is_a_fault_of_the_server() {
        let root = fresh_dir("gate-file-unreadable");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let connections = connections(1);
        let open = &connections.server_side[0];
        let key = PublicKey::from_bytes(KEY);
        let _ticket = ticket(gate.take(&key, open));
        let file = layout.registry().join("devices").join("anna").join("phone");
        if !unreadable(&file) {
            return;
        }
        assert_eq!(gate.refresh(&layout, SystemTime::now()).len(), 1);
        // Through the handshake, so that it is not told "refused", and
        // taken as a fault of the server.
        assert_eq!(gate.judge(&key).sync, Verdict::Accept);
        assert!(matches!(
            gate.take(&key, open),
            Taken::Away(Away::EntryFault)
        ));
        // Its open connection is closed as a fault, not refused.
        assert_eq!(close_code(&connections, 0), Some(close::SERVER_FAULT));
        // The others are as they were.
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Accept
        );
        // Readable again: paired as before.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert!(matches!(
            gate.take(&key, &connections.server_side[0]),
            Taken::In { .. }
        ));
    }

    #[test]
    fn a_person_s_directory_that_cannot_be_read_any_more_is_a_fault_for_its_devices() {
        let root = fresh_dir("gate-person-unreadable");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        let person = layout.registry().join("devices").join("anna");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&person, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&person).is_ok() {
            fs::set_permissions(&person, fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("skipped: a directory of mode 000 can still be read by this user");
            return;
        }
        assert_eq!(gate.refresh(&layout, SystemTime::now()).len(), 1);
        fs::set_permissions(&person, fs::Permissions::from_mode(0o700)).unwrap();
        let key = PublicKey::from_bytes(KEY);
        assert_eq!(gate.judge(&key).sync, Verdict::Accept);
    }

    #[test]
    fn an_unreadable_file_of_a_key_never_read_makes_unknown_keys_a_fault_and_a_revoked_one_stays_refused()
     {
        let root = fresh_dir("gate-unreadable-unknown");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        registry::revoke(&layout, "ben", "phone").unwrap();
        let gate = Gate::new(64);
        // Anna's key was never read: her file is unreadable from the start.
        let anna = layout.registry().join("devices").join("anna").join("phone");
        if !unreadable(&anna) {
            return;
        }
        assert_eq!(gate.refresh(&layout, SystemTime::now()).len(), 1);
        // Told once while it stays so.
        assert!(gate.incomplete_news(), "told the first time");
        assert_eq!(gate.refresh(&layout, SystemTime::now()).len(), 0);
        assert!(!gate.incomplete_news(), "not told again");
        // The snapshot is incomplete: a key it does not know may be the
        // unreadable device's, so it is a fault, not refused.
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Accept
        );
        let stranger = PublicKey::from_bytes([8; 32]);
        assert_eq!(gate.judge(&stranger).sync, Verdict::Accept);
        let connections = connections(1);
        assert!(matches!(
            gate.take(&stranger, &connections.server_side[0]),
            Taken::Away(Away::Fault)
        ));
        // Ben's key, read revoked, is refused all the same.
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Refuse
        );
        // Anna's file readable again: the snapshot is complete, and a key
        // it does not know is refused as before.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&anna, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert!(!gate.incomplete_news(), "complete");
        assert_eq!(gate.judge(&stranger).sync, Verdict::Refuse);
        // Ben's key was read revoked, and his file then went unreadable.
        let ben = layout.registry().join("devices").join("ben").join("phone");
        if !unreadable(&ben) {
            return;
        }
        assert!(!gate.refresh(&layout, SystemTime::now()).is_empty());
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Refuse
        );
    }

    #[test]
    fn a_revoked_key_is_refused_after_the_refresh() {
        let root = fresh_dir("gate-revoked");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new(64);
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        registry::revoke(&layout, "anna", "phone").unwrap();
        assert!(gate.refresh(&layout, SystemTime::now()).is_empty());
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
    }
}
