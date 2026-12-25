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
//! - **Before the first snapshot** every key is refused: a registry that was
//!   never read admits nobody.
//! - **A device file that cannot be read** or is no device's file leaves
//!   that one file's device out of the snapshot (its key is refused); the
//!   others are read as usual. Each such file is reported once, while it
//!   stays bad.
//! - **A snapshot older than [`MOST_AGE`]** admits nobody, and a timer on
//!   the runtime that does no input or output ([`Gate::sweep_stale`])
//!   closes every open connection with [`close::SERVER_FAULT`]: so a directory
//!   of the devices that cannot be read, a read that hangs, or a refresh
//!   thread that died cannot keep a revoked device admitted. It is a fault of
//!   the server, not a refusal: a key paired in the old snapshot passes the
//!   handshake and is closed with [`close::SERVER_FAULT`] before its grant,
//!   so that no device is told it is not paired; a key unknown to it is
//!   refused as ever. Its going stale is told once to the sink.
//! - **A revocation** reaches the open connections with the refresh: every
//!   connection whose key the new snapshot no longer accepts is closed with
//!   [`close::REFUSED`] at once; nothing waits for it to end.
//! - **One connection per device** (rule `one_connection`): a new
//!   connection of a device takes the older one's place, and closes it with
//!   [`close::DONE`] once it has that place.
//! - **Pairing** is refused until the snapshot says an offer is open (it
//!   never does yet: the pairing is not served).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_transport::{Judge, PublicKey, Verdict, Verdicts, quinn};
use spiegelbild_wire::close;

use crate::registry::{self, RegistryError};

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
    read_at: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Known {
    Paired(DeviceId),
    Revoked,
}

impl Snapshot {
    fn of(devices: Vec<registry::Device>, read_at: Instant) -> Snapshot {
        let mut known = BTreeMap::new();
        for device in devices {
            let key = device.key;
            // A key that is revoked under any name is refused under all.
            let this = if device.revoked {
                Known::Revoked
            } else {
                Known::Paired(device.id)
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
            read_at,
        }
    }

    fn fresh(&self) -> bool {
        self.read_at.elapsed() <= MOST_AGE
    }

    fn device(&self, key: &PublicKey) -> Option<&DeviceId> {
        match self.look(key) {
            Look::Fresh(id) => Some(id),
            _ => None,
        }
    }

    fn look(&self, key: &PublicKey) -> Look<'_> {
        match self.devices.get(key.as_bytes()) {
            Some(Known::Paired(id)) if self.fresh() => Look::Fresh(id),
            Some(Known::Paired(_)) => Look::Stale,
            _ => Look::No,
        }
    }
}

/// What a snapshot says of a key.
enum Look<'a> {
    /// Paired, in a snapshot fresh enough.
    Fresh(&'a DeviceId),
    /// Paired, in a snapshot too old to admit anyone.
    Stale,
    /// Not paired, or revoked.
    No,
}

/// What the gate says to a sync connection after its handshake.
pub(crate) enum Taken {
    /// Taken in. `replaces`: the device has an older connection open, which
    /// [`Ticket::close_older`] closes once this one has its place.
    In {
        device: DeviceId,
        ticket: Ticket,
        replaces: bool,
    },
    /// Paired in a snapshot too old: a fault of the server, not a refusal.
    Stale,
    /// Not paired, or revoked.
    Refused,
}

struct Open {
    key: PublicKey,
    device: DeviceId,
    connection: quinn::Connection,
}

struct State {
    /// `None` until the registry was read once.
    snapshot: Option<Snapshot>,
    /// The sync connections open, by a number of their own.
    open: BTreeMap<u64, Open>,
    next: u64,
    /// The bad files reported and still bad, and whether the directory of
    /// the devices could not be read the last time.
    reported: BTreeSet<PathBuf>,
    unreadable: bool,
    /// The snapshot's growing too old was told, and it was not read since.
    stale_told: bool,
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
        self.gate.lock().open.remove(&self.number);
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
        RegistryError::Io { path, .. } => Some(path.clone()),
        _ => None,
    }
}

impl Gate {
    /// A gate that has read nothing yet: it refuses every key.
    pub(crate) fn new() -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new(State {
                snapshot: None,
                open: BTreeMap::new(),
                next: 0,
                reported: BTreeSet::new(),
                unreadable: false,
                stale_told: false,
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

    /// Reads the registry and takes what it says; closes the open
    /// connections whose key it no longer accepts. Gives back the errors
    /// not reported before: each bad file once while it stays bad, and a
    /// directory of the devices that cannot be read once while it stays so
    /// (the snapshot is then left as it was, and ages).
    pub(crate) fn refresh(&self, layout: &Layout) -> Vec<RegistryError> {
        let read_at = Instant::now();
        let read = registry::list_readable(layout);
        let (devices, bad) = match read {
            Ok(listing) => listing,
            Err(error) => {
                let mut state = self.lock();
                let first = !state.unreadable;
                state.unreadable = true;
                return if first { vec![error] } else { Vec::new() };
            }
        };
        // The map is built before the lock is taken.
        let snapshot = Snapshot::of(devices, read_at);
        let bad_paths: BTreeSet<PathBuf> = bad.iter().filter_map(path_of).collect();
        let mut state = self.lock();
        state.unreadable = false;
        let new: Vec<RegistryError> = bad
            .into_iter()
            .filter(|error| path_of(error).is_none_or(|path| !state.reported.contains(&path)))
            .collect();
        state.reported = bad_paths;
        for open in state.open.values() {
            if snapshot.device(&open.key).is_none() {
                refuse(&open.connection);
            }
        }
        state.snapshot = Some(snapshot);
        state.stale_told = false;
        new
    }

    /// Closes every open connection as a fault of the server when the
    /// snapshot is too old (or there is none): no input or output, for a
    /// timer on the runtime. True the first time a snapshot is found too
    /// old since it was read, for the caller to tell.
    pub(crate) fn sweep_stale(&self) -> bool {
        let mut state = self.lock();
        let Some(snapshot) = state.snapshot.as_ref() else {
            // Never read: told as unreadable, and nothing is open.
            return false;
        };
        if snapshot.fresh() {
            return false;
        }
        for open in state.open.values() {
            open.connection.close(
                quinn::VarInt::from_u32(close::SERVER_FAULT),
                b"the server cannot read its registry now; try again later",
            );
        }
        !std::mem::replace(&mut state.stale_told, true)
    }

    /// Takes a sync connection of `key` in: its device, and a ticket that
    /// keeps the connection known to the gate, so that a revocation ends
    /// it. The key is looked at again (the registry may have changed since
    /// the handshake, or the snapshot grown too old). Nothing is closed
    /// here: an older connection of the device is closed by
    /// [`Ticket::close_older`].
    pub(crate) fn take(self: &Arc<Gate>, key: &PublicKey, connection: &quinn::Connection) -> Taken {
        let mut state = self.lock();
        let device = match state.snapshot.as_ref().map(|s| s.look(key)) {
            Some(Look::Fresh(device)) => device.clone(),
            Some(Look::Stale) => return Taken::Stale,
            Some(Look::No) | None => return Taken::Refused,
        };
        let replaces = state.open.values().any(|open| open.device == device);
        let number = state.next;
        state.next += 1;
        state.open.insert(
            number,
            Open {
                key: *key,
                device: device.clone(),
                connection: connection.clone(),
            },
        );
        Taken::In {
            device,
            ticket: Ticket {
                gate: self.clone(),
                number,
            },
            replaces,
        }
    }
}

impl Ticket {
    /// Closes the other open connections of this ticket's device, with
    /// [`close::DONE`] (rule `one_connection`).
    pub(crate) fn close_older(&self) {
        let state = self.gate.lock();
        let Some(this) = state.open.get(&self.number) else {
            return;
        };
        for (number, open) in &state.open {
            if *number != self.number && open.device == this.device {
                open.connection.close(
                    quinn::VarInt::from_u32(close::DONE),
                    b"a newer connection of this device took its place",
                );
            }
        }
    }
}

impl Judge for Gate {
    fn judge(&self, key: &PublicKey) -> Verdicts {
        let state = self.lock();
        // A paired key in a snapshot too old passes the handshake, to be
        // told of the server's fault before its grant, not refused.
        let sync = match state.snapshot.as_ref().map(|s| s.look(key)) {
            Some(Look::Fresh(_) | Look::Stale) => Verdict::Accept,
            Some(Look::No) | None => Verdict::Refuse,
        };
        // The pairing is not served yet.
        Verdicts {
            sync,
            pairing: Verdict::Refuse,
        }
    }
}

/// The thread that reads the registry every [`REFRESH`] until `stop` is
/// sent or dropped, or, for tests, `read_for` has passed. What it cannot
/// read is given to `report`, each once; a `report` that panics does not
/// end the thread.
pub(crate) fn watch(
    gate: Arc<Gate>,
    layout: Arc<Layout>,
    report: impl Fn(RegistryError) + Send + 'static,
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
                for error in gate.refresh(&layout) {
                    let _ = catch_unwind(AssertUnwindSafe(|| report(error)));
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
        let secret = [key[0]; 16];
        let now = SystemTime::now();
        registry::enrol(layout, person, device, &secret, now).unwrap();
        registry::pair(layout, &secret, &key, now).unwrap();
    }

    const KEY: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [9; 32];

    #[test]
    fn a_gate_that_never_read_the_registry_refuses_every_key() {
        let gate = Gate::new();
        let verdicts = gate.judge(&PublicKey::from_bytes(KEY));
        assert_eq!(verdicts.sync, Verdict::Refuse);
        assert_eq!(verdicts.pairing, Verdict::Refuse);
    }

    #[test]
    fn a_paired_key_is_accepted_for_sync_and_nothing_for_pairing() {
        let root = fresh_dir("gate-paired");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        assert!(gate.refresh(&layout).is_empty());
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
        let gate = Gate::new();
        assert!(gate.refresh(&layout).is_empty());
        let stray = layout.registry().join("devices").join("anna").join("stray");
        fs::write(&stray, b"not a device\n").unwrap();
        assert_eq!(gate.refresh(&layout).len(), 1, "the first time");
        assert!(gate.refresh(&layout).is_empty(), "not reported again");
        // A device revoked while the stray file stays.
        registry::revoke(&layout, "anna", "phone").unwrap();
        assert!(gate.refresh(&layout).is_empty());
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
        assert!(gate.refresh(&layout).is_empty());
        fs::write(&stray, b"not a device\n").unwrap();
        assert_eq!(gate.refresh(&layout).len(), 1, "reported again");
    }

    #[test]
    fn a_device_whose_file_is_bad_is_refused_and_the_others_are_not() {
        let root = fresh_dir("gate-bad-file");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        paired(&layout, "ben", "phone", OTHER);
        let gate = Gate::new();
        assert!(gate.refresh(&layout).is_empty());
        let file = layout.registry().join("devices").join("anna").join("phone");
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("{text}Revoked\n")).unwrap();
        assert_eq!(gate.refresh(&layout).len(), 1);
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Accept
        );
    }

    fn age(gate: &Gate) {
        let old = Instant::now()
            .checked_sub(MOST_AGE + Duration::from_millis(100))
            .unwrap();
        gate.lock().snapshot.as_mut().unwrap().read_at = old;
    }

    #[test]
    fn a_snapshot_too_old_lets_a_paired_key_through_the_handshake_only_to_be_told_of_the_fault() {
        let root = fresh_dir("gate-stale");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        assert!(gate.refresh(&layout).is_empty());
        age(&gate);
        // Through the handshake, so that it is not told "refused".
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Accept
        );
        // A key the old snapshot does not know is refused as ever.
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(OTHER)).sync,
            Verdict::Refuse
        );
    }

    #[test]
    fn a_snapshot_going_stale_is_told_once_until_it_is_read_again() {
        let root = fresh_dir("gate-stale-told");
        let layout = Layout::open(&root).unwrap();
        let gate = Gate::new();
        assert!(
            !gate.sweep_stale(),
            "never read: told as unreadable instead"
        );
        assert!(gate.refresh(&layout).is_empty());
        assert!(!gate.sweep_stale(), "fresh");
        age(&gate);
        assert!(gate.sweep_stale(), "told the first time");
        assert!(!gate.sweep_stale(), "not told again");
        assert!(gate.refresh(&layout).is_empty());
        assert!(!gate.sweep_stale(), "fresh again");
        age(&gate);
        assert!(gate.sweep_stale(), "told again after a read");
    }

    #[test]
    fn a_report_that_panics_does_not_end_the_refresh() {
        let root = fresh_dir("gate-report-panics");
        let layout = Arc::new(Layout::open(&root).unwrap());
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        let (reported, reports) = mpsc::channel();
        let (stop, stopped) = mpsc::channel::<()>();
        let report = move |error: RegistryError| {
            let _ = reported.send(error.to_string());
            panic!("a sink that panics");
        };
        let thread = watch(gate.clone(), layout.clone(), report, stopped, None).unwrap();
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

    #[test]
    fn a_revoked_key_is_refused_after_the_refresh() {
        let root = fresh_dir("gate-revoked");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        assert!(gate.refresh(&layout).is_empty());
        registry::revoke(&layout, "anna", "phone").unwrap();
        assert!(gate.refresh(&layout).is_empty());
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
    }
}
