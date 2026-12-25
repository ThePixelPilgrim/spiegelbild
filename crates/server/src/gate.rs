//! Which key may connect, and as what: the judge of the transport over the
//! device registry.
//!
//! **The gate answers from memory.** The transport asks the judge inside
//! the handshake, on the runtime's thread, for any peer on the network;
//! reading the registry there would let a stranger make the server read
//! every device file per attempt. So the gate holds a snapshot of the
//! registry (key → device, revoked or not), read when the server starts and
//! again at least once a second by a thread of its own, off the runtime;
//! [`Judge::judge`] only looks into it, under a lock held for a look-up.
//!
//! - **Before the first snapshot** every key is refused: a registry that was
//!   never read admits nobody.
//! - **A registry that cannot be read** keeps the last snapshot, and the
//!   fault goes to the operator's log once, when reading stops working (not
//!   once a second).
//! - **A revocation** reaches the open connections with the refresh: every
//!   connection whose key the new snapshot no longer accepts is closed with
//!   [`close::REFUSED`] at once; nothing waits for it to end.
//! - **Pairing** is refused until the snapshot says an offer is open (it
//!   never does yet: the pairing is not served).

use std::collections::BTreeMap;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_transport::{Judge, PublicKey, Verdict, Verdicts, quinn};
use spiegelbild_wire::close;

use crate::registry::{self, RegistryError};

/// How often the registry is read while the server runs.
pub(crate) const REFRESH: Duration = Duration::from_millis(500);

/// What the gate knows of the registry. Whether a pairing offer is open
/// joins it with the pairing, read by the same refresh.
struct Snapshot {
    /// By the bytes of the key.
    devices: BTreeMap<[u8; 32], Known>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Known {
    Paired(DeviceId),
    Revoked,
}

impl Snapshot {
    fn of(devices: Vec<registry::Device>) -> Snapshot {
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
        Snapshot { devices: known }
    }

    fn device(&self, key: &PublicKey) -> Option<&DeviceId> {
        match self.devices.get(key.as_bytes()) {
            Some(Known::Paired(id)) => Some(id),
            _ => None,
        }
    }
}

struct State {
    /// `None` until the registry was read once.
    snapshot: Option<Snapshot>,
    /// The sync connections open, by a number of their own.
    open: BTreeMap<u64, (PublicKey, quinn::Connection)>,
    next: u64,
    /// Whether the last read of the registry failed.
    failing: bool,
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

impl Gate {
    /// A gate that has read nothing yet: it refuses every key.
    pub(crate) fn new() -> Arc<Gate> {
        Arc::new(Gate {
            state: Mutex::new(State {
                snapshot: None,
                open: BTreeMap::new(),
                next: 0,
                failing: false,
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
    /// connections whose key it no longer accepts. A registry that cannot
    /// be read leaves the snapshot as it was; the error is given back the
    /// first time only (`Ok` while it goes on failing).
    pub(crate) fn refresh(&self, layout: &Layout) -> Result<(), RegistryError> {
        let read = registry::list(layout);
        let mut state = self.lock();
        let devices = match read {
            Ok(devices) => devices,
            Err(error) => {
                let first = !state.failing;
                state.failing = true;
                return if first { Err(error) } else { Ok(()) };
            }
        };
        state.failing = false;
        let snapshot = Snapshot::of(devices);
        for (key, connection) in state.open.values() {
            if snapshot.device(key).is_none() {
                connection.close(
                    quinn::VarInt::from_u32(close::REFUSED),
                    b"this device is not paired with the server, or was revoked",
                );
            }
        }
        state.snapshot = Some(snapshot);
        Ok(())
    }

    /// Takes a sync connection of `key` in: its device, and a ticket that
    /// keeps the connection known to the gate, so that a revocation ends
    /// it. `None` when the key is not accepted now (the registry may have
    /// changed since the handshake).
    pub(crate) fn take(
        self: &Arc<Gate>,
        key: &PublicKey,
        connection: &quinn::Connection,
    ) -> Option<(DeviceId, Ticket)> {
        let mut state = self.lock();
        let device = state.snapshot.as_ref()?.device(key)?.clone();
        let number = state.next;
        state.next += 1;
        state.open.insert(number, (*key, connection.clone()));
        Some((
            device,
            Ticket {
                gate: self.clone(),
                number,
            },
        ))
    }
}

impl Judge for Gate {
    fn judge(&self, key: &PublicKey) -> Verdicts {
        let state = self.lock();
        let verdict = |accept: bool| {
            if accept {
                Verdict::Accept
            } else {
                Verdict::Refuse
            }
        };
        match &state.snapshot {
            None => Verdicts {
                sync: Verdict::Refuse,
                pairing: Verdict::Refuse,
            },
            Some(snapshot) => Verdicts {
                sync: verdict(snapshot.device(key).is_some()),
                // The pairing is not served yet.
                pairing: Verdict::Refuse,
            },
        }
    }
}

/// The thread that reads the registry every [`REFRESH`] until `stop` is
/// sent or dropped. A registry that stops being readable is reported to
/// `report` once.
pub(crate) fn watch(
    gate: Arc<Gate>,
    layout: Arc<Layout>,
    report: impl Fn(RegistryError) + Send + 'static,
    stop: mpsc::Receiver<()>,
) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("spiegelbild-gate".into())
        .spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(REFRESH) {
                if let Err(error) = gate.refresh(&layout) {
                    report(error);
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
        gate.refresh(&layout).unwrap();
        let verdicts = gate.judge(&PublicKey::from_bytes(KEY));
        assert_eq!(verdicts.sync, Verdict::Accept);
        assert_eq!(verdicts.pairing, Verdict::Refuse);
        let other = gate.judge(&PublicKey::from_bytes([8; 32]));
        assert_eq!(other.sync, Verdict::Refuse);
    }

    #[test]
    fn a_registry_that_cannot_be_read_keeps_the_last_snapshot_and_is_reported_once() {
        let root = fresh_dir("gate-unreadable");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        gate.refresh(&layout).unwrap();
        // A file in the devices' directory that is no device's file makes
        // the registry unreadable.
        let stray = layout.registry().join("devices").join("anna").join("stray");
        fs::write(&stray, b"not a device\n").unwrap();
        assert!(gate.refresh(&layout).is_err(), "the first failure");
        assert!(gate.refresh(&layout).is_ok(), "not reported again");
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Accept
        );
        // Readable again, and failing again: reported again.
        fs::remove_file(&stray).unwrap();
        gate.refresh(&layout).unwrap();
        fs::write(&stray, b"not a device\n").unwrap();
        assert!(gate.refresh(&layout).is_err(), "reported again");
    }

    #[test]
    fn a_revoked_key_is_refused_after_the_refresh() {
        let root = fresh_dir("gate-revoked");
        let layout = Layout::open(&root).unwrap();
        paired(&layout, "anna", "phone", KEY);
        let gate = Gate::new();
        gate.refresh(&layout).unwrap();
        registry::revoke(&layout, "anna", "phone").unwrap();
        gate.refresh(&layout).unwrap();
        assert_eq!(
            gate.judge(&PublicKey::from_bytes(KEY)).sync,
            Verdict::Refuse
        );
    }
}
