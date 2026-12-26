//! The driver of a pairing connection: the one stream the device opens,
//! carried through the server's pairing machine ([`ServerPairing`]), whose
//! one look-up is the registry's [`pair`](registry::pair).
//!
//! **What a pairing connection may do.** It is let in by the gate while an
//! offer is open, under any key, and taken only while fewer than
//! [`MOST_PAIRINGS`] pairings hold a place in all and fewer than
//! [`Settings::pairings_per_address`] (1 by default) from its IPv4 address
//! or IPv6 /48, so that one peer cannot hold every place for the life of
//! an offer; one more is closed with [`close::BUSY`] before its grant. Its grant is one bidirectional stream
//! at a time and a window of 4 KiB. It has [`Settings::pairing_within`]
//! (10 seconds) from its handshake, then it is closed with
//! [`close::TIMED_OUT`]. The machine reads at most the bytes of one
//! request; a second stream, a reset of the first or anything the machine
//! does not take ends it with [`close::PROTOCOL`]. After the answer is
//! written and acknowledged, the connection is closed with
//! [`close::DONE`].
//!
//! **The look-up runs off the runtime.** [`registry::pair`] takes the
//! registry's lock, which an operator's command may hold without limit, so
//! it runs on a blocking thread, with the key the device proved in the
//! handshake and the time of the server's clock. After it, and before the
//! answer is sent, the gate's snapshot is refreshed, so that a device just
//! paired is known to the gate when its first sync connection comes. If
//! that refresh fails (the registry cannot be read), the answer is still
//! Paired, as the device is on the disk, and its first sync is told of a
//! fault of the server, not refused, until a refresh succeeds: the
//! snapshot kept does not know its key and is incomplete, and then too old
//! (the refresh thread tries every half second; the error goes to the
//! sink).
//!
//! **The deadline does not wait for the look-up.** At the deadline the
//! connection is closed, whatever the look-up does; a look-up that
//! finishes later has paired the device on the disk all the same (the
//! offer is used up), and the device learns that by trying to sync. The
//! look-up keeps the pairing's place until it finishes, so that a held
//! lock cannot pile up waiting look-ups: at most [`MOST_PAIRINGS`]
//! pairings, connections or look-ups, are under way at once.

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use spiegelbild_archive::Layout;
use spiegelbild_transport::quinn::{self, ReadError, VarInt};
use spiegelbild_transport::{Admitted, Prefix, PublicKey, SMALL_WINDOW};
use spiegelbild_wire::{LookedUp, PairingCommand, Secret, ServerPairing, close};

use crate::gate::Gate;
use crate::registry::{self, Meanwhile, Pairing, RegistryError};
use crate::serve::{Clock, Found, Note, Settings, Sink, Took};

/// The most pairings under way at once.
pub(crate) const MOST_PAIRINGS: usize = 4;

/// The most bytes of the device's stream read at once: the connection's
/// window under pairing.
const CHUNK: usize = SMALL_WINDOW as usize;

/// What a pairing needs of the server.
pub(crate) struct Pairings {
    pub(crate) gate: Arc<Gate>,
    pub(crate) layout: Arc<Layout>,
    pub(crate) clock: Clock,
    pub(crate) sink: Sink,
    pub(crate) settings: Settings,
    /// The places taken, of [`MOST_PAIRINGS`].
    pub(crate) under_way: Arc<Mutex<UnderWay>>,
    /// The connections handed to the driver, ever; for tests.
    pub(crate) handed: Arc<AtomicUsize>,
}

/// The pairings under way: in all, and per address prefix.
#[derive(Default)]
pub(crate) struct UnderWay {
    total: usize,
    per_prefix: HashMap<Prefix, usize>,
}

/// One of the places for pairings under way, given back when the
/// connection and its look-up, if any, are both done.
struct Place {
    under_way: Arc<Mutex<UnderWay>>,
    prefix: Prefix,
}

impl Place {
    /// A place, if fewer than [`MOST_PAIRINGS`] are under way in all and
    /// fewer than `per_prefix` from `prefix`.
    fn take(under_way: &Arc<Mutex<UnderWay>>, ip: IpAddr, per_prefix: usize) -> Option<Place> {
        let prefix = Prefix::of(ip);
        let mut now = lock(under_way);
        let from_prefix = now.per_prefix.get(&prefix).copied().unwrap_or(0);
        if now.total >= MOST_PAIRINGS || from_prefix >= per_prefix {
            return None;
        }
        now.total += 1;
        now.per_prefix.insert(prefix, from_prefix + 1);
        Some(Place {
            under_way: under_way.clone(),
            prefix,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut now = lock(&self.under_way);
        now.total = now.total.saturating_sub(1);
        if let Some(count) = now.per_prefix.get_mut(&self.prefix) {
            *count -= 1;
            if *count == 0 {
                now.per_prefix.remove(&self.prefix);
            }
        }
    }
}

fn lock(under_way: &Mutex<UnderWay>) -> std::sync::MutexGuard<'_, UnderWay> {
    under_way
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Drives the pairing connection `admitted` to its end. Called right after
/// its handshake.
pub(crate) async fn drive(pairings: Arc<Pairings>, admitted: Admitted) {
    let connection = admitted.connection.clone();
    let per_prefix = pairings.settings.pairings_per_address;
    let Some(place) = Place::take(
        &pairings.under_way,
        connection.remote_address().ip(),
        per_prefix,
    ) else {
        // Closed before its grant: it never had a stream.
        connection.close(
            VarInt::from_u32(close::BUSY),
            b"the server has as many pairings under way as it takes; try again in a moment",
        );
        return;
    };
    pairings.handed.fetch_add(1, Ordering::AcqRel);
    admitted.grant();
    let within = pairings.settings.pairing_within;
    let exchange = first(
        exchange(&pairings, &connection, admitted.key, Arc::new(place)),
        connection.closed(),
    );
    if tokio::time::timeout(within, exchange).await.is_err() {
        connection.close(
            VarInt::from_u32(close::TIMED_OUT),
            b"the pairing took longer than the server allows",
        );
    }
}

/// What came while the driver waited.
enum Came {
    Read(Result<Option<quinn::Chunk>, ReadError>),
    Looked(Result<LookedUp, Failed>),
    SecondStream,
}

/// Why a look-up gave no answer.
enum Failed {
    Registry(RegistryError),
    /// Its thread panicked, or could not be started.
    Thread,
}

type LookUp = Pin<Box<dyn Future<Output = Result<LookedUp, Failed>> + Send>>;

async fn exchange(
    pairings: &Arc<Pairings>,
    connection: &quinn::Connection,
    key: PublicKey,
    place: Arc<Place>,
) {
    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
        return;
    };
    let mut machine = ServerPairing::new(pairings.settings.limits);
    let mut looking: Option<LookUp> = None;
    let mut device_done = false;
    let mut out = Vec::new();
    loop {
        // Every output after every input.
        loop {
            out.extend(machine.take_bytes());
            let Some(command) = machine.next_command() else {
                break;
            };
            match command {
                PairingCommand::LookUp(secret) => {
                    looking = Some(Box::pin(look_up(
                        pairings.clone(),
                        secret,
                        key,
                        place.clone(),
                    )));
                }
                PairingCommand::Done => {
                    if send.write_all(&out).await.is_ok() && send.finish().is_ok() {
                        // Closed once the device has the answer: a close
                        // at once would drop what is not yet sent.
                        let _ = send.stopped().await;
                    }
                    connection.close(VarInt::from_u32(close::DONE), b"");
                    return;
                }
                PairingCommand::End(error) => {
                    let reason = error.to_string();
                    connection.close(VarInt::from_u32(close::PROTOCOL), reason.as_bytes());
                    return;
                }
            }
        }
        let came = {
            let read = async {
                if device_done {
                    std::future::pending().await
                } else {
                    Came::Read(recv.read_chunk(CHUNK, true).await)
                }
            };
            let looked = async {
                match looking.as_mut() {
                    Some(looking) => Came::Looked(looking.await),
                    None => std::future::pending().await,
                }
            };
            // The credit of the one stream comes back only when it is
            // done; a stream more is a protocol error all the same.
            let second = async {
                match connection.accept_bi().await {
                    Ok(_) => Came::SecondStream,
                    Err(_) => std::future::pending().await,
                }
            };
            match first(first(read, looked), second).await {
                First::A(First::A(came) | First::B(came)) | First::B(came) => came,
            }
        };
        match came {
            Came::Read(Ok(Some(chunk))) => machine.received(&chunk.bytes),
            Came::Read(Ok(None)) => {
                device_done = true;
                machine.ended();
            }
            Came::Read(Err(ReadError::Reset(_))) => {
                connection.close(
                    VarInt::from_u32(close::PROTOCOL),
                    b"the device reset its pairing stream",
                );
                return;
            }
            // The connection is gone.
            Came::Read(Err(_)) => return,
            Came::Looked(Ok(looked_up)) => {
                looking = None;
                machine.answer(looked_up);
            }
            Came::Looked(Err(failed)) => {
                if let Failed::Registry(error) = failed {
                    let sink = pairings.sink.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sink(Note::PairingFault(error))
                        }));
                    });
                }
                connection.close(
                    VarInt::from_u32(close::SERVER_FAULT),
                    b"the server failed on the pairing; try again later",
                );
                return;
            }
            Came::SecondStream => {
                connection.close(
                    VarInt::from_u32(close::PROTOCOL),
                    b"a pairing has one stream",
                );
                return;
            }
        }
    }
}

/// The notes for the operator of what a pairing came to.
fn notes_of(paired: &Result<Pairing, RegistryError>) -> Vec<Note> {
    match paired {
        Ok(Pairing::Paired(device)) => vec![Note::Paired {
            device: device.clone(),
            took: Took::NewName,
        }],
        Ok(Pairing::Replaced {
            device,
            old,
            meanwhile,
        }) => {
            let paired = Note::Paired {
                device: device.clone(),
                took: Took::PlaceOf(*old),
            };
            let found = |found| Note::FoundMeanwhile {
                device: device.clone(),
                found,
            };
            match meanwhile {
                Meanwhile::Nothing => vec![paired],
                Meanwhile::Pictures => vec![paired, found(Found::Pictures)],
                Meanwhile::Unknown(why) => vec![paired, found(Found::Unknown(why.clone()))],
            }
        }
        Ok(Pairing::OfferVoid { device, why }) => vec![Note::OfferVoid {
            device: device.clone(),
            why: why.clone(),
        }],
        Ok(Pairing::NoSuchOffer) | Err(_) => Vec::new(),
    }
}

/// The registry's pairing of `key` with `secret`, on a blocking thread
/// that keeps `place` until it is done, then the gate's snapshot
/// refreshed.
async fn look_up(
    pairings: Arc<Pairings>,
    secret: Secret,
    key: PublicKey,
    place: Arc<Place>,
) -> Result<LookedUp, Failed> {
    let joined = tokio::task::spawn_blocking(move || {
        let _place = place;
        let paired = registry::pair(&pairings.layout, &secret, &key, (pairings.clock)());
        for note in notes_of(&paired) {
            let _ =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (pairings.sink)(note)));
        }
        if paired.is_ok() {
            for error in pairings.gate.refresh(&pairings.layout, (pairings.clock)()) {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (pairings.sink)(Note::RegistryUnreadable(error))
                }));
            }
            if pairings.gate.incomplete_news() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (pairings.sink)(Note::RegistryIncomplete)
                }));
            }
        }
        paired
    })
    .await;
    match joined {
        Ok(Ok(Pairing::Paired(device) | Pairing::Replaced { device, .. })) => {
            Ok(LookedUp::PairAs {
                person: device.person().to_string(),
                device: device.device().to_string(),
            })
        }
        // A void offer is answered as one that is gone.
        Ok(Ok(Pairing::NoSuchOffer | Pairing::OfferVoid { .. })) => Ok(LookedUp::NoSuchOffer),
        Ok(Err(error)) => Err(Failed::Registry(error)),
        Err(_) => Err(Failed::Thread),
    }
}

/// The first of two futures to be ready.
enum First<A, B> {
    A(A),
    B(B),
}

async fn first<A: Future, B: Future>(a: A, b: B) -> First<A::Output, B::Output> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(out) = a.as_mut().poll(cx) {
            return Poll::Ready(First::A(out));
        }
        if let Poll::Ready(out) = b.as_mut().poll(cx) {
            return Poll::Ready(First::B(out));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use spiegelbild_archive::DeviceId;

    #[test]
    fn a_device_paired_anew_over_pictures_found_after_the_write_is_told_to_the_operator() {
        let device = DeviceId::new("anna", "phone");
        let old = PublicKey::from_bytes([1; 32]);
        let replaced = |meanwhile| {
            notes_of(&Ok(Pairing::Replaced {
                device: device.clone(),
                old,
                meanwhile,
            }))
        };
        let nothing = replaced(Meanwhile::Nothing);
        assert!(
            matches!(nothing.as_slice(), [Note::Paired { took: Took::PlaceOf(key), .. }] if *key == old),
            "{nothing:?}"
        );
        let pictures = replaced(Meanwhile::Pictures);
        assert!(
            matches!(
                pictures.as_slice(),
                [
                    Note::Paired { .. },
                    Note::FoundMeanwhile { device: told, found: Found::Pictures }
                ] if *told == device
            ),
            "{pictures:?}"
        );
        let unknown = replaced(Meanwhile::Unknown("Permission denied".into()));
        assert!(
            matches!(
                unknown.as_slice(),
                [
                    Note::Paired { .. },
                    Note::FoundMeanwhile { found: Found::Unknown(why), .. }
                ] if why == "Permission denied"
            ),
            "{unknown:?}"
        );
    }
}
