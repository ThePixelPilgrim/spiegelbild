//! The running server: the endpoint, the connections through the gate, the
//! registry watched.
//!
//! **What a connection costs.** An admitted sync connection is:
//! - one thread, its [`Session`](crate::Session), which does the disk
//!   work;
//! - on the runtime, a task that accepts its control stream, one that
//!   reads and one that writes it, one that accepts upload streams, one
//!   that waits for the connection's end, one for the deadline of its first
//!   control bytes, and one per upload stream open (at most twice
//!   `uploads`: 32 by default);
//! - the driver's queues: at most one chunk of 64 KiB unconsumed per
//!   stream, `(2 × uploads + 1) × 64 KiB`, 2.1 MiB by default, and the
//!   control bytes the session gives while the earlier are not written
//!   (at most 15 times a chunk and `22 × uploads` bytes, about 1 MiB);
//! - quinn's buffers: what the device sent and the driver has not read, up
//!   to the connection's window, `(2 × uploads + 1) × 1 MiB`, 33 MiB by
//!   default, and its send window of 1 MiB.
//!
//! So at most about 37 MiB per connection with the default limits, and
//! 2.4 GiB for 64 connections, all of paired devices: before the grant a
//! connection may make the server hold 4 KiB of stream data. A handshake
//! in progress is a task, bounded by the transport (64 at once, 4 per
//! address). The admitted connections are bounded by
//! [`Settings::most_connections`]: one more is closed with [`close::BUSY`]
//! before its grant. One device has one connection: its newer one takes
//! the older one's place inside the gate's lock, so that the count of
//! places never goes over the cap, and then closes the older (which ends
//! at once, though its session's thread may take a moment to let go). The
//! server besides has one thread that reads the registry and a timer that
//! looks at the snapshot's age.
//!
//! **What a pairing costs.** A pairing connection is let in, under any
//! key, only while an offer is open (as the gate saw at its last refresh,
//! about every 500 ms: an offer made by the operator's command in another
//! process is seen within about a second). It is a task on the runtime and
//! a window of 4 KiB; while its secret is looked up, a blocking thread of
//! the runtime too, which may wait on the registry's lock without limit
//! (the runtime's shutdown waits for it). At most four pairings are under
//! way at once, counted apart from the sync connections, each for at most
//! [`Settings::pairing_within`] from its handshake and its look-up for as
//! long as the lock is held: see the driver's doc (`pairing.rs`).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime};

use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use spiegelbild_archive::{DeviceId, Layout, LayoutError};
use spiegelbild_transport::{
    ConfigFailed, KeyError, KeyPair, Protocol, PublicKey, ServerEnd, quinn,
};
use spiegelbild_wire::{Limits, close};

use crate::connection;
use crate::gate::{self, Gate, Taken};
use crate::pairing::{self, Pairings};
use crate::registry::{RegistryError, Void};
use crate::session::Fault;

/// How often the gate looks whether its snapshot of the registry is too
/// old.
const SWEEP: Duration = Duration::from_secs(1);

/// What the server tells its operator's log.
#[derive(Debug)]
pub enum Note {
    /// An error of the disk in a connection of `device`; the device was
    /// told the picture failed.
    Fault { device: DeviceId, fault: Fault },
    /// The registry cannot be read: the server goes on with what it read
    /// last, and admits nobody if it never read it. Told once, when reading
    /// stops working.
    RegistryUnreadable(RegistryError),
    /// A connection of `device` ended, and what its session held is let
    /// go.
    Ended { device: DeviceId },
    /// [`Server::stop`] returned with this many sessions still running;
    /// they end with their connections, which are closed.
    StillRunning { sessions: usize },
    /// A device's file or a person's directory in the registry cannot be
    /// read (each is told as [`Note::RegistryUnreadable`]): until it can,
    /// a phone whose key the server does not know is told of a fault of
    /// the server, not refused, as it may be that device. Told once, when
    /// the registry so becomes incomplete.
    RegistryIncomplete,
    /// The registry was not read for longer than the gate trusts what it
    /// read: every connection is ended as a fault of the server and none
    /// is taken until it is read again. Told once each time it goes stale.
    RegistryStale,
    /// A device connected and was taken. Told on the session's thread,
    /// before any other note of the connection.
    Connected { device: DeviceId },
    /// A device paired as `device`; `took` says whether its key took the
    /// place of an earlier key of that name.
    Paired { device: DeviceId, took: Took },
    /// The offer to pair `device` anew (`enrol --again`) was void when a
    /// phone gave its secret, for `why`. The phone was told no such offer.
    OfferVoid { device: DeviceId, why: Void },
    /// A device paired anew (`enrol --again`) was looked at again after
    /// its new key was written, and `found` something: a first picture of
    /// the old phone can arrive between the check and the write.
    FoundMeanwhile { device: DeviceId, found: Found },
    /// The registry failed while a device paired (its look-up of the
    /// secret); the device was told the server failed. Only a device let
    /// in while an offer is open can come so far, at most four at once.
    PairingFault(RegistryError),
}

/// What the look after the write of a device paired anew found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Pictures, of its earlier phone: both phones' pictures are under the
    /// device's name.
    Pictures,
    /// The archive could not be read; the error in words.
    Unknown(String),
}

/// What a key paired in took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Took {
    /// A name no device had.
    NewName,
    /// The name of a device paired anew (`enrol --again`): the place of
    /// this earlier key, which is no longer admitted.
    PlaceOf(PublicKey),
}

/// Where the server's notes go. Called on the sessions' threads, the
/// registry's thread and the runtime's blocking threads (for a pairing),
/// and, for what [`serve`] reads at the start and what
/// [`Server::stop`] leaves running, on the caller's. A sink that blocks
/// holds up the connection whose note it is; one that panics ends that
/// connection (on a session's thread) or loses the note (elsewhere), and
/// the server goes on.
pub type Sink = Arc<dyn Fn(Note) + Send + Sync>;

/// The present time as the registry sees it: when an offer ends, and the
/// time a pairing is made at. Called off the runtime, on the registry's
/// thread and the pairings' blocking threads. The server's own deadlines
/// do not read it.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// How the server runs.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// The limits of every sync session.
    pub limits: Limits,
    /// The most sync connections open at once.
    pub most_connections: usize,
    /// How long an admitted connection may take to send its first control
    /// bytes before it is ended.
    pub first_bytes_within: Duration,
    /// How long [`Server::stop`] waits for the sessions to end.
    pub stop_within: Duration,
    /// How long a pairing connection may take from its handshake to its
    /// end; then it is closed with [`close::TIMED_OUT`].
    pub pairing_within: Duration,
    /// The most pairings under way at once from one IPv4 address or IPv6
    /// /48, of the four in all. One by default: a household pairs one
    /// phone at a time, and a second one behind the same address is told
    /// the server is busy and tries again in a moment. Held between 1 and
    /// the four places in all.
    pub pairings_per_address: usize,
    /// For tests of a registry no longer read: the registry is read for
    /// this long, then no more, as by a refresh thread that died. `None`
    /// (the default): read for as long as the server runs. Only with the
    /// feature `test-hooks`.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub read_registry_for: Option<Duration>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            limits: Limits::default(),
            most_connections: 64,
            first_bytes_within: Duration::from_secs(10),
            stop_within: Duration::from_secs(5),
            pairing_within: Duration::from_secs(10),
            pairings_per_address: 1,
            #[cfg(feature = "test-hooks")]
            read_registry_for: None,
        }
    }
}

/// Why the server could not start, in a sentence for the operator.
#[derive(Debug)]
pub enum ServeError {
    Archive(LayoutError),
    Key(KeyError),
    Transport(ConfigFailed),
    Bind { at: SocketAddr, source: io::Error },
    Thread(io::Error),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeError::Archive(error) => write!(f, "{error}"),
            ServeError::Key(error) => write!(f, "{error}"),
            ServeError::Transport(error) => write!(f, "{error}"),
            ServeError::Bind { at, source } => write!(
                f,
                "the server cannot listen on {at}: {source}. \
                 Another program may be using the port; give the server another one."
            ),
            ServeError::Thread(error) => {
                write!(f, "the server cannot start a thread: {error}")
            }
        }
    }
}

impl std::error::Error for ServeError {}

/// A running server. [`stop`](Server::stop) ends it; dropping it closes
/// the endpoint and its connections without waiting for them.
pub struct Server {
    addr: SocketAddr,
    takes_ipv4: bool,
    #[cfg(feature = "test-hooks")]
    gate: Arc<Gate>,
    #[cfg(feature = "test-hooks")]
    handed: Arc<AtomicUsize>,
    key: PublicKey,
    endpoint: quinn::Endpoint,
    accepting: Option<tokio::task::JoinHandle<()>>,
    threads: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
    stop_gate: Mutex<Option<mpsc::Sender<()>>>,
    sweeping: tokio::task::JoinHandle<()>,
    gate_thread: Option<thread::JoinHandle<()>>,
    running: Arc<AtomicUsize>,
    stop_within: Duration,
    sink: Sink,
}

/// Serves the archive at `root` on `at`: the server's key is loaded, or
/// made on the first run, the registry read, and connections are taken
/// until [`Server::stop`]. Called on a tokio runtime, whose tasks then
/// carry the connections; it does the disk work of starting before it
/// returns.
pub fn serve(
    root: &Path,
    at: SocketAddr,
    settings: Settings,
    clock: Clock,
    sink: Sink,
) -> Result<Server, ServeError> {
    let layout = Arc::new(Layout::open(root).map_err(ServeError::Archive)?);
    let keys = KeyPair::load_or_make(layout.server_key()).map_err(ServeError::Key)?;
    let gate = Gate::new(settings.most_connections);
    for error in gate.refresh(&layout, clock()) {
        tell(&sink, Note::RegistryUnreadable(error));
    }
    if gate.incomplete_news() {
        tell(&sink, Note::RegistryIncomplete);
    }
    let end =
        ServerEnd::new(&keys, gate.clone(), &settings.limits).map_err(ServeError::Transport)?;
    let (socket, takes_ipv4) =
        listening_socket(at).map_err(|source| ServeError::Bind { at, source })?;
    let endpoint = end
        .bind_socket(socket)
        .map_err(|source| ServeError::Bind { at, source })?;
    let addr = endpoint
        .local_addr()
        .map_err(|source| ServeError::Bind { at, source })?;
    let (stop_gate, stopped) = mpsc::channel();
    let gate_thread = {
        let sink = sink.clone();
        let report = move |note| sink(note);
        gate::watch(
            gate.clone(),
            layout.clone(),
            clock.clone(),
            report,
            stopped,
            read_registry_for(&settings),
        )
        .map_err(ServeError::Thread)?
    };
    // A snapshot too old ends every open connection; the timer does no
    // input or output, and tells the sink off the runtime's thread.
    let sweeping = {
        let gate = gate.clone();
        let sink = sink.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP);
            loop {
                tick.tick().await;
                if gate.sweep_stale() {
                    let sink = sink.clone();
                    tokio::task::spawn_blocking(move || tell(&sink, Note::RegistryStale));
                }
            }
        })
    };
    let threads = Arc::new(Mutex::new(Vec::new()));
    let running = Arc::new(AtomicUsize::new(0));
    let stop_sink = sink.clone();
    #[cfg(feature = "test-hooks")]
    let gate_kept = gate.clone();
    let handed = Arc::new(AtomicUsize::new(0));
    let pairings = Arc::new(Pairings {
        gate: gate.clone(),
        layout: layout.clone(),
        clock,
        sink: sink.clone(),
        settings: Settings {
            pairings_per_address: settings
                .pairings_per_address
                .clamp(1, pairing::MOST_PAIRINGS),
            ..settings
        },
        under_way: Arc::default(),
        handed: handed.clone(),
    });
    let accepting = tokio::spawn(accept(Accepting {
        running: running.clone(),
        endpoint: endpoint.clone(),
        end,
        gate,
        layout,
        settings,
        sink,
        threads: threads.clone(),
        pairings,
    }));
    Ok(Server {
        addr,
        takes_ipv4,
        #[cfg(feature = "test-hooks")]
        gate: gate_kept,
        #[cfg(feature = "test-hooks")]
        handed,
        key: keys.public(),
        endpoint,
        accepting: Some(accepting),
        threads,
        stop_gate: Mutex::new(Some(stop_gate)),
        sweeping,
        gate_thread: Some(gate_thread),
        running,
        stop_within: settings.stop_within,
        sink: stop_sink,
    })
}

impl Server {
    /// The address the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether the server takes IPv4: on an IPv4 address, or on every IPv6
    /// address with the one socket taking IPv4 too.
    pub fn takes_ipv4(&self) -> bool {
        self.takes_ipv4
    }

    /// The server's public key, which a device pins.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// For tests: how many pairing connections were handed to the pairing
    /// driver, past the handshake and the cap.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn pairings(&self) -> usize {
        self.handed.load(Ordering::Acquire)
    }

    /// For tests: whether the gate's snapshot says an offer is open.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn pairing_open(&self) -> bool {
        self.gate.pairing_open()
    }

    /// Stops the server: the endpoint and every connection are closed, and
    /// the threads of the sessions and of the registry are joined, for at
    /// most [`Settings::stop_within`]; the sessions still running then are
    /// told to the sink ([`Note::StillRunning`]) and left to end with their
    /// closed connections.
    pub async fn stop(mut self) {
        self.endpoint
            .close(quinn::VarInt::from_u32(close::DONE), b"the server stops");
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.await;
        }
        let threads = std::mem::take(&mut *lock(&self.threads));
        drop(lock(&self.stop_gate).take());
        self.sweeping.abort();
        let gate_thread = self.gate_thread.take();
        let joining = tokio::task::spawn_blocking(move || {
            for thread in threads {
                let _ = thread.join();
            }
            if let Some(thread) = gate_thread {
                let _ = thread.join();
            }
        });
        if tokio::time::timeout(self.stop_within, joining)
            .await
            .is_err()
        {
            let sessions = self.running.load(Ordering::Acquire);
            tell(&self.sink, Note::StillRunning { sessions });
        }
        self.endpoint.wait_idle().await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.endpoint
            .close(quinn::VarInt::from_u32(close::DONE), b"the server stops");
        if let Some(accepting) = self.accepting.take() {
            accepting.abort();
        }
        self.sweeping.abort();
        // The registry's thread ends at once when its sender is dropped;
        // the sessions' threads end with their connections.
    }
}

/// The socket to listen on at `at`, and whether it takes IPv4. On every
/// IPv6 address (`[::]`) the one socket is set to take IPv4 too, whatever
/// the system's default (std cannot set `IPV6_V6ONLY`, hence `socket2`);
/// where the system has no IPv6 (an IPv6 socket cannot be made, whatever
/// the reason, or no IPv6 address is there to bind), it is on every IPv4
/// address instead. Whether it takes IPv4 is what the socket says when
/// asked after the setting (a system that does not let it take IPv4
/// leaves it on IPv6 alone, or may have had it so already).
fn listening_socket(at: SocketAddr) -> io::Result<(std::net::UdpSocket, bool)> {
    let IpAddr::V6(ip) = at.ip() else {
        return Ok((std::net::UdpSocket::bind(at)?, true));
    };
    if !ip.is_unspecified() {
        return Ok((std::net::UdpSocket::bind(at)?, false));
    }
    let on_ipv4 = || {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), at.port());
        Ok((std::net::UdpSocket::bind(v4)?, true))
    };
    let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(SocketProtocol::UDP)) else {
        return on_ipv4();
    };
    let set = socket.set_only_v6(false);
    let takes_ipv4 = takes_ipv4_too(set, socket.only_v6());
    match socket.bind(&at.into()) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => return on_ipv4(),
        Err(error) => return Err(error),
    }
    Ok((socket.into(), takes_ipv4))
}

/// How long the registry is read: for as long as the server runs, but
/// for the tests' hook.
fn read_registry_for(settings: &Settings) -> Option<Duration> {
    #[cfg(feature = "test-hooks")]
    return settings.read_registry_for;
    #[cfg(not(feature = "test-hooks"))]
    {
        let _ = settings;
        None
    }
}

/// Whether an IPv6 socket takes IPv4 too, after `set` tried to let it:
/// what the setting reads back where it can be read, `set`'s word where it
/// cannot.
fn takes_ipv4_too(set: io::Result<()>, read_back: io::Result<bool>) -> bool {
    read_back.map_or(set.is_ok(), |only_v6| !only_v6)
}

/// Gives `note` to the sink; a sink that panics loses it.
fn tell(sink: &Sink, note: Note) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(note)));
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Accepting {
    endpoint: quinn::Endpoint,
    end: ServerEnd,
    gate: Arc<Gate>,
    layout: Arc<Layout>,
    settings: Settings,
    sink: Sink,
    running: Arc<AtomicUsize>,
    threads: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
    pairings: Arc<Pairings>,
}

/// A session's thread counted as running, until it is dropped.
struct Running(Arc<AtomicUsize>);

impl Running {
    fn start(running: &Arc<AtomicUsize>) -> Running {
        running.fetch_add(1, Ordering::AcqRel);
        Running(running.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn accept(accepting: Accepting) {
    let accepting = Arc::new(accepting);
    let mut admissions = tokio::task::JoinSet::new();
    while let Some(incoming) = accepting.endpoint.accept().await {
        while admissions.try_join_next().is_some() {}
        // "Run `admit` for each incoming connection on a task of its own."
        admissions.spawn(admit(accepting.clone(), incoming));
    }
    // The endpoint is closed: the admissions in progress fail at once.
    while admissions.join_next().await.is_some() {}
}

async fn admit(accepting: Arc<Accepting>, incoming: quinn::Incoming) {
    let Ok(admitted) = accepting.end.admit(incoming).await else {
        // Refused in the handshake, busy or timed out: nothing to log
        // per attempt.
        return;
    };
    let connection = admitted.connection.clone();
    let refuse = |why: &[u8]| connection.close(quinn::VarInt::from_u32(close::REFUSED), why);
    if admitted.protocol == Protocol::Pairing {
        return pairing::drive(accepting.pairings.clone(), admitted).await;
    }
    let (device, ticket) = match accepting.gate.take(&admitted.key, &connection) {
        Taken::In { device, ticket } => (device, ticket),
        Taken::Refused => {
            return refuse(b"this device is not paired with the server, or was revoked");
        }
        Taken::Busy => {
            // Closed before its grant: it never had a stream or the wide
            // window.
            connection.close(
                quinn::VarInt::from_u32(close::BUSY),
                b"the server has as many connections as it takes",
            );
            return;
        }
        Taken::Fault => {
            // Closed before its grant, as a fault: its file cannot be read
            // now, which says nothing about the device.
            connection.close(
                quinn::VarInt::from_u32(close::SERVER_FAULT),
                b"the server cannot read the entry of this phone in its registry now; try again later",
            );
            return;
        }
        Taken::Stale => {
            // Closed before its grant, as a fault: the device is paired as
            // far as the server last knew.
            connection.close(
                quinn::VarInt::from_u32(close::SERVER_FAULT),
                b"the server cannot read its registry now; try again later",
            );
            return;
        }
    };
    // A device that reconnects took its older connection's place in the
    // gate; the older is closed only now that the newer has it.
    ticket.close_older();
    // Taken: only now may the device open its streams.
    admitted.grant();
    let started = connection::start(
        connection,
        device,
        accepting.layout.clone(),
        accepting.settings,
        accepting.sink.clone(),
        ticket,
        Running::start(&accepting.running),
    );
    if let Ok(thread) = started {
        let mut threads = lock(&accepting.threads);
        threads.retain(|thread| !thread.is_finished());
        threads.push(thread);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_ipv6_address_is_one_socket_that_takes_ipv4_too() {
        let (socket, takes_ipv4) = listening_socket("[::]:0".parse().unwrap()).unwrap();
        let at = socket.local_addr().unwrap();
        assert!(at.is_ipv6() && at.ip().is_unspecified(), "{at}");
        assert!(takes_ipv4);
        assert!(!socket2::SockRef::from(&socket).only_v6().unwrap());
        // An IPv4 packet reaches it.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(
                b"hello",
                SocketAddr::new("127.0.0.1".parse().unwrap(), at.port()),
            )
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = [0u8; 8];
        let (n, _) = socket.recv_from(&mut got).unwrap();
        assert_eq!(&got[..n], b"hello");
    }

    #[test]
    fn whether_ipv4_is_taken_too_is_what_the_socket_reads_back() {
        fn failed<T>() -> io::Result<T> {
            Err(io::Error::other("refused"))
        }
        // Set, and read back as IPv6 only: it does not.
        assert!(!takes_ipv4_too(Ok(()), Ok(true)));
        // Not set, and read back as not IPv6 only (the system's default):
        // it does.
        assert!(takes_ipv4_too(failed(), Ok(false)));
        // Not to be read back: as the setting went.
        assert!(takes_ipv4_too(Ok(()), failed()));
        assert!(!takes_ipv4_too(failed(), failed()));
    }

    #[test]
    fn an_ipv4_address_takes_ipv4_and_one_ipv6_address_does_not() {
        let (_, takes_ipv4) = listening_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(takes_ipv4);
        let (_, takes_ipv4) = listening_socket("[::1]:0".parse().unwrap()).unwrap();
        assert!(!takes_ipv4);
    }
}
