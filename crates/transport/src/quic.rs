//! The QUIC configuration of both ends, and the handshake seen from each.
//!
//! **Which key may connect under which protocol.** rustls hands the
//! device's key to the server's verifier without the protocol the device
//! asked for. So the verifier takes a key the judge accepts under either
//! protocol and refuses every other key in the handshake; right after the
//! handshake, [`ServerEnd::admit`] asks the judge again with the key and
//! the protocol agreed, and closes the connection when they do not fit.
//! Until then the device may open no stream at all: the server's transport
//! gives it no stream credit before admission, and the credit of its
//! protocol only when the server takes the connection
//! ([`Admitted::grant`]). An unknown key costs the server a handshake; a key
//! that fits only the other protocol costs a handshake and a close, and
//! neither can make it hold a byte of a stream. The connection's receive
//! window is 4 KiB until a sync session is admitted, and stays so under
//! pairing, so that a peer with any key makes the server hold at most
//! 4 KiB of unread stream data (quinn's own reassembly and receive
//! batches come on top). Stream counts are counts at once: quinn gives a
//! stream's credit back when it is freed, so the one bidirectional stream
//! of either protocol is one at a time, not one in all.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{ConnectionError, VarInt};
use rustls::pki_types::CertificateDer;
use spiegelbild_wire::{Limits, close};

use crate::keys::{KeyPair, PublicKey};
use crate::tls::{self, Judge, Protocol, Verdict};

/// The name the device gives the server in the handshake. Nothing checks
/// it, and it is not sent: the server is known by its key.
const SERVER_NAME: &str = "spiegelbild";

/// The code the server closes a connection with whose key and protocol do
/// not fit, and the code of a server that has no place for one more.
const REFUSED: VarInt = VarInt::from_u32(close::REFUSED);
const BUSY: VarInt = VarInt::from_u32(close::BUSY);
const SERVER_FAULT: VarInt = VarInt::from_u32(close::SERVER_FAULT);
const REPLACED: VarInt = VarInt::from_u32(close::REPLACED);
const DONE: VarInt = VarInt::from_u32(close::DONE);

/// The receive window of one stream.
const STREAM_WINDOW: u64 = 1 << 20;

/// The most uploads side by side a server takes: quinn sets up the state
/// of every stream it allows at once, so twice this, 1024 streams, is what
/// a connection may cost in stream state.
const MOST_UPLOADS: usize = 512;

/// The most handshakes in progress at once, and how long one may take.
const MOST_HANDSHAKES: usize = 64;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

/// The most handshakes in progress from one IPv4 address or IPv6 /48, so
/// that one peer cannot take every place.
const MOST_PER_PREFIX: usize = 4;

/// The shortest deadline tests may set.
#[cfg(feature = "test-hooks")]
const LEAST_DEADLINE: Duration = Duration::from_millis(200);

/// The connection's receive window before admission and under pairing.
pub const SMALL_WINDOW: u64 = 4 * 1024;

/// The most connection attempts the server holds before `admit` takes
/// them up, and the bytes it buffers for each.
const MOST_INCOMING: usize = 256;
const INCOMING_BUFFER: u64 = 16 * 1024;

/// The bytes either end holds written and not yet acknowledged, over all
/// its streams (quinn's own default is 10 MB, much for a phone). One
/// stream window: the device's machine keeps at most one read (64 KiB by
/// default) per upload and its control bytes (at most an Offer, about
/// 1 MiB) unwritten, and a write waits for the window rather than failing,
/// so this bounds what is held without starving a stream. At 1 MiB a path
/// with 100 ms round trip still carries about 10 MB/s.
const SEND_WINDOW: u64 = STREAM_WINDOW;

/// A connection ends after this long without a packet from the peer.
const IDLE: Duration = Duration::from_secs(30);

/// The server's end: shows the server's key, and admits a device whose key
/// the judge accepts under the protocol it asked for.
#[derive(Clone)]
pub struct ServerEnd {
    config: quinn::ServerConfig,
    judge: Arc<dyn Judge>,
    limits: Limits,
    /// Handshakes in progress, shared by every clone of this end.
    in_progress: Arc<Mutex<InProgress>>,
    most_handshakes: usize,
    deadline: Duration,
}

impl ServerEnd {
    /// The server's end with `keys`, asking `judge` about each device's
    /// key, and with the transport `limits` ask for.
    pub fn new(
        keys: &KeyPair,
        judge: Arc<dyn Judge>,
        limits: &Limits,
    ) -> Result<ServerEnd, ConfigFailed> {
        if limits.uploads > MOST_UPLOADS {
            return Err(ConfigFailed(format!(
                "at most {MOST_UPLOADS} uploads side by side are allowed \
                 (twice as many upload streams), not {}",
                limits.uploads
            )));
        }
        if !limits.workable() {
            return Err(ConfigFailed(format!(
                "the limits {limits:?} cannot work together: none may be zero, \
                 and `unsettled` must hold an Offer and the uploads"
            )));
        }
        let tls = tls::server_config(keys, judge.clone())?;
        let quic = QuicServerConfig::try_from(tls).map_err(|e| ConfigFailed(e.to_string()))?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
        config.transport_config(Arc::new(server_settings().transport()));
        let incoming = incoming_settings();
        config
            .max_incoming(incoming.most)
            .incoming_buffer_size(incoming.buffer)
            .incoming_buffer_size_total(incoming.buffer_total);
        Ok(ServerEnd {
            config,
            judge,
            limits: *limits,
            in_progress: Arc::new(Mutex::new(InProgress::default())),
            most_handshakes: MOST_HANDSHAKES,
            deadline: HANDSHAKE_DEADLINE,
        })
    }

    /// This end with at most `most` handshakes in progress at once, each
    /// given up after `deadline`; for tests. The bounds only tighten: each
    /// is held between its least (1 handshake, 200 ms) and its default (64,
    /// 10 seconds).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn with_handshake_bounds(mut self, most: usize, deadline: Duration) -> ServerEnd {
        self.most_handshakes = most.clamp(1, MOST_HANDSHAKES);
        self.deadline = deadline.clamp(LEAST_DEADLINE, HANDSHAKE_DEADLINE);
        self
    }

    /// An endpoint at `at` that takes connections to this end.
    pub fn bind(&self, at: SocketAddr) -> io::Result<quinn::Endpoint> {
        quinn::Endpoint::server(self.config.clone(), at)
    }

    /// An endpoint on `socket`, bound by the caller (with options `bind`
    /// does not set, such as one socket for IPv6 and IPv4), that takes
    /// connections to this end. Called on a tokio runtime.
    pub fn bind_socket(&self, socket: std::net::UdpSocket) -> io::Result<quinn::Endpoint> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime is running"))?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(self.config.clone()),
            socket,
            runtime,
        )
    }

    /// Carries the handshake of `incoming` through and admits the
    /// connection if the judge accepts the key proven under the protocol
    /// agreed. Only then may the device open the streams of its protocol.
    ///
    /// **The accept loop.** The caller takes each `quinn::Incoming` from
    /// the endpoint's `accept()` and runs `admit` for it on a task of its
    /// own, at once, then goes on to the next `accept()`:
    /// - `admit` itself answers every attempt from an address not yet
    ///   proven with a Retry and returns [`NotAdmitted::Retried`]. That is
    ///   no fault and nothing to log: the device follows the Retry by
    ///   itself, and its next attempt comes as a new `Incoming` from
    ///   `accept()`.
    /// - At most 4 handshakes are in progress from one IPv4 address or one
    ///   IPv6 /48, and at most 64 in all. One more is refused
    ///   ([`NotAdmitted::Busy`]), and the device sees
    ///   [`ConnectFailed::Busy`].
    /// - A handshake that stalls holds its task until the deadline
    ///   (10 seconds; a peer that keeps acknowledging would otherwise hold
    ///   it for ever, since every packet renews the idle timer), so it must
    ///   not hold up the next one: hence a task of its own.
    /// - The endpoint holds at most 256 attempts not yet taken up, and
    ///   refuses more on its own.
    pub async fn admit(&self, incoming: quinn::Incoming) -> Result<Admitted, NotAdmitted> {
        // An attempt from an address not yet proven is answered with a
        // Retry and takes no place: a peer that cannot receive at the
        // address it names holds nothing. A device follows the Retry by
        // itself, and its next attempt is proven. (quinn issues no tokens
        // that would prove an address ahead here: without its `bloom`
        // feature it sends none, so every first attempt is retried.)
        if !incoming.remote_address_validated() {
            if let Err(cannot) = incoming.retry() {
                cannot.into_incoming().ignore();
            }
            return Err(NotAdmitted::Retried);
        }
        let prefix = Prefix::of(incoming.remote_address().ip());
        let Some(_place) = Place::take(&self.in_progress, prefix, self.most_handshakes) else {
            incoming.refuse();
            return Err(NotAdmitted::Busy);
        };
        // Dropping the handshake at the deadline drops the attempt.
        let connection = match tokio::time::timeout(self.deadline, incoming).await {
            Err(_) => return Err(NotAdmitted::TimedOut),
            Ok(handshake) => handshake.map_err(|_| NotAdmitted::Handshake)?,
        };
        let fitting = peer_key(&connection)
            .zip(agreed_protocol(&connection))
            .filter(|(key, protocol)| self.judge.judge(key).under(*protocol) == Verdict::Accept);
        let Some((key, protocol)) = fitting else {
            connection.close(REFUSED, b"");
            return Err(NotAdmitted::Refused);
        };
        Ok(Admitted {
            connection,
            key,
            protocol,
            limits: self.limits,
        })
    }
}

/// The handshakes in progress: in all, and per address prefix.
#[derive(Default)]
struct InProgress {
    total: usize,
    per_prefix: HashMap<Prefix, usize>,
}

/// An IPv4 address, or the /48 an IPv6 address is in: what one peer can
/// be taken to hold. Not the /64: a routed /48 is had for free and holds
/// 65536 /64s, while a household's devices share one /56 or /48 anyway.
/// An IPv4-mapped IPv6 address counts as its IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4([u8; 4]),
    V6([u8; 6]),
}

impl Prefix {
    /// The prefix `ip` is counted under.
    pub fn of(ip: IpAddr) -> Prefix {
        match ip {
            IpAddr::V4(v4) => Prefix::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Prefix::V4(v4.octets()),
                None => {
                    let mut net = [0u8; 6];
                    net.copy_from_slice(&v6.octets()[..6]);
                    Prefix::V6(net)
                }
            },
        }
    }
}

/// One of the places for handshakes in progress, given back however
/// `admit` ends.
struct Place<'a> {
    in_progress: &'a Mutex<InProgress>,
    prefix: Prefix,
}

impl<'a> Place<'a> {
    /// A place, if fewer than `most` handshakes are in progress in all and
    /// fewer than `MOST_PER_PREFIX` from `prefix`.
    fn take(in_progress: &'a Mutex<InProgress>, prefix: Prefix, most: usize) -> Option<Place<'a>> {
        let mut now = in_progress
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let from_prefix = now.per_prefix.get(&prefix).copied().unwrap_or(0);
        if now.total >= most || from_prefix >= MOST_PER_PREFIX {
            return None;
        }
        now.total += 1;
        now.per_prefix.insert(prefix, from_prefix + 1);
        Some(Place {
            in_progress,
            prefix,
        })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut now = self
            .in_progress
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        now.total = now.total.saturating_sub(1);
        if let Some(count) = now.per_prefix.get_mut(&self.prefix) {
            *count -= 1;
            if *count == 0 {
                now.per_prefix.remove(&self.prefix);
            }
        }
    }
}

/// The key the peer proved in the handshake.
fn peer_key(connection: &quinn::Connection) -> Option<PublicKey> {
    let shown = connection
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    tls::key_of_spki(shown.first()?.as_ref())
}

/// The protocol agreed in the handshake.
fn agreed_protocol(connection: &quinn::Connection) -> Option<Protocol> {
    let data = connection
        .handshake_data()?
        .downcast::<HandshakeData>()
        .ok()?;
    Protocol::from_alpn(data.protocol.as_deref()?)
}

/// A connection the server admitted: the key the device proved and the
/// protocol agreed. It still has the window of before admission and no
/// stream credit: the device can open nothing until [`grant`] is called,
/// so a connection the server does not take (no place for it) costs no
/// more than before. Closed without its grant, the device's connect ends
/// with the reason of the close code ([`ConnectFailed`]).
///
/// [`grant`]: Admitted::grant
pub struct Admitted {
    pub connection: quinn::Connection,
    pub key: PublicKey,
    pub protocol: Protocol,
    limits: Limits,
}

impl Admitted {
    /// Gives the device the streams and the window of its protocol: the
    /// server takes the connection.
    pub fn grant(&self) {
        let granted = grant(self.protocol, &self.limits);
        let connection = &self.connection;
        connection.set_receive_window(var_int(granted.connection_window));
        connection.set_max_concurrent_uni_streams(var_int(granted.uni_streams));
        connection.set_max_concurrent_bi_streams(var_int(granted.bidi_streams));
    }
}

/// Why a connection was not admitted.
#[derive(Debug)]
pub enum NotAdmitted {
    /// The handshake failed: an unknown key, a protocol the server does
    /// not speak, a peer that went away.
    Handshake,
    /// The key does not fit the protocol agreed; the connection is closed.
    Refused,
    /// As many handshakes as allowed are in progress; the attempt is
    /// refused.
    Busy,
    /// The handshake did not finish by the deadline; the attempt is
    /// dropped.
    TimedOut,
    /// The attempt came from an address not yet proven; it was answered
    /// with a Retry, which a device follows by itself as a new attempt.
    /// Nothing to report.
    Retried,
}

impl fmt::Display for NotAdmitted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotAdmitted::Handshake => write!(f, "the handshake failed"),
            NotAdmitted::Refused => write!(f, "the key does not fit the protocol asked for"),
            NotAdmitted::Busy => write!(f, "too many handshakes are in progress"),
            NotAdmitted::TimedOut => write!(f, "the handshake did not finish in time"),
            NotAdmitted::Retried => write!(f, "the attempt was answered with a retry"),
        }
    }
}

impl std::error::Error for NotAdmitted {}

/// The device's end: shows the device's key, asks for one protocol, and
/// takes exactly one server key.
pub struct DeviceEnd {
    config: quinn::ClientConfig,
}

impl DeviceEnd {
    pub fn new(
        keys: &KeyPair,
        server: PublicKey,
        protocol: Protocol,
    ) -> Result<DeviceEnd, ConfigFailed> {
        let tls = tls::device_config(keys, server, protocol)?;
        let quic = QuicClientConfig::try_from(tls).map_err(|e| ConfigFailed(e.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(quic));
        config.transport_config(Arc::new(device_settings().transport()));
        Ok(DeviceEnd { config })
    }

    /// Connects to the server at `server` from `endpoint` and opens the
    /// one bidirectional stream of either protocol. It returns once the
    /// server has admitted the device: before that the server gives no
    /// credit for a stream.
    pub async fn connect(
        &self,
        endpoint: &quinn::Endpoint,
        server: SocketAddr,
    ) -> Result<Connected, ConnectFailed> {
        let connection = endpoint
            .connect_with(self.config.clone(), server, SERVER_NAME)
            .map_err(|e| ConnectFailed::Lost(connect_error_in_words(&e)))?
            .await
            .map_err(ConnectFailed::from)?;
        let (send, recv) = connection.open_bi().await.map_err(ConnectFailed::from)?;
        Ok(Connected {
            connection,
            send,
            recv,
        })
    }
}

/// A connection the server admitted, seen from the device, with its one
/// bidirectional stream opened.
pub struct Connected {
    pub connection: quinn::Connection,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

/// Why a device did not get a connection.
#[derive(Debug)]
pub enum ConnectFailed {
    /// The server refused this device's key, or the key under the protocol
    /// asked for.
    Refused,
    /// The peer did not prove the server key this device knows.
    NotTheServer,
    /// The server refused the attempt because too many are in progress at
    /// once; trying again shortly may succeed.
    Busy,
    /// Admitted, and closed by a fault of the server before the session
    /// began (it cannot read its registry, say); trying again later may
    /// succeed. Nothing says the device is not paired.
    ServerFault,
    /// Admitted, and closed before the grant because a newer connection of
    /// this device took its place.
    Replaced,
    /// Admitted, and closed before the grant with nothing wrong (the
    /// server stops, say); the server's reason.
    Ended(String),
    /// The connection could not be made or was lost, for another reason,
    /// in words of our own ([`in_words`]).
    Lost(String),
}

/// How a connection ended, in our own words for a person: a part of a
/// sentence, without quinn's wording.
pub fn in_words(error: &ConnectionError) -> String {
    match error {
        ConnectionError::VersionMismatch => {
            "the server and this phone have no version of QUIC in common".into()
        }
        ConnectionError::TransportError(_) => "the server sent what this phone cannot take".into(),
        ConnectionError::ConnectionClosed(_) => {
            "the server closed the connection for a fault on the network".into()
        }
        ConnectionError::ApplicationClosed(close) => {
            format!(
                "the server closed the connection for a reason this app does not know (number {})",
                close.error_code
            )
        }
        ConnectionError::Reset => "the server restarted or dropped the connection".into(),
        ConnectionError::TimedOut => "no answer in time".into(),
        ConnectionError::LocallyClosed => "this app closed the connection".into(),
        ConnectionError::CidsExhausted => "this phone could not begin one more connection".into(),
    }
}

/// Why a connection could not even be begun, in our own words.
fn connect_error_in_words(error: &quinn::ConnectError) -> String {
    match error {
        quinn::ConnectError::InvalidRemoteAddress(at) => {
            format!("the address {at} cannot be connected to")
        }
        _ => "this phone could not begin a connection".into(),
    }
}

/// Whether `code` carries a TLS alert (RFC 9001, 4.8).
fn is_tls_alert(code: quinn::TransportErrorCode) -> bool {
    (0x100..0x200).contains(&u64::from(code))
}

impl From<ConnectionError> for ConnectFailed {
    fn from(error: ConnectionError) -> ConnectFailed {
        match error {
            // The device's own TLS check failed: the peer did not prove the
            // pinned key.
            ConnectionError::TransportError(ref e) if is_tls_alert(e.code) => {
                ConnectFailed::NotTheServer
            }
            // The server's TLS check failed, or it closed the connection
            // after the handshake because key and protocol do not fit.
            ConnectionError::ConnectionClosed(ref close) if is_tls_alert(close.error_code) => {
                ConnectFailed::Refused
            }
            // The server refused the attempt before its handshake: too many
            // are in progress.
            ConnectionError::ConnectionClosed(ref close)
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED =>
            {
                ConnectFailed::Busy
            }
            ConnectionError::ApplicationClosed(ref close) if close.error_code == REFUSED => {
                ConnectFailed::Refused
            }
            // Admitted, but the server has no place for one more
            // connection.
            ConnectionError::ApplicationClosed(ref close) if close.error_code == BUSY => {
                ConnectFailed::Busy
            }
            ConnectionError::ApplicationClosed(ref close) if close.error_code == SERVER_FAULT => {
                ConnectFailed::ServerFault
            }
            // A newer connection of this device took this one's place, or
            // the server ended it, while the grant was still to come.
            ConnectionError::ApplicationClosed(ref close) if close.error_code == REPLACED => {
                ConnectFailed::Replaced
            }
            ConnectionError::ApplicationClosed(ref close) if close.error_code == DONE => {
                ConnectFailed::Ended(String::from_utf8_lossy(&close.reason).into_owned())
            }
            other => ConnectFailed::Lost(in_words(&other)),
        }
    }
}

impl fmt::Display for ConnectFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectFailed::Refused => write!(f, "the server refused this device"),
            ConnectFailed::ServerFault => write!(
                f,
                "the server failed before the session began; try again later"
            ),
            ConnectFailed::Busy => write!(
                f,
                "the server is busy with too many connections at once; try again shortly"
            ),
            ConnectFailed::NotTheServer => write!(
                f,
                "the peer did not prove the server's key; it is not the server this device was paired with"
            ),
            ConnectFailed::Replaced => {
                write!(f, "another connection of this device took this one's place")
            }
            ConnectFailed::Ended(reason) => write!(f, "the server ended the connection: {reason}"),
            ConnectFailed::Lost(reason) => write!(f, "no connection to the server: {reason}"),
        }
    }
}

impl std::error::Error for ConnectFailed {}

/// The transport could not be configured: limits it does not take, or a
/// TLS configuration that could not be built.
#[derive(Debug)]
pub struct ConfigFailed(String);

impl From<rustls::Error> for ConfigFailed {
    fn from(error: rustls::Error) -> ConfigFailed {
        ConfigFailed(error.to_string())
    }
}

impl fmt::Display for ConfigFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the transport could not be configured: {}", self.0)
    }
}

impl std::error::Error for ConfigFailed {}

/// The values of the transport both ends set, apart from quinn's types so
/// that they can be checked.
#[derive(Debug, PartialEq, Eq)]
struct Settings {
    /// Streams the peer may open each way: on the server until the
    /// connection is admitted, on the device ever.
    uni_streams: u64,
    bidi_streams: u64,
    stream_window: u64,
    connection_window: u64,
    /// The most bytes written to the transport and not yet acknowledged by
    /// the peer, over all streams: what the sending end holds.
    send_window: u64,
    idle: Duration,
    keep_alive: Option<Duration>,
}

/// The streams the server lets an admitted device have open at once (quinn
/// renews the credit of a freed stream), and its connection window.
#[derive(Debug, PartialEq, Eq)]
struct Grant {
    uni_streams: u64,
    bidi_streams: u64,
    connection_window: u64,
}

/// How many connection attempts the server holds before it takes them up,
/// and how many bytes of each.
#[derive(Debug, PartialEq, Eq)]
struct Incoming {
    most: usize,
    buffer: u64,
    buffer_total: u64,
}

fn incoming_settings() -> Incoming {
    // A household has a few devices; 256 attempts not yet taken up are
    // far above what it makes, and a flood beyond them is refused at once
    // by quinn. A handshake's first flight is a few KiB.
    Incoming {
        most: MOST_INCOMING,
        buffer: INCOMING_BUFFER,
        buffer_total: INCOMING_BUFFER * MOST_INCOMING as u64,
    }
}

/// Twice `uploads`, bounded.
fn twice_uploads(limits: &Limits) -> u64 {
    u64::try_from(limits.uploads)
        .unwrap_or(u64::MAX)
        .saturating_mul(2)
}

fn server_settings() -> Settings {
    Settings {
        // No stream before the connection is admitted (`ServerEnd::admit`
        // grants them): what an unpaired peer can make the server do is a
        // handshake and nothing else.
        uni_streams: 0,
        bidi_streams: 0,
        stream_window: STREAM_WINDOW,
        // Before admission a peer makes the server hold at most a few KiB
        // of unread stream data (quinn's reassembly comes on top); a sync
        // session gets its window at admission.
        connection_window: SMALL_WINDOW,
        // A silent connection ends after 30 seconds; the device keeps a
        // quiet one alive.
        send_window: SEND_WINDOW,
        idle: IDLE,
        keep_alive: None,
    }
}

fn grant(protocol: Protocol, limits: &Limits) -> Grant {
    match protocol {
        // "Never allow more than twice `Limits::uploads` streams at once"
        // (`ServerSession`); and the control stream, which the device
        // opens: one at a time, as quinn renews the credit of a freed
        // stream.
        Protocol::Sync => Grant {
            uni_streams: twice_uploads(limits),
            bidi_streams: 1,
            // "The connection's receive window must leave room for twice
            // `uploads` streams whose bytes are not yet read and, besides
            // them, for the control stream's window" (`ServerSession`).
            connection_window: twice_uploads(limits)
                .saturating_add(1)
                .saturating_mul(STREAM_WINDOW)
                .min(VarInt::MAX.into_inner()),
        },
        // The pairing exchange is one bidirectional stream opened by the
        // device, and all such a connection may do. The grant is one at a
        // time, not one in all (quinn renews the credit of a freed stream):
        // the pairing driver closes the connection after its one exchange.
        Protocol::Pairing => Grant {
            uni_streams: 0,
            bidi_streams: 1,
            // The request is about 20 bytes, and the answer goes the other
            // way: a peer with any key makes the server hold at most this
            // much unread stream data.
            connection_window: SMALL_WINDOW,
        },
    }
}

fn device_settings() -> Settings {
    Settings {
        // The server opens no stream: the device opens the control stream
        // and the uploads.
        uni_streams: 0,
        bidi_streams: 0,
        // The device receives the server's control stream alone; it hands
        // in every byte of it ("the machine takes all of it",
        // `DeviceSession`), so one stream's window is room enough.
        stream_window: STREAM_WINDOW,
        connection_window: STREAM_WINDOW,
        send_window: SEND_WINDOW,
        idle: IDLE,
        // Keep-alives at a third of the idle time, so that a quiet but
        // working connection is not ended by the server's idle timer.
        keep_alive: Some(IDLE / 3),
    }
}

fn var_int(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

impl Settings {
    fn transport(&self) -> quinn::TransportConfig {
        let idle_ms = u64::try_from(self.idle.as_millis()).unwrap_or(u64::MAX);
        let mut config = quinn::TransportConfig::default();
        config
            .max_concurrent_uni_streams(var_int(self.uni_streams))
            .max_concurrent_bidi_streams(var_int(self.bidi_streams))
            .stream_receive_window(var_int(self.stream_window))
            .receive_window(var_int(self.connection_window))
            .send_window(self.send_window)
            .max_idle_timeout(Some(quinn::IdleTimeout::from(var_int(idle_ms))))
            .keep_alive_interval(self.keep_alive)
            // Datagrams are not used by either protocol.
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    fn key(text: &str) -> Prefix {
        Prefix::of(text.parse().expect("an address"))
    }

    #[test]
    fn two_mapped_ipv4_addresses_are_counted_apart() {
        assert!(key("::ffff:192.0.2.1") != key("::ffff:198.51.100.7"));
    }

    #[test]
    fn the_mapped_and_the_plain_form_of_one_ipv4_address_are_counted_together() {
        assert!(key("::ffff:192.0.2.1") == key("192.0.2.1"));
    }

    #[test]
    fn ipv6_addresses_in_one_48_are_counted_together() {
        // One /48, different /64s and hosts.
        assert!(key("2001:db8:1:0::1") == key("2001:db8:1:ffff::2"));
        assert!(key("2001:db8:1:0::1") == key("2001:db8:1:0::2"));
    }

    #[test]
    fn ipv6_addresses_in_different_48s_are_counted_apart() {
        assert!(key("2001:db8:1::1") != key("2001:db8:2::1"));
        assert!(key("2001:db8:1::1") != key("2001:db9:1::1"));
    }

    #[test]
    fn the_server_lets_no_stream_be_opened_before_admission() {
        let settings = server_settings();
        assert_eq!((settings.uni_streams, settings.bidi_streams), (0, 0));
    }

    #[test]
    fn a_sync_session_gets_twice_uploads_upload_streams_and_one_control_stream() {
        let limits = Limits {
            uploads: 3,
            ..Limits::default()
        };
        let granted = grant(Protocol::Sync, &limits);
        assert_eq!(
            granted,
            Grant {
                uni_streams: 6,
                bidi_streams: 1,
                connection_window: (2 * 3 + 1) * MIB,
            }
        );
    }

    #[test]
    fn a_pairing_gets_its_one_stream_and_no_upload_stream() {
        let granted = grant(Protocol::Pairing, &Limits::default());
        assert_eq!(
            granted,
            Grant {
                uni_streams: 0,
                bidi_streams: 1,
                connection_window: 4 * 1024,
            }
        );
    }

    #[test]
    fn before_admission_a_connection_may_send_the_server_a_few_kib() {
        let settings = server_settings();
        assert_eq!(settings.stream_window, MIB);
        assert_eq!(settings.connection_window, 4 * 1024);
    }

    #[test]
    fn the_server_holds_at_most_256_attempts_of_16_kib_each_before_taking_them_up() {
        assert_eq!(
            incoming_settings(),
            Incoming {
                most: 256,
                buffer: 16 * 1024,
                buffer_total: 256 * 16 * 1024,
            }
        );
    }

    #[test]
    fn a_silent_connection_ends_after_30_seconds_and_the_device_keeps_it_alive() {
        let server = server_settings();
        let device = device_settings();
        assert_eq!(server.idle, Duration::from_secs(30));
        assert_eq!(device.idle, Duration::from_secs(30));
        assert_eq!(server.keep_alive, None);
        assert_eq!(device.keep_alive, Some(Duration::from_secs(10)));
    }

    #[test]
    fn each_end_holds_at_most_one_stream_window_of_bytes_unacknowledged() {
        assert_eq!(device_settings().send_window, MIB);
        assert_eq!(server_settings().send_window, MIB);
    }

    #[test]
    fn the_device_lets_the_server_open_no_stream() {
        let device = device_settings();
        assert_eq!((device.uni_streams, device.bidi_streams), (0, 0));
        assert_eq!(device.stream_window, MIB);
        assert_eq!(device.connection_window, MIB);
    }
}
