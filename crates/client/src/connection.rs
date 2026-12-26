//! A sync connection: the device's machine driven over QUIC.
//!
//! One task drives the [`DeviceSession`]; it does no input or output
//! itself and waits for nothing but the next thing that happened. Around
//! it, on the runtime: a task reads the server's control stream (one chunk
//! at a time, the next once the machine took the last), one writes the
//! device's, one waits for the connection's end, and one carries each
//! upload stream (opens it, writes its header and bytes, finishes or
//! resets it, and resets it when the server stops it). Content is read
//! from the [`Source`] on the runtime's blocking threads, one read per
//! upload at a time, of at most [`Settings::read`] bytes.
//!
//! The machine's back-pressure is kept: it is told the control bytes are
//! written once the writer has put every taking into the transport, and an
//! upload's bytes once its task has; it asks for the next read only then.

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use spiegelbild_transport::quinn::{self, ConnectionError, ReadError, VarInt, WriteError};
use spiegelbild_transport::{ConnectFailed, DeviceEnd, Protocol, PublicKey, in_words};
use spiegelbild_wire::{
    Action, DeviceSession, Ending, Handle, Limits, Picture, ProtocolError, close,
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::identity::Identity;
use crate::pairing::{
    Held, KeyLost, Settled, State, StorageFault, StoredFile, WayOn, connect_to, settle,
};

/// Where the contents of the pictures are read. Called on a thread that may
/// block, for one picture at a time per upload. A read that fails or
/// panics gives its picture up: it ends as offered again later. A read
/// that never returns holds its upload, and the runtime's shutdown.
pub trait Source: Send + Sync + 'static {
    /// Reads up to `buf.len()` bytes of the content of picture `handle`
    /// from byte `from` into `buf`; how many. Fewer may be given; none
    /// means the content ends there (the picture is given up, as on an
    /// error).
    fn read(&self, handle: Handle, from: u64, buf: &mut [u8]) -> io::Result<usize>;
}

/// How the device's end runs.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// The device's own limits; the session keeps to the smaller of each
    /// of them and the server's.
    pub limits: Limits,
    /// The most pictures handed in and not yet offered.
    pub waiting: usize,
    /// The most bytes of one read from the [`Source`].
    pub read: usize,
    /// How long `connect` waits for the server's answer before it gives
    /// [`Closed::Unreachable`].
    pub connect_within: std::time::Duration,
    /// How long [`pair`](crate::pair) and [`forget`](crate::forget) wait
    /// while another pairing, settlement or `forget` holds the device's
    /// directory before they give
    /// [`PairingFailed::PairingUnderWay`](crate::PairingFailed::PairingUnderWay):
    /// longer than the most a holder takes, (3 × 8 + 1) ×
    /// [`connect_within`](Settings::connect_within) + 1 second, 751 seconds
    /// with the defaults (see [`pair`](crate::pair)), 15 minutes. Whoever
    /// makes `connect_within` longer makes this longer with it.
    pub wait_for_directory: std::time::Duration,
}

impl Default for Settings {
    fn default() -> Self {
        let limits = Limits::default();
        Settings {
            limits,
            waiting: limits.offer.min(limits.unsettled),
            read: 64 * 1024,
            connect_within: std::time::Duration::from_secs(30),
            wait_for_directory: std::time::Duration::from_secs(15 * 60),
        }
    }
}

impl Settings {
    /// Settings with which the session cannot work are refused before
    /// anything is sent.
    fn check(&self) -> Result<(), NotConnected> {
        if self.waiting == 0 {
            return Err(NotConnected::Unworkable(
                "at least one picture must be able to wait".into(),
            ));
        }
        if self.read == 0 {
            return Err(NotConnected::Unworkable(
                "a read must take at least one byte".into(),
            ));
        }
        if !self.limits.workable() {
            return Err(NotConnected::Unworkable(
                "the limits of the settings cannot work together".into(),
            ));
        }
        Ok(())
    }
}

/// What the connection tells its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A picture handed in ended on this connection.
    Ended(Handle, Ending),
    /// The connection ended; the last event. Every picture handed in has
    /// ended before it.
    Closed(Closed),
}

/// Why the connection ended, for the caller to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    /// The caller closed it.
    Done,
    /// The peer did not prove the server's key: it is not the server this
    /// device was paired with.
    NotTheServer,
    /// The server refused this device: it is not paired, it was revoked,
    /// or another phone was paired in its place (`enrol --again`).
    Refused,
    /// The server is busy; try again shortly.
    Busy,
    /// The server cannot be reached: no answer within
    /// [`Settings::connect_within`], no answer before the transport's idle
    /// time (30 s) ran out, no socket, or the handshake broke off for
    /// another reason than a refusal or a wrong key.
    Unreachable(String),
    /// The connection was lost.
    Lost(String),
    /// The server ended the connection, with nothing wrong (it stops, say);
    /// its reason.
    Ended(String),
    /// Another connection of this device took this one's place: the server
    /// keeps one connection per device. Two workers of one phone that see
    /// this are replacing each other.
    Replaced,
    /// The server failed: it could not go on with this connection, or not
    /// now (it cannot read its registry, say). Nothing says this device is
    /// not paired; try again later.
    ServerFault(String),
    /// The server broke the protocol, as this device found.
    ServerError(ProtocolError),
    /// The server found this device breaking the protocol; its words.
    DeviceError(String),
    /// The settings or the transport's configuration cannot work; nothing
    /// was sent.
    Unworkable(String),
    /// The device's key, its pairing record or their directory cannot be
    /// read; nothing was sent.
    Storage(StorageFault),
    /// The device has no pairing record: it is not paired with a server.
    NotPaired,
    /// The device's pairing record is no pairing record.
    BadRecord,
    /// A pairing, a settlement or a `forget` is under way in the device's
    /// directory; nothing was sent. Try again later.
    PairingUnderWay,
    /// The device's key is damaged beside a full pairing record: the
    /// pairing cannot be used, and was removed.
    PairingBroken,
    /// A pending pairing was settled, and the server had not paired this
    /// device: the key and the record were removed, and the phone is not
    /// paired.
    EarlierPairingRefused,
}

impl fmt::Display for Closed {
    /// Whole sentences in plain words for the person, each saying what to
    /// do.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const AGAIN: &str = "try again later";
        match self {
            Closed::Done => f.write_str(
                "The app closed the connection to the server. Nothing needs to be done.",
            ),
            Closed::NotTheServer => f.write_str(
                "Somebody else answered at the server's addresses. Check that this phone is in \
                 the right network and try again; if the server was set up anew, remove the \
                 pairing in the app and pair again with a pairing code from it.",
            ),
            Closed::Refused => f.write_str(
                "The server does not accept this phone any more: it was revoked, never \
                 paired, or another phone took its place under its name. Remove the pairing \
                 in the app and pair again with a new pairing code made on the server.",
            ),
            Closed::Busy => f.write_str("The server is busy. Try again in a moment."),
            Closed::Unreachable(why) => write!(
                f,
                "The server cannot be reached: {why}. Check that the server is running and \
                 that this phone is in a network it can be reached from, then try again."
            ),
            Closed::Lost(why) => write!(
                f,
                "The connection to the server was lost: {why}. Try again when this phone \
                 has a network."
            ),
            Closed::Ended(why) if why.is_empty() => {
                f.write_str("The server ended the connection. Try again later.")
            }
            Closed::Ended(why) => write!(
                f,
                "The server ended the connection: {why}. Try again later."
            ),
            Closed::Replaced => f.write_str(
                "Another connection of this phone took this one's place: the server keeps \
                 one per phone. Nothing needs to be done; if this keeps happening, two parts \
                 of the app are connecting at once.",
            ),
            Closed::ServerFault(why) => {
                // A reason that gives the advice itself does not get it twice.
                let why = why
                    .strip_suffix(AGAIN)
                    .map_or(why.as_str(), |rest| rest.trim_end_matches([';', ',', ' ']));
                write!(f, "The server failed: {why}. Try again later.")
            }
            Closed::ServerError(error) => write!(
                f,
                "The server sent what this app does not understand: {error}. Update the app \
                 and the server."
            ),
            Closed::DeviceError(why) => write!(
                f,
                "The server did not understand this app: {why}. Update the app and the \
                 server."
            ),
            Closed::Unworkable(why) => write!(
                f,
                "The connection cannot work on this phone: {why}. Nothing was sent; check the \
                 app's settings, then try again."
            ),
            Closed::Storage(fault) => fault.fmt(f),
            Closed::PairingUnderWay => f.write_str(
                "The pairing of this phone is being changed or checked, so nothing was sent. \
                 Try again in a moment.",
            ),
            Closed::BadRecord => f.write_str(
                "The pairing kept on this phone cannot be read. Pair again with a pairing code: \
                 the app then replaces it.",
            ),
            Closed::PairingBroken => f.write_str(
                "The pairing of this phone is broken: the key it kept is damaged, so the \
                 pairing was removed. Pair it again with a pairing code: ask whoever runs the \
                 server for a new one.",
            ),
            Closed::EarlierPairingRefused => f.write_str(
                "This phone is not paired: the earlier pairing did not go through. Pair it \
                 with a pairing code.",
            ),
            Closed::NotPaired => f.write_str(
                "This phone is not paired with a server. Pair it first, with a pairing code \
                 from the server.",
            ),
        }
    }
}

impl Closed {
    /// The step that helps, as its sentence tells it.
    pub fn way_on(&self) -> WayOn {
        match self {
            Closed::Done | Closed::Replaced => WayOn::Nothing,
            // A wrong network, or a server set up anew: both are true.
            Closed::NotTheServer => WayOn::TryAgainOrRemovePairing,
            Closed::Busy
            | Closed::Unreachable(_)
            | Closed::Lost(_)
            | Closed::Ended(_)
            | Closed::ServerFault(_)
            | Closed::Unworkable(_)
            | Closed::PairingUnderWay => WayOn::TryAgain,
            Closed::ServerError(_) | Closed::DeviceError(_) => WayOn::UpdateApp,
            Closed::Storage(fault) => fault.way_on(),
            // Revoked, never paired or replaced: the pairing goes, and a
            // new code comes from the server.
            Closed::Refused => WayOn::RemovePairingThenAskOperator,
            // A broken pairing is removed already, and its offer used up.
            Closed::PairingBroken => WayOn::AskOperator,
            Closed::NotPaired | Closed::BadRecord | Closed::EarlierPairingRefused => {
                WayOn::PairingCode
            }
        }
    }
}

/// An open sync connection. Pictures are handed in with
/// [`offer`](Connection::offer); [`next`](Connection::next) gives each
/// picture's ending and, last, why the connection closed. It parts into
/// its two halves with [`split`](Connection::split), for two tasks or
/// threads side by side.
///
/// Every picture handed in ends exactly once before [`Event::Closed`],
/// however the connection ends; an [`offer`](Connection::offer) after the
/// end gives the picture back. The endings wait for
/// [`next`](Connection::next) without a bound of their own: one per picture
/// handed in, which the caller bounds.
pub struct Connection {
    offering: Offering,
    events: Events,
}

/// The half of a connection that hands in pictures. Dropping it hands in
/// no more; the connection goes on.
#[derive(Clone)]
pub struct Offering {
    pictures: mpsc::Sender<Picture>,
    connection: quinn::Connection,
}

/// The half of a connection that gives its events. Dropping it closes the
/// connection: nobody hears its endings any more.
pub struct Events {
    events: UnboundedReceiver<Event>,
    connection: quinn::Connection,
}

impl Drop for Events {
    fn drop(&mut self) {
        close_done(&self.connection);
    }
}

fn close_done(connection: &quinn::Connection) {
    connection.close(VarInt::from_u32(close::DONE), b"the device is done");
}

impl Offering {
    /// Hands in a picture to offer; waits while the session has no room.
    /// Given back when the connection has ended. [`Event::Closed`] is
    /// delivered only once every `offer` in progress has been polled to its
    /// end or dropped: an offer that waits and is never polled again holds
    /// it back.
    pub async fn offer(&self, picture: Picture) -> Result<(), Picture> {
        self.pictures.send(picture).await.map_err(|e| e.0)
    }

    /// Ends the connection: see [`Connection::close`].
    pub fn close(&self) {
        close_done(&self.connection);
    }
}

impl Events {
    /// The next event; `None` after [`Event::Closed`].
    pub async fn next(&mut self) -> Option<Event> {
        self.events.recv().await
    }

    /// Ends the connection: see [`Connection::close`].
    pub fn close(&self) {
        close_done(&self.connection);
    }
}

/// The most bytes of the server's control stream read at once.
const CHUNK: usize = 64 * 1024;

/// Connects to the server at `at` that proves `server`, as `identity`, and
/// starts the sync session; the pictures' contents are read from `source`.
/// Called on a tokio runtime, whose tasks carry the connection.
pub async fn connect(
    identity: &Identity,
    server: PublicKey,
    at: SocketAddr,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Result<Connection, Closed> {
    connect_at(identity, server, at, source, settings)
        .await
        .map_err(Closed::from)
}

/// Why one attempt to connect at one address had no connection: exactly
/// the ends an attempt can have, all before the session begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotConnected {
    /// The server does not know or no longer accepts the device's key.
    Refused,
    /// Something answered and did not prove the server's key.
    NotTheServer,
    /// The server is busy.
    Busy,
    /// No answer, or the connection broke off before the session; why.
    Unreachable(String),
    /// The server ended the connection before the session; its reason.
    Ended(String),
    /// Another connection of this device took this one's place.
    Replaced,
    /// The server failed before the session; its words.
    ServerFault(String),
    /// The settings or the transport cannot work; nothing was sent.
    Unworkable(String),
}

impl From<NotConnected> for Closed {
    fn from(not: NotConnected) -> Closed {
        match not {
            NotConnected::Refused => Closed::Refused,
            NotConnected::NotTheServer => Closed::NotTheServer,
            NotConnected::Busy => Closed::Busy,
            NotConnected::Unreachable(why) => Closed::Unreachable(why),
            NotConnected::Ended(why) => Closed::Ended(why),
            NotConnected::Replaced => Closed::Replaced,
            NotConnected::ServerFault(why) => Closed::ServerFault(why),
            NotConnected::Unworkable(why) => Closed::Unworkable(why),
        }
    }
}

/// [`connect`], with the ends an attempt can have.
pub(crate) async fn connect_at(
    identity: &Identity,
    server: PublicKey,
    at: SocketAddr,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Result<Connection, NotConnected> {
    settings.check()?;
    let end = DeviceEnd::new(identity.keys(), server, Protocol::Sync)
        .map_err(|error| NotConnected::Unworkable(error.to_string()))?;
    let unspecified = match at.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let endpoint = quinn::Endpoint::client(SocketAddr::new(unspecified, 0))
        .map_err(|error| NotConnected::Unreachable(format!("no socket: {error}")))?;
    let within = settings.connect_within;
    let connected = match tokio::time::timeout(within, end.connect(&endpoint, at)).await {
        Err(_) => {
            return Err(NotConnected::Unreachable(format!(
                "no answer within {} ms",
                within.as_millis()
            )));
        }
        Ok(connected) => connected.map_err(connect_failed)?,
    };
    let (pictures, offered) = mpsc::channel(1);
    let (to_caller, events) = mpsc::unbounded_channel();
    let connection = connected.connection.clone();
    tokio::spawn(drive(Driver::new(
        connected, endpoint, source, settings, offered, to_caller,
    )));
    Ok(Connection {
        offering: Offering {
            pictures,
            connection: connection.clone(),
        },
        events: Events { events, connection },
    })
}

/// Connects as the device kept in `dir` to the server it is paired with,
/// by its pairing record: the server's key, and its addresses tried IPv6
/// first, then IPv4, one after another, each within
/// [`Settings::connect_within`]. The next address is tried when one cannot
/// be reached or did not prove the server's key; any other answer stands.
/// With none reached, [`Closed::NotTheServer`] if any address gave it, else
/// [`Closed::Unreachable`]: with `a` addresses (at most 8 in a record the
/// app wrote) and `c` [`Settings::connect_within`], at most `a` × `c`, 8 ×
/// 30 seconds by default. A pending record is settled within the same
/// bound, holding the directory for it.
///
/// A pending record (a pairing whose answer was not heard) is settled by
/// this very connection: admitted, the record becomes a full one (without
/// names; a record that cannot be written stays pending and is settled
/// again next time) and the connection is given; refused, the pending
/// record is deleted with its key, which went out in a request the server
/// did not confirm, and [`Closed::EarlierPairingRefused`] given (where they
/// cannot be removed, [`Closed::Storage`]); anything else leaves it
/// pending. The settling connection counts on the server as the device's
/// one connection: an older one of the same device is closed.
///
/// It decides by the state of the directory: no record is
/// [`Closed::NotPaired`], and no key is made then; a record whose key is
/// gone (a crash inside [`forget`](crate::forget)) is removed, and is
/// [`Closed::NotPaired`] too; a file that is no record is
/// [`Closed::BadRecord`]. A record whose key is damaged (cut short, open
/// to others) is removed with the key and is [`Closed::PairingBroken`],
/// so that the phone shows itself not paired; a key or a record that
/// cannot be read for an error of permission or of input or output is
/// [`Closed::Storage`], and both are kept.
///
/// **It must run on a tokio runtime**, whose tasks and timer carry the
/// connection.
///
/// It holds the device's directory while it reads the record and settles
/// a pending one (not for the life of the connection it then gives), so
/// that it never acts on a record or a key while a
/// [`pair`](crate::pair) may have a request with that key under way. It
/// does not wait for the directory: a background sync worker had better
/// try again later than stand behind a pairing that may take minutes, so a
/// directory held by a pairing, a settlement or a `forget` is
/// [`Closed::PairingUnderWay`] at once, with nothing sent.
pub async fn connect_paired(
    dir: &Path,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Result<Connection, Closed> {
    settings.check()?;
    let unworkable =
        |error: io::Error| Closed::Storage(StorageFault::of(StoredFile::Directory, &error));
    if !dir.try_exists().map_err(unworkable)? {
        return Err(Closed::NotPaired);
    }
    let Some(held) = Held::try_now(dir).map_err(unworkable)? else {
        return Err(Closed::PairingUnderWay);
    };
    match State::read(dir) {
        // No key is made.
        State::Unpaired | State::KeyNeverSent(_) | State::DamagedKey => Err(Closed::NotPaired),
        State::DamagedRecord => Err(Closed::BadRecord),
        State::Unreadable { what, fault } => {
            Err(Closed::Storage(StorageFault::Unreadable(what, fault)))
        }
        // A crash inside `forget`: finished, and not paired.
        State::PendingKeyLost(KeyLost::Gone) | State::PairedKeyLost(KeyLost::Gone) => {
            State::discard(dir).map_err(unworkable)?;
            Err(Closed::NotPaired)
        }
        // The pairing cannot be used: removed, so that the screen shows
        // the phone not paired.
        State::PendingKeyLost(KeyLost::Damaged) | State::PairedKeyLost(KeyLost::Damaged) => {
            State::discard(dir).map_err(unworkable)?;
            Err(Closed::PairingBroken)
        }
        State::Paired { record, identity } => {
            drop(held);
            connect_to(&identity, &record, source, settings).await
        }
        State::Pending { record, identity } => {
            match settle(&identity, &record, &[], dir, source, settings).await {
                Settled::Paired(connection, _) => Ok(connection),
                Settled::NotPaired(Ok(())) => Err(Closed::EarlierPairingRefused),
                // The key and the record are still there: not told removed.
                Settled::NotPaired(Err(error)) => Err(unworkable(error)),
                Settled::Unsettled(why) => Err(why.into()),
            }
        }
    }
}

impl Connection {
    /// Hands in a picture to offer; waits while the session has no room.
    /// Given back when the connection has ended. [`Event::Closed`] is
    /// delivered only once every `offer` in progress has been polled to its
    /// end or dropped: an offer that waits and is never polled again holds
    /// it back.
    pub async fn offer(&self, picture: Picture) -> Result<(), Picture> {
        self.offering.offer(picture).await
    }

    /// The next event; `None` after [`Event::Closed`].
    pub async fn next(&mut self) -> Option<Event> {
        self.events.next().await
    }

    /// Ends the connection. The pictures not ended end as not ended, and
    /// the connection as [`Closed::Done`].
    pub fn close(&self) {
        self.offering.close();
    }

    /// The two halves, for two tasks or threads.
    pub fn split(self) -> (Offering, Events) {
        (self.offering, self.events)
    }
}

/// Why a connection was not had, from the transport's failure.
pub(crate) fn connect_failed(failed: ConnectFailed) -> NotConnected {
    match failed {
        ConnectFailed::Refused => NotConnected::Refused,
        ConnectFailed::NotTheServer => NotConnected::NotTheServer,
        ConnectFailed::Busy => NotConnected::Busy,
        ConnectFailed::ServerFault => {
            NotConnected::ServerFault("the server failed before the session began".into())
        }
        ConnectFailed::Replaced => NotConnected::Replaced,
        ConnectFailed::Ended(why) => NotConnected::Ended(why),
        ConnectFailed::Lost(why) => NotConnected::Unreachable(why),
    }
}

/// Why the connection ended, from how quinn says it closed.
pub(crate) fn closed_by(error: ConnectionError) -> Closed {
    match error {
        ConnectionError::LocallyClosed => Closed::Done,
        ConnectionError::ApplicationClosed(ref app) => {
            let reason = String::from_utf8_lossy(&app.reason).into_owned();
            match u32::try_from(app.error_code.into_inner()) {
                Ok(close::REFUSED) => Closed::Refused,
                Ok(close::BUSY) => Closed::Busy,
                Ok(close::PROTOCOL) => Closed::DeviceError(reason),
                Ok(close::SERVER_FAULT) => Closed::ServerFault(reason),
                Ok(close::DONE) => Closed::Ended(reason),
                Ok(close::REPLACED) => Closed::Replaced,
                _ => Closed::Lost(in_words(&error)),
            }
        }
        other => Closed::Lost(in_words(&other)),
    }
}

/// What happened around the driver.
enum Happened {
    /// Bytes of the server's control stream.
    Control(Vec<u8>),
    /// The server's control stream ended or broke: nothing more can come.
    ControlGone(String),
    /// A taking of control bytes is written.
    ControlWritten,
    /// What upload stream `stream` was last given is written.
    Written(u64),
    /// A read for upload stream `stream` came back.
    Read(u64, io::Result<Vec<u8>>),
    /// The server stopped upload stream `stream`; it is reset.
    Stopped(u64),
    Closed(ConnectionError),
}

/// What the driver tells an upload stream's task.
enum Upload {
    Write(Vec<u8>),
    Finish,
    Reset,
}

struct Driver {
    machine: DeviceSession,
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    source: Arc<dyn Source>,
    offered: mpsc::Receiver<Picture>,
    to_caller: UnboundedSender<Event>,
    happened: UnboundedReceiver<Happened>,
    tell: UnboundedSender<Happened>,
    to_write: UnboundedSender<Vec<u8>>,
    /// Takings of control bytes given to the writer and not written.
    unwritten: usize,
    uploads: BTreeMap<u64, UnboundedSender<Upload>>,
    /// Why the connection ends, when the driver decided it.
    ending: Option<Closed>,
    /// No more pictures come from the caller.
    caller_gone: bool,
    /// Lets the control reader read its next chunk.
    control_go: mpsc::Sender<()>,
}

impl Driver {
    fn new(
        connected: spiegelbild_transport::Connected,
        endpoint: quinn::Endpoint,
        source: Arc<dyn Source>,
        settings: Settings,
        offered: mpsc::Receiver<Picture>,
        to_caller: UnboundedSender<Event>,
    ) -> Driver {
        let (tell, happened) = mpsc::unbounded_channel();
        let (to_write, writes) = mpsc::unbounded_channel();
        let connection = connected.connection;
        let (control_go, going) = mpsc::channel(1);
        tokio::spawn(read_control(connected.recv, going, tell.clone()));
        tokio::spawn(write_control(connected.send, writes, tell.clone()));
        {
            let connection = connection.clone();
            let tell = tell.clone();
            tokio::spawn(async move {
                let _ = tell.send(Happened::Closed(connection.closed().await));
            });
        }
        Driver {
            machine: DeviceSession::new(settings.limits, settings.waiting, settings.read),
            connection,
            endpoint,
            source,
            offered,
            to_caller,
            happened,
            tell,
            to_write,
            unwritten: 0,
            uploads: BTreeMap::new(),
            ending: None,
            caller_gone: false,
            control_go,
        }
    }
}

/// The next thing that happened, or a picture from the caller while the
/// machine has room for one.
enum Next {
    Happened(Happened),
    Picture(Picture),
    CallerGone,
}

async fn drive(mut driver: Driver) {
    loop {
        driver.pump();
        let room = driver.machine.room() > 0 && !driver.caller_gone;
        let next = poll_fn(|cx| {
            // The driver holds a sender itself: never `None`.
            if let Poll::Ready(Some(happened)) = driver.happened.poll_recv(cx) {
                return Poll::Ready(Next::Happened(happened));
            }
            if room && let Poll::Ready(picture) = driver.offered.poll_recv(cx) {
                return Poll::Ready(match picture {
                    Some(picture) => Next::Picture(picture),
                    None => Next::CallerGone,
                });
            }
            Poll::Pending
        })
        .await;
        match next {
            Next::Picture(picture) => {
                // There is room: it is taken.
                let _ = driver.machine.offer(picture);
            }
            // No more pictures; the connection goes on.
            Next::CallerGone => driver.caller_gone = true,
            Next::Happened(Happened::Closed(error)) => {
                driver.machine.gone();
                driver.pump();
                // The pictures handed in and not yet taken by the machine
                // end too; an offer after this gives its picture back.
                // `recv` and not `try_recv`: an offer that holds a slot and
                // has not yet put its picture in is waited for.
                driver.offered.close();
                while let Some(picture) = driver.offered.recv().await {
                    let ended = Event::Ended(picture.handle, Ending::NotEnded);
                    let _ = driver.to_caller.send(ended);
                }
                let why = driver.ending.take().unwrap_or_else(|| closed_by(error));
                let _ = driver.to_caller.send(Event::Closed(why));
                driver.endpoint.wait_idle().await;
                return;
            }
            Next::Happened(happened) => driver.happened(happened),
        }
    }
}

impl Driver {
    fn happened(&mut self, happened: Happened) {
        match happened {
            Happened::Control(bytes) => {
                self.machine.control_bytes(&bytes);
                // Taken whole: the reader may read the next chunk.
                let _ = self.control_go.try_send(());
            }
            Happened::ControlGone(why) => self.end(Closed::Lost(why), close::DONE, b""),
            Happened::ControlWritten => {
                self.unwritten = self.unwritten.saturating_sub(1);
                if self.unwritten == 0 {
                    self.machine.control_written();
                }
            }
            Happened::Written(stream) => self.machine.upload_written(stream),
            Happened::Read(stream, Ok(mut bytes)) => {
                let Some(transmit) = self.machine.read(stream, &bytes) else {
                    return;
                };
                // The transmit is a part of the very buffer read.
                let start = transmit.bytes.as_ptr() as usize - bytes.as_ptr() as usize;
                let len = transmit.bytes.len();
                bytes.truncate(start + len);
                bytes.drain(..start);
                if let Some(upload) = self.uploads.get(&stream) {
                    let _ = upload.send(Upload::Write(bytes));
                }
            }
            Happened::Read(stream, Err(_)) => self.machine.read_failed(stream),
            Happened::Stopped(stream) => {
                self.uploads.remove(&stream);
                self.machine.upload_stopped(stream);
            }
            // Handled by `drive`.
            Happened::Closed(_) => {}
        }
    }

    /// Ends the connection for `why`, with `code` and `reason` to the
    /// server.
    fn end(&mut self, why: Closed, code: u32, reason: &[u8]) {
        if self.ending.is_none() {
            self.ending = Some(why);
        }
        self.connection.close(VarInt::from_u32(code), reason);
    }

    /// Takes every output of the machine and carries out its actions.
    fn pump(&mut self) {
        loop {
            let bytes = self.machine.take_bytes();
            let mut any = !bytes.is_empty();
            if any {
                self.unwritten += 1;
                let _ = self.to_write.send(bytes);
            }
            while let Some(action) = self.machine.next_action() {
                any = true;
                self.carry_out(action);
            }
            if !any {
                return;
            }
        }
    }

    fn carry_out(&mut self, action: Action) {
        match action {
            Action::Open { stream, header, .. } => {
                let (to_upload, commands) = mpsc::unbounded_channel();
                let _ = to_upload.send(Upload::Write(header));
                self.uploads.insert(stream, to_upload);
                tokio::spawn(upload(
                    stream,
                    self.connection.clone(),
                    commands,
                    self.tell.clone(),
                ));
            }
            Action::Read {
                stream,
                handle,
                from,
                len,
            } => {
                let source = self.source.clone();
                let tell = self.tell.clone();
                tokio::task::spawn_blocking(move || {
                    let mut buf = vec![0; len];
                    // A source that panics fails the read: the picture is
                    // given up and offered again later.
                    let read =
                        catch_unwind(AssertUnwindSafe(|| source.read(handle, from, &mut buf)))
                            .unwrap_or_else(|_| Err(io::Error::other("the source panicked")))
                            .map(|n| {
                                buf.truncate(n.min(len));
                                buf
                            });
                    let _ = tell.send(Happened::Read(stream, read));
                });
            }
            Action::Finish { stream } => {
                if let Some(upload) = self.uploads.remove(&stream) {
                    let _ = upload.send(Upload::Finish);
                }
            }
            Action::Reset { stream } => {
                if let Some(upload) = self.uploads.remove(&stream) {
                    let _ = upload.send(Upload::Reset);
                }
            }
            Action::Ended { handle, ending } => {
                let _ = self.to_caller.send(Event::Ended(handle, ending));
            }
            Action::End(error) => {
                let reason = error.to_string();
                self.end(
                    Closed::ServerError(error),
                    close::PROTOCOL,
                    reason.as_bytes(),
                );
            }
        }
    }
}

/// Reads the server's control stream one chunk at a time: the next only
/// once the machine took the last (`go`).
async fn read_control(
    mut recv: quinn::RecvStream,
    mut go: mpsc::Receiver<()>,
    tell: UnboundedSender<Happened>,
) {
    loop {
        let gone = match recv.read_chunk(CHUNK, true).await {
            Ok(Some(chunk)) => {
                if tell
                    .send(Happened::Control(Vec::from(chunk.bytes)))
                    .is_err()
                    || go.recv().await.is_none()
                {
                    return;
                }
                continue;
            }
            Ok(None) => "the server ended its control stream",
            Err(ReadError::Reset(_)) => "the server reset its control stream",
            // The connection's end is told by its own task.
            Err(_) => return,
        };
        let _ = tell.send(Happened::ControlGone(gone.into()));
        return;
    }
}

async fn write_control(
    mut send: quinn::SendStream,
    mut writes: UnboundedReceiver<Vec<u8>>,
    tell: UnboundedSender<Happened>,
) {
    while let Some(bytes) = writes.recv().await {
        match send.write_all(&bytes).await {
            Ok(()) => {
                if tell.send(Happened::ControlWritten).is_err() {
                    return;
                }
            }
            Err(WriteError::Stopped(_)) => {
                let why = "the server stopped reading the control stream".into();
                let _ = tell.send(Happened::ControlGone(why));
                return;
            }
            Err(_) => return,
        }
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

/// Carries upload stream `stream`: opens it (waiting for the server's
/// credit), writes what it is given in order, finishes or resets it as
/// told. A stream the server stops is reset here, so that the server's
/// count of streams is freed, and the driver is told.
async fn upload(
    stream: u64,
    connection: quinn::Connection,
    mut commands: UnboundedReceiver<Upload>,
    tell: UnboundedSender<Happened>,
) {
    let Ok(mut send) = connection.open_uni().await else {
        return;
    };
    let stopped = |mut send: quinn::SendStream| {
        let _ = send.reset(VarInt::from_u32(close::DONE));
        let _ = tell.send(Happened::Stopped(stream));
    };
    let mut was_stopped = pin!(send.stopped());
    loop {
        let command = match first(commands.recv(), was_stopped.as_mut()).await {
            First::A(command) => command,
            First::B(Ok(Some(_))) => return stopped(send),
            First::B(_) => return,
        };
        match command {
            Some(Upload::Write(bytes)) => match send.write_all(&bytes).await {
                Ok(()) => {
                    let _ = tell.send(Happened::Written(stream));
                }
                Err(WriteError::Stopped(_)) => return stopped(send),
                Err(_) => return,
            },
            Some(Upload::Finish) => {
                let _ = send.finish();
                // The server may still stop it, after the bytes came.
                if let Ok(Some(_)) = was_stopped.await {
                    stopped(send);
                }
                return;
            }
            Some(Upload::Reset) => {
                let _ = send.reset(VarInt::from_u32(close::DONE));
                return;
            }
            // The driver is gone.
            None => return,
        }
    }
}
