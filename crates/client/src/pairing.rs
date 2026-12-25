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
//! again for its exchange. For a code with the most addresses (8) that
//! cannot be reached, `pair` so gives up after at most 8 × 30 seconds,
//! 4 minutes. The next address is tried only when one did not answer or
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
//! - [`pair`] and [`connect_paired`](crate::connect_paired), finding a
//!   pending record, first try one sync connection with its key at its
//!   addresses. Admitted: the server did pair this key, and the record
//!   becomes a full one without names (the server's operator knows them).
//!   Refused as not paired: the pending record is deleted, and `pair` goes
//!   on with the code it was given. Anything else leaves it pending
//!   ([`PairingFailed::Unsettled`]).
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
//! full record is not paired again ([`PairingFailed::AlreadyPaired`]);
//! nothing is sent then. [`forget`] removes the record and the key, so
//! that a phone revoked on the server, or one to be paired with another
//! archive, pairs anew with a new key. A key with no record (a crash
//! before the pending record was written) pairs anew with the same key.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use spiegelbild_transport::quinn::{self, ConnectionError, ReadError, VarInt};
use spiegelbild_transport::{ConnectFailed, DeviceEnd, Protocol, PublicKey};
use spiegelbild_wire::{CodeError, DevicePairing, Handle, PairingCode, PairingOutcome, close};

use crate::connection::{Closed, Connection, Event, Settings, Source, connect};
use crate::identity::{self, Identity};

/// The name of the pairing record in the device's directory.
const RECORD_FILE: &str = "pairing";

/// The name the record is written under before it is renamed into place.
const RECORD_PART: &str = ".pairing.part";

/// The most bytes of the server's answer read at once.
const CHUNK: usize = 4 * 1024;

/// What the device keeps of its pairing: the server's key and addresses,
/// and the names the operator gave the device when the device heard them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    server: PublicKey,
    addresses: Vec<SocketAddr>,
    /// Both or neither.
    names: Option<(String, String)>,
    pending: bool,
}

/// The pairing record cannot be read, or is no pairing record.
#[derive(Debug)]
pub struct RecordError {
    path: PathBuf,
    why: String,
    /// The file was read, and is no record.
    not_a_record: bool,
}

impl RecordError {
    /// Whether the file could be read and is no pairing record (rather
    /// than a file that could not be read).
    pub fn is_not_a_record(&self) -> bool {
        self.not_a_record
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
    pub fn load(dir: &Path) -> Result<Option<Record>, RecordError> {
        let path = dir.join(RECORD_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(RecordError {
                    path,
                    why: error.to_string(),
                    not_a_record: false,
                });
            }
        };
        match Record::parse(&text) {
            Some(record) => Ok(Some(record)),
            None => Err(RecordError {
                path,
                why: "it is not a pairing record".into(),
                not_a_record: true,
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
        self.names.as_ref().map(|(person, _)| person.as_str())
    }

    /// The device's name as the operator gave it; `None` as for
    /// [`person`](Record::person).
    pub fn device(&self) -> Option<&str> {
        self.names.as_ref().map(|(_, device)| device.as_str())
    }

    /// Whether the pairing is not settled: the request may have reached
    /// the server, and no answer was heard.
    pub fn is_pending(&self) -> bool {
        self.pending
    }

    fn text(&self) -> String {
        let mut text = String::new();
        if self.pending {
            text.push_str("pending\n");
        }
        text.push_str(&format!("server {}\n", self.server));
        for address in &self.addresses {
            text.push_str(&format!("address {address}\n"));
        }
        if let Some((person, device)) = &self.names {
            text.push_str(&format!("person {person}\ndevice {device}\n"));
        }
        text
    }

    fn parse(text: &str) -> Option<Record> {
        let body = text.strip_suffix('\n')?;
        let mut lines = body.split('\n').peekable();
        let pending = lines.next_if_eq(&"pending").is_some();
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
        let names = match (person, device) {
            (Some(person), Some(device)) if !pending => Some((person, device)),
            (None, None) => None,
            _ => return None,
        };
        if addresses.is_empty() {
            return None;
        }
        Some(Record {
            server: server?,
            addresses,
            names,
            pending,
        })
    }

    /// Writes the record into `dir` whole or not at all. A file left at the
    /// place it is written beside is removed first, so that the record has
    /// mode `0600` whatever was there.
    fn write(&self, dir: &Path) -> io::Result<()> {
        let part = dir.join(RECORD_PART);
        remove_if_there(&part)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        file.write_all(self.text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&part, dir.join(RECORD_FILE))?;
        File::open(dir)?.sync_all()
    }

    /// This record settled: full, without the names it does not know.
    fn settled(&self) -> Record {
        Record {
            pending: false,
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

/// Forgets the pairing kept in `dir`: the key first, then the record,
/// pending or full, each flushed. The phone then pairs anew with a new key,
/// with another archive or with the same one (where the operator may
/// revoke the old device). Run again after a crash between the two, it
/// finishes.
pub fn forget(dir: &Path) -> io::Result<()> {
    remove_if_there(&dir.join(identity::KEY_FILE))?;
    remove_if_there(&dir.join(RECORD_PART))?;
    match remove_record(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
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
    /// The device cannot keep its key or its record.
    Storage(String),
    /// The transport cannot be set up on this device.
    Unworkable(String),
    /// A pending record of an earlier pairing could not be settled: its
    /// server could not be reached, was busy or failed. Nothing was sent
    /// with the code.
    Unsettled,
    /// The record on the phone is no pairing record.
    BadRecord,
}

impl fmt::Display for PairingFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairingFailed::BadCode(error) => write!(f, "{error}."),
            PairingFailed::AlreadyPaired => f.write_str(
                "This phone is already paired with an archive. A phone is paired with one \
                 archive at a time: remove the pairing in the app first, then type the new \
                 code.",
            ),
            PairingFailed::Unreachable => f.write_str(
                "The server did not answer at any address in the code. Check that the \
                 server is running and that the phone is in a network it can be reached \
                 from, then try again.",
            ),
            PairingFailed::SomebodyElse => f.write_str(
                "Somebody else answered at the server's address: what is there is not the \
                 server that made this code. Check that the phone is in the right network, \
                 or make a new code on the server.",
            ),
            PairingFailed::NoSuchOffer => f.write_str(
                "The server did not take this code: it is used up, wrong or too old. \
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
                 and the server, then try again.",
            ),
            PairingFailed::Lost => f.write_str(
                "The connection to the server broke off during the pairing. Try again: the \
                 app first finds out whether the pairing went through.",
            ),
            PairingFailed::Storage(why) => write!(
                f,
                "This phone cannot keep its pairing: {why}. Free some space and try again."
            ),
            PairingFailed::Unworkable(why) => {
                write!(f, "This app cannot pair on this phone: {why}.")
            }
            PairingFailed::Unsettled => f.write_str(
                "An earlier pairing is not settled yet: the archive could not be reached to \
                 settle it. Try again when the phone can reach the server.",
            ),
            PairingFailed::BadRecord => f.write_str(
                "The pairing kept on this phone cannot be read. Remove the pairing in the \
                 app, then pair again with a new code.",
            ),
        }
    }
}

impl std::error::Error for PairingFailed {}

/// How a pending record was settled.
pub(crate) enum Settled {
    /// The server took the key: the connection, and whether the full
    /// record was written.
    Paired(Connection, io::Result<Record>),
    /// The server refused the key: the pending record is deleted.
    NotPaired,
    /// Not settled; why the connection failed.
    Unsettled(Closed),
}

/// Settles the pending record `record` of `dir` with one sync connection
/// with its key at its addresses.
pub(crate) async fn settle(
    identity: &Identity,
    record: &Record,
    dir: &Path,
    source: Arc<dyn Source>,
    settings: Settings,
) -> Settled {
    match connect_to(identity, record, source, settings).await {
        Ok(connection) => {
            let settled = record.settled();
            let written = settled.write(dir).map(|()| settled);
            Settled::Paired(connection, written)
        }
        Err(Closed::Refused) => {
            let _ = remove_record(dir);
            Settled::NotPaired
        }
        Err(other) => Settled::Unsettled(other),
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
    let mut unreachable = None;
    let mut not_the_server = None;
    for at in ipv6_first(record.addresses()) {
        match connect(identity, record.server(), at, source.clone(), settings).await {
            Err(Closed::NotTheServer) => not_the_server = Some(Closed::NotTheServer),
            Err(why @ Closed::Unreachable(_)) => unreachable = Some(why),
            other => return other,
        }
    }
    Err(not_the_server
        .or(unreachable)
        .unwrap_or_else(|| Closed::Unworkable("the pairing record names no address".into())))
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
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(event) = connection.next().await {
            if matches!(event, Event::Closed(_)) {
                return;
            }
        }
    })
    .await;
}

/// Pairs the device whose identity is kept in `dir` with the code `code`
/// as typed: see the module's doc. Called on a tokio runtime. Gives the
/// record written: its names are those the operator gave the device, or
/// none when an earlier pairing whose answer was lost was settled instead
/// (the code is not used then).
pub async fn pair(code: &str, dir: &Path, settings: Settings) -> Result<Record, PairingFailed> {
    let storage = |error: io::Error| PairingFailed::Storage(error.to_string());
    match Record::load(dir) {
        Ok(None) => {}
        Ok(Some(record)) if record.is_pending() => {
            let identity = Identity::load_or_make(dir)
                .map_err(|error| PairingFailed::Storage(error.to_string()))?;
            match settle(&identity, &record, dir, Arc::new(Nothing), settings).await {
                Settled::Paired(connection, written) => {
                    close_quietly(connection).await;
                    return written.map_err(storage);
                }
                Settled::NotPaired => {}
                Settled::Unsettled(_) => return Err(PairingFailed::Unsettled),
            }
        }
        Ok(Some(_)) => return Err(PairingFailed::AlreadyPaired),
        Err(error) if error.is_not_a_record() => return Err(PairingFailed::BadRecord),
        Err(error) => return Err(PairingFailed::Storage(error.to_string())),
    }
    let code: PairingCode = code.parse().map_err(PairingFailed::BadCode)?;
    let identity =
        Identity::load_or_make(dir).map_err(|error| PairingFailed::Storage(error.to_string()))?;
    let server = PublicKey::from_bytes(*code.server_key());
    let end = DeviceEnd::new(identity.keys(), server, Protocol::Pairing)
        .map_err(|error| PairingFailed::Unworkable(error.to_string()))?;
    let addresses = ipv6_first(code.addresses());
    let pending = Record {
        server,
        addresses: addresses.clone(),
        names: None,
        pending: true,
    };
    // Before anything is sent.
    pending.write(dir).map_err(storage)?;
    let mut somebody_else = false;
    for &at in &addresses {
        match attempt(&end, &code, at, settings).await {
            Attempt::NoAnswer => {}
            Attempt::NotTheServer => somebody_else = true,
            Attempt::Answered { sent, result } => {
                return match result {
                    Ok((person, device)) => {
                        let record = Record {
                            names: Some((person, device)),
                            pending: false,
                            ..pending
                        };
                        record.write(dir).map_err(storage)?;
                        Ok(record)
                    }
                    // A definite "not paired", or nothing sent: the
                    // pending record goes.
                    Err(failed) if !sent || failed == PairingFailed::NoSuchOffer => {
                        remove_record(dir).map_err(storage)?;
                        Err(failed)
                    }
                    // The server may have paired the key: it stays pending.
                    Err(failed) => Err(failed),
                };
            }
        }
    }
    // Nothing was sent.
    remove_record(dir).map_err(storage)?;
    Err(if somebody_else {
        PairingFailed::SomebodyElse
    } else {
        PairingFailed::Unreachable
    })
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
    /// The server gave its answer: the names, or why not. `sent`: the
    /// server took the connection, and the request may have reached it.
    Answered {
        sent: bool,
        result: Result<(String, String), PairingFailed>,
    },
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
                ConnectFailed::Lost(_) => Attempt::NoAnswer,
            };
        }
    };
    let connection = connected.connection.clone();
    let answered = tokio::time::timeout(within, exchange(connected, code, settings)).await;
    connection.close(VarInt::from_u32(close::DONE), b"");
    // The close reaches the server before the endpoint goes.
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    Attempt::Answered {
        sent: true,
        result: answered.unwrap_or(Err(PairingFailed::TimedOut)),
    }
}

/// An answer before the server took the connection: nothing was sent.
fn not_sent(failed: PairingFailed) -> Attempt {
    Attempt::Answered {
        sent: false,
        result: Err(failed),
    }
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
        _ => PairingFailed::Lost,
    }
}
