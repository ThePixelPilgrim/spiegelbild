//! Pairing: the device joins its server once, with the code a person
//! types, and keeps what it learned in its pairing record.
//!
//! [`pair`] makes the device's key if there is none (it is made here and
//! never sent: the server learns its public part from the handshake),
//! tries the code's addresses, each with the server key the code names
//! under `spiegelbild-pair/1`, drives the device's pairing machine
//! ([`DevicePairing`]) over the one stream, and on success writes the
//! record. A pairing that fails writes no record: the device stays
//! unpaired, and the reason is given for the screen ([`PairingFailed`]).
//!
//! **The addresses** are tried IPv6 first, then IPv4, each in the order of
//! the code, one after another; each attempt has the connect deadline
//! ([`Settings::connect_within`], 30 seconds) for its handshake and as much
//! again for its exchange. For a code with the most addresses (8) that
//! cannot be reached, `pair` so gives up after at most 8 × 30 seconds,
//! 4 minutes. The next address is tried only when one did not answer or
//! did not prove the code's key; a server that proved it gives the answer.
//!
//! **The pairing record** is the file `pairing` beside the key, plain text
//! a person can read:
//!
//! ```text
//! server <64 hex digits: the server's public key>
//! address <an address of the server, IPv6 first>   (one line each)
//! person <the person's name, as the operator gave it>
//! device <the device's name, as the operator gave it>
//! ```
//!
//! It is written whole or not at all (beside it, flushed, renamed into
//! place, its directory flushed; no hard link, which Android forbids), with
//! mode `0600`. Like the key, it must lie in a directory excluded from
//! backup on Android (the app's no-backup directory).
//!
//! **A phone is paired with one archive at a time**: a device that has a
//! record is not paired again ([`PairingFailed::AlreadyPaired`]); nothing
//! is sent then. A key with no record (a crash between the two, or a
//! pairing that failed) pairs anew with the same key.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use spiegelbild_transport::quinn::{self, ConnectionError, ReadError, VarInt};
use spiegelbild_transport::{ConnectFailed, DeviceEnd, Protocol, PublicKey};
use spiegelbild_wire::{CodeError, DevicePairing, PairingCode, PairingOutcome, close};

use crate::connection::Settings;
use crate::identity::Identity;

/// The name of the pairing record in the device's directory.
const RECORD_FILE: &str = "pairing";

/// The name the record is written under before it is renamed into place.
const RECORD_PART: &str = ".pairing.part";

/// The most bytes of the server's answer read at once.
const CHUNK: usize = 4 * 1024;

/// What the device keeps of its pairing: the server's key and addresses,
/// and the names the operator gave the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    server: PublicKey,
    addresses: Vec<SocketAddr>,
    person: String,
    device: String,
}

/// The pairing record cannot be read, or is no pairing record.
#[derive(Debug)]
pub struct RecordError {
    path: PathBuf,
    why: String,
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
    /// The record in `dir`; `None` when the device is not paired. A file
    /// that is there and cannot be read is an error, never "not paired".
    pub fn load(dir: &Path) -> Result<Option<Record>, RecordError> {
        let path = dir.join(RECORD_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(RecordError {
                    path,
                    why: error.to_string(),
                });
            }
        };
        match Record::parse(&text) {
            Some(record) => Ok(Some(record)),
            None => Err(RecordError {
                path,
                why: "it is not a pairing record".into(),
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

    pub fn person(&self) -> &str {
        &self.person
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    fn text(&self) -> String {
        let mut text = format!("server {}\n", self.server);
        for address in &self.addresses {
            text.push_str(&format!("address {address}\n"));
        }
        text.push_str(&format!("person {}\ndevice {}\n", self.person, self.device));
        text
    }

    fn parse(text: &str) -> Option<Record> {
        let body = text.strip_suffix('\n')?;
        let (mut server, mut addresses, mut person, mut device) = (None, Vec::new(), None, None);
        for line in body.split('\n') {
            let (word, rest) = line.split_once(' ')?;
            match word {
                "server" if server.is_none() => server = Some(PublicKey::from_hex(rest)?),
                "address" => addresses.push(rest.parse().ok()?),
                "person" if person.is_none() => person = Some(rest.to_string()),
                "device" if device.is_none() => device = Some(rest.to_string()),
                _ => return None,
            }
        }
        if addresses.is_empty() {
            return None;
        }
        Some(Record {
            server: server?,
            addresses,
            person: person?,
            device: device?,
        })
    }

    /// Writes the record into `dir` whole or not at all.
    fn write(&self, dir: &Path) -> io::Result<()> {
        let part = dir.join(RECORD_PART);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)?;
        file.write_all(self.text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&part, dir.join(RECORD_FILE))?;
        File::open(dir)?.sync_all()
    }
}

/// Why a device was not paired, for the person to act on. Its `Display` is
/// a sentence for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingFailed {
    /// The code was mistyped, or is not one this app reads.
    BadCode(CodeError),
    /// The device has a pairing record already.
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
    /// The server closed the pairing at its deadline, before it answered.
    /// It may have paired the device all the same.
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
}

impl fmt::Display for PairingFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairingFailed::BadCode(error) => write!(f, "{error}."),
            PairingFailed::AlreadyPaired => f.write_str(
                "This phone is already paired with a server. A phone is paired with one \
                 archive at a time: remove its pairing first, then type the new code.",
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
                "The server did not finish the pairing in time. It may have paired this \
                 phone all the same: if the server lists it, remove it there; then make a \
                 new code and try again.",
            ),
            PairingFailed::ServerFault => {
                f.write_str("The server failed during the pairing. Try again later.")
            }
            PairingFailed::ServerError => f.write_str(
                "The server answered in a way this app does not understand. Update the app \
                 and the server, then try again.",
            ),
            PairingFailed::Lost => {
                f.write_str("The connection to the server broke off during the pairing. Try again.")
            }
            PairingFailed::Storage(why) => write!(
                f,
                "This phone cannot keep its pairing: {why}. Free some space and try again."
            ),
            PairingFailed::Unworkable(why) => {
                write!(f, "This app cannot pair on this phone: {why}.")
            }
        }
    }
}

impl std::error::Error for PairingFailed {}

/// Pairs the device whose identity is kept in `dir` with the code `code`
/// as typed: see the module's doc. Called on a tokio runtime. Gives the
/// record written, whose names are those the operator gave the device.
pub async fn pair(code: &str, dir: &Path, settings: Settings) -> Result<Record, PairingFailed> {
    match Record::load(dir) {
        Ok(None) => {}
        Ok(Some(_)) => return Err(PairingFailed::AlreadyPaired),
        Err(error) => return Err(PairingFailed::Storage(error.to_string())),
    }
    let code: PairingCode = code.parse().map_err(PairingFailed::BadCode)?;
    let identity =
        Identity::load_or_make(dir).map_err(|error| PairingFailed::Storage(error.to_string()))?;
    let server = PublicKey::from_bytes(*code.server_key());
    let end = DeviceEnd::new(identity.keys(), server, Protocol::Pairing)
        .map_err(|error| PairingFailed::Unworkable(error.to_string()))?;
    let addresses = ipv6_first(code.addresses());
    let mut somebody_else = false;
    for &at in &addresses {
        match attempt(&end, &code, at, settings).await {
            Attempt::NoAnswer => {}
            Attempt::NotTheServer => somebody_else = true,
            Attempt::Answered(Err(failed)) => return Err(failed),
            Attempt::Answered(Ok((person, device))) => {
                let record = Record {
                    server,
                    addresses,
                    person,
                    device,
                };
                record
                    .write(dir)
                    .map_err(|error| PairingFailed::Storage(error.to_string()))?;
                return Ok(record);
            }
        }
    }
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
    /// The server gave its answer: the names, or why not.
    Answered(Result<(String, String), PairingFailed>),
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
                ConnectFailed::Refused => Attempt::Answered(Err(PairingFailed::NoSuchOffer)),
                ConnectFailed::Busy => Attempt::Answered(Err(PairingFailed::Busy)),
                ConnectFailed::ServerFault => Attempt::Answered(Err(PairingFailed::ServerFault)),
                ConnectFailed::Lost(_) => Attempt::NoAnswer,
            };
        }
    };
    let connection = connected.connection.clone();
    let answered = tokio::time::timeout(within, exchange(connected, code, settings)).await;
    connection.close(VarInt::from_u32(close::DONE), b"");
    // The close reaches the server before the endpoint goes.
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    Attempt::Answered(answered.unwrap_or(Err(PairingFailed::TimedOut)))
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
