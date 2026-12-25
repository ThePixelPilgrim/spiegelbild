//! Pairing, without input or output: the code a person types on the
//! device, the three messages of the pairing exchange, and the two machines
//! that speak it.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use crate::decoder::Decoder;
use crate::decoder::sealed::Body;
use crate::limits::Limits;
use crate::message::{EncodeError, ProtocolError, encode_frame, frame_len};
use crate::varint::{self, Reader};

/// The secret of a pairing offer: 16 bytes. Its `Debug` does not show it,
/// and two secrets are compared in constant time.
#[derive(Clone)]
pub struct Secret([u8; 16]);

impl Secret {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Secret(bytes)
    }

    /// The secret's bytes, for the registry to hash.
    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl PartialEq for Secret {
    /// Compares every byte, whatever the first that differs: the time it
    /// takes tells nothing of where two secrets part.
    fn eq(&self, other: &Self) -> bool {
        let differ = self
            .0
            .iter()
            .zip(&other.0)
            .fold(0u8, |differ, (a, b)| differ | (a ^ b));
        std::hint::black_box(differ) == 0
    }
}

impl Eq for Secret {}

/// Why a server did not pair a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotPairedReason {
    /// `1`: no open offer has this secret (it is wrong, used or expired:
    /// the three are not told apart).
    NoSuchOffer,
}

/// A message of a pairing connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingMessage {
    /// `0x20`, device to server: the secret of the offer.
    PairRequest(Secret),
    /// `0x21`, server to device: the device is paired under these names.
    Paired { person: String, device: String },
    /// `0x22`, server to device: the device is not paired.
    NotPaired(NotPairedReason),
}

const PAIR_REQUEST: u8 = 0x20;
const PAIRED: u8 = 0x21;
const NOT_PAIRED: u8 = 0x22;

impl PairingMessage {
    /// Appends the message's bytes (type, body length, body) to `out`.
    /// On an error `out` is left as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            PairingMessage::PairRequest(secret) => encode_frame(out, PAIR_REQUEST, |out| {
                out.extend_from_slice(&secret.0);
                Ok(())
            }),
            PairingMessage::Paired { person, device } => encode_frame(out, PAIRED, |out| {
                varint::put_string(out, person)?;
                varint::put_string(out, device)
            }),
            PairingMessage::NotPaired(NotPairedReason::NoSuchOffer) => {
                encode_frame(out, NOT_PAIRED, |out| {
                    out.push(1);
                    Ok(())
                })
            }
        }
    }

    /// Decodes one message from `frame`, which holds exactly one whole
    /// message: type, body length, body.
    pub fn decode(frame: &[u8], limits: &Limits) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(frame);
        let kind = reader.byte()?;
        let len = frame_len(reader.int()?, limits)?;
        let body = reader.bytes(len)?;
        if reader.remaining() > 0 {
            return Err(ProtocolError::TrailingBytes);
        }
        PairingMessage::decode_body(kind, body, limits)
    }
}

impl Body for PairingMessage {
    fn decode_body(kind: u8, body: &[u8], limits: &Limits) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(body);
        let message = match kind {
            PAIR_REQUEST => {
                let mut secret = [0; 16];
                secret.copy_from_slice(reader.bytes(16)?);
                PairingMessage::PairRequest(Secret(secret))
            }
            PAIRED => PairingMessage::Paired {
                person: reader.string(limits.string)?,
                device: reader.string(limits.string)?,
            },
            NOT_PAIRED => match reader.byte()? {
                1 => PairingMessage::NotPaired(NotPairedReason::NoSuchOffer),
                other => return Err(ProtocolError::UnknownReason(other)),
            },
            other => return Err(ProtocolError::UnknownType(other)),
        };
        if reader.remaining() > 0 {
            return Err(ProtocolError::TrailingBytes);
        }
        Ok(message)
    }
}

/// What a device is given to pair with a server: the secret of an offer, the
/// server's public key and the addresses it can be reached at.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode {
    secret: Secret,
    server_key: [u8; 32],
    addresses: Vec<SocketAddr>,
}

/// Why a pairing code is refused. Its `Display` is a sentence for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeError {
    NotACode,
    NewerVersion,
    BadCharacter(char),
    Mistyped,
    TooShort,
    TooLong,
    UnknownKind(u8),
    NoAddress,
    TooManyAddresses(usize),
    UnknownCount(u8),
    UnknownTrailer,
}

impl fmt::Display for CodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NEWER: &str = "this code is from a newer version of Spiegelbild: \
                             update the app, then type the code again";
        match self {
            CodeError::NotACode => f.write_str(
                "this is not a Spiegelbild pairing code: a pairing code begins with SB1",
            ),
            CodeError::NewerVersion
            | CodeError::UnknownKind(_)
            | CodeError::UnknownCount(_)
            | CodeError::UnknownTrailer => f.write_str(NEWER),
            CodeError::BadCharacter(c) => {
                f.write_str("the code was mistyped: it has the character ")?;
                // One that cannot be seen is named by its number.
                if c.is_ascii_graphic() || (!c.is_ascii() && c.is_alphanumeric()) {
                    write!(f, "'{c}'")?;
                } else {
                    write!(f, "U+{:04X}", u32::from(*c))?;
                }
                f.write_str(", which no pairing code has")
            }
            CodeError::Mistyped => f.write_str(
                "the code was mistyped: check each character against the code \
                 the server shows and type it again",
            ),
            CodeError::TooShort => {
                f.write_str("the code is cut short: characters at its end are missing")
            }
            CodeError::TooLong => {
                f.write_str("the code is too long: it has characters past its end")
            }
            CodeError::NoAddress => f.write_str(
                "the code names no address of the server: make a new code on the server",
            ),
            CodeError::TooManyAddresses(count) => write!(
                f,
                "a pairing code holds at most {} addresses of the server, not {count}",
                PairingCode::MAX_ADDRESSES
            ),
        }
    }
}

impl std::error::Error for CodeError {}

impl PairingCode {
    /// The most addresses a code holds.
    pub const MAX_ADDRESSES: usize = 8;

    pub fn new(
        secret: Secret,
        server_key: [u8; 32],
        addresses: Vec<SocketAddr>,
    ) -> Result<Self, CodeError> {
        if addresses.is_empty() {
            return Err(CodeError::NoAddress);
        }
        if addresses.len() > Self::MAX_ADDRESSES {
            return Err(CodeError::TooManyAddresses(addresses.len()));
        }
        // The code carries no flow label and no scope of an IPv6 address.
        let addresses = addresses
            .into_iter()
            .map(|address| SocketAddr::new(address.ip(), address.port()))
            .collect();
        Ok(PairingCode {
            secret,
            server_key,
            addresses,
        })
    }

    pub fn server_key(&self) -> &[u8; 32] {
        &self.server_key
    }

    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingCode")
            .field("secret", &self.secret)
            .field("server_key", &self.server_key)
            .field("addresses", &self.addresses)
            .finish()
    }
}

impl PairingCode {
    /// The bytes the text is the base32 form of, its check at the end.
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LARGEST);
        out.extend_from_slice(&self.secret.0);
        out.extend_from_slice(&self.server_key);
        out.push(self.addresses.len() as u8);
        for address in &self.addresses {
            match address {
                SocketAddr::V4(v4) => {
                    out.push(4);
                    out.extend_from_slice(&v4.ip().octets());
                }
                SocketAddr::V6(v6) => {
                    out.push(6);
                    out.extend_from_slice(&v6.ip().octets());
                }
            }
            out.extend_from_slice(&address.port().to_be_bytes());
        }
        let check = crc32(&out);
        out.extend_from_slice(&check.to_be_bytes());
        out
    }

    /// The code of `bytes`, its check at the end. `clean`: the text was a
    /// whole number of bytes with no bit set past the last one.
    fn from_bytes(bytes: &[u8], clean: bool) -> Result<Self, CodeError> {
        if bytes.len() > LARGEST {
            return Err(CodeError::TooLong);
        }
        if bytes.len() < SMALLEST_BODY + 4 {
            return Err(CodeError::TooShort);
        }
        if clean && checked(bytes) {
            return PairingCode::read(&bytes[..bytes.len() - 4]);
        }
        match claimed_len(bytes) {
            // The bytes there say the code goes on: characters are missing.
            Claim::Longer => Err(CodeError::TooShort),
            Claim::Whole(len) if len > bytes.len() => Err(CodeError::TooShort),
            // A whole code with more after it: characters were added.
            Claim::Whole(len) if len < bytes.len() && checked(&bytes[..len]) => {
                Err(CodeError::TooLong)
            }
            _ => Err(CodeError::Mistyped),
        }
    }

    /// The code of the bytes before a check that holds.
    fn read(body: &[u8]) -> Result<Self, CodeError> {
        let mut rest = body;
        let secret = Secret(take(&mut rest)?);
        let server_key: [u8; 32] = take(&mut rest)?;
        let [count] = take(&mut rest)?;
        let count = usize::from(count);
        if count == 0 {
            return Err(CodeError::NoAddress);
        }
        if count > Self::MAX_ADDRESSES {
            return Err(CodeError::UnknownCount(count as u8));
        }
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let ip: IpAddr = match take(&mut rest)? {
                [4] => take::<4>(&mut rest)?.into(),
                [6] => take::<16>(&mut rest)?.into(),
                [kind] => return Err(CodeError::UnknownKind(kind)),
            };
            let port = u16::from_be_bytes(take(&mut rest)?);
            addresses.push(SocketAddr::new(ip, port));
        }
        if !rest.is_empty() {
            return Err(CodeError::UnknownTrailer);
        }
        PairingCode::new(secret, server_key, addresses)
    }
}

/// Whether the last four bytes are the check of those before them.
fn checked(bytes: &[u8]) -> bool {
    match bytes.split_last_chunk::<4>() {
        Some((body, check)) => crc32(body) == u32::from_be_bytes(*check),
        None => false,
    }
}

/// How long the code is that the front of some bytes begins, as its count
/// and kinds say.
enum Claim {
    /// This long, check included.
    Whole(usize),
    /// Longer than the bytes: they end before a kind it needs.
    Longer,
    /// The count or a kind is none a code has.
    Unknown,
}

fn claimed_len(bytes: &[u8]) -> Claim {
    let Some(&count) = bytes.get(SMALLEST_BODY - 1) else {
        return Claim::Longer;
    };
    if count == 0 || usize::from(count) > PairingCode::MAX_ADDRESSES {
        return Claim::Unknown;
    }
    let mut len = SMALLEST_BODY;
    for _ in 0..count {
        len += match bytes.get(len) {
            Some(4) => 1 + 4 + 2,
            Some(6) => 1 + 16 + 2,
            Some(_) => return Claim::Unknown,
            None => return Claim::Longer,
        };
    }
    Claim::Whole(len + 4)
}

/// The next `N` bytes of `rest`; the bytes of a code end before them.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], CodeError> {
    let (taken, after) = rest.split_first_chunk::<N>().ok_or(CodeError::TooShort)?;
    *rest = after;
    Ok(*taken)
}

/// The fewest bytes before the check: secret, key and count.
const SMALLEST_BODY: usize = 16 + 32 + 1;

/// The letters a code's text begins with.
const PREFIX: &str = "SB1";

/// The most bytes of a code: secret, key, count, eight IPv6 addresses, check.
const LARGEST: usize = 16 + 32 + 1 + PairingCode::MAX_ADDRESSES * (1 + 16 + 2) + 4;

/// The most characters of a code's text, `-` and white space not counted.
const LONGEST_TEXT: usize = PREFIX.len() + (LARGEST * 8).div_ceil(5);

/// The symbols of Crockford's base32, by value.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The base32 form of `bytes`, five bits a symbol, the first bit first; the
/// last symbol is filled with zero bits.
fn base32(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut bits = 0u32;
    let mut held = 0;
    for &byte in bytes {
        bits = (bits << 8) | u32::from(byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            text.push(ALPHABET[(bits >> held) as usize & 31] as char);
        }
    }
    if held > 0 {
        text.push(ALPHABET[(bits << (5 - held)) as usize & 31] as char);
    }
    text
}

/// The value of one symbol, read without regard to case and with `O` as
/// `0`, `I` and `L` as `1`.
fn symbol(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|value| value as u8)
}

/// The bytes of a base32 text of symbols only, and whether the text was
/// clean: a whole number of bytes, with no bit set past the last one. A
/// text that is not was mistyped, or has characters missing or added.
fn unbase32(text: &str) -> Result<(Vec<u8>, bool), CodeError> {
    let mut bytes = Vec::with_capacity(text.len() * 5 / 8);
    let mut bits = 0u32;
    let mut held = 0;
    for c in text.chars() {
        let value = symbol(c).ok_or(CodeError::BadCharacter(c))?;
        bits = (bits << 5) | u32::from(value);
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
        }
    }
    let clean = held < 5 && bits & ((1 << held) - 1) == 0;
    Ok((bytes, clean))
}

impl fmt::Display for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PREFIX)?;
        let text = base32(&self.bytes());
        for (i, symbol) in text.chars().enumerate() {
            if i % 5 == 0 {
                f.write_str("-")?;
            }
            write!(f, "{symbol}")?;
        }
        Ok(())
    }
}

impl FromStr for PairingCode {
    type Err = CodeError;

    fn from_str(text: &str) -> Result<Self, CodeError> {
        // What is skipped is not kept, and no more is kept than the
        // longest code has.
        let mut kept = String::new();
        let mut too_long = false;
        for (count, c) in text.chars().filter(|&c| !skipped(c)).enumerate() {
            if count == LONGEST_TEXT {
                too_long = true;
                break;
            }
            kept.push(c);
        }
        let mut chars = kept.chars();
        let (Some(s), Some(b)) = (chars.next(), chars.next()) else {
            return Err(CodeError::NotACode);
        };
        let ours = s.eq_ignore_ascii_case(&'S') && b.eq_ignore_ascii_case(&'B');
        let Some(version) = chars.next() else {
            return Err(if ours {
                CodeError::TooShort
            } else {
                CodeError::NotACode
            });
        };
        let rest = chars.as_str();
        if !ours {
            // A mistyped S or B in front of a real code is a typo.
            return Err(if is_whole_code(rest) {
                CodeError::Mistyped
            } else {
                CodeError::NotACode
            });
        }
        if too_long {
            return Err(CodeError::TooLong);
        }
        match symbol(version) {
            Some(1) => {}
            // Another version in front of a real code of version 1 is a typo.
            Some(_) if is_whole_code(rest) => return Err(CodeError::Mistyped),
            Some(_) => return Err(CodeError::NewerVersion),
            None => return Err(CodeError::BadCharacter(version)),
        }
        let (bytes, clean) = unbase32(rest)?;
        PairingCode::from_bytes(&bytes, clean)
    }
}

/// Whether `c` is not read: `-`, the dashes and minus a phone's keyboard
/// makes of it, white space, and the characters of zero width.
fn skipped(c: char) -> bool {
    c == '-'
        || c.is_whitespace()
        || matches!(c, '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{200b}'..='\u{200d}')
}

/// Whether `text` is the base32 of a version 1 code whose check holds.
fn is_whole_code(text: &str) -> bool {
    matches!(
        unbase32(text),
        Ok((bytes, true)) if (SMALLEST_BODY + 4..=LARGEST).contains(&bytes.len()) && checked(&bytes)
    )
}

/// How a pairing ended, for the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingOutcome {
    /// The server paired the device under these names.
    Paired { person: String, device: String },
    /// The server did not pair the device.
    NotPaired(NotPairedReason),
    /// The server's bytes broke the pairing exchange.
    Failed(ProtocolError),
}

/// The device's end of a pairing, as a machine that does no input or
/// output. Its driver opens the one stream of a `spiegelbild-pair/1`
/// connection to the server whose key the code names, and carries bytes.
///
/// **Inputs:** the server's bytes on that stream ([`received`]), the end of
/// the server's side of it ([`ended`]).
///
/// **Outputs:** the bytes to send ([`take_bytes`]): the PairRequest, given
/// once, before any input; nothing after it, so the driver may end its own
/// side of the stream once they are written. And the [`outcome`], once
/// there is one.
///
/// **A driver MUST** take the bytes before it hands in any of the server's:
/// bytes of a server that talks before it was asked are a protocol error,
/// and the secret is then never given out.
///
/// The outcome is the server's first whole message; it stands, and nothing
/// after it is read: a server that said Paired has the device on its disk
/// for good.
///
/// [`received`]: DevicePairing::received
/// [`ended`]: DevicePairing::ended
/// [`take_bytes`]: DevicePairing::take_bytes
/// [`outcome`]: DevicePairing::outcome
pub struct DevicePairing {
    decoder: Decoder<PairingMessage>,
    /// The PairRequest, until it is taken.
    request: Vec<u8>,
    asked: bool,
    outcome: Option<PairingOutcome>,
}

impl DevicePairing {
    /// The pairing with the offer of `code`. The server's names are read
    /// within `limits.string`, and its frame's body within what the largest
    /// answer needs, two such names and their lengths, whatever
    /// `limits.frame_body` says: a server cannot make the device hold more.
    pub fn new(code: &PairingCode, limits: Limits) -> Self {
        let name = limits.string.min(varint::MAX as usize);
        let limits = Limits {
            frame_body: name
                .saturating_add(varint::shortest_len(name as u64))
                .saturating_mul(2),
            ..limits
        };
        let mut request = Vec::with_capacity(2 + 16);
        // Sixteen bytes and a one-byte length: no integer to refuse.
        let _ = PairingMessage::PairRequest(code.secret.clone()).encode(&mut request);
        DevicePairing {
            decoder: Decoder::pairing(limits),
            request,
            asked: false,
            outcome: None,
        }
    }

    /// The bytes to send: the PairRequest the first time, nothing after.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        if self.outcome.is_none() {
            self.asked = true;
        }
        std::mem::take(&mut self.request)
    }

    /// Bytes of the server, in pieces of any size.
    pub fn received(&mut self, bytes: &[u8]) {
        if self.outcome.is_some() || bytes.is_empty() {
            return;
        }
        if !self.asked {
            self.fail(ProtocolError::UnexpectedMessage);
            return;
        }
        let mut input = bytes;
        self.outcome = match self.decoder.next_message(&mut input) {
            Ok(None) => None,
            Ok(Some(PairingMessage::Paired { person, device })) => {
                Some(PairingOutcome::Paired { person, device })
            }
            Ok(Some(PairingMessage::NotPaired(reason))) => Some(PairingOutcome::NotPaired(reason)),
            Ok(Some(PairingMessage::PairRequest(_))) => {
                Some(PairingOutcome::Failed(ProtocolError::UnexpectedMessage))
            }
            Err(error) => Some(PairingOutcome::Failed(error)),
        };
    }

    /// The server's side of the stream ended (or the connection is gone).
    /// Without an outcome, the pairing failed.
    pub fn ended(&mut self) {
        if self.outcome.is_none() {
            self.fail(ProtocolError::EndedInFrame);
        }
    }

    /// How the pairing ended; `None` while it waits for the server.
    pub fn outcome(&self) -> Option<&PairingOutcome> {
        self.outcome.as_ref()
    }

    fn fail(&mut self, error: ProtocolError) {
        self.request.clear();
        self.outcome = Some(PairingOutcome::Failed(error));
    }
}

impl fmt::Debug for DevicePairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePairing")
            .field("request_taken", &self.asked)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// Something the server's driver is to do for its pairing machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingCommand {
    /// Look the secret up among the open offers, and if one has it, pair
    /// the device with it; answered with [`ServerPairing::answer`].
    LookUp(Secret),
    /// The bytes taken are all: write them, end the stream, close the
    /// connection. The last command.
    Done,
    /// End the connection with this error; nothing is sent. The last
    /// command.
    End(ProtocolError),
}

/// The driver's answer to [`PairingCommand::LookUp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookedUp {
    /// An open offer had the secret: it is used up, and the device is on
    /// the disk for good under these names.
    PairAs { person: String, device: String },
    /// No open offer has the secret (wrong, used or expired).
    NoSuchOffer,
}

/// Where the server's machine stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Reading the PairRequest.
    Reading,
    /// The secret is with the driver.
    LookingUp,
    /// `Done` or `End` is given; nothing more is read or sent.
    Over,
}

/// The server's end of a pairing, as a machine that does no input or
/// output. It knows no offer and compares no secret: that is the
/// registry's work, which the driver does on [`PairingCommand::LookUp`].
///
/// **Inputs:** the device's bytes on the stream it opened ([`received`]),
/// the end of the device's side of it ([`ended`]), the answer to the
/// look-up ([`answer`]).
///
/// **Outputs:** the bytes to send ([`take_bytes`]) and the commands
/// ([`next_command`]).
///
/// **A driver MUST** take every output after every input: [`take_bytes`],
/// and [`next_command`] until it gives `None`; answer the look-up once; and
/// carry out `Done` or `End`, after which the machine reads and sends
/// nothing.
///
/// **A driver may rely on:** one look-up at most, given only when the
/// device has sent exactly one whole PairRequest and nothing more. A device
/// that sends anything else (another type, a second message, a byte past
/// the request, more than the 16 bytes of a request's body) is ended with a
/// protocol error and nothing of it is looked up; one that sends more while
/// its secret is with the driver is ended too, and the answer, when it
/// comes, sends nothing. The machine holds at most one request's bytes.
///
/// [`received`]: ServerPairing::received
/// [`ended`]: ServerPairing::ended
/// [`answer`]: ServerPairing::answer
/// [`take_bytes`]: ServerPairing::take_bytes
/// [`next_command`]: ServerPairing::next_command
pub struct ServerPairing {
    decoder: Decoder<PairingMessage>,
    stage: Stage,
    commands: VecDeque<PairingCommand>,
    out: Vec<u8>,
}

/// The body of a PairRequest: the most a device may send in one frame.
const REQUEST_BODY: usize = 16;

impl ServerPairing {
    /// A pairing machine. Whatever `limits.frame_body` says, it reads a
    /// frame of the device of at most the 16 bytes of a PairRequest's body:
    /// no more can be a request, and no less may be, or it could never pair.
    pub fn new(limits: Limits) -> Self {
        let limits = Limits {
            frame_body: REQUEST_BODY,
            ..limits
        };
        ServerPairing {
            decoder: Decoder::pairing(limits),
            stage: Stage::Reading,
            commands: VecDeque::new(),
            out: Vec::new(),
        }
    }

    /// Bytes of the device, in pieces of any size. All are taken.
    pub fn received(&mut self, bytes: &[u8]) {
        match self.stage {
            Stage::Over => {}
            Stage::LookingUp if !bytes.is_empty() => self.end(ProtocolError::UnexpectedMessage),
            Stage::LookingUp => {}
            Stage::Reading => {
                let mut input = bytes;
                match self.decoder.next_message(&mut input) {
                    Ok(None) => {}
                    // A byte past the request: nothing is looked up.
                    Ok(Some(PairingMessage::PairRequest(_))) if !input.is_empty() => {
                        self.end(ProtocolError::UnexpectedMessage)
                    }
                    Ok(Some(PairingMessage::PairRequest(secret))) => {
                        self.stage = Stage::LookingUp;
                        self.commands.push_back(PairingCommand::LookUp(secret));
                    }
                    Ok(Some(_)) => self.end(ProtocolError::UnexpectedMessage),
                    Err(error) => self.end(error),
                }
            }
        }
    }

    /// The device's side of the stream ended. Before a whole request, the
    /// pairing is ended; after it, the device has said all it may.
    pub fn ended(&mut self) {
        if self.stage == Stage::Reading {
            self.end(ProtocolError::EndedInFrame);
        }
    }

    /// The answer to the look-up. One with no look-up out, or a second, is
    /// ignored.
    pub fn answer(&mut self, looked_up: LookedUp) {
        if self.stage != Stage::LookingUp {
            return;
        }
        let message = match looked_up {
            LookedUp::PairAs { person, device } => PairingMessage::Paired { person, device },
            LookedUp::NoSuchOffer => PairingMessage::NotPaired(NotPairedReason::NoSuchOffer),
        };
        match message.encode(&mut self.out) {
            Ok(()) => {
                self.stage = Stage::Over;
                self.commands.push_back(PairingCommand::Done);
            }
            // A name of 2^62 bytes or more: none that fits in memory.
            Err(EncodeError::IntegerTooLarge(len)) => self.end(ProtocolError::StringTooLong {
                len,
                limit: varint::MAX as usize,
            }),
        }
    }

    pub fn next_command(&mut self) -> Option<PairingCommand> {
        self.commands.pop_front()
    }

    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Ends the pairing with `error`; a look-up not yet taken is taken back.
    fn end(&mut self, error: ProtocolError) {
        self.stage = Stage::Over;
        self.commands.clear();
        self.out.clear();
        self.commands.push_back(PairingCommand::End(error));
    }
}

impl fmt::Debug for ServerPairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerPairing")
            .field("stage", &self.stage)
            .field("commands", &self.commands)
            .field("out", &self.out.len())
            .finish_non_exhaustive()
    }
}

/// CRC-32 (IEEE 802.3, the one of zlib and PNG) of `bytes`.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            // The reflected polynomial 0x04C11DB7.
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::crc32;

    #[test]
    fn the_crc_is_that_of_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }
}
