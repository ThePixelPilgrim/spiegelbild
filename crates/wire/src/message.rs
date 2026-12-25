//! The messages, their encoding and decoding.

use crate::limits::Limits;
use crate::varint::{self, Reader};

/// The 32 raw bytes of a content's hash (BLAKE3). No hashing is done here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

/// What was wrong with the bytes the other end sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// A field reaches past the end of its body.
    Truncated,
    /// The stream ended inside a frame, or, on a pairing, before the one
    /// message the receiver waits for.
    EndedInFrame,
    /// An integer is written in a longer form than it needs.
    NonMinimalInteger,
    /// A string is not UTF-8.
    NotUtf8,
    /// A message of a type this version does not know.
    UnknownType(u8),
    /// A body (or a frame) has bytes left over after its fields.
    TrailingBytes,
    /// A `count` names more entries than the rest of the body could hold.
    CountExceedsBody,
    /// An answer of a Want other than 0, 1 or 2.
    UnknownAnswer(u8),
    /// A reason of a Refusal other than 1 to 4, or of a NotPaired other
    /// than 1.
    UnknownReason(u8),
    /// A frame's body is longer than [`Limits::frame_body`].
    FrameTooLarge { len: u64, limit: usize },
    /// A string is longer than [`Limits::string`].
    StringTooLong { len: u64, limit: usize },
    /// An Offer or Want holds more pictures than [`Limits::offer`], or a
    /// Receipt more than [`Limits::unsettled`].
    TooManyPictures { count: u64, limit: usize },
    /// A Hello or Welcome with a version other than [`crate::VERSION`].
    UnsupportedVersion(u64),
    /// A Welcome whose limits cannot work together (see
    /// [`Limits::workable`]).
    UnworkableLimits,
    /// A message the receiver does not take in this state: anything before
    /// Hello (Welcome), a second Hello (Welcome), a message only the other
    /// side sends.
    UnexpectedMessage,
    /// An Offer whose `first` is not the next free number.
    WrongFirst { expected: u64, got: u64 },
    /// An Offer that would put more pictures than [`Limits::unsettled`] in
    /// play at once.
    TooManyUnsettled { limit: usize },
    /// One upload more than [`Limits::uploads`] side by side.
    TooManyUploads { limit: usize },
    /// An upload stream for a picture whose Want did not say send, or for
    /// one that already has its upload.
    UnexpectedUpload { picture: u64 },
    /// An upload stream whose `from` is not the one the Want named.
    WrongFrom { picture: u64, wanted: u64, got: u64 },
    /// A GivenUp, Receipt or Refusal for a number that was never offered.
    UnofferedPicture { picture: u64 },
    /// An upload stream with more bytes than the content has.
    ContentTooLong { picture: u64 },
    /// A Want whose `first` and count are not those of the oldest Offer
    /// still without its Want, or one with no such Offer.
    UnexpectedWant { first: u64, count: u64 },
    /// A Want that says send from a byte beyond the content's size.
    FromBeyondSize { picture: u64, from: u64, size: u64 },
}

/// A part of a sentence in plain words, without a capital and a full stop,
/// so that it can stand after a colon and be sent as a close reason.
impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ProtocolError as E;
        match self {
            E::Truncated => f.write_str("a message was cut short"),
            E::EndedInFrame => f.write_str("the stream ended in the middle of a message"),
            E::NonMinimalInteger => {
                f.write_str("a number was written in a longer form than it needs")
            }
            E::NotUtf8 => f.write_str("a text was not UTF-8"),
            E::UnknownType(kind) => write!(f, "a message of an unknown kind ({kind}) came"),
            E::TrailingBytes => f.write_str("a message had bytes left over at its end"),
            E::CountExceedsBody => f.write_str("a message named more entries than it holds"),
            E::UnknownAnswer(answer) => write!(f, "an answer to an offer was unknown ({answer})"),
            E::UnknownReason(reason) => write!(f, "a reason was unknown ({reason})"),
            E::FrameTooLarge { len, limit } => {
                write!(
                    f,
                    "a message of {len} bytes came, more than the {limit} allowed"
                )
            }
            E::StringTooLong { len, limit } => {
                write!(
                    f,
                    "a text of {len} bytes came, more than the {limit} allowed"
                )
            }
            E::TooManyPictures { count, limit } => {
                write!(
                    f,
                    "a message named {count} pictures, more than the {limit} allowed"
                )
            }
            E::UnsupportedVersion(version) => {
                write!(
                    f,
                    "the other side speaks version {version}, which this one does not"
                )
            }
            E::UnworkableLimits => f.write_str("the limits the server gave cannot work together"),
            E::UnexpectedMessage => f.write_str("a message came that was not expected then"),
            E::WrongFirst { expected, got } => {
                write!(
                    f,
                    "an offer began at picture {got}, not at the next one, {expected}"
                )
            }
            E::TooManyUnsettled { limit } => {
                write!(
                    f,
                    "more than {limit} pictures were offered without an answer"
                )
            }
            E::TooManyUploads { limit } => {
                write!(f, "more than {limit} uploads were sent side by side")
            }
            E::UnexpectedUpload { picture } => {
                write!(f, "picture {picture} was sent without being asked for")
            }
            E::WrongFrom {
                picture,
                wanted,
                got,
            } => write!(
                f,
                "picture {picture} was sent from byte {got}, not from byte {wanted} as asked"
            ),
            E::UnofferedPicture { picture } => {
                write!(f, "picture {picture} was named but never offered")
            }
            E::ContentTooLong { picture } => {
                write!(f, "picture {picture} was sent with more bytes than it has")
            }
            E::UnexpectedWant { first, count } => write!(
                f,
                "an answer came for {count} pictures from picture {first}, which wait for none"
            ),
            E::FromBeyondSize {
                picture,
                from,
                size,
            } => write!(
                f,
                "picture {picture} was asked for from byte {from}, beyond its {size} bytes"
            ),
        }
    }
}

/// A message could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// An integer field (or the zigzag form of `reported`) is not below 2^62.
    IntegerTooLarge(u64),
}

/// Device to server: the first message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: u64,
}

/// Server to device: the answer to Hello, with the limits of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    pub version: u64,
    pub limits: Limits,
}

/// One picture of an Offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub hash: Hash,
    pub size: u64,
    /// Seconds since 1970 as the phone reports them; may be negative.
    pub reported: i64,
    pub album: String,
    pub name: String,
}

/// Device to server: pictures numbered `first`, `first + 1`, ...
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub first: u64,
    pub pictures: Vec<Offered>,
}

/// The server's answer for one offered picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Stored already; send nothing.
    Stored,
    /// Send, beginning at byte `from`.
    Send { from: u64 },
    /// Busy; offer again later.
    Busy,
}

/// Server to device: one answer per picture of the Offer with this `first`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    pub first: u64,
    pub answers: Vec<Answer>,
}

/// Server to device: these pictures are archived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub pictures: Vec<u64>,
}

/// Why the server refused a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// `1`: the bytes did not match the hash; offer again.
    Mismatch,
    /// `2`: cannot be archived under this album and name.
    CannotArchive,
    /// `3`: busy; offer again later.
    Busy,
    /// `4`: the server could not do it now; offer again later.
    NotNow,
}

/// Server to device: a picture is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub picture: u64,
    pub reason: Reason,
}

/// Device to server: the device gives the picture up; it will not finish
/// its upload on this connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenUp {
    pub picture: u64,
}

/// A control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Welcome(Welcome),
    Offer(Offer),
    Want(Want),
    Receipt(Receipt),
    Refusal(Refusal),
    GivenUp(GivenUp),
}

const HELLO: u8 = 0x01;
const WELCOME: u8 = 0x02;
const OFFER: u8 = 0x10;
const WANT: u8 = 0x11;
const RECEIPT: u8 = 0x12;
const REFUSAL: u8 = 0x13;
const GIVEN_UP: u8 = 0x14;

/// The fewest bytes of one offered picture: the hash and four one-byte fields.
const SMALLEST_OFFERED: usize = 32 + 4;

/// The zigzag form of a signed number: 0, -1, 1, -2, ... become 0, 1, 2, 3, ...
pub(crate) fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

impl Reason {
    fn byte(self) -> u8 {
        match self {
            Reason::Mismatch => 1,
            Reason::CannotArchive => 2,
            Reason::Busy => 3,
            Reason::NotNow => 4,
        }
    }
}

impl Message {
    /// Appends the message's bytes (type, body length, body) to `out`.
    /// On an error `out` is left as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        encode_frame(out, self.type_byte(), |out| self.encode_body(out))
    }

    fn type_byte(&self) -> u8 {
        match self {
            Message::Hello(_) => HELLO,
            Message::Welcome(_) => WELCOME,
            Message::Offer(_) => OFFER,
            Message::Want(_) => WANT,
            Message::Receipt(_) => RECEIPT,
            Message::Refusal(_) => REFUSAL,
            Message::GivenUp(_) => GIVEN_UP,
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Message::Hello(Hello { version }) => varint::put(out, *version),
            Message::Welcome(Welcome { version, limits }) => {
                varint::put(out, *version)?;
                for limit in [
                    limits.frame_body,
                    limits.string,
                    limits.offer,
                    limits.unsettled,
                    limits.uploads,
                ] {
                    varint::put(out, limit as u64)?;
                }
                Ok(())
            }
            Message::Offer(offer) => {
                varint::put(out, offer.first)?;
                varint::put(out, offer.pictures.len() as u64)?;
                for picture in &offer.pictures {
                    out.extend_from_slice(&picture.hash.0);
                    varint::put(out, picture.size)?;
                    varint::put(out, zigzag(picture.reported))?;
                    varint::put_string(out, &picture.album)?;
                    varint::put_string(out, &picture.name)?;
                }
                Ok(())
            }
            Message::Want(want) => {
                varint::put(out, want.first)?;
                varint::put(out, want.answers.len() as u64)?;
                for answer in &want.answers {
                    match answer {
                        Answer::Stored => out.push(0),
                        Answer::Send { from } => {
                            out.push(1);
                            varint::put(out, *from)?;
                        }
                        Answer::Busy => out.push(2),
                    }
                }
                Ok(())
            }
            Message::Receipt(receipt) => {
                varint::put(out, receipt.pictures.len() as u64)?;
                for &picture in &receipt.pictures {
                    varint::put(out, picture)?;
                }
                Ok(())
            }
            Message::GivenUp(GivenUp { picture }) => varint::put(out, *picture),
            Message::Refusal(refusal) => {
                varint::put(out, refusal.picture)?;
                out.push(refusal.reason.byte());
                Ok(())
            }
        }
    }

    /// Decodes one message from `frame`, which holds exactly one whole
    /// message: type, body length, body.
    pub fn decode(frame: &[u8], limits: &Limits) -> Result<Message, ProtocolError> {
        let mut reader = Reader::new(frame);
        let kind = reader.byte()?;
        let len = frame_len(reader.int()?, limits)?;
        let body = reader.bytes(len)?;
        if reader.remaining() > 0 {
            return Err(ProtocolError::TrailingBytes);
        }
        decode_body(kind, body, limits)
    }
}

/// Appends a frame of type `kind` whose body `body` writes: type, body
/// length, body. On an error `out` is left as it was.
pub(crate) fn encode_frame(
    out: &mut Vec<u8>,
    kind: u8,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    let start = out.len();
    let result = (|| {
        out.push(kind);
        let length_at = out.len();
        body(out)?;
        // The body is written; its length goes in front of it.
        let body_len = out.len() - length_at;
        varint::put(out, body_len as u64)?;
        let length_len = out.len() - length_at - body_len;
        out[length_at..].rotate_right(length_len);
        Ok(())
    })();
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// A frame's body length, refused if over the limit.
pub(crate) fn frame_len(len: u64, limits: &Limits) -> Result<usize, ProtocolError> {
    if len > limits.frame_body as u64 {
        return Err(ProtocolError::FrameTooLarge {
            len,
            limit: limits.frame_body,
        });
    }
    Ok(len as usize)
}

/// Decodes the body of a message of type `kind`.
pub(crate) fn decode_body(
    kind: u8,
    body: &[u8],
    limits: &Limits,
) -> Result<Message, ProtocolError> {
    let mut reader = Reader::new(body);
    let message = match kind {
        HELLO => Message::Hello(Hello {
            version: reader.int()?,
        }),
        WELCOME => {
            let version = reader.int()?;
            // A limit too large for this machine's `usize` is as good as none.
            let mut limit = || {
                reader
                    .int()
                    .map(|value| usize::try_from(value).unwrap_or(usize::MAX))
            };
            Message::Welcome(Welcome {
                version,
                limits: Limits {
                    frame_body: limit()?,
                    string: limit()?,
                    offer: limit()?,
                    unsettled: limit()?,
                    uploads: limit()?,
                },
            })
        }
        OFFER => {
            let first = reader.int()?;
            let count = reader.count(SMALLEST_OFFERED, limits.offer)?;
            let mut pictures = Vec::with_capacity(count);
            for _ in 0..count {
                let hash = reader.bytes(32)?;
                let mut raw = [0; 32];
                raw.copy_from_slice(hash);
                pictures.push(Offered {
                    hash: Hash(raw),
                    size: reader.int()?,
                    reported: unzigzag(reader.int()?),
                    album: reader.string(limits.string)?,
                    name: reader.string(limits.string)?,
                });
            }
            Message::Offer(Offer { first, pictures })
        }
        WANT => {
            let first = reader.int()?;
            let count = reader.count(1, limits.offer)?;
            let mut answers = Vec::with_capacity(count);
            for _ in 0..count {
                answers.push(match reader.byte()? {
                    0 => Answer::Stored,
                    1 => Answer::Send {
                        from: reader.int()?,
                    },
                    2 => Answer::Busy,
                    other => return Err(ProtocolError::UnknownAnswer(other)),
                });
            }
            Message::Want(Want { first, answers })
        }
        RECEIPT => {
            let count = reader.count(1, limits.unsettled)?;
            let mut pictures = Vec::with_capacity(count);
            for _ in 0..count {
                pictures.push(reader.int()?);
            }
            Message::Receipt(Receipt { pictures })
        }
        REFUSAL => {
            let picture = reader.int()?;
            let reason = match reader.byte()? {
                1 => Reason::Mismatch,
                2 => Reason::CannotArchive,
                3 => Reason::Busy,
                4 => Reason::NotNow,
                other => return Err(ProtocolError::UnknownReason(other)),
            };
            Message::Refusal(Refusal { picture, reason })
        }
        GIVEN_UP => Message::GivenUp(GivenUp {
            picture: reader.int()?,
        }),
        other => return Err(ProtocolError::UnknownType(other)),
    };
    if reader.remaining() > 0 {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(message)
}

/// The start of an upload stream: the picture's number and the first byte
/// of the content that follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadHeader {
    pub picture: u64,
    pub from: u64,
}

impl UploadHeader {
    /// Appends the header's bytes to `out`. On an error `out` is left as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();
        let result = varint::put(out, self.picture).and_then(|()| varint::put(out, self.from));
        if result.is_err() {
            out.truncate(start);
        }
        result
    }
}
