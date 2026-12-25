//! Bytes in pieces of any size to messages, within limits.

use std::fmt;
use std::marker::PhantomData;

use crate::limits::Limits;
use crate::message::{Message, ProtocolError, UploadHeader, frame_len};
use crate::pairing::PairingMessage;
use crate::varint::{self, Parsed};

/// A set of message types a [`Decoder`] reads: [`Message`], those of a sync
/// connection, or [`PairingMessage`], those of a pairing connection. A type
/// of the other set is unknown to it.
pub trait Messages: sealed::Body {}

impl Messages for Message {}
impl Messages for PairingMessage {}

pub(crate) mod sealed {
    use crate::limits::Limits;
    use crate::message::ProtocolError;

    pub trait Body: Sized {
        /// Decodes the body of a message of type `kind`.
        fn decode_body(kind: u8, body: &[u8], limits: &Limits) -> Result<Self, ProtocolError>;
    }
}

use sealed::Body;

impl Body for Message {
    fn decode_body(kind: u8, body: &[u8], limits: &Limits) -> Result<Self, ProtocolError> {
        crate::message::decode_body(kind, body, limits)
    }
}

/// The most bytes of a frame's head: the type and an 8-byte length.
const HEAD: usize = 9;

/// Reads control messages from the bytes of a stream, fed in pieces of any
/// size. It holds at most one unfinished frame. After an error it gives that
/// error again on every call.
///
/// Which messages it reads is chosen by who makes it: [`Decoder::new`] reads
/// those of a sync connection, [`Decoder::pairing`] those of a pairing
/// connection; each refuses the types of the other as unknown.
pub struct Decoder<M: Messages = Message> {
    limits: Limits,
    /// The bytes of a head not yet complete.
    head: [u8; HEAD],
    head_len: usize,
    /// The type and body length of the frame whose body is being read.
    frame: Option<(u8, usize)>,
    /// The bytes of that body so far.
    body: Vec<u8>,
    failed: Option<ProtocolError>,
    messages: PhantomData<fn() -> M>,
}

/// The bytes of a frame not yet whole are shown by their count only: on a
/// pairing connection they may be part of a secret.
impl<M: Messages> fmt::Debug for Decoder<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("limits", &self.limits)
            .field("head_len", &self.head_len)
            .field("frame", &self.frame)
            .field("body_len", &self.body.len())
            .field("failed", &self.failed)
            .finish()
    }
}

impl Decoder<Message> {
    /// A decoder of the messages of a sync connection.
    pub fn new(limits: Limits) -> Self {
        Decoder::of(limits)
    }
}

impl Decoder<PairingMessage> {
    /// A decoder of the messages of a pairing connection.
    pub fn pairing(limits: Limits) -> Self {
        Decoder::of(limits)
    }
}

impl<M: Messages> Decoder<M> {
    fn of(limits: Limits) -> Self {
        Decoder {
            limits,
            head: [0; HEAD],
            head_len: 0,
            frame: None,
            body: Vec::new(),
            failed: None,
            messages: PhantomData,
        }
    }

    /// From the next frame on, reads under `limits`. Bytes already taken
    /// are kept: a frame whose length is read already keeps its length.
    pub(crate) fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Reads from `input` until one message is complete and returns it, with
    /// `input` advanced past its last byte. Returns `None` when all of
    /// `input` is taken and no message is complete; its bytes are kept.
    pub fn next_message(&mut self, input: &mut &[u8]) -> Result<Option<M>, ProtocolError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.step(input);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    fn step(&mut self, input: &mut &[u8]) -> Result<Option<M>, ProtocolError> {
        loop {
            let Some((kind, len)) = self.frame else {
                if input.is_empty() {
                    return Ok(None);
                }
                let take = input.len().min(HEAD - self.head_len);
                let had = self.head_len;
                self.head[had..had + take].copy_from_slice(&input[..take]);
                let available = had + take;
                match varint::parse(&self.head[1..available])? {
                    Parsed::Incomplete => {
                        self.head_len = available;
                        *input = &input[take..];
                    }
                    Parsed::Done(len, used) => {
                        *input = &input[1 + used - had..];
                        self.head_len = 0;
                        let len = frame_len(len, &self.limits)?;
                        self.frame = Some((self.head[0], len));
                    }
                }
                continue;
            };
            if self.body.is_empty() && input.len() >= len {
                // The whole body is in this piece: read it where it lies.
                let (body, rest) = input.split_at(len);
                *input = rest;
                self.frame = None;
                return M::decode_body(kind, body, &self.limits).map(Some);
            }
            if self.body.is_empty() {
                self.body.reserve_exact(len);
            }
            let take = input.len().min(len - self.body.len());
            self.body.extend_from_slice(&input[..take]);
            *input = &input[take..];
            if self.body.len() < len {
                return Ok(None);
            }
            self.frame = None;
            let message = M::decode_body(kind, &self.body, &self.limits);
            self.body.clear();
            return message.map(Some);
        }
    }

    /// The stream has ended: an error if it ended inside a frame.
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.head_len > 0 || self.frame.is_some() {
            return Err(ProtocolError::EndedInFrame);
        }
        Ok(())
    }
}

/// The most bytes of an upload header: two 8-byte integers.
const UPLOAD_HEAD: usize = 16;

/// Reads the header of an upload stream (the picture's number and `from`)
/// from pieces of any size. After an error it gives that error again.
#[derive(Debug, Default)]
pub struct UploadHeaderReader {
    bytes: [u8; UPLOAD_HEAD],
    len: usize,
    state: Option<Result<UploadHeader, ProtocolError>>,
}

impl UploadHeaderReader {
    pub fn new() -> Self {
        UploadHeaderReader::default()
    }

    /// Feeds one piece. Returns `None` while the header is not whole. Once
    /// it is, gives the header and the rest of the piece, which is content;
    /// every piece fed after that is given back whole, as content.
    pub fn feed<'a>(
        &mut self,
        piece: &'a [u8],
    ) -> Result<Option<(UploadHeader, &'a [u8])>, ProtocolError> {
        match self.state {
            Some(Ok(header)) => return Ok(Some((header, piece))),
            Some(Err(ref error)) => return Err(error.clone()),
            None => {}
        }
        let had = self.len;
        let take = piece.len().min(UPLOAD_HEAD - had);
        self.bytes[had..had + take].copy_from_slice(&piece[..take]);
        let available = had + take;
        match read_two(&self.bytes[..available]) {
            Ok(None) => {
                self.len = available;
                Ok(None)
            }
            Ok(Some((header, used))) => {
                self.state = Some(Ok(header));
                Ok(Some((header, &piece[used - had..])))
            }
            Err(error) => {
                self.state = Some(Err(error.clone()));
                Err(error)
            }
        }
    }
}

/// Reads two integers from the start of `bytes`: the header and the bytes it took.
fn read_two(bytes: &[u8]) -> Result<Option<(UploadHeader, usize)>, ProtocolError> {
    let Parsed::Done(picture, first) = varint::parse(bytes)? else {
        return Ok(None);
    };
    let Parsed::Done(from, second) = varint::parse(&bytes[first..])? else {
        return Ok(None);
    };
    Ok(Some((UploadHeader { picture, from }, first + second)))
}
