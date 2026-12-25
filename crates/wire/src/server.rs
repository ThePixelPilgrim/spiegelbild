//! The server's end of the talk: a machine that does no input or output.

use std::collections::{BTreeMap, VecDeque};

use crate::VERSION;
use crate::decoder::{Decoder, UploadHeaderReader};
use crate::limits::Limits;
use crate::message::{
    Answer, Hash, Hello, Message, Offer, ProtocolError, Reason, Receipt, Refusal, UploadHeader,
    Want, Welcome,
};

/// Something the driver is to do for the machine. Every command but
/// `LetGo`, `StopReading` and `End` waits for its [`Outcome`], given with
/// [`ServerSession::answer`] under the command's `picture`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// What the archive holds of this content, read without opening it.
    /// Answered with [`Outcome::Found`].
    LookUp { picture: u64, hash: Hash, size: u64 },
    /// Open the content for receiving and say from which byte it goes on.
    /// Answered with [`Outcome::Began`].
    Begin { picture: u64, hash: Hash, size: u64 },
    /// The content `picture` received is whole: store it if its bytes match
    /// its hash. Answered with [`Outcome::Finished`].
    Finish { picture: u64 },
    /// Make the picture's entries for a stored content. Answered with
    /// [`Outcome::Filed`].
    Archive {
        picture: u64,
        hash: Hash,
        album: String,
        name: String,
        reported: i64,
    },
    /// Let go of the content being received for `picture`; the bytes
    /// received so far stay on the disk. No answer.
    LetGo { picture: u64 },
    /// Stop reading the upload stream `stream`; the machine has forgotten
    /// it. No answer.
    StopReading { stream: u64 },
    /// End the connection with this error. The last command but `LetGo`s
    /// for answers still outstanding. No answer.
    End(ProtocolError),
}

/// Bytes of an upload stream to append to the content being received for
/// `picture`: a part of the very slice the driver handed in. Answered with
/// [`Outcome::Wrote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write<'a> {
    pub picture: u64,
    pub bytes: &'a [u8],
}

/// The answer to [`Command::LookUp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    Stored,
    /// Not stored; this many of its first bytes are received.
    Received(u64),
    Busy,
    Failed,
}

/// The answer to [`Command::Begin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Began {
    /// Open, standing at this byte; the driver holds it until `Finish` or
    /// `LetGo`.
    Ready(u64),
    AlreadyStored,
    /// Another sender holds it.
    Busy,
    Failed,
}

/// The answer to a [`Write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrote {
    Ok,
    Failed,
}

/// The answer to [`Command::Finish`]. In every case the driver holds the
/// content no longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finished {
    Stored,
    /// The bytes did not match the hash; they are discarded.
    Mismatch,
    Failed,
}

/// The answer to [`Command::Archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filed {
    /// The entries are on the disk for good.
    Archived,
    /// The picture cannot be archived under its album and name.
    CannotArchive,
    Failed,
}

/// The result of a command, given to [`ServerSession::answer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Found(Found),
    Began(Began),
    Wrote(Wrote),
    Finished(Finished),
    Filed(Filed),
}

/// The server's end of one connection, as a machine that does no input or
/// output. Its driver hands in what arrived and carries out what it asks.
///
/// **Inputs:** bytes of the control stream ([`control_bytes`]); an upload
/// stream opened, its bytes, its end, its reset ([`upload_open`],
/// [`upload_bytes`], [`upload_end`], [`upload_reset`]), under a number the
/// driver gives each stream and never gives again; the [`Outcome`] of a
/// command ([`answer`]); the connection gone ([`gone`]).
///
/// **Outputs:** after every input the driver takes [`take_bytes`] (to send
/// on the control stream) and [`next_command`] until it gives `None`.
/// Writes do not go through the queue: [`upload_bytes`] gives them, as a
/// part of the slice handed in, so that no content byte is copied.
///
/// **What a driver may rely on:**
/// - At most one command or write per picture is unanswered at a time, so
///   a picture's number matches an outcome to its command.
/// - Bytes of an upload stream are taken only when they can go to the
///   disk: [`upload_bytes`] advances its input past what it took and leaves
///   the rest. It takes the stream's header and nothing after it until
///   `Begin` is answered, and nothing while a write of the stream is
///   unanswered; the bytes not taken are to be handed in again after the
///   answer. Bytes of a stream the machine does not know (never opened,
///   stopped, or after the session ended) are taken and dropped.
/// - After `End` or [`gone`] nothing is sent and nothing is commanded but a
///   `LetGo` for a content the driver may still hold, once its outstanding
///   `Begin` or write is answered.
///
/// **What a driver must keep to:**
/// - Answer every command but `LetGo`, `StopReading` and `End`, and every
///   write, exactly once, in any order between pictures; writes of one
///   content in the order they were given.
/// - Hand in the end of an upload stream only after all its bytes were
///   taken; its reset at any time.
/// - Keep a content it opened (`Began::Ready`) until `Finish` or `LetGo`
///   for that picture.
///
/// Memory is bounded by the [`Limits`]: per unsettled picture its hash,
/// size, album, name, reported time and state, nothing that grows with a
/// content.
///
/// [`control_bytes`]: ServerSession::control_bytes
/// [`upload_open`]: ServerSession::upload_open
/// [`upload_bytes`]: ServerSession::upload_bytes
/// [`upload_end`]: ServerSession::upload_end
/// [`upload_reset`]: ServerSession::upload_reset
/// [`answer`]: ServerSession::answer
/// [`gone`]: ServerSession::gone
/// [`take_bytes`]: ServerSession::take_bytes
/// [`next_command`]: ServerSession::next_command
#[derive(Debug)]
pub struct ServerSession {
    limits: Limits,
    decoder: Decoder,
    welcomed: bool,
    /// The number the next Offer's `first` must be.
    next_picture: u64,
    /// The Offers whose Want is not sent: `first` and count, in order.
    offers: VecDeque<(u64, u64)>,
    pictures: BTreeMap<u64, Picture>,
    streams: BTreeMap<u64, Stream>,
    commands: VecDeque<Command>,
    out: Vec<u8>,
    /// Pictures archived since the last message, for one Receipt.
    receipt: Vec<u64>,
    closed: bool,
}

#[derive(Debug)]
struct Picture {
    hash: Hash,
    size: u64,
    reported: i64,
    album: String,
    name: String,
    /// The answer of the Want, once the look-up has decided it.
    answer: Option<Answer>,
    want_sent: bool,
    state: State,
}

#[derive(Debug)]
enum State {
    LookingUp,
    /// Nothing to do until its Want is sent.
    Decided,
    /// Wanted from `from`; no upload stream yet.
    Wanted {
        from: u64,
    },
    Beginning {
        stream: u64,
        from: u64,
        ended: bool,
    },
    Receiving {
        stream: u64,
        /// The offset of the next byte.
        next: u64,
        writing: bool,
        ended: bool,
    },
    Finishing,
    Archiving,
    /// Settled before its Want went out; its Receipt (`None`) or Refusal
    /// waits for the Want.
    Settled(Option<Reason>),
    /// The device or the connection ended the picture while a command for it
    /// was unanswered. An answer of `Began::Ready` or a write's answer is
    /// followed by `LetGo`; any answer removes it.
    Abandoned,
}

#[derive(Debug)]
struct Stream {
    header: UploadHeaderReader,
    picture: Option<u64>,
}

impl ServerSession {
    pub fn new(limits: Limits) -> Self {
        ServerSession {
            limits,
            decoder: Decoder::new(limits),
            welcomed: false,
            next_picture: 0,
            offers: VecDeque::new(),
            pictures: BTreeMap::new(),
            streams: BTreeMap::new(),
            commands: VecDeque::new(),
            out: Vec::new(),
            receipt: Vec::new(),
            closed: false,
        }
    }

    /// Bytes that arrived on the control stream, in pieces of any size.
    pub fn control_bytes(&mut self, mut bytes: &[u8]) {
        while !self.closed {
            match self.decoder.next_message(&mut bytes) {
                Ok(Some(message)) => self.on_message(message),
                Ok(None) => break,
                Err(error) => self.close(Some(error)),
            }
        }
    }

    /// The device opened the upload stream `stream`.
    pub fn upload_open(&mut self, stream: u64) {
        if self.closed || self.streams.contains_key(&stream) {
            return;
        }
        if self.streams.len() >= self.limits.uploads {
            let limit = self.limits.uploads;
            return self.close(Some(ProtocolError::TooManyUploads { limit }));
        }
        self.streams.insert(
            stream,
            Stream {
                header: UploadHeaderReader::new(),
                picture: None,
            },
        );
    }

    /// Bytes that arrived on an upload stream. Advances `input` past the
    /// bytes taken; gives the write to carry out, if any.
    pub fn upload_bytes<'a>(&mut self, stream: u64, input: &mut &'a [u8]) -> Option<Write<'a>> {
        let piece = *input;
        if self.closed {
            *input = &[];
            return None;
        }
        let Some(open) = self.streams.get_mut(&stream) else {
            *input = &[];
            return None;
        };
        let Some(number) = open.picture else {
            return match open.header.feed(piece) {
                Ok(None) => {
                    *input = &[];
                    None
                }
                Ok(Some((header, rest))) => {
                    *input = rest;
                    self.on_header(stream, header);
                    None
                }
                Err(error) => {
                    *input = &[];
                    self.close(Some(error));
                    None
                }
            };
        };
        let Some(picture) = self.pictures.get_mut(&number) else {
            *input = &[];
            return None;
        };
        let size = picture.size;
        let State::Receiving { next, writing, .. } = &mut picture.state else {
            return None;
        };
        if *writing || piece.is_empty() {
            return None;
        }
        if piece.len() as u64 > size - *next {
            *input = &[];
            self.close(Some(ProtocolError::ContentTooLong { picture: number }));
            return None;
        }
        *next += piece.len() as u64;
        *writing = true;
        *input = &[];
        Some(Write {
            picture: number,
            bytes: piece,
        })
    }

    /// The upload stream ended: all its bytes were taken.
    pub fn upload_end(&mut self, stream: u64) {
        if self.closed {
            return;
        }
        let Some(Stream {
            picture: Some(number),
            ..
        }) = self.streams.remove(&stream)
        else {
            return;
        };
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        match &mut picture.state {
            State::Beginning { ended, .. }
            | State::Receiving {
                writing: true,
                ended,
                ..
            } => *ended = true,
            State::Receiving { writing: false, .. } => self.content_ended(number),
            _ => {}
        }
    }

    /// The device reset the upload stream.
    pub fn upload_reset(&mut self, stream: u64) {
        if self.closed {
            return;
        }
        let Some(Stream {
            picture: Some(number),
            ..
        }) = self.streams.remove(&stream)
        else {
            return;
        };
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        match picture.state {
            State::Beginning { .. } | State::Receiving { writing: true, .. } => {
                picture.state = State::Abandoned;
                let abandoned = self
                    .pictures
                    .values()
                    .filter(|p| matches!(p.state, State::Abandoned))
                    .count();
                if abandoned > self.limits.uploads {
                    let limit = self.limits.uploads;
                    self.close(Some(ProtocolError::TooManyUploads { limit }));
                }
            }
            State::Receiving { writing: false, .. } => {
                self.pictures.remove(&number);
                self.commands.push_back(Command::LetGo { picture: number });
            }
            _ => {}
        }
    }

    /// The outcome of the command (or write) for `picture`.
    pub fn answer(&mut self, number: u64, outcome: Outcome) {
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        if let State::Abandoned = picture.state {
            self.pictures.remove(&number);
            if let Outcome::Began(Began::Ready(_)) | Outcome::Wrote(_) = outcome {
                self.commands.push_back(Command::LetGo { picture: number });
            }
            return;
        }
        match (&mut picture.state, outcome) {
            (State::LookingUp, Outcome::Found(found)) => {
                picture.answer = Some(match found {
                    Found::Stored => Answer::Stored,
                    Found::Received(from) if from <= picture.size => Answer::Send { from },
                    Found::Received(_) | Found::Busy | Found::Failed => Answer::Busy,
                });
                picture.state = State::Decided;
                if let Some(Answer::Stored) = picture.answer {
                    self.archive(number);
                }
                self.send_wants();
            }
            (
                &mut State::Beginning {
                    stream,
                    from,
                    ended,
                },
                Outcome::Began(began),
            ) => match began {
                Began::Ready(at) if at == from => {
                    picture.state = State::Receiving {
                        stream,
                        next: from,
                        writing: false,
                        ended,
                    };
                    if ended {
                        self.content_ended(number);
                    }
                }
                Began::Ready(_) => {
                    self.commands.push_back(Command::LetGo { picture: number });
                    self.stop(stream);
                    self.settle(number, Some(Reason::Busy));
                }
                Began::Busy => {
                    self.stop(stream);
                    self.settle(number, Some(Reason::Busy));
                }
                Began::AlreadyStored => {
                    self.stop(stream);
                    self.archive(number);
                }
                Began::Failed => {
                    self.stop(stream);
                    self.settle(number, Some(Reason::NotNow));
                }
            },
            (
                State::Receiving {
                    stream,
                    writing: writing @ true,
                    ended,
                    ..
                },
                Outcome::Wrote(wrote),
            ) => match wrote {
                Wrote::Ok => {
                    *writing = false;
                    if *ended {
                        self.content_ended(number);
                    }
                }
                Wrote::Failed => {
                    let stream = *stream;
                    self.commands.push_back(Command::LetGo { picture: number });
                    self.stop(stream);
                    self.settle(number, Some(Reason::NotNow));
                }
            },
            (State::Finishing, Outcome::Finished(finished)) => match finished {
                Finished::Stored => self.archive(number),
                Finished::Mismatch => self.settle(number, Some(Reason::Mismatch)),
                Finished::Failed => self.settle(number, Some(Reason::NotNow)),
            },
            (State::Archiving, Outcome::Filed(filed)) => match filed {
                Filed::Archived => self.settle(number, None),
                Filed::CannotArchive => self.settle(number, Some(Reason::CannotArchive)),
                Filed::Failed => self.settle(number, Some(Reason::NotNow)),
            },
            // An outcome that does not fit the state: a driver's mistake.
            _ => {}
        }
    }

    /// The connection is gone.
    pub fn gone(&mut self) {
        self.close(None);
    }

    /// The next command to carry out.
    pub fn next_command(&mut self) -> Option<Command> {
        self.commands.pop_front()
    }

    /// The bytes to send on the control stream; empty when there are none.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        self.flush_receipt();
        std::mem::take(&mut self.out)
    }

    fn on_message(&mut self, message: Message) {
        match (self.welcomed, message) {
            (false, Message::Hello(Hello { version })) if version == VERSION => {
                self.welcomed = true;
                self.send(&Message::Welcome(Welcome { version: VERSION }));
            }
            (false, Message::Hello(Hello { version })) => {
                self.close(Some(ProtocolError::UnsupportedVersion(version)));
            }
            (true, Message::Offer(offer)) => self.on_offer(offer),
            _ => self.close(Some(ProtocolError::UnexpectedMessage)),
        }
    }

    fn on_offer(&mut self, offer: Offer) {
        if offer.first != self.next_picture {
            let expected = self.next_picture;
            return self.close(Some(ProtocolError::WrongFirst {
                expected,
                got: offer.first,
            }));
        }
        let count = offer.pictures.len();
        let unsettled = self
            .pictures
            .values()
            .filter(|p| !matches!(p.state, State::Abandoned))
            .count();
        // An empty Offer waiting behind another counts too, so that the
        // queue of Offers is bounded.
        if unsettled + count > self.limits.unsettled || self.offers.len() >= self.limits.unsettled {
            let limit = self.limits.unsettled;
            return self.close(Some(ProtocolError::TooManyUnsettled { limit }));
        }
        // `first` is the count of pictures offered before; it cannot come
        // near 2^62.
        self.next_picture = offer.first.saturating_add(count as u64);
        self.offers.push_back((offer.first, count as u64));
        for (number, offered) in (offer.first..).zip(offer.pictures) {
            self.commands.push_back(Command::LookUp {
                picture: number,
                hash: offered.hash,
                size: offered.size,
            });
            self.pictures.insert(
                number,
                Picture {
                    hash: offered.hash,
                    size: offered.size,
                    reported: offered.reported,
                    album: offered.album,
                    name: offered.name,
                    answer: None,
                    want_sent: false,
                    state: State::LookingUp,
                },
            );
        }
        self.send_wants();
    }

    fn on_header(&mut self, stream: u64, header: UploadHeader) {
        let number = header.picture;
        let Some(picture) = self.pictures.get_mut(&number) else {
            return self.close(Some(ProtocolError::UnexpectedUpload { picture: number }));
        };
        let State::Wanted { from } = picture.state else {
            return self.close(Some(ProtocolError::UnexpectedUpload { picture: number }));
        };
        if header.from != from {
            return self.close(Some(ProtocolError::WrongFrom {
                picture: number,
                wanted: from,
                got: header.from,
            }));
        }
        picture.state = State::Beginning {
            stream,
            from,
            ended: false,
        };
        self.commands.push_back(Command::Begin {
            picture: number,
            hash: picture.hash,
            size: picture.size,
        });
        if let Some(open) = self.streams.get_mut(&stream) {
            open.picture = Some(number);
        }
    }

    /// Sends the Wants of the Offers at the head whose look-ups are all
    /// answered, in the order of the Offers.
    fn send_wants(&mut self) {
        while let Some(&(first, count)) = self.offers.front() {
            let numbers = first..first.saturating_add(count);
            let decided = numbers.clone().all(|n| {
                self.pictures
                    .get(&n)
                    .is_none_or(|picture| picture.answer.is_some())
            });
            if !decided {
                return;
            }
            self.offers.pop_front();
            let answers = numbers
                .clone()
                .map(|n| {
                    self.pictures
                        .get(&n)
                        .and_then(|p| p.answer)
                        .unwrap_or(Answer::Busy)
                })
                .collect();
            self.send(&Message::Want(Want { first, answers }));
            for number in numbers {
                let Some(picture) = self.pictures.get_mut(&number) else {
                    continue;
                };
                picture.want_sent = true;
                match (picture.answer, &picture.state) {
                    (Some(Answer::Send { from }), _) => picture.state = State::Wanted { from },
                    (Some(Answer::Stored), &State::Settled(reason)) => self.emit(number, reason),
                    (Some(Answer::Stored), _) => {}
                    _ => {
                        self.pictures.remove(&number);
                    }
                }
            }
        }
    }

    /// The end of a content's stream, all its bytes written.
    fn content_ended(&mut self, number: u64) {
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        let State::Receiving { next, .. } = picture.state else {
            return;
        };
        if next == picture.size {
            picture.state = State::Finishing;
            self.commands.push_back(Command::Finish { picture: number });
        } else {
            // The device gave up; it offers the picture again later.
            self.pictures.remove(&number);
            self.commands.push_back(Command::LetGo { picture: number });
        }
    }

    fn archive(&mut self, number: u64) {
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        picture.state = State::Archiving;
        self.commands.push_back(Command::Archive {
            picture: number,
            hash: picture.hash,
            album: std::mem::take(&mut picture.album),
            name: std::mem::take(&mut picture.name),
            reported: picture.reported,
        });
    }

    fn stop(&mut self, stream: u64) {
        if self.streams.remove(&stream).is_some() {
            self.commands.push_back(Command::StopReading { stream });
        }
    }

    /// A picture's end: its Receipt (`None`) or its Refusal, sent once its
    /// Want is out.
    fn settle(&mut self, number: u64, reason: Option<Reason>) {
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        if picture.want_sent {
            self.emit(number, reason);
        } else {
            picture.state = State::Settled(reason);
        }
    }

    fn emit(&mut self, number: u64, reason: Option<Reason>) {
        self.pictures.remove(&number);
        match reason {
            None => {
                self.receipt.push(number);
                if self.receipt.len() >= self.limits.unsettled {
                    self.flush_receipt();
                }
            }
            Some(reason) => self.send(&Message::Refusal(Refusal {
                picture: number,
                reason,
            })),
        }
    }

    fn send(&mut self, message: &Message) {
        self.flush_receipt();
        // Every field comes from the wire or from a picture's number, below
        // 2^62: the encoding does not fail.
        let _ = message.encode(&mut self.out);
    }

    fn flush_receipt(&mut self) {
        if !self.receipt.is_empty() {
            let pictures = std::mem::take(&mut self.receipt);
            let _ = Message::Receipt(Receipt { pictures }).encode(&mut self.out);
        }
    }

    /// Ends the session, with an error for the device or because the
    /// connection is gone: nothing more is sent, every content held is let
    /// go, and nothing else is commanded.
    fn close(&mut self, error: Option<ProtocolError>) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.out.clear();
        self.receipt.clear();
        self.offers.clear();
        self.streams.clear();
        // Commands not yet taken are not carried out; their pictures wait
        // for no answer.
        for command in std::mem::take(&mut self.commands) {
            match command {
                Command::LetGo { .. } => self.commands.push_back(command),
                Command::LookUp { picture, .. }
                | Command::Begin { picture, .. }
                | Command::Finish { picture }
                | Command::Archive { picture, .. } => {
                    self.pictures.remove(&picture);
                }
                Command::StopReading { .. } | Command::End(_) => {}
            }
        }
        let numbers: Vec<u64> = self.pictures.keys().copied().collect();
        for number in numbers {
            let Some(picture) = self.pictures.get_mut(&number) else {
                continue;
            };
            match picture.state {
                State::Receiving { writing: false, .. } => {
                    self.pictures.remove(&number);
                    self.commands.push_back(Command::LetGo { picture: number });
                }
                State::LookingUp
                | State::Beginning { .. }
                | State::Receiving { writing: true, .. }
                | State::Finishing
                | State::Archiving
                | State::Abandoned => picture.state = State::Abandoned,
                State::Decided | State::Wanted { .. } | State::Settled(_) => {
                    self.pictures.remove(&number);
                }
            }
        }
        if let Some(error) = error {
            self.commands.push_back(Command::End(error));
        }
    }
}
