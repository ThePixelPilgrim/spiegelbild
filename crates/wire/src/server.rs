//! The server's end of the talk: a machine that does no input or output.

use std::collections::{BTreeMap, VecDeque};

use crate::VERSION;
use crate::decoder::{Decoder, UploadHeaderReader};
use crate::limits::Limits;
use crate::message::{
    Answer, GivenUp, Hash, Hello, Message, Offer, ProtocolError, Reason, Receipt, Refusal,
    UploadHeader, Want, Welcome,
};
use crate::varint;

/// Something the driver is to do for the machine. Every command but
/// `LetGo`, `StopReading` and `End` waits for its [`Outcome`], given with
/// [`ServerSession::answer`] under the command's `picture`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// What the archive holds of this content, read without opening it.
    /// Answered with [`Outcome::Found`].
    LookUp { picture: u64, hash: Hash, size: u64 },
    /// Open the content for receiving and say from which byte it goes on.
    /// Answered with [`Outcome::Began`]. `stream` is the upload stream the
    /// content comes on: after the answer, its bytes not yet taken are to be
    /// handed in again.
    Begin {
        picture: u64,
        hash: Hash,
        size: u64,
        stream: u64,
    },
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
/// command or write ([`answer`]); the connection gone ([`gone`]).
///
/// **Outputs:** the bytes to send on the control stream ([`take_bytes`])
/// and the commands ([`next_command`]). Writes do not go through the queue:
/// [`upload_bytes`] gives them as a part of the slice handed in, so that no
/// content byte is copied.
///
/// **A driver MUST:**
/// - take every output after every input: [`take_bytes`], and
///   [`next_command`] until it gives `None`;
/// - carry out the commands in the order given: a `LetGo` before a `Begin`
///   that came after it, whose place the let-go freed;
/// - hand in again what the machine left untaken, at these points and no
///   others are needed: the bytes of upload stream `s` after it answered a
///   `Begin` that names `s` or a write of `s`; the control bytes after any
///   answer. New bytes for a stream may always be handed in with the old;
/// - hand in no more control bytes while control bytes taken earlier are not
///   yet written to the transport. This bounds the bytes the machine holds
///   for a device that never reads; the transport's flow control does the
///   rest;
/// - answer every command except `LetGo`, `StopReading` and `End`, and every
///   write, exactly once, under the picture's number. Pictures may be
///   answered in any order; the writes of one content in the order given.
///   After `End` or [`gone`] the answer to a `Begin`, write or `Finish` that
///   is out must still be given: the content is let go on it;
/// - keep the bytes of a write in its own buffer, unchanged, until the write
///   is answered;
/// - hand in the end of an upload stream only after all its bytes were
///   taken. Its reset may come at any time;
/// - give the transport's credit for a new upload stream back to the peer
///   only after the machine was told of an old stream's end or reset, or
///   stopped it, and never allow more than twice [`Limits::uploads`] streams
///   at once. The machine refuses one more as `TooManyUploads`. The room
///   above `uploads` is for streams the device reset and no longer counts
///   while the transport has not yet told of the reset, and for streams
///   whose begin the machine holds back. It rests on the device's count: a
///   device counts an upload stream as open from opening it until its
///   picture ends (Receipt, Refusal or its own GivenUp), and never
///   has more than `uploads` open by that count. The connection's receive
///   window must leave room for twice `uploads` streams whose bytes are not
///   yet read and, besides them, for the control stream's window: control
///   bytes the machine holds back (see [`control_bytes`]) take connection
///   credit too, and without that room a stream being received could not
///   finish, and nothing would free the hold;
/// - keep a content it opened (`Began::Ready`) until `Finish` or `LetGo`
///   for that picture.
///
/// An answer is matched to its command by the picture's number and its
/// kind. An answer of another kind than the one awaited is ignored. A
/// second answer of the right kind, for a picture that again waits for
/// that kind, cannot be told from the real one: that is a driver's fault
/// the machine cannot detect.
///
/// **A driver may rely on:**
/// - at most one command or write per picture unanswered at a time;
/// - at most [`Limits::uploads`] contents held, being begun or being
///   finished at once. The begin of another upload is held back until one is
///   let go or finished; when it goes out, the `Begin` names its stream;
/// - at most `2 × unsettled + 4 × uploads + 1` (of [`Limits`]) commands
///   queued and commands and writes unanswered, together. To keep this when
///   a device gives up pictures faster than their look-ups or archive
///   commands are answered, [`control_bytes`] stops reading (see there)
///   until answers come; a driver that answers late slows the device and
///   does not grow the machine;
/// - exactly one `Finish` or `LetGo` for every content whose `Begin` was
///   answered `Ready`, and nothing more for a content after its `LetGo`;
/// - upload bytes taken only when they can go to the disk. [`upload_bytes`]
///   advances its input past what it took and leaves the rest: it takes a
///   stream's header and nothing after it until the stream's `Begin` is
///   answered, and nothing while a write of the stream is unanswered. The
///   rest is to be handed in again after the answer. Bytes of a stream the
///   machine does not know (never opened, stopped, after the end) are taken
///   and dropped;
/// - after `End` or [`gone`], nothing sent and nothing commanded except a
///   `LetGo` for a content the driver holds or is about to hold;
/// - picture numbers that are never reused. An answer for a picture given up
///   while its command was out is taken and ignored, and a command for a
///   given-up picture that the driver has not yet taken is taken back; so
///   is the begin of a picture whose stream was reset.
///
/// Memory is bounded by the [`Limits`]. Per picture that is unsettled, or
/// that waits for an answer before its content is let go, the machine holds
/// its hash, size, album, name, reported time and state, and nothing that
/// grows with a content.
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
    /// The Offers whose Want is not sent, in order. While there are
    /// [`Limits::unsettled`] of them, no control byte is read.
    offers: VecDeque<Waiting>,
    pictures: BTreeMap<u64, Picture>,
    streams: BTreeMap<u64, Stream>,
    /// Pictures whose begin is held back, in the order their headers came.
    queued: VecDeque<u64>,
    /// Pictures offered and not ended by a message on the control stream.
    unsettled: usize,
    /// Contents the driver holds or is being asked to begin.
    held: usize,
    /// Pictures given up whose look-up or archive command is with the driver.
    tombs: usize,
    commands: VecDeque<Command>,
    out: Vec<u8>,
    /// Pictures archived since the last message, for one Receipt, and the
    /// bytes their numbers take.
    receipt: Vec<u64>,
    receipt_len: usize,
    closed: bool,
}

/// An Offer whose Want is not sent.
#[derive(Debug, Clone, Copy)]
struct Waiting {
    first: u64,
    count: u64,
    /// Its pictures whose look-up has not decided them: its Want goes out
    /// once this is zero and the Offers before it are answered.
    undecided: u64,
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

/// What a picture that is leaving waits for before it is forgotten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// The answer to its begin; `Ready` is followed by `LetGo`.
    Begin,
    /// The answer to its write; followed by `LetGo`.
    Write,
    /// The answer to its finish; nothing follows.
    Finish,
    /// No answer; only its GivenUp.
    Nothing,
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
    /// Its header came; its begin waits until the driver holds fewer than
    /// [`Limits::uploads`] contents. `ended`: the stream's end came.
    Queued {
        stream: u64,
        from: u64,
        ended: bool,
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
    /// Its stream is gone (reset, ended short) or it is given up; its
    /// content is let go once the answer it awaits is in. Unsettled until
    /// `given_up`.
    Leaving {
        awaiting: Awaiting,
        given_up: bool,
    },
    /// Given up while its look-up (or, with `archive`, its archive command)
    /// was with the driver: kept, without its strings, until that answer
    /// comes.
    Tomb {
        archive: bool,
    },
}

impl State {
    /// Whether the driver holds the picture's content or is asked to begin it.
    fn holds(&self) -> bool {
        match self {
            State::Beginning { .. } | State::Receiving { .. } | State::Finishing => true,
            State::Leaving { awaiting, .. } => *awaiting != Awaiting::Nothing,
            State::LookingUp
            | State::Decided
            | State::Wanted { .. }
            | State::Queued { .. }
            | State::Archiving
            | State::Settled(_)
            | State::Tomb { .. } => false,
        }
    }

    fn unsettled(&self) -> bool {
        !matches!(
            self,
            State::Leaving { given_up: true, .. } | State::Tomb { .. }
        )
    }
}

#[derive(Debug)]
struct Stream {
    header: UploadHeaderReader,
    picture: Option<u64>,
}

impl ServerSession {
    /// A session under `limits`, which bind the connection: the Welcome
    /// tells them to the device, and the device keeps to the smaller of
    /// each of them and its own. A device refuses limits that are not
    /// [`workable`](Limits::workable).
    ///
    /// The limits are not checked here, so that tests can hold the machine
    /// to its bounds under any limits; a production caller checks them
    /// first (the server's driver refuses unworkable ones).
    pub fn new(limits: Limits) -> Self {
        ServerSession {
            limits,
            decoder: Decoder::new(limits),
            welcomed: false,
            next_picture: 0,
            offers: VecDeque::new(),
            pictures: BTreeMap::new(),
            streams: BTreeMap::new(),
            queued: VecDeque::new(),
            unsettled: 0,
            held: 0,
            tombs: 0,
            commands: VecDeque::new(),
            out: Vec::new(),
            receipt: Vec::new(),
            receipt_len: 0,
            closed: false,
        }
    }

    /// Bytes that arrived on the control stream, in pieces of any size.
    /// Advances `bytes` past what was taken. Reading stops, and the rest is
    /// left, while [`Limits::unsettled`] pictures given up still wait for a
    /// look-up or archive answer, or as many Offers wait for their Want
    /// behind a look-up; the rest is to be handed in again after the next
    /// answer.
    pub fn control_bytes(&mut self, bytes: &mut &[u8]) {
        while !self.closed {
            if self.reading_held() {
                break;
            }
            match self.decoder.next_message(bytes) {
                Ok(Some(message)) => self.on_message(message),
                Ok(None) => break,
                Err(error) => self.close(Some(error)),
            }
        }
        if self.closed {
            *bytes = &[];
        }
        self.check();
    }

    /// The device opened the upload stream `stream`.
    pub fn upload_open(&mut self, stream: u64) {
        if self.closed || self.streams.contains_key(&stream) {
            return;
        }
        let limit = self.limits.uploads.saturating_mul(2);
        if self.streams.len() >= limit {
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
        let write = self.take_upload(stream, input);
        self.check();
        write
    }

    fn take_upload<'a>(&mut self, stream: u64, input: &mut &'a [u8]) -> Option<Write<'a>> {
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
        if let Some(number) = self.forget_stream(stream) {
            match self.state_of(number) {
                Some(
                    State::Queued { ended, .. }
                    | State::Beginning { ended, .. }
                    | State::Receiving {
                        writing: true,
                        ended,
                        ..
                    },
                ) => *ended = true,
                Some(State::Receiving { writing: false, .. }) => self.content_ended(number),
                // Nothing of the stream is left to end.
                Some(
                    State::LookingUp
                    | State::Decided
                    | State::Wanted { .. }
                    | State::Finishing
                    | State::Archiving
                    | State::Settled(_)
                    | State::Leaving { .. }
                    | State::Tomb { .. },
                )
                | None => {}
            }
        }
        self.check();
    }

    /// The device reset the upload stream. The content is let go (a begin
    /// not yet taken by the driver is taken back); the picture stays
    /// unsettled until its GivenUp.
    pub fn upload_reset(&mut self, stream: u64) {
        if let Some(number) = self.forget_stream(stream) {
            self.lose_stream(number);
        }
        self.check();
    }

    /// The outcome of the command (or write) for `picture`.
    pub fn answer(&mut self, number: u64, outcome: Outcome) {
        self.on_answer(number, outcome);
        self.check();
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

    fn state_of(&mut self, number: u64) -> Option<&mut State> {
        self.pictures.get_mut(&number).map(|p| &mut p.state)
    }

    /// Forgets a stream the device ended or reset; gives its picture.
    fn forget_stream(&mut self, stream: u64) -> Option<u64> {
        if self.closed {
            return None;
        }
        self.streams.remove(&stream)?.picture
    }

    fn on_answer(&mut self, number: u64, outcome: Outcome) {
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        match (&mut picture.state, outcome) {
            (&mut State::Tomb { archive }, outcome) => {
                if matches!(
                    (archive, outcome),
                    (false, Outcome::Found(_)) | (true, Outcome::Filed(_))
                ) {
                    self.pictures.remove(&number);
                    self.tombs -= 1;
                }
            }
            (State::Leaving { awaiting, given_up }, outcome) => {
                let fits = matches!(
                    (*awaiting, outcome),
                    (Awaiting::Begin, Outcome::Began(_))
                        | (Awaiting::Write, Outcome::Wrote(_))
                        | (Awaiting::Finish, Outcome::Finished(_))
                );
                if !fits {
                    return;
                }
                let let_go = matches!(outcome, Outcome::Began(Began::Ready(_)) | Outcome::Wrote(_));
                if *given_up {
                    self.pictures.remove(&number);
                } else {
                    *awaiting = Awaiting::Nothing;
                }
                if let_go {
                    self.commands.push_back(Command::LetGo { picture: number });
                }
                self.release_content();
            }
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
                self.decided(number);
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
                    self.release_content();
                }
                Began::Busy => {
                    self.stop(stream);
                    self.settle(number, Some(Reason::Busy));
                    self.release_content();
                }
                Began::AlreadyStored => {
                    self.stop(stream);
                    self.archive(number);
                    self.release_content();
                }
                Began::Failed => {
                    self.stop(stream);
                    self.settle(number, Some(Reason::NotNow));
                    self.release_content();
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
                    self.release_content();
                }
            },
            (State::Finishing, Outcome::Finished(finished)) => {
                match finished {
                    Finished::Stored => self.archive(number),
                    Finished::Mismatch => self.settle(number, Some(Reason::Mismatch)),
                    Finished::Failed => self.settle(number, Some(Reason::NotNow)),
                }
                self.release_content();
            }
            (State::Archiving, Outcome::Filed(filed)) => match filed {
                Filed::Archived => self.settle(number, None),
                Filed::CannotArchive => self.settle(number, Some(Reason::CannotArchive)),
                Filed::Failed => self.settle(number, Some(Reason::NotNow)),
            },
            // An outcome that does not fit the state: a driver's mistake.
            // (A tomb and a picture that leaves take every outcome above.)
            (
                State::LookingUp
                | State::Decided
                | State::Wanted { .. }
                | State::Queued { .. }
                | State::Beginning { .. }
                | State::Receiving { .. }
                | State::Finishing
                | State::Archiving
                | State::Settled(_),
                Outcome::Found(_)
                | Outcome::Began(_)
                | Outcome::Wrote(_)
                | Outcome::Finished(_)
                | Outcome::Filed(_),
            ) => {}
        }
    }

    fn on_message(&mut self, message: Message) {
        match (self.welcomed, message) {
            (false, Message::Hello(Hello { version })) if version == VERSION => {
                self.welcomed = true;
                // A limit beyond the wire's integers is as good as none: it
                // is told as the largest there is.
                let told = |limit: usize| limit.min(varint::MAX as usize);
                let limits = Limits {
                    frame_body: told(self.limits.frame_body),
                    string: told(self.limits.string),
                    offer: told(self.limits.offer),
                    unsettled: told(self.limits.unsettled),
                    uploads: told(self.limits.uploads),
                };
                self.send(&Message::Welcome(Welcome {
                    version: VERSION,
                    limits,
                }));
            }
            (false, Message::Hello(Hello { version })) => {
                self.close(Some(ProtocolError::UnsupportedVersion(version)));
            }
            (true, Message::Offer(offer)) => self.on_offer(offer),
            (true, Message::GivenUp(GivenUp { picture })) => self.on_given_up(picture),
            // A Hello again, a message before the Hello, or one only the
            // server sends.
            (true, Message::Hello(_))
            | (false, Message::Offer(_) | Message::GivenUp(_))
            | (
                _,
                Message::Welcome(_) | Message::Want(_) | Message::Receipt(_) | Message::Refusal(_),
            ) => self.close(Some(ProtocolError::UnexpectedMessage)),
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
        if self.unsettled + count > self.limits.unsettled {
            let limit = self.limits.unsettled;
            return self.close(Some(ProtocolError::TooManyUnsettled { limit }));
        }
        // `first` is the count of pictures offered before; it cannot come
        // near 2^62.
        self.next_picture = offer.first.saturating_add(count as u64);
        self.offers.push_back(Waiting {
            first: offer.first,
            count: count as u64,
            undecided: count as u64,
        });
        self.unsettled += count;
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

    /// Whether no control byte is read until an answer comes.
    fn reading_held(&self) -> bool {
        let limit = self.limits.unsettled.max(1);
        self.tombs >= limit || self.offers.len() >= limit
    }

    /// The device gives the picture up: what it was receiving is let go, its
    /// stream stopped, a command for it not yet taken by the driver taken
    /// back, and nothing more is said about it.
    fn on_given_up(&mut self, number: u64) {
        if number >= self.next_picture {
            return self.close(Some(ProtocolError::UnofferedPicture { picture: number }));
        }
        let Some(picture) = self.pictures.get(&number) else {
            // Ended already: its Receipt or Refusal crossed the GivenUp.
            return;
        };
        let looking_up = matches!(picture.state, State::LookingUp);
        let stream = match picture.state {
            State::Leaving { given_up: true, .. } | State::Tomb { .. } => return,
            State::Queued { stream, .. }
            | State::Beginning { stream, .. }
            | State::Receiving { stream, .. } => Some(stream),
            State::LookingUp
            | State::Decided
            | State::Wanted { .. }
            | State::Finishing
            | State::Archiving
            | State::Settled(_)
            | State::Leaving {
                given_up: false, ..
            } => None,
        };
        if let Some(stream) = stream {
            self.stop(stream);
        }
        // Its look-up is taken back, or a tombstone waits for its answer:
        // either way its Want says busy.
        if looking_up {
            self.decided(number);
        }
        self.unsettled -= 1;
        if self.take_back(number) {
            self.pictures.remove(&number);
            return self.send_wants();
        }
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        let mut forget = false;
        match &mut picture.state {
            State::Leaving {
                awaiting: Awaiting::Nothing,
                ..
            } => forget = true,
            State::Leaving { given_up, .. } => *given_up = true,
            State::Queued { .. } => {
                self.queued.retain(|&n| n != number);
                forget = true;
            }
            State::Beginning { .. } => {
                picture.state = State::Leaving {
                    awaiting: Awaiting::Begin,
                    given_up: true,
                };
            }
            State::Receiving { writing: true, .. } => {
                picture.state = State::Leaving {
                    awaiting: Awaiting::Write,
                    given_up: true,
                };
            }
            State::Receiving { .. } => {
                self.commands.push_back(Command::LetGo { picture: number });
                self.pictures.remove(&number);
                self.release_content();
            }
            State::Finishing => {
                picture.state = State::Leaving {
                    awaiting: Awaiting::Finish,
                    given_up: true,
                };
            }
            // Its look-up or archive command is with the driver: a tombstone
            // waits for the answer. Its Want, if not yet sent, says busy.
            &mut State::LookingUp | &mut State::Archiving => {
                let archive = matches!(picture.state, State::Archiving);
                picture.state = State::Tomb { archive };
                picture.album = String::new();
                picture.name = String::new();
                self.tombs += 1;
            }
            State::Decided | State::Wanted { .. } | State::Settled(_) => forget = true,
            State::Tomb { .. } => {}
        }
        if forget {
            self.pictures.remove(&number);
        }
        self.send_wants();
    }

    /// Takes back a command for the picture that waits for an answer and is
    /// not yet taken by the driver. A begin taken back frees its place; a
    /// finish taken back is for a content the driver holds and becomes its
    /// let-go. Whether there was one.
    fn take_back(&mut self, number: u64) -> bool {
        let Some(at) = self.commands.iter().position(|command| match command {
            Command::LookUp { picture, .. }
            | Command::Begin { picture, .. }
            | Command::Finish { picture }
            | Command::Archive { picture, .. } => *picture == number,
            Command::LetGo { .. } | Command::StopReading { .. } | Command::End(_) => false,
        }) else {
            return false;
        };
        match self.commands.remove(at) {
            Some(Command::Begin { .. }) => self.release_content(),
            Some(Command::Finish { picture }) => {
                self.commands.push_back(Command::LetGo { picture });
                self.release_content();
            }
            Some(
                Command::LookUp { .. }
                | Command::Archive { .. }
                | Command::LetGo { .. }
                | Command::StopReading { .. }
                | Command::End(_),
            )
            | None => {}
        }
        true
    }

    /// Takes back the picture's begin if the driver has not yet taken it;
    /// whether it did. Its place is not freed here.
    fn take_back_begin(&mut self, number: u64) -> bool {
        let at = self.commands.iter().position(
            |command| matches!(command, Command::Begin { picture, .. } if *picture == number),
        );
        at.and_then(|at| self.commands.remove(at)).is_some()
    }

    fn on_header(&mut self, stream: u64, header: UploadHeader) {
        let number = header.picture;
        let Some(picture) = self.pictures.get_mut(&number) else {
            if number < self.next_picture {
                // An ended picture, or one given up whose header came late:
                // the server cannot tell them apart without keeping every
                // number, and neither needs its bytes.
                self.stop(stream);
                return;
            }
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
        picture.state = State::Queued {
            stream,
            from,
            ended: false,
        };
        if let Some(open) = self.streams.get_mut(&stream) {
            open.picture = Some(number);
        }
        self.queued.push_back(number);
        self.begin_queued();
    }

    /// Gives the begins held back while the driver holds fewer than
    /// [`Limits::uploads`] contents.
    fn begin_queued(&mut self) {
        while !self.closed && self.held < self.limits.uploads {
            let Some(number) = self.queued.pop_front() else {
                return;
            };
            let Some(picture) = self.pictures.get_mut(&number) else {
                continue;
            };
            let State::Queued {
                stream,
                from,
                ended,
            } = picture.state
            else {
                continue;
            };
            picture.state = State::Beginning {
                stream,
                from,
                ended,
            };
            self.held += 1;
            self.commands.push_back(Command::Begin {
                picture: number,
                hash: picture.hash,
                size: picture.size,
                stream,
            });
        }
    }

    /// A content the driver held is let go or finished.
    fn release_content(&mut self) {
        self.held = self.held.saturating_sub(1);
        self.begin_queued();
    }

    /// The picture's stream is gone without a GivenUp: the content is let
    /// go, and the picture stays unsettled. A begin the driver has not yet
    /// taken is taken back, so that no content is opened for the stream.
    fn lose_stream(&mut self, number: u64) {
        let beginning = matches!(self.state_of(number), Some(State::Beginning { .. }));
        if beginning && self.take_back_begin(number) {
            if let Some(state) = self.state_of(number) {
                *state = State::Leaving {
                    awaiting: Awaiting::Nothing,
                    given_up: false,
                };
            }
            return self.release_content();
        }
        let Some(picture) = self.pictures.get_mut(&number) else {
            return;
        };
        let awaiting = match picture.state {
            State::Queued { .. } => {
                self.queued.retain(|&n| n != number);
                Awaiting::Nothing
            }
            State::Beginning { .. } => Awaiting::Begin,
            State::Receiving { writing: true, .. } => Awaiting::Write,
            State::Receiving { writing: false, .. } => {
                self.commands.push_back(Command::LetGo { picture: number });
                picture.state = State::Leaving {
                    awaiting: Awaiting::Nothing,
                    given_up: false,
                };
                return self.release_content();
            }
            // No content is held or asked for.
            State::LookingUp
            | State::Decided
            | State::Wanted { .. }
            | State::Finishing
            | State::Archiving
            | State::Settled(_)
            | State::Leaving { .. }
            | State::Tomb { .. } => return,
        };
        picture.state = State::Leaving {
            awaiting,
            given_up: false,
        };
    }

    /// Sends the Wants of the Offers at the head whose look-ups are all
    /// answered (or whose pictures were given up), in the order of the
    /// Offers. A picture given up before is answered busy.
    fn send_wants(&mut self) {
        while let Some(&Waiting {
            first,
            count,
            undecided: 0,
        }) = self.offers.front()
        {
            let numbers = first..first.saturating_add(count);
            self.offers.pop_front();
            let answers = numbers
                .clone()
                .map(|n| {
                    self.pictures
                        .get(&n)
                        .filter(|p| !matches!(p.state, State::Tomb { .. }))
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
                    (_, State::Tomb { .. }) => {}
                    (Some(Answer::Send { from }), _) => picture.state = State::Wanted { from },
                    (Some(Answer::Stored), &State::Settled(reason)) => self.emit(number, reason),
                    (Some(Answer::Stored), _) => {}
                    // Busy, or no answer (given up while it was looked up).
                    (Some(Answer::Busy) | None, _) => {
                        self.pictures.remove(&number);
                        self.unsettled -= 1;
                    }
                }
            }
        }
    }

    /// A picture waiting for its look-up is decided: its answer came, or it
    /// was given up. Its Offer is found by its number, without a scan.
    fn decided(&mut self, number: u64) {
        let at = self.offers.partition_point(|offer| offer.first <= number);
        if let Some(offer) = at.checked_sub(1).and_then(|at| self.offers.get_mut(at))
            && number < offer.first.saturating_add(offer.count)
        {
            offer.undecided = offer.undecided.saturating_sub(1);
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
            // Ended short: the device gave up; its GivenUp settles it.
            self.commands.push_back(Command::LetGo { picture: number });
            picture.state = State::Leaving {
                awaiting: Awaiting::Nothing,
                given_up: false,
            };
            self.release_content();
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
        self.unsettled -= 1;
        match reason {
            None => {
                // One Receipt holds at most `unsettled` numbers and fits a frame.
                let len = varint::shortest_len(number);
                let count = self.receipt.len() + 1;
                if self.receipt.len() >= self.limits.unsettled
                    || varint::shortest_len(count as u64) + self.receipt_len + len
                        > self.limits.frame_body
                {
                    self.flush_receipt();
                }
                self.receipt.push(number);
                self.receipt_len += len;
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
            self.receipt_len = 0;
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
        self.queued.clear();
        self.tombs = 0;
        // Commands not yet taken are not carried out. A finish not taken is
        // for a content the driver holds: it becomes its let-go.
        for command in std::mem::take(&mut self.commands) {
            match command {
                Command::LetGo { .. } => self.commands.push_back(command),
                Command::Finish { picture } => {
                    self.commands.push_back(Command::LetGo { picture });
                    self.pictures.remove(&picture);
                }
                Command::LookUp { picture, .. }
                | Command::Begin { picture, .. }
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
            let awaiting = match picture.state {
                State::Receiving { writing: false, .. } => {
                    self.commands.push_back(Command::LetGo { picture: number });
                    Awaiting::Nothing
                }
                State::Beginning { .. } => Awaiting::Begin,
                State::Receiving { writing: true, .. } => Awaiting::Write,
                State::Finishing => Awaiting::Finish,
                State::Leaving { awaiting, .. } => awaiting,
                State::LookingUp
                | State::Decided
                | State::Wanted { .. }
                | State::Queued { .. }
                | State::Archiving
                | State::Settled(_)
                | State::Tomb { .. } => Awaiting::Nothing,
            };
            if awaiting == Awaiting::Nothing {
                self.pictures.remove(&number);
            } else {
                picture.state = State::Leaving {
                    awaiting,
                    given_up: true,
                };
            }
        }
        if let Some(error) = error {
            self.commands.push_back(Command::End(error));
        }
    }

    /// The counters agree with a count of the pictures (in debug builds).
    fn check(&self) {
        if cfg!(debug_assertions) && !self.closed {
            let unsettled = self
                .pictures
                .values()
                .filter(|p| p.state.unsettled())
                .count();
            let held = self.pictures.values().filter(|p| p.state.holds()).count();
            debug_assert_eq!(self.unsettled, unsettled, "unsettled counter");
            debug_assert_eq!(self.held, held, "held counter");
            let tombs = self
                .pictures
                .values()
                .filter(|p| matches!(p.state, State::Tomb { .. }))
                .count();
            debug_assert_eq!(self.tombs, tombs, "tomb counter");
            let mut undecided = 0;
            for offer in &self.offers {
                let looking_up = self
                    .pictures
                    .range(offer.first..offer.first.saturating_add(offer.count))
                    .filter(|(_, p)| matches!(p.state, State::LookingUp))
                    .count() as u64;
                debug_assert_eq!(offer.undecided, looking_up, "undecided counter");
                undecided += looking_up;
            }
            let looking_up = self
                .pictures
                .values()
                .filter(|p| matches!(p.state, State::LookingUp))
                .count() as u64;
            debug_assert_eq!(undecided, looking_up, "a look-up outside the Offers");
            debug_assert!(self.held <= self.limits.uploads, "held over the limit");
        }
    }
}
