//! The device's end of the talk: a machine that does no input or output.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::VERSION;
use crate::decoder::Decoder;
use crate::limits::Limits;
use crate::message::{
    Answer, GivenUp, Hash, Hello, Message, Offer, Offered, ProtocolError, Reason, Receipt, Refusal,
    UploadHeader, Want, Welcome, zigzag,
};
use crate::varint;

/// The caller's name for a picture. The machine gives it back in every word
/// about the picture and does nothing else with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle(pub u64);

/// A picture to offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub handle: Handle,
    pub hash: Hash,
    pub size: u64,
    /// Seconds since 1970 as the phone reports them; may be negative.
    pub reported: i64,
    pub album: String,
    pub name: String,
}

/// How a picture ended on this connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ending {
    /// A Receipt named it: the archive holds it. Only this lets a ledger
    /// mark the picture archived.
    Archived,
    /// Busy, a mismatch, the server could not do it now, or the device gave
    /// it up: offer it again later.
    OfferAgainLater,
    /// It cannot be archived under its album and name: the server said so,
    /// or they are longer than [`Limits::string`] (it was never offered).
    CannotArchive,
    /// The connection ended first.
    NotEnded,
}

/// Something the driver is to do for the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Open a new upload stream, known to the machine as `stream`, and
    /// write `header` on it. Report with [`DeviceSession::upload_written`]
    /// once the header is written.
    Open {
        stream: u64,
        handle: Handle,
        header: Vec<u8>,
    },
    /// Read up to `len` bytes of the picture's content from byte `from`
    /// and hand them in with [`DeviceSession::read`], or tell
    /// [`DeviceSession::read_failed`].
    Read {
        stream: u64,
        handle: Handle,
        from: u64,
        len: usize,
    },
    /// End the upload stream: all its bytes are written.
    Finish { stream: u64 },
    /// Reset the upload stream; nothing more is written on it.
    Reset { stream: u64 },
    /// The picture ended on this connection.
    Ended { handle: Handle, ending: Ending },
    /// End the connection with this error. Only `Ended`s follow.
    End(ProtocolError),
}

/// Content bytes to write on an upload stream: a part of the very slice the
/// driver handed to [`DeviceSession::read`]. Report with
/// [`DeviceSession::upload_written`] once they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transmit<'a> {
    pub stream: u64,
    pub bytes: &'a [u8],
}

/// The device's end of one connection, as a machine that does no input or
/// output. Its driver hands in what arrived and carries out what it asks.
///
/// **Inputs:** pictures to offer ([`offer`], as long as [`room`] says);
/// bytes of the control stream ([`control_bytes`]); the control bytes taken
/// are written ([`control_written`]); the bytes read for a [`Action::Read`]
/// ([`read`]) or that the read failed ([`read_failed`]); what an upload
/// stream was last given is written ([`upload_written`]); the server
/// stopped an upload stream ([`upload_stopped`]); the connection gone
/// ([`gone`]).
///
/// **Outputs:** the bytes to send on the control stream ([`take_bytes`]),
/// the actions ([`next_action`]), and the content bytes to write, which
/// [`read`] gives as a part of the slice handed in, so that no content byte
/// is copied.
///
/// **When pictures are offered.** An Offer is made when the driver takes
/// the control bytes ([`take_bytes`]), not when a picture is handed in, so
/// that the pictures handed in between two takes go out together; and only
/// once the Welcome came and every control byte taken before is written.
/// It takes the pictures that wait in the order handed in, as many as the
/// limit of an Offer, the free places among the unsettled and the limit of
/// a frame allow. Which takes make one is the rule of refills: let a full
/// batch be the smaller of [`Limits::offer`] and [`Limits::unsettled`].
/// - While at least a full batch waits, an Offer is made only once a full
///   batch of places is free: Receipts that come one by one do not each
///   make an Offer of one picture.
/// - While fewer wait, they are offered once there are places for all of
///   them and no Offer awaits its Want. Pictures that trickle in gather
///   while an Offer is out, and the last pictures of a backlog wait at
///   most until the server has answered every Offer. No picture waits for
///   ever: every unsettled picture ends, and every Offer gets its Want.
///
/// **Which upload goes first.** Of the upload places, one goes to the
/// oldest wanted picture (the lowest number), whatever its size; the others
/// go to the wanted with the fewest bytes left to send. With one place
/// only, the oldest goes first. Photos thus keep all places but one, and a
/// large video waits at most behind the pictures offered before it.
///
/// **A driver MUST:**
/// - take every output after every input: [`take_bytes`], and
///   [`next_action`] until it gives `None`; and write the [`Transmit`] that
///   [`read`] gives;
/// - carry out the actions in the order given, those of one stream in
///   particular: open, header, the bytes in the order given, finish or
///   reset;
/// - write the control bytes in the order taken, and call
///   [`control_written`] once all bytes taken so far are written to the
///   transport (in its send buffer). The machine makes no new Offer while
///   control bytes it made are untaken or unwritten: this is the
///   back-pressure of the control stream;
/// - for an upload stream, call [`upload_written`] once its header, or the
///   bytes of the last [`Transmit`], are written to the transport, and keep
///   the bytes of a `Transmit` unchanged until then. The machine asks for
///   the next read only after that: this is the back-pressure of an upload
///   stream. Opening a stream may wait for the transport's credit;
/// - answer a `Read` with [`read`] or [`read_failed`], at most once. Fewer
///   bytes than asked may be handed in; none means the content ends there,
///   and is taken as a failed read. Bytes beyond `len` are not sent. An
///   answer for a stream finished, reset or stopped, or after the end, is
///   ignored and need not be given;
/// - hand in every byte of the server's control stream, in order: the
///   machine takes all of it;
/// - tell [`upload_stopped`] when the server stopped an upload stream; the
///   transport resets it, and the driver forgets it;
/// - tell [`gone`] when the connection ends, for whatever reason, and after
///   `End`.
///
/// **A driver may rely on:**
/// - every picture handed in ends exactly once with [`Action::Ended`]: one
///   whose album or name is longer than [`Limits::string`], or that could
///   not be offered at all, at once as [`Ending::CannotArchive`], and so
///   does one that waits at the Welcome and does not fit the server's
///   limits;
///   [`Ending::Archived`] only for a picture a Receipt of this connection
///   named; [`Ending::NotEnded`] for all that are open or waiting when the
///   connection ends;
/// - no byte sent for a picture the server did not ask for, and none before
///   the byte the server named;
/// - at most [`Limits::uploads`] upload streams counted as open: from their
///   `Open` until their picture ends (Receipt, Refusal or its own GivenUp).
///   The server's own bound on streams rests on this count. Streams
///   finished or reset before stay with the transport until it is done
///   with them;
/// - per upload stream at most one `Read` or `Transmit` outstanding, of at
///   most the `read` bytes given at construction: the driver holds at most
///   [`Limits::uploads`] buffers of that size;
/// - control bytes unwritten at most one Offer (at most
///   [`Limits::frame_body`] and its 9-byte head), the Hello, and one GivenUp
///   (at most 10 bytes) per picture offered and not ended, so at most
///   `frame_body + 12 + 10 × unsettled` bytes: GivenUps free places, but no
///   Offer follows them until the bytes before are written;
/// - the actions that one input gives are bounded by the [`Limits`]: per
///   Want at most [`Limits::uploads`] opens and one ending per picture; per
///   Receipt one ending per picture;
/// - after `End` or [`gone`], nothing more to send or do: only `Ended`s;
/// - no panic, whatever bytes the server sends: a fault of the server ends
///   the session with `End` and a typed error.
///
/// The limits named here are those the machine keeps to: its own until the
/// Welcome, then the smaller of each of its own and the server's.
///
/// Memory is bounded by the [`Limits`] and the bound of waiting pictures
/// given at construction. From the Welcome on it reads frames of the server
/// up to the larger of [`Limits::frame_body`] and a Receipt of every
/// unsettled picture (`9 + 8 × unsettled` bytes at most): a correct server
/// may send one; what the device sends stays within `frame_body`. Per picture that waits to be offered the machine
/// holds the picture; per picture offered and not ended, its handle, size
/// and state (no strings). It does not remember ended numbers: a word of
/// the server for a number it no longer follows (it gave the picture up and
/// the word crossed its GivenUp) is ignored.
///
/// [`offer`]: DeviceSession::offer
/// [`room`]: DeviceSession::room
/// [`control_bytes`]: DeviceSession::control_bytes
/// [`control_written`]: DeviceSession::control_written
/// [`read`]: DeviceSession::read
/// [`read_failed`]: DeviceSession::read_failed
/// [`upload_written`]: DeviceSession::upload_written
/// [`upload_stopped`]: DeviceSession::upload_stopped
/// [`gone`]: DeviceSession::gone
/// [`take_bytes`]: DeviceSession::take_bytes
/// [`next_action`]: DeviceSession::next_action
#[derive(Debug)]
pub struct DeviceSession {
    limits: Limits,
    /// The most pictures that wait to be offered.
    bound: usize,
    /// The most bytes of one read.
    read: usize,
    decoder: Decoder,
    welcomed: bool,
    closed: bool,
    /// Pictures handed in and not yet offered, in the order handed in.
    waiting: VecDeque<Picture>,
    /// The number the next Offer's `first` is.
    next_picture: u64,
    /// The Offers whose Want has not come: `first` and count, in order.
    offers: VecDeque<(u64, usize)>,
    /// Pictures offered and not ended.
    pictures: BTreeMap<u64, Open>,
    /// Pictures wanted that wait for an upload place: the bytes left to
    /// send and the number, smallest first; and their numbers, oldest
    /// first.
    wanted: BTreeSet<(u64, u64)>,
    by_age: BTreeSet<u64>,
    /// The picture that holds the place kept for the oldest wanted.
    aged: Option<u64>,
    /// Upload streams the machine still writes on, and their pictures.
    streams: BTreeMap<u64, u64>,
    next_stream: u64,
    /// Pictures offered and not ended.
    unsettled: usize,
    /// Upload streams counted as open: from `Open` until the picture ends.
    uploads: usize,
    out: Vec<u8>,
    /// Control bytes taken and not reported written.
    unwritten: bool,
    actions: VecDeque<Action>,
}

#[derive(Debug)]
struct Open {
    handle: Handle,
    size: u64,
    phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Its Want has not come.
    Offered,
    /// Stored: its Receipt (or Refusal) is to come.
    Stored,
    /// Wanted from `from`; waits for an upload place.
    Waiting { from: u64 },
    /// Its stream is open; `next` is the first byte not yet given to the
    /// driver.
    Uploading { stream: u64, next: u64, step: Step },
    /// Its stream is finished, or the server stopped it: its Receipt or
    /// Refusal is to come. Still counted as open.
    Held,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The header or a transmit is being written.
    Writing,
    /// A read of `len` bytes is out.
    Reading { len: usize },
}

impl DeviceSession {
    /// A session under its own `limits`, that keeps at most `waiting`
    /// pictures not yet offered and reads contents `read` bytes at a time.
    /// The Hello is the first thing it sends, and nothing else goes before
    /// the Welcome. From the Welcome on it keeps to the smaller of each of
    /// its limits and the server's; a Welcome whose limits are not
    /// [`workable`](Limits::workable) ends the session with
    /// [`ProtocolError::UnworkableLimits`].
    ///
    /// Its own limits should be [`workable`](Limits::workable): the
    /// smaller of each of two workable sets is workable, but with
    /// unworkable ones of its own the rule of refills cannot keep its word.
    /// They are not checked, so that tests can hold the machine to its
    /// bounds under any limits.
    ///
    /// `waiting` is the device's own affair, but it should be at least a
    /// full batch (the smaller of [`Limits::offer`] and
    /// [`Limits::unsettled`]): with fewer waiting, the rule of refills
    /// offers them only once no Offer awaits its Want, and Offers come
    /// smaller and slower.
    pub fn new(limits: Limits, waiting: usize, read: usize) -> Self {
        let mut session = DeviceSession {
            limits,
            bound: waiting,
            read: read.max(1),
            decoder: Decoder::new(limits),
            welcomed: false,
            closed: false,
            waiting: VecDeque::new(),
            next_picture: 0,
            offers: VecDeque::new(),
            pictures: BTreeMap::new(),
            wanted: BTreeSet::new(),
            by_age: BTreeSet::new(),
            aged: None,
            streams: BTreeMap::new(),
            next_stream: 0,
            unsettled: 0,
            uploads: 0,
            out: Vec::new(),
            unwritten: false,
            actions: VecDeque::new(),
        };
        session.send(&Message::Hello(Hello { version: VERSION }));
        session
    }

    /// How many more pictures [`offer`](DeviceSession::offer) takes now.
    pub fn room(&self) -> usize {
        if self.closed {
            0
        } else {
            self.bound.saturating_sub(self.waiting.len())
        }
    }

    /// Hands in a picture to offer. Given back when there is no
    /// [`room`](DeviceSession::room).
    pub fn offer(&mut self, picture: Picture) -> Result<(), Picture> {
        if self.room() == 0 {
            return Err(picture);
        }
        if self.fits(&picture) {
            self.waiting.push_back(picture);
        } else {
            self.actions.push_back(Action::Ended {
                handle: picture.handle,
                ending: Ending::CannotArchive,
            });
        }
        self.check();
        Ok(())
    }

    /// Bytes that arrived on the control stream, in pieces of any size. All
    /// of them are taken.
    pub fn control_bytes(&mut self, bytes: &[u8]) {
        let mut input = bytes;
        while !self.closed {
            match self.decoder.next_message(&mut input) {
                Ok(Some(message)) => self.on_message(message),
                Ok(None) => break,
                Err(error) => self.close(Some(error)),
            }
        }
        self.start_uploads();
        self.check();
    }

    /// All control bytes taken so far are written to the transport.
    pub fn control_written(&mut self) {
        self.unwritten = false;
    }

    /// The header, or the bytes of the last [`Transmit`], of upload stream
    /// `stream` are written.
    pub fn upload_written(&mut self, stream: u64) {
        if let Some(number) = self.live(stream)
            && let Some(open) = self.pictures.get_mut(&number)
            && let Phase::Uploading {
                next,
                step: Step::Writing,
                ..
            } = open.phase
        {
            if next == open.size {
                open.phase = Phase::Held;
                self.streams.remove(&stream);
                self.actions.push_back(Action::Finish { stream });
            } else {
                let len = (open.size - next).min(self.read as u64) as usize;
                open.phase = Phase::Uploading {
                    stream,
                    next,
                    step: Step::Reading { len },
                };
                self.actions.push_back(Action::Read {
                    stream,
                    handle: open.handle,
                    from: next,
                    len,
                });
            }
        }
        self.check();
    }

    /// The bytes read for the `Read` of upload stream `stream`. Gives the
    /// part of them to write on the stream.
    pub fn read<'a>(&mut self, stream: u64, bytes: &'a [u8]) -> Option<Transmit<'a>> {
        let transmit = self.take_read(stream, bytes);
        self.check();
        transmit
    }

    fn take_read<'a>(&mut self, stream: u64, bytes: &'a [u8]) -> Option<Transmit<'a>> {
        let number = self.live(stream)?;
        let open = self.pictures.get_mut(&number)?;
        let Phase::Uploading {
            next,
            step: Step::Reading { len },
            ..
        } = open.phase
        else {
            return None;
        };
        if bytes.is_empty() {
            // The content ends before its size.
            self.give_up(number);
            return None;
        }
        let bytes = &bytes[..bytes.len().min(len)];
        open.phase = Phase::Uploading {
            stream,
            next: next + bytes.len() as u64,
            step: Step::Writing,
        };
        Some(Transmit { stream, bytes })
    }

    /// The `Read` of upload stream `stream` failed: the upload is reset and
    /// the picture given up.
    pub fn read_failed(&mut self, stream: u64) {
        if let Some(number) = self.live(stream)
            && let Some(open) = self.pictures.get(&number)
            && let Phase::Uploading {
                step: Step::Reading { .. },
                ..
            } = open.phase
        {
            self.give_up(number);
        }
        self.check();
    }

    /// The server stopped upload stream `stream`. Its picture waits for the
    /// server's word.
    pub fn upload_stopped(&mut self, stream: u64) {
        if let Some(number) = self.live(stream) {
            self.streams.remove(&stream);
            if let Some(open) = self.pictures.get_mut(&number) {
                open.phase = Phase::Held;
            }
        }
        self.check();
    }

    /// The connection is gone: everything open ends as not ended.
    pub fn gone(&mut self) {
        self.close(None);
    }

    /// The bytes to send on the control stream; empty when there are none.
    /// The Offer of the pictures that wait is made here, so that pictures
    /// handed in between two takes go out together.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        self.offer_waiting();
        self.check();
        if !self.out.is_empty() {
            self.unwritten = true;
        }
        std::mem::take(&mut self.out)
    }

    /// The next action to carry out.
    pub fn next_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// The picture of a stream the machine still writes on.
    fn live(&self, stream: u64) -> Option<u64> {
        if self.closed {
            return None;
        }
        self.streams.get(&stream).copied()
    }

    /// Whether the picture can be offered: its strings within the limit,
    /// its numbers on the wire, and an Offer of it alone within a frame.
    fn fits(&self, picture: &Picture) -> bool {
        picture.album.len() <= self.limits.string
            && picture.name.len() <= self.limits.string
            && picture.size <= varint::MAX
            && zigzag(picture.reported) <= varint::MAX
            // `first` takes at most 8 bytes, a count of one 1.
            && 8 + 1 + offered_len(picture) <= self.limits.frame_body
    }

    fn on_message(&mut self, message: Message) {
        match (self.welcomed, message) {
            (false, Message::Welcome(Welcome { version, limits })) if version == VERSION => {
                self.on_welcome(limits);
            }
            (false, Message::Welcome(Welcome { version, .. })) => {
                self.close(Some(ProtocolError::UnsupportedVersion(version)));
            }
            (true, Message::Want(want)) => self.on_want(want),
            (true, Message::Receipt(Receipt { pictures })) => {
                for number in pictures {
                    if !self.offered(number) {
                        return;
                    }
                    self.end(number, Ending::Archived);
                }
            }
            (true, Message::Refusal(Refusal { picture, reason })) => {
                if self.offered(picture) {
                    let ending = match reason {
                        Reason::CannotArchive => Ending::CannotArchive,
                        Reason::Mismatch | Reason::Busy | Reason::NotNow => Ending::OfferAgainLater,
                    };
                    self.end(picture, ending);
                }
            }
            // A Welcome again, a message before the Welcome, or one only
            // the device sends.
            (true, Message::Welcome(_))
            | (false, Message::Want(_) | Message::Receipt(_) | Message::Refusal(_))
            | (_, Message::Hello(_) | Message::Offer(_) | Message::GivenUp(_)) => {
                self.close(Some(ProtocolError::UnexpectedMessage))
            }
        }
    }

    /// The server's limits bind the connection: from now on the device keeps
    /// to the smaller of each of them and its own. A picture that waits and
    /// no longer fits cannot be archived on this connection.
    fn on_welcome(&mut self, server: Limits) {
        if !server.workable() {
            return self.close(Some(ProtocolError::UnworkableLimits));
        }
        let own = self.limits;
        self.limits = Limits {
            frame_body: own.frame_body.min(server.frame_body),
            string: own.string.min(server.string),
            offer: own.offer.min(server.offer),
            unsettled: own.unsettled.min(server.unsettled),
            uploads: own.uploads.min(server.uploads),
        };
        // The device reads every frame the server may send under the agreed
        // limits: a Receipt of all unsettled pictures may be larger than the
        // device's own frame. What it sends keeps to the smaller frame.
        let unsettled = self.limits.unsettled as u64;
        let receipt =
            (varint::shortest_len(unsettled) as u64).saturating_add(unsettled.saturating_mul(8));
        let frame_body = self
            .limits
            .frame_body
            .max(usize::try_from(receipt).unwrap_or(usize::MAX));
        self.decoder.set_limits(Limits {
            frame_body,
            ..self.limits
        });
        self.welcomed = true;
        for picture in std::mem::take(&mut self.waiting) {
            if self.fits(&picture) {
                self.waiting.push_back(picture);
            } else {
                self.actions.push_back(Action::Ended {
                    handle: picture.handle,
                    ending: Ending::CannotArchive,
                });
            }
        }
    }

    /// Whether `number` was offered; a protocol error if not.
    fn offered(&mut self, number: u64) -> bool {
        if number >= self.next_picture {
            self.close(Some(ProtocolError::UnofferedPicture { picture: number }));
            return false;
        }
        true
    }

    fn on_want(&mut self, want: Want) {
        let count = want.answers.len();
        if self.offers.front() != Some(&(want.first, count)) {
            return self.close(Some(ProtocolError::UnexpectedWant {
                first: want.first,
                count: count as u64,
            }));
        }
        for (number, answer) in (want.first..).zip(&want.answers) {
            if let (Answer::Send { from }, Some(open)) = (answer, self.pictures.get(&number))
                && open.phase == Phase::Offered
                && *from > open.size
            {
                return self.close(Some(ProtocolError::FromBeyondSize {
                    picture: number,
                    from: *from,
                    size: open.size,
                }));
            }
        }
        self.offers.pop_front();
        for (number, answer) in (want.first..).zip(want.answers) {
            // A picture that ended before its Want (its word came first) is
            // no longer followed.
            let Some(open) = self.pictures.get_mut(&number) else {
                continue;
            };
            if open.phase != Phase::Offered {
                continue;
            }
            match answer {
                Answer::Stored => open.phase = Phase::Stored,
                Answer::Send { from } => {
                    open.phase = Phase::Waiting { from };
                    self.wanted.insert((open.size - from, number));
                    self.by_age.insert(number);
                }
                Answer::Busy => self.end(number, Ending::OfferAgainLater),
            }
        }
    }

    /// Opens uploads for the wanted pictures while fewer than
    /// [`Limits::uploads`] are open: one place goes to the oldest wanted,
    /// whatever its size, the others to the smallest.
    fn start_uploads(&mut self) {
        while !self.closed && self.uploads < self.limits.uploads {
            let number = if self.aged.is_none() {
                let Some(number) = self.by_age.pop_first() else {
                    return;
                };
                self.aged = Some(number);
                number
            } else {
                let Some((_, number)) = self.wanted.pop_first() else {
                    return;
                };
                self.by_age.remove(&number);
                number
            };
            let Some(open) = self.pictures.get_mut(&number) else {
                self.aged = self.aged.filter(|&n| n != number);
                continue;
            };
            let Phase::Waiting { from } = open.phase else {
                self.aged = self.aged.filter(|&n| n != number);
                continue;
            };
            self.wanted.remove(&(open.size - from, number));
            let stream = self.next_stream;
            self.next_stream += 1;
            self.streams.insert(stream, number);
            self.uploads += 1;
            open.phase = Phase::Uploading {
                stream,
                next: from,
                step: Step::Writing,
            };
            let mut header = Vec::new();
            // A number and a `from` not beyond a size below 2^62.
            let _ = UploadHeader {
                picture: number,
                from,
            }
            .encode(&mut header);
            self.actions.push_back(Action::Open {
                stream,
                handle: open.handle,
                header,
            });
        }
    }

    /// Offers the pictures that wait, as many as the limits allow, in one
    /// Offer: only once the Welcome came and every control byte taken
    /// before is written, and then by the rule of refills of the type's doc.
    fn offer_waiting(&mut self) {
        if self.closed || !self.welcomed || self.unwritten || self.waiting.is_empty() {
            return;
        }
        // A full batch waits for places for all of it; fewer than a batch go
        // once they fit and no Offer awaits its Want.
        let full = self.limits.offer.min(self.limits.unsettled);
        let free = self.limits.unsettled.saturating_sub(self.unsettled);
        let waiting = self.waiting.len();
        let go = if waiting >= full {
            free >= full
        } else {
            free >= waiting && self.offers.is_empty()
        };
        if !go {
            return;
        }
        let first = self.next_picture;
        let mut batch: Vec<Picture> = Vec::new();
        let mut entries = 0;
        while let Some(picture) = self.waiting.front() {
            let count = batch.len() + 1;
            let len = offered_len(picture);
            if count > self.limits.offer
                || self.unsettled + count > self.limits.unsettled
                || varint::shortest_len(first) + varint::shortest_len(count as u64) + entries + len
                    > self.limits.frame_body
            {
                break;
            }
            entries += len;
            let Some(picture) = self.waiting.pop_front() else {
                break;
            };
            batch.push(picture);
        }
        if batch.is_empty() {
            return;
        }
        let count = batch.len();
        self.next_picture = first + count as u64;
        self.unsettled += count;
        self.offers.push_back((first, count));
        let mut pictures = Vec::with_capacity(count);
        for (number, picture) in (first..).zip(batch) {
            self.pictures.insert(
                number,
                Open {
                    handle: picture.handle,
                    size: picture.size,
                    phase: Phase::Offered,
                },
            );
            pictures.push(Offered {
                hash: picture.hash,
                size: picture.size,
                reported: picture.reported,
                album: picture.album,
                name: picture.name,
            });
        }
        self.send(&Message::Offer(Offer { first, pictures }));
    }

    /// The device gives the picture up: its stream is reset and GivenUp
    /// sent. Its place among the unsettled is free at once.
    fn give_up(&mut self, number: u64) {
        self.send(&Message::GivenUp(GivenUp { picture: number }));
        self.end(number, Ending::OfferAgainLater);
        self.start_uploads();
    }

    /// The picture ended: its stream, if still written on, is reset.
    fn end(&mut self, number: u64, ending: Ending) {
        let Some(open) = self.pictures.remove(&number) else {
            return;
        };
        self.unsettled -= 1;
        match open.phase {
            Phase::Waiting { from } => {
                self.wanted.remove(&(open.size - from, number));
                self.by_age.remove(&number);
            }
            Phase::Uploading { stream, .. } => {
                self.streams.remove(&stream);
                self.uploads -= 1;
                self.actions.push_back(Action::Reset { stream });
            }
            Phase::Held => self.uploads -= 1,
            Phase::Offered | Phase::Stored => {}
        }
        if self.aged == Some(number) {
            self.aged = None;
        }
        self.actions.push_back(Action::Ended {
            handle: open.handle,
            ending,
        });
    }

    fn send(&mut self, message: &Message) {
        // Every field is below 2^62 (see `fits`): the encoding does not fail.
        let _ = message.encode(&mut self.out);
    }

    /// Ends the session: nothing more is sent or done, and every picture
    /// open or waiting ends as not ended.
    fn close(&mut self, error: Option<ProtocolError>) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.out.clear();
        self.actions
            .retain(|action| matches!(action, Action::Ended { .. }));
        let open = std::mem::take(&mut self.pictures);
        let waiting = std::mem::take(&mut self.waiting);
        let handles = open
            .into_values()
            .map(|open| open.handle)
            .chain(waiting.into_iter().map(|picture| picture.handle));
        for handle in handles {
            self.actions.push_back(Action::Ended {
                handle,
                ending: Ending::NotEnded,
            });
        }
        self.offers.clear();
        self.wanted.clear();
        self.by_age.clear();
        self.aged = None;
        self.streams.clear();
        self.unsettled = 0;
        self.uploads = 0;
        if let Some(error) = error {
            self.actions.push_back(Action::End(error));
        }
    }

    /// The counters agree with a count of the pictures (in debug builds).
    fn check(&self) {
        if cfg!(debug_assertions) && !self.closed {
            let open = self
                .pictures
                .values()
                .filter(|p| matches!(p.phase, Phase::Uploading { .. } | Phase::Held))
                .count();
            debug_assert_eq!(self.unsettled, self.pictures.len(), "unsettled counter");
            debug_assert_eq!(self.uploads, open, "upload counter");
            debug_assert!(
                self.uploads <= self.limits.uploads,
                "uploads over the limit"
            );
            debug_assert!(self.waiting.len() <= self.bound, "waiting over the bound");
            debug_assert_eq!(self.wanted.len(), self.by_age.len(), "wanted sets");
            debug_assert!(
                self.aged.is_none_or(|n| self
                    .pictures
                    .get(&n)
                    .is_some_and(|p| matches!(p.phase, Phase::Uploading { .. } | Phase::Held))),
                "the oldest's place"
            );
        }
    }
}

/// The bytes one picture takes in an Offer.
fn offered_len(picture: &Picture) -> usize {
    let string = |text: &str| varint::shortest_len(text.len() as u64) + text.len();
    32 + varint::shortest_len(picture.size)
        + varint::shortest_len(zigzag(picture.reported))
        + string(&picture.album)
        + string(&picture.name)
}
