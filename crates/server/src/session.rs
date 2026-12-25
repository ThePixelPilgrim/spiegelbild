//! Carries out the server machine's commands on the archive.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;

use spiegelbild_archive::{
    ArchiveError, ContentHash, ContentStore, DeviceId, FinishError, Held, Layout, Picture,
    ReceiveError, Receiving, archive_picture,
};
use spiegelbild_wire::{
    Began, Command, Filed, Finished, Found, Hash, Limits, Outcome, ProtocolError, ServerSession,
    Wrote,
};

/// Something the transport is to do for the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// Stop reading upload stream `stream` and drop what is held of it.
    StopReading { stream: u64 },
    /// Hand in again the bytes of upload stream `stream` not yet taken.
    /// Given only for a stream that goes on: not for one the machine
    /// stopped.
    Resume { stream: u64 },
    /// Hand in again the control bytes not yet taken.
    ResumeControl,
    /// End the connection with this error, then tell [`Session::gone`].
    End(ProtocolError),
}

/// The step of the archive in which a [`Fault`] came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    LookUp,
    Begin,
    Write,
    Finish,
    Archive,
}

/// An error of the disk, which the machine was told of as "failed": for the
/// operator's log.
#[derive(Debug)]
pub struct Fault {
    /// The picture's number on this connection.
    pub picture: u64,
    /// The content, when the session knows it.
    pub hash: Option<ContentHash>,
    pub step: Step,
    pub error: io::Error,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "picture {}", self.picture)?;
        if let Some(hash) = &self.hash {
            write!(f, " ({})", hash.to_hex())?;
        }
        write!(f, ", {:?}: {}", self.step, self.error)
    }
}

/// Limits that cannot work together (see [`Limits::workable`]): a device
/// would refuse the Welcome that tells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnworkableLimits(pub Limits);

impl fmt::Display for UnworkableLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "limits that cannot work together: {:?}", self.0)
    }
}

impl std::error::Error for UnworkableLimits {}

/// The disk half of the server's driver for one connection: it owns the
/// connection's [`ServerSession`], carries out each command on the archive
/// when it takes it, and answers at once. It does no network input or
/// output; its transport hands in what arrived and carries out its
/// [`Order`]s.
///
/// It decides nothing. Each command goes to one call of the archive, and
/// each outcome of that call is one answer of the machine:
///
/// | Command | Outcome of the archive | Answer |
/// |---|---|---|
/// | `LookUp` | `look_up`: `Held::Stored` | `Found::Stored` |
/// | | `look_up`: `Held::Received(n)` | `Found::Received(n)` |
/// | | `look_up`: an I/O error | `Found::Failed`, a [`Fault`] |
/// | `Begin` | `receive`: a `Receiving` at offset `n` | `Began::Ready(n)`; the `Receiving` is kept |
/// | | `receive`: `AlreadyStored` | `Began::AlreadyStored` |
/// | | `receive`: `Busy` | `Began::Busy` |
/// | | `receive`: an I/O error | `Began::Failed`, a [`Fault`] |
/// | `Write` | `Receiving::write`: done | `Wrote::Ok` |
/// | | `Receiving::write`: an I/O error | `Wrote::Failed`, a [`Fault`] |
/// | `Finish` | `Receiving::finish`: stored | `Finished::Stored` |
/// | | `finish`: `HashMismatch` (the partial upload is gone) | `Finished::Mismatch` |
/// | | `finish`: `Incomplete` or an I/O error | `Finished::Failed`, a [`Fault`] |
/// | `Archive` | `archive_picture`: both entries made | `Filed::Archived` |
/// | | `archive_picture`: `UnusableName` | `Filed::CannotArchive` |
/// | | `archive_picture`: `Io` | `Filed::Failed`, a [`Fault`] |
/// | `LetGo` | the `Receiving` dropped: its lock let go, its bytes kept | none |
/// | `StopReading` | none | none; [`Order::StopReading`] |
/// | `End` | none | none; [`Order::End`] |
///
/// The look-up is a snapshot: what `receive` says when the upload begins is
/// the truth, and the machine decides what a difference means. A write or
/// finish for a picture whose content is not held (the machine would have
/// broken its word) is answered as failed, with a [`Fault`], never a panic.
///
/// **Errors of the disk** reach the machine as "failed" and are kept, one
/// [`Fault`] each, until [`take_faults`](Session::take_faults): for the
/// operator's log. A refused name is no fault: the device is told.
///
/// **A transport MUST:**
/// - take every output after every input: [`take_bytes`], [`next_order`]
///   until it gives `None`, and [`take_faults`];
/// - write the control bytes in the order taken, and hand in no more
///   control bytes while those taken earlier are not yet written to the
///   transport;
/// - keep what an input left untaken, and hand it in again on
///   [`Order::Resume`] (the bytes of that upload stream) or
///   [`Order::ResumeControl`] (the control bytes); new bytes may always be
///   handed in with the old;
/// - hand in the end of an upload stream only once all its bytes are
///   taken; its reset at any time;
/// - stop reading a stream on [`Order::StopReading`] and drop what it holds
///   of it;
/// - give the peer credit for a new upload stream only once the session
///   was told of an old one's end or reset, or stopped it, and never allow
///   more than twice [`Limits::uploads`] at once; the connection's receive
///   window must leave room for that many streams whose bytes are not yet
///   read and for the control stream's window besides (control bytes held
///   back take connection credit too);
/// - tell [`gone`] when the connection ends, also after [`Order::End`].
///
/// Memory is bounded by the [`Limits`]: one `Receiving` per content the
/// machine holds open, the commands the machine gives, and nothing that
/// grows with the size of a content. Content bytes are written from the
/// slice handed in.
///
/// [`take_bytes`]: Session::take_bytes
/// [`next_order`]: Session::next_order
/// [`take_faults`]: Session::take_faults
/// [`gone`]: Session::gone
pub struct Session<'a> {
    machine: ServerSession,
    layout: &'a Layout,
    device: DeviceId,
    /// Commands taken from the machine and not yet carried out.
    queue: VecDeque<Command>,
    /// One per content the machine has opened and not finished or let go.
    open: BTreeMap<u64, (ContentHash, Receiving)>,
    out: Vec<u8>,
    orders: VecDeque<Order>,
    faults: Vec<Fault>,
    /// Upload streams whose begin was answered during the current input
    /// and that the machine did not stop.
    resumed: BTreeSet<u64>,
    /// Whether an answer was given during the current input.
    answered: bool,
}

/// The input being handed in, so that it is not told to resume itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Control,
    Stream(u64),
    Other,
}

impl<'a> Session<'a> {
    /// A session for a connection of `device`, over the archive `layout`.
    /// Refused for limits that are not [`workable`](Limits::workable).
    pub fn new(
        limits: Limits,
        layout: &'a Layout,
        device: DeviceId,
    ) -> Result<Self, UnworkableLimits> {
        if !limits.workable() {
            return Err(UnworkableLimits(limits));
        }
        Ok(Session {
            machine: ServerSession::new(limits),
            layout,
            device,
            queue: VecDeque::new(),
            open: BTreeMap::new(),
            out: Vec::new(),
            orders: VecDeque::new(),
            faults: Vec::new(),
            resumed: BTreeSet::new(),
            answered: false,
        })
    }

    /// Bytes of the control stream. Advances `bytes` past what the machine
    /// took; the rest is to be handed in again on [`Order::ResumeControl`]
    /// (or with new bytes).
    ///
    /// Within one call the session hands the rest of the input to the
    /// machine while its own output of that input is not yet sent. What
    /// bounds that output: the session answers every command at once, so
    /// the messages a control message brings about come in the same call,
    /// and they are at most 15 times the input's length, and once per call
    /// `22 × uploads` (of [`Limits`]) bytes more:
    /// - a Hello (at least 3 bytes) gets the Welcome (at most 43: type,
    ///   length, version and five limits);
    /// - an Offer of `n` pictures (at least `4 + 36 n` bytes: each picture
    ///   is a hash and four fields) gets its Want (at most `25 + 9 n`) and,
    ///   per picture, a Refusal or an entry of a Receipt (at most 11 each);
    /// - a GivenUp (at least 3 bytes) brings about nothing for its own
    ///   picture; the place its let-go frees may let a held-back begin go
    ///   out, which, answered busy, stored or failed, frees the next. Each
    ///   of those pictures, at most twice `uploads` (the streams the
    ///   machine reads), gets one Refusal or Receipt entry (at most 11).
    ///
    /// No Receipt entry of an earlier input adds to this: the session takes
    /// the machine's bytes after every answer, and that flushes the Receipt
    /// the machine gathers, so between inputs the machine holds none.
    ///
    /// The transport must leave room for it: the send buffer of the control
    /// stream must take 15 times the control bytes it hands in at once and
    /// `22 × uploads` bytes more, besides what it holds unwritten.
    pub fn control_bytes(&mut self, bytes: &mut &[u8]) {
        loop {
            self.machine.control_bytes(bytes);
            let answered = self.carry_out();
            if !answered || bytes.is_empty() {
                break;
            }
        }
        self.finish_input(Input::Control);
    }

    /// The device opened upload stream `stream`.
    pub fn upload_open(&mut self, stream: u64) {
        self.machine.upload_open(stream);
        self.carry_out();
        self.finish_input(Input::Other);
    }

    /// Bytes of upload stream `stream`. Advances `bytes` past what the
    /// machine took; the rest is to be handed in again on
    /// [`Order::Resume`] (or with new bytes).
    pub fn upload_bytes(&mut self, stream: u64, bytes: &mut &[u8]) {
        loop {
            let write = self.machine.upload_bytes(stream, bytes);
            let mut again = false;
            if let Some(write) = write {
                self.take_outputs();
                let outcome = self.write(write.picture, write.bytes);
                self.machine.answer(write.picture, outcome);
                self.answered = true;
                again = true;
            }
            self.carry_out();
            again |= self.resumed.remove(&stream);
            if !again || bytes.is_empty() {
                break;
            }
        }
        self.finish_input(Input::Stream(stream));
    }

    /// Upload stream `stream` ended; every byte of it was taken.
    pub fn upload_end(&mut self, stream: u64) {
        self.machine.upload_end(stream);
        self.carry_out();
        self.finish_input(Input::Other);
    }

    /// The device reset upload stream `stream`.
    pub fn upload_reset(&mut self, stream: u64) {
        self.machine.upload_reset(stream);
        self.carry_out();
        self.finish_input(Input::Other);
    }

    /// The connection is gone: what the session holds is let go.
    pub fn gone(&mut self) {
        self.machine.gone();
        self.carry_out();
        self.finish_input(Input::Other);
    }

    /// The bytes to send on the control stream; empty when there are none.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// The next order for the transport.
    pub fn next_order(&mut self) -> Option<Order> {
        self.orders.pop_front()
    }

    /// The errors of the disk since the last call, for the operator.
    pub fn take_faults(&mut self) -> Vec<Fault> {
        std::mem::take(&mut self.faults)
    }

    /// Takes every output of the machine.
    fn take_outputs(&mut self) {
        self.out.extend(self.machine.take_bytes());
        while let Some(command) = self.machine.next_command() {
            self.queue.push_back(command);
        }
    }

    /// Carries out every command taken, and those that come of them, in
    /// order; whether an answer was given.
    fn carry_out(&mut self) -> bool {
        let mut answered = false;
        self.take_outputs();
        while let Some(command) = self.queue.pop_front() {
            if let Some((picture, outcome)) = self.execute(command) {
                self.machine.answer(picture, outcome);
                self.take_outputs();
                answered = true;
            }
        }
        self.answered |= answered;
        answered
    }

    /// The orders an input leaves for the transport.
    fn finish_input(&mut self, input: Input) {
        for stream in std::mem::take(&mut self.resumed) {
            if input != Input::Stream(stream) {
                self.orders.push_back(Order::Resume { stream });
            }
        }
        if std::mem::take(&mut self.answered) && input != Input::Control {
            self.orders.push_back(Order::ResumeControl);
        }
    }

    fn execute(&mut self, command: Command) -> Option<(u64, Outcome)> {
        match command {
            Command::LookUp {
                picture,
                hash,
                size,
            } => {
                let hash = content_hash(&hash);
                let found = match self.store().look_up(&hash, size) {
                    Ok(Held::Stored) => Found::Stored,
                    Ok(Held::Received(len)) => Found::Received(len),
                    Err(error) => {
                        self.fault(picture, Some(hash), Step::LookUp, error);
                        Found::Failed
                    }
                };
                Some((picture, Outcome::Found(found)))
            }
            Command::Begin {
                picture,
                hash,
                size,
                stream,
            } => {
                let hash = content_hash(&hash);
                let began = match self.store().receive(hash, size) {
                    Ok(receiving) => {
                        let at = receiving.offset();
                        self.open.insert(picture, (hash, receiving));
                        Began::Ready(at)
                    }
                    Err(ReceiveError::AlreadyStored) => Began::AlreadyStored,
                    Err(ReceiveError::Busy) => Began::Busy,
                    Err(ReceiveError::Io(error)) => {
                        self.fault(picture, Some(hash), Step::Begin, error);
                        Began::Failed
                    }
                };
                self.resumed.insert(stream);
                Some((picture, Outcome::Began(began)))
            }
            Command::Finish { picture } => {
                let finished = match self.open.remove(&picture) {
                    Some((hash, receiving)) => match receiving.finish() {
                        Ok(()) => Finished::Stored,
                        Err(FinishError::HashMismatch) => Finished::Mismatch,
                        Err(FinishError::Incomplete { have, want }) => {
                            let error = io::Error::other(format!(
                                "the disk holds {have} bytes of the content, {want} were received"
                            ));
                            self.fault(picture, Some(hash), Step::Finish, error);
                            Finished::Failed
                        }
                        Err(FinishError::Io(error)) => {
                            self.fault(picture, Some(hash), Step::Finish, error);
                            Finished::Failed
                        }
                    },
                    None => {
                        self.fault(picture, None, Step::Finish, not_open());
                        Finished::Failed
                    }
                };
                Some((picture, Outcome::Finished(finished)))
            }
            Command::Archive {
                picture,
                hash,
                album,
                name,
                reported,
            } => {
                let offered = Picture {
                    hash: content_hash(&hash),
                    album: &album,
                    name: &name,
                    reported_unix: reported,
                };
                let filed = match archive_picture(self.layout, &self.device, &offered) {
                    Ok(_) => Filed::Archived,
                    Err(ArchiveError::UnusableName(_)) => Filed::CannotArchive,
                    Err(ArchiveError::Io(error)) => {
                        self.fault(picture, Some(offered.hash), Step::Archive, error);
                        Filed::Failed
                    }
                };
                Some((picture, Outcome::Filed(filed)))
            }
            Command::LetGo { picture } => {
                self.open.remove(&picture);
                None
            }
            Command::StopReading { stream } => {
                // A stream the machine stops does not go on: its begin, if
                // answered in this input, is not resumed.
                self.resumed.remove(&stream);
                self.orders.push_back(Order::StopReading { stream });
                None
            }
            Command::End(error) => {
                self.orders.push_back(Order::End(error));
                None
            }
        }
    }

    fn write(&mut self, picture: u64, bytes: &[u8]) -> Outcome {
        let (hash, error) = match self.open.get_mut(&picture) {
            Some((hash, receiving)) => match receiving.write(bytes) {
                Ok(()) => return Outcome::Wrote(Wrote::Ok),
                Err(error) => (Some(*hash), error),
            },
            None => (None, not_open()),
        };
        self.fault(picture, hash, Step::Write, error);
        Outcome::Wrote(Wrote::Failed)
    }

    fn fault(&mut self, picture: u64, hash: Option<ContentHash>, step: Step, error: io::Error) {
        self.faults.push(Fault {
            picture,
            hash,
            step,
            error,
        });
    }

    fn store(&self) -> ContentStore<'a> {
        ContentStore::new(self.layout)
    }
}

/// A write or finish for a picture whose content the session does not
/// hold: the machine broke its word. Answered as failed, never a panic.
fn not_open() -> io::Error {
    io::Error::other("the machine names a content that is not open for this picture")
}

/// The archive's name for a hash of the wire.
fn content_hash(hash: &Hash) -> ContentHash {
    ContentHash::from_bytes(hash.0)
}
