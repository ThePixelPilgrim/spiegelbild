//! What the tests of the machines share: a scripted archive in memory that
//! answers the server machine's commands the way the real archive would, a
//! driver that carries them out, a driver of the device's machine over
//! pretend pictures, a link that joins the two machines in memory, and a
//! generator of garbage.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use spiegelbild_wire::{
    Action, Answer, Began, Command, Decoder, DeviceSession, Ending, Filed, Finished, Found,
    GivenUp, Handle, Hash, Hello, Limits, Message, Outcome, Picture, ProtocolError, Reason,
    Refusal, ServerSession, UploadHeader, UploadHeaderReader, VERSION, Want, Wrote,
};

pub fn encode(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    message.encode(&mut out).unwrap();
    out
}

pub fn upload_header(picture: u64, from: u64) -> Vec<u8> {
    let mut out = Vec::new();
    UploadHeader { picture, from }.encode(&mut out).unwrap();
    out
}

pub fn hello() -> Vec<u8> {
    encode(&Message::Hello(Hello { version: VERSION }))
}

/// The commands that wait for an answer, and the writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    LookUp,
    Begin,
    Write,
    Finish,
    Archive,
}

/// Who holds a content open for writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// A picture of the session with this tag.
    Picture(u64, u64),
    /// Another connection, as a test sets it.
    Elsewhere,
}

#[derive(Debug, Default)]
struct Content {
    stored: Option<Vec<u8>>,
    received: Vec<u8>,
    size: u64,
    writer: Option<Writer>,
}

/// An archive in memory. Per hash it holds the stored bytes, or the bytes
/// received so far and whether a writer holds them. It answers commands as
/// the real archive does; `finish` compares the bytes with the content a
/// test registered for the hash with [`Archive::expect`], since nothing here
/// hashes.
#[derive(Debug, Default)]
pub struct Archive {
    contents: BTreeMap<Hash, Content>,
    expected: BTreeMap<Hash, Vec<u8>>,
    /// The content each picture is writing, by the tag of its session and
    /// its number.
    writing: BTreeMap<(u64, u64), Hash>,
    /// The tag of the session whose commands are carried out now: two
    /// servers that share one archive set it before each of their turns.
    pub session: u64,
    /// Entries made: hash, album, name, reported time.
    pub entries: Vec<(Hash, String, String, i64)>,
    refused: BTreeSet<(String, String)>,
    scripted: Vec<(Kind, Hash, Outcome)>,
}

impl Archive {
    pub fn new() -> Self {
        Archive::default()
    }

    /// The bytes whose hash `hash` is.
    pub fn expect(&mut self, hash: Hash, content: &[u8]) {
        self.expected.insert(hash, content.to_vec());
    }

    /// A content stored before (by this or another device).
    pub fn store(&mut self, hash: Hash, content: &[u8]) {
        let entry = self.contents.entry(hash).or_default();
        entry.stored = Some(content.to_vec());
    }

    /// Bytes of a content received from somewhere else.
    pub fn receive_elsewhere(&mut self, hash: Hash, bytes: &[u8]) {
        self.contents
            .entry(hash)
            .or_default()
            .received
            .extend_from_slice(bytes);
    }

    /// Another connection holds the content open for writing.
    pub fn lock_elsewhere(&mut self, hash: Hash) {
        let content = self.contents.entry(hash).or_default();
        assert_eq!(content.writer, None, "a second writer of {hash:?}");
        content.writer = Some(Writer::Elsewhere);
    }

    /// A picture under this album and name cannot be archived.
    pub fn refuse_name(&mut self, album: &str, name: &str) {
        self.refused.insert((album.to_string(), name.to_string()));
    }

    /// The next command of `kind` for `hash` is answered with `outcome`.
    pub fn script(&mut self, kind: Kind, hash: Hash, outcome: Outcome) {
        self.scripted.push((kind, hash, outcome));
    }

    pub fn stored(&self, hash: Hash) -> Option<&[u8]> {
        self.contents.get(&hash)?.stored.as_deref()
    }

    pub fn received(&self, hash: Hash) -> &[u8] {
        self.contents.get(&hash).map_or(&[], |c| &c.received)
    }

    /// Whether a writer of this session holds the content.
    pub fn held(&self, hash: Hash) -> bool {
        self.contents
            .get(&hash)
            .is_some_and(|c| matches!(c.writer, Some(Writer::Picture(..))))
    }

    /// Whether any picture of this session holds a content open.
    pub fn holds_any(&self) -> bool {
        self.contents
            .values()
            .any(|c| matches!(c.writer, Some(Writer::Picture(..))))
    }

    fn scripted(&mut self, kind: Kind, hash: Hash) -> Option<Outcome> {
        let at = self
            .scripted
            .iter()
            .position(|&(k, h, _)| k == kind && h == hash)?;
        Some(self.scripted.remove(at).2)
    }

    /// Carries out a command; gives its outcome, `None` for those that have none.
    pub fn carry_out(&mut self, command: &Command) -> Option<Outcome> {
        match command {
            Command::LookUp { hash, size, .. } => Some(self.look_up(*hash, *size)),
            Command::Begin {
                picture,
                hash,
                size,
                ..
            } => Some(self.begin(*picture, *hash, *size)),
            Command::Finish { picture } => Some(self.finish(*picture)),
            Command::Archive {
                hash,
                album,
                name,
                reported,
                ..
            } => Some(self.archive(*hash, album, name, *reported)),
            Command::LetGo { picture } => {
                self.let_go(*picture);
                None
            }
            Command::StopReading { .. } | Command::End(_) => None,
        }
    }

    fn look_up(&mut self, hash: Hash, size: u64) -> Outcome {
        if let Some(outcome) = self.scripted(Kind::LookUp, hash) {
            return outcome;
        }
        let found = match self.contents.get(&hash) {
            Some(c) if c.stored.is_some() => Found::Stored,
            Some(c) if c.received.len() as u64 <= size => Found::Received(c.received.len() as u64),
            _ => Found::Received(0),
        };
        Outcome::Found(found)
    }

    fn begin(&mut self, picture: u64, hash: Hash, size: u64) -> Outcome {
        let scripted = self.scripted(Kind::Begin, hash);
        let content = self.contents.entry(hash).or_default();
        if let Some(outcome) = scripted {
            if let Outcome::Began(Began::Ready(_)) = outcome {
                assert_eq!(content.writer, None, "a second writer of {hash:?}");
                content.writer = Some(Writer::Picture(self.session, picture));
                content.size = size;
                self.writing.insert((self.session, picture), hash);
            }
            return outcome;
        }
        if content.writer.is_some() {
            return Outcome::Began(Began::Busy);
        }
        if content.stored.is_some() {
            content.received.clear();
            return Outcome::Began(Began::AlreadyStored);
        }
        if content.received.len() as u64 > size {
            content.received.clear();
        }
        assert_eq!(content.writer, None, "a second writer of {hash:?}");
        content.writer = Some(Writer::Picture(self.session, picture));
        content.size = size;
        self.writing.insert((self.session, picture), hash);
        Outcome::Began(Began::Ready(content.received.len() as u64))
    }

    /// Appends bytes to the content `picture` writes.
    pub fn write(&mut self, picture: u64, bytes: &[u8]) -> Outcome {
        let Some(&hash) = self.writing.get(&(self.session, picture)) else {
            return Outcome::Wrote(Wrote::Failed);
        };
        if let Some(outcome) = self.scripted(Kind::Write, hash) {
            return outcome;
        }
        let content = self.contents.get_mut(&hash).expect("a content written");
        if content.writer != Some(Writer::Picture(self.session, picture))
            || content.received.len() as u64 + bytes.len() as u64 > content.size
        {
            return Outcome::Wrote(Wrote::Failed);
        }
        content.received.extend_from_slice(bytes);
        Outcome::Wrote(Wrote::Ok)
    }

    fn finish(&mut self, picture: u64) -> Outcome {
        let Some(hash) = self.writing.remove(&(self.session, picture)) else {
            return Outcome::Finished(Finished::Failed);
        };
        let scripted = self.scripted(Kind::Finish, hash);
        let expected = self.expected.get(&hash).cloned();
        let content = self.contents.get_mut(&hash).expect("a content written");
        content.writer = None;
        if let Some(outcome) = scripted {
            if outcome == Outcome::Finished(Finished::Mismatch) {
                content.received.clear();
            }
            return outcome;
        }
        if content.received.len() as u64 != content.size {
            return Outcome::Finished(Finished::Failed);
        }
        if Some(&content.received) == expected.as_ref() {
            content.stored = Some(std::mem::take(&mut content.received));
            Outcome::Finished(Finished::Stored)
        } else {
            content.received.clear();
            Outcome::Finished(Finished::Mismatch)
        }
    }

    fn archive(&mut self, hash: Hash, album: &str, name: &str, reported: i64) -> Outcome {
        if let Some(outcome) = self.scripted(Kind::Archive, hash) {
            return outcome;
        }
        if self.stored(hash).is_none() {
            return Outcome::Filed(Filed::Failed);
        }
        if self
            .refused
            .contains(&(album.to_string(), name.to_string()))
        {
            return Outcome::Filed(Filed::CannotArchive);
        }
        self.entries
            .push((hash, album.to_string(), name.to_string(), reported));
        Outcome::Filed(Filed::Archived)
    }

    fn let_go(&mut self, picture: u64) {
        if let Some(hash) = self.writing.remove(&(self.session, picture))
            && let Some(content) = self.contents.get_mut(&hash)
        {
            content.writer = None;
        }
    }
}

/// What the driver was told to do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logged {
    Command(Command),
    Write { picture: u64, bytes: Vec<u8> },
}

impl Logged {
    fn kind(&self) -> Option<Kind> {
        match self {
            Logged::Command(Command::LookUp { .. }) => Some(Kind::LookUp),
            Logged::Command(Command::Begin { .. }) => Some(Kind::Begin),
            Logged::Command(Command::Finish { .. }) => Some(Kind::Finish),
            Logged::Command(Command::Archive { .. }) => Some(Kind::Archive),
            Logged::Write { .. } => Some(Kind::Write),
            Logged::Command(_) => None,
        }
    }
}

/// The picture a command is for, if it waits for an answer.
fn picture_of(command: &Command) -> Option<u64> {
    match command {
        Command::LookUp { picture, .. }
        | Command::Begin { picture, .. }
        | Command::Finish { picture }
        | Command::Archive { picture, .. } => Some(*picture),
        _ => None,
    }
}

/// The bytes the transport holds for an upload stream, not yet taken.
#[derive(Debug, Default)]
struct Pending {
    bytes: Vec<u8>,
    end: bool,
}

/// A content the driver opened (its begin answered ready).
#[derive(Debug)]
struct Opened {
    next: u64,
    size: u64,
    /// Its finish or let-go was given.
    closed: bool,
}

/// What the driver checks of the machine as it goes. A breach panics.
#[derive(Debug, Default)]
struct Monitor {
    limits: Limits,
    /// The command or write unanswered per picture.
    outstanding: BTreeMap<u64, Kind>,
    /// The size each picture's begin named.
    sizes: BTreeMap<u64, u64>,
    opened: BTreeMap<u64, Opened>,
    let_go: BTreeSet<u64>,
    archived: BTreeSet<u64>,
    /// Pictures whose GivenUp the machine has read: nothing but one
    /// let-go may be commanded for them.
    given_up: BTreeSet<u64>,
    /// The same, once the outputs of the input that read the GivenUp are
    /// taken: no Receipt or Refusal may come for them.
    given_up_told: BTreeSet<u64>,
    receipted: BTreeSet<u64>,
    decoder: Option<Decoder>,
    read: usize,
}

impl Monitor {
    /// The most commands queued plus commands and writes unanswered, as the
    /// machine's doc states it.
    fn bound(&self) -> usize {
        2 * self.limits.unsettled + 4 * self.limits.uploads + 1
    }

    fn commanded(&mut self, command: &Command) {
        let picture = match command {
            Command::LookUp { picture, .. }
            | Command::Begin { picture, .. }
            | Command::Finish { picture }
            | Command::Archive { picture, .. }
            | Command::LetGo { picture } => *picture,
            Command::StopReading { .. } | Command::End(_) => return,
        };
        assert!(
            !self.let_go.contains(&picture),
            "{command:?} after the let-go of picture {picture}"
        );
        assert!(
            !self.given_up.contains(&picture) || matches!(command, Command::LetGo { .. }),
            "{command:?} after picture {picture} was given up"
        );
        assert!(
            !self.outstanding.contains_key(&picture),
            "{command:?} while {:?} is unanswered",
            self.outstanding.get(&picture)
        );
        match command {
            Command::LookUp { .. } => {
                self.outstanding.insert(picture, Kind::LookUp);
            }
            Command::Archive { .. } => {
                self.outstanding.insert(picture, Kind::Archive);
            }
            Command::Begin { size, .. } => {
                assert!(!self.sizes.contains_key(&picture), "a second begin");
                self.sizes.insert(picture, *size);
                self.outstanding.insert(picture, Kind::Begin);
            }
            Command::Finish { .. } => {
                self.close(picture, "finish");
                self.outstanding.insert(picture, Kind::Finish);
            }
            Command::LetGo { .. } => {
                self.close(picture, "let-go");
                self.let_go.insert(picture);
            }
            _ => {}
        }
        self.check_held();
    }

    fn close(&mut self, picture: u64, what: &str) {
        let opened = self
            .opened
            .get_mut(&picture)
            .unwrap_or_else(|| panic!("a {what} for picture {picture}, not opened"));
        assert!(
            !opened.closed,
            "a {what} for picture {picture}, closed already"
        );
        opened.closed = true;
    }

    fn wrote(&mut self, picture: u64, len: usize) {
        assert!(!self.let_go.contains(&picture), "a write after the let-go");
        assert!(
            !self.given_up.contains(&picture),
            "a write after picture {picture} was given up"
        );
        assert!(
            !self.outstanding.contains_key(&picture),
            "a write while another is unanswered"
        );
        let opened = self.opened.get_mut(&picture).expect("a write, not opened");
        assert!(!opened.closed, "a write to a closed content");
        assert!(
            opened.next + len as u64 <= opened.size,
            "a write past the size"
        );
        opened.next += len as u64;
        self.outstanding.insert(picture, Kind::Write);
    }

    fn answered(&mut self, picture: u64, outcome: Outcome) {
        self.outstanding.remove(&picture);
        match outcome {
            Outcome::Began(Began::Ready(next)) => {
                let size = self.sizes[&picture];
                self.opened.insert(
                    picture,
                    Opened {
                        next,
                        size,
                        closed: false,
                    },
                );
            }
            Outcome::Filed(Filed::Archived) => {
                self.archived.insert(picture);
            }
            _ => {}
        }
        self.check_held();
    }

    /// Contents open, begins unanswered and finishes unanswered, together.
    fn check_held(&self) {
        let open = self.opened.values().filter(|o| !o.closed).count();
        let out = self
            .outstanding
            .values()
            .filter(|&&k| k == Kind::Begin || k == Kind::Finish)
            .count();
        assert!(
            open + out <= self.limits.uploads,
            "{open} contents open and {out} begun or finishing, limit {}",
            self.limits.uploads
        );
    }

    fn check_bound(&self, queued: usize) {
        assert!(
            queued + self.outstanding.len() <= self.bound(),
            "{queued} commands queued and {} unanswered, bound {}",
            self.outstanding.len(),
            self.bound()
        );
    }

    fn sent(&mut self, sent: &[u8]) {
        let decoder = self
            .decoder
            .get_or_insert_with(|| Decoder::new(Limits::default()));
        let mut input = &sent[self.read..];
        while let Some(message) = decoder.next_message(&mut input).unwrap() {
            match message {
                Message::Receipt(receipt) => {
                    for picture in receipt.pictures {
                        assert!(
                            self.archived.contains(&picture),
                            "a Receipt for {picture}, not archived"
                        );
                        assert!(
                            !self.given_up_told.contains(&picture),
                            "a Receipt for {picture}, given up"
                        );
                        assert!(self.receipted.insert(picture), "a second Receipt");
                    }
                }
                Message::Refusal(refusal) => assert!(
                    !self.given_up_told.contains(&refusal.picture),
                    "a Refusal for {}, given up",
                    refusal.picture
                ),
                _ => {}
            }
        }
        self.read = sent.len();
    }
}

/// Work the driver has before it: one input to the machine each.
#[derive(Debug)]
enum Work {
    /// Carry out a command or write and give its answer.
    Answer(Held),
    /// Hand in the bytes of a stream not yet taken.
    FeedStream(u64),
    /// Hand in the control bytes not yet taken.
    FeedControl,
}

/// A command or write that waits for its answer.
#[derive(Debug)]
enum Held {
    Command(Command),
    Write {
        picture: u64,
        bytes: Vec<u8>,
        stream: u64,
    },
}

impl Held {
    fn kind(&self) -> Option<Kind> {
        match self {
            Held::Command(Command::LookUp { .. }) => Some(Kind::LookUp),
            Held::Command(Command::Begin { .. }) => Some(Kind::Begin),
            Held::Command(Command::Finish { .. }) => Some(Kind::Finish),
            Held::Command(Command::Archive { .. }) => Some(Kind::Archive),
            Held::Write { .. } => Some(Kind::Write),
            Held::Command(_) => None,
        }
    }
}

/// A driver of the server machine on the scripted archive, which keeps to
/// the machine's doc and to nothing more:
/// - after every input it takes every output;
/// - it answers each command at once, unless its kind is in `hold`; then it
///   waits until a test releases it, in any order;
/// - bytes of a stream the machine did not take are handed in again only
///   when new bytes come for the stream, after the answer to a `Begin`
///   naming the stream, or after the answer to a write of the stream; the
///   end of a stream once all its bytes are taken;
/// - control bytes the machine did not take are handed in again only when
///   new ones come or after an answer.
///
/// It checks the machine's promises to a driver as it goes, and panics on a
/// breach (see `Monitor`).
pub struct Server {
    pub session: ServerSession,
    pub archive: Archive,
    pub log: Vec<Logged>,
    /// Every answer given to the machine, in order: the picture and the
    /// outcome.
    pub answers: Vec<(u64, Outcome)>,
    /// Every byte the machine sent on the control stream.
    pub sent: Vec<u8>,
    pub hold: BTreeSet<Kind>,
    held: VecDeque<Held>,
    streams: BTreeMap<u64, Pending>,
    /// Control bytes not yet taken; the count taken so far; where the
    /// GivenUps handed in end, by that count.
    control: Vec<u8>,
    control_taken: usize,
    given_up_at: VecDeque<(usize, u64)>,
    work: VecDeque<Work>,
    pub ended: Option<ProtocolError>,
    monitor: Monitor,
}

impl Server {
    pub fn new(limits: Limits, archive: Archive) -> Self {
        Server {
            session: ServerSession::new(limits),
            archive,
            log: Vec::new(),
            answers: Vec::new(),
            sent: Vec::new(),
            hold: BTreeSet::new(),
            held: VecDeque::new(),
            streams: BTreeMap::new(),
            control: Vec::new(),
            control_taken: 0,
            given_up_at: VecDeque::new(),
            work: VecDeque::new(),
            ended: None,
            monitor: Monitor {
                limits,
                ..Monitor::default()
            },
        }
    }

    pub fn control(&mut self, bytes: &[u8]) {
        self.control.extend_from_slice(bytes);
        self.work.push_back(Work::FeedControl);
        self.run();
    }

    pub fn send(&mut self, message: &Message) {
        self.send_all(std::slice::from_ref(message));
    }

    /// Sends messages in one piece of control bytes.
    pub fn send_all(&mut self, messages: &[Message]) {
        let mut bytes = Vec::new();
        for message in messages {
            message.encode(&mut bytes).unwrap();
            if let Message::GivenUp(GivenUp { picture }) = message {
                let end = self.control_taken + self.control.len() + bytes.len();
                self.given_up_at.push_back((end, *picture));
            }
        }
        self.control(&bytes);
    }

    /// Sends GivenUp for `picture`.
    pub fn give_up(&mut self, picture: u64) {
        self.send(&Message::GivenUp(GivenUp { picture }));
    }

    /// Control bytes handed in and not yet taken.
    pub fn control_untaken(&self) -> usize {
        self.control.len()
    }

    /// Upload bytes handed in and not yet taken, over all streams.
    pub fn upload_untaken(&self) -> usize {
        self.streams.values().map(|p| p.bytes.len()).sum()
    }

    /// Bytes of upload stream `stream` handed in and not yet taken.
    pub fn stream_untaken(&self, stream: u64) -> usize {
        self.streams.get(&stream).map_or(0, |p| p.bytes.len())
    }

    /// Whether the machine still reads upload stream `stream`: it was
    /// opened and is not yet told of its end or reset, nor stopped.
    pub fn reads_stream(&self, stream: u64) -> bool {
        self.streams.contains_key(&stream)
    }

    /// A GivenUp for `picture` ends at byte `end` of all control bytes
    /// handed in (counted from the first): for a driver that hands in bytes
    /// of a device it did not make itself with [`Server::send_all`].
    pub fn mark_given_up(&mut self, end: usize, picture: u64) {
        self.given_up_at.push_back((end, picture));
    }

    pub fn open(&mut self, stream: u64) {
        self.session.upload_open(stream);
        self.drain();
        self.streams.insert(stream, Pending::default());
        self.run();
    }

    pub fn upload(&mut self, stream: u64, bytes: &[u8]) {
        self.streams
            .entry(stream)
            .or_default()
            .bytes
            .extend_from_slice(bytes);
        self.work.push_back(Work::FeedStream(stream));
        self.run();
    }

    /// Opens a stream and sends a header and content on it, in one piece.
    pub fn upload_whole(&mut self, stream: u64, picture: u64, from: u64, content: &[u8]) {
        self.open(stream);
        let mut bytes = upload_header(picture, from);
        bytes.extend_from_slice(content);
        self.upload(stream, &bytes);
        self.end(stream);
    }

    pub fn end(&mut self, stream: u64) {
        self.streams.entry(stream).or_default().end = true;
        self.work.push_back(Work::FeedStream(stream));
        self.run();
    }

    pub fn reset(&mut self, stream: u64) {
        self.streams.remove(&stream);
        self.session.upload_reset(stream);
        self.drain();
        self.run();
    }

    pub fn gone(&mut self) {
        self.streams.clear();
        self.control.clear();
        self.session.gone();
        self.drain();
        self.run();
    }

    /// The connection gone and every held answer given: every content the
    /// driver opened has had exactly one finish or let-go.
    pub fn gone_and_settled(&mut self) {
        self.gone();
        self.release_all();
        for (picture, opened) in &self.monitor.opened {
            assert!(opened.closed, "picture {picture}'s content is still open");
        }
        assert!(self.held.is_empty());
    }

    /// The messages sent so far.
    pub fn messages(&self) -> Vec<Message> {
        messages(&self.sent, Limits::default())
    }

    /// The commands of the log, writes left out.
    pub fn commands(&self) -> Vec<Command> {
        self.log
            .iter()
            .filter_map(|logged| match logged {
                Logged::Command(command) => Some(command.clone()),
                Logged::Write { .. } => None,
            })
            .collect()
    }

    /// The number of commands and writes held unanswered.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Answers the first held command or write.
    pub fn release_one(&mut self) {
        self.release_nth(0);
    }

    /// Answers the held command or write at `index` (in the order they
    /// came), if there is one.
    pub fn release_nth(&mut self, index: usize) {
        if let Some(held) = self.held.remove(index) {
            self.work.push_front(Work::Answer(held));
        }
        self.run();
    }

    /// Answers every held command and write, also those that come of them.
    pub fn release_all(&mut self) {
        let hold = std::mem::take(&mut self.hold);
        while !self.held.is_empty() {
            self.release_one();
        }
        self.hold = hold;
    }

    /// Answers every held command and write without taking the outputs in
    /// between, then takes them once: a test of what the machine does with
    /// answers that come together. (A driver that keeps to the doc takes
    /// the outputs after each.)
    pub fn release_all_at_once(&mut self) {
        while let Some(held) = self.held.pop_front() {
            self.answer(held);
        }
        self.drain();
        self.run();
    }

    fn run(&mut self) {
        while let Some(work) = self.work.pop_front() {
            match work {
                Work::Answer(held) => {
                    let follow = self.answer(held);
                    self.drain();
                    if let Some(stream) = follow {
                        self.work.push_back(Work::FeedStream(stream));
                    }
                    self.work.push_back(Work::FeedControl);
                }
                Work::FeedStream(stream) => self.feed_stream(stream),
                Work::FeedControl => self.feed_control(),
            }
        }
    }

    /// Carries out a command or write and answers it; gives the stream to
    /// hand in again, if the doc says so.
    fn answer(&mut self, held: Held) -> Option<u64> {
        let (picture, outcome, follow) = match held {
            Held::Command(command) => {
                let (Some(picture), Some(outcome)) =
                    (picture_of(&command), self.archive.carry_out(&command))
                else {
                    return None;
                };
                let follow = match command {
                    Command::Begin { stream, .. } => Some(stream),
                    _ => None,
                };
                (picture, outcome, follow)
            }
            Held::Write {
                picture,
                bytes,
                stream,
            } => (picture, self.archive.write(picture, &bytes), Some(stream)),
        };
        self.monitor.answered(picture, outcome);
        self.answers.push((picture, outcome));
        self.session.answer(picture, outcome);
        follow
    }

    fn feed_control(&mut self) {
        if self.control.is_empty() {
            return;
        }
        let mut input = &self.control[..];
        self.session.control_bytes(&mut input);
        let taken = self.control.len() - input.len();
        self.control.drain(..taken);
        self.control_taken += taken;
        // Messages the machine queued before it read a GivenUp may still
        // name the picture (they crossed it); those after may not.
        self.sent.extend(self.session.take_bytes());
        self.monitor.sent(&self.sent);
        while let Some(&(end, picture)) = self.given_up_at.front() {
            if end > self.control_taken {
                break;
            }
            self.given_up_at.pop_front();
            self.monitor.given_up.insert(picture);
            self.monitor.given_up_told.insert(picture);
        }
        self.drain();
    }

    fn feed_stream(&mut self, id: u64) {
        let Some(mut pending) = self.streams.remove(&id) else {
            return;
        };
        let mut input = &pending.bytes[..];
        let write = self.session.upload_bytes(id, &mut input);
        let taken = pending.bytes.len() - input.len();
        if let Some(write) = write {
            let range = pending.bytes.as_ptr_range();
            let slice = write.bytes.as_ptr_range();
            assert!(
                range.start <= slice.start && slice.end <= range.end,
                "a write that is not a slice of the bytes handed in"
            );
            self.monitor.wrote(write.picture, write.bytes.len());
            self.log.push(Logged::Write {
                picture: write.picture,
                bytes: write.bytes.to_vec(),
            });
            let held = Held::Write {
                picture: write.picture,
                bytes: write.bytes.to_vec(),
                stream: id,
            };
            if self.hold.contains(&Kind::Write) {
                self.held.push_back(held);
            } else {
                self.work.push_front(Work::Answer(held));
            }
        }
        pending.bytes.drain(..taken);
        self.drain();
        if pending.bytes.is_empty() && pending.end {
            self.session.upload_end(id);
            self.drain();
        } else {
            self.streams.insert(id, pending);
        }
    }

    /// Takes every output of the machine.
    fn drain(&mut self) {
        self.sent.extend(self.session.take_bytes());
        self.monitor.sent(&self.sent);
        let mut queued = Vec::new();
        while let Some(command) = self.session.next_command() {
            queued.push(command);
        }
        self.monitor.check_bound(queued.len());
        for command in queued {
            self.monitor.commanded(&command);
            self.log.push(Logged::Command(command.clone()));
            match &command {
                Command::StopReading { stream } => {
                    self.streams.remove(stream);
                }
                Command::End(error) => {
                    assert!(self.ended.is_none(), "a second End: {error:?}");
                    self.ended = Some(error.clone());
                }
                Command::LetGo { .. } => {
                    self.archive.carry_out(&command);
                }
                _ => {
                    let held = Held::Command(command);
                    if held.kind().is_some_and(|k| self.hold.contains(&k)) {
                        self.held.push_back(held);
                    } else {
                        self.work.push_back(Work::Answer(held));
                    }
                }
            }
        }
    }
}

/// The messages in `bytes`, read under `limits`.
pub fn messages(bytes: &[u8], limits: Limits) -> Vec<Message> {
    let mut decoder = Decoder::new(limits);
    let mut input = bytes;
    let mut messages = Vec::new();
    while let Some(message) = decoder.next_message(&mut input).unwrap() {
        messages.push(message);
    }
    decoder.finish().unwrap();
    messages
}

/// Consecutive writes for one picture joined into one, so that logs of
/// one exchange fed in pieces of different sizes compare equal.
pub fn joined(log: &[Logged]) -> Vec<Logged> {
    let mut out: Vec<Logged> = Vec::new();
    for logged in log {
        if let (
            Some(Logged::Write { picture, bytes }),
            Logged::Write {
                picture: next,
                bytes: more,
            },
        ) = (out.last_mut(), logged)
            && picture == next
        {
            bytes.extend_from_slice(more);
            continue;
        }
        out.push(logged.clone());
    }
    out
}

/// A linear congruential generator: the same numbers on every run.
pub struct Counter(pub u64);

impl Counter {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    /// A byte, often one that means something on the wire.
    pub fn byte(&mut self) -> u8 {
        const TELLING: [u8; 12] = [
            0x00, 0x01, 0x02, 0x10, 0x11, 0x12, 0x13, 0x3f, 0x40, 0x80, 0xc0, 0xff,
        ];
        let n = self.next();
        if n % 2 == 0 {
            TELLING[(n / 2) as usize % TELLING.len()]
        } else {
            (n >> 8) as u8
        }
    }
}

// The other end: the device's machine, its driver over pretend pictures,
// and a link that joins it to a server's machine in memory.

/// A pretend picture: what the device offers, the bytes its media store
/// holds, and whether reading them fails.
#[derive(Debug, Clone)]
pub struct Photo {
    pub picture: Picture,
    pub content: Vec<u8>,
    pub unreadable: bool,
}

/// How the link carries bytes and how the device is built.
#[derive(Debug, Clone, Copy)]
pub struct Carriage {
    /// The most bytes one move delivers.
    pub piece: usize,
    /// The seed of the choice of the next move, and of the archive's late
    /// answers. `None`: always the first move that can be made, and the
    /// archive answers at once.
    pub seed: Option<u64>,
    /// The most bytes of one stream on the way: in the link and handed to
    /// the receiving driver but not taken by its machine.
    pub window: usize,
    /// The device's read size.
    pub read: usize,
    /// The device's bound of pictures that wait.
    pub waiting: usize,
    /// Cut the connection after this many bytes delivered, over all
    /// streams.
    pub cut: Option<usize>,
}

impl Carriage {
    /// Whole delivery: every move delivers all it can, in a fixed order,
    /// and the archive answers at once.
    pub fn whole() -> Self {
        Carriage {
            piece: usize::MAX,
            seed: None,
            window: 1 << 20,
            read: 1 << 16,
            waiting: 64,
            cut: None,
        }
    }

    /// Pieces of `piece` bytes in the order the seed chooses.
    pub fn seeded(seed: u64, piece: usize) -> Self {
        Carriage {
            piece,
            seed: Some(seed),
            window: 64,
            read: 16,
            ..Carriage::whole()
        }
    }
}

/// Something the link saw happen, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The device gave content bytes `from..from + len` of a picture to its
    /// transport.
    Sent {
        handle: Handle,
        from: u64,
        len: usize,
    },
    Ended {
        handle: Handle,
        ending: Ending,
    },
}

/// An upload stream, from the device's driver through the link to the
/// server's driver.
#[derive(Debug)]
struct Lane {
    handle: Handle,
    /// The byte the next read must start at.
    next: u64,
    /// Bytes the device's driver holds that are not yet in the link.
    unsent: Vec<u8>,
    /// A header or transmit is being written: its `upload_written` is owed.
    writing: bool,
    reading: bool,
    /// Bytes in the link.
    flight: Vec<u8>,
    /// The device finished the stream: its end follows the bytes in flight.
    fin: bool,
    /// The device reset the stream: the reset is on its way and may
    /// overtake the bytes in flight.
    reset: bool,
    /// The server's driver was told of the stream.
    opened: bool,
    /// Nothing more goes to the server: its end or reset was delivered, or
    /// the server stopped it.
    done: bool,
    header: usize,
    delivered: usize,
}

#[derive(Debug, Clone, Copy)]
enum Move {
    ToServer,
    ToDevice,
    Open(u64),
    Bytes(u64),
    End(u64),
    Reset(u64),
    Stop,
    Release,
}

/// Why [`Link::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// Nothing can move.
    Quiet,
    /// The connection was cut.
    Cut,
}

/// The number the server's driver gives the stream the device knows as `s`.
fn server_stream(s: u64) -> u64 {
    1000 + 3 * s
}

/// A device's machine and a server's machine joined in memory. The link
/// carries each machine's output to the other's input the way a transport
/// may: in pieces of a chosen size; streams not ordered against each other,
/// in an order a seed chooses; a reset that may overtake and drop the bytes
/// of its stream sent before it, header included; the control stream
/// ordered and reliable; a window per stream; the server's credit for
/// streams given back only once it is told of an old stream's end or reset
/// or stopped it, and never more than twice the limit of uploads. The
/// archive answers late and in any order when a seed is given.
///
/// The device's driver keeps to the doc of `DeviceSession` and checks its
/// promises as it goes; the server's is `Server`, which checks the server's.
/// A breach, or a protocol error of either machine, panics with the
/// carriage in the message.
pub struct Link {
    /// The server's limits.
    pub limits: Limits,
    /// The limits the device is built with.
    pub device_limits: Limits,
    /// The smaller of each: what the device keeps to from the Welcome on.
    pub effective: Limits,
    pub carriage: Carriage,
    pub device: DeviceSession,
    pub server: Server,
    pub photos: BTreeMap<Handle, Photo>,
    /// Pictures not yet handed to the device.
    pub to_offer: VecDeque<Handle>,
    pub events: Vec<Event>,
    /// Bytes delivered, over all streams.
    pub delivered: usize,
    counter: Counter,
    /// The device's control bytes taken and not yet in the link.
    dev_unsent: Vec<u8>,
    dev_unwritten: bool,
    /// Control bytes the device's machine made, counted from the first, and
    /// those delivered to the server.
    dev_made: usize,
    dev_delivered: usize,
    to_server: Vec<u8>,
    to_device: Vec<u8>,
    server_sent: usize,
    server_logged: usize,
    lanes: BTreeMap<u64, Lane>,
    stops: VecDeque<u64>,
    // What the device's driver knows, to check the machine by.
    dev_decoder: Decoder,
    srv_decoder: Decoder,
    by_name: BTreeMap<(String, String), Handle>,
    offered: BTreeMap<u64, Handle>,
    numbers: BTreeMap<Handle, u64>,
    wants: BTreeMap<u64, Answer>,
    receipted: BTreeSet<u64>,
    refused: BTreeMap<u64, Reason>,
    gave_up: BTreeSet<u64>,
    /// Pictures offered and not ended by a word on the control stream, as
    /// both ends count them.
    unsettled: BTreeSet<u64>,
    given_up_ends: VecDeque<(usize, u64)>,
    open: BTreeSet<Handle>,
    ended: BTreeSet<Handle>,
    hanging_up: bool,
}

impl Link {
    pub fn new(limits: Limits, archive: Archive, photos: &[Photo], carriage: Carriage) -> Self {
        Link::between(limits, limits, archive, photos, carriage)
    }

    /// A link between a server built with `limits` and a device built with
    /// `device_limits`.
    pub fn between(
        limits: Limits,
        device_limits: Limits,
        archive: Archive,
        photos: &[Photo],
        carriage: Carriage,
    ) -> Self {
        let mut server = Server::new(limits, archive);
        if carriage.seed.is_some() {
            server.hold = [
                Kind::LookUp,
                Kind::Begin,
                Kind::Write,
                Kind::Finish,
                Kind::Archive,
            ]
            .into_iter()
            .collect();
        }
        let mut by_name = BTreeMap::new();
        for photo in photos {
            let key = (photo.picture.album.clone(), photo.picture.name.clone());
            assert!(
                by_name.insert(key, photo.picture.handle).is_none(),
                "two photos under one name"
            );
        }
        let effective = Limits {
            frame_body: limits.frame_body.min(device_limits.frame_body),
            string: limits.string.min(device_limits.string),
            offer: limits.offer.min(device_limits.offer),
            unsettled: limits.unsettled.min(device_limits.unsettled),
            uploads: limits.uploads.min(device_limits.uploads),
        };
        Link {
            limits,
            device_limits,
            effective,
            carriage,
            device: DeviceSession::new(device_limits, carriage.waiting, carriage.read),
            server,
            photos: photos
                .iter()
                .map(|p| (p.picture.handle, p.clone()))
                .collect(),
            to_offer: photos.iter().map(|p| p.picture.handle).collect(),
            events: Vec::new(),
            delivered: 0,
            counter: Counter(carriage.seed.unwrap_or(0)),
            dev_unsent: Vec::new(),
            dev_unwritten: false,
            dev_made: 0,
            dev_delivered: 0,
            to_server: Vec::new(),
            to_device: Vec::new(),
            server_sent: 0,
            server_logged: 0,
            lanes: BTreeMap::new(),
            stops: VecDeque::new(),
            dev_decoder: Decoder::new(limits),
            srv_decoder: Decoder::new(limits),
            by_name,
            offered: BTreeMap::new(),
            numbers: BTreeMap::new(),
            wants: BTreeMap::new(),
            receipted: BTreeSet::new(),
            refused: BTreeMap::new(),
            gave_up: BTreeSet::new(),
            unsettled: BTreeSet::new(),
            given_up_ends: VecDeque::new(),
            open: BTreeSet::new(),
            ended: BTreeSet::new(),
            hanging_up: false,
        }
    }

    fn context(&self) -> String {
        format!("{:?}", self.carriage)
    }

    #[track_caller]
    fn ensure(&self, holds: bool, what: impl FnOnce() -> String) {
        if !holds {
            panic!("{} ({})", what(), self.context());
        }
    }

    /// Moves until nothing can move or the cut comes.
    pub fn run(&mut self) -> Stopped {
        loop {
            if let Some(stopped) = self.step() {
                return stopped;
            }
        }
    }

    /// One move; `Some` when the run is over.
    pub fn step(&mut self) -> Option<Stopped> {
        self.pump();
        if self.carriage.cut.is_some_and(|cut| self.delivered >= cut) {
            return Some(Stopped::Cut);
        }
        let moves = self.moves();
        if moves.is_empty() {
            return Some(Stopped::Quiet);
        }
        let at = match self.carriage.seed {
            Some(_) => (self.counter.next() % moves.len() as u64) as usize,
            None => 0,
        };
        self.make(moves[at]);
        None
    }

    /// The connection is gone: both machines are told, the device's
    /// endings taken, and the server's outputs taken and carried out until
    /// every content it opened is let go. Gives the archive back.
    pub fn hang_up(&mut self) -> Archive {
        self.hanging_up = true;
        self.device.gone();
        self.take_device();
        self.server.gone_and_settled();
        std::mem::take(&mut self.server.archive)
    }

    /// The pictures handed to the device: all ended on this connection.
    pub fn all_ended(&self) -> bool {
        self.to_offer.is_empty() && self.ended.len() == self.photos.len()
    }

    /// The endings of this connection, per picture.
    pub fn endings(&self) -> BTreeMap<Handle, Ending> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Event::Ended { handle, ending } => Some((*handle, *ending)),
                Event::Sent { .. } => None,
            })
            .collect()
    }

    /// Content bytes delivered to the server, per picture, headers left out.
    pub fn content_delivered(&self) -> BTreeMap<Handle, usize> {
        let mut out = BTreeMap::new();
        for lane in self.lanes.values() {
            *out.entry(lane.handle).or_default() += lane.delivered.saturating_sub(lane.header);
        }
        out
    }

    /// Bytes delivered on upload streams, headers included.
    pub fn upload_delivered(&self) -> usize {
        self.lanes.values().map(|lane| lane.delivered).sum()
    }

    /// The device's driver and the server's outputs, until nothing changes.
    fn pump(&mut self) {
        loop {
            let mut moved = false;
            while self.device.room() > 0 {
                let Some(handle) = self.to_offer.pop_front() else {
                    break;
                };
                let picture = self.photos[&handle].picture.clone();
                if let Err(back) = self.device.offer(picture) {
                    self.ensure(false, || format!("{back:?} refused with room"));
                }
                moved = true;
            }
            moved |= self.take_device();
            // The device's control bytes into the link, as the window allows.
            let room = self
                .carriage
                .window
                .saturating_sub(self.to_server.len() + self.server.control_untaken());
            let take = room.min(self.dev_unsent.len());
            if take > 0 {
                self.to_server.extend(self.dev_unsent.drain(..take));
                moved = true;
            }
            if self.dev_unwritten && self.dev_unsent.is_empty() {
                self.dev_unwritten = false;
                self.device.control_written();
                moved = true;
            }
            // Upload bytes into the link, as each window allows.
            let ids: Vec<u64> = self.lanes.keys().copied().collect();
            for s in ids {
                let untaken = self.server.stream_untaken(server_stream(s));
                let window = self.carriage.window;
                let lane = self.lanes.get_mut(&s).expect("a lane");
                let room = window.saturating_sub(lane.flight.len() + untaken);
                let take = room.min(lane.unsent.len());
                if take > 0 {
                    let bytes: Vec<u8> = lane.unsent.drain(..take).collect();
                    if !lane.done {
                        lane.flight.extend(bytes);
                    }
                    moved = true;
                }
                if lane.writing && lane.unsent.is_empty() {
                    lane.writing = false;
                    self.device.upload_written(s);
                    moved = true;
                }
            }
            moved |= self.take_server();
            if !moved {
                return;
            }
        }
    }

    /// Takes every output of the device's machine; whether there was one.
    fn take_device(&mut self) -> bool {
        let mut any = false;
        loop {
            let mut more = self.take_device_bytes();
            while let Some(action) = self.device.next_action() {
                self.carry_out(action);
                more = true;
            }
            if !more {
                return any;
            }
            any = true;
        }
    }

    /// Takes the device's control bytes; whether there were any. Taken
    /// first after every input, so that the bytes an input made are read
    /// before the actions it gave.
    fn take_device_bytes(&mut self) -> bool {
        let bytes = self.device.take_bytes();
        if bytes.is_empty() {
            return false;
        }
        self.dev_made_bytes(&bytes);
        self.dev_unsent.extend_from_slice(&bytes);
        self.dev_unwritten = true;
        // The bound of the machine's doc.
        let bound = self.effective.frame_body + 12 + 10 * self.effective.unsettled;
        let unsent = self.dev_unsent.len();
        self.ensure(unsent <= bound, || {
            format!("{unsent} control bytes unwritten, bound {bound}")
        });
        true
    }

    /// The device's control bytes, read as the server will read them.
    fn dev_made_bytes(&mut self, bytes: &[u8]) {
        let mut input = bytes;
        loop {
            let message = match self.dev_decoder.next_message(&mut input) {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) => {
                    return self.ensure(false, || format!("the device sent bad bytes: {error:?}"));
                }
            };
            let end = self.dev_made + (bytes.len() - input.len());
            match message {
                Message::Offer(offer) => {
                    // The device keeps to the smaller of its limits and the
                    // server's.
                    let count = offer.pictures.len();
                    let unsettled = self.unsettled.len();
                    self.ensure(count <= self.effective.offer, || {
                        format!("an Offer of {count} pictures")
                    });
                    self.ensure(unsettled + count <= self.effective.unsettled, || {
                        format!("an Offer of {count} pictures with {unsettled} unsettled")
                    });
                    for (number, offered) in (offer.first..).zip(offer.pictures) {
                        let handle = self.by_name[&(offered.album, offered.name)];
                        self.offered.insert(number, handle);
                        self.numbers.insert(handle, number);
                        self.unsettled.insert(number);
                    }
                }
                Message::GivenUp(GivenUp { picture }) => {
                    self.gave_up.insert(picture);
                    self.unsettled.remove(&picture);
                    self.given_up_ends.push_back((end, picture));
                }
                _ => {}
            }
        }
        self.dev_made += bytes.len();
    }

    fn carry_out(&mut self, action: Action) {
        match action {
            Action::Open {
                stream,
                handle,
                header,
            } => {
                let mut reader = UploadHeaderReader::new();
                let (head, rest) = reader.feed(&header).ok().flatten().expect("a whole header");
                self.ensure(rest.is_empty(), || "bytes after the header".to_string());
                let number = head.picture;
                self.ensure(self.offered.get(&number) == Some(&handle), || {
                    format!("an upload of {number} under {handle:?}, not offered so")
                });
                self.ensure(
                    self.wants.get(&number) == Some(&Answer::Send { from: head.from }),
                    || {
                        format!(
                            "an upload of {number} from {}, wanted {:?}",
                            head.from,
                            self.wants.get(&number)
                        )
                    },
                );
                self.ensure(!self.lanes.contains_key(&stream), || {
                    format!("stream {stream} opened twice")
                });
                self.open.insert(handle);
                self.ensure(self.open.len() <= self.effective.uploads, || {
                    format!("{} uploads open", self.open.len())
                });
                self.lanes.insert(
                    stream,
                    Lane {
                        handle,
                        next: head.from,
                        unsent: header.clone(),
                        writing: true,
                        reading: false,
                        flight: Vec::new(),
                        fin: false,
                        reset: false,
                        opened: false,
                        done: false,
                        header: header.len(),
                        delivered: 0,
                    },
                );
            }
            Action::Read {
                stream,
                handle,
                from,
                len,
            } => {
                let read = self.carriage.read;
                let lane = self.lanes.get(&stream);
                let fits = lane.is_some_and(|l| {
                    l.handle == handle && !l.reading && !l.writing && !l.fin && !l.reset
                });
                let next = lane.map(|l| l.next);
                self.ensure(fits, || format!("a read of stream {stream} out of turn"));
                self.ensure(next == Some(from), || {
                    format!("a read from {from}, the next byte is {next:?}")
                });
                self.ensure(len >= 1 && len <= read, || format!("a read of {len}"));
                let photo = &self.photos[&handle];
                if photo.unreadable {
                    self.device.read_failed(stream);
                    self.take_device_bytes();
                    return;
                }
                let start = (from as usize).min(photo.content.len());
                let end = (start + len).min(photo.content.len());
                let buffer = photo.content[start..end].to_vec();
                let Some(transmit) = self.device.read(stream, &buffer) else {
                    self.take_device_bytes();
                    return;
                };
                let range = buffer.as_ptr_range();
                let slice = transmit.bytes.as_ptr_range();
                self.ensure(
                    transmit.stream == stream
                        && range.start <= slice.start
                        && slice.end <= range.end
                        && transmit.bytes.len() <= len,
                    || "a transmit that is not a part of the bytes read".to_string(),
                );
                let sent = transmit.bytes.len();
                let lane = self.lanes.get_mut(&stream).expect("a lane");
                lane.unsent.extend_from_slice(transmit.bytes);
                lane.writing = true;
                lane.next += sent as u64;
                self.events.push(Event::Sent {
                    handle,
                    from,
                    len: sent,
                });
                let unsent = self.lanes[&stream].unsent.len();
                self.ensure(unsent <= read.max(16), || {
                    format!("{unsent} bytes unsent on one stream")
                });
            }
            Action::Finish { stream } => {
                let fits = self
                    .lanes
                    .get(&stream)
                    .is_some_and(|l| !l.writing && !l.reading && !l.fin && !l.reset);
                self.ensure(fits, || format!("a finish of stream {stream} out of turn"));
                let lane = self.lanes.get_mut(&stream).expect("a lane");
                let size = self.photos[&lane.handle].picture.size;
                let next = lane.next;
                lane.fin = true;
                self.ensure(next == size, || format!("a finish at {next} of {size}"));
            }
            Action::Reset { stream } => {
                let fits = self.lanes.get(&stream).is_some_and(|l| !l.fin && !l.reset);
                self.ensure(fits, || format!("a reset of stream {stream} out of turn"));
                let lane = self.lanes.get_mut(&stream).expect("a lane");
                lane.reset = true;
                lane.writing = false;
                lane.unsent.clear();
            }
            Action::Ended { handle, ending } => self.on_ended(handle, ending),
            Action::End(error) => self.ensure(false, || {
                format!("the device ended with a protocol error: {error:?}")
            }),
        }
    }

    fn on_ended(&mut self, handle: Handle, ending: Ending) {
        self.ensure(self.photos.contains_key(&handle), || {
            format!("an ending for {handle:?}, not handed in")
        });
        let first = self.ended.insert(handle);
        self.ensure(first, || format!("{handle:?} ended twice"));
        self.open.remove(&handle);
        let number = self.numbers.get(&handle).copied();
        let why = match ending {
            Ending::Archived => number.is_some_and(|n| self.receipted.contains(&n)),
            Ending::CannotArchive => match number {
                Some(n) => self.refused.get(&n) == Some(&Reason::CannotArchive),
                None => true,
            },
            Ending::OfferAgainLater => number.is_some_and(|n| {
                self.wants.get(&n) == Some(&Answer::Busy)
                    || self.gave_up.contains(&n)
                    || matches!(
                        self.refused.get(&n),
                        Some(Reason::Mismatch | Reason::Busy | Reason::NotNow)
                    )
            }),
            Ending::NotEnded => self.hanging_up,
        };
        self.ensure(why, || {
            format!("{handle:?} (picture {number:?}) ended {ending:?} without the word for it")
        });
        self.events.push(Event::Ended { handle, ending });
    }

    /// Takes the server's control bytes into the link and its stops;
    /// whether there was any.
    fn take_server(&mut self) -> bool {
        let mut any = false;
        if self.server.sent.len() > self.server_sent {
            self.to_device
                .extend_from_slice(&self.server.sent[self.server_sent..]);
            self.server_sent = self.server.sent.len();
            any = true;
        }
        while self.server_logged < self.server.log.len() {
            let logged = self.server.log[self.server_logged].clone();
            self.server_logged += 1;
            if let Logged::Command(Command::StopReading { stream }) = logged {
                let s = (stream - 1000) / 3;
                if let Some(lane) = self.lanes.get_mut(&s) {
                    lane.done = true;
                    lane.flight.clear();
                    self.stops.push_back(s);
                }
            }
            any = true;
        }
        if let Some(error) = &self.server.ended {
            let error = error.clone();
            self.ensure(false, || {
                format!("the server ended with a protocol error: {error:?}")
            });
        }
        any
    }

    fn moves(&self) -> Vec<Move> {
        let mut moves = Vec::new();
        if !self.to_server.is_empty() {
            moves.push(Move::ToServer);
        }
        if !self.to_device.is_empty() {
            moves.push(Move::ToDevice);
        }
        let live = self
            .lanes
            .iter()
            .filter(|(s, lane)| lane.opened && self.server.reads_stream(server_stream(**s)))
            .count();
        let mut first_unopened = true;
        for (&s, lane) in &self.lanes {
            if lane.done {
                continue;
            }
            if !lane.opened {
                // Streams are opened in their order, as credit allows.
                if first_unopened && live < 2 * self.limits.uploads {
                    moves.push(Move::Open(s));
                }
                first_unopened = false;
                continue;
            }
            if !lane.flight.is_empty() {
                moves.push(Move::Bytes(s));
            }
            if lane.flight.is_empty() && lane.fin {
                moves.push(Move::End(s));
            }
            if lane.reset {
                moves.push(Move::Reset(s));
            }
        }
        if !self.stops.is_empty() {
            moves.push(Move::Stop);
        }
        if self.server.held() > 0 {
            moves.push(Move::Release);
        }
        moves
    }

    /// How many bytes the next delivery may carry.
    fn budget(&self, available: usize) -> usize {
        let mut n = available.min(self.carriage.piece);
        if let Some(cut) = self.carriage.cut {
            n = n.min(cut.saturating_sub(self.delivered));
        }
        n
    }

    fn make(&mut self, step: Move) {
        match step {
            Move::ToServer => {
                let n = self.budget(self.to_server.len());
                let piece: Vec<u8> = self.to_server.drain(..n).collect();
                self.delivered += n;
                self.dev_delivered += n;
                while let Some(&(end, picture)) = self.given_up_ends.front() {
                    if end > self.dev_delivered {
                        break;
                    }
                    self.given_up_ends.pop_front();
                    self.server.mark_given_up(end, picture);
                }
                self.server.control(&piece);
            }
            Move::ToDevice => {
                let n = self.budget(self.to_device.len());
                let piece: Vec<u8> = self.to_device.drain(..n).collect();
                self.delivered += n;
                self.srv_said(&piece);
                self.device.control_bytes(&piece);
            }
            Move::Open(s) => {
                let lane = self.lanes.get_mut(&s).expect("a lane");
                lane.opened = true;
                self.server.open(server_stream(s));
            }
            Move::Bytes(s) => {
                let available = self.lanes[&s].flight.len();
                let n = self.budget(available);
                let lane = self.lanes.get_mut(&s).expect("a lane");
                let piece: Vec<u8> = lane.flight.drain(..n).collect();
                lane.delivered += n;
                self.delivered += n;
                self.server.upload(server_stream(s), &piece);
            }
            Move::End(s) => {
                self.lanes.get_mut(&s).expect("a lane").done = true;
                self.server.end(server_stream(s));
            }
            Move::Reset(s) => {
                // The reset overtakes what is still on the way.
                let lane = self.lanes.get_mut(&s).expect("a lane");
                lane.done = true;
                lane.flight.clear();
                self.server.reset(server_stream(s));
            }
            Move::Stop => {
                let s = self.stops.pop_front().expect("a stop");
                self.device.upload_stopped(s);
            }
            Move::Release => {
                let index = (self.counter.next() % self.server.held() as u64) as usize;
                self.server.release_nth(index);
            }
        }
    }

    /// The server's control bytes, read as the device will read them.
    fn srv_said(&mut self, piece: &[u8]) {
        let mut input = piece;
        while let Some(message) = self.srv_decoder.next_message(&mut input).ok().flatten() {
            match message {
                Message::Want(Want { first, answers }) => {
                    for (number, answer) in (first..).zip(answers) {
                        if answer == Answer::Busy {
                            self.unsettled.remove(&number);
                        }
                        self.wants.insert(number, answer);
                    }
                }
                Message::Receipt(receipt) => {
                    for number in receipt.pictures {
                        self.unsettled.remove(&number);
                        self.receipted.insert(number);
                    }
                }
                Message::Refusal(Refusal { picture, reason }) => {
                    self.unsettled.remove(&picture);
                    self.refused.insert(picture, reason);
                }
                _ => {}
            }
        }
    }
}

/// What a conversation over several connections came to.
pub struct Conversation {
    pub archive: Archive,
    /// Per connection: its events, the content bytes delivered per picture,
    /// the upload bytes delivered, and what the archive held of each hash
    /// when it began (the length received, or the size when stored).
    pub rounds: Vec<Round>,
}

pub struct Round {
    pub events: Vec<Event>,
    pub endings: BTreeMap<Handle, Ending>,
    pub content: BTreeMap<Handle, usize>,
    pub uploaded: usize,
    pub delivered: usize,
    pub held_before: BTreeMap<Hash, usize>,
    pub cut: bool,
    pub log: Vec<Logged>,
}

impl Conversation {
    /// Every ending of a picture, over all connections, in order.
    pub fn endings(&self, handle: Handle) -> Vec<Ending> {
        self.rounds
            .iter()
            .filter_map(|r| r.endings.get(&handle).copied())
            .collect()
    }
}

/// Offers `photos` on connections one after the other, the way a phone's
/// ledger would: a picture that ended archived or cannot be archived is
/// done; one that is to be offered again later, or did not end, is offered
/// on the next connection. Connection `i` is cut after `cuts[i]` bytes, if
/// given. Stops when every picture is done, or after `rounds` connections.
pub fn converse(
    limits: Limits,
    archive: Archive,
    photos: &[Photo],
    carriage: Carriage,
    cuts: &[usize],
    rounds: usize,
) -> Conversation {
    converse_between(limits, limits, archive, photos, carriage, cuts, rounds)
}

/// [`converse`] between a server built with `limits` and a device built
/// with `device_limits`.
pub fn converse_between(
    limits: Limits,
    device_limits: Limits,
    mut archive: Archive,
    photos: &[Photo],
    carriage: Carriage,
    cuts: &[usize],
    rounds: usize,
) -> Conversation {
    let mut left: Vec<Photo> = photos.to_vec();
    let mut done = Vec::new();
    for round in 0..rounds {
        if left.is_empty() {
            break;
        }
        let held_before = photos
            .iter()
            .map(|p| {
                let hash = p.picture.hash;
                let held = match archive.stored(hash) {
                    Some(stored) => stored.len(),
                    None => archive.received(hash).len(),
                };
                (hash, held)
            })
            .collect();
        let carriage = Carriage {
            cut: cuts.get(round).copied(),
            ..carriage
        };
        let mut link = Link::between(limits, device_limits, archive, &left, carriage);
        let stopped = link.run();
        if stopped == Stopped::Quiet {
            link.ensure(link.all_ended(), || {
                let open: Vec<_> = left
                    .iter()
                    .map(|p| p.picture.handle)
                    .filter(|h| !link.ended.contains(h))
                    .collect();
                format!("quiet with {open:?} not ended")
            });
            link.ensure(link.server.held() == 0, || "answers held at the end".into());
        }
        archive = link.hang_up();
        let endings = link.endings();
        left.retain(|p| {
            !matches!(
                endings.get(&p.picture.handle),
                Some(Ending::Archived | Ending::CannotArchive)
            )
        });
        done.push(Round {
            content: link.content_delivered(),
            uploaded: link.upload_delivered(),
            delivered: link.delivered,
            events: std::mem::take(&mut link.events),
            endings,
            held_before,
            cut: stopped == Stopped::Cut,
            log: std::mem::take(&mut link.server.log),
        });
    }
    Conversation {
        archive,
        rounds: done,
    }
}

/// Runs `run`; a panic in it is told again with `what`, so that a failure
/// names what replays it.
pub fn replay<T>(what: impl std::fmt::Display, run: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(value) => value,
        Err(_) => panic!("failed: {what}"),
    }
}
