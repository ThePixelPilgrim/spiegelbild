//! What the tests of the machines share: a scripted archive in memory that
//! answers the server machine's commands the way the real archive would, a
//! driver that carries them out, and a generator of garbage.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use spiegelbild_wire::{
    Began, Command, Decoder, Filed, Finished, Found, GivenUp, Hash, Hello, Limits, Message,
    Outcome, ProtocolError, ServerSession, UploadHeader, VERSION, Wrote,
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
    Picture(u64),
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
    /// The content each picture of the session is writing.
    writing: BTreeMap<u64, Hash>,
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
        self.contents.entry(hash).or_default().writer = Some(Writer::Elsewhere);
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
            .is_some_and(|c| matches!(c.writer, Some(Writer::Picture(_))))
    }

    /// Whether any picture of this session holds a content open.
    pub fn holds_any(&self) -> bool {
        self.contents
            .values()
            .any(|c| matches!(c.writer, Some(Writer::Picture(_))))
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
                content.writer = Some(Writer::Picture(picture));
                content.size = size;
                self.writing.insert(picture, hash);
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
        content.writer = Some(Writer::Picture(picture));
        content.size = size;
        self.writing.insert(picture, hash);
        Outcome::Began(Began::Ready(content.received.len() as u64))
    }

    /// Appends bytes to the content `picture` writes.
    pub fn write(&mut self, picture: u64, bytes: &[u8]) -> Outcome {
        let Some(&hash) = self.writing.get(&picture) else {
            return Outcome::Wrote(Wrote::Failed);
        };
        if let Some(outcome) = self.scripted(Kind::Write, hash) {
            return outcome;
        }
        let content = self.contents.get_mut(&hash).expect("a content written");
        if content.writer != Some(Writer::Picture(picture))
            || content.received.len() as u64 + bytes.len() as u64 > content.size
        {
            return Outcome::Wrote(Wrote::Failed);
        }
        content.received.extend_from_slice(bytes);
        Outcome::Wrote(Wrote::Ok)
    }

    fn finish(&mut self, picture: u64) -> Outcome {
        let Some(hash) = self.writing.remove(&picture) else {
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
        if let Some(hash) = self.writing.remove(&picture)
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
