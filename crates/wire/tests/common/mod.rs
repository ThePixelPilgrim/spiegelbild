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
    closed: bool,
}

/// What the driver checks of the machine as it goes. A breach panics.
#[derive(Debug, Default)]
struct Monitor {
    uploads: usize,
    /// The command or write unanswered per picture.
    outstanding: BTreeMap<u64, Kind>,
    /// The size each picture's begin named.
    sizes: BTreeMap<u64, u64>,
    opened: BTreeMap<u64, Opened>,
    let_go: BTreeSet<u64>,
    archived: BTreeSet<u64>,
    given_up: BTreeSet<u64>,
    receipted: BTreeSet<u64>,
    decoder: Option<Decoder>,
    read: usize,
}

impl Monitor {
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

    /// Contents open and begins unanswered, together.
    fn check_held(&self) {
        let open = self.opened.values().filter(|o| !o.closed).count();
        let beginning = self
            .outstanding
            .values()
            .filter(|&&k| k == Kind::Begin)
            .count();
        assert!(
            open + beginning <= self.uploads,
            "{open} contents open and {beginning} begun, limit {}",
            self.uploads
        );
    }

    fn sent(&mut self, sent: &[u8]) {
        let decoder = self
            .decoder
            .get_or_insert_with(|| Decoder::new(Limits::default()));
        let mut input = &sent[self.read..];
        while let Some(message) = decoder.next_message(&mut input).unwrap() {
            if let Message::Receipt(receipt) = message {
                for picture in receipt.pictures {
                    assert!(
                        self.archived.contains(&picture),
                        "a Receipt for {picture}, not archived"
                    );
                    assert!(
                        !self.given_up.contains(&picture),
                        "a Receipt for {picture}, given up"
                    );
                    assert!(self.receipted.insert(picture), "a second Receipt");
                }
            }
        }
        self.read = sent.len();
    }
}

/// A driver of the server machine on the scripted archive. It answers each
/// command at once, unless its kind is in `hold`; then it waits until a
/// test releases it. Bytes of an upload stream the machine does not take
/// yet are held back, as the transport would, and handed in again; the end
/// of a stream is handed in once all its bytes are taken. It checks the
/// machine's promises to a driver as it goes, and panics on a breach.
pub struct Server {
    pub session: ServerSession,
    pub archive: Archive,
    pub log: Vec<Logged>,
    /// Every byte the machine sent on the control stream.
    pub sent: Vec<u8>,
    pub hold: BTreeSet<Kind>,
    held: VecDeque<Logged>,
    streams: BTreeMap<u64, Pending>,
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
            ended: None,
            monitor: Monitor {
                uploads: limits.uploads,
                ..Monitor::default()
            },
        }
    }

    pub fn control(&mut self, bytes: &[u8]) {
        self.session.control_bytes(bytes);
        self.pump();
    }

    pub fn send(&mut self, message: &Message) {
        self.control(&encode(message));
    }

    /// Sends GivenUp for `picture`.
    pub fn give_up(&mut self, picture: u64) {
        self.monitor.given_up.insert(picture);
        self.send(&Message::GivenUp(GivenUp { picture }));
    }

    pub fn open(&mut self, stream: u64) {
        self.session.upload_open(stream);
        self.streams.insert(stream, Pending::default());
        self.pump();
    }

    pub fn upload(&mut self, stream: u64, bytes: &[u8]) {
        self.streams
            .entry(stream)
            .or_default()
            .bytes
            .extend_from_slice(bytes);
        self.pump();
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
        self.pump();
    }

    pub fn reset(&mut self, stream: u64) {
        self.streams.remove(&stream);
        self.session.upload_reset(stream);
        self.pump();
    }

    pub fn gone(&mut self) {
        self.streams.clear();
        self.session.gone();
        self.pump();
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
        if let Some(logged) = self.held.remove(index) {
            self.carry_out(logged);
        }
        self.pump();
    }

    /// Answers every held command and write, also those that come of them.
    pub fn release_all(&mut self) {
        let hold = std::mem::take(&mut self.hold);
        while let Some(logged) = self.held.pop_front() {
            self.carry_out(logged);
            self.pump();
        }
        self.hold = hold;
    }

    /// Answers every held command and write, then takes the outputs once.
    pub fn release_all_at_once(&mut self) {
        while let Some(logged) = self.held.pop_front() {
            self.carry_out(logged);
        }
        self.pump();
    }

    fn carry_out(&mut self, logged: Logged) {
        let (picture, outcome) = match logged {
            Logged::Command(command) => {
                let (Some(picture), Some(outcome)) =
                    (picture_of(&command), self.archive.carry_out(&command))
                else {
                    return;
                };
                (picture, outcome)
            }
            Logged::Write { picture, bytes } => (picture, self.archive.write(picture, &bytes)),
        };
        self.monitor.answered(picture, outcome);
        self.session.answer(picture, outcome);
    }

    fn pump(&mut self) {
        loop {
            let mut progressed = false;
            self.sent.extend(self.session.take_bytes());
            self.monitor.sent(&self.sent);
            while let Some(command) = self.session.next_command() {
                progressed = true;
                self.monitor.commanded(&command);
                let logged = Logged::Command(command.clone());
                self.log.push(logged.clone());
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
                    _ if logged.kind().is_some_and(|k| self.hold.contains(&k)) => {
                        self.held.push_back(logged);
                    }
                    _ => self.carry_out(logged),
                }
            }
            let ids: Vec<u64> = self.streams.keys().copied().collect();
            for id in ids {
                let Some(mut pending) = self.streams.remove(&id) else {
                    continue;
                };
                let mut input = &pending.bytes[..];
                loop {
                    let before = input.len();
                    let write = self.session.upload_bytes(id, &mut input);
                    if input.len() != before {
                        progressed = true;
                    }
                    let Some(write) = write else { break };
                    let range = pending.bytes.as_ptr_range();
                    let slice = write.bytes.as_ptr_range();
                    assert!(
                        range.start <= slice.start && slice.end <= range.end,
                        "a write that is not a slice of the bytes handed in"
                    );
                    self.monitor.wrote(write.picture, write.bytes.len());
                    let logged = Logged::Write {
                        picture: write.picture,
                        bytes: write.bytes.to_vec(),
                    };
                    self.log.push(logged.clone());
                    if self.hold.contains(&Kind::Write) {
                        self.held.push_back(logged);
                    } else {
                        let outcome = self.archive.write(write.picture, write.bytes);
                        self.monitor.answered(write.picture, outcome);
                        self.session.answer(write.picture, outcome);
                    }
                }
                let taken = pending.bytes.len() - input.len();
                pending.bytes.drain(..taken);
                if pending.bytes.is_empty() && pending.end {
                    self.session.upload_end(id);
                    progressed = true;
                } else {
                    self.streams.insert(id, pending);
                }
            }
            if !progressed {
                break;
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
