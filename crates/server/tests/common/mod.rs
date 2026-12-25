//! What the tests of the session share: pretend pictures with real hashes,
//! and a link that joins a device's machine to a [`Session`] over an
//! archive on disk, in memory. Cut down from the link of the wire crate's
//! tests: the device's driver keeps to the doc of `DeviceSession`, the
//! server's transport to the doc of `Session`.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use spiegelbild_archive::{ContentHash, DeviceId, Layout};
use spiegelbild_server::{Fault, Order, Session};
use spiegelbild_wire::{
    Action, Answer, Decoder, DeviceSession, Ending, Handle, Hash, Limits, Message, Picture, Reason,
    Receipt, Refusal, Want,
};

/// An empty directory below the build directory, never under /tmp. Every
/// test passes a name of its own.
pub fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The real BLAKE3 hash of `content`, as the archive computes it.
pub fn content_hash(content: &[u8]) -> ContentHash {
    ContentHash::of_reader(content).unwrap().0
}

/// A pretend picture: what the device offers and the bytes its media store
/// holds.
#[derive(Debug, Clone)]
pub struct Photo {
    pub picture: Picture,
    pub content: Vec<u8>,
    /// Reading it fails: the device gives it up.
    pub unreadable: bool,
    /// Reading it fails from this byte on: the device gives it up in the
    /// middle of its upload.
    pub fails_at: Option<u64>,
}

impl Photo {
    /// A picture offered with the real hash of its content.
    pub fn new(handle: u64, album: &str, name: &str, content: Vec<u8>) -> Self {
        let hash = Hash(*content_hash(&content).as_bytes());
        Photo {
            picture: Picture {
                handle: Handle(handle),
                hash,
                size: content.len() as u64,
                reported: 1_700_000_000,
                album: album.to_string(),
                name: name.to_string(),
            },
            content,
            unreadable: false,
            fails_at: None,
        }
    }

    pub fn hash(&self) -> ContentHash {
        ContentHash::from_bytes(self.picture.hash.0)
    }
}

/// Bytes that differ from picture to picture.
pub fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

/// How the link carries bytes and how the device is built.
#[derive(Debug, Clone, Copy)]
pub struct Carriage {
    /// The most bytes one move delivers.
    pub piece: usize,
    /// The most bytes of one stream in the link and not taken by the
    /// receiving machine.
    pub window: usize,
    /// The device's read size.
    pub read: usize,
    /// Cut the connection after this many bytes delivered, over all
    /// streams.
    pub cut: Option<usize>,
    /// The seed of the choice of the next move. `None`: always the first
    /// move that can be made.
    pub seed: Option<u64>,
}

impl Carriage {
    pub fn whole() -> Self {
        Carriage {
            piece: usize::MAX,
            window: 1 << 20,
            read: 1 << 16,
            cut: None,
            seed: None,
        }
    }

    pub fn pieces(piece: usize) -> Self {
        Carriage {
            piece,
            window: 64,
            read: 16,
            cut: None,
            seed: None,
        }
    }

    /// Pieces of `piece` bytes in the order the seed chooses.
    pub fn seeded(seed: u64, piece: usize) -> Self {
        Carriage {
            seed: Some(seed),
            ..Carriage::pieces(piece)
        }
    }
}

/// An upload stream, from the device's driver through the link to the
/// session.
#[derive(Debug)]
struct Lane {
    handle: Handle,
    /// Bytes the device's driver holds that are not yet in the link.
    unsent: Vec<u8>,
    /// A header or transmit is being written: its `upload_written` is owed.
    writing: bool,
    /// Bytes in the link.
    flight: Vec<u8>,
    /// Bytes handed to the session and not taken by it.
    untaken: Vec<u8>,
    fin: bool,
    reset: bool,
    opened: bool,
    /// Nothing more goes to the session: its end or reset was delivered,
    /// or the session stopped it.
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
}

/// What one connection came to.
#[derive(Debug)]
pub struct Round {
    pub endings: BTreeMap<Handle, Ending>,
    /// Content bytes delivered to the session, per picture, headers left
    /// out.
    pub content: BTreeMap<Handle, usize>,
    pub wants: BTreeMap<Handle, Answer>,
    pub refusals: BTreeMap<Handle, Reason>,
    /// The pictures of Receipts, in order, each checked on the disk when its
    /// bytes came out of the session.
    pub receipts: Vec<Handle>,
    pub faults: Vec<Fault>,
    /// The orders to hand in again the bytes of a stream that found bytes
    /// the session had not taken.
    pub resumes: usize,
    /// The orders to hand in again the bytes of a stream the session had
    /// stopped.
    pub stopped_resumes: usize,
    pub cut: bool,
}

/// A device's machine and a [`Session`] joined in memory: the control
/// stream ordered and reliable; streams in pieces of a chosen size; a window
/// per stream; the session's credit for streams given back only once it is
/// told of an old stream's end or reset, or stopped it, and never more than
/// twice the limit of uploads.
pub struct Link<'a> {
    limits: Limits,
    carriage: Carriage,
    layout: &'a Layout,
    device_id: DeviceId,
    device: DeviceSession,
    server: Session<'a>,
    photos: BTreeMap<Handle, Photo>,
    to_offer: VecDeque<Handle>,
    delivered: usize,
    dev_unsent: Vec<u8>,
    dev_unwritten: bool,
    to_server: Vec<u8>,
    control_untaken: Vec<u8>,
    to_device: Vec<u8>,
    lanes: BTreeMap<u64, Lane>,
    stops: VecDeque<u64>,
    dev_decoder: Decoder,
    srv_decoder: Decoder,
    by_name: BTreeMap<(String, String), Handle>,
    numbers: BTreeMap<u64, Handle>,
    round: Round,
    hanging_up: bool,
    counter: u64,
}

impl<'a> Link<'a> {
    pub fn new(
        limits: Limits,
        layout: &'a Layout,
        device_id: DeviceId,
        photos: &[Photo],
        carriage: Carriage,
    ) -> Self {
        let mut by_name = BTreeMap::new();
        for photo in photos {
            let key = (photo.picture.album.clone(), photo.picture.name.clone());
            assert!(
                by_name.insert(key, photo.picture.handle).is_none(),
                "two photos under one name"
            );
        }
        Link {
            limits,
            carriage,
            layout,
            device_id: device_id.clone(),
            device: DeviceSession::new(limits, 64, carriage.read),
            server: Session::new(limits, layout, device_id).expect("workable limits"),
            photos: photos
                .iter()
                .map(|p| (p.picture.handle, p.clone()))
                .collect(),
            to_offer: photos.iter().map(|p| p.picture.handle).collect(),
            delivered: 0,
            dev_unsent: Vec::new(),
            dev_unwritten: false,
            to_server: Vec::new(),
            control_untaken: Vec::new(),
            to_device: Vec::new(),
            lanes: BTreeMap::new(),
            stops: VecDeque::new(),
            dev_decoder: Decoder::new(limits),
            srv_decoder: Decoder::new(limits),
            by_name,
            numbers: BTreeMap::new(),
            round: Round {
                endings: BTreeMap::new(),
                content: BTreeMap::new(),
                wants: BTreeMap::new(),
                refusals: BTreeMap::new(),
                receipts: Vec::new(),
                faults: Vec::new(),
                resumes: 0,
                stopped_resumes: 0,
                cut: false,
            },
            hanging_up: false,
            counter: carriage.seed.unwrap_or(0),
        }
    }

    /// Moves until nothing can move or the cut comes, then hangs up: both
    /// machines are told the connection is gone.
    pub fn run(mut self) -> Round {
        self.settle();
        self.hang_up()
    }

    /// Moves until nothing can move or the cut comes; the connection stays.
    pub fn settle(&mut self) {
        loop {
            self.pump();
            if self.carriage.cut.is_some_and(|cut| self.delivered >= cut) {
                self.round.cut = true;
                break;
            }
            let moves = self.moves();
            if moves.is_empty() {
                break;
            }
            let at = match self.carriage.seed {
                Some(_) => {
                    // A linear congruential generator: the same moves on
                    // every run.
                    self.counter = self
                        .counter
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((self.counter >> 33) % moves.len() as u64) as usize
                }
                None => 0,
            };
            self.make(moves[at]);
        }
        if !self.round.cut {
            let open: Vec<Handle> = self
                .photos
                .keys()
                .filter(|h| !self.round.endings.contains_key(h))
                .copied()
                .collect();
            assert!(open.is_empty(), "quiet with {open:?} not ended");
        }
    }

    /// Both machines are told the connection is gone.
    pub fn hang_up(mut self) -> Round {
        self.hanging_up = true;
        self.device.gone();
        self.take_device();
        self.server.gone();
        self.take_server();
        for lane in self.lanes.values() {
            *self.round.content.entry(lane.handle).or_default() +=
                lane.delivered.saturating_sub(lane.header);
        }
        self.round
    }

    /// The device's driver and the session's outputs, until nothing changes.
    fn pump(&mut self) {
        loop {
            let mut moved = false;
            while self.device.room() > 0 {
                let Some(handle) = self.to_offer.pop_front() else {
                    break;
                };
                let picture = self.photos[&handle].picture.clone();
                self.device.offer(picture).expect("room");
                moved = true;
            }
            moved |= self.take_device();
            let room = self
                .carriage
                .window
                .saturating_sub(self.to_server.len() + self.control_untaken.len());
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
            let ids: Vec<u64> = self.lanes.keys().copied().collect();
            for s in ids {
                let window = self.carriage.window;
                let lane = self.lanes.get_mut(&s).expect("a lane");
                let room = window.saturating_sub(lane.flight.len() + lane.untaken.len());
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

    fn take_device_bytes(&mut self) -> bool {
        let bytes = self.device.take_bytes();
        if bytes.is_empty() {
            return false;
        }
        let mut input = &bytes[..];
        while let Some(message) = self.dev_decoder.next_message(&mut input).unwrap() {
            if let Message::Offer(offer) = message {
                for (number, offered) in (offer.first..).zip(offer.pictures) {
                    let handle = self.by_name[&(offered.album, offered.name)];
                    self.numbers.insert(number, handle);
                }
            }
        }
        self.dev_unsent.extend_from_slice(&bytes);
        self.dev_unwritten = true;
        true
    }

    fn carry_out(&mut self, action: Action) {
        match action {
            Action::Open {
                stream,
                handle,
                header,
            } => {
                self.lanes.insert(
                    stream,
                    Lane {
                        handle,
                        header: header.len(),
                        unsent: header,
                        writing: true,
                        flight: Vec::new(),
                        untaken: Vec::new(),
                        fin: false,
                        reset: false,
                        opened: false,
                        done: false,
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
                let photo = &self.photos[&handle];
                if photo.unreadable || photo.fails_at.is_some_and(|at| from >= at) {
                    self.device.read_failed(stream);
                    self.take_device_bytes();
                    return;
                }
                let content = &self.photos[&handle].content;
                let start = (from as usize).min(content.len());
                let end = (start + len).min(content.len());
                let buffer = content[start..end].to_vec();
                if let Some(transmit) = self.device.read(stream, &buffer) {
                    let lane = self.lanes.get_mut(&stream).expect("a lane");
                    lane.unsent.extend_from_slice(transmit.bytes);
                    lane.writing = true;
                }
                self.take_device_bytes();
            }
            Action::Finish { stream } => {
                self.lanes.get_mut(&stream).expect("a lane").fin = true;
            }
            Action::Reset { stream } => {
                let lane = self.lanes.get_mut(&stream).expect("a lane");
                lane.reset = true;
                lane.writing = false;
                lane.unsent.clear();
            }
            Action::Ended { handle, ending } => {
                assert!(
                    self.round.endings.insert(handle, ending).is_none(),
                    "{handle:?} ended twice"
                );
                assert!(
                    ending != Ending::NotEnded || self.hanging_up,
                    "{handle:?} not ended before the hang-up"
                );
            }
            Action::End(error) => panic!("the device ended with a protocol error: {error:?}"),
        }
    }

    /// Takes the session's outputs and carries out its orders; whether
    /// there was any.
    fn take_server(&mut self) -> bool {
        let mut any = false;
        loop {
            let mut more = false;
            let bytes = self.server.take_bytes();
            if !bytes.is_empty() {
                self.server_said(&bytes);
                self.to_device.extend_from_slice(&bytes);
                more = true;
            }
            self.round.faults.extend(self.server.take_faults());
            let mut orders = Vec::new();
            while let Some(order) = self.server.next_order() {
                orders.push(order);
            }
            for order in orders {
                more = true;
                match order {
                    Order::StopReading { stream } => {
                        if let Some(lane) = self.lanes.get_mut(&stream) {
                            lane.done = true;
                            lane.flight.clear();
                            lane.untaken.clear();
                            self.stops.push_back(stream);
                        }
                    }
                    Order::Resume { stream } => {
                        if self
                            .lanes
                            .get(&stream)
                            .is_some_and(|l| !l.untaken.is_empty())
                        {
                            self.round.resumes += 1;
                        }
                        if self.stops.contains(&stream) {
                            self.round.stopped_resumes += 1;
                        }
                        self.feed_stream(stream);
                    }
                    Order::ResumeControl => self.feed_control(),
                    Order::End(error) => {
                        assert!(
                            self.hanging_up,
                            "the session ended with a protocol error: {error:?}"
                        );
                    }
                }
            }
            if !more {
                return any;
            }
            any = true;
        }
    }

    /// What the session sent, read as it comes out of it. A Receipt must
    /// name only pictures whose entries are on the disk at this moment.
    fn server_said(&mut self, bytes: &[u8]) {
        let mut input = bytes;
        while let Some(message) = self.srv_decoder.next_message(&mut input).unwrap() {
            match message {
                Message::Want(Want { first, answers }) => {
                    for (number, answer) in (first..).zip(answers) {
                        self.round.wants.insert(self.numbers[&number], answer);
                    }
                }
                Message::Receipt(Receipt { pictures }) => {
                    for number in pictures {
                        let handle = self.numbers[&number];
                        let photo = &self.photos[&handle];
                        assert!(
                            entries_on_disk(self.layout, &self.device_id, photo),
                            "a Receipt for {handle:?} before its entries are on the disk"
                        );
                        self.round.receipts.push(handle);
                    }
                }
                Message::Refusal(Refusal { picture, reason }) => {
                    self.round.refusals.insert(self.numbers[&picture], reason);
                }
                _ => {}
            }
        }
    }

    fn feed_control(&mut self) {
        if self.control_untaken.is_empty() {
            return;
        }
        let mut input = &self.control_untaken[..];
        self.server.control_bytes(&mut input);
        let taken = self.control_untaken.len() - input.len();
        self.control_untaken.drain(..taken);
    }

    fn feed_stream(&mut self, stream: u64) {
        let Some(lane) = self.lanes.get_mut(&stream) else {
            return;
        };
        if lane.done || lane.untaken.is_empty() {
            return;
        }
        let untaken = std::mem::take(&mut lane.untaken);
        let mut input = &untaken[..];
        self.server.upload_bytes(stream, &mut input);
        let rest = input.to_vec();
        if let Some(lane) = self.lanes.get_mut(&stream)
            && !lane.done
        {
            lane.untaken = rest;
        }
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
            .values()
            .filter(|lane| lane.opened && !lane.done)
            .count();
        let mut first_unopened = true;
        for (&s, lane) in &self.lanes {
            if lane.done {
                continue;
            }
            if !lane.opened {
                if first_unopened && live < 2 * self.limits.uploads {
                    moves.push(Move::Open(s));
                }
                first_unopened = false;
                continue;
            }
            if !lane.flight.is_empty() {
                moves.push(Move::Bytes(s));
            }
            if lane.flight.is_empty() && lane.untaken.is_empty() && lane.fin {
                moves.push(Move::End(s));
            }
            if lane.reset {
                moves.push(Move::Reset(s));
            }
        }
        if !self.stops.is_empty() {
            moves.push(Move::Stop);
        }
        moves
    }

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
                self.delivered += n;
                self.control_untaken.extend(self.to_server.drain(..n));
                self.feed_control();
            }
            Move::ToDevice => {
                let n = self.budget(self.to_device.len());
                self.delivered += n;
                let piece: Vec<u8> = self.to_device.drain(..n).collect();
                self.device.control_bytes(&piece);
            }
            Move::Open(s) => {
                self.lanes.get_mut(&s).expect("a lane").opened = true;
                self.server.upload_open(s);
            }
            Move::Bytes(s) => {
                let n = self.budget(self.lanes[&s].flight.len());
                self.delivered += n;
                let lane = self.lanes.get_mut(&s).expect("a lane");
                let piece: Vec<u8> = lane.flight.drain(..n).collect();
                lane.delivered += n;
                lane.untaken.extend(piece);
                self.feed_stream(s);
            }
            Move::End(s) => {
                self.lanes.get_mut(&s).expect("a lane").done = true;
                self.server.upload_end(s);
            }
            Move::Reset(s) => {
                let lane = self.lanes.get_mut(&s).expect("a lane");
                lane.done = true;
                lane.flight.clear();
                lane.untaken.clear();
                self.server.upload_reset(s);
            }
            Move::Stop => {
                let s = self.stops.pop_front().expect("a stop");
                self.device.upload_stopped(s);
            }
        }
    }
}

/// Whether the picture's entry in the device's tree and the content's entry
/// in the shared tree are on the disk: the very file that is stored.
pub fn entries_on_disk(layout: &Layout, device: &DeviceId, photo: &Photo) -> bool {
    let hash = photo.hash();
    let Ok(content) = fs::metadata(layout.content_path(&hash)) else {
        return false;
    };
    let same = |path: &Path| {
        fs::symlink_metadata(path)
            .is_ok_and(|there| (there.dev(), there.ino()) == (content.dev(), content.ino()))
    };
    let device_entry = layout
        .devices()
        .join(device.person())
        .join(device.device())
        .join(&photo.picture.album)
        .join(&photo.picture.name);
    let Ok(shared) = fs::read_to_string(layout.shared_note_path(&hash)) else {
        return false;
    };
    same(&device_entry) && same(&layout.shared().join(shared))
}

/// Every file below `dir`, relative to it, with its inode.
pub fn tree(dir: &Path) -> BTreeMap<PathBuf, u64> {
    let mut found = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let entry = entry.unwrap();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            if meta.is_dir() {
                todo.push(entry.path());
            } else {
                let relative = entry.path().strip_prefix(dir).unwrap().to_path_buf();
                found.insert(relative, meta.ino());
            }
        }
    }
    found
}

/// The lines of the note of a content's device entries. No note: none.
pub fn device_note_lines(layout: &Layout, hash: &ContentHash) -> Vec<String> {
    match fs::read_to_string(layout.device_note_path(hash)) {
        Ok(text) => text.lines().map(str::to_string).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("the note cannot be read: {error}"),
    }
}
