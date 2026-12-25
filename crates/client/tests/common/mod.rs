//! What the tests over the loopback share: a real server over an archive
//! in a fresh directory, pictures as files, and waits that fail the test.

#![allow(
    dead_code,
    reason = "each test file of the crate uses a part of what is shared here"
)]

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, SystemTime};

use spiegelbild_archive::{ContentHash, DeviceId, Layout};
use spiegelbild_client::{
    Closed, Connection, Ending, Event, Handle, Hash, Identity, Picture, Settings, Source, connect,
};
use spiegelbild_server::{Note, Pairing, Server, serve};
use spiegelbild_transport::quinn;
use spiegelbild_wire::{PairingCode, Secret};
use tokio::sync::mpsc;

/// How long a test waits for anything before it fails.
pub const WAIT: Duration = Duration::from_secs(20);

pub const MIB: usize = 1 << 20;

pub fn run<F: Future<Output = ()>>(test: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(test);
}

pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(WAIT, future).await {
        Ok(output) => output,
        Err(_) => panic!("waited {WAIT:?} for {what}"),
    }
}

/// An empty directory below the build directory, never under /tmp.
pub fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("sync-over-loopback")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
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

/// A running server over an archive in a fresh directory, and what it
/// told its log.
pub struct Test {
    pub dir: PathBuf,
    pub root: PathBuf,
    pub layout: Layout,
    pub server: Option<Server>,
    pub notes: mpsc::UnboundedReceiver<Note>,
    pub secrets: u8,
    /// The endpoints of raw connections, kept while the test runs: an
    /// endpoint dropped may lose a close still to be sent.
    pub endpoints: Mutex<Vec<quinn::Endpoint>>,
    /// Seconds the server's clock is ahead of the real one.
    pub later: Arc<AtomicU64>,
}

impl Test {
    /// An archive in a fresh directory, served by [`Test::serve`].
    pub fn new(name: &str) -> Test {
        let dir = fresh_dir(name);
        let root = dir.join("archive");
        let layout = Layout::open(&root).unwrap();
        let (_, notes) = mpsc::unbounded_channel();
        Test {
            dir,
            root,
            layout,
            server: None,
            notes,
            secrets: 0,
            endpoints: Mutex::new(Vec::new()),
            later: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Starts the server over the archive. The devices paired before are
    /// in the registry it reads at the start.
    pub fn serve(&mut self) {
        self.serve_with(spiegelbild_server::Settings::default());
    }

    pub fn serve_with(&mut self, settings: spiegelbild_server::Settings) {
        self.serve_at(loopback(), settings);
    }

    /// Starts the server at `at`, with the test's clock.
    pub fn serve_at(&mut self, at: SocketAddr, settings: spiegelbild_server::Settings) {
        let (to_notes, notes) = mpsc::unbounded_channel();
        // The notes of a device that connected or paired are always told;
        // no test here asserts on them, so they are skipped.
        let sink = Arc::new(move |note: Note| {
            if !arrival(&note) {
                let _ = to_notes.send(note);
            }
        });
        self.notes = notes;
        let later = self.later.clone();
        let clock =
            Arc::new(move || SystemTime::now() + Duration::from_secs(later.load(Ordering::SeqCst)));
        self.server =
            Some(serve(&self.root, at, settings, clock, sink).expect("the server starts"));
    }

    /// Sets the server's clock `seconds` ahead of the real one.
    pub fn later_by(&self, seconds: u64) {
        self.later.store(seconds, Ordering::SeqCst);
    }

    /// An offer for `person`'s `device`, made by the registry's own
    /// function as the operator's command makes it; its secret.
    pub fn offer(&mut self, person: &str, device: &str) -> Secret {
        self.secrets += 1;
        let secret = Secret::new([self.secrets; 16]);
        spiegelbild_server::enrol(&self.layout, person, device, &secret, SystemTime::now())
            .unwrap();
        secret
    }

    /// The pairing code of `secret` for the running server, at its address.
    pub fn code(&self, secret: &Secret) -> String {
        let server = self.server();
        PairingCode::new(
            secret.clone(),
            *server.key().as_bytes(),
            vec![server.addr()],
        )
        .unwrap()
        .to_string()
    }

    /// Waits until the running server sees an offer open, or none.
    pub async fn pairing_seen(&self, open: bool) {
        within("the server to see the offers", async {
            while self.server().pairing_open() != open {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    /// A phone's directory below the test's.
    pub fn phone_dir(&self, name: &str) -> PathBuf {
        self.dir.join("phones").join(name)
    }

    pub fn server(&self) -> &Server {
        self.server.as_ref().expect("the server runs")
    }

    /// A device's identity, paired as `person`'s `device` by the
    /// registry's own functions.
    pub fn device(&mut self, person: &str, device: &str) -> Identity {
        let identity = self.unpaired(person, device);
        self.secrets += 1;
        let secret = Secret::new([self.secrets; 16]);
        let now = SystemTime::now();
        spiegelbild_server::enrol(&self.layout, person, device, &secret, now).unwrap();
        let paired =
            spiegelbild_server::pair(&self.layout, &secret, &identity.public(), now).unwrap();
        assert_eq!(paired, Pairing::Paired(DeviceId::new(person, device)));
        identity
    }

    pub fn unpaired(&self, person: &str, device: &str) -> Identity {
        Identity::load_or_make(&self.dir.join("phones").join(person).join(device))
            .expect("the device's key")
    }

    pub async fn connect(&self, device: &Identity, source: Arc<dyn Source>) -> Connection {
        within(
            "the connection",
            connect(
                device,
                self.server().key(),
                self.server().addr(),
                source,
                Settings::default(),
            ),
        )
        .await
        .expect("the device connects")
    }

    /// Waits for the server to say a connection ended; any other note on
    /// the way, but a device's arrival, is a fault the test did not
    /// expect.
    pub async fn session_ended(&mut self) {
        loop {
            match within("the server's note", self.notes.recv()).await {
                Some(Note::Ended { .. }) => return,
                Some(note) if arrival(&note) => {}
                Some(other) => panic!("the server noted {other:?}"),
                None => panic!("the server's notes ended"),
            }
        }
    }

    /// Photos as files below the test's directory.
    pub fn photos(&self, specs: &[(u64, &str, Vec<u8>)]) -> Vec<Photo> {
        let dir = self.dir.join("media");
        fs::create_dir_all(&dir).unwrap();
        specs
            .iter()
            .map(|(handle, name, content)| {
                let path = dir.join(name);
                fs::write(&path, content).unwrap();
                Photo {
                    picture: Picture {
                        handle: Handle(*handle),
                        hash: Hash(*hash_of(content).as_bytes()),
                        size: content.len() as u64,
                        reported: 1_700_000_000,
                        album: "Camera".into(),
                        name: name.to_string(),
                    },
                    path,
                }
            })
            .collect()
    }

    pub async fn stop(&mut self) {
        let server = self.server.take().expect("the server runs");
        within("the server to stop", server.stop()).await;
    }
}

/// A note that a device connected or paired, which the tests skip.
pub fn arrival(note: &Note) -> bool {
    matches!(note, Note::Connected { .. } | Note::Paired { .. })
}

pub fn hash_of(content: &[u8]) -> ContentHash {
    ContentHash::of_reader(content).unwrap().0
}

#[derive(Clone, Debug)]
pub struct Photo {
    pub picture: Picture,
    pub path: PathBuf,
}

impl Photo {
    pub fn hash(&self) -> ContentHash {
        ContentHash::from_bytes(self.picture.hash.0)
    }
}

/// A read was held at the source.
pub struct Hold {
    /// Bytes given before the hold.
    pub at: u64,
    pub reached: std_mpsc::Sender<()>,
    pub release: std_mpsc::Receiver<()>,
}

/// The device's media store over files: counts the bytes asked for, may
/// fail for some pictures, and may hold the reads after a count of bytes
/// until released.
pub struct Files {
    pub files: BTreeMap<Handle, PathBuf>,
    pub failing: Vec<Handle>,
    /// Reading these panics.
    pub panicking: Vec<Handle>,
    /// Each read: the picture, from where, how many bytes given.
    pub asked: Mutex<Vec<(Handle, u64, usize)>>,
    pub given: AtomicU64,
    pub hold: Mutex<Option<Hold>>,
}

/// The test's side of a [`Hold`].
pub struct Held {
    pub reached: Option<std_mpsc::Receiver<()>>,
    pub release: Option<std_mpsc::Sender<()>>,
}

impl Held {
    pub async fn reached(&mut self) {
        let reached = self.reached.take().expect("waited for once");
        let came = tokio::task::spawn_blocking(move || reached.recv_timeout(WAIT))
            .await
            .unwrap();
        assert!(came.is_ok(), "the source's hold was not reached: {came:?}");
    }

    /// The held read fails, and so does every later one.
    pub fn release(&mut self) {
        self.release.take();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}

impl Files {
    pub fn new(photos: &[Photo]) -> Arc<Files> {
        Files::failing(photos, &[])
    }

    pub fn failing(photos: &[Photo], failing: &[Handle]) -> Arc<Files> {
        Arc::new(Files {
            files: photos
                .iter()
                .map(|p| (p.picture.handle, p.path.clone()))
                .collect(),
            failing: failing.to_vec(),
            panicking: Vec::new(),
            asked: Mutex::new(Vec::new()),
            given: AtomicU64::new(0),
            hold: Mutex::new(None),
        })
    }

    /// Reads are held once `at` bytes were given.
    pub fn hold_at(self: &Arc<Files>, at: u64) -> Held {
        let (reached_tx, reached) = std_mpsc::channel();
        let (release, release_rx) = std_mpsc::channel();
        *self.hold.lock().unwrap() = Some(Hold {
            at,
            reached: reached_tx,
            release: release_rx,
        });
        Held {
            reached: Some(reached),
            release: Some(release),
        }
    }

    pub fn bytes_given(&self) -> u64 {
        self.asked.lock().unwrap().iter().map(|a| a.2 as u64).sum()
    }

    pub fn asked(&self, handle: Handle) -> Vec<(u64, usize)> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.0 == handle)
            .map(|a| (a.1, a.2))
            .collect()
    }
}

impl Source for Files {
    fn read(&self, handle: Handle, from: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.panicking.contains(&handle) {
            panic!("a source that panics");
        }
        if self.failing.contains(&handle) {
            return Err(io::Error::other("this picture cannot be read"));
        }
        {
            let hold = self.hold.lock().unwrap();
            if let Some(hold) = &*hold
                && self.given.load(Ordering::SeqCst) >= hold.at
            {
                let _ = hold.reached.send(());
                // Held until the test lets go; then every read fails.
                let _ = hold.release.recv();
                return Err(io::Error::other("held"));
            }
        }
        let mut file = fs::File::open(&self.files[&handle])?;
        file.seek(SeekFrom::Start(from))?;
        let n = file.read(buf)?;
        self.given.fetch_add(n as u64, Ordering::SeqCst);
        self.asked.lock().unwrap().push((handle, from, n));
        Ok(n)
    }
}

/// Offers the photos, in order.
pub async fn offer(connection: &Connection, photos: &[Photo]) {
    for photo in photos {
        within("room", connection.offer(photo.picture.clone()))
            .await
            .expect("the connection takes the picture");
    }
}

/// The next `n` endings, in the order they came.
pub async fn endings(connection: &mut Connection, n: usize) -> Vec<(Handle, Ending)> {
    let mut ended = Vec::new();
    while ended.len() < n {
        match within("an ending", connection.next()).await {
            Some(Event::Ended(handle, ending)) => ended.push((handle, ending)),
            Some(Event::Closed(why)) => panic!("closed after {ended:?}: {why}"),
            None => panic!("no more events after {ended:?}"),
        }
    }
    ended
}

/// Why the connection closed, and the endings that came before.
pub async fn closed(connection: &mut Connection) -> (Closed, Vec<(Handle, Ending)>) {
    let mut ended = Vec::new();
    loop {
        match within("the connection's end", connection.next()).await {
            Some(Event::Ended(handle, ending)) => ended.push((handle, ending)),
            Some(Event::Closed(why)) => return (why, ended),
            None => panic!("no Closed event"),
        }
    }
}

/// Closes the connection and expects it to end as done, with nothing open.
pub async fn close(mut connection: Connection) {
    connection.close();
    let (why, ended) = closed(&mut connection).await;
    assert_eq!(why, Closed::Done);
    assert_eq!(ended, [], "pictures left open");
}

pub fn all_archived(ended: &[(Handle, Ending)]) {
    for (handle, ending) in ended {
        assert_eq!(*ending, Ending::Archived, "{handle:?}");
    }
}

/// The picture's entry in the device's tree and the content's entry in the
/// shared tree: whether each is the very file stored.
pub fn entries(layout: &Layout, device: &DeviceId, photo: &Photo) -> (bool, bool) {
    let hash = photo.hash();
    let Ok(content) = fs::metadata(layout.content_path(&hash)) else {
        let device_entry = layout
            .devices()
            .join(device.person())
            .join(device.device())
            .join(&photo.picture.album)
            .join(&photo.picture.name);
        let shared = layout.shared_note_path(&hash).exists();
        return (device_entry.exists(), shared);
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
    let shared = fs::read_to_string(layout.shared_note_path(&hash))
        .is_ok_and(|note| same(&layout.shared().join(note.trim_end())));
    (same(&device_entry), shared)
}

pub fn archived(layout: &Layout, device: &DeviceId, photo: &Photo) -> bool {
    layout.content_path(&photo.hash()).is_file() && entries(layout, device, photo) == (true, true)
}

/// Every file below `dir`.
pub fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// The length of the partial upload of a content: none is 0.
pub fn partial_len(layout: &Layout, hash: &ContentHash) -> u64 {
    fs::metadata(layout.partial_path(hash)).map_or(0, |m| m.len())
}

/// Waits until the server holds at least `at` bytes of the content. The
/// disk gives no word when a file grows, so this looks again and again.
pub async fn partial_reaches(layout: &Layout, hash: &ContentHash, at: u64) {
    within("the partial upload to grow", async {
        while partial_len(layout, hash) < at {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

pub fn app_code(error: &quinn::ConnectionError) -> Option<u32> {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            Some(u32::try_from(close.error_code.into_inner()).unwrap())
        }
        _ => None,
    }
}

/// The real clock, for a server of a test that does not move it.
pub fn clock() -> spiegelbild_server::Clock {
    Arc::new(SystemTime::now)
}
