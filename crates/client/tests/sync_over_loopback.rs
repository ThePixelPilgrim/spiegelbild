//! A real server over an archive in a fresh directory and the client
//! library, in one process, over the loopback.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime};

use spiegelbild_archive::{ContentHash, DeviceId, Layout};
use spiegelbild_client::{
    Closed, Connection, Ending, Event, Events, Handle, Hash, Identity, Limits, Offering, Picture,
    Settings, Source, connect,
};
use spiegelbild_server::{Note, Pairing, Server, serve};
use spiegelbild_transport::{
    Judge, KeyPair, Protocol, PublicKey, ServerEnd, Verdict, Verdicts, quinn,
};
use spiegelbild_wire::{
    Answer, Decoder, Hello, Message, Offer, Offered, UploadHeader, VERSION, Want, Welcome, close,
};
use tokio::sync::mpsc;

/// How long a test waits for anything before it fails.
const WAIT: Duration = Duration::from_secs(20);

const MIB: usize = 1 << 20;

fn run<F: Future<Output = ()>>(test: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(test);
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(WAIT, future).await {
        Ok(output) => output,
        Err(_) => panic!("waited {WAIT:?} for {what}"),
    }
}

/// An empty directory below the build directory, never under /tmp.
fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("sync-over-loopback")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Bytes that differ from picture to picture.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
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
struct Test {
    dir: PathBuf,
    root: PathBuf,
    layout: Layout,
    server: Option<Server>,
    notes: mpsc::UnboundedReceiver<Note>,
    secrets: u8,
    /// The endpoints of raw connections, kept while the test runs: an
    /// endpoint dropped may lose a close still to be sent.
    endpoints: Mutex<Vec<quinn::Endpoint>>,
}

impl Test {
    /// An archive in a fresh directory, served by [`Test::serve`].
    fn new(name: &str) -> Test {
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
        }
    }

    /// Starts the server over the archive. The devices paired before are
    /// in the registry it reads at the start.
    fn serve(&mut self) {
        self.serve_with(spiegelbild_server::Settings::default());
    }

    fn serve_with(&mut self, settings: spiegelbild_server::Settings) {
        let (to_notes, notes) = mpsc::unbounded_channel();
        let sink = Arc::new(move |note: Note| {
            let _ = to_notes.send(note);
        });
        self.notes = notes;
        self.server =
            Some(serve(&self.root, loopback(), settings, sink).expect("the server starts"));
    }

    fn server(&self) -> &Server {
        self.server.as_ref().expect("the server runs")
    }

    /// A device's identity, paired as `person`'s `device` by the
    /// registry's own functions.
    fn device(&mut self, person: &str, device: &str) -> Identity {
        let identity = self.unpaired(person, device);
        self.secrets += 1;
        let secret = [self.secrets; 16];
        let now = SystemTime::now();
        spiegelbild_server::enrol(&self.layout, person, device, &secret, now).unwrap();
        let paired =
            spiegelbild_server::pair(&self.layout, &secret, identity.public().as_bytes(), now)
                .unwrap();
        assert_eq!(paired, Pairing::Paired(DeviceId::new(person, device)));
        identity
    }

    fn unpaired(&self, person: &str, device: &str) -> Identity {
        Identity::load_or_make(&self.dir.join("phones").join(person).join(device))
            .expect("the device's key")
    }

    async fn connect(&self, device: &Identity, source: Arc<dyn Source>) -> Connection {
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
    /// the way is a fault the test did not expect.
    async fn session_ended(&mut self) {
        match within("the server's note", self.notes.recv()).await {
            Some(Note::Ended { .. }) => {}
            Some(other) => panic!("the server noted {other:?}"),
            None => panic!("the server's notes ended"),
        }
    }

    /// Photos as files below the test's directory.
    fn photos(&self, specs: &[(u64, &str, Vec<u8>)]) -> Vec<Photo> {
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

    async fn stop(&mut self) {
        let server = self.server.take().expect("the server runs");
        within("the server to stop", server.stop()).await;
    }
}

fn hash_of(content: &[u8]) -> ContentHash {
    ContentHash::of_reader(content).unwrap().0
}

#[derive(Clone, Debug)]
struct Photo {
    picture: Picture,
    path: PathBuf,
}

impl Photo {
    fn hash(&self) -> ContentHash {
        ContentHash::from_bytes(self.picture.hash.0)
    }
}

/// A read was held at the source.
struct Hold {
    /// Bytes given before the hold.
    at: u64,
    reached: std_mpsc::Sender<()>,
    release: std_mpsc::Receiver<()>,
}

/// The device's media store over files: counts the bytes asked for, may
/// fail for some pictures, and may hold the reads after a count of bytes
/// until released.
struct Files {
    files: BTreeMap<Handle, PathBuf>,
    failing: Vec<Handle>,
    /// Reading these panics.
    panicking: Vec<Handle>,
    /// Each read: the picture, from where, how many bytes given.
    asked: Mutex<Vec<(Handle, u64, usize)>>,
    given: AtomicU64,
    hold: Mutex<Option<Hold>>,
}

/// The test's side of a [`Hold`].
struct Held {
    reached: Option<std_mpsc::Receiver<()>>,
    release: Option<std_mpsc::Sender<()>>,
}

impl Held {
    async fn reached(&mut self) {
        let reached = self.reached.take().expect("waited for once");
        let came = tokio::task::spawn_blocking(move || reached.recv_timeout(WAIT))
            .await
            .unwrap();
        assert!(came.is_ok(), "the source's hold was not reached: {came:?}");
    }

    /// The held read fails, and so does every later one.
    fn release(&mut self) {
        self.release.take();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}

impl Files {
    fn new(photos: &[Photo]) -> Arc<Files> {
        Files::failing(photos, &[])
    }

    fn failing(photos: &[Photo], failing: &[Handle]) -> Arc<Files> {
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
    fn hold_at(self: &Arc<Files>, at: u64) -> Held {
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

    fn bytes_given(&self) -> u64 {
        self.asked.lock().unwrap().iter().map(|a| a.2 as u64).sum()
    }

    fn asked(&self, handle: Handle) -> Vec<(u64, usize)> {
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
async fn offer(connection: &Connection, photos: &[Photo]) {
    for photo in photos {
        within("room", connection.offer(photo.picture.clone()))
            .await
            .expect("the connection takes the picture");
    }
}

/// The next `n` endings, in the order they came.
async fn endings(connection: &mut Connection, n: usize) -> Vec<(Handle, Ending)> {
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
async fn closed(connection: &mut Connection) -> (Closed, Vec<(Handle, Ending)>) {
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
async fn close(mut connection: Connection) {
    connection.close();
    let (why, ended) = closed(&mut connection).await;
    assert_eq!(why, Closed::Done);
    assert_eq!(ended, [], "pictures left open");
}

fn all_archived(ended: &[(Handle, Ending)]) {
    for (handle, ending) in ended {
        assert_eq!(*ending, Ending::Archived, "{handle:?}");
    }
}

/// The picture's entry in the device's tree and the content's entry in the
/// shared tree: whether each is the very file stored.
fn entries(layout: &Layout, device: &DeviceId, photo: &Photo) -> (bool, bool) {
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

fn archived(layout: &Layout, device: &DeviceId, photo: &Photo) -> bool {
    layout.content_path(&photo.hash()).is_file() && entries(layout, device, photo) == (true, true)
}

/// Every file below `dir`.
fn files_below(dir: &Path) -> Vec<PathBuf> {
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
fn partial_len(layout: &Layout, hash: &ContentHash) -> u64 {
    fs::metadata(layout.partial_path(hash)).map_or(0, |m| m.len())
}

/// Waits until the server holds at least `at` bytes of the content. The
/// disk gives no word when a file grows, so this looks again and again.
async fn partial_reaches(layout: &Layout, hash: &ContentHash, at: u64) {
    within("the partial upload to grow", async {
        while partial_len(layout, hash) < at {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

// ---- the tests of the brief ----------------------------------------------

#[test]
fn pictures_from_files_are_archived() {
    run(async {
        let mut test = Test::new("archived");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[
            (1, "a.jpg", bytes(1, 20_000)),
            (2, "b.jpg", bytes(2, 3_000)),
            (3, "c.jpg", bytes(3, 70_000)),
        ]);
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        offer(&connection, &photos).await;
        let ended = endings(&mut connection, 3).await;
        all_archived(&ended);
        let anna = DeviceId::new("anna", "phone");
        for photo in &photos {
            assert!(archived(&test.layout, &anna, photo), "{photo:?}");
        }
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn the_same_pictures_from_a_second_device_cost_no_content_byte() {
    run(async {
        let mut test = Test::new("second-device");
        let phone = test.device("anna", "phone");
        let tablet = test.device("anna", "tablet");
        test.serve();
        let photos = test.photos(&[
            (1, "a.jpg", bytes(11, 20_000)),
            (2, "b.jpg", bytes(12, 9_000)),
        ]);
        let mut first = test.connect(&phone, Files::new(&photos)).await;
        offer(&first, &photos).await;
        all_archived(&endings(&mut first, 2).await);
        close(first).await;

        let source = Files::new(&photos);
        let mut second = test.connect(&tablet, source.clone()).await;
        offer(&second, &photos).await;
        all_archived(&endings(&mut second, 2).await);
        close(second).await;
        assert_eq!(
            source.asked.lock().unwrap().len(),
            0,
            "the source was asked for nothing the second time"
        );
        let tablet_id = DeviceId::new("anna", "tablet");
        for photo in &photos {
            assert!(archived(&test.layout, &tablet_id, photo), "{photo:?}");
        }
        test.stop().await;
    });
}

#[test]
fn a_large_content_and_many_small_ones_go_side_by_side_and_the_small_ones_end_first() {
    run(async {
        let mut test = Test::new("large-and-small");
        let phone = test.device("anna", "phone");
        test.serve();
        let mut specs = vec![(0, "video.mp4".to_string(), bytes(100, 5 * MIB))];
        for i in 1..=8 {
            specs.push((i, format!("small-{i}.jpg"), bytes(100 + i, 8_000)));
        }
        let specs: Vec<(u64, &str, Vec<u8>)> = specs
            .iter()
            .map(|(h, n, c)| (*h, n.as_str(), c.clone()))
            .collect();
        let photos = test.photos(&specs);
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        offer(&connection, &photos).await;
        let ended = endings(&mut connection, photos.len()).await;
        all_archived(&ended);
        assert_eq!(
            ended.last().map(|e| e.0),
            Some(Handle(0)),
            "the large one ends last: {ended:?}"
        );
        let anna = DeviceId::new("anna", "phone");
        for photo in &photos {
            assert!(archived(&test.layout, &anna, photo), "{photo:?}");
        }
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn a_connection_cut_in_the_middle_goes_on_from_the_byte_the_disk_holds() {
    run(async {
        let mut test = Test::new("cut");
        let phone = test.device("anna", "phone");
        test.serve();
        let size = 6 * MIB;
        let photos = test.photos(&[(1, "video.mp4", bytes(200, size))]);
        let hash = photos[0].hash();

        let first = Files::new(&photos);
        let mut held = first.hold_at(2 * MIB as u64);
        let mut connection = test.connect(&phone, first.clone()).await;
        offer(&connection, &photos).await;
        held.reached().await;
        partial_reaches(&test.layout, &hash, MIB as u64).await;
        // The cut.
        connection.close();
        let (why, ended) = closed(&mut connection).await;
        assert_eq!(why, Closed::Done);
        assert_eq!(ended, [(Handle(1), Ending::NotEnded)]);
        held.release();
        test.session_ended().await;
        let holds = partial_len(&test.layout, &hash);
        assert!(
            holds >= MIB as u64 && holds < size as u64,
            "the disk holds {holds}"
        );

        let second = Files::new(&photos);
        let mut connection = test.connect(&phone, second.clone()).await;
        offer(&connection, &photos).await;
        all_archived(&endings(&mut connection, 1).await);
        let asked = second.asked(Handle(1));
        assert_eq!(
            asked.first().map(|a| a.0),
            Some(holds),
            "the first byte asked"
        );
        let mut next = holds;
        for (from, len) in &asked {
            assert_eq!(*from, next, "the reads follow each other: {asked:?}");
            next += *len as u64;
        }
        assert_eq!(next, size as u64, "the rest and no more");
        assert!(archived(
            &test.layout,
            &DeviceId::new("anna", "phone"),
            &photos[0]
        ));
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn an_unpaired_device_is_refused_and_a_wrong_server_key_is_not_the_server() {
    run(async {
        let mut test = Test::new("refused");
        let stranger = test.unpaired("eve", "phone");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[(1, "a.jpg", bytes(300, 1000))]);
        let refused = within(
            "the refusal",
            connect(
                &stranger,
                test.server().key(),
                test.server().addr(),
                Files::new(&photos),
                Settings::default(),
            ),
        )
        .await;
        assert_eq!(refused.err(), Some(Closed::Refused));

        let wrong = KeyPair::generate().unwrap().public();
        let not_the_server = within(
            "the wrong key",
            connect(
                &phone,
                wrong,
                test.server().addr(),
                Files::new(&photos),
                Settings::default(),
            ),
        )
        .await;
        assert_eq!(not_the_server.err(), Some(Closed::NotTheServer));

        for dir in [
            test.root.join("devices"),
            test.root.join("shared"),
            test.root.join(".spiegelbild/contents"),
            test.root.join(".spiegelbild/partial"),
        ] {
            assert_eq!(
                files_below(&dir),
                Vec::<PathBuf>::new(),
                "{}",
                dir.display()
            );
        }
        test.stop().await;
    });
}

#[test]
fn a_device_revoked_while_connected_is_cut_off_within_three_seconds() {
    run(async {
        let mut test = Test::new("revoked");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[(1, "video.mp4", bytes(400, 6 * MIB))]);
        let hash = photos[0].hash();
        let source = Files::new(&photos);
        let mut held = source.hold_at(MIB as u64);
        let mut connection = test.connect(&phone, source.clone()).await;
        offer(&connection, &photos).await;
        held.reached().await;
        partial_reaches(&test.layout, &hash, 256 * 1024).await;

        spiegelbild_server::revoke(&test.layout, "anna", "phone").unwrap();
        let revoked = Instant::now();
        let (why, ended) = closed(&mut connection).await;
        let took = revoked.elapsed();
        assert_eq!(why, Closed::Refused);
        assert!(took < Duration::from_secs(3), "took {took:?}");
        assert_eq!(ended, [(Handle(1), Ending::NotEnded)]);
        held.release();
        test.session_ended().await;

        assert!(
            partial_len(&test.layout, &hash) >= 256 * 1024,
            "the bytes received stay"
        );
        assert!(!test.layout.content_path(&hash).exists(), "stored");
        assert_eq!(
            entries(&test.layout, &DeviceId::new("anna", "phone"), &photos[0]),
            (false, false)
        );
        test.stop().await;
    });
}

#[test]
fn a_picture_whose_source_fails_is_offered_again_later_and_the_connection_goes_on() {
    run(async {
        let mut test = Test::new("source-fails");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[
            (1, "a.jpg", bytes(500, 10_000)),
            (2, "b.jpg", bytes(501, 10_000)),
            (3, "c.jpg", bytes(502, 10_000)),
            (4, "d.jpg", bytes(503, 10_000)),
        ]);
        let source = Files::failing(&photos, &[Handle(2)]);
        let mut connection = test.connect(&phone, source).await;
        offer(&connection, &photos[..3]).await;
        let ended: BTreeMap<_, _> = endings(&mut connection, 3).await.into_iter().collect();
        assert_eq!(ended[&Handle(1)], Ending::Archived);
        assert_eq!(ended[&Handle(2)], Ending::OfferAgainLater);
        assert_eq!(ended[&Handle(3)], Ending::Archived);
        // The connection goes on.
        offer(&connection, &photos[3..]).await;
        assert_eq!(
            endings(&mut connection, 1).await,
            [(Handle(4), Ending::Archived)]
        );
        let anna = DeviceId::new("anna", "phone");
        assert!(!test.layout.content_path(&photos[1].hash()).exists());
        for i in [0, 2, 3] {
            assert!(archived(&test.layout, &anna, &photos[i]));
        }
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn a_server_stopped_while_a_device_is_connected_ends_its_connection_as_lost() {
    run(async {
        let mut test = Test::new("stopped");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[
            (1, "a.jpg", bytes(600, 10_000)),
            (2, "b.jpg", bytes(601, 10_000)),
            (3, "video.mp4", bytes(602, 6 * MIB)),
        ]);
        let source = Files::new(&photos);
        let mut connection = test.connect(&phone, source.clone()).await;
        offer(&connection, &photos[..2]).await;
        all_archived(&endings(&mut connection, 2).await);
        let mut held = source.hold_at(source.bytes_given() + MIB as u64);
        offer(&connection, &photos[2..]).await;
        held.reached().await;

        let server = test.server.take().unwrap();
        let stopping = tokio::spawn(server.stop());
        let (why, ended) = closed(&mut connection).await;
        assert!(matches!(why, Closed::Lost(_)), "{why:?}");
        assert_eq!(ended, [(Handle(3), Ending::NotEnded)]);
        within("the server to stop", stopping).await.unwrap();
        // `stop` joined the session's thread: its last note is in.
        assert!(
            matches!(test.notes.try_recv(), Ok(Note::Ended { .. })),
            "the session ended before stop returned"
        );
        held.release();

        // The pictures archived before keep both entries; the one cut has
        // none and is not stored.
        let anna = DeviceId::new("anna", "phone");
        assert!(archived(&test.layout, &anna, &photos[0]));
        assert!(archived(&test.layout, &anna, &photos[1]));
        assert_eq!(entries(&test.layout, &anna, &photos[2]), (false, false));
        assert!(!test.layout.content_path(&photos[2].hash()).exists());
    });
}

// ---- the decisions around the brief --------------------------------------

#[test]
fn the_identity_is_kept_in_its_directory() {
    let dir = fresh_dir("identity");
    let first = Identity::load_or_make(&dir).unwrap();
    let again = Identity::load_or_make(&dir).unwrap();
    assert_eq!(first.public(), again.public());
    assert!(dir.join("device.key").is_file());
}

#[test]
fn a_connection_above_the_cap_is_refused_as_busy_and_a_freed_place_is_given_again() {
    run(async {
        let settings = spiegelbild_server::Settings {
            most_connections: 1,
            ..Default::default()
        };
        let mut test = Test::new("busy");
        let phone = test.device("anna", "phone");
        let tablet = test.device("anna", "tablet");
        test.serve_with(settings);
        let photos = test.photos(&[(1, "a.jpg", bytes(700, 5_000))]);
        let first = test.connect(&phone, Files::new(&photos)).await;
        let second = within(
            "the second connect",
            connect(
                &tablet,
                test.server().key(),
                test.server().addr(),
                Files::new(&photos),
                Settings::default(),
            ),
        )
        .await;
        assert_eq!(second.err(), Some(Closed::Busy));
        close(first).await;
        test.session_ended().await;
        // The place is free again.
        let mut again = test.connect(&tablet, Files::new(&photos)).await;
        offer(&again, &photos).await;
        all_archived(&endings(&mut again, 1).await);
        close(again).await;
        test.stop().await;
    });
}

/// A judge that accepts every key under sync.
struct AnyKey;

impl Judge for AnyKey {
    fn judge(&self, _: &PublicKey) -> Verdicts {
        Verdicts {
            sync: Verdict::Accept,
            pairing: Verdict::Refuse,
        }
    }
}

/// A server of the test's own, which admits any device and gives the test
/// its connection and control stream.
struct Fake {
    end: ServerEnd,
    endpoint: quinn::Endpoint,
    key: PublicKey,
}

impl Fake {
    fn new() -> Fake {
        let keys = KeyPair::generate().unwrap();
        let end = ServerEnd::new(&keys, Arc::new(AnyKey), &Limits::default()).unwrap();
        let endpoint = end.bind(loopback()).unwrap();
        Fake {
            end,
            endpoint,
            key: keys.public(),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.endpoint.local_addr().unwrap()
    }

    async fn control(&self) -> (quinn::Connection, quinn::SendStream, quinn::RecvStream) {
        // The first attempt from an address is answered with a Retry; the
        // device comes again by itself.
        let admitted = loop {
            let incoming = self.endpoint.accept().await.expect("an attempt");
            match self.end.admit(incoming).await {
                Ok(admitted) => {
                    admitted.grant();
                    break admitted;
                }
                Err(spiegelbild_transport::NotAdmitted::Retried) => continue,
                Err(other) => panic!("not admitted: {other}"),
            }
        };
        let (send, recv) = admitted
            .connection
            .accept_bi()
            .await
            .expect("the control stream");
        (admitted.connection, send, recv)
    }
}

/// Both futures, run side by side.
async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    let (mut out_a, mut out_b) = (None, None);
    std::future::poll_fn(|cx| {
        if out_a.is_none()
            && let std::task::Poll::Ready(out) = a.as_mut().poll(cx)
        {
            out_a = Some(out);
        }
        if out_b.is_none()
            && let std::task::Poll::Ready(out) = b.as_mut().poll(cx)
        {
            out_b = Some(out);
        }
        if out_a.is_some() && out_b.is_some() {
            std::task::Poll::Ready((out_a.take().unwrap(), out_b.take().unwrap()))
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

fn app_code(error: &quinn::ConnectionError) -> Option<u32> {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            Some(u32::try_from(close.error_code.into_inner()).unwrap())
        }
        _ => None,
    }
}

#[test]
fn a_server_that_breaks_the_protocol_is_told_so_and_the_device_says_which() {
    run(async {
        let dir = fresh_dir("server-breaks");
        let phone = Identity::load_or_make(&dir).unwrap();
        let fake = Fake::new();
        let serving = async {
            let (connection, mut send, _recv) = fake.control().await;
            // A message of a type no version knows, with an empty body.
            send.write_all(&[0x7f, 0x00]).await.unwrap();
            connection.closed().await
        };
        let device = async {
            let mut connection = connect(
                &phone,
                fake.key,
                fake.addr(),
                Files::new(&[]),
                Settings::default(),
            )
            .await
            .expect("connected");
            closed(&mut connection).await.0
        };
        let (server_saw, device_saw) =
            within("both ends", async { both(serving, device).await }).await;
        assert_eq!(
            app_code(&server_saw),
            Some(close::PROTOCOL),
            "{server_saw:?}"
        );
        assert!(
            matches!(device_saw, Closed::ServerError(_)),
            "{device_saw:?}"
        );
    });
}

#[test]
fn a_device_the_server_finds_breaking_the_protocol_is_told_which() {
    run(async {
        let dir = fresh_dir("device-breaks");
        let phone = Identity::load_or_make(&dir).unwrap();
        let fake = Fake::new();
        let serving = async {
            let (connection, _send, _recv) = fake.control().await;
            connection.close(
                quinn::VarInt::from_u32(close::PROTOCOL),
                b"UnexpectedMessage",
            );
        };
        let device = async {
            let mut connection = connect(
                &phone,
                fake.key,
                fake.addr(),
                Files::new(&[]),
                Settings::default(),
            )
            .await
            .expect("connected");
            closed(&mut connection).await.0
        };
        let ((), device_saw) = within("both ends", async { both(serving, device).await }).await;
        assert_eq!(device_saw, Closed::DeviceError("UnexpectedMessage".into()));
    });
}

/// A raw connection to the test's server under sync, past the client
/// library.
async fn raw(test: &Test, device: &Identity, dir: &Path) -> spiegelbild_transport::Connected {
    let keys = KeyPair::load_or_make(&dir.join("device.key")).unwrap();
    assert_eq!(keys.public(), device.public());
    let end =
        spiegelbild_transport::DeviceEnd::new(&keys, test.server().key(), Protocol::Sync).unwrap();
    let endpoint = quinn::Endpoint::client(loopback()).unwrap();
    test.endpoints.lock().unwrap().push(endpoint.clone());
    within(
        "the raw connection",
        end.connect(&endpoint, test.server().addr()),
    )
    .await
    .expect("connected")
}

#[test]
fn the_server_ends_a_connection_whose_device_breaks_the_protocol_or_its_control_stream() {
    run(async {
        let mut test = Test::new("raw-device");
        let phone = test.device("anna", "phone");
        test.serve();
        let dir = test.dir.join("phones").join("anna").join("phone");

        // Bytes that are no Hello.
        let mut link = raw(&test, &phone, &dir).await;
        link.send.write_all(&[0x7f, 0x00]).await.unwrap();
        let saw = within("the close", link.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::PROTOCOL), "{saw:?}");
        test.session_ended().await;

        // The control stream ended by the device.
        let mut link = raw(&test, &phone, &dir).await;
        link.send.write_all(&[]).await.unwrap();
        link.send.finish().unwrap();
        let saw = within("the close", link.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::PROTOCOL), "{saw:?}");
        test.session_ended().await;
        test.stop().await;
    });
}

// ---- after review: the gate ---------------------------------------------

#[test]
fn a_revocation_beside_a_stray_file_in_the_registry_still_ends_the_connection() {
    run(async {
        let mut test = Test::new("revoked-beside-stray");
        let phone = test.device("anna", "phone");
        let stray = test.layout.registry().join("devices/anna/stray");
        fs::write(&stray, "not a device\n").unwrap();
        test.serve();
        match within("the note", test.notes.recv()).await {
            Some(Note::RegistryUnreadable(_)) => {}
            other => panic!("the stray file is reported first: {other:?}"),
        }
        let photos = test.photos(&[(1, "a.jpg", bytes(800, 5_000))]);
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        offer(&connection, &photos).await;
        all_archived(&endings(&mut connection, 1).await);
        spiegelbild_server::revoke(&test.layout, "anna", "phone").unwrap();
        let revoked = Instant::now();
        let (why, _) = closed(&mut connection).await;
        assert_eq!(why, Closed::Refused);
        assert!(
            revoked.elapsed() < Duration::from_secs(3),
            "took {:?}",
            revoked.elapsed()
        );
        test.session_ended().await;
        test.stop().await;
    });
}

#[test]
fn a_snapshot_no_longer_read_ends_connections_as_a_fault_and_still_refuses_strangers() {
    run(async {
        let mut test = Test::new("stale-snapshot");
        let phone = test.device("anna", "phone");
        let tablet = test.device("anna", "tablet");
        let stranger = test.unpaired("eve", "phone");
        // The registry is read for a second, then no more, as by a refresh
        // thread that died.
        let reading = Duration::from_secs(1);
        let started = Instant::now();
        test.serve_with(spiegelbild_server::Settings {
            read_registry_for: Some(reading),
            ..Default::default()
        });
        let photos = test.photos(&[(1, "a.jpg", bytes(810, 5_000))]);
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        let (why, _) = closed(&mut connection).await;
        let took = started.elapsed().saturating_sub(reading);
        // A fault of the server: nothing says the phone is not paired.
        assert!(matches!(why, Closed::ServerFault(_)), "{why:?}");
        // The bound is 5 seconds from the last read, looked at every second.
        assert!(took >= Duration::from_secs(4), "too early: {took:?}");
        assert!(took < Duration::from_secs(10), "too late: {took:?}");
        // Told once to the sink, beside the session's end.
        let mut notes = Vec::new();
        for _ in 0..2 {
            notes.push(within("a note", test.notes.recv()).await.expect("a note"));
        }
        assert_eq!(
            notes
                .iter()
                .filter(|note| matches!(note, Note::RegistryStale))
                .count(),
            1,
            "{notes:?}"
        );
        assert!(
            notes.iter().any(|note| matches!(note, Note::Ended { .. })),
            "{notes:?}"
        );
        // A paired device is told the server failed; a stranger is refused.
        for (device, paired) in [(&tablet, true), (&stranger, false)] {
            let answer = within(
                "the answer",
                connect(
                    device,
                    test.server().key(),
                    test.server().addr(),
                    Files::new(&photos),
                    Settings::default(),
                ),
            )
            .await;
            let why = answer.err();
            if paired {
                assert!(matches!(why, Some(Closed::ServerFault(_))), "{why:?}");
            } else {
                assert_eq!(why, Some(Closed::Refused));
            }
        }
        assert!(
            test.notes.try_recv().is_err(),
            "the stale registry told once"
        );
        test.stop().await;
    });
}

#[test]
fn a_new_connection_of_a_device_closes_its_older_one() {
    run(async {
        let mut test = Test::new("one-connection");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[(1, "a.jpg", bytes(820, 5_000))]);
        let mut older = test.connect(&phone, Files::new(&photos)).await;
        let mut newer = test.connect(&phone, Files::new(&photos)).await;
        let (why, _) = closed(&mut older).await;
        assert!(matches!(why, Closed::Lost(_)), "{why:?}");
        offer(&newer, &photos).await;
        all_archived(&endings(&mut newer, 1).await);
        close(newer).await;
        test.stop().await;
    });
}

#[test]
fn a_connection_that_says_nothing_is_ended_after_the_deadline() {
    run(async {
        let mut test = Test::new("silent");
        let phone = test.device("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            first_bytes_within: Duration::from_millis(300),
            ..Default::default()
        });
        let dir = test.dir.join("phones").join("anna").join("phone");
        let link = raw(&test, &phone, &dir).await;
        let saw = within("the close", link.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::PROTOCOL), "{saw:?}");
        test.session_ended().await;
        test.stop().await;
    });
}

// ---- after review: the server's driver -----------------------------------

/// Makes a directory unwritable until dropped.
struct Unwritable(PathBuf);

impl Unwritable {
    fn new(dir: PathBuf) -> Unwritable {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        Unwritable(dir)
    }
}

impl Drop for Unwritable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn an_error_of_the_disk_reaches_the_sink_and_the_picture_is_offered_again_later() {
    run(async {
        let mut test = Test::new("disk-error");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[(1, "a.jpg", bytes(900, 5_000))]);
        let partial = Unwritable::new(test.root.join(".spiegelbild/partial"));
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        offer(&connection, &photos).await;
        assert_eq!(
            endings(&mut connection, 1).await,
            [(Handle(1), Ending::OfferAgainLater)]
        );
        match within("the fault", test.notes.recv()).await {
            Some(Note::Fault { device, .. }) => assert_eq!(device, DeviceId::new("anna", "phone")),
            other => panic!("a fault for the log: {other:?}"),
        }
        drop(partial);
        close(connection).await;
        test.session_ended().await;
        test.stop().await;
    });
}

#[test]
fn a_session_that_panics_ends_its_connection_and_the_server_goes_on() {
    run(async {
        let mut test = Test::new("session-panics");
        let phone = test.device("anna", "phone");
        // A sink that panics on a fault: it is called on the session's
        // thread.
        let (to_notes, notes) = mpsc::unbounded_channel();
        let sink = Arc::new(move |note: Note| {
            if let Note::Fault { .. } = note {
                panic!("a sink that panics");
            }
            let _ = to_notes.send(note);
        });
        test.notes = notes;
        test.server = Some(
            serve(&test.root, loopback(), Default::default(), sink).expect("the server starts"),
        );
        let photos = test.photos(&[(1, "a.jpg", bytes(910, 5_000))]);
        let partial = Unwritable::new(test.root.join(".spiegelbild/partial"));
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        offer(&connection, &photos).await;
        let (why, _) = closed(&mut connection).await;
        assert!(matches!(&why, Closed::ServerFault(_)), "{why:?}");
        test.session_ended().await;
        drop(partial);
        let mut again = test.connect(&phone, Files::new(&photos)).await;
        offer(&again, &photos).await;
        all_archived(&endings(&mut again, 1).await);
        close(again).await;
        test.stop().await;
    });
}

#[test]
fn stop_waits_for_the_sessions_until_its_deadline_and_reports_the_ones_left() {
    run(async {
        let mut test = Test::new("stop-deadline");
        let phone = test.device("anna", "phone");
        // A sink that holds the session's thread at its last note.
        let (to_notes, notes) = mpsc::unbounded_channel();
        let (release, held) = std_mpsc::channel::<()>();
        let held = Mutex::new(held);
        let sink = Arc::new(move |note: Note| {
            let ended = matches!(note, Note::Ended { .. });
            let _ = to_notes.send(note);
            if ended {
                let _ = held.lock().unwrap().recv_timeout(WAIT);
            }
        });
        test.notes = notes;
        let settings = spiegelbild_server::Settings {
            stop_within: Duration::from_millis(300),
            ..Default::default()
        };
        test.server = Some(serve(&test.root, loopback(), settings, sink).expect("the server"));
        let photos = test.photos(&[]);
        let mut connection = test.connect(&phone, Files::new(&photos)).await;
        let started = Instant::now();
        test.stop().await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(3), "took {took:?}");
        let (why, _) = closed(&mut connection).await;
        assert!(matches!(why, Closed::Lost(_)), "{why:?}");
        let mut still = None;
        while let Ok(note) = test.notes.try_recv() {
            if let Note::StillRunning { sessions } = note {
                still = Some(sessions);
            }
        }
        assert_eq!(still, Some(1), "the session left running is reported");
        drop(release);
    });
}

// ---- after review: the client --------------------------------------------

impl Fake {
    /// Reads the device's control stream until `n` messages came.
    async fn messages(
        recv: &mut quinn::RecvStream,
        decoder: &mut Decoder,
        n: usize,
    ) -> Vec<Message> {
        let mut got = Vec::new();
        while got.len() < n {
            let chunk = within("the device's words", recv.read_chunk(64 * 1024, true))
                .await
                .expect("read")
                .expect("not ended");
            let mut input = &chunk.bytes[..];
            while let Some(message) = decoder.next_message(&mut input).expect("a message") {
                got.push(message);
            }
        }
        got
    }
}

fn encoded(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    message.encode(&mut out).unwrap();
    out
}

async fn connect_to_fake(
    fake: &Fake,
    phone: &Identity,
    source: Arc<Files>,
    settings: Settings,
) -> Connection {
    within(
        "the connect",
        connect(phone, fake.key, fake.addr(), source, settings),
    )
    .await
    .expect("connected")
}

#[test]
fn every_picture_handed_in_ends_once_however_the_connection_closes() {
    run(async {
        let dir = fresh_dir("every-picture-ends");
        let phone = Identity::load_or_make(&dir.join("key")).unwrap();
        let fake = Fake::new();
        let test = Test::new("every-picture-ends-media");
        let photos = test.photos(&[
            (1, "a.jpg", bytes(1000, 100)),
            (2, "b.jpg", bytes(1001, 100)),
        ]);
        let settings = Settings {
            waiting: 1,
            ..Settings::default()
        };
        // A server that never welcomes: nothing is offered, the machine
        // stays full.
        let serving = async {
            let (connection, _send, _recv) = fake.control().await;
            connection
        };
        let device = async {
            let mut connection =
                connect_to_fake(&fake, &phone, Files::new(&photos), settings).await;
            offer(&connection, &photos).await;
            connection.close();
            let (why, ended) = closed(&mut connection).await;
            let again = connection.offer(photos[0].picture.clone()).await;
            (why, ended, again)
        };
        let (_server, (why, mut ended, again)) = within("both", both(serving, device)).await;
        assert_eq!(why, Closed::Done);
        ended.sort();
        assert_eq!(
            ended,
            [(Handle(1), Ending::NotEnded), (Handle(2), Ending::NotEnded)]
        );
        assert_eq!(again.err().map(|p| p.handle), Some(Handle(1)), "given back");
    });
}

#[test]
fn streams_the_server_stops_are_reset_and_give_their_credit_back() {
    run(async {
        let mut test = Test::new("stopped-streams");
        let phone = test.device("anna", "phone");
        // One upload at a time: twice that, 2 streams, is all the credit.
        test.serve_with(spiegelbild_server::Settings {
            limits: Limits {
                uploads: 1,
                ..Limits::default()
            },
            ..Default::default()
        });
        // Pairs of one new content under two names, larger than a stream
        // window: the second of a pair is stopped once the first stored it.
        let mut specs = Vec::new();
        for pair in 0..5u64 {
            let content = bytes(1100 + pair, 2 * MIB);
            specs.push((2 * pair, format!("{pair}-a.mp4"), content.clone()));
            specs.push((2 * pair + 1, format!("{pair}-b.mp4"), content));
        }
        let specs: Vec<(u64, &str, Vec<u8>)> = specs
            .iter()
            .map(|(h, n, c)| (*h, n.as_str(), c.clone()))
            .collect();
        let photos = test.photos(&specs);
        let source = Files::new(&photos);
        let mut connection = test.connect(&phone, source.clone()).await;
        offer(&connection, &photos).await;
        let ended: BTreeMap<_, _> = endings(&mut connection, photos.len())
            .await
            .into_iter()
            .collect();
        for pair in 0..5u64 {
            assert_eq!(ended[&Handle(2 * pair)], Ending::Archived, "pair {pair}");
            let second = ended[&Handle(2 * pair + 1)];
            assert!(
                matches!(second, Ending::Archived | Ending::OfferAgainLater),
                "pair {pair}: {second:?}"
            );
            // Stopped, it is not sent whole a second time.
            let read: usize = source.asked(Handle(2 * pair + 1)).iter().map(|a| a.1).sum();
            assert!(read < 2 * MIB, "pair {pair}: the second sent {read} bytes");
        }
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn a_source_that_panics_ends_its_picture_as_offer_again_later() {
    run(async {
        let mut test = Test::new("source-panics");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[
            (1, "a.jpg", bytes(1200, 5_000)),
            (2, "b.jpg", bytes(1201, 5_000)),
        ]);
        let mut files = Arc::try_unwrap(Files::new(&photos)).ok().unwrap();
        files.panicking = vec![Handle(1)];
        let mut connection = test.connect(&phone, Arc::new(files)).await;
        offer(&connection, &photos).await;
        let ended: BTreeMap<_, _> = endings(&mut connection, 2).await.into_iter().collect();
        assert_eq!(ended[&Handle(1)], Ending::OfferAgainLater);
        assert_eq!(ended[&Handle(2)], Ending::Archived);
        close(connection).await;
        test.stop().await;
    });
}

#[test]
fn settings_that_cannot_work_are_refused_before_connecting() {
    run(async {
        let dir = fresh_dir("unworkable");
        let phone = Identity::load_or_make(&dir).unwrap();
        let fake = Fake::new();
        for settings in [
            Settings {
                waiting: 0,
                ..Settings::default()
            },
            Settings {
                read: 0,
                ..Settings::default()
            },
            Settings {
                limits: Limits {
                    uploads: 0,
                    ..Limits::default()
                },
                ..Settings::default()
            },
        ] {
            let refused = connect(&phone, fake.key, fake.addr(), Files::new(&[]), settings).await;
            assert!(
                matches!(refused.as_ref().err(), Some(Closed::Unworkable(_))),
                "{settings:?}: {:?}",
                refused.err()
            );
        }
    });
}

#[test]
fn a_server_that_does_not_answer_cannot_be_reached_after_the_deadline() {
    run(async {
        let dir = fresh_dir("unreachable");
        let phone = Identity::load_or_make(&dir).unwrap();
        // Bound, and never answered.
        let silent = std::net::UdpSocket::bind(loopback()).unwrap();
        let settings = Settings {
            connect_within: Duration::from_millis(300),
            ..Settings::default()
        };
        let server = KeyPair::generate().unwrap().public();
        let started = Instant::now();
        let failed = within(
            "the connect",
            connect(
                &phone,
                server,
                silent.local_addr().unwrap(),
                Files::new(&[]),
                settings,
            ),
        )
        .await;
        assert!(
            matches!(failed.as_ref().err(), Some(Closed::Unreachable(_))),
            "{:?}",
            failed.err()
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    });
}

#[test]
fn the_halves_of_a_connection_go_to_tasks_of_their_own() {
    fn sendable<T: Send + 'static>() {}
    sendable::<Offering>();
    sendable::<Events>();
    run(async {
        let mut test = Test::new("halves");
        let phone = test.device("anna", "phone");
        test.serve();
        let photos = test.photos(&[(1, "a.jpg", bytes(1300, 5_000))]);
        let (offering, mut events) = test.connect(&phone, Files::new(&photos)).await.split();
        let picture = photos[0].picture.clone();
        let offered = tokio::spawn(async move {
            offering.offer(picture).await.expect("taken");
            offering
        });
        match within("the ending", events.next()).await {
            Some(Event::Ended(handle, ending)) => {
                assert_eq!((handle, ending), (Handle(1), Ending::Archived))
            }
            other => panic!("{other:?}"),
        }
        let offering = offered.await.unwrap();
        offering.close();
        let mut last = None;
        while let Some(event) = within("the end", events.next()).await {
            last = Some(event);
        }
        assert_eq!(last, Some(Event::Closed(Closed::Done)));
        test.stop().await;
    });
}

#[test]
fn a_server_that_ends_or_resets_its_control_stream_is_lost() {
    run(async {
        let dir = fresh_dir("control-gone");
        let phone = Identity::load_or_make(&dir).unwrap();
        let fake = Fake::new();
        for reset in [false, true] {
            let serving = async {
                let (connection, mut send, _recv) = fake.control().await;
                if reset {
                    send.reset(quinn::VarInt::from_u32(0)).unwrap();
                } else {
                    send.finish().unwrap();
                }
                connection.closed().await
            };
            let device = async {
                let mut connection =
                    connect_to_fake(&fake, &phone, Files::new(&[]), Settings::default()).await;
                closed(&mut connection).await.0
            };
            let (_, why) = within("both", both(serving, device)).await;
            assert!(matches!(why, Closed::Lost(_)), "reset {reset}: {why:?}");
        }
    });
}

#[test]
fn a_reset_the_machine_orders_reaches_the_server() {
    run(async {
        let dir = fresh_dir("reset-ordered");
        let phone = Identity::load_or_make(&dir.join("key")).unwrap();
        let fake = Fake::new();
        let test = Test::new("reset-ordered-media");
        let photos = test.photos(&[(1, "video.mp4", bytes(1400, 2 * MIB))]);
        let source = Files::new(&photos);
        let mut held = source.hold_at(64 * 1024);
        let serving = async {
            let (connection, mut send, mut recv) = fake.control().await;
            let limits = Limits::default();
            let mut decoder = Decoder::new(limits);
            Fake::messages(&mut recv, &mut decoder, 1).await;
            let welcome = Message::Welcome(Welcome {
                version: VERSION,
                limits,
            });
            send.write_all(&encoded(&welcome)).await.unwrap();
            Fake::messages(&mut recv, &mut decoder, 1).await;
            let want = Message::Want(Want {
                first: 0,
                answers: vec![Answer::Send { from: 0 }],
            });
            send.write_all(&encoded(&want)).await.unwrap();
            let mut upload = within("the upload", connection.accept_uni())
                .await
                .expect("an upload stream");
            loop {
                match within("the upload's bytes", upload.read_chunk(64 * 1024, true)).await {
                    Ok(Some(_)) => continue,
                    other => return (connection, other.map(|c| c.is_some())),
                }
            }
        };
        let device = async {
            let connection =
                connect_to_fake(&fake, &phone, source.clone(), Settings::default()).await;
            offer(&connection, &photos).await;
            held.reached().await;
            // The held read fails: the machine gives the picture up and
            // orders the stream reset.
            held.release();
            connection
        };
        let ((_server, read), _connection) = within("both", both(serving, device)).await;
        assert!(
            matches!(read, Err(quinn::ReadError::Reset(_))),
            "the server sees the reset: {read:?}"
        );
    });
}

// ---- after the second review ---------------------------------------------

/// The Hello said and the Welcome heard, on a raw connection.
async fn greet(link: &mut spiegelbild_transport::Connected, decoder: &mut Decoder) {
    link.send
        .write_all(&encoded(&Message::Hello(Hello { version: VERSION })))
        .await
        .unwrap();
    let heard = Fake::messages(&mut link.recv, decoder, 1).await;
    assert!(matches!(heard[..], [Message::Welcome(_)]), "{heard:?}");
}

#[test]
fn a_device_that_reconnects_at_the_cap_takes_its_own_place_over() {
    run(async {
        let mut test = Test::new("reconnect-at-cap");
        let phone = test.device("anna", "phone");
        let tablet = test.device("anna", "tablet");
        test.serve_with(spiegelbild_server::Settings {
            most_connections: 1,
            ..Default::default()
        });
        let dir = test.dir.join("phones").join("anna").join("phone");
        let mut first = raw(&test, &phone, &dir).await;
        greet(&mut first, &mut Decoder::new(Limits::default())).await;
        // The phone changes networks: its second connection gets through.
        let photos = test.photos(&[(1, "a.jpg", bytes(1500, 5_000))]);
        let mut second = test.connect(&phone, Files::new(&photos)).await;
        let saw = within("the first's close", first.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::DONE), "{saw:?}");
        offer(&second, &photos).await;
        all_archived(&endings(&mut second, 1).await);
        test.session_ended().await;
        // Another device is still refused at the cap.
        let busy = within(
            "the answer",
            connect(
                &tablet,
                test.server().key(),
                test.server().addr(),
                Files::new(&[]),
                Settings::default(),
            ),
        )
        .await;
        assert_eq!(busy.err(), Some(Closed::Busy));
        close(second).await;
        test.session_ended().await;
        test.stop().await;
    });
}

fn dummy(handle: u64) -> Picture {
    Picture {
        handle: Handle(handle),
        hash: Hash([handle as u8; 32]),
        size: 10,
        reported: 0,
        album: "Camera".into(),
        name: format!("{handle}.jpg"),
    }
}

// Its red cannot be shown: the interleaving it guards against (an offer
// holds a slot of the queue and has not yet put its picture in when the
// driver sees the connection close) needs the offer's task to be woken and
// not yet polled at that moment. With the driver's `recv` turned back into
// `try_recv`, it stayed green on this current-thread runtime, and on a
// two-worker multi-thread runtime in 2 runs of 1000 rounds each. It stays
// as a guard of the ending of every offer taken.
#[test]
fn every_offer_taken_ends_once_when_the_server_closes_while_offers_wait() {
    run(async {
        let dir = fresh_dir("offers-wait");
        let phone = Identity::load_or_make(&dir).unwrap();
        let fake = Fake::new();
        for round in 0..30 {
            let serving = async {
                let (connection, mut send, mut recv) = fake.control().await;
                let limits = Limits::default();
                let mut decoder = Decoder::new(limits);
                Fake::messages(&mut recv, &mut decoder, 1).await;
                let welcome = Message::Welcome(Welcome {
                    version: VERSION,
                    limits,
                });
                send.write_all(&encoded(&welcome)).await.unwrap();
                let offered = match &Fake::messages(&mut recv, &mut decoder, 1).await[..] {
                    [Message::Offer(offer)] => offer.pictures.len(),
                    other => panic!("{other:?}"),
                };
                let want = Message::Want(Want {
                    first: 0,
                    answers: vec![Answer::Busy; offered],
                });
                send.write_all(&encoded(&want)).await.unwrap();
                // Closed right after the first want.
                connection.close(quinn::VarInt::from_u32(close::DONE), b"done");
                connection
            };
            let device = async {
                let settings = Settings {
                    waiting: 1,
                    ..Settings::default()
                };
                let connection = connect_to_fake(&fake, &phone, Files::new(&[]), settings).await;
                let (offering, mut events) = connection.split();
                let offers = tokio::spawn(async move {
                    let mut taken = Vec::new();
                    for handle in 0.. {
                        match offering.offer(dummy(handle)).await {
                            Ok(()) => taken.push(Handle(handle)),
                            Err(_) => break,
                        }
                    }
                    taken
                });
                let mut ended = Vec::new();
                loop {
                    match within("an event", events.next()).await {
                        Some(Event::Ended(handle, _)) => ended.push(handle),
                        Some(Event::Closed(_)) => break,
                        None => panic!("no Closed"),
                    }
                }
                let taken = within("the offers", offers).await.unwrap();
                (taken, ended)
            };
            let (_, (taken, mut ended)) = within("both", both(serving, device)).await;
            ended.sort();
            assert_eq!(taken, ended, "round {round}: every offer taken ends once");
        }
    });
}

#[test]
fn a_stream_for_a_picture_already_received_is_stopped() {
    run(async {
        let mut test = Test::new("stopped-raw");
        let phone = test.device("anna", "phone");
        test.serve();
        let dir = test.dir.join("phones").join("anna").join("phone");
        let mut link = raw(&test, &phone, &dir).await;
        let mut decoder = Decoder::new(Limits::default());
        greet(&mut link, &mut decoder).await;
        let content = bytes(1600, 100_000);
        let offer = Message::Offer(Offer {
            first: 0,
            pictures: vec![Offered {
                hash: Hash(*hash_of(&content).as_bytes()),
                size: content.len() as u64,
                reported: 0,
                album: "Camera".into(),
                name: "a.jpg".into(),
            }],
        });
        link.send.write_all(&encoded(&offer)).await.unwrap();
        let heard = Fake::messages(&mut link.recv, &mut decoder, 1).await;
        assert!(
            matches!(&heard[..], [Message::Want(want)] if want.answers == [Answer::Send { from: 0 }]),
            "{heard:?}"
        );
        let header = |out: &mut Vec<u8>| {
            UploadHeader {
                picture: 0,
                from: 0,
            }
            .encode(out)
            .unwrap()
        };
        let mut upload = link.connection.open_uni().await.unwrap();
        let mut bytes_out = Vec::new();
        header(&mut bytes_out);
        bytes_out.extend_from_slice(&content);
        upload.write_all(&bytes_out).await.unwrap();
        upload.finish().unwrap();
        let heard = Fake::messages(&mut link.recv, &mut decoder, 1).await;
        assert!(matches!(&heard[..], [Message::Receipt(_)]), "{heard:?}");
        // A device that never resets sends the same picture again.
        let mut again = link.connection.open_uni().await.unwrap();
        let mut bytes_out = Vec::new();
        header(&mut bytes_out);
        again.write_all(&bytes_out).await.unwrap();
        let written =
            tokio::time::timeout(Duration::from_secs(5), again.write_all(&vec![0; 2 * MIB])).await;
        assert!(
            matches!(written, Ok(Err(quinn::WriteError::Stopped(_)))),
            "the server stops the stream: {written:?}"
        );
        link.connection
            .close(quinn::VarInt::from_u32(close::DONE), b"");
        loop {
            let note = within("a note", test.notes.recv()).await;
            if matches!(note, Some(Note::Ended { .. })) {
                break;
            }
        }
        test.stop().await;
    });
}
