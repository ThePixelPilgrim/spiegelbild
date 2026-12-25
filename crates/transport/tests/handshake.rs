//! The keys, and the handshake of both ends over the loopback.

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use spiegelbild_transport::{
    Admitted, ConnectFailed, DeviceEnd, Judge, KeyError, KeyPair, NotAdmitted, Protocol, PublicKey,
    ServerEnd, Verdict, Verdicts, fill_random,
};
use spiegelbild_wire::Limits;

/// A fresh, empty directory below the target's directory for tests.
fn fresh_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("transport-handshake")
        .join(name);
    match fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("cannot clear {}: {e}", dir.display()),
    }
    fs::create_dir_all(&dir).expect("the test directory");
    dir
}

fn mode_of(path: &std::path::Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Standard base64 with padding, for looking for key bytes in a text.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---- keys ----------------------------------------------------------------

#[test]
fn a_key_pair_goes_through_its_file_and_back() {
    let dir = fresh_dir("round-trip");
    let path = dir.join("keys").join("server.key");
    let made = KeyPair::generate().expect("a key pair");
    made.write_new(&path).expect("the key is written");
    let loaded = KeyPair::load(&path).expect("the key is loaded");
    assert_eq!(loaded.public(), made.public());
    assert_ne!(made.public().as_bytes(), &[0u8; 32], "a real key");
}

#[test]
fn the_key_file_is_0600_in_a_directory_made_0700() {
    let dir = fresh_dir("modes");
    let keys = dir.join("a").join("keys");
    let path = keys.join("server.key");
    KeyPair::generate()
        .expect("a key pair")
        .write_new(&path)
        .expect("the key is written");
    assert_eq!(mode_of(&path), 0o600, "the key file");
    assert_eq!(mode_of(&keys), 0o700, "the key's directory");
    assert_eq!(mode_of(&dir.join("a")), 0o700, "a directory made above it");
    let names: Vec<_> = fs::read_dir(&keys)
        .expect("the directory")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(names, ["server.key"], "nothing else is left beside the key");
}

#[test]
fn the_mode_of_an_existing_directory_is_kept() {
    let dir = fresh_dir("existing-dir");
    let keys = dir.join("keys");
    fs::create_dir(&keys).expect("the directory");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o711)).expect("its mode");
    KeyPair::generate()
        .expect("a key pair")
        .write_new(&keys.join("server.key"))
        .expect("the key is written");
    assert_eq!(mode_of(&keys), 0o711);
}

#[test]
fn a_key_that_is_there_is_not_overwritten() {
    let dir = fresh_dir("no-overwrite");
    let path = dir.join("server.key");
    let first = KeyPair::generate().expect("a key pair");
    first.write_new(&path).expect("the first key is written");
    let second = KeyPair::generate().expect("a key pair");
    let error = second
        .write_new(&path)
        .expect_err("a second key is refused");
    assert!(
        matches!(error, KeyError::Exists { .. }),
        "the refusal says the key is there: {error:?}"
    );
    assert_eq!(
        KeyPair::load(&path).expect("loaded").public(),
        first.public()
    );
}

#[test]
fn a_key_file_others_can_read_is_refused_with_the_repair() {
    let dir = fresh_dir("readable");
    let path = dir.join("server.key");
    KeyPair::generate()
        .expect("a key pair")
        .write_new(&path)
        .expect("the key is written");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("widened");
    let error = KeyPair::load(&path).expect_err("a readable key is refused");
    assert!(
        matches!(error, KeyError::OthersCanRead { .. }),
        "the refusal names the cause: {error:?}"
    );
    let sentence = error.to_string();
    let repair = format!("chmod 600 {}", path.display());
    assert!(
        sentence.contains(&repair),
        "the sentence says how to repair it ({repair}): {sentence}"
    );
}

#[test]
fn a_cut_short_key_file_is_refused() {
    let dir = fresh_dir("cut-short");
    let path = dir.join("server.key");
    KeyPair::generate()
        .expect("a key pair")
        .write_new(&path)
        .expect("the key is written");
    let whole = fs::read(&path).expect("the key's bytes");
    for len in [0, 1, whole.len() / 2, whole.len() - 1] {
        fs::write(&path, &whole[..len]).expect("cut short");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        let error = KeyPair::load(&path).expect_err("a cut-short key is refused");
        assert!(
            matches!(error, KeyError::NotAKey { .. }),
            "{len} bytes: {error:?}"
        );
        assert!(
            error.to_string().contains(&path.display().to_string()),
            "the sentence names the file: {error}"
        );
        let parts = format!("{}.*.part", path.display());
        assert!(
            error.to_string().contains(&parts),
            "the sentence names the parts beside it ({parts}): {error}"
        );
    }
}

#[test]
fn two_that_make_a_key_at_once_end_with_the_same_key() {
    let dir = fresh_dir("race");
    for round in 0..100 {
        let path = dir.join(round.to_string()).join("server.key");
        let start = Arc::new(std::sync::Barrier::new(2));
        let makers: Vec<_> = (0..2)
            .map(|_| {
                let (path, start) = (path.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    KeyPair::load_or_make(&path).expect("a key").public()
                })
            })
            .collect();
        let held: Vec<PublicKey> = makers
            .into_iter()
            .map(|maker| maker.join().expect("the maker ran"))
            .collect();
        let on_disk = KeyPair::load(&path).expect("the key on the disk").public();
        assert_eq!(held, [on_disk, on_disk], "round {round}");
    }
}

#[test]
fn a_part_of_a_writer_that_may_still_run_is_not_touched() {
    let dir = fresh_dir("leftover");
    let path = dir.join("server.key");
    // A part of another form, and one of this process, which is running.
    let parts = [
        dir.join("server.key.part"),
        dir.join(format!("server.key.{}.999999.part", std::process::id())),
    ];
    for part in &parts {
        fs::write(part, b"half a key of another writer").expect("a part");
    }
    let made = KeyPair::load_or_make(&path).expect("a key is made");
    assert_eq!(
        KeyPair::load(&path).expect("loaded").public(),
        made.public()
    );
    for part in &parts {
        assert_eq!(
            fs::read(part).expect("the part is still there"),
            b"half a key of another writer"
        );
    }
    let again = KeyPair::load_or_make(&path).expect("the key is loaded");
    assert_eq!(again.public(), made.public());
}

/// A process id no process has: above the kernel's highest (2^22).
const GONE: u32 = u32::MAX;

#[test]
fn a_part_of_a_writer_that_is_gone_is_removed() {
    let dir = fresh_dir("gone");
    let path = dir.join("server.key");
    let part = dir.join(format!("server.key.{GONE}.0.part"));
    let other_key = dir.join(format!("other.key.{GONE}.0.part"));
    fs::write(&part, b"half a key").expect("a part");
    fs::write(&other_key, b"half of another key").expect("a part");
    let made = KeyPair::load_or_make(&path).expect("a key is made");
    assert!(
        !part.exists(),
        "the part of a writer that is gone is removed"
    );
    assert!(other_key.exists(), "a part of another key's name is not");

    // Also when the key is there and only loaded.
    fs::write(&part, b"a second name of the key").expect("a part");
    let loaded = KeyPair::load_or_make(&path).expect("the key is loaded");
    assert_eq!(loaded.public(), made.public());
    assert!(!part.exists(), "removed on loading too");
}

#[test]
fn two_made_keys_differ() {
    let a = KeyPair::generate().expect("a key pair");
    let b = KeyPair::generate().expect("a key pair");
    assert_ne!(a.public(), b.public());
}

#[test]
fn the_debug_and_display_of_a_key_pair_hide_the_private_key() {
    let dir = fresh_dir("debug");
    let path = dir.join("server.key");
    let keys = KeyPair::generate().expect("a key pair");
    keys.write_new(&path).expect("the key is written");
    // The file holds the private key as PKCS#8; its 32-byte seed sits after
    // a 16-byte head.
    let pkcs8 = fs::read(&path).expect("the key's bytes");
    let seed = &pkcs8[16..48];
    for shown in [format!("{keys:?}"), format!("{keys:#?}"), format!("{keys}")] {
        for secret in [&pkcs8[..], seed] {
            for form in [hex(secret), hex(secret).to_uppercase(), base64(secret)] {
                assert!(!shown.contains(&form), "{shown:?} shows {form}");
            }
            for offset in 1..3 {
                let inner = base64(&secret[offset..]);
                assert!(!shown.contains(&inner[..inner.len() - 4]), "{shown:?}");
            }
            let decimal = format!("{}, {}, {}, {}", seed[0], seed[1], seed[2], seed[3]);
            assert!(!shown.contains(&decimal), "{shown:?} shows the bytes");
        }
        assert!(
            shown.contains(&keys.public().to_string()),
            "the public key is shown: {shown:?}"
        );
    }
}

#[test]
fn a_public_key_has_a_hex_form() {
    let key = PublicKey::from_bytes(*b"0123456789abcdef0123456789ABCDEF");
    let text = key.to_string();
    assert_eq!(text, hex(key.as_bytes()));
    assert_eq!(format!("{key:?}"), format!("PublicKey({text})"));
    assert_eq!(PublicKey::from_hex(&text), Some(key));
    assert_eq!(PublicKey::from_hex(&text.to_uppercase()), Some(key));
    assert_eq!(PublicKey::from_hex(&text[1..]), None, "too short");
    assert_eq!(PublicKey::from_hex(&format!("{text}00")), None, "too long");
    assert_eq!(
        PublicKey::from_hex(&format!("x{}", &text[1..])),
        None,
        "no hex"
    );
    assert_eq!(
        PublicKey::from_hex(&format!("+{}", &text[1..])),
        None,
        "a sign"
    );
}

#[test]
fn random_bytes_come_from_the_system() {
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    fill_random(&mut a).expect("random bytes");
    fill_random(&mut b).expect("random bytes");
    assert_ne!(a, [0u8; 16]);
    assert_ne!(a, b);
}

// ---- the handshake over the loopback -------------------------------------

const LOOPBACKS: [&str; 2] = ["127.0.0.1:0", "[::1]:0"];

/// How long a test waits for anything before it fails.
const WAIT: Duration = Duration::from_secs(10);

/// Runs `test` once on each loopback address, each time on a runtime of its
/// own.
fn on_each_loopback<F: Future<Output = ()>>(test: impl Fn(SocketAddr) -> F) {
    for at in LOOPBACKS {
        let at: SocketAddr = at.parse().expect("an address");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test(at));
    }
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(WAIT, future).await {
        Ok(output) => output,
        Err(_) => panic!("waited {WAIT:?} for {what}"),
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// The judge of the tests: the paired keys for a sync session, any key
/// while pairing is open.
struct Devices {
    paired: Vec<PublicKey>,
    pairing_open: AtomicBool,
    /// How often the transport asked.
    calls: AtomicUsize,
}

impl Devices {
    fn new(paired: Vec<PublicKey>, pairing_open: bool) -> Arc<Devices> {
        Arc::new(Devices {
            paired,
            pairing_open: AtomicBool::new(pairing_open),
            calls: AtomicUsize::new(0),
        })
    }
}

impl Judge for Devices {
    fn judge(&self, key: &PublicKey) -> Verdicts {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let verdict = |accept| {
            if accept {
                Verdict::Accept
            } else {
                Verdict::Refuse
            }
        };
        Verdicts {
            sync: verdict(self.paired.contains(key)),
            pairing: verdict(self.pairing_open.load(Ordering::SeqCst)),
        }
    }
}

struct Server {
    end: ServerEnd,
    endpoint: quinn::Endpoint,
    key: PublicKey,
}

impl Server {
    fn new(at: SocketAddr, judge: Arc<dyn Judge>, limits: &Limits) -> Server {
        Server::bounded(at, judge, limits, |end| end)
    }

    fn bounded(
        at: SocketAddr,
        judge: Arc<dyn Judge>,
        limits: &Limits,
        bound: impl FnOnce(ServerEnd) -> ServerEnd,
    ) -> Server {
        let keys = KeyPair::generate().expect("the server's key");
        let end = bound(ServerEnd::new(&keys, judge, limits).expect("the server's end"));
        let endpoint = end.bind(at).expect("the server's endpoint");
        Server {
            end,
            endpoint,
            key: keys.public(),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.endpoint.local_addr().expect("the server's address")
    }

    /// The admission of the next connection, run beside the test, and its
    /// grant, as the server gives it to a connection it takes.
    fn admit_next(&self) -> tokio::task::JoinHandle<Result<Admitted, NotAdmitted>> {
        let end = self.end.clone();
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            let admitted = admit_through_retries(&end, &endpoint).await.1;
            if let Ok(admitted) = &admitted {
                admitted.grant();
            }
            admitted
        })
    }

    /// The admission of the next connection without its grant.
    fn admit_next_ungranted(&self) -> tokio::task::JoinHandle<Result<Admitted, NotAdmitted>> {
        let end = self.end.clone();
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move { admit_through_retries(&end, &endpoint).await.1 })
    }
}

/// Admits the next attempt, taking the next one again after each Retry, as
/// the server's accept loop does; with the count of Retries.
async fn admit_through_retries(
    end: &ServerEnd,
    endpoint: &quinn::Endpoint,
) -> (usize, Result<Admitted, NotAdmitted>) {
    let mut retries = 0;
    loop {
        let incoming = endpoint.accept().await.expect("the endpoint is open");
        match end.admit(incoming).await {
            Err(NotAdmitted::Retried) => retries += 1,
            other => return (retries, other),
        }
    }
}

fn device_endpoint(at: SocketAddr) -> quinn::Endpoint {
    quinn::Endpoint::client(SocketAddr::new(at.ip(), 0)).expect("the device's endpoint")
}

/// Waits for the admission and says whether it handed a connection to the
/// server's application.
async fn handed_over(admission: tokio::task::JoinHandle<Result<Admitted, NotAdmitted>>) -> usize {
    let admitted = within("the server's admission", admission)
        .await
        .expect("the admission ran");
    usize::from(admitted.is_ok())
}

/// Waits for the admission, which must hand no connection to the server's
/// application, and gives its refusal.
async fn refusal(admission: tokio::task::JoinHandle<Result<Admitted, NotAdmitted>>) -> NotAdmitted {
    match within("the server's admission", admission)
        .await
        .expect("the admission ran")
    {
        Ok(_) => panic!("connections handed to the application: 1, not 0"),
        Err(refused) => refused,
    }
}

#[test]
fn a_paired_device_connects_under_sync_and_a_stream_carries_bytes_both_ways() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let mut link = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await
        .expect("the device connects");
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        assert_eq!(admitted.key, device.public(), "the key proven");
        assert_eq!(admitted.protocol, Protocol::Sync, "the protocol agreed");

        link.send
            .write_all(b"hello")
            .await
            .expect("the device writes");
        link.send.finish().expect("the device finishes");
        let (mut send, mut recv) =
            within("the stream at the server", admitted.connection.accept_bi())
                .await
                .expect("the server sees the stream");
        let got = within("the device's bytes", recv.read_to_end(64)).await;
        assert_eq!(got.expect("the server reads"), b"hello");
        send.write_all(b"welcome").await.expect("the server writes");
        send.finish().expect("the server finishes");
        let got = within("the server's bytes", link.recv.read_to_end(64)).await;
        assert_eq!(got.expect("the device reads"), b"welcome");
    });
}

#[test]
fn an_endpoint_on_a_socket_the_caller_bound_takes_a_paired_device() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let keys = KeyPair::generate().expect("the server's key");
        let end = ServerEnd::new(
            &keys,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        )
        .expect("the server's end");
        let socket = std::net::UdpSocket::bind(at).expect("a socket");
        let bound = socket.local_addr().expect("its address");
        let endpoint = end.bind_socket(socket).expect("an endpoint on the socket");
        assert_eq!(
            endpoint.local_addr().expect("the endpoint's address"),
            bound
        );
        let server = Server {
            end,
            endpoint,
            key: keys.public(),
        };
        let admission = server.admit_next();
        let device_end =
            DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        within(
            "the device's connect",
            device_end.connect(&device_endpoint(at), bound),
        )
        .await
        .expect("the device connects");
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        assert_eq!(admitted.key, device.public());
    });
}

#[test]
fn a_device_whose_key_the_judge_refuses_gets_no_connection() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(at, Devices::new(vec![], false), &Limits::default());
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let connect = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await;
        assert!(
            matches!(connect, Err(ConnectFailed::Refused)),
            "the device is refused: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(
            matches!(refused, NotAdmitted::Handshake),
            "the key is refused in the handshake: {refused:?}"
        );
    });
}

#[test]
fn a_device_that_pins_another_server_key_does_not_connect() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], true),
            &Limits::default(),
        );
        let admission = server.admit_next();
        let other = KeyPair::generate().expect("another key").public();
        let end = DeviceEnd::new(&device, other, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let connect = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await;
        assert!(
            matches!(connect, Err(ConnectFailed::NotTheServer)),
            "the device does not take the server: {:?}",
            connect.err()
        );
        assert_eq!(
            handed_over(admission).await,
            0,
            "connections handed to the application"
        );
    });
}

#[test]
fn under_pairing_an_unknown_key_is_accepted_only_while_pairing_is_open() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let judge = Devices::new(vec![], true);
        let server = Server::new(at, judge.clone(), &Limits::default());
        let end = DeviceEnd::new(&device, server.key, Protocol::Pairing).expect("the device's end");
        let endpoint = device_endpoint(at);

        let admission = server.admit_next();
        let link = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await
        .expect("the device connects while pairing is open");
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        assert_eq!(admitted.key, device.public());
        assert_eq!(admitted.protocol, Protocol::Pairing);
        drop((link, admitted));

        judge.pairing_open.store(false, Ordering::SeqCst);
        let admission = server.admit_next();
        let connect = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await;
        assert!(
            matches!(connect, Err(ConnectFailed::Refused)),
            "refused while pairing is closed: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(
            matches!(refused, NotAdmitted::Handshake),
            "a key no protocol takes is refused in the handshake: {refused:?}"
        );
    });
}

#[test]
fn a_key_is_refused_under_the_protocol_it_does_not_fit() {
    on_each_loopback(|at| async move {
        // An unknown key while pairing is open fits the pairing only.
        let stranger = KeyPair::generate().expect("a key");
        let server = Server::new(at, Devices::new(vec![], true), &Limits::default());
        let admission = server.admit_next();
        let end = DeviceEnd::new(&stranger, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);
        let connect = within(
            "the stranger's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await;
        assert!(
            matches!(connect, Err(ConnectFailed::Refused)),
            "an unknown key gets no sync session: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(
            matches!(refused, NotAdmitted::Refused),
            "refused after the handshake, for the protocol: {refused:?}"
        );

        // A paired key while pairing is closed fits the sync session only.
        let paired = KeyPair::generate().expect("a key");
        let server = Server::new(
            at,
            Devices::new(vec![paired.public()], false),
            &Limits::default(),
        );
        let admission = server.admit_next();
        let end = DeviceEnd::new(&paired, server.key, Protocol::Pairing).expect("an end");
        let connect = within(
            "the paired device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await;
        assert!(
            matches!(connect, Err(ConnectFailed::Refused)),
            "a paired key gets no pairing while it is closed: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(
            matches!(refused, NotAdmitted::Refused),
            "refused after the handshake, for the protocol: {refused:?}"
        );
    });
}

#[test]
fn a_device_that_asks_for_neither_protocol_is_refused() {
    on_each_loopback(|at| async move {
        let device = foreign::Key::generate();
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], true),
            &Limits::default(),
        );
        let endpoint = device_endpoint(at);
        for alpn in [vec![b"other/1".to_vec()], vec![]] {
            let admission = server.admit_next();
            let config = foreign::client(&device.spki(), &device, alpn.clone());
            let opened = within("the foreign device", async {
                let connection = endpoint
                    .connect_with(config, server.addr(), "spiegelbild")?
                    .await?;
                connection.open_bi().await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await;
            assert!(opened.is_err(), "no stream under {alpn:?}");
            assert_eq!(handed_over(admission).await, 0, "under {alpn:?}");
        }
    });
}

#[test]
fn a_device_that_shows_a_paired_key_without_holding_it_is_refused() {
    on_each_loopback(|at| async move {
        let paired = foreign::Key::generate();
        let impostor = foreign::Key::generate();
        let server = Server::new(
            at,
            Devices::new(vec![paired.public()], false),
            &Limits::default(),
        );
        let endpoint = device_endpoint(at);
        let admission = server.admit_next();
        let config = foreign::client(&paired.spki(), &impostor, vec![b"spiegelbild/1".to_vec()]);
        let opened = within("the impostor", async {
            let connection = endpoint
                .connect_with(config, server.addr(), "spiegelbild")?
                .await?;
            connection.open_bi().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await;
        assert!(opened.is_err(), "the impostor opens no stream");
        assert_eq!(handed_over(admission).await, 0);
    });
}

#[test]
fn a_server_that_shows_the_pinned_key_without_holding_it_is_not_taken() {
    on_each_loopback(|at| async move {
        let real = foreign::Key::generate();
        let impostor = foreign::Key::generate();
        let config = foreign::server(&real.spki(), &impostor);
        let server = quinn::Endpoint::server(config, at).expect("the impostor's endpoint");
        let addr = server.local_addr().expect("its address");
        let accepting = tokio::spawn(async move {
            let incoming = server.accept().await.expect("an incoming connection");
            incoming.await.is_ok()
        });
        let device = KeyPair::generate().expect("the device's key");
        let end = DeviceEnd::new(&device, real.public(), Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let connect = within("the device's connect", end.connect(&endpoint, addr)).await;
        assert!(
            matches!(connect, Err(ConnectFailed::NotTheServer)),
            "the device does not take the impostor: {:?}",
            connect.err()
        );
        let accepted = within("the impostor's handshake", accepting).await;
        assert!(
            !accepted.expect("the impostor ran"),
            "the impostor's handshake fails"
        );
    });
}

#[test]
fn an_admitted_connection_gets_no_stream_before_its_grant_and_a_busy_close_is_busy() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let admission = server.admit_next_ungranted();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let addr = server.addr();
        let connecting = tokio::spawn(async move { end.connect(&endpoint, addr).await });
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        // The server has no place for it: closed as busy, without a grant.
        admitted.connection.close(
            quinn::VarInt::from_u32(spiegelbild_wire::close::BUSY),
            b"no place",
        );
        let connect = within("the device's connect", connecting)
            .await
            .expect("the connect ran");
        assert!(
            matches!(connect, Err(ConnectFailed::Busy)),
            "the device is told the server is busy: {:?}",
            connect.err()
        );
        let sent = admitted.connection.stats().frame_tx;
        assert_eq!(
            (sent.max_streams_bidi, sent.max_streams_uni, sent.max_data),
            (0, 0, 0),
            "no stream credit and no wider window was sent"
        );
    });
}

#[test]
fn a_device_opens_no_more_upload_streams_than_the_server_allows() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        // Twice `uploads`: two streams at once.
        let limits = Limits {
            uploads: 1,
            ..Limits::default()
        };
        let server = Server::new(at, Devices::new(vec![device.public()], false), &limits);
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let link = within(
            "the device's connect",
            end.connect(&endpoint, server.addr()),
        )
        .await
        .expect("the device connects");
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        let device_side = &link.connection;
        let server_side = &admitted.connection;

        let mut first = within("the first open", device_side.open_uni())
            .await
            .expect("opened");
        let mut second = within("the second open", device_side.open_uni())
            .await
            .expect("opened");
        first.write_all(b"first").await.expect("written");
        first.finish().expect("finished");
        second.write_all(b"second").await.expect("written");
        let mut first_in = within("the first at the server", server_side.accept_uni())
            .await
            .expect("accepted");
        let _second_in = within("the second at the server", server_side.accept_uni())
            .await
            .expect("accepted");

        let mut third = std::pin::pin!(device_side.open_uni());
        assert!(
            poll_once(third.as_mut()).is_pending(),
            "a third stream waits while two are open"
        );
        let got = within("the first stream's end", first_in.read_to_end(64)).await;
        assert_eq!(got.expect("read to its end"), b"first");
        within("the third open once the first was read to its end", third)
            .await
            .expect("opened");
    });
}

#[test]
fn a_handshake_that_stalls_is_dropped_at_the_deadline() {
    on_each_loopback(|at| async move {
        let deadline = Duration::from_millis(300);
        let server = Server::bounded(at, Devices::new(vec![], true), &Limits::default(), |end| {
            end.with_handshake_bounds(64, deadline)
        });
        let admission = server.admit_next();
        let mut stalled = foreign::Stalled::start(server.addr());
        stalled.stalls().await;
        let refused = refusal(admission).await;
        assert!(
            matches!(refused, NotAdmitted::TimedOut),
            "dropped at the deadline: {refused:?}"
        );
        stalled.release();
    });
}

#[test]
fn no_more_handshakes_than_allowed_are_in_progress_and_a_freed_place_is_given_again() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::bounded(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
            |end| end.with_handshake_bounds(1, Duration::from_secs(10)),
        );
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);

        // One handshake in progress takes the one place.
        let stalled_admission = server.admit_next();
        let mut stalled = foreign::Stalled::start(server.addr());
        stalled.stalls().await;

        let admission = server.admit_next();
        let connect = within("the connect", end.connect(&endpoint, server.addr())).await;
        assert!(
            matches!(connect, Err(ConnectFailed::Busy)),
            "no second handshake while one is in progress: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(matches!(refused, NotAdmitted::Busy), "refused: {refused:?}");

        // The stalled one ends, and its place is given again, and again
        // after a handshake that finished.
        stalled.release();
        let _ = within("the stalled admission", stalled_admission).await;
        for round in 0..2 {
            let admission = server.admit_next();
            let link = within("the connect", end.connect(&endpoint, server.addr()))
                .await
                .unwrap_or_else(|e| panic!("round {round}: the device connects: {e}"));
            let admitted = within("the admission", admission)
                .await
                .expect("the admission ran");
            assert!(admitted.is_ok(), "round {round}: admitted");
            drop(link);
        }
    });
}

#[test]
fn a_sync_session_holds_twice_uploads_full_streams_unread_and_more_flows_once_read() {
    on_each_loopback(|at| async move {
        const MIB: usize = 1 << 20;
        let device = KeyPair::generate().expect("the device's key");
        let limits = Limits {
            uploads: 2,
            ..Limits::default()
        };
        let server = Server::new(at, Devices::new(vec![device.public()], false), &limits);
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let mut link = within("the connect", end.connect(&endpoint, server.addr()))
            .await
            .expect("the device connects");
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("admitted");

        // Twice `uploads` full streams and a full control stream, none read.
        let full = vec![1u8; MIB];
        for n in 0..4 {
            let mut upload = within("an open", link.connection.open_uni())
                .await
                .expect("opened");
            within("a full upload stream", upload.write_all(&full))
                .await
                .unwrap_or_else(|e| panic!("upload {n}: {e}"));
            upload.finish().expect("finished");
        }
        within("a full control stream", link.send.write_all(&full))
            .await
            .expect("written");

        // The server reads everything, and more flows on the control stream.
        for n in 0..4 {
            let mut upload = within("the upload at the server", admitted.connection.accept_uni())
                .await
                .expect("accepted");
            let got = within("the upload's bytes", upload.read_to_end(2 * MIB))
                .await
                .expect("read");
            assert_eq!(got.len(), MIB, "upload {n}");
        }
        let (_send, mut control) = within("the control stream", admitted.connection.accept_bi())
            .await
            .expect("accepted");
        let reader = tokio::spawn(async move { control.read_to_end(32 * MIB).await });
        let more = vec![2u8; 16 * MIB];
        within("16 MiB more", link.send.write_all(&more))
            .await
            .expect("written");
        link.send.finish().expect("finished");
        let got = within("the control stream's bytes", reader)
            .await
            .expect("the reader ran")
            .expect("read");
        assert_eq!(got.len(), 17 * MIB, "all arrived");
        assert!(got[..MIB].iter().all(|&b| b == 1) && got[MIB..].iter().all(|&b| b == 2));
    });
}

/// The first datagram a device sends to `at`'s address when it connects:
/// its Initial, caught by a socket that never answers.
async fn a_first_initial(at: SocketAddr, server_key: PublicKey) -> Vec<u8> {
    let catcher = std::net::UdpSocket::bind(SocketAddr::new(at.ip(), 0)).expect("a socket");
    catcher.set_read_timeout(Some(WAIT)).expect("a timeout");
    let to = catcher.local_addr().expect("its address");
    let device = KeyPair::generate().expect("a key");
    let end = DeviceEnd::new(&device, server_key, Protocol::Sync).expect("an end");
    let endpoint = device_endpoint(at);
    let connecting = tokio::spawn(async move {
        let _ = end.connect(&endpoint, to).await;
    });
    let initial = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 2048];
        let (n, _) = catcher
            .recv_from(&mut buf)
            .expect("an Initial within the wait");
        buf.truncate(n);
        buf
    })
    .await
    .expect("the catcher ran");
    connecting.abort();
    initial
}

#[test]
fn an_attempt_from_an_unproven_address_gets_a_retry_and_takes_no_place() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::bounded(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
            |end| end.with_handshake_bounds(1, Duration::from_secs(10)),
        );
        // A peer that sends Initials and never answers, as from an address
        // it does not hold.
        let initial = a_first_initial(at, server.key).await;
        let spoofer = std::net::UdpSocket::bind(SocketAddr::new(at.ip(), 0)).expect("a socket");
        for n in 0..3 {
            spoofer.send_to(&initial, server.addr()).expect("sent");
            let incoming = within("the attempt", server.endpoint.accept())
                .await
                .expect("the endpoint is open");
            let answer = within("the server's admission", server.end.admit(incoming)).await;
            assert!(
                matches!(answer, Err(NotAdmitted::Retried)),
                "attempt {n} is answered with a Retry: {:?}",
                answer.err()
            );
        }
        // The one place is free: a real device is admitted.
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);
        within("the connect", end.connect(&endpoint, server.addr()))
            .await
            .expect("the device connects");
        let admitted = within("the admission", admission).await.expect("ran");
        assert!(admitted.is_ok(), "admitted: {:?}", admitted.err());
    });
}

#[test]
fn a_device_connects_through_the_retry_without_knowing() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let (end_s, endpoint_s) = (server.end.clone(), server.endpoint.clone());
        let admission = tokio::spawn(async move {
            let (retries, admitted) = admit_through_retries(&end_s, &endpoint_s).await;
            if let Ok(admitted) = &admitted {
                admitted.grant();
            }
            (retries, admitted)
        });
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);
        within("the connect", end.connect(&endpoint, server.addr()))
            .await
            .expect("the device connects");
        let (retries, admitted) = within("the admission", admission).await.expect("ran");
        assert_eq!(retries, 1, "the first attempt was answered with a Retry");
        assert!(admitted.is_ok(), "then admitted: {:?}", admitted.err());
    });
}

#[test]
fn no_more_than_four_handshakes_are_in_progress_from_one_address() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let mut stalled = Vec::new();
        let mut admissions = Vec::new();
        for _ in 0..4 {
            admissions.push(server.admit_next());
            let mut one = foreign::Stalled::start(server.addr());
            one.stalls().await;
            stalled.push(one);
        }
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);
        let admission = server.admit_next();
        let connect = within("the fifth connect", end.connect(&endpoint, server.addr())).await;
        assert!(
            matches!(connect, Err(ConnectFailed::Busy)),
            "the fifth from one address is told busy: {:?}",
            connect.err()
        );
        let refused = refusal(admission).await;
        assert!(matches!(refused, NotAdmitted::Busy), "{refused:?}");

        stalled[0].release();
        let _ = within("the released one's admission", admissions.remove(0)).await;
        let admission = server.admit_next();
        within("the connect", end.connect(&endpoint, server.addr()))
            .await
            .expect("a place was given back");
        let admitted = within("the admission", admission).await.expect("ran");
        assert!(admitted.is_ok(), "admitted: {:?}", admitted.err());
    });
}

#[test]
fn a_place_is_given_back_after_a_handshake_timed_out_or_was_refused() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::bounded(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
            |end| end.with_handshake_bounds(1, Duration::from_millis(300)),
        );
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);

        let admission = server.admit_next();
        let mut stalled = foreign::Stalled::start(server.addr());
        stalled.stalls().await;
        let refused = refusal(admission).await;
        assert!(matches!(refused, NotAdmitted::TimedOut), "{refused:?}");
        stalled.release();
        admit_one(&server, &end, &endpoint).await;

        let stranger = KeyPair::generate().expect("a key");
        let stranger_end = DeviceEnd::new(&stranger, server.key, Protocol::Sync).expect("an end");
        let admission = server.admit_next();
        let _ = within(
            "the stranger",
            stranger_end.connect(&endpoint, server.addr()),
        )
        .await;
        let refused = refusal(admission).await;
        assert!(matches!(refused, NotAdmitted::Handshake), "{refused:?}");
        admit_one(&server, &end, &endpoint).await;
    });
}

/// Connects `end` and sees it admitted.
async fn admit_one(server: &Server, end: &DeviceEnd, endpoint: &quinn::Endpoint) {
    let admission = server.admit_next();
    within("the connect", end.connect(endpoint, server.addr()))
        .await
        .expect("the device connects");
    let admitted = within("the admission", admission).await.expect("ran");
    assert!(admitted.is_ok(), "admitted: {:?}", admitted.err());
}

#[test]
fn handshake_bounds_only_tighten_and_never_reach_zero() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::bounded(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
            |end| end.with_handshake_bounds(0, Duration::ZERO),
        );
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("an end");
        let endpoint = device_endpoint(at);
        admit_one(&server, &end, &endpoint).await;
    });
}

/// A device and a server that are not built by this crate: they offer other
/// protocols, or show a key they do not hold.
mod foreign {
    use std::sync::Arc;

    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use ring::signature::KeyPair as _;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::sign::CertifiedKey;
    use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
    use spiegelbild_transport::PublicKey;

    const SPKI_HEAD: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    pub struct Key {
        pkcs8: Vec<u8>,
        public: [u8; 32],
    }

    impl Key {
        pub fn generate() -> Key {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("a key");
            let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key");
            Key {
                pkcs8: pkcs8.as_ref().to_vec(),
                public: pair.public_key().as_ref().try_into().expect("32 bytes"),
            }
        }

        pub fn public(&self) -> PublicKey {
            PublicKey::from_bytes(self.public)
        }

        pub fn spki(&self) -> Vec<u8> {
            [&SPKI_HEAD[..], &self.public[..]].concat()
        }
    }

    #[allow(deprecated)] // the ring provider: see ARCH_P8
    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    /// Shows `spki` and signs with `signer`.
    fn certified(spki: &[u8], signer: &Key, provider: &CryptoProvider) -> Arc<CertifiedKey> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signer.pkcs8.clone()));
        let signer = provider
            .key_provider
            .load_private_key(key)
            .expect("a signer");
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki.to_vec())],
            signer,
        ))
    }

    /// Takes any raw key and checks no signature.
    #[derive(Debug)]
    struct Anything;

    impl ServerCertVerifier for Anything {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    impl ClientCertVerifier for Anything {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// Takes no server: it tells `entered` that the server's key has come,
    /// and then holds its thread, and with it the runtime of its endpoint,
    /// until `release` sends or is dropped. Until then the device sends
    /// nothing at all, not even an acknowledgement.
    #[derive(Debug)]
    struct Stalls {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ServerCertVerifier for Stalls {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let _ = self.entered.send(());
            let _ = self.release.lock().expect("the release").recv();
            Err(Error::General("released".into()))
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2".into()))
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("not reached".into()))
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// A device whose handshake with the server at `server` stalls once the
    /// server has answered, on a thread and a runtime of its own.
    pub struct Stalled {
        entered: Option<std::sync::mpsc::Receiver<()>>,
        release: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Stalled {
        pub fn start(server: std::net::SocketAddr) -> Stalled {
            let (entered_tx, entered) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            let key = Key::generate();
            let provider = provider();
            let me = certified(&key.spki(), &key, &provider);
            let mut tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Stalls {
                    entered: entered_tx,
                    release: std::sync::Mutex::new(release_rx),
                }))
                .with_client_cert_resolver(Arc::new(
                    rustls::client::AlwaysResolvesClientRawPublicKeys::new(me),
                ));
            tls.alpn_protocols = vec![b"spiegelbild/1".to_vec()];
            let quic = QuicClientConfig::try_from(tls).expect("a QUIC configuration");
            let config = quinn::ClientConfig::new(Arc::new(quic));
            let thread = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(async move {
                        let bind = std::net::SocketAddr::new(server.ip(), 0);
                        let endpoint = quinn::Endpoint::client(bind).expect("an endpoint");
                        let connecting = endpoint
                            .connect_with(config, server, "spiegelbild")
                            .expect("a connect");
                        let _ = tokio::time::timeout(super::WAIT, connecting).await;
                    });
            });
            Stalled {
                entered: Some(entered),
                release: Some(release),
                thread: Some(thread),
            }
        }

        /// Waits until the server has answered and the device stalls.
        pub async fn stalls(&mut self) {
            let entered = self.entered.take().expect("not waited for yet");
            let came = tokio::task::spawn_blocking(move || entered.recv_timeout(super::WAIT))
                .await
                .expect("the wait ran");
            came.unwrap_or_else(|_| panic!("waited {:?} for the stall", super::WAIT));
        }

        /// Lets the device go on, which then gives the server up.
        pub fn release(&mut self) {
            drop(self.release.take());
            if let Some(thread) = self.thread.take() {
                thread.join().expect("the stalled device ran");
            }
        }
    }

    impl Drop for Stalled {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// A device that shows `spki`, signs with `signer`, and asks for `alpn`.
    pub fn client(spki: &[u8], signer: &Key, alpn: Vec<Vec<u8>>) -> quinn::ClientConfig {
        let provider = provider();
        let me = certified(spki, signer, &provider);
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Anything))
            .with_client_cert_resolver(Arc::new(
                rustls::client::AlwaysResolvesClientRawPublicKeys::new(me),
            ));
        tls.alpn_protocols = alpn;
        let quic = QuicClientConfig::try_from(tls).expect("a QUIC configuration");
        quinn::ClientConfig::new(Arc::new(quic))
    }

    /// A server that shows `spki`, signs with `signer`, takes any device,
    /// and speaks `spiegelbild/1`.
    pub fn server(spki: &[u8], signer: &Key) -> quinn::ServerConfig {
        let provider = provider();
        let me = certified(spki, signer, &provider);
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(Arc::new(Anything))
            .with_cert_resolver(Arc::new(
                rustls::server::AlwaysResolvesServerRawPublicKeys::new(me),
            ));
        tls.alpn_protocols = vec![b"spiegelbild/1".to_vec()];
        let quic = QuicServerConfig::try_from(tls).expect("a QUIC configuration");
        quinn::ServerConfig::with_crypto(Arc::new(quic))
    }
}

#[test]
fn the_judge_is_asked_once_in_the_handshake_and_once_at_admission() {
    on_each_loopback(|at| async move {
        let paired = KeyPair::generate().expect("a key");
        let stranger = KeyPair::generate().expect("a key");
        let endpoint = device_endpoint(at);
        // (pairing open, the key, the protocol asked for)
        let attempts = [
            (false, &paired, Protocol::Sync),
            (true, &stranger, Protocol::Pairing),
            (true, &stranger, Protocol::Sync),
            (false, &stranger, Protocol::Sync),
            (false, &paired, Protocol::Pairing),
        ];
        for (open, device, protocol) in attempts {
            let judge = Devices::new(vec![paired.public()], open);
            let server = Server::new(at, judge.clone(), &Limits::default());
            let admission = server.admit_next();
            let end = DeviceEnd::new(device, server.key, protocol).expect("an end");
            let _ = within("the connect", end.connect(&endpoint, server.addr())).await;
            let _ = within("the admission", admission).await;
            let calls = judge.calls.load(Ordering::SeqCst);
            assert!(
                calls <= 2,
                "pairing open {open}, {protocol:?}: the judge was asked {calls} times"
            );
        }
    });
}

#[test]
fn the_server_end_refuses_limits_that_cannot_work_or_ask_for_too_many_streams() {
    let keys = KeyPair::generate().expect("a key");
    let new = |limits: Limits| ServerEnd::new(&keys, Devices::new(vec![], false), &limits);
    let refusal = |limits: Limits| match new(limits) {
        Ok(_) => panic!("{limits:?} are taken"),
        Err(refused) => refused.to_string(),
    };
    let unworkable = Limits {
        unsettled: 1,
        ..Limits::default()
    };
    assert!(
        refusal(unworkable).contains("limits"),
        "the reason names the limits"
    );
    for uploads in [513, usize::MAX] {
        let sentence = refusal(Limits {
            uploads,
            unsettled: usize::MAX,
            ..Limits::default()
        });
        assert!(
            sentence.contains("512"),
            "the sentence names the most: {sentence}"
        );
    }
    let most = Limits {
        uploads: 512,
        unsettled: 4096,
        ..Limits::default()
    };
    assert!(new(most).is_ok(), "512 uploads, 1024 streams, are taken");
}

#[test]
fn a_sync_session_may_send_a_stream_window_the_server_has_not_read() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let admission = server.admit_next();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let link = within("the connect", end.connect(&endpoint, server.addr()))
            .await
            .expect("the device connects");
        let _admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("admitted");
        let mut upload = within("the open", link.connection.open_uni())
            .await
            .expect("opened");
        // Far more than the few KiB before admission, within one stream's
        // window: the server's transport takes it without being read.
        let bytes = vec![7u8; 512 * 1024];
        within("the bytes taken by the transport", upload.write_all(&bytes))
            .await
            .expect("written");
    });
}

#[test]
fn a_server_fault_before_the_grant_reaches_the_device_as_a_fault() {
    on_each_loopback(|at| async move {
        let device = KeyPair::generate().expect("the device's key");
        let server = Server::new(
            at,
            Devices::new(vec![device.public()], false),
            &Limits::default(),
        );
        let admission = server.admit_next_ungranted();
        let end = DeviceEnd::new(&device, server.key, Protocol::Sync).expect("the device's end");
        let endpoint = device_endpoint(at);
        let addr = server.addr();
        let connecting = tokio::spawn(async move { end.connect(&endpoint, addr).await });
        let admitted = within("the admission", admission)
            .await
            .expect("the admission ran")
            .expect("the device is admitted");
        admitted.connection.close(
            quinn::VarInt::from_u32(spiegelbild_wire::close::SERVER_FAULT),
            b"the registry cannot be read",
        );
        let connect = within("the device's connect", connecting)
            .await
            .expect("the connect ran");
        assert!(
            matches!(connect, Err(ConnectFailed::ServerFault)),
            "the device is told the server failed: {:?}",
            connect.err()
        );
    });
}
