//! Pairing over the loopback: a real server over an archive in a fresh
//! directory, the operator's offers made by the registry's own functions,
//! and the client library pairing a device and syncing with it.

mod common;

use std::fs::{self, File, OpenOptions};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use common::*;
use spiegelbild_archive::DeviceId;
use spiegelbild_client::{
    Closed, ForgetFailed, Identity, Names, Paired, PairingFailed, Record, Settings, SettleFailed,
    Status, WayOn, connect_paired, forget, pair, status,
};
use spiegelbild_transport::{
    ConnectFailed, Connected, DeviceEnd, KeyPair, Protocol, PublicKey, quinn,
};
use spiegelbild_wire::{PairingCode, PairingMessage, Secret, close};

/// Pairs the device in `dir` with `code`, within the test's wait.
async fn pairs(code: &str, dir: &Path) -> Result<Record, PairingFailed> {
    match within("the pairing", pair(code, dir, Settings::default())).await {
        Ok(Paired::New(record)) => Ok(record),
        Ok(Paired::Earlier(record)) => panic!("an earlier pairing settled: {record:?}"),
        Err(failed) => Err(failed),
    }
}

/// Pairs the device in `dir` with `code` and expects an earlier pairing
/// settled instead, the code not used.
async fn settles(code: &str, dir: &Path) -> Record {
    match within("the pairing", pair(code, dir, Settings::default())).await {
        Ok(Paired::Earlier(record)) => record,
        other => panic!("no earlier pairing settled: {other:?}"),
    }
}

/// The device's public key in `dir`, if it has one, without making one.
fn key_in(dir: &Path) -> Option<PublicKey> {
    dir.join("device.key")
        .exists()
        .then(|| Identity::load_or_make(dir).unwrap().public())
}

/// Syncs one picture from the paired device in `dir`, by its record, and
/// expects it archived under `as_device`.
async fn syncs(test: &Test, dir: &Path, seed: u64, as_device: &DeviceId) {
    let name = format!("{seed}.jpg");
    let photos = test.photos(&[(seed, name.as_str(), bytes(seed, 4_000))]);
    let mut connection = within(
        "the connection",
        connect_paired(dir, Files::new(&photos), Settings::default()),
    )
    .await
    .expect("the paired device connects");
    offer(&connection, &photos).await;
    all_archived(&endings(&mut connection, 1).await);
    assert!(
        archived(&test.layout, as_device, &photos[0]),
        "{as_device:?}"
    );
    close(connection).await;
}

/// A connection under the pairing protocol past the client library.
async fn raw_pairing(test: &Test, keys: &KeyPair) -> Result<Connected, ConnectFailed> {
    let end = DeviceEnd::new(keys, test.server().key(), Protocol::Pairing).unwrap();
    let endpoint = quinn::Endpoint::client(loopback()).unwrap();
    test.endpoints.lock().unwrap().push(endpoint.clone());
    within(
        "the raw pairing connection",
        end.connect(&endpoint, test.server().addr()),
    )
    .await
}

fn request(secret: [u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::new();
    PairingMessage::PairRequest(Secret::new(secret))
        .encode(&mut bytes)
        .unwrap();
    bytes
}

/// Holds the registry's lock, as an operator's command suspended while it
/// holds it, until dropped.
fn hold_registry(test: &Test) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(test.layout.registry().join("lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

/// Waits until the registry has the device of `key`.
async fn on_the_disk(test: &Test, key: &PublicKey) -> DeviceId {
    within("the device on the disk", async {
        loop {
            if let Some(device) = spiegelbild_server::who_is(&test.layout, key).unwrap() {
                return device.id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

/// Waits at most 15 seconds, the bound the brief gives a wait for the
/// pairing's deadline.
async fn within_15s<T>(what: &str, future: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(15), future).await {
        Ok(output) => output,
        Err(_) => panic!("waited 15 s for {what}"),
    }
}

/// A pending record left as a crash between the request and the answer
/// would leave it: the server's key and address, no names.
fn pending_by_hand(dir: &Path, server: &PublicKey, at: SocketAddr) {
    Identity::load_or_make(dir).unwrap();
    fs::write(
        dir.join("pairing"),
        format!("pending\nserver {server}\naddress {at}\n"),
    )
    .unwrap();
}

/// A code with a secret no offer has, at an address where nothing
/// answers: any code at all.
fn any_code() -> String {
    let key = KeyPair::generate().unwrap().public();
    PairingCode::new(
        Secret::new([0xEE; 16]),
        *key.as_bytes(),
        vec![silent_address()],
    )
    .unwrap()
    .to_string()
}

/// A code of the server whose key is `server`, at `at`, with a secret no
/// offer has: a code from the server an earlier pairing was with.
fn code_of(server: &PublicKey, at: SocketAddr) -> String {
    PairingCode::new(Secret::new([0xEE; 16]), *server.as_bytes(), vec![at])
        .unwrap()
        .to_string()
}

/// Leaves the device in `dir` paired on the server and not on the phone:
/// the look-up waits on the registry's lock past the deadline, then pairs.
async fn answer_lost(test: &Test, secret: &Secret, dir: &Path) {
    let lock = hold_registry(test);
    let paired = pairs(&test.code(secret), dir).await;
    assert_eq!(paired.err(), Some(PairingFailed::TimedOut));
    assert_eq!(status(dir), Status::Pending, "a pending record");
    drop(lock);
    let identity = Identity::load_or_make(dir).unwrap();
    assert_eq!(
        on_the_disk(test, &identity.public()).await,
        DeviceId::new("anna", "phone")
    );
    // The gate takes it with the snapshot that sees the offer used up: at
    // once after the look-up, or at the next refresh.
    test.pairing_seen(false).await;
}

/// An address at which nothing answers: a port bound and let go.
fn silent_address() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

// ---- the tests of the brief ----------------------------------------------

#[test]
fn a_device_pairs_with_the_code_and_syncs_at_once_under_the_names_the_operator_gave() {
    run(async {
        let mut test = Test::new("pairing-pairs");
        let secret = test.offer("anna", "phone");
        test.serve();
        let code = test.code(&secret);
        let dir = test.phone_dir("phone");
        let record = pairs(&code, &dir).await.expect("paired");
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        assert_eq!(record.server(), test.server().key());
        assert_eq!(record.addresses(), [test.server().addr()]);
        // The record lies beside the key, for the device alone.
        let file = dir.join("pairing");
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{file:?}");
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("anna") && text.contains("phone"), "{text}");
        // At once, with no wait: the server knows the device already.
        syncs(&test, &dir, 1, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn the_same_code_from_a_second_device_is_refused_as_used_up_and_the_first_still_syncs() {
    run(async {
        let mut test = Test::new("pairing-used-up");
        let secret = test.offer("anna", "phone");
        test.serve();
        let code = test.code(&secret);
        let phone = test.phone_dir("phone");
        pairs(&code, &phone).await.expect("paired");
        let tablet = test.phone_dir("tablet");
        let second = pairs(&code, &tablet).await;
        assert_eq!(second.err(), Some(PairingFailed::NoSuchOffer));
        assert!(!tablet.join("pairing").exists(), "unpaired");
        syncs(&test, &phone, 2, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn a_code_after_its_ten_minutes_is_refused() {
    run(async {
        let mut test = Test::new("pairing-too-old");
        let secret = test.offer("anna", "phone");
        test.serve();
        test.pairing_seen(true).await;
        test.later_by(10 * 60 + 1);
        test.pairing_seen(false).await;
        let dir = test.phone_dir("phone");
        let paired = pairs(&test.code(&secret), &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        assert!(!dir.join("pairing").exists(), "unpaired");
        assert!(spiegelbild_server::list(&test.layout).unwrap().is_empty());
        test.stop().await;
    });
}

#[test]
fn five_wrong_secrets_void_the_code_and_a_new_enrolment_pairs() {
    run(async {
        let mut test = Test::new("pairing-wrong-secrets");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let server = test.server();
        for wrong in 0..5u8 {
            let code = PairingCode::new(
                Secret::new([0xA0 + wrong; 16]),
                *server.key().as_bytes(),
                vec![server.addr()],
            )
            .unwrap()
            .to_string();
            let paired = pairs(&code, &dir).await;
            assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer), "{wrong}");
            assert!(!dir.join("pairing").exists(), "unpaired");
        }
        // The real code is void now.
        let paired = pairs(&test.code(&secret), &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        // The operator makes a new one, while the server runs.
        let again = test.offer("anna", "phone");
        test.pairing_seen(true).await;
        let record = pairs(&test.code(&again), &dir).await.expect("paired");
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        syncs(&test, &dir, 4, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn with_no_offer_open_a_pairing_connection_does_not_get_past_the_handshake() {
    run(async {
        let mut test = Test::new("pairing-none-open");
        test.serve();
        let keys = KeyPair::generate().unwrap();
        let raw = raw_pairing(&test, &keys).await;
        assert!(
            matches!(raw, Err(ConnectFailed::Refused)),
            "{:?}",
            raw.err()
        );
        // The client library tells the person the code is no good.
        let code = test.code(&Secret::new([1; 16]));
        let paired = pairs(&code, &test.phone_dir("phone")).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        assert_eq!(test.server().pairings(), 0, "handed to the pairing code");
        test.stop().await;
    });
}

#[test]
fn a_code_naming_another_key_than_the_server_at_its_address_has_is_somebody_else() {
    run(async {
        let mut test = Test::new("pairing-somebody-else");
        // The server at the address has an offer open: it would take any
        // key under pairing.
        let secret = test.offer("anna", "phone");
        test.serve();
        test.pairing_seen(true).await;
        let not_its_key = KeyPair::generate().unwrap().public();
        let code = PairingCode::new(secret, *not_its_key.as_bytes(), vec![test.server().addr()])
            .unwrap()
            .to_string();
        let dir = test.phone_dir("phone");
        let paired = pairs(&code, &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::SomebodyElse));
        assert!(!dir.join("pairing").exists(), "unpaired");
        // Nothing reached that server on a stream: no pairing connection
        // was handed to its pairing code, and its offer is untouched.
        assert_eq!(test.server().pairings(), 0);
        assert!(spiegelbild_server::list(&test.layout).unwrap().is_empty());
        assert!(
            spiegelbild_server::is_pairing_open(&test.layout, std::time::SystemTime::now())
                .unwrap()
        );
        test.stop().await;
    });
}

#[test]
fn a_pairing_connection_that_sends_nothing_or_half_a_request_is_closed_after_its_time() {
    run(async {
        let mut test = Test::new("pairing-silent");
        test.offer("anna", "phone");
        // The 10 seconds shortened to one; a real wait.
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(1),
            ..Default::default()
        });
        let keys = KeyPair::generate().unwrap();
        let silent = raw_pairing(&test, &keys).await.expect("admitted");
        let saw = within_15s("the close", silent.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::TIMED_OUT), "{saw:?}");
        let mut half = raw_pairing(&test, &keys).await.expect("admitted");
        half.send.write_all(&request([1; 16])[..5]).await.unwrap();
        let saw = within_15s("the close", half.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::TIMED_OUT), "{saw:?}");
        // Nothing was looked up: the offer is open.
        assert!(spiegelbild_server::list(&test.layout).unwrap().is_empty());
        test.stop().await;
    });
}

#[test]
fn a_paired_record_survives_a_restart_and_a_key_without_a_record_pairs_anew_with_the_same_key() {
    run(async {
        let mut test = Test::new("pairing-restart");
        let phone_secret = test.offer("anna", "phone");
        let tablet_secret = test.offer("anna", "tablet");
        test.serve();
        let phone = test.phone_dir("phone");
        pairs(&test.code(&phone_secret), &phone)
            .await
            .expect("paired");
        // A new instance of the library over the same directory: `syncs`
        // reads the key and the record afresh.
        syncs(&test, &phone, 8, &DeviceId::new("anna", "phone")).await;
        // A crash between the key and the record: a key and no record.
        let tablet = test.phone_dir("tablet");
        let key = Identity::load_or_make(&tablet).unwrap().public();
        assert!(!tablet.join("pairing").exists());
        pairs(&test.code(&tablet_secret), &tablet)
            .await
            .expect("paired anew");
        assert_eq!(Identity::load_or_make(&tablet).unwrap().public(), key);
        assert_eq!(
            on_the_disk(&test, &key).await,
            DeviceId::new("anna", "tablet")
        );
        syncs(&test, &tablet, 9, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

// ---- the decisions around the brief --------------------------------------

#[test]
fn a_device_already_paired_is_told_so_and_sends_nothing() {
    run(async {
        let mut test = Test::new("pairing-already");
        let first = test.offer("anna", "phone");
        let second = test.offer("anna", "tablet");
        test.serve();
        let dir = test.phone_dir("phone");
        pairs(&test.code(&first), &dir).await.expect("paired");
        let handed = test.server().pairings();
        let again = pairs(&test.code(&second), &dir).await;
        assert_eq!(again.err(), Some(PairingFailed::AlreadyPaired));
        assert_eq!(test.server().pairings(), handed, "nothing sent");
        // The record is the first pairing's.
        assert!(
            matches!(status(&dir), Status::Paired(Names::Known { device, .. }) if device == "phone")
        );
        test.stop().await;
    });
}

#[test]
fn a_mistyped_code_is_told_from_the_parser_and_nothing_is_made() {
    run(async {
        let dir = fresh_dir("pairing-mistyped");
        let paired = pairs("SB1-ABCDE-FGHJK", &dir).await;
        assert!(
            matches!(paired, Err(PairingFailed::BadCode(_))),
            "{paired:?}"
        );
        let sentence = paired.err().unwrap().to_string();
        assert!(sentence.contains("code"), "{sentence}");
        assert!(!dir.join("pairing").exists());
    });
}

#[test]
fn no_address_that_answers_is_unreachable_after_the_connect_deadline() {
    run(async {
        let dir = fresh_dir("pairing-unreachable");
        let key = KeyPair::generate().unwrap().public();
        let code = PairingCode::new(
            Secret::new([3; 16]),
            *key.as_bytes(),
            vec![silent_address(), silent_address()],
        )
        .unwrap()
        .to_string();
        let settings = Settings {
            connect_within: Duration::from_millis(500),
            ..Settings::default()
        };
        let paired = within("the pairing", pair(&code, &dir, settings)).await;
        assert_eq!(paired.err(), Some(PairingFailed::Unreachable));
    });
}

#[test]
fn the_ipv6_addresses_of_a_code_are_tried_first() {
    run(async {
        let mut test = Test::new("pairing-ipv6-first");
        let secret = test.offer("anna", "phone");
        test.serve_at("[::1]:0".parse().unwrap(), Default::default());
        // An IPv4 address before it in the code, where somebody else
        // listens and counts what comes.
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        stranger.set_nonblocking(true).unwrap();
        let server = test.server();
        let code = PairingCode::new(
            secret,
            *server.key().as_bytes(),
            vec![stranger.local_addr().unwrap(), server.addr()],
        )
        .unwrap()
        .to_string();
        let record = pairs(&code, &test.phone_dir("phone"))
            .await
            .expect("paired");
        assert_eq!(record.person(), Some("anna"));
        let mut buf = [0u8; 2048];
        assert!(
            stranger.recv_from(&mut buf).is_err(),
            "the IPv4 address was tried first"
        );
        // The record keeps them IPv6 first too.
        assert!(record.addresses()[0].is_ipv6(), "{:?}", record.addresses());
        test.stop().await;
    });
}

#[test]
fn at_most_four_pairings_at_once_and_one_more_is_busy() {
    run(async {
        let mut test = Test::new("pairing-busy");
        let secret = test.offer("anna", "phone");
        // Every test comes from one address.
        test.serve_with(spiegelbild_server::Settings {
            pairings_per_address: 4,
            ..Default::default()
        });
        // Four look-ups that wait for the registry's lock.
        let lock = hold_registry(&test);
        let mut held = Vec::new();
        for n in 0..4u8 {
            let keys = KeyPair::generate().unwrap();
            let mut link = raw_pairing(&test, &keys).await.expect("admitted");
            link.send.write_all(&request([0x50 + n; 16])).await.unwrap();
            held.push(link);
        }
        within("the four look-ups", async {
            while test.server().pairings() < 4 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let paired = pairs(&test.code(&secret), &test.phone_dir("phone")).await;
        assert_eq!(paired.err(), Some(PairingFailed::Busy));
        drop(lock);
        drop(held);
        test.stop().await;
    });
}

#[test]
fn an_answer_lost_is_settled_by_the_next_pairing_with_any_code_of_its_server_and_the_device_syncs()
{
    run(async {
        let mut test = Test::new("pairing-lost-then-pair");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(2),
            ..Default::default()
        });
        let dir = test.phone_dir("phone");
        answer_lost(&test, &secret, &dir).await;
        let handed = test.server().pairings();
        let any = code_of(&test.server().key(), test.server().addr());
        let record = settles(&any, &dir).await;
        assert!(!record.is_pending());
        assert_eq!((record.person(), record.device()), (None, None));
        assert_eq!(record.server(), test.server().key());
        assert_eq!(test.server().pairings(), handed, "no second look-up");
        syncs(&test, &dir, 20, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn an_answer_lost_is_settled_by_a_sync_connection_by_the_record() {
    run(async {
        let mut test = Test::new("pairing-lost-then-sync");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(2),
            ..Default::default()
        });
        let dir = test.phone_dir("phone");
        answer_lost(&test, &secret, &dir).await;
        let handed = test.server().pairings();
        syncs(&test, &dir, 21, &DeviceId::new("anna", "phone")).await;
        assert_eq!(status(&dir), Status::Paired(Names::Unknown), "settled");
        assert_eq!(test.server().pairings(), handed, "no second look-up");
        test.stop().await;
    });
}

#[test]
fn a_pending_record_the_server_did_not_pair_is_deleted_and_a_new_code_pairs() {
    run(async {
        let mut test = Test::new("pairing-pending-refused");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        // A sync connection by it is refused, and the pending record goes.
        let refused = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(refused.err(), Some(Closed::EarlierPairingRefused));
        assert!(!dir.join("pairing").exists(), "deleted");
        assert_eq!(key_in(&dir), None, "the key went with it");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let sent = key_in(&dir).unwrap();
        // So does `pair`, which goes on with the new code, under a new key.
        let record = pairs(&test.code(&secret), &dir).await.expect("paired");
        assert_ne!(key_in(&dir).unwrap(), sent, "a new key");
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        syncs(&test, &dir, 22, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn a_refused_settlement_whose_files_cannot_be_removed_is_a_fault_of_storage_and_not_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    run(async {
        let mut test = Test::new("pairing-pending-refused-kept");
        test.serve();
        let dir = test.phone_dir("phone");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        // The directory, its lock file there, may not be written: the key
        // and the record cannot be removed.
        fs::write(dir.join("pairing.lock"), b"").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(dir.join("probe"), b"").is_ok() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            eprintln!("skipped: this user writes a directory at mode 0500");
            test.stop().await;
            return;
        }
        let refused = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        // Not told that key and record were removed: they are there.
        let why = refused.err().expect("not connected");
        assert!(matches!(why, Closed::Storage(_)), "{why:?}");
        assert_eq!(status(&dir), Status::Pending, "kept");
        test.stop().await;
    });
}

#[test]
fn a_crash_between_paired_and_the_record_is_settled_the_same_way() {
    run(async {
        let mut test = Test::new("pairing-crash-after-paired");
        let dir = test.phone_dir("phone");
        // The server paired the key; the phone kept only its pending record.
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x77; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        test.serve();
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let any = code_of(&test.server().key(), test.server().addr());
        let record = settles(&any, &dir).await;
        assert!(!record.is_pending());
        assert_eq!(test.server().pairings(), 0, "no look-up");
        syncs(&test, &dir, 23, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn a_pending_record_whose_server_cannot_be_reached_stays_and_says_so() {
    run(async {
        let dir = fresh_dir("pairing-pending-unreachable");
        let key = KeyPair::generate().unwrap().public();
        pending_by_hand(&dir, &key, silent_address());
        let settings = Settings {
            connect_within: Duration::from_millis(500),
            ..Settings::default()
        };
        let paired = within(
            "the pairing",
            pair(&code_of(&key, silent_address()), &dir, settings),
        )
        .await;
        let failed = paired.err().unwrap();
        assert!(
            matches!(
                failed,
                PairingFailed::Unsettled(SettleFailed::Unreachable(_))
            ),
            "{failed:?}"
        );
        let sentence = failed.to_string();
        assert!(sentence.contains("not settled"), "{sentence}");
        assert!(sentence.contains("could not be reached"), "{sentence}");
        // A server that cannot be reached now is not gone for good: try
        // again, or check it; a code of another server pairs at once.
        assert!(sentence.contains("try again"), "{sentence}");
        assert!(!sentence.contains("gone for good"), "{sentence}");
        assert_eq!(status(&dir), Status::Pending);
    });
}

#[test]
fn forget_then_pair_makes_a_new_key_and_pairs_as_a_new_device() {
    run(async {
        let mut test = Test::new("pairing-forget");
        let phone = test.offer("anna", "phone");
        let tablet = test.offer("anna", "tablet");
        test.serve();
        let dir = test.phone_dir("phone");
        pairs(&test.code(&phone), &dir).await.expect("paired");
        let old = Identity::load_or_make(&dir).unwrap().public();
        forget(&dir, Settings::default()).await.unwrap();
        assert!(!dir.join("pairing").exists());
        assert!(!dir.join("device.key").exists());
        let record = pairs(&test.code(&tablet), &dir).await.expect("paired anew");
        assert_eq!(record.device(), Some("tablet"));
        let new = Identity::load_or_make(&dir).unwrap().public();
        assert_ne!(new, old);
        assert_eq!(
            on_the_disk(&test, &new).await,
            DeviceId::new("anna", "tablet")
        );
        syncs(&test, &dir, 24, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

#[test]
fn a_leftover_part_file_with_a_wider_mode_leaves_the_record_at_0600() {
    run(async {
        let mut test = Test::new("pairing-part-mode");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        Identity::load_or_make(&dir).unwrap();
        let part = dir.join(".pairing.part");
        fs::write(&part, b"left over\n").unwrap();
        fs::set_permissions(&part, fs::Permissions::from_mode(0o644)).unwrap();
        pairs(&test.code(&secret), &dir).await.expect("paired");
        let mode = fs::metadata(dir.join("pairing"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        test.stop().await;
    });
}

#[test]
fn a_record_with_an_empty_name_is_no_record_and_a_valid_code_pairs_over_it() {
    run(async {
        let mut test = Test::new("pairing-empty-name");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let old = Identity::load_or_make(&dir).unwrap().public();
        let key = KeyPair::generate().unwrap().public();
        fs::write(
            dir.join("pairing"),
            format!("server {key}\naddress 127.0.0.1:1\nperson \ndevice phone\n"),
        )
        .unwrap();
        assert_eq!(status(&dir), Status::PairWithCode);
        let record = pairs(&test.code(&secret), &dir).await.expect("paired anew");
        assert_eq!(record.device(), Some("phone"));
        assert_ne!(key_in(&dir), Some(old), "a new key");
        syncs(&test, &dir, 52, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn the_look_up_uses_the_servers_clock() {
    run(async {
        let mut test = Test::new("pairing-look-up-clock");
        let now = std::time::SystemTime::now();
        // Two offers nine minutes apart: the first ends one minute after
        // the real now, the second is open for nine more.
        let first = Secret::new([0x31; 16]);
        let second = Secret::new([0x32; 16]);
        let nine = Duration::from_secs(9 * 60);
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &first, now - nine).unwrap();
        spiegelbild_server::enrol(&test.layout, "anna", "tablet", &second, now).unwrap();
        test.serve();
        // On the test's clock, past the first's end; the second keeps
        // pairing open, so the gate lets the device in.
        test.later_by(2 * 60);
        let handed = test.server().pairings();
        let paired = pairs(&test.code(&first), &test.phone_dir("phone")).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        assert_eq!(test.server().pairings(), handed + 1, "the look-up said so");
        assert!(spiegelbild_server::list(&test.layout).unwrap().is_empty());
        test.stop().await;
    });
}

#[test]
fn one_pairing_place_per_address_by_default() {
    run(async {
        let mut test = Test::new("pairing-per-address");
        let secret = test.offer("anna", "phone");
        test.serve();
        let lock = hold_registry(&test);
        let keys = KeyPair::generate().unwrap();
        let mut held = raw_pairing(&test, &keys).await.expect("admitted");
        held.send.write_all(&request([0x41; 16])).await.unwrap();
        within("the look-up", async {
            while test.server().pairings() < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        // From the same address, while the first holds its place.
        let paired = pairs(&test.code(&secret), &test.phone_dir("phone")).await;
        assert_eq!(paired.err(), Some(PairingFailed::Busy));
        drop(lock);
        drop(held);
        test.stop().await;
    });
}

#[test]
fn a_server_that_stops_during_a_pairing_ends_it_with_its_reason_and_the_record_stays_pending() {
    run(async {
        let mut test = Test::new("pairing-server-stops");
        let secret = test.offer("anna", "phone");
        test.serve();
        let lock = hold_registry(&test);
        let code = test.code(&secret);
        let dir = test.phone_dir("phone");
        let pairing = {
            let dir = dir.clone();
            tokio::spawn(async move { pair(&code, &dir, Settings::default()).await })
        };
        within("the look-up", async {
            while test.server().pairings() < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let server = test.server.take().unwrap();
        let stopping = tokio::spawn(server.stop());
        let paired = within("the pairing's end", pairing).await.unwrap();
        drop(lock);
        within("the server to stop", stopping).await.unwrap();
        assert_eq!(
            paired.err(),
            Some(PairingFailed::Ended("the server stops".into()))
        );
        assert_eq!(status(&dir), Status::Pending, "kept");
    });
}

#[test]
fn look_ups_that_outlive_their_connections_keep_their_places() {
    run(async {
        let mut test = Test::new("pairing-look-ups-kept");
        let secret = test.offer("anna", "phone");
        // Long enough for the pairing at the end on a slow machine.
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(5),
            pairings_per_address: 4,
            ..Default::default()
        });
        let lock = hold_registry(&test);
        let mut links = Vec::new();
        for n in 0..4u8 {
            let keys = KeyPair::generate().unwrap();
            let mut link = raw_pairing(&test, &keys).await.expect("admitted");
            link.send.write_all(&request([0x60 + n; 16])).await.unwrap();
            links.push(link);
        }
        for link in &links {
            let saw = within("the close", link.connection.closed()).await;
            assert_eq!(app_code(&saw), Some(close::TIMED_OUT), "{saw:?}");
        }
        // Their connections are closed; their look-ups wait on.
        let dir = test.phone_dir("phone");
        let paired = pairs(&test.code(&secret), &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::Busy));
        // Let go, the look-ups end (four wrong secrets, one short of the
        // limit) and give their places back.
        drop(lock);
        let record = within("a place again", async {
            loop {
                match pair(&test.code(&secret), &dir, Settings::default()).await {
                    Err(PairingFailed::Busy) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    other => return other,
                }
            }
        })
        .await
        .expect("paired");
        let Paired::New(record) = record else {
            panic!("an earlier pairing settled: {record:?}")
        };
        assert_eq!(record.device(), Some("phone"));
        test.stop().await;
    });
}

#[test]
fn a_record_that_is_no_record_is_paired_over_by_a_valid_code() {
    run(async {
        let mut test = Test::new("pairing-bad-record");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let old = Identity::load_or_make(&dir).unwrap().public();
        fs::write(dir.join("pairing"), b"server nonsense\n").unwrap();
        assert_eq!(status(&dir), Status::PairWithCode);
        let record = pairs(&test.code(&secret), &dir).await.expect("paired anew");
        assert_eq!(record.device(), Some("phone"));
        assert_ne!(key_in(&dir), Some(old), "a new key");
        assert_eq!(
            status(&dir),
            Status::Paired(Names::Known {
                person: "anna".into(),
                device: "phone".into()
            })
        );
        test.stop().await;
    });
}

// ---- after the second review ---------------------------------------------

#[test]
fn a_retry_while_the_late_look_up_waits_pairs_later_under_a_new_key_and_syncs() {
    run(async {
        let mut test = Test::new("pairing-retry-while-held");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(2),
            ..Default::default()
        });
        let dir = test.phone_dir("phone");
        let lock = hold_registry(&test);
        let timed_out = pairs(&test.code(&secret), &dir).await;
        assert_eq!(timed_out.err(), Some(PairingFailed::TimedOut));
        let sent = key_in(&dir).expect("the key that went out");
        // A retry while the look-up still waits: its settling connection
        // is refused (not paired yet), and the key that went out is not
        // used again. The new attempt finds the server's place for this
        // address taken by the waiting look-up.
        let retry = pairs(&test.code(&secret), &dir).await;
        assert_eq!(retry.err(), Some(PairingFailed::Busy));
        assert_ne!(key_in(&dir), Some(sent), "the key that went out is gone");
        // The operator's command lets go: the late look-up pairs the old key.
        drop(lock);
        assert_eq!(
            on_the_disk(&test, &sent).await,
            DeviceId::new("anna", "phone")
        );
        // A new code pairs the device, under a key never sent before.
        let again = test.offer("anna", "tablet");
        test.pairing_seen(true).await;
        let record = pairs(&test.code(&again), &dir).await.expect("paired");
        assert_eq!(record.device(), Some("tablet"));
        let new = key_in(&dir).unwrap();
        assert_ne!(new, sent);
        assert_eq!(
            on_the_disk(&test, &new).await,
            DeviceId::new("anna", "tablet")
        );
        syncs(&test, &dir, 30, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

#[test]
fn a_revoked_key_with_a_pending_record_pairs_anew_under_a_new_key() {
    run(async {
        let mut test = Test::new("pairing-revoked-pending");
        let dir = test.phone_dir("phone");
        let old = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x78; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &old, now).unwrap();
        spiegelbild_server::revoke(&test.layout, "anna", "phone").unwrap();
        let tablet = test.offer("anna", "tablet");
        test.serve();
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let record = pairs(&test.code(&tablet), &dir).await.expect("paired");
        assert_eq!(record.device(), Some("tablet"));
        let new = key_in(&dir).unwrap();
        assert_ne!(new, old);
        syncs(&test, &dir, 31, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

#[test]
fn a_no_such_offer_answer_takes_the_key_that_went_out_with_it() {
    run(async {
        let mut test = Test::new("pairing-no-such-offer-key");
        let _open = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let wrong = PairingCode::new(
            Secret::new([0xAB; 16]),
            *test.server().key().as_bytes(),
            vec![test.server().addr()],
        )
        .unwrap()
        .to_string();
        let paired = pairs(&wrong, &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        assert_eq!(key_in(&dir), None, "the key that went out is gone");
        assert!(!dir.join("pairing").exists());
        test.stop().await;
    });
}

#[test]
fn a_key_never_sent_is_kept_when_the_pairing_is_refused_before_the_request() {
    run(async {
        let mut test = Test::new("pairing-refused-before-request");
        test.serve();
        let dir = test.phone_dir("phone");
        let key = Identity::load_or_make(&dir).unwrap().public();
        let paired = pairs(&test.code(&Secret::new([9; 16])), &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        assert_eq!(key_in(&dir), Some(key), "never sent: kept");
        assert!(!dir.join("pairing").exists());
        test.stop().await;
    });
}

#[test]
fn a_record_without_its_key_is_removed_too() {
    run(async {
        let mut test = Test::new("pairing-record-without-key");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        fs::remove_file(dir.join("device.key")).unwrap();
        let none = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(none.err(), Some(Closed::NotPaired));
        assert!(!dir.join("pairing").exists(), "removed");
        assert_eq!(key_in(&dir), None, "no key made");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        fs::remove_file(dir.join("device.key")).unwrap();
        let record = pairs(&test.code(&secret), &dir).await.expect("paired");
        assert_eq!(record.device(), Some("phone"));
        test.stop().await;
    });
}

#[test]
fn a_mistyped_code_is_told_as_mistyped_whatever_is_pending() {
    run(async {
        let dir = fresh_dir("pairing-mistyped-pending");
        let key = KeyPair::generate().unwrap().public();
        pending_by_hand(&dir, &key, silent_address());
        let paired = pairs("SB1-ABCDE-FGHJK", &dir).await;
        assert!(
            matches!(paired, Err(PairingFailed::BadCode(_))),
            "{paired:?}"
        );
        assert_eq!(status(&dir), Status::Pending, "untouched");
    });
}

#[test]
fn connect_paired_without_a_record_makes_no_key_and_a_bad_record_has_its_own_reason() {
    run(async {
        let dir = fresh_dir("pairing-connect-no-record");
        let none = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(none.err(), Some(Closed::NotPaired));
        assert!(!dir.join("device.key").exists(), "no key made");
        Identity::load_or_make(&dir).unwrap();
        fs::write(dir.join("pairing"), b"server nonsense\n").unwrap();
        let bad = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(bad.err(), Some(Closed::BadRecord));
    });
}

#[test]
fn forget_removes_the_part_files_of_the_key_and_the_record() {
    let dir = fresh_dir("pairing-forget-parts");
    Identity::load_or_make(&dir).unwrap();
    let key_part = dir.join("device.key.999999.0.part");
    let record_part = dir.join(".pairing.999999.0.part");
    fs::write(&key_part, b"half a key").unwrap();
    fs::write(&record_part, b"half a record").unwrap();
    fs::write(dir.join(".pairing.part"), b"an old part").unwrap();
    run(async { forget(&dir, Settings::default()).await.unwrap() });
    // The directory's lock file stays: removing it would let a second
    // locker lock another file of the same name.
    let left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != "pairing.lock")
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_busy_settlement_keeps_the_pending_record() {
    run(async {
        let mut test = Test::new("pairing-settle-busy");
        let dir = test.phone_dir("phone");
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x79; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        let other = test.device("ben", "phone");
        test.serve_with(spiegelbild_server::Settings {
            most_connections: 1,
            ..Default::default()
        });
        // Another device holds the one place.
        let holding = test.connect(&other, Files::new(&[])).await;
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let any = code_of(&test.server().key(), test.server().addr());
        let paired = pairs(&any, &dir).await;
        let failed = paired.err().unwrap();
        assert_eq!(failed, PairingFailed::Unsettled(SettleFailed::Busy));
        let sentence = failed.to_string();
        assert!(sentence.contains("busy"), "{sentence}");
        // A server that cannot be reached now is not gone for good: try
        // again, or check it; a code of another server pairs at once.
        assert!(sentence.contains("try again"), "{sentence}");
        assert!(!sentence.contains("gone for good"), "{sentence}");
        assert_eq!(status(&dir), Status::Pending, "kept");
        assert_eq!(key_in(&dir), Some(key), "kept");
        close(holding).await;
        test.stop().await;
    });
}

#[test]
fn a_settlement_the_server_fails_keeps_the_pending_record() {
    run(async {
        let mut test = Test::new("pairing-settle-fault");
        let dir = test.phone_dir("phone");
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x7A; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        // The registry is read at the start and then no more: the snapshot
        // goes stale, and a paired key is told of the server's fault.
        test.serve_with(spiegelbild_server::Settings {
            read_registry_for: Some(Duration::from_millis(1)),
            ..Default::default()
        });
        loop {
            match within("the stale note", test.notes.recv()).await {
                Some(spiegelbild_server::Note::RegistryStale) => break,
                Some(_) => {}
                None => panic!("the notes ended"),
            }
        }
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let any = code_of(&test.server().key(), test.server().addr());
        let paired = pairs(&any, &dir).await;
        let failed = paired.err().unwrap();
        assert!(
            matches!(
                failed,
                PairingFailed::Unsettled(SettleFailed::ServerFault(_))
            ),
            "{failed:?}"
        );
        assert_eq!(status(&dir), Status::Pending, "kept");
        assert_eq!(key_in(&dir), Some(key), "kept");
        test.stop().await;
    });
}

#[test]
fn a_settlement_against_a_device_file_the_server_cannot_read_keeps_the_key_and_the_record() {
    run(async {
        let mut test = Test::new("pairing-settle-unreadable");
        let dir = test.phone_dir("phone");
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x7B; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        // The server knows the device, and then cannot read its file.
        test.serve();
        let file = test
            .layout
            .registry()
            .join("devices")
            .join("anna")
            .join("phone");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&file).is_ok() {
            eprintln!("skipped: a file of mode 000 can still be read by this user");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            test.stop().await;
            return;
        }
        loop {
            match within("the unreadable note", test.notes.recv()).await {
                Some(spiegelbild_server::Note::RegistryUnreadable(_)) => break,
                Some(_) => {}
                None => panic!("the notes ended"),
            }
        }
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        // Short: refused, the key would go and the code be tried at its
        // address, where nothing answers.
        let settings = Settings {
            connect_within: Duration::from_millis(500),
            ..Settings::default()
        };
        let any = code_of(&test.server().key(), test.server().addr());
        let paired = within("the pairing", pair(&any, &dir, settings)).await;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let failed = paired.err().unwrap();
        assert!(
            matches!(
                failed,
                PairingFailed::Unsettled(SettleFailed::ServerFault(_))
            ),
            "{failed:?}"
        );
        assert_eq!(status(&dir), Status::Pending, "kept");
        assert_eq!(key_in(&dir), Some(key), "kept");
        test.stop().await;
    });
}

#[test]
fn a_pairings_per_address_of_none_is_held_at_one() {
    run(async {
        let mut test = Test::new("pairing-per-address-zero");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairings_per_address: 0,
            ..Default::default()
        });
        let record = pairs(&test.code(&secret), &test.phone_dir("phone"))
            .await
            .expect("paired");
        assert_eq!(record.device(), Some("phone"));
        test.stop().await;
    });
}

// ---- after the third review ----------------------------------------------

#[test]
fn two_pairings_at_once_with_one_code_pair_one_device_and_the_other_is_told_already_paired() {
    run(async {
        let mut test = Test::new("pairing-double-tap");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let code = test.code(&secret);
        // Two taps: two tasks on the one runtime, the second started while
        // the first is in flight.
        let tap = || {
            let (code, dir) = (code.clone(), dir.clone());
            tokio::spawn(async move { pair(&code, &dir, Settings::default()).await })
        };
        let (first, second) = (tap(), tap());
        let first = within("the first pairing", first).await.unwrap();
        let second = within("the second pairing", second).await.unwrap();
        let mut outcomes = [first, second];
        outcomes.sort_by_key(|outcome| outcome.is_err());
        let [paired, other] = outcomes;
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
        assert_eq!(other, Err(PairingFailed::AlreadyPaired));
        assert_eq!(spiegelbild_server::list(&test.layout).unwrap().len(), 1);
        let key = key_in(&dir).expect("a key");
        assert_eq!(
            on_the_disk(&test, &key).await,
            DeviceId::new("anna", "phone")
        );
        assert!(matches!(status(&dir), Status::Paired(_)));
        syncs(&test, &dir, 40, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn a_sync_connection_started_while_a_pairing_is_in_flight_leaves_its_key_and_syncs_after() {
    run(async {
        let mut test = Test::new("pairing-sync-beside");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let lock = hold_registry(&test);
        let pairing = tokio::spawn({
            let code = test.code(&secret);
            let dir = dir.clone();
            async move { pair(&code, &dir, Settings::default()).await }
        });
        // The request is in: its look-up waits for the registry's lock.
        within("the pairing connection", async {
            while test.server().pairings() < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let sent = key_in(&dir).expect("the key that went out");
        let beside = within(
            "the connection beside",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(beside.err(), Some(Closed::PairingUnderWay));
        assert_eq!(key_in(&dir), Some(sent), "the key that went out stays");
        drop(lock);
        let paired = within("the pairing", pairing).await.unwrap();
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
        assert_eq!(key_in(&dir), Some(sent));
        syncs(&test, &dir, 41, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn settling_where_another_server_answers_now_says_so() {
    run(async {
        let mut test = Test::new("pairing-settle-other-server");
        test.serve();
        let dir = test.phone_dir("phone");
        let old_server = KeyPair::generate().unwrap().public();
        pending_by_hand(&dir, &old_server, test.server().addr());
        let paired = pairs(&code_of(&old_server, test.server().addr()), &dir).await;
        let failed = paired.err().unwrap();
        assert_eq!(failed, PairingFailed::Unsettled(SettleFailed::NotTheServer));
        let sentence = failed.to_string();
        // The same code meets the same answer: no code is offered, the
        // network is what to check.
        assert_eq!(
            sentence,
            "Something else answers at the server's addresses, so the earlier pairing could \
             not be checked. Check that this phone is in the right network, then try again."
        );
        assert_eq!(failed.way_on(), WayOn::TryAgain);
        assert_eq!(status(&dir), Status::Pending, "kept");
        test.stop().await;
    });
}

#[test]
fn a_key_file_that_cannot_be_used_is_replaced_by_a_new_key_when_a_valid_code_pairs() {
    run(async {
        let mut test = Test::new("pairing-bad-key");
        let first = test.offer("anna", "phone");
        let second = test.offer("anna", "tablet");
        test.serve();
        // One that holds no whole key.
        let cut = test.phone_dir("cut");
        fs::create_dir_all(&cut).unwrap();
        fs::write(cut.join("device.key"), b"half a key").unwrap();
        fs::set_permissions(cut.join("device.key"), fs::Permissions::from_mode(0o600)).unwrap();
        // One that others may read.
        let open = test.phone_dir("open");
        let old = Identity::load_or_make(&open).unwrap().public();
        fs::set_permissions(open.join("device.key"), fs::Permissions::from_mode(0o644)).unwrap();
        let record = pairs(&test.code(&first), &cut).await.expect("paired anew");
        assert_eq!(record.device(), Some("phone"));
        let record = pairs(&test.code(&second), &open)
            .await
            .expect("paired anew");
        assert_eq!(record.device(), Some("tablet"));
        assert_ne!(key_in(&open), Some(old), "a new key");
        let mode = fs::metadata(open.join("device.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        syncs(&test, &cut, 53, &DeviceId::new("anna", "phone")).await;
        syncs(&test, &open, 54, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

#[test]
fn a_pairings_per_address_above_the_places_is_held_at_four() {
    // The four places in all bound it as well, so no mutation of the
    // upper end of the hold can make this red: it guards that a large
    // setting breaks nothing.
    run(async {
        let mut test = Test::new("pairing-per-address-many");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairings_per_address: usize::MAX,
            ..Default::default()
        });
        let lock = hold_registry(&test);
        let mut held = Vec::new();
        for n in 0..4u8 {
            let keys = KeyPair::generate().unwrap();
            let mut link = raw_pairing(&test, &keys).await.expect("admitted");
            link.send.write_all(&request([0x60 + n; 16])).await.unwrap();
            held.push(link);
        }
        within("the four look-ups", async {
            while test.server().pairings() < 4 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let paired = pairs(&test.code(&secret), &test.phone_dir("phone")).await;
        assert_eq!(paired.err(), Some(PairingFailed::Busy));
        drop(lock);
        drop(held);
        test.stop().await;
    });
}

#[test]
fn a_full_record_without_its_key_is_removed_too() {
    run(async {
        let mut test = Test::new("pairing-full-record-without-key");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("pairing"),
            format!(
                "server {}\naddress {}\nperson anna\ndevice phone\n",
                test.server().key(),
                test.server().addr()
            ),
        )
        .unwrap();
        let none = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(none.err(), Some(Closed::NotPaired));
        assert!(!dir.join("pairing").exists(), "removed");
        assert_eq!(key_in(&dir), None, "no key made");
        let record = pairs(&test.code(&secret), &dir).await.expect("paired");
        assert_eq!(record.device(), Some("phone"));
        test.stop().await;
    });
}

// ---- after the fourth review ---------------------------------------------

/// Whether another holds the device directory's lock now.
fn directory_held(dir: &Path) -> bool {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("pairing.lock"))
        .unwrap();
    match file.try_lock() {
        Ok(()) => false,
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(error)) => panic!("{error}"),
    }
}

#[test]
fn forget_waits_behind_a_pairing_in_flight_and_then_removes_what_it_made() {
    run(async {
        let mut test = Test::new("pairing-forget-behind-pair");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let lock = hold_registry(&test);
        let pairing = tokio::spawn({
            let (code, dir) = (test.code(&secret), dir.clone());
            async move { pair(&code, &dir, Settings::default()).await }
        });
        within("the pairing connection", async {
            while test.server().pairings() < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let forgetting = tokio::spawn({
            let dir = dir.clone();
            async move { forget(&dir, Settings::default()).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!forgetting.is_finished(), "forget waits for the pairing");
        assert!(key_in(&dir).is_some(), "the key stays meanwhile");
        assert_eq!(status(&dir), Status::Pending);
        drop(lock);
        let paired = within("the pairing", pairing).await.unwrap();
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
        within("the forget", forgetting).await.unwrap().unwrap();
        assert_eq!(key_in(&dir), None);
        assert!(!dir.join("pairing").exists());
        test.stop().await;
    });
}

#[test]
fn a_pairing_waits_behind_a_settlement_in_flight_and_finds_it_settled() {
    run(async {
        let mut test = Test::new("pairing-behind-settlement");
        let dir = test.phone_dir("phone");
        // The server paired the key; the phone kept only its pending
        // record, whose first address no longer answers: the settlement
        // spends `connect_within` there before it reaches the server (a
        // server slow to admit, made of a silent address).
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x7B; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        test.serve();
        fs::write(
            dir.join("pairing"),
            format!(
                "pending\nserver {}\naddress {}\naddress {}\n",
                test.server().key(),
                silent_address(),
                test.server().addr()
            ),
        )
        .unwrap();
        let settings = Settings {
            connect_within: Duration::from_secs(6),
            ..Settings::default()
        };
        let settling = tokio::spawn({
            let dir = dir.clone();
            async move { connect_paired(&dir, Files::new(&[]), settings).await }
        });
        // The settlement holds the directory from its start to its end, and
        // spends 6 s at the silent address. Waiting for that is waiting on
        // the lock itself; a code that let go before settling is seen by
        // the outcome, so the wait gives up after 2 s and goes on.
        let started = std::time::Instant::now();
        while !directory_held(&dir) && started.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let paired = within("the pairing", pair(&any_code(), &dir, settings)).await;
        // It waited, and found the record the settlement wrote.
        assert_eq!(paired, Err(PairingFailed::AlreadyPaired));
        let connection = within("the settlement", settling).await.unwrap();
        close(connection.expect("settled and connected")).await;
        assert!(matches!(status(&dir), Status::Paired(_)));
        assert_eq!(key_in(&dir), Some(key));
        test.stop().await;
    });
}

#[test]
fn a_key_file_the_app_may_not_read_and_a_directory_it_may_not_write_are_storage() {
    use std::os::unix::fs::PermissionsExt as _;
    run(async {
        // A key file at mode 0000: an error of permission, which says
        // nothing about the key; it is kept.
        let locked = fresh_dir("pairing-key-0000");
        Identity::load_or_make(&locked).unwrap();
        let key = locked.join("device.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&key).is_ok() {
            eprintln!("skipped: this user reads a file at mode 0000");
            return;
        }
        let paired = pairs(&any_code(), &locked).await;
        assert!(
            matches!(paired, Err(PairingFailed::Storage(_))),
            "{paired:?}"
        );
        assert!(key.exists(), "kept");
        let failed = paired.err().unwrap();
        let sentence = failed.to_string();
        assert!(!sentence.contains("free some space"), "{sentence}");
        assert!(sentence.contains("the key this app keeps"), "{sentence}");
        assert!(
            sentence
                .to_lowercase()
                .contains("check the phone's storage"),
            "{sentence}"
        );
        // Trying again does not help while it stays so: removing the
        // pairing does.
        assert!(
            sentence.ends_with(
                "If this stays so, remove the pairing in the app and pair again with a \
                 pairing code."
            ),
            "{sentence}"
        );
        assert_eq!(failed.way_on(), WayOn::RemovePairing);
        // A directory, its lock file there, that the app may not write: no
        // key can be made. That may pass: the same step later.
        let read_only = fresh_dir("pairing-dir-read-only");
        fs::write(read_only.join("pairing.lock"), b"").unwrap();
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o500)).unwrap();
        let paired = pairs(&any_code(), &read_only).await;
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            matches!(paired, Err(PairingFailed::Storage(_))),
            "{paired:?}"
        );
        assert_eq!(paired.err().unwrap().way_on(), WayOn::TryAgain);
    });
}

#[test]
fn a_record_the_app_may_not_read_is_kept_says_to_remove_the_pairing_and_forget_removes_it() {
    run(async {
        let dir = fresh_dir("pairing-record-0000");
        Identity::load_or_make(&dir).unwrap();
        let record = dir.join("pairing");
        let server = KeyPair::generate().unwrap().public();
        fs::write(
            &record,
            format!("server {server}\naddress 127.0.0.1:9\nperson anna\ndevice phone\n"),
        )
        .unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&record).is_ok() {
            eprintln!("skipped: this user reads a file at mode 0000");
            return;
        }
        let paired = pairs(&any_code(), &dir).await;
        let failed = paired.expect_err("not paired");
        assert!(matches!(failed, PairingFailed::Storage(_)), "{failed:?}");
        assert_eq!(failed.way_on(), WayOn::RemovePairing, "{failed}");
        let sentence = failed.to_string();
        assert!(
            sentence.contains("the pairing kept on this phone"),
            "{sentence}"
        );
        assert!(!sentence.to_lowercase().contains("try again"), "{sentence}");
        assert!(record.exists(), "kept");
        // The way on: the pairing removed, key and record.
        within("forget", forget(&dir, Settings::default()))
            .await
            .expect("forgotten");
        assert!(!record.exists(), "the record is removed");
        assert!(!dir.join("device.key").exists(), "the key is removed");
    });
}

#[test]
fn the_sentence_of_a_pairing_under_way_says_what_holds_it() {
    let sentence = Closed::PairingUnderWay.to_string();
    assert!(sentence.contains("being changed or checked"), "{sentence}");
    assert!(sentence.contains("nothing was sent"), "{sentence}");
}

#[test]
fn a_pairing_connection_that_sends_what_is_no_request_is_closed_with_the_error_in_words() {
    run(async {
        let mut test = Test::new("pairing-garbage-words");
        test.offer("anna", "phone");
        test.serve();
        let keys = KeyPair::generate().unwrap();
        let mut link = raw_pairing(&test, &keys).await.expect("admitted");
        // A message of a type no version knows, with an empty body.
        link.send.write_all(&[0x7f, 0x00]).await.unwrap();
        let saw = within_15s("the close", link.connection.closed()).await;
        assert_eq!(app_code(&saw), Some(close::PROTOCOL), "{saw:?}");
        let quinn::ConnectionError::ApplicationClosed(closed) = &saw else {
            panic!("{saw:?}");
        };
        assert_eq!(
            String::from_utf8_lossy(&closed.reason),
            spiegelbild_wire::ProtocolError::UnknownType(0x7f).to_string()
        );
        test.stop().await;
    });
}

// ---- an interrupted pairing can always be gone on from (ARCH_D15) --------

#[test]
fn a_pending_phone_whose_device_file_the_server_never_could_read_keeps_its_key_and_record() {
    run(async {
        let mut test = Test::new("pairing-unreadable-from-the-start");
        let dir = test.phone_dir("phone");
        let key = Identity::load_or_make(&dir).unwrap().public();
        let secret = Secret::new([0x7C; 16]);
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, &key, now).unwrap();
        // The server never reads the device's file: unreadable from the
        // start.
        let file = test
            .layout
            .registry()
            .join("devices")
            .join("anna")
            .join("phone");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&file).is_ok() {
            eprintln!("skipped: a file of mode 000 can still be read by this user");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            return;
        }
        test.serve();
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let settled = within(
            "the settlement",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        let why = settled.err();
        assert!(matches!(why, Some(Closed::ServerFault(_))), "{why:?}");
        assert_eq!(status(&dir), Status::Pending, "kept");
        assert_eq!(key_in(&dir), Some(key), "kept");
        // Another key, unknown to the server, is told of the fault too:
        // it may be the device whose file cannot be read.
        let stranger = test.unpaired("ben", "phone");
        let other = within(
            "the connection",
            spiegelbild_client::connect(
                &stranger,
                test.server().key(),
                test.server().addr(),
                Files::new(&[]),
                Settings::default(),
            ),
        )
        .await;
        let why = other.err();
        assert!(matches!(why, Some(Closed::ServerFault(_))), "{why:?}");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        test.stop().await;
    });
}

#[test]
fn a_pending_record_of_a_server_that_does_not_answer_does_not_block_a_code_of_another_server() {
    run(async {
        let mut test = Test::new("pairing-pending-other-server");
        let secret = test.offer("anna", "phone");
        test.serve();
        let dir = test.phone_dir("phone");
        let old_server = KeyPair::generate().unwrap().public();
        pending_by_hand(&dir, &old_server, silent_address());
        let sent = key_in(&dir).unwrap();
        // Settling at the silent address would take this long.
        let settings = Settings {
            connect_within: Duration::from_secs(10),
            ..Settings::default()
        };
        let started = std::time::Instant::now();
        let paired = within("the pairing", pair(&test.code(&secret), &dir, settings)).await;
        let took = started.elapsed();
        let Ok(Paired::New(record)) = paired else {
            panic!("not paired with the new code: {paired:?}");
        };
        assert!(took < settings.connect_within, "waited {took:?}");
        assert_eq!(record.device(), Some("phone"));
        assert_ne!(key_in(&dir), Some(sent), "a new key");
        syncs(&test, &dir, 50, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

#[test]
fn a_pending_record_whose_server_moved_is_settled_at_the_address_of_a_new_code_of_it() {
    run(async {
        let mut test = Test::new("pairing-pending-server-moved");
        let secret = test.offer("anna", "phone");
        test.serve_with(spiegelbild_server::Settings {
            pairing_within: Duration::from_secs(2),
            ..Default::default()
        });
        let dir = test.phone_dir("phone");
        answer_lost(&test, &secret, &dir).await;
        // The record's address no longer answers: the server moved.
        let gone = silent_address();
        fs::write(
            dir.join("pairing"),
            format!("pending\nserver {}\naddress {gone}\n", test.server().key()),
        )
        .unwrap();
        let again = test.offer("anna", "tablet");
        let settings = Settings {
            connect_within: Duration::from_secs(5),
            ..Settings::default()
        };
        let paired = within("the pairing", pair(&test.code(&again), &dir, settings)).await;
        let Ok(Paired::Earlier(record)) = paired else {
            panic!("the earlier pairing not settled: {paired:?}");
        };
        assert!(!record.is_pending());
        assert_eq!(record.addresses(), [test.server().addr()], "what worked");
        assert_eq!(status(&dir), Status::Paired(Names::Unknown));
        let kept = fs::read_to_string(dir.join("pairing")).unwrap();
        assert!(
            kept.contains(&format!("address {}\n", test.server().addr()))
                && !kept.contains(&gone.to_string()),
            "{kept}"
        );
        syncs(&test, &dir, 51, &DeviceId::new("anna", "phone")).await;
        test.stop().await;
    });
}

/// A full record of the server of `test`, written by hand, and a key cut
/// short beside it: the key damaged after the pairing.
fn paired_with_a_cut_key(test: &Test, dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("pairing"),
        format!(
            "server {}\naddress {}\nperson anna\ndevice phone\n",
            test.server().key(),
            test.server().addr()
        ),
    )
    .unwrap();
    fs::write(dir.join("device.key"), b"half a key").unwrap();
    fs::set_permissions(dir.join("device.key"), fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn a_full_record_whose_key_is_damaged_is_not_already_paired_and_a_valid_code_pairs() {
    run(async {
        let mut test = Test::new("pairing-full-cut-key");
        let secret = test.offer("anna", "tablet");
        test.serve();
        let dir = test.phone_dir("phone");
        paired_with_a_cut_key(&test, &dir);
        let record = pairs(&test.code(&secret), &dir).await.expect("paired anew");
        assert_eq!(record.device(), Some("tablet"));
        syncs(&test, &dir, 55, &DeviceId::new("anna", "tablet")).await;
        test.stop().await;
    });
}

#[test]
fn a_full_record_whose_key_is_damaged_is_told_as_broken_and_left_not_paired() {
    run(async {
        let mut test = Test::new("pairing-full-cut-key-connect");
        test.serve();
        let dir = test.phone_dir("phone");
        paired_with_a_cut_key(&test, &dir);
        let broken = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(broken.err(), Some(Closed::PairingBroken));
        let sentence = Closed::PairingBroken.to_string();
        assert!(sentence.contains("broken"), "{sentence}");
        assert!(
            sentence
                .to_lowercase()
                .contains("pair it again with a pairing code"),
            "{sentence}"
        );
        assert!(!sentence.contains("settings"), "{sentence}");
        // The offer it paired with is used up: the operator makes a new
        // code.
        assert!(sentence.contains("whoever runs the server"), "{sentence}");
        assert_eq!(Closed::PairingBroken.way_on(), WayOn::AskOperator);
        // The screen shows the truth: not paired.
        assert!(!dir.join("pairing").exists());
        assert_eq!(key_in(&dir), None);
        let again = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await;
        assert_eq!(again.err(), Some(Closed::NotPaired));
        test.stop().await;
    });
}

#[test]
fn pair_and_forget_behind_a_holder_that_does_not_let_go_give_up_after_their_bound() {
    run(async {
        let dir = fresh_dir("pairing-held-for-ever");
        // Another part of the app holds the directory and does not let go.
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("pairing.lock"))
            .unwrap();
        holder.lock().unwrap();
        let settings = Settings {
            wait_for_directory: Duration::from_millis(500),
            ..Settings::default()
        };
        let paired = within("the pairing", pair(&any_code(), &dir, settings)).await;
        assert_eq!(paired.err(), Some(PairingFailed::PairingUnderWay));
        let forgot = within("the forget", forget(&dir, settings)).await;
        assert_eq!(forgot.err(), Some(ForgetFailed::PairingUnderWay));
        let sentence = ForgetFailed::PairingUnderWay.to_string();
        assert!(
            sentence.contains("the pairing was not removed"),
            "{sentence}"
        );
        let sentence = PairingFailed::PairingUnderWay.to_string();
        assert!(
            sentence.contains("still busy with the pairing"),
            "{sentence}"
        );
        assert!(
            sentence.contains("close the app and open it again"),
            "{sentence}"
        );
        drop(holder);
    });
}

#[test]
fn a_key_a_connection_may_not_read_is_told_in_one_sentence_with_one_advice() {
    run(async {
        let dir = fresh_dir("connect-key-0000");
        Identity::load_or_make(&dir).unwrap();
        let server = KeyPair::generate().unwrap().public();
        fs::write(
            dir.join("pairing"),
            format!("server {server}\naddress 127.0.0.1:9\nperson anna\ndevice phone\n"),
        )
        .unwrap();
        let key = dir.join("device.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&key).is_ok() {
            eprintln!("skipped: this user reads a file at mode 0000");
            return;
        }
        let why = within(
            "the connection",
            connect_paired(&dir, Files::new(&[]), Settings::default()),
        )
        .await
        .err()
        .expect("not connected");
        let sentence = why.to_string();
        // No sentence inside another.
        assert!(!sentence.contains(": This"), "{sentence}");
        assert!(!sentence.contains(".."), "{sentence}");
        // One advice, the one that helps: the pairing removed.
        assert!(!sentence.contains("settings"), "{sentence}");
        assert!(!sentence.to_lowercase().contains("try again"), "{sentence}");
        assert_eq!(why.way_on(), WayOn::RemovePairing, "{sentence}");
        assert!(key.exists() && dir.join("pairing").exists(), "kept");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    });
}

#[test]
fn a_refused_phone_is_told_that_another_phone_may_have_taken_its_place() {
    let sentence = Closed::Refused.to_string();
    assert!(
        sentence.contains("or another phone took its place under its name"),
        "{sentence}"
    );
}
