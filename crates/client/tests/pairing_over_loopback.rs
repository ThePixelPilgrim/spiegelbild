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
    Closed, Identity, PairingFailed, Record, Settings, connect_paired, forget, pair,
};
use spiegelbild_transport::{
    ConnectFailed, Connected, DeviceEnd, KeyPair, Protocol, PublicKey, quinn,
};
use spiegelbild_wire::{PairingCode, PairingMessage, Secret, close};

/// Pairs the device in `dir` with `code`, within the test's wait.
async fn pairs(code: &str, dir: &Path) -> Result<Record, PairingFailed> {
    within("the pairing", pair(code, dir, Settings::default())).await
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
            if let Some(device) = spiegelbild_server::who_is(&test.layout, key.as_bytes()).unwrap()
            {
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

/// Leaves the device in `dir` paired on the server and not on the phone:
/// the look-up waits on the registry's lock past the deadline, then pairs.
async fn answer_lost(test: &Test, secret: &Secret, dir: &Path) {
    let lock = hold_registry(test);
    let paired = pairs(&test.code(secret), dir).await;
    assert_eq!(paired.err(), Some(PairingFailed::TimedOut));
    let record = Record::load(dir).unwrap().expect("a pending record");
    assert!(record.is_pending(), "{record:?}");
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
        assert!(Record::load(&tablet).unwrap().is_none(), "unpaired");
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
        assert!(Record::load(&dir).unwrap().is_none(), "unpaired");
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
            assert!(Record::load(&dir).unwrap().is_none(), "unpaired");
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
        assert!(Record::load(&dir).unwrap().is_none(), "unpaired");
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
        assert!(Record::load(&tablet).unwrap().is_none());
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
        assert_eq!(Record::load(&dir).unwrap().unwrap().device(), Some("phone"));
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
        assert!(Record::load(&dir).unwrap().is_none());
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
fn an_answer_lost_is_settled_by_the_next_pairing_with_any_code_and_the_device_syncs() {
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
        let record = pairs(&any_code(), &dir).await.expect("settled as paired");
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
        let record = Record::load(&dir).unwrap().unwrap();
        assert!(!record.is_pending(), "settled: {record:?}");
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
        assert_eq!(refused.err(), Some(Closed::Refused));
        assert!(Record::load(&dir).unwrap().is_none(), "deleted");
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        // So does `pair`, which goes on with the new code.
        let record = pairs(&test.code(&secret), &dir).await.expect("paired");
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        syncs(&test, &dir, 22, &DeviceId::new("anna", "phone")).await;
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
        let secret = [0x77; 16];
        let now = std::time::SystemTime::now();
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &secret, now).unwrap();
        spiegelbild_server::pair(&test.layout, &secret, key.as_bytes(), now).unwrap();
        test.serve();
        pending_by_hand(&dir, &test.server().key(), test.server().addr());
        let record = pairs(&any_code(), &dir).await.expect("settled as paired");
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
        let paired = within("the pairing", pair(&any_code(), &dir, settings)).await;
        assert_eq!(paired.err(), Some(PairingFailed::Unsettled));
        let sentence = PairingFailed::Unsettled.to_string();
        assert!(sentence.contains("not settled"), "{sentence}");
        assert!(Record::load(&dir).unwrap().unwrap().is_pending());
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
        forget(&dir).unwrap();
        assert!(Record::load(&dir).unwrap().is_none());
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
fn a_record_with_an_empty_name_is_no_record_and_has_a_reason_of_its_own() {
    run(async {
        let dir = fresh_dir("pairing-empty-name");
        Identity::load_or_make(&dir).unwrap();
        let key = KeyPair::generate().unwrap().public();
        fs::write(
            dir.join("pairing"),
            format!("server {key}\naddress 127.0.0.1:1\nperson \ndevice phone\n"),
        )
        .unwrap();
        assert!(Record::load(&dir).is_err());
        let paired = pairs(&any_code(), &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::BadRecord));
        let sentence = PairingFailed::BadRecord.to_string();
        assert!(!sentence.contains("space"), "{sentence}");
        assert!(sentence.to_lowercase().contains("remove"), "{sentence}");
    });
}

#[test]
fn the_look_up_uses_the_servers_clock() {
    run(async {
        let mut test = Test::new("pairing-look-up-clock");
        let now = std::time::SystemTime::now();
        // Two offers nine minutes apart: the first ends one minute after
        // the real now, the second is open for nine more.
        let first = [0x31; 16];
        let second = [0x32; 16];
        let nine = Duration::from_secs(9 * 60);
        spiegelbild_server::enrol(&test.layout, "anna", "phone", &first, now - nine).unwrap();
        spiegelbild_server::enrol(&test.layout, "anna", "tablet", &second, now).unwrap();
        test.serve();
        // On the test's clock, past the first's end; the second keeps
        // pairing open, so the gate lets the device in.
        test.later_by(2 * 60);
        let handed = test.server().pairings();
        let paired = pairs(&test.code(&Secret::new(first)), &test.phone_dir("phone")).await;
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
        assert_eq!(record.device(), Some("phone"));
        test.stop().await;
    });
}

#[test]
fn a_record_that_cannot_be_read_is_an_error_and_never_paired_over() {
    run(async {
        let dir = fresh_dir("pairing-bad-record");
        Identity::load_or_make(&dir).unwrap();
        fs::write(dir.join("pairing"), b"server nonsense\n").unwrap();
        assert!(Record::load(&dir).is_err());
        let key = KeyPair::generate().unwrap().public();
        let code = PairingCode::new(
            Secret::new([4; 16]),
            *key.as_bytes(),
            vec![silent_address()],
        )
        .unwrap()
        .to_string();
        let paired = pairs(&code, &dir).await;
        assert_eq!(paired.err(), Some(PairingFailed::BadRecord));
        assert_eq!(fs::read(dir.join("pairing")).unwrap(), b"server nonsense\n");
    });
}
