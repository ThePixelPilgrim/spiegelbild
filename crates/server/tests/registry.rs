mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_server::{
    Device, Meanwhile, Pairing, RegistryError, Standing, Void, enrol, enrol_again, is_pairing_open,
    list, list_readable, pair, revoke, who_is,
};
use spiegelbild_transport::PublicKey;
use spiegelbild_wire::Secret;

const SECRET: Secret = Secret::new([7; 16]);
const OTHER_SECRET: Secret = Secret::new([8; 16]);

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

const T: u64 = 1_800_000_000;

fn archive(name: &str) -> (std::path::PathBuf, Layout) {
    let root = common::fresh_dir(name);
    let layout = Layout::open(&root).unwrap();
    (root, layout)
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// --- enrol ---------------------------------------------------------------

#[test]
fn an_enrolment_opens_an_offer_for_ten_minutes() {
    let (root, layout) = archive("registry-enrol-opens");

    let ends = enrol(&layout, "anna", "Pixel 8", &SECRET, at(T)).unwrap();

    assert_eq!(ends, at(T + 600));
    assert!(is_pairing_open(&layout, at(T)).unwrap());
    assert!(is_pairing_open(&layout, at(T + 599)).unwrap());
    assert!(!is_pairing_open(&layout, at(T + 600)).unwrap());
    let offers = root.join(".spiegelbild/registry/offers");
    assert_eq!(files_in(&offers).len(), 1, "one file per offer");
}

#[test]
fn an_offer_is_plain_text_that_holds_the_hash_of_its_secret_and_not_the_secret() {
    let (root, layout) = archive("registry-offer-text");
    enrol(&layout, "anna", "Pixel 8", &SECRET, at(T)).unwrap();

    let offers = root.join(".spiegelbild/registry/offers");
    let name = &files_in(&offers)[0];
    let text = fs::read_to_string(offers.join(name)).unwrap();

    let hash = common::content_hash(SECRET.expose()).to_hex();
    assert!(text.contains(&hash), "{text}");
    assert!(text.lines().any(|line| line == "person anna"), "{text}");
    assert!(text.lines().any(|line| line == "device Pixel 8"), "{text}");
    assert!(
        text.lines().any(|line| line == format!("ends {}", T + 600)),
        "{text}"
    );
    let raw: String = SECRET.expose().iter().map(|b| format!("{b:02x}")).collect();
    assert!(!text.contains(&raw), "the secret itself is on the disk");
}

#[test]
fn what_the_registry_writes_is_for_the_server_alone() {
    let (root, layout) = archive("registry-modes");
    enrol(&layout, "anna", "Pixel 8", &SECRET, at(T)).unwrap();

    let registry = root.join(".spiegelbild/registry");
    assert_eq!(mode(&registry), 0o700);
    assert_eq!(mode(&registry.join("offers")), 0o700);
    assert_eq!(mode(&registry.join("lock")), 0o600);
    for name in files_in(&registry.join("offers")) {
        assert_eq!(mode(&registry.join("offers").join(name)), 0o600);
    }
}

#[test]
fn no_offer_is_no_pairing() {
    let (root, layout) = archive("registry-nothing-open");

    assert!(!is_pairing_open(&layout, at(T)).unwrap());
    assert!(
        !root.join(".spiegelbild/registry").exists(),
        "a read made the registry"
    );
}

#[test]
fn an_empty_name_is_refused() {
    let (_root, layout) = archive("registry-empty-name");

    for (person, device, what) in [("", "Pixel", "person"), ("anna", "", "device")] {
        match enrol(&layout, person, device, &SECRET, at(T)) {
            Err(RegistryError::EmptyName { what: said }) => assert_eq!(said, what),
            other => panic!("{person:?} {device:?}: {other:?}"),
        }
    }
    assert!(!is_pairing_open(&layout, at(T)).unwrap());
}

#[test]
fn a_name_the_cleaning_would_change_is_refused_with_the_form_to_use() {
    let (_root, layout) = archive("registry-unclean-name");

    for (person, device, what, cleaned) in [
        ("anna/bob", "Pixel", "person", "anna_bob"),
        (".anna", "Pixel", "person", "_.anna"),
        ("anna", " Pixel ", "device", "Pixel"),
        ("anna", "a\nb", "device", "a_b"),
    ] {
        match enrol(&layout, person, device, &SECRET, at(T)) {
            Err(error @ RegistryError::NotClean { .. }) => {
                let RegistryError::NotClean {
                    what: said,
                    cleaned: form,
                    ..
                } = &error
                else {
                    unreachable!()
                };
                assert_eq!(*said, what);
                assert_eq!(form, cleaned);
                assert!(
                    error.to_string().contains(&format!("\"{cleaned}\"")),
                    "the operator is told the form to use: {error}"
                );
            }
            other => panic!("{person:?} {device:?}: {other:?}"),
        }
    }
    assert!(!is_pairing_open(&layout, at(T)).unwrap());
}

#[test]
fn a_name_with_a_character_that_reorders_or_hides_text_is_refused_without_it() {
    let (_root, layout) = archive("registry-format-characters");

    for hidden in [
        '\u{061C}', '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2060}', '\u{2069}',
        '\u{FEFF}',
    ] {
        let device = format!("Pi{hidden}xel");
        match enrol(&layout, "anna", &device, &SECRET, at(T)) {
            Err(RegistryError::NotClean { what, cleaned, .. }) => {
                assert_eq!((what, cleaned.as_str()), ("device", "Pixel"), "{hidden:?}");
            }
            other => panic!("{hidden:?}: {other:?}"),
        }
        let person = format!("{hidden}anna");
        match enrol(&layout, &person, "Pixel", &SECRET, at(T)) {
            Err(RegistryError::NotClean { what, cleaned, .. }) => {
                assert_eq!((what, cleaned.as_str()), ("person", "anna"), "{hidden:?}");
            }
            other => panic!("{hidden:?}: {other:?}"),
        }
    }
    assert!(!is_pairing_open(&layout, at(T)).unwrap());
}

#[test]
fn every_format_character_that_can_be_listed_and_the_line_separators_are_refused() {
    let (_root, layout) = archive("registry-format-characters-all");
    // One of each group of general category Cf, and U+2028 and U+2029.
    for hidden in [
        '\u{00AD}',
        '\u{0603}',
        '\u{061C}',
        '\u{06DD}',
        '\u{070F}',
        '\u{180E}',
        '\u{200D}',
        '\u{202C}',
        '\u{2062}',
        '\u{206D}',
        '\u{FEFF}',
        '\u{FFFA}',
        '\u{E0001}',
        '\u{E0041}',
        '\u{2028}',
        '\u{2029}',
    ] {
        let device = format!("Pi{hidden}xel");
        match enrol(&layout, "anna", &device, &SECRET, at(T)) {
            Err(RegistryError::NotClean { what, cleaned, .. }) => {
                assert_eq!((what, cleaned.as_str()), ("device", "Pixel"), "{hidden:?}");
            }
            other => panic!("{hidden:?}: {other:?}"),
        }
    }
    // Emoji joined by U+200D are refused too, with the form to use.
    match enrol(
        &layout,
        "anna",
        "\u{1F469}\u{200D}\u{1F4BB}",
        &SECRET,
        at(T),
    ) {
        Err(RegistryError::NotClean { cleaned, .. }) => {
            assert_eq!(cleaned, "\u{1F469}\u{1F4BB}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!is_pairing_open(&layout, at(T)).unwrap());
}

#[test]
fn no_sentence_of_the_registry_begins_with_a_name() {
    let (_root, layout) = archive("registry-sentences");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &PublicKey::from_bytes([1; 32]), at(T)).unwrap();
    let errors = [
        enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T)).unwrap_err(),
        revoke(&layout, "anna", "ghost").unwrap_err(),
    ];
    for error in errors {
        let text = error.to_string();
        assert!(text.starts_with("the "), "{text}");
        assert!(text.contains("\"anna\""), "{text}");
    }
}

#[test]
fn a_name_longer_than_a_file_name_is_refused() {
    let (_root, layout) = archive("registry-long-name");
    let long = "a".repeat(256);

    match enrol(&layout, &long, "Pixel", &SECRET, at(T)) {
        Err(RegistryError::TooLong {
            what: "person",
            len: 256,
        }) => {}
        other => panic!("{other:?}"),
    }
    match enrol(&layout, "anna", &long, &SECRET, at(T)) {
        Err(RegistryError::TooLong {
            what: "device",
            len: 256,
        }) => {}
        other => panic!("{other:?}"),
    }
    enrol(&layout, "anna", &"a".repeat(255), &SECRET, at(T)).unwrap();
}

#[test]
fn a_name_with_an_open_offer_is_refused() {
    let (_root, layout) = archive("registry-offer-open");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();

    match enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 1)) {
        Err(RegistryError::OfferOpen { person, device }) => {
            assert_eq!((person.as_str(), device.as_str()), ("anna", "Pixel"));
        }
        other => panic!("{other:?}"),
    }
    // Another name of the same person, or the same name of another person.
    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 1)).unwrap();
    enrol(&layout, "bob", "Pixel", &Secret::new([9; 16]), at(T + 1)).unwrap();
}

#[test]
fn an_expired_offer_is_cleared_away_by_the_next_enrolment() {
    let (root, layout) = archive("registry-enrol-clears");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();

    let ends = enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 600)).unwrap();

    assert_eq!(ends, at(T + 1200));
    let offers = root.join(".spiegelbild/registry/offers");
    let names = files_in(&offers);
    assert_eq!(names.len(), 1, "{names:?}");
    let text = fs::read_to_string(offers.join(&names[0])).unwrap();
    assert!(text.contains(&format!("ends {}", T + 1200)), "{text}");
}

// --- pair, who is, list --------------------------------------------------

const KEY: PublicKey = PublicKey::from_bytes([0xa1; 32]);
const OTHER_KEY: PublicKey = PublicKey::from_bytes([0xb2; 32]);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_count(root: &Path) -> String {
    fs::read_to_string(root.join(".spiegelbild/registry/wrong")).unwrap()
}

#[test]
fn the_right_secret_pairs_the_device_once_and_for_good() {
    let (root, layout) = archive("registry-pairs");
    enrol(&layout, "anna", "Pixel 8", &SECRET, at(T)).unwrap();

    let paired = pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap();

    let anna = DeviceId::new("anna", "Pixel 8");
    assert_eq!(paired, Pairing::Paired(anna.clone()));
    let file = root.join(".spiegelbild/registry/devices/anna/Pixel 8");
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        format!("key {}\n", hex(KEY.as_bytes()))
    );
    assert!(files_in(&root.join(".spiegelbild/registry/offers")).is_empty());
    assert_eq!(read_count(&root), "0\n");
    assert!(!is_pairing_open(&layout, at(T + 1)).unwrap());
    assert_eq!(
        who_is(&layout, &KEY).unwrap(),
        Some(Device {
            id: anna,
            key: KEY,
            standing: Standing::Paired
        })
    );
    assert_eq!(who_is(&layout, &OTHER_KEY).unwrap(), None);

    // The offer is used up: neither another key nor the same one pairs again.
    assert_eq!(
        pair(&layout, &SECRET, &OTHER_KEY, at(T + 2)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 2)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(who_is(&layout, &OTHER_KEY).unwrap(), None);
}

#[test]
fn a_device_is_written_for_the_server_alone() {
    let (root, layout) = archive("registry-device-modes");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap();

    let registry = root.join(".spiegelbild/registry");
    assert_eq!(mode(&registry.join("devices")), 0o700);
    assert_eq!(mode(&registry.join("devices/anna")), 0o700);
    assert_eq!(mode(&registry.join("devices/anna/Pixel")), 0o600);
    assert_eq!(mode(&registry.join("wrong")), 0o600);
}

#[test]
fn a_paired_name_is_not_given_again() {
    let (_root, layout) = archive("registry-name-taken");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap();

    match enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 2)) {
        Err(RegistryError::NameTaken { person, device }) => {
            assert_eq!((person.as_str(), device.as_str()), ("anna", "Pixel"));
        }
        other => panic!("{other:?}"),
    }
    assert!(!is_pairing_open(&layout, at(T + 2)).unwrap());
}

#[test]
fn a_key_paired_as_one_device_does_not_pair_as_another() {
    let (_root, layout) = archive("registry-key-taken");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap();
    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 2)).unwrap();

    assert_eq!(
        pair(&layout, &OTHER_SECRET, &KEY, at(T + 3)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(
        who_is(&layout, &KEY).unwrap().unwrap().id,
        DeviceId::new("anna", "Pixel")
    );
    assert_eq!(list(&layout).unwrap().len(), 1);
}

#[test]
fn the_list_holds_every_device_by_person_and_name() {
    let (_root, layout) = archive("registry-list");
    let devices = [
        ("bob", "Phone", [3u8; 16], [0x33u8; 32]),
        ("anna", "Tablet", [2; 16], [0x22; 32]),
        ("anna", "Pixel", [1; 16], [0x11; 32]),
    ];
    for (person, device, secret, key) in devices {
        let secret = Secret::new(secret);
        enrol(&layout, person, device, &secret, at(T)).unwrap();
        pair(&layout, &secret, &PublicKey::from_bytes(key), at(T + 1)).unwrap();
    }

    let listed: Vec<(String, String, [u8; 32], bool)> = list(&layout)
        .unwrap()
        .into_iter()
        .map(|d| {
            (
                d.id.person().to_string(),
                d.id.device().to_string(),
                *d.key.as_bytes(),
                d.standing == Standing::Revoked,
            )
        })
        .collect();

    assert_eq!(
        listed,
        vec![
            ("anna".into(), "Pixel".into(), [0x11; 32], false),
            ("anna".into(), "Tablet".into(), [0x22; 32], false),
            ("bob".into(), "Phone".into(), [0x33; 32], false),
        ]
    );
}

// --- wrong secrets, ended offers, crashes, two writers at once -----------

fn offers_of(root: &Path) -> Vec<String> {
    files_in(&root.join(".spiegelbild/registry/offers"))
}

#[test]
fn a_wrong_secret_is_counted_and_leaves_the_offer_open() {
    let (root, layout) = archive("registry-wrong-once");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    let before = offers_of(&root);

    assert_eq!(
        pair(&layout, &OTHER_SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::NoSuchOffer
    );

    assert_eq!(read_count(&root), "1\n");
    assert_eq!(offers_of(&root), before);
    assert!(is_pairing_open(&layout, at(T + 1)).unwrap());
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
}

#[test]
fn the_fifth_wrong_secret_voids_every_offer() {
    let (root, layout) = archive("registry-wrong-five");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    enrol(&layout, "bob", "Phone", &Secret::new([9; 16]), at(T)).unwrap();

    for wrong in 1..=4u8 {
        pair(&layout, &Secret::new([wrong; 16]), &OTHER_KEY, at(T + 1)).unwrap();
        assert!(
            is_pairing_open(&layout, at(T + 1)).unwrap(),
            "after {wrong}"
        );
    }
    assert_eq!(offers_of(&root).len(), 2);
    pair(&layout, &Secret::new([5; 16]), &OTHER_KEY, at(T + 1)).unwrap();

    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
    assert!(!is_pairing_open(&layout, at(T + 1)).unwrap());
    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 2)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
}

#[test]
fn a_pairing_sets_the_count_of_wrong_secrets_back_to_zero() {
    let (root, layout) = archive("registry-wrong-reset");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    for wrong in 1..=4u8 {
        pair(&layout, &Secret::new([wrong; 16]), &OTHER_KEY, at(T + 1)).unwrap();
    }
    assert_eq!(read_count(&root), "4\n");

    pair(&layout, &SECRET, &KEY, at(T + 2)).unwrap();
    assert_eq!(read_count(&root), "0\n");

    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 3)).unwrap();
    for wrong in 1..=4u8 {
        pair(&layout, &Secret::new([wrong; 16]), &OTHER_KEY, at(T + 4)).unwrap();
    }
    assert!(is_pairing_open(&layout, at(T + 4)).unwrap());
}

#[test]
fn an_ended_offer_does_not_pair_and_is_gone_afterwards() {
    let (root, layout) = archive("registry-ended");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();

    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 600)).unwrap(),
        Pairing::NoSuchOffer
    );

    assert!(offers_of(&root).is_empty());
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
    assert!(list(&layout).unwrap().is_empty());
}

/// Every way to "no such offer" leaves behind what a wrong secret leaves: the
/// count one higher, and pairing open or closed as before the try.
#[test]
fn no_such_offer_is_told_and_left_alike() {
    type Case = fn(&Layout);
    let cases: [(&str, Case); 4] = [
        ("wrong", |layout| {
            enrol(layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
            assert_eq!(
                pair(layout, &OTHER_SECRET, &KEY, at(T + 1)).unwrap(),
                Pairing::NoSuchOffer
            );
        }),
        ("used", |layout| {
            enrol(layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
            pair(layout, &SECRET, &OTHER_KEY, at(T)).unwrap();
            enrol(layout, "anna", "Tablet", &Secret::new([9; 16]), at(T)).unwrap();
            assert_eq!(
                pair(layout, &SECRET, &KEY, at(T + 1)).unwrap(),
                Pairing::NoSuchOffer
            );
        }),
        ("ended", |layout| {
            enrol(layout, "anna", "Pixel", &SECRET, at(T - 600)).unwrap();
            enrol(layout, "anna", "Tablet", &Secret::new([9; 16]), at(T)).unwrap();
            assert_eq!(
                pair(layout, &SECRET, &KEY, at(T + 1)).unwrap(),
                Pairing::NoSuchOffer
            );
        }),
        ("key taken", |layout| {
            enrol(layout, "anna", "Pixel", &Secret::new([9; 16]), at(T)).unwrap();
            pair(layout, &Secret::new([9; 16]), &KEY, at(T)).unwrap();
            enrol(layout, "anna", "Tablet", &SECRET, at(T)).unwrap();
            assert_eq!(
                pair(layout, &SECRET, &KEY, at(T + 1)).unwrap(),
                Pairing::NoSuchOffer
            );
        }),
    ];
    for (name, case) in cases {
        let (root, layout) = archive(&format!("registry-alike-{}", name.replace(' ', "-")));
        case(&layout);
        assert_eq!(read_count(&root), "1\n", "{name}");
        assert!(is_pairing_open(&layout, at(T + 1)).unwrap(), "{name}");
    }
}

/// A crash after the device's file was written and before its offer was
/// removed, made by hand.
fn crashed_after_writing_the_device(name: &str) -> (std::path::PathBuf, Layout) {
    let (root, layout) = archive(name);
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    let person = root.join(".spiegelbild/registry/devices/anna");
    fs::create_dir_all(&person).unwrap();
    fs::write(
        person.join("Pixel"),
        format!("key {}\n", hex(KEY.as_bytes())),
    )
    .unwrap();
    (root, layout)
}

#[test]
fn after_a_crash_the_offer_pairs_the_same_key_again_to_the_same_answer() {
    let (root, layout) = crashed_after_writing_the_device("registry-crash-same-key");

    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::Paired(DeviceId::new("anna", "Pixel"))
    );
    assert!(offers_of(&root).is_empty());
    assert_eq!(read_count(&root), "0\n");
    assert_eq!(list(&layout).unwrap().len(), 1);
}

#[test]
fn after_a_crash_the_offer_pairs_no_other_key() {
    let (root, layout) = crashed_after_writing_the_device("registry-crash-other-key");

    assert_eq!(
        pair(&layout, &SECRET, &OTHER_KEY, at(T + 1)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(who_is(&layout, &OTHER_KEY).unwrap(), None);
    assert_eq!(who_is(&layout, &KEY).unwrap().unwrap().key, KEY);
    assert_eq!(read_count(&root), "1\n");
}

#[test]
fn two_pairings_with_one_secret_at_once_pair_one_device() {
    for round in 0..20 {
        let (_root, layout) = archive(&format!("registry-race-pair-{round}"));
        enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
        let layout = &layout;
        let barrier = std::sync::Barrier::new(2);
        let barrier = &barrier;
        let answers: Vec<Pairing> = std::thread::scope(|scope| {
            [KEY, OTHER_KEY]
                .map(|key| {
                    scope.spawn(move || {
                        barrier.wait();
                        pair(layout, &SECRET, &key, at(T + 1)).unwrap()
                    })
                })
                .map(|thread| thread.join().unwrap())
                .into_iter()
                .collect()
        });
        let paired = answers
            .iter()
            .filter(|answer| matches!(answer, Pairing::Paired(_)))
            .count();
        assert_eq!(paired, 1, "round {round}: {answers:?}");
        assert_eq!(list(layout).unwrap().len(), 1, "round {round}");
    }
}

#[test]
fn two_enrolments_of_one_name_at_once_open_one_offer() {
    for round in 0..20 {
        let (root, layout) = archive(&format!("registry-race-enrol-{round}"));
        let layout = &layout;
        let barrier = std::sync::Barrier::new(2);
        let barrier = &barrier;
        let answers: Vec<Result<SystemTime, RegistryError>> = std::thread::scope(|scope| {
            [SECRET, OTHER_SECRET]
                .map(|secret| {
                    scope.spawn(move || {
                        barrier.wait();
                        enrol(layout, "anna", "Pixel", &secret, at(T))
                    })
                })
                .map(|thread| thread.join().unwrap())
                .into_iter()
                .collect()
        });
        let opened = answers.iter().filter(|answer| answer.is_ok()).count();
        assert_eq!(opened, 1, "round {round}: {answers:?}");
        assert!(
            answers
                .iter()
                .any(|answer| matches!(answer, Err(RegistryError::OfferOpen { .. }))),
            "round {round}: {answers:?}"
        );
        assert_eq!(offers_of(&root).len(), 1, "round {round}");
    }
}

#[test]
fn a_read_beside_a_writer_sees_offers_that_go_away_as_gone_and_not_as_an_error() {
    let (_root, layout) = archive("registry-read-beside-writer");
    let layout = &layout;
    let done = std::sync::atomic::AtomicBool::new(false);
    let done = &done;
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut reads = 0u64;
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                is_pairing_open(layout, at(T)).unwrap();
                reads += 1;
            }
            reads
        });
        for round in 0..50u32 {
            let device = format!("Phone {round}");
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&round.to_be_bytes());
            enrol(layout, "anna", &device, &SECRET, at(T)).unwrap();
            pair(layout, &SECRET, &PublicKey::from_bytes(key), at(T)).unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(reader.join().unwrap() > 0);
    });
}

// --- revoke --------------------------------------------------------------

fn paired_anna(name: &str) -> (std::path::PathBuf, Layout) {
    let (root, layout) = archive(name);
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap();
    (root, layout)
}

#[test]
fn a_revoked_device_stays_listed_and_its_file_says_revoked() {
    let (root, layout) = paired_anna("registry-revoke");
    let picture = root.join("devices/anna/Pixel/DCIM/a.jpg");
    fs::create_dir_all(picture.parent().unwrap()).unwrap();
    fs::write(&picture, b"jpeg").unwrap();

    revoke(&layout, "anna", "Pixel").unwrap();

    let file = root.join(".spiegelbild/registry/devices/anna/Pixel");
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        format!("key {}\nrevoked\n", hex(KEY.as_bytes()))
    );
    assert_eq!(mode(&file), 0o600);
    let revoked = Device {
        id: DeviceId::new("anna", "Pixel"),
        key: KEY,
        standing: Standing::Revoked,
    };
    assert_eq!(who_is(&layout, &KEY).unwrap(), Some(revoked.clone()));
    assert_eq!(list(&layout).unwrap(), vec![revoked]);
    assert_eq!(fs::read(&picture).unwrap(), b"jpeg", "the tree stays");
}

#[test]
fn revoking_twice_is_revoking_once() {
    let (root, layout) = paired_anna("registry-revoke-twice");
    revoke(&layout, "anna", "Pixel").unwrap();
    let file = root.join(".spiegelbild/registry/devices/anna/Pixel");
    let once = fs::read_to_string(&file).unwrap();

    revoke(&layout, "anna", "Pixel").unwrap();

    assert_eq!(fs::read_to_string(&file).unwrap(), once);
    assert_eq!(
        who_is(&layout, &KEY).unwrap().unwrap().standing,
        Standing::Revoked
    );
}

#[test]
fn a_revoked_name_is_not_given_again_and_its_key_pairs_as_nothing_else() {
    let (_root, layout) = paired_anna("registry-revoked-name");
    revoke(&layout, "anna", "Pixel").unwrap();

    assert!(matches!(
        enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 2)),
        Err(RegistryError::NameTaken { .. })
    ));
    enrol(&layout, "anna", "Pixel 2", &OTHER_SECRET, at(T + 2)).unwrap();
    assert_eq!(
        pair(&layout, &OTHER_SECRET, &KEY, at(T + 3)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(list(&layout).unwrap().len(), 1);
}

#[test]
fn revoking_an_unknown_device_is_an_error_with_a_sentence() {
    let (root, layout) = paired_anna("registry-revoke-unknown");

    for (person, device) in [
        ("anna", "Tablet"),
        ("bob", "Pixel"),
        ("..", ".."),
        ("anna/..", "x"),
    ] {
        match revoke(&layout, person, device) {
            Err(error @ RegistryError::UnknownDevice { .. }) => {
                assert!(error.to_string().contains(device), "{error}");
            }
            other => panic!("{person:?} {device:?}: {other:?}"),
        }
    }
    assert_eq!(
        files_in(&root.join(".spiegelbild/registry/devices")),
        vec!["anna".to_string()]
    );
    assert_eq!(
        who_is(&layout, &KEY).unwrap().unwrap().standing,
        Standing::Paired
    );
}

// --- a registry that cannot be read --------------------------------------

#[test]
fn a_registry_that_cannot_be_read_is_an_error_and_not_an_unknown_device() {
    let (root, layout) = paired_anna("registry-unreadable");
    let registry = root.join(".spiegelbild/registry");
    let set = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };

    set(&registry.join("devices"), 0o000);
    let readable = fs::read_dir(registry.join("devices")).is_ok();
    let devices = (who_is(&layout, &KEY), list(&layout));
    set(&registry.join("devices"), 0o700);
    if readable {
        eprintln!("skipped: this user reads what mode 000 forbids");
        return;
    }
    assert!(
        matches!(devices.0, Err(RegistryError::Io { .. })),
        "{:?}",
        devices.0
    );
    assert!(
        matches!(devices.1, Err(RegistryError::Io { .. })),
        "{:?}",
        devices.1
    );

    set(&registry, 0o000);
    let open = is_pairing_open(&layout, at(T + 1));
    let revoked = revoke(&layout, "anna", "Pixel");
    let unknown = who_is(&layout, &OTHER_KEY);
    set(&registry, 0o700);
    assert!(matches!(open, Err(RegistryError::Io { .. })), "{open:?}");
    assert!(
        matches!(revoked, Err(RegistryError::Io { .. })),
        "{revoked:?}"
    );
    assert!(
        matches!(unknown, Err(RegistryError::Io { .. })),
        "{unknown:?}"
    );
    assert_eq!(
        who_is(&layout, &KEY).unwrap().unwrap().standing,
        Standing::Paired
    );
}

// --- after review --------------------------------------------------------

fn wrong_tries(layout: &Layout, tries: u8, now: u64) {
    for wrong in 0..tries {
        assert_eq!(
            pair(layout, &Secret::new([100 + wrong; 16]), &OTHER_KEY, at(now)).unwrap(),
            Pairing::NoSuchOffer
        );
    }
}

#[test]
fn a_count_that_is_not_a_number_voids_the_offers_at_the_next_wrong_try() {
    let (root, layout) = archive("registry-count-garbled");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    fs::write(root.join(".spiegelbild/registry/wrong"), b"many\n").unwrap();

    let answer = pair(&layout, &OTHER_SECRET, &KEY, at(T + 1));

    assert!(!matches!(answer, Ok(Pairing::Paired(_))), "{answer:?}");
    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
    assert!(!is_pairing_open(&layout, at(T + 1)).unwrap());
}

#[test]
fn a_count_that_cannot_be_written_voids_the_offers() {
    let (root, layout) = archive("registry-count-unwritable");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    let registry = root.join(".spiegelbild/registry");
    let set = |mode: u32| fs::set_permissions(&registry, fs::Permissions::from_mode(mode)).unwrap();

    set(0o500);
    let writable = fs::write(registry.join(".probe"), b"").is_ok();
    let answer = pair(&layout, &OTHER_SECRET, &KEY, at(T + 1));
    set(0o700);
    if writable {
        eprintln!("skipped: this user writes what mode 500 forbids");
        return;
    }

    assert!(
        matches!(answer, Err(RegistryError::Io { .. })),
        "{answer:?}"
    );
    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
    assert!(!is_pairing_open(&layout, at(T + 1)).unwrap());
}

#[test]
fn a_name_of_the_longest_length_is_enrolled_paired_found_and_revoked() {
    let (_root, layout) = archive("registry-longest-name");
    let device = "d".repeat(255);
    enrol(&layout, &"p".repeat(255), &device, &SECRET, at(T)).unwrap();

    let id = DeviceId::new(&"p".repeat(255), &device);
    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::Paired(id.clone())
    );
    assert_eq!(who_is(&layout, &KEY).unwrap().unwrap().id, id);
    revoke(&layout, &"p".repeat(255), &device).unwrap();
    assert_eq!(
        who_is(&layout, &KEY).unwrap().unwrap().standing,
        Standing::Revoked
    );
}

#[test]
fn a_temporary_file_left_by_a_crash_is_ignored_and_overwritten() {
    let (root, layout) = paired_anna("registry-leftover");
    let registry = root.join(".spiegelbild/registry");
    let leftovers = [
        registry.join(".new"),
        registry.join("offers/.new"),
        registry.join("devices/.new"),
        registry.join("devices/anna/.new"),
    ];
    for leftover in &leftovers {
        fs::write(leftover, b"half a file").unwrap();
    }

    assert_eq!(list(&layout).unwrap().len(), 1);
    assert_eq!(who_is(&layout, &KEY).unwrap().unwrap().key, KEY);
    assert!(!is_pairing_open(&layout, at(T + 1)).unwrap());

    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 2)).unwrap();
    pair(&layout, &OTHER_SECRET, &OTHER_KEY, at(T + 3)).unwrap();
    for leftover in &leftovers[..2] {
        assert!(!leftover.exists(), "{} is left", leftover.display());
    }
    assert!(!registry.join("devices/anna/.new").exists());
    assert_eq!(list(&layout).unwrap().len(), 2);
}

#[test]
fn after_the_offers_were_voided_a_new_offer_has_five_tries_of_its_own() {
    let (root, layout) = archive("registry-count-after-void");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    wrong_tries(&layout, 5, T + 1);
    assert!(offers_of(&root).is_empty());

    enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 2)).unwrap();
    wrong_tries(&layout, 4, T + 3);

    assert_eq!(
        pair(&layout, &OTHER_SECRET, &KEY, at(T + 4)).unwrap(),
        Pairing::Paired(DeviceId::new("anna", "Pixel"))
    );
}

#[test]
fn an_offer_made_beside_an_open_one_gives_it_no_more_tries() {
    let (root, layout) = archive("registry-count-beside");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    wrong_tries(&layout, 3, T + 1);
    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 2)).unwrap();

    wrong_tries(&layout, 2, T + 3);

    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
}

#[test]
fn wrong_secrets_while_no_offer_is_open_do_not_count_against_the_next() {
    let (root, layout) = archive("registry-count-none-open");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    // An old code used late: the offer has ended. The first try clears it
    // away; from then on no try changes anything.
    wrong_tries(&layout, 1, T + 600);
    let registry = root.join(".spiegelbild/registry");
    let snapshot = || {
        (
            fs::read(registry.join("wrong")).unwrap(),
            files_in(&registry),
            offers_of(&root),
        )
    };
    let before = snapshot();
    assert_eq!(before.0, b"0\n");
    wrong_tries(&layout, 4, T + 600);
    assert_eq!(snapshot(), before);

    enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 700)).unwrap();
    wrong_tries(&layout, 4, T + 701);

    assert!(is_pairing_open(&layout, at(T + 701)).unwrap());
}

/// A file system that ignores case finds "Mara/Pixel" at the path of an
/// offer for "mara/Pixel"; here the clash is made by hand at the offer's path.
#[test]
fn a_device_file_at_the_path_of_an_offer_is_never_written_over() {
    let (root, layout) = archive("registry-path-taken");
    enrol(&layout, "mara", "Pixel", &SECRET, at(T)).unwrap();
    let person = root.join(".spiegelbild/registry/devices/mara");
    fs::create_dir_all(&person).unwrap();
    let theirs = format!("key {}\n", hex(OTHER_KEY.as_bytes()));
    fs::write(person.join("Pixel"), &theirs).unwrap();

    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(fs::read_to_string(person.join("Pixel")).unwrap(), theirs);
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
}

#[test]
fn a_device_file_with_a_line_typed_otherwise_is_an_error_naming_it() {
    for (case, line) in [
        ("capital", "Revoked"),
        ("space", "revoked "),
        ("other", "paused"),
    ] {
        let (root, layout) = paired_anna(&format!("registry-hand-edited-{case}"));
        let file = root.join(".spiegelbild/registry/devices/anna/Pixel");
        fs::write(&file, format!("key {}\n{line}\n", hex(KEY.as_bytes()))).unwrap();

        for answer in [who_is(&layout, &KEY).map(|_| ()), list(&layout).map(|_| ())] {
            match answer {
                Err(error @ RegistryError::Io { .. }) => {
                    assert!(error.to_string().contains("anna/Pixel"), "{case}: {error}");
                }
                other => panic!("{case}: {other:?}"),
            }
        }
    }
}

#[test]
fn a_key_line_in_capitals_is_an_error_as_the_file_s_form_says() {
    let (root, layout) = paired_anna("registry-hand-edited-key-capitals");
    let file = root.join(".spiegelbild/registry/devices/anna/Pixel");
    fs::write(
        &file,
        format!("key {}\n", hex(KEY.as_bytes()).to_uppercase()),
    )
    .unwrap();
    match who_is(&layout, &KEY) {
        Err(error @ RegistryError::Io { .. }) => {
            assert!(error.to_string().contains("anna/Pixel"), "{error}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn looking_up_devices_makes_nothing() {
    let (root, layout) = archive("registry-look-up-makes-nothing");

    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
    assert!(list(&layout).unwrap().is_empty());

    assert!(
        !root.join(".spiegelbild/registry").exists(),
        "a read made the registry"
    );
}

#[test]
fn a_long_unclean_name_is_told_its_length_first() {
    let (_root, layout) = archive("registry-long-unclean");
    let long = format!("a/{}", "b".repeat(300));

    match enrol(&layout, "anna", &long, &SECRET, at(T)) {
        Err(RegistryError::TooLong {
            what: "device",
            len: 302,
        }) => {}
        other => panic!("{other:?}"),
    }
}

// --- after the second review --------------------------------------------

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Whether this user can create a file in `dir` (mode bits do not bind root).
fn can_create_in(dir: &Path) -> bool {
    let probe = dir.join(".probe");
    let created = fs::write(&probe, b"").is_ok();
    let _ = fs::remove_file(&probe);
    created
}

#[test]
fn a_count_at_the_limit_beside_an_open_offer_voids_it_also_for_the_right_secret() {
    let (root, layout) = archive("registry-count-at-limit");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    // As a crash while voiding leaves it: the count at the limit, an offer left.
    fs::write(root.join(".spiegelbild/registry/wrong"), b"5\n").unwrap();

    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
    assert_eq!(read_count(&root), "0\n");
}

#[test]
fn offers_that_cannot_be_removed_at_the_limit_pair_nothing_afterwards() {
    let (root, layout) = archive("registry-void-unwritable");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    wrong_tries(&layout, 4, T + 1);
    let offers = root.join(".spiegelbild/registry/offers");

    set_mode(&offers, 0o500);
    let creatable = can_create_in(&offers);
    let fifth = pair(&layout, &OTHER_SECRET, &KEY, at(T + 2));
    let right = pair(&layout, &SECRET, &KEY, at(T + 3));
    set_mode(&offers, 0o700);
    if creatable {
        eprintln!("skipped: this user writes what mode 500 forbids");
        return;
    }

    // The fifth wrong try could not remove the offer: the caller is told so.
    match &fifth {
        Err(error @ RegistryError::Io { path, .. }) => {
            assert!(path.starts_with(&offers), "{error}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!matches!(right, Ok(Pairing::Paired(_))), "{right:?}");
    assert_eq!(read_count(&root), "5\n");
    // Once the offer can be removed, the right secret still pairs nothing.
    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 4)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert!(offers_of(&root).is_empty());
    assert_eq!(who_is(&layout, &KEY).unwrap(), None);
}

#[test]
fn a_count_that_cannot_be_set_back_after_a_pairing_still_answers_paired() {
    let (root, layout) = paired_anna("registry-reset-unwritable");
    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 2)).unwrap();
    enrol(&layout, "bob", "Phone", &Secret::new([9; 16]), at(T + 2)).unwrap();
    let registry = root.join(".spiegelbild/registry");

    set_mode(&registry, 0o500);
    let creatable = can_create_in(&registry);
    let answer = pair(&layout, &OTHER_SECRET, &OTHER_KEY, at(T + 3));
    set_mode(&registry, 0o700);
    if creatable {
        eprintln!("skipped: this user writes what mode 500 forbids");
        return;
    }

    assert_eq!(
        answer.unwrap(),
        Pairing::Paired(DeviceId::new("anna", "Tablet"))
    );
    assert_eq!(
        who_is(&layout, &OTHER_KEY).unwrap().unwrap().id,
        DeviceId::new("anna", "Tablet")
    );
    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
}

#[test]
fn a_leftover_temporary_file_with_a_wide_mode_never_lends_it_to_a_device() {
    let (root, layout) = paired_anna("registry-leftover-mode");
    let leftover = root.join(".spiegelbild/registry/devices/anna/.new");
    fs::write(&leftover, b"half a file").unwrap();
    set_mode(&leftover, 0o644);

    enrol(&layout, "anna", "Tablet", &OTHER_SECRET, at(T + 2)).unwrap();
    pair(&layout, &OTHER_SECRET, &OTHER_KEY, at(T + 3)).unwrap();

    assert_eq!(
        mode(&root.join(".spiegelbild/registry/devices/anna/Tablet")),
        0o600
    );
}

#[test]
fn a_count_deleted_while_an_offer_is_open_voids_it_at_the_next_wrong_try() {
    let (root, layout) = archive("registry-count-deleted");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    fs::remove_file(root.join(".spiegelbild/registry/wrong")).unwrap();

    wrong_tries(&layout, 1, T + 1);

    assert!(offers_of(&root).is_empty(), "{:?}", offers_of(&root));
}

// --- the tolerant listing --------------------------------------------------

#[test]
fn a_listing_of_the_readable_gives_the_good_devices_and_each_bad_file_apart() {
    let (root, layout) = archive("registry-list-readable");
    enrol(&layout, "anna", "phone", &SECRET, at(T)).unwrap();
    pair(&layout, &SECRET, &PublicKey::from_bytes([1; 32]), at(T)).unwrap();
    enrol(&layout, "ben", "phone", &OTHER_SECRET, at(T)).unwrap();
    pair(
        &layout,
        &OTHER_SECRET,
        &PublicKey::from_bytes([2; 32]),
        at(T),
    )
    .unwrap();
    let stray = root.join(".spiegelbild/registry/devices/anna/stray");
    fs::write(&stray, "not a device\n").unwrap();
    assert!(list(&layout).is_err(), "the strict listing fails");

    let (devices, bad) = list_readable(&layout).unwrap();
    let ids: Vec<DeviceId> = devices.into_iter().map(|d| d.id).collect();
    assert_eq!(
        ids,
        [
            DeviceId::new("anna", "phone"),
            DeviceId::new("ben", "phone")
        ]
    );
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(
        matches!(&bad[0], RegistryError::Io { path, .. } if *path == stray),
        "{bad:?}"
    );
}

// --- enrol again ---------------------------------------------------------

const NEW_KEY: PublicKey = PublicKey::from_bytes([0x4E; 32]);
const AGAIN_SECRET: Secret = Secret::new([9; 16]);

#[test]
fn a_device_with_nothing_in_the_archive_is_paired_anew_under_its_name() {
    let (_root, layout) = paired_anna("registry-again");
    enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)).unwrap();
    // Until a phone pairs, the old key stays.
    let old = who_is(&layout, &KEY).unwrap().expect("still admitted");
    assert_eq!(old.id, DeviceId::new("anna", "Pixel"));
    assert_eq!(old.standing, Standing::Paired);
    // Paired, and told as taking the old key's place.
    assert_eq!(
        pair(&layout, &AGAIN_SECRET, &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::Replaced {
            device: DeviceId::new("anna", "Pixel"),
            old: KEY,
            meanwhile: Meanwhile::Nothing
        }
    );
    assert_eq!(who_is(&layout, &KEY).unwrap(), None, "the old key is gone");
    let new = who_is(&layout, &NEW_KEY).unwrap().expect("the new key");
    assert_eq!(new.id, DeviceId::new("anna", "Pixel"));
    assert_eq!(new.standing, Standing::Paired);
    assert_eq!(list(&layout).unwrap(), [new], "one device of the name");
    // The offer is used up.
    assert!(!is_pairing_open(&layout, at(T + 3)).unwrap());
}

#[test]
fn a_device_paired_anew_is_looked_at_again_after_the_write_and_pictures_found_are_told() {
    // No hook lies between the check and the write; the look after the
    // write is reached alone from where a crash between the write and the
    // removal of the offer leaves the registry: the device's file names
    // the new key, and the offer is still there. Pictures of the device
    // lie in the archive by then.
    let (root, layout) = paired_anna("registry-again-meanwhile");
    enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)).unwrap();
    fs::write(
        root.join(".spiegelbild/registry/devices/anna/Pixel"),
        format!("key {NEW_KEY}\n"),
    )
    .unwrap();
    fs::create_dir_all(root.join("devices/anna/Pixel/DCIM")).unwrap();
    assert_eq!(
        pair(&layout, &AGAIN_SECRET, &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::Replaced {
            device: DeviceId::new("anna", "Pixel"),
            old: KEY,
            meanwhile: Meanwhile::Pictures
        }
    );
    assert!(!is_pairing_open(&layout, at(T + 3)).unwrap(), "used up");
}

#[test]
fn a_device_with_a_directory_in_the_archive_is_not_paired_anew() {
    let (root, layout) = paired_anna("registry-again-pictures");
    fs::create_dir_all(root.join("devices/anna/Pixel/DCIM")).unwrap();
    match enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)) {
        Err(error @ RegistryError::HasPictures { .. }) => {
            let sentence = error.to_string();
            assert!(
                sentence.contains("has pictures in the archive"),
                "{sentence}"
            );
            assert!(sentence.contains("gets a new name"), "{sentence}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!is_pairing_open(&layout, at(T + 2)).unwrap());
}

#[test]
fn an_offer_to_pair_anew_is_void_once_the_device_has_pictures_and_counts_no_wrong_secret() {
    let (root, layout) = paired_anna("registry-again-pictures-later");
    enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)).unwrap();
    // Somebody else's offer, open beside it.
    enrol(&layout, "ben", "phone", &OTHER_SECRET, at(T + 2)).unwrap();
    let count = read_count(&root);
    // The old phone sent a picture after all.
    fs::create_dir_all(root.join("devices/anna/Pixel/DCIM")).unwrap();
    // The new phone's secret is right: the offer is void, not wrong.
    assert_eq!(
        pair(&layout, &AGAIN_SECRET, &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::OfferVoid {
            device: DeviceId::new("anna", "Pixel"),
            why: Void::Pictures
        }
    );
    assert_eq!(who_is(&layout, &KEY).unwrap().unwrap().key, KEY);
    assert_eq!(who_is(&layout, &NEW_KEY).unwrap(), None);
    assert_eq!(read_count(&root), count, "no wrong secret counted");
    // The void offer is gone, and the other stays open.
    assert_eq!(offers_of(&root).len(), 1, "{:?}", offers_of(&root));
    assert_eq!(
        pair(&layout, &AGAIN_SECRET, &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_eq!(
        pair(&layout, &OTHER_SECRET, &OTHER_KEY, at(T + 3)).unwrap(),
        Pairing::Paired(DeviceId::new("ben", "phone"))
    );
}

#[test]
fn a_revoked_device_is_not_paired_anew() {
    let (_root, layout) = paired_anna("registry-again-revoked");
    revoke(&layout, "anna", "Pixel").unwrap();
    match enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)) {
        Err(error @ RegistryError::Revoked { .. }) => {
            assert!(error.to_string().contains("revoked"), "{error}");
        }
        other => panic!("{other:?}"),
    }
}

/// An offer to pair anew, made beside somebody else's, met with its right
/// secret after `change`: void for `why`, nothing counted, the other offer
/// still open; a wrong secret against it is counted as ever.
fn void_after(name: &str, change: impl FnOnce(&Path, &Layout), why: Void) {
    let (root, layout) = paired_anna(name);
    enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)).unwrap();
    enrol(&layout, "ben", "phone", &OTHER_SECRET, at(T + 2)).unwrap();
    change(&root, &layout);
    // A wrong secret voids nothing by itself, and is counted.
    let count = read_count(&root);
    assert_eq!(
        pair(&layout, &Secret::new([0x77; 16]), &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::NoSuchOffer
    );
    assert_ne!(
        read_count(&root),
        count,
        "{why:?}: a wrong secret is counted"
    );
    assert_eq!(offers_of(&root).len(), 2, "{why:?}: nothing voided");
    let count = read_count(&root);
    assert_eq!(
        pair(&layout, &AGAIN_SECRET, &NEW_KEY, at(T + 3)).unwrap(),
        Pairing::OfferVoid {
            device: DeviceId::new("anna", "Pixel"),
            why: why.clone()
        }
    );
    assert_eq!(read_count(&root), count, "{why:?}: no wrong secret counted");
    assert_eq!(offers_of(&root).len(), 1, "{why:?}: {:?}", offers_of(&root));
    assert_eq!(
        pair(&layout, &OTHER_SECRET, &OTHER_KEY, at(T + 3)).unwrap(),
        Pairing::Paired(DeviceId::new("ben", "phone"))
    );
}

#[test]
fn an_offer_to_pair_anew_is_void_once_the_device_is_revoked() {
    void_after(
        "registry-again-revoked-later",
        |_, layout| revoke(layout, "anna", "Pixel").unwrap(),
        Void::Revoked,
    );
}

#[test]
fn an_offer_to_pair_anew_is_void_once_the_device_s_file_is_gone() {
    void_after(
        "registry-again-gone",
        |root, _| fs::remove_file(root.join(".spiegelbild/registry/devices/anna/Pixel")).unwrap(),
        Void::Gone,
    );
}

#[test]
fn an_offer_to_pair_anew_is_void_once_the_device_s_key_was_changed_by_hand() {
    void_after(
        "registry-again-key-changed",
        |root, _| {
            fs::write(
                root.join(".spiegelbild/registry/devices/anna/Pixel"),
                format!("key {}\n", PublicKey::from_bytes([0x33; 32])),
            )
            .unwrap()
        },
        Void::KeyChanged,
    );
}

#[test]
fn an_offer_to_pair_anew_is_void_when_the_phone_s_key_is_another_device() {
    void_after(
        "registry-again-key-of-another",
        |_, layout| {
            let secret = Secret::new([0x66; 16]);
            enrol(layout, "carl", "tablet", &secret, at(T + 2)).unwrap();
            pair(layout, &secret, &NEW_KEY, at(T + 2)).unwrap();
        },
        Void::KeyIsAnotherDevice {
            other: DeviceId::new("carl", "tablet"),
        },
    );
}

#[test]
fn pairing_anew_a_device_there_is_not_says_the_plain_command_is_the_one() {
    let (_root, layout) = archive("registry-again-unknown");
    match enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T)) {
        Err(error @ RegistryError::NothingToReplace { .. }) => {
            let sentence = error.to_string();
            assert!(sentence.contains("--again is not needed"), "{sentence}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_taken_name_says_how_a_phone_that_lost_its_pairing_is_paired_again() {
    let (_root, layout) = paired_anna("registry-again-told");
    let error = enrol(&layout, "anna", "Pixel", &OTHER_SECRET, at(T + 2)).unwrap_err();
    let sentence = error.to_string();
    assert!(
        sentence.ends_with(
            "if that phone lost its pairing before it sent anything, give the same command \
             with --again."
        ),
        "{sentence}"
    );
}

#[test]
fn an_offer_to_pair_anew_is_kept_in_its_file_and_an_offer_written_before_reads_as_new() {
    let (root, layout) = paired_anna("registry-again-file");
    enrol_again(&layout, "anna", "Pixel", &AGAIN_SECRET, at(T + 2)).unwrap();
    let offers = root.join(".spiegelbild/registry/offers");
    let names = files_in(&offers);
    let text = fs::read_to_string(offers.join(&names[0])).unwrap();
    assert!(text.contains(&format!("replaces {KEY}\n")), "{text}");
    // An offer of the form written before: no "replaces" line.
    let (_root, layout) = archive("registry-old-offer");
    enrol(&layout, "anna", "Pixel", &SECRET, at(T)).unwrap();
    assert_eq!(
        pair(&layout, &SECRET, &KEY, at(T + 1)).unwrap(),
        Pairing::Paired(DeviceId::new("anna", "Pixel"))
    );
}
