//! Whole conversations between the device's machine and the session, in
//! memory, over an archive on disk.

mod common;

use common::{Carriage, Link, Photo, bytes, device_note_lines, fresh_dir, tree};
use spiegelbild_archive::{ContentStore, DeviceId, Layout};
use spiegelbild_wire::{Ending, Limits};

fn phone() -> DeviceId {
    DeviceId::new("anna", "phone")
}

fn three_photos() -> Vec<Photo> {
    vec![
        Photo::new(1, "Camera", "IMG_0001.jpg", bytes(1, 1000)),
        Photo::new(2, "Camera", "IMG_0002.jpg", bytes(2, 70_000)),
        Photo::new(3, "Holiday/Beach", "IMG_0003.jpg", bytes(3, 1)),
    ]
}

#[test]
fn new_pictures_from_one_device_are_stored_and_filed() {
    for carriage in [Carriage::whole(), Carriage::pieces(7)] {
        let root = fresh_dir("new-pictures");
        let layout = Layout::open(&root).unwrap();
        let photos = three_photos();

        let round = Link::new(Limits::default(), &layout, phone(), &photos, carriage).run();

        let store = ContentStore::new(&layout);
        for photo in &photos {
            let handle = photo.picture.handle;
            assert_eq!(round.endings[&handle], Ending::Archived, "{carriage:?}");
            let stored = std::fs::read(layout.content_path(&photo.hash())).unwrap();
            assert_eq!(stored, photo.content, "{handle:?} stored");
            assert!(store.contains(&photo.hash()));
            let entry = layout
                .devices()
                .join("anna/phone")
                .join(&photo.picture.album)
                .join(&photo.picture.name);
            assert_eq!(std::fs::read(&entry).unwrap(), photo.content, "{entry:?}");
            assert!(
                common::entries_on_disk(&layout, &phone(), photo),
                "the entries of {handle:?} are not links to the stored content"
            );
            assert_eq!(
                device_note_lines(&layout, &photo.hash()),
                vec![format!(
                    "anna/phone/{}/{}",
                    photo.picture.album, photo.picture.name
                )]
            );
        }
        // One entry per content in the shared tree.
        let shared = tree(layout.shared());
        assert_eq!(shared.len(), photos.len(), "{shared:?}");
        assert_eq!(round.receipts.len(), photos.len());
        assert!(round.faults.is_empty(), "{:?}", round.faults);
        assert_eq!(
            round.content.values().sum::<usize>(),
            photos.iter().map(|p| p.content.len()).sum::<usize>()
        );
    }
}

#[test]
fn the_same_pictures_from_a_second_device_cross_no_content_byte() {
    let root = fresh_dir("second-device");
    let layout = Layout::open(&root).unwrap();
    let photos = three_photos();
    Link::new(
        Limits::default(),
        &layout,
        phone(),
        &photos,
        Carriage::whole(),
    )
    .run();
    let shared_before = tree(layout.shared());

    let tablet = DeviceId::new("anna", "tablet");
    let round = Link::new(
        Limits::default(),
        &layout,
        tablet,
        &photos,
        Carriage::whole(),
    )
    .run();

    assert_eq!(
        round.content.values().sum::<usize>(),
        0,
        "{:?}",
        round.content
    );
    for photo in &photos {
        let handle = photo.picture.handle;
        assert_eq!(round.endings[&handle], Ending::Archived);
        assert_eq!(round.wants[&handle], spiegelbild_wire::Answer::Stored);
        let entry = layout
            .devices()
            .join("anna/tablet")
            .join(&photo.picture.album)
            .join(&photo.picture.name);
        assert_eq!(std::fs::read(&entry).unwrap(), photo.content, "{entry:?}");
        assert_eq!(device_note_lines(&layout, &photo.hash()).len(), 2);
    }
    assert_eq!(
        tree(layout.shared()),
        shared_before,
        "the shared tree changed"
    );
}

#[test]
fn after_a_cut_the_next_connection_asks_from_the_byte_the_disk_holds() {
    let root = fresh_dir("cut");
    let layout = Layout::open(&root).unwrap();
    let photo = Photo::new(1, "Camera", "VID_0001.mp4", bytes(9, 300_000));
    let size = photo.content.len() as u64;
    let carriage = Carriage {
        piece: 4096,
        window: 16384,
        read: 4096,
        cut: Some(150_000),
        seed: None,
    };

    let first = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&photo),
        carriage,
    )
    .run();
    assert!(first.cut);
    let store = ContentStore::new(&layout);
    assert!(!store.contains(&photo.hash()));
    let held = store.received_len(&photo.hash());
    assert!(held > 0 && held < size, "{held} of {size} held");

    let again = Carriage {
        cut: None,
        ..carriage
    };
    let second = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&photo),
        again,
    )
    .run();
    let handle = photo.picture.handle;
    assert_eq!(
        second.wants[&handle],
        spiegelbild_wire::Answer::Send { from: held }
    );
    assert_eq!(second.content[&handle] as u64, size - held);
    assert_eq!(second.endings[&handle], Ending::Archived);
    assert_eq!(
        std::fs::read(layout.content_path(&photo.hash())).unwrap(),
        photo.content
    );
}

#[test]
fn a_name_too_long_cannot_be_archived_and_the_content_is_kept() {
    let root = fresh_dir("long-name");
    let layout = Layout::open(&root).unwrap();
    let content = bytes(4, 5000);
    let long = format!("{}.jpg", "n".repeat(296));
    assert_eq!(long.len(), 300);
    let badly_named = Photo::new(1, "Camera", &long, content.clone());

    let first = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&badly_named),
        Carriage::whole(),
    )
    .run();
    let handle = badly_named.picture.handle;
    assert_eq!(first.endings[&handle], Ending::CannotArchive);
    assert!(first.faults.is_empty(), "{:?}", first.faults);
    let store = ContentStore::new(&layout);
    assert!(
        store.contains(&badly_named.hash()),
        "the content is not stored"
    );

    let well_named = Photo::new(2, "Camera", "IMG_0004.jpg", content);
    let second = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&well_named),
        Carriage::whole(),
    )
    .run();
    let handle = well_named.picture.handle;
    assert_eq!(second.endings[&handle], Ending::Archived);
    assert_eq!(second.content.values().sum::<usize>(), 0);
    assert!(common::entries_on_disk(&layout, &phone(), &well_named));
}

#[test]
fn bytes_that_do_not_match_the_hash_leave_nothing_behind() {
    let root = fresh_dir("mismatch");
    let layout = Layout::open(&root).unwrap();
    let mut photo = Photo::new(1, "Camera", "IMG_0005.jpg", bytes(5, 20_000));
    let hash = photo.hash();
    photo.content[10_000] ^= 0xff;

    let round = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&photo),
        Carriage::pieces(1000),
    )
    .run();

    let handle = photo.picture.handle;
    assert_eq!(round.endings[&handle], Ending::OfferAgainLater);
    assert_eq!(round.refusals[&handle], spiegelbild_wire::Reason::Mismatch);
    assert!(round.faults.is_empty(), "{:?}", round.faults);
    let store = ContentStore::new(&layout);
    assert!(!store.contains(&hash));
    assert!(
        !layout.partial_path(&hash).exists(),
        "a partial upload is left"
    );
    assert!(tree(layout.devices()).is_empty());
    assert!(tree(layout.shared()).is_empty());
}

/// The link checks every Receipt as its bytes come out of the session: each
/// picture it names has its device entry and its shared entry on the disk.
/// The check runs when the session hands its bytes to the transport
/// (`take_bytes`): before anything is sent, but after the machine wrote the
/// Receipt. It shows that the session gives out no Receipt before the
/// entries are made, not when the machine wrote it.
#[test]
fn a_receipt_names_only_pictures_whose_entries_are_on_the_disk() {
    for carriage in [Carriage::whole(), Carriage::pieces(5)] {
        let root = fresh_dir("receipt-on-disk");
        let layout = Layout::open(&root).unwrap();
        let mut photos: Vec<Photo> = (0..12)
            .map(|i| Photo::new(i, "Camera", &format!("IMG_{i:04}.jpg"), bytes(100 + i, 300)))
            .collect();
        // Half of them stored by another device before.
        Link::new(
            Limits::default(),
            &layout,
            DeviceId::new("ben", "phone"),
            &photos[..6],
            carriage,
        )
        .run();
        photos.push(Photo::new(99, "Camera", "IMG_0099.jpg", bytes(199, 3000)));

        let round = Link::new(Limits::default(), &layout, phone(), &photos, carriage).run();

        let mut receipted = round.receipts.clone();
        receipted.sort();
        let all: Vec<_> = photos.iter().map(|p| p.picture.handle).collect();
        assert_eq!(receipted, all, "{carriage:?}");
    }
}

/// A directory the process may not write, its mode restored on drop.
struct Unwritable<'a>(&'a std::path::Path);

impl<'a> Unwritable<'a> {
    /// `None` where the process writes it anyway (root).
    fn make(dir: &'a std::path::Path) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let guard = Unwritable(dir);
        let probe = dir.join(".probe");
        if std::fs::write(&probe, b"").is_ok() {
            let _ = std::fs::remove_file(probe);
            return None;
        }
        Some(guard)
    }
}

impl Drop for Unwritable<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn an_error_of_the_disk_is_failed_for_the_machine_and_kept_for_the_operator() {
    let root = fresh_dir("disk-error");
    let layout = Layout::open(&root).unwrap();
    let stored = Photo::new(1, "Camera", "IMG_0006.jpg", bytes(6, 800));
    Link::new(
        Limits::default(),
        &layout,
        DeviceId::new("ben", "phone"),
        std::slice::from_ref(&stored),
        Carriage::whole(),
    )
    .run();
    let new = Photo::new(2, "Camera", "IMG_0007.jpg", bytes(7, 800));

    let partial = root.join(".spiegelbild/partial");
    let (Some(_partial), Some(_devices)) = (
        Unwritable::make(&partial),
        Unwritable::make(layout.devices()),
    ) else {
        eprintln!("skipped: the process writes any directory");
        return;
    };
    let round = Link::new(
        Limits::default(),
        &layout,
        phone(),
        &[stored.clone(), new.clone()],
        Carriage::whole(),
    )
    .run();

    for photo in [&stored, &new] {
        let handle = photo.picture.handle;
        assert_eq!(round.endings[&handle], Ending::OfferAgainLater);
        assert_eq!(round.refusals[&handle], spiegelbild_wire::Reason::NotNow);
    }
    let steps: Vec<_> = round.faults.iter().map(|f| (f.picture, f.step)).collect();
    assert_eq!(
        steps,
        vec![
            (0, spiegelbild_server::Step::Archive),
            (1, spiegelbild_server::Step::Begin)
        ],
        "{:?}",
        round.faults
    );
    assert_eq!(round.faults[0].hash, Some(stored.hash()));
    assert_eq!(round.faults[1].hash, Some(new.hash()));
    for fault in &round.faults {
        assert_eq!(
            fault.error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{fault}"
        );
    }
}

/// Pictures given up while others are being sent, delivered whole in
/// orders a seed chooses, with one upload at a time: a begin the machine
/// held back goes out on another input, when the header and the content of
/// its stream have all come and nothing more will. The session tells the
/// transport to hand in again the bytes of the stream, or the picture never
/// ends.
#[test]
fn a_begin_held_back_resumes_its_stream() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut resumes = 0;
    for seed in 0..48 {
        let root = fresh_dir("resume");
        let layout = Layout::open(&root).unwrap();
        // Sizes that alternate between given up and sent, so that a given
        // up picture is followed by a sent one, smallest first or oldest.
        let mut photos = Vec::new();
        for i in 0..4 {
            let mut given_up = Photo::new(
                10 + i,
                "Lost",
                &format!("LOST_{i}.jpg"),
                bytes(50 + i, 10 + 40 * i as usize),
            );
            given_up.unreadable = true;
            photos.push(given_up);
            photos.push(Photo::new(
                20 + i,
                "Camera",
                &format!("IMG_{i}.jpg"),
                bytes(60 + i, 30 + 40 * i as usize),
            ));
        }

        let round = Link::new(
            limits,
            &layout,
            phone(),
            &photos,
            Carriage {
                seed: Some(seed),
                ..Carriage::whole()
            },
        )
        .run();

        resumes += round.resumes;
        for photo in &photos {
            let handle = photo.picture.handle;
            let wanted = if photo.unreadable {
                Ending::OfferAgainLater
            } else {
                Ending::Archived
            };
            assert_eq!(round.endings[&handle], wanted, "seed {seed}, {handle:?}");
            if !photo.unreadable {
                assert!(
                    common::entries_on_disk(&layout, &phone(), photo),
                    "seed {seed}"
                );
            }
        }
        assert!(round.faults.is_empty(), "seed {seed}: {:?}", round.faults);
    }
    assert!(resumes > 0, "no begin was held back");
}

/// Begins answered busy, among pictures given up, with one upload at a
/// time and in orders a seed chooses: a begin the machine held back goes out
/// on another input than its stream's, the machine stops the stream, and
/// the session does not tell the transport to hand its bytes in again.
#[test]
fn a_stream_the_machine_stops_is_not_resumed() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut stopped_resumes = 0;
    let mut busy = 0;
    for seed in 0..48 {
        let root = fresh_dir("busy-not-resumed");
        let layout = Layout::open(&root).unwrap();
        let mut photos = Vec::new();
        for i in 0..4 {
            let mut given_up = Photo::new(
                10 + i,
                "Lost",
                &format!("LOST_{i}.jpg"),
                bytes(70 + i, 10 + 40 * i as usize),
            );
            given_up.unreadable = true;
            photos.push(given_up);
            photos.push(Photo::new(
                20 + i,
                "Camera",
                &format!("IMG_{i}.jpg"),
                bytes(80 + i, 30 + 40 * i as usize),
            ));
        }
        // Another connection holds the contents that are not given up.
        let store = ContentStore::new(&layout);
        let elsewhere: Vec<_> = photos
            .iter()
            .filter(|p| !p.unreadable)
            .map(|p| store.receive(p.hash(), p.content.len() as u64).unwrap())
            .collect();
        let round = Link::new(
            limits,
            &layout,
            phone(),
            &photos,
            Carriage {
                seed: Some(seed),
                ..Carriage::whole()
            },
        )
        .run();
        drop(elsewhere);
        for photo in &photos {
            let handle = photo.picture.handle;
            assert_eq!(
                round.endings[&handle],
                Ending::OfferAgainLater,
                "seed {seed}"
            );
        }
        busy += round
            .refusals
            .values()
            .filter(|r| **r == spiegelbild_wire::Reason::Busy)
            .count();
        stopped_resumes += round.stopped_resumes;
    }
    assert!(busy > 0, "no begin was answered busy");
    assert_eq!(stopped_resumes, 0, "stopped streams told to go on");
}

/// A device gives a picture up in the middle of its upload: its read fails.
/// While the connection lives, the content is free for another sender, and
/// it goes on from the bytes received.
#[test]
fn a_let_go_frees_the_content_while_the_session_lives() {
    let root = fresh_dir("let-go-frees");
    let layout = Layout::open(&root).unwrap();
    let mut photo = Photo::new(1, "Camera", "VID_0002.mp4", bytes(10, 40_000));
    photo.fails_at = Some(8192);
    let size = photo.content.len() as u64;
    let carriage = Carriage {
        piece: 1024,
        window: 4096,
        read: 4096,
        cut: None,
        seed: None,
    };
    let mut link = Link::new(
        Limits::default(),
        &layout,
        phone(),
        std::slice::from_ref(&photo),
        carriage,
    );
    link.settle();
    let store = ContentStore::new(&layout);
    let held = store.received_len(&photo.hash());
    assert!(held > 0 && held < size, "{held} of {size} received");
    match store.receive(photo.hash(), size) {
        Ok(receiving) => assert_eq!(receiving.offset(), held),
        Err(error) => panic!("the content is not free while the session lives: {error:?}"),
    }
    let round = link.hang_up();
    assert_eq!(
        round.endings[&photo.picture.handle],
        Ending::OfferAgainLater
    );
    assert!(round.faults.is_empty(), "{:?}", round.faults);
}

#[test]
fn a_session_is_refused_limits_that_cannot_work_together() {
    let root = fresh_dir("unworkable");
    let layout = Layout::open(&root).unwrap();
    assert!(spiegelbild_server::Session::new(Limits::default(), &layout, phone()).is_ok());
    for limits in [
        Limits {
            uploads: 0,
            ..Limits::default()
        },
        Limits {
            unsettled: 1,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            spiegelbild_server::Session::new(limits, &layout, phone()).err(),
            Some(spiegelbild_server::UnworkableLimits(limits))
        );
    }
}
