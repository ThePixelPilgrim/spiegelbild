mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, DeviceId, Layout, Picture, archive_picture};

fn store(layout: &Layout, bytes: &[u8]) -> ContentHash {
    let hash = ContentHash::of_reader(bytes).unwrap().0;
    let mut receiving = ContentStore::new(layout)
        .receive(hash, bytes.len() as u64)
        .unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    hash
}

fn files_below(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                found.push(
                    path.strip_prefix(dir)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string(),
                );
            }
        }
    }
    found.sort();
    found
}

const DECEMBER_2026: i64 = 1_798_761_599;

#[test]
fn one_content_from_two_devices_is_stored_once_seen_once_and_found_in_both_trees() {
    let root = common::fresh_dir("archive-two-devices");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture two people have");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let iphone = DeviceId::new("anna", "iphone");

    let first = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash,
            album: "DCIM/Camera",
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap();
    let second = archive_picture(
        &layout,
        &iphone,
        &Picture {
            hash,
            album: "WhatsApp",
            name: "IMG-WA0001.jpg",
            reported_unix: 0,
        },
    )
    .unwrap();

    assert_eq!(first.shared_entry, second.shared_entry);
    assert_eq!(files_below(layout.shared()), ["2026/12/IMG_1.jpg"]);
    assert_eq!(
        files_below(layout.devices()),
        [
            "anna/iphone/WhatsApp/IMG-WA0001.jpg",
            "christoph/pixel-9/DCIM/Camera/IMG_1.jpg"
        ]
    );
    assert_eq!(fs::metadata(layout.content_path(&hash)).unwrap().nlink(), 4);
}

#[test]
fn archiving_the_same_picture_again_gives_the_same_receipt_and_changes_nothing() {
    let root = common::fresh_dir("archive-again");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let picture = Picture {
        hash,
        album: "Camera",
        name: "IMG_1.jpg",
        reported_unix: DECEMBER_2026,
    };

    let first = archive_picture(&layout, &pixel, &picture).unwrap();
    let before = (files_below(layout.shared()), files_below(layout.devices()));
    let second = archive_picture(&layout, &pixel, &picture).unwrap();

    assert_eq!(first, second);
    assert_eq!(
        (files_below(layout.shared()), files_below(layout.devices())),
        before
    );
}

#[test]
fn an_archived_picture_has_its_device_entry_noted_beside_its_content() {
    let root = common::fresh_dir("archive-device-note");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");

    let receipt = archive_picture(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        &Picture {
            hash,
            album: "DCIM/Camera",
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap();

    let relative = receipt.device_entry.strip_prefix(layout.devices()).unwrap();
    assert_eq!(
        common::device_note_lines(&layout, &hash),
        [relative.to_str().unwrap()]
    );
}

#[test]
fn a_picture_whose_content_is_not_stored_is_not_archived() {
    let root = common::fresh_dir("archive-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error = archive_picture(
        &layout,
        &DeviceId::new("p", "d"),
        &Picture {
            hash,
            album: "Camera",
            name: "x.jpg",
            reported_unix: 0,
        },
    )
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(files_below(layout.shared()).is_empty());
    assert!(files_below(layout.devices()).is_empty());
}

#[test]
fn the_archive_only_grows() {
    let root = common::fresh_dir("archive-grows");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");
    let mut before = Vec::new();

    for round in 0..3u8 {
        // The same name every time, as a phone that overwrites a file would send it.
        let hash = store(&layout, &[round; 100]);
        archive_picture(
            &layout,
            &pixel,
            &Picture {
                hash,
                album: "Camera",
                name: "IMG_1.jpg",
                reported_unix: DECEMBER_2026,
            },
        )
        .unwrap();

        let now: Vec<(String, Vec<u8>)> = files_below(&root)
            .into_iter()
            .filter(|file| !file.ends_with(".shared"))
            .map(|file| (file.clone(), fs::read(root.join(&file)).unwrap()))
            .collect();
        for old in &before {
            assert!(
                now.contains(old),
                "{} is gone or changed after round {round}",
                old.0
            );
        }
        before = now;
    }
    assert_eq!(files_below(layout.shared()).len(), 3);
    assert_eq!(files_below(layout.devices()).len(), 3);
}

#[test]
fn the_note_of_device_entries_only_grows() {
    let root = common::fresh_dir("archive-note-grows");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture two people have");
    let note = layout.device_note_path(&hash);
    let mut before = Vec::new();

    for (device, album, name) in [
        (DeviceId::new("christoph", "pixel-9"), "Camera", "IMG_1.jpg"),
        (
            DeviceId::new("anna", "iphone"),
            "WhatsApp",
            "IMG-WA0001.jpg",
        ),
        (
            DeviceId::new("christoph", "pixel-9"),
            "Download",
            "IMG_1.jpg",
        ),
    ] {
        let picture = Picture {
            hash,
            album,
            name,
            reported_unix: DECEMBER_2026,
        };
        archive_picture(&layout, &device, &picture).unwrap();

        let now = fs::read(&note).unwrap();
        assert!(
            now.len() > before.len() && now.starts_with(&before),
            "the note's earlier bytes changed after {album}/{name}: {:?} -> {:?}",
            String::from_utf8_lossy(&before),
            String::from_utf8_lossy(&now)
        );
        before = now;
    }
}
