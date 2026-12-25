mod common;

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use spiegelbild_archive::{
    ArchiveError, ContentHash, ContentStore, DeviceId, Layout, Picture, archive_picture,
};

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

    assert!(
        matches!(&error, ArchiveError::Io(error) if error.kind() == io::ErrorKind::NotFound),
        "{error:?}"
    );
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

#[test]
fn a_name_longer_than_the_file_system_allows_cannot_be_archived_and_leaves_nothing_in_the_way() {
    let root = common::fresh_dir("archive-name-too-long");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture with a long name");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let long = format!("{}.jpg", "a".repeat(296));
    assert_eq!(long.len(), 300);

    let error = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash,
            album: "Camera",
            name: &long,
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap_err();

    assert!(matches!(error, ArchiveError::UnusableName(_)), "{error:?}");
    let source = std::error::Error::source(&error).expect("the io::Error is reachable");
    assert!(source.downcast_ref::<io::Error>().is_some(), "{source:?}");
    assert!(files_below(layout.shared()).is_empty());
    assert!(files_below(layout.devices()).is_empty());
    assert!(common::device_note_lines(&layout, &hash).is_empty());

    // The same content under a name that fits is archived as if the long
    // name had never been tried.
    let receipt = archive_picture(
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
    assert_eq!(
        receipt.shared_entry,
        layout.shared().join("2026/12/IMG_1.jpg")
    );
    assert_eq!(
        receipt.device_entry,
        layout.devices().join("christoph/pixel-9/Camera/IMG_1.jpg")
    );
}

#[test]
fn a_name_of_255_bytes_is_archived_under_itself() {
    let root = common::fresh_dir("archive-name-255");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture whose name fills a component");
    let name = format!("{}.jpg", "b".repeat(251));
    assert_eq!(name.len(), 255);

    let receipt = archive_picture(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        &Picture {
            hash,
            album: "Camera",
            name: &name,
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap();

    assert_eq!(
        receipt.device_entry,
        layout
            .devices()
            .join("christoph/pixel-9/Camera")
            .join(&name)
    );
    assert_eq!(
        receipt.shared_entry,
        layout.shared().join("2026/12").join(&name)
    );
}

#[test]
fn a_name_of_255_bytes_holding_another_content_gets_a_cut_name_with_the_suffix() {
    let root = common::fresh_dir("archive-name-255-clash");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");
    let name = format!("{}.jpg", "b".repeat(251));
    let picture = |hash| Picture {
        hash,
        album: "Camera",
        name: &name,
        reported_unix: DECEMBER_2026,
    };
    let first = store(&layout, b"the first content under the long name");
    archive_picture(&layout, &pixel, &picture(first)).unwrap();

    let second = store(&layout, b"the second content under the long name");
    let receipt = archive_picture(&layout, &pixel, &picture(second)).unwrap();

    let ending = format!("~{}.jpg", &second.to_hex()[..8]);
    for entry in [&receipt.device_entry, &receipt.shared_entry] {
        let file_name = entry.file_name().unwrap().to_str().unwrap();
        assert!(file_name.len() <= 255, "{} bytes", file_name.len());
        assert!(file_name.ends_with(&ending), "{file_name}");
        assert!(file_name.starts_with("bbbb"), "{file_name}");
    }
    assert_eq!(
        receipt.device_entry.parent().unwrap(),
        layout.devices().join("christoph/pixel-9/Camera")
    );
    assert_eq!(
        receipt.shared_entry.parent().unwrap(),
        layout.shared().join("2026/12")
    );
    assert_eq!(files_below(layout.shared()).len(), 2);
    assert_eq!(files_below(layout.devices()).len(), 2);
}

#[test]
fn an_album_part_longer_than_the_file_system_allows_cannot_be_archived() {
    let root = common::fresh_dir("archive-album-too-long");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture in a long album");
    let album = format!("DCIM/{}", "c".repeat(300));

    let error = archive_picture(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        &Picture {
            hash,
            album: &album,
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap_err();

    assert!(matches!(error, ArchiveError::UnusableName(_)), "{error:?}");
    assert!(files_below(layout.shared()).is_empty());
    assert!(files_below(layout.devices()).is_empty());
}

#[test]
fn an_album_one_of_whose_parts_is_a_file_cannot_be_archived() {
    let root = common::fresh_dir("archive-album-part-is-a-file");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");
    // A picture named "Camera" in the album "DCIM" ...
    let first = store(&layout, b"a picture named like an album");
    archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash: first,
            album: "DCIM",
            name: "Camera",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap();
    // ... stands where the album "DCIM/Camera" wants a directory.
    let second = store(&layout, b"a picture in DCIM/Camera");
    let error = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash: second,
            album: "DCIM/Camera",
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap_err();

    assert!(matches!(error, ArchiveError::UnusableName(_)), "{error:?}");
    assert!(common::device_note_lines(&layout, &second).is_empty());

    // The same content under another album is archived, and its one shared
    // entry is the one the failed call made.
    let receipt = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash: second,
            album: "Camera",
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap();
    assert_eq!(
        receipt.device_entry,
        layout.devices().join("christoph/pixel-9/Camera/IMG_1.jpg")
    );
    assert_eq!(
        receipt.shared_entry,
        layout.shared().join("2026/12/IMG_1.jpg")
    );
}

#[test]
fn a_device_tree_the_server_may_not_write_is_trouble_that_may_pass() {
    let root = common::fresh_dir("archive-device-dir-read-only");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture for a read-only tree");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let device_dir = layout.devices().join("christoph/pixel-9");
    fs::create_dir_all(&device_dir).unwrap();
    fs::set_permissions(&device_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = device_dir.join("probe");
    if fs::create_dir(&probe).is_ok() {
        fs::remove_dir(&probe).unwrap();
        fs::set_permissions(&device_dir, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipped: this process writes any directory (root)");
        return;
    }

    let result = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash,
            album: "Camera",
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    );
    fs::set_permissions(&device_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let error = result.unwrap_err();
    assert!(
        matches!(&error, ArchiveError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied),
        "{error:?}"
    );
}

#[test]
fn an_album_whose_path_is_longer_than_the_system_takes_cannot_be_archived() {
    let root = common::fresh_dir("archive-album-path-too-long");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture deep down");
    // Every part fits; all of them together are more than a path may be.
    let album = vec!["d".repeat(250); 17].join("/");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let error = archive_picture(
        &layout,
        &pixel,
        &Picture {
            hash,
            album: &album,
            name: "IMG_1.jpg",
            reported_unix: DECEMBER_2026,
        },
    )
    .unwrap_err();

    assert!(matches!(error, ArchiveError::UnusableName(_)), "{error:?}");
    assert!(common::device_note_lines(&layout, &hash).is_empty());
    let receipt = archive_picture(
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
    assert_eq!(
        receipt.shared_entry,
        layout.shared().join("2026/12/IMG_1.jpg")
    );
}
