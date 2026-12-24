mod common;

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, Layout, YearMonth, link_shared_entry};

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

const JULY_2019: YearMonth = YearMonth {
    year: 2019,
    month: 7,
};
const MAY_2024: YearMonth = YearMonth {
    year: 2024,
    month: 5,
};

#[test]
fn an_entry_is_a_hard_link_under_year_and_month() {
    let root = common::fresh_dir("shared-entry");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");

    let entry = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();

    assert_eq!(entry, root.join("shared/2019/07/IMG_1.jpg"));
    let (entry, content) = (
        fs::metadata(&entry).unwrap(),
        fs::metadata(layout.content_path(&hash)).unwrap(),
    );
    assert_eq!((entry.dev(), entry.ino()), (content.dev(), content.ino()));
}

#[test]
fn a_content_keeps_its_one_entry_whatever_a_later_device_calls_it() {
    let root = common::fresh_dir("shared-once");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"sent on by messenger");

    let first = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();
    let second = link_shared_entry(&layout, &hash, "IMG-20240501-WA0001.jpg", MAY_2024).unwrap();

    assert_eq!(first, second);
    assert_eq!(files_below(layout.shared()), ["2019/07/IMG_1.jpg"]);
}

#[test]
fn two_contents_with_one_name_in_one_month_both_have_an_entry() {
    let root = common::fresh_dir("shared-same-name");
    let layout = Layout::open(&root).unwrap();
    let one = store(&layout, b"from one phone");
    let other = store(&layout, b"from another phone");

    let first = link_shared_entry(&layout, &one, "IMG_1.jpg", JULY_2019).unwrap();
    let second = link_shared_entry(&layout, &other, "IMG_1.jpg", JULY_2019).unwrap();
    let again = link_shared_entry(&layout, &other, "IMG_1.jpg", JULY_2019).unwrap();

    assert_eq!(
        second,
        first.with_file_name(format!("IMG_1~{}.jpg", &other.to_hex()[..8]))
    );
    assert_eq!(again, second);
    assert_eq!(fs::read(&first).unwrap(), b"from one phone");
    assert_eq!(fs::read(&second).unwrap(), b"from another phone");
}

#[test]
fn an_entry_that_was_decided_and_not_yet_made_is_made_where_it_was_decided() {
    // The state after a crash between writing the note and making the link.
    let root = common::fresh_dir("shared-crash");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    fs::write(layout.shared_note_path(&hash), "2019/07/IMG_1.jpg").unwrap();

    let entry = link_shared_entry(&layout, &hash, "other-name.jpg", MAY_2024).unwrap();

    assert_eq!(entry, root.join("shared/2019/07/IMG_1.jpg"));
    assert_eq!(files_below(layout.shared()), ["2019/07/IMG_1.jpg"]);
}

#[test]
fn a_note_that_points_outside_the_shared_tree_stops_the_call() {
    let root = common::fresh_dir("shared-bad-note");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let note = layout.shared_note_path(&hash);
    fs::write(&note, "../devices/x.jpg").unwrap();

    let result = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019);

    let error = result.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains(note.to_str().unwrap()),
        "{error}"
    );
    assert!(files_below(layout.shared()).is_empty());
    assert!(!root.join("devices/x.jpg").exists());
    assert_eq!(fs::read_to_string(&note).unwrap(), "../devices/x.jpg");
}

#[test]
fn a_name_cannot_leave_its_month() {
    let root = common::fresh_dir("shared-escape");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");

    let entry = link_shared_entry(&layout, &hash, "../../../devices/x.jpg", JULY_2019).unwrap();

    assert_eq!(entry.parent().unwrap(), root.join("shared/2019/07"));
}

#[test]
fn a_content_that_is_not_stored_gets_no_entry_and_no_note() {
    let root = common::fresh_dir("shared-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error = link_shared_entry(&layout, &hash, "x.jpg", JULY_2019).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!layout.shared_note_path(&hash).exists());
    assert!(files_below(layout.shared()).is_empty());
}

#[test]
fn a_note_that_cannot_be_read_stops_the_call_and_makes_no_second_entry() {
    let root = common::fresh_dir("shared-unreadable-note");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let note = layout.shared_note_path(&hash);
    fs::create_dir(&note).unwrap();

    let result = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019);

    assert!(result.is_err());
    assert_eq!(fs::read_dir(layout.shared()).unwrap().count(), 0);
    assert!(files_below(layout.shared()).is_empty());
    assert!(!note.with_extension("shared-draft").exists());
    assert!(note.is_dir());
}

#[test]
fn a_content_whose_directory_could_not_be_flushed_gets_no_shared_entry_until_it_can() {
    let root = common::fresh_dir("shared-content-dir-unflushed");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let content = layout.content_path(&hash);
    let Some(guard) = common::Unflushable::make(content.parent().unwrap()) else {
        println!("skipped: runs as root");
        return;
    };

    let first = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019);
    let below_after_first = files_below(layout.shared());
    let second = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019);
    let below_after_second = files_below(layout.shared());
    guard.allow_flush();
    let third = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019);

    assert!(
        first.is_err(),
        "the flush of the content's directory failed"
    );
    assert!(below_after_first.is_empty(), "{below_after_first:?}");
    assert!(
        second.is_err(),
        "the content's directory was never flushed, yet the retry made an entry"
    );
    assert!(below_after_second.is_empty(), "{below_after_second:?}");
    assert_eq!(third.unwrap(), root.join("shared/2019/07/IMG_1.jpg"));
}

#[test]
fn an_unreadable_note_with_its_entry_in_place_makes_no_second_entry() {
    let root = common::fresh_dir("shared-note-mode-000");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();
    let note = layout.shared_note_path(&hash);
    fs::set_permissions(&note, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&note).is_ok() {
        fs::set_permissions(&note, fs::Permissions::from_mode(0o600)).unwrap();
        println!("skipped: runs as root");
        return;
    }

    let result = link_shared_entry(&layout, &hash, "IMG-20240501-WA0001.jpg", MAY_2024);
    let below = files_below(layout.shared());
    fs::set_permissions(&note, fs::Permissions::from_mode(0o600)).unwrap();

    assert!(result.is_err(), "{result:?}");
    assert_eq!(below, ["2019/07/IMG_1.jpg"]);
}
