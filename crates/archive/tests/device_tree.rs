mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use spiegelbild_archive::{
    ContentHash, ContentStore, DeviceId, Layout, device_entries, holds_anything_of,
    link_device_entry,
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

fn same_file(a: &Path, b: &Path) -> bool {
    let (a, b) = (fs::metadata(a).unwrap(), fs::metadata(b).unwrap());
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[test]
fn an_entry_is_a_hard_link_under_person_device_album_and_name() {
    let root = common::fresh_dir("device-entry");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let entry = link_device_entry(&layout, &pixel, "DCIM/Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(
        entry,
        root.join("devices/christoph/pixel-9/DCIM/Camera/IMG_1.jpg")
    );
    assert!(
        same_file(&entry, &layout.content_path(&hash)),
        "the entry holds bytes of its own"
    );
}

#[test]
fn offering_the_same_picture_again_changes_nothing() {
    let root = common::fresh_dir("device-again");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(first, second);
    assert_eq!(fs::read_dir(first.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn a_taken_name_gets_a_second_entry_and_the_first_stays() {
    let root = common::fresh_dir("device-taken");
    let layout = Layout::open(&root).unwrap();
    let original = store(&layout, b"the picture as taken");
    let edited = store(&layout, b"the picture after editing");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &original).unwrap();
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &edited).unwrap();
    let again = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &edited).unwrap();

    let suffix = &edited.to_hex()[..8];
    assert_eq!(second, first.with_file_name(format!("IMG_1~{suffix}.jpg")));
    assert_eq!(again, second);
    assert_eq!(fs::read(&first).unwrap(), b"the picture as taken");
    assert_eq!(fs::read(&second).unwrap(), b"the picture after editing");
}

#[test]
fn two_devices_with_one_content_each_have_their_own_link_to_one_file() {
    let root = common::fresh_dir("device-two");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"sent on by messenger");

    let a = link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "a.jpg",
        &hash,
    )
    .unwrap();
    let b = link_device_entry(
        &layout,
        &DeviceId::new("anna", "iphone"),
        "WhatsApp",
        "b.jpg",
        &hash,
    )
    .unwrap();

    assert_ne!(a, b);
    assert!(same_file(&a, &b));
    assert_eq!(
        fs::metadata(&a).unwrap().nlink(),
        3,
        "the content and one link per device"
    );
}

#[test]
fn nothing_a_device_names_places_an_entry_outside_its_tree() {
    let root = common::fresh_dir("device-escape");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let hostile = DeviceId::new("../../..", "..");
    let tree = root
        .join("devices")
        .join(hostile.person())
        .join(hostile.device());

    for (album, name) in [
        ("../../../shared", "x.jpg"),
        ("/etc", "passwd"),
        ("Camera", "../../x.jpg"),
        ("", ".."),
    ] {
        let entry = link_device_entry(&layout, &hostile, album, name, &hash).unwrap();
        let entry = entry.canonicalize().unwrap();
        assert!(
            entry.starts_with(tree.canonicalize().unwrap()),
            "album {album:?}, name {name:?} landed at {}",
            entry.display()
        );
    }
    assert_eq!(fs::read_dir(root.join("shared")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(root.join("devices")).unwrap().count(), 1);
}

#[test]
fn a_content_that_is_not_stored_gets_no_entry() {
    let root = common::fresh_dir("device-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error =
        link_device_entry(&layout, &DeviceId::new("p", "d"), "Camera", "x.jpg", &hash).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn an_entry_whose_directory_could_not_be_flushed_is_not_reported_as_archived_on_the_next_try() {
    let root = common::fresh_dir("device-entry-unflushed");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let album = root.join("devices/christoph/pixel-9/Camera");
    fs::create_dir_all(&album).unwrap();
    let Some(guard) = common::Unflushable::make(&album) else {
        println!("skipped: runs as root");
        return;
    };

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    guard.allow_flush();
    let third = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);

    assert!(first.is_err(), "the flush of the album directory failed");
    assert!(
        second.is_err(),
        "the link was never flushed, yet the retry reported it as archived"
    );
    assert_eq!(third.unwrap(), album.join("IMG_1.jpg"));
}

#[test]
fn a_directory_whose_parent_could_not_be_flushed_is_not_reported_as_made_on_the_next_try() {
    let root = common::fresh_dir("device-dir-unflushed");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let device_dir = root.join("devices/christoph/pixel-9");
    fs::create_dir_all(&device_dir).unwrap();
    let Some(guard) = common::Unflushable::make(&device_dir) else {
        println!("skipped: runs as root");
        return;
    };

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    guard.allow_flush();
    let third = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);

    assert!(first.is_err(), "the flush of the parent directory failed");
    assert!(
        second.is_err(),
        "the directory was never flushed into its parent, yet the retry went on"
    );
    assert_eq!(third.unwrap(), device_dir.join("Camera/IMG_1.jpg"));
}

#[test]
fn an_entry_is_noted_beside_the_content_and_found_from_its_hash() {
    let root = common::fresh_dir("device-note-one");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    link_device_entry(&layout, &pixel, "DCIM/Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/DCIM/Camera/IMG_1.jpg"]
    );
    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/DCIM/Camera/IMG_1.jpg")]
    );
}

#[test]
fn the_same_picture_linked_twice_is_noted_once() {
    let root = common::fresh_dir("device-note-twice");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();
    link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
}

#[test]
fn every_entry_of_a_content_has_its_own_line() {
    let root = common::fresh_dir("device-note-three");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"sent on by messenger");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let iphone = DeviceId::new("anna", "iphone");

    link_device_entry(&layout, &pixel, "Camera", "a.jpg", &hash).unwrap();
    link_device_entry(&layout, &iphone, "WhatsApp", "b.jpg", &hash).unwrap();
    link_device_entry(&layout, &pixel, "Download", "a copy.jpg", &hash).unwrap();

    let expected = [
        "christoph/pixel-9/Camera/a.jpg",
        "anna/iphone/WhatsApp/b.jpg",
        "christoph/pixel-9/Download/a copy.jpg",
    ];
    assert_eq!(common::device_note_lines(&layout, &hash), expected);
    let mut found = device_entries(&layout, &hash).unwrap();
    found.sort();
    let mut expected: Vec<PathBuf> = expected.iter().map(PathBuf::from).collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn an_entry_under_the_suffixed_name_is_noted_under_that_name() {
    let root = common::fresh_dir("device-note-suffix");
    let layout = Layout::open(&root).unwrap();
    let original = store(&layout, b"the picture as taken");
    let edited = store(&layout, b"the picture after editing");
    let pixel = DeviceId::new("christoph", "pixel-9");

    link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &original).unwrap();
    link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &edited).unwrap();

    let suffix = &edited.to_hex()[..8];
    assert_eq!(
        common::device_note_lines(&layout, &original),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
    assert_eq!(
        common::device_note_lines(&layout, &edited),
        [format!("christoph/pixel-9/Camera/IMG_1~{suffix}.jpg")]
    );
}

#[test]
fn an_entry_a_crash_left_without_its_line_gets_it_on_the_next_call() {
    let root = common::fresh_dir("device-note-crash");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    // The entry is made and flushed, and the process dies before the line.
    let album = root.join("devices/christoph/pixel-9/Camera");
    fs::create_dir_all(&album).unwrap();
    fs::hard_link(layout.content_path(&hash), album.join("IMG_1.jpg")).unwrap();

    let entry = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(entry, album.join("IMG_1.jpg"));
    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
}

#[test]
fn a_noted_place_that_holds_another_file_now_is_not_found() {
    let root = common::fresh_dir("device-note-replaced");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    link_device_entry(&layout, &pixel, "Camera", "a.jpg", &hash).unwrap();
    let b = link_device_entry(&layout, &pixel, "Camera", "b.jpg", &hash).unwrap();

    // Someone replaced the entry by hand with a file of the same bytes.
    fs::remove_file(&b).unwrap();
    fs::write(&b, b"a picture").unwrap();

    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/a.jpg")]
    );
    assert_eq!(common::device_note_lines(&layout, &hash).len(), 2);
}

#[test]
fn a_note_that_cannot_be_read_stops_the_call_and_is_left_as_it_is() {
    for case in ["dir", "utf8"] {
        let root = common::fresh_dir(&format!("device-note-unreadable-{case}"));
        let layout = Layout::open(&root).unwrap();
        let hash = store(&layout, b"a picture");
        let note = layout.device_note_path(&hash);
        if case == "dir" {
            fs::create_dir(&note).unwrap();
        } else {
            fs::write(&note, [0xff, 0xfe, b'\n']).unwrap();
        }
        let before = fs::read(&note).ok();

        let error = link_device_entry(
            &layout,
            &DeviceId::new("christoph", "pixel-9"),
            "Camera",
            "IMG_1.jpg",
            &hash,
        )
        .unwrap_err();

        assert!(
            error.to_string().contains(&note.display().to_string()),
            "{case}: the error does not name the note: {error}"
        );
        assert_eq!(fs::read(&note).ok(), before, "{case}: the note was changed");
        assert_eq!(
            note.is_dir(),
            case == "dir",
            "{case}: the note was replaced"
        );
        assert_eq!(
            fs::read_dir(layout.devices()).unwrap().count(),
            0,
            "{case}: an entry was made"
        );
    }
}

#[test]
fn a_note_whose_directory_could_not_be_flushed_is_not_reported_as_noted_on_the_next_try() {
    let root = common::fresh_dir("device-note-unflushed");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let content_dir = layout.content_path(&hash).parent().unwrap().to_path_buf();
    let Some(guard) = common::Unflushable::make(&content_dir) else {
        println!("skipped: runs as root");
        return;
    };

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);
    guard.allow_flush();
    let third = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash);

    assert!(first.is_err(), "the flush of the note's directory failed");
    assert!(
        second.is_err(),
        "the note was never flushed into its directory, yet the retry reported it"
    );
    assert_eq!(
        third.unwrap(),
        root.join("devices/christoph/pixel-9/Camera/IMG_1.jpg")
    );
    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
}

#[test]
fn eight_devices_linking_one_content_at_once_leave_eight_whole_lines() {
    let root = common::fresh_dir("device-note-threads");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture everyone has");

    std::thread::scope(|scope| {
        for i in 0..8 {
            let layout = &layout;
            scope.spawn(move || {
                let device = DeviceId::new("person", &format!("device-{i}"));
                link_device_entry(layout, &device, "Camera", "IMG_1.jpg", &hash).unwrap();
            });
        }
    });

    let mut lines = common::device_note_lines(&layout, &hash);
    lines.sort();
    let expected: Vec<String> = (0..8)
        .map(|i| format!("person/device-{i}/Camera/IMG_1.jpg"))
        .collect();
    assert_eq!(lines, expected);
}

#[test]
fn eight_calls_for_one_picture_of_one_device_at_once_leave_one_line() {
    let root = common::fresh_dir("device-note-same-threads");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");

    for round in 0..50u32 {
        let hash = store(&layout, format!("picture {round}").as_bytes());
        let name = format!("IMG_{round}.jpg");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    link_device_entry(&layout, &pixel, "Camera", &name, &hash).unwrap();
                });
            }
        });

        assert_eq!(
            common::device_note_lines(&layout, &hash),
            [format!("christoph/pixel-9/Camera/{name}")],
            "round {round}"
        );
    }
}

#[test]
fn a_line_a_crash_cut_short_does_not_swallow_the_next_line() {
    let root = common::fresh_dir("device-note-torn");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    // A line that a crash cut off before its line break.
    fs::write(layout.device_note_path(&hash), b"anna/iph").unwrap();

    link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    )
    .unwrap();

    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["anna/iph", "christoph/pixel-9/Camera/IMG_1.jpg"]
    );
}

#[test]
fn a_line_a_crash_cut_inside_a_character_is_a_torn_line_and_no_error() {
    let root = common::fresh_dir("device-note-torn-char");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let note = layout.device_note_path(&hash);
    // The cut fell between the two bytes of a character.
    fs::write(&note, b"anna/\xC3").unwrap();

    link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    )
    .unwrap();

    let bytes = fs::read(&note).unwrap();
    assert!(
        bytes.ends_with(b"\nchristoph/pixel-9/Camera/IMG_1.jpg\n"),
        "the note does not end in the whole wanted line: {bytes:?}"
    );
    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/IMG_1.jpg")]
    );
}

#[test]
fn a_torn_line_equal_to_the_wanted_line_is_ended_and_noted_once() {
    let root = common::fresh_dir("device-note-torn-same");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    // The line break of the wanted line was lost in a crash.
    fs::write(
        layout.device_note_path(&hash),
        b"christoph/pixel-9/Camera/IMG_1.jpg",
    )
    .unwrap();

    link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    )
    .unwrap();

    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/IMG_1.jpg")]
    );
}

#[test]
fn a_place_noted_twice_is_found_once() {
    let root = common::fresh_dir("device-note-twice-torn");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let album = root.join("devices/christoph/pixel-9/Camera");
    fs::create_dir_all(&album).unwrap();
    fs::hard_link(layout.content_path(&hash), album.join("IMG")).unwrap();
    // A call for `Camera/IMG_1.jpg` died after writing exactly the bytes of
    // the whole line before it.
    fs::write(
        layout.device_note_path(&hash),
        b"christoph/pixel-9/Camera/IMG\nchristoph/pixel-9/Camera/IMG",
    )
    .unwrap();

    link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG",
        &hash,
    )
    .unwrap();

    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/IMG")]
    );
}

#[test]
fn a_whole_line_with_a_character_cut_in_its_middle_is_an_error() {
    let root = common::fresh_dir("device-note-cut-middle");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let note = layout.device_note_path(&hash);
    fs::write(&note, b"anna/\xC3/x\n").unwrap();
    let named = |error: io::Error| error.to_string().contains(&note.display().to_string());

    let linked = link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    );
    assert!(linked.is_err_and(named), "link_device_entry");
    assert!(
        device_entries(&layout, &hash).is_err_and(named),
        "device_entries"
    );
}

#[test]
fn a_noted_place_outside_the_device_trees_or_below_a_file_is_not_found() {
    let root = common::fresh_dir("device-note-outside");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let entry = link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    )
    .unwrap();
    // A line no call wrote, naming another link to the same content.
    fs::create_dir_all(root.join("shared/2026/12")).unwrap();
    fs::hard_link(&entry, root.join("shared/2026/12/IMG_1.jpg")).unwrap();
    let mut note = fs::read_to_string(layout.device_note_path(&hash)).unwrap();
    note.push_str("../shared/2026/12/IMG_1.jpg\n");
    note.push_str("christoph/pixel-9/Camera/IMG_1.jpg/x\n");
    fs::write(layout.device_note_path(&hash), note).unwrap();

    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/IMG_1.jpg")]
    );
}

#[test]
fn a_noted_line_that_cannot_be_looked_up_is_not_found() {
    let root = common::fresh_dir("device-note-unlookable");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    link_device_entry(
        &layout,
        &DeviceId::new("christoph", "pixel-9"),
        "Camera",
        "IMG_1.jpg",
        &hash,
    )
    .unwrap();
    // Lines no call wrote: one with a NUL byte, one with a name too long, one
    // through a symlink that points at itself.
    std::os::unix::fs::symlink("loop", root.join("devices/christoph/loop")).unwrap();
    let mut note = fs::read_to_string(layout.device_note_path(&hash)).unwrap();
    note.push_str("christoph/pixel-9/Camera/IMG\0_1.jpg\n");
    note.push_str(&format!("christoph/pixel-9/Camera/{}\n", "x".repeat(300)));
    note.push_str("christoph/loop/IMG_1.jpg\n");
    fs::write(layout.device_note_path(&hash), note).unwrap();

    assert_eq!(
        device_entries(&layout, &hash).unwrap(),
        [PathBuf::from("christoph/pixel-9/Camera/IMG_1.jpg")]
    );
}

#[test]
fn a_call_waits_for_the_lock_on_the_stored_content() {
    let root = common::fresh_dir("device-note-lock");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let held = fs::File::open(layout.content_path(&hash)).unwrap();
    held.lock().unwrap();

    std::thread::scope(|scope| {
        let call = scope.spawn(|| {
            link_device_entry(
                &layout,
                &DeviceId::new("christoph", "pixel-9"),
                "Camera",
                "IMG_1.jpg",
                &hash,
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !call.is_finished(),
            "the call went on while another held the lock"
        );
        held.unlock().unwrap();
        call.join().unwrap().unwrap();
    });
    assert_eq!(
        common::device_note_lines(&layout, &hash),
        ["christoph/pixel-9/Camera/IMG_1.jpg"]
    );
}

#[test]
fn the_archive_holds_something_of_a_device_once_its_tree_has_a_directory() {
    let root = common::fresh_dir("device-holds-anything");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");
    let other = DeviceId::new("christoph", "pixel-8");
    assert!(!holds_anything_of(&layout, &pixel).unwrap(), "nothing yet");
    let hash = store(&layout, b"a picture");
    link_device_entry(&layout, &pixel, "DCIM/Camera", "IMG_1.jpg", &hash).unwrap();
    assert!(holds_anything_of(&layout, &pixel).unwrap());
    assert!(
        !holds_anything_of(&layout, &other).unwrap(),
        "another device"
    );
    // Its directory alone, emptied by hand, still counts: the archive
    // only grows, so a directory there was made for a picture.
    let tree = root.join("devices/christoph/pixel-9");
    fs::remove_dir_all(&tree).unwrap();
    fs::create_dir_all(&tree).unwrap();
    assert!(holds_anything_of(&layout, &pixel).unwrap());
}
