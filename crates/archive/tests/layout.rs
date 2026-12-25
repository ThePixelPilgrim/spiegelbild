mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use spiegelbild_archive::{ContentHash, Layout, LayoutError};

#[test]
fn opening_makes_the_roots_and_leaves_no_probe_behind() {
    let root = common::fresh_dir("layout-opens");
    let layout = Layout::open(&root).unwrap();

    assert_eq!(layout.devices(), root.join("devices"));
    assert_eq!(layout.shared(), root.join("shared"));
    for dir in [
        "devices",
        "shared",
        ".spiegelbild/contents",
        ".spiegelbild/partial",
    ] {
        let dir = root.join(dir);
        assert!(dir.is_dir(), "{} is missing", dir.display());
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            0,
            "{} is not empty",
            dir.display()
        );
    }
}

#[test]
fn opening_twice_is_harmless() {
    let root = common::fresh_dir("layout-twice");
    Layout::open(&root).unwrap();
    fs::write(root.join("shared/keep.txt"), b"x").unwrap();
    Layout::open(&root).unwrap();
    assert_eq!(fs::read(root.join("shared/keep.txt")).unwrap(), b"x");
}

#[test]
fn paths_of_a_content_are_computed_from_its_hash_alone() {
    let root = common::fresh_dir("layout-paths");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::from_bytes([0xab; 32]);
    let hex = "ab".repeat(32);

    assert_eq!(
        layout.content_path(&hash),
        root.join(format!(".spiegelbild/contents/ab/{hex}"))
    );
    assert_eq!(
        layout.shared_note_path(&hash),
        root.join(format!(".spiegelbild/contents/ab/{hex}.shared"))
    );
    assert_eq!(
        layout.device_note_path(&hash),
        root.join(format!(".spiegelbild/contents/ab/{hex}.devices"))
    );
    assert_eq!(
        layout.partial_path(&hash),
        root.join(format!(".spiegelbild/partial/{hex}.part"))
    );
}

#[test]
fn a_root_that_cannot_be_written_is_refused_in_plain_words() {
    let root = common::fresh_dir("layout-not-writable");
    let file = root.join("a-file");
    fs::write(&file, b"").unwrap();

    let error = Layout::open(&file).unwrap_err();
    assert!(
        matches!(error, LayoutError::NotWritable { .. }),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("a directory it may write"),
        "{error}"
    );
}

#[test]
fn trees_on_two_file_systems_are_refused_by_trying_to_link() {
    // /dev/shm is a file system of its own on Linux; the build directory is on disk.
    let other = Path::new("/dev/shm");
    if !other.is_dir() {
        eprintln!("skipped: no /dev/shm on this machine");
        return;
    }
    let elsewhere = other.join(format!("spiegelbild-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&elsewhere);
    fs::create_dir_all(&elsewhere).unwrap();

    let root = common::fresh_dir("layout-two-file-systems");
    symlink(&elsewhere, root.join("shared")).unwrap();

    let result = Layout::open(&root);
    fs::remove_dir_all(&elsewhere).unwrap();

    let error = result.unwrap_err();
    assert!(
        matches!(error, LayoutError::NotLinkable { .. }),
        "{error:?}"
    );
    assert!(error.to_string().contains("one file system"), "{error}");
    // A file system without hard links is the other cause, and is named.
    assert!(error.to_string().contains("FAT, exFAT"), "{error}");
}

#[test]
fn the_server_key_lies_in_the_hidden_directory_and_is_not_made_by_open() {
    let root = common::fresh_dir("layout-server-key");
    let layout = Layout::open(&root).unwrap();
    assert_eq!(
        layout.server_key(),
        root.join(".spiegelbild").join("keys").join("server.key")
    );
    assert!(!root.join(".spiegelbild").join("keys").exists());
}
