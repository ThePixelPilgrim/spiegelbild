mod common;

use std::fs;
use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, DeviceId, Layout, link_device_entry};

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

/// A directory that takes new entries but cannot be opened, so that its flush
/// fails. The mode is restored on drop, so a failing test leaves a directory
/// the next `fresh_dir` can delete.
struct Unflushable<'a>(&'a Path);

impl<'a> Unflushable<'a> {
    /// `None` where the process can open such a directory anyway (root).
    fn make(dir: &'a Path) -> Option<Self> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o300)).unwrap();
        let guard = Self(dir);
        if File::open(dir).is_ok() {
            return None;
        }
        Some(guard)
    }

    fn allow_flush(&self) {
        fs::set_permissions(self.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

impl Drop for Unflushable<'_> {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn an_entry_whose_directory_could_not_be_flushed_is_not_reported_as_archived_on_the_next_try() {
    let root = common::fresh_dir("device-entry-unflushed");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let album = root.join("devices/christoph/pixel-9/Camera");
    fs::create_dir_all(&album).unwrap();
    let Some(guard) = Unflushable::make(&album) else {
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
    let Some(guard) = Unflushable::make(&device_dir) else {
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
