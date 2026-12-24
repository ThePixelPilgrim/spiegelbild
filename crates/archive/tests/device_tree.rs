mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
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
