mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;

use spiegelbild_archive::{ContentHash, ContentStore, FinishError, Layout, ReceiveError};

fn hash_of(bytes: &[u8]) -> ContentHash {
    ContentHash::of_reader(bytes).unwrap().0
}

#[test]
fn bytes_sent_in_pieces_become_one_stored_content() {
    let root = common::fresh_dir("store-whole");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![3u8; 150_000];
    let hash = hash_of(&bytes);

    assert!(!store.contains(&hash));
    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(receiving.offset(), 0);
    for piece in bytes.chunks(40_000) {
        receiving.write(piece).unwrap();
    }
    receiving.finish().unwrap();

    assert!(store.contains(&hash));
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
    assert!(
        !layout.partial_path(&hash).exists(),
        "the partial upload is left behind"
    );
    assert_eq!(store.received_len(&hash), 0);
}

#[test]
fn a_broken_transfer_goes_on_at_the_first_missing_byte() {
    let root = common::fresh_dir("store-resume");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let hash = hash_of(&bytes);

    let mut first = store.receive(hash, bytes.len() as u64).unwrap();
    first.write(&bytes[..60_000]).unwrap();
    drop(first); // the connection broke

    assert!(!store.contains(&hash));
    assert_eq!(store.received_len(&hash), 60_000);

    let mut second = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(second.offset(), 60_000);
    second.write(&bytes[60_000..]).unwrap();
    second.finish().unwrap();

    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
}

#[test]
fn finishing_too_early_keeps_what_was_received() {
    let root = common::fresh_dir("store-incomplete");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![9u8; 1000];
    let hash = hash_of(&bytes);

    let mut receiving = store.receive(hash, 1000).unwrap();
    receiving.write(&bytes[..400]).unwrap();
    let error = receiving.finish().unwrap_err();

    assert!(
        matches!(
            error,
            FinishError::Incomplete {
                have: 400,
                want: 1000
            }
        ),
        "{error:?}"
    );
    assert!(!store.contains(&hash));
    assert_eq!(store.received_len(&hash), 400);
}

#[test]
fn bytes_that_do_not_match_the_hash_are_discarded_and_never_stored() {
    let root = common::fresh_dir("store-mismatch");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"the bytes the device announced");

    let wrong = b"the bytes the device sent     ";
    let mut receiving = store.receive(hash, wrong.len() as u64).unwrap();
    receiving.write(wrong).unwrap();
    let error = receiving.finish().unwrap_err();

    assert!(matches!(error, FinishError::HashMismatch), "{error:?}");
    assert!(!store.contains(&hash));
    assert_eq!(
        store.received_len(&hash),
        0,
        "the wrong bytes are not discarded"
    );
}

#[test]
fn more_bytes_than_announced_are_refused() {
    let root = common::fresh_dir("store-too-many");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"abc");

    let mut receiving = store.receive(hash, 3).unwrap();
    receiving.write(b"ab").unwrap();
    assert!(receiving.write(b"cd").is_err());
    assert_eq!(receiving.offset(), 2, "refused bytes must not count");
}

#[test]
fn a_stored_content_is_not_received_again_and_keeps_its_file() {
    let root = common::fresh_dir("store-again");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"once");

    let mut receiving = store.receive(hash, 4).unwrap();
    receiving.write(b"once").unwrap();
    receiving.finish().unwrap();
    let inode = fs::metadata(layout.content_path(&hash)).unwrap().ino();

    assert!(matches!(
        store.receive(hash, 4),
        Err(ReceiveError::AlreadyStored)
    ));
    assert_eq!(
        fs::metadata(layout.content_path(&hash)).unwrap().ino(),
        inode
    );
}

#[test]
fn a_second_sender_of_one_content_is_told_to_wait() {
    let root = common::fresh_dir("store-busy");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"both at once");

    let first = store.receive(hash, 12).unwrap();
    assert!(matches!(store.receive(hash, 12), Err(ReceiveError::Busy)));
    drop(first);
    assert!(store.receive(hash, 12).is_ok());
}

#[test]
fn a_partial_upload_longer_than_the_content_starts_again() {
    let root = common::fresh_dir("store-overlong");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"short");
    fs::write(layout.partial_path(&hash), b"far too many bytes").unwrap();

    let mut receiving = store.receive(hash, 5).unwrap();
    assert_eq!(receiving.offset(), 0);
    receiving.write(b"short").unwrap();
    receiving.finish().unwrap();
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), b"short");
}

#[test]
fn refused_bytes_do_not_spoil_the_rest_of_the_transfer() {
    let root = common::fresh_dir("store-refused-then-go-on");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"abc");

    let mut receiving = store.receive(hash, 3).unwrap();
    receiving.write(b"ab").unwrap();
    assert!(receiving.write(b"cd").is_err());
    receiving.write(b"c").unwrap();
    receiving.finish().unwrap();
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), b"abc");
}

#[test]
fn a_partial_unlinked_by_an_earlier_holder_is_received_afresh() {
    let root = common::fresh_dir("store-unlinked-earlier");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = b"the right bytes";
    let hash = hash_of(bytes);
    let partial = layout.partial_path(&hash);

    // An earlier holder: it locks the partial, unlinks it, and lets go.
    let earlier = fs::File::create(&partial).unwrap();
    earlier.lock().unwrap();
    fs::remove_file(&partial).unwrap();
    drop(earlier);

    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(receiving.offset(), 0);
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
    assert!(!partial.exists(), "the partial upload is left behind");
}

#[test]
fn a_locked_file_no_longer_at_the_partial_path_does_not_block_a_sender() {
    let root = common::fresh_dir("store-unlinked-locked");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = b"the right bytes";
    let hash = hash_of(bytes);
    let partial = layout.partial_path(&hash);

    // A holder that unlinked the partial and still holds its lock.
    let mut stale = fs::File::create(&partial).unwrap();
    stale.lock().unwrap();
    std::io::Write::write_all(&mut stale, b"stale bytes").unwrap();
    fs::remove_file(&partial).unwrap();

    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(receiving.offset(), 0);
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
    drop(stale);
}

#[test]
fn a_partial_left_linked_to_its_stored_content_is_removed() {
    let root = common::fresh_dir("store-leftover-link");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"once");

    let mut receiving = store.receive(hash, 4).unwrap();
    receiving.write(b"once").unwrap();
    receiving.finish().unwrap();
    let stored = layout.content_path(&hash);
    let inode = fs::metadata(&stored).unwrap().ino();
    // A crash between the link and the removal of the partial upload.
    fs::hard_link(&stored, layout.partial_path(&hash)).unwrap();

    assert!(matches!(
        store.receive(hash, 4),
        Err(ReceiveError::AlreadyStored)
    ));
    assert!(
        !layout.partial_path(&hash).exists(),
        "the leftover partial is kept"
    );
    assert_eq!(fs::metadata(&stored).unwrap().ino(), inode);
    assert_eq!(fs::read(&stored).unwrap(), b"once");
}

#[test]
fn a_partial_that_is_a_second_link_to_another_file_is_never_written_to() {
    let root = common::fresh_dir("store-partial-linked-elsewhere");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"short");
    let other = root.join("other-file");
    fs::write(&other, b"bytes of some other file").unwrap();
    fs::hard_link(&other, layout.partial_path(&hash)).unwrap();

    // Offered smaller than the file, so that a write would truncate it.
    let result = store.receive(hash, 5);

    assert!(
        matches!(result, Err(ReceiveError::Io(_))),
        "{:?}",
        result.map(|receiving| receiving.offset())
    );
    assert_eq!(fs::read(&other).unwrap(), b"bytes of some other file");
}
