mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use spiegelbild_archive::{ContentHash, ContentStore, FinishError, Held, Layout, ReceiveError};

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

/// A partial upload of the first `n` bytes of `bytes`, as a broken transfer
/// leaves it.
fn leave_partial(store: &ContentStore<'_>, bytes: &[u8], n: usize) -> ContentHash {
    let hash = hash_of(bytes);
    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    receiving.write(&bytes[..n]).unwrap();
    drop(receiving);
    hash
}

#[test]
fn a_look_up_of_a_content_never_sent_finds_nothing_received() {
    let root = common::fresh_dir("store-look-up-nothing");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"never sent");

    assert_eq!(store.look_up(&hash, 10).unwrap(), Held::Received(0));
    assert!(
        !layout.partial_path(&hash).exists(),
        "the look-up made a partial upload"
    );
}

#[test]
fn a_look_up_of_a_partial_upload_finds_its_length() {
    let root = common::fresh_dir("store-look-up-partial");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![7u8; 5000];
    let hash = leave_partial(&store, &bytes, 1234);

    assert_eq!(store.look_up(&hash, 5000).unwrap(), Held::Received(1234));
}

#[test]
fn a_look_up_of_a_stored_content_finds_it_stored() {
    let root = common::fresh_dir("store-look-up-stored");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = b"stored once";
    let hash = leave_partial(&store, bytes, 0);
    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();

    assert_eq!(
        store.look_up(&hash, bytes.len() as u64).unwrap(),
        Held::Stored
    );
}

#[test]
fn a_stored_content_with_a_partial_upload_left_beside_it_is_stored() {
    let root = common::fresh_dir("store-look-up-stored-and-partial");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = b"stored once";
    let hash = hash_of(bytes);
    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    // A crash between the link and the removal of the partial upload.
    fs::hard_link(layout.content_path(&hash), layout.partial_path(&hash)).unwrap();

    assert_eq!(
        store.look_up(&hash, bytes.len() as u64).unwrap(),
        Held::Stored
    );
    assert!(
        layout.partial_path(&hash).exists(),
        "the look-up changed the disk"
    );
}

#[test]
fn a_partial_upload_of_exactly_the_offered_size_counts_whole() {
    let root = common::fresh_dir("store-look-up-whole-partial");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![5u8; 777];
    let hash = leave_partial(&store, &bytes, 777);

    assert_eq!(store.look_up(&hash, 777).unwrap(), Held::Received(777));
}

#[test]
fn a_partial_upload_longer_than_the_offered_size_counts_as_nothing_received() {
    let root = common::fresh_dir("store-look-up-overlong");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"short");
    fs::write(layout.partial_path(&hash), b"far too many bytes").unwrap();

    assert_eq!(store.look_up(&hash, 5).unwrap(), Held::Received(0));
    assert_eq!(
        fs::read(layout.partial_path(&hash)).unwrap(),
        b"far too many bytes",
        "the look-up changed the partial upload"
    );
}

#[test]
fn a_partial_upload_that_no_one_may_open_is_looked_up_all_the_same() {
    let root = common::fresh_dir("store-look-up-unreadable");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let size = 64 * 1024 * 1024;
    let hash = hash_of(b"a video of 64 MiB");
    let partial = layout.partial_path(&hash);
    // A sparse partial of 64 MiB less one byte that no read can open: the
    // look-up must find its length without opening or reading it.
    fs::File::create(&partial)
        .unwrap()
        .set_len(size - 1)
        .unwrap();
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&partial).is_ok() {
        eprintln!("skipped: this process opens any file (root)");
        return;
    }

    let held = store.look_up(&hash, size);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(held.unwrap(), Held::Received(size - 1));
}

#[test]
fn a_look_up_that_cannot_look_is_an_error_and_not_nothing_received() {
    let root = common::fresh_dir("store-look-up-error");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![7u8; 100];
    let hash = leave_partial(&store, &bytes, 50);
    let partial_dir = layout.partial_path(&hash).parent().unwrap().to_path_buf();
    // A directory that may be listed but not searched: no stat in it works.
    fs::set_permissions(&partial_dir, fs::Permissions::from_mode(0o600)).unwrap();
    let blind = fs::metadata(layout.partial_path(&hash)).is_err();

    let held = store.look_up(&hash, 100);
    fs::set_permissions(&partial_dir, fs::Permissions::from_mode(0o700)).unwrap();
    if !blind {
        eprintln!("skipped: this process searches any directory (root)");
        return;
    }
    assert!(held.is_err(), "{held:?}");
}

#[test]
fn senders_of_one_content_at_once_end_in_one_stored_content() {
    const SENDERS: usize = 8;
    const ROUNDS: u32 = 100;
    let root = common::fresh_dir("store-senders-at-once");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);

    for round in 0..ROUNDS {
        // A fresh content every round, of a size that differs from round to round.
        let bytes: Vec<u8> = (0..20_000 + round * 37)
            .map(|i| (i.wrapping_mul(31).wrapping_add(round) % 251) as u8)
            .collect();
        let hash = hash_of(&bytes);
        let start = std::sync::Barrier::new(SENDERS);

        // Per sender: `true` when it was handed a `Receiving` and stored the
        // content, `false` when it was told the content is already stored.
        let results: Vec<Result<bool, String>> = std::thread::scope(|scope| {
            let senders: Vec<_> = (0..SENDERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        // A sender told to wait tries again at once, so that
                        // tries fall on every moment of another's finish.
                        loop {
                            match store.receive(hash, bytes.len() as u64) {
                                Ok(mut receiving) => {
                                    let from = receiving.offset() as usize;
                                    for piece in bytes[from..].chunks(4096) {
                                        receiving
                                            .write(piece)
                                            .map_err(|e| format!("write: {e}"))?;
                                    }
                                    return receiving
                                        .finish()
                                        .map(|()| true)
                                        .map_err(|e| format!("finish: {e:?}"));
                                }
                                Err(ReceiveError::AlreadyStored) => return Ok(false),
                                Err(ReceiveError::Busy) => std::thread::yield_now(),
                                Err(ReceiveError::Io(error)) => {
                                    return Err(format!("receive: {error}"));
                                }
                            }
                        }
                    })
                })
                .collect();
            senders.into_iter().map(|s| s.join().unwrap()).collect()
        });

        for result in &results {
            assert!(result.is_ok(), "round {round}: a sender got {result:?}");
        }
        // The lock lets one holder at a time; the first stores the content,
        // and every later one finds it stored after taking the lock.
        let storers = results.iter().filter(|r| matches!(r, Ok(true))).count();
        assert_eq!(
            storers, 1,
            "round {round}: {storers} senders were handed a Receiving and stored the content"
        );
        let stored = layout.content_path(&hash);
        assert_eq!(fs::read(&stored).unwrap(), bytes, "round {round}");
        assert_eq!(
            fs::metadata(&stored).unwrap().nlink(),
            1,
            "round {round}: the content is linked more than once"
        );
        assert!(
            !layout.partial_path(&hash).exists(),
            "round {round}: a partial upload is left behind"
        );
    }
    let partial_dir = layout
        .partial_path(&hash_of(b""))
        .parent()
        .unwrap()
        .to_path_buf();
    assert_eq!(fs::read_dir(partial_dir).unwrap().count(), 0);
}
