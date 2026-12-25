//! Whole conversations: the device's machine and the server's machine
//! joined in memory by a link (see `common::Link`), with the pretend archive
//! behind the server and pretend pictures behind the device, and every way
//! such a conversation breaks.

mod common;

use std::collections::BTreeMap;
use std::time::Instant;

use common::{
    Archive, Carriage, Event, Kind, Link, Logged, Photo, Stopped, converse, converse_between,
    encode, replay,
};
use spiegelbild_wire::{
    Action, Answer, Began, Command, Decoder, DeviceSession, Ending, Handle, Hash, Limits, Message,
    Offer, Outcome, Picture, Receipt, VERSION, Want, Welcome,
};

fn hash_of(n: u64) -> Hash {
    let mut bytes = [0xa5; 32];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    Hash(bytes)
}

fn content_of(n: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(n as u8))
        .collect()
}

fn photo(n: u64, size: usize) -> Photo {
    Photo {
        picture: Picture {
            handle: Handle(n),
            hash: hash_of(n),
            size: size as u64,
            reported: 1_700_000_000 + n as i64,
            album: "Kamera".to_string(),
            name: format!("{n}.jpg"),
        },
        content: content_of(n, size),
        unreadable: false,
    }
}

/// An archive that knows the bytes of every photo's hash.
fn expecting(photos: &[Photo]) -> Archive {
    let mut archive = Archive::new();
    for photo in photos {
        archive.expect(photo.picture.hash, &photo.content);
    }
    archive
}

fn limits() -> Limits {
    Limits {
        frame_body: 2048,
        string: 32,
        offer: 4,
        unsettled: 8,
        uploads: 3,
    }
}

/// The time a test took, told on its output.
fn timed(name: &str, start: Instant) {
    eprintln!("{name}: {:?}", start.elapsed());
}

#[test]
fn many_new_pictures_are_all_archived_and_each_content_crosses_the_link_once() {
    let start = Instant::now();
    let photos: Vec<Photo> = (0..30).map(|n| photo(n, (n as usize * 37) % 200)).collect();
    for seed in 0..20 {
        let carriage = Carriage::seeded(seed, 1 + seed as usize % 9);
        replay(format!("{carriage:?}"), || {
            let talk = converse(limits(), expecting(&photos), &photos, carriage, &[], 1);
            let round = &talk.rounds[0];
            for photo in &photos {
                let handle = photo.picture.handle;
                assert_eq!(round.endings.get(&handle), Some(&Ending::Archived));
                assert_eq!(
                    talk.archive.stored(photo.picture.hash),
                    Some(&photo.content[..]),
                    "the archive's bytes of {handle:?}"
                );
                assert_eq!(
                    round.content.get(&handle).copied().unwrap_or(0),
                    photo.content.len(),
                    "the bytes of {handle:?} that crossed the link"
                );
            }
            assert_eq!(talk.archive.entries.len(), photos.len());
        });
    }
    timed("many new", start);
}

/// Thirty new photos and one whose name is longer than the server's limit
/// of a string, run under `seeds` between a server and a device built with
/// other limits. Every photo is archived, the long one cannot be, and no
/// protocol error comes; the link checks that the device keeps to the
/// smaller of each limit.
fn between(server: Limits, device: Limits, seeds: std::ops::Range<u64>) {
    let mut photos: Vec<Photo> = (0..30).map(|n| photo(n, (n as usize * 37) % 200)).collect();
    let mut long = photo(30, 20);
    long.picture.name = format!("{}.jpg", "n".repeat(server.string));
    photos.push(long);
    for seed in seeds {
        let carriage = Carriage::seeded(seed, 1 + seed as usize % 9);
        replay(format!("{server:?}, {device:?}, {carriage:?}"), || {
            let talk = converse_between(
                server,
                device,
                expecting(&photos),
                &photos,
                carriage,
                &[],
                1,
            );
            let round = &talk.rounds[0];
            for photo in &photos[..30] {
                let handle = photo.picture.handle;
                assert_eq!(round.endings.get(&handle), Some(&Ending::Archived));
                assert_eq!(
                    talk.archive.stored(photo.picture.hash),
                    Some(&photo.content[..])
                );
            }
            assert_eq!(round.endings.get(&Handle(30)), Some(&Ending::CannotArchive));
            assert_eq!(talk.archive.entries.len(), 30);
        });
    }
}

#[test]
fn a_device_built_with_larger_limits_than_its_server_keeps_to_the_server_s() {
    let start = Instant::now();
    let device = Limits {
        frame_body: 8192,
        string: 64,
        offer: 16,
        unsettled: 40,
        uploads: 8,
    };
    between(limits(), device, 0..20);
    timed("larger device", start);
}

#[test]
fn a_device_built_with_smaller_limits_than_its_server_keeps_to_its_own() {
    let start = Instant::now();
    let device = Limits {
        frame_body: 1024,
        string: 16,
        offer: 2,
        unsettled: 5,
        uploads: 2,
    };
    let server = Limits {
        string: 16,
        ..limits()
    };
    between(server, device, 0..20);
    timed("smaller device", start);
}

#[test]
fn pictures_the_archive_stores_already_are_archived_with_no_content_byte_on_the_link() {
    let start = Instant::now();
    let photos: Vec<Photo> = (0..12).map(|n| photo(n, 50 + n as usize)).collect();
    for seed in 0..10 {
        let mut archive = expecting(&photos);
        for photo in &photos {
            archive.store(photo.picture.hash, &photo.content);
        }
        let carriage = Carriage::seeded(seed, 3);
        replay(format!("{carriage:?}"), || {
            let talk = converse(limits(), archive, &photos, carriage, &[], 1);
            let round = &talk.rounds[0];
            assert!(
                round.endings.values().all(|e| *e == Ending::Archived),
                "{:?}",
                round.endings
            );
            assert_eq!(round.endings.len(), photos.len());
            assert_eq!(round.uploaded, 0, "upload bytes on the link");
            assert_eq!(talk.archive.entries.len(), photos.len());
        });
    }
    timed("stored", start);
}

#[test]
fn a_connection_cut_at_any_byte_loses_nothing_and_sends_no_received_byte_again() {
    let start = Instant::now();
    // One larger than several pieces.
    let photos = vec![photo(1, 5), photo(2, 12), photo(3, 150), photo(4, 0)];
    let mut cuts = 0;
    for (seed, piece) in [(7, 16), (8, 5), (9, 3), (10, 11), (11, 7)] {
        let carriage = Carriage::seeded(seed, piece);
        // The whole exchange, uncut.
        let whole = converse(limits(), expecting(&photos), &photos, carriage, &[], 1);
        let length = whole.rounds[0].delivered;
        assert!(!whole.rounds[0].cut);
        for cut in 1..=length {
            cuts += 1;
            replay(format!("{carriage:?}, cut after {cut} bytes"), || {
                let talk = converse(limits(), expecting(&photos), &photos, carriage, &[cut], 2);
                for photo in &photos {
                    let handle = photo.picture.handle;
                    let endings = talk.endings(handle);
                    let archived = endings.iter().filter(|e| **e == Ending::Archived).count();
                    assert_eq!(archived, 1, "{handle:?} ended {endings:?}");
                    assert_eq!(
                        talk.archive.stored(photo.picture.hash),
                        Some(&photo.content[..])
                    );
                    assert!(
                        talk.archive.entries.iter().any(|(hash, album, name, _)| {
                            *hash == photo.picture.hash
                                && *album == photo.picture.album
                                && *name == photo.picture.name
                        }),
                        "{handle:?} has no entry"
                    );
                }
                // What the archive held when the second connection began is
                // not sent on it.
                if let Some(second) = talk.rounds.get(1) {
                    for event in &second.events {
                        if let Event::Sent { handle, from, .. } = event {
                            let hash = hash_of(handle.0);
                            let held = second.held_before[&hash] as u64;
                            assert!(
                                *from >= held,
                                "{handle:?} sent from {from} again, the archive held {held}"
                            );
                        }
                    }
                }
                assert!(talk.rounds.len() <= 2);
            });
        }
    }
    eprintln!("cut at every byte: {cuts} cuts");
    timed("cut at every byte", start);
}

#[test]
fn a_lost_receipt_is_made_good_on_the_next_connection_without_a_byte() {
    let start = Instant::now();
    let photos = vec![photo(1, 40)];
    let mut link = Link::new(
        limits(),
        expecting(&photos),
        &photos,
        Carriage {
            piece: 8,
            ..Carriage::whole()
        },
    );
    // Run until the archive command is answered, then cut before the
    // Receipt reaches the device.
    while link.server.archive.entries.is_empty() {
        assert_eq!(
            link.step(),
            None,
            "the run ended before the archive command"
        );
    }
    assert!(
        link.server
            .messages()
            .iter()
            .any(|m| matches!(m, Message::Receipt(_))),
        "the Receipt is sent"
    );
    assert!(link.endings().is_empty(), "the device saw the Receipt");
    let archive = link.hang_up();
    assert_eq!(link.endings()[&Handle(1)], Ending::NotEnded);
    // The next connection.
    let mut link = Link::new(limits(), archive, &photos, Carriage::whole());
    assert_eq!(link.run(), Stopped::Quiet);
    assert_eq!(link.endings()[&Handle(1)], Ending::Archived);
    assert!(link.server.messages().contains(&Message::Want(Want {
        first: 0,
        answers: vec![Answer::Stored]
    })));
    assert_eq!(link.upload_delivered(), 0, "bytes on the link");
    link.hang_up();
    timed("lost receipt", start);
}

#[test]
fn two_devices_offering_one_new_content_at_once_end_in_one_stored_content_and_two_receipts() {
    let start = Instant::now();
    let content = content_of(9, 300);
    let device = |album: &str| Photo {
        picture: Picture {
            handle: Handle(9),
            hash: hash_of(9),
            size: content.len() as u64,
            reported: 1_700_000_009,
            album: album.to_string(),
            name: "9.jpg".to_string(),
        },
        content: content.clone(),
        unreadable: false,
    };
    let (a_photo, b_photo) = (device("A"), device("B"));
    let mut world = expecting(std::slice::from_ref(&a_photo));
    let carriage = Carriage {
        piece: 16,
        read: 16,
        window: 32,
        ..Carriage::whole()
    };
    let mut a = Link::new(limits(), Archive::new(), &[a_photo], carriage);
    let mut b = Link::new(
        limits(),
        Archive::new(),
        std::slice::from_ref(&b_photo),
        carriage,
    );
    // Each pair has the one archive while it moves.
    let turn = |link: &mut Link, tag: u64, world: &mut Archive| {
        std::mem::swap(world, &mut link.server.archive);
        link.server.archive.session = tag;
        let stopped = link.step();
        std::mem::swap(world, &mut link.server.archive);
        stopped
    };
    // A moves until it writes the content, part of it received.
    while !(world.held(hash_of(9)) && !world.received(hash_of(9)).is_empty()) {
        assert_eq!(turn(&mut a, 0, &mut world), None);
    }
    // B moves until its picture ended: the content is busy.
    while turn(&mut b, 1, &mut world).is_none() {}
    assert_eq!(b.endings()[&Handle(9)], Ending::OfferAgainLater);
    assert!(
        b.server
            .log
            .iter()
            .any(|l| matches!(l, Logged::Command(Command::Begin { .. }))),
        "B's server began the content"
    );
    assert!(
        b.server
            .answers
            .iter()
            .any(|(_, o)| *o == Outcome::Began(Began::Busy)),
        "B's begin was answered busy: {:?}",
        b.server.answers
    );
    // Now A and B side by side until both are quiet.
    let mut quiet = (false, false);
    while !(quiet.0 && quiet.1) {
        if !quiet.0 {
            quiet.0 = turn(&mut a, 0, &mut world).is_some();
        }
        if !quiet.1 {
            quiet.1 = turn(&mut b, 1, &mut world).is_some();
        }
    }
    assert_eq!(a.endings()[&Handle(9)], Ending::Archived);
    std::mem::swap(&mut world, &mut a.server.archive);
    a.server.archive.session = 0;
    world = a.hang_up();
    std::mem::swap(&mut world, &mut b.server.archive);
    b.server.archive.session = 1;
    world = b.hang_up();
    world.session = 0;
    // B's second round.
    let talk = converse(limits(), world, &[b_photo], carriage, &[], 1);
    assert_eq!(talk.rounds[0].endings[&Handle(9)], Ending::Archived);
    assert_eq!(talk.rounds[0].uploaded, 0);
    assert_eq!(talk.archive.stored(hash_of(9)), Some(&content[..]));
    let mut albums: Vec<&str> = talk
        .archive
        .entries
        .iter()
        .map(|(hash, album, _, _)| {
            assert_eq!(*hash, hash_of(9));
            album.as_str()
        })
        .collect();
    albums.sort();
    assert_eq!(albums, vec!["A", "B"]);
    timed("two devices", start);
}

#[test]
fn bytes_that_do_not_match_the_hash_are_refused_and_nothing_is_stored() {
    let start = Instant::now();
    let good = photo(1, 30);
    let mut bad = photo(2, 30);
    bad.content[7] ^= 0xff;
    let photos = vec![good.clone(), bad.clone()];
    for seed in 0..10 {
        let carriage = Carriage::seeded(seed, 4);
        let archive = {
            let mut a = Archive::new();
            a.expect(good.picture.hash, &good.content);
            a.expect(bad.picture.hash, &photo(2, 30).content);
            a
        };
        replay(format!("{carriage:?}"), || {
            let talk = converse(limits(), archive, &photos, carriage, &[], 1);
            let round = &talk.rounds[0];
            assert_eq!(round.endings[&Handle(1)], Ending::Archived);
            assert_eq!(round.endings[&Handle(2)], Ending::OfferAgainLater);
            assert_eq!(talk.archive.stored(bad.picture.hash), None);
            assert!(talk.archive.received(bad.picture.hash).is_empty());
            assert_eq!(talk.archive.entries.len(), 1);
        });
    }
    timed("mismatch", start);
}

/// Pictures of every kind: new, stored before, received in part elsewhere,
/// with wrong bytes, under a refused name, with a name too long, and one
/// that cannot be read.
fn mixed() -> (Vec<Photo>, Archive) {
    let mut photos: Vec<Photo> = (0..4).map(|n| photo(n, 3 + n as usize * 11)).collect();
    let stored = photo(4, 20);
    let partial = photo(5, 25);
    let mut wrong = photo(6, 9);
    let mut refused = photo(7, 6);
    refused.picture.name = "refused.jpg".to_string();
    let mut long = photo(8, 6);
    long.picture.name = "x".repeat(33);
    let mut unreadable = photo(9, 14);
    unreadable.unreadable = true;
    photos.extend([stored.clone(), partial.clone()]);
    let mut archive = expecting(&photos);
    archive.store(stored.picture.hash, &stored.content);
    archive.receive_elsewhere(partial.picture.hash, &partial.content[..10]);
    archive.expect(wrong.picture.hash, &wrong.content);
    wrong.content[0] ^= 1;
    archive.expect(refused.picture.hash, &refused.content);
    archive.refuse_name("Kamera", "refused.jpg");
    archive.expect(unreadable.picture.hash, &unreadable.content);
    photos.extend([wrong, refused, long, unreadable]);
    (photos, archive)
}

/// What a conversation leaves: the endings, and per photo what the archive
/// stores and has received of it, and its entries.
type Leaves = (
    BTreeMap<Handle, Ending>,
    Vec<(Option<Vec<u8>>, Vec<u8>)>,
    Vec<(Hash, String, String, i64)>,
);

fn outcome_of(photos: &[Photo], carriage: Carriage) -> Leaves {
    let (_, archive) = mixed();
    let talk = converse(limits(), archive, photos, carriage, &[], 1);
    let contents = photos
        .iter()
        .map(|p| {
            let hash = p.picture.hash;
            (
                talk.archive.stored(hash).map(<[u8]>::to_vec),
                talk.archive.received(hash).to_vec(),
            )
        })
        .collect();
    let mut entries = talk.archive.entries.clone();
    entries.sort();
    (talk.rounds[0].endings.clone(), contents, entries)
}

#[test]
fn delivery_in_pieces_of_one_byte_and_in_any_order_ends_as_delivery_whole() {
    let start = Instant::now();
    let (photos, _) = mixed();
    let whole = outcome_of(&photos, Carriage::whole());
    let expected: BTreeMap<Handle, Ending> = [
        (0, Ending::Archived),
        (1, Ending::Archived),
        (2, Ending::Archived),
        (3, Ending::Archived),
        (4, Ending::Archived),
        (5, Ending::Archived),
        (6, Ending::OfferAgainLater),
        (7, Ending::CannotArchive),
        (8, Ending::CannotArchive),
        (9, Ending::OfferAgainLater),
    ]
    .into_iter()
    .map(|(n, e)| (Handle(n), e))
    .collect();
    assert_eq!(whole.0, expected);
    let ones = Carriage {
        piece: 1,
        ..Carriage::whole()
    };
    assert_eq!(outcome_of(&photos, ones), whole, "{ones:?}");
    for seed in 0..200 {
        let carriage = Carriage::seeded(seed, 1);
        replay(format!("{carriage:?}"), || {
            assert_eq!(outcome_of(&photos, carriage), whole);
        });
    }
    timed("pieces and orders", start);
}

#[test]
fn a_large_video_offered_first_is_not_starved_by_photos_offered_after_it() {
    let start = Instant::now();
    // An offer larger than the uploads, so that photos keep being wanted
    // while the video waits; a small bound, so that more photos are handed
    // in meanwhile.
    let limits = Limits {
        offer: 4,
        unsettled: 8,
        uploads: 2,
        ..limits()
    };
    let mut photos = vec![photo(0, 64 << 10)];
    photos.extend((1..=40).map(|n| photo(n, 60 + n as usize)));
    for seed in 0..3 {
        let carriage = Carriage {
            window: 4096,
            read: 1024,
            waiting: 4,
            ..Carriage::seeded(seed, 512)
        };
        replay(format!("{carriage:?}"), || {
            let talk = converse(limits, expecting(&photos), &photos, carriage, &[], 1);
            let events = &talk.rounds[0].events;
            let first_of_video = events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        Event::Sent {
                            handle: Handle(0),
                            ..
                        }
                    )
                })
                .expect("the video sent");
            let archived: Vec<usize> = events
                .iter()
                .enumerate()
                .filter(|(_, e)| matches!(e, Event::Ended { ending: Ending::Archived, handle } if handle.0 > 0))
                .map(|(at, _)| at)
                .collect();
            assert_eq!(archived.len(), 40);
            assert!(
                first_of_video < archived[39],
                "the video began after the last photo's Receipt"
            );
            assert!(
                first_of_video < archived[9],
                "the video began after ten photos were archived"
            );
            assert_eq!(talk.rounds[0].endings[&Handle(0)], Ending::Archived);
        });
    }
    timed("video not starved", start);
}

#[test]
fn photos_behind_a_large_video_are_archived_before_its_last_byte_is_sent() {
    let start = Instant::now();
    let limits = Limits {
        offer: 2,
        unsettled: 6,
        uploads: 2,
        ..limits()
    };
    let mut photos = vec![photo(0, 1 << 20)];
    photos.extend((1..=20).map(|n| photo(n, 100 + n as usize * 15)));
    for seed in 0..3 {
        let carriage = Carriage {
            piece: 1024,
            window: 4096,
            read: 1024,
            ..Carriage::seeded(seed, 1024)
        };
        replay(format!("{carriage:?}"), || {
            let talk = converse(limits, expecting(&photos), &photos, carriage, &[], 1);
            let events = &talk.rounds[0].events;
            let first_of_video = events
                .iter()
                .position(|e| {
                    matches!(
                        e,
                        Event::Sent {
                            handle: Handle(0),
                            ..
                        }
                    )
                })
                .expect("the video sent");
            let last_of_video = events
                .iter()
                .rposition(|e| {
                    matches!(
                        e,
                        Event::Sent {
                            handle: Handle(0),
                            ..
                        }
                    )
                })
                .expect("the video sent");
            for n in 1..=20 {
                let archived = events
                    .iter()
                    .position(|e| {
                        *e == Event::Ended {
                            handle: Handle(n),
                            ending: Ending::Archived,
                        }
                    })
                    .unwrap_or_else(|| panic!("photo {n} not archived"));
                assert!(
                    archived < last_of_video,
                    "photo {n} archived after the video's last byte"
                );
            }
            // The video travelled side by side with the photos.
            let archived_before_video = events[..first_of_video]
                .iter()
                .filter(|e| matches!(e, Event::Ended { .. }))
                .count();
            assert!(
                archived_before_video < 20,
                "the video waited for all photos"
            );
            assert_eq!(
                talk.rounds[0].endings[&Handle(0)],
                Ending::Archived,
                "the video"
            );
        });
    }
    timed("video", start);
}

#[test]
fn a_device_handed_a_hundred_thousand_pictures_takes_only_up_to_its_bound_and_loses_none() {
    let start = Instant::now();
    const PICTURES: u64 = 100_000;
    const BOUND: usize = 1000;
    let picture = |n: u64| Picture {
        handle: Handle(n),
        hash: hash_of(n % 16),
        size: 1,
        reported: 0,
        album: "A".to_string(),
        name: n.to_string(),
    };
    // All of them handed in, the machine says how many it takes and gives
    // the rest back.
    let mut alone = DeviceSession::new(Limits::default(), BOUND, 64);
    let mut taken = 0;
    for n in 0..PICTURES {
        let room = alone.room();
        match alone.offer(picture(n)) {
            Ok(()) => {
                assert!(room > 0);
                taken += 1;
            }
            Err(back) => {
                assert_eq!(room, 0);
                assert_eq!(back, picture(n), "given back unchanged");
            }
        }
    }
    assert_eq!(taken, BOUND);
    // All of them through the machine, handed in as places come free,
    // against a server that answers every Offer at once: stored, and a
    // Receipt for all. None is lost and none ends twice. (The machine
    // recounts its unsettled pictures after every input in a debug build:
    // the limits are kept small.)
    let limits = Limits {
        offer: 64,
        unsettled: 256,
        ..Limits::default()
    };
    let mut device = DeviceSession::new(limits, BOUND, 64);
    let mut decoder = Decoder::new(limits);
    let mut ended = vec![false; PICTURES as usize];
    let mut next = 0;
    let mut archived = 0;
    loop {
        while next < PICTURES {
            match device.offer(picture(next)) {
                Ok(()) => next += 1,
                Err(back) => {
                    assert_eq!(back, picture(next));
                    break;
                }
            }
        }
        let bytes = device.take_bytes();
        device.control_written();
        let mut actions = 0;
        while let Some(action) = device.next_action() {
            actions += 1;
            let Action::Ended { handle, ending } = action else {
                panic!("{action:?}");
            };
            assert_eq!(ending, Ending::Archived);
            assert!(!ended[handle.0 as usize], "{handle:?} ended twice");
            ended[handle.0 as usize] = true;
            archived += 1;
        }
        let mut reply = Vec::new();
        let mut input = &bytes[..];
        while let Some(message) = decoder.next_message(&mut input).unwrap() {
            match message {
                Message::Hello(_) => reply.extend(encode(&Message::Welcome(Welcome {
                    version: VERSION,
                    limits,
                }))),
                Message::Offer(Offer { first, pictures }) => {
                    let count = pictures.len() as u64;
                    reply.extend(encode(&Message::Want(Want {
                        first,
                        answers: vec![Answer::Stored; count as usize],
                    })));
                    reply.extend(encode(&Message::Receipt(Receipt {
                        pictures: (first..first + count).collect(),
                    })));
                }
                other => panic!("{other:?}"),
            }
        }
        if reply.is_empty() && actions == 0 && bytes.is_empty() {
            break;
        }
        device.control_bytes(&reply);
    }
    assert_eq!(next, PICTURES);
    assert_eq!(archived, PICTURES);
    // And ten thousand of them through the link to the server's machine.
    let photos: Vec<Photo> = (0..10_000)
        .map(|n| Photo {
            picture: picture(n),
            content: content_of(n % 16, 1),
            unreadable: false,
        })
        .collect();
    let mut archive = Archive::new();
    for n in 0..16 {
        archive.store(hash_of(n), &content_of(n, 1));
    }
    let carriage = Carriage {
        waiting: BOUND,
        ..Carriage::whole()
    };
    // In a debug build both machines and the server's driver recount
    // their unsettled pictures after every input: small limits keep this
    // fast, and limits that work together (one Offer and the uploads within
    // the unsettled), or the device refuses the Welcome. The bound of
    // waiting pictures is the device's own.
    let limits = Limits {
        offer: 8,
        unsettled: 16,
        uploads: 8,
        ..Limits::default()
    };
    let talk = converse(limits, archive, &photos, carriage, &[], 1);
    let round = &talk.rounds[0];
    assert_eq!(round.endings.len(), photos.len());
    assert!(round.endings.values().all(|e| *e == Ending::Archived));
    assert_eq!(talk.archive.entries.len(), photos.len());
    timed("a hundred thousand", start);
}

#[test]
fn a_device_with_a_small_frame_takes_a_receipt_as_large_as_the_agreed_unsettled_allow() {
    let start = Instant::now();
    // A re-sync: every picture stored already. The archive's answers are
    // held back and given together, so that one Receipt of a few thousand
    // numbers, most of them two bytes, comes back: larger than the
    // device's frame.
    const PICTURES: u64 = 3000;
    let device = Limits {
        frame_body: 2048,
        string: 32,
        offer: 64,
        unsettled: 4096,
        uploads: 16,
    };
    let photos: Vec<Photo> = (0..PICTURES).map(|n| photo(n, 1)).collect();
    let mut archive = expecting(&photos);
    for photo in &photos {
        archive.store(photo.picture.hash, &photo.content);
    }
    let carriage = Carriage {
        waiting: 4096,
        ..Carriage::whole()
    };
    let mut link = Link::between(Limits::default(), device, archive, &photos, carriage);
    link.server.hold.insert(Kind::Archive);
    while link.server.held() < PICTURES as usize {
        assert_eq!(
            link.step(),
            None,
            "quiet before every archive command is held"
        );
    }
    link.server.release_all_at_once();
    let largest = link
        .server
        .messages()
        .iter()
        .filter_map(|m| match m {
            Message::Receipt(_) => Some(encode(m).len()),
            _ => None,
        })
        .max();
    assert!(
        largest.is_some_and(|len| len > device.frame_body),
        "no Receipt larger than the device's frame: {largest:?}"
    );
    assert_eq!(link.run(), Stopped::Quiet);
    let endings = link.endings();
    assert_eq!(endings.len(), photos.len());
    assert!(endings.values().all(|e| *e == Ending::Archived));
    link.hang_up();
    timed("small frame, large receipt", start);
}
