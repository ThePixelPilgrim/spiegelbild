//! The device's machine alone: what it sends and asks for, given the bytes
//! of a server written out by hand.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use common::{Counter, encode, messages};
use spiegelbild_wire::Decoder;
use spiegelbild_wire::{
    Action, Answer, DeviceSession, Ending, GivenUp, Handle, Hash, Hello, Limits, Message, Offer,
    Offered, Picture, ProtocolError, Reason, Receipt, Refusal, UploadHeader, VERSION, Want,
    Welcome,
};

fn hash(n: u8) -> Hash {
    Hash([n; 32])
}

fn picture(n: u64, size: u64) -> Picture {
    Picture {
        handle: Handle(100 + n),
        hash: hash(n as u8),
        size,
        reported: 1_700_000_000 + n as i64,
        album: "Urlaub".to_string(),
        name: format!("IMG_{n}.jpg"),
    }
}

fn offered(picture: &Picture) -> Offered {
    Offered {
        hash: picture.hash,
        size: picture.size,
        reported: picture.reported,
        album: picture.album.clone(),
        name: picture.name.clone(),
    }
}

/// A Welcome of a server with the default limits: a device built with
/// smaller ones keeps to its own.
fn welcome() -> Vec<u8> {
    encode(&Message::Welcome(Welcome {
        version: VERSION,
        limits: Limits::default(),
    }))
}

fn want(first: u64, answers: Vec<Answer>) -> Vec<u8> {
    encode(&Message::Want(Want { first, answers }))
}

fn receipt(pictures: Vec<u64>) -> Vec<u8> {
    encode(&Message::Receipt(Receipt { pictures }))
}

fn refusal(picture: u64, reason: Reason) -> Vec<u8> {
    encode(&Message::Refusal(Refusal { picture, reason }))
}

fn header(picture: u64, from: u64) -> Vec<u8> {
    let mut out = Vec::new();
    UploadHeader { picture, from }.encode(&mut out).unwrap();
    out
}

fn ended(handle: Handle, ending: Ending) -> Action {
    Action::Ended { handle, ending }
}

fn limits() -> Limits {
    Limits {
        frame_body: 1000,
        string: 64,
        offer: 3,
        unsettled: 5,
        uploads: 2,
    }
}

/// A driver that does what the test says: it takes every output after
/// every input, and writes control bytes at once unless told to hold them.
struct Dev {
    session: DeviceSession,
    /// Every control byte the machine sent.
    sent: Vec<u8>,
    /// Every action, in order.
    actions: Vec<Action>,
    /// Control bytes are reported written at once.
    write_at_once: bool,
}

impl Dev {
    fn new(limits: Limits) -> Self {
        Dev::with(limits, 16, 4)
    }

    fn with(limits: Limits, waiting: usize, read: usize) -> Self {
        let mut dev = Dev {
            session: DeviceSession::new(limits, waiting, read),
            sent: Vec::new(),
            actions: Vec::new(),
            write_at_once: true,
        };
        dev.drain();
        dev
    }

    /// A device past its Hello and the server's Welcome.
    fn welcomed(limits: Limits) -> Self {
        let mut dev = Dev::new(limits);
        dev.control(&welcome());
        dev
    }

    fn drain(&mut self) {
        loop {
            let bytes = self.session.take_bytes();
            let mut more = false;
            while let Some(action) = self.session.next_action() {
                self.actions.push(action);
                more = true;
            }
            if !bytes.is_empty() {
                self.sent.extend_from_slice(&bytes);
                if self.write_at_once {
                    self.session.control_written();
                    more = true;
                }
            }
            if !more {
                return;
            }
        }
    }

    fn offer(&mut self, picture: Picture) {
        self.session.offer(picture).expect("room for the picture");
        self.drain();
    }

    fn control(&mut self, bytes: &[u8]) {
        self.session.control_bytes(bytes);
        self.drain();
    }

    fn written(&mut self, stream: u64) {
        self.session.upload_written(stream);
        self.drain();
    }

    fn sent_messages(&self) -> Vec<Message> {
        messages(&self.sent, Limits::default())
    }

    fn offers(&self) -> Vec<Offer> {
        self.sent_messages()
            .into_iter()
            .filter_map(|m| match m {
                Message::Offer(offer) => Some(offer),
                _ => None,
            })
            .collect()
    }

    fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    fn end(&self) -> Option<ProtocolError> {
        self.actions.iter().find_map(|a| match a {
            Action::End(error) => Some(error.clone()),
            _ => None,
        })
    }
}

#[test]
fn hello_goes_first_and_nothing_is_offered_before_welcome() {
    let mut dev = Dev::new(limits());
    assert_eq!(
        dev.sent_messages(),
        vec![Message::Hello(Hello { version: VERSION })]
    );
    dev.offer(picture(0, 10));
    assert_eq!(dev.sent_messages().len(), 1, "an Offer before Welcome");
    dev.control(&welcome());
    assert_eq!(
        dev.offers(),
        vec![Offer {
            first: 0,
            pictures: vec![offered(&picture(0, 10))]
        }]
    );
}

#[test]
fn a_welcome_with_another_version_ends_the_session() {
    let mut dev = Dev::new(limits());
    dev.offer(picture(0, 10));
    dev.control(&encode(&Message::Welcome(Welcome {
        version: 2,
        limits: Limits::default(),
    })));
    assert_eq!(
        dev.take_actions(),
        vec![
            ended(Handle(100), Ending::NotEnded),
            Action::End(ProtocolError::UnsupportedVersion(2))
        ]
    );
    assert_eq!(dev.sent_messages().len(), 1, "only the Hello");
}

fn welcome_with(limits: Limits) -> Vec<u8> {
    encode(&Message::Welcome(Welcome {
        version: VERSION,
        limits,
    }))
}

#[test]
fn a_welcome_with_a_limit_of_zero_or_with_limits_that_cannot_work_together_ends_the_session() {
    let unworkable = [
        Limits {
            uploads: 0,
            ..Limits::default()
        },
        Limits {
            frame_body: 0,
            ..Limits::default()
        },
        Limits {
            string: 0,
            ..Limits::default()
        },
        // Fewer unsettled than one Offer and the uploads.
        Limits {
            offer: 1024,
            unsettled: 1027,
            uploads: 4,
            ..Limits::default()
        },
    ];
    for server in unworkable {
        let mut dev = Dev::new(limits());
        dev.offer(picture(0, 10));
        dev.control(&welcome_with(server));
        assert_eq!(
            dev.take_actions(),
            vec![
                ended(Handle(100), Ending::NotEnded),
                Action::End(ProtocolError::UnworkableLimits)
            ],
            "{server:?}"
        );
        assert_eq!(dev.sent_messages().len(), 1, "only the Hello");
    }
}

#[test]
fn from_the_welcome_on_the_device_reads_frames_as_large_as_a_receipt_of_the_agreed_unsettled() {
    // A frame of 100 bytes and 120 unsettled: a Receipt of the server may
    // take 2 + 8 × 120 bytes.
    let small = Limits {
        frame_body: 100,
        string: 16,
        offer: 3,
        unsettled: 120,
        uploads: 2,
    };
    // A Receipt of 61 two-byte numbers, none offered: 123 bytes of body.
    let large = receipt((1000..1061).collect());
    assert!(large.len() > 100 + 2);
    let mut both = welcome();
    both.extend_from_slice(&large);
    // The Welcome and the Receipt in one piece; and split inside the
    // Receipt, its first bytes with the Welcome.
    let welcome_len = welcome().len();
    for cut in [
        both.len(),
        welcome_len + 1,
        welcome_len + 3,
        welcome_len + 60,
    ] {
        let mut dev = Dev::new(small);
        dev.control(&both[..cut]);
        dev.control(&both[cut..]);
        assert_eq!(
            dev.end(),
            Some(ProtocolError::UnofferedPicture { picture: 1000 }),
            "cut at {cut}"
        );
    }
    // A frame beyond the larger of the two is still refused.
    let mut dev = Dev::new(Limits {
        unsettled: 5,
        ..small
    });
    dev.control(&both);
    assert!(
        matches!(
            dev.end(),
            Some(ProtocolError::FrameTooLarge { limit: 100, .. })
        ),
        "{:?}",
        dev.end()
    );
}

#[test]
fn from_the_welcome_on_the_device_keeps_to_the_smaller_of_each_limit() {
    // The server's limits are smaller than the device's.
    let server = Limits {
        frame_body: 1000,
        string: 9,
        offer: 2,
        unsettled: 3,
        uploads: 1,
    };
    let mut dev = Dev::new(Limits {
        frame_body: 1000,
        string: 64,
        offer: 6,
        unsettled: 12,
        uploads: 4,
    });
    for n in 0..6 {
        dev.offer(picture(n, 10));
    }
    // A name within the device's limit and beyond the server's.
    let long = Picture {
        name: "IMG_long.jpg".to_string(),
        ..picture(9, 10)
    };
    dev.offer(long);
    dev.control(&welcome_with(server));
    assert_eq!(dev.end(), None);
    assert!(
        dev.actions
            .contains(&ended(Handle(109), Ending::CannotArchive)),
        "{:?}",
        dev.actions
    );
    // Two per Offer, three unsettled at most: one free place is no batch.
    assert_eq!(counts(&dev), vec![2]);
    // One upload at a time.
    dev.control(&want(0, vec![Answer::Send { from: 0 }; 2]));
    let opens = |dev: &Dev| {
        dev.actions
            .iter()
            .filter(|a| matches!(a, Action::Open { .. }))
            .count()
    };
    assert_eq!(opens(&dev), 1);
    assert_eq!(counts(&dev), vec![2]);

    // The server's limits are larger: the device keeps to its own.
    let mut dev = Dev::new(limits());
    for n in 0..8 {
        dev.offer(picture(n, 10));
    }
    dev.control(&welcome_with(Limits::default()));
    assert_eq!(counts(&dev), vec![3]);
    dev.control(&want(0, vec![Answer::Send { from: 0 }; 3]));
    assert_eq!(opens(&dev), 2);
}

#[test]
fn pictures_are_offered_in_batches_up_to_the_limits_of_an_offer_and_of_the_unsettled() {
    let mut dev = Dev::new(limits());
    for n in 0..8 {
        dev.offer(picture(n, 10));
    }
    dev.control(&welcome());
    let counts = |dev: &Dev| -> Vec<(u64, usize)> {
        dev.offers()
            .iter()
            .map(|o| (o.first, o.pictures.len()))
            .collect()
    };
    // Three per Offer, five unsettled at most: two free places are not a
    // full batch.
    assert_eq!(counts(&dev), vec![(0, 3)]);
    // Two of the first three are settled (busy): four places are free.
    dev.control(&want(0, vec![Answer::Busy, Answer::Busy, Answer::Stored]));
    assert_eq!(counts(&dev), vec![(0, 3), (3, 3)]);
    // Two wait, fewer than a batch: they go once every Offer has its Want.
    dev.control(&want(3, vec![Answer::Busy; 3]));
    assert_eq!(counts(&dev), vec![(0, 3), (3, 3), (6, 2)]);
}

/// The counts of the Offers sent so far.
fn counts(dev: &Dev) -> Vec<usize> {
    dev.offers().iter().map(|o| o.pictures.len()).collect()
}

#[test]
fn pictures_handed_in_one_at_a_time_go_out_in_offers_of_the_limits_size() {
    let mut dev = Dev::welcomed(Limits {
        offer: 3,
        unsettled: 9,
        ..limits()
    });
    for n in 0..8 {
        dev.offer(picture(n, 10));
    }
    // The first goes at once, no Offer being out; the rest in full
    // batches; the eighth waits while an Offer awaits its Want.
    assert_eq!(counts(&dev), vec![1, 3, 3]);
    // The last of them still goes, once every Offer has its Want.
    dev.control(&want(0, vec![Answer::Busy]));
    dev.control(&want(1, vec![Answer::Busy; 3]));
    assert_eq!(counts(&dev), vec![1, 3, 3]);
    dev.control(&want(4, vec![Answer::Busy; 3]));
    assert_eq!(counts(&dev), vec![1, 3, 3, 1]);
    assert_eq!(dev.offers()[3].first, 7);
}

#[test]
fn with_a_backlog_receipts_one_by_one_lead_to_refills_of_full_size_and_the_last_still_go() {
    let mut dev = Dev::with(
        Limits {
            offer: 3,
            unsettled: 6,
            ..limits()
        },
        16,
        4,
    );
    for n in 0..14 {
        dev.offer(picture(n, 10));
    }
    dev.control(&welcome());
    assert_eq!(counts(&dev), vec![3, 3]);
    dev.control(&want(0, vec![Answer::Stored; 3]));
    dev.control(&want(3, vec![Answer::Stored; 3]));
    let mut first = 6;
    for number in 0..14 {
        dev.control(&receipt(vec![number]));
        // Every refill is of full size, but for the last, which goes once
        // nothing is unsettled.
        let offers = dev.offers();
        let last = offers.last().unwrap();
        if last.first == first {
            let mut bytes = Vec::new();
            bytes.extend(want(first, vec![Answer::Stored; last.pictures.len()]));
            dev.control(&bytes);
            first += last.pictures.len() as u64;
        }
    }
    assert_eq!(counts(&dev), vec![3, 3, 3, 3, 2]);
    let archived = dev
        .actions
        .iter()
        .filter(|a| {
            matches!(
                a,
                Action::Ended {
                    ending: Ending::Archived,
                    ..
                }
            )
        })
        .count();
    assert_eq!(archived, 14);
}

#[test]
fn an_offer_is_cut_so_that_its_body_fits_a_frame() {
    let limits = Limits {
        frame_body: 300,
        string: 100,
        offer: 10,
        unsettled: 20,
        uploads: 2,
    };
    let mut dev = Dev::new(limits);
    for n in 0..6 {
        let mut p = picture(n, 10);
        p.name = format!("{n}{}", "x".repeat(79));
        dev.offer(p);
    }
    dev.control(&welcome());
    dev.control(&want(0, vec![Answer::Busy; 2]));
    dev.control(&want(2, vec![Answer::Busy; 2]));
    let offers = dev.offers();
    let mut bodies = Vec::new();
    for offer in &offers {
        let frame = encode(&Message::Offer(offer.clone()));
        // Type, a two-byte length, the body.
        bodies.push(frame.len() - 3);
    }
    assert!(
        bodies.iter().all(|&len| len <= 300),
        "bodies {bodies:?} over 300"
    );
    let counts: Vec<usize> = offers.iter().map(|o| o.pictures.len()).collect();
    assert_eq!(counts, vec![2, 2, 2]);
}

#[test]
fn a_picture_whose_name_is_too_long_ends_at_once_and_is_never_offered() {
    let mut dev = Dev::welcomed(limits());
    let mut long = picture(0, 10);
    long.name = "x".repeat(65);
    let mut long_album = picture(1, 10);
    long_album.album = "y".repeat(65);
    dev.session.offer(long).unwrap();
    dev.session.offer(long_album).unwrap();
    dev.drain();
    assert_eq!(
        dev.take_actions(),
        vec![
            ended(Handle(100), Ending::CannotArchive),
            ended(Handle(101), Ending::CannotArchive)
        ]
    );
    assert!(dev.offers().is_empty());
    dev.offer(picture(2, 10));
    assert_eq!(dev.offers()[0].first, 0, "the long ones took no number");
}

#[test]
fn the_machine_takes_pictures_only_up_to_its_bound_and_says_how_many_more() {
    let mut dev = Dev::with(limits(), 3, 4);
    assert_eq!(dev.session.room(), 3);
    for n in 0..3 {
        dev.offer(picture(n, 10));
    }
    assert_eq!(dev.session.room(), 0);
    let back = dev.session.offer(picture(3, 10));
    assert_eq!(back, Err(picture(3, 10)), "the fourth is given back");
    // Offered after Welcome, they no longer wait.
    dev.control(&welcome());
    assert_eq!(dev.session.room(), 3);
}

#[test]
fn no_new_offer_is_made_while_control_bytes_are_unwritten() {
    let mut dev = Dev::welcomed(Limits {
        unsettled: 1,
        ..limits()
    });
    dev.write_at_once = false;
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    assert_eq!(dev.offers().len(), 1);
    // The place comes free, but the Offer is not written yet.
    dev.control(&want(0, vec![Answer::Busy]));
    assert_eq!(dev.offers().len(), 1, "an Offer while bytes are unwritten");
    dev.session.control_written();
    dev.drain();
    assert_eq!(dev.offers().len(), 2);
}

#[test]
fn a_wanted_picture_is_sent_from_the_byte_named_one_read_at_a_time_and_ends_on_its_receipt() {
    let mut dev = Dev::welcomed(limits());
    dev.offer(picture(0, 10));
    dev.control(&want(0, vec![Answer::Send { from: 3 }]));
    assert_eq!(
        dev.take_actions(),
        vec![Action::Open {
            stream: 0,
            handle: Handle(100),
            header: header(0, 3)
        }]
    );
    // Nothing is read before the header is written.
    dev.control(&[]);
    assert!(dev.take_actions().is_empty());
    let content: Vec<u8> = (0..10).collect();
    let mut from = 3;
    while from < 10 {
        dev.written(0);
        let len = 4.min(10 - from) as usize;
        assert_eq!(
            dev.take_actions(),
            vec![Action::Read {
                stream: 0,
                handle: Handle(100),
                from,
                len
            }]
        );
        let buffer = content[from as usize..].to_vec();
        let transmit = dev.session.read(0, &buffer).expect("bytes to send");
        assert_eq!(transmit.stream, 0);
        assert_eq!(
            transmit.bytes,
            &content[from as usize..(from as usize + len)]
        );
        assert_eq!(
            transmit.bytes.as_ptr(),
            buffer.as_ptr(),
            "the bytes handed in, not a copy"
        );
        dev.drain();
        assert!(
            dev.take_actions().is_empty(),
            "a second read before written"
        );
        from += len as u64;
    }
    dev.written(0);
    assert_eq!(dev.take_actions(), vec![Action::Finish { stream: 0 }]);
    dev.control(&receipt(vec![0]));
    assert_eq!(
        dev.take_actions(),
        vec![ended(Handle(100), Ending::Archived)]
    );
}

#[test]
fn fewer_bytes_than_asked_go_on_from_where_they_end_and_none_give_the_picture_up() {
    let mut dev = Dev::welcomed(limits());
    dev.offer(picture(0, 10));
    dev.control(&want(0, vec![Answer::Send { from: 0 }]));
    dev.written(0);
    dev.take_actions();
    let transmit = dev.session.read(0, &[1, 2]).unwrap();
    assert_eq!(transmit.bytes, &[1, 2]);
    dev.written(0);
    assert_eq!(
        dev.take_actions(),
        vec![Action::Read {
            stream: 0,
            handle: Handle(100),
            from: 2,
            len: 4
        }]
    );
    // More than asked: only what was asked is sent.
    let transmit = dev.session.read(0, &[3, 4, 5, 6, 7, 8]).unwrap();
    assert_eq!(transmit.bytes, &[3, 4, 5, 6]);
    dev.written(0);
    dev.take_actions();
    assert_eq!(dev.session.read(0, &[]), None);
    dev.drain();
    assert_eq!(
        dev.take_actions(),
        vec![
            Action::Reset { stream: 0 },
            ended(Handle(100), Ending::OfferAgainLater)
        ]
    );
    assert_eq!(
        dev.sent_messages().last(),
        Some(&Message::GivenUp(GivenUp { picture: 0 }))
    );
}

#[test]
fn a_content_wanted_from_its_end_is_opened_and_finished_without_a_read() {
    let mut dev = Dev::welcomed(limits());
    dev.offer(picture(0, 10));
    dev.control(&want(0, vec![Answer::Send { from: 10 }]));
    dev.written(0);
    assert_eq!(
        dev.take_actions(),
        vec![
            Action::Open {
                stream: 0,
                handle: Handle(100),
                header: header(0, 10)
            },
            Action::Finish { stream: 0 }
        ]
    );
}

#[test]
fn among_the_wanted_the_smaller_contents_go_first_and_an_upload_counts_until_its_picture_ends() {
    let mut dev = Dev::with(
        Limits {
            uploads: 1,
            ..limits()
        },
        16,
        64,
    );
    dev.control(&welcome());
    dev.write_at_once = false;
    dev.offer(picture(0, 100));
    dev.offer(picture(1, 10));
    dev.offer(picture(2, 50));
    dev.offer(picture(3, 60));
    dev.session.control_written();
    dev.drain();
    let counts: Vec<usize> = dev.offers().iter().map(|o| o.pictures.len()).collect();
    assert_eq!(counts, vec![1, 3]);
    dev.control(&want(0, vec![Answer::Send { from: 0 }]));
    dev.control(&want(
        1,
        vec![
            Answer::Send { from: 0 },
            Answer::Send { from: 0 },
            Answer::Send { from: 10 },
        ],
    ));
    let opens = |actions: &[Action]| -> Vec<Handle> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Open { handle, .. } => Some(*handle),
                _ => None,
            })
            .collect()
    };
    // The first Want opened picture 0; it holds the only place.
    assert_eq!(opens(&dev.take_actions()), vec![Handle(100)]);
    dev.control(&refusal(0, Reason::Busy));
    // 50 bytes left of picture 3, 50 of picture 2, 10 of picture 1.
    assert_eq!(opens(&dev.take_actions()), vec![Handle(101)]);
    // Picture 1 is sent whole and finished, but it holds its place until
    // its Receipt.
    dev.written(1);
    dev.take_actions();
    let content = [7u8; 10];
    let _ = dev.session.read(1, &content).unwrap();
    dev.written(1);
    assert_eq!(dev.take_actions(), vec![Action::Finish { stream: 1 }]);
    dev.control(&[]);
    assert!(opens(&dev.take_actions()).is_empty());
    dev.control(&receipt(vec![1]));
    let actions = dev.take_actions();
    assert_eq!(actions[0], ended(Handle(101), Ending::Archived));
    assert_eq!(opens(&actions), vec![Handle(102)]);
}

/// The pictures opened, in order, among `actions`.
fn opened(actions: &[Action]) -> Vec<Handle> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Open { handle, .. } => Some(*handle),
            _ => None,
        })
        .collect()
}

#[test]
fn one_upload_place_goes_to_the_oldest_wanted_whatever_its_size_the_others_to_the_smallest() {
    let sizes = [100, 30, 10, 20, 5];
    let run = |uploads: usize| -> Vec<Handle> {
        let mut dev = Dev::new(Limits {
            offer: 5,
            unsettled: 5,
            uploads,
            ..limits()
        });
        for (n, size) in sizes.iter().enumerate() {
            dev.offer(picture(n as u64, *size));
        }
        dev.control(&welcome());
        dev.control(&want(0, vec![Answer::Send { from: 0 }; 5]));
        let mut order = opened(&dev.take_actions());
        // The pictures end in the order they were opened.
        let mut at = 0;
        while at < order.len() {
            dev.control(&refusal(order[at].0 - 100, Reason::Busy));
            order.extend(opened(&dev.take_actions()));
            at += 1;
        }
        order
    };
    let handles = |ns: &[u64]| -> Vec<Handle> { ns.iter().map(|n| Handle(100 + n)).collect() };
    // Two places: the oldest (0, the largest) and the smallest (4). When 0
    // ends, its place goes to the oldest left (1); when 4 ends, its place
    // to the smallest (2); when 1 ends, to the oldest (3).
    assert_eq!(run(2), handles(&[0, 4, 1, 2, 3]));
    // One place: oldest first.
    assert_eq!(run(1), handles(&[0, 1, 2, 3, 4]));
}

#[test]
fn a_failed_read_resets_the_upload_gives_the_picture_up_and_frees_its_place_before_the_next_offer()
{
    let mut dev = Dev::welcomed(Limits {
        unsettled: 1,
        ..limits()
    });
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    dev.control(&want(0, vec![Answer::Send { from: 0 }]));
    dev.written(0);
    dev.take_actions();
    dev.session.read_failed(0);
    dev.drain();
    assert_eq!(
        dev.take_actions(),
        vec![
            Action::Reset { stream: 0 },
            ended(Handle(100), Ending::OfferAgainLater)
        ]
    );
    let sent = dev.sent_messages();
    assert_eq!(
        sent[sent.len() - 2..],
        [
            Message::GivenUp(GivenUp { picture: 0 }),
            Message::Offer(Offer {
                first: 1,
                pictures: vec![offered(&picture(1, 10))]
            })
        ]
    );
    // A word of the server that crossed the GivenUp is ignored.
    dev.control(&receipt(vec![0]));
    dev.control(&refusal(0, Reason::Busy));
    assert!(dev.take_actions().is_empty());
    assert_eq!(dev.end(), None);
}

#[test]
fn a_stored_picture_waits_for_its_receipt_and_opens_nothing() {
    let mut dev = Dev::welcomed(limits());
    dev.offer(picture(0, 10));
    dev.control(&want(0, vec![Answer::Stored]));
    assert!(dev.take_actions().is_empty());
    dev.control(&receipt(vec![0]));
    assert_eq!(
        dev.take_actions(),
        vec![ended(Handle(100), Ending::Archived)]
    );
}

#[test]
fn a_receipt_and_then_a_want_that_says_send_for_the_same_picture_open_nothing() {
    let mut dev = Dev::new(limits());
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    dev.control(&welcome());
    dev.control(&receipt(vec![0]));
    assert_eq!(
        dev.take_actions(),
        vec![ended(Handle(100), Ending::Archived)]
    );
    let send = Answer::Send { from: 0 };
    dev.control(&want(0, vec![send, send]));
    assert_eq!(
        opened(&dev.take_actions()),
        vec![Handle(101)],
        "an upload for the picture receipted"
    );
    assert_eq!(dev.end(), None);
}

#[test]
fn refusals_end_a_picture_as_their_reason_says() {
    let mut dev = Dev::new(Limits {
        offer: 4,
        ..limits()
    });
    for n in 0..4 {
        dev.offer(picture(n, 10));
    }
    dev.control(&welcome());
    let count = dev.offers().iter().map(|o| o.pictures.len()).sum::<usize>();
    assert_eq!(count, 4);
    let mut bytes = Vec::new();
    for first in dev.offers().iter() {
        bytes.extend(want(
            first.first,
            vec![Answer::Stored; first.pictures.len()],
        ));
    }
    dev.control(&bytes);
    for (n, reason) in [
        (0, Reason::Mismatch),
        (1, Reason::CannotArchive),
        (2, Reason::Busy),
        (3, Reason::NotNow),
    ] {
        dev.control(&refusal(n, reason));
    }
    assert_eq!(
        dev.take_actions(),
        vec![
            ended(Handle(100), Ending::OfferAgainLater),
            ended(Handle(101), Ending::CannotArchive),
            ended(Handle(102), Ending::OfferAgainLater),
            ended(Handle(103), Ending::OfferAgainLater),
        ]
    );
}

#[test]
fn a_receipt_or_refusal_during_an_upload_resets_its_stream() {
    let mut dev = Dev::new(limits());
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    dev.control(&welcome());
    let send = Answer::Send { from: 0 };
    dev.control(&want(0, vec![send, send]));
    dev.take_actions();
    dev.control(&receipt(vec![0]));
    dev.control(&refusal(1, Reason::Busy));
    assert_eq!(
        dev.take_actions(),
        vec![
            Action::Reset { stream: 0 },
            ended(Handle(100), Ending::Archived),
            Action::Reset { stream: 1 },
            ended(Handle(101), Ending::OfferAgainLater),
        ]
    );
    // Their streams are forgotten.
    dev.written(0);
    assert!(dev.take_actions().is_empty());
}

#[test]
fn a_stream_the_server_stopped_holds_its_place_until_the_server_says_how_the_picture_ended() {
    let mut dev = Dev::new(Limits {
        uploads: 1,
        ..limits()
    });
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    dev.control(&welcome());
    let send = Answer::Send { from: 0 };
    dev.control(&want(0, vec![send, send]));
    dev.take_actions();
    dev.session.upload_stopped(0);
    dev.drain();
    dev.written(0);
    assert!(dev.take_actions().is_empty(), "a read after the stop");
    dev.control(&refusal(0, Reason::Busy));
    assert_eq!(
        dev.take_actions(),
        vec![
            ended(Handle(100), Ending::OfferAgainLater),
            Action::Open {
                stream: 1,
                handle: Handle(101),
                header: header(1, 0)
            }
        ]
    );
}

#[test]
fn when_the_connection_goes_everything_open_or_waiting_ends_as_not_ended() {
    let mut dev = Dev::welcomed(Limits {
        unsettled: 2,
        ..limits()
    });
    for n in 0..3 {
        dev.offer(picture(n, 10));
    }
    dev.control(&want(0, vec![Answer::Send { from: 0 }]));
    dev.take_actions();
    let sent = dev.sent.len();
    dev.session.gone();
    dev.drain();
    assert_eq!(
        dev.take_actions(),
        vec![
            ended(Handle(100), Ending::NotEnded),
            ended(Handle(101), Ending::NotEnded),
            ended(Handle(102), Ending::NotEnded),
        ]
    );
    assert_eq!(dev.session.room(), 0);
    dev.control(&want(1, vec![Answer::Send { from: 0 }]));
    dev.written(0);
    assert!(dev.take_actions().is_empty());
    assert_eq!(dev.sent.len(), sent, "bytes after the end");
}

/// A device with pictures 0 and 1 offered in one Offer (0, 2) of 10 bytes
/// each, given the bytes `bytes`: the error it ends with.
fn error_after(bytes: &[u8]) -> Option<ProtocolError> {
    let mut dev = Dev::new(limits());
    dev.offer(picture(0, 10));
    dev.offer(picture(1, 10));
    dev.control(&welcome());
    let offers = dev.offers();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].pictures.len(), 2, "both in one Offer");
    dev.control(bytes);
    let error = dev.end();
    if error.is_some() {
        let ends: BTreeSet<Handle> = dev
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Ended {
                    handle,
                    ending: Ending::NotEnded,
                } => Some(*handle),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [Handle(100), Handle(101)].into_iter().collect());
        assert!(matches!(dev.actions.last(), Some(Action::End(_))));
    }
    error
}

#[test]
fn words_of_the_server_that_do_not_fit_what_was_offered_are_protocol_errors() {
    let send = Answer::Send { from: 0 };
    assert_eq!(
        error_after(&want(1, vec![send, send])),
        Some(ProtocolError::UnexpectedWant { first: 1, count: 2 })
    );
    assert_eq!(
        error_after(&want(0, vec![send])),
        Some(ProtocolError::UnexpectedWant { first: 0, count: 1 })
    );
    let mut twice = want(0, vec![send, send]);
    twice.extend(want(0, vec![send, send]));
    assert_eq!(
        error_after(&twice),
        Some(ProtocolError::UnexpectedWant { first: 0, count: 2 })
    );
    assert_eq!(
        error_after(&want(0, vec![send, Answer::Send { from: 11 }])),
        Some(ProtocolError::FromBeyondSize {
            picture: 1,
            from: 11,
            size: 10
        })
    );
    assert_eq!(
        error_after(&receipt(vec![2])),
        Some(ProtocolError::UnofferedPicture { picture: 2 })
    );
    assert_eq!(
        error_after(&refusal(5, Reason::Busy)),
        Some(ProtocolError::UnofferedPicture { picture: 5 })
    );
    assert_eq!(
        error_after(&encode(&Message::Offer(Offer {
            first: 0,
            pictures: vec![]
        }))),
        Some(ProtocolError::UnexpectedMessage)
    );
    assert_eq!(
        error_after(&welcome()),
        Some(ProtocolError::UnexpectedMessage)
    );
    assert_eq!(
        error_after(&[0x7f, 0]),
        Some(ProtocolError::UnknownType(0x7f))
    );
    // A Receipt before the Want is taken.
    assert_eq!(error_after(&receipt(vec![0, 1])), None);
}

#[test]
fn a_word_before_welcome_is_a_protocol_error() {
    let mut dev = Dev::new(limits());
    dev.control(&want(0, vec![]));
    assert_eq!(dev.end(), Some(ProtocolError::UnexpectedMessage));
}

/// What a hostile server's test knows of the device: what it offered (read
/// from its bytes), what was wanted and receipted (as handed in), and its
/// upload streams. It checks the machine's safety promises after every
/// step.
#[derive(Default)]
struct Model {
    seed: u64,
    decoder: Option<Decoder>,
    read: usize,
    seen: usize,
    /// Offers without a Want handed in, in order.
    offers: VecDeque<(u64, usize)>,
    pictures: BTreeMap<u64, (Handle, u64)>,
    numbers: BTreeMap<Handle, u64>,
    wants: BTreeMap<u64, Answer>,
    receipted: BTreeSet<u64>,
    /// Per stream: its picture, the next byte, its size, the read out.
    streams: BTreeMap<u64, (u64, u64, u64, Option<usize>)>,
    open: BTreeSet<Handle>,
    uploads: usize,
}

impl Model {
    fn want(&mut self, first: u64, answers: &[Answer]) {
        if self.offers.front() == Some(&(first, answers.len())) {
            self.offers.pop_front();
        }
        for (number, answer) in (first..).zip(answers) {
            self.wants.entry(number).or_insert(*answer);
        }
    }

    fn transmitted(&mut self, stream: u64, len: usize) {
        let seed = self.seed;
        let entry = self.streams.get_mut(&stream);
        let Some((_, next, _, out)) = entry else {
            panic!("seed {seed}: a transmit on stream {stream}, not opened");
        };
        let asked = out.take();
        assert!(
            asked.is_some_and(|asked| len <= asked),
            "seed {seed}: a transmit of {len}, asked {asked:?}"
        );
        *next += len as u64;
    }

    fn check(&mut self, dev: &Dev) {
        let seed = self.seed;
        let decoder = self
            .decoder
            .get_or_insert_with(|| Decoder::new(Limits::default()));
        let mut input = &dev.sent[self.read..];
        while let Some(message) = decoder.next_message(&mut input).unwrap() {
            if let Message::Offer(offer) = message {
                self.offers.push_back((offer.first, offer.pictures.len()));
                for (number, offered) in (offer.first..).zip(offer.pictures) {
                    let n: u64 = offered.name[4..offered.name.len() - 4].parse().unwrap();
                    self.pictures
                        .insert(number, (Handle(100 + n), offered.size));
                    self.numbers.insert(Handle(100 + n), number);
                }
            }
        }
        self.read = dev.sent.len();
        for action in &dev.actions[self.seen..] {
            match action {
                Action::Open {
                    stream,
                    handle,
                    header,
                } => {
                    let mut reader = spiegelbild_wire::UploadHeaderReader::new();
                    let (head, _) = reader.feed(header).unwrap().unwrap();
                    assert_eq!(
                        self.wants.get(&head.picture),
                        Some(&Answer::Send { from: head.from }),
                        "seed {seed}: an upload of {} from {}",
                        head.picture,
                        head.from
                    );
                    let (owner, size) = self.pictures[&head.picture];
                    assert_eq!(owner, *handle, "seed {seed}: the handle of an upload");
                    self.streams
                        .insert(*stream, (head.picture, head.from, size, None));
                    self.open.insert(*handle);
                    assert!(
                        self.open.len() <= self.uploads,
                        "seed {seed}: too many open"
                    );
                }
                Action::Read {
                    stream, from, len, ..
                } => {
                    let (_, next, size, out) = self
                        .streams
                        .get_mut(stream)
                        .unwrap_or_else(|| panic!("seed {seed}: a read of a stream not open"));
                    assert!(out.is_none(), "seed {seed}: a second read out");
                    assert_eq!(*from, *next, "seed {seed}: a read not in sequence");
                    assert!(
                        *len >= 1 && *from + *len as u64 <= *size,
                        "seed {seed}: a read of {len} from {from} of {size}"
                    );
                    *out = Some(*len);
                }
                Action::Finish { stream } => {
                    let (_, next, size, out) = self.streams[stream];
                    assert!(
                        next == size && out.is_none(),
                        "seed {seed}: a finish at {next} of {size}"
                    );
                }
                Action::Ended { handle, ending } => {
                    if *ending == Ending::Archived {
                        let number = self.numbers.get(handle);
                        assert!(
                            number.is_some_and(|n| self.receipted.contains(n)),
                            "seed {seed}: {handle:?} archived without a Receipt"
                        );
                    }
                    self.open.remove(handle);
                }
                Action::Reset { .. } | Action::End(_) => {}
            }
        }
        self.seen = dev.actions.len();
    }
}

/// Garbage and well-formed nonsense of a server, in pieces of any size,
/// mixed with every input a driver gives, and words that fit what was
/// offered: the machine never panics, and keeps its promises of safety
/// (see `Model`); every picture ends exactly once, and after an end
/// nothing more is sent.
#[test]
fn no_bytes_of_a_server_make_the_machine_panic_or_break_a_promise() {
    let limits = Limits {
        frame_body: 200,
        string: 16,
        offer: 3,
        unsettled: 4,
        uploads: 2,
    };
    let mut opens = 0;
    let mut archived = 0;
    for seed in 0..300u64 {
        let mut counter = Counter(seed);
        let mut dev = Dev::with(limits, 4, 3);
        dev.write_at_once = seed % 2 == 0;
        let mut model = Model {
            seed,
            uploads: limits.uploads,
            ..Model::default()
        };
        let mut next = 0u64;
        for _ in 0..3 {
            dev.offer(picture(next, counter.next() % 9));
            next += 1;
        }
        if seed % 5 != 0 {
            dev.control(&welcome());
        }
        for _ in 0..200 {
            // Words for numbers mostly once something is offered.
            let step = counter.next() % 10;
            if model.pictures.is_empty() && (2..=4).contains(&step) && counter.next() % 30 != 0 {
                continue;
            }
            let numbers = |c: &mut Counter, model: &Model| match model.pictures.keys().last() {
                Some(&last) if c.next() % 16 != 0 => c.next() % (last + 1),
                _ => c.next() % 8,
            };
            match step {
                0 | 8 => {
                    if dev.session.room() > 0 {
                        let size = counter.next() % 9;
                        dev.offer(picture(next, size));
                        next += 1;
                    }
                }
                1 => {
                    let garbage: Vec<u8> =
                        (0..counter.next() % 12).map(|_| counter.byte()).collect();
                    if counter.next() % 8 == 0 {
                        dev.control(&garbage);
                    }
                }
                2 | 9 if !model.pictures.is_empty() || counter.next() % 30 == 0 => {
                    // Mostly a Want that fits the oldest Offer without one.
                    let (first, count) = match model.offers.front() {
                        Some(&(first, count)) if counter.next() % 40 != 0 => (first, count),
                        _ if counter.next() % 40 == 0 => {
                            (counter.next() % 8, (counter.next() % 4) as usize)
                        }
                        _ => continue,
                    };
                    let answers: Vec<Answer> = (first..first + count as u64)
                        .map(|number| match counter.next() % 3 {
                            0 => Answer::Stored,
                            1 => {
                                let size = model.pictures.get(&number).map_or(9, |p| p.1);
                                let beyond = u64::from(counter.next() % 40 == 0);
                                Answer::Send {
                                    from: counter.next() % (size + 1) + beyond * (size + 1),
                                }
                            }
                            _ => Answer::Busy,
                        })
                        .collect();
                    let bytes = if counter.next() % 40 == 0 {
                        welcome()
                    } else {
                        model.want(first, &answers);
                        want(first, answers)
                    };
                    let cut = (counter.next() as usize) % (bytes.len() + 1);
                    dev.control(&bytes[..cut]);
                    model.check(&dev);
                    dev.control(&bytes[cut..]);
                }
                3 => {
                    let number = numbers(&mut counter, &model);
                    model.receipted.insert(number);
                    dev.control(&receipt(vec![number]));
                }
                4 => {
                    let reason = [
                        Reason::Mismatch,
                        Reason::CannotArchive,
                        Reason::Busy,
                        Reason::NotNow,
                    ][(counter.next() % 4) as usize];
                    dev.control(&refusal(numbers(&mut counter, &model), reason));
                }
                5 => dev.written(counter.next() % 4),
                6 => {
                    let stream = counter.next() % 4;
                    let bytes: Vec<u8> = (0..counter.next() % 5).map(|_| 1).collect();
                    if let Some(transmit) = dev.session.read(stream, &bytes) {
                        model.transmitted(stream, transmit.bytes.len());
                    }
                    dev.drain();
                }
                7 => {
                    let stream = counter.next() % 4;
                    match counter.next() % 3 {
                        0 => dev.session.read_failed(stream),
                        1 => dev.session.upload_stopped(stream),
                        _ => dev.session.control_written(),
                    }
                    dev.drain();
                }
                _ => {
                    if counter.next() % 40 == 0 {
                        dev.session.gone();
                        dev.drain();
                    }
                }
            }
            model.check(&dev);
        }
        dev.session.gone();
        dev.drain();
        model.check(&dev);
        opens += dev
            .actions
            .iter()
            .filter(|a| matches!(a, Action::Open { .. }))
            .count();
        archived += dev
            .actions
            .iter()
            .filter(|a| {
                matches!(
                    a,
                    Action::Ended {
                        ending: Ending::Archived,
                        ..
                    }
                )
            })
            .count();
        // Every picture handed in ended exactly once.
        let mut ends: Vec<Handle> = dev
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Ended { handle, .. } => Some(*handle),
                _ => None,
            })
            .collect();
        let count = ends.len();
        ends.sort();
        ends.dedup();
        assert_eq!(ends.len(), count, "seed {seed}: a picture ended twice");
        assert_eq!(count as u64, next, "seed {seed}: a picture did not end");
        // After an End nothing but endings.
        if let Some(at) = dev.actions.iter().position(|a| matches!(a, Action::End(_))) {
            assert!(
                dev.actions[at + 1..]
                    .iter()
                    .all(|a| matches!(a, Action::Ended { .. })),
                "seed {seed}: an action after End"
            );
        }
    }
    // The words that fit reach far enough to be worth something.
    assert!(opens > 300, "{opens} uploads opened over all seeds");
    assert!(
        archived > 300,
        "{archived} pictures archived over all seeds"
    );
}
