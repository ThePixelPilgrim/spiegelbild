mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{
    Archive, Counter, Kind, Logged, Server, encode, hello, joined, messages, upload_header,
};
use spiegelbild_wire::{
    Answer, Began, Command, Filed, Finished, Found, GivenUp, Hash, Hello, Limits, Message, Offer,
    Offered, Outcome, ProtocolError, Reason, Receipt, Refusal, VERSION, Want, Welcome, Wrote,
};

// Pictures, messages and commands, short.

fn hash(n: u8) -> Hash {
    Hash([n; 32])
}

/// The bytes of content `n`, `len` of them.
fn content(n: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(n))
        .collect()
}

fn reported(n: u8) -> i64 {
    1_700_000_000 + i64::from(n)
}

fn name(n: u8) -> String {
    format!("IMG_{n}.jpg")
}

fn offered(n: u8, size: u64) -> Offered {
    Offered {
        hash: hash(n),
        size,
        reported: reported(n),
        album: "Urlaub".to_string(),
        name: name(n),
    }
}

fn offer(first: u64, pictures: Vec<Offered>) -> Message {
    Message::Offer(Offer { first, pictures })
}

fn want(first: u64, answers: Vec<Answer>) -> Message {
    Message::Want(Want { first, answers })
}

fn receipt(pictures: Vec<u64>) -> Message {
    Message::Receipt(Receipt { pictures })
}

fn refusal(picture: u64, reason: Reason) -> Message {
    Message::Refusal(Refusal { picture, reason })
}

fn welcome(limits: Limits) -> Message {
    Message::Welcome(Welcome {
        version: VERSION,
        limits,
    })
}

fn send(from: u64) -> Answer {
    Answer::Send { from }
}

fn look_up(picture: u64, n: u8, size: u64) -> Command {
    Command::LookUp {
        picture,
        hash: hash(n),
        size,
    }
}

fn begin(picture: u64, n: u8, size: u64, stream: u64) -> Command {
    Command::Begin {
        picture,
        hash: hash(n),
        size,
        stream,
    }
}

fn finish(picture: u64) -> Command {
    Command::Finish { picture }
}

fn archive(picture: u64, n: u8) -> Command {
    Command::Archive {
        picture,
        hash: hash(n),
        album: "Urlaub".to_string(),
        name: name(n),
        reported: reported(n),
    }
}

fn let_go(picture: u64) -> Command {
    Command::LetGo { picture }
}

fn stop(stream: u64) -> Command {
    Command::StopReading { stream }
}

fn end(error: ProtocolError) -> Command {
    Command::End(error)
}

fn write(picture: u64, bytes: &[u8]) -> Logged {
    Logged::Write {
        picture,
        bytes: bytes.to_vec(),
    }
}

fn c(command: Command) -> Logged {
    Logged::Command(command)
}

/// A server that has answered a Hello with Welcome.
fn welcomed(limits: Limits, archive: Archive) -> Server {
    let mut server = Server::new(limits, archive);
    server.control(&hello());
    assert_eq!(server.messages(), vec![welcome(limits)]);
    server
}

/// The messages the server sent after its Welcome.
fn after_welcome(server: &Server) -> Vec<Message> {
    server.messages()[1..].to_vec()
}

/// A server with content 3 (`size` bytes) expected and offered as picture 0,
/// and wanted from 0.
fn wanting_three(size: usize) -> (Server, Vec<u8>) {
    let data = content(3, size);
    let mut archive = Archive::new();
    archive.expect(hash(3), &data);
    let mut server = welcomed(Limits::default(), archive);
    server.send(&offer(0, vec![offered(3, size as u64)]));
    assert_eq!(after_welcome(&server), vec![want(0, vec![send(0)])]);
    (server, data)
}

// Hello.

#[test]
fn nothing_is_taken_before_a_hello_of_version_1_and_that_is_answered_with_welcome() {
    // An Offer first: the session ends, and a Hello after it is not answered.
    let mut server = Server::new(Limits::default(), Archive::new());
    server.send(&offer(0, vec![offered(1, 10)]));
    assert_eq!(
        server.commands(),
        vec![end(ProtocolError::UnexpectedMessage)]
    );
    server.control(&hello());
    assert!(server.messages().is_empty());
    assert_eq!(server.log.len(), 1);

    // Another version.
    let mut server = Server::new(Limits::default(), Archive::new());
    server.send(&Message::Hello(Hello { version: 2 }));
    assert_eq!(
        server.commands(),
        vec![end(ProtocolError::UnsupportedVersion(2))]
    );
    assert!(server.messages().is_empty());

    // An upload before a Hello.
    let mut server = Server::new(Limits::default(), Archive::new());
    server.upload_whole(0, 0, 0, b"abc");
    assert_eq!(
        server.commands(),
        vec![end(ProtocolError::UnexpectedUpload { picture: 0 })]
    );

    // Version 1 is welcomed; a second Hello, or a message only a server
    // sends, ends the session.
    let mut server = welcomed(Limits::default(), Archive::new());
    server.control(&hello());
    assert_eq!(server.ended, Some(ProtocolError::UnexpectedMessage));
    assert_eq!(server.messages(), vec![welcome(Limits::default())]);
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send(&receipt(vec![0]));
    assert_eq!(server.ended, Some(ProtocolError::UnexpectedMessage));
}

#[test]
fn a_limit_beyond_the_wire_s_integers_is_told_as_the_largest_integer() {
    let mut server = Server::new(
        Limits {
            frame_body: usize::MAX,
            ..Limits::default()
        },
        Archive::new(),
    );
    server.control(&hello());
    assert_eq!(
        server.messages(),
        vec![welcome(Limits {
            frame_body: (1 << 62) - 1,
            ..Limits::default()
        })]
    );
}

// 1.

#[test]
fn a_stored_picture_gets_want_0_an_archive_command_and_a_receipt_and_no_begin_write_or_finish() {
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 100));
    let mut server = welcomed(Limits::default(), store);
    server.send(&offer(0, vec![offered(1, 100)]));
    assert_eq!(server.log, vec![c(look_up(0, 1, 100)), c(archive(0, 1))]);
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Stored]), receipt(vec![0])]
    );
    assert_eq!(
        server.archive.entries,
        vec![(hash(1), "Urlaub".to_string(), name(1), reported(1))]
    );
}

// 2.

#[test]
fn a_new_picture_is_wanted_from_0_sent_finished_archived_and_receipted() {
    let (mut server, data) = wanting_three(1000);
    server.upload_whole(7, 0, 0, &data);
    assert_eq!(
        joined(&server.log),
        vec![
            c(look_up(0, 3, 1000)),
            c(begin(0, 3, 1000, 7)),
            write(0, &data),
            c(finish(0)),
            c(archive(0, 3)),
        ]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), receipt(vec![0])]
    );
    assert_eq!(server.archive.stored(hash(3)), Some(&data[..]));
}

// 3.

#[test]
fn a_partly_received_picture_is_wanted_from_the_first_byte_lacking_and_another_from_is_an_error() {
    let data = content(3, 1000);
    let partly = || {
        let mut store = Archive::new();
        store.expect(hash(3), &data);
        store.receive_elsewhere(hash(3), &data[..300]);
        let mut server = welcomed(Limits::default(), store);
        server.send(&offer(0, vec![offered(3, 1000)]));
        assert_eq!(after_welcome(&server), vec![want(0, vec![send(300)])]);
        server
    };
    let mut server = partly();
    server.upload_whole(1, 0, 300, &data[300..]);
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(300)]), receipt(vec![0])]
    );
    assert_eq!(server.archive.stored(hash(3)), Some(&data[..]));

    let mut server = partly();
    server.upload_whole(1, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![
            look_up(0, 3, 1000),
            end(ProtocolError::WrongFrom {
                picture: 0,
                wanted: 300,
                got: 0
            })
        ]
    );
    assert_eq!(server.archive.received(hash(3)), &data[..300]);
    assert_eq!(after_welcome(&server), vec![want(0, vec![send(300)])]);
}

// 4.

#[test]
fn no_receipt_goes_out_before_the_archive_command_is_answered() {
    let data = content(2, 20);
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    store.expect(hash(2), &data);
    let mut server = welcomed(Limits::default(), store);
    server.hold.insert(Kind::Archive);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 20)]));
    server.upload_whole(0, 1, 0, &data);
    assert_eq!(server.held(), 2);
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Stored, send(0)])]
    );
    // Asked again, nothing comes.
    server.control(&[]);
    assert_eq!(after_welcome(&server).len(), 1);
    assert!(server.archive.entries.is_empty());
    server.release_one();
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Stored, send(0)]), receipt(vec![0])]
    );
    server.release_one();
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![Answer::Stored, send(0)]),
            receipt(vec![0]),
            receipt(vec![1])
        ]
    );
}

#[test]
fn receipts_that_become_ready_together_go_out_in_one_message() {
    let mut store = Archive::new();
    for n in 1..=3 {
        store.store(hash(n), &content(n, 10));
    }
    let mut server = welcomed(Limits::default(), store);
    server.hold.insert(Kind::Archive);
    server.send(&offer(0, (1..=3).map(|n| offered(n, 10)).collect()));
    server.release_all_at_once();
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Stored; 3]), receipt(vec![0, 1, 2])]
    );
}

#[test]
fn the_receipt_of_a_stored_picture_waits_for_the_want_of_its_offer() {
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    let mut server = welcomed(Limits::default(), store);
    server.hold.insert(Kind::LookUp);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.release_one();
    assert_eq!(
        server.commands(),
        vec![look_up(0, 1, 10), look_up(1, 2, 10), archive(0, 1)]
    );
    assert!(after_welcome(&server).is_empty());
    server.release_one();
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Stored, send(0)]), receipt(vec![0])]
    );
}

// 5.

#[test]
fn a_hash_mismatch_gives_refusal_1_and_no_archive_command() {
    let (mut server, mut data) = wanting_three(100);
    data[50] ^= 1;
    server.upload_whole(4, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 100), begin(0, 3, 100, 4), finish(0)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::Mismatch)]
    );
    assert_eq!(server.archive.stored(hash(3)), None);
    assert!(!server.archive.held(hash(3)));
}

// 6. The refusals and errors.

#[test]
fn a_look_up_that_failed_found_busy_or_more_than_the_size_gives_want_2_and_nothing_else() {
    let mut store = Archive::new();
    store.script(Kind::LookUp, hash(1), Outcome::Found(Found::Failed));
    store.script(Kind::LookUp, hash(2), Outcome::Found(Found::Busy));
    store.script(Kind::LookUp, hash(3), Outcome::Found(Found::Received(11)));
    let mut server = welcomed(Limits::default(), store);
    server.send(&offer(0, (1..=3).map(|n| offered(n, 10)).collect()));
    assert_eq!(after_welcome(&server), vec![want(0, vec![Answer::Busy; 3])]);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 1, 10), look_up(1, 2, 10), look_up(2, 3, 10)]
    );
    // They are settled. An upload for one is stopped, not an error: the
    // server keeps nothing of an ended picture, and cannot tell it from one
    // given up whose header comes late.
    server.upload_whole(0, 1, 0, b"x");
    assert_eq!(server.ended, None);
    assert_eq!(server.commands()[3..], [stop(0)]);
}

#[test]
fn a_begin_at_another_offset_lets_go_stops_the_stream_and_refuses_3() {
    let (mut server, data) = wanting_three(100);
    // Another device got further in between.
    server.archive.receive_elsewhere(hash(3), &data[..40]);
    server.upload_whole(5, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 100), begin(0, 3, 100, 5), let_go(0), stop(5)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::Busy)]
    );
    assert_eq!(server.archive.received(hash(3)), &data[..40]);
    assert!(!server.archive.held(hash(3)));
}

#[test]
fn a_begin_that_finds_the_content_busy_stops_the_stream_and_refuses_3() {
    let (mut server, data) = wanting_three(100);
    server.archive.lock_elsewhere(hash(3));
    server.upload_whole(5, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 100), begin(0, 3, 100, 5), stop(5)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::Busy)]
    );
}

#[test]
fn a_begin_that_finds_the_content_stored_stops_the_stream_and_archives_it() {
    let (mut server, data) = wanting_three(100);
    server.archive.store(hash(3), &data);
    server.upload_whole(5, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![
            look_up(0, 3, 100),
            begin(0, 3, 100, 5),
            stop(5),
            archive(0, 3)
        ]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), receipt(vec![0])]
    );
}

#[test]
fn a_begin_that_failed_stops_the_stream_and_refuses_4() {
    let (mut server, data) = wanting_three(100);
    server
        .archive
        .script(Kind::Begin, hash(3), Outcome::Began(Began::Failed));
    server.upload_whole(5, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 100), begin(0, 3, 100, 5), stop(5)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::NotNow)]
    );
}

#[test]
fn more_bytes_than_the_content_has_are_an_error_and_the_content_is_let_go() {
    let (mut server, data) = wanting_three(10);
    server.open(1);
    let mut first = upload_header(0, 0);
    first.extend_from_slice(&data[..8]);
    server.upload(1, &first);
    server.upload(1, &[1, 2, 3]);
    assert_eq!(
        server.log,
        vec![
            c(look_up(0, 3, 10)),
            c(begin(0, 3, 10, 1)),
            write(0, &data[..8]),
            c(let_go(0)),
            c(end(ProtocolError::ContentTooLong { picture: 0 })),
        ]
    );
    assert_eq!(server.archive.received(hash(3)), &data[..8]);
    assert!(!server.archive.held(hash(3)));
    assert_eq!(after_welcome(&server), vec![want(0, vec![send(0)])]);
}

#[test]
fn a_stream_that_ends_short_lets_go_says_nothing_and_is_asked_for_from_there_again() {
    let (mut server, data) = wanting_three(10);
    server.upload_whole(1, 0, 0, &data[..5]);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 1), let_go(0)]
    );
    assert_eq!(after_welcome(&server), vec![want(0, vec![send(0)])]);
    assert_eq!(server.archive.received(hash(3)), &data[..5]);
    assert!(!server.archive.held(hash(3)));
    server.send(&offer(1, vec![offered(3, 10)]));
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), want(1, vec![send(5)])]
    );
}

#[test]
fn a_write_or_finish_that_failed_refuses_4() {
    let (mut server, data) = wanting_three(10);
    server
        .archive
        .script(Kind::Write, hash(3), Outcome::Wrote(Wrote::Failed));
    server.upload_whole(1, 0, 0, &data);
    assert_eq!(
        server.log,
        vec![
            c(look_up(0, 3, 10)),
            c(begin(0, 3, 10, 1)),
            write(0, &data),
            c(let_go(0)),
            c(stop(1)),
        ]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::NotNow)]
    );

    let (mut server, data) = wanting_three(10);
    server
        .archive
        .script(Kind::Finish, hash(3), Outcome::Finished(Finished::Failed));
    server.upload_whole(1, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 1), finish(0)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::NotNow)]
    );
}

#[test]
fn an_archive_that_cannot_file_the_name_refuses_2_and_one_that_failed_refuses_4() {
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    store.store(hash(2), &content(2, 10));
    store.refuse_name("Urlaub", &name(1));
    store.script(Kind::Archive, hash(2), Outcome::Filed(Filed::Failed));
    let mut server = welcomed(Limits::default(), store);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![Answer::Stored; 2]),
            refusal(0, Reason::CannotArchive),
            refusal(1, Reason::NotNow),
        ]
    );
    assert!(server.archive.entries.is_empty());

    // The same after an upload.
    let (mut server, data) = wanting_three(10);
    server.archive.refuse_name("Urlaub", &name(3));
    server.upload_whole(1, 0, 0, &data);
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), refusal(0, Reason::CannotArchive)]
    );
}

#[test]
fn an_upload_for_a_picture_not_wanted_unknown_or_already_uploading_is_an_error() {
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    store.expect(hash(2), &content(2, 10));
    let mut server = welcomed(Limits::default(), store);
    server.hold.insert(Kind::Archive);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.upload_whole(0, 0, 0, &content(1, 10));
    assert_eq!(
        server.ended,
        Some(ProtocolError::UnexpectedUpload { picture: 0 })
    );

    let (mut server, _) = wanting_three(10);
    server.upload_whole(0, 9, 0, b"");
    assert_eq!(
        server.ended,
        Some(ProtocolError::UnexpectedUpload { picture: 9 })
    );

    let (mut server, _) = wanting_three(10);
    server.open(0);
    server.upload(0, &upload_header(0, 0));
    server.open(1);
    server.upload(1, &upload_header(0, 0));
    assert_eq!(
        server.commands(),
        vec![
            look_up(0, 3, 10),
            begin(0, 3, 10, 0),
            let_go(0),
            end(ProtocolError::UnexpectedUpload { picture: 0 })
        ]
    );
}

#[test]
fn an_offer_whose_first_is_not_the_next_number_is_an_error() {
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send(&offer(1, vec![offered(1, 10)]));
    assert_eq!(
        server.commands(),
        vec![end(ProtocolError::WrongFirst {
            expected: 0,
            got: 1
        })]
    );
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.send(&offer(1, vec![offered(3, 10)]));
    assert_eq!(
        server.ended,
        Some(ProtocolError::WrongFirst {
            expected: 2,
            got: 1
        })
    );
    // An empty offer takes no number.
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send(&offer(0, vec![]));
    server.send(&offer(0, vec![offered(1, 10)]));
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![]), want(0, vec![send(0)])]
    );
}

#[test]
fn results_for_a_picture_whose_stream_was_reset_meanwhile_give_no_second_command() {
    // Begin unanswered at the reset, then ready: the content is let go.
    let (mut server, data) = wanting_three(10);
    server.hold.insert(Kind::Begin);
    server.open(5);
    let mut bytes = upload_header(0, 0);
    bytes.extend_from_slice(&data);
    server.upload(5, &bytes);
    server.reset(5);
    server.release_all();
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 5), let_go(0)]
    );
    assert!(!server.archive.held(hash(3)));

    // Begin unanswered at the reset, then already stored: nothing.
    let (mut server, data) = wanting_three(10);
    server.hold.insert(Kind::Begin);
    server.open(5);
    server.upload(5, &upload_header(0, 0));
    server.reset(5);
    server.archive.store(hash(3), &data);
    server.release_all();
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 5)]
    );

    // A write unanswered at the reset: let go once it is answered, no finish.
    let (mut server, data) = wanting_three(10);
    server.hold.insert(Kind::Write);
    server.open(5);
    server.upload(5, &bytes);
    server.reset(5);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 5)]
    );
    server.release_all();
    assert_eq!(
        joined(&server.log),
        vec![
            c(look_up(0, 3, 10)),
            c(begin(0, 3, 10, 5)),
            write(0, &data),
            c(let_go(0))
        ]
    );
    assert!(!server.archive.held(hash(3)));

    // Nothing unanswered: let go at once.
    let (mut server, data) = wanting_three(10);
    server.open(5);
    let mut part = upload_header(0, 0);
    part.extend_from_slice(&data[..4]);
    server.upload(5, &part);
    server.reset(5);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 10), begin(0, 3, 10, 5), let_go(0)]
    );
    // And the server says nothing about any of them.
    assert_eq!(after_welcome(&server), vec![want(0, vec![send(0)])]);
}

#[test]
fn no_content_byte_is_taken_while_begin_or_a_write_is_unanswered() {
    let (mut server, data) = wanting_three(10);
    server.hold.insert(Kind::Begin);
    server.hold.insert(Kind::Write);
    server.open(1);
    let mut bytes = upload_header(0, 0);
    bytes.extend_from_slice(&data[..4]);
    server.upload(1, &bytes);
    assert_eq!(
        server.log,
        vec![c(look_up(0, 3, 10)), c(begin(0, 3, 10, 1))]
    );
    // Begin answered: the bytes held back are taken.
    server.release_one();
    let written = vec![
        c(look_up(0, 3, 10)),
        c(begin(0, 3, 10, 1)),
        write(0, &data[..4]),
    ];
    assert_eq!(server.log, written);
    // More bytes while the write is unanswered: none taken.
    server.upload(1, &data[4..]);
    assert_eq!(server.log, written);
    server.release_one();
    assert_eq!(server.log[3..], [write(0, &data[4..])]);
    server.release_one();
    server.end(1);
    assert_eq!(server.commands()[2..], [finish(0), archive(0, 3)]);
    assert_eq!(server.archive.stored(hash(3)), Some(&data[..]));
}

// 7.

/// A whole exchange of a stored, a new and a partly received picture, the
/// control bytes in pieces of `control` bytes and the uploads in pieces of
/// `upload` bytes. Gives the log, the writes joined, and the bytes sent.
fn exchange(control: usize, upload: usize) -> (Vec<Logged>, Vec<u8>) {
    let new = content(2, 700);
    let partly = content(3, 500);
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    store.expect(hash(2), &new);
    store.expect(hash(3), &partly);
    store.receive_elsewhere(hash(3), &partly[..123]);
    let mut server = Server::new(Limits::default(), store);
    let mut bytes = hello();
    bytes.extend(encode(&offer(
        0,
        vec![offered(1, 10), offered(2, 700), offered(3, 500)],
    )));
    for piece in bytes.chunks(control) {
        server.control(piece);
    }
    for (stream, picture, from, data) in [(0, 1, 0, &new[..]), (1, 2, 123, &partly[123..])] {
        server.open(stream);
        let mut bytes = upload_header(picture, from);
        bytes.extend_from_slice(data);
        for piece in bytes.chunks(upload) {
            server.upload(stream, piece);
        }
        server.end(stream);
    }
    // Welcome, Want, and a Receipt for each picture.
    assert_eq!(server.messages().len(), 5, "{:?}", server.messages());
    (joined(&server.log), server.sent)
}

#[test]
fn control_bytes_and_uploads_fed_a_byte_at_a_time_give_what_they_give_fed_whole() {
    let whole = exchange(usize::MAX, usize::MAX);
    assert_eq!(exchange(1, 1), whole);
    assert_eq!(exchange(1, usize::MAX), whole);
    assert_eq!(exchange(usize::MAX, 1), whole);
    assert_eq!(exchange(7, 3), whole);
}

// 8.

#[test]
fn two_uploads_side_by_side_with_their_pieces_interleaved_both_end_in_a_receipt() {
    let two = content(2, 500);
    let three = content(3, 700);
    let mut store = Archive::new();
    store.expect(hash(2), &two);
    store.expect(hash(3), &three);
    let mut server = welcomed(Limits::default(), store);
    server.send(&offer(0, vec![offered(2, 500), offered(3, 700)]));
    let mut a = upload_header(0, 0);
    a.extend_from_slice(&two);
    let mut b = upload_header(1, 0);
    b.extend_from_slice(&three);
    server.open(10);
    server.open(11);
    let mut a = a.chunks(37);
    let mut b = b.chunks(41);
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            break;
        }
        if let Some(piece) = x {
            server.upload(10, piece);
        }
        if let Some(piece) = y {
            server.upload(11, piece);
        }
    }
    server.end(10);
    server.end(11);
    let pictures: Vec<u64> = server
        .log
        .iter()
        .filter_map(|logged| match logged {
            Logged::Write { picture, .. } => Some(*picture),
            _ => None,
        })
        .collect();
    assert!(
        pictures.windows(2).filter(|w| w[0] != w[1]).count() > 10,
        "the writes are not interleaved"
    );
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![send(0), send(0)]),
            receipt(vec![0]),
            receipt(vec![1])
        ]
    );
    assert_eq!(server.archive.stored(hash(2)), Some(&two[..]));
    assert_eq!(server.archive.stored(hash(3)), Some(&three[..]));
}

// 9.

#[test]
fn streams_open_at_once_are_bounded_by_twice_the_upload_limit() {
    let limits = Limits {
        uploads: 2,
        ..Limits::default()
    };
    let mut store = Archive::new();
    for n in 1..=4 {
        store.expect(hash(n), &content(n, 10));
    }
    let mut server = welcomed(limits, store);
    server.send(&offer(0, (1..=4).map(|n| offered(n, 10)).collect()));
    // One after another is fine.
    server.upload_whole(0, 0, 0, &content(1, 10));
    server.upload_whole(1, 1, 0, &content(2, 10));
    // Two the device has open, and two it reset whose resets the transport
    // has not told yet (their headers were lost with them): room for that.
    for stream in 2..6 {
        server.open(stream);
    }
    assert_eq!(server.ended, None);
    server.open(6);
    assert_eq!(
        server.ended,
        Some(ProtocolError::TooManyUploads { limit: 4 })
    );
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![send(0); 4]),
            receipt(vec![0]),
            receipt(vec![1])
        ]
    );
}

#[test]
fn the_driver_holds_at_most_the_upload_limit_of_contents_and_a_begin_waits_its_turn() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut store = Archive::new();
    for n in 1..=3 {
        store.expect(hash(n), &content(n, 10));
    }
    let mut server = welcomed(limits, store);
    server.hold.insert(Kind::Begin);
    server.send(&offer(0, (1..=3).map(|n| offered(n, 10)).collect()));
    // Picture 0 begun, then given up while its begin is unanswered.
    server.open(0);
    server.upload(0, &upload_header(0, 0));
    assert_eq!(server.commands()[3..], [begin(0, 1, 10, 0)]);
    server.reset(0);
    server.give_up(0);
    assert_eq!(server.commands()[3..], [begin(0, 1, 10, 0)]);
    // Picture 1's begin waits: the driver may be about to hold picture 0's
    // content.
    server.open(1);
    server.upload(1, &upload_header(1, 0));
    assert_eq!(server.commands()[3..], [begin(0, 1, 10, 0)]);
    assert_eq!(server.ended, None);
    // Picture 2 too, behind it.
    server.open(2);
    server.upload(2, &upload_header(2, 0));
    assert_eq!(server.ended, None);
    // Picture 0's begin answered: let go, and picture 1 begins.
    server.release_one();
    assert_eq!(
        server.commands()[3..],
        [begin(0, 1, 10, 0), let_go(0), begin(1, 2, 10, 1)]
    );
    // Picture 1 sent and finished: picture 2 begins.
    server.release_one();
    server.upload(1, &content(2, 10));
    server.end(1);
    assert_eq!(
        server.commands()[6..],
        [finish(1), archive(1, 2), begin(2, 3, 10, 2)]
    );
    server.release_one();
    server.upload(2, &content(3, 10));
    server.end(2);
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![send(0); 3]),
            receipt(vec![1]),
            receipt(vec![2])
        ]
    );
}

#[test]
fn an_offer_over_the_unsettled_limit_is_an_error() {
    let limits = Limits {
        unsettled: 3,
        ..Limits::default()
    };
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    store.store(hash(2), &content(2, 10));
    let mut server = welcomed(limits, store);
    // Settled pictures leave room.
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.send(&offer(2, vec![offered(1, 10), offered(2, 10)]));
    // Unsettled ones do not.
    server.hold.insert(Kind::LookUp);
    server.send(&offer(4, vec![offered(3, 10), offered(4, 10)]));
    server.send(&offer(6, vec![offered(5, 10)]));
    assert_eq!(server.ended, None);
    server.send(&offer(7, vec![offered(6, 10)]));
    assert_eq!(
        server.ended,
        Some(ProtocolError::TooManyUnsettled { limit: 3 })
    );
    assert!(!server.commands().contains(&look_up(7, 6, 10)));
}

#[test]
fn a_reset_or_a_short_end_without_given_up_lets_go_and_leaves_the_picture_unsettled() {
    let limits = Limits {
        unsettled: 1,
        ..Limits::default()
    };
    for way in ["reset after header", "reset before header", "short end"] {
        let data = content(3, 10);
        let mut store = Archive::new();
        store.expect(hash(3), &data);
        let mut server = welcomed(limits, store);
        server.send(&offer(0, vec![offered(3, 10)]));
        server.open(0);
        match way {
            "reset before header" => server.reset(0),
            _ => {
                let mut bytes = upload_header(0, 0);
                bytes.extend_from_slice(&data[..4]);
                server.upload(0, &bytes);
                if way == "short end" {
                    server.end(0);
                } else {
                    server.reset(0);
                }
            }
        }
        let let_go_count = usize::from(way != "reset before header");
        assert_eq!(
            server
                .commands()
                .iter()
                .filter(|c| **c == let_go(0))
                .count(),
            let_go_count,
            "{way}"
        );
        assert_eq!(server.ended, None, "{way}");
        assert_eq!(after_welcome(&server), vec![want(0, vec![send(0)])]);
        // Still unsettled: one more is over the limit.
        let mut over = Server::new(limits, Archive::new());
        std::mem::swap(&mut over.session, &mut server.session);
        over.send(&offer(1, vec![offered(4, 10)]));
        assert_eq!(
            over.ended,
            Some(ProtocolError::TooManyUnsettled { limit: 1 }),
            "{way}"
        );
        std::mem::swap(&mut over.session, &mut server.session);
        let _ = over;
    }
}

#[test]
fn after_given_up_a_device_may_offer_again_up_to_the_limit() {
    let limits = Limits {
        unsettled: 1,
        ..Limits::default()
    };
    let mut store = Archive::new();
    store.expect(hash(3), &content(3, 10));
    let mut server = welcomed(limits, store);
    server.send(&offer(0, vec![offered(3, 10)]));
    server.open(0);
    server.upload(0, &upload_header(0, 0));
    server.reset(0);
    server.give_up(0);
    server.send(&offer(1, vec![offered(3, 10)]));
    assert_eq!(server.ended, None);
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![send(0)]), want(1, vec![send(0)])]
    );
}

/// A server wanting content 3 as picture 0; `setup` brings it into a state,
/// then the device gives picture 0 up; everything held is answered. Gives
/// the commands after the GivenUp and the messages after the Want.
fn given_up_in(setup: impl FnOnce(&mut Server, &[u8])) -> (Vec<Command>, Vec<Message>, Server) {
    let (mut server, data) = wanting_three(10);
    setup(&mut server, &data);
    let commands = server.commands().len();
    let messages = server.messages().len();
    server.give_up(0);
    server.release_all();
    assert_eq!(server.ended, None);
    let after = server.commands()[commands..].to_vec();
    let sent = server.messages()[messages..].to_vec();
    (after, sent, server)
}

#[test]
fn given_up_in_every_state_lets_go_once_and_nothing_follows() {
    let with_header = |data: &[u8], len: usize| {
        let mut bytes = upload_header(0, 0);
        bytes.extend_from_slice(&data[..len]);
        bytes
    };
    // Wanted, no stream; its header comes late: the stream is stopped.
    let (after, sent, mut server) = given_up_in(|_, _| {});
    assert_eq!((after, sent), (vec![], vec![]));
    server.open(4);
    server.upload(4, &with_header(&content(3, 10), 3));
    assert_eq!(server.commands().last(), Some(&stop(4)));
    assert_eq!(server.ended, None);
    // Begin unanswered: the stream is stopped, the content let go once the
    // begin is answered.
    let (after, sent, _) = given_up_in(|s, data| {
        s.hold.insert(Kind::Begin);
        s.open(0);
        s.upload(0, &with_header(data, 10));
    });
    assert_eq!((after, sent), (vec![stop(0), let_go(0)], vec![]));
    // A write unanswered.
    let (after, sent, _) = given_up_in(|s, data| {
        s.hold.insert(Kind::Write);
        s.open(0);
        s.upload(0, &with_header(data, 4));
    });
    assert_eq!((after, sent), (vec![stop(0), let_go(0)], vec![]));
    // Receiving, nothing unanswered.
    let (after, sent, _) = given_up_in(|s, data| {
        s.open(0);
        s.upload(0, &with_header(data, 4));
    });
    assert_eq!((after, sent), (vec![stop(0), let_go(0)], vec![]));
    // Reset first, the let-go given then; nothing at the GivenUp.
    let (after, sent, _) = given_up_in(|s, data| {
        s.open(0);
        s.upload(0, &with_header(data, 4));
        s.reset(0);
    });
    assert_eq!((after, sent), (vec![], vec![]));
    // Reset while the begin is unanswered, then given up: one let-go.
    let (after, sent, server) = given_up_in(|s, data| {
        s.hold.insert(Kind::Begin);
        s.open(0);
        s.upload(0, &with_header(data, 4));
        s.reset(0);
    });
    assert_eq!((after, sent), (vec![let_go(0)], vec![]));
    assert_eq!(
        server
            .commands()
            .iter()
            .filter(|c| **c == let_go(0))
            .count(),
        1
    );
    // Finish unanswered: what is stored stays stored, no Receipt.
    let (after, sent, server) = given_up_in(|s, data| {
        s.hold.insert(Kind::Finish);
        s.upload_whole(0, 0, 0, data);
    });
    assert_eq!((after, sent), (vec![], vec![]));
    assert_eq!(server.archive.stored(hash(3)), Some(&content(3, 10)[..]));
    // Archive unanswered: no Receipt.
    let (after, sent, server) = given_up_in(|s, data| {
        s.hold.insert(Kind::Archive);
        s.upload_whole(0, 0, 0, data);
    });
    assert_eq!((after, sent), (vec![], vec![]));
    assert_eq!(server.archive.entries.len(), 1);
    // Ended already (its Receipt crossed the GivenUp): ignored.
    let (after, sent, _) = given_up_in(|s, data| s.upload_whole(0, 0, 0, data));
    assert_eq!((after, sent), (vec![], vec![]));
    // Given up twice: the second is ignored.
    let (after, sent, mut server) = given_up_in(|_, _| {});
    assert_eq!((after, sent), (vec![], vec![]));
    server.give_up(0);
    assert_eq!(server.ended, None);
    // Never offered: an error.
    let (mut server, _) = wanting_three(10);
    server.give_up(1);
    assert_eq!(
        server.ended,
        Some(ProtocolError::UnofferedPicture { picture: 1 })
    );
}

#[test]
fn a_picture_given_up_while_its_look_up_is_unanswered_gets_busy_in_its_want() {
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    let mut server = welcomed(Limits::default(), store);
    server.hold.insert(Kind::LookUp);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.give_up(0);
    server.release_all();
    assert_eq!(
        server.commands(),
        vec![look_up(0, 1, 10), look_up(1, 2, 10)]
    );
    assert_eq!(
        after_welcome(&server),
        vec![want(0, vec![Answer::Busy, send(0)])]
    );
}

#[test]
fn a_device_that_gives_up_and_offers_again_at_any_pace_never_goes_over_the_limits() {
    let limits = Limits {
        unsettled: 2,
        uploads: 1,
        ..Limits::default()
    };
    for way in ["reset before header", "reset after header", "no reset"] {
        let mut store = Archive::new();
        for n in 0..=99 {
            store.expect(hash(n), &content(n, 10));
        }
        let mut server = welcomed(limits, store);
        // The archive does not answer a begin until the end.
        server.hold.insert(Kind::Begin);
        let mut stream = 0;
        for round in 0..30u64 {
            let first = 2 * round;
            server.send(&offer(
                first,
                vec![offered(first as u8, 10), offered(first as u8 + 1, 10)],
            ));
            for picture in first..first + 2 {
                server.open(stream);
                match way {
                    "reset before header" => server.reset(stream),
                    "reset after header" => {
                        server.upload(stream, &upload_header(picture, 0));
                        server.reset(stream);
                    }
                    _ => server.upload(stream, &upload_header(picture, 0)),
                }
                server.give_up(picture);
                stream += 1;
            }
            assert_eq!(server.ended, None, "{way}, round {round}");
        }
        server.gone_and_settled();
    }
}

#[test]
fn a_finish_not_yet_taken_when_the_connection_goes_becomes_a_let_go() {
    let mut session = spiegelbild_wire::ServerSession::new(Limits::default());
    let mut bytes = hello();
    bytes.extend(encode(&offer(0, vec![offered(3, 4)])));
    session.control_bytes(&mut &bytes[..]);
    assert_eq!(session.next_command(), Some(look_up(0, 3, 4)));
    session.answer(0, Outcome::Found(Found::Received(0)));
    session.upload_open(0);
    let mut upload = upload_header(0, 0);
    upload.extend_from_slice(b"abcd");
    let mut input = &upload[..];
    assert_eq!(session.upload_bytes(0, &mut input), None);
    assert_eq!(session.next_command(), Some(begin(0, 3, 4, 0)));
    session.answer(0, Outcome::Began(Began::Ready(0)));
    let write = session.upload_bytes(0, &mut input).expect("a write");
    assert_eq!(write.bytes, b"abcd");
    session.answer(0, Outcome::Wrote(Wrote::Ok));
    session.upload_end(0);
    // The finish is queued, not taken; the connection goes.
    session.gone();
    let mut commands = Vec::new();
    while let Some(command) = session.next_command() {
        commands.push(command);
    }
    assert_eq!(commands, vec![let_go(0)]);
}

#[test]
fn a_picture_that_waits_to_be_let_go_takes_only_the_answer_it_waits_for() {
    let mut session = spiegelbild_wire::ServerSession::new(Limits::default());
    let mut bytes = hello();
    bytes.extend(encode(&offer(0, vec![offered(3, 4)])));
    session.control_bytes(&mut &bytes[..]);
    session.next_command();
    session.answer(0, Outcome::Found(Found::Received(0)));
    session.upload_open(0);
    let mut input = &upload_header(0, 0)[..];
    session.upload_bytes(0, &mut input);
    assert_eq!(session.next_command(), Some(begin(0, 3, 4, 0)));
    session.upload_reset(0);
    // An answer of another kind: a driver's mistake, ignored.
    session.answer(0, Outcome::Wrote(Wrote::Ok));
    session.answer(0, Outcome::Finished(Finished::Stored));
    assert_eq!(session.next_command(), None);
    session.answer(0, Outcome::Began(Began::Ready(0)));
    assert_eq!(session.next_command(), Some(let_go(0)));
    assert_eq!(session.next_command(), None);
}

#[test]
fn a_reset_before_the_driver_took_the_begin_takes_the_begin_back_and_frees_its_place() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut session = spiegelbild_wire::ServerSession::new(limits);
    let mut bytes = hello();
    bytes.extend(encode(&offer(0, vec![offered(3, 4), offered(4, 4)])));
    session.control_bytes(&mut &bytes[..]);
    assert_eq!(session.next_command(), Some(look_up(0, 3, 4)));
    assert_eq!(session.next_command(), Some(look_up(1, 4, 4)));
    session.answer(0, Outcome::Found(Found::Received(0)));
    session.answer(1, Outcome::Found(Found::Received(0)));
    session.take_bytes();
    session.upload_open(0);
    session.upload_bytes(0, &mut &upload_header(0, 0)[..]);
    // The begin is queued; the stream is reset before the driver takes it.
    session.upload_reset(0);
    let mut commands = Vec::new();
    while let Some(command) = session.next_command() {
        commands.push(command);
    }
    assert_eq!(
        commands,
        vec![],
        "a content begun for a stream that is gone"
    );
    // Its place is free: the next upload begins at once.
    session.upload_open(1);
    session.upload_bytes(1, &mut &upload_header(1, 0)[..]);
    assert_eq!(session.next_command(), Some(begin(1, 4, 4, 1)));
    assert_eq!(session.next_command(), None);
    // The picture stays unsettled until its GivenUp, which settles it and
    // commands nothing.
    session.control_bytes(&mut &encode(&Message::GivenUp(GivenUp { picture: 0 }))[..]);
    assert_eq!(session.next_command(), None);
    assert!(session.take_bytes().is_empty());
}

#[test]
fn a_receipt_is_cut_so_that_it_fits_the_limit_of_a_frame() {
    let limits = Limits {
        frame_body: 80,
        ..Limits::default()
    };
    let mut store = Archive::new();
    store.store(hash(1), &content(1, 10));
    let mut server = welcomed(limits, store);
    server.hold.insert(Kind::Archive);
    for first in 0..100 {
        server.send(&offer(first, vec![offered(1, 10)]));
    }
    assert_eq!(server.ended, None);
    server.release_all_at_once();
    let mut receipted = Vec::new();
    for message in messages(&server.sent, limits) {
        if let Message::Receipt(Receipt { pictures }) = message {
            receipted.extend(pictures);
        }
    }
    assert_eq!(receipted, (0..100).collect::<Vec<u64>>());
}

#[test]
fn a_flood_of_given_ups_stops_the_reading_of_control_bytes_until_answers_come() {
    let limits = Limits {
        unsettled: 4,
        offer: 4,
        ..Limits::default()
    };
    let mut server = welcomed(limits, Archive::new());
    server.hold.insert(Kind::LookUp);
    let four = |first: u64| offer(first, (0..4).map(|n| offered(n, 10)).collect());
    let give_up = |pictures: std::ops::Range<u64>| {
        pictures.map(|picture| Message::GivenUp(GivenUp { picture }))
    };
    // The driver holds four look-ups.
    server.send(&four(0));
    assert_eq!(server.held(), 4);
    // In one input: their GivenUps, and more Offers and GivenUps.
    let mut flood: Vec<Message> = give_up(0..4).collect();
    for round in 1..10 {
        flood.push(four(4 * round));
        flood.extend(give_up(4 * round..4 * round + 4));
    }
    server.send_all(&flood);
    // Four look-ups with the driver for pictures given up: reading stops.
    assert!(server.control_untaken() > 0);
    assert_eq!(server.commands().len(), 4);
    assert_eq!(after_welcome(&server), vec![want(0, vec![Answer::Busy; 4])]);
    // One answer: reading goes on. The look-ups of the pictures given up in
    // the same input are never commanded.
    server.release_one();
    assert_eq!(server.control_untaken(), 0);
    assert_eq!(server.ended, None);
    assert_eq!(server.commands().len(), 4);
    let mut wants = vec![want(0, vec![Answer::Busy; 4])];
    for round in 1..10 {
        wants.push(want(4 * round, vec![Answer::Busy; 4]));
    }
    assert_eq!(after_welcome(&server), wants);
    // The device keeps to the limit: it may offer four more.
    server.send(&four(40));
    assert_eq!(server.ended, None);
    assert_eq!(server.held(), 7);
}

#[test]
fn offers_that_wait_for_their_want_behind_a_slow_look_up_hold_the_reading_back() {
    // Seen in the seeded test (seed 162): a device that gives up what it
    // offered keeps to its limit, and its Offers wait for their Wants, in
    // order, behind one whose look-up is slow. Their number is bounded by
    // holding the reading back, not by an error.
    let limits = Limits {
        unsettled: 2,
        ..Limits::default()
    };
    let mut server = welcomed(limits, Archive::new());
    server.hold.insert(Kind::LookUp);
    server.send(&offer(0, vec![offered(1, 10)]));
    let mut flood = Vec::new();
    for first in 1..10 {
        flood.push(offer(first, vec![offered(2, 10)]));
        flood.push(Message::GivenUp(GivenUp { picture: first }));
    }
    server.send_all(&flood);
    assert_eq!(server.ended, None);
    assert!(server.control_untaken() > 0);
    assert_eq!(after_welcome(&server), vec![]);
    server.release_all();
    assert_eq!(server.ended, None);
    assert_eq!(server.control_untaken(), 0);
    let mut wants = vec![want(0, vec![send(0)])];
    wants.extend((1..10).map(|first| want(first, vec![Answer::Busy])));
    assert_eq!(after_welcome(&server), wants);
}

#[test]
fn an_offer_of_the_largest_size_answered_in_reverse_order_gives_its_one_want_after_the_last() {
    let limits = Limits::default();
    let wide = |n: u64| {
        let mut bytes = [0x5a; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        Hash(bytes)
    };
    let mut store = Archive::new();
    let mut expected = Vec::new();
    let pictures: Vec<Offered> = (0..limits.offer as u64)
        .map(|n| {
            let hash = wide(n);
            expected.push(match n % 3 {
                0 => {
                    store.store(hash, &[1; 10]);
                    Answer::Stored
                }
                1 => Answer::Send { from: 0 },
                _ => {
                    store.receive_elsewhere(hash, &vec![2; (n % 7) as usize]);
                    Answer::Send { from: n % 7 }
                }
            });
            Offered {
                hash,
                size: 10,
                reported: 0,
                album: "A".to_string(),
                name: format!("{n}.jpg"),
            }
        })
        .collect();
    let mut server = welcomed(limits, store);
    server.hold.insert(Kind::LookUp);
    server.send(&offer(0, pictures));
    assert_eq!(server.held(), limits.offer);
    let wants = |server: &Server| -> Vec<Message> {
        after_welcome(server)
            .into_iter()
            .filter(|m| matches!(m, Message::Want(_)))
            .collect()
    };
    while server.held() > 1 {
        server.release_nth(server.held() - 1);
        assert_eq!(wants(&server), vec![], "a Want before the last answer");
    }
    server.release_one();
    assert_eq!(server.ended, None);
    assert_eq!(wants(&server), vec![want(0, expected)]);
}

#[test]
fn a_given_up_that_follows_in_the_same_input_takes_back_what_was_queued() {
    // [Offer, GivenUp]: the look-up is never commanded.
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send_all(&[
        offer(0, vec![offered(1, 10)]),
        Message::GivenUp(GivenUp { picture: 0 }),
    ]);
    assert_eq!(server.commands(), vec![]);
    assert_eq!(after_welcome(&server), vec![want(0, vec![Answer::Busy])]);

    // [GivenUp(a), GivenUp(b)] while b's begin is held back: a's let-go
    // lets b begin, and b's GivenUp takes that begin back.
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut server = welcomed(limits, Archive::new());
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    server.open(0);
    server.upload(0, &upload_header(0, 0));
    server.open(1);
    server.upload(1, &upload_header(1, 0));
    assert_eq!(server.commands()[2..], [begin(0, 1, 10, 0)]);
    server.send_all(&[
        Message::GivenUp(GivenUp { picture: 0 }),
        Message::GivenUp(GivenUp { picture: 1 }),
    ]);
    assert_eq!(server.commands()[3..], [stop(0), let_go(0), stop(1)]);
}

#[test]
fn a_held_back_begin_names_its_stream_so_that_its_bytes_go_on() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut store = Archive::new();
    store.expect(hash(1), &content(1, 10));
    store.expect(hash(2), &content(2, 10));
    let mut server = welcomed(limits, store);
    server.hold.insert(Kind::Begin);
    server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
    // Both uploads whole, in one piece each; picture 1's begin is held back.
    server.upload_whole(3, 0, 0, &content(1, 10));
    server.upload_whole(4, 1, 0, &content(2, 10));
    assert_eq!(server.commands()[2..], [begin(0, 1, 10, 3)]);
    assert_eq!(server.upload_untaken(), 20);
    server.release_one();
    // Picture 0 went through; picture 1's begin names its stream.
    assert_eq!(server.commands().last(), Some(&begin(1, 2, 10, 4)));
    assert_eq!(server.upload_untaken(), 10);
    server.release_one();
    assert_eq!(server.upload_untaken(), 0);
    assert_eq!(
        after_welcome(&server),
        vec![
            want(0, vec![send(0), send(0)]),
            receipt(vec![0]),
            receipt(vec![1])
        ]
    );
}

// 10.

/// Builds a server wanting content 3, brings it into a state with `setup`,
/// lets the connection go, answers everything held, and gives the commands
/// that came after the connection went.
fn gone_in(setup: impl FnOnce(&mut Server, &[u8])) -> Vec<Command> {
    let (mut server, data) = wanting_three(10);
    setup(&mut server, &data);
    let commands = server.commands().len();
    let sent = server.sent.len();
    server.gone();
    server.release_all();
    // Nothing more comes of anything.
    server.control(&encode(&offer(1, vec![offered(3, 10)])));
    server.open(9);
    server.upload(9, &upload_header(0, 0));
    assert_eq!(
        server.sent.len(),
        sent,
        "bytes sent after the connection went"
    );
    assert!(!server.archive.holds_any(), "a content is still held");
    server.commands()[commands..].to_vec()
}

#[test]
fn the_connection_gone_lets_go_of_what_is_being_received_and_commands_nothing_else() {
    let with_header = |data: &[u8], len: usize| {
        let mut bytes = upload_header(0, 0);
        bytes.extend_from_slice(&data[..len]);
        bytes
    };
    // Wanted, no stream yet.
    assert_eq!(gone_in(|_, _| {}), vec![]);
    // A header half there.
    assert_eq!(
        gone_in(|s, _| {
            s.open(0);
            s.upload(0, &[0]);
        }),
        vec![]
    );
    // Begin unanswered.
    assert_eq!(
        gone_in(|s, data| {
            s.hold.insert(Kind::Begin);
            s.open(0);
            s.upload(0, &with_header(data, 10));
        }),
        vec![let_go(0)]
    );
    // Receiving, nothing unanswered.
    assert_eq!(
        gone_in(|s, data| {
            s.open(0);
            s.upload(0, &with_header(data, 4));
        }),
        vec![let_go(0)]
    );
    // A write unanswered.
    assert_eq!(
        gone_in(|s, data| {
            s.hold.insert(Kind::Write);
            s.open(0);
            s.upload(0, &with_header(data, 4));
        }),
        vec![let_go(0)]
    );
    // Finish unanswered.
    assert_eq!(
        gone_in(|s, data| {
            s.hold.insert(Kind::Finish);
            s.upload_whole(0, 0, 0, data);
        }),
        vec![]
    );
    // Archive unanswered.
    assert_eq!(
        gone_in(|s, data| {
            s.hold.insert(Kind::Archive);
            s.upload_whole(0, 0, 0, data);
        }),
        vec![]
    );
    // A look-up unanswered.
    assert_eq!(
        gone_in(|s, _| {
            s.hold.insert(Kind::LookUp);
            s.send(&offer(1, vec![offered(4, 10)]));
        }),
        vec![]
    );
}

// 11.

#[test]
fn no_input_makes_the_machine_panic() {
    let small = Limits {
        frame_body: 200,
        string: 8,
        offer: 2,
        unsettled: 3,
        uploads: 1,
    };
    let mut counter = Counter(11);
    let mut inputs = 0;
    for _ in 0..400 {
        let len = (counter.next() % 64) as usize;
        let garbage: Vec<u8> = (0..len).map(|_| counter.byte()).collect();
        for limits in [Limits::default(), small] {
            let mut store = Archive::new();
            store.store(hash(1), &content(1, 10));
            store.expect(hash(2), &content(2, 10));
            let fresh = |store| {
                let mut server = Server::new(limits, store);
                server.control(&hello());
                server.send(&offer(0, vec![offered(1, 10), offered(2, 10)]));
                server
            };
            // As control bytes, in random pieces.
            let mut server = fresh(store);
            let mut rest = &garbage[..];
            while !rest.is_empty() {
                let size = (1 + counter.next() % 7) as usize;
                let (piece, after) = rest.split_at(size.min(rest.len()));
                server.control(piece);
                rest = after;
            }
            server.gone();
            // As upload bytes: after a good header, and as a header.
            let mut store = Archive::new();
            store.expect(hash(2), &content(2, 10));
            let mut server = fresh(store);
            server.open(0);
            let mut bytes = upload_header(1, 0);
            bytes.extend_from_slice(&garbage);
            for piece in bytes.chunks(1 + (counter.next() % 5) as usize) {
                server.upload(0, piece);
            }
            server.end(0);
            server.open(1);
            server.upload(1, &garbage);
            server.end(1);
            server.open(2);
            server.upload(2, &garbage);
            server.reset(2);
            server.gone();
            // As control and upload bytes before a Hello.
            let mut server = Server::new(limits, Archive::new());
            server.upload_whole(0, 0, 0, &garbage);
            server.control(&garbage);
            inputs += 1;
        }
    }
    assert!(inputs >= 800);
}

// 12. A hostile device and a slow archive.

/// What the device knows from the server's messages: per picture the
/// answer of its Want, and the pictures ended by a Receipt, a Refusal or a
/// Want that says busy.
fn device_view(server: &Server) -> (BTreeMap<u64, Answer>, BTreeSet<u64>) {
    let mut answers = BTreeMap::new();
    let mut ended = BTreeSet::new();
    for message in server.messages() {
        match message {
            Message::Want(Want { first, answers: a }) => {
                for (number, answer) in (first..).zip(a) {
                    if answer == Answer::Busy {
                        ended.insert(number);
                    }
                    answers.insert(number, answer);
                }
            }
            Message::Receipt(Receipt { pictures }) => ended.extend(pictures),
            Message::Refusal(Refusal { picture, .. }) => {
                ended.insert(picture);
            }
            _ => {}
        }
    }
    (answers, ended)
}

/// A stream of the pretend device: its id, picture and the bytes not yet
/// sent.
struct Sending {
    id: u64,
    picture: u64,
    bytes: Vec<u8>,
}

/// One run from `seed`: a paired device that keeps to the protocol by its
/// own count (an upload is open from its opening until its picture ends by
/// Receipt, Refusal, busy or its own GivenUp; never more than the limit
/// open), and now and then makes a wrong move on purpose (a wrong `first`,
/// a GivenUp for a number never offered, garbage, a header for a picture
/// not wanted, a byte too many). It gives up at will, with or without a
/// reset, sends several messages in one piece, and sometimes lets a header
/// or a reset arrive after its GivenUp. The archive answers everything
/// late and in any order. The driver keeps to the machine's doc and checks
/// its promises after every input (see `common::Monitor`); the machine
/// checks its counters against a recount. A protocol error may only follow
/// a wrong move. A run without one ends with everything sent: then no byte
/// may wait untaken, and every upload has ended, been let go or been given
/// up. Gives the number of steps.
fn hostile_run(seed: u64) -> usize {
    let limits = Limits {
        frame_body: 400,
        string: 8,
        offer: 3,
        unsettled: 4,
        uploads: 2,
    };
    let size = |n: u8| u64::from(n % 4) * 3;
    let mut counter = Counter(seed);
    let mut store = Archive::new();
    for n in 0..6u8 {
        store.expect(hash(n), &content(n, size(n) as usize));
    }
    store.store(hash(4), &content(4, 0));
    store.receive_elsewhere(hash(1), &content(1, 3)[..2]);
    // Some answers of every other kind.
    for _ in 0..2 {
        store.script(Kind::LookUp, hash(5), Outcome::Found(Found::Busy));
        store.script(Kind::LookUp, hash(2), Outcome::Found(Found::Failed));
        store.script(Kind::Begin, hash(3), Outcome::Began(Began::Busy));
    }
    store.script(Kind::Begin, hash(2), Outcome::Began(Began::Failed));
    store.script(Kind::Write, hash(3), Outcome::Wrote(Wrote::Failed));
    store.script(Kind::Finish, hash(1), Outcome::Finished(Finished::Failed));
    store.refuse_name("A", "5.jpg");
    let mut server = Server::new(limits, store);
    server.hold = [
        Kind::LookUp,
        Kind::Begin,
        Kind::Write,
        Kind::Finish,
        Kind::Archive,
    ]
    .into_iter()
    .collect();
    server.control(&hello());
    let mut next = 0u64;
    let mut pictures: Vec<u8> = Vec::new();
    let mut given_up: BTreeSet<u64> = BTreeSet::new();
    // Pictures the device opened an upload for, and those whose upload it
    // counts as open.
    let mut uploaded: BTreeSet<u64> = BTreeSet::new();
    let mut open: BTreeSet<u64> = BTreeSet::new();
    let mut sending: Vec<Sending> = Vec::new();
    // Streams of pictures given up whose header or reset is still on the way.
    let mut late: Vec<Sending> = Vec::new();
    // Pictures whose upload the device reset without saying so yet.
    let mut silent: Vec<u64> = Vec::new();
    let mut stream_id = 0u64;
    let mut wrong = false;
    let mut steps = 0;
    let mut garbled = false;
    let rare = |counter: &mut Counter| counter.next() % 100 == 0;
    while steps < 150 {
        steps += 1;
        let (answers, ended) = device_view(&server);
        open.retain(|n| !ended.contains(n) && !given_up.contains(n));
        let unsettled = (0..next)
            .filter(|n| !ended.contains(n) && !given_up.contains(n))
            .count();
        // A GivenUp, with or without a reset of its stream, which may come late.
        let give_up_now = |picture: u64,
                           counter: &mut Counter,
                           sending: &mut Vec<Sending>,
                           late: &mut Vec<Sending>,
                           server: &mut Server| {
            if let Some(at) = sending.iter().position(|s| s.picture == picture) {
                let stream = sending.remove(at);
                match counter.next() % 3 {
                    0 => server.reset(stream.id),
                    1 if late.len() < limits.uploads => late.push(stream),
                    _ => {}
                }
            }
        };
        match counter.next() % 18 {
            0 | 1 => {
                let room = limits.unsettled - unsettled;
                let over = room == 0;
                if over && !rare(&mut counter) {
                    continue;
                }
                let k = 1 + counter.next() % (room.clamp(1, 3) as u64);
                let first = if rare(&mut counter) { next + 1 } else { next };
                wrong |= over || first != next;
                let mut batch = Vec::new();
                for _ in 0..k {
                    let n = (counter.next() % 6) as u8;
                    pictures.push(n);
                    batch.push(Offered {
                        name: format!("{n}.jpg"),
                        album: "A".to_string(),
                        ..offered(n, size(n))
                    });
                }
                let mut messages = vec![offer(first, batch)];
                // Now and then the Offer and GivenUps in one piece.
                if counter.next() % 4 == 0 {
                    let picture = counter.next() % (next + k);
                    if !given_up.contains(&picture) {
                        given_up.insert(picture);
                        messages.push(Message::GivenUp(GivenUp { picture }));
                    }
                }
                server.send_all(&messages);
                next += k;
            }
            2 | 3 => {
                // GivenUps for one to three pictures, in one piece.
                let mut messages = Vec::new();
                for _ in 0..1 + counter.next() % 3 {
                    let picture = if rare(&mut counter) {
                        wrong = true;
                        next
                    } else if next == 0 {
                        continue;
                    } else {
                        counter.next() % next
                    };
                    given_up.insert(picture);
                    give_up_now(picture, &mut counter, &mut sending, &mut late, &mut server);
                    messages.push(Message::GivenUp(GivenUp { picture }));
                }
                server.send_all(&messages);
            }
            4 => {
                if rare(&mut counter) {
                    let garbage: Vec<u8> =
                        (0..counter.next() % 6).map(|_| counter.byte()).collect();
                    wrong = true;
                    garbled = true;
                    server.control(&garbage);
                    // What the server reads after garbage is not known to
                    // the device (a half frame swallows what follows): the
                    // run ends here.
                    break;
                }
            }
            5 | 6 => {
                if open.len() >= limits.uploads {
                    continue;
                }
                let wanted: Vec<u64> = answers
                    .iter()
                    .filter(|(n, a)| {
                        matches!(a, Answer::Send { .. })
                            && !ended.contains(n)
                            && !given_up.contains(n)
                            && !uploaded.contains(*n)
                    })
                    .map(|(n, _)| *n)
                    .collect();
                let picture = if rare(&mut counter) {
                    wrong = true;
                    counter.next() % (next + 2)
                } else if let Some(&n) = wanted.get(counter.next() as usize % wanted.len().max(1)) {
                    n
                } else {
                    continue;
                };
                let n = pictures.get(picture as usize).copied().unwrap_or(0);
                let from = match answers.get(&picture) {
                    Some(Answer::Send { from }) => *from,
                    _ => 0,
                };
                let mut bytes = upload_header(picture, from);
                let header = bytes.len();
                let data = content(n, size(n) as usize);
                bytes.extend_from_slice(&data[(from as usize).min(data.len())..]);
                if counter.next() % 10 == 0 && bytes.len() > header {
                    let at = header + counter.next() as usize % (bytes.len() - header);
                    bytes[at] ^= 1;
                }
                if rare(&mut counter) {
                    wrong = true;
                    bytes.push(7);
                }
                uploaded.insert(picture);
                open.insert(picture);
                server.open(stream_id);
                sending.push(Sending {
                    id: stream_id,
                    picture,
                    bytes,
                });
                stream_id += 1;
            }
            7..=9 => {
                if sending.is_empty() {
                    continue;
                }
                let at = counter.next() as usize % sending.len();
                let len = (1 + counter.next() % 6) as usize;
                let stream = &mut sending[at];
                let piece: Vec<u8> = stream.bytes.drain(..len.min(stream.bytes.len())).collect();
                let id = stream.id;
                server.upload(id, &piece);
            }
            10 | 11 => {
                if sending.is_empty() {
                    continue;
                }
                let at = counter.next() as usize % sending.len();
                if sending[at].bytes.is_empty() && counter.next() % 3 != 0 {
                    let stream = sending.remove(at);
                    server.end(stream.id);
                } else {
                    // The device gives up: it resets, and mostly says so.
                    let stream = sending.remove(at);
                    server.reset(stream.id);
                    if counter.next() % 4 != 0 {
                        given_up.insert(stream.picture);
                        server.give_up(stream.picture);
                    } else {
                        silent.push(stream.picture);
                    }
                }
            }
            12 => {
                // What was on the way for a picture given up arrives.
                if late.is_empty() {
                    continue;
                }
                let mut stream = late.remove(counter.next() as usize % late.len());
                if counter.next() % 2 == 0 {
                    let piece: Vec<u8> = stream.bytes.drain(..stream.bytes.len().min(4)).collect();
                    server.upload(stream.id, &piece);
                }
                server.reset(stream.id);
            }
            13..=16 => {
                if server.held() > 0 {
                    let at = counter.next() as usize % server.held();
                    server.release_nth(at);
                }
            }
            _ => {
                if counter.next() % 100 == 0 {
                    break;
                }
            }
        }
        if let Some(error) = &server.ended {
            assert!(wrong, "seed {seed}: {error:?} without a wrong move");
            break;
        }
    }
    if server.ended.is_none() && !garbled {
        // Everything sent and ended; everything answered.
        for stream in std::mem::take(&mut sending) {
            server.upload(stream.id, &stream.bytes);
            server.end(stream.id);
        }
        for stream in std::mem::take(&mut late) {
            server.reset(stream.id);
        }
        // A device that reset an upload gives the picture up in the end.
        let silent: Vec<Message> = silent
            .iter()
            .filter(|picture| given_up.insert(**picture))
            .map(|&picture| Message::GivenUp(GivenUp { picture }))
            .collect();
        server.send_all(&silent);
        server.release_all();
        if let Some(error) = &server.ended {
            assert!(wrong, "seed {seed}: {error:?} without a wrong move");
        } else {
            assert_eq!(server.control_untaken(), 0, "seed {seed}: control stalled");
            assert_eq!(server.upload_untaken(), 0, "seed {seed}: an upload stalled");
            let (_, ended) = device_view(&server);
            let commands = server.commands();
            for picture in &uploaded {
                assert!(
                    given_up.contains(picture)
                        || ended.contains(picture)
                        || commands.contains(&Command::LetGo { picture: *picture }),
                    "seed {seed}: the upload of picture {picture} did not end"
                );
            }
        }
    }
    server.gone_and_settled();
    steps
}

#[test]
fn a_hostile_device_and_a_slow_archive_keep_the_machine_to_its_promises() {
    let steps: usize = (0..500).map(hostile_run).sum();
    assert!(steps > 500 * 60, "only {steps} steps");
}
