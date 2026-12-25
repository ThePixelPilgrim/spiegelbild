mod common;

use common::{Archive, Counter, Kind, Logged, Server, encode, hello, joined, upload_header};
use spiegelbild_wire::{
    Answer, Began, Command, Filed, Finished, Found, Hash, Hello, Limits, Message, Offer, Offered,
    Outcome, ProtocolError, Reason, Receipt, Refusal, VERSION, Want, Welcome, Wrote,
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

fn welcome() -> Message {
    Message::Welcome(Welcome { version: VERSION })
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

fn begin(picture: u64, n: u8, size: u64) -> Command {
    Command::Begin {
        picture,
        hash: hash(n),
        size,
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
    assert_eq!(server.messages(), vec![welcome()]);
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
    assert_eq!(server.messages(), vec![welcome()]);
    let mut server = welcomed(Limits::default(), Archive::new());
    server.send(&receipt(vec![0]));
    assert_eq!(server.ended, Some(ProtocolError::UnexpectedMessage));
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
            c(begin(0, 3, 1000)),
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
    server.send(&offer(0, (1..=3).map(|n| offered(n, 10)).collect()));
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
        vec![look_up(0, 3, 100), begin(0, 3, 100), finish(0)]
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
    // They are settled: an upload for one is an error.
    server.upload_whole(0, 1, 0, b"x");
    assert_eq!(
        server.ended,
        Some(ProtocolError::UnexpectedUpload { picture: 1 })
    );
}

#[test]
fn a_begin_at_another_offset_lets_go_stops_the_stream_and_refuses_3() {
    let (mut server, data) = wanting_three(100);
    // Another device got further in between.
    server.archive.receive_elsewhere(hash(3), &data[..40]);
    server.upload_whole(5, 0, 0, &data);
    assert_eq!(
        server.commands(),
        vec![look_up(0, 3, 100), begin(0, 3, 100), let_go(0), stop(5)]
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
        vec![look_up(0, 3, 100), begin(0, 3, 100), stop(5)]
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
        vec![look_up(0, 3, 100), begin(0, 3, 100), stop(5), archive(0, 3)]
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
        vec![look_up(0, 3, 100), begin(0, 3, 100), stop(5)]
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
            c(begin(0, 3, 10)),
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
        vec![look_up(0, 3, 10), begin(0, 3, 10), let_go(0)]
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
            c(begin(0, 3, 10)),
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
        vec![look_up(0, 3, 10), begin(0, 3, 10), finish(0)]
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
            begin(0, 3, 10),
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
        vec![look_up(0, 3, 10), begin(0, 3, 10), let_go(0)]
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
    assert_eq!(server.commands(), vec![look_up(0, 3, 10), begin(0, 3, 10)]);

    // A write unanswered at the reset: let go once it is answered, no finish.
    let (mut server, data) = wanting_three(10);
    server.hold.insert(Kind::Write);
    server.open(5);
    server.upload(5, &bytes);
    server.reset(5);
    assert_eq!(server.commands(), vec![look_up(0, 3, 10), begin(0, 3, 10)]);
    server.release_all();
    assert_eq!(
        joined(&server.log),
        vec![
            c(look_up(0, 3, 10)),
            c(begin(0, 3, 10)),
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
        vec![look_up(0, 3, 10), begin(0, 3, 10), let_go(0)]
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
    assert_eq!(server.log, vec![c(look_up(0, 3, 10)), c(begin(0, 3, 10))]);
    // Begin answered: the bytes held back are taken.
    server.release_one();
    let written = vec![
        c(look_up(0, 3, 10)),
        c(begin(0, 3, 10)),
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
fn one_upload_more_than_the_limit_is_an_error() {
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
    server.open(2);
    server.open(3);
    assert_eq!(server.ended, None);
    server.open(4);
    assert_eq!(
        server.ended,
        Some(ProtocolError::TooManyUploads { limit: 2 })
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
fn reset_uploads_whose_answers_are_outstanding_are_kept_up_to_the_upload_limit() {
    let limits = Limits {
        uploads: 1,
        ..Limits::default()
    };
    let mut server = welcomed(limits, Archive::new());
    server.hold.insert(Kind::Begin);
    server.send(&offer(0, (1..=3).map(|n| offered(n, 10)).collect()));
    for stream in 0..2 {
        server.open(stream);
        server.upload(stream, &upload_header(stream, 0));
        server.reset(stream);
    }
    assert_eq!(
        server.ended,
        Some(ProtocolError::TooManyUploads { limit: 1 })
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
