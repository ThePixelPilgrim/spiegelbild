use spiegelbild_wire::{
    Answer, Decoder, EncodeError, GivenUp, Hash, Hello, Limits, Message, Offer, Offered,
    ProtocolError, Reason, Receipt, Refusal, UploadHeader, UploadHeaderReader, Want, Welcome,
};

/// The largest integer the wire carries: 2^62 - 1.
const MAX: u64 = (1 << 62) - 1;
/// The smallest and largest `reported` whose zigzag form is below 2^62.
const REPORTED_MIN: i64 = -(1 << 61);
const REPORTED_MAX: i64 = (1 << 61) - 1;

fn encode(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    message.encode(&mut out).unwrap();
    out
}

fn picture(n: u64, album: &str, name: &str) -> Offered {
    Offered {
        hash: Hash([n as u8; 32]),
        size: n,
        reported: -(n as i64),
        album: album.to_string(),
        name: name.to_string(),
    }
}

/// Messages that use the smallest and the largest value of every field.
fn every_kind_of_message() -> Vec<Message> {
    let limits = Limits::default();
    let full_offer: Vec<Offered> = (0..limits.offer as u64)
        .map(|n| picture(n, "Urlaub in Köln", &format!("IMG_{n:04}_€.jpg")))
        .collect();
    vec![
        Message::Hello(Hello { version: 0 }),
        Message::Hello(Hello { version: MAX }),
        Message::Welcome(Welcome {
            version: 1,
            limits: Limits::default(),
        }),
        Message::Welcome(Welcome {
            version: MAX,
            limits: Limits {
                frame_body: MAX as usize,
                string: MAX as usize,
                offer: MAX as usize,
                unsettled: MAX as usize,
                uploads: MAX as usize,
            },
        }),
        Message::Welcome(Welcome {
            version: 1,
            limits: Limits {
                frame_body: 0,
                string: 0,
                offer: 0,
                unsettled: 0,
                uploads: 0,
            },
        }),
        Message::Offer(Offer {
            first: 0,
            pictures: vec![],
        }),
        Message::Offer(Offer {
            first: MAX,
            pictures: vec![
                Offered {
                    hash: Hash([0; 32]),
                    size: 0,
                    reported: REPORTED_MIN,
                    album: String::new(),
                    name: String::new(),
                },
                Offered {
                    hash: Hash([0xff; 32]),
                    size: MAX,
                    reported: REPORTED_MAX,
                    album: "ä".repeat(limits.string / 2),
                    name: "名前".to_string(),
                },
                Offered {
                    hash: Hash([7; 32]),
                    size: 64,
                    reported: -1,
                    album: "Família".to_string(),
                    name: "x".repeat(limits.string),
                },
            ],
        }),
        Message::Offer(Offer {
            first: 4096,
            pictures: full_offer,
        }),
        Message::Want(Want {
            first: 0,
            answers: vec![],
        }),
        Message::Want(Want {
            first: MAX,
            answers: vec![
                Answer::Stored,
                Answer::Send { from: 0 },
                Answer::Send { from: MAX },
                Answer::Busy,
            ],
        }),
        Message::Want(Want {
            first: 1,
            answers: vec![Answer::Send { from: 16_383 }; limits.offer],
        }),
        Message::Receipt(Receipt { pictures: vec![] }),
        Message::Receipt(Receipt {
            pictures: vec![0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, MAX],
        }),
        Message::Refusal(Refusal {
            picture: 0,
            reason: Reason::Mismatch,
        }),
        Message::Refusal(Refusal {
            picture: MAX,
            reason: Reason::CannotArchive,
        }),
        Message::Refusal(Refusal {
            picture: 9,
            reason: Reason::Busy,
        }),
        Message::Refusal(Refusal {
            picture: 10,
            reason: Reason::NotNow,
        }),
        Message::GivenUp(GivenUp { picture: 0 }),
        Message::GivenUp(GivenUp { picture: MAX }),
    ]
}

// 1. Round trips.

#[test]
fn every_message_round_trips() {
    for message in every_kind_of_message() {
        let bytes = encode(&message);
        let decoded = Message::decode(&bytes, &Limits::default());
        assert_eq!(
            decoded,
            Ok(message.clone()),
            "bytes {:?}",
            &bytes[..8.min(bytes.len())]
        );
    }
}

#[test]
fn the_default_limits_are_those_of_the_plan() {
    assert_eq!(
        Limits::default(),
        Limits {
            frame_body: 1 << 20,
            string: 4096,
            offer: 1024,
            unsettled: 4096,
            uploads: 16,
        }
    );
}

#[test]
fn limits_work_together_when_none_is_zero_and_a_batch_of_places_comes_free_while_uploads_run() {
    assert!(Limits::default().workable());
    let tight = Limits {
        frame_body: 1,
        string: 1,
        offer: 3,
        unsettled: 5,
        uploads: 2,
    };
    assert!(tight.workable());
    let zeros: [fn(&mut Limits); 5] = [
        |l| l.frame_body = 0,
        |l| l.string = 0,
        |l| l.offer = 0,
        |l| l.unsettled = 0,
        |l| l.uploads = 0,
    ];
    for zero in zeros {
        let mut limits = tight;
        zero(&mut limits);
        assert!(!limits.workable(), "{limits:?}");
    }
    // Fewer unsettled than one Offer plus the uploads.
    let short = Limits {
        unsettled: 4,
        ..tight
    };
    assert!(!short.workable());
    // A sum that would overflow does not pass.
    let huge = Limits {
        offer: usize::MAX,
        unsettled: usize::MAX,
        ..tight
    };
    assert!(!huge.workable());
}

#[test]
fn a_time_or_integer_that_does_not_fit_is_an_error_and_writes_nothing() {
    let too_late = Offered {
        reported: REPORTED_MAX + 1,
        ..picture(1, "a", "b")
    };
    let too_early = Offered {
        reported: i64::MIN,
        ..picture(1, "a", "b")
    };
    let too_big = Offered {
        size: MAX + 1,
        ..picture(1, "a", "b")
    };
    let cases = [
        (too_late, 1u64 << 62),
        (too_early, u64::MAX),
        (too_big, MAX + 1),
    ];
    for (offered, value) in cases {
        let mut out = vec![9, 9];
        let message = Message::Offer(Offer {
            first: 0,
            pictures: vec![picture(0, "a", "b"), offered],
        });
        assert_eq!(
            message.encode(&mut out),
            Err(EncodeError::IntegerTooLarge(value))
        );
        assert_eq!(out, vec![9, 9], "bytes were left behind");
    }
    let mut out = Vec::new();
    assert_eq!(
        Message::Hello(Hello { version: MAX + 1 }).encode(&mut out),
        Err(EncodeError::IntegerTooLarge(MAX + 1))
    );
    let too_many = Limits {
        uploads: usize::MAX,
        ..Limits::default()
    };
    assert_eq!(
        Message::Welcome(Welcome {
            version: 1,
            limits: too_many
        })
        .encode(&mut out),
        Err(EncodeError::IntegerTooLarge(usize::MAX as u64))
    );
    assert_eq!(
        UploadHeader {
            picture: 0,
            from: u64::MAX
        }
        .encode(&mut out),
        Err(EncodeError::IntegerTooLarge(u64::MAX))
    );
    assert!(out.is_empty());
}

// 2. The exact bytes.

#[test]
fn the_bytes_of_each_message_are_pinned() {
    let mut offer = vec![0x10, 46, 5, 1];
    offer.extend_from_slice(&[0xab; 32]);
    offer.extend_from_slice(&[
        0x41, 0x2c, 3, 2, 0xc3, 0x84, 5, b'a', b'.', b'j', b'p', b'g',
    ]);
    let cases: Vec<(Message, Vec<u8>)> = vec![
        (Message::Hello(Hello { version: 1 }), vec![0x01, 1, 1]),
        (
            Message::Welcome(Welcome {
                version: 1,
                limits: Limits {
                    frame_body: 2048,
                    string: 32,
                    offer: 4,
                    unsettled: 8,
                    uploads: 3,
                },
            }),
            vec![0x02, 7, 1, 0x48, 0x00, 32, 4, 8, 3],
        ),
        (
            Message::Offer(Offer {
                first: 5,
                pictures: vec![Offered {
                    hash: Hash([0xab; 32]),
                    size: 300,
                    reported: -2,
                    album: "Ä".to_string(),
                    name: "a.jpg".to_string(),
                }],
            }),
            offer,
        ),
        (
            Message::Want(Want {
                first: 5,
                answers: vec![Answer::Stored, Answer::Send { from: 70_000 }, Answer::Busy],
            }),
            vec![0x11, 9, 5, 3, 0, 1, 0x80, 0x01, 0x11, 0x70, 2],
        ),
        (
            Message::Receipt(Receipt {
                pictures: vec![5, 6],
            }),
            vec![0x12, 3, 2, 5, 6],
        ),
        (
            Message::Refusal(Refusal {
                picture: 7,
                reason: Reason::CannotArchive,
            }),
            vec![0x13, 2, 7, 2],
        ),
        (
            Message::Refusal(Refusal {
                picture: 7,
                reason: Reason::Mismatch,
            }),
            vec![0x13, 2, 7, 1],
        ),
        (
            Message::Refusal(Refusal {
                picture: 7,
                reason: Reason::Busy,
            }),
            vec![0x13, 2, 7, 3],
        ),
        (
            Message::Refusal(Refusal {
                picture: 7,
                reason: Reason::NotNow,
            }),
            vec![0x13, 2, 7, 4],
        ),
        (Message::GivenUp(GivenUp { picture: 7 }), vec![0x14, 1, 7]),
        (
            Message::GivenUp(GivenUp { picture: 300 }),
            vec![0x14, 2, 0x41, 0x2c],
        ),
        (
            Message::Hello(Hello { version: MAX }),
            vec![0x01, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (message, bytes) in cases {
        assert_eq!(encode(&message), bytes, "{message:?}");
    }
    let mut header = Vec::new();
    UploadHeader {
        picture: 7,
        from: 100_000,
    }
    .encode(&mut header)
    .unwrap();
    assert_eq!(header, vec![7, 0x80, 0x01, 0x86, 0xa0]);
}

// 3. The decoder, fed in pieces.

/// Feeds `pieces` to a fresh decoder and collects what it gives.
fn decode_pieces(limits: Limits, pieces: &[&[u8]]) -> Result<Vec<Message>, ProtocolError> {
    let mut decoder = Decoder::new(limits);
    let mut messages = Vec::new();
    for piece in pieces {
        let mut input: &[u8] = piece;
        while let Some(message) = decoder.next_message(&mut input)? {
            messages.push(message);
        }
        assert!(input.is_empty(), "the decoder left bytes untaken");
    }
    decoder.finish()?;
    Ok(messages)
}

/// A few small messages and one large, as one stream.
fn a_stream() -> (Vec<Message>, Vec<u8>) {
    let messages: Vec<Message> = vec![
        Message::Hello(Hello { version: 1 }),
        Message::Offer(Offer {
            first: 0,
            pictures: (0..40)
                .map(|n| picture(n * 1000, "Ärger", "ñ.heic"))
                .collect(),
        }),
        Message::Receipt(Receipt { pictures: vec![] }),
        Message::Want(Want {
            first: 0,
            answers: vec![Answer::Send { from: 1 << 40 }, Answer::Stored],
        }),
        Message::Refusal(Refusal {
            picture: 1,
            reason: Reason::Mismatch,
        }),
        Message::Welcome(Welcome {
            version: 1,
            limits: Limits::default(),
        }),
    ];
    let mut bytes = Vec::new();
    for message in &messages {
        message.encode(&mut bytes).unwrap();
    }
    (messages, bytes)
}

#[test]
fn a_stream_fed_whole_byte_by_byte_or_split_anywhere_gives_the_same_messages() {
    let (messages, bytes) = a_stream();
    let limits = Limits::default();
    assert_eq!(decode_pieces(limits, &[&bytes]), Ok(messages.clone()));
    let bytewise: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(decode_pieces(limits, &bytewise), Ok(messages.clone()));
    for cut in 0..=bytes.len() {
        let (front, back) = bytes.split_at(cut);
        assert_eq!(
            decode_pieces(limits, &[front, back]),
            Ok(messages.clone()),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_stream_that_ends_inside_a_frame_is_an_error() {
    let (_, bytes) = a_stream();
    let mut ends = vec![1, 2, bytes.len() - 1];
    // Inside the length of the large Offer, whose length takes two bytes.
    ends.push(3 + 2);
    for end in ends {
        assert_eq!(
            decode_pieces(Limits::default(), &[&bytes[..end]]),
            Err(ProtocolError::EndedInFrame),
            "ended after {end} bytes"
        );
    }
}

// 4. Bytes that are wrong.

/// Decodes `frame` both as a whole frame and through the decoder, and
/// checks that both say the same.
fn decoded(frame: &[u8]) -> Result<Message, ProtocolError> {
    let limits = Limits::default();
    let whole = Message::decode(frame, &limits);
    let mut decoder = Decoder::new(limits);
    let mut input = frame;
    let fed = match decoder.next_message(&mut input) {
        Ok(Some(message)) => Ok(message),
        Ok(None) => panic!("the decoder wants more bytes than {frame:?}"),
        Err(error) => Err(error),
    };
    assert_eq!(whole, fed, "decode and decoder disagree on {frame:?}");
    whole
}

/// An Offer of one picture whose album is `album`, as raw bytes.
fn offer_with_album(album: &[u8]) -> Vec<u8> {
    let mut body = vec![0, 1];
    body.extend_from_slice(&[1; 32]);
    body.extend_from_slice(&[5, 0, album.len() as u8]);
    body.extend_from_slice(album);
    body.extend_from_slice(&[1, b'n']);
    let mut frame = vec![0x10, body.len() as u8];
    frame.extend_from_slice(&body);
    frame
}

#[test]
fn an_integer_in_a_longer_form_than_needed_is_refused() {
    let cases: [&[u8]; 6] = [
        // version 1 in two, four and eight bytes
        &[0x01, 2, 0x40, 0x01],
        &[0x01, 4, 0x80, 0, 0, 0x01],
        &[0x01, 8, 0xc0, 0, 0, 0, 0, 0, 0, 0x01],
        // 16383 fits two bytes; 2^30 - 1 fits four
        &[0x01, 4, 0x80, 0, 0x3f, 0xff],
        &[0x01, 8, 0xc0, 0, 0, 0, 0x3f, 0xff, 0xff, 0xff],
        // the body length itself in two bytes
        &[0x01, 0x40, 0x01, 0x01],
    ];
    for frame in cases {
        assert_eq!(
            decoded(frame),
            Err(ProtocolError::NonMinimalInteger),
            "{frame:?}"
        );
    }
    // The shortest forms at the edges are taken.
    assert_eq!(
        decoded(&[0x01, 2, 0x40, 0x40]),
        Ok(Message::Hello(Hello { version: 64 }))
    );
    assert_eq!(
        decoded(&[0x01, 4, 0x80, 0, 0x40, 0]),
        Ok(Message::Hello(Hello { version: 16_384 }))
    );
}

#[test]
fn a_string_that_is_not_utf8_is_refused() {
    assert!(decoded(&offer_with_album("Köln".as_bytes())).is_ok());
    for album in [&[0xff][..], &[b'K', 0xc3][..], &[0xed, 0xa0, 0x80][..]] {
        assert_eq!(
            decoded(&offer_with_album(album)),
            Err(ProtocolError::NotUtf8)
        );
    }
}

#[test]
fn an_unknown_type_is_refused() {
    for kind in [0x00, 0x03, 0x0f, 0x15, 0xff] {
        assert_eq!(
            decoded(&[kind, 1, 1]),
            Err(ProtocolError::UnknownType(kind))
        );
    }
}

#[test]
fn a_body_with_bytes_left_over_is_refused() {
    let cases: [&[u8]; 6] = [
        &[0x02, 7, 1, 1, 1, 1, 1, 1, 0],
        &[0x14, 2, 7, 0],
        &[0x01, 2, 1, 0],
        &[0x12, 3, 1, 5, 6],
        &[0x13, 3, 7, 2, 0],
        &[0x11, 4, 0, 1, 2, 2],
    ];
    for frame in cases {
        assert_eq!(
            decoded(frame),
            Err(ProtocolError::TrailingBytes),
            "{frame:?}"
        );
    }
    // A whole frame is one message and nothing after it.
    assert_eq!(
        Message::decode(&[0x01, 1, 1, 0x01], &Limits::default()),
        Err(ProtocolError::TrailingBytes)
    );
}

#[test]
fn a_body_that_ends_inside_a_field_is_refused() {
    // An album of ten bytes of which two are there.
    let mut short_album = vec![0x10, 39, 0, 1];
    short_album.extend_from_slice(&[1; 32]);
    short_album.extend_from_slice(&[5, 0, 10, b'a', b'b']);
    let mut short_name = offer_with_album(b"a");
    short_name[1] -= 1;
    short_name.pop();
    let cases: Vec<Vec<u8>> = vec![
        vec![0x01, 0],
        vec![0x01, 1, 0x40],
        // A Welcome of version 1 without the server's limits.
        vec![0x02, 1, 1],
        vec![0x02, 5, 1, 1, 1, 1, 1],
        vec![0x13, 1, 7],
        vec![0x14, 0],
        vec![0x14, 1, 0x40],
        vec![0x11, 3, 0, 1, 1],
        vec![0x12, 2, 1, 0x40],
        short_album,
        short_name,
    ];
    for frame in cases {
        assert_eq!(decoded(&frame), Err(ProtocolError::Truncated), "{frame:?}");
    }
    // A whole frame shorter than its length says.
    assert_eq!(
        Message::decode(&[0x01, 2, 1], &Limits::default()),
        Err(ProtocolError::Truncated)
    );
    assert_eq!(
        Message::decode(&[], &Limits::default()),
        Err(ProtocolError::Truncated)
    );
}

#[test]
fn an_unknown_answer_or_reason_is_refused() {
    assert_eq!(
        decoded(&[0x11, 3, 0, 1, 3]),
        Err(ProtocolError::UnknownAnswer(3))
    );
    for reason in [0, 5, 0xff] {
        assert_eq!(
            decoded(&[0x13, 2, 7, reason]),
            Err(ProtocolError::UnknownReason(reason))
        );
    }
}

/// A count of 2^40 in a body of ten bytes.
fn a_huge_count(kind: u8) -> Vec<u8> {
    let mut frame = vec![kind, 10];
    if kind != 0x12 {
        frame[1] += 1;
        frame.push(0); // first
    }
    frame.extend_from_slice(&[0xc0, 0, 0x01, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(&[1, 1]);
    frame
}

#[test]
fn a_receipt_count_larger_than_its_body_is_refused_without_reserving_it() {
    assert_eq!(
        decoded(&a_huge_count(0x12)),
        Err(ProtocolError::CountExceedsBody)
    );
}

#[test]
fn a_want_count_larger_than_its_body_is_refused_without_reserving_it() {
    assert_eq!(
        decoded(&a_huge_count(0x11)),
        Err(ProtocolError::CountExceedsBody)
    );
}

#[test]
fn an_offer_count_larger_than_its_body_is_refused_without_reserving_it() {
    assert_eq!(
        decoded(&a_huge_count(0x10)),
        Err(ProtocolError::CountExceedsBody)
    );
    // Two pictures claimed, the body holds one.
    let mut frame = offer_with_album(b"a");
    frame[3] = 2;
    assert_eq!(decoded(&frame), Err(ProtocolError::CountExceedsBody));
}

// 5. Limits.

fn small_limits() -> Limits {
    Limits {
        frame_body: 200,
        string: 4,
        offer: 2,
        unsettled: 3,
        uploads: 1,
    }
}

#[test]
fn a_frame_length_over_the_limit_is_refused_as_soon_as_the_length_is_complete() {
    let too_long = ProtocolError::FrameTooLarge {
        len: 201,
        limit: 200,
    };
    // Type and a two-byte length of 201, and no body: refused at once.
    let mut decoder = Decoder::new(small_limits());
    let mut input: &[u8] = &[0x12, 0x40];
    assert_eq!(decoder.next_message(&mut input), Ok(None));
    let mut input: &[u8] = &[201];
    assert_eq!(decoder.next_message(&mut input), Err(too_long.clone()));
    // It stays refused.
    let mut input: &[u8] = &[0];
    assert_eq!(decoder.next_message(&mut input), Err(too_long.clone()));
    assert_eq!(decoder.finish(), Err(too_long.clone()));
    // A length of exactly the limit waits for its body.
    let mut decoder = Decoder::new(small_limits());
    let mut input: &[u8] = &[0x12, 0x40, 200];
    assert_eq!(decoder.next_message(&mut input), Ok(None));
    // The whole-frame decode holds to the same limit.
    let mut frame = vec![0x12, 0x40, 201];
    frame.extend_from_slice(&[0; 201]);
    assert_eq!(Message::decode(&frame, &small_limits()), Err(too_long));
    // The largest length there is, under the default limits.
    let mut decoder = Decoder::new(Limits::default());
    let mut input: &[u8] = &[0x12, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        decoder.next_message(&mut input),
        Err(ProtocolError::FrameTooLarge {
            len: MAX,
            limit: 1 << 20
        })
    );
}

#[test]
fn a_string_over_its_limit_is_refused() {
    let offer = |album: &str, name: &str| {
        encode(&Message::Offer(Offer {
            first: 0,
            pictures: vec![picture(1, album, name)],
        }))
    };
    assert!(Message::decode(&offer("abcd", "ä"), &small_limits()).is_ok());
    for (album, name, len) in [("abcde", "a", 5), ("a", "äää", 6)] {
        assert_eq!(
            Message::decode(&offer(album, name), &small_limits()),
            Err(ProtocolError::StringTooLong { len, limit: 4 }),
            "{album} {name}"
        );
    }
}

#[test]
fn an_offer_want_or_receipt_over_its_limit_is_refused() {
    let limits = small_limits();
    let offer = |n: u64| {
        encode(&Message::Offer(Offer {
            first: 0,
            pictures: (0..n).map(|i| picture(i, "a", "b")).collect(),
        }))
    };
    let want = |n: usize| {
        encode(&Message::Want(Want {
            first: 0,
            answers: vec![Answer::Stored; n],
        }))
    };
    let receipt = |n: u64| {
        encode(&Message::Receipt(Receipt {
            pictures: (0..n).collect(),
        }))
    };
    assert!(Message::decode(&offer(2), &limits).is_ok());
    assert!(Message::decode(&want(2), &limits).is_ok());
    assert!(Message::decode(&receipt(3), &limits).is_ok());
    let too_many = |count, limit| Err(ProtocolError::TooManyPictures { count, limit });
    assert_eq!(Message::decode(&offer(3), &limits), too_many(3, 2));
    assert_eq!(Message::decode(&want(3), &limits), too_many(3, 2));
    assert_eq!(Message::decode(&receipt(4), &limits), too_many(4, 3));
}

// 6. The header of an upload stream.

/// Feeds `pieces` to a fresh reader; gives the header and the content bytes,
/// and checks that every content slice lies inside the piece it came from.
fn read_upload(pieces: &[&[u8]]) -> Result<Option<(UploadHeader, Vec<u8>)>, ProtocolError> {
    let mut reader = UploadHeaderReader::new();
    let mut found = None;
    let mut content = Vec::new();
    for piece in pieces {
        if let Some((header, rest)) = reader.feed(piece)? {
            let piece_end = piece.as_ptr_range().end;
            assert_eq!(
                rest.as_ptr_range().end,
                piece_end,
                "the rest is not the piece's tail"
            );
            if let Some(earlier) = found {
                assert_eq!(earlier, header);
                assert_eq!(
                    rest.len(),
                    piece.len(),
                    "a piece after the header is all content"
                );
            }
            found = Some(header);
            content.extend_from_slice(rest);
        }
    }
    Ok(found.map(|header| (header, content)))
}

#[test]
fn the_upload_header_read_from_pieces_of_every_split_gives_number_from_and_content() {
    let header = UploadHeader {
        picture: 300,
        from: 1 << 40,
    };
    let mut bytes = Vec::new();
    header.encode(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 10);
    bytes.extend_from_slice(b"content");
    let wanted = Ok(Some((header, b"content".to_vec())));
    assert_eq!(read_upload(&[&bytes]), wanted);
    let bytewise: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(read_upload(&bytewise), wanted);
    for cut in 0..=bytes.len() {
        let (front, back) = bytes.split_at(cut);
        assert_eq!(read_upload(&[front, back]), wanted, "cut at {cut}");
        for second in cut..=bytes.len() {
            let (middle, back) = back.split_at(second - cut);
            assert_eq!(
                read_upload(&[front, middle, back]),
                wanted,
                "cuts at {cut}, {second}"
            );
        }
    }
    // A header and nothing after it; a header not yet whole.
    assert_eq!(read_upload(&[&bytes[..10]]), Ok(Some((header, vec![]))));
    assert_eq!(read_upload(&[&bytes[..9]]), Ok(None));
}

#[test]
fn an_upload_header_in_a_longer_form_than_needed_is_refused_and_stays_refused() {
    let mut reader = UploadHeaderReader::new();
    assert_eq!(reader.feed(&[7, 0x40]), Ok(None));
    assert_eq!(
        reader.feed(&[0x05, 1, 2]),
        Err(ProtocolError::NonMinimalInteger)
    );
    assert_eq!(reader.feed(&[1, 1]), Err(ProtocolError::NonMinimalInteger));
}

// 7. No panic, whatever the bytes.

/// A linear congruential generator: the same numbers on every run.
struct Counter(u64);

impl Counter {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    /// A byte, often one that means something on the wire.
    fn byte(&mut self) -> u8 {
        const TELLING: [u8; 12] = [
            0x00, 0x01, 0x02, 0x10, 0x11, 0x12, 0x13, 0x3f, 0x40, 0x80, 0xc0, 0xff,
        ];
        let n = self.next();
        if n % 2 == 0 {
            TELLING[(n / 2) as usize % TELLING.len()]
        } else {
            (n >> 8) as u8
        }
    }
}

#[test]
fn no_input_makes_the_decoder_or_the_upload_reader_panic() {
    let mut stream = Vec::new();
    for message in [
        Message::Hello(Hello { version: 1 }),
        Message::Offer(Offer {
            first: 3,
            pictures: vec![picture(70, "Köln", "a"), picture(1 << 20, "", "bé")],
        }),
        Message::Want(Want {
            first: 3,
            answers: vec![Answer::Send { from: 300 }, Answer::Busy],
        }),
        Message::Receipt(Receipt {
            pictures: vec![3, 4],
        }),
        Message::Refusal(Refusal {
            picture: 4,
            reason: Reason::NotNow,
        }),
    ] {
        message.encode(&mut stream).unwrap();
    }
    let mut counter = Counter(1);
    let tails: Vec<Vec<u8>> = (0..18)
        .map(|_| {
            let len = (counter.next() % 48) as usize;
            (0..len).map(|_| counter.byte()).collect()
        })
        .collect();
    let mut inputs = 0;
    for end in 0..=stream.len() {
        for tail in &tails {
            let mut input = stream[..end].to_vec();
            input.extend_from_slice(tail);
            for limits in [Limits::default(), small_limits()] {
                feed_in_random_pieces(&input, limits, &mut counter);
                let _ = Message::decode(&input, &limits);
            }
            let mut reader = UploadHeaderReader::new();
            for piece in input.chunks(1 + (counter.next() % 5) as usize) {
                let _ = reader.feed(piece);
            }
            inputs += 1;
        }
    }
    assert!(inputs >= 2000, "only {inputs} inputs");
}

fn feed_in_random_pieces(input: &[u8], limits: Limits, counter: &mut Counter) {
    let mut decoder = Decoder::new(limits);
    let mut rest = input;
    let mut failed = None;
    while !rest.is_empty() {
        let size = (1 + counter.next() % 7) as usize;
        let (piece, after) = rest.split_at(size.min(rest.len()));
        rest = after;
        let mut piece = piece;
        loop {
            match decoder.next_message(&mut piece) {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(error) => {
                    failed = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = &failed {
            let mut more: &[u8] = &[1, 1, 1];
            assert_eq!(decoder.next_message(&mut more).as_ref(), Err(error));
            break;
        }
    }
    let _ = decoder.finish();
}

/// Every error the other end can make, once.
fn every_protocol_error() -> Vec<spiegelbild_wire::ProtocolError> {
    use spiegelbild_wire::ProtocolError as E;
    vec![
        E::Truncated,
        E::EndedInFrame,
        E::NonMinimalInteger,
        E::NotUtf8,
        E::UnknownType(0x7f),
        E::TrailingBytes,
        E::CountExceedsBody,
        E::UnknownAnswer(9),
        E::UnknownReason(9),
        E::FrameTooLarge {
            len: 5_000_000,
            limit: 1_048_576,
        },
        E::StringTooLong {
            len: 5_000,
            limit: 1_024,
        },
        E::TooManyPictures {
            count: 2_000,
            limit: 1_024,
        },
        E::UnsupportedVersion(7),
        E::UnworkableLimits,
        E::UnexpectedMessage,
        E::WrongFirst {
            expected: 3,
            got: 5,
        },
        E::TooManyUnsettled { limit: 4_096 },
        E::TooManyUploads { limit: 16 },
        E::UnexpectedUpload { picture: 4 },
        E::WrongFrom {
            picture: 4,
            wanted: 100,
            got: 0,
        },
        E::UnofferedPicture { picture: 4 },
        E::ContentTooLong { picture: 4 },
        E::UnexpectedWant { first: 3, count: 2 },
        E::FromBeyondSize {
            picture: 4,
            from: 900,
            size: 800,
        },
    ]
}

#[test]
fn every_protocol_error_reads_as_words_and_not_as_its_debug_form() {
    for error in every_protocol_error() {
        let text = error.to_string();
        let debug = format!("{error:?}");
        assert_ne!(text, debug, "{debug}");
        for word in ["{", "}", "Some(", "Err(", "protocol", "peer", "_"] {
            assert!(!text.contains(word), "{debug}: {text:?} has {word:?}");
        }
        assert!(
            text.chars().next().is_some_and(char::is_lowercase),
            "{debug}: {text:?} is a part of a sentence"
        );
        assert!(!text.ends_with('.'), "{debug}: {text:?}");
    }
}
