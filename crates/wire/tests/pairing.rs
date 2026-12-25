//! Pairing without input or output: the code a person types, the pairing
//! messages, and the device's and the server's pairing machines joined in
//! memory.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use spiegelbild_wire::{
    CodeError, Decoder, DevicePairing, Hello, Limits, LookedUp, Message, NotPairedReason,
    PairingCode, PairingCommand, PairingMessage, PairingOutcome, ProtocolError, Secret,
    ServerPairing,
};

fn secret() -> Secret {
    Secret::new(std::array::from_fn(|i| i as u8))
}

fn key() -> [u8; 32] {
    std::array::from_fn(|i| 0x20 + i as u8)
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(a, b, c, d), port))
}

fn v6(segments: [u16; 8], port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::from(segments), port))
}

/// The example of the pinned text: one address of each kind.
fn example() -> PairingCode {
    PairingCode::new(
        secret(),
        key(),
        vec![
            v4(192, 168, 1, 20, 47474),
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 47474),
        ],
    )
    .unwrap()
}

/// The text of [`example`], computed apart from this crate (Python's
/// `zlib.crc32` and a base32 of the Crockford alphabet).
const EXAMPLE: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-QK0C9-\
J6CT3-ADHQ7-0WKME-SW7MZ-3Y0G4-R2M02-55SE8-32008-DQ000-00000-00000-00000-03EBJ-32CGC-0G";

/// The text of a code with only `10.0.0.1:1`, computed the same way.
const SMALLEST: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-QK0C9-\
J6CT3-ADHQ7-0WKME-SW7MZ-3Y084-18000-08006-408DD-8";

fn parse(text: &str) -> Result<PairingCode, CodeError> {
    text.parse()
}

// 1. The code and its text.

#[test]
fn the_text_of_the_example_is_pinned() {
    assert_eq!(example().to_string(), EXAMPLE);
    let smallest = PairingCode::new(secret(), key(), vec![v4(10, 0, 0, 1, 1)]).unwrap();
    assert_eq!(smallest.to_string(), SMALLEST);
}

#[test]
fn a_code_with_one_or_several_addresses_of_both_kinds_round_trips() {
    let all = vec![
        v4(0, 0, 0, 0, 0),
        v6([0; 8], 65535),
        v4(255, 255, 255, 255, 65535),
        v6([0xffff; 8], 0),
        v4(127, 0, 0, 1, 47474),
        v6([0, 0, 0, 0, 0, 0, 0, 1], 47474),
        v4(192, 168, 178, 2, 1),
        v6([0xfe80, 0, 0, 0, 0x1234, 0x5678, 0x9abc, 0xdef0], 2),
    ];
    let mut lists: Vec<Vec<SocketAddr>> = all.iter().map(|&address| vec![address]).collect();
    lists.push(all[..2].to_vec());
    lists.push(all[1..5].to_vec());
    lists.push(all.clone());
    for (n, addresses) in lists.into_iter().enumerate() {
        let secret = Secret::new([n as u8 ^ 0x5a; 16]);
        let key = [0xff - n as u8; 32];
        let code = PairingCode::new(secret.clone(), key, addresses.clone()).unwrap();
        let text = code.to_string();
        let back = parse(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(back, code, "{text}");
        assert_eq!(back.server_key(), &key, "{text}");
        assert_eq!(back.addresses(), &addresses[..], "{text}");
        assert_eq!(back.to_string(), text);
    }
    assert_eq!(parse(EXAMPLE).unwrap(), example());
}

#[test]
fn the_text_begins_with_sb1_and_comes_in_groups_of_five() {
    let text = example().to_string();
    let rest = text.strip_prefix("SB1-").unwrap();
    let groups: Vec<&str> = rest.split('-').collect();
    let (last, whole) = groups.split_last().unwrap();
    assert!(whole.iter().all(|group| group.len() == 5), "{text}");
    assert!((1..=5).contains(&last.len()), "{text}");
    assert!(
        rest.chars()
            .all(|c| c == '-' || "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c)),
        "{text}"
    );
}

#[test]
fn a_code_holds_one_to_eight_addresses() {
    assert_eq!(
        PairingCode::new(secret(), key(), vec![]),
        Err(CodeError::NoAddress)
    );
    let nine: Vec<SocketAddr> = (0..9).map(|n| v4(10, 0, 0, n, 1)).collect();
    assert_eq!(
        PairingCode::new(secret(), key(), nine.clone()),
        Err(CodeError::TooManyAddresses(9))
    );
    let eight = PairingCode::new(secret(), key(), nine[..8].to_vec()).unwrap();
    assert_eq!(parse(&eight.to_string()).unwrap(), eight);
}

#[test]
fn the_code_carries_no_flow_or_scope_of_an_ipv6_address() {
    let scoped = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from([0xfe80, 0, 0, 0, 0, 0, 0, 7]),
        47474,
        9,
        3,
    ));
    let code = PairingCode::new(secret(), key(), vec![scoped]).unwrap();
    let plain = v6([0xfe80, 0, 0, 0, 0, 0, 0, 7], 47474);
    assert_eq!(code.addresses(), &[plain]);
    assert_eq!(parse(&code.to_string()).unwrap().addresses(), &[plain]);
}

#[test]
fn the_secret_shows_in_no_debug_output_of_the_code() {
    let code = example();
    for shown in [
        format!("{code:?}"),
        format!("{code:#?}"),
        format!("{:?}", secret()),
    ] {
        assert!(!shown.contains("0, 1, 2, 3"), "{shown}");
        assert!(!shown.contains("000G4"), "{shown}");
        assert!(!shown.contains("[0"), "{shown}");
    }
    // The key and the addresses are shown.
    assert!(format!("{code:?}").contains("192.168.1.20:47474"));
}

// 2. What a person types: case, `-`, spaces, line breaks, O, I and L.

#[test]
fn the_text_is_read_without_regard_to_case() {
    assert_eq!(parse(&EXAMPLE.to_lowercase()).unwrap(), example());
    let mixed: String = EXAMPLE
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect();
    assert_eq!(parse(&mixed).unwrap(), example());
}

#[test]
fn missing_or_extra_dashes_do_not_matter() {
    let none = EXAMPLE.replace('-', "");
    assert_eq!(parse(&none).unwrap(), example());
    assert_eq!(parse(&EXAMPLE.replace('-', "--")).unwrap(), example());
    assert_eq!(parse(&format!("-{EXAMPLE}-")).unwrap(), example());
    let every: String = none.chars().flat_map(|c| [c, '-']).collect();
    assert_eq!(parse(&every).unwrap(), example());
    // Some groups run together, others are split anywhere.
    let odd = format!("SB1{}-{}", &none[3..20], &none[20..]);
    assert_eq!(parse(&odd).unwrap(), example());
}

#[test]
fn spaces_tabs_and_line_breaks_anywhere_do_not_matter() {
    assert_eq!(parse(&EXAMPLE.replace('-', " ")).unwrap(), example());
    assert_eq!(parse(&format!("  {EXAMPLE}\n")).unwrap(), example());
    let middle = EXAMPLE.len() / 2;
    for line_break in ["\n", "\r\n", "\t", " \n  "] {
        let broken = format!("{}{line_break}{}", &EXAMPLE[..middle], &EXAMPLE[middle..]);
        assert_eq!(parse(&broken).unwrap(), example(), "{broken:?}");
    }
    // A terminal that wraps the code at 40 columns.
    let wrapped: String = EXAMPLE
        .as_bytes()
        .chunks(40)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(parse(&wrapped).unwrap(), example());
}

#[test]
fn o_is_read_as_zero_and_i_and_l_as_one() {
    let misread = EXAMPLE.replacen('0', "O", 3).replacen('0', "o", 3);
    assert_ne!(misread, EXAMPLE);
    assert_eq!(parse(&misread).unwrap(), example());
    let ones = SMALLEST
        .replacen('1', "I", 2)
        .replacen('1', "l", 2)
        .replacen('1', "L", 1);
    assert!(!ones.contains('1'), "{ones}");
    assert_eq!(parse(&ones).unwrap().to_string(), SMALLEST);
}

#[test]
fn the_dashes_and_invisible_characters_of_a_phone_do_not_matter() {
    for dash in [
        '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
        '\u{200b}', '\u{200c}', '\u{200d}',
    ] {
        let typed = EXAMPLE.replace('-', &dash.to_string());
        assert_eq!(parse(&typed).unwrap(), example(), "{dash:?}");
        let between: String = EXAMPLE.chars().flat_map(|c| [c, dash]).collect();
        assert_eq!(parse(&between).unwrap(), example(), "{dash:?}");
    }
}

#[test]
fn a_character_that_cannot_be_seen_is_named_by_its_number() {
    for (c, shown) in [
        ('\u{2060}', "U+2060"),
        ('\u{7}', "U+0007"),
        ('\u{feff}', "U+FEFF"),
    ] {
        let changed = format!("{}{c}{}", &EXAMPLE[..30], &EXAMPLE[31..]);
        assert_eq!(parse(&changed), Err(CodeError::BadCharacter(c)));
        let sentence = CodeError::BadCharacter(c).to_string();
        assert!(sentence.contains(shown), "{sentence:?}");
        assert!(!sentence.contains(c), "{sentence:?}");
    }
    for c in ['U', 'ä', '*'] {
        let sentence = CodeError::BadCharacter(c).to_string();
        assert!(sentence.contains(&format!("'{c}'")), "{sentence:?}");
    }
}

#[test]
fn an_input_longer_than_any_code_is_too_long_however_long() {
    let eight: Vec<SocketAddr> = (0..8)
        .map(|n| v6([0xfd00, 0, 0, 0, 0, 0, 0, n], 47474))
        .collect();
    let largest = PairingCode::new(secret(), key(), eight).unwrap();
    let text = largest.to_string();
    assert_eq!(parse(&text).unwrap(), largest);
    assert!(parse(&format!("{text}0")).is_err());
    assert_eq!(parse(&format!("{text}00")), Err(CodeError::TooLong));
    let huge = format!("SB1{}", "0".repeat(10 << 20));
    assert_eq!(parse(&huge), Err(CodeError::TooLong));
    let huge = format!("{}{}", EXAMPLE, "Z".repeat(10 << 20));
    assert_eq!(parse(&huge), Err(CodeError::TooLong));
    // What is not kept does not count.
    let spaced = format!("SB1{}{}", " ".repeat(10 << 20), &EXAMPLE[3..]);
    assert_eq!(parse(&spaced).unwrap(), example());
}

// 3. What is refused, and why.

/// Codes whose check is right but whose bytes are not a code, computed apart
/// from this crate: a byte left over after the one address; an address of
/// kind 5; no address; nine addresses; a count of two with one address.
const LEFT_OVER: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-QK0C9-\
J6CT3-ADHQ7-0WKME-SW7MZ-3Y084-18000-08004-00N1Y-0C8";
const UNKNOWN_KIND: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-\
QK0C9-J6CT3-ADHQ7-0WKME-SW7MZ-3Y085-18000-08004-Q76FG-W";
const NO_ADDRESS: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-\
QK0C9-J6CT3-ADHQ7-0WKME-SW7MZ-3Y05T-2XBAR";
const NINE: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-QK0C9-\
J6CT3-ADHQ7-0WKME-SW7MZ-3Y284-18000-08004-20M00-00400-210A0-00020-010G5-00001-000G8-2G000-\
0G008-41800-00800-420M0-00040-0210A-00002-0010G-50000-1000X-AM1J0-4";
const COUNT_SHORT: &str = "SB1-000G4-0R40M-30E20-9185G-R38E1-WG228-H34GJ-JC9S8-54N2P-B1D5R-\
QK0C9-J6CT3-ADHQ7-0WKME-SW7MZ-3Y0G4-18000-08004-38PCJ-B";

const SYMBOLS: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Whether the `k`th symbol after the prefix holds a bit of a byte that
/// says how long the code is: its count, or the kind of an address.
fn tells_the_length(code: &str, k: usize) -> bool {
    let bytes: Vec<usize> = if code == EXAMPLE {
        vec![48, 49, 56]
    } else {
        vec![48, 49]
    };
    bytes
        .iter()
        .any(|&byte| 5 * k < 8 * byte + 8 && 8 * byte < 5 * k + 5)
}

#[test]
fn one_character_changed_anywhere_is_refused_as_mistyped() {
    let mut tried = 0;
    for code in [EXAMPLE, SMALLEST] {
        let at: Vec<usize> = code
            .char_indices()
            .filter(|&(_, c)| c != '-')
            .map(|(i, _)| i)
            .collect();
        for (k, i) in at.into_iter().enumerate() {
            let was = code.as_bytes()[i] as char;
            for other in SYMBOLS.chars().filter(|&c| c != was) {
                let changed = format!("{}{other}{}", &code[..i], &code[i + 1..]);
                let refused = parse(&changed);
                if k >= 3 && tells_the_length(code, k - 3) {
                    // A count or kind made larger says characters are missing.
                    assert!(
                        refused == Err(CodeError::Mistyped) || refused == Err(CodeError::TooShort),
                        "{changed}: {refused:?}"
                    );
                } else {
                    // S, B, the version and every other symbol: the rest is
                    // a code of version 1 whose check holds.
                    assert_eq!(refused, Err(CodeError::Mistyped), "{changed}");
                }
                tried += 1;
            }
        }
    }
    assert!(tried > 6000, "{tried}");
}

#[test]
fn a_mistyped_version_of_a_real_code_is_mistyped_and_another_is_newer() {
    let seven = format!("SB7{}", &EXAMPLE[3..]);
    assert_eq!(parse(&seven), Err(CodeError::Mistyped));
    assert_eq!(
        parse(&format!("sb7{}", &SMALLEST[3..])),
        Err(CodeError::Mistyped)
    );
    // The rest is no version 1 code: the version is believed.
    let changed = EXAMPLE.replacen("000G4", "000G5", 1);
    assert_eq!(
        parse(&format!("SB7{}", &changed[3..])),
        Err(CodeError::NewerVersion)
    );
    assert_eq!(parse("SB2-ABCDE-FGHJK"), Err(CodeError::NewerVersion));
    // A mistyped S or B in front of a real code, too.
    assert_eq!(
        parse(&format!("5B1{}", &EXAMPLE[3..])),
        Err(CodeError::Mistyped)
    );
    assert_eq!(
        parse(&format!("S81{}", &EXAMPLE[3..])),
        Err(CodeError::Mistyped)
    );
}

#[test]
fn the_letter_u_and_other_characters_no_code_has_are_refused() {
    let i = 30;
    assert_ne!(EXAMPLE.as_bytes()[i], b'-');
    for (bad, expected) in [('U', 'U'), ('u', 'u'), ('*', '*'), ('ä', 'ä'), ('_', '_')] {
        let changed = format!("{}{bad}{}", &EXAMPLE[..i], &EXAMPLE[i + 1..]);
        assert_eq!(
            parse(&changed),
            Err(CodeError::BadCharacter(expected)),
            "{changed}"
        );
    }
    let u = CodeError::BadCharacter('U').to_string();
    assert!(u.contains("mistyped") && u.contains('U'), "{u}");
}

#[test]
fn a_code_cut_short_is_refused() {
    let half = &EXAMPLE[..EXAMPLE.len() / 2];
    assert_eq!(parse(half), Err(CodeError::TooShort));
    assert_eq!(parse("SB1-"), Err(CodeError::TooShort));
    assert_eq!(parse("SB1"), Err(CodeError::TooShort));
    assert_eq!(parse("SB"), Err(CodeError::TooShort));
    assert_eq!(parse(COUNT_SHORT), Err(CodeError::TooShort));
    // The last group, the last character, half: characters are missing.
    let (without_last_group, _) = EXAMPLE.rsplit_once('-').unwrap();
    assert_eq!(parse(without_last_group), Err(CodeError::TooShort));
    assert_eq!(
        parse(&EXAMPLE[..EXAMPLE.len() - 1]),
        Err(CodeError::TooShort)
    );
    let (without_last_group, _) = SMALLEST.rsplit_once('-').unwrap();
    assert_eq!(parse(without_last_group), Err(CodeError::TooShort));
    assert_eq!(
        parse(&SMALLEST[..SMALLEST.len() - 1]),
        Err(CodeError::TooShort)
    );
    let mid_address = &EXAMPLE[..EXAMPLE.len() - 40];
    assert_eq!(parse(mid_address), Err(CodeError::TooShort));
    // However much is missing, the code is refused.
    for code in [EXAMPLE, SMALLEST] {
        for end in 0..code.len() {
            let cut = &code[..end];
            assert!(parse(cut).is_err(), "{cut}");
        }
    }
}

#[test]
fn a_code_too_long_is_refused() {
    assert_eq!(
        parse(&format!("{EXAMPLE}{EXAMPLE}")),
        Err(CodeError::TooLong)
    );
    assert_eq!(
        parse(&format!("{EXAMPLE}-{}", &EXAMPLE[4..])),
        Err(CodeError::TooLong)
    );
    // Bytes left over inside a code whose check holds: a newer encoder's.
    assert_eq!(parse(LEFT_OVER), Err(CodeError::UnknownTrailer));
    assert!(
        CodeError::UnknownTrailer
            .to_string()
            .contains("newer version")
    );
    // One or more symbols more than the code has.
    for extra in ["0", "00", "Z", "ZZZZZZZZ"] {
        assert!(parse(&format!("{EXAMPLE}{extra}")).is_err(), "{extra}");
    }
}

#[test]
fn an_address_of_an_unknown_kind_is_from_a_newer_version() {
    assert_eq!(parse(UNKNOWN_KIND), Err(CodeError::UnknownKind(5)));
    let sentence = CodeError::UnknownKind(5).to_string();
    assert!(sentence.contains("newer version"), "{sentence}");
}

#[test]
fn a_code_with_no_address_or_too_many_is_refused() {
    assert_eq!(parse(NO_ADDRESS), Err(CodeError::NoAddress));
    // More than eight in a code whose check holds: a newer encoder's.
    assert_eq!(parse(NINE), Err(CodeError::UnknownCount(9)));
    assert!(
        CodeError::UnknownCount(9)
            .to_string()
            .contains("newer version")
    );
}

#[test]
fn a_text_that_is_no_code_or_one_of_another_version_is_refused() {
    for text in ["", "S", "hello", "XB1-000G4", "https://example.org"] {
        assert_eq!(parse(text), Err(CodeError::NotACode), "{text}");
    }
    // The rest is no code of version 1 (see the test of a mistyped version).
    let newer = format!("SB2{}", &LEFT_OVER[3..LEFT_OVER.len() - 2]);
    assert_eq!(parse(&newer), Err(CodeError::NewerVersion));
    assert!(
        CodeError::NewerVersion
            .to_string()
            .contains("newer version"),
        "{}",
        CodeError::NewerVersion
    );
    // The prefix is read as leniently as the rest.
    assert_eq!(parse(&format!("sbl{}", &EXAMPLE[3..])).unwrap(), example());
}

#[test]
fn every_refusal_has_its_own_sentence_for_a_person() {
    let all = [
        CodeError::NotACode,
        CodeError::NewerVersion,
        CodeError::BadCharacter('U'),
        CodeError::Mistyped,
        CodeError::TooShort,
        CodeError::TooLong,
        CodeError::UnknownKind(5),
        CodeError::NoAddress,
        CodeError::TooManyAddresses(9),
        CodeError::UnknownCount(9),
        CodeError::UnknownTrailer,
    ];
    let sentences: Vec<String> = all.iter().map(ToString::to_string).collect();
    for (error, sentence) in all.iter().zip(&sentences) {
        assert!(sentence.len() > 20, "{error:?}: {sentence:?}");
        assert!(!sentence.ends_with('.'), "{sentence}");
    }
    assert!(sentences[3].contains("mistyped"), "{}", sentences[3]);
    let mut distinct = sentences.clone();
    distinct.sort();
    distinct.dedup();
    // The four reasons of a newer version say the same.
    assert_eq!(distinct.len(), sentences.len() - 3, "{sentences:#?}");
}

// 4. The pairing messages.

fn encode_pairing(message: &PairingMessage) -> Vec<u8> {
    let mut out = Vec::new();
    message.encode(&mut out).unwrap();
    out
}

fn pairing_messages() -> Vec<PairingMessage> {
    vec![
        PairingMessage::PairRequest(secret()),
        PairingMessage::PairRequest(Secret::new([0xff; 16])),
        PairingMessage::Paired {
            person: "Anna".to_string(),
            device: "Pixel 7".to_string(),
        },
        PairingMessage::Paired {
            person: String::new(),
            device: "Ölgemälde ".repeat(100),
        },
        PairingMessage::NotPaired(NotPairedReason::NoSuchOffer),
    ]
}

/// Decodes `bytes` with a pairing decoder fed `piece` bytes at a time.
fn decode_pairing(bytes: &[u8], piece: usize) -> Result<Vec<PairingMessage>, ProtocolError> {
    let mut decoder = Decoder::pairing(Limits::default());
    let mut messages = Vec::new();
    for mut chunk in bytes.chunks(piece) {
        while let Some(message) = decoder.next_message(&mut chunk)? {
            messages.push(message);
        }
    }
    decoder.finish()?;
    Ok(messages)
}

#[test]
fn the_pairing_messages_round_trip_whole_and_in_pieces() {
    let limits = Limits::default();
    let mut stream = Vec::new();
    for message in pairing_messages() {
        let bytes = encode_pairing(&message);
        assert_eq!(PairingMessage::decode(&bytes, &limits), Ok(message.clone()));
        stream.extend_from_slice(&bytes);
    }
    for piece in [1, 2, 3, 7, stream.len()] {
        assert_eq!(
            decode_pairing(&stream, piece),
            Ok(pairing_messages()),
            "{piece}"
        );
    }
}

#[test]
fn the_bytes_of_each_pairing_message_are_pinned() {
    let mut request = vec![0x20, 16];
    request.extend(0..16u8);
    assert_eq!(
        encode_pairing(&PairingMessage::PairRequest(secret())),
        request
    );
    assert_eq!(
        encode_pairing(&PairingMessage::Paired {
            person: "Anna".to_string(),
            device: "Pixel".to_string(),
        }),
        b"\x21\x0b\x04Anna\x05Pixel"
    );
    assert_eq!(
        encode_pairing(&PairingMessage::NotPaired(NotPairedReason::NoSuchOffer)),
        [0x22, 1, 1]
    );
}

#[test]
fn a_pairing_message_with_a_wrong_body_is_refused() {
    let limits = Limits::default();
    let decoded = |frame: &[u8]| PairingMessage::decode(frame, &limits);
    let mut short = vec![0x20, 15];
    short.extend([7; 15]);
    assert_eq!(decoded(&short), Err(ProtocolError::Truncated));
    let mut long = vec![0x20, 17];
    long.extend([7; 17]);
    assert_eq!(decoded(&long), Err(ProtocolError::TrailingBytes));
    assert_eq!(decoded(&[0x22, 1, 0]), Err(ProtocolError::UnknownReason(0)));
    assert_eq!(decoded(&[0x22, 1, 2]), Err(ProtocolError::UnknownReason(2)));
    assert_eq!(decoded(&[0x22, 2, 1, 1]), Err(ProtocolError::TrailingBytes));
    assert_eq!(decoded(&[0x22, 0]), Err(ProtocolError::Truncated));
    assert_eq!(
        decoded(b"\x21\x04\x01\xff\x01a"),
        Err(ProtocolError::NotUtf8)
    );
    assert_eq!(decoded(b"\x21\x03\x01a\x01"), Err(ProtocolError::Truncated));
    let small = Limits {
        string: 3,
        ..Limits::default()
    };
    assert_eq!(
        PairingMessage::decode(b"\x21\x07\x04Anna\x01P", &small),
        Err(ProtocolError::StringTooLong { len: 4, limit: 3 })
    );
    assert_eq!(decoded(&[0x20, 0x40]), Err(ProtocolError::Truncated));
    assert_eq!(
        decoded(&[0x20, 0x40, 0x10]),
        Err(ProtocolError::NonMinimalInteger)
    );
}

#[test]
fn a_sync_decoder_refuses_the_pairing_messages() {
    for message in pairing_messages() {
        let bytes = encode_pairing(&message);
        let mut decoder = Decoder::new(Limits::default());
        let mut input = &bytes[..];
        assert_eq!(
            decoder.next_message(&mut input),
            Err(ProtocolError::UnknownType(bytes[0])),
            "{message:?}"
        );
        assert_eq!(
            Message::decode(&bytes, &Limits::default()),
            Err(ProtocolError::UnknownType(bytes[0]))
        );
    }
}

#[test]
fn a_pairing_decoder_refuses_the_sync_messages() {
    let mut hello = Vec::new();
    Message::Hello(Hello { version: 1 })
        .encode(&mut hello)
        .unwrap();
    assert_eq!(
        decode_pairing(&hello, 1),
        Err(ProtocolError::UnknownType(0x01))
    );
    for kind in [0x01, 0x02, 0x10, 0x11, 0x12, 0x13, 0x14, 0x00, 0x23, 0xff] {
        assert_eq!(
            PairingMessage::decode(&[kind, 0], &Limits::default()),
            Err(ProtocolError::UnknownType(kind)),
            "{kind:#x}"
        );
        assert_eq!(
            decode_pairing(&[kind, 1, 1], 2),
            Err(ProtocolError::UnknownType(kind)),
            "{kind:#x}"
        );
    }
}

#[test]
fn the_secret_shows_in_no_debug_output_of_a_message() {
    let shown = format!("{:?}", PairingMessage::PairRequest(secret()));
    assert!(!shown.contains("0, 1, 2"), "{shown}");
}

// 5. The two machines joined in memory.

/// The server's side of one pairing: the machine and a registry that knows
/// one open offer, carried out the way a driver must.
struct Server {
    machine: ServerPairing,
    offer: Secret,
    /// The secrets looked up, in order.
    looked_up: Vec<Secret>,
    /// Whether a look-up is answered at once; if not, it stays out.
    answering: bool,
    done: bool,
    ended: Option<ProtocolError>,
}

impl Server {
    fn new(offer: Secret) -> Self {
        Server {
            machine: ServerPairing::new(Limits::default()),
            offer,
            looked_up: Vec::new(),
            answering: true,
            done: false,
            ended: None,
        }
    }

    /// Hands in `bytes` from the device, carries out every command and
    /// gives the bytes to send.
    fn receive(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.machine.received(bytes);
        self.carry_out()
    }

    fn carry_out(&mut self) -> Vec<u8> {
        let mut out = self.machine.take_bytes();
        while let Some(command) = self.machine.next_command() {
            assert!(
                !self.done && self.ended.is_none(),
                "{command:?} after the end"
            );
            match command {
                PairingCommand::LookUp(secret) => {
                    let answer = if secret == self.offer {
                        LookedUp::PairAs {
                            person: "Anna".to_string(),
                            device: "Pixel".to_string(),
                        }
                    } else {
                        LookedUp::NoSuchOffer
                    };
                    self.looked_up.push(secret);
                    if self.answering {
                        self.machine.answer(answer);
                    }
                }
                PairingCommand::Done => self.done = true,
                PairingCommand::End(error) => self.ended = Some(error),
            }
            out.extend(self.machine.take_bytes());
        }
        out
    }
}

/// A device with `code` and a server with the open offer `offer`, joined
/// in memory; the bytes go over in pieces of `piece`.
fn pair(code: &PairingCode, offer: Secret, piece: usize) -> (PairingOutcome, Server) {
    let mut device = DevicePairing::new(code, Limits::default());
    let mut server = Server::new(offer);
    let request = device.take_bytes();
    assert!(device.take_bytes().is_empty(), "the request went out twice");
    let mut answer = Vec::new();
    for chunk in request.chunks(piece) {
        answer.extend(server.receive(chunk));
    }
    server.machine.ended();
    answer.extend(server.carry_out());
    assert!(server.done, "the server is not done");
    assert_eq!(server.ended, None);
    for chunk in answer.chunks(piece) {
        assert!(device.outcome().is_none());
        device.received(chunk);
    }
    device.ended();
    assert!(
        device.take_bytes().is_empty(),
        "the device sent after its request"
    );
    (device.outcome().cloned().expect("no outcome"), server)
}

#[test]
fn a_device_with_the_secret_of_the_offer_is_paired() {
    for piece in [1, 2, 5, 1000] {
        let (outcome, server) = pair(&example(), secret(), piece);
        assert_eq!(
            outcome,
            PairingOutcome::Paired {
                person: "Anna".to_string(),
                device: "Pixel".to_string(),
            },
            "{piece}"
        );
        assert_eq!(server.looked_up, vec![secret()], "{piece}");
    }
}

#[test]
fn a_device_with_another_secret_is_not_paired() {
    for piece in [1, 3, 1000] {
        let (outcome, server) = pair(&example(), Secret::new([9; 16]), piece);
        assert_eq!(
            outcome,
            PairingOutcome::NotPaired(NotPairedReason::NoSuchOffer),
            "{piece}"
        );
        assert_eq!(server.looked_up, vec![secret()], "{piece}");
    }
}

#[test]
fn the_device_sends_its_request_once_and_nothing_after_it() {
    let mut device = DevicePairing::new(&example(), Limits::default());
    let request = device.take_bytes();
    assert_eq!(
        request,
        encode_pairing(&PairingMessage::PairRequest(secret()))
    );
    assert!(device.take_bytes().is_empty());
    device.received(&encode_pairing(&PairingMessage::NotPaired(
        NotPairedReason::NoSuchOffer,
    )));
    assert!(device.take_bytes().is_empty());
    assert_eq!(
        device.outcome(),
        Some(&PairingOutcome::NotPaired(NotPairedReason::NoSuchOffer))
    );
}

// 6. Each wrong move of a device against the server's machine.

/// What the server's machine does with `pieces` from a device, with the
/// device's side ended after them when `end`; a look-up is answered at once
/// when `answering`.
fn server_against(pieces: &[&[u8]], end: bool, answering: bool) -> Server {
    let mut server = Server::new(secret());
    server.answering = answering;
    for piece in pieces {
        let out = server.receive(piece);
        if server.ended.is_some() {
            assert!(out.is_empty(), "sent after the end");
        }
    }
    if end {
        server.machine.ended();
        server.carry_out();
    }
    server
}

fn request() -> Vec<u8> {
    encode_pairing(&PairingMessage::PairRequest(secret()))
}

#[test]
fn a_device_that_sends_anything_but_one_request_is_ended_and_nothing_is_looked_up() {
    let twice = [request(), request()].concat();
    let one_more = [request(), vec![0x20]].concat();
    let paired = encode_pairing(&PairingMessage::Paired {
        person: "a".to_string(),
        device: "b".to_string(),
    });
    let not_paired = encode_pairing(&PairingMessage::NotPaired(NotPairedReason::NoSuchOffer));
    let mut hello = Vec::new();
    Message::Hello(Hello { version: 1 })
        .encode(&mut hello)
        .unwrap();
    let mut long = vec![0x20, 17];
    long.extend([0; 17]);
    let cases: Vec<(&str, Vec<u8>, ProtocolError)> = vec![
        ("a second request", twice, ProtocolError::UnexpectedMessage),
        (
            "a byte after the request",
            one_more,
            ProtocolError::UnexpectedMessage,
        ),
        ("a Paired", paired, ProtocolError::UnexpectedMessage),
        ("a NotPaired", not_paired, ProtocolError::UnexpectedMessage),
        ("a sync Hello", hello, ProtocolError::UnknownType(0x01)),
        (
            "a request too long",
            long,
            ProtocolError::FrameTooLarge { len: 17, limit: 16 },
        ),
        (
            "a huge frame",
            vec![0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ProtocolError::FrameTooLarge {
                len: (1 << 62) - 1,
                limit: 16,
            },
        ),
        (
            "a short request",
            [&[0x20, 15][..], &[0; 15]].concat(),
            ProtocolError::Truncated,
        ),
    ];
    for (what, bytes, error) in cases {
        let whole = server_against(&[&bytes], false, false);
        assert_eq!(whole.ended, Some(error.clone()), "{what}, whole");
        assert!(whole.looked_up.is_empty(), "{what}, whole");
        assert!(!whole.done, "{what}");
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        let bytewise = server_against(&pieces, false, false);
        assert_eq!(bytewise.ended, Some(error), "{what}, byte by byte");
    }
}

#[test]
fn a_device_that_sends_more_while_its_secret_is_looked_up_is_ended_and_not_answered() {
    let mut server = Server::new(secret());
    server.machine.received(&request());
    let Some(PairingCommand::LookUp(looked_up)) = server.machine.next_command() else {
        panic!("no look-up");
    };
    assert_eq!(looked_up, secret());
    server.machine.received(&[0x21]);
    assert_eq!(
        server.machine.next_command(),
        Some(PairingCommand::End(ProtocolError::UnexpectedMessage))
    );
    // The answer to the look-up that was out is taken and sends nothing.
    server.machine.answer(LookedUp::PairAs {
        person: "Anna".to_string(),
        device: "Pixel".to_string(),
    });
    assert!(server.machine.take_bytes().is_empty());
    assert_eq!(server.machine.next_command(), None);
}

#[test]
fn a_device_whose_side_ends_before_its_request_is_whole_is_ended() {
    for bytes in [&[][..], &[0x20], &request()[..10]] {
        let server = server_against(&[bytes], true, true);
        assert_eq!(server.ended, Some(ProtocolError::EndedInFrame), "{bytes:?}");
        assert!(server.looked_up.is_empty());
    }
    // The device may end its side once the request is sent.
    let server = server_against(&[&request()], true, true);
    assert_eq!(server.ended, None);
    assert!(server.done);
}

#[test]
fn the_server_looks_up_once_and_takes_no_second_answer() {
    let mut machine = ServerPairing::new(Limits::default());
    // An answer with no look-up out is ignored.
    machine.answer(LookedUp::NoSuchOffer);
    assert!(machine.take_bytes().is_empty());
    assert_eq!(machine.next_command(), None);
    machine.received(&request());
    assert!(matches!(
        machine.next_command(),
        Some(PairingCommand::LookUp(_))
    ));
    assert_eq!(machine.next_command(), None);
    machine.answer(LookedUp::NoSuchOffer);
    machine.answer(LookedUp::PairAs {
        person: "x".to_string(),
        device: "y".to_string(),
    });
    assert_eq!(
        machine.take_bytes(),
        encode_pairing(&PairingMessage::NotPaired(NotPairedReason::NoSuchOffer))
    );
    assert_eq!(machine.next_command(), Some(PairingCommand::Done));
    assert_eq!(machine.next_command(), None);
    // Done is done: what comes after is not read.
    machine.received(&request());
    machine.ended();
    assert!(machine.take_bytes().is_empty());
    assert_eq!(machine.next_command(), None);
}

// 7. Each wrong move of a server against the device's machine.

fn device_against(pieces: &[&[u8]], end: bool) -> (Option<PairingOutcome>, DevicePairing) {
    let mut device = DevicePairing::new(&example(), Limits::default());
    device.take_bytes();
    for piece in pieces {
        device.received(piece);
    }
    if end {
        device.ended();
    }
    (device.outcome().cloned(), device)
}

#[test]
fn a_server_that_answers_wrongly_ends_the_pairing_with_a_typed_error() {
    let mut hello = Vec::new();
    Message::Hello(Hello { version: 1 })
        .encode(&mut hello)
        .unwrap();
    let long_name = encode_pairing(&PairingMessage::Paired {
        person: "a".repeat(Limits::default().string + 1),
        device: "b".to_string(),
    });
    let cases: Vec<(&str, Vec<u8>, ProtocolError)> = vec![
        ("a PairRequest", request(), ProtocolError::UnexpectedMessage),
        ("a sync Hello", hello, ProtocolError::UnknownType(0x01)),
        (
            "an unknown type",
            vec![0x23, 0],
            ProtocolError::UnknownType(0x23),
        ),
        (
            "reason 2",
            vec![0x22, 1, 2],
            ProtocolError::UnknownReason(2),
        ),
        (
            "reason 0",
            vec![0x22, 1, 0],
            ProtocolError::UnknownReason(0),
        ),
        (
            "bytes after the reason",
            vec![0x22, 2, 1, 0],
            ProtocolError::TrailingBytes,
        ),
        (
            "a name not UTF-8",
            b"\x21\x04\x01\xff\x01a".to_vec(),
            ProtocolError::NotUtf8,
        ),
        (
            "a name too long",
            long_name,
            ProtocolError::StringTooLong {
                len: Limits::default().string as u64 + 1,
                limit: Limits::default().string,
            },
        ),
    ];
    for (what, bytes, error) in cases {
        let (whole, _) = device_against(&[&bytes], false);
        assert_eq!(whole, Some(PairingOutcome::Failed(error.clone())), "{what}");
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        let (bytewise, device) = device_against(&pieces, true);
        assert_eq!(
            bytewise,
            Some(PairingOutcome::Failed(error)),
            "{what}, bytewise"
        );
        let mut device = device;
        assert!(device.take_bytes().is_empty());
    }
}

#[test]
fn a_server_that_ends_before_its_answer_is_whole_ends_the_pairing() {
    let answer = encode_pairing(&PairingMessage::Paired {
        person: "Anna".to_string(),
        device: "Pixel".to_string(),
    });
    for bytes in [&[][..], &answer[..1], &answer[..answer.len() - 1]] {
        let (outcome, _) = device_against(&[bytes], false);
        assert_eq!(outcome, None, "{bytes:?}");
        let (outcome, _) = device_against(&[bytes], true);
        assert_eq!(
            outcome,
            Some(PairingOutcome::Failed(ProtocolError::EndedInFrame)),
            "{bytes:?}"
        );
    }
}

#[test]
fn a_server_that_talks_before_the_request_is_taken_gets_no_secret() {
    let mut device = DevicePairing::new(&example(), Limits::default());
    device.received(&encode_pairing(&PairingMessage::NotPaired(
        NotPairedReason::NoSuchOffer,
    )));
    assert_eq!(
        device.outcome(),
        Some(&PairingOutcome::Failed(ProtocolError::UnexpectedMessage))
    );
    assert!(device.take_bytes().is_empty());
}

#[test]
fn the_answer_of_the_server_stands_and_nothing_after_it_is_read() {
    let paired = encode_pairing(&PairingMessage::Paired {
        person: "Anna".to_string(),
        device: "Pixel".to_string(),
    });
    let expected = PairingOutcome::Paired {
        person: "Anna".to_string(),
        device: "Pixel".to_string(),
    };
    let after = [paired.clone(), vec![0xff, 0xff]].concat();
    let (outcome, _) = device_against(&[&after], true);
    assert_eq!(outcome, Some(expected.clone()));
    let (outcome, _) = device_against(&[&paired, &[0x23, 0], &request()], true);
    assert_eq!(outcome, Some(expected));
}

// 8. The secret in no Debug output; no panic, whatever the bytes.

#[test]
fn the_secret_shows_in_no_debug_output_of_a_machine() {
    let hidden = |shown: String| {
        assert!(!shown.contains("0, 1, 2, 3"), "{shown}");
        assert!(!shown.contains("[0, 1"), "{shown}");
        assert!(!shown.contains("\\0\\u{1}"), "{shown}");
    };
    let mut device = DevicePairing::new(&example(), Limits::default());
    hidden(format!("{device:?}"));
    let request = device.take_bytes();
    hidden(format!("{device:?}"));
    let mut server = ServerPairing::new(Limits::default());
    server.received(&request[..9]);
    hidden(format!("{server:?}"));
    server.received(&request[9..]);
    hidden(format!("{server:?}"));
    let command = server.next_command();
    hidden(format!("{command:?}"));
    hidden(format!("{server:?}"));
}

/// A linear congruential generator: the same numbers on every run (the one
/// of `tests/codec.rs`).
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
        const TELLING: [u8; 14] = [
            0x00, 0x01, 0x02, 0x10, 0x20, 0x21, 0x22, 0x3f, 0x40, 0x80, 0xc0, 0xff, 0x0f, 0x11,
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
fn no_input_makes_either_machine_panic() {
    let mut stream = request();
    stream.extend(encode_pairing(&PairingMessage::Paired {
        person: "Köln".to_string(),
        device: "a".to_string(),
    }));
    stream.extend(encode_pairing(&PairingMessage::NotPaired(
        NotPairedReason::NoSuchOffer,
    )));
    let mut counter = Counter(1);
    let tails: Vec<Vec<u8>> = (0..64)
        .map(|_| {
            let len = (counter.next() % 48) as usize;
            (0..len).map(|_| counter.byte()).collect()
        })
        .collect();
    let small = Limits {
        frame_body: 8,
        string: 2,
        ..Limits::default()
    };
    let mut inputs = 0;
    for end in 0..=stream.len() {
        for tail in &tails {
            let mut input = stream[..end].to_vec();
            input.extend_from_slice(tail);
            for limits in [Limits::default(), small] {
                let mut device = DevicePairing::new(&example(), limits);
                device.take_bytes();
                let mut server = ServerPairing::new(limits);
                let mut looked_up = 0;
                let mut rest = &input[..];
                while !rest.is_empty() {
                    let size = (1 + counter.next() % 7) as usize;
                    let (piece, after) = rest.split_at(size.min(rest.len()));
                    rest = after;
                    device.received(piece);
                    server.received(piece);
                    while let Some(command) = server.next_command() {
                        if let PairingCommand::LookUp(_) = command {
                            looked_up += 1;
                            server.answer(LookedUp::NoSuchOffer);
                        }
                    }
                    server.take_bytes();
                    assert!(device.take_bytes().is_empty());
                }
                device.ended();
                server.ended();
                while server.next_command().is_some() {}
                assert!(device.outcome().is_some());
                assert!(looked_up <= 1, "{looked_up} look-ups");
            }
            inputs += 1;
        }
    }
    assert!(inputs >= 2000, "only {inputs} inputs");
}

// 9. Bounds that do not hang on the caller's frame_body.

#[test]
fn the_server_reads_a_request_whatever_frame_body_its_limits_say() {
    for frame_body in [0, 8, 15, 16, 17, 1 << 20, usize::MAX] {
        let limits = Limits {
            frame_body,
            ..Limits::default()
        };
        let mut machine = ServerPairing::new(limits);
        machine.received(&request());
        assert_eq!(
            machine.next_command(),
            Some(PairingCommand::LookUp(secret())),
            "{frame_body}"
        );
        let mut machine = ServerPairing::new(limits);
        let mut long = vec![0x20, 17];
        long.extend([0; 17]);
        machine.received(&long);
        assert_eq!(
            machine.next_command(),
            Some(PairingCommand::End(ProtocolError::FrameTooLarge {
                len: 17,
                limit: 16
            })),
            "{frame_body}"
        );
    }
}

/// The head of a Paired frame that claims a body of `len` bytes.
fn paired_head(len: u64) -> Vec<u8> {
    let mut head = vec![0x21];
    if len < 64 {
        head.push(len as u8);
    } else {
        head.extend_from_slice(&(len as u16 | 0x4000).to_be_bytes());
    }
    head
}

#[test]
fn the_device_reads_no_frame_longer_than_the_largest_answer() {
    // Two names of 4096 bytes, each after a two-byte length: 8196.
    for (limits, cap) in [
        (Limits::default(), 8196u64),
        (
            Limits {
                string: 2,
                frame_body: 1 << 20,
                ..Limits::default()
            },
            6,
        ),
        (
            Limits {
                string: 4096,
                frame_body: 8,
                ..Limits::default()
            },
            8196,
        ),
    ] {
        let mut device = DevicePairing::new(&example(), limits);
        device.take_bytes();
        device.received(&paired_head(cap + 1));
        assert_eq!(
            device.outcome(),
            Some(&PairingOutcome::Failed(ProtocolError::FrameTooLarge {
                len: cap + 1,
                limit: cap as usize,
            })),
            "{limits:?}"
        );
        let mut device = DevicePairing::new(&example(), limits);
        device.take_bytes();
        device.received(&paired_head(cap));
        assert_eq!(device.outcome(), None, "{limits:?}");
    }
    // The largest answer itself is read.
    let name = "n".repeat(4096);
    let mut device = DevicePairing::new(&example(), Limits::default());
    device.take_bytes();
    device.received(&encode_pairing(&PairingMessage::Paired {
        person: name.clone(),
        device: name.clone(),
    }));
    assert_eq!(
        device.outcome(),
        Some(&PairingOutcome::Paired {
            person: name.clone(),
            device: name,
        })
    );
}

#[test]
fn a_decoder_in_the_middle_of_a_frame_shows_no_byte_of_it() {
    for cut in [3, 9, 10, 17] {
        let mut decoder = Decoder::pairing(Limits::default());
        let bytes = request();
        let mut input = &bytes[..cut];
        assert_eq!(decoder.next_message(&mut input), Ok(None));
        let shown = format!("{decoder:?}");
        assert!(!shown.contains("0, 1, 2"), "{shown}");
        assert!(!shown.contains("[32, 16"), "{shown}");
    }
}
