mod common;

use std::fs;
use std::io::Cursor;

use spiegelbild_archive::{YearMonth, capture_month, name_capture_month, read_capture_month};

fn ym(year: i32, month: u8) -> YearMonth {
    YearMonth { year, month }
}

/// A JPEG with an EXIF block. `original` is DateTimeOriginal in the Exif
/// directory, `changed` is DateTime in the first directory.
fn jpeg(little_endian: bool, original: Option<&str>, changed: Option<&str>) -> Vec<u8> {
    let u16b = |v: u16| {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let u32b = |v: u32| {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let entry = |tag: u16, kind: u16, count: u32, value: u32| {
        let mut e = Vec::new();
        e.extend(u16b(tag));
        e.extend(u16b(kind));
        e.extend(u32b(count));
        e.extend(u32b(value));
        e
    };
    let text = |s: &str| {
        let mut t = s.as_bytes().to_vec();
        t.push(0);
        t
    };

    // Layout of the TIFF block: header (8), first directory, Exif directory, texts.
    let first_entries = 1 + changed.is_some() as u32;
    let first_len = 2 + 12 * first_entries + 4;
    let exif_at = 8 + first_len;
    let exif_len = 2 + 12 * original.is_some() as u32 + 4;
    let original_at = exif_at + exif_len;
    let changed_at = original_at + 20 * original.is_some() as u32;

    let mut tiff = Vec::new();
    tiff.extend(if little_endian { b"II" } else { b"MM" });
    tiff.extend(u16b(42));
    tiff.extend(u32b(8));
    tiff.extend(u16b(first_entries as u16));
    if changed.is_some() {
        tiff.extend(entry(0x0132, 2, 20, changed_at));
    }
    tiff.extend(entry(0x8769, 4, 1, exif_at));
    tiff.extend(u32b(0));
    tiff.extend(u16b(original.is_some() as u16));
    if original.is_some() {
        tiff.extend(entry(0x9003, 2, 20, original_at));
    }
    tiff.extend(u32b(0));
    if let Some(original) = original {
        tiff.extend(text(original));
    }
    if let Some(changed) = changed {
        tiff.extend(text(changed));
    }

    let mut file = vec![0xFF, 0xD8];
    // An APP0 block first, as cameras write it.
    file.extend([0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00]);
    file.extend([0xFF, 0xE1]);
    file.extend(((2 + 6 + tiff.len()) as u16).to_be_bytes());
    file.extend(b"Exif\0\0");
    file.extend(tiff);
    file.extend([0xFF, 0xDA, 0x00, 0x02, 0x12, 0x34, 0xFF, 0xD9]);
    file
}

fn boxed(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    b.extend(kind);
    b.extend(body);
    b
}

/// An MP4 whose movie header says it was made `created` seconds after 1904.
fn mp4(created: u64, version: u8, moov_last: bool) -> Vec<u8> {
    let mut mvhd = vec![version, 0, 0, 0];
    if version == 1 {
        mvhd.extend(created.to_be_bytes());
    } else {
        mvhd.extend((created as u32).to_be_bytes());
    }
    mvhd.extend([0u8; 16]);
    let moov = boxed(
        b"moov",
        &[boxed(b"udta", b"xx"), boxed(b"mvhd", &mvhd)].concat(),
    );
    let mdat = boxed(b"mdat", &[0xAB; 5000]);
    let ftyp = boxed(b"ftyp", b"isom\0\0\0\0isom");
    if moov_last {
        [ftyp, mdat, moov].concat()
    } else {
        [ftyp, moov, mdat].concat()
    }
}

const SECONDS_1904_TO_1970: u64 = 2_082_844_800;

#[test]
fn unix_times_fall_into_the_right_month() {
    assert_eq!(YearMonth::from_unix(0), ym(1970, 1));
    assert_eq!(YearMonth::from_unix(-1), ym(1969, 12));
    assert_eq!(YearMonth::from_unix(951_782_400), ym(2000, 2)); // 29 February 2000
    assert_eq!(YearMonth::from_unix(951_868_800), ym(2000, 3));
    assert_eq!(YearMonth::from_unix(1_798_761_599), ym(2026, 12));
    assert_eq!(YearMonth::from_unix(1_798_761_600), ym(2027, 1));
}

#[test]
fn a_jpeg_tells_when_it_was_taken_in_either_byte_order() {
    for little_endian in [true, false] {
        let file = jpeg(
            little_endian,
            Some("2019:07:04 12:00:00"),
            Some("2024:01:01 00:00:00"),
        );
        assert_eq!(
            read_capture_month(&mut Cursor::new(file)),
            Some(ym(2019, 7))
        );
    }
}

#[test]
fn a_jpeg_without_the_time_it_was_taken_tells_when_it_was_changed() {
    let file = jpeg(true, None, Some("2021:11:30 08:15:00"));
    assert_eq!(
        read_capture_month(&mut Cursor::new(file)),
        Some(ym(2021, 11))
    );
}

#[test]
fn dates_nobody_believes_are_not_read() {
    for date in [
        "0000:00:00 00:00:00",
        "2019:13:01 00:00:00",
        "1875:05:01 00:00:00",
        "    :  :     :  :  ",
    ] {
        let file = jpeg(true, Some(date), None);
        assert_eq!(read_capture_month(&mut Cursor::new(file)), None, "{date}");
    }
}

#[test]
fn a_video_tells_when_it_was_made_wherever_its_header_stands() {
    let created = SECONDS_1904_TO_1970 + 1_798_761_599; // December 2026
    for (version, moov_last) in [(0, false), (0, true), (1, false), (1, true)] {
        let file = mp4(created, version, moov_last);
        assert_eq!(
            read_capture_month(&mut Cursor::new(file)),
            Some(ym(2026, 12)),
            "version {version}, moov last {moov_last}"
        );
    }
}

#[test]
fn a_video_without_a_time_tells_nothing() {
    assert_eq!(read_capture_month(&mut Cursor::new(mp4(0, 0, false))), None);
}

#[test]
fn a_video_from_an_unbelievably_far_future_tells_nothing() {
    for created in [
        u64::MAX / 2,
        1 << 62,
        1_000_000_000_000_000_000,
        // July of the year 2019 + 2^32: the year cut to 32 bits is 2019.
        135_536_080_446_993_248,
    ] {
        assert_eq!(
            read_capture_month(&mut Cursor::new(mp4(created, 1, false))),
            None,
            "created {created}"
        );
    }
}

#[test]
fn damaged_and_foreign_files_tell_nothing_and_do_not_panic() {
    let good_jpeg = jpeg(true, Some("2019:07:04 12:00:00"), None);
    let good_mp4 = mp4(SECONDS_1904_TO_1970 + 1_000_000_000, 0, true);
    for cut in 0..good_jpeg.len() {
        let _ = read_capture_month(&mut Cursor::new(&good_jpeg[..cut]));
    }
    for cut in (0..good_mp4.len()).step_by(7) {
        let _ = read_capture_month(&mut Cursor::new(&good_mp4[..cut]));
    }
    // A box that claims to be larger than the file, and one of size zero inside moov.
    let mut lying = boxed(b"ftyp", b"isom");
    lying.extend([0xFF, 0xFF, 0xFF, 0xFF]);
    lying.extend(b"moov");
    assert_eq!(read_capture_month(&mut Cursor::new(lying)), None);
    let mut empty_mvhd = 0u32.to_be_bytes().to_vec();
    empty_mvhd.extend(b"mvhd");
    empty_mvhd.extend([1, 0, 0, 0, 0, 0, 0]);
    let zero_inside_moov = [boxed(b"ftyp", b"isom"), boxed(b"moov", &empty_mvhd)].concat();
    assert_eq!(read_capture_month(&mut Cursor::new(zero_inside_moov)), None);
    assert_eq!(
        read_capture_month(&mut Cursor::new(b"\x89PNG\r\n\x1a\n rest".to_vec())),
        None
    );
    assert_eq!(read_capture_month(&mut Cursor::new(Vec::new())), None);
}

#[test]
fn a_name_with_a_date_in_it_tells_the_month() {
    for (name, expected) in [
        ("IMG_20190704_120000.jpg", Some(ym(2019, 7))),
        ("PXL_20261224_101500123.mp4", Some(ym(2026, 12))),
        ("IMG-20240501-WA0001.jpg", Some(ym(2024, 5))),
        ("20210315142233.jpg", Some(ym(2021, 3))),
        ("Screenshot_2023-02-28-08-00-00.png", Some(ym(2023, 2))),
        ("signal-2022-11-05-19-30-00-123.jpg", Some(ym(2022, 11))),
        ("scan 2018.06.30.jpg", Some(ym(2018, 6))),
        ("Übung_20190704.jpg", Some(ym(2019, 7))),
        ("IMG_1.jpg", None),
        ("1798761599000.jpg", None),       // a time in milliseconds
        ("DSC01234567.jpg", None),         // a counter
        ("IMG_20191304_120000.jpg", None), // month 13
        ("IMG_20190732_120000.jpg", None), // day 32
        ("IMG_18750704.jpg", None),        // before any phone
        ("2019-7-4.jpg", None),
        ("2019-07.jpg", None),
        ("", None),
    ] {
        assert_eq!(name_capture_month(name), expected, "{name}");
    }
}

#[test]
fn metadata_comes_before_the_name_and_the_name_before_the_reported_time() {
    let dir = common::fresh_dir("capture-order");
    let with = dir.join("with");
    let without = dir.join("without");
    fs::write(&with, jpeg(true, Some("2019:07:04 12:00:00"), None)).unwrap();
    fs::write(&without, b"\x89PNG no metadata here").unwrap();
    let reported = 1_798_761_600; // January 2027

    assert_eq!(
        capture_month(&with, "IMG_20200101_000000.jpg", reported),
        ym(2019, 7)
    );
    assert_eq!(
        capture_month(&without, "IMG-20240501-WA0001.jpg", reported),
        ym(2024, 5)
    );
    assert_eq!(capture_month(&without, "IMG_1.png", reported), ym(2027, 1));
    assert_eq!(capture_month(&dir.join("missing"), "x.jpg", 0), ym(1970, 1));
}
