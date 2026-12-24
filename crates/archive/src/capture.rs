use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// A month of a year, as the shared tree orders pictures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YearMonth {
    pub year: i32,
    pub month: u8,
}

impl YearMonth {
    /// The month, in UTC, of a time in seconds since 1970.
    /// The month, in UTC, of a time in seconds since 1970.
    pub fn from_unix(seconds: i64) -> Self {
        // Days to a civil date, after Howard Hinnant's algorithm.
        let days = seconds.div_euclid(86_400) + 719_468;
        let era = days.div_euclid(146_097);
        let day_of_era = days.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        Self {
            year: year as i32,
            month: month as u8,
        }
    }

    /// A month a camera can have taken a picture in.
    fn believable(self) -> Option<Self> {
        ((1990..=2100).contains(&self.year) && (1..=12).contains(&self.month)).then_some(self)
    }
}

/// How much of a JPEG is read for its EXIF block, which stands near the start.
const JPEG_HEAD: u64 = 128 * 1024;
const SECONDS_1904_TO_1970: i64 = 2_082_844_800;

/// The month a picture or video was taken, from its own metadata, reading
/// only the parts of the file that hold it.
pub fn read_capture_month(file: &mut (impl Read + Seek)) -> Option<YearMonth> {
    let mut start = [0u8; 12];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut start).ok()?;
    if start[..2] == [0xFF, 0xD8] {
        let mut head = Vec::new();
        file.seek(SeekFrom::Start(0)).ok()?;
        (&mut *file).take(JPEG_HEAD).read_to_end(&mut head).ok()?;
        jpeg_month(&head)
    } else if &start[4..8] == b"ftyp" {
        mp4_month(file)
    } else {
        None
    }
}

/// The month a stored content stands under: from its metadata, or else from
/// a date in its name, or else from the time a device reported for it.
pub fn capture_month(path: &Path, name: &str, reported_unix: i64) -> YearMonth {
    File::open(path)
        .ok()
        .and_then(|mut file| read_capture_month(&mut file))
        .or_else(|| name_capture_month(name))
        .unwrap_or_else(|| YearMonth::from_unix(reported_unix))
}

/// The month a file name tells, where it holds a date: eight digits
/// `YYYYMMDD` at the start of a run of digits, or `YYYY-MM-DD` with `-`,
/// `_` or `.` between.
pub fn name_capture_month(name: &str) -> Option<YearMonth> {
    let bytes = name.as_bytes();
    // The runs of digits in the name, each as (start, length).
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (at, byte) in bytes.iter().enumerate() {
        match runs.last_mut() {
            Some((start, len)) if byte.is_ascii_digit() && *start + *len == at => *len += 1,
            _ if byte.is_ascii_digit() => runs.push((at, 1)),
            _ => {}
        }
    }
    let number = |start: usize, len: usize| -> Option<u32> {
        std::str::from_utf8(&bytes[start..start + len])
            .ok()?
            .parse()
            .ok()
    };
    let date = |year: (usize, usize), month: (usize, usize), day: (usize, usize)| {
        let (year, month, day) = (
            number(year.0, year.1)?,
            number(month.0, month.1)?,
            number(day.0, day.1)?,
        );
        if !(1..=31).contains(&day) {
            return None;
        }
        YearMonth {
            year: year as i32,
            month: month as u8,
        }
        .believable()
    };
    let separator = |at: usize| matches!(bytes.get(at), Some(b'-' | b'_' | b'.'));

    runs.iter().enumerate().find_map(|(index, &(start, len))| {
        if len >= 8 {
            // YYYYMMDD, with or without a time behind it.
            return date((start, 4), (start + 4, 2), (start + 6, 2));
        }
        // YYYY-MM-DD: three runs of 4, 2 and 2 digits, one separator between.
        let (&month, &day) = (runs.get(index + 1)?, runs.get(index + 2)?);
        let shaped = len == 4
            && month == (start + 5, 2)
            && day == (start + 8, 2)
            && separator(start + 4)
            && separator(start + 7);
        if shaped {
            date((start, 4), month, day)
        } else {
            None
        }
    })
}

/// Walks the blocks of a JPEG up to the picture data and reads the EXIF block.
fn jpeg_month(head: &[u8]) -> Option<YearMonth> {
    let mut at: usize = 2;
    loop {
        let block = head.get(at..at.checked_add(4)?)?;
        if block[0] != 0xFF || block[1] == 0xDA || block[1] == 0xD9 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([block[2], block[3]]));
        if len < 2 {
            return None;
        }
        let body = head.get(at.checked_add(4)?..at.checked_add(2 + len)?)?;
        if block[1] == 0xE1 && body.starts_with(b"Exif\0\0") {
            return tiff_month(&body[6..]);
        }
        at = at.checked_add(2 + len)?;
    }
}

/// Reads DateTimeOriginal from the Exif directory of a TIFF block, or else
/// DateTime from its first directory.
fn tiff_month(tiff: &[u8]) -> Option<YearMonth> {
    let little_endian = match tiff.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let b = tiff.get(at..at.checked_add(2)?)?;
        Some(if little_endian {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |at: usize| -> Option<usize> {
        let b = tiff.get(at..at.checked_add(4)?)?;
        let bytes = [b[0], b[1], b[2], b[3]];
        Some(
            (if little_endian {
                u32::from_le_bytes(bytes)
            } else {
                u32::from_be_bytes(bytes)
            }) as usize,
        )
    };
    // The place of the entry with `tag` in the directory at `directory`.
    let entry = |directory: usize, tag: u16| -> Option<usize> {
        let count = usize::from(u16_at(directory)?);
        (0..count)
            .filter_map(|i| directory.checked_add(2 + i * 12))
            .find(|&at| u16_at(at) == Some(tag))
    };
    let date_of = |entry: usize| -> Option<YearMonth> {
        let at = u32_at(entry.checked_add(8)?)?;
        exif_date(tiff.get(at..at.checked_add(19)?)?)
    };

    if u16_at(2)? != 42 {
        return None;
    }
    let first = u32_at(4)?;
    let original = entry(first, 0x8769)
        .and_then(|pointer| u32_at(pointer.checked_add(8)?))
        .and_then(|exif| entry(exif, 0x9003))
        .and_then(date_of);
    original.or_else(|| entry(first, 0x0132).and_then(date_of))
}

/// Reads year and month from `YYYY:MM:DD HH:MM:SS`.
fn exif_date(text: &[u8]) -> Option<YearMonth> {
    let text = std::str::from_utf8(text).ok()?;
    if text.as_bytes().get(4) != Some(&b':') {
        return None;
    }
    let year = text.get(..4)?.parse().ok()?;
    let month = text.get(5..7)?.parse().ok()?;
    YearMonth { year, month }.believable()
}

/// Reads the creation time of the movie header, seeking from box to box.
fn mp4_month(file: &mut (impl Read + Seek)) -> Option<YearMonth> {
    let end = file.seek(SeekFrom::End(0)).ok()?;
    let (moov, moov_end) = find_box(file, 0, end, b"moov")?;
    let (mvhd, _) = find_box(file, moov, moov_end, b"mvhd")?;
    let mut header = [0u8; 12];
    file.seek(SeekFrom::Start(mvhd)).ok()?;
    file.read_exact(&mut header).ok()?;
    let created = if header[0] == 1 {
        u64::from_be_bytes(header[4..12].try_into().ok()?)
    } else {
        u64::from(u32::from_be_bytes(header[4..8].try_into().ok()?))
    };
    if created == 0 {
        return None;
    }
    let unix = i64::try_from(created)
        .ok()?
        .checked_sub(SECONDS_1904_TO_1970)?;
    YearMonth::from_unix(unix).believable()
}

/// Finds the first box of `kind` between `at` and `end` and returns where
/// its body starts and ends.
fn find_box(
    file: &mut (impl Read + Seek),
    mut at: u64,
    end: u64,
    kind: &[u8; 4],
) -> Option<(u64, u64)> {
    while at.checked_add(8)? <= end {
        let mut header = [0u8; 8];
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(&mut header).ok()?;
        let mut size = u64::from(u32::from_be_bytes(header[..4].try_into().ok()?));
        let mut header_len = 8;
        if size == 1 {
            let mut large = [0u8; 8];
            file.read_exact(&mut large).ok()?;
            size = u64::from_be_bytes(large);
            header_len = 16;
        } else if size == 0 {
            size = end - at;
        }
        let box_end = at.checked_add(size)?;
        if size < header_len || box_end > end {
            return None;
        }
        if &header[4..8] == kind {
            return Some((at + header_len, box_end));
        }
        at = box_end;
    }
    None
}
