use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::links::{create_dirs, link_under_name, sync_dir};
use crate::names::{clean_component, clean_relative};
use crate::{ContentHash, Layout};

/// A paired device: its person and its own name, as path components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceId {
    person: String,
    device: String,
}

impl DeviceId {
    pub fn new(person: &str, device: &str) -> Self {
        Self {
            person: clean_component(person),
            device: clean_component(device),
        }
    }

    pub fn person(&self) -> &str {
        &self.person
    }

    pub fn device(&self) -> &str {
        &self.device
    }
}

/// Whether the archive holds anything of `device`: whether its tree has
/// a directory of it. Reads, and makes or changes nothing.
pub fn holds_anything_of(layout: &Layout, device: &DeviceId) -> io::Result<bool> {
    let tree = layout.devices().join(&device.person).join(&device.device);
    match fs::symlink_metadata(tree) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Links a stored content into the tree of the device that sent it, under
/// the album and the name the device knows it by, and notes the entry's place
/// beside the content: one line, relative to `devices/`, once.
pub fn link_device_entry(
    layout: &Layout,
    device: &DeviceId,
    album: &str,
    name: &str,
    hash: &ContentHash,
) -> io::Result<PathBuf> {
    let content = layout.content_path(hash);
    // The lock `link_shared_entry` takes: held to the end of the call, so
    // that two calls for one content read and extend its note one by one.
    let lock = File::open(&content)?;
    lock.lock()?;
    let note = layout.device_note_path(hash);
    let noted = read_device_note(&note)?;

    let relative = Path::new(&device.person)
        .join(&device.device)
        .join(clean_relative(album));
    let dir = create_dirs(layout.devices(), &relative)?;
    let entry = link_under_name(&content, &dir, &clean_component(name), hash)?;

    let line = entry
        .strip_prefix(layout.devices())
        .expect("an entry lies in the device trees")
        .to_str()
        .expect("an entry is named from UTF-8");
    let noted = noted.unwrap_or(DeviceNote {
        lines: Vec::new(),
        tail: Vec::new(),
    });
    let mut text = String::new();
    if noted.tail == line.as_bytes() {
        // The torn tail is this line without its break: only the break.
        text.push('\n');
    } else if !noted.lines.iter().any(|noted| noted == line) {
        // Any other torn tail stays a line of its own.
        if !noted.tail.is_empty() {
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
    }
    // Flushed on every call: an earlier call may have written the line, or
    // made the note, and failed on the flush.
    let mut file = OpenOptions::new().append(true).create(true).open(&note)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    sync_dir(note.parent().expect("a note stands beside its content"))?;
    Ok(entry)
}

/// The error number of a symlink loop; `io::ErrorKind::FilesystemLoop` is not
/// stable yet. Linux has 40, but 90 on mips and 62 on sparc; macOS and the
/// BSDs have 62. On a target where this number is wrong, a line that loops is
/// reported as an error instead of being left out.
const ELOOP: i32 = if !cfg!(target_os = "linux") {
    62
} else if cfg!(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6"
)) {
    90
} else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
    62
} else {
    40
};

/// The places, relative to `devices/`, that the note of a content names and
/// that hold this content now. The trees are the truth: a noted place that
/// is gone or holds another file, or a line that names no place, is left
/// out. A place noted twice (a torn tail that held the bytes of a whole line
/// before it, ended by a later call) is returned once, at its first line; the
/// places come in the order of the note. No note: no places.
pub fn device_entries(layout: &Layout, hash: &ContentHash) -> io::Result<Vec<PathBuf>> {
    let Some(noted) = read_device_note(&layout.device_note_path(hash))? else {
        return Ok(Vec::new());
    };
    let content = fs::metadata(layout.content_path(hash))?;
    let mut found = Vec::new();
    for relative in noted.lines.iter().map(Path::new) {
        let plain = relative.components().next().is_some()
            && relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)));
        if !plain || found.iter().any(|place| place == relative) {
            continue;
        }
        match fs::symlink_metadata(layout.devices().join(relative)) {
            Ok(there) if (there.dev(), there.ino()) == (content.dev(), content.ino()) => {
                found.push(relative.to_path_buf());
            }
            Ok(_) => {}
            // A place that is not there, or a line that names none: a NUL
            // byte, a name too long, a symlink loop.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::InvalidFilename
                ) || error.raw_os_error() == Some(ELOOP) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(found)
}

/// The lines of a note of device entries: the part up to its last line
/// break. What follows it is `tail`, a torn line a crash cut short: it is
/// never read as a place, and empty when the note ends in a line break.
struct DeviceNote {
    lines: Vec<String>,
    tail: Vec<u8>,
}

/// The note of device entries. No note is `None`; a note that cannot be read,
/// or with a whole line that is not UTF-8, is an error that names it. A whole
/// line that is UTF-8 up to a character cut short is the torn line of an
/// earlier crash, which a later call ended: it is left out. An unended tail
/// with a bad byte other than a cut-off last character can only come from
/// damage from outside, and a later call that ends it leaves a whole line
/// that stops every later call.
fn read_device_note(note: &Path) -> io::Result<Option<DeviceNote>> {
    let bytes = match fs::read(note) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("the note {} cannot be read: {error}", note.display()),
            ));
        }
    };
    let whole = bytes
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |last| last + 1);
    let mut lines = Vec::new();
    for line in bytes[..whole].split_inclusive(|&byte| byte == b'\n') {
        match std::str::from_utf8(&line[..line.len() - 1]) {
            Ok(line) => lines.push(line.to_string()),
            Err(cut) if cut.error_len().is_none() => {}
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the note {} is not UTF-8", note.display()),
                ));
            }
        }
    }
    Ok(Some(DeviceNote {
        lines,
        tail: bytes[whole..].to_vec(),
    }))
}
