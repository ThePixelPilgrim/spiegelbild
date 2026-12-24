use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use crate::links::{create_dirs, link_at, sync_dir};
use crate::names::{clean_component, with_hash_suffix};
use crate::{ContentHash, Layout, YearMonth};

/// Gives a stored content its one entry in the shared tree, under the year
/// and month it was taken, or returns the entry it already has.
///
/// The place is written into a note beside the content before the link is
/// made, so that a later call, or a call after a crash, finds the same
/// place without searching the tree.
pub fn link_shared_entry(
    layout: &Layout,
    hash: &ContentHash,
    name: &str,
    month: YearMonth,
) -> io::Result<PathBuf> {
    let content = layout.content_path(hash);
    // After `ContentStore::finish` has linked a content, a leftover partial
    // upload is the same file, so a `receive` of that hash answers `Busy`
    // while this call runs.
    // Held to the end of the call: two senders of one content decide one place.
    let lock = File::open(&content)?;
    lock.lock()?;
    // The content's own entry, and the note beside it, may have been made by
    // a call that failed on the flush: flush them before anything is decided.
    let content_dir = content.parent().expect("a content stands in a directory");
    sync_dir(content_dir)?;
    sync_dir(
        content_dir
            .parent()
            .expect("a content directory stands in the contents root"),
    )?;

    let note = layout.shared_note_path(hash);
    let noted = read_note(&note)?;
    let dir = Path::new(&format!("{:04}", month.year)).join(format!("{:02}", month.month));
    let name = clean_component(name);
    let fresh = [dir.join(&name), dir.join(with_hash_suffix(&name, hash))];

    for relative in noted.iter().chain(&fresh) {
        if noted.as_ref() != Some(relative) {
            write_note(&note, relative)?;
        }
        let parent = relative.parent().expect("an entry stands in a directory");
        let path = create_dirs(layout.shared(), parent)?
            .join(relative.file_name().expect("an entry has a name"));
        if link_at(&content, &path)? {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "no free name for {name} below {}",
            layout.shared().join(dir).display()
        ),
    ))
}

/// The place a note names. No note is `None`; a note that cannot be read, or
/// that names no plain relative path, is an error, so that no second place is
/// decided over it.
fn read_note(note: &Path) -> io::Result<Option<PathBuf>> {
    let bytes = match fs::read(note) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let unusable = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the note {} names no plain place", note.display()),
        )
    };
    let relative = PathBuf::from(String::from_utf8(bytes).map_err(|_| unusable())?);
    let plain = relative.components().count() >= 2
        && relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if !plain {
        return Err(unusable());
    }
    Ok(Some(relative))
}

/// Writes the note whole or not at all, and flushed.
fn write_note(note: &Path, relative: &Path) -> io::Result<()> {
    let place = relative.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a shared path that is not UTF-8",
        )
    })?;
    let draft = note.with_extension("shared-draft");
    let mut file = File::create(&draft)?;
    file.write_all(place.as_bytes())?;
    file.sync_all()?;
    fs::rename(&draft, note)?;
    sync_dir(note.parent().expect("a note stands beside its content"))
}
