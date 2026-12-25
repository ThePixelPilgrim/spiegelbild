use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::names::{clean_component, clean_relative, with_hash_suffix};
use crate::{ContentHash, DeviceId, Layout, capture_month, link_device_entry, link_shared_entry};

/// The longest path component, in bytes, of the file systems Linux commonly
/// runs on (ext4, XFS, Btrfs, ZFS, tmpfs). A file system with a lower limit
/// turns a longer name into trouble of the disk instead of a refusal.
const NAME_MAX: usize = 255;

/// A picture as a device offers it.
#[derive(Clone, Copy, Debug)]
pub struct Picture<'a> {
    pub hash: ContentHash,
    pub album: &'a str,
    pub name: &'a str,
    /// The time the device reports for it, in seconds since 1970.
    pub reported_unix: i64,
}

/// Where an archived picture is found.
#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub device_entry: PathBuf,
    pub shared_entry: PathBuf,
}

/// Why a picture was not archived.
#[derive(Debug)]
pub enum ArchiveError {
    /// The picture cannot be archived under this album and name: a name or
    /// an album's part is longer than the file system allows, or a file
    /// stands where a directory of the album is wanted. Offering it again
    /// under them will not help.
    UnusableName(io::Error),
    /// Trouble that may pass; the same call may succeed later.
    Io(io::Error),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnusableName(error) => {
                write!(f, "the picture cannot be archived under this name: {error}")
            }
            Self::Io(error) => write!(f, "the picture is not archived now: {error}"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnusableName(error) | Self::Io(error) => Some(error),
        }
    }
}

/// Archives a picture whose content is stored: its entry in the shared tree
/// and its entry in the tree of the device that sent it, both on the disk
/// for good when this returns.
pub fn archive_picture(
    layout: &Layout,
    device: &DeviceId,
    picture: &Picture<'_>,
) -> Result<Receipt, ArchiveError> {
    let content = layout.content_path(&picture.hash);
    if !content.is_file() {
        return Err(ArchiveError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("the content {} is not stored", picture.hash.to_hex()),
        )));
    }
    // Before anything is linked: a name the shared tree cannot take would
    // otherwise be noted as the content's shared place, and every later call,
    // under any name, would try that place first and fail.
    fits(picture)?;
    let month = capture_month(&content, picture.name, picture.reported_unix);
    let shared_entry =
        link_shared_entry(layout, &picture.hash, picture.name, month).map_err(ArchiveError::Io)?;
    let device_entry =
        link_device_entry(layout, device, picture.album, picture.name, &picture.hash)
            .map_err(by_kind)?;
    Ok(Receipt {
        device_entry,
        shared_entry,
    })
}

/// Refuses a picture whose name, with the hash suffix a clash may give it, or
/// one of whose album's parts is longer than a path component may be.
fn fits(picture: &Picture<'_>) -> Result<(), ArchiveError> {
    let name = with_hash_suffix(&clean_component(picture.name), &picture.hash);
    let album = clean_relative(picture.album);
    let too_long = std::iter::once(name.as_str())
        .chain(
            album
                .iter()
                .map(|part| part.to_str().expect("an album is UTF-8")),
        )
        .find(|part| part.len() > NAME_MAX);
    match too_long {
        None => Ok(()),
        Some(part) => Err(ArchiveError::UnusableName(io::Error::new(
            io::ErrorKind::InvalidFilename,
            format!(
                "{} bytes in a path component, more than {NAME_MAX}: {part}",
                part.len()
            ),
        ))),
    }
}

/// An error of making the device entry, once the name is known to fit: a file
/// where the album wants a directory, or a path longer than the system takes,
/// stays so for this album and name. The shared entry made before it is a
/// place of its own that a later call under any name finds and keeps.
fn by_kind(error: io::Error) -> ArchiveError {
    match error.kind() {
        io::ErrorKind::InvalidFilename | io::ErrorKind::NotADirectory => {
            ArchiveError::UnusableName(error)
        }
        _ => ArchiveError::Io(error),
    }
}
