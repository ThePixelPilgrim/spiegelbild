use std::io;
use std::path::PathBuf;

use crate::{ContentHash, DeviceId, Layout, capture_month, link_device_entry, link_shared_entry};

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

/// Archives a picture whose content is stored: its entry in the shared tree
/// and its entry in the tree of the device that sent it, both on the disk
/// for good when this returns.
pub fn archive_picture(
    layout: &Layout,
    device: &DeviceId,
    picture: &Picture<'_>,
) -> io::Result<Receipt> {
    let content = layout.content_path(&picture.hash);
    if !content.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("the content {} is not stored", picture.hash.to_hex()),
        ));
    }
    let month = capture_month(&content, picture.name, picture.reported_unix);
    let shared_entry = link_shared_entry(layout, &picture.hash, picture.name, month)?;
    let device_entry =
        link_device_entry(layout, device, picture.album, picture.name, &picture.hash)?;
    Ok(Receipt {
        device_entry,
        shared_entry,
    })
}
