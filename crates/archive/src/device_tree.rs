use std::io;
use std::path::{Path, PathBuf};

use crate::links::{create_dirs, link_under_name};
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

/// Links a stored content into the tree of the device that sent it, under
/// the album and the name the device knows it by.
pub fn link_device_entry(
    layout: &Layout,
    device: &DeviceId,
    album: &str,
    name: &str,
    hash: &ContentHash,
) -> io::Result<PathBuf> {
    let content = layout.content_path(hash);
    let relative = Path::new(&device.person)
        .join(&device.device)
        .join(clean_relative(album));
    let dir = create_dirs(layout.devices(), &relative)?;
    link_under_name(&content, &dir, &clean_component(name), hash)
}
