use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::ContentHash;
use crate::links::sync_dir;

/// The roots of the archive, proven to lie on one file system.
#[derive(Debug)]
pub struct Layout {
    contents: PathBuf,
    partial: PathBuf,
    devices: PathBuf,
    shared: PathBuf,
    registry: PathBuf,
    server_key: PathBuf,
}

#[derive(Debug)]
pub enum LayoutError {
    NotWritable {
        path: PathBuf,
        source: io::Error,
    },
    NotLinkable {
        from: PathBuf,
        to: PathBuf,
        source: io::Error,
    },
}

impl Layout {
    /// The roots below `root` as they are, for a reader: nothing is made,
    /// written or proven. What is not there is not there for the reader.
    pub fn at(root: &Path) -> Self {
        Self {
            contents: root.join(".spiegelbild").join("contents"),
            partial: root.join(".spiegelbild").join("partial"),
            devices: root.join("devices"),
            shared: root.join("shared"),
            registry: root.join(".spiegelbild").join("registry"),
            server_key: root.join(".spiegelbild").join("keys").join("server.key"),
        }
    }

    /// Makes the roots below `root`, each flushed into its parent, and proves,
    /// by hard-linking a probe file, that a partial upload can become a stored
    /// content and a stored content can be linked into both trees.
    pub fn open(root: &Path) -> Result<Self, LayoutError> {
        let layout = Self::at(root);
        for dir in [
            &layout.contents,
            &layout.partial,
            &layout.devices,
            &layout.shared,
        ] {
            fs::create_dir_all(dir).map_err(|source| LayoutError::NotWritable {
                path: dir.clone(),
                source,
            })?;
        }
        // A crash on the first run must not lose the roots just made.
        for dir in [root.join(".spiegelbild"), root.to_path_buf()] {
            sync_dir(&dir).map_err(|source| LayoutError::NotWritable { path: dir, source })?;
        }

        let name = format!(".probe-{}", std::process::id());
        let in_partial = layout.partial.join(&name);
        let in_contents = layout.contents.join(&name);
        let in_devices = layout.devices.join(&name);
        let in_shared = layout.shared.join(&name);
        let probes = [&in_partial, &in_contents, &in_devices, &in_shared];
        for probe in probes {
            let _ = fs::remove_file(probe);
        }

        let proof = (|| {
            fs::write(&in_partial, b"").map_err(|source| LayoutError::NotWritable {
                path: in_partial.clone(),
                source,
            })?;
            let linkable = |from: &PathBuf, to: &PathBuf, done: io::Result<()>| {
                done.map_err(|source| LayoutError::NotLinkable {
                    from: from.clone(),
                    to: to.clone(),
                    source,
                })
            };
            linkable(
                &layout.partial,
                &layout.contents,
                fs::hard_link(&in_partial, &in_contents),
            )?;
            linkable(
                &layout.contents,
                &layout.devices,
                fs::hard_link(&in_contents, &in_devices),
            )?;
            linkable(
                &layout.contents,
                &layout.shared,
                fs::hard_link(&in_contents, &in_shared),
            )
        })();

        for probe in probes {
            let _ = fs::remove_file(probe);
        }
        proof.map(|()| layout)
    }

    pub fn devices(&self) -> &Path {
        &self.devices
    }

    pub fn shared(&self) -> &Path {
        &self.shared
    }

    /// The directory of the device registry. Not made by `open`: the
    /// registry makes it, with its own mode, when it first writes.
    pub fn registry(&self) -> &Path {
        &self.registry
    }

    /// The file of the server's private key. Not made by `open`: the key
    /// is written, with its own modes, where it is first needed.
    pub fn server_key(&self) -> &Path {
        &self.server_key
    }

    pub fn content_path(&self, hash: &ContentHash) -> PathBuf {
        let hex = hash.to_hex();
        self.contents.join(&hex[..2]).join(&hex)
    }

    pub fn partial_path(&self, hash: &ContentHash) -> PathBuf {
        self.partial.join(format!("{}.part", hash.to_hex()))
    }

    pub fn shared_note_path(&self, hash: &ContentHash) -> PathBuf {
        let hex = hash.to_hex();
        self.contents.join(&hex[..2]).join(format!("{hex}.shared"))
    }

    pub fn device_note_path(&self, hash: &ContentHash) -> PathBuf {
        let hex = hash.to_hex();
        self.contents.join(&hex[..2]).join(format!("{hex}.devices"))
    }
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWritable { path, source } => write!(
                f,
                "the archive cannot write {}: {source}. Give the server a directory it may write.",
                path.display()
            ),
            Self::NotLinkable { from, to, source } => write!(
                f,
                "the archive cannot hard-link {} to {}: {source}. \
                 The whole archive directory must lie on one file system that takes hard \
                 links (FAT, exFAT and some network shares do not).",
                from.display(),
                to.display()
            ),
        }
    }
}

impl std::error::Error for LayoutError {}
