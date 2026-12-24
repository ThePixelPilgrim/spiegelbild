use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::ContentHash;
use crate::names::with_hash_suffix;

/// Flushes a directory, so that an entry made in it survives a crash.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Makes the directories of `relative` below `base` that are missing, each
/// flushed into its parent, and returns the full path. A directory that is
/// there already is flushed into its parent too: an earlier try may have made
/// it and failed on the flush.
pub(crate) fn create_dirs(base: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut dir = base.to_path_buf();
    for part in relative.components() {
        let parent = dir.clone();
        dir.push(part);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        sync_dir(&parent)?;
    }
    Ok(dir)
}

/// Makes `path` a hard link to `content`. `Ok(true)`: it is one, made now or
/// earlier. `Ok(false)`: the path is taken by something else, which stays. The
/// directory is flushed before `Ok(true)` either way: an earlier try may have
/// made the link and failed on the flush.
pub(crate) fn link_at(content: &Path, path: &Path) -> io::Result<bool> {
    match fs::hard_link(content, path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let (there, wanted) = (fs::symlink_metadata(path)?, fs::metadata(content)?);
            if there.dev() != wanted.dev() || there.ino() != wanted.ino() {
                return Ok(false);
            }
        }
        Err(error) => return Err(error),
    }
    sync_dir(path.parent().expect("an entry has a directory"))?;
    Ok(true)
}

/// Links `content` into `dir` under `name`, or, where another content holds
/// that name, under the name with the hash suffix. Nothing is replaced.
pub(crate) fn link_under_name(
    content: &Path,
    dir: &Path,
    name: &str,
    hash: &ContentHash,
) -> io::Result<PathBuf> {
    for candidate in [name.to_string(), with_hash_suffix(name, hash)] {
        let path = dir.join(candidate);
        if link_at(content, &path)? {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "{name} and its name with the hash suffix are both taken in {}",
            dir.display()
        ),
    ))
}
