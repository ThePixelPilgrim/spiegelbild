#![allow(dead_code)]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// An empty directory on disk, below the build directory, never under /tmp.
/// Every test passes a name of its own.
pub fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory that takes new entries but cannot be opened, so that its flush
/// fails. The mode is restored on drop, so a failing test leaves a directory
/// the next `fresh_dir` can delete.
pub struct Unflushable<'a>(&'a Path);

impl<'a> Unflushable<'a> {
    /// `None` where the process can open such a directory anyway (root).
    pub fn make(dir: &'a Path) -> Option<Self> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o300)).unwrap();
        let guard = Self(dir);
        if File::open(dir).is_ok() {
            return None;
        }
        Some(guard)
    }

    pub fn allow_flush(&self) {
        fs::set_permissions(self.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

impl Drop for Unflushable<'_> {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o700));
    }
}
