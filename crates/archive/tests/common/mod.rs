#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// An empty directory on disk, below the build directory, never under /tmp.
/// Every test passes a name of its own.
pub fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
