# Archive on Disk Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust library that takes the bytes of a picture and the device that sent it, and leaves one stored content, a hard link in that device's tree and one hard link in the shared tree, with no network involved.

**Architecture:** One library crate `spiegelbild-archive` in a Cargo workspace. It builds the disk half of the design's server: `StorageLayout`, the disk part of `Receiver`, `ContentStore`, `CaptureTime`, `DeviceTree` and `SharedTree` (`design/server.design`). Every step is a few system calls on paths computed from the picture alone; nothing walks a tree.

**Tech Stack:** Rust 1.101 (edition 2024), standard library, and the `blake3` crate for the content hash. Linux only (`std::os::unix`).

This is the first of six plans. The later ones (connection and pairing, the client core as a command-line program, the Android shell, finding and reachability) each get their own plan.

## Global Constraints

- Read `AGENTS.md` first. Strict red–green TDD: every test is run and seen to fail for the intended reason before the code that makes it pass is written. A compile error does not count as red: where a test names an item that does not exist yet, first add the item with a body of `todo!()` so that the test compiles and fails when run.
- External crates: `blake3` and nothing else in this plan. No `tempfile`, no `anyhow`, no `thiserror`, no date crate, no EXIF crate.
- Never build under `/tmp`. Build in the repository (`target/`). Tests make their directories below `env!("CARGO_TARGET_TMPDIR")`.
- Green before every commit: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `../bauaufsicht/target/release/sdlint check design --deny-warnings --source .`
- Commits carry no attribution lines. Commit after every task; do not push (the orchestrating session pushes).
- The archive only grows (ARCH_D3): no function in this crate removes, replaces, renames or rewrites a stored content or an entry of a tree. The only files ever removed are partial uploads and probe files.
- On-disk layout below the archive's root, fixed by this plan:

  ```
  <root>/devices/<person>/<device>/<album…>/<name>     hard links, one tree per device
  <root>/shared/<YYYY>/<MM>/<name>                      hard links, one per content
  <root>/.spiegelbild/contents/<hh>/<hash>              the stored contents (hh = first two hex digits)
  <root>/.spiegelbild/contents/<hh>/<hash>.shared       a note: the content's path below shared/
  <root>/.spiegelbild/partial/<hash>.part               bytes received so far
  ```

  A name already taken by another content gets `~` and the first eight hex digits of the hash before its extension: `IMG_1.jpg` becomes `IMG_1~1a2b3c4d.jpg`.

## File Structure

| File | Responsibility |
|---|---|
| `Cargo.toml` | the workspace |
| `crates/archive/Cargo.toml` | the crate and its one dependency |
| `crates/archive/src/lib.rs` | module list and re-exports |
| `crates/archive/src/hash.rs` | `ContentHash`: 32 bytes, hex, hashing a stream |
| `crates/archive/src/layout.rs` | `Layout`: the four roots, proven linkable at opening |
| `crates/archive/src/store.rs` | `ContentStore`, `Receiving`: receive, resume, verify, store |
| `crates/archive/src/names.rs` | cleaning names a device sends; the hash suffix |
| `crates/archive/src/links.rs` | making directories and hard links that survive a crash |
| `crates/archive/src/device_tree.rs` | `DeviceId`, `link_device_entry` |
| `crates/archive/src/capture.rs` | `YearMonth`, reading the capture month from JPEG and MP4 |
| `crates/archive/src/shared_tree.rs` | `link_shared_entry` |
| `crates/archive/src/archive.rs` | `archive_picture`: both entries for a stored content |
| `crates/archive/tests/common/mod.rs` | `fresh_dir` for tests |
| `docs/crates.md` | every external crate with its reason |

---

### Task 1: Workspace and `ContentHash`

**Files:**
- Create: `Cargo.toml`, `crates/archive/Cargo.toml`, `crates/archive/src/lib.rs`, `crates/archive/src/hash.rs`, `docs/crates.md`
- Test: `crates/archive/tests/hash.rs`

**Interfaces:**
- Produces: `spiegelbild_archive::ContentHash` with `from_bytes([u8; 32]) -> ContentHash`, `as_bytes(&self) -> &[u8; 32]`, `to_hex(&self) -> String` (64 lower-case digits), `from_hex(&str) -> Option<ContentHash>`, `of_reader(impl std::io::Read) -> std::io::Result<(ContentHash, u64)>` (hash and byte count). It is `Clone, Copy, PartialEq, Eq, Hash, Debug`.

- [ ] **Step 1: Create the workspace and an empty crate**

`Cargo.toml`:

```toml
[workspace]
resolver = "3"
members = ["crates/archive"]

[workspace.package]
edition = "2024"
license = "Apache-2.0"
repository = "https://github.com/ThePixelPilgrim/spiegelbild"
```

`crates/archive/Cargo.toml`:

```toml
[package]
name = "spiegelbild-archive"
version = "0.1.0"
edition.workspace = true
license.workspace = true
repository.workspace = true
description = "The archive of Spiegelbild on disk: stored contents, device trees and the shared tree of hard links"

[dependencies]
blake3 = "1.8"
```

`crates/archive/src/lib.rs`:

```rust
//! The archive of Spiegelbild on disk.

mod hash;

pub use hash::ContentHash;
```

`crates/archive/src/hash.rs`:

```rust
use std::fmt;
use std::io::{self, Read};

/// The BLAKE3 hash of a content's bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        todo!()
    }

    pub fn from_hex(_hex: &str) -> Option<Self> {
        todo!()
    }

    pub fn of_reader(_reader: impl Read) -> io::Result<(Self, u64)> {
        todo!()
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({})", self.to_hex())
    }
}
```

`docs/crates.md`:

```markdown
# External crates

Every external crate, with the reason it is not written here (AGENTS.md,
mandate 4).

| Crate | Used by | Reason |
|---|---|---|
| `blake3` | `spiegelbild-archive` | The content hash. A cryptographic hash is not written by hand; BLAKE3 is several times faster than SHA-256 on phone and server processors, which the hashing of every picture on both ends pays for (ARCH_D2). |
```

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/hash.rs`:

```rust
use spiegelbild_archive::ContentHash;

const EMPTY: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

#[test]
fn the_hash_of_no_bytes_is_the_known_blake3_value() {
    let (hash, len) = ContentHash::of_reader(&[][..]).unwrap();
    assert_eq!(hash.to_hex(), EMPTY);
    assert_eq!(len, 0);
}

#[test]
fn a_stream_longer_than_the_buffer_is_hashed_whole_and_counted() {
    let bytes = vec![7u8; 200_000];
    let (hash, len) = ContentHash::of_reader(&bytes[..]).unwrap();
    assert_eq!(len, 200_000);
    assert_eq!(hash.as_bytes(), blake3::hash(&bytes).as_bytes());
}

#[test]
fn hex_goes_there_and_back() {
    let hash = ContentHash::from_hex(EMPTY).unwrap();
    assert_eq!(hash.to_hex(), EMPTY);
    assert_eq!(ContentHash::from_bytes(*hash.as_bytes()), hash);
}

#[test]
fn text_that_is_no_hash_is_refused() {
    assert!(ContentHash::from_hex("").is_none());
    assert!(ContentHash::from_hex(&EMPTY[..63]).is_none());
    assert!(ContentHash::from_hex(&format!("{EMPTY}0")).is_none());
    assert!(ContentHash::from_hex(&EMPTY.replace('a', "g")).is_none());
    assert!(ContentHash::from_hex(&EMPTY.to_uppercase()).is_none());
}
```

The second test uses `blake3` directly, so add to `crates/archive/Cargo.toml`:

```toml
[dev-dependencies]
blake3 = "1.8"
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test hash`
Expected: 4 tests FAIL, each with `not yet implemented`.

- [ ] **Step 4: Implement**

Replace the three `todo!()` bodies in `crates/archive/src/hash.rs`:

```rust
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(64);
        for byte in self.0 {
            hex.push(DIGITS[(byte >> 4) as usize] as char);
            hex.push(DIGITS[(byte & 15) as usize] as char);
        }
        hex
    }

    /// Reads 64 lower-case hex digits; anything else is no hash.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let digits = hex.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let value = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let mut bytes = [0u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
            *byte = value(pair[0])? << 4 | value(pair[1])?;
        }
        Some(Self(bytes))
    }

    /// Hashes a stream in pieces of 64 KiB and counts its bytes.
    pub fn of_reader(mut reader: impl Read) -> io::Result<(Self, u64)> {
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut len = 0u64;
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            len += read as u64;
        }
        Ok((Self(*hasher.finalize().as_bytes()), len))
    }
```

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test hash`
Expected: 4 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add Cargo.toml Cargo.lock crates docs/crates.md
git commit -m "Workspace and the content hash"
```

---

### Task 2: `Layout`, the roots proven linkable

Builds `StorageLayout` of the design: the server serves nothing until the trees are proven to lie on one file system, and the proof is made by linking.

**Files:**
- Create: `crates/archive/src/layout.rs`, `crates/archive/tests/common/mod.rs`
- Modify: `crates/archive/src/lib.rs`
- Test: `crates/archive/tests/layout.rs`

**Interfaces:**
- Consumes: `ContentHash::to_hex`.
- Produces: `Layout::open(root: &Path) -> Result<Layout, LayoutError>`; `Layout::devices(&self) -> &Path`; `Layout::shared(&self) -> &Path`; `Layout::content_path(&self, &ContentHash) -> PathBuf`; `Layout::partial_path(&self, &ContentHash) -> PathBuf`; `Layout::shared_note_path(&self, &ContentHash) -> PathBuf`. `LayoutError` is `Debug + Display` with the variants `NotWritable { path: PathBuf, source: io::Error }` and `NotLinkable { from: PathBuf, to: PathBuf, source: io::Error }`.
- Produces for tests: `common::fresh_dir(name: &str) -> PathBuf`, an empty directory on disk below the build directory.

- [ ] **Step 1: The test helper and the skeleton**

`crates/archive/tests/common/mod.rs`:

```rust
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
```

`crates/archive/src/layout.rs`:

```rust
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::ContentHash;

/// The roots of the archive, proven to lie on one file system.
#[derive(Debug)]
pub struct Layout {
    contents: PathBuf,
    partial: PathBuf,
    devices: PathBuf,
    shared: PathBuf,
}

#[derive(Debug)]
pub enum LayoutError {
    NotWritable { path: PathBuf, source: io::Error },
    NotLinkable { from: PathBuf, to: PathBuf, source: io::Error },
}

impl Layout {
    pub fn open(_root: &Path) -> Result<Self, LayoutError> {
        todo!()
    }

    pub fn devices(&self) -> &Path {
        &self.devices
    }

    pub fn shared(&self) -> &Path {
        &self.shared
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
                 The whole archive directory must lie on one file system.",
                from.display(),
                to.display()
            ),
        }
    }
}

impl std::error::Error for LayoutError {}
```

In `crates/archive/src/lib.rs` add `mod layout;` and `pub use layout::{Layout, LayoutError};`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/layout.rs`:

```rust
mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use spiegelbild_archive::{ContentHash, Layout, LayoutError};

#[test]
fn opening_makes_the_roots_and_leaves_no_probe_behind() {
    let root = common::fresh_dir("layout-opens");
    let layout = Layout::open(&root).unwrap();

    assert_eq!(layout.devices(), root.join("devices"));
    assert_eq!(layout.shared(), root.join("shared"));
    for dir in ["devices", "shared", ".spiegelbild/contents", ".spiegelbild/partial"] {
        let dir = root.join(dir);
        assert!(dir.is_dir(), "{} is missing", dir.display());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "{} is not empty", dir.display());
    }
}

#[test]
fn opening_twice_is_harmless() {
    let root = common::fresh_dir("layout-twice");
    Layout::open(&root).unwrap();
    fs::write(root.join("shared/keep.txt"), b"x").unwrap();
    Layout::open(&root).unwrap();
    assert_eq!(fs::read(root.join("shared/keep.txt")).unwrap(), b"x");
}

#[test]
fn paths_of_a_content_are_computed_from_its_hash_alone() {
    let root = common::fresh_dir("layout-paths");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::from_bytes([0xab; 32]);
    let hex = "ab".repeat(32);

    assert_eq!(layout.content_path(&hash), root.join(format!(".spiegelbild/contents/ab/{hex}")));
    assert_eq!(layout.shared_note_path(&hash), root.join(format!(".spiegelbild/contents/ab/{hex}.shared")));
    assert_eq!(layout.partial_path(&hash), root.join(format!(".spiegelbild/partial/{hex}.part")));
}

#[test]
fn a_root_that_cannot_be_written_is_refused_in_plain_words() {
    let root = common::fresh_dir("layout-not-writable");
    let file = root.join("a-file");
    fs::write(&file, b"").unwrap();

    let error = Layout::open(&file).unwrap_err();
    assert!(matches!(error, LayoutError::NotWritable { .. }), "{error:?}");
    assert!(error.to_string().contains("a directory it may write"), "{error}");
}

#[test]
fn trees_on_two_file_systems_are_refused_by_trying_to_link() {
    // /dev/shm is a file system of its own on Linux; the build directory is on disk.
    let other = Path::new("/dev/shm");
    if !other.is_dir() {
        eprintln!("skipped: no /dev/shm on this machine");
        return;
    }
    let elsewhere = other.join(format!("spiegelbild-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&elsewhere);
    fs::create_dir_all(&elsewhere).unwrap();

    let root = common::fresh_dir("layout-two-file-systems");
    symlink(&elsewhere, root.join("shared")).unwrap();

    let result = Layout::open(&root);
    fs::remove_dir_all(&elsewhere).unwrap();

    let error = result.unwrap_err();
    assert!(matches!(error, LayoutError::NotLinkable { .. }), "{error:?}");
    assert!(error.to_string().contains("one file system"), "{error}");
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test layout`
Expected: 5 tests FAIL with `not yet implemented` (the last prints `skipped` and passes on a machine without `/dev/shm`).

- [ ] **Step 4: Implement `Layout::open`**

In `crates/archive/src/layout.rs` add `use std::fs;` and replace the body of `open`:

```rust
    /// Makes the roots below `root` and proves, by renaming and linking a
    /// probe file, that a partial upload can become a stored content and a
    /// stored content can be linked into both trees.
    pub fn open(root: &Path) -> Result<Self, LayoutError> {
        let layout = Self {
            contents: root.join(".spiegelbild").join("contents"),
            partial: root.join(".spiegelbild").join("partial"),
            devices: root.join("devices"),
            shared: root.join("shared"),
        };
        for dir in [&layout.contents, &layout.partial, &layout.devices, &layout.shared] {
            fs::create_dir_all(dir).map_err(|source| LayoutError::NotWritable {
                path: dir.clone(),
                source,
            })?;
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
            linkable(&layout.partial, &layout.contents, fs::hard_link(&in_partial, &in_contents))?;
            linkable(&layout.contents, &layout.devices, fs::hard_link(&in_contents, &in_devices))?;
            linkable(&layout.contents, &layout.shared, fs::hard_link(&in_contents, &in_shared))
        })();

        for probe in probes {
            let _ = fs::remove_file(probe);
        }
        proof.map(|()| layout)
    }
```

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test layout`
Expected: 5 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "Layout: the archive's roots, proven linkable at opening"
```

---

### Task 3: `ContentStore`, receive, resume, verify, store

Builds the disk part of `Receiver` and all of `ContentStore`: bytes go to the disk as they come, survive a break, and become a stored content only when complete, matching their hash and flushed.

**Files:**
- Create: `crates/archive/src/store.rs`
- Modify: `crates/archive/src/lib.rs`
- Test: `crates/archive/tests/store.rs`

**Interfaces:**
- Consumes: `Layout::content_path`, `Layout::partial_path`, `ContentHash`.
- Produces:
  - `ContentStore::new(layout: &Layout) -> ContentStore<'_>`
  - `ContentStore::contains(&self, &ContentHash) -> bool`
  - `ContentStore::received_len(&self, &ContentHash) -> u64` (bytes of a partial upload, 0 when there is none)
  - `ContentStore::receive(&self, hash: ContentHash, size: u64) -> Result<Receiving, ReceiveError>`
  - `Receiving::offset(&self) -> u64` (the first byte the server lacks)
  - `Receiving::write(&mut self, bytes: &[u8]) -> io::Result<()>`
  - `Receiving::finish(self) -> Result<(), FinishError>`
  - `ReceiveError`: `AlreadyStored`, `Busy`, `Io(io::Error)`; `FinishError`: `Incomplete { have: u64, want: u64 }`, `HashMismatch`, `Io(io::Error)`. Both are `Debug`.

- [ ] **Step 1: The skeleton**

`crates/archive/src/store.rs`:

```rust
use std::fs::File;
use std::io;
use std::path::PathBuf;

use crate::{ContentHash, Layout};

/// The stored contents and the partial uploads of an archive.
pub struct ContentStore<'a> {
    layout: &'a Layout,
}

/// A content being received. It holds the partial upload locked until it is
/// dropped, so that two senders of one content cannot damage it.
pub struct Receiving {
    file: File,
    hasher: blake3::Hasher,
    len: u64,
    size: u64,
    hash: ContentHash,
    partial: PathBuf,
    stored: PathBuf,
}

#[derive(Debug)]
pub enum ReceiveError {
    /// The content is stored; no byte of it is needed.
    AlreadyStored,
    /// Another sender is sending this content right now.
    Busy,
    Io(io::Error),
}

#[derive(Debug)]
pub enum FinishError {
    /// Fewer bytes than the content has; the partial upload is kept.
    Incomplete { have: u64, want: u64 },
    /// The bytes do not match the hash; the partial upload is discarded.
    HashMismatch,
    Io(io::Error),
}

impl<'a> ContentStore<'a> {
    pub fn new(layout: &'a Layout) -> Self {
        Self { layout }
    }

    pub fn contains(&self, _hash: &ContentHash) -> bool {
        todo!()
    }

    pub fn received_len(&self, _hash: &ContentHash) -> u64 {
        todo!()
    }

    pub fn receive(&self, _hash: ContentHash, _size: u64) -> Result<Receiving, ReceiveError> {
        todo!()
    }
}

impl Receiving {
    pub fn offset(&self) -> u64 {
        self.len
    }

    pub fn write(&mut self, _bytes: &[u8]) -> io::Result<()> {
        todo!()
    }

    pub fn finish(self) -> Result<(), FinishError> {
        todo!()
    }
}
```

In `crates/archive/src/lib.rs` add `mod store;` and `pub use store::{ContentStore, FinishError, ReceiveError, Receiving};`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/store.rs`:

```rust
mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;

use spiegelbild_archive::{ContentHash, ContentStore, FinishError, Layout, ReceiveError};

fn hash_of(bytes: &[u8]) -> ContentHash {
    ContentHash::of_reader(bytes).unwrap().0
}

#[test]
fn bytes_sent_in_pieces_become_one_stored_content() {
    let root = common::fresh_dir("store-whole");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![3u8; 150_000];
    let hash = hash_of(&bytes);

    assert!(!store.contains(&hash));
    let mut receiving = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(receiving.offset(), 0);
    for piece in bytes.chunks(40_000) {
        receiving.write(piece).unwrap();
    }
    receiving.finish().unwrap();

    assert!(store.contains(&hash));
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
    assert!(!layout.partial_path(&hash).exists(), "the partial upload is left behind");
    assert_eq!(store.received_len(&hash), 0);
}

#[test]
fn a_broken_transfer_goes_on_at_the_first_missing_byte() {
    let root = common::fresh_dir("store-resume");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let hash = hash_of(&bytes);

    let mut first = store.receive(hash, bytes.len() as u64).unwrap();
    first.write(&bytes[..60_000]).unwrap();
    drop(first); // the connection broke

    assert!(!store.contains(&hash));
    assert_eq!(store.received_len(&hash), 60_000);

    let mut second = store.receive(hash, bytes.len() as u64).unwrap();
    assert_eq!(second.offset(), 60_000);
    second.write(&bytes[60_000..]).unwrap();
    second.finish().unwrap();

    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), bytes);
}

#[test]
fn finishing_too_early_keeps_what_was_received() {
    let root = common::fresh_dir("store-incomplete");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let bytes = vec![9u8; 1000];
    let hash = hash_of(&bytes);

    let mut receiving = store.receive(hash, 1000).unwrap();
    receiving.write(&bytes[..400]).unwrap();
    let error = receiving.finish().unwrap_err();

    assert!(matches!(error, FinishError::Incomplete { have: 400, want: 1000 }), "{error:?}");
    assert!(!store.contains(&hash));
    assert_eq!(store.received_len(&hash), 400);
}

#[test]
fn bytes_that_do_not_match_the_hash_are_discarded_and_never_stored() {
    let root = common::fresh_dir("store-mismatch");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"the bytes the device announced");

    let wrong = b"the bytes the device sent     ";
    let mut receiving = store.receive(hash, wrong.len() as u64).unwrap();
    receiving.write(wrong).unwrap();
    let error = receiving.finish().unwrap_err();

    assert!(matches!(error, FinishError::HashMismatch), "{error:?}");
    assert!(!store.contains(&hash));
    assert_eq!(store.received_len(&hash), 0, "the wrong bytes are kept for the next try");
}

#[test]
fn more_bytes_than_announced_are_refused() {
    let root = common::fresh_dir("store-too-many");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"abc");

    let mut receiving = store.receive(hash, 3).unwrap();
    receiving.write(b"ab").unwrap();
    assert!(receiving.write(b"cd").is_err());
    assert_eq!(receiving.offset(), 2, "refused bytes must not count");
}

#[test]
fn a_stored_content_is_not_received_again_and_keeps_its_file() {
    let root = common::fresh_dir("store-again");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"once");

    let mut receiving = store.receive(hash, 4).unwrap();
    receiving.write(b"once").unwrap();
    receiving.finish().unwrap();
    let inode = fs::metadata(layout.content_path(&hash)).unwrap().ino();

    assert!(matches!(store.receive(hash, 4), Err(ReceiveError::AlreadyStored)));
    assert_eq!(fs::metadata(layout.content_path(&hash)).unwrap().ino(), inode);
}

#[test]
fn a_second_sender_of_one_content_is_told_to_wait() {
    let root = common::fresh_dir("store-busy");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"both at once");

    let first = store.receive(hash, 12).unwrap();
    assert!(matches!(store.receive(hash, 12), Err(ReceiveError::Busy)));
    drop(first);
    assert!(store.receive(hash, 12).is_ok());
}

#[test]
fn a_partial_upload_longer_than_the_content_starts_again() {
    let root = common::fresh_dir("store-overlong");
    let layout = Layout::open(&root).unwrap();
    let store = ContentStore::new(&layout);
    let hash = hash_of(b"short");
    fs::write(layout.partial_path(&hash), b"far too many bytes").unwrap();

    let mut receiving = store.receive(hash, 5).unwrap();
    assert_eq!(receiving.offset(), 0);
    receiving.write(b"short").unwrap();
    receiving.finish().unwrap();
    assert_eq!(fs::read(layout.content_path(&hash)).unwrap(), b"short");
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test store`
Expected: 8 tests FAIL with `not yet implemented`.

- [ ] **Step 4: Implement**

In `crates/archive/src/store.rs` replace the imports and the five `todo!()` bodies:

```rust
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
```

```rust
    pub fn contains(&self, hash: &ContentHash) -> bool {
        self.layout.content_path(hash).is_file()
    }

    pub fn received_len(&self, hash: &ContentHash) -> u64 {
        fs::metadata(self.layout.partial_path(hash)).map_or(0, |partial| partial.len())
    }

    /// Opens the partial upload of a content of `size` bytes, hashes what it
    /// already holds, and stands at the first byte that is missing.
    pub fn receive(&self, hash: ContentHash, size: u64) -> Result<Receiving, ReceiveError> {
        if self.contains(&hash) {
            return Err(ReceiveError::AlreadyStored);
        }
        let partial = self.layout.partial_path(&hash);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&partial)
            .map_err(ReceiveError::Io)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(ReceiveError::Busy),
            Err(TryLockError::Error(error)) => return Err(ReceiveError::Io(error)),
        }
        // The content may have been stored between the first look and the lock.
        if self.contains(&hash) {
            let _ = fs::remove_file(&partial);
            return Err(ReceiveError::AlreadyStored);
        }

        let mut hasher = blake3::Hasher::new();
        let mut len = 0u64;
        if file.metadata().map_err(ReceiveError::Io)?.len() > size {
            file.set_len(0).map_err(ReceiveError::Io)?;
        } else {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let read = file.read(&mut buffer).map_err(ReceiveError::Io)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                len += read as u64;
            }
        }
        file.seek(SeekFrom::Start(len)).map_err(ReceiveError::Io)?;

        Ok(Receiving {
            file,
            hasher,
            len,
            size,
            hash,
            partial,
            stored: self.layout.content_path(&hash),
        })
    }
```

```rust
    /// Appends bytes to the partial upload and to the running hash.
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.len + bytes.len() as u64 > self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more bytes than the content was announced with",
            ));
        }
        self.file.write_all(bytes)?;
        self.hasher.update(bytes);
        self.len += bytes.len() as u64;
        Ok(())
    }

    /// Stores the content when it is complete and matches its hash: flushed
    /// to the disk first, then linked under its hash, never written again.
    pub fn finish(self) -> Result<(), FinishError> {
        if self.len != self.size {
            return Err(FinishError::Incomplete {
                have: self.len,
                want: self.size,
            });
        }
        if self.hasher.finalize().as_bytes() != self.hash.as_bytes() {
            fs::remove_file(&self.partial).map_err(FinishError::Io)?;
            return Err(FinishError::HashMismatch);
        }
        self.file.sync_all().map_err(FinishError::Io)?;

        let dir = self.stored.parent().expect("a content path has a parent");
        fs::create_dir_all(dir).map_err(FinishError::Io)?;
        match fs::hard_link(&self.partial, &self.stored) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(FinishError::Io(error)),
        }
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(FinishError::Io)?;
        if let Some(parent) = dir.parent() {
            File::open(parent)
                .and_then(|parent| parent.sync_all())
                .map_err(FinishError::Io)?;
        }
        fs::remove_file(&self.partial).map_err(FinishError::Io)
    }
```

The stored content is made with `hard_link`, not `rename`: `hard_link` fails where the content exists, so a stored content's file is never replaced by another file with the same bytes.

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test store`
Expected: 8 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "ContentStore: receive, resume, verify and store a content"
```

---

### Task 4: Names a device sends

A device names its album and its file. Nothing it names may place an entry outside its tree.

**Files:**
- Create: `crates/archive/src/names.rs`
- Modify: `crates/archive/src/lib.rs`
- Test: unit tests in `crates/archive/src/names.rs`

**Interfaces:**
- Consumes: `ContentHash::to_hex`.
- Produces (crate-internal, `pub(crate)`):
  - `clean_component(raw: &str) -> String`: one file name that is safe as a path component
  - `clean_relative(raw: &str) -> PathBuf`: a relative path of cleaned components, never empty
  - `with_hash_suffix(name: &str, hash: &ContentHash) -> String`

- [ ] **Step 1: The skeleton with its failing tests**

`crates/archive/src/names.rs`:

```rust
use std::path::PathBuf;

use crate::ContentHash;

/// Turns what a device calls a file, a person or a device into one path
/// component: no separator, no control character, no leading dot, not empty.
pub(crate) fn clean_component(_raw: &str) -> String {
    todo!()
}

/// Turns what a device calls an album into a relative path of cleaned
/// components. It never leaves the directory it is joined to.
pub(crate) fn clean_relative(_raw: &str) -> PathBuf {
    todo!()
}

/// The name for a second content with a taken name: `~` and the first eight
/// hex digits of the hash, before the extension.
pub(crate) fn with_hash_suffix(_name: &str, _hash: &ContentHash) -> String {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Component, Path};

    #[test]
    fn an_ordinary_name_is_kept() {
        assert_eq!(clean_component("IMG_20261224_101500.jpg"), "IMG_20261224_101500.jpg");
        assert_eq!(clean_component("Übung 1 (Kopie).jpeg"), "Übung 1 (Kopie).jpeg");
    }

    #[test]
    fn separators_and_control_characters_become_underscores() {
        assert_eq!(clean_component("a/b\\c"), "a_b_c");
        assert_eq!(clean_component("a\0b\nc"), "a_b_c");
    }

    #[test]
    fn names_that_would_hide_or_climb_are_defused() {
        assert_eq!(clean_component(".."), "_..");
        assert_eq!(clean_component("."), "_.");
        assert_eq!(clean_component(".hidden"), "_.hidden");
        assert_eq!(clean_component(""), "_");
        assert_eq!(clean_component("   "), "_");
    }

    #[test]
    fn an_album_keeps_its_levels_and_cannot_leave_its_tree() {
        assert_eq!(clean_relative("DCIM/Camera"), Path::new("DCIM/Camera"));
        assert_eq!(clean_relative("/DCIM//Camera/"), Path::new("DCIM/Camera"));
        assert_eq!(clean_relative(""), Path::new("_"));
        for hostile in ["../../etc", "/etc/passwd", "a/../../b", "./.."] {
            let cleaned = clean_relative(hostile);
            assert!(
                cleaned.components().all(|part| matches!(part, Component::Normal(_))),
                "{hostile} became {}",
                cleaned.display()
            );
        }
    }

    #[test]
    fn the_hash_suffix_stands_before_the_extension() {
        let hash = ContentHash::from_bytes([0x1a; 32]);
        assert_eq!(with_hash_suffix("IMG_1.jpg", &hash), "IMG_1~1a1a1a1a.jpg");
        assert_eq!(with_hash_suffix("archive.tar.gz", &hash), "archive.tar~1a1a1a1a.gz");
        assert_eq!(with_hash_suffix("README", &hash), "README~1a1a1a1a");
        assert_eq!(with_hash_suffix("_.hidden", &hash), "_~1a1a1a1a.hidden");
    }
}
```

In `crates/archive/src/lib.rs` add `mod names;`.

- [ ] **Step 2: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --lib names`
Expected: 5 tests FAIL with `not yet implemented`. (Clippy would call the three functions unused; that is repaired by the next task, so run the clippy gate only in Step 5 with the allowance named there.)

- [ ] **Step 3: Implement**

Replace the three bodies:

```rust
pub(crate) fn clean_component(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c == '/' || c == '\\' || c.is_control() { '_' } else { c })
        .collect();
    if cleaned.is_empty() {
        "_".to_string()
    } else if cleaned.starts_with('.') {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

pub(crate) fn clean_relative(raw: &str) -> PathBuf {
    let path: PathBuf = raw
        .split('/')
        .filter(|part| !part.trim().is_empty())
        .map(clean_component)
        .collect();
    if path.as_os_str().is_empty() {
        PathBuf::from("_")
    } else {
        path
    }
}

pub(crate) fn with_hash_suffix(name: &str, hash: &ContentHash) -> String {
    let hex = hash.to_hex();
    let suffix = &hex[..8];
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{}~{suffix}{}", &name[..dot], &name[dot..]),
        _ => format!("{name}~{suffix}"),
    }
}
```

- [ ] **Step 4: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --lib names`
Expected: 5 passed.

- [ ] **Step 5: Gates and commit**

The functions have no caller until Task 5. Put `#![allow(dead_code)] // used from Task 5 on` as the first line of `crates/archive/src/names.rs`; Task 5 removes it.

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "Names a device sends are cleaned into safe path components"
```

---

### Task 5: `DeviceTree`, a hard link in the sender's tree

**Files:**
- Create: `crates/archive/src/links.rs`, `crates/archive/src/device_tree.rs`
- Modify: `crates/archive/src/lib.rs`, `crates/archive/src/names.rs` (remove the `#![allow(dead_code)]` line)
- Test: `crates/archive/tests/device_tree.rs`

**Interfaces:**
- Consumes: `Layout::devices`, `Layout::content_path`, `names::{clean_component, clean_relative, with_hash_suffix}`.
- Produces:
  - `DeviceId::new(person: &str, device: &str) -> DeviceId` (both cleaned), `DeviceId::person(&self) -> &str`, `DeviceId::device(&self) -> &str`
  - `link_device_entry(layout: &Layout, device: &DeviceId, album: &str, name: &str, hash: &ContentHash) -> io::Result<PathBuf>`: the path of the entry. `io::ErrorKind::NotFound` when the content is not stored.
  - crate-internal in `links.rs`: `create_dirs(base: &Path, relative: &Path) -> io::Result<PathBuf>`, `link_under_name(content: &Path, dir: &Path, name: &str, hash: &ContentHash) -> io::Result<PathBuf>`, `link_at(content: &Path, path: &Path) -> io::Result<bool>` (`Ok(true)`: the path is a link to the content, made now or before; `Ok(false)`: the path is taken by something else), `sync_dir(dir: &Path) -> io::Result<()>`

- [ ] **Step 1: The skeleton**

`crates/archive/src/links.rs`:

```rust
use std::io;
use std::path::{Path, PathBuf};

use crate::ContentHash;

/// Flushes a directory, so that an entry made in it survives a crash.
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    todo!()
}

/// Makes the directories of `relative` below `base` that are missing, each
/// flushed into its parent, and returns the full path.
pub(crate) fn create_dirs(_base: &Path, _relative: &Path) -> io::Result<PathBuf> {
    todo!()
}

/// Makes `path` a hard link to `content`. `Ok(true)`: it is one, made now or
/// earlier. `Ok(false)`: the path is taken by something else, which stays.
pub(crate) fn link_at(_content: &Path, _path: &Path) -> io::Result<bool> {
    todo!()
}

/// Links `content` into `dir` under `name`, or, where another content holds
/// that name, under the name with the hash suffix. Nothing is replaced.
pub(crate) fn link_under_name(
    _content: &Path,
    _dir: &Path,
    _name: &str,
    _hash: &ContentHash,
) -> io::Result<PathBuf> {
    todo!()
}
```

`crates/archive/src/device_tree.rs`:

```rust
use std::io;
use std::path::PathBuf;

use crate::names::clean_component;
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
    _layout: &Layout,
    _device: &DeviceId,
    _album: &str,
    _name: &str,
    _hash: &ContentHash,
) -> io::Result<PathBuf> {
    todo!()
}
```

In `crates/archive/src/lib.rs` add `mod device_tree;`, `mod links;` and `pub use device_tree::{DeviceId, link_device_entry};`. Remove `#![allow(dead_code)]` from `names.rs`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/device_tree.rs`:

```rust
mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, DeviceId, Layout, link_device_entry};

fn store(layout: &Layout, bytes: &[u8]) -> ContentHash {
    let hash = ContentHash::of_reader(bytes).unwrap().0;
    let mut receiving = ContentStore::new(layout).receive(hash, bytes.len() as u64).unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    hash
}

fn same_file(a: &Path, b: &Path) -> bool {
    let (a, b) = (fs::metadata(a).unwrap(), fs::metadata(b).unwrap());
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[test]
fn an_entry_is_a_hard_link_under_person_device_album_and_name() {
    let root = common::fresh_dir("device-entry");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let entry = link_device_entry(&layout, &pixel, "DCIM/Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(entry, root.join("devices/christoph/pixel-9/DCIM/Camera/IMG_1.jpg"));
    assert!(same_file(&entry, &layout.content_path(&hash)), "the entry holds bytes of its own");
}

#[test]
fn offering_the_same_picture_again_changes_nothing() {
    let root = common::fresh_dir("device-again");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &hash).unwrap();

    assert_eq!(first, second);
    assert_eq!(fs::read_dir(first.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn a_taken_name_gets_a_second_entry_and_the_first_stays() {
    let root = common::fresh_dir("device-taken");
    let layout = Layout::open(&root).unwrap();
    let original = store(&layout, b"the picture as taken");
    let edited = store(&layout, b"the picture after editing");
    let pixel = DeviceId::new("christoph", "pixel-9");

    let first = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &original).unwrap();
    let second = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &edited).unwrap();
    let again = link_device_entry(&layout, &pixel, "Camera", "IMG_1.jpg", &edited).unwrap();

    let suffix = &edited.to_hex()[..8];
    assert_eq!(second, first.with_file_name(format!("IMG_1~{suffix}.jpg")));
    assert_eq!(again, second);
    assert_eq!(fs::read(&first).unwrap(), b"the picture as taken");
    assert_eq!(fs::read(&second).unwrap(), b"the picture after editing");
}

#[test]
fn two_devices_with_one_content_each_have_their_own_link_to_one_file() {
    let root = common::fresh_dir("device-two");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"sent on by messenger");

    let a = link_device_entry(&layout, &DeviceId::new("christoph", "pixel-9"), "Camera", "a.jpg", &hash).unwrap();
    let b = link_device_entry(&layout, &DeviceId::new("anna", "iphone"), "WhatsApp", "b.jpg", &hash).unwrap();

    assert_ne!(a, b);
    assert!(same_file(&a, &b));
    assert_eq!(fs::metadata(&a).unwrap().nlink(), 3, "the content and one link per device");
}

#[test]
fn nothing_a_device_names_places_an_entry_outside_its_tree() {
    let root = common::fresh_dir("device-escape");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let hostile = DeviceId::new("../../..", "..");
    let tree = root.join("devices").join(hostile.person()).join(hostile.device());

    for (album, name) in [("../../../shared", "x.jpg"), ("/etc", "passwd"), ("Camera", "../../x.jpg"), ("", "..")] {
        let entry = link_device_entry(&layout, &hostile, album, name, &hash).unwrap();
        let entry = entry.canonicalize().unwrap();
        assert!(
            entry.starts_with(tree.canonicalize().unwrap()),
            "album {album:?}, name {name:?} landed at {}",
            entry.display()
        );
    }
    assert_eq!(fs::read_dir(root.join("shared")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(root.join("devices")).unwrap().count(), 1);
}

#[test]
fn a_content_that_is_not_stored_gets_no_entry() {
    let root = common::fresh_dir("device-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error = link_device_entry(&layout, &DeviceId::new("p", "d"), "Camera", "x.jpg", &hash).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test device_tree`
Expected: 6 tests FAIL with `not yet implemented`.

- [ ] **Step 4: Implement**

`crates/archive/src/links.rs`, imports and bodies:

```rust
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::ContentHash;
use crate::names::with_hash_suffix;

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub(crate) fn create_dirs(base: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut dir = base.to_path_buf();
    for part in relative.components() {
        let parent = dir.clone();
        dir.push(part);
        match fs::create_dir(&dir) {
            Ok(()) => sync_dir(&parent)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Ok(dir)
}

pub(crate) fn link_at(content: &Path, path: &Path) -> io::Result<bool> {
    match fs::hard_link(content, path) {
        Ok(()) => {
            sync_dir(path.parent().expect("an entry has a directory"))?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let (there, wanted) = (fs::symlink_metadata(path)?, fs::metadata(content)?);
            Ok(there.dev() == wanted.dev() && there.ino() == wanted.ino())
        }
        Err(error) => Err(error),
    }
}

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
        format!("{name} and its name with the hash suffix are both taken in {}", dir.display()),
    ))
}
```

`crates/archive/src/device_tree.rs`, the body of `link_device_entry` (extend the imports with `use crate::links::{create_dirs, link_under_name};`, `use crate::names::clean_relative;` and `use std::path::Path;`):

```rust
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
```

A content that is not stored makes `hard_link` fail with `NotFound`, which is returned as it is.

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test device_tree`
Expected: 6 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "DeviceTree: a hard link in the tree of the device that sent a picture"
```

---

### Task 6: The capture month

Builds `CaptureTime`: the month a picture was taken, from the metadata in its own bytes where it has one, otherwise from a date in its file name (`IMG_20261224_101500.jpg`, `Screenshot_2026-12-24-10-15-00.png`), otherwise from the time the device reported. A picture passed on by a messenger has no metadata and a reported time of the day it arrived; its name often still holds the day it was sent. Read here: EXIF in JPEG and the movie header of MP4 and MOV. Every other format (HEIC among them) falls back to its name and the reported time; reading more formats is a later change.

**Files:**
- Create: `crates/archive/src/capture.rs`
- Modify: `crates/archive/src/lib.rs`
- Test: `crates/archive/tests/capture.rs`

**Interfaces:**
- Produces:
  - `YearMonth { pub year: i32, pub month: u8 }`, `Clone, Copy, Debug, PartialEq, Eq`
  - `YearMonth::from_unix(seconds: i64) -> YearMonth` (UTC)
  - `read_capture_month(file: &mut (impl Read + Seek)) -> Option<YearMonth>`
  - `name_capture_month(name: &str) -> Option<YearMonth>`
  - `capture_month(path: &Path, name: &str, reported_unix: i64) -> YearMonth`

- [ ] **Step 1: The skeleton**

`crates/archive/src/capture.rs`:

```rust
use std::io::{Read, Seek};
use std::path::Path;

/// A month of a year, as the shared tree orders pictures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YearMonth {
    pub year: i32,
    pub month: u8,
}

impl YearMonth {
    /// The month, in UTC, of a time in seconds since 1970.
    pub fn from_unix(_seconds: i64) -> Self {
        todo!()
    }
}

/// The month a picture or video was taken, from its own metadata, reading
/// only the parts of the file that hold it.
pub fn read_capture_month(_file: &mut (impl Read + Seek)) -> Option<YearMonth> {
    todo!()
}

/// The month a file name tells, where it holds a date: eight digits
/// `YYYYMMDD` at the start of a run of digits, or `YYYY-MM-DD` with `-`,
/// `_` or `.` between.
pub fn name_capture_month(_name: &str) -> Option<YearMonth> {
    todo!()
}

/// The month a stored content stands under: from its metadata, or else from
/// a date in its name, or else from the time a device reported for it.
pub fn capture_month(_path: &Path, _name: &str, _reported_unix: i64) -> YearMonth {
    todo!()
}
```

In `crates/archive/src/lib.rs` add `mod capture;` and `pub use capture::{YearMonth, capture_month, name_capture_month, read_capture_month};`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/capture.rs`:

```rust
mod common;

use std::fs;
use std::io::Cursor;

use spiegelbild_archive::{YearMonth, capture_month, name_capture_month, read_capture_month};

fn ym(year: i32, month: u8) -> YearMonth {
    YearMonth { year, month }
}

/// A JPEG with an EXIF block. `original` is DateTimeOriginal in the Exif
/// directory, `changed` is DateTime in the first directory.
fn jpeg(little_endian: bool, original: Option<&str>, changed: Option<&str>) -> Vec<u8> {
    let u16b = |v: u16| if little_endian { v.to_le_bytes() } else { v.to_be_bytes() };
    let u32b = |v: u32| if little_endian { v.to_le_bytes() } else { v.to_be_bytes() };
    let entry = |tag: u16, kind: u16, count: u32, value: u32| {
        let mut e = Vec::new();
        e.extend(u16b(tag));
        e.extend(u16b(kind));
        e.extend(u32b(count));
        e.extend(u32b(value));
        e
    };
    let text = |s: &str| {
        let mut t = s.as_bytes().to_vec();
        t.push(0);
        t
    };

    // Layout of the TIFF block: header (8), first directory, Exif directory, texts.
    let first_entries = 1 + changed.is_some() as u32;
    let first_len = 2 + 12 * first_entries + 4;
    let exif_at = 8 + first_len;
    let exif_len = 2 + 12 * original.is_some() as u32 + 4;
    let original_at = exif_at + exif_len;
    let changed_at = original_at + 20 * original.is_some() as u32;

    let mut tiff = Vec::new();
    tiff.extend(if little_endian { b"II" } else { b"MM" });
    tiff.extend(u16b(42));
    tiff.extend(u32b(8));
    tiff.extend(u16b(first_entries as u16));
    if changed.is_some() {
        tiff.extend(entry(0x0132, 2, 20, changed_at));
    }
    tiff.extend(entry(0x8769, 4, 1, exif_at));
    tiff.extend(u32b(0));
    tiff.extend(u16b(original.is_some() as u16));
    if original.is_some() {
        tiff.extend(entry(0x9003, 2, 20, original_at));
    }
    tiff.extend(u32b(0));
    if let Some(original) = original {
        tiff.extend(text(original));
    }
    if let Some(changed) = changed {
        tiff.extend(text(changed));
    }

    let mut file = vec![0xFF, 0xD8];
    // An APP0 block first, as cameras write it.
    file.extend([0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00]);
    file.extend([0xFF, 0xE1]);
    file.extend(((2 + 6 + tiff.len()) as u16).to_be_bytes());
    file.extend(b"Exif\0\0");
    file.extend(tiff);
    file.extend([0xFF, 0xDA, 0x00, 0x02, 0x12, 0x34, 0xFF, 0xD9]);
    file
}

fn boxed(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    b.extend(kind);
    b.extend(body);
    b
}

/// An MP4 whose movie header says it was made `created` seconds after 1904.
fn mp4(created: u64, version: u8, moov_last: bool) -> Vec<u8> {
    let mut mvhd = vec![version, 0, 0, 0];
    if version == 1 {
        mvhd.extend(created.to_be_bytes());
    } else {
        mvhd.extend((created as u32).to_be_bytes());
    }
    mvhd.extend([0u8; 16]);
    let moov = boxed(b"moov", &[boxed(b"udta", b"xx"), boxed(b"mvhd", &mvhd)].concat());
    let mdat = boxed(b"mdat", &[0xAB; 5000]);
    let ftyp = boxed(b"ftyp", b"isom\0\0\0\0isom");
    if moov_last { [ftyp, mdat, moov].concat() } else { [ftyp, moov, mdat].concat() }
}

const SECONDS_1904_TO_1970: u64 = 2_082_844_800;

#[test]
fn unix_times_fall_into_the_right_month() {
    assert_eq!(YearMonth::from_unix(0), ym(1970, 1));
    assert_eq!(YearMonth::from_unix(-1), ym(1969, 12));
    assert_eq!(YearMonth::from_unix(951_782_400), ym(2000, 2)); // 29 February 2000
    assert_eq!(YearMonth::from_unix(951_868_800), ym(2000, 3));
    assert_eq!(YearMonth::from_unix(1_798_761_599), ym(2026, 12));
    assert_eq!(YearMonth::from_unix(1_798_761_600), ym(2027, 1));
}

#[test]
fn a_jpeg_tells_when_it_was_taken_in_either_byte_order() {
    for little_endian in [true, false] {
        let file = jpeg(little_endian, Some("2019:07:04 12:00:00"), Some("2024:01:01 00:00:00"));
        assert_eq!(read_capture_month(&mut Cursor::new(file)), Some(ym(2019, 7)));
    }
}

#[test]
fn a_jpeg_without_the_time_it_was_taken_tells_when_it_was_changed() {
    let file = jpeg(true, None, Some("2021:11:30 08:15:00"));
    assert_eq!(read_capture_month(&mut Cursor::new(file)), Some(ym(2021, 11)));
}

#[test]
fn dates_nobody_believes_are_not_read() {
    for date in ["0000:00:00 00:00:00", "2019:13:01 00:00:00", "1875:05:01 00:00:00", "    :  :     :  :  "] {
        let file = jpeg(true, Some(date), None);
        assert_eq!(read_capture_month(&mut Cursor::new(file)), None, "{date}");
    }
}

#[test]
fn a_video_tells_when_it_was_made_wherever_its_header_stands() {
    let created = SECONDS_1904_TO_1970 + 1_798_761_599; // December 2026
    for (version, moov_last) in [(0, false), (0, true), (1, false), (1, true)] {
        let file = mp4(created, version, moov_last);
        assert_eq!(
            read_capture_month(&mut Cursor::new(file)),
            Some(ym(2026, 12)),
            "version {version}, moov last {moov_last}"
        );
    }
}

#[test]
fn a_video_without_a_time_tells_nothing() {
    assert_eq!(read_capture_month(&mut Cursor::new(mp4(0, 0, false))), None);
}

#[test]
fn damaged_and_foreign_files_tell_nothing_and_do_not_panic() {
    let good_jpeg = jpeg(true, Some("2019:07:04 12:00:00"), None);
    let good_mp4 = mp4(SECONDS_1904_TO_1970 + 1_000_000_000, 0, true);
    for cut in 0..good_jpeg.len() {
        let _ = read_capture_month(&mut Cursor::new(&good_jpeg[..cut]));
    }
    for cut in (0..good_mp4.len()).step_by(7) {
        let _ = read_capture_month(&mut Cursor::new(&good_mp4[..cut]));
    }
    // A box that claims to be larger than the file, and one of size zero inside moov.
    let mut lying = boxed(b"ftyp", b"isom");
    lying.extend([0xFF, 0xFF, 0xFF, 0xFF]);
    lying.extend(b"moov");
    assert_eq!(read_capture_month(&mut Cursor::new(lying)), None);
    assert_eq!(read_capture_month(&mut Cursor::new(b"\x89PNG\r\n\x1a\n rest".to_vec())), None);
    assert_eq!(read_capture_month(&mut Cursor::new(Vec::new())), None);
}

#[test]
fn a_name_with_a_date_in_it_tells_the_month() {
    for (name, expected) in [
        ("IMG_20190704_120000.jpg", Some(ym(2019, 7))),
        ("PXL_20261224_101500123.mp4", Some(ym(2026, 12))),
        ("IMG-20240501-WA0001.jpg", Some(ym(2024, 5))),
        ("20210315142233.jpg", Some(ym(2021, 3))),
        ("Screenshot_2023-02-28-08-00-00.png", Some(ym(2023, 2))),
        ("signal-2022-11-05-19-30-00-123.jpg", Some(ym(2022, 11))),
        ("scan 2018.06.30.jpg", Some(ym(2018, 6))),
        ("Übung_20190704.jpg", Some(ym(2019, 7))),
        ("IMG_1.jpg", None),
        ("1798761599000.jpg", None),       // a time in milliseconds
        ("DSC01234567.jpg", None),         // a counter
        ("IMG_20191304_120000.jpg", None), // month 13
        ("IMG_20190732_120000.jpg", None), // day 32
        ("IMG_18750704.jpg", None),        // before any phone
        ("2019-7-4.jpg", None),
        ("2019-07.jpg", None),
        ("", None),
    ] {
        assert_eq!(name_capture_month(name), expected, "{name}");
    }
}

#[test]
fn metadata_comes_before_the_name_and_the_name_before_the_reported_time() {
    let dir = common::fresh_dir("capture-order");
    let with = dir.join("with");
    let without = dir.join("without");
    fs::write(&with, jpeg(true, Some("2019:07:04 12:00:00"), None)).unwrap();
    fs::write(&without, b"\x89PNG no metadata here").unwrap();
    let reported = 1_798_761_600; // January 2027

    assert_eq!(capture_month(&with, "IMG_20200101_000000.jpg", reported), ym(2019, 7));
    assert_eq!(capture_month(&without, "IMG-20240501-WA0001.jpg", reported), ym(2024, 5));
    assert_eq!(capture_month(&without, "IMG_1.png", reported), ym(2027, 1));
    assert_eq!(capture_month(&dir.join("missing"), "x.jpg", 0), ym(1970, 1));
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test capture`
Expected: 9 tests FAIL with `not yet implemented`.

- [ ] **Step 4: Implement**

Replace `crates/archive/src/capture.rs` below the `YearMonth` struct (and its imports) with:

```rust
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
```

```rust
impl YearMonth {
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
        let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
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

pub fn capture_month(path: &Path, name: &str, reported_unix: i64) -> YearMonth {
    File::open(path)
        .ok()
        .and_then(|mut file| read_capture_month(&mut file))
        .or_else(|| name_capture_month(name))
        .unwrap_or_else(|| YearMonth::from_unix(reported_unix))
}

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
        std::str::from_utf8(&bytes[start..start + len]).ok()?.parse().ok()
    };
    let date = |year: (usize, usize), month: (usize, usize), day: (usize, usize)| {
        let (year, month, day) = (number(year.0, year.1)?, number(month.0, month.1)?, number(day.0, day.1)?);
        if !(1..=31).contains(&day) {
            return None;
        }
        YearMonth { year: year as i32, month: month as u8 }.believable()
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
        if shaped { date((start, 4), month, day) } else { None }
    })
}

/// Walks the blocks of a JPEG up to the picture data and reads the EXIF block.
fn jpeg_month(head: &[u8]) -> Option<YearMonth> {
    let mut at = 2;
    loop {
        let block = head.get(at..at.checked_add(4)?)?;
        if block[0] != 0xFF || block[1] == 0xDA || block[1] == 0xD9 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([block[2], block[3]]));
        if len < 2 {
            return None;
        }
        let body = head.get(at + 4..at + 2 + len)?;
        if block[1] == 0xE1 && body.starts_with(b"Exif\0\0") {
            return tiff_month(&body[6..]);
        }
        at += 2 + len;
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
        Some(if little_endian { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
    };
    let u32_at = |at: usize| -> Option<usize> {
        let b = tiff.get(at..at.checked_add(4)?)?;
        let bytes = [b[0], b[1], b[2], b[3]];
        Some((if little_endian { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }) as usize)
    };
    // The place of the entry with `tag` in the directory at `directory`.
    let entry = |directory: usize, tag: u16| -> Option<usize> {
        let count = usize::from(u16_at(directory)?);
        (0..count)
            .map(|i| directory + 2 + i * 12)
            .find(|&at| u16_at(at) == Some(tag))
    };
    let date_of = |entry: usize| -> Option<YearMonth> {
        let at = u32_at(entry + 8)?;
        exif_date(tiff.get(at..at.checked_add(19)?)?)
    };

    if u16_at(2)? != 42 {
        return None;
    }
    let first = u32_at(4)?;
    let original = entry(first, 0x8769)
        .and_then(|pointer| u32_at(pointer + 8))
        .and_then(|exif| entry(exif, 0x9003))
        .and_then(date_of);
    original.or_else(|| entry(first, 0x0132).and_then(date_of))
}

/// Reads year and month from `YYYY:MM:DD HH:MM:SS`.
fn exif_date(text: &[u8]) -> Option<YearMonth> {
    let text = std::str::from_utf8(text).ok()?;
    if text.as_bytes()[4] != b':' {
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
    let unix = i64::try_from(created).ok()?.checked_sub(SECONDS_1904_TO_1970)?;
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
```

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test capture`
Expected: 9 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "CaptureTime: the month a picture was taken, from metadata, its name or the reported time"
```

---

### Task 7: `SharedTree`, one hard link per content

**Files:**
- Create: `crates/archive/src/shared_tree.rs`
- Modify: `crates/archive/src/lib.rs`
- Test: `crates/archive/tests/shared_tree.rs`

**Interfaces:**
- Consumes: `Layout::{shared, content_path, shared_note_path}`, `links::{create_dirs, link_at, sync_dir}`, `names::{clean_component, with_hash_suffix}`, `YearMonth`.
- Produces: `link_shared_entry(layout: &Layout, hash: &ContentHash, name: &str, month: YearMonth) -> io::Result<PathBuf>`: the path of the content's one entry. `NotFound` when the content is not stored. The first call decides the place; every later call returns the same path, whatever name and month it is given.

How one content keeps one entry without a search: the place is written into the note `<hash>.shared` beside the stored content before the link is made. A later call reads the note. The note can be built again from the trees (a link in `shared/` to the content's file), so the trees stay the truth (ARCH_P3). The content's file is locked for the length of the call, so that two devices that send one content at once agree on one place.

- [ ] **Step 1: The skeleton**

`crates/archive/src/shared_tree.rs`:

```rust
use std::io;
use std::path::PathBuf;

use crate::{ContentHash, Layout, YearMonth};

/// Gives a stored content its one entry in the shared tree, under the year
/// and month it was taken, or returns the entry it already has.
pub fn link_shared_entry(
    _layout: &Layout,
    _hash: &ContentHash,
    _name: &str,
    _month: YearMonth,
) -> io::Result<PathBuf> {
    todo!()
}
```

In `crates/archive/src/lib.rs` add `mod shared_tree;` and `pub use shared_tree::link_shared_entry;`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/shared_tree.rs`:

```rust
mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, Layout, YearMonth, link_shared_entry};

fn store(layout: &Layout, bytes: &[u8]) -> ContentHash {
    let hash = ContentHash::of_reader(bytes).unwrap().0;
    let mut receiving = ContentStore::new(layout).receive(hash, bytes.len() as u64).unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    hash
}

fn files_below(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                found.push(path.strip_prefix(dir).unwrap().to_str().unwrap().to_string());
            }
        }
    }
    found.sort();
    found
}

const JULY_2019: YearMonth = YearMonth { year: 2019, month: 7 };
const MAY_2024: YearMonth = YearMonth { year: 2024, month: 5 };

#[test]
fn an_entry_is_a_hard_link_under_year_and_month() {
    let root = common::fresh_dir("shared-entry");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");

    let entry = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();

    assert_eq!(entry, root.join("shared/2019/07/IMG_1.jpg"));
    let (entry, content) = (fs::metadata(&entry).unwrap(), fs::metadata(layout.content_path(&hash)).unwrap());
    assert_eq!((entry.dev(), entry.ino()), (content.dev(), content.ino()));
}

#[test]
fn a_content_keeps_its_one_entry_whatever_a_later_device_calls_it() {
    let root = common::fresh_dir("shared-once");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"sent on by messenger");

    let first = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();
    let second = link_shared_entry(&layout, &hash, "IMG-20240501-WA0001.jpg", MAY_2024).unwrap();

    assert_eq!(first, second);
    assert_eq!(files_below(layout.shared()), ["2019/07/IMG_1.jpg"]);
}

#[test]
fn two_contents_with_one_name_in_one_month_both_have_an_entry() {
    let root = common::fresh_dir("shared-same-name");
    let layout = Layout::open(&root).unwrap();
    let one = store(&layout, b"from one phone");
    let other = store(&layout, b"from another phone");

    let first = link_shared_entry(&layout, &one, "IMG_1.jpg", JULY_2019).unwrap();
    let second = link_shared_entry(&layout, &other, "IMG_1.jpg", JULY_2019).unwrap();
    let again = link_shared_entry(&layout, &other, "IMG_1.jpg", JULY_2019).unwrap();

    assert_eq!(second, first.with_file_name(format!("IMG_1~{}.jpg", &other.to_hex()[..8])));
    assert_eq!(again, second);
    assert_eq!(fs::read(&first).unwrap(), b"from one phone");
    assert_eq!(fs::read(&second).unwrap(), b"from another phone");
}

#[test]
fn an_entry_that_was_decided_and_not_yet_made_is_made_where_it_was_decided() {
    // The state after a crash between writing the note and making the link.
    let root = common::fresh_dir("shared-crash");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    fs::write(layout.shared_note_path(&hash), "2019/07/IMG_1.jpg").unwrap();

    let entry = link_shared_entry(&layout, &hash, "other-name.jpg", MAY_2024).unwrap();

    assert_eq!(entry, root.join("shared/2019/07/IMG_1.jpg"));
    assert_eq!(files_below(layout.shared()), ["2019/07/IMG_1.jpg"]);
}

#[test]
fn a_note_that_points_outside_the_shared_tree_is_not_followed() {
    let root = common::fresh_dir("shared-bad-note");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    fs::write(layout.shared_note_path(&hash), "../devices/x.jpg").unwrap();

    let entry = link_shared_entry(&layout, &hash, "IMG_1.jpg", JULY_2019).unwrap();

    assert_eq!(entry, root.join("shared/2019/07/IMG_1.jpg"));
    assert!(!root.join("devices/x.jpg").exists());
}

#[test]
fn a_name_cannot_leave_its_month() {
    let root = common::fresh_dir("shared-escape");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");

    let entry = link_shared_entry(&layout, &hash, "../../../devices/x.jpg", JULY_2019).unwrap();

    assert_eq!(entry.parent().unwrap(), root.join("shared/2019/07"));
}

#[test]
fn a_content_that_is_not_stored_gets_no_entry_and_no_note() {
    let root = common::fresh_dir("shared-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error = link_shared_entry(&layout, &hash, "x.jpg", JULY_2019).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!layout.shared_note_path(&hash).exists());
    assert!(files_below(layout.shared()).is_empty());
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test shared_tree`
Expected: 7 tests FAIL with `not yet implemented`.

- [ ] **Step 4: Implement**

Replace `crates/archive/src/shared_tree.rs`:

```rust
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
    // Held to the end of the call: two senders of one content decide one place.
    let lock = File::open(&content)?;
    lock.lock()?;

    let note = layout.shared_note_path(hash);
    let noted = read_note(&note);
    let dir = Path::new(&format!("{:04}", month.year)).join(format!("{:02}", month.month));
    let name = clean_component(name);
    let fresh = [dir.join(&name), dir.join(with_hash_suffix(&name, hash))];

    for relative in noted.iter().chain(&fresh) {
        if noted.as_ref() != Some(relative) {
            write_note(&note, relative)?;
        }
        let parent = relative.parent().expect("an entry stands in a directory");
        let path = create_dirs(layout.shared(), parent)?.join(relative.file_name().expect("an entry has a name"));
        if link_at(&content, &path)? {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free name for {name} below {}", layout.shared().join(dir).display()),
    ))
}

/// The place a note names, where it is a plain relative path.
fn read_note(note: &Path) -> Option<PathBuf> {
    let relative = PathBuf::from(fs::read_to_string(note).ok()?);
    let plain = relative.components().count() >= 2
        && relative.components().all(|part| matches!(part, Component::Normal(_)));
    plain.then_some(relative)
}

/// Writes the note whole or not at all, and flushed.
fn write_note(note: &Path, relative: &Path) -> io::Result<()> {
    let place = relative.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "a shared path that is not UTF-8")
    })?;
    let draft = note.with_extension("shared-draft");
    let mut file = File::create(&draft)?;
    file.write_all(place.as_bytes())?;
    file.sync_all()?;
    fs::rename(&draft, note)?;
    sync_dir(note.parent().expect("a note stands beside its content"))
}
```

The rename replaces only the note, which is no content and no entry of a tree.

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test shared_tree`
Expected: 7 passed.

- [ ] **Step 6: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates
git commit -m "SharedTree: one hard link per content, under the month it was taken"
```

---

### Task 8: `archive_picture`, and the design learns where the code is

**Files:**
- Create: `crates/archive/src/archive.rs`
- Modify: `crates/archive/src/lib.rs`, `design/model.design`, `design/server.design`
- Test: `crates/archive/tests/archive.rs`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `Picture<'a> { pub hash: ContentHash, pub album: &'a str, pub name: &'a str, pub reported_unix: i64 }`
  - `Receipt { pub device_entry: PathBuf, pub shared_entry: PathBuf }`, `Debug, PartialEq, Eq`
  - `archive_picture(layout: &Layout, device: &DeviceId, picture: &Picture<'_>) -> io::Result<Receipt>`: for a stored content, makes or finds both entries. `NotFound` when the content is not stored. The later connection plan gives a receipt to the phone exactly when this returns `Ok`.

- [ ] **Step 1: The skeleton**

`crates/archive/src/archive.rs`:

```rust
use std::io;
use std::path::PathBuf;

use crate::{ContentHash, DeviceId, Layout};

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
    _layout: &Layout,
    _device: &DeviceId,
    _picture: &Picture<'_>,
) -> io::Result<Receipt> {
    todo!()
}
```

In `crates/archive/src/lib.rs` add `mod archive;` and `pub use archive::{Picture, Receipt, archive_picture};`.

- [ ] **Step 2: Write the failing tests**

`crates/archive/tests/archive.rs`:

```rust
mod common;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use spiegelbild_archive::{ContentHash, ContentStore, DeviceId, Layout, Picture, archive_picture};

fn store(layout: &Layout, bytes: &[u8]) -> ContentHash {
    let hash = ContentHash::of_reader(bytes).unwrap().0;
    let mut receiving = ContentStore::new(layout).receive(hash, bytes.len() as u64).unwrap();
    receiving.write(bytes).unwrap();
    receiving.finish().unwrap();
    hash
}

fn files_below(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                found.push(path.strip_prefix(dir).unwrap().to_str().unwrap().to_string());
            }
        }
    }
    found.sort();
    found
}

const DECEMBER_2026: i64 = 1_798_761_599;

#[test]
fn one_content_from_two_devices_is_stored_once_seen_once_and_found_in_both_trees() {
    let root = common::fresh_dir("archive-two-devices");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture two people have");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let iphone = DeviceId::new("anna", "iphone");

    let first = archive_picture(
        &layout,
        &pixel,
        &Picture { hash, album: "DCIM/Camera", name: "IMG_1.jpg", reported_unix: DECEMBER_2026 },
    )
    .unwrap();
    let second = archive_picture(
        &layout,
        &iphone,
        &Picture { hash, album: "WhatsApp", name: "IMG-WA0001.jpg", reported_unix: 0 },
    )
    .unwrap();

    assert_eq!(first.shared_entry, second.shared_entry);
    assert_eq!(files_below(layout.shared()), ["2026/12/IMG_1.jpg"]);
    assert_eq!(
        files_below(layout.devices()),
        ["anna/iphone/WhatsApp/IMG-WA0001.jpg", "christoph/pixel-9/DCIM/Camera/IMG_1.jpg"]
    );
    assert_eq!(fs::metadata(layout.content_path(&hash)).unwrap().nlink(), 4);
}

#[test]
fn archiving_the_same_picture_again_gives_the_same_receipt_and_changes_nothing() {
    let root = common::fresh_dir("archive-again");
    let layout = Layout::open(&root).unwrap();
    let hash = store(&layout, b"a picture");
    let pixel = DeviceId::new("christoph", "pixel-9");
    let picture = Picture { hash, album: "Camera", name: "IMG_1.jpg", reported_unix: DECEMBER_2026 };

    let first = archive_picture(&layout, &pixel, &picture).unwrap();
    let before = (files_below(layout.shared()), files_below(layout.devices()));
    let second = archive_picture(&layout, &pixel, &picture).unwrap();

    assert_eq!(first, second);
    assert_eq!((files_below(layout.shared()), files_below(layout.devices())), before);
}

#[test]
fn a_picture_whose_content_is_not_stored_is_not_archived() {
    let root = common::fresh_dir("archive-not-stored");
    let layout = Layout::open(&root).unwrap();
    let hash = ContentHash::of_reader(&b"never sent"[..]).unwrap().0;

    let error = archive_picture(
        &layout,
        &DeviceId::new("p", "d"),
        &Picture { hash, album: "Camera", name: "x.jpg", reported_unix: 0 },
    )
    .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(files_below(layout.shared()).is_empty());
    assert!(files_below(layout.devices()).is_empty());
}

#[test]
fn the_archive_only_grows() {
    let root = common::fresh_dir("archive-grows");
    let layout = Layout::open(&root).unwrap();
    let pixel = DeviceId::new("christoph", "pixel-9");
    let mut before = Vec::new();

    for round in 0..3u8 {
        // The same name every time, as a phone that overwrites a file would send it.
        let hash = store(&layout, &[round; 100]);
        archive_picture(
            &layout,
            &pixel,
            &Picture { hash, album: "Camera", name: "IMG_1.jpg", reported_unix: DECEMBER_2026 },
        )
        .unwrap();

        let now: Vec<(String, Vec<u8>)> = files_below(&root)
            .into_iter()
            .filter(|file| !file.ends_with(".shared"))
            .map(|file| (file.clone(), fs::read(root.join(&file)).unwrap()))
            .collect();
        for old in &before {
            assert!(now.contains(old), "{} is gone or changed after round {round}", old.0);
        }
        before = now;
    }
    assert_eq!(files_below(layout.shared()).len(), 3);
    assert_eq!(files_below(layout.devices()).len(), 3);
}
```

- [ ] **Step 3: Run the tests and see them fail**

Run: `cargo test -p spiegelbild-archive --test archive`
Expected: 4 tests FAIL with `not yet implemented`.

- [ ] **Step 4: Implement**

In `crates/archive/src/archive.rs` replace the imports and the body:

```rust
use std::io;
use std::path::PathBuf;

use crate::{
    ContentHash, DeviceId, Layout, capture_month, link_device_entry, link_shared_entry,
};
```

```rust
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
```

- [ ] **Step 5: Run the tests and see them pass**

Run: `cargo test -p spiegelbild-archive --test archive`
Expected: 4 passed.

- [ ] **Step 6: Tell the design where the code is**

In `design/model.design` replace the `source root` block by:

```
source root
  requires "docs/decisions.md"
  requires "Cargo.toml"
  requires "crates/archive/src/lib.rs"
```

In `design/server.design` add one `at` line to each of five components, directly below its `see` line. Keep the indentation of the neighbouring lines (two spaces, the keyword padded to eight characters):

| Component | Line to add |
|---|---|
| `StorageLayout` | `  at       "crates/archive/src/layout.rs#Layout"` |
| `ContentStore` | `  at       "crates/archive/src/store.rs#ContentStore"` |
| `CaptureTime` | `  at       "crates/archive/src/capture.rs#capture_month"` |
| `DeviceTree` | `  at       "crates/archive/src/device_tree.rs#link_device_entry"` |
| `SharedTree` | `  at       "crates/archive/src/shared_tree.rs#link_shared_entry"` |

`Receiver`, `Reception`, `Confirmation`, `Gate`, `DeviceRegistry`, `Announcer` and `Reachability` get no place: their connection half is not built. The disk half of `Receiver` is `crates/archive/src/store.rs#Receiving`; add it to the promises of `Receiver` that this plan keeps, each as a line `    at "crates/archive/src/store.rs#Receiving"` below the promise (after its `see` line where it has one):

- `"bytes go from the connection to the disk as they come; memory does not grow with the size of a content"`
- `"two devices that send one content at the same time end in one stored content and no damaged one"`
- `"a partial upload is in no tree and is seen by no program that reads the archive"`

Do not change any other line of the design. If `sdlint` reports a finding you cannot repair by correcting one of these lines, stop and report it; a drift between the design and the code is the user's to resolve.

- [ ] **Step 7: Check the design and the progress**

Run: `../bauaufsicht/target/release/sdlint check design --deny-warnings --source .`
Expected: `0 errors, 0 warnings`, and a `places` line with `0 missing`.

Run: `../bauaufsicht/target/release/sdlint progress design --source . | head -3`
Expected: the first line counts more than `0 located`. Put that line into the work report.

- [ ] **Step 8: Gates and commit**

```bash
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
git add crates design
git commit -m "archive_picture: both entries for a stored content; the design names the places"
```

---

## What this plan leaves to the next ones

- **Unbuilt promises of the built components.** The components above get a place, their single promises do not (but three of `Receiver`). A promise gets its place, and a test its claim `// sdlint: proves …`, when a reviewer has read the test against the promise; that review is the first task of the next plan.
- **A resumed transfer hashes the received part again.** `ContentStore::receive` reads the partial upload once to rebuild the running hash, since the hash state is not kept on disk. The design's promise "storing reads no content a second time" holds for a transfer that did not break. The design names this as the accepted departure `resume_rehash` of `ContentStore` (user, 2026-12-24).
- **HEIC, PNG and other formats** stand under the date of their name or the reported time.
- **File names longer than the file system allows** make the link fail with the system's error; shortening them is not built.
- **Clearing away abandoned partial uploads** is not built.

## After the build: what the reviews left for later

The plan was built on the branch `archive-on-disk` on 2026-12-24: eight tasks, each reviewed, then one review of the whole branch. The code departs from the code blocks above where a review found a defect; the code and its tests are the truth, the blocks above are how it started. What the reviews found and what was repaired:

- **Repaired:** the lock of a partial upload is checked against the file its path names; a transfer is poisoned after a failed write; a partial with a second hard link is never written to; a note that cannot be read or names no plain place stops the call instead of being replaced; every directory a link, a note or a content was made in is flushed again on a retry, so that `Ok` from `archive_picture` means on the disk for good; the roots are flushed when made; a huge video timestamp no longer wraps into a believable year.
- **For the pairing plan (`DeviceRegistry`):** two names that clean to the same path component (`"Pixel"` and `"Pixel "`, `"a/b"` and `"a_b"`) would share one device tree. Uniqueness must be checked on the cleaned names.
- **For the connection plan (`Reception`, `Confirmation`):** a file standing where a later album directory should go makes every picture of that album fail; a name longer than the file system allows can never be archived. Both need an answer the phone can act on. Before receivers run side by side, the lock of `ContentStore::receive` gets a threaded stress test: its repair has no test that failed first, since the race cannot be provoked from one thread.
- **Hardening against things only another program could put into the archive:** a symlink at a partial upload's path is followed; `Receiving::finish` accepts a file already at the content's path without checking it is the one it verified (unreachable from this crate alone); `create_dirs` accepts a file or symlink where it wants a directory.
- **Small:** `Layout::open` with an empty path fails at the flush; `ContentHash::of_reader` does not try again on `Interrupted`; reading the capture month has no limit on the number of boxes of a video; JPEG fill bytes before the EXIF block lose the EXIF date (the name or the reported time is used).

## Added on 2026-12-25: the note of a content's device entries (ARCH_D13)

Beside each stored content, `<hash>.devices` holds one line per entry made for it in the device trees, relative to `devices/`; `device_entries` reads it and returns the noted places that hold the content now, each once. The note is only appended to. Built on the branch `entry-notes` and reviewed twice. Left for later:

- **Building the notes again from the trees** when they are lost: no use reads them yet, and the first that does brings the rebuild with it.
- **A directory in a device tree replaced by a symlink** is followed by the writer and the reader alike; the trees are trusted not to hold symlinks.
- **A flush that failed once** may be reported as done by Linux on the retry; this holds for every flush of the crate, not only the note's.
- **A failed flush of the note file itself** cannot be provoked in a test; only the flush of its directory is covered.

