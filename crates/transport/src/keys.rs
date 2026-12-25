//! Ed25519 keys, the file a private key lives in, and random bytes.
//!
//! A private key is made on the machine it belongs to and never leaves the
//! process in a message or a log line: nothing here formats it.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

/// The most bytes a key file is read for: a PKCS#8 Ed25519 key is 83 bytes,
/// so anything longer than this is not one.
const MOST_KEY_FILE_BYTES: u64 = 1024;

/// Gives `part` the name `path` if nothing has that name, where no link may
/// be made: Android forbids every app to make a hard link. A rename would
/// replace a key that is there, so the check and the rename are made under
/// one lock; that holds two writers of one process apart (the phone has one
/// process writing its own directory), not two processes.
fn rename_if_absent(part: &Path, path: &Path) -> io::Result<()> {
    static RENAMING: Mutex<()> = Mutex::new(());
    let _held = RENAMING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(part, path),
        Err(error) => Err(error),
    }
}

/// Removes the part files beside the key at `path` that a writer left and
/// cannot come back for: `<key>.<pid>.<n>.part` whose process id is not
/// this process's and has no entry in `/proc`. Such a part is half a key,
/// or, after a crash between the link and the removal, a second name of
/// the key itself. Where `/proc` cannot be seen nothing is removed, and a
/// part that cannot be removed is left.
fn remove_gone_parts(path: &Path) {
    let proc = Path::new("/proc");
    if !proc.join("self").exists() {
        return;
    }
    let (Some(dir), Some(key)) = (path.parent(), path.file_name()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let own = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = part_writer(&name, key) else {
            continue;
        };
        if pid != own && !proc.join(pid.to_string()).exists() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The process id in the name of a part file of `key`
/// (`<key>.<pid>.<n>.part`).
fn part_writer(name: &std::ffi::OsStr, key: &std::ffi::OsStr) -> Option<u32> {
    let rest = name.to_str()?.strip_prefix(key.to_str()?)?;
    let (pid, number) = rest
        .strip_prefix('.')?
        .strip_suffix(".part")?
        .split_once('.')?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(number) {
        return None;
    }
    pid.parse().ok()
}

/// A new part file beside the key at `path`, made by this call: a name of
/// this writer's own (`<key>.<pid>.<n>.part`), so that two writers never
/// share one. A file of that name already there (a part left by an earlier
/// process with the same id, as pid 1 in a container) is not touched: the
/// next number is taken, a few times.
fn new_part(path: &Path) -> io::Result<(PathBuf, File)> {
    const TRIES: usize = 16;
    let mut last = io::Error::from(io::ErrorKind::AlreadyExists);
    for _ in 0..TRIES {
        let mut part = path.as_os_str().to_owned();
        part.push(format!(
            ".{}.{}.part",
            std::process::id(),
            PART_NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        let part = PathBuf::from(part);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)
        {
            Ok(file) => return Ok((part, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(format!(
        "{TRIES} part files of this process's id are already there: {last}"
    )))
}

/// Gives a written part file the key's name.
type Link = fn(&Path, &Path) -> io::Result<()>;

/// The number of the next part file this process writes a key to.
static PART_NUMBER: AtomicU64 = AtomicU64::new(0);

/// A public key: the 32 bytes of an Ed25519 public key. Its text form, for
/// lists and logs, is 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> PublicKey {
        PublicKey(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key from its text form: 64 hex digits, of either case.
    pub fn from_hex(text: &str) -> Option<PublicKey> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
            *byte = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
        }
        Some(PublicKey(bytes))
    }
}

fn hex_digit(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

/// An Ed25519 key pair. Its `Debug` and `Display` show the public key only.
pub struct KeyPair {
    /// The private key as PKCS#8 (v2, with the public key), as ring makes
    /// it and rustls loads it; also the form of the key file.
    pkcs8: Vec<u8>,
    public: PublicKey,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key pair {}", self.public)
    }
}

impl KeyPair {
    /// A new key pair from the system's random source.
    pub fn generate() -> Result<KeyPair, RandomUnavailable> {
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| RandomUnavailable)?;
        KeyPair::from_pkcs8(pkcs8.as_ref().to_vec()).ok_or(RandomUnavailable)
    }

    fn from_pkcs8(pkcs8: Vec<u8>) -> Option<KeyPair> {
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).ok()?;
        let public = <[u8; 32]>::try_from(pair.public_key().as_ref()).ok()?;
        Some(KeyPair {
            pkcs8,
            public: PublicKey(public),
        })
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// The private key as PKCS#8, for the TLS configuration only.
    pub(crate) fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Writes the private key to a new file at `path`, mode `0600`, making
    /// the directories above it that are missing with mode `0700`. An
    /// existing directory keeps its mode, and a key that is there already is
    /// never overwritten ([`KeyError::Exists`]).
    ///
    /// The key is written whole and flushed to the disk under a name of this
    /// writer's own in the same directory, and only then linked to its
    /// name, so that a crash leaves either no key at `path` or a whole one,
    /// and of two writers at once the second is told [`KeyError::Exists`]:
    /// across processes where a hard link may be made (the server), and
    /// within one process where it may not (Android forbids apps to make
    /// one; the part is then renamed under a lock of this process). On a
    /// file system without hard links the guarantee across processes does
    /// not hold. If only the directory's flush fails afterwards, the key is
    /// in place and [`KeyError::NotFlushed`] says so.
    ///
    /// **Parts beside the key.** The part this call makes is removed however
    /// it ends; a file this call did not make is never removed by it, except
    /// by this rule: a part `<key>.<pid>.<n>.part` whose process id is not
    /// this process's and has no entry in `/proc` is a writer's that is gone,
    /// and is removed (nothing is removed where `/proc` cannot be seen). A
    /// part carrying this process's own id is left, as another thread's may
    /// be in progress; the next part number is taken instead.
    pub fn write_new(&self, path: &Path) -> Result<(), KeyError> {
        self.write_new_with(path, |part, key| fs::hard_link(part, key))
    }

    /// [`write_new`](KeyPair::write_new), with `link` giving the part its
    /// name: the seam where tests make the link fail.
    fn write_new_with(&self, path: &Path, link: Link) -> Result<(), KeyError> {
        let io_error = |error| KeyError::Io {
            path: path.to_path_buf(),
            error,
        };
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(io_error)?;
        remove_gone_parts(path);
        let (part, mut file) = new_part(path).map_err(io_error)?;
        let written = (|| {
            file.write_all(&self.pkcs8)?;
            file.sync_all()?;
            drop(file);
            // A link, unlike a rename, refuses to replace a key that is
            // there: of two writers at once, the second is told "exists".
            match link(&part, path) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                    ) =>
                {
                    rename_if_absent(&part, path)
                }
                linked => linked,
            }
        })();
        // The part this call made is let go in every case; one that cannot
        // be removed holds a copy of the key beside it, in a file of the
        // same mode.
        let _ = fs::remove_file(&part);
        match written {
            Ok(()) => {}
            // Only the link or the rename says "exists" here: a key is there.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(KeyError::Exists {
                    path: path.to_path_buf(),
                });
            }
            Err(error) => return Err(io_error(error)),
        }
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|error| KeyError::NotFlushed {
                path: path.to_path_buf(),
                error,
            })
    }

    /// The key pair at `path`, made and written there first if there is
    /// none. Of two writers that make one at once, both end with the key
    /// that was written first (see [`write_new`](KeyPair::write_new) for
    /// where that holds). Parts beside the key that a writer left and
    /// cannot come back for are removed first.
    pub fn load_or_make(path: &Path) -> Result<KeyPair, KeyError> {
        KeyPair::load_or_make_with(path, |part, key| fs::hard_link(part, key))
    }

    fn load_or_make_with(path: &Path, link: Link) -> Result<KeyPair, KeyError> {
        remove_gone_parts(path);
        match KeyPair::load(path) {
            Err(KeyError::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound => {}
            loaded => return loaded,
        }
        let made = KeyPair::generate().map_err(|_| KeyError::Io {
            path: path.to_path_buf(),
            error: io::Error::other("the system's random source gave no bytes"),
        })?;
        match made.write_new_with(path, link) {
            Ok(()) => Ok(made),
            // Another writer was first, or the key is in place and only the
            // directory's flush failed: the key on the disk is the one.
            Err(KeyError::Exists { .. } | KeyError::NotFlushed { .. }) => KeyPair::load(path),
            Err(error) => Err(error),
        }
    }

    /// Loads the key pair from the file at `path`. A file that anyone but
    /// its owner may read or write is refused, and so is one that does not
    /// hold a whole key.
    pub fn load(path: &Path) -> Result<KeyPair, KeyError> {
        let io_error = |error| KeyError::Io {
            path: path.to_path_buf(),
            error,
        };
        let file = File::open(path).map_err(io_error)?;
        let mode = file.metadata().map_err(io_error)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(KeyError::OthersCanRead {
                path: path.to_path_buf(),
            });
        }
        let mut bytes = Vec::new();
        file.take(MOST_KEY_FILE_BYTES)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        KeyPair::from_pkcs8(bytes).ok_or(KeyError::NotAKey {
            path: path.to_path_buf(),
        })
    }
}

/// Why a key file could not be written or loaded. Its `Display` is a
/// sentence that says what the operator can do about it.
#[derive(Debug)]
pub enum KeyError {
    /// The file or its directory could not be read or written.
    Io { path: PathBuf, error: io::Error },
    /// Someone other than the file's owner may read or write the key.
    OthersCanRead { path: PathBuf },
    /// The file does not hold a whole key.
    NotAKey { path: PathBuf },
    /// A key is there already and is not overwritten.
    Exists { path: PathBuf },
    /// The key was written and has its name, but its directory could not
    /// be flushed to the disk: it can be loaded and used, and a crash soon
    /// after may lose it.
    NotFlushed { path: PathBuf, error: io::Error },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Io { path, error } => write!(
                f,
                "the key file {} could not be read or written ({error}); \
                 check that the directory exists and belongs to the user this runs as",
                path.display()
            ),
            KeyError::OthersCanRead { path } => write!(
                f,
                "the key file {0} may be read by others than its owner, so it is not used; \
                 make it private with `chmod 600 {0}`",
                path.display()
            ),
            KeyError::NotAKey { path } => write!(
                f,
                "the key file {0} does not hold a whole key (it may have been cut short); \
                 restore it from a backup, or remove it and any {0}.*.part beside it \
                 so that a new key is made, \
                 after which what was paired with the old key must be paired again",
                path.display()
            ),
            KeyError::NotFlushed { path, error } => write!(
                f,
                "the key {} was written, but its directory could not be flushed to the disk \
                 ({error}); it is used, and if the machine stops soon it may be lost",
                path.display()
            ),
            KeyError::Exists { path } => write!(
                f,
                "a key is already at {}, and it is not overwritten",
                path.display()
            ),
        }
    }
}

impl std::error::Error for KeyError {}

/// The system's random source gave no bytes.
#[derive(Debug)]
pub struct RandomUnavailable;

impl fmt::Display for RandomUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the system's random source gave no bytes")
    }
}

impl std::error::Error for RandomUnavailable {}

/// Fills `buf` with bytes from the system's random source, the one keys
/// are made from.
pub fn fill_random(buf: &mut [u8]) -> Result<(), RandomUnavailable> {
    SystemRandom::new().fill(buf).map_err(|_| RandomUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory inside the target directory, beside the test
    /// binary (unit tests are given no `CARGO_TARGET_TMPDIR`).
    fn fresh_dir(name: &str) -> PathBuf {
        let exe = std::env::current_exe().expect("the test binary");
        let dir = exe
            .parent()
            .expect("its directory")
            .join("transport-keys")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the test directory");
        dir
    }

    fn denied(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }

    fn unsupported(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    #[test]
    fn where_no_link_may_be_made_the_key_is_renamed_into_place() {
        for (name, link) in [("denied", denied as Link), ("unsupported", unsupported)] {
            let dir = fresh_dir(name);
            let path = dir.join("device.key");
            let made = KeyPair::load_or_make_with(&path, link).expect("a key is made");
            assert_eq!(
                KeyPair::load(&path).expect("loaded").public(),
                made.public()
            );
            let mode = fs::metadata(&path).expect("the key").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
            let names: Vec<_> = fs::read_dir(&dir)
                .expect("the directory")
                .map(|e| e.expect("an entry").file_name())
                .collect();
            assert_eq!(names, ["device.key"], "{name}: no part is left");
        }
    }

    #[test]
    fn where_no_link_may_be_made_a_key_that_is_there_is_not_replaced() {
        let dir = fresh_dir("fallback-exists");
        let path = dir.join("device.key");
        let first = KeyPair::generate().expect("a key");
        first.write_new_with(&path, denied).expect("written");
        let second = KeyPair::generate().expect("a key");
        let refused = second.write_new_with(&path, denied);
        assert!(
            matches!(refused, Err(KeyError::Exists { .. })),
            "{refused:?}"
        );
        assert_eq!(
            KeyPair::load(&path).expect("loaded").public(),
            first.public()
        );
    }

    #[test]
    fn where_no_link_may_be_made_two_threads_end_with_one_key() {
        let dir = fresh_dir("fallback-race");
        for round in 0..100 {
            let path = dir.join(round.to_string()).join("device.key");
            let start = std::sync::Arc::new(std::sync::Barrier::new(2));
            let makers: Vec<_> = (0..2)
                .map(|_| {
                    let (path, start) = (path.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        KeyPair::load_or_make_with(&path, denied)
                            .expect("a key")
                            .public()
                    })
                })
                .collect();
            let held: Vec<PublicKey> = makers
                .into_iter()
                .map(|maker| maker.join().expect("the maker ran"))
                .collect();
            let on_disk = KeyPair::load(&path).expect("the key").public();
            assert_eq!(held, [on_disk, on_disk], "round {round}");
        }
    }
}
