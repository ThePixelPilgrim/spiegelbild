//! Ed25519 keys, the file a private key lives in, and random bytes.
//!
//! A private key is made on the machine it belongs to and never leaves the
//! process in a message or a log line: nothing here formats it.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

/// The most bytes a key file is read for: a PKCS#8 Ed25519 key is 83 bytes,
/// so anything longer than this is not one.
const MOST_KEY_FILE_BYTES: u64 = 1024;

/// The number of the next part file this process writes a key to.
static PART_NUMBER: AtomicU64 = AtomicU64::new(0);

/// A public key: the 32 bytes of an Ed25519 public key. Its text form, for
/// lists and logs, is 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> PublicKey {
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
    /// and of two writers at once the second is told [`KeyError::Exists`].
    /// If only the directory's flush fails afterwards, the key is in place
    /// and [`KeyError::NotFlushed`] says so. Parts other writers left are
    /// not touched.
    pub fn write_new(&self, path: &Path) -> Result<(), KeyError> {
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
        // A part name of this writer's own, so that two writers never share
        // one, and a part another writer left is not touched.
        let mut part = path.as_os_str().to_owned();
        part.push(format!(
            ".{}.{}.part",
            std::process::id(),
            PART_NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        let part = PathBuf::from(part);
        let written = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&part)?;
            file.write_all(&self.pkcs8)?;
            file.sync_all()?;
            drop(file);
            // A link, unlike a rename, refuses to replace a key that is
            // there: of two writers at once, the second is told "exists".
            fs::hard_link(&part, path)
        })();
        // The part is let go in every case; one that cannot be removed holds
        // a copy of the key beside it, in a file of the same mode.
        let _ = fs::remove_file(&part);
        match written {
            Ok(()) => {}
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
    /// none. Of two processes that make one at once, both end with the
    /// key that was written first.
    pub fn load_or_make(path: &Path) -> Result<KeyPair, KeyError> {
        match KeyPair::load(path) {
            Err(KeyError::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound => {}
            loaded => return loaded,
        }
        let made = KeyPair::generate().map_err(|_| KeyError::Io {
            path: path.to_path_buf(),
            error: io::Error::other("the system's random source gave no bytes"),
        })?;
        match made.write_new(path) {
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
                "the key file {} does not hold a whole key (it may have been cut short); \
                 restore it from a backup, or remove it so that a new key is made, \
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
