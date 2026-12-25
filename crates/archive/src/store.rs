use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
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
    /// A write failed partway: the file may hold bytes the hash has not seen.
    poisoned: bool,
}

#[derive(Debug)]
pub enum ReceiveError {
    /// The content is stored; no byte of it is needed.
    AlreadyStored,
    /// Another sender is sending this content right now. The answer also
    /// appears while the stored content is being linked into a tree, when a
    /// partial upload is left over as a second link to it: the link takes the
    /// same lock.
    Busy,
    Io(io::Error),
}

/// What the archive holds of a content, as a look-up finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The content is stored; no byte of it is needed.
    Stored,
    /// The content is not stored; this many of its first bytes are received
    /// (0 when there is no partial upload).
    Received(u64),
}

#[derive(Debug)]
pub enum FinishError {
    /// Fewer bytes than the content has; the partial upload is kept.
    Incomplete {
        have: u64,
        want: u64,
    },
    /// The bytes do not match the hash; the partial upload is discarded.
    HashMismatch,
    Io(io::Error),
}

impl<'a> ContentStore<'a> {
    pub fn new(layout: &'a Layout) -> Self {
        Self { layout }
    }

    pub fn contains(&self, hash: &ContentHash) -> bool {
        self.layout.content_path(hash).is_file()
    }

    /// Like `contains`, but an error in looking is an error, not "not stored".
    fn is_stored(&self, hash: &ContentHash) -> io::Result<bool> {
        match fs::symlink_metadata(self.layout.content_path(hash)) {
            Ok(meta) => Ok(meta.is_file()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// What the archive holds of a content offered with `size` bytes, found
    /// by one `stat` of the stored path and, when nothing is stored there, one
    /// of the partial upload: no file is opened, no lock taken, no content and
    /// no directory read, nothing changed. A stored content is stored, even
    /// with a partial upload left beside it; a partial upload longer than
    /// `size` counts as nothing received, as `receive` starts it again. An
    /// error in looking is an error, not "not stored".
    ///
    /// The answer is a snapshot: another sender may store the content or add
    /// to its partial upload before `receive` is called. The offset `receive`
    /// gives (or its "already stored" or "busy") is the truth.
    pub fn look_up(&self, hash: &ContentHash, size: u64) -> io::Result<Held> {
        if self.is_stored(hash)? {
            return Ok(Held::Stored);
        }
        let received = match fs::metadata(self.layout.partial_path(hash)) {
            Ok(partial) if partial.len() <= size => partial.len(),
            Ok(_) => 0,
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        Ok(Held::Received(received))
    }

    pub fn received_len(&self, hash: &ContentHash) -> u64 {
        fs::metadata(self.layout.partial_path(hash)).map_or(0, |partial| partial.len())
    }

    /// Opens the partial upload of a content of `size` bytes, hashes what it
    /// already holds, and stands at the first byte that is missing.
    ///
    /// A partial upload is unlinked only by the holder of the lock on the
    /// file its path names. So once the lock is taken and the path is seen
    /// to name the locked file, it keeps naming it until the lock is let go.
    pub fn receive(&self, hash: ContentHash, size: u64) -> Result<Receiving, ReceiveError> {
        let partial = self.layout.partial_path(&hash);
        if self.is_stored(&hash).map_err(ReceiveError::Io)?
            && !partial.try_exists().map_err(ReceiveError::Io)?
        {
            return Err(ReceiveError::AlreadyStored);
        }
        let (mut file, opened) = loop {
            let file = OpenOptions::new()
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
            // The file may have been unlinked by its holder between the open
            // and the lock; then the lock is on a file no one will see again.
            let opened = file.metadata().map_err(ReceiveError::Io)?;
            match fs::metadata(&partial) {
                Ok(named) if (named.dev(), named.ino()) == (opened.dev(), opened.ino()) => {
                    break (file, opened);
                }
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(ReceiveError::Io(error)),
            }
        };
        // The content may have been stored between the first look and the
        // lock, or the partial upload is left over as a second link to it.
        if self.is_stored(&hash).map_err(ReceiveError::Io)? {
            fs::remove_file(&partial).map_err(ReceiveError::Io)?;
            return Err(ReceiveError::AlreadyStored);
        }
        // A partial upload is linked nowhere else; a second link is to a file
        // that is not the stored content, and no byte of it is written.
        if opened.nlink() > 1 {
            return Err(ReceiveError::Io(io::Error::other(format!(
                "the partial upload {} is a second link to another file",
                partial.display()
            ))));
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
            poisoned: false,
        })
    }
}

impl Receiving {
    pub fn offset(&self) -> u64 {
        self.len
    }

    /// Appends bytes to the partial upload and to the running hash. After a
    /// failed write every later `write` and `finish` fails; the partial upload
    /// is cut back to the hashed bytes, so that the next `receive` resumes.
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.poisoned {
            return Err(poisoned());
        }
        if self.len + bytes.len() as u64 > self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more bytes than the content was announced with",
            ));
        }
        if let Err(error) = self.file.write_all(bytes) {
            self.poisoned = true;
            let _ = self.file.set_len(self.len);
            return Err(error);
        }
        self.hasher.update(bytes);
        self.len += bytes.len() as u64;
        Ok(())
    }

    /// Stores the content when it is complete and matches its hash: flushed
    /// to the disk first, then linked under its hash, never written again.
    pub fn finish(self) -> Result<(), FinishError> {
        if self.poisoned {
            return Err(FinishError::Io(poisoned()));
        }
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
}

fn poisoned() -> io::Error {
    io::Error::other("an earlier write of this content failed")
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};
    use std::path::PathBuf;

    use crate::{ContentHash, Layout};

    use super::{ContentStore, FinishError};

    /// An empty directory below the build directory, never under /tmp.
    fn fresh_dir(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().join("unit-tmp").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_failed_write_poisons_the_receiving_and_cuts_the_partial_back() {
        let root = fresh_dir("store-poisoned");
        let layout = Layout::open(&root).unwrap();
        let store = ContentStore::new(&layout);
        let hash = ContentHash::of_reader(&b"abcd"[..]).unwrap().0;
        let partial = layout.partial_path(&hash);

        let mut receiving = store.receive(hash, 4).unwrap();
        receiving.write(b"ab").unwrap();

        // A write that the disk breaks off: one byte of "cd" lands ...
        OpenOptions::new()
            .append(true)
            .open(&partial)
            .unwrap()
            .write_all(b"c")
            .unwrap();
        // ... and then the write fails. A handle standing at the largest
        // offset a file can have makes the kernel refuse it (EFBIG).
        let mut failing = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&partial)
            .unwrap();
        failing.seek(SeekFrom::Start(i64::MAX as u64)).unwrap();
        let own = std::mem::replace(&mut receiving.file, failing);
        assert!(receiving.write(b"cd").is_err(), "the write did not fail");
        drop(std::mem::replace(&mut receiving.file, own));

        assert_eq!(
            fs::metadata(&partial).unwrap().len(),
            2,
            "unhashed bytes kept"
        );
        assert!(
            receiving.write(b"cd").is_err(),
            "a write after a failed one"
        );
        let error = receiving.finish().unwrap_err();
        assert!(matches!(error, FinishError::Io(_)), "{error:?}");
        assert!(!store.contains(&hash));
        assert_eq!(store.received_len(&hash), 2);
    }
}
