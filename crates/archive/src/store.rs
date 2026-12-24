use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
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
}

impl Receiving {
    pub fn offset(&self) -> u64 {
        self.len
    }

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
}
