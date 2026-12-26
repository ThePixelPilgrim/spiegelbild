//! The device's identity: its key pair, kept in a directory the caller
//! names.
//!
//! The key is the device's standing with the server: who holds it is the
//! paired device. On Android the directory must be one excluded from backup
//! (the app's no-backup directory), so that the key does not leave the
//! device in a backup of the app. The pairing record ([`Record`]) lies
//! beside the key.
//!
//! [`Record`]: crate::Record

use std::path::Path;

use spiegelbild_transport::{KeyError, KeyPair, PublicKey};

/// The name of the device's key in its directory.
pub(crate) const KEY_FILE: &str = "device.key";

/// The device's key pair. Its private part stays in its file and in this
/// process; `Debug` shows the public key only.
#[derive(Debug)]
pub struct Identity {
    keys: KeyPair,
}

impl Identity {
    /// The device's key in `dir`, made there (mode `0600`, the directory
    /// `0700` when it is made) on the first call.
    pub fn load_or_make(dir: &Path) -> Result<Identity, KeyError> {
        let keys = KeyPair::load_or_make(&dir.join(KEY_FILE))?;
        Ok(Identity { keys })
    }

    /// The device's key in `dir`, if it is there; none is made.
    pub(crate) fn load(dir: &Path) -> Result<Identity, KeyError> {
        let keys = KeyPair::load(&dir.join(KEY_FILE))?;
        Ok(Identity { keys })
    }

    /// The public key the server pairs.
    pub fn public(&self) -> PublicKey {
        self.keys.public()
    }

    pub(crate) fn keys(&self) -> &KeyPair {
        &self.keys
    }
}
