//! The device's identity: its key pair, kept in a directory the caller
//! names.

use std::path::Path;

use spiegelbild_transport::{KeyError, KeyPair, PublicKey};

/// The name of the device's key in its directory.
const KEY_FILE: &str = "device.key";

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

    /// The public key the server pairs.
    pub fn public(&self) -> PublicKey {
        self.keys.public()
    }

    pub(crate) fn keys(&self) -> &KeyPair {
        &self.keys
    }
}
