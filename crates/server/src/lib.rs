//! The server of Spiegelbild. So far: the disk half of the driver of one
//! connection, which carries out the server machine's commands on the
//! archive, and the registry of the devices that may connect.

mod registry;
mod session;

pub use registry::{
    Device, Pairing, PublicKey, RegistryError, Secret, enrol, is_pairing_open, list, pair, revoke,
    who_is,
};

pub use session::{Fault, Order, Session, Step, UnworkableLimits};
