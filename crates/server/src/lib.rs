//! The server of Spiegelbild: the registry of the devices that may connect,
//! the gate that admits them, and the driver of a sync connection, whose
//! disk half carries out the server machine's commands on the archive.

mod connection;
mod gate;
mod pairing;
mod registry;
mod serve;
mod session;

pub use registry::{
    Device, Enrolment, Meanwhile, Pairing, RegistryError, Standing, Void, enrol, enrol_again,
    is_pairing_open, list, list_readable, pair, revoke, who_is,
};

pub use serve::{Clock, Found, Note, ServeError, Server, Settings, Sink, Took, serve};
pub use session::{Fault, Order, Session, Step, UnworkableLimits};
