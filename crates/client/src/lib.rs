//! The device's end of Spiegelbild as a library: the device's key, and a
//! sync connection that sends pictures to the server it is paired with.

mod connection;
mod identity;

pub use connection::{Closed, Connection, Event, Settings, Source, connect};
pub use identity::Identity;
