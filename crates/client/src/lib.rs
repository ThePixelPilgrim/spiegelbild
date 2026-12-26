//! The device's end of Spiegelbild as a library: the device's key, its
//! pairing with a server by the code a person types ([`pair`], which keeps
//! a [`Record`] beside the key; [`forget`] removes both), and a sync
//! connection that sends pictures to the server it is paired with
//! ([`connect_paired`], over the record of a directory; [`connect`] takes
//! the server's key and address as given).
//!
//! **The runtime is the caller's.** [`connect`] is called on a tokio
//! runtime, and the connection lives in that runtime's tasks: the runtime
//! must go on running for the life of the connection. On a current-thread
//! runtime that means one thread stays inside `block_on` (on an
//! `.await` of the connection's events, say) for as long as the connection
//! is open; a runtime that is not driven stalls the connection, and the
//! server ends it once it idles out. Content is read on the runtime's
//! blocking threads: a [`Source`] that blocks for ever keeps the runtime
//! from shutting down.
//!
//! **Memory.** One connection holds at most, besides the pictures waiting
//! ([`Settings::waiting`]) and the endings not yet taken: the control
//! bytes not yet written, a frame and its header and a few bytes per
//! picture not settled (`frame_body + 12 + 10 × unsettled`, about 1.04
//! MiB by default); one read per upload (`uploads × read`, 1 MiB); one
//! chunk of the server's control stream (64 KiB); and quinn's send and
//! receive windows (1 MiB each).

mod connection;
mod identity;
mod pairing;

pub use connection::{
    Closed, Connection, Event, Events, Offering, Settings, Source, connect, connect_paired,
};
pub use identity::Identity;
pub use pairing::{
    ForgetFailed, Names, Paired, PairingFailed, Record, SettleFailed, Status, StorageFault,
    StoredFile, WayOn, forget, pair, status,
};
pub use spiegelbild_transport::{KeyError, PublicKey};
pub use spiegelbild_wire::{Ending, Handle, Hash, Limits, Picture, ProtocolError};
