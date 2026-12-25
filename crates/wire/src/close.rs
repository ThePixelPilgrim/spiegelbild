//! The codes a connection is closed with (the QUIC application error code),
//! which both ends must read alike. The reason that goes with a code is
//! text for a person, and nothing decides on it.

/// Closed with nothing wrong: the device is done, or the server stops.
pub const DONE: u32 = 0;

/// The server refuses this device: it is not paired, or it was revoked
/// while its connection was open.
pub const REFUSED: u32 = 1;

/// The end that closes found the other end breaking the protocol; the
/// reason names the error.
pub const PROTOCOL: u32 = 2;

/// The server has as many connections open as it takes; the device may try
/// again shortly.
pub const BUSY: u32 = 3;

/// The server failed on this connection (a fault of its own, not of the
/// device); the device may try again.
pub const SERVER_FAULT: u32 = 4;

/// The connection's time ran out before its exchange was done: a pairing
/// has 10 seconds from its handshake. Nothing says whether the server
/// carried out what it was asked.
pub const TIMED_OUT: u32 = 5;

/// A newer connection of the same device took this one's place (one
/// connection per device): two workers of one phone that see this are
/// replacing each other.
pub const REPLACED: u32 = 6;
