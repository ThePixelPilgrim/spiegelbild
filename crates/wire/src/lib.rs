//! The talk between phone and server of Spiegelbild, as bytes: the
//! messages, their encoding, reading them from pieces of any size, and both
//! ends of the talk, the server's and the device's, as machines.
//!
//! This crate does no input or output. It is given bytes and gives
//! messages, or is given messages and appends their bytes to a `Vec<u8>`.

pub mod close;
mod decoder;
mod device;
mod limits;
mod message;
mod pairing;
mod server;
mod varint;

pub use decoder::{Decoder, Messages, UploadHeaderReader};
pub use device::{Action, DeviceSession, Ending, Handle, Picture, Transmit};
pub use limits::Limits;
pub use message::{
    Answer, EncodeError, GivenUp, Hash, Hello, Message, Offer, Offered, ProtocolError, Reason,
    Receipt, Refusal, UploadHeader, Want, Welcome,
};
pub use pairing::{
    CodeError, DevicePairing, LookedUp, NotPairedReason, PairingCode, PairingCommand,
    PairingMessage, PairingOutcome, Secret, ServerPairing,
};
pub use server::{Began, Command, Filed, Finished, Found, Outcome, ServerSession, Write, Wrote};

/// The version of the protocol this crate speaks.
pub const VERSION: u64 = 1;
