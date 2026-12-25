//! The talk between phone and server of Spiegelbild, as bytes: the
//! messages, their encoding, and reading them from pieces of any size.
//!
//! This crate does no input or output. It is given bytes and gives
//! messages, or is given messages and appends their bytes to a `Vec<u8>`.

mod decoder;
mod limits;
mod message;
mod varint;

pub use decoder::{Decoder, UploadHeaderReader};
pub use limits::Limits;
pub use message::{
    Answer, EncodeError, Hash, Hello, Message, Offer, Offered, ProtocolError, Reason, Receipt,
    Refusal, UploadHeader, Want, Welcome,
};
