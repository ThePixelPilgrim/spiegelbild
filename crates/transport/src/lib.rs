//! Keys of Spiegelbild, and the TLS and QUIC configuration of both ends of
//! a connection in which each end shows a raw public key (RFC 7250) and
//! accepts exactly the key it knows (ARCH_P8).

// The server and the device name quinn's endpoint, connection and
// streams; they take quinn from here, so that both use this version.
pub use quinn;

mod keys;
mod quic;
mod tls;

pub use keys::{KeyError, KeyPair, PublicKey, RandomUnavailable, fill_random};
pub use quic::{
    Admitted, ConfigFailed, ConnectFailed, Connected, DeviceEnd, NotAdmitted, Prefix, SMALL_WINDOW,
    ServerEnd, in_words,
};
pub use tls::{Judge, Protocol, Verdict, Verdicts};
