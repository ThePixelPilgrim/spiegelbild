//! The bounds of a session.

/// The bounds a session holds to, whatever the other end sends.
///
/// A peer that goes over one gets a protocol error; nothing is allocated
/// for the excess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes in the body of one control message.
    pub frame_body: usize,
    /// The most bytes in one string (an album, a name).
    pub string: usize,
    /// The most pictures in one Offer (and so in one Want).
    pub offer: usize,
    /// The most pictures offered and not yet settled.
    pub unsettled: usize,
    /// The most uploads open side by side.
    pub uploads: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            frame_body: 1 << 20,
            string: 4096,
            offer: 1024,
            unsettled: 4096,
            uploads: 16,
        }
    }
}
