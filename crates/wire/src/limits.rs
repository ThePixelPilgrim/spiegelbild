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

impl Limits {
    /// Whether the limits can work together: none is zero, and there are at
    /// least as many unsettled as one Offer and the uploads, so that a full
    /// batch of places can come free while uploads run (the device's rule
    /// of refills rests on it).
    pub fn workable(&self) -> bool {
        let none_zero = [
            self.frame_body,
            self.string,
            self.offer,
            self.unsettled,
            self.uploads,
        ]
        .iter()
        .all(|&limit| limit > 0);
        none_zero
            && self
                .offer
                .checked_add(self.uploads)
                .is_some_and(|needed| self.unsettled >= needed)
    }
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
