//! The archive of Spiegelbild on disk.

mod hash;
mod layout;

pub use hash::ContentHash;
pub use layout::{Layout, LayoutError};
