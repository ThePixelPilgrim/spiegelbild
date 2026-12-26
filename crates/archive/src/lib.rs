//! The archive of Spiegelbild on disk.

mod archive;
mod capture;
mod device_tree;
mod hash;
mod layout;
mod links;
mod names;
mod shared_tree;
mod store;

pub use archive::{ArchiveError, Picture, Receipt, archive_picture};
pub use capture::{YearMonth, capture_month, name_capture_month, read_capture_month};
pub use device_tree::{DeviceId, device_entries, holds_anything_of, link_device_entry};
pub use hash::ContentHash;
pub use layout::{Layout, LayoutError};
pub use shared_tree::link_shared_entry;
pub use store::{ContentStore, FinishError, Held, ReceiveError, Receiving};
