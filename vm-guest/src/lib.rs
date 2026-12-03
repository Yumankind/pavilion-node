//! What the node and the guest program share (docs/MACHINES.md §13c): the frames on the control connection (proto.rs)
//! and the packing of files and folders that cross it (pack.rs). Both sides treat what the other sends as untrusted.
#[cfg(unix)]
pub mod pack;
pub mod proto;
