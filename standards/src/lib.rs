//! Device standards, written once (docs/PHONE-LENDING.md §3): the node uses this crate directly, and the phone apps use
//! it through `apps/standards-ffi` (UniFFI). Only reading and decoding lives here; opening Bluetooth, Wi-Fi, USB or a
//! serial port stays with each platform. Nothing here guesses: a value that doesn't fit its standard decodes to None.
pub mod gatt;
pub mod obd;
pub mod text;
