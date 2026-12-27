//! Account-bound socket upload accounting, not a complete SSR relay.
//!
//! The caller authenticates and resolves the logical billing account before
//! binding an upload. This crate never uses an unauthenticated traffic bucket.

mod account;
mod download;
mod upload;

pub use account::{AccountMeter, AuthenticatedAccount, BookError, TrafficBook};
pub use download::TcpDownload;
pub use upload::{TcpUpload, UdpSendError, UdpSendErrorOrigin, UdpUpload};

#[cfg(test)]
mod tests;
