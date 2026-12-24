//! Rust control-plane primitives for a JZ SSR node.
//!
//! This crate deliberately does not implement the SSR data plane. It contains
//! the deployed ordinary traffic request and in-memory sampling behavior so
//! the data-plane migration can be tested independently. There is no durable
//! queue, sequence protocol, or automatic replay of failed traffic requests.

pub mod config;
pub mod protocol;
pub mod traffic;

pub use config::{ConfigError, NodeConfig};
pub use protocol::{parse_traffic_response, ProtocolError, TrafficRequest, TrafficRow};
pub use traffic::{CounterSnapshot, PlainTraffic, ReportError, SnapshotError};
