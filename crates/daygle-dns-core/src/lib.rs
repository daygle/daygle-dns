//! # daygle-dns-core
//!
//! Shared foundation for Daygle DNS: the global configuration model, the error
//! type used across all crates, runtime metrics and the in-memory log store.
//!
//! Nothing in this crate performs I/O on its own; it is a set of pure data
//! structures plus small runtime helpers that the server crates share.

pub mod alerts;
pub mod auth;
pub mod block_log;
pub mod blocking;
pub mod config;
pub mod dhcp;
pub mod error;
pub mod local_root;
pub mod logs;
pub mod metrics;
pub mod query_log;
pub mod rate_limit;
pub mod rrl;
pub mod schedule;
pub mod stats;
pub mod totp;

pub use auth::{hash_password, verify_password};
pub use blocking::{BlockResponse, BlockingGroup, BlockingGroupInput, GroupSection, SectionMode};
pub use config::*;
pub use error::{DaygleError, DaygleErrorKind, Result};
pub use local_root::LocalRootView;
pub use logs::{LogEntry, LogLevel, LogStore};
pub use metrics::Metrics;
pub use query_log::{QueryLogEntry, QueryLogger};
pub use rate_limit::RateLimiter;
pub use stats::{Outcome, QueryStats, SeriesPoint, TopEntry};

/// Current version of the Daygle DNS server.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default configuration file name searched by the installer and binary.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/daygle-dns/daygle-dns.toml";
