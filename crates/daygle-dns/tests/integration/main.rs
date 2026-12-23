//! The daygle-dns integration tests, built as one test program.
//!
//! Each file here was its own test program, and each linked the whole
//! server: building them took most of CI's Test job. As modules of one
//! program they link it once. Tests from every module run in parallel in
//! one process, so a test here must not depend on process-wide state that
//! another server under test also sets. The files beside this directory
//! do, and stay programs of their own:
//!
//! - `alerts.rs`, `reports.rs`: the alert sender (each server sets it);
//! - `error_reporting.rs`: the error-reporting switch and learned agents;
//! - `telemetry.rs`: the trace sample ratio (each server sets it);
//! - `tls_diag.rs`: the tracing subscriber and the TLS session log;
//! - `gss_tsig.rs`: points Kerberos at its KDC through the environment.

#[path = "../common/mod.rs"]
mod common;

mod accounts;
mod acme;
mod alias;
mod api_tokens;
mod audit;
mod authoritative;
mod auto_ptr;
mod backup;
mod block_reasons;
mod blocklist_sources;
mod catalog_zones;
mod client_answer_budget;
mod client_subnet;
mod conditional;
mod console;
mod cookies;
mod ddr;
mod devices;
mod dhcp_settings;
mod dns64;
mod dnssec;
mod doh;
mod doq;
mod dot;
mod extended_errors;
mod failover;
mod filtering_features;
mod group_blocklists;
mod ha;
mod ipv6_listen;
mod listener_reload_hooks;
mod load_balancing;
mod local_root;
mod log_export;
mod minimal_any;
mod network_names;
mod networks;
mod notify;
mod plain_dns;
mod proxy_protocol;
mod query_log;
mod query_oversized;
mod rate_limit;
mod record_size;
mod recursion;
mod recursive_lame_servers;
mod recursive_mode;
mod recursive_ns_cache;
mod recursive_outcomes;
mod recursive_silent_nameserver;
mod reload;
mod reverse_records;
mod reverse_zones;
mod rpz;
mod rrl;
mod secondary_oversized;
mod seed_ai_settings;
mod settings_versions;
mod split_horizon;
mod split_horizon_oversized;
mod stats_accuracy;
mod stub_zones;
mod syslog;
mod transfer;
mod transfer_oversized;
mod two_factor;
mod update;
mod web_access;
mod zone_alias;
