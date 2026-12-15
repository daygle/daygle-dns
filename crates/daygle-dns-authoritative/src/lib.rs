//! # daygle-authoritative
//!
//! Authoritative DNS serving backed by SQLite.
//!
//! The crate is split into:
//!
//! - [`model`] - serializable `Zone`/`Record` data structures shared with the
//!   REST API and GUI.
//! - [`store`] - a SQLite-backed [`ZoneStore`] with full CRUD and schema
//!   management.
//! - [`parse`] - a BIND-style zone file parser for imports.
//! - [`backup`] - backups of the database and staged restores.
//! - [`catalog`] - converts stored zones into Hickory [`Record`]s/`RecordSet`s
//!   and assembles them into a [`Catalog`] ready for serving, including
//!   DNSSEC signing when keys are present.
//! - [`transfer`] - an AXFR/IXFR transfer client for secondary zones.
//! - [`secondary`] - periodic refresh of secondary zones from their masters.
//! - [`notify`] - RFC 1996 NOTIFY: outbound to secondaries, inbound from masters.
//! - [`dnssec`] - background RRSIG renewal and automatic DNSSEC key rollover.
//! - [`update`] - RFC 2136 dynamic updates with write-through to SQLite.
//! - [`root_zone`] - the local root zone (RFC 8806), verified with
//!   [`zonemd`] (RFC 8976).

pub mod accounts;
pub mod auto_ptr;
pub mod backup;
pub mod catalog;
pub mod catalog_zone;
pub mod dnssec;
pub mod gss;
pub mod gss_tsig;
pub mod ha_store;
pub mod health;
pub mod model;
pub mod notify;
pub mod parse;
pub mod root_zone;
pub mod rpz;
pub mod secondary;
pub mod split_horizon;
pub mod store;
pub mod transfer;
pub mod tsig;
pub mod update;
pub mod zonemd;

pub use catalog::{generate_signing_key, AuthorityCatalog, OversizedRecord};
pub use catalog_zone::CatalogConsumer;
pub use dnssec::{DnssecMaintenance, MaintenanceConfig};
pub use health::HealthMonitor;
pub use model::{Record, RecordInput, SigningKeyRecord, Zone, ZoneInput};
pub use notify::{NotifyHooks, NotifyInbound, NotifySender};
pub use root_zone::{AnchorSource, LocalRoot, LocalRootStatus};
pub use secondary::SecondaryRefresher;
pub use split_horizon::{SplitHorizonIndex, SplitHorizonMatch};
pub use store::{
    ConsoleUser, ConsoleUserInput, QueryLogFilter, QueryLogRow, TlsCertificate, ZoneStore,
};
pub use transfer::{load_xot_ca_certs, Ixfr, IxfrDelta, XfrClient};
pub use tsig::{TsigKey, TsigKeyRing};
pub use update::{handle_update, handle_update_with_notify};

use daygle_dns_core::error::{DaygleError, Result};

/// Validate that a domain name is a plausible zone/record owner name.
pub fn validate_name(name: &str, allow_relative: bool) -> Result<()> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DaygleError::InvalidRecord("empty name".to_string()));
    }
    // RFC 1035 §2.3.4: 255 bytes on the wire, so 253 in presentation form
    // (without the trailing dot).
    if trimmed.len() > 253 {
        return Err(DaygleError::InvalidRecord(format!(
            "name '{trimmed}' exceeds 253 bytes"
        )));
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(DaygleError::InvalidRecord(format!(
                "name '{name}' has an empty label"
            )));
        }
        if label.len() > 63 {
            return Err(DaygleError::InvalidRecord(format!(
                "label '{label}' exceeds 63 bytes"
            )));
        }
        if label.starts_with('-')
            || label.ends_with('-')
            || label
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        {
            return Err(DaygleError::InvalidRecord(format!(
                "invalid label '{label}' in '{name}'"
            )));
        }
    }
    if !allow_relative && !trimmed.contains('.') {
        return Err(DaygleError::InvalidRecord(format!(
            "name '{name}' is not fully qualified"
        )));
    }
    Ok(())
}

/// Validate a record owner name: like [`validate_name`], but the leftmost
/// label may also be the wildcard `*` (RFC 4592), as in `*.example.com`.
/// `*` anywhere else, or as part of a label (`*foo`), is still rejected.
pub fn validate_owner_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    // Checked here because `validate_name` trims, which would let
    // `*. example.com` (a phone keyboard's space after the dot) through.
    if trimmed.contains(char::is_whitespace) {
        return Err(DaygleError::InvalidRecord(format!(
            "name '{trimmed}' contains a space"
        )));
    }
    match trimmed.strip_prefix("*.") {
        Some(rest) => validate_name(rest, false),
        None => validate_name(trimmed, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names() {
        assert!(validate_name("example.com", false).is_ok());
        assert!(validate_name("www", true).is_ok());
        assert!(validate_name("", true).is_err());
        assert!(validate_name("a..b", true).is_err());
        assert!(validate_name("-bad.example.com", true).is_err());
        assert!(validate_name("*.example.com", false).is_err());
        let long = format!("{}.com", vec!["a".repeat(60); 4].join("."));
        assert_eq!(long.len(), 247);
        assert!(validate_name(&long, false).is_ok());
        assert!(validate_name(&format!("abcdefg.{long}"), false).is_err());
    }

    #[test]
    fn owner_names_admit_a_leading_wildcard() {
        assert!(validate_owner_name("*.example.com").is_ok());
        assert!(validate_owner_name("*.sub.example.com").is_ok());
        assert!(validate_owner_name("www.example.com").is_ok());
        assert!(validate_owner_name("www.*.example.com").is_err());
        assert!(validate_owner_name("*foo.example.com").is_err());
        assert!(validate_owner_name("*.*.example.com").is_err());
        assert!(validate_owner_name("*").is_err());
        assert!(validate_owner_name("*. example.com").is_err());
        assert!(validate_owner_name("* .example.com").is_err());
        assert!(validate_owner_name(" *.example.com ").is_ok());
    }
}
