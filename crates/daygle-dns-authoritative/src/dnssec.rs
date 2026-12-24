//! DNSSEC maintenance: background RRSIG renewal and automatic key rollover.
//!
//! Signatures are regenerated every time the catalog is rebuilt, with an
//! inception of "now" and an expiry of `dnssec_sig_validity_days`. Left
//! alone, a signed zone goes bogus once that window passes without a reload.
//! The [`DnssecMaintenance`] task prevents that in two ways:
//!
//! 1. **RRSIG renewal** - when the current signatures are older than half
//!    their validity window, every signed zone's serial is bumped and the
//!    catalog reloaded, which re-signs every zone with fresh inceptions.
//!    Signatures therefore always have at least half their validity
//!    remaining. The new serial is what makes secondaries transfer the
//!    fresh signatures: without it they would keep serving the old ones
//!    until they expired. The time of the last renewal is stored, so a
//!    server restarted often still renews on time.
//!
//! 2. **Key rollover** - when the active key reaches `dnssec_rollover_days`
//!    of age, a new key is generated. Both keys then sign the zone
//!    (double-signing) and both DNSKEYs are published until the new key has
//!    been out for `dnssec_rollover_overlap_days`, after which the old key
//!    is retired: it stops signing but its DNSKEY stays published for a
//!    further `dnssec_rollover_retire_days` so validators with cached RRSIGs
//!    can still verify (RFC 6781 pre-publish rollover), and finally the key
//!    is deleted and its DNSKEY disappears. Each period is counted from the
//!    event that starts it, so a server that was down for a while never
//!    shortens one.
//!
//! Note for public zones: automated rollover cannot update the parent's DS
//! record. When the parent DS points at the old key, submit the new DS (or
//! CDS/CDNSKEY) to the parent during the overlap window; Daygle keeps the
//! old key published long enough for that exchange.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::catalog::{generate_signing_key, AuthorityCatalog};
use crate::model::SigningKeyRecord;
use crate::store::ZoneStore;
use daygle_dns_core::config::AuthoritativeSettings;
use daygle_dns_core::error::Result;

/// The stored setting holding when signatures were last renewed (unix
/// seconds).
const LAST_RENEWAL_KEY: &str = "dnssec_last_renewal";

/// Maintenance thresholds derived from configuration.
#[derive(Debug, Clone)]
pub struct MaintenanceConfig {
    /// How often the task wakes up.
    pub interval: Duration,
    /// Re-sign when signatures are older than this (half the validity).
    pub resign_after: Duration,
    /// Key age that starts a rollover (0 disables rollover).
    pub rollover_after: Duration,
    /// Double-sign overlap before an old key is retired.
    pub overlap: Duration,
    /// Extra publication time for a retired key before deletion.
    pub retire: Duration,
}

impl MaintenanceConfig {
    pub fn from_settings(settings: &AuthoritativeSettings) -> Self {
        let days = |d: u32| Duration::from_secs(u64::from(d) * 60 * 60 * 24);
        let validity = days(settings.dnssec_sig_validity_days);
        Self {
            interval: Duration::from_secs(settings.dnssec_maintenance_secs),
            resign_after: validity / 2,
            rollover_after: days(settings.dnssec_rollover_days),
            overlap: days(settings.dnssec_rollover_overlap_days),
            retire: days(settings.dnssec_rollover_retire_days),
        }
    }
}

/// Background DNSSEC caretaker: renews signatures and rolls keys.
pub struct DnssecMaintenance {
    store: ZoneStore,
    catalog: Arc<AuthorityCatalog>,
    config: MaintenanceConfig,
    /// Re-read the thresholds (and whether signing is on) from the catalog's
    /// live settings on every check, so console changes apply without a
    /// restart. Off for [`Self::new`], whose settings are fixed.
    live: bool,
}

impl DnssecMaintenance {
    pub fn new(
        store: ZoneStore,
        catalog: Arc<AuthorityCatalog>,
        settings: &AuthoritativeSettings,
    ) -> Self {
        Self {
            store,
            catalog,
            config: MaintenanceConfig::from_settings(settings),
            live: false,
        }
    }

    /// A caretaker that follows the catalog's live settings: it sleeps
    /// while signing is off and picks up new thresholds on its next check.
    pub fn live(store: ZoneStore, catalog: Arc<AuthorityCatalog>) -> Self {
        let config = MaintenanceConfig::from_settings(&catalog.settings());
        Self {
            store,
            catalog,
            config,
            live: true,
        }
    }

    /// Run until `shutdown` is cancelled, checking on `config.interval`.
    pub async fn run_forever(mut self, shutdown: CancellationToken) {
        let mut last_renewal = self.last_renewal();
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.config.interval) => {}
            }
            if self.live {
                let settings = self.catalog.settings();
                self.config = MaintenanceConfig::from_settings(&settings);
                if !settings.dnssec_enabled {
                    continue;
                }
            }

            // 1. RRSIG renewal: reload re-signs everything with fresh
            //    inceptions, keeping signatures well within their validity.
            let now = Utc::now().timestamp();
            if renewal_due(last_renewal, now, self.config.resign_after) {
                match self.renew_signatures() {
                    Ok(zones) => {
                        last_renewal = Some(now);
                        info!(zones, "re-signed DNSSEC zones (RRSIG renewal)");
                        daygle_dns_core::alerts::resolve("dnssec:resign");
                        if let Err(e) = self.store.put_named_setting(LAST_RENEWAL_KEY, &now) {
                            warn!(error = %e, "cannot store when signatures were renewed");
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "RRSIG renewal failed");
                        daygle_dns_core::alerts::raise(
                            daygle_dns_core::alerts::AlertKind::Dnssec,
                            "dnssec:resign",
                            "DNSSEC signatures cannot be renewed",
                            format!(
                                "Re-signing the DNSSEC zones failed: {e}. Signatures that \
                                 expire make the zones fail validation."
                            ),
                        );
                    }
                }
            }

            // 2. Key rollover.
            match self.process_rollover() {
                Ok(events) => {
                    daygle_dns_core::alerts::resolve("dnssec:rollover-failed");
                    if events > 0 {
                        info!(events, "DNSSEC key rollover progressed");
                    }
                }
                Err(e) => {
                    warn!(error = %e, "DNSSEC key rollover failed");
                    daygle_dns_core::alerts::raise(
                        daygle_dns_core::alerts::AlertKind::Dnssec,
                        "dnssec:rollover-failed",
                        "DNSSEC key rollover failed",
                        format!("The DNSSEC key rollover step failed: {e}."),
                    );
                }
            }
        }
    }

    /// When signatures were last renewed, by this process or an earlier one.
    fn last_renewal(&self) -> Option<i64> {
        self.store
            .get_named_setting(LAST_RENEWAL_KEY)
            .unwrap_or_else(|e| {
                warn!(error = %e, "cannot read when signatures were last renewed");
                None
            })
    }

    /// Bump the serial of every signed primary zone and reload, which
    /// re-signs them all. Returns the number of signed zones.
    pub fn renew_signatures(&self) -> Result<usize> {
        let mut signed = 0;
        for zone in self.primary_zones()? {
            if self
                .store
                .list_signing_keys(&zone.id)?
                .iter()
                .any(SigningKeyRecord::is_active)
            {
                self.store.bump_serial(&zone.id)?;
                signed += 1;
            }
        }
        self.catalog.reload()?;
        Ok(signed)
    }

    /// The zones this server signs itself: secondaries get their signed
    /// data (and key states) from their master.
    fn primary_zones(&self) -> Result<Vec<crate::model::Zone>> {
        let secondary: std::collections::HashSet<String> = self
            .store
            .list_secondary()?
            .into_iter()
            .map(|s| s.zone_id)
            .collect();
        Ok(self
            .store
            .list_zones()?
            .into_iter()
            .filter(|z| !secondary.contains(&z.id))
            .collect())
    }

    /// Advance every zone's rollover state machine by one step. Returns the
    /// number of key events (new keys generated, keys retired, keys deleted).
    /// When anything changed the catalog is reloaded so the new state is
    /// served immediately.
    pub fn process_rollover(&self) -> Result<usize> {
        let mut events = 0usize;
        let mut changed = false;

        for zone in self.primary_zones()? {
            let keys = self.store.list_signing_keys(&zone.id)?;
            if keys.is_empty() {
                continue; // unsigned zone
            }
            let active: Vec<&SigningKeyRecord> = keys.iter().filter(|k| k.is_active()).collect();
            let retired: Vec<&SigningKeyRecord> = keys.iter().filter(|k| k.is_retired()).collect();
            if active.is_empty() {
                debug!(zone = %zone.name, "skipping rollover: no active keys");
                continue;
            }

            // -- Start a rollover ----------------------------------------
            // Only when the zone has exactly one active key and nothing is
            // in flight; otherwise a rollover is already running and the
            // guard keeps it from stacking a third key.
            if !self.config.rollover_after.is_zero()
                && active.len() == 1
                && retired.is_empty()
                && key_age(active[0]) >= self.config.rollover_after
            {
                let (algorithm, der) =
                    generate_signing_key(&self.catalog.settings().dnssec_algorithm)?;
                self.store.store_signing_key(&zone.id, algorithm, &der)?;
                changed = true;
                events += 1;
                info!(
                    zone = %zone.name,
                    "DNSSEC rollover: generated new signing key; the zone is now \
                     double-signed - update the parent DS during the overlap window"
                );
                daygle_dns_core::alerts::raise(
                    daygle_dns_core::alerts::AlertKind::Dnssec,
                    format!("dnssec:rollover:{}", zone.name),
                    format!("Update the DS record for '{}'", zone.name),
                    format!(
                        "A DNSSEC key rollover started for '{}': a new signing key was \
                         generated and the zone is now signed with both keys. Give the \
                         parent zone (your registrar) the new DS record (the zone's DS button under Zones) \
                         before the old key retires.",
                        zone.name
                    ),
                );
            }

            // -- Retire the superseded key -------------------------------
            // An older active key retires once its successor has been
            // published and signing for the overlap period, so the zone is
            // never left unsigned and validators have seen the new DNSKEY.
            let newest_active = active
                .iter()
                .map(|k| key_created_at(k))
                .max()
                .unwrap_or(DateTime::<Utc>::MIN_UTC);
            let successor_age = age_since(newest_active);
            for key in &active {
                if key_created_at(key) < newest_active
                    && successor_age >= self.config.overlap
                    && self.store.set_key_state(&key.id, "retired")?
                {
                    changed = true;
                    events += 1;
                    info!(
                        zone = %zone.name,
                        "DNSSEC rollover: retired old key; it stays published for \
                         the retirement grace period"
                    );
                }
            }

            // -- Delete fully aged-out keys ------------------------------
            // Counted from retirement: the old key's last signatures may sit
            // in caches until then.
            for key in &retired {
                let retired_at = key
                    .retired_at
                    .as_deref()
                    .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                    .map_or_else(Utc::now, |t| t.with_timezone(&Utc));
                if age_since(retired_at) >= self.config.retire && self.store.delete_key(&key.id)? {
                    changed = true;
                    events += 1;
                    info!(zone = %zone.name, "DNSSEC rollover: removed old key");
                }
            }
        }

        if changed {
            self.catalog.reload()?;
        }
        Ok(events)
    }
}

/// Parse a key's RFC 3339 creation timestamp; unparseable values are treated
/// as "created now" (age 0) so corrupt rows never trigger destructive steps.
fn key_created_at(key: &SigningKeyRecord) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&key.created_at)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

/// Age of a key since its creation timestamp.
fn key_age(key: &SigningKeyRecord) -> Duration {
    age_since(key_created_at(key))
}

/// Time elapsed since `then` (zero for a time in the future).
fn age_since(then: DateTime<Utc>) -> Duration {
    Duration::from_secs((Utc::now() - then).num_seconds().max(0) as u64)
}

/// Whether signatures last renewed at `last` (unix seconds) are due at `now`.
/// Never renewed, or renewed in the future (the clock was set back), is due:
/// a renewal too many only costs a transfer.
fn renewal_due(last: Option<i64>, now: i64, after: Duration) -> bool {
    last.is_none_or(|last| last > now || now.abs_diff(last) >= after.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RecordInput, ZoneInput};

    /// Maintenance with 1-day thresholds (rollover, overlap, retire all 24 h).
    fn maintenance(rollover_days: u32) -> DnssecMaintenance {
        let store = ZoneStore::open(":memory:").unwrap();
        let settings = AuthoritativeSettings {
            dnssec_enabled: true,
            dnssec_rollover_days: rollover_days,
            dnssec_rollover_overlap_days: 1,
            dnssec_rollover_retire_days: 1,
            ..Default::default()
        };
        let catalog = Arc::new(AuthorityCatalog::new(store.clone(), settings.clone()).unwrap());
        DnssecMaintenance::new(store, catalog, &settings)
    }

    fn zone_with_key(
        m: &DnssecMaintenance,
        name: &str,
        age: chrono::Duration,
    ) -> crate::model::Zone {
        let zone = m
            .store
            .create_zone(&ZoneInput {
                name: name.to_string(),
                ..Default::default()
            })
            .unwrap();
        m.store
            .upsert_record(
                &zone.id,
                &RecordInput {
                    name: "www".to_string(),
                    rtype: "A".to_string(),
                    content: "192.0.2.10".to_string(),
                    ttl: 300,
                    priority: 0,
                    disabled: false,
                },
            )
            .unwrap();
        let (algorithm, der) = generate_signing_key("").unwrap();
        m.store
            .store_signing_key_created(&zone.id, algorithm, &der, Utc::now() - age)
            .unwrap();
        m.catalog.reload().unwrap();
        zone
    }

    fn key_states(m: &DnssecMaintenance, zone_id: &str) -> Vec<String> {
        let mut states: Vec<String> = m
            .store
            .list_signing_keys(zone_id)
            .unwrap()
            .into_iter()
            .map(|k| k.state)
            .collect();
        states.sort();
        states
    }

    /// Age the zone's newest key (the rollover successor) by `hours`.
    fn age_newest_key(m: &DnssecMaintenance, zone_id: &str, hours: i64) {
        let newest = m.store.list_signing_keys(zone_id).unwrap().pop().unwrap();
        m.store
            .set_key_created_at(&newest.id, Utc::now() - chrono::Duration::hours(hours))
            .unwrap();
    }

    /// Age the zone's retired key's retirement by `hours`.
    fn age_retirement(m: &DnssecMaintenance, zone_id: &str, hours: i64) {
        let retired = m
            .store
            .list_signing_keys(zone_id)
            .unwrap()
            .into_iter()
            .find(|k| k.is_retired())
            .unwrap();
        m.store
            .set_key_retired_at(&retired.id, Utc::now() - chrono::Duration::hours(hours))
            .unwrap();
    }

    #[test]
    fn rollover_advances_through_all_stages() {
        let m = maintenance(1);
        // The key is 48 h old: past the 24 h rollover threshold.
        let zone = zone_with_key(&m, "roll.test", chrono::Duration::hours(48));

        // Pass 1: the old key is past rollover age -> a new key is
        // generated. Both are active (double-signing).
        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active", "active"]);

        // The successor is brand new: the overlap has not run yet, however
        // old the old key is.
        assert_eq!(m.process_rollover().unwrap(), 0);

        // After the 24 h overlap the old key retires; its grace period has
        // only just started, so it is not deleted yet.
        age_newest_key(&m, &zone.id, 25);
        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active", "retired"]);
        assert_eq!(m.process_rollover().unwrap(), 0);

        // 24 h after retirement it is removed.
        age_retirement(&m, &zone.id, 25);
        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active"]);

        // Steady state: one active, young key - nothing happens.
        age_newest_key(&m, &zone.id, 0);
        assert_eq!(m.process_rollover().unwrap(), 0);
    }

    #[test]
    fn renewal_is_due_by_the_clock_not_by_uptime() {
        let week = Duration::from_secs(7 * 86_400);
        assert!(renewal_due(None, 1_000_000, week));
        assert!(renewal_due(Some(1_000_000), 1_000_000 + 7 * 86_400, week));
        assert!(!renewal_due(Some(1_000_000), 1_000_000 + 86_400, week));
        assert!(renewal_due(Some(2_000_000), 1_000_000, week));
    }

    /// A renewal is remembered across restarts: the next process neither
    /// repeats it nor starts counting again from its own start.
    #[tokio::test]
    async fn a_renewal_is_remembered_across_restarts() {
        let mut m = maintenance(0);
        m.config.interval = Duration::from_millis(10);
        let zone = zone_with_key(&m, "restart.test", chrono::Duration::hours(1));
        let (store, catalog) = (m.store.clone(), m.catalog.clone());
        let serial = || store.get_zone(&zone.id).unwrap().unwrap().serial;
        let start = serial();
        let run = |last: Option<i64>| {
            if let Some(last) = last {
                store.put_named_setting(LAST_RENEWAL_KEY, &last).unwrap();
            }
            let task = DnssecMaintenance {
                store: store.clone(),
                catalog: catalog.clone(),
                config: m.config.clone(),
                live: false,
            };
            async move {
                let run = task.run_forever(CancellationToken::new());
                let _ = tokio::time::timeout(Duration::from_millis(300), run).await;
            }
        };
        run(None).await;
        assert_eq!(serial(), start + 1, "never renewed: renewed once");
        run(None).await;
        assert_eq!(serial(), start + 1, "just renewed before the restart");
        let long_ago = Utc::now().timestamp() - m.config.resign_after.as_secs() as i64;
        run(Some(long_ago)).await;
        assert_eq!(serial(), start + 2, "due since before the restart");
    }

    #[test]
    fn renewal_bumps_signed_zones_only() {
        let m = maintenance(1);
        let signed = zone_with_key(&m, "signed.test", chrono::Duration::hours(1));
        let plain = m
            .store
            .create_zone(&ZoneInput {
                name: "plain.test".to_string(),
                ..Default::default()
            })
            .unwrap();
        let before = |id: &str| m.store.get_zone(id).unwrap().unwrap().serial;
        let (signed_serial, plain_serial) = (before(&signed.id), before(&plain.id));

        assert_eq!(m.renew_signatures().unwrap(), 1);
        assert_eq!(before(&signed.id), signed_serial + 1);
        assert_eq!(before(&plain.id), plain_serial);
    }

    #[test]
    fn rollover_does_not_stack_a_third_key() {
        let m = maintenance(1);
        // Two active keys: a rollover is already in progress. The older key
        // (36 h) is past rollover age but not yet at the 48 h retire
        // threshold, so no key is generated and none is retired.
        let zone = zone_with_key(&m, "stack.test", chrono::Duration::hours(36));
        let (algorithm, der) = generate_signing_key("").unwrap();
        m.store
            .store_signing_key_created(
                &zone.id,
                algorithm,
                &der,
                Utc::now() - chrono::Duration::hours(12),
            )
            .unwrap();

        assert_eq!(m.process_rollover().unwrap(), 0);
        assert_eq!(key_states(&m, &zone.id), vec!["active", "active"]);
    }

    #[test]
    fn ancient_key_still_gets_the_full_overlap_and_grace() {
        let m = maintenance(1);
        // A single key left far past every threshold (e.g. after a long
        // outage): rollover starts, but the old key keeps signing until the
        // new one has been out for the overlap, and stays published for the
        // grace period after retiring.
        let zone = zone_with_key(&m, "ancient.test", chrono::Duration::hours(100));

        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active", "active"]);
        assert_eq!(m.process_rollover().unwrap(), 0);
        age_newest_key(&m, &zone.id, 25);
        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active", "retired"]);
        assert_eq!(m.process_rollover().unwrap(), 0);
        age_retirement(&m, &zone.id, 25);
        assert_eq!(m.process_rollover().unwrap(), 1);
        assert_eq!(key_states(&m, &zone.id), vec!["active"]);
    }

    #[test]
    fn rollover_disabled_never_generates_keys() {
        let m = maintenance(0);
        let zone = zone_with_key(&m, "frozen.test", chrono::Duration::hours(2400));

        assert_eq!(m.process_rollover().unwrap(), 0);
        assert_eq!(key_states(&m, &zone.id), vec!["active"]);
        assert_eq!(m.store.list_signing_keys(&zone.id).unwrap().len(), 1);
    }

    #[test]
    fn unsigned_and_secondary_zones_are_untouched() {
        let m = maintenance(1);
        let zone = zone_with_key(&m, "plain.test", chrono::Duration::hours(240));

        // Mark the zone secondary: rollover must skip it.
        m.store
            .set_secondary(&zone.id, &["192.0.2.1".to_string()], 3600)
            .unwrap();
        let m = DnssecMaintenance::new(
            m.store.clone(),
            m.catalog.clone(),
            &AuthoritativeSettings {
                dnssec_rollover_days: 1,
                dnssec_rollover_overlap_days: 1,
                dnssec_rollover_retire_days: 1,
                ..Default::default()
            },
        );

        assert_eq!(m.process_rollover().unwrap(), 0);
        assert_eq!(m.store.list_signing_keys(&zone.id).unwrap().len(), 1);
    }

    #[test]
    fn unparseable_timestamp_never_triggers_destructive_steps() {
        let key = SigningKeyRecord {
            id: "k".to_string(),
            zone_id: "z".to_string(),
            algorithm: 13,
            key_der: vec![],
            state: "active".to_string(),
            created_at: "not-a-date".to_string(),
            retired_at: None,
        };
        // Treated as "created now": age ~0, so no threshold can fire.
        assert!(key_age(&key) < Duration::from_secs(60));
    }
}
