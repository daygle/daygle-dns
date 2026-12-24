//! Secondary-zone refresh: periodically synchronize configured zones from
//! their masters into the local store and catalog.
//!
//! Each configured secondary zone is checked on its `refresh_secs` interval.
//! A refresh compares the master's SOA serial against the local serial and
//! performs a transfer when the master is newer (or the local zone is empty).
//! Transferred records replace the stored zone data and the catalog is
//! reloaded so new answers are served immediately. The transfer is also kept
//! exactly as received, DNSSEC signatures and all, and the zone is served
//! from it: a signed zone stays signed on this secondary.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use daygle_dns_core::config::SecondaryZoneConfig;
use daygle_dns_core::error::{DaygleError, Result};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::catalog::AuthorityCatalog;
use crate::model::{RecordInput, ZoneInput};
use crate::store::ZoneStore;
use crate::transfer::XfrClient;

/// Drives refresh for a set of secondary zones.
pub struct SecondaryRefresher {
    store: ZoneStore,
    catalog: Arc<AuthorityCatalog>,
    zones: std::sync::Arc<std::sync::RwLock<Vec<SecondaryZoneConfig>>>,
    changed: std::sync::Arc<tokio::sync::Notify>,
    client: XfrClient,
    /// One refresh at a time: a NOTIFY-triggered refresh racing the
    /// periodic one could otherwise store an older transfer last.
    refreshing: tokio::sync::Mutex<()>,
}

impl SecondaryRefresher {
    /// A refresher for `zones`.
    ///
    /// Secondary zones in the store that `zones` does not name (added in
    /// the console, or by a catalog zone) are refreshed too, from the
    /// masters stored with them.
    pub fn new(
        store: ZoneStore,
        catalog: Arc<AuthorityCatalog>,
        mut zones: Vec<SecondaryZoneConfig>,
        client: XfrClient,
    ) -> Self {
        match stored_secondaries(&store) {
            Ok(stored) => {
                for zone in stored {
                    if !zones
                        .iter()
                        .any(|z| z.name.eq_ignore_ascii_case(&zone.name))
                    {
                        zones.push(zone);
                    }
                }
            }
            Err(e) => warn!(error = %e, "cannot read the stored secondary zones"),
        }
        Self {
            store,
            catalog,
            zones: std::sync::Arc::new(std::sync::RwLock::new(zones)),
            changed: std::sync::Arc::new(tokio::sync::Notify::new()),
            client,
            refreshing: tokio::sync::Mutex::new(()),
        }
    }

    /// Trust these PEM certificates for XoT masters, replacing any previous
    /// extra anchors.
    pub fn set_xot_ca_certs(&self, paths: &[String]) -> Result<()> {
        self.client.set_xot_ca_certs(paths)
    }

    /// Add or replace a secondary zone configuration and wake the refresh loop.
    pub fn set_zone(&self, config: SecondaryZoneConfig) {
        let mut zones = self.zones.write().expect("secondary zone lock poisoned");
        if let Some(existing) = zones.iter_mut().find(|z| same_zone(&z.name, &config.name)) {
            *existing = config;
        } else {
            zones.push(config);
        }
        drop(zones);
        self.changed.notify_waiters();
    }

    /// The configuration of the secondary zone `name`, if it is one.
    pub fn zone_config(&self, name: &str) -> Option<SecondaryZoneConfig> {
        self.zones
            .read()
            .expect("secondary zone lock poisoned")
            .iter()
            .find(|z| same_zone(&z.name, name))
            .cloned()
    }

    /// Remove a secondary zone configuration and wake the refresh loop.
    /// Returns the configuration removed. Remove it before the zone itself
    /// is deleted: a refresh of a zone still listed here creates it again.
    pub fn remove_zone(&self, name: &str) -> Option<SecondaryZoneConfig> {
        let mut zones = self.zones.write().expect("secondary zone lock poisoned");
        let removed = zones.iter().find(|z| same_zone(&z.name, name)).cloned()?;
        zones.retain(|z| !same_zone(&z.name, name));
        drop(zones);
        daygle_dns_core::alerts::resolve(&alert_key(&removed.name));
        self.changed.notify_waiters();
        Some(removed)
    }

    fn zones_snapshot(&self) -> Vec<SecondaryZoneConfig> {
        self.zones
            .read()
            .expect("secondary zone lock poisoned")
            .clone()
    }

    /// Synchronize every enabled zone that is due, in order: one never
    /// refreshed before, one whose configuration changed since, or one whose
    /// `refresh_secs` have passed. `next` keeps track of that between calls.
    ///
    /// Errors are logged per zone; a failure on one zone does not stop the
    /// others. Returns the number of zones that changed.
    async fn refresh_due(&self, next: &mut Schedule) -> usize {
        let zones = self.zones_snapshot();
        next.retain(|name, _| zones.iter().any(|z| z.enabled && z.name == *name));
        let mut changed = 0;
        for zone in zones {
            let now = Instant::now();
            let waiting = next
                .get(&zone.name)
                .is_some_and(|(config, due)| *config == zone && *due > now);
            if !zone.enabled || waiting {
                continue;
            }
            let key = alert_key(&zone.name);
            match self.refresh_zone(&zone.name).await {
                Ok(changed_now) => {
                    changed += usize::from(changed_now);
                    daygle_dns_core::alerts::resolve(&key);
                }
                // Removed while it was being refreshed: nothing is wrong.
                Err(_) if self.zone_config(&zone.name).is_none() => continue,
                Err(e) => {
                    warn!(zone = %zone.name, error = %e, "secondary zone refresh failed");
                    daygle_dns_core::alerts::raise(
                        daygle_dns_core::alerts::AlertKind::ZoneTransferFailure,
                        key,
                        format!("Secondary zone '{}' cannot be refreshed", zone.name),
                        format!(
                            "Refreshing the secondary zone '{}' from its primary failed: {e}. \
                             The zone keeps answering with its last copy until it expires.",
                            zone.name
                        ),
                    );
                }
            }
            // A config file may say 0, which must not spin.
            let due = Instant::now() + Duration::from_secs(zone.refresh_secs.clamp(1, MAX_WAIT));
            next.insert(zone.name.clone(), (zone, due));
        }
        changed
    }

    /// Run the refresh loop until `shutdown` is cancelled.
    pub async fn run_forever(&self, shutdown: CancellationToken) {
        let mut next = Schedule::new();
        loop {
            // Armed before the zones are read, so a zone added or removed
            // while this round runs starts the next one at once.
            let zones_changed = self.changed.notified();
            let changed = self.refresh_due(&mut next).await;
            if changed > 0 {
                info!("secondary zones refreshed ({changed} changed)");
            }
            // Sleep until the next zone is due, but check for shutdown.
            let due = next.values().map(|(_, due)| *due).min();
            let delay = due.map_or(Duration::from_secs(3600), |due| {
                due.saturating_duration_since(Instant::now())
            });
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = zones_changed => {},
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// Synchronize the secondary zone `name` as it is configured now.
    /// Returns `true` when data changed; a zone no longer configured (or
    /// turned off) while this waited for another refresh is left alone.
    pub async fn refresh_zone(&self, name: &str) -> Result<bool> {
        let _refreshing = self.refreshing.lock().await;
        let (config, zone) = {
            // Held while the zone is made sure of, so one being removed is
            // not created again just after it was deleted.
            let zones = self.zones.read().expect("secondary zone lock poisoned");
            let Some(config) = zones
                .iter()
                .find(|z| z.enabled && same_zone(&z.name, name))
                .cloned()
            else {
                return Ok(false);
            };
            let zone = self.ensure_zone(&config)?;
            (config, zone)
        };
        let config = &config;
        let zone_name: Name = fqdn(&config.name)?;
        let tsig = match config.tsig_key.trim() {
            "" => None,
            name => Some(
                self.catalog
                    .tsig_key_ring()
                    .get_by_config_name(name)
                    .cloned()
                    .ok_or_else(|| {
                        DaygleError::Config(format!(
                            "secondary zone '{}' names TSIG key '{name}', which is not configured",
                            config.name
                        ))
                    })?,
            ),
        };

        let full = !self.store_has_transferred(&zone.id)?
            || zone_has_no_data(&self.store, &zone.id)?
            || self.store.transfer_data(&zone.id)?.is_none();
        let mut last_error: Option<DaygleError> = None;
        // A master that has nothing newer does not end the refresh: another
        // may be ahead of it (as BIND does, the next master is asked).
        let mut up_to_date = false;
        for master in &config.masters {
            let addr = daygle_dns_core::config::parse_transfer_master(master)
                .map_err(|e| DaygleError::Config(format!("bad master '{master}': {e}")))?;
            // Never let an unsigned SOA suppress a TSIG-protected refresh.
            // Some primaries do not sign ordinary SOA queries, so use signed
            // IXFR directly for the authenticated serial check instead.
            if tsig.is_some() {
                match self
                    .transfer_from(
                        &addr,
                        &zone_name,
                        (!full).then_some(zone.serial),
                        tsig.as_ref(),
                        &zone.id,
                    )
                    .await
                {
                    Ok(true) => return Ok(true),
                    Ok(false) => up_to_date = true,
                    Err(e) => {
                        warn!(zone = %zone.name, %master, error = %e, "signed transfer failed");
                        last_error = Some(e);
                    }
                }
                // Never on to the unsigned SOA query below.
                continue;
            }
            match self.client.query_soa(&addr, &zone_name).await {
                Ok(Some(soa)) => {
                    let master_serial = match &soa.data {
                        RData::SOA(soa) => soa.serial,
                        _ => 0,
                    };
                    let current_serial = zone.serial;
                    // A zone that has never completed a transfer (freshly
                    // created, or after a restart before the first sync) is
                    // always pulled, even when the default serial matches.
                    // A copy kept before transfers were stored verbatim is
                    // pulled once more, so it is served as the master signed it.
                    if !full && !serial_newer(master_serial, current_serial) {
                        up_to_date = true;
                        continue;
                    }
                    match self
                        .transfer_from(
                            &addr,
                            &zone_name,
                            (!full).then_some(current_serial),
                            None,
                            &zone.id,
                        )
                        .await
                    {
                        Ok(true) => return Ok(true),
                        Ok(false) => up_to_date = true,
                        Err(e) => {
                            warn!(zone = %zone.name, %master, error = %e, "transfer failed");
                            last_error = Some(e);
                        }
                    }
                }
                Ok(None) => {
                    warn!(zone = %zone.name, %master, "master returned no SOA");
                }
                Err(e) => {
                    warn!(zone = %zone.name, %master, error = %e, "SOA query failed");
                    last_error = Some(e);
                }
            }
        }

        if up_to_date {
            return Ok(false);
        }
        Err(last_error.unwrap_or_else(|| {
            DaygleError::Proto(format!(
                "no reachable master for secondary zone '{}'",
                config.name
            ))
        }))
    }

    /// Pull the zone: incrementally from `current_serial` when given (IXFR,
    /// which may report no change), else in full (AXFR).
    async fn transfer_from(
        &self,
        master: &daygle_dns_core::config::TransferMaster,
        zone_name: &Name,
        current_serial: Option<u32>,
        tsig: Option<&crate::tsig::TsigKey>,
        zone_id: &str,
    ) -> Result<bool> {
        let records = match current_serial {
            Some(serial) => match self.client.ixfr(master, zone_name, serial, tsig).await? {
                crate::transfer::Ixfr::UpToDate => return Ok(false),
                crate::transfer::Ixfr::Full(records) => records,
                crate::transfer::Ixfr::Delta(deltas) => {
                    self.apply_ixfr_delta(zone_name, &deltas)?
                }
            },
            None => self.client.axfr_signed(master, zone_name, tsig).await?,
        };
        // A transfer opens and closes with the zone's own SOA. Anything else
        // (an empty answer, a cut-off stream, another zone's data) must not
        // replace the zone.
        let zone_soa = |record: Option<&Record>| {
            record.is_some_and(|r| r.record_type() == RecordType::SOA && r.name == *zone_name)
        };
        let complete = records.len() >= 2 && zone_soa(records.first()) && zone_soa(records.last());
        if !complete {
            return Err(DaygleError::Proto(format!(
                "incomplete transfer of {zone_name} from {master}"
            )));
        }
        let wire = crate::catalog::encode_transfer(&records[..records.len() - 1])?;

        // Apply the transfer: extract SOA metadata, store the rest. All of
        // it is stored at once: a serial saved ahead of its records would
        // make a zone cut off in between look up to date.
        let (soa, inputs) = records_to_inputs(&records);
        let Some(soa) = soa else {
            return Err(DaygleError::Proto(format!(
                "the transfer of {zone_name} from {master} has no readable SOA"
            )));
        };
        self.store.store_transfer(zone_id, &soa, &inputs, &wire)?;
        self.catalog.reload()?;
        info!(zone = %zone_name, records = inputs.len(), "secondary zone transferred from {master}");
        Ok(true)
    }

    /// Apply difference sequences to the copy served now, returning the zone
    /// as a full transfer would carry it (SOA first and last) so the existing
    /// apply path stores it unchanged.
    fn apply_ixfr_delta(
        &self,
        zone_name: &Name,
        deltas: &[crate::transfer::IxfrDelta],
    ) -> Result<Vec<Record>> {
        let zone_key = zone_name
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let Some((_soa, mut records)) = self.catalog.transfer_records(&zone_key)? else {
            return Err(DaygleError::NotFound(format!("zone {zone_name}")));
        };
        for delta in deltas {
            let deleted: std::collections::HashSet<_> =
                delta.deleted.iter().map(record_key).collect();
            records.retain(|record| !deleted.contains(&record_key(record)));
            records.extend(delta.added.iter().cloned());
        }
        let last = deltas
            .last()
            .ok_or_else(|| DaygleError::Proto("empty IXFR difference".to_string()))?;
        let soa = last.new_soa.clone();
        let mut full = Vec::with_capacity(records.len() + 2);
        full.push(soa.clone());
        full.extend(records);
        full.push(soa);
        Ok(full)
    }

    /// Ensure the zone row exists in the store and is marked secondary.
    fn ensure_zone(&self, config: &SecondaryZoneConfig) -> Result<crate::model::Zone> {
        let zone = match self.store.find_zone_by_name(&config.name)? {
            Some(zone) => zone,
            None => self.store.create_zone(&ZoneInput {
                name: config.name.clone(),
                ..Default::default()
            })?,
        };
        self.store
            .set_secondary(&zone.id, &config.masters, config.refresh_secs)?;
        Ok(zone)
    }
}

/// When each zone is due next, by name, with the configuration it was last
/// refreshed with.
type Schedule = HashMap<String, (SecondaryZoneConfig, Instant)>;

/// The longest wait between two refreshes, in seconds (30 days): far past any
/// real interval, and small enough to add to a time.
const MAX_WAIT: u64 = 30 * 24 * 3600;

/// Whether two zone names are the same, whatever their case or trailing dot.
fn same_zone(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// The key of the alert about a zone that cannot be refreshed.
fn alert_key(zone: &str) -> String {
    format!("secondary:{zone}")
}

/// The secondary zones recorded in the store, as refresh configurations.
fn stored_secondaries(store: &ZoneStore) -> Result<Vec<SecondaryZoneConfig>> {
    let mut out = Vec::new();
    for item in store.list_secondary()? {
        if item.masters.is_empty() {
            continue;
        }
        if let Some(zone) = store.get_zone(&item.zone_id)? {
            out.push(SecondaryZoneConfig {
                name: zone.name,
                masters: item.masters,
                refresh_secs: item.refresh_secs,
                ..Default::default()
            });
        }
    }
    Ok(out)
}

/// True when `master` is a newer serial than `local` under RFC 1982 serial
/// arithmetic (wraps at 2^31).
pub(crate) fn serial_newer(master: u32, local: u32) -> bool {
    master != local && (master.wrapping_sub(local) as i32) > 0
}

fn zone_has_no_data(store: &ZoneStore, zone_id: &str) -> Result<bool> {
    Ok(store.list_records(zone_id)?.is_empty())
}

impl SecondaryRefresher {
    /// The current stored SOA record for `zone` (answer section form for a
    /// NOTIFY acknowledgment), or `None` when the zone is unknown.
    pub async fn current_soa(&self, zone: &str) -> Option<hickory_proto::rr::Record> {
        let name = match fqdn(zone) {
            Ok(name) => name,
            Err(_) => return None,
        };
        let zone = self.store.find_zone_by_name(zone).ok().flatten()?;
        let soa = hickory_proto::rr::rdata::SOA::new(
            Name::from_utf8(zone.primary_ns.clone()).unwrap_or_else(|_| name.clone()),
            Name::from_utf8(zone.admin_mailbox.clone()).unwrap_or_else(|_| name.clone()),
            zone.serial,
            zone.refresh as i32,
            zone.retry as i32,
            zone.expire as i32,
            zone.minimum,
        );
        Some(hickory_proto::rr::Record::from_rdata(
            name,
            0,
            RData::SOA(soa),
        ))
    }

    /// True when the zone row has a recorded successful transfer.
    fn store_has_transferred(&self, zone_id: &str) -> Result<bool> {
        Ok(self
            .store
            .list_secondary()?
            .iter()
            .any(|s| s.zone_id == zone_id && s.last_transfer.is_some()))
    }
}

/// SOA fields extracted from a transferred zone: `(mname, rname, serial,
/// refresh, retry, expire, minimum)`.
pub(crate) type SoaFields = (String, String, u32, u32, u32, u32, u32);

/// Identity of a record for matching an IXFR deletion.
fn record_key(record: &Record) -> (String, String, String, u32) {
    (
        record
            .name
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        record.record_type().to_string(),
        record.data.to_string(),
        record.ttl,
    )
}

/// Convert transfer records into store inputs (the zone's record list in
/// the console), extracting the SOA separately. DNSSEC records (RRSIG,
/// NSEC, DNSKEY, ...) and OPT are left out; they are served from the
/// stored transfer.
fn records_to_inputs(records: &[Record]) -> (Option<SoaFields>, Vec<RecordInput>) {
    let mut soa = None;
    let mut inputs = Vec::with_capacity(records.len());
    for record in records {
        if record.record_type() == RecordType::SOA {
            if let RData::SOA(soa_data) = &record.data {
                soa = Some((
                    soa_data.mname.to_ascii(),
                    soa_data.rname.to_ascii(),
                    soa_data.serial,
                    soa_data.refresh.max(0) as u32,
                    soa_data.retry.max(0) as u32,
                    soa_data.expire.max(0) as u32,
                    soa_data.minimum,
                ));
            }
            continue;
        }
        // Skip DNSSEC and meta record types we do not store. DS is kept: it is
        // ordinary delegation data in the parent zone, not signing output.
        let rr_type = record.record_type();
        if (rr_type.is_dnssec() && rr_type != RecordType::DS) || rr_type == RecordType::OPT {
            continue;
        }
        let rtype = record.record_type().to_string();
        if !crate::model::KNOWN_RECORD_TYPES.contains(&rtype.as_str()) {
            continue;
        }
        // ASCII form: names are stored in punycode (`to_string()` renders
        // `xn--` labels as Unicode, which the store rejects).
        let name = strip_dot(&record.name.to_ascii());
        inputs.push(RecordInput {
            name,
            rtype,
            content: crate::model::rdata_to_content(&record.data),
            ttl: record.ttl,
            priority: 0,
            disabled: false,
        });
    }
    // The store synthesizes the SOA from zone metadata, so never store an SOA
    // record in the records table.
    (soa, inputs)
}

fn strip_dot(name: &str) -> String {
    name.trim_end_matches('.').to_string()
}

fn fqdn(name: &str) -> Result<Name> {
    Name::from_utf8(format!("{}.", name.trim().trim_end_matches('.')))
        .map_err(|e| DaygleError::InvalidRecord(format!("name '{name}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_arithmetic() {
        assert!(serial_newer(2, 1));
        assert!(!serial_newer(1, 1));
        assert!(!serial_newer(1, 2));
        // Wrap-around within the 2^31 window: 2 is newer than 0xFFFF_FFFF.
        assert!(serial_newer(2, 0xFFFF_FFFF));
        assert!(!serial_newer(0xFFFF_FFFF, 2));
        // Exactly half the space apart is ambiguous and not "newer".
        assert!(!serial_newer(0x8000_0000, 0));
    }

    /// A primary that reports each connection made to it and answers none.
    async fn silent_primary() -> (std::net::SocketAddr, tokio::sync::mpsc::Receiver<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                open.push(stream);
                let _ = tx.send(()).await;
            }
        });
        (addr, rx)
    }

    /// An interval of 0 (from a config file) polls once a second instead of
    /// in a tight loop.
    #[tokio::test]
    async fn an_interval_of_zero_does_not_spin() {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = SecondaryZoneConfig {
            name: "zero.test".to_string(),
            masters: vec![primary.local_addr().unwrap().to_string()],
            refresh_secs: 0,
            enabled: true,
            tsig_key: String::new(),
        };
        let store = ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(AuthorityCatalog::new(store.clone(), Default::default()).unwrap());
        let refresher = Arc::new(SecondaryRefresher::new(
            store,
            catalog,
            vec![config],
            XfrClient::default(),
        ));
        let running = tokio::spawn({
            let refresher = refresher.clone();
            async move { refresher.run_forever(CancellationToken::new()).await }
        });

        // Every round fails at once: the connection is closed unanswered.
        primary.accept().await.unwrap();
        let mut more = 0;
        let end = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        while let Ok(accepted) = tokio::time::timeout_at(end, primary.accept()).await {
            accepted.unwrap();
            more += 1;
        }
        running.abort();
        // One round may connect more than once, but no second round starts.
        assert!(more <= 3, "asked {more} more times in half a second");
    }

    fn refresher(zones: Vec<SecondaryZoneConfig>, timeout: Duration) -> Arc<SecondaryRefresher> {
        let store = ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(AuthorityCatalog::new(store.clone(), Default::default()).unwrap());
        Arc::new(SecondaryRefresher::new(
            store,
            catalog,
            zones,
            XfrClient::new(timeout),
        ))
    }

    fn secondary(
        name: &str,
        primary: std::net::SocketAddr,
        refresh_secs: u64,
    ) -> SecondaryZoneConfig {
        SecondaryZoneConfig {
            name: name.to_string(),
            masters: vec![primary.to_string()],
            refresh_secs,
            enabled: true,
            tsig_key: String::new(),
        }
    }

    /// A zone deleted while its refresh waits for another one is not created
    /// again by it.
    #[tokio::test]
    async fn a_zone_removed_while_waiting_is_not_recreated() {
        let (primary, mut asked) = silent_primary().await;
        let refresher = refresher(
            vec![
                secondary("first.test", primary, 3600),
                secondary("second.test", primary, 3600),
            ],
            Duration::from_millis(300),
        );
        let refresh = |name: &'static str| {
            let refresher = refresher.clone();
            tokio::spawn(async move { refresher.refresh_zone(name).await })
        };
        let first = refresh("first.test");
        asked.recv().await.unwrap();
        let second = refresh("second.test");
        tokio::task::yield_now().await;
        assert!(refresher.remove_zone("Second.Test.").is_some());
        assert!(first.await.unwrap().is_err());
        assert!(!second.await.unwrap().unwrap());
        assert!(refresher
            .store
            .find_zone_by_name("second.test")
            .unwrap()
            .is_none());
    }

    /// Each zone is checked on its own interval, not on the shortest one.
    #[tokio::test]
    async fn zones_are_refreshed_on_their_own_interval() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (often, rarely) = (closed.local_addr().unwrap(), silent_primary().await);
        let (rarely, mut rarely_asked) = rarely;
        let refresher = refresher(
            vec![
                secondary("often.test", often, 1),
                secondary("rarely.test", rarely, 3600),
            ],
            Duration::from_millis(200),
        );
        let mut next = Schedule::new();
        refresher.refresh_due(&mut next).await;
        assert_eq!(next.len(), 2);
        while rarely_asked.try_recv().is_ok() {}

        // Only the zone whose second has passed is asked for again.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let before = next.clone();
        refresher.refresh_due(&mut next).await;
        assert!(next["often.test"].1 > before["often.test"].1);
        assert_eq!(next["rarely.test"], before["rarely.test"]);
        assert!(rarely_asked.try_recv().is_err());

        // A changed configuration is used at once.
        refresher.set_zone(secondary("rarely.test", rarely, 1800));
        refresher.refresh_due(&mut next).await;
        assert!(rarely_asked.try_recv().is_ok());
    }

    /// A zone added while a round is running is pulled right after it, not
    /// an interval later.
    #[tokio::test]
    async fn a_zone_added_during_a_round_is_not_missed() {
        let (first, mut first_asked) = silent_primary().await;
        let (second, mut second_asked) = silent_primary().await;
        let config = |name: &str, primary: std::net::SocketAddr| SecondaryZoneConfig {
            name: name.to_string(),
            masters: vec![primary.to_string()],
            refresh_secs: 3600,
            enabled: true,
            tsig_key: String::new(),
        };
        let store = ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(AuthorityCatalog::new(store.clone(), Default::default()).unwrap());
        let refresher = Arc::new(SecondaryRefresher::new(
            store,
            catalog,
            vec![config("first.test", first)],
            XfrClient::new(std::time::Duration::from_millis(500)),
        ));
        let shutdown = CancellationToken::new();
        let running = tokio::spawn({
            let (refresher, shutdown) = (refresher.clone(), shutdown.clone());
            async move { refresher.run_forever(shutdown).await }
        });

        first_asked.recv().await.unwrap();
        refresher.set_zone(config("second.test", second));
        tokio::time::timeout(std::time::Duration::from_secs(10), second_asked.recv())
            .await
            .expect("the added zone is refreshed without waiting an interval")
            .unwrap();
        shutdown.cancel();
        running.abort();
    }

    #[test]
    fn strips_trailing_dot() {
        assert_eq!(strip_dot("www.example.com."), "www.example.com");
        assert_eq!(strip_dot("www.example.com"), "www.example.com");
    }
}
