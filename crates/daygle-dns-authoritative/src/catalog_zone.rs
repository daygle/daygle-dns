//! Consuming catalog zones (RFC 9432): each configured catalog is
//! transferred from its masters, and every member zone it lists is served
//! here as a secondary zone from the same masters. Zones the catalog drops
//! are removed again; so are those of a catalog taken out of the settings.
//! (Publishing this server's own catalog lives in [`crate::catalog`].)
//!
//! A catalog is checked on its `refresh_secs` (or at once when its master
//! sends a NOTIFY); it is transferred again only when its serial changed.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use daygle_dns_core::config::{
    normalize_zone_name, parse_master_addr, CatalogConsumerConfig, DaygleConfig,
    SecondaryZoneConfig,
};
use daygle_dns_core::error::{DaygleError, Result};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::catalog::AuthorityCatalog;
use crate::model::ZoneInput;
use crate::secondary::SecondaryRefresher;
use crate::store::ZoneStore;
use crate::transfer::XfrClient;

/// How often the loop looks for catalogs that are due (or newly added), at
/// most.
const TICK: Duration = Duration::from_secs(5);

/// The member zones a catalog lists (lowercase, no trailing dot), from its
/// transferred records. Fails unless the catalog declares schema version 2.
pub fn catalog_members(catalog: &Name, records: &[Record]) -> Result<Vec<String>> {
    let version = Name::from_ascii("version")
        .and_then(|v| v.append_domain(catalog))
        .map_err(|e| DaygleError::Proto(e.to_string()))?;
    let zones = Name::from_ascii("zones")
        .and_then(|v| v.append_domain(catalog))
        .map_err(|e| DaygleError::Proto(e.to_string()))?;
    let versions: Vec<String> = records
        .iter()
        .filter(|r| r.record_type() == RecordType::TXT && r.name.eq_case(&version))
        .filter_map(|r| match &r.data {
            RData::TXT(txt) => Some(txt.to_string()),
            _ => None,
        })
        .collect();
    if versions.len() != 1 || versions[0].trim_matches('"') != "2" {
        return Err(DaygleError::Proto(format!(
            "catalog zone {catalog} does not declare schema version 2 (found {versions:?})"
        )));
    }
    let mut seen_labels = HashSet::new();
    let mut members = Vec::new();
    for record in records {
        let RData::PTR(ptr) = &record.data else {
            continue;
        };
        // Members are exactly one label below `zones.<catalog>`; deeper
        // names are member properties.
        if record.name.num_labels() != zones.num_labels() + 1 || !zones.zone_of(&record.name) {
            continue;
        }
        // A unique label lists one zone (RFC 9432 §4.1: more is an error
        // for that member; the first is kept).
        if !seen_labels.insert(record.name.to_lowercase()) {
            continue;
        }
        let member = normalize_zone_name(&ptr.0.to_string());
        if !member.is_empty() && !members.contains(&member) {
            members.push(member);
        }
    }
    Ok(members)
}

/// Follows the configured catalog zones.
pub struct CatalogConsumer {
    store: ZoneStore,
    catalog: Arc<AuthorityCatalog>,
    refresher: Arc<SecondaryRefresher>,
    client: XfrClient,
    config: Arc<ArcSwap<DaygleConfig>>,
    /// Per catalog: the serial last applied, and when it was last checked.
    state: Mutex<HashMap<String, (Option<u32>, Instant)>>,
    wake: tokio::sync::Notify,
}

impl CatalogConsumer {
    pub fn new(
        store: ZoneStore,
        catalog: Arc<AuthorityCatalog>,
        refresher: Arc<SecondaryRefresher>,
        client: XfrClient,
        config: Arc<ArcSwap<DaygleConfig>>,
    ) -> Self {
        Self {
            store,
            catalog,
            refresher,
            client,
            config,
            state: Mutex::new(HashMap::new()),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// The configured catalog called `name`, if any.
    pub fn consumer(&self, name: &str) -> Option<CatalogConsumerConfig> {
        let name = normalize_zone_name(name);
        self.config
            .load()
            .authoritative
            .catalog_consumers
            .iter()
            .find(|c| normalize_zone_name(&c.name) == name)
            .cloned()
    }

    /// Check the catalog `name` now (after a NOTIFY), even if unchanged.
    pub fn wake(&self, name: &str) {
        self.state
            .lock()
            .expect("catalog state lock poisoned")
            .remove(&normalize_zone_name(name));
        self.wake.notify_one();
    }

    /// Run until `shutdown` is cancelled.
    pub async fn run_forever(&self, shutdown: CancellationToken) {
        loop {
            self.tick().await;
            let shortest = self
                .config
                .load()
                .authoritative
                .catalog_consumers
                .iter()
                .filter(|c| c.enabled)
                .map(|c| Duration::from_secs(c.refresh_secs.max(1)))
                .min()
                .unwrap_or(TICK);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(TICK.min(shortest)) => {}
            }
        }
    }

    /// Check every catalog that is due, and drop the zones of catalogs no
    /// longer configured.
    pub async fn tick(&self) {
        let consumers = self.config.load().authoritative.catalog_consumers.clone();
        let configured: HashSet<String> = consumers
            .iter()
            .map(|c| normalize_zone_name(&c.name))
            .collect();
        if let Err(e) = self.remove_orphans(&configured) {
            warn!(error = %e, "cannot remove the zones of a catalog no longer followed");
        }
        for consumer in consumers.iter().filter(|c| c.enabled) {
            let name = normalize_zone_name(&consumer.name);
            let due = {
                let state = self.state.lock().expect("catalog state lock poisoned");
                state.get(&name).is_none_or(|(_, checked)| {
                    checked.elapsed() >= Duration::from_secs(consumer.refresh_secs)
                })
            };
            if !due {
                continue;
            }
            if let Err(e) = self.refresh(consumer).await {
                warn!(catalog = %name, error = %e, "catalog zone refresh failed");
                // Try again on the catalog's next refresh, not every tick.
                let mut state = self.state.lock().expect("catalog state lock poisoned");
                let serial = state.get(&name).and_then(|(s, _)| *s);
                state.insert(name, (serial, Instant::now()));
            }
        }
    }

    /// Check one catalog: transfer it when its serial changed, then bring
    /// the member zones in line. Returns whether any zone was added or
    /// removed.
    pub async fn refresh(&self, consumer: &CatalogConsumerConfig) -> Result<bool> {
        let name = normalize_zone_name(&consumer.name);
        let apex = Name::from_utf8(format!("{name}."))
            .map_err(|e| DaygleError::Config(format!("catalog zone '{name}': {e}")))?;
        let last = self
            .state
            .lock()
            .expect("catalog state lock poisoned")
            .get(&name)
            .and_then(|(s, _)| *s);
        let mut last_error = None;
        for master in &consumer.masters {
            let addr = parse_master_addr(master)
                .map_err(|e| DaygleError::Config(format!("bad master '{master}': {e}")))?;
            let serial = match self.client.query_soa(addr, &apex).await {
                Ok(Some(soa)) => match &soa.data {
                    RData::SOA(soa) => soa.serial,
                    _ => continue,
                },
                Ok(None) => {
                    last_error = Some(DaygleError::Proto(format!(
                        "{master} has no SOA for catalog zone {name}"
                    )));
                    continue;
                }
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            let changed = if last == Some(serial) {
                // Unchanged: still make sure every member is being served
                // (e.g. after a restart, or a member deleted by hand).
                self.reconcile(consumer, None)?
            } else {
                let records = match self.client.axfr(addr, &apex).await {
                    Ok(records) => records,
                    Err(e) => {
                        last_error = Some(e);
                        continue;
                    }
                };
                let members = catalog_members(&apex, &records)?;
                info!(catalog = %name, serial, members = members.len(), "catalog zone transferred from {master}");
                self.reconcile(consumer, Some(&members))?
            };
            self.state
                .lock()
                .expect("catalog state lock poisoned")
                .insert(name, (Some(serial), Instant::now()));
            return Ok(changed);
        }
        Err(last_error.unwrap_or_else(|| {
            DaygleError::Proto(format!("no reachable master for catalog zone '{name}'"))
        }))
    }

    /// Serve every zone in `members` as a secondary from the catalog's
    /// masters, and remove the zones this catalog added that it no longer
    /// lists. With `members` `None` the list is unchanged: only make sure
    /// the zones already added are being refreshed.
    ///
    /// A member that cannot be added or removed does not hold up the others:
    /// they are served first, and then it is reported, so that the catalog is
    /// applied again on its next refresh.
    fn reconcile(
        &self,
        consumer: &CatalogConsumerConfig,
        members: Option<&[String]>,
    ) -> Result<bool> {
        let name = normalize_zone_name(&consumer.name);
        let owners = self.store.catalog_members()?;
        // Every zone here by lowercase name: its id, and whether this
        // catalog added it.
        let zones: HashMap<String, (String, bool)> = self
            .store
            .list_zones()?
            .into_iter()
            .map(|z| {
                let ours = owners.get(&z.id) == Some(&name);
                (z.name.to_ascii_lowercase(), (z.id, ours))
            })
            .collect();
        let owned = || zones.iter().filter(|(_, (_, ours))| *ours);
        let secondary = |zone: &str| SecondaryZoneConfig {
            name: zone.to_string(),
            masters: consumer.masters.clone(),
            refresh_secs: consumer.refresh_secs,
            enabled: true,
            tsig_key: String::new(),
        };
        let mut changed = false;
        let mut failures: Vec<String> = Vec::new();
        let wanted: Vec<String> = match members {
            Some(members) => members.to_vec(),
            None => owned().map(|(zone, _)| zone.clone()).collect(),
        };
        for member in &wanted {
            let config = secondary(member);
            match zones.get(&member.to_ascii_lowercase()) {
                Some((id, true)) => {
                    if self.refresher.zone_config(member).as_ref() != Some(&config) {
                        match self
                            .store
                            .set_secondary(id, &config.masters, config.refresh_secs)
                        {
                            Ok(()) => self.refresher.set_zone(config),
                            Err(e) => failures.push(format!("{member}: {e}")),
                        }
                    }
                }
                Some((_, false)) => {
                    warn!(
                        catalog = %name,
                        zone = %member,
                        "catalog lists a zone this server already has; leaving it alone"
                    );
                }
                None => match self.add_member(&name, &config) {
                    Ok(()) => {
                        self.refresher.set_zone(config);
                        info!(catalog = %name, zone = %member, "zone added from catalog");
                        changed = true;
                    }
                    Err(e) => failures.push(format!("'{member}' could not be added: {e}")),
                },
            }
        }
        if members.is_some() {
            let wanted: HashSet<&str> = wanted.iter().map(String::as_str).collect();
            for (zone, (id, _)) in owned() {
                if !wanted.contains(zone.as_str()) {
                    match self.remove_member(&name, zone, id) {
                        Ok(()) => changed = true,
                        Err(e) => failures.push(format!("'{zone}' could not be removed: {e}")),
                    }
                }
            }
        }
        if changed {
            self.catalog.reload()?;
        }
        if !failures.is_empty() {
            return Err(DaygleError::Config(format!(
                "catalog zone '{name}': {}",
                failures.join("; ")
            )));
        }
        Ok(changed)
    }

    /// Store a new member zone of `catalog`. When a later step fails the zone
    /// is taken out again: left behind, it would read as a zone of this
    /// server's own that the catalog must leave alone.
    fn add_member(&self, catalog: &str, config: &SecondaryZoneConfig) -> Result<()> {
        let zone = self.store.create_zone(&ZoneInput {
            name: config.name.clone(),
            ..Default::default()
        })?;
        self.store
            .set_secondary(&zone.id, &config.masters, config.refresh_secs)
            .and_then(|_| self.store.add_catalog_member(&zone.id, catalog))
            .inspect_err(|_| {
                if let Err(e) = self.store.delete_zone(&zone.id) {
                    warn!(catalog = %catalog, zone = %config.name, error = %e, "cannot remove a half-added catalog zone");
                }
            })?;
        Ok(())
    }

    fn remove_member(&self, catalog: &str, zone: &str, id: &str) -> Result<()> {
        // Out of the refresh list first: a refresh would create it again.
        let config = self.refresher.remove_zone(zone);
        if let Err(e) = self.store.delete_zone(id) {
            if let Some(config) = config {
                self.refresher.set_zone(config);
            }
            return Err(e);
        }
        info!(catalog = %catalog, zone = %zone, "zone removed: no longer in its catalog");
        Ok(())
    }

    /// Remove the zones added by catalogs that are no longer configured.
    fn remove_orphans(&self, configured: &HashSet<String>) -> Result<()> {
        let owners = self.store.catalog_members()?;
        if owners.values().all(|c| configured.contains(c)) {
            return Ok(());
        }
        for zone in self.store.list_zones()? {
            if let Some(catalog) = owners.get(&zone.id) {
                if !configured.contains(catalog) {
                    self.remove_member(catalog, &zone.name, &zone.id)?;
                }
            }
        }
        self.catalog.reload()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, rdata: RData) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), 0, rdata)
    }

    /// A member that cannot be added is reported, but the others are still
    /// added and the zones the catalog dropped are still removed.
    #[test]
    fn one_bad_member_does_not_hold_up_the_catalog() {
        let store = ZoneStore::open(":memory:").unwrap();
        let catalog = Arc::new(
            AuthorityCatalog::new(
                store.clone(),
                daygle_dns_core::config::AuthoritativeSettings::default(),
            )
            .unwrap(),
        );
        let refresher = Arc::new(SecondaryRefresher::new(
            store.clone(),
            catalog.clone(),
            Vec::new(),
            XfrClient::default(),
        ));
        let consumer = CatalogConsumer::new(
            store.clone(),
            catalog,
            refresher,
            XfrClient::default(),
            Arc::new(ArcSwap::from_pointee(DaygleConfig::default())),
        );
        let followed = CatalogConsumerConfig {
            name: "catalog.example".to_string(),
            masters: vec!["192.0.2.1".to_string()],
            refresh_secs: 300,
            enabled: true,
        };
        let names = || {
            let mut names: Vec<String> = store
                .list_zones()
                .unwrap()
                .into_iter()
                .map(|z| z.name)
                .collect();
            names.sort();
            names
        };
        let members =
            |list: &[&str]| -> Vec<String> { list.iter().map(|m| m.to_string()).collect() };
        assert!(consumer
            .reconcile(&followed, Some(&members(&["one.example", "old.example"])))
            .unwrap());
        assert_eq!(names(), ["old.example", "one.example"]);

        let bad = "bad name.example";
        let error = consumer
            .reconcile(
                &followed,
                Some(&members(&["one.example", bad, "two.example"])),
            )
            .unwrap_err();
        assert!(error.to_string().contains(bad), "{error}");
        assert_eq!(names(), ["one.example", "two.example"]);
    }

    #[test]
    fn members_are_read_from_a_version_2_catalog() {
        use hickory_proto::rr::rdata::{PTR, TXT};
        let apex = Name::from_ascii("catalog.example.").unwrap();
        let ptr = |n: &str| RData::PTR(PTR(Name::from_ascii(n).unwrap()));
        let mut records = vec![
            record(
                "version.catalog.example.",
                RData::TXT(
                    TXT::try_new(vec![b"2".to_vec()].into_iter()).expect("a TXT chunk fits"),
                ),
            ),
            record("a1.zones.catalog.example.", ptr("One.Example.")),
            record("b2.zones.catalog.example.", ptr("two.example.")),
            // A second PTR for the same label is ignored.
            record("b2.zones.catalog.example.", ptr("other.example.")),
            // Properties sit deeper and are not members.
            record("group.a1.zones.catalog.example.", ptr("x.example.")),
            // The same zone twice is listed once.
            record("c3.zones.catalog.example.", ptr("one.example.")),
        ];
        assert_eq!(
            catalog_members(&apex, &records).unwrap(),
            ["one.example", "two.example"]
        );
        records[0] = record(
            "version.catalog.example.",
            RData::TXT(TXT::try_new(vec![b"1".to_vec()].into_iter()).expect("a TXT chunk fits")),
        );
        assert!(catalog_members(&apex, &records).is_err());
        records.remove(0);
        assert!(catalog_members(&apex, &records).is_err());
    }
}
