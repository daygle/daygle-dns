//! Registration dates of domains, looked up over RDAP (RFC 9082/9083), for
//! the Newly Registered Domains category.
//!
//! The first query for a registered domain waits for its lookup (up to
//! [`LOOKUP_WAIT`]; queries for the same domain meanwhile share it), and
//! later queries get the remembered date. A lookup slower than that is
//! answered as usual and judged from the next query on. The RDAP
//! server of each TLD comes from IANA's bootstrap file (RFC 9224), fetched
//! once a day. TLDs without an RDAP server (some country codes) are never
//! judged.
//!
//! Each lookup tells the TLD's registry which domain was asked about (not
//! who asked), which is why the category is opt-in per filtering group.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tracing::debug;

/// IANA's RDAP bootstrap file for domain names.
pub const IANA_BOOTSTRAP: &str = "https://data.iana.org/rdap/dns.json";

/// A domain registered less than this long ago is newly registered.
pub const NEWLY_REGISTERED: Duration = Duration::from_secs(30 * 24 * 3600);

/// How long a known registration date is trusted before it is looked up
/// again (a domain can be dropped and registered anew).
const DATE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// How long a failed or dateless lookup waits before it is tried again.
const RETRY: Duration = Duration::from_secs(6 * 3600);
/// How long the bootstrap file is used before it is fetched again.
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
/// Most domains remembered; past it the expired ones are dropped, and all
/// of them if none has expired.
const CAP: usize = 50_000;
/// How long a query waits for its domain's registration date.
pub const LOOKUP_WAIT: Duration = Duration::from_secs(2);
/// Most RDAP lookups running at once, so a burst of new names cannot flood
/// the registries (which rate-limit) or this server.
const CONCURRENT: usize = 4;
/// Most of an RDAP answer (or of the bootstrap file) that is read. Domain
/// objects are a few kilobytes and the bootstrap file some tens: a server
/// sending more is not answering the question.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// TLD -> RDAP base URL, from the bootstrap file.
type Bootstrap = HashMap<String, String>;

/// What a domain's registry says about it now (its RDAP `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryStatus {
    /// Registered and not on hold.
    Active,
    /// Put on hold by the registry (`server hold`) or the registrar
    /// (`client hold`): taken out of the DNS, which is how registries and
    /// registrars take down abusive domains. Holds that are part of a
    /// domain's normal expiry (`redemption period`, `pending delete`) are not
    /// takedowns and read as [`Self::Active`]. Holds the named status.
    Suspended(String),
}

/// Registration dates of registered domains, filled in the background.
pub struct RegistrationDates {
    client: reqwest::Client,
    bootstrap_url: String,
    bootstrap: tokio::sync::Mutex<Option<(Instant, Arc<Bootstrap>)>>,
    /// Registration dates (when the registry gave one) by domain.
    domains: Arc<crate::lookup_cache::LookupCache<String, Option<DateTime<Utc>>>>,
    permits: Semaphore,
}

impl std::fmt::Debug for RegistrationDates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationDates")
            .field("bootstrap_url", &self.bootstrap_url)
            .finish_non_exhaustive()
    }
}

impl Default for RegistrationDates {
    fn default() -> Self {
        Self::new(IANA_BOOTSTRAP)
    }
}

impl RegistrationDates {
    /// Look RDAP servers up in the bootstrap file at `bootstrap_url`.
    pub fn new(bootstrap_url: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("daygle-dns/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .unwrap_or_default();
        Self {
            client,
            bootstrap_url: bootstrap_url.to_string(),
            bootstrap: tokio::sync::Mutex::new(None),
            domains: Arc::new(crate::lookup_cache::LookupCache::new(CAP)),
            permits: Semaphore::new(CONCURRENT),
        }
    }

    /// The bootstrap file this looks RDAP servers up in.
    pub fn bootstrap_url(&self) -> &str {
        &self.bootstrap_url
    }

    /// When `domain` (a registered domain, lowercase ASCII) was registered,
    /// when known: from the cache, or looked up now and waited for up to
    /// [`LOOKUP_WAIT`]. `None` when the registry gives no date, the TLD has
    /// no RDAP server, the lookup is still running, or all lookup slots are
    /// busy. Saturated lookups are retried on a later query.
    pub async fn registration_date(self: &Arc<Self>, domain: &str) -> Option<DateTime<Utc>> {
        let this = Arc::clone(self);
        let key = domain.to_string();
        self.domains
            .get(key.clone(), LOOKUP_WAIT, async move {
                // Do not queue an unbounded number of tasks behind the four
                // running lookups during a flood of distinct domain names.
                let Ok(_permit) = this.permits.try_acquire() else {
                    // Saturation is temporary, not a failed registry lookup.
                    return (None, Duration::ZERO);
                };
                let date = this.look_up(&key).await;
                (date, if date.is_some() { DATE_TTL } else { RETRY })
            })
            .await
            .flatten()
    }

    /// What `domain`'s registry says about it now: looked up fresh, never
    /// cached, so a takedown is seen as soon as the registry publishes it.
    /// `None` when the TLD has no RDAP server, the lookup failed, the domain
    /// is not registered, or all lookup slots are busy.
    pub async fn registry_status(self: &Arc<Self>, domain: &str) -> Option<RegistryStatus> {
        let _permit = self.permits.try_acquire().ok()?;
        registry_status_of(&self.fetch(domain).await?)
    }

    /// Whether a domain registered at `date` is newly registered now.
    pub fn is_new(date: DateTime<Utc>) -> bool {
        Utc::now()
            .signed_duration_since(date)
            .to_std()
            .map_or(true, |age| age < NEWLY_REGISTERED)
    }

    /// The hosts these lookups contact: the bootstrap file's and every RDAP
    /// server it names. They are this server's own traffic, never a client's
    /// browsing, so the AI must not judge them: `rdap.registry.click` read as
    /// malware from its TLD. Fetches the bootstrap file when it is missing or
    /// a day old; without it, only the bootstrap file's host.
    pub async fn server_hosts(&self) -> HashSet<String> {
        let table = self.bootstrap().await;
        hosts_of(&self.bootstrap_url, table.as_deref())
    }

    /// [`Self::server_hosts`] without waiting: from the bootstrap table
    /// already fetched, or `None` while there is none (or it is being
    /// fetched).
    pub fn cached_server_hosts(&self) -> Option<HashSet<String>> {
        let cached = self.bootstrap.try_lock().ok()?;
        let (_, table) = cached.as_ref()?;
        Some(hosts_of(&self.bootstrap_url, Some(table)))
    }

    async fn look_up(&self, domain: &str) -> Option<DateTime<Utc>> {
        registration_date(&self.fetch(domain).await?)
    }

    /// `domain`'s RDAP domain object, from the registry the bootstrap file
    /// names for its TLD.
    async fn fetch(&self, domain: &str) -> Option<serde_json::Value> {
        // The name comes from a client's query and goes into a URL.
        if !is_host_name(domain) {
            return None;
        }
        let bootstrap = self.bootstrap().await?;
        let tld = domain.rsplit('.').next()?;
        let base = bootstrap.get(tld)?;
        let url = format!("{}/domain/{domain}", base.trim_end_matches('/'));
        let response = match self.client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                debug!(%domain, status = %r.status(), "RDAP lookup refused");
                return None;
            }
            Err(e) => {
                debug!(%domain, error = %e, "RDAP lookup failed");
                return None;
            }
        };
        read_json(response).await
    }

    /// The bootstrap table, fetched when missing or a day old. A failed
    /// fetch keeps the old table, if any.
    async fn bootstrap(&self) -> Option<Arc<Bootstrap>> {
        let mut cached = self.bootstrap.lock().await;
        if let Some((at, table)) = cached.as_ref() {
            if at.elapsed() < BOOTSTRAP_TTL {
                return Some(Arc::clone(table));
            }
        }
        let fetched = async {
            let response = self
                .client
                .get(&self.bootstrap_url)
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?;
            parse_bootstrap(&read_json(response).await?)
        }
        .await;
        match fetched {
            Some(table) => {
                let table = Arc::new(table);
                *cached = Some((Instant::now(), Arc::clone(&table)));
                Some(table)
            }
            None => {
                debug!(url = %self.bootstrap_url, "cannot fetch the RDAP bootstrap file");
                cached.as_ref().map(|(_, table)| Arc::clone(table))
            }
        }
    }
}

/// Whether `domain` is made of host name labels only (letters, digits and
/// inner hyphens). A query name can hold any byte, and Hickory writes the
/// unusual ones with a backslash, which a URL parser reads as `/`: a name
/// with `/`, `?` or `#` in a label would otherwise pick the path, query or
/// fragment of the request sent to the registry.
fn is_host_name(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The JSON body of `response`, read up to [`MAX_BODY_BYTES`]. `None` when
/// it is larger, cut short or not JSON.
async fn read_json(mut response: reqwest::Response) -> Option<serde_json::Value> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY_BYTES as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

/// The lowercase host of `url`, when it names one.
pub fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url.trim())
        .ok()?
        .host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
}

/// The bootstrap file's host and the host of every server in `table`.
fn hosts_of(bootstrap_url: &str, table: Option<&Bootstrap>) -> HashSet<String> {
    table
        .into_iter()
        .flat_map(|table| table.values())
        .map(String::as_str)
        .chain(std::iter::once(bootstrap_url))
        .filter_map(host_of)
        .collect()
}

/// The TLD -> base URL table of an RDAP bootstrap file (RFC 9224):
/// `{"services": [[["com", "net"], ["https://rdap.example/"]], ...]}`.
/// HTTPS URLs are preferred where a service lists several.
fn parse_bootstrap(body: &serde_json::Value) -> Option<Bootstrap> {
    let mut table = Bootstrap::new();
    for service in body.get("services")?.as_array()? {
        let (Some(tlds), Some(urls)) = (
            service.get(0).and_then(|v| v.as_array()),
            service.get(1).and_then(|v| v.as_array()),
        ) else {
            continue;
        };
        let urls: Vec<&str> = urls.iter().filter_map(|u| u.as_str()).collect();
        let Some(url) = urls
            .iter()
            .find(|u| u.starts_with("https://"))
            .or_else(|| urls.first())
        else {
            continue;
        };
        for tld in tlds.iter().filter_map(|t| t.as_str()) {
            table.insert(tld.to_ascii_lowercase(), url.to_string());
        }
    }
    Some(table)
}

/// The registry's status of an RDAP domain object (RFC 9083 section 4.6; the
/// values are RFC 8056's, written with spaces, though some servers send EPP's
/// camel case). A missing status list reads as active: the object exists.
///
/// A hold is read as part of a normal expiry, not a takedown, when the
/// statuses say so (`auto renew period`, which follows expiration and is when
/// a registrar holds an unpaid domain, `redemption period`, `pending delete`,
/// `pending restore`) or the domain's `expiration` event has passed: the
/// wording varies between registries, the date does not.
fn registry_status_of(body: &serde_json::Value) -> Option<RegistryStatus> {
    registry_status_at(body, Utc::now())
}

fn registry_status_at(body: &serde_json::Value, now: DateTime<Utc>) -> Option<RegistryStatus> {
    let statuses: Vec<String> = body
        .get("status")
        .and_then(|s| s.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str())
                .map(|v| v.to_ascii_lowercase().replace([' ', '_', '-'], ""))
                .collect()
        })
        .unwrap_or_default();
    let expired = event_date(body, "expiration").is_some_and(|date| date <= now);
    let expiring = expired
        || statuses.iter().any(|s| {
            matches!(
                s.as_str(),
                "autorenewperiod" | "redemptionperiod" | "pendingdelete" | "pendingrestore"
            )
        });
    let hold = statuses
        .iter()
        .find(|s| matches!(s.as_str(), "serverhold" | "clienthold"));
    Some(match hold {
        Some(hold) if !expiring => RegistryStatus::Suspended(
            if hold == "serverhold" {
                "server hold"
            } else {
                "client hold"
            }
            .to_string(),
        ),
        _ => RegistryStatus::Active,
    })
}

/// The `registration` event's date of an RDAP domain object.
fn registration_date(body: &serde_json::Value) -> Option<DateTime<Utc>> {
    event_date(body, "registration")
}

/// The date of an RDAP domain object's `action` event.
fn event_date(body: &serde_json::Value, action: &str) -> Option<DateTime<Utc>> {
    body.get("events")?
        .as_array()?
        .iter()
        .find(|e| e.get("eventAction").and_then(|a| a.as_str()) == Some(action))
        .and_then(|e| e.get("eventDate")?.as_str())
        .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
        .map(|d| d.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn saturated_lookups_do_not_queue_or_cache_a_failure() {
        let dates = Arc::new(RegistrationDates::default());
        let _permits = dates.permits.acquire_many(CONCURRENT as u32).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            dates.registration_date("example.com"),
        )
        .await;
        assert_eq!(result.unwrap(), None);

        // The temporary saturation must not cache a failure for six hours.
        let expected = Utc::now();
        assert_eq!(
            dates
                .domains
                .get(
                    "example.com".to_string(),
                    Duration::from_secs(1),
                    async move { (Some(expected), DATE_TTL) }
                )
                .await,
            Some(Some(expected))
        );
    }

    #[test]
    fn only_host_names_are_looked_up() {
        assert!(is_host_name("example.com"));
        assert!(is_host_name("xn--bcher-kva.example"));
        assert!(is_host_name("a-1.co.uk"));
        // As Hickory writes labels holding `/`, `?`, `#` or a dot.
        assert!(!is_host_name("a\\/..\\/ip\\/192.0.2.1.com"));
        assert!(!is_host_name("a\\?x=1.com"));
        assert!(!is_host_name("a\\#b.com"));
        assert!(!is_host_name("a\\.b.com"));
        assert!(!is_host_name("under_score.com"));
        assert!(!is_host_name("-lead.com"));
        assert!(!is_host_name("trail-.com"));
        assert!(!is_host_name("double..com"));
        assert!(!is_host_name(""));
    }

    #[test]
    fn bootstrap_maps_tlds_to_https_servers() {
        let table = parse_bootstrap(&json!({
            "version": "1.0",
            "services": [
                [["com", "NET"], ["http://rdap.example/", "https://rdap.example/"]],
                [["org"], ["https://rdap.org.example/v1/"]],
                ["broken"]
            ]
        }))
        .unwrap();
        assert_eq!(table["com"], "https://rdap.example/");
        assert_eq!(table["net"], "https://rdap.example/");
        assert_eq!(table["org"], "https://rdap.org.example/v1/");
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn the_server_hosts_are_the_bootstrap_and_every_rdap_server() {
        let table = parse_bootstrap(&json!({
            "services": [
                [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
                [["click"], ["https://RDAP.Registry.Click/rdap/"]],
                [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]]
            ]
        }))
        .unwrap();
        let hosts = hosts_of(IANA_BOOTSTRAP, Some(&table));
        let mut hosts: Vec<_> = hosts.into_iter().collect();
        hosts.sort();
        assert_eq!(
            hosts,
            [
                "data.iana.org",
                "rdap.publicinterestregistry.org",
                "rdap.registry.click",
                "rdap.verisign.com"
            ]
        );
        // Before the bootstrap file is in, only its own host.
        assert_eq!(
            hosts_of(IANA_BOOTSTRAP, None)
                .into_iter()
                .collect::<Vec<_>>(),
            ["data.iana.org"]
        );
        assert_eq!(host_of("not a url"), None);
    }

    #[test]
    fn a_hold_reads_as_a_takedown_unless_the_domain_is_expiring() {
        assert_eq!(
            registry_status_of(&json!({"status": ["active"]})),
            Some(RegistryStatus::Active)
        );
        assert_eq!(registry_status_of(&json!({})), Some(RegistryStatus::Active));
        assert_eq!(
            registry_status_of(&json!({"status": ["server hold", "client transfer prohibited"]})),
            Some(RegistryStatus::Suspended("server hold".to_string()))
        );
        // EPP's camel case, as some servers send it.
        assert_eq!(
            registry_status_of(&json!({"status": ["clientHold"]})),
            Some(RegistryStatus::Suspended("client hold".to_string()))
        );
        // A lapsed registration is held on its way out: not a takedown.
        assert_eq!(
            registry_status_of(&json!({"status": ["client hold", "redemption period"]})),
            Some(RegistryStatus::Active)
        );
        assert_eq!(
            registry_status_of(&json!({"status": ["server hold", "pending delete"]})),
            Some(RegistryStatus::Active)
        );
        // Held in the grace period after expiry, unpaid: not a takedown.
        assert_eq!(
            registry_status_of(&json!({"status": ["client hold", "auto renew period"]})),
            Some(RegistryStatus::Active)
        );
        // A hold on a domain past its expiration date is expiry, however the
        // registry words it; before that date it is a takedown.
        let held = json!({
            "status": ["client hold"],
            "events": [{"eventAction": "expiration", "eventDate": "2026-06-01T00:00:00Z"}]
        });
        let before = DateTime::parse_from_rfc3339("2026-05-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let after = DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            registry_status_at(&held, before),
            Some(RegistryStatus::Suspended("client hold".to_string()))
        );
        assert_eq!(
            registry_status_at(&held, after),
            Some(RegistryStatus::Active)
        );
    }

    #[test]
    fn registration_dates_are_read_from_events() {
        let date = registration_date(&json!({
            "objectClassName": "domain",
            "events": [
                {"eventAction": "last changed", "eventDate": "2024-05-01T00:00:00Z"},
                {"eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z"}
            ]
        }))
        .unwrap();
        assert_eq!(date.to_rfc3339(), "1997-09-15T04:00:00+00:00");
        assert!(!RegistrationDates::is_new(date));
        assert!(RegistrationDates::is_new(
            Utc::now() - chrono::Duration::days(3)
        ));
        assert_eq!(registration_date(&json!({"events": []})), None);
    }
}
