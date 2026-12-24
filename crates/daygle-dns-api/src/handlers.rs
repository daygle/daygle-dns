//! HTTP handlers for the REST API.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Datelike;
use daygle_dns_authoritative::model::{
    MoveDirection, RecordInput, RecordState, SoaEdit, SplitHorizonEntry, SplitHorizonEntryInput,
    SplitHorizonNetworkInput, ZoneInput, ZoneState,
};
use daygle_dns_authoritative::store::{MoveResult, ZoneStore};
use daygle_dns_core::VERSION;
use serde::{Deserialize, Serialize};

use crate::version::{self, By, Pair};
use crate::AppState;

/// A uniform error response body.
#[derive(Serialize)]
struct ApiError {
    error: String,
}

pub(crate) fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: message.into(),
        }),
    )
        .into_response()
}

pub(crate) fn map_err(e: daygle_dns_core::error::DaygleError) -> Response {
    let status = match &e {
        daygle_dns_core::error::DaygleError::NotFound(_) => StatusCode::NOT_FOUND,
        daygle_dns_core::error::DaygleError::AlreadyExists(_) => StatusCode::CONFLICT,
        daygle_dns_core::error::DaygleError::InvalidRecord(_)
        | daygle_dns_core::error::DaygleError::InvalidPolicy(_)
        | daygle_dns_core::error::DaygleError::Config(_) => StatusCode::BAD_REQUEST,
        daygle_dns_core::error::DaygleError::Changed(_) => StatusCode::PRECONDITION_FAILED,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_response(status, e.to_string())
}

/// Longest password accepted anywhere. Far above any real passphrase; it
/// only bounds the work (and memory) an unauthenticated request can cause.
const MAX_PASSWORD_LEN: usize = 1024;

/// Concurrent PBKDF2 computations. Each takes a CPU core for a noticeable
/// time (600k iterations, OWASP's current recommendation), so bound them: a
/// login flood then queues here instead of starving the DNS listeners of CPU.
static PASSWORD_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// Run a PBKDF2 job on the blocking pool (never on an async worker thread,
/// where it would stall every task scheduled there, DNS included).
async fn password_work<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> T {
    let _permit = password_permit().await;
    run_password_job(job).await
}

/// A slot for one PBKDF2 computation (see [`PASSWORD_WORK`]).
async fn password_permit() -> tokio::sync::SemaphorePermit<'static> {
    PASSWORD_WORK
        .acquire()
        .await
        .expect("password semaphore is never closed")
}

/// Run a PBKDF2 job on the blocking pool; the caller holds a permit.
async fn run_password_job<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(job)
        .await
        .expect("password hashing task panicked")
}

/// [`daygle_dns_core::auth::hash_password`] off the async runtime.
async fn hash_password(password: &str) -> String {
    let password = password.to_string();
    password_work(move || daygle_dns_core::auth::hash_password(&password)).await
}

/// Shorten attacker-controlled text before it is written to the in-memory
/// log ring (an unauthenticated login may carry megabytes in `username`).
fn log_safe(value: &str) -> String {
    const MAX: usize = 64;
    let mut out: String = value
        .chars()
        .take(MAX)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if value.chars().count() > MAX {
        out.push_str("...");
    }
    out
}

/// The secrets kept in one settings field each, by section and field.
const SECRETS: [(&str, &str); 7] = [
    ("alerts", "smtp_password"),
    ("alerts", "webhook_url"),
    ("log_export", "authorization"),
    ("telemetry", "headers"),
    ("ha", "vrrp_password"),
    ("ha", "witness_secret"),
    ("policy", "safe_browsing_key"),
];

/// A version of each of the [`SECRETS`] that is set, by `section.field`: all
/// `[redacted]`, they would look the same after one was replaced.
pub(crate) fn secret_versions(
    config: &daygle_dns_core::config::DaygleConfig,
) -> std::result::Result<serde_json::Value, serde_json::Error> {
    let value = serde_json::to_value(config)?;
    let mut versions = serde_json::Map::new();
    for (section, field) in SECRETS {
        let secret = value[section][field].as_str().unwrap_or_default();
        if !secret.is_empty() {
            let version = version::of(&(section, field, secret))?;
            versions.insert(format!("{section}.{field}"), version.into());
        }
    }
    Ok(versions.into())
}

/// Serialize a configuration for the browser with secrets removed: password
/// hashes, the static API token, TSIG shared secrets, the SMTP password, the
/// alert webhook URL, the log export authorization, the Safe Browsing API key
/// and the HA VRRP password are write-only and never echoed back, not even to
/// admins (viewers can read this endpoint, a TSIG secret authorizes zone
/// transfers and dynamic updates, a VRRP password authorizes floating-address
/// takeover, and a Slack-style webhook URL lets anyone holding it post into the
/// operator's alert channel).
fn redacted_config_json(
    config: &daygle_dns_core::config::DaygleConfig,
) -> std::result::Result<serde_json::Value, serde_json::Error> {
    let mut value = serde_json::to_value(config)?;
    if let Some(keys) = value
        .get_mut("authoritative")
        .and_then(|a| a.get_mut("tsig_keys"))
        .and_then(|k| k.as_array_mut())
    {
        for key in keys.iter_mut().filter_map(|k| k.as_object_mut()) {
            key.insert("secret".to_string(), serde_json::json!("[redacted]"));
        }
    }
    for (section, field) in SECRETS {
        if let Some(secret) = value.get_mut(section).and_then(|s| s.get_mut(field)) {
            let set = secret.as_str().is_some_and(|s| !s.is_empty());
            *secret = serde_json::json!(if set { REDACTED } else { "" });
        }
    }
    if let Some(api) = value.get_mut("api").and_then(|a| a.as_object_mut()) {
        let token = api.get("api_token").and_then(|t| t.as_str()).unwrap_or("");
        let redacted = if token.is_empty() { "" } else { "[redacted]" };
        api.insert("api_token".to_string(), serde_json::json!(redacted));
        if let Some(users) = api.get_mut("users").and_then(|u| u.as_array_mut()) {
            for user in users.iter_mut() {
                if let Some(obj) = user.as_object_mut() {
                    obj.insert("password_hash".to_string(), serde_json::json!("[redacted]"));
                }
            }
        }
    }
    Ok(value)
}

/// Alert settings as submitted, trimmed, with the redaction placeholder
/// standing for the stored SMTP password or webhook URL (a console that saves
/// the redacted configuration back unchanged must not erase either).
fn normalize_alerts(
    input: &daygle_dns_core::config::AlertSettings,
    stored: &daygle_dns_core::config::AlertSettings,
) -> daygle_dns_core::config::AlertSettings {
    let smtp_password = if input.smtp_password == REDACTED {
        stored.smtp_password.clone()
    } else {
        input.smtp_password.clone()
    };
    let webhook_url = if input.webhook_url == REDACTED {
        stored.webhook_url.clone()
    } else {
        input.webhook_url.trim().to_string()
    };
    daygle_dns_core::config::AlertSettings {
        webhook_url,
        smtp_server: input.smtp_server.trim().to_string(),
        smtp_security: input.smtp_security.trim().to_ascii_lowercase(),
        smtp_username: input.smtp_username.trim().to_string(),
        smtp_password,
        email_from: input.email_from.trim().to_string(),
        email_to: input
            .email_to
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect(),
        ..input.clone()
    }
}

/// Telemetry settings as submitted, trimmed, with the redaction
/// placeholder standing for the stored headers.
fn normalize_telemetry(
    input: &daygle_dns_core::config::TelemetrySettings,
    stored: &daygle_dns_core::config::TelemetrySettings,
) -> daygle_dns_core::config::TelemetrySettings {
    let headers = if input.headers == REDACTED {
        stored.headers.clone()
    } else {
        input.headers.trim().to_string()
    };
    daygle_dns_core::config::TelemetrySettings {
        endpoint: input.endpoint.trim().to_string(),
        service_name: input.service_name.trim().to_string(),
        headers,
        ..input.clone()
    }
}

/// Query export settings as submitted, trimmed, with the redaction
/// placeholder standing for the stored authorization.
fn normalize_log_export(
    input: &daygle_dns_core::config::LogExportSettings,
    stored: &daygle_dns_core::config::LogExportSettings,
) -> daygle_dns_core::config::LogExportSettings {
    let authorization = if input.authorization == REDACTED {
        stored.authorization.clone()
    } else {
        input.authorization.trim().to_string()
    };
    let format = input.format.trim().to_ascii_lowercase();
    daygle_dns_core::config::LogExportSettings {
        url: input.url.trim().to_string(),
        format: if format.is_empty() {
            "ndjson".to_string()
        } else {
            format
        },
        authorization,
        ..input.clone()
    }
}

/// Stands for a stored secret in what the browser sees and sends back.
const REDACTED: &str = "[redacted]";
/// What a redacted secret reads as in the API.
pub(crate) const REDACTED_VALUE: &str = REDACTED;

/// Query for `GET /api/reports`.
#[derive(Deserialize)]
pub struct ReportQuery {
    /// How far back, in hours (default 24, at most 90 days).
    pub hours: Option<u64>,
    /// Only this client.
    pub client: Option<String>,
    /// How many entries each list shows (default 20, at most 100).
    pub top: Option<usize>,
}

/// `GET /api/reports` - a summary of the query log: totals, the most
/// active clients and the most asked and most blocked domains.
pub async fn report(State(state): State<AppState>, Query(q): Query<ReportQuery>) -> Response {
    run_blocking(move || {
        let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
        let top = q.top.unwrap_or(20).clamp(1, 100);
        let client = q.client.as_deref().map(str::trim).filter(|c| !c.is_empty());
        let summary = crate::reports::summary(
            &state,
            std::time::Duration::from_secs(hours * 3600),
            client,
            top,
        );
        match summary {
            Ok(report) => Json(serde_json::json!({
                "hours": hours,
                "query_log_enabled": state.config.load().logging.query_db_enabled,
                "report": report,
            }))
            .into_response(),
            Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    })
    .await
}

/// Body of `POST /api/reports/send`: the settings to use (saved or not);
/// omitted, the saved ones.
#[derive(Deserialize, Default)]
pub struct SendReportInput {
    #[serde(default)]
    pub reports: Option<daygle_dns_core::config::ReportSettings>,
}

/// `POST /api/reports/send` - send the scheduled report now.
pub async fn send_report(
    State(state): State<AppState>,
    body: Option<Json<SendReportInput>>,
) -> Response {
    let settings = body
        .and_then(|Json(b)| b.reports)
        .unwrap_or_else(|| state.config.load().reports.clone());
    if let Err(msg) = settings.check() {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    match crate::reports::send(&state, &settings).await {
        Ok(()) => Json(serde_json::json!({ "sent": true })).into_response(),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, e),
    }
}

/// `GET /api/policy/services` - the services a filtering group can block.
pub async fn blockable_services() -> Response {
    Json(serde_json::json!({ "services": daygle_dns_policy::services::SERVICES })).into_response()
}

/// `GET /api/policy/security` - the security categories a filtering group
/// can block.
pub async fn security_categories(State(state): State<AppState>) -> Response {
    // Each feed-backed category's download state, so the console can say
    // when a list has not been downloaded yet or failed to update.
    let status = state.advanced_blocking.load().lists().feeds().status();
    let categories: Vec<serde_json::Value> = daygle_dns_policy::security::SECURITY_CATEGORIES
        .iter()
        .map(|c| {
            let mut value = serde_json::json!(c);
            if c.feed.is_some() {
                value["feed_status"] = serde_json::json!(status.get(c.id));
            }
            value
        })
        .collect();
    Json(serde_json::json!({ "categories": categories })).into_response()
}

/// `GET /api/rpz` - each response policy zone's state.
pub async fn rpz_status(State(state): State<AppState>) -> Response {
    let zones = state.rpz.as_ref().map(|m| m.status()).unwrap_or_default();
    Json(serde_json::json!({ "zones": zones })).into_response()
}

/// Query of `GET /api/devices`.
#[derive(Deserialize)]
pub struct DevicesQuery {
    pub hours: Option<u64>,
}

/// `GET /api/devices` - the devices seen in the last `hours` (default a
/// week), holding a DHCP lease or named by hand, with their names.
pub async fn list_devices(
    State(state): State<AppState>,
    Query(q): Query<DevicesQuery>,
) -> Response {
    let hours = q.hours.unwrap_or(24 * 7).clamp(1, 24 * 90);
    match crate::devices::devices(&state, std::time::Duration::from_secs(hours * 3600)).await {
        Ok(devices) => Json(serde_json::json!({
            "hours": hours,
            "query_log_enabled": state.config.load().logging.query_db_enabled,
            "devices": devices,
        }))
        .into_response(),
        Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Body of `PUT /api/devices/name`.
#[derive(Deserialize)]
pub struct DeviceNameInput {
    pub address: String,
    #[serde(default)]
    pub mac: String,
    /// Empty: forget the name.
    #[serde(default)]
    pub name: String,
}

/// The address of a device and the key its name is kept under.
fn named_device<'a>(address: &'a str, mac: &str) -> Result<(&'a str, String), Response> {
    let bad = |message| Err(error_response(StatusCode::BAD_REQUEST, message));
    let (address, mac) = (address.trim(), mac.trim());
    if address.parse::<std::net::IpAddr>().is_err() {
        return bad("not an IP address");
    }
    if !mac.is_empty() && daygle_dns_core::dhcp::normalize_mac(mac).is_none() {
        return bad("not a MAC address");
    }
    Ok((address, crate::devices::name_key(address, mac)))
}

/// Query of `GET /api/devices/name`.
#[derive(Deserialize)]
pub struct DeviceNameQuery {
    pub address: String,
    #[serde(default)]
    pub mac: String,
}

/// `GET /api/devices/name` - the name given to a device by hand (empty when
/// it has none), with the version `PUT` takes as `If-Match`.
pub async fn get_device_name(
    State(state): State<AppState>,
    Query(q): Query<DeviceNameQuery>,
) -> Response {
    run_blocking(move || {
        let (address, key) = match named_device(&q.address, &q.mac) {
            Ok(device) => device,
            Err(response) => return response,
        };
        match state.catalog.store().device_name(address, &key) {
            Ok(name) => version::tagged(
                Json(serde_json::json!({ "address": address, "mac": q.mac.trim(), "name": name }))
                    .into_response(),
                &name,
            ),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `PUT /api/devices/name` - name a device (by its MAC address when one is
/// given, else by its IP address), or forget its name.
pub async fn set_device_name(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeviceNameInput>,
) -> Response {
    run_blocking(move || {
        let (address, key) = match named_device(&input.address, &input.mac) {
            Ok(device) => device,
            Err(response) => return response,
        };
        let name = input.name.trim();
        if name.chars().count() > crate::devices::MAX_NAME || name.chars().any(char::is_control) {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!(
                    "a device name is at most {} characters, on one line",
                    crate::devices::MAX_NAME
                ),
            );
        }
        let check = version::guard(&headers, String::clone);
        match state
            .catalog
            .store()
            .set_device_name(address, &key, name, &check)
        {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `GET /api/dhcp` - the DHCP server's status, the network interfaces it
/// can serve and the leases.
pub async fn dhcp_status(State(state): State<AppState>) -> Response {
    let Some(dhcp) = &state.dhcp else {
        return error_response(StatusCode::NOT_FOUND, "DHCP is not available");
    };
    // By address, IPv4 first (the table is ordered).
    let leases = dhcp.leases();
    Json(serde_json::json!({
        "status": dhcp.status(),
        "interfaces": daygle_dns_dhcp::net::interfaces(),
        "leases": leases,
    }))
    .into_response()
}

/// `GET /api/dhcp/leases/{address}` - one lease, with the version `DELETE`
/// takes as `If-Match`.
pub async fn get_dhcp_lease(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Response {
    let Some(dhcp) = &state.dhcp else {
        return error_response(StatusCode::NOT_FOUND, "DHCP is not available");
    };
    match address.trim().parse().ok().and_then(|ip| dhcp.lease(&ip)) {
        Some(lease) => version::tagged(Json(&lease).into_response(), &lease_version(&lease)),
        None => error_response(StatusCode::NOT_FOUND, "no lease for that address"),
    }
}

/// What a lease's version is made of: who has the address. Renewing it makes
/// no new one.
fn lease_version(lease: &daygle_dns_core::dhcp::DhcpLease) -> (String, String) {
    (lease.scope.clone(), lease.client_id.clone())
}

/// `DELETE /api/dhcp/leases/{address}` - forget a lease and remove its
/// DNS names.
pub async fn delete_dhcp_lease(
    State(state): State<AppState>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(dhcp) = &state.dhcp else {
        return error_response(StatusCode::NOT_FOUND, "DHCP is not available");
    };
    let Ok(ip) = address.trim().parse::<std::net::IpAddr>() else {
        return error_response(StatusCode::BAD_REQUEST, "not an IP address");
    };
    match dhcp.delete_lease(&ip, &version::guard(&headers, lease_version)) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => error_response(StatusCode::NOT_FOUND, "no lease for that address"),
        Err(e) => map_err(e),
    }
}

/// `POST /api/rpz` - check every fetched or transferred zone for changes
/// now.
pub async fn rpz_refresh(State(state): State<AppState>) -> Response {
    let Some(manager) = &state.rpz else {
        return error_response(
            StatusCode::NOT_FOUND,
            "response policy zones are not available",
        );
    };
    manager.refresh_now();
    StatusCode::ACCEPTED.into_response()
}

/// Body of `POST /api/rpz/test`.
#[derive(Deserialize)]
pub struct RpzTestInput {
    pub client: String,
    pub domain: String,
}

/// `POST /api/rpz/test` - which zones match a query for `domain` from
/// `client`, in order; the first that is not log-only acts.
pub async fn rpz_test(State(state): State<AppState>, Json(input): Json<RpzTestInput>) -> Response {
    let client: IpAddr = match input.client.trim().parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical(),
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "client must be an IP address"),
    };
    let domain = input
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "enter a domain");
    }
    let allowlisted = state.policy.load().is_allowlisted(&domain);
    let matches = state
        .rpz
        .as_ref()
        .map(|m| m.set().load().explain(client, &domain))
        .unwrap_or_default();
    Json(serde_json::json!({
        "client": client.to_string(),
        "domain": domain,
        "allowlisted": allowlisted,
        "matches": matches,
    }))
    .into_response()
}

/// Body of `POST /api/alerts/test`: the settings to try (as on the form,
/// saved or not); omitted, the saved ones.
#[derive(Deserialize, Default)]
pub struct AlertTestInput {
    #[serde(default)]
    pub alerts: Option<daygle_dns_core::config::AlertSettings>,
}

/// `POST /api/alerts/test` - send a test alert to every configured
/// destination and report what failed.
pub async fn test_alert(
    State(state): State<AppState>,
    body: Option<Json<AlertTestInput>>,
) -> Response {
    let stored = state.config.load().alerts.clone();
    let settings = match body.and_then(|Json(b)| b.alerts) {
        Some(input) => normalize_alerts(&input, &stored),
        None => stored,
    };
    // The test goes out whether or not alerts are switched on yet.
    let settings = daygle_dns_core::config::AlertSettings {
        enabled: true,
        ..settings
    };
    if let Err(msg) = settings.check() {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    let alert = daygle_dns_core::alerts::Alert {
        kind: daygle_dns_core::alerts::AlertKind::Test,
        key: "test".to_string(),
        title: "Test alert".to_string(),
        message: "Alerts from this Daygle DNS server reach you here.".to_string(),
    };
    match crate::alerts::deliver(&settings, &alert).await {
        Ok(()) => Json(serde_json::json!({ "sent": true })).into_response(),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, e),
    }
}

/// Body of `POST /api/log-export/test`: the settings to try (as on the
/// form, saved or not); omitted, the saved ones.
#[derive(Deserialize, Default)]
pub struct LogExportTestInput {
    #[serde(default)]
    pub log_export: Option<daygle_dns_core::config::LogExportSettings>,
}

/// `POST /api/log-export/test` - send one sample query to the export
/// endpoint and report whether it was accepted.
pub async fn test_log_export(
    State(state): State<AppState>,
    body: Option<Json<LogExportTestInput>>,
) -> Response {
    let stored = state.config.load().log_export.clone();
    let settings = match body.and_then(|Json(b)| b.log_export) {
        Some(input) => normalize_log_export(&input, &stored),
        None => stored,
    };
    let settings = daygle_dns_core::config::LogExportSettings {
        enabled: true,
        ..settings
    };
    if let Err(msg) = settings.check() {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    let client = match crate::log_export::client() {
        Ok(client) => client,
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let event = crate::log_export::test_event();
    match crate::log_export::post(&client, &settings, &[event]).await {
        Ok(()) => Json(serde_json::json!({ "sent": true })).into_response(),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, e),
    }
}

/// `GET /api/log-export` - queries exported and dropped since start, and
/// the last delivery error.
pub async fn log_export_status(State(state): State<AppState>) -> Response {
    let status = state
        .log_export
        .as_ref()
        .map(|e| e.status())
        .unwrap_or_default();
    Json(status).into_response()
}

/// `GET /api/telemetry` - spans and metric exports sent since start, and
/// the last delivery error.
pub async fn telemetry_status(State(state): State<AppState>) -> Response {
    let status = state.otel.as_ref().map(|e| e.status()).unwrap_or_default();
    Json(status).into_response()
}

/// Body of `POST /api/dnstap/test`: the settings to try (as on the form,
/// saved or not); omitted, the saved ones.
#[derive(Deserialize, Default)]
pub struct DnstapTestInput {
    #[serde(default)]
    pub dnstap: Option<daygle_dns_core::config::DnstapSettings>,
}

/// The form's whitespace-trimmed dnstap settings.
fn normalize_dnstap(
    dnstap: &daygle_dns_core::config::DnstapSettings,
) -> daygle_dns_core::config::DnstapSettings {
    daygle_dns_core::config::DnstapSettings {
        server: dnstap.server.trim().to_string(),
        identity: dnstap.identity.trim().to_string(),
        version: dnstap.version.trim().to_string(),
        ..dnstap.clone()
    }
}

/// `POST /api/dnstap/test` - connect to the collector, complete the Frame
/// Streams handshake and send one sample event, so a collector can be
/// checked before its settings are saved (or a saved one afterwards).
/// `enabled` is ignored: a disabled stream is still testable.
pub async fn test_dnstap(
    State(state): State<AppState>,
    body: Option<Json<DnstapTestInput>>,
) -> Response {
    let settings = match body.and_then(|Json(b)| b.dnstap) {
        Some(input) => normalize_dnstap(&input),
        None => state.config.load().dnstap.clone(),
    };
    if let Err(msg) = settings.check() {
        return error_response(StatusCode::BAD_REQUEST, format!("dnstap: {msg}"));
    }
    match crate::dnstap::send_test_event(&settings).await {
        Ok(()) => Json(serde_json::json!({ "sent": true })).into_response(),
        Err(e) => error_response(StatusCode::BAD_GATEWAY, format!("dnstap: {e}")),
    }
}

#[derive(Clone, Copy)]
pub struct ConfigEditor;

enum ConfigView {
    ReadOnly,
    Editor,
    Admin,
}

fn config_response(config: &daygle_dns_core::config::DaygleConfig, view: ConfigView) -> Response {
    let json = redacted_config_json(config).and_then(|value| Ok((value, secret_versions(config)?)));
    match json {
        Ok((mut value, versions)) => {
            // Collector URLs may include credentials in their path or query.
            if matches!(view, ConfigView::ReadOnly) {
                value["log_export"]["url"] = serde_json::json!("");
                value["telemetry"]["endpoint"] = serde_json::json!("");
            }
            if !matches!(view, ConfigView::ReadOnly) {
                value["secret_versions"] = versions;
            }
            if !matches!(view, ConfigView::Admin) {
                value["api"]["users"] = serde_json::json!([]);
            }
            Json(value).into_response()
        }
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("cannot serialize config: {e}"),
        ),
    }
}

/// Whether `url` is an HTTP(S) URL. Blocklist sources are fetched over
/// HTTP(S), so anything else (e.g. `file://`) would only fail later with a
/// confusing transport error.
fn is_http_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Validate `new` before applying a runtime settings update. Only errors the
/// update *introduces* reject it: if the pre-update configuration already
/// failed validation the same way (possible for hand-managed config files),
/// the update itself is not at fault and is still applied.
///
/// Compares on the [`DaygleError::kind`] discriminant instead of the full
/// `Display` string so cosmetic changes to error messages (paths, line
/// numbers, capitalization) cannot make the comparison silently disagree.
// The Err variant carries a full axum `Response`; boxing it would churn every
// call site for no real gain.
#[allow(clippy::result_large_err)]
pub(crate) fn validate_config_update(
    state: &AppState,
    old: &daygle_dns_core::config::DaygleConfig,
    new: &daygle_dns_core::config::DaygleConfig,
    what: &str,
) -> std::result::Result<(), Response> {
    if let Err(e) = new.validate() {
        // Only the identical error counts as pre-existing: every config error
        // shares one kind, so comparing kinds let any new error through
        // whenever the old config had an unrelated problem.
        let pre_existing = old
            .validate()
            .err()
            .map(|old_err| old_err.to_string() == e.to_string())
            .unwrap_or(false);
        if !pre_existing {
            return Err(map_err(e));
        }
        state.logs.warn(
            "api",
            format!("{what} applied despite pre-existing validation error: {e}"),
        );
    }
    Ok(())
}

// ---- Status / metrics / logs / config -----------------------------------

pub async fn status(State(state): State<AppState>) -> Response {
    // The dashboard polls this endpoint while queries are served: its SQLite
    // work belongs on the blocking pool, not on an async worker.
    let counted = run_blocking({
        let state = state.clone();
        move || {
            let store = state.catalog.store();
            let zones = store.count_zones()?;
            let records = store.count_records()?;
            let users = store.count_console_users().is_ok_and(|n| n > 0);
            let setup = setup_pending(&state);
            Ok::<_, daygle_dns_core::error::DaygleError>((zones, records, users, setup))
        }
    })
    .await;
    let (zones, records, users_configured, setup_pending) = match counted {
        Ok(counted) => counted,
        Err(e) => return map_err(e),
    };
    let config = state.config.load_full();
    // Update availability for the dashboard's banner: a pure cache read
    // (only the background warmer touches GitHub, at the configured
    // interval), skipped entirely while update checks are disabled.
    let release = if state.config.load().updates.enabled {
        run_blocking(crate::update::release_comparison).await
    } else {
        None
    };
    Json(serde_json::json!({
        "version": VERSION,
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "zones": zones,
        "records": records,
        "recursion": state.resolver.load_full().is_some(),
        // "recursive" or "forwarding" while recursion is enabled, else null.
        "resolution_mode": state.resolver.load_full().map(|r| r.mode()),
        "recursion_access": config.recursive.recursion_access,
        // Whether a verified local root zone (RFC 8806) is in use.
        "local_root": state.local_root.status().serving,
        "dnssec": config.recursive.dnssec_validate,
        "dot_enabled": config.dot.enabled,
        "doh_enabled": config.doh.enabled,
        "doq_enabled": config.doq.enabled,
        "users_configured": users_configured,
        "setup_pending": setup_pending,
        "api_enabled": config.api.enabled,
        // Update availability (both null on hosts that cannot self-update):
        // the dashboard shows a banner with a link to the Update page.
        "update_available": release.as_ref().map(|r| r.outdated),
        "latest_release": release.as_ref().map(|r| r.latest.clone()),
        "blocklist_sources": config.policy.blocklist_sources.len(),
        "remote_blocklist_domains": state.policy.load_full().remote_blocklist_len(),
    }))
    .into_response()
}

/// Public liveness endpoint, deliberately exempt from `require_auth` so the
/// in-place updater can verify a restarted service is serving HTTP without
/// carrying credentials. Exposes no configuration or zone data.
pub async fn health() -> Response {
    Json(serde_json::json!({
        "status": "ok",
        "version": VERSION,
        // Entry bundle embedded in this build's console, compared by the
        // running console against its own bundle to offer a reload when the
        // server was updated while a page stayed open.
        "console_build": daygle_dns_gui::entry_bundle_name(),
    }))
    .into_response()
}

pub async fn metrics(State(state): State<AppState>) -> Response {
    Json(state.metrics.snapshot()).into_response()
}

/// `GET /api/host-stats` - CPU, load, memory and disk usage of the host the
/// server runs on (Linux only; the endpoint reports `supported: false` and
/// no numbers elsewhere). Admin-only like `/update/preflight` (see
/// `is_privileged_read`): the numbers themselves describe the host machine,
/// which a read-only console account has no call to see. The response's
/// shape is defined by [`crate::host_stats::snapshot`].
pub async fn host_stats() -> Response {
    Json(crate::host_stats::snapshot()).into_response()
}

/// Every metric in the Prometheus text format, with the uptime and zone
/// gauges (also what the OpenTelemetry exporter sends).
pub fn prometheus_text(
    catalog: &daygle_dns_authoritative::AuthorityCatalog,
    metrics: &daygle_dns_core::Metrics,
    started_at: std::time::Instant,
) -> String {
    let zones = catalog.store().count_zones().unwrap_or(0);
    metrics.render_prometheus(&[
        daygle_dns_core::metrics::Gauge {
            name: "uptime_seconds",
            help: "Seconds since the server started.",
            value: started_at.elapsed().as_secs_f64().floor(),
        },
        daygle_dns_core::metrics::Gauge {
            name: "zones",
            help: "Zones served by this server.",
            value: zones as f64,
        },
    ])
}

/// `GET /api/metrics/prometheus` - every counter in the Prometheus text
/// format, for scraping (authorize with a read-only API token).
pub async fn metrics_prometheus(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let mut text = prometheus_text(&state.catalog, &state.metrics, state.started_at);
        state.ha.append_metrics(&mut text, &state.config.load().ha);
        (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            text,
        )
            .into_response()
    })
    .await
}

/// Dashboard statistics: time-series over a window plus top-N tables.
/// `?window=1h` (default), `6h` or `24h`.
#[derive(Deserialize)]
pub struct StatsQuery {
    window: Option<String>,
}

pub async fn stats(State(state): State<AppState>, Query(query): Query<StatsQuery>) -> Response {
    let window_minutes = match query.window.as_deref() {
        Some("1h") | None => 60,
        Some("6h") => 360,
        Some("24h") => 1440,
        Some(other) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("unknown window '{other}' (use 1h, 6h or 24h)"),
            );
        }
    };
    Json(serde_json::json!({
        "window": window_minutes,
        "series": state.stats.series(window_minutes),
        "top_clients": state.stats.top_clients(10),
        "top_domains": state.stats.top_domains(10),
        "top_blocked": state.stats.top_blocked(10),
    }))
    .into_response()
}

/// Per-source status for remote blocklist sources.
pub async fn blocklist_sources(State(state): State<AppState>) -> Response {
    let Some(manager) = &state.blocklist_sources else {
        return error_response(
            StatusCode::NOT_FOUND,
            "no blocklist sources configured (add [[policy.blocklist_sources]])",
        );
    };
    // The refresher is spawned even with an empty source list, so an empty
    // manager still means "nothing configured" - report 404 so the console
    // shows setup guidance instead of an empty table.
    if manager.is_empty() {
        return error_response(
            StatusCode::NOT_FOUND,
            "no blocklist sources configured (add [[policy.blocklist_sources]])",
        );
    }
    let sources: Vec<serde_json::Value> = manager
        .status()
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "url": s.url,
                "enabled": s.enabled,
                "format": format!("{:?}", s.format).to_ascii_lowercase(),
                "scope": s.scope,
                "refresh_secs": s.refresh_secs,
                "last_fetch": s.last_fetch.map(|t| t.elapsed().as_secs()),
                "last_fetch_at": s
                    .last_fetch_at
                    .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()),
                "domains": s.domains,
                "last_error": s.last_error,
            })
        })
        .collect();
    Json(serde_json::json!({
        "sources": sources,
        "total_domains": state.policy.load_full().remote_blocklist_len(),
    }))
    .into_response()
}

/// Body for `PUT /api/policy/blocklist/sources`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlocklistSourcesInput {
    /// The complete desired source list; replaces whatever is configured.
    pub sources: Vec<daygle_dns_core::config::BlocklistSourceConfig>,
    /// Sources renamed in this edit (old name -> new name), so the client
    /// groups that select them follow the rename.
    #[serde(default)]
    pub renames: std::collections::HashMap<String, String>,
}

/// `PUT /api/policy/blocklist/sources` - replace the configured remote
/// blocklist sources (add / edit / remove through the console).
///
/// The new list is validated, persisted to the database and applied live:
/// `set_sources` wakes the background refresher (reload.rs), which rebuilds
/// the remote blocklist from per-source caches and fetches anything new or
/// changed, so a saved source starts blocking (or unblocking) within seconds
/// and the change survives a restart.
///
/// Removing the last source (or disabling all of them) clears the remote
/// blocklist right away, matching a fresh install with no sources.
///
/// The sources are part of the settings, so `If-Match` takes the version of
/// `GET /api/config`.
pub async fn replace_blocklist_sources(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut input): Json<BlocklistSourcesInput>,
) -> Response {
    // Stored as checked: a name or URL with stray spaces would otherwise be
    // saved with them (names are how filtering groups refer to sources).
    for source in &mut input.sources {
        source.name = source.name.trim().to_string();
        source.url = source.url.trim().to_string();
    }
    let guard = state.config_write.clone().lock_owned().await;
    run_blocking(move || {
        let _config_write = guard;
        let Some(manager) = &state.blocklist_sources else {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "blocklist manager is unavailable; cannot apply sources",
            );
        };

        // Per-source sanity checks with clear messages, before full validation.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for source in &input.sources {
            let name = source.name.trim();
            if name.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "blocklist source name must not be empty",
                );
            }
            if !seen.insert(name.to_ascii_lowercase()) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("duplicate blocklist source name '{name}'"),
                );
            }
            if !is_http_url(&source.url) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("source '{name}': URL must start with http:// or https://"),
                );
            }
        }

        let old_config = (*state.config.load_full()).clone();
        if let Err(response) = version::check(&headers, &old_config) {
            return response;
        }
        let mut config = old_config.clone();
        config.policy.blocklist_sources = input.sources.clone();

        if let Err(response) =
            validate_config_update(&state, &old_config, &config, "blocklist sources")
        {
            return response;
        }
        // Blocklist sources are console-managed runtime settings: store them in
        // the DB overlay (the config file is no longer rewritten).
        if let Err(e) = state
            .catalog
            .store()
            .put_runtime_settings(&daygle_dns_core::config::RuntimeSettings::capture(&config))
        {
            return map_err(e);
        }

        state.config.store(Arc::new(config));
        manager.set_sources(input.sources.clone());

        let any_enabled = input.sources.iter().any(|s| s.enabled);
        if input.sources.is_empty() || !any_enabled {
            // Nothing left to fetch: drop the remote blocklists (everyone's and
            // the DoT listener's) immediately so previously blocked domains
            // start resolving again.
            daygle_dns_policy::publish_source_lists(&state.policy, None, None);
        }
        // For one or more enabled sources, `set_sources` above already woke the
        // background refresher, which rebuilds the remote blocklist from the
        // per-source caches and fetches anything new or changed.

        // Client groups follow renamed sources and drop removed ones.
        if let Err(e) = retarget_group_blocklists(&state, &input.sources, &input.renames) {
            return map_err(e);
        }

        state.logs.push(
            daygle_dns_core::LogLevel::Info,
            "api",
            format!(
                "blocklist sources updated via the console ({} source{})",
                input.sources.len(),
                if input.sources.len() == 1 { "" } else { "s" }
            ),
        );
        Json(serde_json::json!({
            "applied": true,
            "sources": input.sources.len(),
            "total_domains": state.policy.load_full().remote_blocklist_len(),
        }))
        .into_response()
    })
    .await
}

/// Point client groups' selected blocklists at the new source list: a renamed
/// source keeps its groups, and a removed one is dropped from them.
fn retarget_group_blocklists(
    state: &AppState,
    sources: &[daygle_dns_core::config::BlocklistSourceConfig],
    renames: &std::collections::HashMap<String, String>,
) -> daygle_dns_core::error::Result<()> {
    let renames: std::collections::HashMap<String, &String> = renames
        .iter()
        .map(|(old, new)| (old.to_ascii_lowercase(), new))
        .collect();
    let mut changed = false;
    for group in state.catalog.store().list_blocking_groups()? {
        let mut kept: Vec<String> = Vec::new();
        for name in &group.blocklists {
            let name = renames
                .get(&name.to_ascii_lowercase())
                .map_or(name, |new| *new);
            let current = sources.iter().find(|s| s.name.eq_ignore_ascii_case(name));
            if let Some(source) = current {
                if !kept.contains(&source.name) {
                    kept.push(source.name.clone());
                }
            }
        }
        if kept != group.blocklists {
            let mut input = group.to_input();
            input.blocklists = kept;
            state.catalog.store().upsert_blocking_group(&input)?;
            changed = true;
        }
    }
    if changed {
        rebuild_advanced_blocking(state);
    }
    Ok(())
}

/// Query for `GET /api/policy/blocklist/sources/validate`.
#[derive(Deserialize)]
pub struct BlocklistValidateQuery {
    /// The URL to probe.
    url: String,
    /// Declared format: `domains`, `hosts` or `adblock`. Empty or `auto`
    /// auto-detects the format from the content.
    format: Option<String>,
}

/// `GET /api/policy/blocklist/sources/validate` - fetch a candidate source
/// URL and check that it really is the declared blocklist format (or detect
/// the format when `format=auto`), *without* saving it.
///
/// The verdict is returned with HTTP 200 as `{ok, format, domains, sample}`
/// (or `{ok: false, reason}` when the content does not parse / match the
/// declared format); transport failures are 502 and bad input is 400, so the
/// console can distinguish "wrong content" from "unreachable URL".
pub async fn validate_blocklist_source(
    State(state): State<AppState>,
    Query(query): Query<BlocklistValidateQuery>,
) -> Response {
    let url = query.url.trim();
    if !is_http_url(url) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "URL must start with http:// or https://",
        );
    }
    let requested = match query
        .format
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "auto" | "detect" => None,
        "domains" => Some(daygle_dns_core::config::BlocklistFormat::Domains),
        "wildcard" => Some(daygle_dns_core::config::BlocklistFormat::Wildcard),
        "hosts" => Some(daygle_dns_core::config::BlocklistFormat::Hosts),
        "adblock" => Some(daygle_dns_core::config::BlocklistFormat::Adblock),
        "rpz" => Some(daygle_dns_core::config::BlocklistFormat::Rpz),
        other => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!(
                    "unknown format '{other}' (use domains, wildcard, hosts, adblock, rpz or auto)"
                ),
            );
        }
    };
    let Some(manager) = &state.blocklist_sources else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "blocklist client is unavailable",
        );
    };
    let text = match manager.fetch_text(url).await {
        Ok(t) => t,
        Err(e) => {
            return error_response(StatusCode::BAD_GATEWAY, format!("cannot fetch {url}: {e}"));
        }
    };

    let fmt_name =
        |f: daygle_dns_core::config::BlocklistFormat| format!("{f:?}").to_ascii_lowercase();
    let verdict = |format: daygle_dns_core::config::BlocklistFormat| {
        let domains = daygle_dns_policy::parse_blocklist(&text, format);
        let sample: Vec<String> = domains
            .iter()
            .filter(|d| {
                format != daygle_dns_core::config::BlocklistFormat::Wildcard || !d.starts_with("*.")
            })
            .take(5)
            .cloned()
            .collect();
        serde_json::json!({
            "ok": !domains.is_empty(),
            "format": fmt_name(format),
            "domains": daygle_dns_policy::domain_count(&domains, format),
            "sample": sample,
            "reason": if domains.is_empty() {
                serde_json::Value::String(format!(
                    "fetched OK but found no domains - the content does not look like a {} list",
                    fmt_name(format)
                ))
            } else {
                serde_json::Value::Null
            },
        })
    };

    let detected = daygle_dns_policy::detect_blocklist_format_at(url, &text);
    let response = match requested {
        Some(format) => {
            // A source whose content clearly reads as another format is a
            // mistake (e.g. an adblock filter saved as `hosts`), even when the
            // declared parser would extract junk from it. A plain list of
            // names reads the same either way, so `domains` and `wildcard`
            // are the user's call.
            use daygle_dns_core::config::BlocklistFormat::{Domains, Wildcard};
            let plain = |f| matches!(f, Domains | Wildcard);
            if let Some(detected) = detected {
                if detected != format && !(plain(detected) && plain(format)) {
                    return Json(serde_json::json!({
                        "ok": false,
                        "format": fmt_name(format),
                        "domains": 0,
                        "reason": format!(
                            "the content looks like a {} list, not {} - pick the right format or use auto",
                            fmt_name(detected),
                            fmt_name(format)
                        ),
                    }))
                    .into_response();
                }
            }
            verdict(format)
        }
        None => match detected {
            Some(format) => verdict(format),
            None => serde_json::json!({
                "ok": false,
                "format": "auto",
                "domains": 0,
                "reason": "could not recognize the content as a domains list, hosts file or adblock filter",
            }),
        },
    };
    Json(response).into_response()
}

/// Force an immediate refresh of every remote blocklist source.
pub async fn refresh_blocklist_sources(State(state): State<AppState>) -> Response {
    let Some(manager) = &state.blocklist_sources else {
        return error_response(
            StatusCode::NOT_FOUND,
            "no blocklist sources configured (add [[policy.blocklist_sources]])",
        );
    };
    if manager.is_empty() {
        return error_response(
            StatusCode::NOT_FOUND,
            "no blocklist sources configured (add [[policy.blocklist_sources]])",
        );
    }
    match manager.refresh_all().await {
        Ok(list) => {
            // The DoT-scoped set too: it used to wait for the next scheduled
            // cycle, which may be hours away.
            daygle_dns_policy::publish_source_lists(
                &state.policy,
                Some(list),
                manager.dot_blocklist(),
            );
            let total = state.policy.load_full().remote_blocklist_len();
            Json(serde_json::json!({
                "refreshed": true,
                "total_domains": total,
            }))
            .into_response()
        }
        Err(e) => error_response(StatusCode::BAD_GATEWAY, format!("refresh failed: {e}")),
    }
}

#[derive(Deserialize)]
pub struct LogsQuery {
    limit: Option<usize>,
}

pub async fn logs(State(state): State<AppState>, Query(query): Query<LogsQuery>) -> Response {
    let limit = query.limit.unwrap_or(200).min(10_000);
    Json(state.logs.tail(limit)).into_response()
}

// ---- Query logs (searchable SQLite-backed per-query history) ---------------

#[derive(Deserialize)]
pub struct QueryLogsQuery {
    client: Option<String>,
    qname: Option<String>,
    qtype: Option<String>,
    protocol: Option<String>,
    outcome: Option<String>,
    rcode: Option<String>,
    /// What blocked the query (`blocklist_source`, `group`, `rpz`, ...).
    block_source: Option<String>,
    /// The DNS account it came from.
    account: Option<String>,
    from: Option<String>,
    to: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
    /// `csv` streams the full filtered result set as a download instead of a
    /// JSON page.
    format: Option<String>,
}

/// Which end of a time range a bound is.
#[derive(Clone, Copy)]
enum Bound {
    From,
    To,
}

/// Turn a `from`/`to` query bound into the form the stored timestamps
/// compare against. Rows store `Utc::now().to_rfc3339()` text and the store
/// compares it as a string, so a bound must be UTC with the same `+00:00`
/// layout: a local time such as `09:00+11:00` must become `22:00` the day
/// before. Accepts RFC 3339 with any offset, or a bare
/// `YYYY-MM-DDTHH:MM[:SS]` taken as UTC. `to` covers its whole last second.
fn query_log_bound(raw: &str, bound: Bound) -> Result<String, String> {
    use chrono::{DateTime, NaiveDateTime, Utc};
    let raw = raw.trim();
    let utc: DateTime<Utc> = match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => dt.with_timezone(&Utc),
        Err(_) => NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S")
            .or_else(|_| NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M"))
            .map(|n| n.and_utc())
            .map_err(|_| format!("'{raw}' is not a date and time (expected RFC 3339)"))?,
    };
    let second = utc.format("%Y-%m-%dT%H:%M:%S");
    Ok(match bound {
        // Every stored row in this second (with or without a fraction)
        // sorts at or after the bare second.
        Bound::From => second.to_string(),
        // ...and before this, which outranks any fraction or offset text.
        Bound::To => format!("{second}.999999999+99:99"),
    })
}

fn query_log_filter(
    query: &QueryLogsQuery,
) -> Result<daygle_dns_authoritative::QueryLogFilter, String> {
    let bound = |value: &Option<String>, which| {
        value
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| query_log_bound(v, which))
            .transpose()
    };
    // Clients are logged in canonical form (2001:db8::1); match however
    // the address was typed (expanded, upper case, IPv4-mapped).
    let client = query.client.as_deref().map(|c| {
        c.trim()
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_else(|_| c.trim().to_string())
    });
    Ok(daygle_dns_authoritative::QueryLogFilter {
        client,
        qname: query.qname.clone(),
        qtype: query.qtype.clone(),
        protocol: query.protocol.clone(),
        outcome: query.outcome.clone(),
        rcode: query.rcode.clone(),
        block_source: query.block_source.clone(),
        account: query.account.clone(),
        from: bound(&query.from, Bound::From)?,
        to: bound(&query.to, Bound::To)?,
        page: query.page,
        per_page: query.per_page,
    })
}

/// Most rows a list export holds: the store's own bound on one list query
/// (it once clamped every query to 500, which cut exports short).
const LIST_EXPORT_MAX: u32 = daygle_dns_ml::store::MAX_LIST_ROWS;

/// An AI export's file name, `daygle-ai-<what>-<YYYY-MM-DD>.<ext>` (UTC):
/// the same names the console saves under, so a file says where it came
/// from, what it holds and when.
fn export_filename(what: &str, ext: &str) -> String {
    format!(
        "daygle-ai-{what}-{}.{ext}",
        chrono::Utc::now().format("%Y-%m-%d")
    )
}

/// The `Content-Disposition` value that downloads as `filename`.
fn attachment(filename: &str) -> String {
    format!("attachment; filename=\"{filename}\"")
}

/// Whether a list endpoint's `format` asks for the CSV download.
fn wants_csv(format: Option<&str>) -> bool {
    format.is_some_and(|f| f.trim().eq_ignore_ascii_case("csv"))
}

/// The paging a list request asks for, or every row for a CSV download.
fn list_bounds(
    csv: bool,
    page: Option<u32>,
    per_page: Option<u32>,
) -> (u32, u32, daygle_dns_ml::store::VerdictPage) {
    if csv {
        return (
            1,
            LIST_EXPORT_MAX,
            daygle_dns_ml::store::VerdictPage {
                limit: LIST_EXPORT_MAX,
                offset: 0,
            },
        );
    }
    let per_page = per_page.unwrap_or(50).clamp(1, 500);
    let page = page.unwrap_or(1).max(1);
    (
        page,
        per_page,
        daygle_dns_ml::store::VerdictPage {
            limit: per_page,
            offset: (page - 1).saturating_mul(per_page),
        },
    )
}

/// One CSV cell for a JSON value of a list row. `signals` (the Threats tab's
/// evidence inputs) reads `model=threat 80%; popular=benign`, the way the
/// tab's chips do.
fn csv_cell(column: &str, value: Option<&serde_json::Value>) -> String {
    use serde_json::Value;
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if n.is_f64() => format!("{f:.3}"),
            _ => n.to_string(),
        },
        Some(Value::Array(items)) if column == "signals" => items
            .iter()
            .map(|signal| {
                let name = signal.get("signal").and_then(Value::as_str).unwrap_or("");
                let direction = signal
                    .get("direction")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match signal.get("value").and_then(Value::as_f64) {
                    Some(v) => format!("{name}={direction} {:.0}%", v * 100.0),
                    None => format!("{name}={direction}"),
                }
            })
            .collect::<Vec<_>>()
            .join("; "),
        Some(other) => other.to_string(),
    }
}

/// A list endpoint's rows as a CSV download (see [`export_filename`]), one
/// column per name in `columns`, in that order.
fn rows_csv(entries: &[serde_json::Value], columns: &[&str], what: &str) -> Response {
    let mut csv = columns.join(",");
    csv.push('\n');
    for entry in entries {
        let cells: Vec<String> = columns
            .iter()
            .map(|column| csv_escape(&csv_cell(column, entry.get(*column))))
            .collect();
        csv.push_str(&cells.join(","));
        csv.push('\n');
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                attachment(&export_filename(what, "csv")),
            ),
        ],
        csv,
    )
        .into_response()
}

/// Escape one CSV field (RFC 4180). Fields a spreadsheet would evaluate as a
/// formula (`=`, `+`, `-`, `@`, tab, CR) get a leading `'`: query names are
/// client-controlled, and an export is typically opened in a spreadsheet.
fn csv_escape(value: &str) -> String {
    let guarded;
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        guarded = format!("'{value}");
        guarded.as_str()
    } else {
        value
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// `GET /api/ai/verdicts` query params.
#[derive(Debug, Default, serde::Deserialize)]
pub struct AiVerdictsQuery {
    /// Optional status filter (`pending`, `classified`, `skipped`).
    status: Option<String>,
    /// Optional category substring filter.
    category: Option<String>,
    /// Optional severity filter (`info`, `threat`, `disputed`).
    severity: Option<String>,
    /// Optional exemption filter (`exempt`, `not_exempt`).
    exemption: Option<String>,
    /// Optional label filter: `set` (categories the operator set) or
    /// `scanner` (the scanner's own).
    label: Option<String>,
    /// Optional channel filter (`content`, `threat`); defaults to `content`,
    /// the categorization channel. The threat channel has its own endpoint.
    channel: Option<String>,
    /// `csv` downloads every row the filters match, unpaged.
    format: Option<String>,
    /// Optional domain substring search.
    q: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
}

/// `GET /api/ai/threats/export` and `/api/ai/corrections` query params.
#[derive(Debug, Default, serde::Deserialize)]
pub struct AiExportQuery {
    /// `csv` (the export's default) or `list` (threat export only).
    format: Option<String>,
}

/// The MiniLM verifier file a models bundle installs: beside the configured
/// shared model, else in the models directory.
fn bundled_verifier(model_path: &str) -> Option<String> {
    const VERIFIER_FILE: &str = "all-MiniLM-L6-v2-int8.onnx";
    let beside = std::path::Path::new(model_path.trim())
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(VERIFIER_FILE));
    beside
        .filter(|path| path.is_file())
        .or_else(|| {
            crate::update::models_dir(None)
                .map(|dir| dir.join(VERIFIER_FILE))
                .filter(|path| path.is_file())
        })
        .map(|path| path.display().to_string())
}

/// `GET /api/ai/explain` query params.
#[derive(Debug, Default, serde::Deserialize)]
pub struct AiExplainQuery {
    /// The domain to explain, with or without a trailing dot.
    domain: Option<String>,
}

/// `GET /api/ai/threats` query params.
#[derive(Debug, Default, serde::Deserialize)]
pub struct AiThreatsQuery {
    /// Optional category substring filter.
    category: Option<String>,
    /// Optional severity filter (`threat`, `disputed`).
    severity: Option<String>,
    /// Optional exemption filter (`exempt`, `not_exempt`).
    exemption: Option<String>,
    /// Optional domain substring search.
    q: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
    /// `csv` downloads every row the filters match, unpaged.
    format: Option<String>,
}

/// `POST /api/ai/override` body.
#[derive(Debug, serde::Deserialize)]
pub struct AiOverrideBody {
    pub domain: String,
    /// `allow` installs an AI-exempt override; `clear` removes it.
    /// `not_threat` records a correction that stops the domain's detection
    /// blocking; `category` relabels the domain; `clear_category` drops the
    /// relabel.
    pub action: String,
    /// The operator's label for `action = "category"`.
    #[serde(default)]
    pub category: String,
    /// Optional justification, shown in the console.
    #[serde(default)]
    pub reason: String,
}

/// `GET /api/querylogs` - search the query log. JSON by default; `?format=csv`
/// streams every matching row (no pagination) as a CSV download.
pub async fn query_logs(
    State(state): State<AppState>,
    Query(query): Query<QueryLogsQuery>,
) -> Response {
    run_blocking(move || {
        let filter = match query_log_filter(&query) {
            Ok(filter) => filter,
            Err(e) => return error_response(StatusCode::BAD_REQUEST, e),
        };
        if wants_csv(query.format.as_deref()) {
            // Export: the full filtered set, capped sanely so a huge retention
            // window cannot produce an unbounded response.
            let mut filter = filter;
            filter.page = Some(1);
            filter.per_page = Some(daygle_dns_authoritative::ZoneStore::QUERY_LOG_MAX_EXPORT);
            let rows = match state.catalog.store().export_query_logs(&filter) {
                Ok((rows, _)) => rows,
                Err(e) => return map_err(e),
            };
            let mut csv = String::from(
                "timestamp,client,qname,qtype,protocol,outcome,rcode,elapsed_ms,block_source,block_group,block_matched,block_reason\n",
            );
            for r in &rows {
                let block = r.block.as_ref();
                let field = |value: Option<&str>| value.map(csv_escape).unwrap_or_default();
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    csv_escape(&r.ts),
                    csv_escape(&r.client),
                    csv_escape(&r.qname),
                    csv_escape(&r.qtype),
                    csv_escape(&r.protocol),
                    csv_escape(&r.outcome),
                    field(r.rcode.as_deref()),
                    r.elapsed_ms,
                    field(block.map(|b| b.source.as_str())),
                    field(block.and_then(|b| b.group.as_deref())),
                    field(block.and_then(|b| b.matched.as_deref())),
                    field(block.map(|b| b.reason.as_str())),
                ));
            }
            let headers = [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"query-logs.csv\"",
                ),
            ];
            return (headers, csv).into_response();
        }

        match state.catalog.store().search_query_logs(&filter) {
            Ok((rows, total)) => Json(serde_json::json!({
                "entries": rows,
                "total": total,
                "page": query.page.unwrap_or(1).max(1),
                "per_page": query
                    .per_page
                    .unwrap_or(50)
                    .clamp(1, daygle_dns_authoritative::ZoneStore::QUERY_LOG_MAX_PAGE),
            }))
            .into_response(),
            Err(e) => map_err(e),
        }
    }).await
}

/// `GET /api/querylogs/stats` - how big the query log is: `{"rows",
/// "oldest", "query_log_bytes", "database_bytes"}` (the query log's own
/// file, and both database files together).
pub async fn query_log_stats(State(state): State<AppState>) -> Response {
    run_blocking(move || match state.catalog.store().query_log_stats() {
        Ok(stats) => Json(stats).into_response(),
        Err(e) => map_err(e),
    })
    .await
}

/// `DELETE /api/querylogs` - clear the whole query log.
pub async fn clear_query_logs(State(state): State<AppState>) -> Response {
    run_blocking(move || match state.catalog.store().clear_query_logs() {
        Ok(deleted) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("query log cleared ({deleted} entries)"),
            );
            Json(serde_json::json!({"deleted": deleted})).into_response()
        }
        Err(e) => map_err(e),
    })
    .await
}

// ── AI subsystem (`[ai]` section of the config) ─────────────────────────────
//
// Every endpoint 404s when the AI subsystem is disabled, mirroring how the
// blocklist-source endpoints treat an empty configuration.

fn ai_engine(state: &AppState) -> Option<Arc<daygle_dns_ml::AiEngine>> {
    state.ai.clone()
}

/// `GET /api/ai/status` - scanner configuration and per-status counts.
pub async fn ai_status(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let settings = ai.settings.load_full();
    // SQLite work (and a wait on the store lock while a scan cycle commits)
    // stays off the async workers that also serve DNS-over-HTTPS and the API.
    let version = run_blocking({
        let ai = ai.clone();
        move || scoring_version(&ai)
    })
    .await;
    let counts = run_blocking({
        let ai = ai.clone();
        let settings = settings.clone();
        move || -> daygle_dns_core::error::Result<_> {
            let authority = if settings.authority.enabled {
                ai.scanner.authority_decisions(&settings)?
            } else {
                Vec::new()
            };
            Ok((
                ai.store.status_counts()?,
                ai.store.channel_status_counts()?,
                authority,
                ai.blockable_counts()?,
                ai.store.threat_verdict_counts()?,
                ai.store.active_calibration()?.map(|map| map.version),
                ai.autonomy_readiness()?,
            ))
        }
    })
    .await;
    let (
        statuses,
        channel_statuses,
        authority,
        blockable,
        threat_counts,
        calibration_version,
        autonomy_readiness,
    ) = match counts {
        Ok(counts) => counts,
        Err(e) => return map_err(e),
    };
    let applied_trial = run_blocking({
        let ai = ai.clone();
        move || ai.store.applied_threshold_trial()
    })
    .await;
    let applied_trial = match applied_trial {
        Ok(trial) => trial,
        Err(e) => return map_err(e),
    };
    let snapshot = ai.snapshot().load();
    let threat_backend = ai.threat_backend_name();
    let response = Json(serde_json::json!({
        "enabled": settings.enabled,
        "mode": match settings.mode {
            daygle_dns_core::config::AiMode::Train => "train",
            daygle_dns_core::config::AiMode::Enforce => "enforce",
        },
        // The pipelines actually running, per channel (a missing model file
        // falls back to the heuristic rules whatever the paths say).
        "backend": ai.backend_name(),
        "content_backend": ai.content_backend_name(),
        "threat_backend": threat_backend,
        "binary_detector_active": daygle_dns_ml::backend::is_binary_backend(&threat_backend),
        "binary_backend_can_block": daygle_dns_ml::backend::supports_binary_blocking(&threat_backend),
        "workers": settings.workers,
        "scan_interval_secs": settings.scan_interval_secs,
        "expire_check_secs": settings.expire_check_secs,
        // `confidence_floor` is the threat channel's; categorizations use
        // `category_confidence_floor`.
        "confidence_floor": settings.confidence_floor,
        "category_confidence_floor": settings.category_confidence_floor,
        // How confident a label must be before a group's category block acts
        // on it.
        "category_block_floor": settings.category_block_floor,
        "category_ttl_secs": settings.category_ttl_secs,
        "threat_ttl_secs": settings.threat_ttl_secs,
        "block_threshold": settings.block_threshold,
        // How the structured signals are combined, the calibration map in
        // force, and the graduated authority: the three additions that sit
        // between the raw evidence and the gate.
        "fusion": settings.fusion.as_str(),
        "calibration_version": calibration_version,
        "calibrated": calibration_version.is_some(),
        "authority": {
            "enabled": settings.authority.enabled,
            "feed_stage": settings.authority.feed_stage.as_str(),
            "model_stage": settings.authority.model_stage.as_str(),
            "effective_stages": authority
                .iter()
                .map(|decision| (decision.source.as_str(), decision.effective.as_str()))
                .collect::<std::collections::BTreeMap<_, _>>(),
            "operator_stage": settings.authority.operator_stage.as_str(),
            "max_new_blocks_per_refresh": settings.authority.max_new_blocks_per_refresh,
        },
        // Autonomy is what the AI may do unasked; `mode` is what it may
        // enforce. A build can run the AI's work but never block on it.
        "autonomy": settings.autonomy,
        "autonomy_readiness": autonomy_readiness,
        // The threshold trial: the false-positive target, and the trial whose
        // candidate is in force (the model it was tuned with travels with it).
        "threshold_fpr_target": settings.threshold_fpr_target,
        "threshold_trial": applied_trial.map(|t| serde_json::json!({
            "id": t.id,
            "model": t.model,
            "applied_model": (!t.applied_model.is_empty()).then(|| t.applied_model.clone()),
            "base_threshold": t.base_threshold,
            "candidate": t.candidate,
            "fpr_target": t.fpr_target,
            "applied_at": chrono::DateTime::<chrono::Utc>::from_timestamp(t.applied_at, 0)
                .map(|t| t.to_rfc3339()),
        })),
        "auto_block_categories": settings.auto_block_categories,
        // Families forced off, and the resulting set the threat channel uses.
        "auto_block_removals": settings.auto_block_removals,
        "threat_labels": settings.threat_labels(),
        // What actually counts as a threat now, for display: the list above
        // plus `binary-threat` while a binary model detects threats. Not an
        // editable list.
        "active_threat_labels": ai.effective_threat_labels(),
        // The configured model (empty: the built-in rules).
        "model_path": settings.model_path,
        // Self-maintained model: automatic retraining and what the last run
        // achieved. An accepted retrain is loaded at once, without a restart.
        "auto_retrain": settings.auto_retrain,
        "retrain_interval_secs": settings.retrain_interval_secs,
        "learn_negatives": settings.learn_negatives,
        "fetch_pages": settings.fetch_pages,
        "monitor_page_discovery": settings.monitor_page_discovery,
        "enforce_page_discovery": settings.enforce_page_discovery,
        "page_fetch_timeout_secs": settings.page_fetch_timeout_secs,
        "page_fetch_max_bytes": settings.page_fetch_max_bytes,
        "page_candidates_per_scan": settings.page_candidates_per_scan,
        "page_rule": settings.page_rule,
        "page_confidence_floor": settings.page_confidence_floor,
        // Outside evidence: the threat feeds (and each one's download state)
        // and whether verdicts are checked against them and this network's
        // own usage.
        "threat_feeds": settings.threat_feeds,
        "threat_feed_status": ai.intel_status(),
        // Hosts the AI never judges: this server's own names and the domain
        // they sit under, and the hosts its lists, feeds and lookups come from.
        "never_judged": ai.scanner.own_hosts_sorted(),
        "network_evidence": settings.network_evidence,
        "domain_age": settings.domain_age,
        "llm_enabled": settings.llm_enabled,
        "llm_url": settings.llm_url,
        "llm_model": settings.llm_model,
        "llm_candidates_per_scan": settings.llm_candidates_per_scan,
        "llm_timeout_secs": settings.llm_timeout_secs,
        "llm_release_after_scan": settings.llm_release_after_scan,
        "established_days": daygle_dns_ml::store::ESTABLISHED_DAYS,
        "established_clients": daygle_dns_ml::store::ESTABLISHED_CLIENTS,
        "page_model": ai.page_model_status(),
        // Each maintained model: its learned file, whether it is live, the
        // candidate on trial and the trial history.
        "learned_model": ai.maintained_status(),
        "trial_new_models": settings.trial_new_models,
        // The binary threat-or-not model as the threat channel, beside the
        // category model (its own state is under `learned_model.detector`).
        "binary_threat_detector": settings.binary_threat_detector,
        // The MiniLM second opinion: whether this build can run it, whether
        // it is configured, whether its bundled file is there to switch on,
        // and whether the threat channel actually runs it (a configured
        // verifier that failed to load, or a build without ONNX, does not).
        "verifier_supported": daygle_dns_ml::VERIFIER_SUPPORTED,
        "verifier_enabled": !settings.verifier_model_path.trim().is_empty(),
        "verifier_installed": bundled_verifier(&settings.model_path).is_some(),
        "verifier_running": threat_backend.contains("minilm"),
        // Shipped model bundles installed automatically by the updater (the
        // `[updates]` section), shown here so the AI page can say whether the
        // reference model keeps itself current too.
        "auto_refresh_models": state.config.load().updates.auto_refresh_models,
        "backend_categories": ai.backend_categories(),
        "channel_status_counts": channel_statuses,
        "status_counts": serde_json::Map::from_iter(
            statuses
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::from(v))),
        ),
        // Domains that qualify for auto-blocking, by category: blocked in
        // enforce mode, what would be blocked in train mode.
        "blockable_counts": blockable,
        // Stored threat verdicts by label: the number the console warns with
        // when a save would delete a label's detections.
        "threat_counts": serde_json::Map::from_iter(
            threat_counts
                .into_iter()
                .map(|(label, count)| (label, serde_json::Value::from(count))),
        ),
        "snapshot_len": snapshot.len(),
    }))
    .into_response();
    scoring_tagged(response, version)
}

/// `GET /api/ai/verdicts?page=&per_page=&status=` - paginated verdict list.
/// `format=csv` downloads every row the filters match instead
/// (`daygle-ai-classifications-<date>.csv`), unpaged.
pub async fn ai_verdicts(
    State(state): State<AppState>,
    Query(query): Query<AiVerdictsQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let csv = wants_csv(query.format.as_deref());
    let (page, per_page, page_bounds) = list_bounds(csv, query.page, query.per_page);
    let listed = run_blocking({
        let ai = ai.clone();
        move || {
            let filter = daygle_dns_ml::store::VerdictFilter {
                status: query.status.as_deref(),
                category: query.category.as_deref(),
                severity: query.severity.as_deref(),
                exemption: query.exemption.as_deref(),
                search: query.q.as_deref(),
                label: query.label.as_deref(),
                channel: query.channel.as_deref(),
                // The raw verdict view shows every stored row, whatever label
                // is ticked now; the threat list is the label-filtered one.
                threat_labels: None,
            };
            ai.store.list_verdicts_filtered(&filter, page_bounds)
        }
    })
    .await;
    match listed {
        Ok((rows, total)) => {
            let entries: Vec<serde_json::Value> = rows.iter().map(|r| serde_json::json!({
                    "domain": r.domain,
                    "channel": r.channel,
                    "category": r.category,
                    "severity": r.severity,
                    "status": r.status,
                    "confidence": r.confidence,
                    "backend": r.backend,
                    "evidence": r.evidence,
                    "observations": r.observations,
                    "overridden": r.overridden,
                    "category_overridden": r.category_overridden,
                    "classified_at": chrono::DateTime::<chrono::Utc>::from_timestamp(r.classified_at, 0)
                        .map(|t| t.to_rfc3339()),
                    "first_detected_at": first_detected(r.first_detected_at),
                    "expires_at": chrono::DateTime::<chrono::Utc>::from_timestamp(r.expires_at, 0)
                        .map(|t| t.to_rfc3339()),
                }))
                .collect();
            if csv {
                return rows_csv(
                    &entries,
                    &[
                        "domain",
                        "category",
                        "category_overridden",
                        "status",
                        "confidence",
                        "observations",
                        "overridden",
                        "backend",
                        "evidence",
                        "classified_at",
                        "expires_at",
                    ],
                    "classifications",
                );
            }
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "entries": entries,
                    "total": total,
                    "per_page": per_page,
                    "page": page,
                })),
            )
                .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// The decision triple's third output, in one word: what DNS does about a
/// domain. The classification says what it is, the threat assessment says how
/// sure the model is, and this says what the gateway does - so a detection can
/// be reported without being blocked.
fn enforcement_decision(
    blocked: bool,
    overridden: bool,
    not_threat: bool,
    detected: bool,
) -> &'static str {
    if blocked {
        "block"
    } else if overridden || not_threat {
        "override"
    } else if detected {
        "monitor"
    } else {
        "allow"
    }
}

/// Why the AI judged a row as it did, in one line for the Threats tab: the
/// label, the model's own score for the threat families, what the model
/// classified the domain as, and the evidence the pipeline added (a feed
/// listing, a verifier disagreement, ...).
fn threat_reason(
    row: &daygle_dns_ml::store::VerdictRow,
    role: daygle_dns_core::config::LabelRole,
) -> String {
    let score = if row.threat_score > 0.0 {
        format!("{:.0}% threat score", row.threat_score * 100.0)
    } else {
        "not scored".to_string()
    };
    let classified = row
        .classification
        .as_deref()
        .filter(|c| !c.eq_ignore_ascii_case(&row.category))
        .map(|c| format!(", classified '{c}'"))
        .unwrap_or_default();
    match row.severity.as_str() {
        "threat" if role == daygle_dns_core::config::LabelRole::Threat => format!(
            "model judged '{}' a threat ({score}{classified}): {}",
            row.category, row.evidence
        ),
        "threat" => format!(
            "model scored '{}' ({score}{classified}) but that label is {}: {}",
            row.category,
            role.as_str(),
            row.evidence
        ),
        "disputed" => format!(
            "model judged '{}' a threat ({score}{classified}) but this is disputed: {}",
            row.category, row.evidence
        ),
        _ => format!(
            "'{}' is not a threat label ({score}{classified}): {}",
            row.category, row.evidence
        ),
    }
}

/// `GET /api/ai/threats?q=&category=&severity=&exemption=&page=&per_page=` - paginated list of the
/// scanner's *detected* threat verdicts (`threat` and `disputed` severity),
/// highest confidence first: what the threat channel reported, not merely what
/// blocks. Only threat labels are reported (the built-in families unless
/// removed, plus the operator's list), so the list follows them
/// live: unticking a label deletes its stored verdicts, so its rows go at
/// once and a later re-tick does not bring them back - only a fresh
/// detection reports the domain again. Each row carries `blocked`:
/// whether the domain matches the current threat block snapshot after global
/// exemptions. Enforcement fields on this list and its CSV report global
/// eligibility; DNS also applies the querying client's mode and allow rules.
/// `classification`: what the
/// categorization pass called the domain, which can differ from `category`
/// (the assessment): a domain the model named `news` but scored `phishing`
/// at the block threshold is reported as a threat with that classification.
/// `label_role`: `threat`, `suppressed` or `classification`.
/// `decision`: `block`, `override`, `monitor` or `allow` - the three outputs
/// (classification, threat assessment, enforcement) kept apart.
/// `category_blocked`: whether any enabled group blocks the category assigned
/// by the nearest unexpired label, after global exemptions.
/// `category_override`: the
/// operator's relabel of the domain, if any, which the console shows in
/// place of the detected label.
///
/// `format=csv` downloads every row the filters match instead
/// (`daygle-ai-threat-findings-<date>.csv`), unpaged, with the same fields: monitored and
/// disputed findings included, unlike `/api/ai/threats/export`, which holds
/// only what blocks.
pub async fn ai_threats(
    State(state): State<AppState>,
    Query(query): Query<AiThreatsQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let csv = wants_csv(query.format.as_deref());
    let (page, per_page, page_bounds) = list_bounds(csv, query.page, query.per_page);
    // The list shows the labels treated as threats right now, read from the
    // live settings: the operator's edit applies to the list immediately.
    let threat_labels = Some(ai.effective_threat_labels());
    let listed = run_blocking({
        let ai = ai.clone();
        move || {
            let filter = daygle_dns_ml::store::VerdictFilter {
                category: query.category.as_deref(),
                severity: query.severity.as_deref(),
                exemption: query.exemption.as_deref(),
                search: query.q.as_deref(),
                threat_labels: threat_labels.as_deref(),
                ..Default::default()
            };
            let ((rows, total), not_threat, relabels) = {
                let listed = ai.store.list_threats_filtered(&filter, page_bounds)?;
                // Rows the operator marked "not a threat" stay in the list for
                // audit, so the console needs the marks to label them, and the
                // operator's relabels so a row shows the corrected category.
                (
                    listed,
                    ai.store.not_threat_overrides()?,
                    ai.store.category_overrides()?,
                )
            };
            // Every evidence input, scored on its own beside the verdict. These
            // change nothing: the block decision is still made from the
            // confidence alone (see `signals` in the AI docs).
            let rows: Vec<_> = rows
                .into_iter()
                .map(|r| {
                    let signals = ai.verdict_signals(&r.domain, r.threat_score, &r.evidence);
                    (r, signals)
                })
                .collect();
            Ok::<_, daygle_dns_core::error::DaygleError>((rows, total, not_threat, relabels))
        }
    })
    .await;
    match listed {
        Ok((rows, total, not_threat, relabels)) => {
            let snapshot = ai.snapshot().load();
            let now = chrono::Utc::now().timestamp();
            let exemptions = ai.scanner.exemptions().load_full();
            let categories = ai.category_snapshot();
            let categories = categories.load();
            let groups = state.advanced_blocking.load();
            let entries: Vec<serde_json::Value> = rows.iter().map(|(r, signals)| {
                        let role = ai.automatic_threat_label_role(&r.category);
                        let exempt = daygle_dns_ml::scanner::exempt(&r.domain, &exemptions);
                        let blocked = !exempt && threat_block_entry(&r.domain, &snapshot, now).is_some();
                        let overridden = r.overridden;
                        let not_threat = not_threat.contains(&r.domain);
                        serde_json::json!({
                        "signals": signals,
                        "domain": r.domain,
                        "channel": r.channel,
                        "category": r.category,
                        "classification": r.classification,
                        "label_role": role.as_str(),
                        "category_override": relabels.get(&r.domain),
                        "severity": r.severity,
                        "status": r.status,
                        "confidence": r.confidence,
                        "threat_score": (r.threat_score > 0.0).then_some(r.threat_score),
                        "decision": enforcement_decision(blocked, overridden, not_threat, true),
                        "reason": threat_reason(r, role),
                        "backend": r.backend,
                        "evidence": r.evidence,
                        "observations": r.observations,
                        "overridden": overridden,
                        "not_threat": not_threat,
                        "blocked": blocked,
                        "category_blocked": !exempt
                            && suffix_entry(&r.domain, &categories, |c, _| c.expires_at > now)
                                .is_some_and(|(_, c)| c.can_block && groups.blocks_category(&c.category)),
                        "decision_scope": "global_eligibility",
                        "classified_at": chrono::DateTime::<chrono::Utc>::from_timestamp(r.classified_at, 0)
                            .map(|t| t.to_rfc3339()),
                        "first_detected_at": first_detected(r.first_detected_at),
                        "expires_at": chrono::DateTime::<chrono::Utc>::from_timestamp(r.expires_at, 0)
                            .map(|t| t.to_rfc3339()),
                    })
                    })
                    .collect();
            if csv {
                return rows_csv(
                    &entries,
                    &[
                        "domain",
                        "category",
                        "category_override",
                        "classification",
                        "severity",
                        "decision",
                        "blocked",
                        "category_blocked",
                        "not_threat",
                        "overridden",
                        "confidence",
                        "threat_score",
                        "signals",
                        "observations",
                        "backend",
                        "reason",
                        "first_detected_at",
                        "classified_at",
                        "expires_at",
                        "decision_scope",
                    ],
                    "threat-findings",
                );
            }
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "entries": entries,
                    "total": total,
                    "per_page": per_page,
                    "page": page,
                })),
            )
                .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/override` - `{"domain": "x", "action": "allow" | "clear"}`.
pub async fn ai_override(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AiOverrideBody>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let domain = body.domain.trim().trim_matches('.').to_ascii_lowercase();
    if matches!(body.action.as_str(), "allow" | "not_threat") && body.reason.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "a reason is required for this AI override"})),
        )
            .into_response();
    }
    // Characters, not bytes: the message promises 200 characters, and a
    // reason with non-ASCII text was rejected well before that.
    if body.reason.chars().count() > 200 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "the exemption reason must be 200 characters or fewer"})),
        )
            .into_response();
    }
    // The scanner's own notion of a classifiable name, so an override can
    // be set on exactly the names that can carry a verdict.
    if !daygle_dns_ml::scanner::looks_like_domain(&domain) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "enter a valid domain name, such as news.example.com"
            })),
        )
            .into_response();
    }
    let action = body.action.as_str();
    let category = body.category.trim().to_ascii_lowercase();
    match action {
        "allow" | "not_threat" | "clear" | "clear_category" => {}
        "category" => {
            let known = ai.backend_categories();
            if !known.iter().any(|c| c.eq_ignore_ascii_case(&category)) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("unknown category '{category}'"),
                        "categories": known,
                    })),
                )
                    .into_response();
            }
        }
        other => return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!(
                    "unknown action '{other}' (expected allow, not_threat, clear, category or clear_category)"
                )
            })),
        )
            .into_response(),
    }
    // Each change rebuilds the block and category snapshots from SQLite:
    // blocking work, kept off the async workers.
    let applied = run_blocking({
        let ai = ai.clone();
        let action = body.action.clone();
        let domain = domain.clone();
        let reason = body.reason.clone();
        let category = category.clone();
        move || {
            let unchanged = |now: &_| version::matches(&headers, now);
            ai.change_mark(&domain, unchanged, |ai| match action.as_str() {
                "allow" => ai.set_allow_override(&domain, &reason).map(|()| true),
                "not_threat" => ai.set_not_threat_override(&domain, &reason).map(|()| true),
                "category" => ai.set_category_override(&domain, &category).map(|()| true),
                "clear_category" => ai.clear_category_override(&domain),
                _ => ai.clear_override(&domain),
            })
        }
    })
    .await;
    let (message, missing) = match action {
        "allow" => (format!("AI override: '{domain}' is now AI-exempt"), ""),
        "not_threat" => (
            format!("AI correction: '{domain}' is marked not a threat"),
            "",
        ),
        "category" => (
            format!("AI category override: '{domain}' is now '{category}'"),
            "",
        ),
        "clear_category" => (
            format!("AI category override cleared for '{domain}'"),
            "no category override exists",
        ),
        _ => (
            format!("AI override cleared for '{domain}'"),
            "no override exists",
        ),
    };
    match applied {
        Ok((true, mark)) => {
            state
                .logs
                .push(daygle_dns_core::LogLevel::Info, "api", message);
            let mut reply = serde_json::json!({"domain": domain, "action": action});
            if action == "category" {
                reply["category"] = serde_json::Value::from(category);
            }
            version::tagged(Json(reply).into_response(), &mark)
        }
        Ok((false, _)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": missing})),
        )
            .into_response(),
        Err(e) => map_err(e),
    }
}

/// `GET /api/ai/threats/export?format=csv|list` - the active threat list as a
/// download: exactly the rows the block snapshot is built from. `list` is one
/// domain per line, ready to use as a blocklist source; `csv` adds the label,
/// the confidence and the re-check time.
pub async fn ai_threats_export(
    State(state): State<AppState>,
    Query(query): Query<AiExportQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let format = query
        .format
        .as_deref()
        .unwrap_or("csv")
        .trim()
        .to_ascii_lowercase();
    if format != "csv" && format != "list" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "format must be csv or list"})),
        )
            .into_response();
    }
    let exported = run_blocking({
        let ai = ai.clone();
        move || ai.export_threats()
    })
    .await;
    let rows = match exported {
        Ok(rows) => rows,
        Err(e) => return map_err(e),
    };
    if format == "list" {
        let mut body = String::with_capacity(rows.len() * 32);
        for (domain, ..) in &rows {
            body.push_str(domain);
            body.push('\n');
        }
        let headers = [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                attachment(&export_filename("block-list", "txt")),
            ),
        ];
        return (headers, body).into_response();
    }
    let mut csv = String::from("domain,category,confidence,expires_at\n");
    for (domain, category, confidence, expires_at) in &rows {
        let expires = chrono::DateTime::<chrono::Utc>::from_timestamp(*expires_at, 0)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default();
        csv.push_str(&format!(
            "{},{},{:.3},{}\n",
            csv_escape(domain),
            csv_escape(category),
            confidence,
            csv_escape(&expires),
        ));
    }
    let headers = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
        (
            header::CONTENT_DISPOSITION,
            attachment(&export_filename("block-list", "csv")),
        ),
    ];
    (headers, csv).into_response()
}

/// The snapshot entry that decides for `domain`: its own, else the closest
/// parent's, using the same label-aligned suffix walk and expiry check the AI
/// policy plugin applies to a query. An expired entry is skipped and the walk
/// continues upward, exactly as blocking does.
fn suffix_entry<'a, T>(
    domain: &str,
    snapshot: &'a std::collections::HashMap<String, T>,
    eligible: impl Fn(&T, bool) -> bool,
) -> Option<(&'a str, &'a T)> {
    let mut candidate = domain;
    loop {
        if let Some((name, found)) = snapshot.get_key_value(candidate) {
            if eligible(found, candidate == domain) {
                return Some((name.as_str(), found));
            }
        }
        candidate = candidate.split_once('.')?.1;
    }
}

fn threat_block_entry<'a>(
    domain: &str,
    snapshot: &'a daygle_dns_ml::scanner::BlockSnapshot,
    now: i64,
) -> Option<(&'a str, &'a daygle_dns_ml::scanner::ActiveBlock)> {
    suffix_entry(domain, snapshot, |block, exact| {
        block.expires_at > now && (exact || !block.exact_host)
    })
}

/// When a verdict was first found a threat, in RFC 3339; null when it is
/// not one (the column reads 0).
fn first_detected(epoch: i64) -> Option<String> {
    (epoch > 0)
        .then(|| chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0))
        .flatten()
        .map(|t| t.to_rfc3339())
}

/// A confidence as the console shows it: one decimal only when it has one
/// (0.995 -> "99.5", 0.99 -> "99"), so an explanation never rounds a 99.5%
/// detection up to "100%" beside a table that says 99.5%.
fn explain_pct(value: f32) -> String {
    let pct = (f64::from(value) * 1000.0).round() / 10.0;
    if pct.fract() == 0.0 {
        format!("{pct:.0}")
    } else {
        format!("{pct:.1}")
    }
}

/// `GET /api/ai/explain?domain=` - why a domain is blocked, or why it is not:
/// both channels' verdicts, the operator's overrides, the category blocking
/// applies to and the groups that block it, with plain-language reasons.
pub async fn ai_explain(
    State(state): State<AppState>,
    Query(query): Query<AiExplainQuery>,
) -> Response {
    // On a backup, results synced from the primary's AI explain a block
    // too ("blocked by dns1's AI (synced)"), with or without an AI here.
    let synced = query.domain.as_deref().and_then(|domain| {
        state
            .ha
            .synced_ai
            .explain(domain.trim(), chrono::Utc::now().timestamp())
    });
    let Some(synced) = synced else {
        return ai_explain_local(State(state), Query(query)).await;
    };
    if ai_engine(&state).is_none() {
        let domain = query.domain.unwrap_or_default();
        return Json(serde_json::json!({
            "domain": domain.trim().trim_matches('.').to_ascii_lowercase(),
            "blocked": synced["blocked"],
            "reasons": [synced["reason"]],
            "synced": synced,
        }))
        .into_response();
    }
    let response = ai_explain_local(State(state), Query(query)).await;
    let (parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 16 * 1024 * 1024).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(mut value) if parts.status.is_success() && value.is_object() => {
            if synced["blocked"].as_bool() == Some(true) {
                value["blocked"] = serde_json::json!(true);
            }
            if let Some(reasons) = value.get_mut("reasons").and_then(|r| r.as_array_mut()) {
                reasons.insert(0, synced["reason"].clone());
            }
            value["synced"] = synced;
            (parts.status, Json(value)).into_response()
        }
        _ => Response::from_parts(parts, axum::body::Body::from(bytes)),
    }
}

async fn ai_explain_local(
    State(state): State<AppState>,
    Query(query): Query<AiExplainQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let domain = query
        .domain
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    if !daygle_dns_ml::scanner::looks_like_domain(&domain) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "enter a valid domain name, such as news.example.com"
            })),
        )
            .into_response();
    }
    let settings = ai.settings.load_full();
    let groups = state.advanced_blocking.load_full();
    let explained = run_blocking({
        let ai = ai.clone();
        let domain = domain.clone();
        move || -> daygle_dns_core::error::Result<serde_json::Value> {
            let rows = ai.store.verdicts_for(&domain)?;
            let overrides = ai.store.list_overrides()?;
            let override_row = overrides.iter().find(|o| o.domain == domain).cloned();
            // An allow on a parent exempts every name under it, so explain
            // that too rather than leaving the domain unexplained.
            let parent_allow = overrides
                .iter()
                .filter(|o| o.action == "allow" && o.domain != domain)
                .filter(|o| domain.ends_with(&format!(".{}", o.domain)))
                .max_by_key(|o| o.domain.len())
                .cloned();
            let relabel = ai.store.category_overrides()?.remove(&domain);
            let page_reading = ai.store.page_reading(&domain)?;
            let page_adjustment = ai.store.page_adjustment(&domain)?;
            // What the AI knows beyond the name: how this network uses the
            // domain, and whether a threat feed lists it.
            let sighting = ai.store.sighting(&domain)?;
            let threat_feed = ai.threat_feed_for(&domain);
            let blocks = ai.snapshot().load();
            let categories = ai.category_snapshot();
            let categories = categories.load();
            // The policy plugin blocks on a verdict for the queried name *or a
            // parent of it*, so explain resolves the same suffix the plugin
            // would. An exact-name lookup reported "not blocked" for a
            // subdomain the plugin was blocking through its parent.
            let now = chrono::Utc::now().timestamp();
            let exemptions = ai.scanner.exemptions().load_full();
            let block_hit = threat_block_entry(&domain, &blocks, now)
                .filter(|_| !daygle_dns_ml::scanner::exempt(&domain, &exemptions));
            let blocked_category = block_hit.map(|(_, block)| block.category.clone());
            let blocked_through = block_hit
                .map(|(name, _)| name)
                .filter(|name| *name != domain);
            let threat = rows.iter().find(|r| r.channel == "threat");
            // The evidence inputs behind the threat verdict, each scored on its
            // own. They inform the explanation and decide nothing.
            let signals = threat
                .map(|t| ai.verdict_signals(&domain, t.threat_score, &t.evidence))
                .unwrap_or_default();
            // The same inputs in machine-readable form: every source with its
            // direction, value, scope and time, plus the fused view and the
            // calibrated score the gate compares.
            let signal_report = ai.signal_report(&domain).ok().flatten();
            let content = rows.iter().find(|r| r.channel == "content");
            let label = relabel
                .clone()
                .or_else(|| {
                    suffix_entry(&domain, &categories, |c, _| c.expires_at > now)
                        .map(|(_, category)| category.category.clone())
                })
                .or_else(|| content.map(|r| r.category.clone()));
            let blocking_groups: Vec<String> = suffix_entry(&domain, &categories, |c, _| c.expires_at > now)
                .filter(|(_, c)| c.can_block)
                .map(|(_, c)| {
                    let label = &c.category;
                    groups
                        .groups_blocking_category(label)
                        .into_iter()
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let stamp = |epoch: i64| {
                chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0).map(|t| t.to_rfc3339())
            };
            let mode = match settings.mode {
                daygle_dns_core::config::AiMode::Train => "train",
                daygle_dns_core::config::AiMode::Enforce => "enforce",
            };
            let mut reasons: Vec<String> = Vec::new();
            if let Some(category) = &blocked_category {
                reasons.push(match blocked_through {
                    Some(parent) => format!(
                        "In the current AI block snapshot through its parent '{parent}' as '{category}' ({mode} mode): it is auto-blocked now."
                    ),
                    None => format!(
                        "In the current AI block snapshot as '{category}' ({mode} mode): it is auto-blocked now."
                    ),
                });
            }
            if let Some(o) = override_row.as_ref() {
                match o.action.as_str() {
                    "allow" => reasons.push(format!(
                        "Exempt by you ({}): the AI never blocks it or its subdomains.",
                        o.reason
                    )),
                    "not_threat" => reasons.push(format!(
                        "Marked not a threat by you ({}): the detection is kept for audit but never blocks.",
                        o.reason
                    )),
                    _ => {}
                }
            }
            if let Some(relabel) = &relabel {
                reasons.push(if settings.is_auto_block_category(relabel) {
                    format!(
                        "You labelled it '{relabel}', a threat: it is treated as one whatever the AI scored, and blocks in enforce mode."
                    )
                } else {
                    format!(
                        "You labelled it '{relabel}', an ordinary category: the AI's threat detection does not block it, and category blocking matches your label."
                    )
                });
            }
            if override_row.is_none() {
                if let Some(parent) = parent_allow.as_ref() {
                    reasons.push(format!(
                        "Exempt through its parent '{}' ({}): the AI never blocks it.",
                        parent.domain, parent.reason
                    ));
                }
            }
            // Your label decides; the model's verdict is explained only
            // while there is none.
            match threat.filter(|_| relabel.is_none()) {
                Some(t) if t.severity == "disputed" => reasons.push(
                    if t.evidence.contains("established on this network") {
                        format!(
                            "This network has used it for weeks, so the detection at {}% was disputed and never blocks.",
                            explain_pct(t.confidence)
                        )
                    } else if t.evidence.contains("but its registered domain") {
                        format!(
                            "Its registered domain reads as an ordinary site, so the name-only detection at {}% was disputed and never blocks.",
                            explain_pct(t.confidence)
                        )
                    } else {
                        format!(
                            "The verifier disputed this detection at {}%, so it never blocks.",
                            explain_pct(t.confidence)
                        )
                    },
                ),
                Some(t) => {
                    if override_row.is_none() && parent_allow.is_none() && blocked_category.is_none() {
                        // The gate compares the score of record, not the
                        // confidence: with fusion deciding they differ, and a
                        // reason about the confidence would explain a decision
                        // the gate did not make.
                        let gate_score = signal_report
                            .as_ref()
                            .map_or(t.confidence, |report| report.gate_score);
                        if gate_score < settings.block_threshold {
                            reasons.push(format!(
                                "Its gate score, {}%, is below the {}% block threshold.",
                                explain_pct(gate_score),
                                explain_pct(settings.block_threshold)
                            ));
                        }
                        if ai.automatic_threat_label_role(&t.category) != daygle_dns_core::config::LabelRole::Threat {
                            reasons.push(format!(
                                "The label '{}' is not ticked in AI → Threats, so it cannot block.",
                                t.category
                            ));
                        }
                        if t.expires_at <= chrono::Utc::now().timestamp() {
                            reasons.push(
                                "The detection has expired: it blocks again only after a fresh scan."
                                    .to_string(),
                            );
                        }
                    }
                }
                None if blocked_category.is_none() && relabel.is_none() => reasons.push(
                    "No threat verdict yet: the scanner classifies a domain after it is first queried."
                        .to_string(),
                ),
                // Blocked through a parent's verdict: there is no row of its
                // own, and saying "no threat verdict yet" would contradict the
                // reason above.
                None => {}
            }
            if let (Some(feed), Some(t)) = (threat_feed, threat) {
                if t.evidence.contains("listed by") {
                    reasons.push(format!(
                        "{} lists it as {}, which confirmed the detection.",
                        feed.source, feed.label
                    ));
                }
            }
            if !blocking_groups.is_empty() {
                reasons.push(format!(
                    "Filtering group(s) {} block the category '{}', so it is blocked for their clients in either mode.",
                    blocking_groups.join(", "),
                    label.clone().unwrap_or_default()
                ));
            }
            Ok(serde_json::json!({
                "domain": domain,
                "mode": mode,
                "block_threshold": settings.block_threshold,
                "auto_block_categories": settings.auto_block_categories.clone(),
                "threat_labels": settings.threat_labels(),
                "auto_block_removals": settings.auto_block_removals.clone(),
                "autonomy": settings.autonomy,
                "signals": signals,
                "signal_observations": signal_report
                    .as_ref()
                    .map(|report| report.observations.clone())
                    .unwrap_or_default(),
                "fusion": signal_report.as_ref().map(|report| report.fusion.clone()),
                "calibrated_score": signal_report.as_ref().and_then(|report| report.calibrated),
                "gate_score": signal_report.as_ref().map(|report| report.gate_score),
                "blocked": blocked_category.is_some(),
                "decision": enforcement_decision(
                    blocked_category.is_some(),
                    override_row.is_some() || parent_allow.is_some(),
                    false,
                    threat.is_some(),
                ),
                "blocked_category": blocked_category,
                "label": label,
                "category_override": relabel,
                "parent_override": parent_allow.as_ref().map(|o| serde_json::json!({
                    "domain": o.domain,
                    "action": o.action,
                    "reason": o.reason,
                    "created_at": stamp(o.created_at),
                })),
                "override": override_row.as_ref().map(|o| serde_json::json!({
                    "action": o.action,
                    "reason": o.reason,
                    "created_at": stamp(o.created_at),
                })),
                "threat": threat.map(|t| serde_json::json!({
                    "category": t.category,
                    "classification": t.classification,
                    "label_role": ai.automatic_threat_label_role(&t.category).as_str(),
                    "severity": t.severity,
                    "status": t.status,
                    "confidence": t.confidence,
                    "threat_score": (t.threat_score > 0.0).then_some(t.threat_score),
                    "backend": t.backend,
                    "evidence": t.evidence,
                    "observations": t.observations,
                    "over_threshold": signal_report
                        .as_ref()
                        .map_or(t.confidence, |report| report.gate_score)
                        >= settings.block_threshold,
                    "label_treated_as_threat": ai.automatic_threat_label_role(&t.category) == daygle_dns_core::config::LabelRole::Threat,
                    "classified_at": stamp(t.classified_at),
                    "expires_at": stamp(t.expires_at),
                })),
                "page_reading": page_reading.map(|r| serde_json::json!({
                    "category": r.category,
                    "confidence": r.confidence,
                    "cues": r.cues,
                    "read_at": stamp(r.read_at),
                })),
                "page_adjustment": page_adjustment.map(|a| serde_json::json!({
                    "rule": a.rule.as_str(),
                    "prior_confidence": a.prior,
                    "confidence": a.confidence,
                    "adjusted_at": stamp(a.adjusted_at),
                })),
                "category": content.map(|c| serde_json::json!({
                    "category": c.category,
                    "status": c.status,
                    "confidence": c.confidence,
                    "backend": c.backend,
                    "overridden": c.category_overridden,
                    "classified_at": stamp(c.classified_at),
                    "expires_at": stamp(c.expires_at),
                })),
                "category_blocking_groups": blocking_groups,
                "sighting": sighting.as_ref().map(|s| serde_json::json!({
                    "days": s.days,
                    "clients": s.clients,
                    "established": s.established(),
                    "first_seen": stamp(s.first_seen),
                    "last_seen": stamp(s.last_seen),
                })),
                "threat_feed": threat_feed.map(|f| serde_json::json!({
                    "id": f.id,
                    "label": f.label,
                    "source": f.source,
                })),
                "reasons": reasons,
            }))
        }
    })
    .await;
    match explained {
        Ok(value) => Json(value).into_response(),
        Err(e) => map_err(e),
    }
}

/// `GET /api/ai/corrections?format=csv` - every operator correction (an
/// exemption, a "not a threat" mark, a category relabel), newest first. JSON by
/// default; `?format=csv` downloads it as training data for an offline model.
pub async fn ai_corrections(
    State(state): State<AppState>,
    Query(query): Query<AiExportQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let listed = run_blocking({
        let ai = ai.clone();
        move || ai.store.corrections()
    })
    .await;
    let rows = match listed {
        Ok(rows) => rows,
        Err(e) => return map_err(e),
    };
    if wants_csv(query.format.as_deref()) {
        let mut csv = String::from("domain,action,category,reason,created_at\n");
        for r in &rows {
            let created = chrono::DateTime::<chrono::Utc>::from_timestamp(r.created_at, 0)
                .map(|t| t.to_rfc3339())
                .unwrap_or_default();
            csv.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_escape(&r.domain),
                csv_escape(&r.action),
                csv_escape(&r.category),
                csv_escape(&r.reason),
                csv_escape(&created),
            ));
        }
        let headers = [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                attachment(&export_filename("my-corrections", "csv")),
            ),
        ];
        return (headers, csv).into_response();
    }
    Json(serde_json::json!({
        "corrections": rows.iter().map(|r| serde_json::json!({
            "domain": r.domain,
            "action": r.action,
            "category": r.category,
            "reason": r.reason,
            "created_at": chrono::DateTime::<chrono::Utc>::from_timestamp(r.created_at, 0)
                .map(|t| t.to_rfc3339()),
        })).collect::<Vec<_>>(),
        "total": rows.len(),
    }))
    .into_response()
}

/// The version of what the AI scores with (see `AiEngine::in_force`), and of
/// the evidence and trials a threshold is chosen by.
fn scoring_version(
    ai: &daygle_dns_ml::AiEngine,
) -> daygle_dns_core::Result<Pair<Vec<String>, serde_json::Value>> {
    let trials = ai.threshold_status(LISTED_TRIALS)?.1;
    let trials: Vec<_> = trials
        .iter()
        .map(|t| (t.id, t.applied_at, t.rolled_back_at))
        .collect();
    let evidence: Vec<_> = ai
        .store
        .threshold_verified_domains()?
        .into_iter()
        .map(|e| (e.domain, e.threat))
        .collect();
    Ok(Pair(ai.in_force()?, serde_json::json!([evidence, trials])))
}

/// Refuse to replace what the AI scores with when that is no longer the
/// version in `If-Match`. Call it with the scoring lock held.
#[allow(clippy::result_large_err)]
async fn check_in_force(
    ai: &Arc<daygle_dns_ml::AiEngine>,
    headers: &HeaderMap,
) -> Result<(), Response> {
    check_scoring(ai, headers, By::First).await
}

#[allow(clippy::result_large_err)]
async fn check_scoring(
    ai: &Arc<daygle_dns_ml::AiEngine>,
    headers: &HeaderMap,
    by: By,
) -> Result<(), Response> {
    let ai = ai.clone();
    let now = run_blocking(move || scoring_version(&ai)).await;
    now.map_err(map_err)?.check(headers, by)
}

/// Mark `response`, worked out after `version` was, as carrying it.
fn scoring_tagged(
    response: Response,
    version: daygle_dns_core::Result<Pair<Vec<String>, serde_json::Value>>,
) -> Response {
    match version {
        Ok(version) => version.tagged(response),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/rollback` - restore the model the last
/// promotion or retrain replaced,
/// live. The model it replaces is kept, so a rollback can itself be undone.
pub async fn ai_rollback(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.rollback_learned_model()
    })
    .await;
    match outcome {
        Ok(()) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                "restored the previous AI classifier",
            );
            Json(serde_json::json!({
                "active": true,
                "message": "The previous model is in use again.",
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/detector/retrain` - retrain the binary threat detector now.
/// It goes live only if it passes its checks (held-out feed names, established
/// and popular sites); otherwise the detector in use stays.
pub async fn ai_detector_retrain(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.retrain_detector()
    })
    .await;
    match outcome {
        Ok(stats) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!(
                    "AI threat detector retrained from {} confirmed threats and {} ordinary names",
                    stats.threats, stats.ordinary
                ),
            );
            let active = ai.detector_active();
            Json(serde_json::json!({
                "threats": stats.threats,
                "ordinary": stats.ordinary,
                "page_threats": stats.page_threats,
                "starter": stats.starter,
                "active": active,
                "message": if active {
                    "The threat detector passed its checks and is in use now."
                } else {
                    "The threat detector passed its checks. It runs once Binary Threat Detector is on."
                },
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/detector/rollback` - put back the binary threat detector the
/// last retrain replaced. The one it replaces is kept, so this can be undone.
pub async fn ai_detector_rollback(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.rollback_detector()
    })
    .await;
    match outcome {
        Ok(()) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                "restored the previous AI threat detector",
            );
            Json(serde_json::json!({
                "active": ai.detector_active(),
                "message": "The previous threat detector is back.",
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// One recorded threshold trial, as the console shows it. The model it was
/// tuned with travels with it: the threshold alone means nothing.
fn threshold_trial_json(t: &daygle_dns_ml::store::ThresholdTrial) -> serde_json::Value {
    let stamp = |epoch: i64| {
        (epoch > 0)
            .then(|| {
                chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0).map(|t| t.to_rfc3339())
            })
            .flatten()
    };
    serde_json::json!({
        "id": t.id,
        "model": t.model,
        "applied_model": (!t.applied_model.is_empty()).then(|| t.applied_model.clone()),
        "base_threshold": t.base_threshold,
        "candidate": t.candidate,
        "fpr_target": t.fpr_target,
        "passed": t.passed,
        "in_force": t.in_force(),
        "created_at": stamp(t.created_at),
        "applied_at": stamp(t.applied_at),
        "rolled_back_at": stamp(t.rolled_back_at),
        "restored_threshold": (t.restored_threshold > 0.0).then_some(t.restored_threshold),
        "report": t.report,
    })
}

/// How many threshold trials the page lists, newest first.
const LISTED_TRIALS: u32 = 20;

/// `GET /api/ai/threshold` - the false-positive target, the threshold in
/// force, and the trials recorded so far. Nothing here changes a setting.
pub async fn ai_threshold(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let settings = ai.settings.load_full();
    let version = run_blocking({
        let ai = ai.clone();
        move || scoring_version(&ai)
    })
    .await;
    let status = run_blocking({
        let ai = ai.clone();
        move || {
            let (in_force, trials) = ai.threshold_status(LISTED_TRIALS)?;
            let (readiness, verified_domains) = ai.threshold_evidence()?;
            Ok((in_force, trials, readiness, verified_domains))
        }
    })
    .await;
    let (in_force, trials, readiness, verified_domains) = match status {
        Ok(status) => status,
        Err(e) => return map_err(e),
    };
    let response = Json(serde_json::json!({
        "block_threshold": settings.block_threshold,
        "fpr_target": settings.threshold_fpr_target,
        // The live model's identity: a candidate is only meaningful next to
        // the model it was measured on.
        "model": ai.scoring_model(),
        "in_force": in_force.as_ref().map(threshold_trial_json),
        "trials": trials.iter().map(threshold_trial_json).collect::<Vec<_>>(),
        "readiness": readiness,
        "verified_domains": verified_domains,
    }))
    .into_response();
    scoring_tagged(response, version)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdEvidenceInput {
    pub domains: Vec<String>,
    pub threat: bool,
}

pub async fn ai_threshold_add_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ThresholdEvidenceInput>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    // A domain that is there already gets the label given here.
    if let Err(response) = check_scoring(&ai, &headers, By::Second).await {
        return response;
    }
    let engine = ai.clone();
    match run_blocking(move || engine.add_threshold_verified_domains(&body.domains, body.threat))
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_err(e),
    }
}

pub async fn ai_threshold_remove_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_scoring(&ai, &headers, By::Second).await {
        return response;
    }
    let engine = ai.clone();
    match run_blocking(move || engine.store.remove_threshold_verified_domain(&domain)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_err(e),
    }
}

/// `DELETE /api/ai/threshold/trials/{id}` - delete one threshold trial. The
/// trial in force is kept (409): Undo Threshold restores from it.
pub async fn ai_threshold_delete_trial(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let engine = ai.clone();
    match run_blocking(move || engine.store.delete_threshold_trial(id)).await {
        Ok(daygle_dns_ml::store::TrialDeletion::Deleted) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("deleted AI threshold trial #{id}"),
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(daygle_dns_ml::store::TrialDeletion::NotFound) => {
            error_response(StatusCode::NOT_FOUND, "there is no such threshold trial")
        }
        Ok(daygle_dns_ml::store::TrialDeletion::InForce) => error_response(
            StatusCode::CONFLICT,
            "that trial's threshold is in force: undo it before deleting the trial",
        ),
        Err(e) => map_err(e),
    }
}

/// `DELETE /api/ai/threshold/trials` - delete every trial that did not pass
/// (failed, or too little evidence), apart from the one in force.
pub async fn ai_threshold_delete_unsuccessful_trials(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_scoring(&ai, &headers, By::Second).await {
        return response;
    }
    let engine = ai.clone();
    match run_blocking(move || engine.store.delete_unsuccessful_threshold_trials()).await {
        Ok(deleted) => {
            if deleted > 0 {
                state.logs.push(
                    daygle_dns_core::LogLevel::Info,
                    "api",
                    format!("deleted {deleted} unsuccessful AI threshold trials"),
                );
            }
            Json(serde_json::json!({ "deleted": deleted })).into_response()
        }
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/threshold/trial` - run a threshold trial now: choose the
/// lowest threshold whose false-positive rate on one half of the evidence
/// meets `threshold_fpr_target`, then check it on the held-out half. The
/// result is recorded and nothing is applied: enforcement is unchanged until
/// the operator applies a trial that passed.
pub async fn ai_threshold_trial(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.run_threshold_trial()
    })
    .await;
    match outcome {
        Ok(trial) => {
            let summary = trial
                .report
                .get("summary")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_string();
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!(
                    "AI threshold trial #{}: candidate {:.3} ({})",
                    trial.id,
                    trial.candidate,
                    if trial.passed {
                        "passed, not applied"
                    } else {
                        "did not pass, not applied"
                    }
                ),
            );
            Json(serde_json::json!({
                "trial": threshold_trial_json(&trial),
                "message": summary,
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdTrialInput {
    pub id: i64,
}

/// Publish a block threshold live (the config swap, the stored overlay and the
/// running engine together), the same way a settings save does.
async fn publish_block_threshold(
    state: &AppState,
    ai: &Arc<daygle_dns_ml::AiEngine>,
    threshold: f32,
) -> daygle_dns_core::error::Result<()> {
    let mut config = (*state.config.load_full()).clone();
    // The settings save refuses a threshold at or below the confidence floor,
    // and so does every reload of a configuration that holds one: never store
    // one by this route either.
    if threshold <= config.ai.confidence_floor {
        return Err(daygle_dns_core::error::DaygleError::Config(format!(
            "a block threshold of {threshold:.3} is not above the confidence floor of {:.3}; run a new trial",
            config.ai.confidence_floor
        )));
    }
    config.ai.block_threshold = threshold;
    state
        .catalog
        .store()
        .put_runtime_settings(&daygle_dns_core::config::RuntimeSettings::capture(&config))?;
    state.config.store(Arc::new(config.clone()));
    let restart = run_blocking({
        let ai = ai.clone();
        let settings = config.ai.clone();
        move || ai.apply_settings(&settings)
    })
    .await;
    if restart {
        state.logs.warn(
            "api",
            "the threshold changed, but the AI engine needs a restart to load it".to_string(),
        );
    }
    Ok(())
}

/// Restore the version's threshold, fusion mode and confidence floor while
/// keeping the operator's current threat labels, authority and FPR target.
async fn publish_candidate_config(
    state: &AppState,
    ai: &Arc<daygle_dns_ml::AiEngine>,
    candidate: &daygle_dns_ml::store::CandidateVersion,
) -> daygle_dns_core::error::Result<()> {
    let current = state.config.load_full();
    let mut config = (*current).clone();
    if let Ok(update) = serde_json::from_value::<daygle_dns_core::config::AiUpdate>(
        candidate.scoring_config.clone(),
    ) {
        update.apply_to(&mut config.ai);
    }
    config.ai.authority = current.ai.authority.clone();
    config.ai.auto_block_categories = current.ai.auto_block_categories.clone();
    config.ai.auto_block_removals = current.ai.auto_block_removals.clone();
    config.ai.threshold_fpr_target = current.ai.threshold_fpr_target;
    // The threshold is the candidate's, whatever the overlay said.
    config.ai.block_threshold = candidate.block_threshold;
    config.validate()?;
    // A version carries its fusion mode, and the stored assessments describe the
    // mode they were scored under. Re-score them before the configuration that
    // names the new mode is written, so a mode that cannot be applied is refused
    // while the version can still be undone, rather than published and left with
    // a gate reading scores from another mode. (`apply_settings` repeats this for
    // the same settings; the re-score is idempotent.)
    if config.ai.fusion != current.ai.fusion {
        let engine = ai.clone();
        let settings = config.ai.clone();
        run_blocking(move || engine.rescore_for_settings(&settings)).await?;
    }
    state
        .catalog
        .store()
        .put_runtime_settings(&daygle_dns_core::config::RuntimeSettings::capture(&config))?;
    state.config.store(Arc::new(config.clone()));
    let restart = run_blocking({
        let ai = ai.clone();
        let settings = config.ai.clone();
        move || ai.apply_settings(&settings)
    })
    .await;
    // The trial in force was measured against the scoring this version replaces,
    // so it must not be able to put its own base threshold back over this
    // version's. Retiring is bookkeeping after the configuration is published: a
    // failure is named rather than undoing a version that is already in force.
    let retired = run_blocking({
        let ai = ai.clone();
        move || ai.store.retire_threshold_trials()
    })
    .await;
    if let Err(e) = retired {
        state.logs.warn(
            "api",
            format!(
                "the threshold trial in force could not be retired after a version change ({e}); it still names the scoring that was replaced"
            ),
        );
    }
    if restart {
        state.logs.warn(
            "api",
            "the candidate's scoring configuration changed, but the AI engine needs a restart to load it"
                .to_string(),
        );
    }
    Ok(())
}

/// A change whose compensation could not be completed: the original cause, plus
/// everything that could not be put back. With nothing left undone the cause's
/// own status is kept; with compensation failures the operator has to see a
/// server error that names them.
fn failed_change_response(
    cause: daygle_dns_core::error::DaygleError,
    failures: &[String],
) -> Response {
    if failures.is_empty() {
        return map_err(cause);
    }
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!(
            "{cause}; putting the previous version back did not fully succeed: {}",
            failures.join("; ")
        ),
    )
}

/// `POST /api/ai/threshold/apply` - put a passed trial's candidate threshold
/// in force. A trial that did not keep the target on the held-out half is
/// refused; applying one trial rolls back any other that was in force, and
/// the model is not touched.
pub async fn ai_threshold_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ThresholdTrialInput>,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let found = run_blocking({
        let ai = ai.clone();
        move || ai.store.threshold_trial(input.id)
    })
    .await;
    let trial = match found {
        Ok(Some(trial)) => trial,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, "no such threshold trial");
        }
        Err(e) => return map_err(e),
    };
    if !trial.passed {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!(
                "trial #{} did not keep the false-positive target on the held-out half, so it cannot be applied",
                trial.id
            ),
        );
    }
    // The threshold this application replaces is the one in force now (the
    // trial's own recorded base may be older, if another trial moved it), and
    // it is what undoing this trial must put back.
    let settings = ai.settings.load_full();
    let base = settings.block_threshold;
    if trial.fpr_target > settings.threshold_fpr_target {
        return error_response(
            StatusCode::CONFLICT,
            "the false-positive target is stricter than the one this trial used; run a new trial",
        );
    }
    // A retrain can replace the model between measurement and application.
    let applied_model = ai.scoring_model();
    if applied_model != trial.model || applied_model.starts_with("unreadable:") {
        return error_response(
            StatusCode::CONFLICT,
            "that trial was not validated for the identifiable live model; run a new trial",
        );
    }
    if trial
        .report
        .get("scoring")
        .is_some_and(|scoring| *scoring != ai.threshold_scoring_context(&settings))
    {
        return error_response(
            StatusCode::CONFLICT,
            "the trial measured different scoring settings; run a new trial",
        );
    }
    let marked = run_blocking({
        let ai = ai.clone();
        let id = trial.id;
        let model = applied_model.clone();
        move || ai.store.mark_threshold_applied(id, base, &model)
    })
    .await;
    match marked {
        Ok(true) => {}
        Ok(false) => {
            return error_response(StatusCode::CONFLICT, "that trial is already in force");
        }
        Err(e) => return map_err(e),
    }
    // Recorded before the threshold changes, so a failure here leaves the
    // trial marked applied with the old threshold; undo the mark rather than
    // claim an application that did not happen.
    if let Err(e) = publish_block_threshold(&state, &ai, trial.candidate).await {
        let _ = run_blocking({
            let ai = ai.clone();
            let id = trial.id;
            move || ai.store.mark_threshold_rolled_back(id)
        })
        .await;
        return map_err(e);
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "AI block threshold set to {:.3} by trial #{}",
            trial.candidate, trial.id
        ),
    );
    Json(serde_json::json!({
        "applied": true,
        "id": trial.id,
        "block_threshold": trial.candidate,
        "model": applied_model,
        "message": format!(
            "The block threshold is {:.3}, recorded against model {}. The model itself is unchanged.",
            trial.candidate, trial.model
        ),
    }))
    .into_response()
}

/// `POST /api/ai/threshold/rollback` - put back the threshold the trial in
/// force replaced. Only the threshold moves: the model it was tuned with, and
/// any model since, stays live.
pub async fn ai_threshold_rollback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ThresholdTrialInput>,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let rolled = run_blocking({
        let ai = ai.clone();
        move || ai.store.mark_threshold_rolled_back(input.id)
    })
    .await;
    let (base, applied_model) = match rolled {
        Ok(Some((base, model))) => (base, model),
        Ok(None) => {
            return error_response(
                StatusCode::CONFLICT,
                "that trial is not the threshold in force",
            );
        }
        Err(e) => return map_err(e),
    };
    // The threshold did not move, so the trial is still the one in force.
    if let Err(e) = publish_block_threshold(&state, &ai, base).await {
        let _ = run_blocking({
            let ai = ai.clone();
            move || {
                ai.store
                    .mark_threshold_applied(input.id, base, &applied_model)
            }
        })
        .await;
        return map_err(e);
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "AI block threshold rolled back to {base:.3} (trial #{})",
            input.id
        ),
    );
    // A rollback moves the threshold alone. The model recorded at apply time
    // is reported so an operator can see whether the candidate that is being
    // undone is still the model that ran it, or whether a retrain has since
    // replaced it.
    let live_model = ai.scoring_model();
    let model_note = if applied_model.is_empty() {
        "the model is unchanged (the model live at apply time was not recorded for this trial)"
            .to_string()
    } else if applied_model == live_model {
        "the model is unchanged".to_string()
    } else {
        format!(
            "the model is unchanged: this trial was applied under {applied_model}, and {live_model} is live now"
        )
    };
    Json(serde_json::json!({
        "applied": true,
        "block_threshold": base,
        "model": (!applied_model.is_empty()).then_some(applied_model),
        "live_model": live_model,
        "message": format!("The block threshold is back to {base:.3}; {model_note}."),
    }))
    .into_response()
}

/// `GET /api/ai/signals?domain=` - the structured signal observations
/// behind one domain's threat verdict, with the fused view and the calibrated
/// score. Each observation carries its source, direction, value, explanation,
/// timestamp and the hostname or registrable domain it applies to.
pub async fn ai_signals(
    State(state): State<AppState>,
    Query(query): Query<AiExplainQuery>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let domain = query
        .domain
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    if !daygle_dns_ml::scanner::looks_like_domain(&domain) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "enter a valid domain name, such as news.example.com",
        );
    }
    let report = run_blocking({
        let ai = ai.clone();
        let domain = domain.clone();
        move || ai.signal_report(&domain)
    })
    .await;
    match report {
        Ok(Some(report)) => Json(serde_json::json!(report)).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "no threat verdict for that domain"),
        Err(e) => map_err(e),
    }
}

/// `GET /api/ai/calibration` - the calibration map in force, the recorded
/// candidates, and their held-out Brier/ECE reports.
pub async fn ai_calibration(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let version = run_blocking({
        let ai = ai.clone();
        move || scoring_version(&ai)
    })
    .await;
    let status = run_blocking({
        let ai = ai.clone();
        move || ai.calibration_status()
    })
    .await;
    match status {
        Ok(status) => scoring_tagged(Json(status).into_response(), version),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/calibration/fit` - fit an isotonic calibration on the
/// tuning split and evaluate it on the held-out split. The map is recorded
/// only when it is no worse than the one in force, and never activated.
pub async fn ai_calibration_fit(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.fit_calibration()
    })
    .await;
    match outcome {
        Ok(report) => Json(report).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationInput {
    pub version: String,
}

/// `POST /api/ai/calibration/apply` - put a recorded calibration map in
/// force. A map whose held-out report is worse than the one in force is
/// refused with the numbers that refused it.
pub async fn ai_calibration_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CalibrationInput>,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let outcome = run_blocking({
        let ai = ai.clone();
        let version = input.version.clone();
        move || ai.apply_calibration(&version)
    })
    .await;
    match outcome {
        Ok(report) => {
            retire_trials_after_calibration_change(&state, &ai).await;
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("AI calibration {} is in force", input.version),
            );
            Json(report).into_response()
        }
        // A refused candidate is a conflict with the map in force, not a
        // malformed request.
        Err(daygle_dns_core::error::DaygleError::Config(reason)) => {
            error_response(StatusCode::CONFLICT, reason)
        }
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/calibration/disable` - go back to the uncalibrated score.
pub async fn ai_calibration_disable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.disable_calibration()
    })
    .await;
    match outcome {
        Ok(report) => {
            retire_trials_after_calibration_change(&state, &ai).await;
            Json(report).into_response()
        }
        Err(e) => map_err(e),
    }
}

/// A calibration change moves every gate score onto a new scale while
/// `ai.block_threshold` stays where it is, so the threshold trial in force was
/// measured on scores that no longer exist. Retire it, as a fusion-mode or
/// version change does, so undoing it cannot put its base threshold back over
/// a scale it never saw. Bookkeeping after the change is in force: a failure
/// is named rather than undoing it.
async fn retire_trials_after_calibration_change(
    state: &AppState,
    ai: &Arc<daygle_dns_ml::AiEngine>,
) {
    let retired = run_blocking({
        let ai = ai.clone();
        move || ai.store.retire_threshold_trials()
    })
    .await;
    match retired {
        Ok(0) => {}
        Ok(_) => state.logs.push(
            daygle_dns_core::LogLevel::Info,
            "api",
            "the threshold trial in force was retired because the calibration changed; run a new trial to re-tune the block threshold on the new scores"
                .to_string(),
        ),
        Err(e) => state.logs.warn(
            "api",
            format!(
                "the threshold trial in force could not be retired after the calibration changed ({e}); it still names the scoring that was replaced"
            ),
        ),
    }
}

/// `GET /api/ai/candidates` - the atomic candidate versions: model artifact
/// hash, threshold, calibration, signal weights, scoring config and the
/// validation report, with the active one named.
pub async fn ai_candidates(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let version = run_blocking({
        let ai = ai.clone();
        move || scoring_version(&ai)
    })
    .await;
    let status = run_blocking({
        let ai = ai.clone();
        move || ai.candidates_status()
    })
    .await;
    match status {
        Ok(status) => scoring_tagged(Json(status).into_response(), version),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/candidates/snapshot` - record the scoring system as it
/// stands now as a candidate version. Nothing is promoted.
pub async fn ai_candidates_snapshot(State(state): State<AppState>) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.snapshot_candidate()
    })
    .await;
    match outcome {
        Ok(candidate) => Json(serde_json::json!({
            "candidate": daygle_dns_ml::candidate_json(&candidate),
            "message": "recorded; nothing is promoted until you promote it",
        }))
        .into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateInput {
    pub id: i64,
}

/// `POST /api/ai/candidates/promote` - activate a candidate as one version:
/// its model artifact is restored and loaded, its calibration and signal
/// weights are published, and its threshold is written through the normal
/// settings path.
pub async fn ai_candidates_promote(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CandidateInput>,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.promote_candidate_with_undo(input.id)
    })
    .await;
    let (promoted, undo) = match outcome {
        Ok(pair) => pair,
        Err(e) => return map_err(e),
    };
    if let Err(e) = publish_candidate_config(&state, &ai, &promoted).await {
        // The version's configuration was not published - a failure there writes
        // nothing - so the version has to leave force with it. Undo the promotion
        // at every layer, a first promotion included, and report anything that
        // could not be undone rather than leave a version half applied behind a
        // failed request.
        let undone = run_blocking({
            let ai = ai.clone();
            move || ai.abandon_promotion(undo)
        })
        .await;
        return failed_change_response(e, &undone);
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "AI candidate {} promoted: threshold {:.3}, calibration {}, model {}",
            promoted.version,
            promoted.block_threshold,
            if promoted.calibration_version.is_empty() {
                "none".to_string()
            } else {
                promoted.calibration_version.clone()
            },
            if promoted.model_sha256.is_empty() {
                "builtin"
            } else {
                &promoted.model_sha256[..promoted.model_sha256.len().min(12)]
            }
        ),
    );
    Json(serde_json::json!({
        "promoted": daygle_dns_ml::candidate_json(&promoted),
        "block_threshold": promoted.block_threshold,
        "message": "the candidate is active as one version",
    }))
    .into_response()
}

/// `POST /api/ai/candidates/rollback` - restore the complete previous
/// version: its model artifact, threshold, calibration and signal weights.
pub async fn ai_candidates_rollback(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _config_write = state.config_write.lock().await;
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    if let Err(response) = check_in_force(&ai, &headers).await {
        return response;
    }
    let rolled = run_blocking({
        let ai = ai.clone();
        move || {
            let in_force = ai.store.active_candidate()?;
            let restored = ai.rollback_candidate()?;
            Ok::<_, daygle_dns_core::error::DaygleError>((in_force, restored))
        }
    })
    .await;
    let (in_force, restored) = match rolled {
        Ok((in_force, Some(restored))) => (in_force, restored),
        Ok((_, None)) => {
            return error_response(
                StatusCode::CONFLICT,
                "there is no previous candidate version to restore",
            );
        }
        Err(e) => return map_err(e),
    };
    if let Err(e) = publish_candidate_config(&state, &ai, &restored).await {
        // The restored version's configuration is not in force, so neither is the
        // restored version: take the rollback back and leave the version that was
        // in force whole, rather than pair its model, artifact and calibration
        // with another version's threshold.
        let undone = match in_force {
            Some(version) => {
                run_blocking({
                    let ai = ai.clone();
                    let id = version.id;
                    move || ai.restore_candidate_version(id)
                })
                .await
            }
            None => Vec::new(),
        };
        return failed_change_response(e, &undone);
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "AI candidate {} restored: threshold {:.3}",
            restored.version, restored.block_threshold
        ),
    );
    Json(serde_json::json!({
        "restored": daygle_dns_ml::candidate_json(&restored),
        "block_threshold": restored.block_threshold,
        "message": "the previous version is in force, artifact and calibration included",
    }))
    .into_response()
}

/// `GET /api/ai/authority` - each source's graduated enforcement authority,
/// its measured false-positive record and the stage in force.
pub async fn ai_authority(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let status = run_blocking({
        let ai = ai.clone();
        move || ai.authority_status()
    })
    .await;
    match status {
        Ok(status) => Json(status).into_response(),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/retrain` - retrain the classifier from the scanner's
/// confirmed verdicts, the threat feeds, the
/// operator's corrections and the starter corpus, and put it live at once:
/// the operator's explicit choice, so no shadow trial (a candidate on trial
/// is discarded). A retrain with too little data, or one that fails any of
/// its gates, leaves the current model in place.
pub async fn ai_retrain(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let _scoring_change = ai.lock_scoring_change().await;
    let outcome = run_blocking({
        let ai = ai.clone();
        move || ai.retrain_learned_model()
    })
    .await;
    match outcome {
        Ok(stats) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!(
                    "AI model retrained from {} examples across {} labels",
                    stats.examples, stats.labels
                ),
            );
            let record = ai.maintained_status().get("last").cloned();
            let validation = record
                .as_ref()
                .and_then(|r| r.get("validation_examples"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let threat_validation = record
                .as_ref()
                .and_then(|r| r.get("threat_validation_examples"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            Json(serde_json::json!({
                "examples": stats.examples,
                "labels": stats.labels,
                "corrections": stats.corrections,
                "verdicts": stats.verdicts,
                "negatives": stats.negatives,
                "starter": stats.starter,
                "unconfirmed": stats.unconfirmed,
                "validation_examples": validation,
                "threat_validation_examples": threat_validation,
                "active": true,
                "message": if validation > 0 {
                    "Retrained, judged on held-out corrections, and in use now."
                } else {
                    "Retrained and in use now. There were too few corrections to hold any back, so it was only checked against its own training data."
                },
            }))
            .into_response()
        }
        Err(e) => map_err(e),
    }
}

/// `GET /api/ai/overrides/{domain}` - what the operator said about the domain
/// itself, with its version for `POST /api/ai/override`.
pub async fn ai_domain_override(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
    let found = run_blocking({
        let domain = domain.clone();
        move || ai.store.domain_mark(&domain)
    })
    .await;
    match found {
        Ok(mark) => {
            let made = chrono::DateTime::<chrono::Utc>::from_timestamp(mark.created_at, 0);
            let body = serde_json::json!({
                "domain": domain,
                "action": mark.action,
                "reason": mark.reason,
                "created_at": mark.action.is_some().then(|| made.map(|t| t.to_rfc3339())),
                "category": mark.category,
            });
            version::tagged(Json(body).into_response(), &mark)
        }
        Err(e) => map_err(e),
    }
}

/// `GET /api/ai/overrides` - the exempted domains (an exemption also covers
/// subdomains), newest first.
pub async fn ai_overrides(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let listed = run_blocking({
        let ai = ai.clone();
        move || ai.store.list_overrides()
    })
    .await;
    match listed {
        Ok(rows) => Json(serde_json::json!({
            "overrides": rows.iter().map(|o| serde_json::json!({
                "domain": o.domain,
                "action": o.action,
                "reason": o.reason,
                "created_at": chrono::DateTime::<chrono::Utc>::from_timestamp(o.created_at, 0)
                    .map(|t| t.to_rfc3339()),
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => map_err(e),
    }
}

/// `POST /api/ai/rescan` - wake the scanner for an immediate cycle.
pub async fn ai_rescan(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    ai.trigger_rescan();
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        "AI rescan requested".to_string(),
    );
    Json(serde_json::json!({"requested": true})).into_response()
}

/// `POST /api/ai/threat-feeds/update` - download every threat feed now
/// instead of waiting for its refresh or retry. `409` while `ai.threat_feeds`
/// is off.
pub async fn ai_update_threat_feeds(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    if !ai.settings.load().threat_feeds {
        return error_response(StatusCode::CONFLICT, "threat feeds are turned off");
    }
    ai.update_threat_feeds();
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        "AI threat feed update requested".to_string(),
    );
    Json(serde_json::json!({"requested": true})).into_response()
}

/// How much of the settings the caller of a request may see.
fn config_view(
    editor: Option<axum::Extension<ConfigEditor>>,
    session: Option<axum::Extension<crate::Session>>,
) -> ConfigView {
    if session.is_some_and(|s| s.role == daygle_dns_core::config::Role::Admin) {
        ConfigView::Admin
    } else if editor.is_some() {
        ConfigView::Editor
    } else {
        ConfigView::ReadOnly
    }
}

pub async fn config(
    editor: Option<axum::Extension<ConfigEditor>>,
    State(state): State<AppState>,
    session: Option<axum::Extension<crate::Session>>,
) -> Response {
    let view = config_view(editor, session);
    let config = state.config.load_full();
    version::tagged(config_response(&config, view), &*config)
}

/// `GET /api/config/defaults` - the built-in default configuration, in the
/// same shape as `GET /api/config`, so the console can reset a settings tab
/// without duplicating the defaults.
pub async fn config_defaults() -> Response {
    config_response(
        &daygle_dns_core::config::DaygleConfig::default(),
        ConfigView::Editor,
    )
}

/// Re-read the configuration file and apply policy/upstream/listener changes
/// immediately.
pub async fn reload_config(State(state): State<AppState>) -> Response {
    if state.config_path.is_none() || state.reload_notify.is_none() {
        return error_response(
            StatusCode::CONFLICT,
            "live reload is unavailable (no config file or reload disabled)",
        );
    }
    // Wake the watcher; it performs the actual reload and reports failures in
    // the logs. The re-read is asynchronous by design. `notify_one` keeps the
    // request when the watcher is busy, `notify_waiters` would lose it.
    state
        .reload_notify
        .as_ref()
        .expect("reload_notify checked above")
        .notify_one();
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "status": "reload requested" })),
    )
        .into_response()
}

/// `GET /api/update` - host-level information relevant to upgrading the server.
///
/// The canonical update path for this project is the one-line installer
/// (`install.sh`). It fetches the latest source, rebuilds the `daygle-dns`
/// binary, installs it in place, preserves the existing configuration, zones,
/// certificates and database, and restarts the service when systemd is in use.
///
/// On Linux hosts that look like a real install (systemd unit, binary under
/// `/usr/local/bin`, or a config under `/etc/`) with `git` + `cargo` present,
/// `can_update` is `true` and the console offers `POST /api/update/start` to
/// run the same steps in place. Elsewhere this endpoint is guidance-only and
/// tells the operator to run the `update_command` on the host.
pub async fn update_info(State(state): State<AppState>) -> Response {
    let install_script = "https://raw.githubusercontent.com/daygle/daygle-dns/main/install.sh";
    let has_config_file = state.config_path.is_some();
    let config_dir = config_dir(&state);
    // Spawns processes (`sh`, `curl` with multi-second timeouts) and reads
    // files: keep it off the async workers.
    // Whether automatic checks are on. They warm the release cache at the
    // configured cadence; the release data below is always a pure cache
    // read, so it is surfaced even with checks off - a manual `Check Now`
    // then populates it (and the Update page explains the state).
    let release_checks_on = state.config.load().updates.enabled;
    let (has_systemd, can_update, gates, release, update_state, checked_ago) =
        run_blocking(move || {
            let dir = config_dir.as_deref();
            (
                std::path::Path::new("/etc/systemd/system/daygle-dns.service").is_file(),
                crate::update::can_update(dir),
                crate::update::gates(dir),
                // Latest-release comparison (cache only, never touches GitHub):
                // only resolved on hosts that can self-update, so dev/non-Linux
                // consoles get nulls.
                crate::update::release_comparison(),
                crate::update::read_state(),
                crate::update::latest_release_age_secs(),
            )
        })
        .await;

    Json(serde_json::json!({
        "version": VERSION,
        "install_script": install_script,
        "has_config_file": has_config_file,
        "has_systemd": has_systemd,
        "can_update": can_update,
        "gates": gates,
        "latest_release": release.as_ref().map(|r| r.latest.clone()),
        "updater_outdated": release.as_ref().map(|r| r.outdated),
        "updater_bootstrap_required": release.as_ref().map(|r| r.bootstrap_required),
        "update_command": format!("curl -fsSL {install_script} | sh"),
        "preserves": ["configuration", "zones", "certificates", "database"],
        "note": "Update Now runs this same installer on the host: the latest release is built from source and installed in place, preserving configuration, zones, certificates and the database, and re-provisions the systemd update service. The command shown here is the manual equivalent.",
        "state": update_state,
        "checks_enabled": release_checks_on,
        "check_interval_secs": state.config.load().updates.check_interval_secs,
        "latest_checked_secs_ago": checked_ago,
    }))
    .into_response()
}

/// `POST /api/update/check` - run one release check now (admin).
///
/// The Update page's "Check Now": fetches the latest published release
/// from GitHub on demand instead of waiting up to the full
/// `[updates].check_interval_secs` cycle for the background warmer, so a
/// freshly published release is visible immediately. Throttled server-side
/// (see [`crate::update::manual_release_check`]): every click is a request
/// off GitHub's unauthenticated budget, so a request inside the minute
/// window is answered from the cache with a retry hint. Automatic checks
/// being disabled does not block this - it is the explicit replacement
/// for them.
pub async fn update_check(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let can = run_blocking(move || crate::update::can_update(config_dir.as_deref())).await;
    if !can {
        return error_response(
            StatusCode::CONFLICT,
            "this host cannot self-update, so there is nothing to check",
        );
    }
    let (check, comparison) = run_blocking(|| {
        let check = crate::update::manual_release_check();
        (check, crate::update::release_comparison())
    })
    .await;
    Json(serde_json::json!({
        "latest_release": check.latest,
        "updater_outdated": comparison.as_ref().map(|r| r.outdated),
        "updater_bootstrap_required": comparison.as_ref().map(|r| r.bootstrap_required),
        "checked_now": check.checked_now,
        "fetched": check.fetched_now,
        "retry_after_secs": check.retry_after_secs,
    }))
    .into_response()
}

/// Directory of the config file, used by the updater's install-evidence
/// checks.
fn config_dir(state: &AppState) -> Option<std::path::PathBuf> {
    state
        .config_path
        .as_deref()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
}

/// Run blocking host work (process spawns, file I/O) on the blocking pool.
pub(crate) async fn run_blocking<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(job)
        .await
        .expect("blocking task panicked")
}

fn start_error_response(e: crate::update::StartError) -> Response {
    let status = match e {
        crate::update::StartError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::CONFLICT,
    };
    error_response(status, e.to_string())
}

/// `GET /api/update/status` - progress of an in-place update (polls safe).
///
/// Returns the updater's state snapshot plus a tail of its output so the
/// console can show live progress. Status is read from the shared temp-dir
/// state file, so a poll after the server restarts still reports the outcome
/// of the run that just restarted it.
pub async fn update_status(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let (can_update, gates, update_state, log) = run_blocking(move || {
        let dir = config_dir.as_deref();
        (
            crate::update::can_update(dir),
            crate::update::gates(dir),
            crate::update::read_state(),
            crate::update::log_tail(8192),
        )
    })
    .await;
    Json(serde_json::json!({
        "version": VERSION,
        "can_update": can_update,
        "gates": gates,
        "state": update_state,
        "log": log,
    }))
    .into_response()
}

/// `POST /api/update/start` - begin an in-place update (admin only).
///
/// Only available when the host qualifies (see [`crate::update::can_update`]).
/// The updater runs detached, then hands the privileged step to the root
/// systemd update service, which restarts the server - so a `202` only means
/// the update began; follow `/api/update/status` for progress and to detect
/// the restart.
pub async fn update_start(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let Ok(exe) = std::env::current_exe() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot locate the running binary",
        );
    };
    match run_blocking(move || crate::update::start(&exe, config_dir.as_deref())).await {
        Ok(pid) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "started": true, "pid": pid })),
        )
            .into_response(),
        Err(e) => start_error_response(e),
    }
}

/// `POST /api/update/dismiss` - clear the recorded update-run state (admin
/// only) so the console stops showing the last `done`/`error` result.
/// Refused while a run is active.
pub async fn update_dismiss() -> Response {
    match run_blocking(crate::update::clear_state).await {
        Ok(()) => Json(serde_json::json!({ "dismissed": true })).into_response(),
        Err(e) => start_error_response(e),
    }
}

/// `GET /api/update/preflight` - run health checks before starting an update
/// (admin only: it probes the network and the staging directory).
///
/// Returns structured results indicating whether an update can proceed, with
/// specific fix instructions for any detected issues. This allows the console
/// to show actionable guidance before the user attempts an update.
pub async fn update_preflight(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let result = run_blocking(move || crate::update::preflight(config_dir.as_deref())).await;
    Json(result).into_response()
}

/// `GET /api/ai/model-status` - the installed AI model files (present, size,
/// sha256), for the console's AI page, plus the release their bundle came
/// from (`bundle`, absent when the install predates the marker) and the
/// latest release whose model files match them (`current_with`). Shares the
/// update run state so an in-flight model update can be followed from there
/// too.
pub async fn ai_model_status(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let (dir, files, bundle, current_with, update_state) = run_blocking(move || {
        let (dir, files) = crate::update::model_status(config_dir.as_deref());
        let bundle = crate::update::model_bundle_info(config_dir.as_deref());
        let current_with = crate::update::models_current_with(&files);
        (
            dir,
            files,
            bundle,
            current_with,
            crate::update::read_state(),
        )
    })
    .await;
    Json(serde_json::json!({
        "models_dir": dir.as_ref().map(|d| d.display().to_string()),
        "files": files,
        "bundle": bundle,
        "current_with": current_with,
        "state": update_state,
    }))
    .into_response()
}

/// One name in a pinned model-health probe.
#[derive(Deserialize)]
pub struct ModelHealthName {
    label: String,
    domain: String,
}

/// A pinned sample from an earlier `GET /api/ai/model-health`.
#[derive(Deserialize)]
pub struct ModelHealthRequest {
    sample: Vec<ModelHealthName>,
}

fn model_health_response(model: &str, probe: daygle_dns_ml::learn::ThreatProbe) -> Response {
    let sample: Vec<serde_json::Value> = probe
        .sample
        .iter()
        .map(|(label, domain)| serde_json::json!({ "label": label, "domain": domain }))
        .collect();
    Json(serde_json::json!({
        "available": true,
        "model": model,
        "checked": probe.checked,
        "lost": probe.lost(),
        "benign": probe.benign,
        "downgraded": probe.downgraded,
        "skipped": probe.skipped,
        "sample": sample,
    }))
    .into_response()
}

fn model_health_unavailable(reason: impl Into<String>) -> Response {
    Json(serde_json::json!({
        "available": false,
        "model": "",
        "reason": reason.into(),
    }))
    .into_response()
}

/// `GET /api/ai/model-health` - score the loaded threat model against names
/// built from held-out threat families. The models-update apply step compares
/// this before and after installing a bundle and restores the previous files
/// when the bundle regresses. It always answers 200, including when AI is
/// disabled: `available` says whether a model could be probed, so an install
/// on a store with no verdicts still proceeds.
pub async fn ai_model_health(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return model_health_unavailable("the AI subsystem is disabled");
    };
    let settings = ai.settings.load_full();
    let model = ai.live_model_path();
    let probed = run_blocking({
        let ai = ai.clone();
        let settings = settings.clone();
        let model = model.clone();
        move || {
            daygle_dns_ml::learn::probe_threat_model(
                &ai.store,
                &settings,
                std::path::Path::new(&model),
            )
        }
    })
    .await;
    match probed {
        Ok(probe) => model_health_response(&model, probe),
        Err(e) => model_health_unavailable(e.to_string()),
    }
}

/// `POST /api/ai/model-health` - score the loaded threat model on the exact
/// names a baseline GET returned. Pinning the sample keeps a before/after
/// comparison from drifting as the scanner records new verdicts.
pub async fn ai_model_health_probe(
    State(state): State<AppState>,
    Json(request): Json<ModelHealthRequest>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return model_health_unavailable("the AI subsystem is disabled");
    };
    if request.sample.is_empty() || request.sample.len() > daygle_dns_ml::learn::MAX_PROBE {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!(
                "sample must hold between 1 and {} names",
                daygle_dns_ml::learn::MAX_PROBE
            ),
        );
    }
    // Grown on push rather than pre-sized from the request: the length check
    // above bounds it, but sizing from client input invites unbounded allocation.
    let mut sample: Vec<(String, String)> = Vec::new();
    for row in request.sample {
        let label = row.label.trim().to_ascii_lowercase();
        let domain = row.domain.trim().trim_matches('.').to_ascii_lowercase();
        if label.is_empty() || !daygle_dns_ml::scanner::looks_like_domain(&domain) {
            return error_response(
                StatusCode::BAD_REQUEST,
                "every sample entry needs a label and a valid domain",
            );
        }
        sample.push((label, domain));
    }
    let settings = ai.settings.load_full();
    let model = ai.live_model_path();
    let probed = run_blocking({
        let settings = settings.clone();
        let model = model.clone();
        move || {
            daygle_dns_ml::learn::probe_threat_names(
                &settings,
                std::path::Path::new(&model),
                &sample,
            )
        }
    })
    .await;
    match probed {
        Ok(probe) => model_health_response(&model, probe),
        Err(e) => model_health_unavailable(e.to_string()),
    }
}

/// `POST /api/ai/update-models` - begin a models-only update: download the
/// `daygle-dns-models.tar.gz` bundle from the latest release and hand it to
/// the privileged apply service, which installs the model files and restarts
/// the server. A `202` only means the update began; poll
/// `GET /api/ai/model-status` (which embeds the shared update-state) until
/// `done`/`error`.
pub async fn ai_update_models(State(state): State<AppState>) -> Response {
    let config_dir = config_dir(&state);
    let Ok(exe) = std::env::current_exe() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot locate the running binary",
        );
    };
    match run_blocking(move || crate::update::start_models(&exe, config_dir.as_deref())).await {
        Ok(pid) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "started": true, "pid": pid })),
        )
            .into_response(),
        Err(e) => start_error_response(e),
    }
}

// ---- AI language model (Ollama) -------------------------------------------

/// Whether an Ollama address points at this machine: only then can the
/// console install, update or remove the server itself.
fn llm_url_is_local(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// `GET /api/ai/llm` - the language-model reader: its settings, whether the
/// Ollama server answers (version, models), the model download in progress,
/// whether a newer Ollama is out, and whether the console can install,
/// update or remove a local Ollama (with the progress of that operation).
pub async fn ai_llm_status(State(state): State<AppState>) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let settings = ai.settings.load_full();
    let manager = ai.llm();
    let (version, models) = tokio::join!(
        manager.version(&settings.llm_url),
        manager.models(&settings.llm_url)
    );
    // Only worth a GitHub request when there is an Ollama to compare.
    let latest = if version.is_ok() {
        manager.latest_release().await
    } else {
        None
    };
    let dir = config_dir(&state);
    let (can_update, installed, operation) = run_blocking(move || {
        (
            crate::update::can_update(dir.as_deref()),
            crate::update::ollama_installed(),
            crate::update::read_state(),
        )
    })
    .await;
    let local = llm_url_is_local(&settings.llm_url);
    let update_available = match (&version, &latest) {
        (Ok(current), Some(latest)) => daygle_dns_ml::llm::older(current, latest),
        _ => false,
    };
    let model_present = models
        .as_ref()
        .is_ok_and(|list| list.iter().any(|m| m.name == settings.llm_model));
    let response = Json(serde_json::json!({
        "enabled": settings.llm_enabled,
        "url": settings.llm_url,
        "model": settings.llm_model,
        "candidates_per_scan": settings.llm_candidates_per_scan,
        "timeout_secs": settings.llm_timeout_secs,
        "release_after_scan": settings.llm_release_after_scan,
        // The limit a test will actually run under, which is not the
        // per-answer one (see [`test_timeout`]).
        "test_timeout_secs": test_timeout(settings.llm_timeout_secs).as_secs(),
        "reachable": version.is_ok(),
        "version": version.as_ref().ok(),
        "error": version.as_ref().err(),
        "models": models.as_ref().ok(),
        "model_present": model_present,
        "pull": manager.pull_state(),
        "test": manager.test_state(),
        "latest_version": latest,
        "update_available": update_available,
        "service": {
            "local": local,
            "manageable": can_update && local,
            "installed": installed,
            "operation": operation,
        },
        "suggested_models": [
            { "name": "qwen2.5:0.5b", "note": "Fastest, about 0.4 GB. Rough answers." },
            { "name": "qwen2.5:1.5b", "note": "Recommended, about 1 GB." },
            { "name": "llama3.2:1b", "note": "About 1.3 GB." },
            { "name": "gemma2:2b", "note": "About 1.6 GB." },
            { "name": "qwen2.5:3b", "note": "Better answers, about 1.9 GB. Slow on older CPUs." },
            { "name": "llama3.2:3b", "note": "About 2 GB. Slow on older CPUs." }
        ],
    }))
    .into_response();
    version::tagged(response, &llm_version(&settings))
}

#[derive(Debug, Default, Deserialize)]
pub struct LlmTestRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// The shortest limit a test runs under, whatever `ai.llm_timeout_secs` says:
/// a test is usually the model's first answer, which also loads it into
/// memory, and the shorter limit would report that slow first load as a
/// failure rather than as work in progress.
const TEST_TIMEOUT_MIN_SECS: u64 = 300;
/// The longest: the ceiling `ai.llm_timeout_secs` itself allows.
const TEST_TIMEOUT_MAX_SECS: u64 = 600;

/// The limit `POST /api/ai/llm/test` gives the model, from the configured
/// per-answer limit. The value reached is reported both by `GET /api/ai/llm`
/// (`test_timeout_secs`) and in the `202` body, so raising a short setting is
/// visible to the operator instead of silent.
fn test_timeout(configured_secs: u64) -> Duration {
    Duration::from_secs(configured_secs.clamp(TEST_TIMEOUT_MIN_SECS, TEST_TIMEOUT_MAX_SECS))
}

/// `POST /api/ai/llm/test` - ask the model about a sample page, with the
/// saved settings or the `url`/`model` given (to try them before saving).
/// The question runs in the background (`202`): an answer can take minutes
/// on a CPU. `GET /api/ai/llm` reports `test` with the answer and the
/// seconds it took. Checks the server answers first. The `202` body gives the
/// limit it runs under (see [`test_timeout`]).
pub async fn ai_llm_test(
    State(state): State<AppState>,
    body: Option<Json<LlmTestRequest>>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let settings = ai.settings.load_full();
    let request = body.map(|Json(b)| b).unwrap_or_default();
    let url = request
        .url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| settings.llm_url.clone());
    let model = request
        .model
        .map(|m| m.trim().to_string())
        .unwrap_or_else(|| settings.llm_model.clone());
    if !daygle_dns_core::config::valid_llm_url(&url) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "not an http:// or https:// address",
        );
    }
    if !daygle_dns_core::config::valid_llm_model(&model) {
        return error_response(StatusCode::BAD_REQUEST, "not an Ollama model name");
    }
    let manager = ai.llm();
    if let Err(e) = manager.version(&url).await {
        return error_response(StatusCode::BAD_GATEWAY, &e);
    }
    let timeout = test_timeout(settings.llm_timeout_secs);
    match manager.start_test(&url, &model, timeout) {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "started": true,
                "model": model,
                "timeout_secs": timeout.as_secs(),
            })),
        )
            .into_response(),
        Err(e) => error_response(StatusCode::CONFLICT, &e),
    }
}

#[derive(Debug, Deserialize)]
pub struct LlmModelRequest {
    pub model: String,
}

/// `POST /api/ai/llm/pull` - download a model to the Ollama server, or
/// update one (pulling a name it has fetches only what changed). Runs in
/// the background; `GET /api/ai/llm` reports `pull`.
pub async fn ai_llm_pull(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LlmModelRequest>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let model = body.model.trim().to_string();
    if !daygle_dns_core::config::valid_llm_model(&model) {
        return error_response(StatusCode::BAD_REQUEST, "not an Ollama model name");
    }
    // Models are managed on the server that the page showed.
    let settings = ai.settings.load_full();
    if let Err(response) = version::check(&headers, &llm_version(&settings)) {
        return response;
    }
    let url = settings.llm_url.clone();
    match ai.llm().start_pull(&url, &model) {
        Ok(()) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("AI language model download started: {model}"),
            );
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({ "started": true, "model": model })),
            )
                .into_response()
        }
        Err(e) => error_response(StatusCode::CONFLICT, &e),
    }
}

/// The version of `GET /api/ai/llm`: which server and model the settings name.
fn llm_version(settings: &daygle_dns_core::config::AiSettings) -> [String; 2] {
    [settings.llm_url.clone(), settings.llm_model.clone()]
}

/// `POST /api/ai/llm/delete` - remove a model from the Ollama server.
pub async fn ai_llm_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LlmModelRequest>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let model = body.model.trim().to_string();
    if !daygle_dns_core::config::valid_llm_model(&model) {
        return error_response(StatusCode::BAD_REQUEST, "not an Ollama model name");
    }
    // Models are managed on the server that the page showed.
    let settings = ai.settings.load_full();
    if let Err(response) = version::check(&headers, &llm_version(&settings)) {
        return response;
    }
    let url = settings.llm_url.clone();
    match ai.llm().delete(&url, &model).await {
        Ok(()) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("AI language model deleted: {model}"),
            );
            Json(serde_json::json!({ "deleted": true, "model": model })).into_response()
        }
        Err(e) => error_response(StatusCode::BAD_GATEWAY, &e),
    }
}

#[derive(Debug, Deserialize)]
pub struct LlmServiceRequest {
    pub action: String,
}

/// `POST /api/ai/llm/service` - install, update or remove the local Ollama
/// server through the root update service (only for a local address, on a
/// host that can update itself). Progress is `GET /api/ai/llm`'s
/// `service.operation`.
pub async fn ai_llm_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LlmServiceRequest>,
) -> Response {
    let Some(ai) = ai_engine(&state) else {
        return map_err(daygle_dns_ml::ai_disabled_error());
    };
    let action = body.action.trim().to_ascii_lowercase();
    if !crate::update::OLLAMA_ACTIONS.contains(&action.as_str()) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "action must be install, update or remove",
        );
    }
    let settings = ai.settings.load_full();
    if let Err(response) = version::check(&headers, &llm_version(&settings)) {
        return response;
    }
    if !llm_url_is_local(&settings.llm_url) {
        return error_response(
            StatusCode::CONFLICT,
            "the language model address is not on this machine; manage that Ollama where it runs",
        );
    }
    let dir = config_dir(&state);
    let started = action.clone();
    match run_blocking(move || crate::update::start_ollama(&started, dir.as_deref())).await {
        Ok(()) => {
            state.logs.push(
                daygle_dns_core::LogLevel::Info,
                "api",
                format!("Ollama {action} handed to the update service"),
            );
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({ "started": true, "action": action })),
            )
                .into_response()
        }
        Err(e) => start_error_response(e),
    }
}

// ---- Zones --------------------------------------------------------------

#[derive(Serialize)]
struct ZoneView {
    #[serde(flatten)]
    zone: daygle_dns_authoritative::model::Zone,
    dnssec: bool,
    /// Whether a signed zone uses NSEC3 rather than NSEC.
    nsec3: bool,
    /// The DS records the parent zone must publish for a signed zone (one
    /// per active key, so two during a key rollover).
    ds: Vec<String>,
    zone_type: &'static str,
    /// The consumed catalog zone that added this zone, if any.
    catalog: Option<String>,
    masters: Vec<String>,
    refresh_secs: Option<u64>,
}

pub async fn list_zones(State(state): State<AppState>) -> Response {
    run_blocking(move || list_zones_response(&state)).await
}

fn list_zones_response(state: &AppState) -> Response {
    let zones = match state.catalog.store().list_zones() {
        Ok(z) => z,
        Err(e) => return map_err(e),
    };
    let secondary = match state.catalog.store().list_secondary() {
        Ok(items) => items
            .into_iter()
            .map(|item| (item.zone_id.clone(), item))
            .collect::<std::collections::HashMap<_, _>>(),
        Err(e) => return map_err(e),
    };
    let catalog_members = match state.catalog.store().catalog_members() {
        Ok(m) => m,
        Err(e) => return map_err(e),
    };
    let views = zones
        .into_iter()
        .map(|zone| {
            let dnssec = state
                .catalog
                .store()
                .get_signing_key(&zone.id)
                .map(|k| k.is_some())
                .unwrap_or(false);
            let nsec3 = dnssec && state.catalog.store().zone_nsec3(&zone.id).unwrap_or(false);
            let catalog = catalog_members.get(&zone.id).cloned();
            let ds = if dnssec {
                state.catalog.ds_records(&zone.id).unwrap_or_default()
            } else {
                Vec::new()
            };
            if let Some(item) = secondary.get(&zone.id) {
                ZoneView {
                    zone,
                    dnssec,
                    nsec3,
                    ds,
                    zone_type: "secondary",
                    catalog,
                    masters: item.masters.clone(),
                    refresh_secs: Some(item.refresh_secs),
                }
            } else {
                ZoneView {
                    zone,
                    dnssec,
                    nsec3,
                    ds,
                    zone_type: "primary",
                    catalog,
                    masters: Vec::new(),
                    refresh_secs: None,
                }
            }
        })
        .collect::<Vec<_>>();
    Json(views).into_response()
}

/// The SOA defaults a new zone gets, with where each came from.
pub(crate) struct ZoneDefaults {
    pub primary_ns: Option<String>,
    /// `setting`, `hostname` or `none`.
    pub primary_ns_source: &'static str,
    pub admin_mailbox: Option<String>,
    /// `setting`, `admin_email` or `none`.
    pub admin_mailbox_source: &'static str,
    /// The mailbox as an email address, when that reading is unambiguous.
    pub admin_email: Option<String>,
}

/// Resolve the SOA defaults for new zones: the Settings values when set,
/// else this server's host name and the first administrator's email.
pub(crate) fn zone_defaults(state: &AppState) -> ZoneDefaults {
    let config = state.config.load_full();
    let configured_ns = config.authoritative.default_primary_ns.trim();
    let (primary_ns, primary_ns_source) = if !configured_ns.is_empty() {
        let ns = if configured_ns.ends_with('.') {
            configured_ns.to_string()
        } else {
            format!("{configured_ns}.")
        };
        (Some(ns), "setting")
    } else {
        match daygle_dns_core::config::detect_server_name() {
            Some(name) => (Some(name), "hostname"),
            None => (None, "none"),
        }
    };
    let configured_mailbox = config.authoritative.default_admin_mailbox.trim();
    let (admin_mailbox, admin_email, admin_mailbox_source) = if !configured_mailbox.is_empty() {
        let rname = daygle_dns_core::config::mailbox_to_rname(configured_mailbox)
            .unwrap_or_else(|_| configured_mailbox.to_string());
        let email = daygle_dns_core::config::rname_to_email(&rname);
        (Some(rname), email, "setting")
    } else {
        let email = state.catalog.store().first_admin_email().ok().flatten();
        match email
            .as_deref()
            .map(daygle_dns_core::config::mailbox_to_rname)
        {
            Some(Ok(rname)) if !rname.is_empty() => (Some(rname), email, "admin_email"),
            _ => (None, None, "none"),
        }
    };
    ZoneDefaults {
        primary_ns,
        primary_ns_source,
        admin_mailbox,
        admin_mailbox_source,
        admin_email,
    }
}

/// `GET /api/zones/defaults` - the SOA values a new zone would get, so the
/// console can pre-fill Add Zone and explain empty Settings fields.
pub async fn zone_defaults_handler(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let d = zone_defaults(&state);
        Json(serde_json::json!({
            "primary_ns": d.primary_ns,
            "primary_ns_source": d.primary_ns_source,
            "admin_mailbox": d.admin_mailbox,
            "admin_mailbox_source": d.admin_mailbox_source,
            "admin_email": d.admin_email,
            // What an empty setting falls back to, whatever is set now.
            "server_name": daygle_dns_core::config::detect_server_name(),
            "first_admin_email": state.catalog.store().first_admin_email().ok().flatten(),
        }))
        .into_response()
    })
    .await
}

/// Payload used by the GUI's Add Zone form. `zone_type` currently accepts
/// `primary` or `secondary`; the other zone kinds need recursive forwarding or
/// catalog-specific behavior and are intentionally not represented as hosted
/// zones yet.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateZoneInput {
    pub name: String,
    #[serde(default = "default_zone_type")]
    pub zone_type: String,
    pub primary_ns: Option<String>,
    pub admin_mailbox: Option<String>,
    /// Default SOA contact mailbox for zones created by this request; when
    /// not provided the API falls back to the server's
    /// `authoritative.default_admin_mailbox` setting.
    #[serde(default)]
    pub default_admin_mailbox: Option<String>,
    pub serial: Option<u32>,
    pub refresh: Option<u32>,
    pub retry: Option<u32>,
    pub expire: Option<u32>,
    pub minimum: Option<u32>,
    /// Generate an RFC 1912-style YYYYMMDDnn serial for this new zone.
    #[serde(default)]
    pub serial_date_scheme: bool,
    /// Optional BIND zone-file contents. SOA metadata is imported when present.
    pub import_text: Option<String>,
    /// Master addresses for a secondary zone.
    #[serde(default)]
    pub masters: Vec<String>,
    /// Secondary refresh interval in seconds.
    pub refresh_secs: Option<u64>,
}

fn default_zone_type() -> String {
    "primary".to_string()
}

/// Canonicalize a policy domain list the same way the policy engine consumes it:
/// trimmed, trailing-dot removed, lowercased, and deduplicated.
/// Other DNS identifiers (zone names, TSIG key names, secondary-zone names) are
/// likewise normalized at their own boundaries, so the stored config reflects the
/// canonical form rather than whatever casing the last editor used.
fn normalize_policy_domains(items: &[String]) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for raw in items {
        let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if !d.is_empty() {
            let _ = out.insert(d);
        }
    }
    out.into_iter().collect()
}

/// Canonicalize recursive upstream entries before storing them.
/// Upstream entries are not DNS domain policies, but they are identifiers that
/// should be stored in a stable form (empty entries stripped, outer whitespace
/// trimmed). Transport/TLS schemes remain case-sensitive and are left as-is.
fn normalize_recursive_upstreams(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Canonicalize CIDR network allow-lists (AXFR and dynamic-update networks).
fn normalize_policy_networks(items: &[String]) -> Vec<String> {
    normalize_recursive_upstreams(items)
}

/// Canonicalize NOTIFY targets (`IP`, `IP:port`, `[IPv6]:port`).
fn normalize_notify_targets(items: &[String]) -> Vec<String> {
    normalize_recursive_upstreams(items)
}

fn date_serial() -> u32 {
    let now = chrono::Utc::now();
    (now.year() as u32) * 10_000 + now.month() * 100 + now.day()
}

fn imported_soa(records: &[RecordInput]) -> Option<(String, String, u32, u32, u32, u32, u32)> {
    let record = records
        .iter()
        .find(|record| record.rtype.eq_ignore_ascii_case("SOA"))?;
    let fields: Vec<&str> = record.content.split_whitespace().collect();
    if fields.len() < 7 {
        return None;
    }
    Some((
        fields[0].to_string(),
        fields[1].to_string(),
        fields[2].parse().ok()?,
        fields[3].parse().ok()?,
        fields[4].parse().ok()?,
        fields[5].parse().ok()?,
        fields[6].parse().ok()?,
    ))
}

pub async fn create_zone(
    State(state): State<AppState>,
    Json(input): Json<CreateZoneInput>,
) -> Response {
    let guard = state.config_write.clone().lock_owned().await;
    run_blocking(move || {
        let _config_write = guard;
        let zone_type = input.zone_type.trim().to_ascii_lowercase();
        if zone_type != "primary" && zone_type != "secondary" {
            return error_response(
                StatusCode::BAD_REQUEST,
                "zone type must be primary or secondary",
            );
        }

        let mut imported_records: Option<Vec<RecordInput>> = None;
        let imported_soa = if let Some(text) = input.import_text.as_deref() {
            if text.trim().is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "imported zone file is empty");
            }
            let records = match daygle_dns_authoritative::parse::parse_zone_file(text) {
                Ok(records) => records,
                Err(e) => return map_err(e),
            };
            let soa = imported_soa(&records);
            imported_records = Some(records.into_iter().filter(|r| r.rtype != "SOA").collect());
            soa
        } else {
            None
        };

        let secondary_input = if zone_type == "secondary" {
            if input.masters.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "secondary zones require at least one master server",
                );
            }
            for master in &input.masters {
                if let Err(e) = daygle_dns_core::config::parse_transfer_master(master) {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        format!("invalid secondary master '{master}': {e}"),
                    );
                }
            }
            let refresh_secs = input.refresh_secs.unwrap_or(3600);
            if refresh_secs == 0 {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "secondary refresh interval must be greater than zero",
                );
            }
            Some(daygle_dns_core::config::SecondaryZoneConfig {
                name: input.name.trim().trim_end_matches('.').to_ascii_lowercase(),
                masters: input.masters.clone(),
                refresh_secs,
                enabled: true,
                tsig_key: String::new(),
            })
        } else {
            None
        };

        // People type email addresses; the SOA wants the RNAME form.
        let admin_mailbox = match input
            .admin_mailbox
            .clone()
            .or_else(|| input.default_admin_mailbox.clone())
            .map(|m| daygle_dns_core::config::mailbox_to_rname(&m))
            .transpose()
        {
            Ok(m) => m.filter(|m| !m.is_empty()),
            Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
        };
        let mut zone_input = ZoneInput {
            name: input.name.clone(),
            primary_ns: input.primary_ns.clone(),
            admin_mailbox,
            serial: input.serial,
            refresh: input.refresh,
            retry: input.retry,
            expire: input.expire,
            minimum: input.minimum,
        };
        let has_imported_soa = imported_soa.is_some();
        if let Some((primary_ns, admin_mailbox, serial, refresh, retry, expire, minimum)) =
            imported_soa
        {
            zone_input.primary_ns.get_or_insert(primary_ns);
            zone_input.admin_mailbox.get_or_insert(admin_mailbox);
            zone_input.serial.get_or_insert(serial);
            zone_input.refresh.get_or_insert(refresh);
            zone_input.retry.get_or_insert(retry);
            zone_input.expire.get_or_insert(expire);
            zone_input.minimum.get_or_insert(minimum);
        }
        // No explicit nameserver or mailbox, and the imported zone file carried
        // no SOA: use the server's defaults (Settings, else this server's host
        // name and the first administrator's email), else the store's
        // ns1.<zone>. / admin.<zone>. fallbacks.
        if !has_imported_soa {
            let defaults = zone_defaults(&state);
            if zone_input.primary_ns.is_none() {
                zone_input.primary_ns = defaults.primary_ns;
            }
            if zone_input.admin_mailbox.is_none() {
                zone_input.admin_mailbox = defaults.admin_mailbox;
            }
        }
        if input.serial_date_scheme {
            zone_input.serial = Some(date_serial().saturating_mul(100).saturating_add(1));
        }

        let zone = match state.catalog.store().create_zone(&zone_input) {
            Ok(zone) => zone,
            Err(e) => return map_err(e),
        };
        if let Some(records) = imported_records.as_deref() {
            if let Err(e) = state.catalog.store().replace_records(
                &zone.id,
                records,
                daygle_dns_authoritative::store::AddMode::Strict,
            ) {
                let _ = state.catalog.store().delete_zone(&zone.id);
                return map_err(e);
            }
        }
        let old_config = (*state.config.load_full()).clone();
        let mut new_config = old_config.clone();
        if let Some(secondary) = &secondary_input {
            new_config
                .authoritative
                .secondary_zones
                .push(secondary.clone());
            if let Err(response) =
                validate_config_update(&state, &old_config, &new_config, "secondary zone")
            {
                let _ = state.catalog.store().delete_zone(&zone.id);
                return response;
            }
            if let Err(e) = state.catalog.store().set_secondary(
                &zone.id,
                &secondary.masters,
                secondary.refresh_secs,
            ) {
                let _ = state.catalog.store().delete_zone(&zone.id);
                return map_err(e);
            }
        }

        if let Err(e) = state.catalog.reload() {
            let _ = state.catalog.store().delete_zone(&zone.id);
            return map_err(e);
        }
        // Published last: nothing after this can fail and need undoing.
        if let Some(secondary) = secondary_input {
            state.config.store(Arc::new(new_config));
            if let Some(refresher) = &state.secondary_refresher {
                refresher.set_zone(secondary);
            }
        }
        (StatusCode::CREATED, Json(zone)).into_response()
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneEnabledInput {
    enabled: bool,
}

/// `GET /api/zones/{id}` - one zone with its aliases and how it is signed,
/// and with the version that whatever changes it takes as `If-Match`.
pub async fn get_zone(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    run_blocking(move || match state.catalog.store().zone_state(&id) {
        Ok(Some(zone)) => {
            let ds = state.catalog.ds_records(&id).unwrap_or_default();
            let mut body = serde_json::to_value(&zone).unwrap_or_default();
            body["ds"] = serde_json::json!(ds);
            zone_version(&zone).tagged(Json(body).into_response())
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "zone not found"),
        Err(e) => map_err(e),
    })
    .await
}

/// What a zone's version is made of: its settings and its signing, and its
/// serial, which every record change advances. Only deleting the zone goes by
/// the serial too.
fn zone_version(state: &ZoneState) -> Pair<(ZoneState, Vec<(String, String)>), u32> {
    let mut state = state.clone();
    let serial = std::mem::take(&mut state.zone.serial);
    state.zone.last_modified_at.clear();
    let keys = std::mem::take(&mut state.keys);
    Pair((state, keys), serial)
}

/// `PUT /api/zones/{id}/enabled` - stop or resume serving a zone while
/// retaining its records and metadata.
pub async fn set_zone_enabled(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<ZoneEnabledInput>,
) -> Response {
    run_blocking(move || {
        let check = version::guard_pair(&headers, By::First, zone_version);
        match state
            .catalog
            .store()
            .set_zone_enabled(&id, input.enabled, &check)
        {
            Ok(Some(saved)) => {
                if let Err(e) = state.catalog.reload() {
                    return map_err(e);
                }
                zone_version(&saved).tagged(Json(&saved.zone).into_response())
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "zone not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

pub async fn delete_zone(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let guard = state.config_write.clone().lock_owned().await;
    run_blocking(move || {
        let _config_write = guard;
        let existing = match state.catalog.store().get_zone(&id) {
            Ok(Some(zone)) => zone,
            Ok(None) => return error_response(StatusCode::NOT_FOUND, "zone not found"),
            Err(e) => return map_err(e),
        };
        let secondary = match state.catalog.store().list_secondary() {
            Ok(items) => items.into_iter().find(|item| item.zone_id == id),
            Err(e) => return map_err(e),
        };
        match state.catalog.store().catalog_members() {
            Ok(members) => {
                if let Some(catalog) = members.get(&id) {
                    return error_response(
                        StatusCode::CONFLICT,
                        format!(
                            "{} was added by the catalog zone {catalog}: remove it from the catalog, or stop following the catalog",
                            existing.name
                        ),
                    );
                }
            }
            Err(e) => return map_err(e),
        }
        let old_config = (*state.config.load_full()).clone();
        let mut new_config = old_config.clone();
        if secondary.is_some() {
            new_config
                .authoritative
                .secondary_zones
                .retain(|z| !z.name.eq_ignore_ascii_case(&existing.name));
            if let Err(response) =
                validate_config_update(&state, &old_config, &new_config, "zone deletion")
            {
                return response;
            }
        }

        // Out of the refresh list first: a refresh would create it again.
        let refresher = state.secondary_refresher.as_ref();
        let refreshed = refresher.and_then(|r| r.remove_zone(&existing.name));
        let check = version::guard_pair(&headers, By::Both, zone_version);
        let deleted = state.catalog.store().delete_zone_if(&id, &check);
        if let (Some(refresher), Some(config), false) =
            (refresher, refreshed, matches!(deleted, Ok(true)))
        {
            refresher.set_zone(config);
        }
        match deleted {
            Ok(true) => {
                if secondary.is_some() {
                    state.config.store(Arc::new(new_config));
                }
                let _ = state.catalog.reload();
                StatusCode::NO_CONTENT.into_response()
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "zone not found"),
            Err(e) => map_err(e),
        }
    }).await
}

/// `POST /api/zones/import` - create a primary zone from a zone file.
pub async fn import_zone(
    State(state): State<AppState>,
    Json(input): Json<ImportRequest>,
) -> Response {
    run_blocking(move || {
        // Parse first: a file that does not parse leaves no zone behind.
        let records = match daygle_dns_authoritative::parse::parse_zone_file(&input.text) {
            Ok(records) => records,
            Err(e) => return map_err(e),
        };
        // The file's SOA becomes the zone's SOA settings, as when a zone is
        // created with a file: stored as a record it would have joined the SOA
        // the zone serves, which holds one.
        let soa = imported_soa(&records);
        let records: Vec<RecordInput> = records
            .into_iter()
            .filter(|r| !r.rtype.eq_ignore_ascii_case("SOA"))
            .collect();
        let mut zone_input = ZoneInput {
            name: input.name.clone(),
            ..Default::default()
        };
        match soa {
            Some((primary_ns, admin_mailbox, serial, refresh, retry, expire, minimum)) => {
                zone_input.primary_ns = Some(primary_ns);
                zone_input.admin_mailbox = Some(admin_mailbox);
                zone_input.serial = Some(serial);
                zone_input.refresh = Some(refresh);
                zone_input.retry = Some(retry);
                zone_input.expire = Some(expire);
                zone_input.minimum = Some(minimum);
            }
            None => {
                let defaults = zone_defaults(&state);
                zone_input.primary_ns = defaults.primary_ns;
                zone_input.admin_mailbox = defaults.admin_mailbox;
            }
        }
        let store = state.catalog.store();
        let zone = match store.create_zone(&zone_input) {
            Ok(zone) => zone,
            Err(e) => return map_err(e),
        };
        if let Err(e) = store.replace_records(
            &zone.id,
            &records,
            daygle_dns_authoritative::store::AddMode::Strict,
        ) {
            let _ = store.delete_zone(&zone.id);
            return map_err(e);
        }
        if let Err(e) = state.catalog.reload() {
            // As when a zone is created: one that cannot be served is not kept.
            let _ = store.delete_zone(&zone.id);
            return map_err(e);
        }
        (StatusCode::CREATED, Json(zone)).into_response()
    })
    .await
}

#[derive(Deserialize)]
pub struct ImportRequest {
    name: String,
    text: String,
}

// ---- Records ------------------------------------------------------------

/// Body for `PUT /api/zones/{id}/soa` - edit the SOA metadata of a primary
/// zone. Every field is optional: omitted fields keep their current value.
/// `serial` sets the serial explicitly; otherwise, when `bump_serial` is
/// true the serial is incremented automatically so downstream secondaries
/// and zone transfers pick up the change. `bump_serial` wins over `serial`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateZoneSoaInput {
    pub primary_ns: Option<String>,
    pub admin_mailbox: Option<String>,
    pub serial: Option<u32>,
    #[serde(default)]
    pub bump_serial: bool,
    pub refresh: Option<u32>,
    pub retry: Option<u32>,
    pub expire: Option<u32>,
    pub minimum: Option<u32>,
}

pub async fn update_zone_soa(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UpdateZoneSoaInput>,
) -> Response {
    run_blocking(move || {
        let store = state.catalog.store();
        match store.get_zone(&id) {
            Ok(Some(_)) => {}
            Ok(None) => return error_response(StatusCode::NOT_FOUND, "zone not found"),
            Err(e) => return map_err(e),
        }
        if let Some(response) = reject_secondary_mutation(store, &id) {
            return response;
        }
        let edit = match soa_edit(input) {
            Ok(edit) => edit,
            Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
        };
        let check = version::guard_pair(&headers, By::First, zone_version);
        match store.edit_zone_soa(&id, &edit, &check) {
            Ok(Some(saved)) => {
                let _ = state.catalog.reload();
                zone_version(&saved).tagged(Json(&saved.zone).into_response())
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "zone not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// The change asked for. SOA values are only meaningful when non-empty and
/// non-zero.
fn soa_edit(input: UpdateZoneSoaInput) -> Result<SoaEdit, String> {
    let text = |value: Option<String>, label: &str| match value.map(|v| v.trim().to_string()) {
        Some(v) if v.is_empty() => Err(format!("{label} cannot be empty")),
        value => Ok(value),
    };
    let positive = |value: Option<u32>, label: &str| match value {
        Some(0) => Err(format!("{label} must be greater than zero")),
        value => Ok(value),
    };
    Ok(SoaEdit {
        primary_ns: text(input.primary_ns, "primary nameserver")?,
        admin_mailbox: text(input.admin_mailbox, "administrator mailbox")?
            .map(|v| daygle_dns_core::config::mailbox_to_rname(&v))
            .transpose()?,
        serial: input.serial,
        bump_serial: input.bump_serial,
        refresh: positive(input.refresh, "refresh")?,
        retry: positive(input.retry, "retry")?,
        expire: positive(input.expire, "expire")?,
        minimum: positive(input.minimum, "minimum TTL")?,
    })
}

pub async fn list_records(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    run_blocking(move || {
        if let Some(response) = require_zone(state.catalog.store(), &id) {
            return response;
        }
        match state.catalog.store().list_records(&id) {
            Ok(records) => Json(records).into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `GET /api/zones/{id}/records/{rid}` - one record, with its `weight` and
/// `health_check`. Its version covers all three: every save under this path
/// takes it as `If-Match`.
pub async fn get_record(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
) -> Response {
    run_blocking(move || match state.catalog.store().record_state(&rid) {
        Ok(Some(found)) if found.record.zone_id == zone_id => {
            version::tagged(Json(&found).into_response(), &record_version(&found))
        }
        Ok(_) => error_response(StatusCode::NOT_FOUND, "record not found"),
        Err(e) => map_err(e),
    })
    .await
}

/// What a record's version is made of. Answering a query with it, or a
/// change that was undone again, makes no new one.
fn record_version(found: &RecordState) -> RecordState {
    let mut found = found.clone();
    found.record.last_used_at = None;
    found.record.last_modified_at.clear();
    found
}

/// `404` when the zone id in the path names no zone: a deleted or mistyped id
/// must not look like an empty zone, and must not reach a write that fails on
/// the database's foreign key instead.
fn require_zone(store: &ZoneStore, zone_id: &str) -> Option<Response> {
    match store.get_zone(zone_id) {
        Ok(Some(_)) => None,
        Ok(None) => Some(error_response(StatusCode::NOT_FOUND, "zone not found")),
        Err(e) => Some(map_err(e)),
    }
}

fn reject_secondary_mutation(store: &ZoneStore, zone_id: &str) -> Option<Response> {
    match store.is_secondary_zone(zone_id) {
        Ok(true) => Some(error_response(
            StatusCode::CONFLICT,
            "secondary zones are read-only",
        )),
        Ok(false) => None,
        Err(err) => Some(map_err(err)),
    }
}

/// The saved record, with what happened to its PTR record when the
/// `update_ptr` option was given.
fn record_response(
    state: &AppState,
    before: Option<&daygle_dns_authoritative::model::Record>,
    record: daygle_dns_authoritative::model::Record,
    options: &crate::reverse::ReverseOptions,
) -> Response {
    let reverse = crate::reverse::sync(state, before, Some(&record), options);
    let _ = state.catalog.reload();
    if !options.update_ptr {
        return Json(record).into_response();
    }
    let mut body = serde_json::to_value(&record).unwrap_or_default();
    body["reverse"] = match reverse {
        Ok(outcome) => serde_json::to_value(outcome).unwrap_or_default(),
        // The record itself is saved; say what went wrong with its PTR.
        Err(e) => serde_json::json!({ "added": [], "removed": [], "problem": e }),
    };
    Json(body).into_response()
}

/// `PUT /api/zones/{id}/records[?update_ptr=true[&create_reverse_zone=true]]`
pub async fn upsert_record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(options): Query<crate::reverse::ReverseOptions>,
    Json(input): Json<RecordInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &id) {
            return response;
        }
        match state.catalog.store().upsert_record(&id, &input) {
            Ok(record) => record_response(&state, None, record, &options),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// Replace an existing record in place (the console's Edit action). Unlike
/// the collection `PUT`, which always adds a record, this keeps the record's
/// id so editing never leaves the old value behind.
pub async fn replace_record(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
    Query(options): Query<crate::reverse::ReverseOptions>,
    headers: HeaderMap,
    Json(input): Json<RecordInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        let before = state.catalog.store().get_record(&rid).ok().flatten();
        let check = version::guard(&headers, record_version);
        match state
            .catalog
            .store()
            .replace_record(&zone_id, &rid, &input, &check)
        {
            Ok(Some(saved)) => {
                let version = record_version(&saved);
                let response = record_response(&state, before.as_ref(), saved.record, &options);
                version::tagged(response, &version)
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

pub async fn delete_record(
    State(state): State<AppState>,
    // The zone id (`zone_id`) scopes the route and enforces secondary read-only
    // semantics; `delete_record` bumps the serial in its own transaction.
    Path((zone_id, rid)): Path<(String, String)>,
    Query(options): Query<crate::reverse::ReverseOptions>,
    headers: HeaderMap,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        // The route's zone id must own the record: `ZoneStore::delete_record`
        // keys off the record id alone, so without this a record could be
        // deleted through another zone's URL - including a secondary zone's,
        // which `reject_secondary_mutation` only checks on the path's zone.
        let before = match state.catalog.store().get_record(&rid) {
            Ok(Some(record)) if record.zone_id == zone_id => Some(record),
            Ok(_) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        };
        let check = version::guard(&headers, record_version);
        match state.catalog.store().delete_record_if(&rid, &check) {
            Ok(true) => {
                // With update_ptr, the record's PTR goes with it.
                let reverse = crate::reverse::sync(&state, before.as_ref(), None, &options);
                let _ = state.catalog.reload();
                if !options.update_ptr {
                    return StatusCode::NO_CONTENT.into_response();
                }
                match reverse {
                    Ok(outcome) => Json(serde_json::json!({ "reverse": outcome })).into_response(),
                    Err(e) => Json(
                        serde_json::json!({ "reverse": { "added": [], "removed": [], "problem": e } }),
                    )
                    .into_response(),
                }
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => map_err(e),
        }
    }).await
}

/// Body for the per-record enable/disable toggle (Technitium-style staging:
/// a disabled record stays in the zone for later re-enable but stops being
/// served).
#[derive(Deserialize)]
pub struct RecordDisabledInput {
    disabled: bool,
}

/// `PUT /api/zones/{id}/records/{rid}/disabled` - stage or re-enable a
/// single record without deleting it. The zone serial is bumped and the
/// catalog reloaded, so the change is live immediately.
///
/// With `?update_ptr=true`, an A or AAAA record's PTR record goes when the
/// record is disabled and comes back when it is enabled again.
pub async fn set_record_disabled(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
    Query(options): Query<crate::reverse::ReverseOptions>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<RecordDisabledInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        // Scoped to the route's zone for the same reason as `delete_record`:
        // the store toggles by record id and never looks at the zone.
        match state.catalog.store().get_record(&rid) {
            Ok(Some(record)) if record.zone_id == zone_id => {}
            Ok(_) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        }
        let check = version::guard(&headers, record_version);
        match state
            .catalog
            .store()
            .set_record_disabled(&rid, input.disabled, &check)
        {
            Ok(Some(saved)) => {
                let record = Some(&saved.record);
                let reverse = if input.disabled {
                    crate::reverse::sync(&state, record, None, &options)
                } else {
                    crate::reverse::sync(&state, None, record, &options)
                };
                let _ = state.catalog.reload();
                let mut body = serde_json::json!({ "id": rid, "disabled": input.disabled });
                if options.update_ptr {
                    body["reverse"] = match reverse {
                        Ok(outcome) => serde_json::to_value(outcome).unwrap_or_default(),
                        Err(e) => serde_json::json!({ "added": [], "removed": [], "problem": e }),
                    };
                }
                version::tagged(Json(body).into_response(), &record_version(&saved))
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

// ---- Health checks (failover records) ----------------------------------

/// The health check to put on a record (the record comes from the path).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckInput {
    pub kind: String,
    pub port: u16,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u32,
}

fn default_health_interval() -> u32 {
    30
}

/// `GET /api/health-checks` - every health check, with its record and
/// whether it is passing.
pub async fn list_health_checks(State(state): State<AppState>) -> Response {
    run_blocking(move || match &state.health {
        Some(health) => Json(health.status()).into_response(),
        None => Json(Vec::<()>::new()).into_response(),
    })
    .await
}

/// `PUT /api/zones/{id}/records/{rid}/health` - add or change the health
/// check on an A or AAAA record.
pub async fn set_health_check(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<HealthCheckInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        let record = match state.catalog.store().get_record(&rid) {
            Ok(Some(r)) if r.zone_id == zone_id => r,
            Ok(_) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        };
        if !matches!(record.rtype.as_str(), "A" | "AAAA") {
            return error_response(
                StatusCode::BAD_REQUEST,
                "only A and AAAA records can be health-checked",
            );
        }
        let mut health_check = daygle_dns_authoritative::model::HealthCheck {
            record_id: rid.clone(),
            kind: input.kind,
            port: input.port,
            path: input.path,
            host: input.host,
            interval_secs: input.interval_secs,
        };
        if let Err(msg) = health_check.validate() {
            return error_response(StatusCode::BAD_REQUEST, msg);
        }
        let check = version::guard(&headers, record_version);
        let saved = match state
            .catalog
            .store()
            .set_health_check(&health_check, &check)
        {
            Ok(Some(saved)) => saved,
            Ok(None) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        };
        let _ = state.catalog.reload();
        if let Some(health) = &state.health {
            health.recheck(&rid);
        }
        version::tagged(Json(health_check).into_response(), &record_version(&saved))
    })
    .await
}

/// `DELETE /api/zones/{id}/records/{rid}/health` - stop checking a record
/// (it is served again whatever its state).
pub async fn delete_health_check(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        match state.catalog.store().get_record(&rid) {
            Ok(Some(r)) if r.zone_id == zone_id => {}
            Ok(_) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        }
        let check = version::guard(&headers, record_version);
        match state.catalog.store().delete_health_check(&rid, &check) {
            Ok(true) => {
                let mut unhealthy = (*state.catalog.unhealthy()).clone();
                unhealthy.remove(&rid);
                if state.catalog.set_unhealthy(unhealthy).is_ok() {
                    // A healthy record is served differently without its
                    // check too.
                    let _ = state.catalog.reload();
                }
                StatusCode::NO_CONTENT.into_response()
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "the record has no health check"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// Body of `PUT /api/zones/{id}/records/{rid}/weight`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWeightInput {
    /// 0 (not load-balanced) to 10000.
    pub weight: u32,
}

/// `GET /api/record-weights` - the load-balancing weight of every weighted
/// record, by record id.
pub async fn list_record_weights(State(state): State<AppState>) -> Response {
    run_blocking(move || match state.catalog.store().list_record_weights() {
        Ok(weights) => Json(weights).into_response(),
        Err(e) => map_err(e),
    })
    .await
}

/// `PUT /api/zones/{id}/records/{rid}/weight` - set the load-balancing
/// weight of an A or AAAA record (0 takes it out of load balancing).
pub async fn set_record_weight(
    State(state): State<AppState>,
    Path((zone_id, rid)): Path<(String, String)>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<RecordWeightInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &zone_id) {
            return response;
        }
        let record = match state.catalog.store().get_record(&rid) {
            Ok(Some(r)) if r.zone_id == zone_id => r,
            Ok(_) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        };
        if !matches!(record.rtype.as_str(), "A" | "AAAA") {
            return error_response(
                StatusCode::BAD_REQUEST,
                "only A and AAAA records can be load-balanced",
            );
        }
        let check = version::guard(&headers, record_version);
        let saved = match state
            .catalog
            .store()
            .set_record_weight(&rid, input.weight, &check)
        {
            Ok(Some(saved)) => saved,
            Ok(None) => return error_response(StatusCode::NOT_FOUND, "record not found"),
            Err(e) => return map_err(e),
        };
        let _ = state.catalog.reload();
        version::tagged(
            Json(serde_json::json!({ "record_id": rid, "weight": input.weight })).into_response(),
            &record_version(&saved),
        )
    })
    .await
}

/// Body of `PUT /api/zones/{id}/aliases`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneAliasesInput {
    /// Every name the zone should also be served under.
    pub aliases: Vec<String>,
}

/// `GET /api/zone-aliases` - every zone alias.
pub async fn list_zone_aliases(State(state): State<AppState>) -> Response {
    run_blocking(move || match state.catalog.store().list_zone_aliases() {
        Ok(aliases) => Json(aliases).into_response(),
        Err(e) => map_err(e),
    })
    .await
}

/// `PUT /api/zones/{id}/aliases` - replace the names the zone is also
/// served under.
pub async fn set_zone_aliases(
    State(state): State<AppState>,
    Path(zone_id): Path<String>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<ZoneAliasesInput>,
) -> Response {
    run_blocking(move || {
        let catalog_zone = state.config.load().authoritative.catalog_zone.clone();
        if !catalog_zone.is_empty()
            && input
                .aliases
                .iter()
                .any(|a| daygle_dns_core::config::normalize_zone_name(a) == catalog_zone)
        {
            return error_response(
                StatusCode::CONFLICT,
                format!("{catalog_zone} is the published catalog zone"),
            );
        }
        let check = version::guard_pair(&headers, By::First, zone_version);
        match state
            .catalog
            .store()
            .set_zone_aliases(&zone_id, &input.aliases, &check)
        {
            Ok(saved) => {
                let _ = state.catalog.reload();
                zone_version(&saved).tagged(Json(&saved.aliases).into_response())
            }
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `GET /api/zones/{id}/export` - the zone as a BIND-style zone file
/// (`text/plain`), including SOA and every record. Disabled records are
/// included as `; disabled:` comments, so an export doubles as a full-zone
/// backup that round-trips through the import endpoint.
pub async fn export_zone(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    run_blocking(move || match state.catalog.store().export_zone_file(&id) {
        Ok(text) => {
            let name = state
                .catalog
                .store()
                .get_zone(&id)
                .ok()
                .flatten()
                .map(|z| z.name)
                .unwrap_or_else(|| "zone".to_string());
            let filename = format!("attachment; filename=\"{}.zone\"", name);
            let headers = [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CONTENT_DISPOSITION, filename.as_str()),
            ];
            (headers, text).into_response()
        }
        Err(e) => map_err(e),
    })
    .await
}

// ---- Backup and restore --------------------------------------------------

/// A scratch file next to the database (or in the system temp directory
/// for an in-memory one), removed when dropped.
///
/// It is created empty and owner-only (`0600`) up front: backups and
/// uploaded restores hold password hashes and private keys, and a file
/// created later by SQLite or `fs::write` would get the process umask
/// (typically world-readable) until narrowed. SQLite's `VACUUM INTO`
/// accepts an existing empty file.
struct ScratchFile {
    path: std::path::PathBuf,
    /// Set when the file is handed to something else that removes it, such as
    /// a response body streaming it to a client.
    keep: bool,
}

impl ScratchFile {
    fn new(database: &str, purpose: &str) -> std::io::Result<Self> {
        let name = format!(
            "daygle-dns-{purpose}-{}-{}.tmp",
            std::process::id(),
            rand::random::<u64>()
        );
        let dir = std::path::Path::new(database)
            .parent()
            .filter(|p| database != ":memory:" && !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(name);
        let mut options = std::fs::OpenOptions::new();
        // `create_new`: never follow or reuse a file planted at this name.
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&path)?;
        Ok(Self { path, keep: false })
    }

    /// Hand the file to the caller, which becomes responsible for removing it.
    fn into_path(mut self) -> std::path::PathBuf {
        self.keep = true;
        std::mem::take(&mut self.path)
    }
}

impl Drop for ScratchFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A scratch file streamed as a response body.
///
/// The file is removed when the body is dropped: after the last chunk is
/// sent, or immediately when the client disconnects mid-download. Both happen
/// on the response's own task, so no separate cleanup is needed, and closing
/// the file first keeps the removal working on Windows.
struct ScratchReader {
    file: Option<tokio::fs::File>,
    path: std::path::PathBuf,
}

impl tokio::io::AsyncRead for ScratchReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.file.as_mut() {
            Some(file) => std::pin::Pin::new(file).poll_read(cx, buf),
            // Already closed: the body ends here.
            None => std::task::Poll::Ready(Ok(())),
        }
    }
}

impl Drop for ScratchReader {
    fn drop(&mut self) {
        // Close first: Windows refuses to remove an open file.
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Deserialize)]
pub struct BackupQuery {
    #[serde(default)]
    query_logs: bool,
}

/// `GET /api/backup[?query_logs=true]` - download a backup of the database
/// (admin only: it holds private keys and password hashes).
pub async fn download_backup(
    State(state): State<AppState>,
    Query(query): Query<BackupQuery>,
) -> Response {
    let config = state.config.load_full();
    let database = config.authoritative.database.clone();
    let ai_database = daygle_dns_ml::database_path(&config.ai, &database);
    let store = state.catalog.store().clone();
    let made = tokio::task::spawn_blocking(move || {
        let scratch = ScratchFile::new(&database, "backup")?;
        store.backup_to(&scratch.path, query.query_logs, Some(&ai_database))?;
        let file = std::fs::File::open(&scratch.path)?;
        let size = file.metadata()?.len();
        Ok::<_, daygle_dns_core::error::DaygleError>((file, scratch.into_path(), size))
    })
    .await;
    match made {
        // The backup is streamed from its scratch file rather than read into
        // memory, so a large database does not sit in the server's heap while
        // it is sent: the file's guard travels with the body.
        Ok(Ok((file, path, size))) => {
            let filename = format!(
                "attachment; filename=\"daygle-dns-backup-{}.db\"",
                chrono::Local::now().format("%Y%m%d-%H%M")
            );
            state
                .logs
                .info("backup", format!("backup download started ({size} bytes)"));
            let body = tokio_util::io::ReaderStream::new(ScratchReader {
                file: Some(tokio::fs::File::from_std(file)),
                path,
            });
            (
                [
                    (header::CONTENT_TYPE, "application/vnd.sqlite3".to_string()),
                    (header::CONTENT_DISPOSITION, filename),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                    (header::CONTENT_LENGTH, size.to_string()),
                ],
                axum::body::Body::from_stream(body),
            )
                .into_response()
        }
        Ok(Err(e)) => map_err(e),
        Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `GET /api/backup/restore` - the restore waiting for a restart, if any.
pub async fn pending_restore(State(state): State<AppState>) -> Response {
    let database = state.config.load().authoritative.database.clone();
    let pending = daygle_dns_authoritative::backup::pending_restore(&database);
    let body = serde_json::json!({ "pending": pending });
    version::tagged(Json(body).into_response(), &pending)
}

/// `POST /api/backup/restore` (the backup file as the body) - check the
/// backup and stage it to replace the database on the next restart.
pub async fn stage_restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let database = state.config.load().authoritative.database.clone();
    if database == ":memory:" {
        return error_response(
            StatusCode::BAD_REQUEST,
            "this server runs on an in-memory database, which cannot be restored",
        );
    }
    let guard = state.config_write.clone().lock_owned().await;
    let staged = tokio::task::spawn_blocking(move || {
        let _config_write = guard;
        let pending = daygle_dns_authoritative::backup::pending_restore(&database);
        if !version::matches(&headers, &pending) {
            return Err(daygle_dns_core::error::DaygleError::Changed(
                "the backup waiting for a restart".to_string(),
            ));
        }
        let scratch = ScratchFile::new(&database, "upload")?;
        std::fs::write(&scratch.path, &body)?;
        daygle_dns_authoritative::backup::stage_restore(&database, &scratch.path)
    })
    .await;
    match staged {
        Ok(Ok(info)) => {
            state.logs.info(
                "backup",
                "restore staged: it replaces the database when the server restarts".to_string(),
            );
            let pending = Some(info);
            let body = serde_json::json!({ "pending": pending });
            version::tagged(Json(body).into_response(), &pending)
        }
        Ok(Err(e)) => map_err(e),
        Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `DELETE /api/backup/restore` - drop the staged restore.
pub async fn cancel_restore(State(state): State<AppState>, headers: HeaderMap) -> Response {
    // Held so that no other backup is staged meanwhile.
    let _config_write = state.config_write.lock().await;
    let database = state.config.load().authoritative.database.clone();
    let pending = daygle_dns_authoritative::backup::pending_restore(&database);
    if !version::matches(&headers, &pending) {
        return map_err(daygle_dns_core::error::DaygleError::Changed(
            "the backup waiting for a restart".to_string(),
        ));
    }
    match daygle_dns_authoritative::backup::cancel_restore(&database) {
        Ok(true) => {
            state
                .logs
                .info("backup", "staged restore cancelled".to_string());
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error_response(StatusCode::NOT_FOUND, "no restore is staged"),
        Err(e) => map_err(e),
    }
}

// ---- Advanced blocking --------------------------------------------------

/// Rebuild the shared Advanced Blocking engine from the stored groups and
/// publish it to the dispatcher. Best-effort: a store read failure leaves the
/// previous engine in place and is logged.
pub(crate) fn rebuild_advanced_blocking(state: &AppState) {
    // Read, compile and publish under one lock, so a slower rebuild that
    // read an older group order cannot publish over a newer one.
    let rebuilt = daygle_dns_policy::rebuild_groups(&state.advanced_blocking, || {
        let groups = state.catalog.store().list_blocking_groups()?;
        Ok::<_, daygle_dns_core::error::DaygleError>(
            state.config.load().resolve_blocking_groups(groups),
        )
    });
    if let Err(e) = rebuilt {
        tracing::warn!("failed to rebuild advanced blocking: {e}");
    }
}

/// Reject invalid regex patterns before they reach the store, so a bad pattern
/// is a clear 400 rather than a rule silently dropped at engine-build time.
/// Blank lines are dropped first.
fn validate_group_regexes(
    input: &mut daygle_dns_core::blocking::BlockingGroupInput,
) -> Result<(), String> {
    for (kind, patterns) in [
        ("allow", &mut input.allow_regex),
        ("block", &mut input.block_regex),
    ] {
        patterns.retain(|p| !p.trim().is_empty());
        daygle_dns_policy::validate_regexes(patterns)
            .map_err(|e| format!("{kind} patterns: {e}"))?;
    }
    Ok(())
}

/// The stored groups as the console lists them: each group's sections
/// spelled out, so a group saved before the modes existed shows what it
/// follows.
fn listed_groups(
    groups: Vec<daygle_dns_core::blocking::BlockingGroup>,
) -> Vec<daygle_dns_core::blocking::BlockingGroup> {
    groups
        .into_iter()
        .map(|mut g| {
            g.sections = daygle_dns_policy::defaults::explicit_sections(&g);
            g
        })
        .collect()
}

/// `GET /api/policy/blocking` - list all Advanced Blocking groups, with the
/// version of their order, which moving one takes as `If-Match`.
pub async fn list_blocking_groups(State(state): State<AppState>) -> Response {
    run_blocking(move || groups_response(&state)).await
}

fn groups_response(state: &AppState) -> Response {
    match state.catalog.store().list_blocking_groups() {
        Ok(groups) => {
            let order: Vec<String> = groups
                .iter()
                .filter(|g| !g.is_default())
                .map(|g| g.id.clone())
                .collect();
            version::tagged(Json(listed_groups(groups)).into_response(), &order)
        }
        Err(e) => map_err(e),
    }
}

/// `GET /api/policy/blocking/{id}` - one group, with the version `POST` takes
/// as `If-Match`. The Default group is there before its first save too.
pub async fn get_blocking_group(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    use daygle_dns_core::blocking::{BlockingGroup, DEFAULT_GROUP_ID};
    run_blocking(
        move || match state.catalog.store().get_blocking_group(&id) {
            Ok(Some(group)) => group_response(group),
            Ok(None) if id == DEFAULT_GROUP_ID => group_response(BlockingGroup::unsaved_default()),
            Ok(None) => error_response(StatusCode::NOT_FOUND, "filtering group not found"),
            Err(e) => map_err(e),
        },
    )
    .await
}

fn group_response(group: daygle_dns_core::blocking::BlockingGroup) -> Response {
    let version = group_version(&group);
    version::tagged(
        Json(listed_groups(vec![group]).pop()).into_response(),
        &version,
    )
}

/// What a group's version is made of: moving it makes no new one.
fn group_version(
    group: &daygle_dns_core::blocking::BlockingGroup,
) -> daygle_dns_core::blocking::BlockingGroup {
    daygle_dns_core::blocking::BlockingGroup {
        position: 0,
        last_modified_at: None,
        ..group.clone()
    }
}

/// `POST /api/policy/blocking` - create a group, or update the one with the
/// same name (with `If-None-Match: *`, only create one). The dispatcher's
/// blocking engine is rebuilt immediately.
pub async fn upsert_blocking_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut input): Json<daygle_dns_core::blocking::BlockingGroupInput>,
) -> Response {
    run_blocking(move || {
        if let Err(msg) = validate_group_regexes(&mut input) {
            return error_response(StatusCode::BAD_REQUEST, msg);
        }
        if let Err(msg) = daygle_dns_core::schedule::validate(&input.schedule) {
            return error_response(StatusCode::BAD_REQUEST, format!("schedule: {msg}"));
        }
        // Blocked services are stored by their canonical id, once each.
        let mut services: Vec<String> = Vec::new();
        for id in &input.blocked_services {
            let Some(service) = daygle_dns_policy::services::find(id) else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("'{}' is not a known service", id.trim()),
                );
            };
            if !services.iter().any(|s| s == service.id) {
                services.push(service.id.to_string());
            }
        }
        input.blocked_services = services;
        // Security categories likewise, by canonical id, once each.
        let mut security: Vec<String> = Vec::new();
        for id in &input.blocked_security {
            // Categories retired in later versions are dropped, so a group that
            // still names one can be saved.
            if daygle_dns_policy::security::is_retired(id) {
                continue;
            }
            let Some(category) = daygle_dns_policy::security::find(id) else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("'{}' is not a known security category", id.trim()),
                );
            };
            if !security.iter().any(|s| s == category.id) {
                security.push(category.id.to_string());
            }
        }
        input.blocked_security = security;
        // TLDs as bare lowercase punycode labels (`.ZIP` -> `zip`), once each.
        let mut tlds: Vec<String> = Vec::new();
        for raw in &input.blocked_tlds {
            if raw.trim().is_empty() {
                continue;
            }
            let Some(tld) = daygle_dns_policy::security::normalize_tld(raw) else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("'{}' is not a top-level domain", raw.trim()),
                );
            };
            if !tlds.contains(&tld) {
                tlds.push(tld);
            }
        }
        input.blocked_tlds = tlds;
        // Blocked AI categories: lower-cased, once each, and only labels the
        // loaded scanner can actually emit - a typo would otherwise be a rule
        // that silently never matches. Categories the group already blocks are
        // kept as they are, so a group can still be edited while the scanner is
        // off or after its model changed.
        let known_categories = ai_engine(&state)
            .map(|ai| ai.backend_categories())
            .unwrap_or_default();
        let stored = match &input.id {
            Some(id) => state.catalog.store().get_blocking_group(id),
            None => state.catalog.store().list_blocking_groups().map(|groups| {
                groups
                    .into_iter()
                    .find(|g| g.name.trim().eq_ignore_ascii_case(input.name.trim()))
            }),
        };
        let (stored_categories, stored_blocklists) = match stored {
            Ok(group) => group
                .map(|g| (g.blocked_categories, g.blocklists))
                .unwrap_or_default(),
            Err(e) => return map_err(e),
        };
        let mut categories: Vec<String> = Vec::new();
        for raw in &input.blocked_categories {
            let category = raw.trim().to_ascii_lowercase();
            if category.is_empty() {
                continue;
            }
            let known = known_categories
                .iter()
                .chain(&stored_categories)
                .any(|known| known.eq_ignore_ascii_case(&category));
            if !known {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "'{raw}' is not a category the AI scanner can label{} - \
                         blocking a category needs the scanner enabled with a model loaded",
                        if known_categories.is_empty() {
                            String::new()
                        } else {
                            format!(" (known: {})", known_categories.join(", "))
                        }
                    ),
                );
            }
            if !categories.contains(&category) {
                categories.push(category);
            }
        }
        input.blocked_categories = categories;
        // Clients are addresses, names of configured networks, listener names,
        // or `account:<name>` for an existing DNS account (stored under the
        // account's own spelling).
        let config = state.config.load_full();
        let accounts = match state.catalog.store().list_dns_accounts() {
            Ok(accounts) => accounts,
            Err(e) => return map_err(e),
        };
        let mut clients: Vec<String> = Vec::new();
        for entry in &input.clients {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some(name) = daygle_dns_policy::account_entry(entry) {
                let Some(account) = accounts.iter().find(|a| a.name.eq_ignore_ascii_case(name)) else {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        format!("there is no DNS account named '{name}'"),
                    );
                };
                let entry = format!("{}{}", daygle_dns_policy::ACCOUNT_PREFIX, account.name);
                if !clients.contains(&entry) {
                    clients.push(entry);
                }
                continue;
            }
            if !config.is_network_entry(entry) && !daygle_dns_policy::is_listener_keyword(entry) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "'{entry}' is not a network, an address, a network name, a listener name (DoT, DoH, DoQ) or an account (account:<name>)"
                    ),
                );
            }
            // Once each (names and listeners in any case).
            if !clients.iter().any(|c| c.eq_ignore_ascii_case(entry)) {
                clients.push(entry.to_string());
            }
        }
        input.clients = clients;
        // Selected blocklists must name configured sources scoped to groups
        // (only those reach the group matcher; an Everyone or DoT source would
        // save and do nothing for the group). Store each under the source's own
        // spelling. A source the group already had is kept whatever its scope
        // now, so the group can still be edited after a source's scope changed.
        let mut blocklists: Vec<String> = Vec::new();
        for name in &input.blocklists {
            let Some(source) = config
                .policy
                .blocklist_sources
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
            else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("no blocklist source named '{}'", name.trim()),
                );
            };
            let kept = stored_blocklists
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&source.name));
            if source.scope != daygle_dns_core::config::BlocklistScope::Groups && !kept {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "blocklist source '{}' is not scoped to client groups: set its scope to Groups to select it here",
                        source.name
                    ),
                );
            }
            if !blocklists.contains(&source.name) {
                blocklists.push(source.name.clone());
            }
        }
        input.blocklists = blocklists;
        let create = version::only_new(&headers);
        let unchanged = version::guard(&headers, group_version);
        let check = |now: &_| !create && unchanged(now);
        match state
            .catalog
            .store()
            .upsert_blocking_group_if(&input, &check)
        {
            Ok(group) => {
                rebuild_advanced_blocking(&state);
                group_response(group)
            }
            Err(daygle_dns_core::error::DaygleError::Changed(_)) if create => error_response(
                StatusCode::PRECONDITION_FAILED,
                format!(
                    "a filtering group named '{}' already exists: choose another name",
                    input.name.trim()
                ),
            ),
            Err(e) => map_err(e),
        }
    }).await
}

/// `POST /api/policy/blocking/{id}/allow` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowInGroupInput {
    /// The domain to add to the group's own allow entries.
    pub domain: String,
}

/// `POST /api/policy/blocking/{id}/allow` - add one domain to a group's own
/// allow entries (Block Details' "Allow in this group"), leaving the rest of
/// the group as it is. A group that used the Default group's allow and block
/// entries keeps them and adds its own, so the new entry takes effect without
/// dropping the Default's. Answers the saved group.
pub async fn allow_in_blocking_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<AllowInGroupInput>,
) -> Response {
    use daygle_dns_core::blocking::{GroupSection, SectionMode};
    run_blocking(move || {
        let domain = daygle_dns_core::config::normalize_query_name(&input.domain);
        if domain.is_empty() || domain.contains(char::is_whitespace) {
            return error_response(StatusCode::BAD_REQUEST, "domain must be a domain name");
        }
        loop {
            let group = match state.catalog.store().get_blocking_group(&id) {
                Ok(Some(group)) => group,
                Ok(None) => {
                    return error_response(StatusCode::NOT_FOUND, "filtering group not found")
                }
                Err(e) => return map_err(e),
            };
            let held = group.allow.iter().any(|d| d.eq_ignore_ascii_case(&domain));
            let inherits_rules = !group.is_default()
                && daygle_dns_policy::defaults::section_mode(&group, GroupSection::Rules)
                    == SectionMode::Default;
            // Already allowed and in effect: nothing to change. A group that
            // inherits the Default's rules ignores its own entries, so one it
            // already holds still needs the section switched on.
            if held && !inherits_rules {
                return Json(listed_groups(vec![group]).pop()).into_response();
            }
            let mut next = group.to_input();
            // Spell out every section's mode before the change: a section with
            // no stored mode follows whether the group's own entries are empty,
            // and adding one would otherwise silently swap the Default's rules
            // for the group's.
            let mut sections = daygle_dns_policy::defaults::explicit_sections(&group);
            if let Some(sections) = sections.as_mut() {
                if sections.get(&GroupSection::Rules) == Some(&SectionMode::Default) {
                    sections.insert(GroupSection::Rules, SectionMode::Add);
                }
            }
            next.sections = sections;
            if !held {
                next.allow.push(domain.clone());
            }
            let unchanged = |now: &daygle_dns_core::blocking::BlockingGroup| {
                group_version(now) == group_version(&group)
            };
            match state
                .catalog
                .store()
                .upsert_blocking_group_if(&next, &unchanged)
            {
                Ok(group) => {
                    rebuild_advanced_blocking(&state);
                    return Json(listed_groups(vec![group]).pop()).into_response();
                }
                // Someone else saved the group in between: add to theirs.
                Err(daygle_dns_core::error::DaygleError::Changed(_)) => {}
                Err(e) => return map_err(e),
            }
        }
    })
    .await
}

/// `POST /api/policy/blocking/{id}/move` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveGroupInput {
    /// `up` or `down`.
    pub direction: String,
}

/// `POST /api/policy/blocking/{id}/move` - move a group one place up or down
/// in the evaluation order (the first matching group decides).
pub async fn move_blocking_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<MoveGroupInput>,
) -> Response {
    run_blocking(move || {
        let delta = match input.direction.as_str() {
            "up" => -1,
            "down" => 1,
            other => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("direction must be 'up' or 'down', not '{other}'"),
                )
            }
        };
        let check = version::guard(&headers, Vec::clone);
        match state
            .catalog
            .store()
            .move_blocking_group(&id, delta, &check)
        {
            Ok(true) => {
                rebuild_advanced_blocking(&state);
                groups_response(&state)
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "filtering group not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `DELETE /api/policy/blocking/{id}` - remove a group and rebuild the engine.
pub async fn delete_blocking_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    run_blocking(move || {
        let check = version::guard(&headers, group_version);
        match state.catalog.store().delete_blocking_group(&id, &check) {
            Ok(true) => {
                rebuild_advanced_blocking(&state);
                StatusCode::NO_CONTENT.into_response()
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "filtering group not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// Body for the Advanced Blocking tester.
#[derive(Deserialize)]
pub struct BlockingTestInput {
    /// Client IP to evaluate as.
    client: String,
    /// Domain to test.
    domain: String,
    /// Encrypted listener to evaluate as (`dot`, `doh` or `doq`, matching
    /// the special client-list entries); omitted for plain DNS. Optional so
    /// existing console calls keep working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listener: Option<String>,
    /// DNS account to evaluate as (its name); omitted for none.
    #[serde(default)]
    account: Option<String>,
}

/// The identity of an `account` named in a tester request: the account
/// itself (under its own spelling), anonymous when none is named, or the
/// response for a name that is no account.
#[allow(clippy::result_large_err)]
fn tester_identity(
    state: &AppState,
    account: Option<&str>,
) -> Result<daygle_dns_policy::identity::Identity, Response> {
    use daygle_dns_policy::identity::Identity;
    let Some(name) = account.map(str::trim).filter(|a| !a.is_empty()) else {
        return Ok(Identity::Anonymous);
    };
    match state.catalog.store().list_dns_accounts() {
        Ok(accounts) => accounts
            .into_iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
            .map(|a| Identity::Account(Arc::from(a.name)))
            .ok_or_else(|| {
                error_response(
                    StatusCode::BAD_REQUEST,
                    format!("there is no DNS account named '{name}'"),
                )
            }),
        Err(e) => Err(map_err(e)),
    }
}

/// `POST /api/policy/blocking/test` - evaluate a `{client, domain}` pair
/// (optionally as a DNS account) against the live blocking groups and report
/// whether (and why) it is blocked, so an operator can verify rules before
/// relying on them.
pub async fn test_blocking(
    State(state): State<AppState>,
    Json(input): Json<BlockingTestInput>,
) -> Response {
    match tester_identity(&state, input.account.as_deref()) {
        Ok(identity) => {
            daygle_dns_policy::identity::scope(identity, test_blocking_as(state, input)).await
        }
        Err(response) => response,
    }
}

async fn test_blocking_as(state: AppState, input: BlockingTestInput) -> Response {
    // Queries reach the policy with IPv4-mapped sources unmapped; test the
    // same address the resolver would see.
    let client: IpAddr = match input.client.trim().parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical(),
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "client must be an IP address"),
    };
    // The form queries arrive in: an internationalized name in punycode,
    // as group rules are stored, so `bücher.de` matches its rule.
    let domain = daygle_dns_core::config::normalize_query_name(&input.domain);
    if domain.is_empty() || domain.contains(char::is_whitespace) {
        return error_response(StatusCode::BAD_REQUEST, "domain must be a domain name");
    }
    let listener = input
        .listener
        .as_deref()
        .and_then(daygle_dns_policy::listener_keyword);
    // The resolver skips client-group blocking for allowlisted names.
    let allowlisted = state.policy.load().is_allowlisted(&domain);
    let groups = state.advanced_blocking.load();
    let verdict = if allowlisted {
        None
    } else {
        groups.evaluate(client, &domain, listener)
    };
    // The AI enforcement mode for this client (its group's override, else the
    // global mode) and which group decided that (none: the client is in no
    // group).
    let (ai_mode, ai_group) = groups.ai_mode(client, listener, state.config.load_full().ai.mode);
    let ai_mode = match ai_mode {
        daygle_dns_core::config::AiMode::Train => "train",
        daygle_dns_core::config::AiMode::Enforce => "enforce",
    };
    let ai_group = ai_group.map(str::to_string);
    // Safe Search for this client: the global switches, or its group's.
    let policy = state.policy.load();
    let (group_safe, group_youtube, _) = groups.safe_search(client, listener);
    let safe_search = policy.safe_search() || group_safe;
    let youtube_restricted = policy.youtube_restricted() || group_youtube;
    let safe_search_target =
        daygle_dns_policy::safe_search::safe_target(&domain, safe_search, youtube_restricted);
    // Groups covering the client that are outside their schedule now.
    let scheduled_off: Vec<String> = groups
        .scheduled_off(client, listener)
        .into_iter()
        .map(str::to_string)
        .collect();
    // Checks the resolver makes on the answer, after resolution. The tester
    // does not resolve the name, so it names them rather than judging them:
    // an "allow" here can still be blocked by one of these.
    let response_checks: Vec<&str> = if allowlisted || verdict.is_some() {
        Vec::new()
    } else {
        let filters = groups.response_filters(client, &domain, listener);
        [
            ("local_addresses", filters.local_addresses),
            ("payloads", filters.payloads),
            ("newly_registered", filters.newly_registered),
            ("safe_browsing", filters.safe_browsing),
            ("cname_trackers", filters.cname_trackers),
        ]
        .into_iter()
        .filter_map(|(check, group)| group.map(|_| check))
        .collect()
    };
    let (blocked, action, reason, group) = match verdict {
        Some(d) => (true, d.action.as_str().to_string(), d.reason, d.group),
        None => (
            false,
            "allow".to_string(),
            if allowlisted {
                "domain is on the allowlist".to_string()
            } else if response_checks.is_empty() {
                "no group blocked this query".to_string()
            } else {
                format!(
                    "no group blocked this query; the answer is still checked after resolution ({})",
                    response_checks.join(", ")
                )
            },
            None,
        ),
    };
    Json(serde_json::json!({
        "client": client.to_string(),
        "domain": domain,
        "blocked": blocked,
        "action": action,
        "reason": reason,
        "group": group,
        "ai_mode": ai_mode,
        "ai_group": ai_group,
        "safe_search": safe_search,
        "youtube_restricted": youtube_restricted,
        "safe_search_target": safe_search_target,
        "scheduled_off": scheduled_off,
        "response_checks": response_checks,
    }))
    .into_response()
}

/// Query of `GET /api/policy/explain`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainInput {
    /// The domain to explain.
    domain: String,
    /// The device: an IP address, or a device name from Clients -> Devices.
    client: String,
    /// The query type (default `A`): Filter AAAA only touches `AAAA`.
    #[serde(default)]
    qtype: Option<String>,
    /// The encrypted listener asked on (`dot`, `doh`, `doq`); omitted for
    /// plain DNS.
    #[serde(default)]
    listener: Option<String>,
    /// The DNS account asked as (its name); omitted for none.
    #[serde(default)]
    account: Option<String>,
}

/// `GET /api/policy/explain` - why a domain is (or is not) blocked for a
/// device (optionally as a DNS account): the verdict the server gives, every
/// check in the order queries meet them and what each does with the domain,
/// and the latest logged blocks of the domain with their reasons.
pub async fn explain_blocking(
    State(state): State<AppState>,
    Query(input): Query<ExplainInput>,
) -> Response {
    match tester_identity(&state, input.account.as_deref()) {
        Ok(identity) => {
            daygle_dns_policy::identity::scope(identity, explain_blocking_as(state, input)).await
        }
        Err(response) => response,
    }
}

async fn explain_blocking_as(state: AppState, input: ExplainInput) -> Response {
    use daygle_dns_policy::{source, Action, Check};
    let domain = daygle_dns_core::config::normalize_query_name(&input.domain);
    if domain.is_empty() || domain.contains(char::is_whitespace) {
        return error_response(StatusCode::BAD_REQUEST, "domain must be a domain name");
    }
    let typed = input.client.trim();
    let labels = crate::devices::labels(&state, std::time::Duration::from_secs(7 * 86_400)).await;
    let client: IpAddr = match typed.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical(),
        Err(_) => match labels
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(typed))
            .and_then(|(address, _)| address.parse::<IpAddr>().ok())
        {
            Some(ip) => ip,
            None => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("'{typed}' is not an IP address or a known device name"),
                )
            }
        },
    };
    let client_name = labels.get(&client.to_string()).cloned();
    let qtype = input
        .qtype
        .as_deref()
        .map(|t| t.trim().to_ascii_uppercase())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "A".to_string());
    let listener: Option<&'static str> = match input
        .listener
        .as_deref()
        .map(|l| l.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("dot") => Some("dot"),
        Some("doh") => Some("doh"),
        Some("doq") => Some("doq"),
        _ => None,
    };

    let policy = state.policy.load_full();
    let groups = state.advanced_blocking.load_full();
    let rpz = state.rpz.as_ref().map(|r| r.set().load_full());

    // Every check, in the order a query meets them.
    let mut checks = policy.explain(client, &domain, &qtype, listener).await;
    checks.extend(groups.explain(client, &domain, listener));
    let rpz_hit = rpz.as_ref().and_then(|r| r.check_query(client, &domain));
    if rpz.as_ref().is_some_and(|r| !r.is_empty()) {
        checks.push(match &rpz_hit {
            Some(hit) => {
                let passthru = matches!(
                    hit.action,
                    daygle_dns_authoritative::rpz::RpzAction::Passthru
                );
                Check {
                    source: source::RPZ,
                    result: if passthru { "allow" } else { "block" },
                    detail: format!(
                        "Response policy zone '{}': {} ({})",
                        hit.zone,
                        hit.trigger,
                        hit.action.label()
                    ),
                    matched: Some(hit.zone.clone()),
                    group: None,
                    action: (!passthru).then_some(hit.action.label()),
                }
            }
            None => Check {
                source: source::RPZ,
                result: "none",
                detail: "No response policy zone matches the name or the device".to_string(),
                matched: None,
                group: None,
                action: None,
            },
        });
    }
    let (group_safe, group_youtube, _) = groups.safe_search(client, listener);
    let safe_target = daygle_dns_policy::safe_search::safe_target(
        &domain,
        policy.safe_search() || group_safe,
        policy.youtube_restricted() || group_youtube,
    );
    if let Some(target) = safe_target {
        checks.push(Check {
            source: source::SAFE_SEARCH,
            result: "rewrite",
            detail: format!(
                "Answered with {target} (Safe Search or YouTube Restricted Mode), not blocked"
            ),
            matched: Some(target.to_string()),
            group: None,
            action: None,
        });
    }

    // The verdict, decided as the server decides it.
    let decision = policy.evaluate_on(client, &domain, &qtype, listener).await;
    let allowlisted = policy.is_allowlisted(&domain);
    let verdict = if decision.action != Action::Allow {
        Some((
            decision.source,
            decision.group.clone(),
            decision.matched.clone(),
            decision.reason.clone(),
            decision.action.as_str(),
        ))
    } else if allowlisted {
        None
    } else if let Some(d) = groups.evaluate(client, &domain, listener) {
        Some((d.source, d.group, d.matched, d.reason, d.action.as_str()))
    } else {
        rpz_hit
            .filter(|h| !matches!(h.action, daygle_dns_authoritative::rpz::RpzAction::Passthru))
            .map(|h| {
                (
                    source::RPZ,
                    None,
                    Some(h.zone.clone()),
                    format!("response policy zone {}: {}", h.zone, h.trigger),
                    h.action.label(),
                )
            })
    };
    let verdict = match verdict {
        Some((source, group, matched, reason, action)) => serde_json::json!({
            "blocked": true,
            "source": source,
            "group": group,
            "matched": matched,
            "reason": reason,
            "action": action,
        }),
        None => serde_json::json!({
            "blocked": false,
            "source": if allowlisted { Some(source::ALLOWLIST) } else { None },
            "reason": if allowlisted {
                decision.reason
            } else if safe_target.is_some() {
                "nothing blocks it; Safe Search answers it with its safe address".to_string()
            } else {
                "nothing blocks it".to_string()
            },
        }),
    };

    // The latest blocks of this domain in the query log, with their
    // reasons: what happened, including checks made on the answer (CNAME
    // inspection, response policy zone answer triggers).
    let recent = run_blocking({
        let (store, domain) = (state.catalog.store().clone(), domain.clone());
        move || store.recent_blocks(&domain, 10).unwrap_or_default()
    })
    .await;

    Json(serde_json::json!({
        "domain": domain,
        "client": client.to_string(),
        "client_name": client_name,
        "qtype": qtype,
        "listener": listener,
        "verdict": verdict,
        "checks": checks,
        "recent": recent,
    }))
    .into_response()
}

// ---- DNSSEC -------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SignZoneBody {
    /// Prove non-existence with NSEC3 (`true`) or NSEC (`false`); absent
    /// keeps the zone's current choice.
    nsec3: Option<bool>,
}

pub async fn sign_zone(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<SignZoneBody>>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = require_zone(state.catalog.store(), &id) {
            return response;
        }
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &id) {
            return response;
        }
        let nsec3 = body.and_then(|Json(b)| b.nsec3);
        let check = version::guard_pair(&headers, By::First, zone_version);
        match state.catalog.sign_zone_with(&id, nsec3, &check) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

pub async fn unsign_zone(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    run_blocking(move || {
        if let Some(response) = require_zone(state.catalog.store(), &id) {
            return response;
        }
        if let Some(response) = reject_secondary_mutation(state.catalog.store(), &id) {
            return response;
        }
        let check = version::guard_pair(&headers, By::First, zone_version);
        match state.catalog.unsign_zone(&id, &check) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

// ---- Split horizon ------------------------------------------------------

/// The named networks (Settings -> Networks) and the split-horizon entries,
/// with the version of their order, which moving one takes as `If-Match`.
pub async fn get_split_horizon(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let networks: Vec<serde_json::Value> = state
            .config
            .load()
            .all_networks()
            .into_iter()
            .map(|n| serde_json::json!({ "id": n.name, "name": n.name, "cidrs": n.cidrs }))
            .collect();
        let entries = match state.catalog.store().list_split_horizon_entries() {
            Ok(e) => e,
            Err(e) => return map_err(e),
        };
        let order: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
        let body = serde_json::json!({ "networks": networks, "entries": entries });
        version::tagged(Json(body).into_response(), &order)
    })
    .await
}

/// Add a named network, or change the addresses of one (matched by name).
/// The older form of `POST /api/networks`, kept for API clients.
pub async fn upsert_split_horizon_network(
    State(state): State<AppState>,
    Json(input): Json<SplitHorizonNetworkInput>,
) -> Response {
    let existing = state
        .config
        .load()
        .networks
        .iter()
        .find(|n| n.name.eq_ignore_ascii_case(input.name.trim()))
        .cloned();
    crate::networks::save_network(
        State(state),
        HeaderMap::new(),
        Json(crate::networks::NetworkInput {
            original_name: existing.as_ref().map(|n| n.name.clone()),
            name: input.name,
            cidrs: input.cidrs,
            description: existing.map(|n| n.description).unwrap_or_default(),
        }),
    )
    .await
}

/// Delete an unused named network (older form of `DELETE /api/networks`).
pub async fn delete_split_horizon_network(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    crate::networks::delete_network(State(state), Path(name), headers).await
}

/// Reject a split-horizon entry naming a network that does not exist (it
/// would never match).
fn check_entry_networks(state: &AppState, input: &SplitHorizonEntryInput) -> Option<Response> {
    state
        .config
        .load()
        .resolve_networks(&input.networks)
        .err()
        .map(|e| error_response(StatusCode::BAD_REQUEST, e))
}

/// Create a split-horizon entry (appended after existing entries for the
/// same domain; first match wins).
pub async fn create_split_horizon_entry(
    State(state): State<AppState>,
    Json(input): Json<SplitHorizonEntryInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = check_entry_networks(&state, &input) {
            return response;
        }
        match state.catalog.store().create_split_horizon_entry(&input) {
            Ok(entry) => {
                let _ = state.catalog.reload();
                (StatusCode::CREATED, Json(entry)).into_response()
            }
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `GET /api/split-horizon/entries/{id}` - one entry, with the version `PUT`
/// takes as `If-Match`.
pub async fn get_split_horizon_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    run_blocking(
        move || match state.catalog.store().get_split_horizon_entry(&id) {
            Ok(Some(entry)) => {
                version::tagged(Json(&entry).into_response(), &entry_version(&entry))
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "entry not found"),
            Err(e) => map_err(e),
        },
    )
    .await
}

/// What an entry's version is made of: answering a query with it, or moving
/// it, makes no new one.
fn entry_version(entry: &SplitHorizonEntry) -> SplitHorizonEntry {
    SplitHorizonEntry {
        position: 0,
        last_modified_at: None,
        last_used_at: None,
        ..entry.clone()
    }
}

pub async fn update_split_horizon_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<SplitHorizonEntryInput>,
) -> Response {
    run_blocking(move || {
        if let Some(response) = check_entry_networks(&state, &input) {
            return response;
        }
        let check = version::guard(&headers, entry_version);
        match state
            .catalog
            .store()
            .update_split_horizon_entry(&id, &input, &check)
        {
            Ok(Some(entry)) => {
                let _ = state.catalog.reload();
                version::tagged(Json(&entry).into_response(), &entry_version(&entry))
            }
            Ok(None) => error_response(StatusCode::NOT_FOUND, "entry not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

pub async fn delete_split_horizon_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    run_blocking(move || {
        let check = version::guard(&headers, entry_version);
        match state
            .catalog
            .store()
            .delete_split_horizon_entry(&id, &check)
        {
            Ok(true) => {
                let _ = state.catalog.reload();
                StatusCode::NO_CONTENT.into_response()
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "entry not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// Body for `POST /api/split-horizon/entries/{id}/move`.
#[derive(Deserialize)]
pub struct MoveSplitHorizonEntryInput {
    direction: MoveDirection,
}

/// Move an entry one position up or down within its domain's ordering.
/// Returns `{"moved": true}` when the entry was swapped, `{"moved": false}`
/// when it is already at the edge, and 404 when the entry does not exist.
pub async fn move_split_horizon_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<MoveSplitHorizonEntryInput>,
) -> Response {
    run_blocking(move || {
        let check = version::guard(&headers, Vec::clone);
        match state
            .catalog
            .store()
            .move_split_horizon_entry(&id, input.direction, &check)
        {
            Ok(MoveResult::Moved) => {
                let _ = state.catalog.reload();
                Json(serde_json::json!({ "moved": true })).into_response()
            }
            Ok(MoveResult::AtBoundary) => {
                Json(serde_json::json!({ "moved": false })).into_response()
            }
            Ok(MoveResult::NotFound) => error_response(StatusCode::NOT_FOUND, "entry not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

// ---- Cache --------------------------------------------------------------

/// Current recursive cache configuration and runtime counters.
pub async fn cache_status(State(state): State<AppState>) -> Response {
    let resolver = state.resolver.load_full();
    let metrics = state.metrics.snapshot();
    Json(serde_json::json!({
        "enabled": resolver.is_some(),
        // "recursive" or "forwarding": recursive mode cannot flush one name
        // from the recursor's own cache.
        "mode": resolver.as_ref().map(|r| r.mode()),
        "capacity": resolver.as_ref().map(|r| r.cache_size()).unwrap_or(0),
        "tracked_names": resolver.as_ref().map(|r| r.tracked_names()).unwrap_or(0),
        "hits": metrics.cache_hits,
        "misses": metrics.cache_misses,
        "prefetch_enabled": state.config.load().recursive.prefetch_enabled,
        "serve_stale_secs": state.config.load().recursive.serve_stale_secs,
    }))
    .into_response()
}

/// `GET /api/resolver` - the resolver dashboard: how lookups were routed
/// and how they ended, a latency histogram, the DNSSEC share and the
/// outbound connections by transport (counters since the server started).
pub async fn resolver_stats(State(state): State<AppState>) -> Response {
    let config = state.config.load_full();
    let resolver = state.resolver.load_full();
    let metrics = &state.metrics;
    let local_root = state.local_root.status();
    Json(serde_json::json!({
        "enabled": resolver.is_some(),
        "mode": resolver.as_ref().map(|r| r.mode()),
        "dnssec_validation": config.recursive.dnssec_validate,
        "opportunistic_encryption": resolver
            .as_ref()
            .is_some_and(|r| r.opportunistic_encryption()),
        "local_root": {
            "enabled": local_root.enabled,
            "serving": local_root.serving,
            "serial": local_root.serial,
        },
        "client_policies": config
            .recursive
            .client_policies
            .iter()
            .filter(|p| p.enabled)
            .count(),
        "conditional_zones": config.recursive.conditional_zones.len(),
        "stub_zones": config.authoritative.stub_zones.len(),
        "queries": metrics.get(&metrics.recursive),
        "dnssec_validated": metrics.get(&metrics.dnssec_validated),
        "stats": metrics.resolver.snapshot(),
    }))
    .into_response()
}

/// `GET /api/local-root` - the local root zone (RFC 8806): whether it is
/// enabled and served, its serial and size, and the last refresh outcome.
pub async fn local_root_status(State(state): State<AppState>) -> Response {
    Json(state.local_root.status()).into_response()
}

/// `POST /api/local-root/refresh` - check the sources for a newer root zone
/// now instead of waiting for the SOA refresh interval.
pub async fn local_root_refresh(State(state): State<AppState>) -> Response {
    if !state.config.load_full().recursive.local_root.enabled {
        return error_response(StatusCode::CONFLICT, "the local root zone is not enabled");
    }
    state.local_root.refresh_now();
    StatusCode::ACCEPTED.into_response()
}

/// `GET /api/trust-anchors` - the root trust anchors kept current by RFC
/// 5011 updates: each root key-signing key, its state and hold-down, and
/// the last refresh of the root DNSKEY RRset.
pub async fn trust_anchors_status() -> Response {
    match daygle_dns_recursive::trust_anchors::manager() {
        Some(manager) => Json(manager.status()).into_response(),
        None => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "root trust anchor updates are not running",
        ),
    }
}

/// `POST /api/trust-anchors/refresh` - check the root DNSKEY RRset now
/// instead of at the next scheduled refresh.
pub async fn trust_anchors_refresh() -> Response {
    let Some(manager) = daygle_dns_recursive::trust_anchors::manager() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "root trust anchor updates are not running",
        );
    };
    if !manager.status().enabled {
        return error_response(
            StatusCode::CONFLICT,
            "root trust anchor updates are off (they need DNSSEC validation and recursive.trust_anchor_updates)",
        );
    }
    manager.refresh_now();
    StatusCode::ACCEPTED.into_response()
}

/// `POST /api/cache/flush` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlushNameInput {
    pub name: String,
    /// One record type (`"A"`, `"AAAA"`, ...); omitted flushes the common
    /// types.
    #[serde(default, rename = "type")]
    pub record_type: Option<String>,
}

/// `POST /api/resolver/lookup` request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverLookupInput {
    pub name: String,
    /// The record type to ask for; `A` when omitted.
    #[serde(default, rename = "type")]
    pub record_type: Option<String>,
    /// Start from empty caches (the default), so every step is taken and
    /// traced as for a name never seen before.
    #[serde(default = "default_true")]
    pub fresh: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /api/resolver/lookup` - resolve one name the way client queries
/// are resolved (without filtering) and report the route, the answer or
/// the reason it failed, and every query sent upstream on the way.
pub async fn resolver_lookup(
    State(state): State<AppState>,
    axum::Json(input): axum::Json<ResolverLookupInput>,
) -> Response {
    let Some(resolver) = state.resolver.load_full() else {
        return error_response(
            StatusCode::CONFLICT,
            "recursion is disabled, so this server does not resolve other names",
        );
    };
    let name = input.name.trim();
    if name.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "name is required");
    }
    let record_type = input
        .record_type
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("A");
    let diagnosis = match resolver.diagnose(name, record_type, input.fresh).await {
        Ok(d) => d,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let millis = |d: std::time::Duration| (d.as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    Json(serde_json::json!({
        "name": diagnosis.name,
        "type": diagnosis.record_type,
        "route": diagnosis.route,
        "fresh": diagnosis.fresh,
        "rcode": diagnosis.rcode,
        "answers": diagnosis.answers.iter().map(|r| serde_json::json!({
            "name": r.name,
            "type": r.record_type,
            "ttl": r.ttl,
            "data": r.data,
            "dnssec": r.dnssec,
        })).collect::<Vec<_>>(),
        "negative_zone": diagnosis.negative_zone,
        "error": diagnosis.error,
        "elapsed_ms": millis(diagnosis.elapsed),
        "dnssec_validation": diagnosis.dnssec_validation,
        "trace": diagnosis.trace.iter().map(|s| serde_json::json!({
            "server": s.server.to_string(),
            "name": s.name,
            "type": s.record_type,
            "rcode": s.rcode,
            "outcome": s.outcome,
            "elapsed_ms": millis(s.elapsed),
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// `POST /api/cache/flush` - remove one name from the resolver caches.
/// `complete` is false when recursive mode still holds its own copy (the
/// recursor has no per-entry removal; flush the whole cache for that).
pub async fn flush_cache_name(
    State(state): State<AppState>,
    axum::Json(input): axum::Json<FlushNameInput>,
) -> Response {
    let Some(resolver) = state.resolver.load_full() else {
        return error_response(
            StatusCode::CONFLICT,
            "recursion is disabled, so there is no cache",
        );
    };
    if input.name.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "name is required");
    }
    let record_type = input
        .record_type
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    match resolver.flush_name(&input.name, record_type) {
        Ok(complete) => Json(serde_json::json!({
            "name": input.name.trim(),
            "complete": complete,
        }))
        .into_response(),
        Err(e) => error_response(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn clear_cache(State(state): State<AppState>) -> Response {
    if let Some(resolver) = state.resolver.load_full() {
        resolver.clear_cache();
    }
    StatusCode::NO_CONTENT.into_response()
}

// ---- Auth ----------------------------------------------------------------

/// Login request body.
#[derive(Deserialize)]
pub struct LoginInput {
    username: String,
    password: String,
    /// The authenticator app's code (or a recovery code) for an account
    /// with two-factor login.
    #[serde(default)]
    code: String,
}

/// `POST /api/auth/login` - verify username/password against the console
/// accounts in the database and return a session token. Always open
/// (unauthenticated by definition).
pub async fn auth_login(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    secure: Option<axum::Extension<crate::SecureTransport>>,
    axum::Json(input): axum::Json<LoginInput>,
) -> Response {
    let client_ip = client_ip_of(connect_info);
    let throttled = move |state: &AppState| throttled_response(state, client_ip);
    if let Some(resp) = throttled(&state) {
        return resp;
    }
    if input.username.len() > 256 || input.password.len() > MAX_PASSWORD_LEN {
        return error_response(StatusCode::UNAUTHORIZED, "invalid username or password");
    }
    let revision = state
        .sessions
        .credential_revision
        .load(std::sync::atomic::Ordering::SeqCst);
    let store = state.catalog.store().clone();
    let username = input.username.trim().to_owned();
    let user = match run_blocking(move || store.get_console_user(&username)).await {
        Ok(user) => user,
        Err(e) => return map_err(e),
    };

    // Constant-ish response time: verify against a dummy hash when the user
    // does not exist (or is disabled, which is not disclosed) so timing
    // cannot enumerate accounts.
    // Same iteration count as a freshly hashed password, so a missing user
    // costs as much as a real one.
    let dummy_hash = format!(
        "pbkdf2-sha256${}$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        daygle_dns_core::auth::DEFAULT_PBKDF2_ITERATIONS
    );
    let stored_hash = match user.as_ref() {
        Some(u) if u.enabled => Some(u.password_hash.clone()),
        _ => None,
    };
    // Check the throttle again once this attempt has its PBKDF2 slot. Many
    // concurrent attempts all pass the check above before any of them has
    // failed; they queue for the slots, so re-checking here bounds a burst
    // to the permits in flight instead of letting every queued guess run.
    // The slot is held until this attempt's outcome is recorded below.
    let _permit = password_permit().await;
    if let Some(resp) = throttled(&state) {
        return resp;
    }
    let password = input.password.clone();
    // A hash made with fewer iterations than today's default (an account
    // from an earlier version) is re-hashed while the password is in hand,
    // in the same job and under the same slot: the new hash is only written
    // once the whole login succeeds, below.
    let (ok, upgraded_hash) = run_password_job(move || match stored_hash {
        Some(hash) => {
            let ok = daygle_dns_core::auth::verify_password(&password, &hash);
            let upgraded = (ok && daygle_dns_core::auth::needs_rehash(&hash))
                .then(|| daygle_dns_core::auth::hash_password(&password));
            (ok, upgraded)
        }
        None => {
            let _ = daygle_dns_core::auth::verify_password(&password, &dummy_hash);
            (false, None)
        }
    })
    .await;

    if !ok {
        if let Some(ip) = client_ip {
            state.login_throttle.record_failure(ip);
        }
        state.logs.push(
            daygle_dns_core::LogLevel::Warn,
            "api",
            format!(
                "failed login attempt for user '{}'{}",
                log_safe(&input.username),
                client_ip
                    .map(|ip| format!(" from {ip}"))
                    .unwrap_or_default()
            ),
        );
        run_blocking(move || {
            crate::audit::record_sign_in(
                &state,
                "/auth/login",
                input.username.trim(),
                client_ip,
                "Failed sign-in",
                401,
            );
        })
        .await;
        return error_response(StatusCode::UNAUTHORIZED, "invalid username or password");
    }
    let user = user.expect("checked above");
    // Credential changes may wait for password-work slots, so release ours
    // before acquiring the credential lock.
    drop(_permit);
    let guard = state.sessions.credential_write.clone().lock_owned().await;
    run_blocking(move || {
        let _credential = guard;
        if let Some(resp) = throttled(&state) {
            return resp;
        }
        match state
            .sessions
            .login_snapshot_valid(revision, &user, state.catalog.store())
        {
            Ok(true) => {}
            Ok(false) => {
                return error_response(StatusCode::UNAUTHORIZED, "invalid username or password")
            }
            Err(e) => return map_err(e),
        }

        // Two-factor login: the password was right, now the code. A wrong code
        // counts as a failed login, and the throttle is only cleared once both
        // pass, so codes cannot be guessed at full speed.
        if let Err(response) = check_two_factor(&state, &user.username, &input.code, client_ip) {
            if !input.code.trim().is_empty() {
                crate::audit::record_sign_in(
                    &state,
                    "/auth/login",
                    &user.username,
                    client_ip,
                    "Failed sign-in (wrong two-factor code)",
                    401,
                );
            }
            return response;
        }
        if let Some(ip) = client_ip {
            state.login_throttle.clear(ip);
        }
        if let Some(new_hash) = upgraded_hash {
            // Still under `credential_write`, and conditional on the hash this
            // login verified: a concurrent password change is never undone. A
            // failure only leaves the old (still valid) hash in place.
            match state.catalog.store().upgrade_console_user_password(
                &user.username,
                &user.password_hash,
                &new_hash,
            ) {
                Ok(true) => state.logs.push(
                    daygle_dns_core::LogLevel::Info,
                    "api",
                    format!(
                        "upgraded the password hash of user '{}' to {} PBKDF2 iterations",
                        user.username,
                        daygle_dns_core::auth::DEFAULT_PBKDF2_ITERATIONS
                    ),
                ),
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    "cannot upgrade the password hash of user '{}': {e}",
                    user.username
                ),
            }
        }
        if let Err(e) = state
            .catalog
            .store()
            .touch_console_user_login(&user.username)
        {
            return map_err(e);
        }

        let ttl = Duration::from_secs(state.config.load().api.session_ttl_secs.max(60));
        let token = state.sessions.create(&user.username, user.role, ttl);
        crate::audit::record_sign_in(
            &state,
            "/auth/login",
            &user.username,
            client_ip,
            "Signed in",
            200,
        );
        state.logs.push(
            daygle_dns_core::LogLevel::Info,
            "api",
            format!("user '{}' logged in", user.username),
        );
        let body = Json(serde_json::json!({
            "token": token,
            "username": user.username,
            "role": user.role.as_str(),
            "expires_in_secs": ttl.as_secs(),
        }))
        .into_response();
        with_session_cookie(body, Some(&token), ttl, secure.is_some())
    })
    .await
}

#[derive(Deserialize)]
pub struct AuditQueryParams {
    before_id: Option<i64>,
    user: Option<String>,
    q: Option<String>,
    limit: Option<u32>,
}

/// `GET /api/audit` (admin) - the audit log, newest first.
pub async fn audit_log(
    State(state): State<AppState>,
    Query(params): Query<AuditQueryParams>,
) -> Response {
    run_blocking(move || {
        let query = daygle_dns_authoritative::store::AuditQuery {
            before_id: params.before_id,
            username: params.user,
            text: params.q,
            limit: params.limit.unwrap_or(100),
        };
        match state.catalog.store().search_audit_log(&query) {
            Ok(entries) => Json(entries).into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `POST /api/auth/logout` - revoke the presented session token.
pub async fn auth_logout(
    State(state): State<AppState>,
    secure: Option<axum::Extension<crate::SecureTransport>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let guard = state.sessions.credential_write.clone().lock_owned().await;
    run_blocking(move || {
        let _credential = guard;
        let token = bearer_token(&headers).unwrap_or_default();
        if let Err(e) = state.sessions.revoke(&token) {
            return map_err(e);
        }
        with_session_cookie(
            StatusCode::NO_CONTENT.into_response(),
            None,
            Duration::ZERO,
            secure.is_some(),
        )
    })
    .await
}

/// `GET /api/auth/me` - identity of the presented session, with the
/// account's display preferences and the server's display defaults.
/// `preferences` is null for accounts defined in the config file, which
/// have nowhere to store them.
pub async fn auth_me(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    run_blocking(move || {
        let token = bearer_token(&headers).unwrap_or_default();
        match state.sessions.authenticate(&token) {
            Some(session) => {
                let preferences = state
                    .catalog
                    .store()
                    .get_console_user(&session.username)
                    .ok()
                    .flatten()
                    .map(|u| u.preferences);
                Json(serde_json::json!({
                    "username": session.username,
                    "role": session.role.as_str(),
                    "expires_at_secs": session
                        .expires_at
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    "preferences": preferences,
                    "display_defaults": state.config.load().display,
                    // Signed in with a personal API token rather than a login.
                    "api_token": session.api_token.is_some(),
                }))
                .into_response()
            }
            None => error_response(StatusCode::UNAUTHORIZED, "not authenticated"),
        }
    })
    .await
}

/// `GET /api/auth/preferences` - the signed-in user's own display
/// preferences, with the version `PUT` takes as `If-Match`.
pub async fn auth_preferences(State(state): State<AppState>, headers: HeaderMap) -> Response {
    run_blocking(move || {
        let token = bearer_token(&headers).unwrap_or_default();
        let Some(session) = state.sessions.verify(&token) else {
            return error_response(StatusCode::UNAUTHORIZED, "not authenticated");
        };
        match state.catalog.store().get_console_user(&session.username) {
            Ok(Some(user)) => preferences_response(&user.preferences),
            Ok(None) => no_stored_preferences(),
            Err(e) => map_err(e),
        }
    })
    .await
}

fn preferences_response(preferences: &daygle_dns_core::config::DisplaySettings) -> Response {
    let body = serde_json::json!({ "preferences": preferences });
    version::tagged(Json(body).into_response(), preferences)
}

fn no_stored_preferences() -> Response {
    error_response(
        StatusCode::CONFLICT,
        "accounts defined in the configuration file cannot store preferences",
    )
}

/// `PUT /api/auth/preferences` - the signed-in user sets their own date,
/// time and theme display preferences. An empty field means "use the server default".
/// Available to `viewer` accounts too (it only affects their own view).
pub async fn auth_set_preferences(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<daygle_dns_core::config::DisplaySettings>,
) -> Response {
    run_blocking(move || {
        let token = bearer_token(&headers).unwrap_or_default();
        let Some(session) = state.sessions.verify(&token) else {
            return error_response(StatusCode::UNAUTHORIZED, "not authenticated");
        };
        let preferences = daygle_dns_core::config::DisplaySettings {
            time_zone: input.time_zone.trim().to_string(),
            date_format: input.date_format.trim().to_string(),
            time_format: input.time_format.trim().to_string(),
            theme: input.theme.trim().to_string(),
        };
        let store = state.catalog.store();
        match store.get_console_user(&session.username) {
            Ok(Some(_)) => {}
            Ok(None) => return no_stored_preferences(),
            Err(e) => return map_err(e),
        }
        let check = version::guard(&headers, Clone::clone);
        match store.set_console_user_preferences(&session.username, &preferences, &check) {
            Ok(()) => preferences_response(&preferences),
            Err(e) => map_err(e),
        }
    })
    .await
}

// ---- Table columns -------------------------------------------------------

/// The named setting holding one user's hidden table columns.
fn columns_key(username: &str) -> String {
    format!("console_columns:{username}")
}

/// Hidden columns, by table.
type HiddenColumns = std::collections::BTreeMap<String, Vec<String>>;

/// Body of `PUT /api/auth/columns`.
#[derive(Deserialize)]
pub struct ColumnsInput {
    /// The table, e.g. `query-log`.
    table: String,
    /// The columns hidden in it; empty shows them all again.
    hidden: Vec<String>,
}

/// Whether `text` is a short id of lowercase letters, digits, `-` and `_`.
fn column_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// `GET /api/auth/columns` - the signed-in user's hidden table columns.
pub async fn auth_columns(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    run_blocking(move || {
        let token = bearer_token(&headers).unwrap_or_default();
        let Some(session) = state.sessions.verify(&token) else {
            return error_response(StatusCode::UNAUTHORIZED, "not authenticated");
        };
        match state
            .catalog
            .store()
            .get_named_setting::<HiddenColumns>(&columns_key(&session.username))
        {
            Ok(columns) => columns_response(&columns.unwrap_or_default()),
            Err(e) => map_err(e),
        }
    })
    .await
}

fn columns_response(columns: &HiddenColumns) -> Response {
    let body = serde_json::json!({ "columns": columns });
    version::tagged(Json(body).into_response(), columns)
}

/// `PUT /api/auth/columns` - the signed-in user hides columns of one table
/// (their own view only, so read-only accounts may too).
pub async fn auth_set_columns(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<ColumnsInput>,
) -> Response {
    run_blocking(move || {
        let token = bearer_token(&headers).unwrap_or_default();
        let Some(session) = state.sessions.verify(&token) else {
            return error_response(StatusCode::UNAUTHORIZED, "not authenticated");
        };
        if !column_id(&input.table)
            || input.hidden.len() > 50
            || !input.hidden.iter().all(|c| column_id(c))
        {
            return error_response(StatusCode::BAD_REQUEST, "invalid table or column name");
        }
        let mut hidden = input.hidden;
        hidden.sort();
        hidden.dedup();
        let saved = state.catalog.store().update_named_setting(
            &columns_key(&session.username),
            |columns: &mut HiddenColumns| {
                if !version::matches(&headers, columns) {
                    return Err(daygle_dns_core::error::DaygleError::Changed(
                        "the hidden columns".to_string(),
                    ));
                }
                if hidden.is_empty() {
                    columns.remove(&input.table);
                } else {
                    if columns.len() >= 100 && !columns.contains_key(&input.table) {
                        return Err(daygle_dns_core::error::DaygleError::Config(
                            "too many tables".to_string(),
                        ));
                    }
                    columns.insert(input.table, hidden);
                }
                Ok(())
            },
        );
        match saved {
            Ok(columns) => columns_response(&columns),
            Err(e) => map_err(e),
        }
    })
    .await
}

// ---- Self-service password change ---------------------------------------

/// Body of `POST /api/auth/password`.
#[derive(Deserialize)]
pub struct ChangePasswordInput {
    current_password: String,
    new_password: String,
}

/// `POST /api/auth/password` - the signed-in user rotates their own password.
///
/// Requires the current password. Every other session of the account is
/// revoked; the session that performed the change stays signed in.
/// Available to `viewer` accounts too (it is their own credential).
pub async fn auth_change_password(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<ChangePasswordInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let token = bearer_token(&headers).unwrap_or_default();
    let session = match state.sessions.verify(&token) {
        Some(s) => s,
        None => return error_response(StatusCode::UNAUTHORIZED, "not authenticated"),
    };
    let store = state.catalog.store();
    let user = match store.get_console_user(&session.username) {
        Ok(u) => u,
        Err(e) => return map_err(e),
    };
    let Some(user) = user else {
        return error_response(StatusCode::NOT_FOUND, "account no longer exists");
    };
    if !user.enabled {
        return error_response(StatusCode::FORBIDDEN, "account is disabled");
    }
    if let Err(r) = confirm_password(
        &state,
        client_ip_of(connect_info),
        &user,
        &input.current_password,
        "a password change",
        "current password is incorrect",
    )
    .await
    {
        return r;
    }
    if input.new_password.chars().count() < 8 || input.new_password.len() > MAX_PASSWORD_LEN {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("new password must be 8-{MAX_PASSWORD_LEN} characters"),
        );
    }
    if input.new_password == input.current_password {
        return error_response(
            StatusCode::BAD_REQUEST,
            "new password must differ from the current password",
        );
    }

    let new_hash = hash_password(&input.new_password).await;
    // Revoke first: a database failure must not leave old sessions valid
    // after the password has changed, including after a restart.
    if let Err(e) = state.sessions.revoke_user_except(&session.username, &token) {
        return map_err(e);
    }
    if let Err(e) = store.set_console_user_password(&session.username, &new_hash) {
        return map_err(e);
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!("user '{}' changed their password", session.username),
    );
    StatusCode::NO_CONTENT.into_response()
}

// ---- Two-factor login -----------------------------------------------------

/// `401` asking for (another) two-factor code: `two_factor: true` tells the
/// console to show the code field.
fn two_factor_required(message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": message, "two_factor": true })),
    )
        .into_response()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// For an account with two-factor login, check `code` (from the
/// authenticator app, or a recovery code, which is then used up). Accounts
/// without it pass.
#[allow(clippy::result_large_err)]
fn check_two_factor(
    state: &AppState,
    username: &str,
    code: &str,
    client_ip: Option<IpAddr>,
) -> Result<(), Response> {
    let store = state.catalog.store();
    let two_factor = store
        .get_two_factor(username)
        .map_err(map_err)?
        .filter(|t| !t.secret.is_empty());
    let Some(two_factor) = two_factor else {
        return Ok(());
    };
    let code = code.trim();
    if code.is_empty() {
        return Err(two_factor_required(
            "enter the code from your authenticator app",
        ));
    }
    let recovery = daygle_dns_core::totp::is_recovery_code(code);
    let accepted = if recovery {
        store.use_two_factor_recovery_code(
            username,
            &daygle_dns_core::totp::hash_recovery_code(code),
        )
    } else {
        match daygle_dns_core::totp::verify(
            &two_factor.secret,
            code,
            unix_now(),
            two_factor.last_step,
        ) {
            Some(step) => store.use_two_factor_step(username, step),
            None => Ok(false),
        }
    }
    .map_err(map_err)?;
    let from = client_ip
        .map(|ip| format!(" from {ip}"))
        .unwrap_or_default();
    if !accepted {
        if let Some(ip) = client_ip {
            state.login_throttle.record_failure(ip);
        }
        state.logs.push(
            daygle_dns_core::LogLevel::Warn,
            "api",
            format!("wrong two-factor code for user '{username}'{from}"),
        );
        return Err(two_factor_required(
            "that code is not right, or was already used",
        ));
    }
    if recovery {
        let left = store
            .get_two_factor(username)
            .ok()
            .flatten()
            .map_or(0, |t| t.recovery_hashes.len());
        state.logs.push(
            daygle_dns_core::LogLevel::Warn,
            "api",
            format!("user '{username}' signed in with a recovery code{from} ({left} left)"),
        );
    }
    Ok(())
}

/// The signed-in account (a login session, not an API token), for the
/// self-service credential endpoints.
#[allow(clippy::result_large_err)]
fn session_user(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<daygle_dns_authoritative::store::ConsoleUser, Response> {
    let token = bearer_token(headers).unwrap_or_default();
    let session = state.sessions.verify(&token).ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "this needs a signed-in console account (not an API token)",
        )
    })?;
    match state.catalog.store().get_console_user(&session.username) {
        Ok(Some(user)) if user.enabled => Ok(user),
        Ok(Some(_)) => Err(error_response(StatusCode::FORBIDDEN, "account is disabled")),
        Ok(None) => Err(error_response(
            StatusCode::NOT_FOUND,
            "account no longer exists",
        )),
        Err(e) => Err(map_err(e)),
    }
}

/// Build a recursive resolver from `resolved` (a config with its network
/// names resolved) on the blocking pool: a stub zone naming its servers by
/// host name is resolved with a blocking system lookup.
pub(crate) async fn build_resolver(
    state: &AppState,
    resolved: &daygle_dns_core::config::DaygleConfig,
) -> daygle_dns_core::error::Result<daygle_dns_recursive::RecursiveResolver> {
    let mut settings = resolved.recursive.clone();
    settings.client_timeout_ms = resolved.server.client_timeout_ms;
    let stub_zones = resolved.authoritative.stub_zones.clone();
    let metrics = state.metrics.clone();
    let local_root = state.local_root.clone();
    tokio::task::spawn_blocking(move || {
        daygle_dns_recursive::RecursiveResolver::build(
            &settings,
            metrics,
            &stub_zones,
            Some(local_root),
        )
    })
    .await
    .map_err(|e| {
        daygle_dns_core::error::DaygleError::Internal(format!("resolver build task failed: {e}"))
    })?
}

/// `429` with `Retry-After` when `client_ip` is locked out by the failed
/// login throttle, else `None`.
fn throttled_response(state: &AppState, client_ip: Option<IpAddr>) -> Option<Response> {
    let retry = client_ip.and_then(|ip| state.login_throttle.retry_after(ip))?;
    let mut resp = error_response(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed login attempts; try again later",
    );
    if let Ok(value) = header::HeaderValue::from_str(&retry.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, value);
    }
    Some(resp)
}

/// The client address of a request (canonical, so IPv4-mapped IPv6 counts
/// as the IPv4 address it carries).
fn client_ip_of(
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
) -> Option<IpAddr> {
    connect_info.map(|axum::Extension(info)| info.0.ip().to_canonical())
}

/// Re-check a signed-in account's password (before a password or
/// two-factor change). A wrong password counts as a failed login for
/// `client_ip`, so a stolen session cannot be used to guess the password
/// at full speed; like a login, the throttle is re-checked once the
/// attempt holds its PBKDF2 slot. `what` names the change for the log.
#[allow(clippy::result_large_err)]
async fn confirm_password(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &daygle_dns_authoritative::store::ConsoleUser,
    password: &str,
    what: &str,
    wrong: &str,
) -> Result<(), Response> {
    if let Some(resp) = throttled_response(state, client_ip) {
        return Err(resp);
    }
    // Hold the slot until a failed check has been recorded, just as login
    // does, so queued checks cannot pass the throttle before earlier failures
    // are counted.
    let _permit = if password.len() <= MAX_PASSWORD_LEN {
        Some(password_permit().await)
    } else {
        None
    };
    if let Some(resp) = throttled_response(state, client_ip) {
        return Err(resp);
    }
    let ok = if _permit.is_some() {
        let (password, hash) = (password.to_string(), user.password_hash.clone());
        run_password_job(move || daygle_dns_core::auth::verify_password(&password, &hash)).await
    } else {
        false
    };
    if !ok {
        if let Some(ip) = client_ip {
            state.login_throttle.record_failure(ip);
        }
        state.logs.push(
            daygle_dns_core::LogLevel::Warn,
            "api",
            format!("wrong password for {what} by user '{}'", user.username),
        );
        return Err(error_response(StatusCode::UNAUTHORIZED, wrong));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct PasswordInput {
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
pub struct CodeInput {
    #[serde(default)]
    code: String,
}

/// `GET /api/auth/two-factor` - whether the signed-in account uses
/// two-factor login, and how many recovery codes it has left.
pub async fn two_factor_status(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    run_blocking(move || {
        let user = match session_user(&state, &headers) {
            Ok(u) => u,
            Err(r) => return r,
        };
        match state.catalog.store().get_two_factor(&user.username) {
            Ok(t) => {
                let t = t.unwrap_or_default();
                Json(serde_json::json!({
                    "enabled": !t.secret.is_empty(),
                    "recovery_codes_left": if t.secret.is_empty() { 0 } else { t.recovery_hashes.len() },
                }))
                .into_response()
            }
            Err(e) => map_err(e),
        }
    }).await
}

/// `POST /api/auth/two-factor/setup` `{password}` - start setting up
/// two-factor login: a new secret, and the `otpauth://` URI for a QR code.
/// Nothing changes until `/enable` confirms a code.
pub async fn two_factor_setup(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<PasswordInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let user = match session_user(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = confirm_password(
        &state,
        client_ip_of(connect_info),
        &user,
        &input.password,
        "a two-factor change",
        "password is incorrect",
    )
    .await
    {
        return r;
    }
    let secret = daygle_dns_core::totp::generate_secret();
    if let Err(e) = state
        .catalog
        .store()
        .set_two_factor_pending(&user.username, &secret)
    {
        return map_err(e);
    }
    Json(serde_json::json!({
        "secret": secret,
        "uri": daygle_dns_core::totp::otpauth_uri("Daygle DNS", &user.username, &secret),
    }))
    .into_response()
}

/// `POST /api/auth/two-factor/enable` `{code}` - confirm the app works and
/// turn two-factor login on. Returns the recovery codes, shown only now.
pub async fn two_factor_enable(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<CodeInput>,
) -> Response {
    let guard = state.sessions.credential_write.clone().lock_owned().await;
    run_blocking(move || {
        let _credential = guard;
        state.sessions.invalidate_login_attempts();
        let user = match session_user(&state, &headers) {
            Ok(u) => u,
            Err(r) => return r,
        };
        let store = state.catalog.store();
        let pending = match store.get_two_factor(&user.username) {
            Ok(t) => t.map(|t| t.pending_secret).unwrap_or_default(),
            Err(e) => return map_err(e),
        };
        if pending.is_empty() {
            return error_response(StatusCode::BAD_REQUEST, "start two-factor setup first");
        }
        let Some(step) = daygle_dns_core::totp::verify(&pending, &input.code, unix_now(), 0) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "that code is not right: check the app's clock and try the newest code",
            );
        };
        let (codes, hashes) = daygle_dns_core::totp::generate_recovery_codes();
        // Revoke other sessions before enabling two-factor, so a failed database
        // write cannot leave a password-only session alive after a restart.
        let token = bearer_token(&headers).unwrap_or_default();
        if let Err(e) = state.sessions.revoke_user_except(&user.username, &token) {
            return map_err(e);
        }
        if let Err(e) = store.enable_two_factor(&user.username, step, &hashes) {
            return map_err(e);
        }
        state.logs.info(
            "api",
            format!("user '{}' turned on two-factor login", user.username),
        );
        Json(serde_json::json!({ "recovery_codes": codes })).into_response()
    })
    .await
}

/// `POST /api/auth/two-factor/recovery-codes` `{password}` - replace the
/// recovery codes (the old ones stop working).
pub async fn two_factor_new_recovery_codes(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<PasswordInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let user = match session_user(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = confirm_password(
        &state,
        client_ip_of(connect_info),
        &user,
        &input.password,
        "a two-factor change",
        "password is incorrect",
    )
    .await
    {
        return r;
    }
    if !user.two_factor {
        return error_response(StatusCode::BAD_REQUEST, "two-factor login is not on");
    }
    let (codes, hashes) = daygle_dns_core::totp::generate_recovery_codes();
    if let Err(e) = state
        .catalog
        .store()
        .set_two_factor_recovery(&user.username, &hashes)
    {
        return map_err(e);
    }
    state.logs.info(
        "api",
        format!("user '{}' made new recovery codes", user.username),
    );
    Json(serde_json::json!({ "recovery_codes": codes })).into_response()
}

/// `POST /api/auth/two-factor/disable` `{password}` - turn two-factor
/// login off for the signed-in account.
pub async fn two_factor_disable(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<PasswordInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let user = match session_user(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = confirm_password(
        &state,
        client_ip_of(connect_info),
        &user,
        &input.password,
        "a two-factor change",
        "password is incorrect",
    )
    .await
    {
        return r;
    }
    match state.catalog.store().disable_two_factor(&user.username) {
        Ok(was_on) => {
            if was_on {
                state.logs.push(
                    daygle_dns_core::LogLevel::Warn,
                    "api",
                    format!("user '{}' turned off two-factor login", user.username),
                );
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => map_err(e),
    }
}

// ---- Personal API tokens ---------------------------------------------------

#[derive(Deserialize)]
pub struct ApiTokenInput {
    name: String,
    #[serde(default)]
    read_only: bool,
    /// Days until the token stops working; 0 or absent: never.
    #[serde(default)]
    expires_in_days: u32,
}

/// `GET /api/auth/tokens` - the signed-in account's API tokens.
pub async fn list_api_tokens(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    run_blocking(move || {
        let user = match session_user(&state, &headers) {
            Ok(u) => u,
            Err(r) => return r,
        };
        match state.catalog.store().list_api_tokens(&user.username) {
            Ok(tokens) => Json(tokens).into_response(),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `POST /api/auth/tokens` `{name, read_only, expires_in_days}` - make an
/// API token for the signed-in account. The token is returned only now.
pub async fn create_api_token(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<ApiTokenInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    let user = match session_user(&state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let name = input.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 64 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "give the token a name (up to 64 characters)",
        );
    }
    if input.expires_in_days > 3650 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "a token can last at most 3650 days",
        );
    }
    // Held across the count and the insert so concurrent creates cannot
    // both pass the 50-token cap.
    let _config_write = state.config_write.lock().await;
    let store = state.catalog.store();
    match store.list_api_tokens(&user.username) {
        Ok(tokens) if tokens.len() >= 50 => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "an account can have at most 50 API tokens: delete some first",
            )
        }
        Ok(_) => {}
        Err(e) => return map_err(e),
    }
    let now = unix_now() as i64;
    let secret = crate::new_api_token();
    let token = daygle_dns_authoritative::store::ApiToken {
        id: format!("{:016x}", rand::random::<u64>()),
        username: user.username.clone(),
        name: name.clone(),
        token_hash: daygle_dns_core::auth::hash_token(&secret),
        read_only: input.read_only || user.role == daygle_dns_core::config::Role::Viewer,
        created_at: now,
        last_used_at: 0,
        expires_at: if input.expires_in_days == 0 {
            0
        } else {
            now + i64::from(input.expires_in_days) * 86_400
        },
    };
    if let Err(e) = store.create_api_token(&token) {
        return map_err(e);
    }
    state.logs.info(
        "api",
        format!("user '{}' created API token '{name}'", user.username),
    );
    let mut body = serde_json::to_value(&token).expect("token serializes");
    body["token"] = serde_json::json!(secret);
    (StatusCode::CREATED, Json(body)).into_response()
}

/// `DELETE /api/auth/tokens/{id}` - revoke one of the signed-in account's
/// API tokens.
pub async fn delete_api_token(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Response {
    run_blocking(move || {
        let user = match session_user(&state, &headers) {
            Ok(u) => u,
            Err(r) => return r,
        };
        match state.catalog.store().delete_api_token(&user.username, &id) {
            Ok(true) => {
                state.logs.info(
                    "api",
                    format!("user '{}' revoked an API token", user.username),
                );
                StatusCode::NO_CONTENT.into_response()
            }
            Ok(false) => error_response(StatusCode::NOT_FOUND, "no such token"),
            Err(e) => map_err(e),
        }
    })
    .await
}

/// `DELETE /api/users/{username}/two-factor` (admin) - turn two-factor
/// login off for an account that lost its authenticator app and recovery
/// codes. It signs in with its password alone until it sets it up again.
pub async fn reset_user_two_factor(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Response {
    let guard = state.sessions.credential_write.clone().lock_owned().await;
    run_blocking(move || {
        let _credential = guard;
        state.sessions.invalidate_login_attempts();
        let store = state.catalog.store();
        if let Err(response) = check_user(store, &username, &headers, By::Second) {
            return response;
        }
        let was_on = match store.get_two_factor(&username) {
            Ok(t) => t.is_some_and(|t| !t.secret.is_empty()),
            Err(e) => return map_err(e),
        };
        if was_on {
            if let Err(e) = state.sessions.revoke_user(&username) {
                return map_err(e);
            }
        }
        match store.disable_two_factor(&username) {
            Ok(was_on) => {
                if was_on {
                    state.logs.push(
                        daygle_dns_core::LogLevel::Warn,
                        "api",
                        format!("two-factor login reset for user '{username}'"),
                    );
                }
                StatusCode::NO_CONTENT.into_response()
            }
            Err(e) => map_err(e),
        }
    })
    .await
}

/// The session or API token the request presents: a bearer token, else
/// the console's session cookie.
fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let (token, _) = crate::presented_token(headers);
    (!token.is_empty()).then_some(token)
}

/// `response` with the console's session cookie set to `token` (or
/// cleared, for `None`).
fn with_session_cookie(
    mut response: Response,
    token: Option<&str>,
    ttl: Duration,
    secure: bool,
) -> Response {
    if let Ok(value) =
        header::HeaderValue::from_str(&crate::session_cookie(token, ttl.as_secs(), secure))
    {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

// ---- First-run setup -----------------------------------------------------

/// Whether the one-time admin setup is pending: console auth is on, no
/// user accounts exist in the database yet, and no legacy static `api_token`
/// is configured (token-only mode manages auth itself, no setup step).
fn setup_pending(state: &AppState) -> bool {
    let config = state.config.load();
    let no_users = matches!(state.catalog.store().count_console_users(), Ok(0));
    config.api.auth_required && no_users && config.api.api_token.trim().is_empty()
}

/// `GET /api/auth/setup` - is the one-time admin setup still pending?
/// Open endpoint: it only reports a boolean, and must answer before any
/// account exists to bootstrap the GUI.
pub async fn auth_setup_status(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let config = state.config.load_full();
        Json(serde_json::json!({
            "setup_pending": setup_pending(&state),
            "auth_required": config.api.auth_required,
            "token_auth": !config.api.api_token.trim().is_empty(),
        }))
        .into_response()
    })
    .await
}

/// Body of `POST /api/auth/setup`.
#[derive(Deserialize)]
pub struct SetupInput {
    username: String,
    password: String,
    /// Optional display name for the initial admin account (stored as
    /// the profile `first_name`).
    #[serde(default)]
    pub first_name: String,
    /// Optional display surname for the initial admin account (stored as
    /// the profile `last_name`).
    #[serde(default)]
    pub last_name: String,
    /// Optional email for the initial admin account (stored as the
    /// profile `email`).
    #[serde(default)]
    pub email: String,
}

/// `POST /api/auth/setup` - one-time creation of the first admin account.
///
/// Open endpoint (it runs before any account exists, which is the point).
/// It refuses to run once any user is configured or when console auth is
/// disabled. On success the account is persisted to the database and a
/// session for it is returned, so the GUI lands straight in the console.
pub async fn auth_setup(
    State(state): State<AppState>,
    secure: Option<axum::Extension<crate::SecureTransport>>,
    axum::Json(input): axum::Json<SetupInput>,
) -> Response {
    // Serialize setup attempts: the "no account exists yet" check and the
    // account creation below must be atomic, or two racing requests could
    // each create an admin.
    static SETUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _setup = SETUP_LOCK.lock().await;
    let _credential = state.sessions.credential_write.lock().await;
    let config = state.config.load_full();
    let existing = match state.catalog.store().list_console_users() {
        Ok(users) => users,
        Err(e) => return map_err(e),
    };
    if !existing.is_empty() {
        return error_response(
            StatusCode::CONFLICT,
            "setup already completed: an account exists; sign in instead",
        );
    }
    if !config.api.auth_required {
        return error_response(
            StatusCode::CONFLICT,
            "console authentication is disabled; enable api.auth_required first",
        );
    }
    if !config.api.api_token.trim().is_empty() {
        return error_response(
            StatusCode::CONFLICT,
            "auth is managed by a static api_token; remove it to use console accounts",
        );
    }
    drop(config);

    let username = input.username.trim().to_string();
    if let Some(resp) = validate_username_password(&username, &input.password) {
        return resp;
    }

    let password_hash = hash_password(&input.password).await;
    state.sessions.invalidate_login_attempts();
    if let Err(e) = state.catalog.store().create_console_user(
        &username,
        &daygle_dns_authoritative::ConsoleUserInput {
            password_hash,
            role: daygle_dns_core::config::Role::Admin,
            enabled: true,
            first_name: input.first_name.trim().to_string(),
            last_name: input.last_name.trim().to_string(),
            email: input.email.trim().to_string(),
        },
    ) {
        return map_err(e);
    }

    let ttl = Duration::from_secs(state.config.load().api.session_ttl_secs.max(60));
    let token = state
        .sessions
        .create(&username, daygle_dns_core::config::Role::Admin, ttl);
    crate::audit::record_sign_in(
        &state,
        "/auth/setup",
        &username,
        None,
        "Created the first administrator",
        200,
    );
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!("initial admin account '{username}' created via console setup"),
    );
    let body = Json(serde_json::json!({
        "token": token,
        "username": username,
        "role": "admin",
        "expires_in_secs": ttl.as_secs(),
    }))
    .into_response();
    with_session_cookie(body, Some(&token), ttl, secure.is_some())
}

// ---- Console user management (admin only) --------------------------------

/// Guards against demoting, disabling, or deleting the last enabled admin
/// account, which would permanently lock the console.
// Err carries a full axum `Response` (see validate_config_update above).
#[allow(clippy::result_large_err)]
fn last_admin_guard(
    store: &daygle_dns_authoritative::ZoneStore,
    target: &str,
) -> Result<(), Response> {
    let user = match store.get_console_user(target).map_err(map_err)? {
        Some(u) => u,
        None => return Err(error_response(StatusCode::NOT_FOUND, "user not found")),
    };
    if user.role == daygle_dns_core::config::Role::Admin && user.enabled {
        let enabled_admins = store.count_enabled_admins().map_err(map_err)?;
        if enabled_admins <= 1 {
            return Err(error_response(
                StatusCode::CONFLICT,
                "cannot remove the last enabled admin account",
            ));
        }
    }
    Ok(())
}

fn validate_username_password(username: &str, password: &str) -> Option<Response> {
    if username.is_empty() || username.len() > 64 || username.contains(char::is_whitespace) {
        return Some(error_response(
            StatusCode::BAD_REQUEST,
            "username must be 1-64 characters with no whitespace",
        ));
    }
    if password.chars().count() < 8 || password.len() > MAX_PASSWORD_LEN {
        return Some(error_response(
            StatusCode::BAD_REQUEST,
            format!("password must be 8-{MAX_PASSWORD_LEN} characters"),
        ));
    }
    None
}

/// `GET /api/users` - list console accounts (password hashes redacted).
pub async fn list_users(State(state): State<AppState>) -> Response {
    run_blocking(move || match state.catalog.store().list_console_users() {
        Ok(users) => Json(serde_json::json!(users
            .iter()
            .map(|u| u.redacted())
            .collect::<Vec<_>>()))
        .into_response(),
        Err(e) => map_err(e),
    })
    .await
}

/// `GET /api/users/{username}` - one console account (password hash
/// redacted), with the version `PATCH` takes as `If-Match`.
pub async fn get_user(State(state): State<AppState>, Path(username): Path<String>) -> Response {
    run_blocking(move || {
        let store = state.catalog.store();
        match store.get_console_user(username.trim()) {
            Ok(Some(user)) => user_response(store, &user),
            Ok(None) => error_response(StatusCode::NOT_FOUND, "user not found"),
            Err(e) => map_err(e),
        }
    })
    .await
}

fn user_response(store: &ZoneStore, user: &daygle_dns_authoritative::ConsoleUser) -> Response {
    match user_version(store, user) {
        Ok(version) => version.tagged(Json(user.redacted()).into_response()),
        Err(e) => map_err(e),
    }
}

/// What an account's version is made of: its profile, and its credentials
/// (password and two-factor login). Signing in, or its own display choices,
/// make no new one.
fn user_version(
    store: &ZoneStore,
    user: &daygle_dns_authoritative::ConsoleUser,
) -> daygle_dns_core::Result<Pair<daygle_dns_authoritative::ConsoleUser, [String; 2]>> {
    let two_factor = store.get_two_factor(&user.username)?.unwrap_or_default();
    let mut user = daygle_dns_authoritative::ConsoleUser {
        last_login_at: None,
        preferences: Default::default(),
        ..user.clone()
    };
    let password = std::mem::take(&mut user.password_hash);
    Ok(Pair(user, [password, two_factor.secret]))
}

/// Refuse to change an account when what the change goes `by` is no longer the
/// version in `If-Match`, or it is not there. Call it with the credential lock held.
#[allow(clippy::result_large_err)]
fn check_user(
    store: &ZoneStore,
    username: &str,
    headers: &HeaderMap,
    by: By,
) -> Result<daygle_dns_authoritative::ConsoleUser, Response> {
    let Some(user) = store.get_console_user(username).map_err(map_err)? else {
        return Err(error_response(StatusCode::NOT_FOUND, "user not found"));
    };
    user_version(store, &user)
        .map_err(map_err)?
        .check(headers, by)?;
    Ok(user)
}

/// Body of `POST /api/users`.
#[derive(Deserialize)]
pub struct CreateUserInput {
    username: String,
    password: String,
    role: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    email: Option<String>,
}

/// `POST /api/users` - create a console account (admin role by default).
pub async fn create_user(
    State(state): State<AppState>,
    axum::Json(input): axum::Json<CreateUserInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let username = input.username.trim().to_string();
    if let Some(resp) = validate_username_password(&username, &input.password) {
        return resp;
    }
    let role = match input.role.as_deref() {
        None | Some("admin") => daygle_dns_core::config::Role::Admin,
        Some("viewer") => daygle_dns_core::config::Role::Viewer,
        Some(other) => {
            return error_response(StatusCode::BAD_REQUEST, format!("unknown role '{other}'"))
        }
    };
    let store = state.catalog.store();
    let existing = match store.get_console_user(&username) {
        Ok(u) => u,
        Err(e) => return map_err(e),
    };
    if existing.is_some() {
        return error_response(StatusCode::CONFLICT, "username already exists");
    }
    let password_hash = hash_password(&input.password).await;
    let user = match store.create_console_user(
        &username,
        &daygle_dns_authoritative::ConsoleUserInput {
            password_hash,
            role,
            enabled: true,
            first_name: input.first_name.unwrap_or_default().trim().to_string(),
            last_name: input.last_name.unwrap_or_default().trim().to_string(),
            email: input.email.unwrap_or_default().trim().to_string(),
        },
    ) {
        Ok(u) => u,
        Err(e) => return map_err(e),
    };
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!("console account '{username}' created"),
    );
    Json(serde_json::json!(user.redacted())).into_response()
}

/// Body of `PATCH /api/users/{username}`.
#[derive(Deserialize, Default)]
pub struct UpdateUserInput {
    password: Option<String>,
    role: Option<String>,
    enabled: Option<bool>,
    first_name: Option<String>,
    last_name: Option<String>,
    email: Option<String>,
}

/// `PATCH /api/users/{username}` - reset a password, change a role, or
/// enable/disable an account. Changes to passwords, roles, or the enabled
/// flag revoke that account's live sessions.
pub async fn update_user(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<UpdateUserInput>,
) -> Response {
    let _credential = state.sessions.credential_write.lock().await;
    state.sessions.invalidate_login_attempts();
    let username = username.trim().to_string();
    let store = state.catalog.store();
    let profile = input.role.is_some()
        || input.enabled.is_some()
        || input.first_name.is_some()
        || input.last_name.is_some()
        || input.email.is_some();
    let by = match (&input.password, profile) {
        (Some(_), true) => By::Both,
        (Some(_), false) => By::Second,
        (None, _) => By::First,
    };
    if let Err(response) = check_user(store, &username, &headers, by) {
        return response;
    }

    if let Some(password) = &input.password {
        if let Some(resp) = validate_username_password(&username, password) {
            return resp;
        }
    }
    let new_role = match input.role.as_deref() {
        None => None,
        Some("admin") => Some(daygle_dns_core::config::Role::Admin),
        Some("viewer") => Some(daygle_dns_core::config::Role::Viewer),
        Some(other) => {
            return error_response(StatusCode::BAD_REQUEST, format!("unknown role '{other}'"))
        }
    };

    // Demotion to viewer on the last admin is the same lockout risk as a
    // deletion, so it goes through the same guard.
    if new_role == Some(daygle_dns_core::config::Role::Viewer) || input.enabled == Some(false) {
        if let Err(resp) = last_admin_guard(store, &username) {
            return resp;
        }
    }

    // Revocation must reach disk before any credential or permission change.
    if input.password.is_some() || new_role.is_some() || input.enabled.is_some() {
        if let Err(e) = state.sessions.revoke_user(&username) {
            return map_err(e);
        }
    }
    let password_hash = match &input.password {
        Some(password) => Some(hash_password(password).await),
        None => None,
    };
    if let Err(e) = store.update_console_user(
        &username,
        password_hash.as_deref(),
        new_role,
        input.enabled,
        input.first_name.as_deref().map(str::trim),
        input.last_name.as_deref().map(str::trim),
        input.email.as_deref().map(str::trim),
    ) {
        return map_err(e);
    }

    let user = match store.get_console_user(&username) {
        Ok(u) => u.expect("existence checked above"),
        Err(e) => return map_err(e),
    };
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!("console account '{username}' updated"),
    );
    user_response(store, &user)
}

/// `DELETE /api/users/{username}` - remove a console account. The last
/// enabled admin cannot be deleted.
pub async fn delete_user(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Response {
    let guard = state.sessions.credential_write.clone().lock_owned().await;
    run_blocking(move || {
        let _credential = guard;
        state.sessions.invalidate_login_attempts();
        let username = username.trim().to_string();
        let store = state.catalog.store();
        if let Err(resp) = check_user(store, &username, &headers, By::Both) {
            return resp;
        }
        if let Err(resp) = last_admin_guard(store, &username) {
            return resp;
        }
        if let Err(e) = state.sessions.revoke_user(&username) {
            return map_err(e);
        }
        let deleted = match store.delete_console_user(&username) {
            Ok(d) => d,
            Err(e) => return map_err(e),
        };
        if !deleted {
            return error_response(StatusCode::NOT_FOUND, "user not found");
        }
        state.logs.push(
            daygle_dns_core::LogLevel::Info,
            "api",
            format!("console account '{username}' deleted"),
        );
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

// ---- Settings update -----------------------------------------------------

/// Partial update of the editable settings. `None` fields are left unchanged.
/// Applied to the live config, validated, persisted to the database, and
/// (when listeners are affected) DNS listeners are rebound.
///
/// `Serialize` is only there for the settings-persistence test, which
/// enumerates the sections the API accepts with it.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsUpdate {
    pub server: Option<ServerUpdate>,
    pub recursive: Option<RecursiveUpdate>,
    pub dot: Option<ListenerUpdate>,
    pub doh: Option<DohUpdate>,
    pub doq: Option<ListenerUpdate>,
    pub api: Option<ApiUpdate>,
    pub policy: Option<PolicyUpdate>,
    pub authoritative: Option<AuthoritativeUpdate>,
    pub ai: Option<AiUpdate>,
    pub display: Option<DisplayUpdate>,
    pub web: Option<WebUpdate>,
    /// Query log storage and retention in `[logging]`.
    pub logging: Option<LoggingUpdate>,
    /// Replaces the whole `[syslog]` section.
    pub syslog: Option<daygle_dns_core::config::SyslogSettings>,
    /// Replaces the whole `[log_export]` section; an `authorization` of
    /// `[redacted]` keeps the stored one.
    pub log_export: Option<daygle_dns_core::config::LogExportSettings>,
    /// Replaces the whole `[dnstap]` section.
    pub dnstap: Option<daygle_dns_core::config::DnstapSettings>,
    /// Replaces the whole `[telemetry]` section; `headers` of
    /// `[redacted]` keeps the stored ones.
    pub telemetry: Option<daygle_dns_core::config::TelemetrySettings>,
    /// Replaces the whole `[rrl]` section (response rate limiting).
    pub rrl: Option<daygle_dns_core::config::RrlSettings>,
    /// Replaces the whole `[rate_limit]` section (per-client and per-domain
    /// query limits). Applies live.
    pub rate_limit: Option<daygle_dns_core::config::RateLimitSettings>,
    /// Replaces the response policy zones (`[[rpz]]`), in order.
    pub rpz: Option<Vec<daygle_dns_core::config::RpzZoneConfig>>,
    /// Replaces the whole `[block_page]` section.
    pub block_page: Option<daygle_dns_core::config::BlockPageSettings>,
    /// Replaces the whole `[dhcp]` section.
    pub dhcp: Option<daygle_dns_core::dhcp::DhcpSettings>,
    /// Replaces the whole `[ddr]` section (encrypted DNS discovery).
    pub ddr: Option<daygle_dns_core::config::DdrSettings>,
    /// Replaces the whole `[accounts]` section (DNS accounts).
    pub accounts: Option<daygle_dns_core::config::AccountSettings>,
    /// Replaces the whole `[reports]` section (scheduled reports).
    pub reports: Option<daygle_dns_core::config::ReportSettings>,
    /// Replaces the whole `[alerts]` section; an `smtp_password` of
    /// `[redacted]` keeps the stored one.
    pub alerts: Option<daygle_dns_core::config::AlertSettings>,
    /// Replaces the whole `[dns64]` section.
    pub dns64: Option<daygle_dns_core::config::Dns64Settings>,
    /// Replaces the whole `[ecs]` section.
    pub ecs: Option<daygle_dns_core::config::EcsSettings>,
    /// Replaces the whole `[updates]` section.
    pub updates: Option<daygle_dns_core::config::UpdateCheckSettings>,
}

/// Partial update for the query log settings in `[logging]` (the log level
/// and the in-memory server log size stay file-only). The database log
/// applies at once; the daily files after a restart.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingUpdate {
    pub query_db_enabled: Option<bool>,
    pub query_db_max_rows: Option<usize>,
    pub query_db_retention_days: Option<u32>,
    pub query_log_enabled: Option<bool>,
    pub query_log_dir: Option<String>,
    pub query_log_retention_days: Option<u32>,
}

/// Partial update for how the web console is served (HTTP and/or HTTPS).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebUpdate {
    pub http_enabled: Option<bool>,
    pub http_port: Option<u16>,
    pub https_enabled: Option<bool>,
    pub https_port: Option<u16>,
    /// A managed certificate name; empty means the generated self-signed
    /// `web-console` certificate.
    pub https_certificate: Option<String>,
    pub redirect_http: Option<bool>,
}

/// Partial update for the console's display defaults (date, time and theme).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayUpdate {
    pub time_zone: Option<String>,
    pub date_format: Option<String>,
    pub time_format: Option<String>,
    pub theme: Option<String>,
}

/// Partial update for authoritative-zone settings surfaced in the console.
/// Mirrors `daygle_dns_core::config::AuthoritativeUpdate` (the DB overlay
/// shape); kept separate so the HTTP API and persistence formats evolve
/// independently.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeUpdate {
    pub default_record_ttl: Option<u32>,
    pub default_primary_ns: Option<String>,
    /// Blank clears it (new zones then use `admin.<zone>.`).
    pub default_admin_mailbox: Option<String>,
    pub axfr_enabled: Option<bool>,
    pub axfr_networks: Option<Vec<String>>,
    /// PEM certificate files trusted for XoT masters, in addition to the
    /// public roots. Replaces the whole list; an empty list trusts the public
    /// roots only.
    pub xot_ca_certs: Option<Vec<String>>,
    /// Recent serial transitions retained per zone (1..=4096).
    pub ixfr_journal_depth: Option<usize>,
    /// Changed-record threshold before IXFR falls back to AXFR (0..=1,000,000).
    pub ixfr_max_records: Option<usize>,
    pub allow_dynamic_updates: Option<bool>,
    pub update_networks: Option<Vec<String>>,
    pub notify_enabled: Option<bool>,
    pub notify_targets: Option<Vec<String>>,
    pub notify_listen_enabled: Option<bool>,
    /// Replaces the whole stub-zone list.
    pub stub_zones: Option<Vec<daygle_dns_core::config::StubZoneConfig>>,
    /// The catalog zone to publish; blank stops publishing it.
    pub catalog_zone: Option<String>,
    /// The RFC 9567 error-reporting agent advertised in authoritative
    /// answers; blank advertises none.
    pub error_reporting_agent: Option<String>,
    /// Replaces the whole list of consumed catalog zones.
    pub catalog_consumers: Option<Vec<daygle_dns_core::config::CatalogConsumerConfig>>,
    /// Empty (SOA/NS-only) reverse zones answered authoritatively
    /// (RFC 6303). Replaces the whole list.
    pub empty_zones: Option<Vec<String>>,
    /// DNSSEC signing and key rollover. Apply live: a change to signing or
    /// the signature validity re-signs the zones.
    pub dnssec_enabled: Option<bool>,
    /// Algorithm for newly generated signing keys (ECDSAP256SHA256,
    /// ECDSAP384SHA384 or ED25519); blank keeps the current one.
    pub dnssec_algorithm: Option<String>,
    pub dnssec_sig_validity_days: Option<u32>,
    pub dnssec_rollover_days: Option<u32>,
    pub dnssec_rollover_overlap_days: Option<u32>,
    pub dnssec_rollover_retire_days: Option<u32>,
    pub dnssec_maintenance_secs: Option<u64>,
}

/// Partial update for policy-engine settings surfaced in the console (only the
/// fields the UI edits; blocklists/rules are managed through their own APIs).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub allowlist: Option<Vec<String>>,
    /// Client networks always refused (addresses or network names).
    pub denied_networks: Option<Vec<String>>,
    /// Client networks that bypass the denied list (addresses or network names).
    pub allowed_networks: Option<Vec<String>>,
    pub blocklist: Option<Vec<String>>,
    pub filter_aaaa: Option<bool>,
    pub filter_aaaa_except: Option<Vec<String>>,
    pub youtube_restricted: Option<bool>,
    pub safe_search: Option<bool>,
    pub cname_inspection: Option<bool>,
    /// Google Safe Browsing API key; `[redacted]` keeps the stored one.
    pub safe_browsing_key: Option<String>,
}

/// Partial update for the AI scanner (mirrors `AiSettings` fields; the
/// fields the console edits on the Settings page). Bounds and cross-field
/// invariants are enforced by `DaygleConfig::validate()` once applied.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiUpdate {
    pub enabled: Option<bool>,
    /// Let the scanner do its work (harvest, classify, page reads, the local
    /// language model, self-retraining) without being asked. Enforcement is
    /// separate: `mode` still decides whether a verdict may block.
    pub autonomy: Option<bool>,
    pub mode: Option<daygle_dns_core::config::AiMode>,
    /// Verdict-store database path; empty uses `ai.db` next to the zone DB.
    pub database: Option<String>,
    /// fastText model path; empty uses the built-in heuristic backend.
    pub model_path: Option<String>,
    pub workers: Option<u32>,
    pub scan_interval_secs: Option<u64>,
    pub expire_check_secs: Option<u64>,
    pub max_domains_per_scan: Option<u32>,
    /// Labels treated as threats (the built-in families plus anything here).
    pub auto_block_categories: Option<Vec<String>>,
    /// Built-in families forced off, whatever the list says.
    pub auto_block_removals: Option<Vec<String>>,
    pub block_threshold: Option<f32>,
    /// The false-positive rate a threshold trial must hold to (0.0-0.5).
    pub threshold_fpr_target: Option<f32>,
    /// How the structured signal observations are combined: `off` records
    /// them, `monitor` records the fused score beside the verdict, `decide`
    /// makes it the assessment the gate compares.
    pub fusion: Option<daygle_dns_core::config::FusionMode>,
    /// Graduated enforcement authority, per evidence source.
    pub authority: Option<daygle_dns_core::config::AuthoritySettings>,
    pub confidence_floor: Option<f32>,
    pub category_ttl_secs: Option<u64>,
    pub threat_ttl_secs: Option<u64>,
    /// Retrain the classifier from what the scanner has learned.
    pub auto_retrain: Option<bool>,
    pub trial_new_models: Option<bool>,
    /// Detect threats with the binary threat-or-not model while the category
    /// model keeps categories. Applied without a restart.
    pub binary_threat_detector: Option<bool>,
    /// Switch the bundled MiniLM verifier on (its file beside the shared
    /// model, or in the models directory) or off. Applied without a restart.
    pub verifier_enabled: Option<bool>,
    pub retrain_interval_secs: Option<u64>,
    pub learn_negatives: Option<bool>,
    pub fetch_pages: Option<bool>,
    pub monitor_page_discovery: Option<bool>,
    pub enforce_page_discovery: Option<bool>,
    pub page_fetch_timeout_secs: Option<u64>,
    pub page_fetch_max_bytes: Option<u32>,
    pub page_candidates_per_scan: Option<u32>,
    pub page_rule: Option<daygle_dns_core::config::PageRule>,
    pub page_confidence_floor: Option<f32>,
    /// Download the maintained threat feeds and use them as labels.
    pub threat_feeds: Option<bool>,
    /// Check threat verdicts against threat feeds and how this network uses
    /// the domain.
    pub network_evidence: Option<bool>,
    /// Use when a flagged domain was registered as evidence.
    pub domain_age: Option<bool>,
    /// Ask a local language model (Ollama) to read kept pages.
    pub llm_enabled: Option<bool>,
    pub llm_url: Option<String>,
    pub llm_model: Option<String>,
    pub llm_candidates_per_scan: Option<u32>,
    pub llm_timeout_secs: Option<u64>,
    /// Unload the model after each scan's language-model stage.
    pub llm_release_after_scan: Option<bool>,
}

/// listener-relevant `[server]` fields apply live; the rest are restarts.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerUpdate {
    pub listen: Option<String>,
    pub ipv6_only: Option<bool>,
    pub port: Option<u16>,
    pub udp_enabled: Option<bool>,
    pub tcp_enabled: Option<bool>,
    pub reload_enabled: Option<bool>,
    /// Load balancers trusted to send PROXY protocol headers (addresses or
    /// network names).
    pub proxy_protocol: Option<Vec<String>>,
    /// How long a recursive lookup may take before the client gets a stale
    /// answer or SERVFAIL. Applies live.
    pub client_timeout_ms: Option<u64>,
    /// Plain-TCP idle timeout. Rebinds the listeners.
    pub tcp_timeout_ms: Option<u64>,
    /// Plain-TCP connections served at once. Rebinds the listeners.
    pub tcp_max_connections: Option<usize>,
    /// DNS cookies (RFC 7873). Rebinds the listeners.
    pub dns_cookies: Option<bool>,
    /// Minimal answers to UDP `ANY` queries (RFC 8482). Rebinds the
    /// listeners.
    pub minimal_any: Option<bool>,
    /// UDP sockets per listen address (0 = one per CPU core). Rebinds the
    /// listeners.
    pub udp_sockets: Option<usize>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecursiveUpdate {
    pub enabled: Option<bool>,
    pub cache_size: Option<usize>,
    pub upstreams: Option<Vec<String>>,
    pub dnssec_validate: Option<bool>,
    pub dnssec_reject_bogus: Option<bool>,
    pub aggressive_nsec: Option<bool>,
    pub trust_anchor_updates: Option<bool>,
    pub error_reporting: Option<bool>,
    pub prefetch_enabled: Option<bool>,
    pub prefetch_ttl_fraction_pct: Option<u32>,
    pub prefetch_min_queries: Option<u32>,
    pub serve_stale_secs: Option<u64>,
    pub max_cache_ttl: Option<u32>,
    pub failure_cache_ttl: Option<u32>,
    pub max_concurrent_lookups: Option<usize>,
    /// Per-nameserver timeout in seconds.
    pub timeout_secs: Option<u64>,
    /// Window, in seconds, over which queries are counted to decide which
    /// names are popular enough to prefetch.
    pub prefetch_window_secs: Option<u64>,
    /// Replaces the whole conditional-forwarder list.
    pub conditional_zones: Option<Vec<daygle_dns_core::config::ConditionalZoneConfig>>,
    pub mode: Option<daygle_dns_core::config::ResolutionMode>,
    pub recursion_access: Option<daygle_dns_core::config::RecursionAccess>,
    pub recursion_networks: Option<Vec<String>>,
    pub root_hints: Option<Vec<String>>,
    /// Replaces the whole negative trust anchor list (RFC 7646).
    pub negative_trust_anchors: Option<Vec<daygle_dns_core::config::NegativeTrustAnchor>>,
    pub case_randomization: Option<bool>,
    pub rebinding_protection: Option<bool>,
    /// Local root zone (RFC 8806): `enabled` and `sources`.
    pub local_root: Option<daygle_dns_core::config::LocalRootSettings>,
    pub opportunistic_encryption: Option<bool>,
    pub outbound_ip_versions: Option<daygle_dns_core::config::IpVersions>,
    pub min_cache_ttl: Option<u32>,
    pub negative_cache_ttl: Option<u32>,
    pub use_system_config: Option<bool>,
    /// Replaces the whole client policy list.
    pub client_policies: Option<Vec<daygle_dns_core::config::ClientPolicyConfig>>,
}

/// Check that every forwarder list keeps a server of an IP version the
/// resolver may use: the default upstreams (unless the system resolver is
/// used), conditional forwarders and forwarding client policies.
fn check_outbound_servers(r: &daygle_dns_core::config::RecursiveSettings) -> Result<(), String> {
    let versions = r.outbound_ip_versions;
    if versions == daygle_dns_core::config::IpVersions::Both {
        return Ok(());
    }
    if r.effective_mode() == daygle_dns_core::config::ResolutionMode::Forwarding
        && !r.use_system_config
    {
        daygle_dns_recursive::parse_upstreams_for(&r.upstreams, versions)
            .map_err(|e| format!("upstreams: {e}"))?;
    }
    for zone in &r.conditional_zones {
        daygle_dns_recursive::parse_upstreams_for(&zone.upstreams, versions)
            .map_err(|e| format!("conditional forwarder '{}': {e}", zone.name))?;
    }
    for policy in r
        .client_policies
        .iter()
        .filter(|p| p.enabled && p.action == daygle_dns_core::config::ClientPolicyAction::Forward)
    {
        daygle_dns_recursive::parse_upstreams_for(&policy.upstreams, versions)
            .map_err(|e| format!("client policy '{}': {e}", policy.name))?;
    }
    Ok(())
}

/// Fields shared by the DoT and DoQ listeners.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerUpdate {
    pub enabled: Option<bool>,
    pub port: Option<u16>,
    pub self_signed: Option<bool>,
    pub server_name: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub certificate: Option<String>,
    pub handshake_timeout_secs: Option<u64>,
    pub max_connections: Option<usize>,
    pub max_concurrent_streams: Option<usize>,
    /// Idle timeout in seconds: the QUIC connection idle timeout for DoQ,
    /// the read-inactivity timeout of an established session for DoT.
    pub idle_timeout_secs: Option<u64>,
    /// Client networks allowed to use this listener (addresses or network
    /// names); empty or absent means everyone.
    pub allowed_networks: Option<Vec<String>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DohUpdate {
    pub enabled: Option<bool>,
    pub port: Option<u16>,
    pub self_signed: Option<bool>,
    pub server_name: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub endpoint: Option<String>,
    pub certificate: Option<String>,
    pub handshake_timeout_secs: Option<u64>,
    pub max_connections: Option<usize>,
    /// Client networks allowed to use this listener (addresses or network
    /// names); empty or absent means everyone.
    pub allowed_networks: Option<Vec<String>>,
    /// Also serve DoH over HTTP/3 (UDP).
    pub http3: Option<bool>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiUpdate {
    pub gui_enabled: Option<bool>,
    pub cors_origins: Option<Vec<String>>,
}

/// Stamp each client policy with the time it last changed, for the
/// console's Last Modified column. A policy with the same name whose
/// enabled/clients/action/upstreams are unchanged keeps its previous
/// stamp; a new, renamed or edited one gets the current time. The stamp
/// always comes from the server clock, never from the request.
fn stamp_client_policies(
    old: &[daygle_dns_core::config::ClientPolicyConfig],
    new: &mut [daygle_dns_core::config::ClientPolicyConfig],
) {
    let now = chrono::Utc::now().to_rfc3339();
    for policy in new {
        let previous = old.iter().find(|o| o.name == policy.name);
        let unchanged = previous.is_some_and(|o| {
            o.enabled == policy.enabled
                && o.clients == policy.clients
                && o.action == policy.action
                && o.upstreams == policy.upstreams
        });
        policy.modified_at = match previous {
            Some(p) if unchanged => p.modified_at.clone(),
            _ => Some(now.clone()),
        };
    }
}

/// `PUT /api/config` - apply a partial settings update.
///
/// The merged configuration is validated first (invalid input is rejected
/// with 400 and nothing changes), persisted to the database, stored in the
/// live `ArcSwap`, and the DNS listeners are rebuilt when needed. An
/// `If-Match` that names another version of them is refused with 412.
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(update): axum::Json<SettingsUpdate>,
) -> Response {
    // Once an update starts, keep its serialization guards alive through
    // the blocking storage work even if the HTTP client disconnects.
    tokio::spawn(apply_settings_update(state, headers, update))
        .await
        .expect("settings update task panicked")
}

async fn apply_settings_update(
    state: AppState,
    headers: HeaderMap,
    update: SettingsUpdate,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let scoring_engine = update.ai.as_ref().and_then(|_| ai_engine(&state));
    let _scoring_change = match &scoring_engine {
        Some(ai) => Some(ai.lock_scoring_change().await),
        None => None,
    };
    let old_config = (*state.config.load_full()).clone();
    if let Err(response) = version::check(&headers, &old_config) {
        return response;
    }
    let mut config = old_config.clone();
    let mut listeners_affected = false;

    if let Some(s) = &update.server {
        if let Some(v) = &s.listen {
            config.server.listen = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = s.ipv6_only {
            config.server.ipv6_only = v;
            listeners_affected = true;
        }
        if let Some(v) = s.port {
            config.server.port = v;
            listeners_affected = true;
        }
        if let Some(v) = &s.proxy_protocol {
            config.server.proxy_protocol = normalize_policy_networks(v);
            listeners_affected = true;
        }
        if let Some(v) = s.udp_enabled {
            config.server.udp_enabled = v;
            listeners_affected = true;
        }
        if let Some(v) = s.tcp_enabled {
            config.server.tcp_enabled = v;
            listeners_affected = true;
        }
        if let Some(v) = s.reload_enabled {
            config.server.reload_enabled = v;
        }
        // Read from the live config on every query: no rebind.
        if let Some(v) = s.client_timeout_ms {
            config.server.client_timeout_ms = v;
        }
        if let Some(v) = s.tcp_timeout_ms {
            config.server.tcp_timeout_ms = v;
            listeners_affected = true;
        }
        if let Some(v) = s.tcp_max_connections {
            config.server.tcp_max_connections = v;
            listeners_affected = true;
        }
        if let Some(v) = s.dns_cookies {
            config.server.dns_cookies = v;
            listeners_affected = true;
        }
        if let Some(v) = s.minimal_any {
            config.server.minimal_any = v;
            listeners_affected = true;
        }
        if let Some(v) = s.udp_sockets {
            config.server.udp_sockets = v;
            listeners_affected = true;
        }
    }
    if let Some(r) = &update.recursive {
        if let Some(v) = r.enabled {
            config.recursive.enabled = v;
        }
        if let Some(v) = r.cache_size {
            config.recursive.cache_size = v;
        }
        if let Some(v) = &r.upstreams {
            config.recursive.upstreams = normalize_recursive_upstreams(v);
        }
        if let Some(v) = r.dnssec_validate {
            config.recursive.dnssec_validate = v;
        }
        if let Some(v) = r.dnssec_reject_bogus {
            config.recursive.dnssec_reject_bogus = v;
        }
        if let Some(v) = r.aggressive_nsec {
            config.recursive.aggressive_nsec = v;
        }
        if let Some(v) = r.trust_anchor_updates {
            config.recursive.trust_anchor_updates = v;
        }
        if let Some(v) = r.error_reporting {
            config.recursive.error_reporting = v;
        }
        if let Some(v) = r.prefetch_enabled {
            config.recursive.prefetch_enabled = v;
        }
        if let Some(v) = r.prefetch_ttl_fraction_pct {
            config.recursive.prefetch_ttl_fraction_pct = v;
        }
        if let Some(v) = r.prefetch_min_queries {
            config.recursive.prefetch_min_queries = v;
        }
        if let Some(v) = r.serve_stale_secs {
            config.recursive.serve_stale_secs = v;
        }
        if let Some(v) = r.max_cache_ttl {
            config.recursive.max_cache_ttl = v;
        }
        if let Some(v) = &r.conditional_zones {
            config.recursive.conditional_zones =
                daygle_dns_core::config::RecursiveUpdate::normalize_conditional_zones(v);
        }
        // Policy upstreams use the resolver's own syntax, which the config
        // validation cannot check: parse them here so a typo is a 400, not a
        // resolver rebuild that silently keeps the old policies.
        for policy in r.client_policies.iter().flatten() {
            if policy.action == daygle_dns_core::config::ClientPolicyAction::Forward {
                if let Err(e) = daygle_dns_recursive::parse_upstreams(&policy.upstreams) {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        format!("client policy '{}': {e}", policy.name.trim()),
                    );
                }
            }
        }
        daygle_dns_core::config::RecursiveUpdate {
            mode: r.mode,
            recursion_access: r.recursion_access,
            recursion_networks: r.recursion_networks.clone(),
            root_hints: r.root_hints.clone(),
            negative_trust_anchors: r.negative_trust_anchors.clone(),
            case_randomization: r.case_randomization,
            rebinding_protection: r.rebinding_protection,
            local_root: r.local_root.clone(),
            opportunistic_encryption: r.opportunistic_encryption,
            outbound_ip_versions: r.outbound_ip_versions,
            client_policies: r.client_policies.clone(),
            min_cache_ttl: r.min_cache_ttl,
            negative_cache_ttl: r.negative_cache_ttl,
            use_system_config: r.use_system_config,
            ..Default::default()
        }
        .apply_resolution(&mut config.recursive);
        if r.client_policies.is_some() {
            // The console's Last Modified column: stamp each policy with
            // when it last changed. Unchanged policies keep their stamp,
            // and anything sent in the request is ignored.
            stamp_client_policies(
                &old_config.recursive.client_policies,
                &mut config.recursive.client_policies,
            );
        }
        if let Some(v) = r.failure_cache_ttl {
            config.recursive.failure_cache_ttl = v;
        }
        if let Some(v) = r.max_concurrent_lookups {
            config.recursive.max_concurrent_lookups = v;
        }
        if let Some(v) = r.timeout_secs {
            config.recursive.timeout_secs = v;
        }
        if let Some(v) = r.prefetch_window_secs {
            config.recursive.prefetch_window_secs = v;
        }
    }
    if let Some(d) = &update.dot {
        if let Some(v) = d.enabled {
            config.dot.enabled = v;
            listeners_affected = true;
        }
        if let Some(v) = d.port {
            config.dot.port = v;
            listeners_affected = true;
        }
        if let Some(v) = d.self_signed {
            config.dot.self_signed = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.server_name {
            config.dot.server_name = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.cert_path {
            config.dot.cert_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.key_path {
            config.dot.key_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.certificate {
            config.dot.certificate = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = d.handshake_timeout_secs {
            config.dot.handshake_timeout_secs = v;
            listeners_affected = true;
        }
        if let Some(v) = d.idle_timeout_secs {
            config.dot.idle_timeout_secs = v;
            listeners_affected = true;
        }
        if let Some(v) = d.max_connections {
            config.dot.max_connections = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.allowed_networks {
            config.dot.allowed_networks = normalize_policy_networks(v);
        }
    }
    if let Some(d) = &update.doh {
        if let Some(v) = d.enabled {
            config.doh.enabled = v;
            listeners_affected = true;
        }
        if let Some(v) = d.port {
            config.doh.port = v;
            listeners_affected = true;
        }
        if let Some(v) = d.self_signed {
            config.doh.self_signed = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.server_name {
            config.doh.server_name = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.cert_path {
            config.doh.cert_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.key_path {
            config.doh.key_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.endpoint {
            config.doh.endpoint = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.certificate {
            config.doh.certificate = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = d.handshake_timeout_secs {
            config.doh.handshake_timeout_secs = v;
            listeners_affected = true;
        }
        if let Some(v) = d.max_connections {
            config.doh.max_connections = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.allowed_networks {
            config.doh.allowed_networks = normalize_policy_networks(v);
        }
        if let Some(v) = d.http3 {
            config.doh.http3 = v;
            listeners_affected = true;
        }
    }
    if let Some(d) = &update.doq {
        if let Some(v) = d.enabled {
            config.doq.enabled = v;
            listeners_affected = true;
        }
        if let Some(v) = d.port {
            config.doq.port = v;
            listeners_affected = true;
        }
        if let Some(v) = d.self_signed {
            config.doq.self_signed = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.server_name {
            config.doq.server_name = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.cert_path {
            config.doq.cert_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.key_path {
            config.doq.key_path = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = &d.certificate {
            config.doq.certificate = v.clone();
            listeners_affected = true;
        }
        if let Some(v) = d.max_connections {
            config.doq.max_connections = v;
            listeners_affected = true;
        }
        if let Some(v) = d.max_concurrent_streams {
            config.doq.max_concurrent_streams = v;
            listeners_affected = true;
        }
        if let Some(v) = d.idle_timeout_secs {
            config.doq.idle_timeout_secs = v;
            listeners_affected = true;
        }
        if let Some(v) = &d.allowed_networks {
            config.doq.allowed_networks = normalize_policy_networks(v);
        }
    }
    if let Some(a) = &update.api {
        if let Some(v) = a.gui_enabled {
            config.api.gui_enabled = v;
        }
        if let Some(v) = &a.cors_origins {
            config.api.cors_origins = v.clone();
        }
    }
    if let Some(dns64) = &update.dns64 {
        let dns64 = daygle_dns_core::config::Dns64Settings {
            prefix: dns64.prefix.trim().to_string(),
            clients: dns64
                .clients
                .iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect(),
            ..dns64.clone()
        };
        if let Err(msg) = dns64.compile(&config.all_networks()) {
            return error_response(StatusCode::BAD_REQUEST, format!("dns64: {msg}"));
        }
        config.dns64 = dns64;
    }
    if let Some(ecs) = &update.ecs {
        let ecs = daygle_dns_core::config::EcsSettings {
            subnet: ecs.subnet.trim().to_string(),
            ..ecs.clone()
        };
        if let Err(msg) = ecs.compile() {
            return error_response(StatusCode::BAD_REQUEST, format!("ecs: {msg}"));
        }
        config.ecs = ecs;
    }
    if let Some(zones) = &update.rpz {
        let zones: Vec<daygle_dns_core::config::RpzZoneConfig> = zones
            .iter()
            .map(|z| daygle_dns_core::config::RpzZoneConfig {
                name: z.name.trim().trim_end_matches('.').to_ascii_lowercase(),
                url: z.url.trim().to_string(),
                tsig_key: z.tsig_key.trim().to_string(),
                cname_target: z.cname_target.trim().trim_end_matches('.').to_string(),
                primaries: z
                    .primaries
                    .iter()
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect(),
                ..z.clone()
            })
            .collect();
        if let Err(msg) =
            daygle_dns_core::config::check_rpz_zones(&zones, &config.authoritative.tsig_keys)
        {
            return error_response(StatusCode::BAD_REQUEST, format!("rpz: {msg}"));
        }
        // Local rules must parse: a typo would otherwise drop the zone.
        for zone in zones
            .iter()
            .filter(|z| z.source == daygle_dns_core::config::RpzSource::Local)
        {
            if let Err(msg) =
                daygle_dns_authoritative::rpz::CompiledZone::from_text(&zone.name, &zone.rules)
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("rpz: zone '{}': {msg}", zone.name),
                );
            }
        }
        config.rpz = zones;
    }
    if let Some(dhcp) = &update.dhcp {
        let dhcp = daygle_dns_core::dhcp::DhcpSettings {
            dns_zone: dhcp
                .dns_zone
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            ..dhcp.clone()
        };
        if let Err(msg) = dhcp.check().and_then(|()| dhcp.check_v6_overlap()) {
            return error_response(StatusCode::BAD_REQUEST, format!("dhcp: {msg}"));
        }
        config.dhcp = dhcp;
    }
    if let Some(reports) = &update.reports {
        let reports = daygle_dns_core::config::ReportSettings {
            frequency: reports.frequency.trim().to_ascii_lowercase(),
            weekday: reports.weekday.trim().to_ascii_lowercase(),
            ..reports.clone()
        };
        if let Err(msg) = reports.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("reports: {msg}"));
        }
        config.reports = reports;
    }
    if let Some(ddr) = &update.ddr {
        let ddr = daygle_dns_core::config::DdrSettings {
            name: ddr.name.trim().trim_end_matches('.').to_ascii_lowercase(),
            ..ddr.clone()
        };
        if let Err(msg) = ddr.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("ddr: {msg}"));
        }
        config.ddr = ddr;
    }
    if let Some(accounts) = &update.accounts {
        let accounts = daygle_dns_core::config::AccountSettings {
            domain: accounts.normalized_domain(),
            exempt_networks: normalize_policy_networks(&accounts.exempt_networks),
            ..accounts.clone()
        };
        if let Err(msg) = accounts.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("accounts: {msg}"));
        }
        config.accounts = accounts;
    }
    if let Some(page) = &update.block_page {
        let page = daygle_dns_core::config::BlockPageSettings {
            ipv4: page.ipv4.trim().to_string(),
            ipv6: page.ipv6.trim().to_string(),
            listen: page.listen.trim().to_string(),
            ..page.clone()
        };
        if let Err(msg) = page.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("block page: {msg}"));
        }
        config.block_page = page;
    }
    if let Some(rrl) = &update.rrl {
        let rrl = daygle_dns_core::config::RrlSettings {
            exempt: rrl
                .exempt
                .iter()
                .map(|e| e.trim().to_string())
                .filter(|e| !e.is_empty())
                .collect(),
            ..rrl.clone()
        };
        if let Err(msg) = rrl.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("rrl: {msg}"));
        }
        if let Some(bad) = rrl.exempt.iter().find(|e| !config.is_network_entry(e)) {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("rrl: '{bad}' is not a network, an address or a network name"),
            );
        }
        config.rrl = rrl;
    }
    if let Some(alerts) = &update.alerts {
        let alerts = normalize_alerts(alerts, &config.alerts);
        if let Err(msg) = alerts.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("alerts: {msg}"));
        }
        config.alerts = alerts;
    }
    if let Some(logging) = &update.logging {
        let log = &mut config.logging;
        if let Some(v) = logging.query_db_enabled {
            log.query_db_enabled = v;
        }
        if let Some(v) = logging.query_db_max_rows {
            log.query_db_max_rows = v;
        }
        if let Some(v) = logging.query_db_retention_days {
            log.query_db_retention_days = v;
        }
        if let Some(v) = logging.query_log_enabled {
            log.query_log_enabled = v;
        }
        if let Some(dir) = &logging.query_log_dir {
            let dir = dir.trim();
            // The service writes there: only a full path, never one that
            // climbs out of where it points.
            if !dir.is_empty()
                && (!std::path::Path::new(dir).is_absolute() || dir.split('/').any(|p| p == ".."))
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "logging: the query log folder must be a full path, like /var/log/daygle-dns",
                );
            }
            log.query_log_dir = dir.to_string();
        }
        if let Some(v) = logging.query_log_retention_days {
            log.query_log_retention_days = v;
        }
    }
    if let Some(syslog) = &update.syslog {
        let syslog = daygle_dns_core::config::SyslogSettings {
            server: syslog.server.trim().to_string(),
            facility: syslog.facility.trim().to_string(),
            level: syslog.level.trim().to_string(),
            ..syslog.clone()
        };
        if let Err(msg) = syslog.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("syslog: {msg}"));
        }
        config.syslog = syslog;
    }
    if let Some(export) = &update.log_export {
        let export = normalize_log_export(export, &config.log_export);
        if let Err(msg) = export.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("log_export: {msg}"));
        }
        config.log_export = export;
    }
    if let Some(telemetry) = &update.telemetry {
        let telemetry = normalize_telemetry(telemetry, &config.telemetry);
        if let Err(msg) = telemetry.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("telemetry: {msg}"));
        }
        config.telemetry = telemetry;
    }
    if let Some(dnstap) = &update.dnstap {
        let dnstap = normalize_dnstap(dnstap);
        if let Err(msg) = dnstap.check() {
            return error_response(StatusCode::BAD_REQUEST, format!("dnstap: {msg}"));
        }
        config.dnstap = dnstap;
    }
    if let Some(updates) = &update.updates {
        config.updates = updates.clone();
    }
    if let Some(w) = &update.web {
        if let Some(v) = w.http_enabled {
            config.web.http_enabled = v;
        }
        if let Some(v) = w.http_port {
            config.web.http_port = v;
        }
        if let Some(v) = w.https_enabled {
            config.web.https_enabled = v;
        }
        if let Some(v) = w.https_port {
            config.web.https_port = v;
        }
        if let Some(v) = &w.https_certificate {
            config.web.https_certificate = v.trim().to_string();
        }
        if let Some(v) = w.redirect_http {
            config.web.redirect_http = v;
        }
        if let Err(msg) = config.web.check(config.api.port) {
            return error_response(StatusCode::BAD_REQUEST, msg);
        }
        // HTTPS with no certificate chosen: generate (once) a self-signed
        // one, kept as a managed certificate so it stays the same across
        // restarts and can be replaced on the Certificates page.
        if config.web.https_enabled && config.web.https_certificate.is_empty() {
            let name = daygle_dns_core::config::WEB_SELF_SIGNED_CERT;
            let store = state.catalog.store().clone();
            let result = run_blocking(move || {
                if matches!(store.get_tls_certificate(name), Ok(Some(_))) {
                    return Ok(());
                }
                let server_name = daygle_dns_core::config::detect_server_name()
                    .map(|n| n.trim_end_matches('.').to_string())
                    .unwrap_or_else(|| "daygle.local".to_string());
                let (cert_pem, key_pem) = daygle_dns_dot::generate_self_signed_pem(&server_name)?;
                store.put_tls_certificate(&daygle_dns_authoritative::TlsCertificate {
                    name: name.to_string(),
                    server_name,
                    cert_pem,
                    key_pem,
                    created_at: chrono::Utc::now().to_rfc3339(),
                })
            })
            .await;
            if let Err(e) = result {
                return map_err(e);
            }
            config.web.https_certificate = name.to_string();
        }
    }
    if let Some(d) = &update.display {
        if let Some(v) = &d.time_zone {
            config.display.time_zone = v.trim().to_string();
        }
        if let Some(v) = &d.date_format {
            config.display.date_format = v.clone();
        }
        if let Some(v) = &d.time_format {
            config.display.time_format = v.clone();
        }
        if let Some(v) = &d.theme {
            config.display.theme = v.clone();
        }
    }
    let mut authoritative_changed = false;
    if let Some(a) = &update.authoritative {
        if let Some(v) = a.default_record_ttl {
            config.authoritative.default_record_ttl = v;
            authoritative_changed = true;
        }
        if let Some(v) = &a.default_primary_ns {
            // Normalize to the fully-qualified form so the SOA MNAME is
            // absolute regardless of whether the user typed the trailing
            // dot; blank clears it (new zones then use this server's name).
            let v = v.trim();
            config.authoritative.default_primary_ns = if v.is_empty() || v.ends_with('.') {
                v.to_string()
            } else {
                format!("{v}.")
            };
            authoritative_changed = true;
        }
        if let Some(v) = &a.default_admin_mailbox {
            // An email address or the SOA form; blank clears it (new zones
            // then use the first administrator's email).
            config.authoritative.default_admin_mailbox =
                match daygle_dns_core::config::mailbox_to_rname(v) {
                    Ok(m) => m,
                    Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
                };
            authoritative_changed = true;
        }
        if let Some(v) = a.axfr_enabled {
            config.authoritative.axfr_enabled = v;
            authoritative_changed = true;
        }
        if let Some(v) = &a.axfr_networks {
            config.authoritative.axfr_networks = normalize_policy_networks(v);
            authoritative_changed = true;
        }
        if let Some(v) = &a.xot_ca_certs {
            config.authoritative.xot_ca_certs = v
                .iter()
                .map(|path| path.trim().to_string())
                .filter(|path| !path.is_empty())
                .collect();
            authoritative_changed = true;
        }
        if let Some(v) = a.ixfr_journal_depth {
            config.authoritative.ixfr_journal_depth = v;
            authoritative_changed = true;
        }
        if let Some(v) = a.ixfr_max_records {
            config.authoritative.ixfr_max_records = v;
            authoritative_changed = true;
        }
        if let Some(v) = a.allow_dynamic_updates {
            config.authoritative.allow_dynamic_updates = v;
            authoritative_changed = true;
        }
        if let Some(v) = &a.update_networks {
            config.authoritative.update_networks = normalize_policy_networks(v);
            authoritative_changed = true;
        }
        if let Some(v) = a.notify_enabled {
            config.authoritative.notify_enabled = v;
            authoritative_changed = true;
        }
        if let Some(v) = &a.notify_targets {
            config.authoritative.notify_targets = normalize_notify_targets(v);
            authoritative_changed = true;
        }
        if let Some(v) = a.notify_listen_enabled {
            config.authoritative.notify_listen_enabled = v;
            authoritative_changed = true;
        }
        if let Some(v) = &a.stub_zones {
            config.authoritative.stub_zones =
                daygle_dns_core::config::AuthoritativeUpdate::normalize_stub_zones(v);
        }
        if let Some(v) = &a.catalog_zone {
            config.authoritative.catalog_zone = daygle_dns_core::config::normalize_zone_name(v);
        }
        if let Some(v) = &a.error_reporting_agent {
            config.authoritative.error_reporting_agent =
                daygle_dns_core::config::normalize_zone_name(v);
        }
        if let Some(v) = &a.catalog_consumers {
            config.authoritative.catalog_consumers =
                daygle_dns_core::config::AuthoritativeUpdate::normalize_catalog_consumers(v);
            authoritative_changed = true;
        }
        if let Some(v) = &a.empty_zones {
            config.authoritative.empty_zones = v
                .iter()
                .map(|z| daygle_dns_core::config::normalize_zone_name(z))
                .collect();
            authoritative_changed = true;
        }
        daygle_dns_core::config::AuthoritativeUpdate {
            dnssec_enabled: a.dnssec_enabled,
            dnssec_algorithm: a.dnssec_algorithm.clone(),
            dnssec_sig_validity_days: a.dnssec_sig_validity_days,
            dnssec_rollover_days: a.dnssec_rollover_days,
            dnssec_rollover_overlap_days: a.dnssec_rollover_overlap_days,
            dnssec_rollover_retire_days: a.dnssec_rollover_retire_days,
            dnssec_maintenance_secs: a.dnssec_maintenance_secs,
            ..Default::default()
        }
        .apply_dnssec(&mut config.authoritative);
    }
    if let Some(rate_limit) = &update.rate_limit {
        config.rate_limit = rate_limit.clone();
    }
    let mut policy_changed = false;
    if let Some(p) = &update.policy {
        if let Some(v) = &p.allowlist {
            config.policy.allowlist = normalize_policy_domains(v);
            policy_changed = true;
        }
        if let Some(v) = &p.blocklist {
            config.policy.blocklist = normalize_policy_domains(v);
            policy_changed = true;
        }
        if let Some(v) = &p.denied_networks {
            config.policy.denied_networks = normalize_policy_networks(v);
            policy_changed = true;
        }
        if let Some(v) = &p.allowed_networks {
            config.policy.allowed_networks = normalize_policy_networks(v);
            policy_changed = true;
        }
        if let Some(v) = p.filter_aaaa {
            config.policy.filter_aaaa = v;
            policy_changed = true;
        }
        if let Some(v) = p.cname_inspection {
            config.policy.cname_inspection = v;
            policy_changed = true;
        }
        if let Some(v) = p.safe_search {
            config.policy.safe_search = v;
            policy_changed = true;
        }
        if let Some(v) = p.youtube_restricted {
            config.policy.youtube_restricted = v;
            policy_changed = true;
        }
        if let Some(v) = &p.safe_browsing_key {
            if v != REDACTED {
                config.policy.safe_browsing_key = v.trim().to_string();
                policy_changed = true;
            }
        }
        if let Some(v) = &p.filter_aaaa_except {
            config.policy.filter_aaaa_except = normalize_policy_domains(v);
            policy_changed = true;
        }
    }
    if let Some(a) = &update.ai {
        if let Some(v) = a.enabled {
            config.ai.enabled = v;
        }
        if let Some(v) = a.mode {
            config.ai.mode = v;
        }
        if let Some(v) = &a.database {
            config.ai.database = v.trim().to_string();
        }
        if let Some(v) = &a.model_path {
            config.ai.model_path = v.trim().to_string();
        }
        if let Some(v) = a.workers {
            config.ai.workers = v;
        }
        if let Some(v) = a.scan_interval_secs {
            config.ai.scan_interval_secs = v;
        }
        if let Some(v) = a.expire_check_secs {
            config.ai.expire_check_secs = v;
        }
        if let Some(v) = a.max_domains_per_scan {
            config.ai.max_domains_per_scan = v;
        }
        if let Some(v) = &a.auto_block_categories {
            config.ai.auto_block_categories =
                daygle_dns_core::config::AiUpdate::normalize_categories(v.clone());
        }
        if let Some(v) = &a.auto_block_removals {
            config.ai.auto_block_removals =
                daygle_dns_core::config::AiUpdate::normalize_categories(v.clone());
        } else if a.auto_block_categories.is_some() {
            // A console that sends only the list means it the old way: every
            // built-in family it leaves out is turned off.
            config.ai.auto_block_removals =
                daygle_dns_core::config::AiSettings::removals_for(&config.ai.auto_block_categories);
        }
        if let Some(v) = a.block_threshold {
            config.ai.block_threshold = v;
        }
        if let Some(v) = a.threshold_fpr_target {
            config.ai.threshold_fpr_target = v.clamp(0.0, 0.5);
        }
        if let Some(v) = a.fusion {
            config.ai.fusion = v;
        }
        if let Some(v) = &a.authority {
            // The same rails the file gets: a configured new-block limit can
            // only tighten the built-in ceiling, and the demotion thresholds
            // stay in range, so a console save cannot widen them.
            let mut authority = v.clone();
            authority.max_new_blocks_per_refresh =
                authority.max_new_blocks_per_refresh.clamp(1, 500);
            authority.demote_fp_rate = authority.demote_fp_rate.clamp(0.0, 1.0);
            authority.demote_min_samples = authority.demote_min_samples.max(1);
            authority.advance_min_reviews = authority.advance_min_reviews.max(1);
            authority.advance_fp_rate = authority.advance_fp_rate.clamp(0.0, 1.0);
            config.ai.authority = authority;
        }
        if let Some(v) = a.confidence_floor {
            config.ai.confidence_floor = v;
        }
        if let Some(v) = a.category_ttl_secs {
            config.ai.category_ttl_secs = v;
        }
        if let Some(v) = a.threat_ttl_secs {
            config.ai.threat_ttl_secs = v;
        }
        if let Some(v) = a.autonomy {
            config.ai.autonomy = v;
        }
        if let Some(v) = a.auto_retrain {
            config.ai.auto_retrain = v;
        }
        if let Some(v) = a.trial_new_models {
            config.ai.trial_new_models = v;
        }
        if let Some(v) = a.binary_threat_detector {
            config.ai.binary_threat_detector = v;
        }
        if let Some(on) = a.verifier_enabled {
            if on && !daygle_dns_ml::VERIFIER_SUPPORTED {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "this build has no ONNX support, so the MiniLM verifier cannot run",
                );
            }
            if on {
                match bundled_verifier(&config.ai.model_path) {
                    Some(path) => config.ai.verifier_model_path = path,
                    None => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            "the MiniLM verifier model is not installed beside the AI model",
                        )
                    }
                }
            } else {
                config.ai.verifier_model_path = String::new();
            }
        }
        if let Some(v) = a.retrain_interval_secs {
            config.ai.retrain_interval_secs = v.max(3_600);
        }
        if let Some(v) = a.learn_negatives {
            config.ai.learn_negatives = v;
        }
        if let Some(v) = a.fetch_pages {
            config.ai.fetch_pages = v;
        }
        if let Some(v) = a.monitor_page_discovery {
            config.ai.monitor_page_discovery = v;
        }
        if let Some(v) = a.enforce_page_discovery {
            config.ai.enforce_page_discovery = v;
        }
        if let Some(v) = a.page_fetch_timeout_secs {
            config.ai.page_fetch_timeout_secs = v.clamp(1, 30);
        }
        if let Some(v) = a.page_fetch_max_bytes {
            config.ai.page_fetch_max_bytes = v.clamp(16 * 1024, 2 * 1024 * 1024);
        }
        if let Some(v) = a.page_candidates_per_scan {
            config.ai.page_candidates_per_scan = v.clamp(1, 64);
        }
        if let Some(v) = a.page_rule {
            config.ai.page_rule = v;
        }
        if let Some(v) = a.page_confidence_floor {
            config.ai.page_confidence_floor = v.clamp(0.05, 0.99);
        }
        if let Some(v) = a.threat_feeds {
            config.ai.threat_feeds = v;
        }
        if let Some(v) = a.network_evidence {
            config.ai.network_evidence = v;
        }
        if let Some(v) = a.domain_age {
            config.ai.domain_age = v;
        }
        if let Some(v) = a.llm_enabled {
            config.ai.llm_enabled = v;
        }
        // An address or model name that is not one is refused by
        // `validate()`, not silently kept.
        if let Some(v) = &a.llm_url {
            config.ai.llm_url = v.trim().trim_end_matches('/').to_string();
        }
        if let Some(v) = &a.llm_model {
            config.ai.llm_model = v.trim().to_string();
        }
        if let Some(v) = a.llm_candidates_per_scan {
            config.ai.llm_candidates_per_scan = v.clamp(1, 32);
        }
        if let Some(v) = a.llm_timeout_secs {
            config.ai.llm_timeout_secs = v.clamp(5, 600);
        }
        if let Some(v) = a.llm_release_after_scan {
            config.ai.llm_release_after_scan = v;
        }
    }

    // A backup takes its settings from the primary: only its own sections
    // (AI, web console, DHCP, logging, update checks) and per-node values
    // (ports, file paths) are edited here. The console sends every section
    // with each save, so what is refused is a change to a synced value,
    // not the presence of a synced section.
    if let Some(refused) = crate::ha_sync::refuse_synced_change(&state, &old_config, &config).await
    {
        return refused;
    }

    // Only a real change touches the running engine: the console sends the
    // whole AI form with every save, and reacting to an unchanged one forced
    // a snapshot rebuild and a full scan cycle on every unrelated edit.
    let ai_changed = config.ai != old_config.ai;
    let fusion_changed = config.ai.fusion != old_config.ai.fusion;

    // A selected console-managed certificate must exist in the store.
    let names = [
        ("DoT", config.dot.certificate.clone()),
        ("DoH", config.doh.certificate.clone()),
        ("DoQ", config.doq.certificate.clone()),
        ("HTTPS", config.web.https_certificate.clone()),
    ];
    let store = state.catalog.store().clone();
    let unknown = run_blocking(move || {
        names.into_iter().find(|(_, name)| {
            !name.is_empty()
                && store
                    .get_tls_certificate(name)
                    .map(|c| c.is_none())
                    .unwrap_or(true)
        })
    })
    .await;
    if let Some((label, name)) = unknown {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("unknown certificate '{name}' selected for {label}"),
        );
    }

    // Validate before applying anything: only errors this update introduces
    // reject it (a pre-existing failure on a hand-managed file is kept).
    if let Err(response) = validate_config_update(&state, &old_config, &config, "settings") {
        return response;
    }
    // XoT trust anchors must load now: a typo would otherwise surface only as
    // a failed transfer long after the save. Applied live after the save.
    if old_config.authoritative.xot_ca_certs != config.authoritative.xot_ca_certs {
        if let Err(e) =
            daygle_dns_authoritative::load_xot_ca_certs(&config.authoritative.xot_ca_certs)
        {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("authoritative.xot_ca_certs: {e}"),
            );
        }
    }
    // Outbound IP Versions must leave every forwarder list someone to ask.
    if config.recursive != old_config.recursive {
        if let Err(e) = check_outbound_servers(&config.recursive) {
            return error_response(StatusCode::BAD_REQUEST, e);
        }
    }

    // Scheduled reports go to the alert destinations: one must exist.
    if config.reports.enabled
        && config.alerts.webhook_url.trim().is_empty()
        && !config.alerts.email_configured()
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "reports: set up a webhook or email under Alerts first: reports are sent there",
        );
    }
    if let Err(msg) = config.check_block_page_port() {
        return error_response(StatusCode::BAD_REQUEST, format!("block page: {msg}"));
    }

    // Build the replacement recursive resolver before anything is persisted
    // or published: a failed build rejects the save with 400 and nothing
    // changes, so the published config and the live resolver can never
    // diverge (a rebuild that failed after publishing used to silently keep
    // the previous resolver, and a later no-op save would never retry it
    // without a restart). Runtime components take the network names
    // resolved to addresses.
    let resolved = config.with_networks_resolved();
    // The recursor sizes its per-name-server wait from the Client Timeout
    // when it is built (see `per_server_wait` in the recursive crate), so a
    // change to it needs a rebuild too whenever the recursor runs.
    let recursive_changed = old_config.recursive != config.recursive
        || old_config.authoritative.stub_zones != config.authoritative.stub_zones
        || (config.recursive.runs_recursor()
            && old_config.server.client_timeout_ms != config.server.client_timeout_ms);
    let new_resolver = if recursive_changed && config.recursive.enabled {
        Some(match build_resolver(&state, &resolved).await {
            Ok(resolver) => resolver,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("recursive resolver rebuild failed: {e}"),
                );
            }
        })
    } else {
        None
    };

    // Move the web listeners before the settings are stored: a port that
    // cannot be bound or a certificate that does not load rejects the whole
    // update, so the console is never left unreachable by a save. Last of
    // the checks, so an update refused for another reason never moves them.
    let web_moved = match &state.web_apply {
        Some(apply) if old_config.web != config.web => {
            if let Err(msg) = apply(config.web.clone()).await {
                return error_response(StatusCode::BAD_REQUEST, msg);
            }
            Some(apply)
        }
        _ => None,
    };

    // Persist the DB-owned runtime settings to the database, then publish
    // live. (The config file is no longer rewritten: it holds bootstrap
    // values only, and the DB overlay wins over it on every boot.)
    let store = state.catalog.store().clone();
    let overlay = daygle_dns_core::config::RuntimeSettings::capture(&config);
    if let Err(e) = run_blocking(move || store.put_runtime_settings(&overlay)).await {
        // Nothing was saved: the console goes back to where it was.
        if let Some(apply) = web_moved {
            if let Err(undo) = apply(old_config.web.clone()).await {
                tracing::warn!("could not put the web listeners back: {undo}");
            }
        }
        return map_err(e);
    }

    // Publish live, then ask for a listener rebuild when needed (only when a
    // listener-relevant section really changed: a no-op save must not bounce
    // every socket).
    let listeners_affected = listeners_affected
        && (old_config.server != config.server
            || old_config.dot != config.dot
            || old_config.doh != config.doh
            || old_config.doq != config.doq);
    state.config.store(Arc::new(config.clone()));
    // Advisory problems in the saved settings (settings that cannot all take
    // effect together) go to the Server Log, as they do at startup.
    for warning in config.warnings() {
        state.logs.warn("api", warning);
    }
    // A fusion mode names the score the gate compares, and every stored
    // assessment records the mode it was scored under. The configuration is
    // persisted and published first, so a row is only ever re-scored under a
    // mode the saved settings name. A re-score that fails wrote nothing (it
    // runs in one transaction), so putting the previous configuration back is
    // enough: the save stores no change and the rows keep describing the mode
    // still in force.
    if fusion_changed {
        if let Some(ai) = &state.ai {
            let engine = ai.clone();
            let settings = config.ai.clone();
            if let Err(e) = run_blocking(move || engine.rescore_for_settings(&settings)).await {
                let mut failures = Vec::new();
                let store = state.catalog.store().clone();
                let overlay = daygle_dns_core::config::RuntimeSettings::capture(&old_config);
                if let Err(undo) = run_blocking(move || store.put_runtime_settings(&overlay)).await
                {
                    failures.push(format!(
                        "could not put the previous runtime settings back: {undo}"
                    ));
                }
                state.config.store(Arc::new(old_config.clone()));
                if let Some(apply) = web_moved {
                    if let Err(undo) = apply(old_config.web.clone()).await {
                        failures.push(format!("could not put the web listeners back: {undo}"));
                    }
                }
                if failures.is_empty() {
                    return map_err(e);
                }
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "{e}; putting the previous configuration back did not fully succeed: {}",
                        failures.join("; ")
                    ),
                );
            }
        }
    }
    // Filtering-group schedules are read in the display time zone.
    daygle_dns_core::schedule::set_time_zone(&config.display.time_zone);
    // Server-side knobs read from their own state rather than the config
    // (the recursive lookup limit): a console change otherwise waited for a
    // restart or a config-file reload.
    if let Some(apply) = &state.apply_runtime {
        apply(&config);
    }
    if listeners_affected {
        if let Some(rebuild) = &state.request_dns_rebuild {
            rebuild();
        }
    }
    state
        .local_root
        .set_settings(config.recursive.local_root_in_effect());
    // Swap in the resolver built before the save (or drop it when recursion
    // was disabled) so upstreams, cache settings, conditional forwarders,
    // stub zones and recursion access apply to live traffic immediately and
    // together with the published config. No rebuild here: anything that
    // needed building happened before the persist step (see above).
    if recursive_changed {
        state.resolver.store(new_resolver.map(Arc::new));
    }
    // Hot-swap the per-request authoritative gates (AXFR + dynamic-update
    // policy) so the change applies to in-flight DNS traffic immediately,
    // not just after a restart. NOTIFY hooks are startup-built and need a
    // restart; the persisted config already carries them.
    // The published catalog zone is rebuilt at once; consumed catalogs are
    // read from the live config by their refresh loop.
    let catalog_changed =
        old_config.authoritative.catalog_zone != config.authoritative.catalog_zone;
    let ixfr_changed = old_config.authoritative.ixfr_journal_depth
        != config.authoritative.ixfr_journal_depth
        || old_config.authoritative.ixfr_max_records != config.authoritative.ixfr_max_records;
    let authoritative = config.authoritative.clone();
    let apply_state = state.clone();
    run_blocking(move || {
        if catalog_changed {
            if let Err(e) = apply_state
                .catalog
                .set_catalog_zone(&authoritative.catalog_zone)
            {
                apply_state
                    .logs
                    .warn("api", format!("cannot publish the catalog zone: {e}"));
            }
        }
        // The maintenance task reads these settings each cycle, but changing
        // them must also re-sign now.
        if apply_state.catalog.update_dnssec_settings(&authoritative) {
            if let Err(e) = apply_state.catalog.reload() {
                apply_state.logs.warn(
                    "api",
                    format!("cannot re-sign zones after a DNSSEC change: {e}"),
                );
            }
        }
        if ixfr_changed {
            if let Err(e) = apply_state.catalog.update_ixfr_settings(
                authoritative.ixfr_journal_depth,
                authoritative.ixfr_max_records,
            ) {
                apply_state
                    .logs
                    .warn("api", format!("cannot apply IXFR settings: {e}"));
            }
        }
    })
    .await;
    if authoritative_changed {
        state.catalog.update_gate_settings(
            resolved.authoritative.axfr_enabled,
            resolved.authoritative.axfr_networks.clone(),
            resolved.authoritative.allow_dynamic_updates,
            resolved.authoritative.update_networks.clone(),
        );
    }
    // Rebuild the policy engine so a Filter-AAAA change applies immediately,
    // regardless of whether the config-file watcher is enabled.
    if policy_changed {
        match daygle_dns_policy::build_engine(&resolved.policy) {
            // Rebuilding static policy must not discard domains already
            // fetched from remote sources (and the DoT-scoped set): the
            // source refresher owns those, and the live engine's are kept.
            Ok(engine) => daygle_dns_policy::publish_rebuilt(&state.policy, engine),
            Err(e) => tracing::warn!("policy rebuild after settings update failed: {e}"),
        }
    }
    // Hot-apply AI settings on the running engine: the plugin and scanner
    // read the swapped settings atomically, so enable/mode/thresholds/TTLs
    // apply immediately and the block snapshot is rebuilt with the new
    // invariants. Enabling a server that started with `[ai]` disabled (and
    // model/database switches) needs the startup path to build the engine -
    // the persisted overlay makes it effective on the next restart.
    if ai_changed {
        match &state.ai {
            Some(ai) => {
                // Rebuilding the snapshots reads SQLite: off the async workers.
                let restart = run_blocking({
                    let ai = ai.clone();
                    let mut settings = config.ai.clone();
                    if update
                        .ai
                        .as_ref()
                        .is_none_or(|ai| ai.block_threshold.is_none())
                    {
                        settings.block_threshold = ai.settings.load().block_threshold;
                    }
                    move || ai.apply_settings(&settings)
                })
                .await;
                if restart {
                    state.logs.warn(
                        "api",
                        "AI model, verifier or database settings changed; restart to load them"
                            .to_string(),
                    );
                }
            }
            None => {
                state.logs.info(
                    "api",
                    "AI settings stored; the scanner activates on the next restart".to_string(),
                );
            }
        }
    }
    // The trial in force was measured against the scoring this save replaces,
    // so it must not be able to put its own base threshold back over it. A
    // failure is named rather than failing a save that is already published.
    if ai_changed && fusion_changed {
        if let Some(ai) = &state.ai {
            let engine = ai.clone();
            if let Err(e) = run_blocking(move || engine.store.retire_threshold_trials()).await {
                state.logs.warn(
                    "api",
                    format!(
                        "the threshold trial in force could not be retired after the fusion mode changed ({e}); it still names the scoring that was replaced"
                    ),
                );
            }
        }
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        "settings updated via the console".to_string(),
    );
    let config = state.config.load_full();
    version::tagged(config_response(&config, ConfigView::Admin), &*config)
}

// ---- Managed TLS certificates --------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateInput {
    pub name: String,
    /// Subject name (used when generating a self-signed certificate; the CN/SAN).
    pub server_name: Option<String>,
    /// PEM certificate. Omit (together with `key_pem`) to generate self-signed.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// PEM private key. Must accompany `cert_pem`.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// IP addresses a generated self-signed certificate also names, so
    /// Windows and Apple devices can upgrade to it through Automatic
    /// Discovery (DDR). Ignored for an upload.
    #[serde(default)]
    pub addresses: Vec<String>,
}

pub(crate) fn validate_certificate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.starts_with('.')
        && !name.ends_with('.');
    if ok {
        Ok(())
    } else {
        Err(
            "name must be 1-64 characters using only letters, digits, '.', '_' or '-' (no leading/trailing dot)"
                .to_string(),
        )
    }
}

/// Which listeners currently reference a managed certificate (by name).
fn certificate_references(
    config: &daygle_dns_core::config::DaygleConfig,
) -> Vec<(String, &'static str)> {
    let mut refs = Vec::new();
    for (name, label) in [
        (&config.dot.certificate, "DoT"),
        (&config.doh.certificate, "DoH"),
        (&config.doq.certificate, "DoQ"),
    ] {
        if !name.is_empty() {
            refs.push((name.clone(), label));
        }
    }
    if config.web.https_enabled && !config.web.https_certificate.is_empty() {
        refs.push((config.web.https_certificate.clone(), "Web Console"));
    }
    refs
}

fn certificate_json(
    cert: &daygle_dns_authoritative::TlsCertificate,
    in_use: Vec<&'static str>,
) -> serde_json::Value {
    let stamp = |secs: i64| {
        chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0).map(|t| t.to_rfc3339())
    };
    let mut value = serde_json::json!({
        "name": cert.name,
        "server_name": cert.server_name,
        "created_at": cert.created_at,
        "in_use": in_use,
    });
    // Details read from the certificate itself (null when it cannot be read).
    let details = daygle_dns_dot::describe_certificate(&cert.cert_pem).ok();
    value["subject"] = serde_json::json!(details.as_ref().map(|d| &d.subject));
    value["issuer"] = serde_json::json!(details.as_ref().map(|d| &d.issuer));
    value["self_signed"] = serde_json::json!(details.as_ref().map(|d| d.self_signed));
    value["names"] = serde_json::json!(details.as_ref().map(|d| &d.names));
    value["not_before"] = serde_json::json!(details.as_ref().and_then(|d| stamp(d.not_before)));
    value["not_after"] = serde_json::json!(details.as_ref().and_then(|d| stamp(d.not_after)));
    value["key_type"] = serde_json::json!(details.as_ref().map(|d| &d.key_type));
    // A certificate authority in the chain on P-256, which browsers and
    // Windows stop trusting in 2027 (null when there is none).
    value["p256_ca"] = serde_json::json!(details.as_ref().and_then(|d| d.p256_ca.as_ref()));
    value
}

/// `GET /api/certificates` - list console-managed TLS certificates (metadata
/// only; PEM material is never returned to the GUI).
pub async fn list_certificates(State(state): State<AppState>) -> Response {
    run_blocking(move || match listed_certificates(&state) {
        Ok(items) => Json(items).into_response(),
        Err(e) => map_err(e),
    })
    .await
}

/// `GET /api/certificates/{name}` - one certificate as listed, with the
/// version `DELETE` takes as `If-Match`.
pub async fn get_certificate(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    run_blocking(move || {
        let found = state.catalog.store().certificate_state(&name);
        let listed =
            listed_certificates(&state).map(|items| items.into_iter().find(|c| c["name"] == name));
        match (found, listed) {
            (Ok(Some(found)), Ok(Some(cert))) => {
                version::tagged(Json(cert).into_response(), &certificate_version(&found))
            }
            (Err(e), _) | (_, Err(e)) => map_err(e),
            _ => error_response(StatusCode::NOT_FOUND, "certificate not found"),
        }
    })
    .await
}

/// What a certificate's version is made of. How its renewal goes makes no new
/// one; the certificate that comes of it does.
pub(crate) fn certificate_version(
    found: &daygle_dns_authoritative::store::CertificateState,
) -> [Option<Vec<String>>; 2] {
    let cert = found.cert.as_ref().map(|c| {
        [&c.server_name, &c.cert_pem, &c.key_pem, &c.created_at]
            .map(String::clone)
            .to_vec()
    });
    let acme = found.acme.as_ref().map(|a| {
        let mut parts = a.domains.clone();
        parts.push(a.challenge.clone());
        parts
    });
    [cert, acme]
}

fn listed_certificates(state: &AppState) -> daygle_dns_core::Result<Vec<serde_json::Value>> {
    let refs = certificate_references(&state.config.load_full());
    let shared = crate::ha::shared_certificates(state);
    let synced = crate::ha::synced_certificates(state);
    let store = state.catalog.store();
    let list = store.list_tls_certificates()?;
    let mut acme: std::collections::BTreeMap<String, _> = store
        .list_acme_certificates()?
        .into_iter()
        .map(|c| (c.name.clone(), c))
        .collect();
    let acme_json = |cert: &daygle_dns_authoritative::store::AcmeCertificate| {
        serde_json::json!({
            "domains": cert.domains,
            "challenge": cert.challenge,
            "status": if state.acme.is_issuing(&cert.name) { "pending" } else { cert.status.as_str() },
            "last_error": cert.last_error,
            "last_attempt": cert.last_attempt,
        })
    };
    let mut items: Vec<serde_json::Value> = list
        .iter()
        .map(|cert| {
            let in_use: Vec<&'static str> = refs
                .iter()
                .filter(|(name, _)| name == &cert.name)
                .map(|(_, label)| *label)
                .collect();
            let mut value = certificate_json(cert, in_use);
            value["shared"] = serde_json::json!(shared.contains(&cert.name));
            value["synced"] = serde_json::json!(synced.contains_key(&cert.name));
            value["acme"] = acme
                .remove(&cert.name)
                .as_ref()
                .map_or(serde_json::Value::Null, acme_json);
            value
        })
        .collect();
    // Requested but not issued yet.
    for cert in acme.values() {
        items.push(serde_json::json!({
            "name": cert.name,
            "server_name": cert.domains.first(),
            "created_at": null,
            "in_use": [],
            "subject": null,
            "issuer": null,
            "self_signed": null,
            "names": cert.domains,
            "not_before": null,
            "not_after": null,
            "acme": acme_json(cert),
        }));
    }
    items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(items)
}

/// `POST /api/certificates` - create (self-signed) or upload a TLS
/// certificate. Uploading with the same `name` replaces the existing entry;
/// listeners referencing the name are rebuilt so the new material applies.
pub async fn create_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<CertificateInput>,
) -> Response {
    let name = input.name.trim().to_string();
    if let Err(msg) = validate_certificate_name(&name) {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    if state.config.load().ha.is_backup()
        && crate::ha::synced_certificates(&state).contains_key(&name)
    {
        return crate::ha::backup_conflict(&state);
    }
    let server_name = input.server_name.unwrap_or_default().trim().to_string();

    let (cert_pem, key_pem, server_name) = match (input.cert_pem, input.key_pem) {
        (None, None) => {
            let sn = if server_name.is_empty() {
                "daygle.local".to_string()
            } else {
                server_name.clone()
            };
            let mut addresses = Vec::new();
            for raw in &input.addresses {
                let raw = raw.trim();
                if raw.is_empty() {
                    continue;
                }
                match raw.parse::<std::net::IpAddr>() {
                    Ok(address) => addresses.push(address),
                    Err(_) => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            format!("'{raw}' is not an IP address"),
                        )
                    }
                }
            }
            match daygle_dns_dot::generate_self_signed_pem_with_addresses(&sn, &addresses) {
                Ok((c, k)) => (c, k, sn),
                Err(e) => return map_err(e),
            }
        }
        (Some(cert_pem), Some(key_pem)) => {
            if let Err(e) = daygle_dns_dot::validate_pem_pair(&cert_pem, &key_pem) {
                return error_response(StatusCode::BAD_REQUEST, e.to_string());
            }
            (cert_pem, key_pem, server_name)
        }
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "provide cert_pem and key_pem together, or neither to generate a self-signed certificate",
            )
        }
    };

    let cert = daygle_dns_authoritative::TlsCertificate {
        name: name.clone(),
        server_name,
        cert_pem,
        key_pem,
        created_at: chrono::Utc::now().to_rfc3339(),
    };
    let mut refused = None;
    let stored = state.catalog.store().put_tls_certificate_if(&cert, |now| {
        let Some(now) = now else { return Ok(()) };
        // An ACME certificate is replaced by its CA, not by hand.
        if now.acme.is_some() {
            refused = Some(error_response(
                StatusCode::CONFLICT,
                format!("certificate '{name}' comes from an ACME CA and renews itself; delete it first to replace it"),
            ));
        } else if version::only_new(&headers) {
            refused = Some(error_response(
                StatusCode::PRECONDITION_FAILED,
                format!("a certificate named '{name}' already exists: choose another name"),
            ));
        } else if version::matches(&headers, &certificate_version(now)) {
            return Ok(());
        }
        Err(daygle_dns_core::error::DaygleError::Changed("the certificate".to_string()))
    });
    if let Err(e) = stored {
        return refused.unwrap_or_else(|| map_err(e));
    }
    certificate_stored(&state, &name).await;

    let in_use: Vec<&'static str> = certificate_references(&state.config.load_full())
        .into_iter()
        .filter(|(n, _)| n == &name)
        .map(|(_, l)| l)
        .collect();
    Json(certificate_json(&cert, in_use)).into_response()
}

/// Refresh the listeners that use a certificate just stored, so a
/// replacement (an upload, or an ACME renewal) applies straight away.
pub(crate) async fn certificate_stored(state: &AppState, name: &str) {
    let referenced = certificate_references(&state.config.load_full())
        .into_iter()
        .any(|(n, _)| n == name);
    if referenced {
        if let Some(rebuild) = &state.request_dns_rebuild {
            rebuild();
        }
        // The console's HTTPS listener picks the new pair up in place.
        let web = state.config.load_full().web.clone();
        if web.https_enabled && web.https_certificate == name {
            if let Some(apply) = &state.web_apply {
                if let Err(e) = apply(web).await {
                    tracing::warn!("web console certificate reload failed: {e}");
                }
            }
        }
    }
    state.logs.push(
        daygle_dns_core::LogLevel::Info,
        "api",
        format!(
            "certificate '{name}' {}",
            if referenced {
                "updated (listeners rebuilt)"
            } else {
                "saved"
            }
        ),
    );
}

// ---- ACME (Let's Encrypt) ---------------------------------------------------

/// `GET /.well-known/acme-challenge/{token}` - HTTP-01 challenge answers
/// while an ACME certificate is being issued.
pub async fn acme_http_challenge(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Response {
    match state.acme.http_response(&token) {
        Some(answer) => {
            ([(header::CONTENT_TYPE, "application/octet-stream")], answer).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `GET /api/acme` - the ACME settings.
pub async fn get_acme_settings(
    editor: Option<axum::Extension<ConfigEditor>>,
    State(state): State<AppState>,
    session: Option<axum::Extension<crate::Session>>,
) -> Response {
    let view = config_view(editor, session);
    run_blocking(move || acme_response(&state, view)).await
}

fn acme_response(state: &AppState, view: ConfigView) -> Response {
    let stored = crate::acme::settings(state);
    let mut settings = stored.clone();
    let mut secret_versions = serde_json::Map::new();
    // Write-only: the browser sees only whether one is stored.
    if !settings.cloudflare_api_token.is_empty() {
        let token = std::mem::replace(&mut settings.cloudflare_api_token, REDACTED.to_string());
        if let Ok(version) = version::of(&("cloudflare_api_token", token)) {
            secret_versions.insert("cloudflare_api_token".to_string(), version.into());
        }
    }
    let mut body = serde_json::json!({
        "settings": settings,
        "directory_url": settings.directory_url(),
        "lets_encrypt": crate::acme::LETS_ENCRYPT,
        "lets_encrypt_staging": crate::acme::LETS_ENCRYPT_STAGING,
    });
    if !matches!(view, ConfigView::ReadOnly) {
        body["secret_versions"] = secret_versions.into();
    }
    version::tagged(Json(body).into_response(), &stored)
}

/// `PUT /api/acme` - save the ACME settings.
pub async fn put_acme_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(settings): axum::Json<crate::acme::AcmeSettings>,
) -> Response {
    let guard = state.config_write.clone().lock_owned().await;
    let saved = run_blocking({
        let state = state.clone();
        move || {
            let _config_write = guard;
            let stored = crate::acme::settings(&state);
            version::check(&headers, &stored)?;
            let cloudflare_api_token = if settings.cloudflare_api_token == REDACTED {
                stored.cloudflare_api_token
            } else {
                settings.cloudflare_api_token.trim().to_string()
            };
            let settings = crate::acme::AcmeSettings {
                email: settings.email.trim().to_string(),
                directory: settings.directory.trim().to_string(),
                cloudflare_api_token,
                ..settings
            };
            crate::acme::save_settings(&state, &settings)
                .map_err(|e| error_response(StatusCode::BAD_REQUEST, e))
        }
    })
    .await;
    match saved {
        Ok(()) => run_blocking(move || acme_response(&state, ConfigView::Admin)).await,
        Err(response) => response,
    }
}

#[derive(Deserialize)]
pub struct AcmeCertificateInput {
    name: String,
    domains: Vec<String>,
    #[serde(default)]
    challenge: String,
}

/// Start issuing an ACME certificate in the background.
fn spawn_acme_issue(state: &AppState, name: String) {
    let state = state.clone();
    tokio::spawn(async move {
        let _ = crate::acme::issue(&state, &name).await;
    });
}

/// Start the claimed ([`crate::acme::Acme::claim`]) request for `name` in
/// the background.
fn spawn_claimed_acme_issue(state: &AppState, name: String) {
    let state = state.clone();
    tokio::spawn(async move {
        let _ = crate::acme::issue_claimed(&state, &name).await;
    });
}

/// `POST /api/certificates/acme` `{name, domains, challenge}` - request a
/// certificate from the ACME CA. Issuing runs in the background (`202`);
/// the certificate list shows how it went.
pub async fn request_acme_certificate(
    State(state): State<AppState>,
    axum::Json(input): axum::Json<AcmeCertificateInput>,
) -> Response {
    run_blocking(move || {
        let name = input.name.trim().to_string();
        if let Err(msg) = validate_certificate_name(&name) {
            return error_response(StatusCode::BAD_REQUEST, msg);
        }
        let challenge = match input.challenge.trim() {
            "" => "http",
            c if crate::acme::CHALLENGES.contains(&c) => c,
            other => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("unknown challenge '{other}': use http, dns or cloudflare"),
                )
            }
        };
        let domains = match crate::acme::check_domains(&input.domains, challenge) {
            Ok(d) => d,
            Err(e) => return error_response(StatusCode::BAD_REQUEST, e),
        };
        let settings = crate::acme::settings(&state);
        if !settings.agree_terms {
            return error_response(
                StatusCode::BAD_REQUEST,
                "accept the CA's terms of service in the Let's Encrypt settings first",
            );
        }
        if challenge == "cloudflare" && settings.cloudflare_api_token.is_empty() {
            return error_response(
                StatusCode::BAD_REQUEST,
                "set a Cloudflare API token in the Let's Encrypt settings first",
            );
        }
        let cert = daygle_dns_authoritative::store::AcmeCertificate {
            name: name.clone(),
            domains,
            challenge: challenge.to_string(),
            status: "pending".to_string(),
            last_error: String::new(),
            last_attempt: 0,
        };
        match state.catalog.store().add_acme_certificate(&cert) {
            Ok(true) => {}
            Ok(false) => {
                return error_response(
                    StatusCode::CONFLICT,
                    format!("a certificate named '{name}' already exists"),
                )
            }
            Err(e) => return map_err(e),
        }
        spawn_acme_issue(&state, name);
        (StatusCode::ACCEPTED, Json(cert)).into_response()
    })
    .await
}

/// `POST /api/certificates/{name}/renew` - renew an ACME certificate now.
pub async fn renew_acme_certificate(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    run_blocking(move || {
        match state.catalog.store().get_acme_certificate(&name) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return error_response(
                    StatusCode::NOT_FOUND,
                    format!("'{name}' is not an ACME certificate"),
                )
            }
            Err(e) => return map_err(e),
        }
        // Claimed before answering: the list the console reloads next
        // must already show it pending, or the console never follows it.
        if !state.acme.claim(&name) {
            return error_response(
                StatusCode::CONFLICT,
                format!("certificate '{name}' is already being requested"),
            );
        }
        spawn_claimed_acme_issue(&state, name);
        StatusCode::ACCEPTED.into_response()
    })
    .await
}

/// `DELETE /api/certificates/{name}` - remove a managed certificate. A
/// certificate still selected by a listener cannot be deleted.
pub async fn delete_certificate(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    // Held so that no listener starts to use it meanwhile.
    let guard = state.config_write.clone().lock_owned().await;
    run_blocking(move || {
        let _config_write = guard;
        let name = name.trim().to_string();
        let in_use: Vec<&'static str> = certificate_references(&state.config.load_full())
            .into_iter()
            .filter(|(n, _)| n == &name)
            .map(|(_, l)| l)
            .collect();
        if !in_use.is_empty() {
            return error_response(
                StatusCode::CONFLICT,
                format!(
                    "certificate '{name}' is in use by {}; change the listener first",
                    in_use.join(" and ")
                ),
            );
        }
        let check = version::guard(&headers, certificate_version);
        match state.catalog.store().delete_tls_certificate(&name, &check) {
            Ok(true) => {}
            Ok(false) => return error_response(StatusCode::NOT_FOUND, "certificate not found"),
            Err(e) => return map_err(e),
        }
        state.logs.push(
            daygle_dns_core::LogLevel::Info,
            "api",
            format!("certificate '{name}' deleted"),
        );
        StatusCode::NO_CONTENT.into_response()
    })
    .await
}

// ---- GUI ----------------------------------------------------------------

pub async fn gui_index() -> Response {
    serve_gui("")
}

pub async fn gui_asset(Path(path): Path<String>) -> Response {
    serve_gui(&path)
}

fn serve_gui(path: &str) -> Response {
    match daygle_dns_gui::lookup(path) {
        Some(asset) => {
            let headers = [
                (header::CONTENT_TYPE, asset.content_type),
                (header::CACHE_CONTROL, asset.cache_control()),
            ];
            (headers, asset.bytes).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Guards the settings-persistence contract: every section `PUT /api/config`
/// accepts (and the console sends) must be captured into the database
/// overlay ([`daygle_dns_core::config::RuntimeSettings`]), which is applied
/// over the config file on every boot. A section the overlay does not
/// capture applies to the running server and then reverts to the config
/// file's values at the next restart or update - exactly what happened to
/// the `[logging]` and `[api]` sections before the overlay learned them.
#[cfg(test)]
mod settings_persistence_tests {
    use super::*;

    #[test]
    fn threat_block_entry_respects_expiry_and_exact_host_scope() {
        use daygle_dns_ml::scanner::ActiveBlock;
        let mut snapshot = daygle_dns_ml::scanner::BlockSnapshot::new();
        snapshot.insert(
            "login.example".into(),
            ActiveBlock {
                source: None,
                category: "phishing".into(),
                expires_at: 10,
                exact_host: true,
            },
        );
        assert!(threat_block_entry("login.example", &snapshot, 9).is_some());
        assert!(threat_block_entry("sub.login.example", &snapshot, 9).is_none());
        assert!(threat_block_entry("login.example", &snapshot, 10).is_none());
        snapshot.get_mut("login.example").unwrap().exact_host = false;
        assert!(threat_block_entry("sub.login.example", &snapshot, 9).is_some());
    }

    /// Keep in sync with the fields of [`SettingsUpdate`] above: one entry
    /// per section the settings API accepts. The test below then refuses to
    /// match when either side drifts (a new `SettingsUpdate` section, a new
    /// overlay field, or a renamed one), so the fix always forces a
    /// decision about persistence instead of a silent revert.
    const SETTINGS_SECTIONS: &[&str] = &[
        "server",
        "recursive",
        "dot",
        "doh",
        "doq",
        "api",
        "policy",
        "authoritative",
        "ai",
        "display",
        "web",
        "logging",
        "syslog",
        "log_export",
        "dnstap",
        "telemetry",
        "rrl",
        "rate_limit",
        "rpz",
        "block_page",
        "dhcp",
        "ddr",
        "accounts",
        "reports",
        "alerts",
        "dns64",
        "ecs",
        "updates",
    ];

    /// Overlay fields the settings API does not accept: they are saved
    /// through their own endpoints, which capture the overlay there -
    /// `networks` from the Settings → Networks page (networks.rs), `ha` from the High Availability page (ha.rs).
    const OVERLAY_ONLY_SECTIONS: &[&str] = &["networks", "ha"];

    #[test]
    fn runtime_overlay_captures_every_settings_section() {
        // 1. Every listed name must really be a `SettingsUpdate` field:
        //    unknown fields are refused, so a typo or rename fails here.
        let update: SettingsUpdate = serde_json::from_value(serde_json::value::Value::Object(
            SETTINGS_SECTIONS
                .iter()
                .map(|name| (name.to_string(), serde_json::Value::Null))
                .collect(),
        ))
        .expect("SETTINGS_SECTIONS no longer matches the fields of SettingsUpdate");

        // 2. Nothing may be missing from the list: serialize a default
        //    update (every section present as null) and check the listed
        //    names cover all of them.
        let update_json = serde_json::to_value(&update).expect("update cannot serialize");
        let request_fields = update_json
            .as_object()
            .expect("SettingsUpdate must be an object")
            .keys()
            .count();
        assert_eq!(
            request_fields,
            SETTINGS_SECTIONS.len(),
            "a SettingsUpdate field is missing from SETTINGS_SECTIONS"
        );

        // 3. The overlay must capture every section the API accepts.
        let overlay = daygle_dns_core::config::RuntimeSettings::capture(
            &daygle_dns_core::config::DaygleConfig::default(),
        );
        let overlay_json =
            serde_json::to_value(&overlay).expect("RuntimeSettings cannot serialize");
        let mut overlay_keys: Vec<String> = overlay_json
            .as_object()
            .expect("RuntimeSettings must serialize to an object")
            .keys()
            .cloned()
            .collect();
        let mut listed: Vec<String> = SETTINGS_SECTIONS
            .iter()
            .chain(OVERLAY_ONLY_SECTIONS.iter())
            .map(|s| s.to_string())
            .collect();
        overlay_keys.sort();
        listed.sort();
        assert_eq!(
            overlay_keys, listed,
            "RuntimeSettings::capture does not capture every settings section"
        );
    }
}

#[cfg(test)]
mod secondary_mutation_tests {
    use super::*;

    #[test]
    fn database_error_does_not_permit_zone_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zones.sqlite");
        let store = ZoneStore::open(path.to_str().unwrap()).unwrap();
        assert!(reject_secondary_mutation(&store, "example").is_none());

        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute("DROP TABLE secondary_zones", [])
            .unwrap();
        let response = reject_secondary_mutation(&store, "example").unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[cfg(test)]
mod storage_worker_tests {
    use super::*;
    use std::future::{poll_fn, Future};
    use std::sync::mpsc;
    use std::task::Poll;

    #[tokio::test(flavor = "current_thread")]
    async fn a_locked_sqlite_database_does_not_block_the_device_handler_poll() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("devices.sqlite");
        let store = ZoneStore::open(path.to_str().unwrap()).unwrap();
        let mut state = AppState::for_tests(None);
        state.catalog = Arc::new(
            daygle_dns_authoritative::AuthorityCatalog::new(store.clone(), Default::default())
                .unwrap(),
        );

        let connection = rusqlite::Connection::open(path).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let (unlock, held) = mpsc::channel();
        let releaser = std::thread::spawn(move || {
            // A failing implementation must not deadlock the test.
            let _ = held.recv_timeout(Duration::from_secs(2));
            connection.execute_batch("ROLLBACK").unwrap();
        });

        let mut request = Box::pin(set_device_name(
            State(state),
            HeaderMap::new(),
            Json(DeviceNameInput {
                address: "192.0.2.10".into(),
                mac: String::new(),
                name: "test device".into(),
            }),
        ));
        let first = poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx))).await;
        let _ = unlock.send(());
        releaser.join().unwrap();
        assert!(first.is_pending(), "SQLite blocked the first handler poll");

        let response = request.await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            store.list_device_names().unwrap(),
            vec![("192.0.2.10".into(), "test device".into())]
        );
    }
}
