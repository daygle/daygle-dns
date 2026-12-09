//! Reports: summaries of the query log, shown in the console (the Reports
//! page) and sent on a schedule to the alert destinations.

use std::time::Duration;

use daygle_dns_authoritative::store::QueryLogReport;
use daygle_dns_core::alerts::{Alert, AlertKind};
use daygle_dns_core::config::ReportSettings;
use tokio_util::sync::CancellationToken;

use crate::AppState;

/// The named setting that remembers when the last scheduled report went
/// out (UNIX seconds), so a restart does not send it twice.
const LAST_SENT: &str = "reports_last_sent";

/// The query-log summary for the last `period`.
pub fn summary(
    state: &AppState,
    period: Duration,
    client: Option<&str>,
    top: usize,
) -> Result<QueryLogReport, String> {
    let since =
        chrono::Utc::now() - chrono::Duration::from_std(period).map_err(|e| e.to_string())?;
    state
        .catalog
        .store()
        .query_log_report(&since.to_rfc3339(), client, top)
        .map_err(|e| e.to_string())
}

fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// How a query was answered, as the console's Reports page names it.
fn outcome_label(outcome: &str) -> &str {
    match outcome {
        "recursive" => "Resolved",
        "authoritative" => "Your zones",
        "split_horizon" => "Split horizon",
        "blocked" => "Blocked",
        "rate_limited" => "Rate limited",
        "error" => "Error",
        other => other,
    }
}

/// What blocked a query (a `BlockReason` source), as the console names it.
fn block_source_label(source: &str) -> &str {
    match source {
        "blocklist_source" => "Blocklists",
        "blocklist" => "Custom Block",
        "group" => "Filtering Group",
        "service" => "Blocked Service",
        "group_blocklist" => "Group Blocklist",
        "ai" => "AI Scanner",
        "rpz" => "Response Policy Zone",
        "cname" => "CNAME Inspection",
        "denied_network" => "Denied Network",
        "listener" => "Listener Access",
        "aaaa_filter" => "Filter AAAA",
        "client_rule" => "Client Rule",
        "safe_search" => "Safe Search",
        "plugin" => "Plugin",
        "" => "Unknown (logged before reasons were kept)",
        other => other,
    }
}

/// A query's transport, as the console names it.
fn protocol_label(protocol: &str) -> &str {
    match protocol {
        "udp" => "UDP",
        "tcp" => "TCP",
        "tls" => "DNS over TLS",
        "https" => "DNS over HTTPS",
        "h3" => "DNS over HTTP/3",
        "quic" => "DNS over QUIC",
        other => other,
    }
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        "0%".to_string()
    } else {
        format!("{:.1}%", part as f64 * 100.0 / whole as f64)
    }
}

/// The report as plain text: a title and the body. `labels` names clients
/// (address -> device name).
pub fn render(
    report: &QueryLogReport,
    settings: &ReportSettings,
    labels: &std::collections::HashMap<String, String>,
) -> (String, String) {
    let period = if settings.frequency == "daily" {
        "the last 24 hours"
    } else {
        "the last 7 days"
    };
    let title = if settings.frequency == "daily" {
        "Daily DNS report".to_string()
    } else {
        "Weekly DNS report".to_string()
    };
    let mut text = format!(
        "DNS activity for {period} (retained query log entries):\n\n\
         Queries: {}\nBlocked: {} ({})\nDevices: {}\n",
        number(report.queries),
        number(report.blocked),
        percent(report.blocked, report.queries),
        number(report.clients_seen),
    );
    let list = |text: &mut String, heading: &str, rows: &[(String, String)]| {
        text.push_str(&format!("\n{heading}:\n"));
        if rows.is_empty() {
            text.push_str("  (none)\n");
        }
        for (i, (name, value)) in rows.iter().enumerate() {
            text.push_str(&format!("  {:>2}. {name}  {value}\n", i + 1));
        }
    };
    let names = |rows: &[daygle_dns_authoritative::store::NameCount]| {
        rows.iter()
            .map(|r| (r.name.clone(), number(r.count)))
            .collect::<Vec<_>>()
    };
    // Blocked names, with the rule that blocked most of them as the
    // reason (like the console's Most Blocked list).
    let blocked_names = |rows: &[daygle_dns_authoritative::store::BlockedName]| {
        rows.iter()
            .map(|r| {
                let reason = if r.source.is_empty() {
                    String::new()
                } else {
                    let mut text = r.source.replace('_', " ");
                    if let Some(matched) = r.matched.as_deref().filter(|m| !m.is_empty()) {
                        text.push_str(": ");
                        text.push_str(matched);
                    }
                    if let Some(group) = r.group.as_deref().filter(|g| !g.is_empty()) {
                        text.push_str(&format!(" ({group})"));
                    }
                    text
                };
                (
                    r.name.clone(),
                    if reason.is_empty() {
                        number(r.count)
                    } else {
                        format!("{} ({reason})", number(r.count))
                    },
                )
            })
            .collect::<Vec<_>>()
    };
    list(&mut text, "Most asked domains", &names(&report.top_domains));
    list(
        &mut text,
        "Most blocked domains",
        &blocked_names(&report.top_blocked),
    );
    let devices: Vec<(String, String)> = report
        .clients
        .iter()
        .map(|c| {
            (
                match labels.get(&c.client) {
                    Some(name) => format!("{name} ({})", c.client),
                    None => c.client.clone(),
                },
                format!(
                    "{} queries, {} blocked",
                    number(c.queries),
                    number(c.blocked)
                ),
            )
        })
        .collect();
    list(&mut text, "Most active devices", &devices);
    // Shares of all queries, or (block sources) of all blocks.
    let shares = |rows: &[daygle_dns_authoritative::store::NameCount],
                  whole: u64,
                  label: &dyn Fn(&str) -> String| {
        rows.iter()
            .map(|r| {
                (
                    label(&r.name),
                    format!("{} ({})", number(r.count), percent(r.count, whole)),
                )
            })
            .collect::<Vec<_>>()
    };
    list(
        &mut text,
        "How queries were answered",
        &shares(&report.outcomes, report.queries, &|o| {
            outcome_label(o).to_string()
        }),
    );
    list(
        &mut text,
        "Blocked by",
        &shares(&report.block_sources, report.blocked, &|s| {
            block_source_label(s).to_string()
        }),
    );
    list(
        &mut text,
        "Response codes",
        &shares(&report.rcodes, report.queries, &|r| {
            if r.is_empty() { "Not recorded" } else { r }.to_string()
        }),
    );
    let failing: Vec<(String, String)> = report
        .failing
        .iter()
        .map(|f| (f.name.clone(), format!("{} {}", number(f.count), f.rcode)))
        .collect();
    list(&mut text, "Most failing domains", &failing);
    let lat = &report.latency;
    if lat.queries > 0 {
        text.push_str(&format!(
            "\nResponse times (resolved queries): average {} ms, median {} ms, \
             95% within {} ms, slowest {} ms\n",
            lat.average_ms, lat.median_ms, lat.p95_ms, lat.max_ms
        ));
    }
    list(
        &mut text,
        "Transports",
        &shares(&report.protocols, report.queries, &|p| {
            protocol_label(p).to_string()
        }),
    );
    let accounts = &report.dns_accounts;
    if accounts.with_account + accounts.without_account > 0 {
        text.push_str(&format!(
            "\nDNS account coverage (logged encrypted queries): {} with a recognized account, \
             {} without. Unlogged refusals are not included.\n",
            number(accounts.with_account),
            number(accounts.without_account),
        ));
    }
    if report.new_names_total > 0 {
        let new: Vec<(String, String)> = report
            .new_names
            .iter()
            .map(|n| (n.name.clone(), format!("{} queries", number(n.queries))))
            .collect();
        list(
            &mut text,
            &format!(
                "New domains ({} first asked in this period; the newest)",
                number(report.new_names_total)
            ),
            &new,
        );
    }
    if !report.zones.is_empty() {
        let zones: Vec<(String, String)> = report
            .zones
            .iter()
            .map(|z| {
                (
                    z.zone.clone(),
                    format!(
                        "{} queries, {} NXDOMAIN",
                        number(z.queries),
                        number(z.nxdomain)
                    ),
                )
            })
            .collect();
        list(&mut text, "Your zones", &zones);
    }
    if report.queries == 0 {
        text.push_str(
            "\nNo queries were logged. The report reads the query log, which is \
             kept while Settings -> Logging -> Keep a Searchable Query Log is on.\n",
        );
    }
    (title, text)
}

/// Build and send the report now with `settings`, to the alert
/// destinations. The error names what failed.
pub async fn send(state: &AppState, settings: &ReportSettings) -> Result<(), String> {
    let alerts = state.config.load().alerts.clone();
    if alerts.webhook_url.trim().is_empty() && !alerts.email_configured() {
        return Err(
            "set up a webhook or email under Settings -> Notifications first: reports go there"
                .to_string(),
        );
    }
    let period = settings.period();
    let top = settings.top;
    let report_state = state.clone();
    let report =
        crate::handlers::run_blocking(move || summary(&report_state, period, None, top)).await?;
    let names = crate::devices::labels(state, period).await;
    let (title, mut message) = render(&report, settings, &names);
    // How often the AI's own findings proved right, when the AI is running.
    if let Some(ai) = state.ai.clone() {
        if let Ok(Ok(line)) = tokio::task::spawn_blocking(move || ai.accuracy_report_line()).await {
            message.push_str(&format!("\n{line}\n"));
        }
    }
    let alert = Alert {
        kind: AlertKind::Report,
        key: "report".to_string(),
        title,
        message,
    };
    crate::alerts::deliver(&alerts, &alert).await
}

/// Whether the scheduled report is due at `now` (in the display time
/// zone), given when it last went out (UNIX seconds).
fn due(
    settings: &ReportSettings,
    now: daygle_dns_core::schedule::WeekTime,
    now_unix: i64,
    last_sent: i64,
) -> bool {
    let hour_matches = now.minute / 60 == u32::from(settings.hour);
    let day_matches = settings.frequency == "daily" || settings.weekday_index() == Some(now.day);
    // Well past the previous one, so one report goes out per period.
    let gap = if settings.frequency == "daily" {
        20
    } else {
        6 * 24
    } * 3600;
    hour_matches && day_matches && now_unix - last_sent >= gap
}

/// Send the scheduled report when it is due, until `shutdown`.
pub async fn run_reports(state: AppState, shutdown: CancellationToken) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
        let settings = state.config.load().reports.clone();
        if !settings.enabled {
            continue;
        }
        let store = state.catalog.store().clone();
        let frequency_settings = settings.clone();
        let ready = crate::handlers::run_blocking(move || {
            let last_sent = store
                .get_named_setting(LAST_SENT)
                .ok()
                .flatten()
                .unwrap_or(0);
            let now_unix = chrono::Utc::now().timestamp();
            if !due(
                &frequency_settings,
                daygle_dns_core::schedule::now(),
                now_unix,
                last_sent,
            ) {
                return false;
            }
            // Recorded first: a failing destination is retried next period,
            // not every minute.
            let _ = store.put_named_setting(LAST_SENT, &now_unix);
            true
        })
        .await;
        if !ready {
            continue;
        }
        match send(&state, &settings).await {
            Ok(()) => state.logs.info("reports", "scheduled report sent"),
            Err(e) => state.logs.warn(
                "reports",
                format!("the scheduled report could not be sent: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daygle_dns_core::schedule::WeekTime;

    #[test]
    fn reports_are_due_once_per_period_at_their_hour() {
        let weekly = ReportSettings {
            enabled: true,
            weekday: "tue".to_string(),
            hour: 8,
            ..ReportSettings::default()
        };
        let tue_0810 = WeekTime {
            day: 1,
            minute: 8 * 60 + 10,
        };
        let now = 10_000_000;
        assert!(due(&weekly, tue_0810, now, 0));
        assert!(!due(&weekly, tue_0810, now, now - 3600), "already sent");
        assert!(
            !due(
                &weekly,
                WeekTime {
                    day: 2,
                    minute: 8 * 60
                },
                now,
                0
            ),
            "wrong day"
        );
        assert!(
            !due(
                &weekly,
                WeekTime {
                    day: 1,
                    minute: 9 * 60
                },
                now,
                0
            ),
            "wrong hour"
        );
        let daily = ReportSettings {
            frequency: "daily".to_string(),
            ..weekly
        };
        assert!(due(
            &daily,
            WeekTime {
                day: 5,
                minute: 8 * 60
            },
            now,
            now - 86_000
        ));
    }

    #[tokio::test]
    async fn report_endpoint_serializes_dns_account_traffic() {
        use axum::{body::Body, http::Request};
        use daygle_dns_authoritative::store::QueryLogRow;
        use tower::ServiceExt;

        let state = AppState::for_tests(None);
        state
            .catalog
            .store()
            .insert_query_log(&QueryLogRow {
                id: 0,
                ts: chrono::Utc::now().to_rfc3339(),
                client: "192.0.2.5".to_string(),
                qname: "example.test".to_string(),
                qtype: "A".to_string(),
                protocol: "tls".to_string(),
                outcome: "recursive".to_string(),
                rcode: Some("NOERROR".to_string()),
                elapsed_ms: 5,
                block: None,
                account: Some("Phone".to_string()),
            })
            .unwrap();
        let response = crate::router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/reports?hours=24&client=192.0.2.5")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            data["report"]["dns_accounts"],
            serde_json::json!({
                "with_account": 1, "without_account": 0,
                "top_accounts": [{"account": "Phone", "queries": 1, "blocked": 0}],
            })
        );
    }

    #[test]
    fn the_text_lists_totals_and_tops() {
        let report = QueryLogReport {
            since: String::new(),
            queries: 12_345,
            blocked: 1_234,
            clients_seen: 3,
            clients: vec![
                daygle_dns_authoritative::store::ClientActivity {
                    client: "192.168.1.7".to_string(),
                    queries: 10_000,
                    blocked: 1_000,
                    last_seen: String::new(),
                },
                daygle_dns_authoritative::store::ClientActivity {
                    client: "192.168.1.8".to_string(),
                    queries: 10,
                    blocked: 0,
                    last_seen: String::new(),
                },
            ],
            top_domains: vec![daygle_dns_authoritative::store::NameCount {
                name: "example.com".to_string(),
                count: 500,
            }],
            top_blocked: vec![],
            outcomes: vec![daygle_dns_authoritative::store::NameCount {
                name: "recursive".to_string(),
                count: 11_111,
            }],
            block_sources: vec![daygle_dns_authoritative::store::NameCount {
                name: "blocklist_source".to_string(),
                count: 1_234,
            }],
            failing: vec![daygle_dns_authoritative::store::FailingName {
                name: "gone.example".to_string(),
                rcode: "NXDOMAIN".to_string(),
                count: 42,
            }],
            protocols: vec![daygle_dns_authoritative::store::NameCount {
                name: "https".to_string(),
                count: 12_345,
            }],
            latency: daygle_dns_authoritative::store::LatencySummary {
                queries: 11_111,
                average_ms: 21,
                median_ms: 2,
                p95_ms: 90,
                max_ms: 1_500,
            },
            dns_accounts: daygle_dns_authoritative::store::DnsAccountTraffic {
                with_account: 10_000,
                without_account: 2_345,
                top_accounts: vec![daygle_dns_authoritative::store::DnsAccountActivity {
                    account: "Private account name".to_string(),
                    queries: 10_000,
                    blocked: 1_000,
                }],
            },
            new_names_total: 7,
            new_names: vec![daygle_dns_authoritative::store::NewName {
                name: "new.example".to_string(),
                first_seen: String::new(),
                queries: 3,
                blocked: 0,
            }],
            ..QueryLogReport::default()
        };
        let names = [("192.168.1.8".to_string(), "Kids-iPad".to_string())].into();
        let (title, text) = render(&report, &ReportSettings::default(), &names);
        assert_eq!(title, "Weekly DNS report");
        assert!(text.contains("Queries: 12,345"), "{text}");
        assert!(text.contains("Blocked: 1,234 (10.0%)"), "{text}");
        assert!(text.contains("1. example.com  500"), "{text}");
        assert!(
            text.contains("192.168.1.7  10,000 queries, 1,000 blocked"),
            "{text}"
        );
        assert!(text.contains("(none)"), "{text}");
        assert!(
            text.contains("Kids-iPad (192.168.1.8)  10 queries"),
            "{text}"
        );
        assert!(text.contains("1. Resolved  11,111 (90.0%)"), "{text}");
        assert!(text.contains("1. Blocklists  1,234 (100.0%)"), "{text}");
        assert!(text.contains("1. gone.example  42 NXDOMAIN"), "{text}");
        assert!(
            text.contains("average 21 ms, median 2 ms, 95% within 90 ms, slowest 1500 ms"),
            "{text}"
        );
        assert!(
            text.contains("1. DNS over HTTPS  12,345 (100.0%)"),
            "{text}"
        );
        assert!(
            text.contains("10,000 with a recognized account, 2,345 without"),
            "{text}"
        );
        assert!(!text.contains("Private account name"), "{text}");
        assert!(text.contains("New domains (7 first asked"), "{text}");
        assert!(text.contains("1. new.example  3 queries"), "{text}");
        assert!(!text.contains("Your zones"), "no zones, no section: {text}");
    }
}
