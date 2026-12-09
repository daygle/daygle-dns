//! OpenTelemetry export: traces of sampled queries and the server's
//! metrics, sent to a collector over OTLP/HTTP with JSON encoding (the
//! OpenTelemetry Collector's `otlphttp` receiver on port 4318 takes it, as
//! do Grafana Alloy, Jaeger, Honeycomb and most backends).
//!
//! The `[telemetry]` settings are read every few seconds, so a change in
//! Settings applies at once: the sampling ratio is handed to
//! [`daygle_dns_core::telemetry`], which records the spans, and the spans
//! it buffered are sent in batches. Metrics are the same counters, gauges
//! and histogram `/api/metrics/prometheus` shows, converted to OTLP
//! (cumulative sums, gauges and an explicit-bucket histogram), so both
//! views always agree.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use daygle_dns_core::config::{DaygleConfig, TelemetrySettings};
use daygle_dns_core::telemetry::{self, Span, SpanKind, Value};
use daygle_dns_core::LogStore;
use serde::Serialize;
use serde_json::{json, Value as Json};
use tokio_util::sync::CancellationToken;

/// How often buffered spans are sent and the settings re-read.
const FLUSH_EVERY: Duration = Duration::from_secs(5);
/// Most spans in one request.
const BATCH: usize = 512;
/// How long one POST may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Renders the server's metrics in the Prometheus text format.
pub type MetricsText = Arc<dyn Fn() -> String + Send + Sync>;

/// Counters for the console.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct TelemetryStatus {
    /// Spans delivered since start.
    pub spans_sent: u64,
    /// Spans dropped since start (buffer full or collector unreachable).
    pub spans_dropped: u64,
    /// Metric exports delivered since start.
    pub metric_exports: u64,
    /// Why the last export failed, while the collector keeps failing.
    pub last_error: Option<String>,
}

pub struct OtelExporter {
    config: Arc<ArcSwap<DaygleConfig>>,
    metrics: MetricsText,
    host: String,
    started: SystemTime,
    spans_sent: AtomicU64,
    spans_dropped: AtomicU64,
    metric_exports: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl OtelExporter {
    /// Start the exporter. It does nothing until `[telemetry]` is enabled.
    pub fn start(
        config: Arc<ArcSwap<DaygleConfig>>,
        metrics: MetricsText,
        logs: Arc<LogStore>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let exporter = Arc::new(Self {
            config,
            metrics,
            host: daygle_dns_core::config::detect_server_name().unwrap_or_default(),
            started: SystemTime::now(),
            spans_sent: AtomicU64::new(0),
            spans_dropped: AtomicU64::new(0),
            metric_exports: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });
        tokio::spawn(run(exporter.clone(), logs, shutdown));
        exporter
    }

    pub fn status(&self) -> TelemetryStatus {
        TelemetryStatus {
            spans_sent: self.spans_sent.load(Ordering::Relaxed),
            spans_dropped: self.spans_dropped.load(Ordering::Relaxed),
            metric_exports: self.metric_exports.load(Ordering::Relaxed),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    fn set_error(&self, error: Option<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = error;
    }
}

fn unix_nanos(time: SystemTime) -> String {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        .to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn attribute(key: &str, value: &Value) -> Json {
    let value = match value {
        Value::Str(s) => json!({ "stringValue": s }),
        // OTLP/JSON carries 64-bit integers as strings.
        Value::Int(i) => json!({ "intValue": i.to_string() }),
        Value::Bool(b) => json!({ "boolValue": b }),
    };
    json!({ "key": key, "value": value })
}

/// The OTLP resource: what produced the data.
fn resource(settings: &TelemetrySettings, host: &str) -> Json {
    let mut attributes = vec![
        attribute("service.name", &Value::from(settings.service())),
        attribute("service.version", &Value::from(env!("CARGO_PKG_VERSION"))),
    ];
    if !host.is_empty() {
        attributes.push(attribute("host.name", &Value::from(host)));
    }
    json!({ "attributes": attributes })
}

fn scope() -> Json {
    json!({ "name": "daygle-dns", "version": env!("CARGO_PKG_VERSION") })
}

/// The `ExportTraceServiceRequest` body for `spans`.
pub fn traces_body(settings: &TelemetrySettings, host: &str, spans: &[Span]) -> Json {
    let spans: Vec<Json> = spans
        .iter()
        .map(|span| {
            let mut out = json!({
                "traceId": hex(&span.context.trace_id),
                "spanId": hex(&span.context.span_id),
                "name": span.name,
                // SPAN_KIND_SERVER = 2, SPAN_KIND_CLIENT = 3.
                "kind": match span.kind {
                    SpanKind::Server => 2,
                    SpanKind::Client => 3,
                },
                "startTimeUnixNano": unix_nanos(span.start),
                "endTimeUnixNano": unix_nanos(span.end),
                "attributes": span
                    .attributes
                    .iter()
                    .map(|(k, v)| attribute(k, v))
                    .collect::<Vec<_>>(),
                // STATUS_CODE_ERROR = 2; unset (0) otherwise.
                "status": match &span.error {
                    Some(message) => json!({ "code": 2, "message": message }),
                    None => json!({}),
                },
            });
            if let Some(parent) = span.parent {
                out["parentSpanId"] = json!(hex(&parent));
            }
            out
        })
        .collect();
    json!({
        "resourceSpans": [{
            "resource": resource(settings, host),
            "scopeSpans": [{ "scope": scope(), "spans": spans }],
        }]
    })
}

/// One sample line of the Prometheus text format.
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
}

fn parse_sample(line: &str) -> Option<Sample> {
    let (series, value) = line.rsplit_once(' ')?;
    let value = match value {
        "+Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        v => v.parse().ok()?,
    };
    let Some((name, rest)) = series.split_once('{') else {
        return Some(Sample {
            name: series.to_string(),
            labels: Vec::new(),
            value,
        });
    };
    let body = rest.strip_suffix('}')?;
    let mut labels = Vec::new();
    let mut chars = body.chars().peekable();
    loop {
        let key: String = chars.by_ref().take_while(|c| *c != '=').collect();
        let key = key.trim().trim_start_matches(',').trim().to_string();
        if key.is_empty() {
            break;
        }
        if chars.next() != Some('"') {
            return None;
        }
        let mut value = String::new();
        loop {
            match chars.next()? {
                '\\' => match chars.next()? {
                    'n' => value.push('\n'),
                    c => value.push(c),
                },
                '"' => break,
                c => value.push(c),
            }
        }
        labels.push((key, value));
    }
    Some(Sample {
        name: name.to_string(),
        labels,
        value,
    })
}

struct Family {
    kind: String,
    help: String,
    samples: Vec<Sample>,
}

/// The Prometheus text format, as families by name.
fn parse_families(text: &str) -> BTreeMap<String, Family> {
    let mut families: BTreeMap<String, Family> = BTreeMap::new();
    let family = |families: &mut BTreeMap<String, Family>, name: &str| {
        families.entry(name.to_string()).or_insert_with(|| Family {
            kind: "untyped".to_string(),
            help: String::new(),
            samples: Vec::new(),
        });
    };
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            if let Some((name, help)) = rest.split_once(' ') {
                family(&mut families, name);
                families.get_mut(name).unwrap().help = help.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, kind)) = rest.split_once(' ') {
                family(&mut families, name);
                families.get_mut(name).unwrap().kind = kind.trim().to_string();
            }
        } else if !line.starts_with('#') {
            let Some(sample) = parse_sample(line) else {
                continue;
            };
            // A histogram's series belong to the family without the suffix.
            let owner = ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|suffix| {
                    let base = sample.name.strip_suffix(suffix)?;
                    families
                        .get(base)
                        .is_some_and(|f| f.kind == "histogram")
                        .then(|| base.to_string())
                })
                .unwrap_or_else(|| sample.name.clone());
            family(&mut families, &owner);
            families.get_mut(&owner).unwrap().samples.push(sample);
        }
    }
    families
}

fn number_point(sample: &Sample, start: &str, now: &str, cumulative: bool) -> Json {
    let attributes: Vec<Json> = sample
        .labels
        .iter()
        .map(|(k, v)| attribute(k, &Value::from(v.as_str())))
        .collect();
    let mut point = json!({ "attributes": attributes, "timeUnixNano": now });
    if cumulative {
        point["startTimeUnixNano"] = json!(start);
    }
    if sample.value.fract() == 0.0 && sample.value.abs() < 9.0e15 {
        point["asInt"] = json!((sample.value as i64).to_string());
    } else {
        point["asDouble"] = json!(sample.value);
    }
    point
}

type Labels = Vec<(String, String)>;
/// A histogram series: its (bound, cumulative count) buckets, sum and count.
type HistogramSeries = (Vec<(f64, f64)>, f64, f64);

/// A histogram's data points, one per label set (without `le`).
fn histogram_points(name: &str, family: &Family, start: &str, now: &str) -> Vec<Json> {
    let mut series: BTreeMap<Labels, HistogramSeries> = BTreeMap::new();
    for sample in &family.samples {
        let mut labels = sample.labels.clone();
        let le = labels
            .iter()
            .position(|(k, _)| k == "le")
            .map(|i| labels.remove(i).1);
        let entry = series.entry(labels).or_default();
        if sample.name == format!("{name}_bucket") {
            let bound = match le.as_deref() {
                Some("+Inf") => f64::INFINITY,
                Some(le) => le.parse().unwrap_or(f64::INFINITY),
                None => continue,
            };
            entry.0.push((bound, sample.value));
        } else if sample.name == format!("{name}_sum") {
            entry.1 = sample.value;
        } else if sample.name == format!("{name}_count") {
            entry.2 = sample.value;
        }
    }
    series
        .into_iter()
        .map(|(labels, (mut buckets, sum, count))| {
            buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
            // Prometheus buckets are cumulative; OTLP counts each bucket on
            // its own, the last one being everything above the last bound.
            let bounds: Vec<f64> = buckets
                .iter()
                .map(|(b, _)| *b)
                .filter(|b| b.is_finite())
                .collect();
            let mut counts = Vec::with_capacity(bounds.len() + 1);
            let mut previous = 0.0;
            for (bound, cumulative) in &buckets {
                if bound.is_finite() {
                    counts.push(((cumulative - previous).max(0.0) as u64).to_string());
                    previous = *cumulative;
                }
            }
            counts.push(((count - previous).max(0.0) as u64).to_string());
            json!({
                "attributes": labels
                    .iter()
                    .map(|(k, v)| attribute(k, &Value::from(v.as_str())))
                    .collect::<Vec<_>>(),
                "startTimeUnixNano": start,
                "timeUnixNano": now,
                "count": (count as u64).to_string(),
                "sum": sum,
                "bucketCounts": counts,
                "explicitBounds": bounds,
            })
        })
        .collect()
}

/// The `ExportMetricsServiceRequest` body for metrics in the Prometheus
/// text format, counters cumulative since `started`.
pub fn metrics_body(
    settings: &TelemetrySettings,
    host: &str,
    prometheus: &str,
    started: SystemTime,
    now: SystemTime,
) -> Json {
    let (start, now) = (unix_nanos(started), unix_nanos(now));
    let metrics: Vec<Json> = parse_families(prometheus)
        .iter()
        .filter(|(_, family)| !family.samples.is_empty())
        .map(|(name, family)| {
            let mut metric = json!({ "name": name, "description": family.help });
            match family.kind.as_str() {
                "counter" => {
                    metric["sum"] = json!({
                        // AGGREGATION_TEMPORALITY_CUMULATIVE = 2.
                        "aggregationTemporality": 2,
                        "isMonotonic": true,
                        "dataPoints": family
                            .samples
                            .iter()
                            .map(|s| number_point(s, &start, &now, true))
                            .collect::<Vec<_>>(),
                    });
                }
                "histogram" => {
                    metric["histogram"] = json!({
                        "aggregationTemporality": 2,
                        "dataPoints": histogram_points(name, family, &start, &now),
                    });
                }
                _ => {
                    metric["gauge"] = json!({
                        "dataPoints": family
                            .samples
                            .iter()
                            .map(|s| number_point(s, &start, &now, false))
                            .collect::<Vec<_>>(),
                    });
                }
            }
            metric
        })
        .collect();
    json!({
        "resourceMetrics": [{
            "resource": resource(settings, host),
            "scopeMetrics": [{ "scope": scope(), "metrics": metrics }],
        }]
    })
}

/// An HTTP client for exporting.
pub fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .user_agent(concat!("daygle-dns/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// POST one OTLP request to `path` (`v1/traces`, `v1/metrics`).
pub async fn post(
    client: &reqwest::Client,
    settings: &TelemetrySettings,
    path: &str,
    body: &Json,
) -> Result<(), String> {
    let mut request = client
        .post(settings.url(path))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(body).unwrap_or_default());
    for (name, value) in settings.header_pairs()? {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .map_err(|e| crate::alerts::describe(&e))?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("the collector answered {}", response.status()))
    }
}

/// Send the spans buffered when the pass starts (those that arrive
/// meanwhile wait for the next pass, so a busy server cannot keep the
/// exporter here). `None` when there were none; on failure, why a batch
/// failed (its spans, and those still buffered, are dropped).
async fn flush_spans(
    exporter: &OtelExporter,
    client: &reqwest::Client,
    settings: &TelemetrySettings,
) -> Option<Result<(), String>> {
    let mut left = telemetry::buffered();
    if left == 0 {
        return None;
    }
    while left > 0 {
        let spans = telemetry::drain(BATCH.min(left));
        if spans.is_empty() {
            break;
        }
        left -= spans.len();
        let count = spans.len() as u64;
        let body = traces_body(settings, &exporter.host, &spans);
        if let Err(e) = post(client, settings, "v1/traces", &body).await {
            let rest = telemetry::drain(usize::MAX).len() as u64;
            exporter
                .spans_dropped
                .fetch_add(count + rest, Ordering::Relaxed);
            return Some(Err(e));
        }
        exporter.spans_sent.fetch_add(count, Ordering::Relaxed);
    }
    Some(Ok(()))
}

/// The outcome of a pass's requests: the first failure, else success;
/// `None` when nothing was sent.
fn combine(
    first: Option<Result<(), String>>,
    second: Option<Result<(), String>>,
) -> Option<Result<(), String>> {
    match (first, second) {
        (Some(Err(e)), _) | (_, Some(Err(e))) => Some(Err(e)),
        (None, None) => None,
        _ => Some(Ok(())),
    }
}

async fn run(exporter: Arc<OtelExporter>, logs: Arc<LogStore>, shutdown: CancellationToken) {
    let client = match client() {
        Ok(client) => client,
        Err(e) => {
            logs.error(
                "telemetry",
                format!("cannot start the OpenTelemetry exporter: {e}"),
            );
            return;
        }
    };
    let mut failing = false;
    let mut next_metrics = tokio::time::Instant::now();
    loop {
        let stopping = tokio::select! {
            _ = shutdown.cancelled() => true,
            _ = tokio::time::sleep(FLUSH_EVERY) => false,
        };
        let settings = exporter.config.load().telemetry.clone();
        let on = settings.enabled && settings.check().is_ok();
        telemetry::set_sample_ratio(if on && settings.traces && !stopping {
            settings.trace_sample_ratio
        } else {
            0.0
        });
        exporter
            .spans_dropped
            .fetch_add(telemetry::take_dropped(), Ordering::Relaxed);
        if !on {
            // Switched off: spans buffered meanwhile are not sent.
            telemetry::drain(usize::MAX);
            exporter.set_error(None);
            failing = false;
            if stopping {
                return;
            }
            continue;
        }
        let mut result = flush_spans(&exporter, &client, &settings).await;
        let now = tokio::time::Instant::now();
        if settings.metrics && (now >= next_metrics || stopping) {
            next_metrics = now + Duration::from_secs(u64::from(settings.metrics_interval_secs));
            let body = metrics_body(
                &settings,
                &exporter.host,
                &(exporter.metrics)(),
                exporter.started,
                SystemTime::now(),
            );
            let sent = post(&client, &settings, "v1/metrics", &body).await;
            if sent.is_ok() {
                exporter.metric_exports.fetch_add(1, Ordering::Relaxed);
            }
            result = combine(result, Some(sent));
        }
        // A pass that sent nothing says nothing about the collector.
        match result {
            None => {}
            Some(Ok(())) => {
                if failing {
                    logs.info(
                        "telemetry",
                        format!("telemetry reaches {} again", settings.endpoint.trim()),
                    );
                }
                failing = false;
                exporter.set_error(None);
            }
            Some(Err(e)) => {
                if !failing {
                    logs.warn(
                        "telemetry",
                        format!("cannot send telemetry to {}: {e}", settings.endpoint.trim()),
                    );
                }
                failing = true;
                exporter.set_error(Some(e));
            }
        }
        if stopping {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daygle_dns_core::telemetry::TraceContext;

    fn settings() -> TelemetrySettings {
        TelemetrySettings {
            enabled: true,
            endpoint: "http://collector:4318".into(),
            service_name: "dns-test".into(),
            ..TelemetrySettings::default()
        }
    }

    #[test]
    fn spans_become_otlp_json() {
        let parent = TraceContext {
            trace_id: [0xab; 16],
            span_id: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let start = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let spans = vec![Span {
            context: TraceContext {
                trace_id: parent.trace_id,
                span_id: [9; 8],
            },
            parent: Some(parent.span_id),
            name: "DNS upstream".into(),
            kind: SpanKind::Client,
            start,
            end: start + Duration::from_millis(12),
            attributes: vec![
                ("server.address", Value::from("192.0.2.53")),
                ("server.port", Value::from(53i64)),
            ],
            error: Some("no reply".into()),
        }];
        let body = traces_body(&settings(), "ns1", &spans);
        let resource = &body["resourceSpans"][0]["resource"]["attributes"];
        assert_eq!(resource[0]["key"], "service.name");
        assert_eq!(resource[0]["value"]["stringValue"], "dns-test");
        assert_eq!(resource[2]["value"]["stringValue"], "ns1");
        let span = &body["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "ab".repeat(16));
        assert_eq!(span["spanId"], "0909090909090909");
        assert_eq!(span["parentSpanId"], "0102030405060708");
        assert_eq!(span["kind"], 3);
        assert_eq!(span["startTimeUnixNano"], "1700000000123000000");
        assert_eq!(span["endTimeUnixNano"], "1700000000135000000");
        assert_eq!(span["attributes"][1]["value"]["intValue"], "53");
        assert_eq!(span["status"]["code"], 2);
        assert_eq!(span["status"]["message"], "no reply");
    }

    #[test]
    fn prometheus_metrics_become_otlp_json() {
        let text = "\
# HELP daygle_dns_queries_total DNS queries received.
# TYPE daygle_dns_queries_total counter
daygle_dns_queries_total 42
# HELP daygle_dns_answers_total Queries by how they were answered.
# TYPE daygle_dns_answers_total counter
daygle_dns_answers_total{source=\"recursive\"} 30
daygle_dns_answers_total{source=\"a \\\"quoted\\\" one\"} 2
# HELP daygle_dns_resolver_lookup_duration_seconds How long recursive lookups took.
# TYPE daygle_dns_resolver_lookup_duration_seconds histogram
daygle_dns_resolver_lookup_duration_seconds_bucket{le=\"0.01\"} 3
daygle_dns_resolver_lookup_duration_seconds_bucket{le=\"0.1\"} 7
daygle_dns_resolver_lookup_duration_seconds_bucket{le=\"+Inf\"} 9
daygle_dns_resolver_lookup_duration_seconds_sum 1.5
daygle_dns_resolver_lookup_duration_seconds_count 9
# HELP daygle_dns_uptime_seconds Seconds since the server started.
# TYPE daygle_dns_uptime_seconds gauge
daygle_dns_uptime_seconds 12.5
";
        let started = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let now = started + Duration::from_secs(60);
        let body = metrics_body(&settings(), "", text, started, now);
        let metrics = body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        let by_name = |n: &str| metrics.iter().find(|m| m["name"] == n).unwrap().clone();

        let queries = by_name("daygle_dns_queries_total");
        assert_eq!(queries["description"], "DNS queries received.");
        assert_eq!(queries["sum"]["isMonotonic"], true);
        assert_eq!(queries["sum"]["aggregationTemporality"], 2);
        let point = &queries["sum"]["dataPoints"][0];
        assert_eq!(point["asInt"], "42");
        assert_eq!(point["startTimeUnixNano"], "1700000000000000000");
        assert_eq!(point["timeUnixNano"], "1700000060000000000");

        let answers = by_name("daygle_dns_answers_total");
        let points = answers["sum"]["dataPoints"].as_array().unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[1]["attributes"][0]["key"], "source");
        assert_eq!(
            points[1]["attributes"][0]["value"]["stringValue"],
            "a \"quoted\" one"
        );

        let latency = by_name("daygle_dns_resolver_lookup_duration_seconds");
        let point = &latency["histogram"]["dataPoints"][0];
        assert_eq!(point["count"], "9");
        assert_eq!(point["sum"], 1.5);
        assert_eq!(point["explicitBounds"], json!([0.01, 0.1]));
        assert_eq!(point["bucketCounts"], json!(["3", "4", "2"]));
        assert!(point["attributes"].as_array().unwrap().is_empty());

        let uptime = by_name("daygle_dns_uptime_seconds");
        assert_eq!(uptime["gauge"]["dataPoints"][0]["asDouble"], 12.5);
        assert!(uptime["gauge"]["dataPoints"][0]
            .get("startTimeUnixNano")
            .is_none());
        assert_eq!(metrics.len(), 4, "no stray families");
    }

    #[test]
    fn a_pass_that_sent_nothing_has_no_outcome() {
        let failed = || Some(Err("down".to_string()));
        assert_eq!(combine(None, None), None);
        assert_eq!(combine(Some(Ok(())), None), Some(Ok(())));
        assert_eq!(combine(None, Some(Ok(()))), Some(Ok(())));
        assert_eq!(combine(failed(), Some(Ok(()))), failed());
        assert_eq!(combine(Some(Ok(())), failed()), failed());
    }

    #[tokio::test]
    async fn a_flush_sends_only_what_was_buffered_when_it_began() {
        // A collector that takes every request (and, while it does, more
        // spans arrive, as on a busy server).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1 << 20];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        // More spans while the request is handled.
                        for _ in 0..BATCH {
                            telemetry::record(span());
                        }
                        let reply = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                        if stream.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        telemetry::set_sample_ratio(1.0);
        telemetry::drain(usize::MAX);
        for _ in 0..BATCH * 2 {
            telemetry::record(span());
        }
        let exporter = OtelExporter {
            config: Arc::new(ArcSwap::from_pointee(DaygleConfig::default())),
            metrics: Arc::new(String::new),
            host: String::new(),
            started: SystemTime::now(),
            spans_sent: AtomicU64::new(0),
            spans_dropped: AtomicU64::new(0),
            metric_exports: AtomicU64::new(0),
            last_error: Mutex::new(None),
        };
        let settings = TelemetrySettings {
            endpoint: format!("http://{addr}"),
            ..settings()
        };
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            flush_spans(&exporter, &client().unwrap(), &settings),
        )
        .await
        .expect("the flush kept going");
        assert_eq!(result, Some(Ok(())));
        assert_eq!(
            exporter.spans_sent.load(Ordering::Relaxed),
            (BATCH * 2) as u64
        );
        // What arrived meanwhile waits for the next pass.
        assert_eq!(telemetry::buffered(), BATCH * 2);
        telemetry::drain(usize::MAX);
        assert_eq!(
            flush_spans(&exporter, &client().unwrap(), &settings).await,
            None
        );
        telemetry::set_sample_ratio(0.0);
    }

    fn span() -> Span {
        Span {
            context: TraceContext {
                trace_id: [1; 16],
                span_id: [2; 8],
            },
            parent: None,
            name: "DNS A".into(),
            kind: SpanKind::Server,
            start: UNIX_EPOCH,
            end: UNIX_EPOCH,
            attributes: Vec::new(),
            error: None,
        }
    }
}
