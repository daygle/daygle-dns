//! OpenTelemetry traces, recorded here and sent by the OTLP exporter
//! (`daygle_dns_api::otel`).
//!
//! A sampled query gets a trace: a server span for the query as a whole
//! and a client span for each query recursion sent upstream for it. Spans
//! are recorded into a bounded buffer the exporter drains; while tracing is
//! off ([`set_sample_ratio`] of 0) nothing is sampled and the cost per
//! query is one atomic load.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

/// Spans buffered before new ones are dropped.
const MAX_BUFFERED: usize = 8192;

/// The share of queries traced, as `f64` bits (0: tracing off).
static SAMPLE_RATIO: AtomicU64 = AtomicU64::new(0);
static BUFFER: parking_lot::Mutex<VecDeque<Span>> = parking_lot::Mutex::new(VecDeque::new());
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Set the share of queries traced (0 turns tracing off).
pub fn set_sample_ratio(ratio: f64) {
    let ratio = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    SAMPLE_RATIO.store(ratio.to_bits(), Ordering::Relaxed);
}

fn sample_ratio() -> f64 {
    f64::from_bits(SAMPLE_RATIO.load(Ordering::Relaxed))
}

/// Whether spans are being collected.
pub fn tracing() -> bool {
    sample_ratio() > 0.0
}

thread_local! {
    static RNG: Cell<u64> = Cell::new({
        let mut seed = [0u8; 8];
        let _ = getrandom::fill(&mut seed);
        u64::from_le_bytes(seed) | 1
    });
}

/// A fast random number (splitmix64 over a per-thread seed), for sampling
/// and span IDs; not for anything secret.
fn random() -> u64 {
    RNG.with(|state| {
        let next = state.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
        state.set(next);
        let mut z = next;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    })
}

fn nonzero_random() -> u64 {
    loop {
        let n = random();
        if n != 0 {
            return n;
        }
    }
}

/// Where a span sits in its trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
}

impl TraceContext {
    /// A new trace for one query, if it is sampled.
    pub fn sample() -> Option<Self> {
        let ratio = sample_ratio();
        if ratio <= 0.0 {
            return None;
        }
        // The top 53 bits as a uniform number in [0, 1).
        let draw = (random() >> 11) as f64 / (1u64 << 53) as f64;
        if draw >= ratio {
            return None;
        }
        let mut trace_id = [0u8; 16];
        trace_id[..8].copy_from_slice(&nonzero_random().to_be_bytes());
        trace_id[8..].copy_from_slice(&random().to_be_bytes());
        Some(Self {
            trace_id,
            span_id: nonzero_random().to_be_bytes(),
        })
    }

    /// A span below this one, in the same trace.
    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: nonzero_random().to_be_bytes(),
        }
    }
}

/// What a span stands for (OTLP `SpanKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    /// Handling a request from a client.
    Server,
    /// A request this server sent.
    Client,
}

/// A span attribute's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Str(v.to_string())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

/// One finished span.
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub context: TraceContext,
    pub parent: Option<[u8; 8]>,
    pub name: String,
    pub kind: SpanKind,
    pub start: SystemTime,
    pub end: SystemTime,
    pub attributes: Vec<(&'static str, Value)>,
    /// Set when the operation failed: the span's status is then an error
    /// with this message.
    pub error: Option<String>,
}

/// Keep a finished span for the exporter (dropped, and counted, when the
/// buffer is full or tracing has been turned off).
pub fn record(span: Span) {
    if !tracing() {
        return;
    }
    let mut buffer = BUFFER.lock();
    if buffer.len() >= MAX_BUFFERED {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    buffer.push_back(span);
}

/// How many spans are buffered.
pub fn buffered() -> usize {
    BUFFER.lock().len()
}

/// Take up to `max` buffered spans, oldest first.
pub fn drain(max: usize) -> Vec<Span> {
    let mut buffer = BUFFER.lock();
    let n = buffer.len().min(max);
    buffer.drain(..n).collect()
}

/// Spans dropped since the last call.
pub fn take_dropped() -> u64 {
    DROPPED.swap(0, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampling_follows_the_ratio() {
        set_sample_ratio(0.0);
        assert!((0..1000).all(|_| TraceContext::sample().is_none()));
        set_sample_ratio(1.0);
        let a = TraceContext::sample().unwrap();
        let b = TraceContext::sample().unwrap();
        assert_ne!(a.trace_id, b.trace_id);
        assert_ne!(a.span_id, [0; 8]);
        let child = a.child();
        assert_eq!(child.trace_id, a.trace_id);
        assert_ne!(child.span_id, a.span_id);
        set_sample_ratio(0.25);
        let sampled = (0..20_000)
            .filter(|_| TraceContext::sample().is_some())
            .count();
        assert!((4000..6000).contains(&sampled), "{sampled}");
        set_sample_ratio(f64::NAN);
        assert!(!tracing());
    }
}
