use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, ArcSwapOption};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

mod model;
mod spec;
pub use spec::{EVENT_CODES, EventContext, EventSpec};
mod writer;
mod writer_metrics;

pub use self::model::ResidentEventKind;
pub use self::model::ResidentEventMetadata;
use self::model::{ResidentEvent, ResidentEventLifecycleClass, ResidentEventPersistOutcome};
pub use self::writer::{ResidentEventWriterHandle, ResidentEventWriterRuntime};

pub type ResidentEventLogSink = Arc<dyn Fn(&Value) + Send + Sync + 'static>;
pub type ResidentEventLogPolicy =
    Arc<dyn Fn(&Value) -> ResidentEventLogDecision + Send + Sync + 'static>;
pub type ResidentEventLogPrefilter =
    Arc<dyn Fn(ResidentEventMetadata) -> ResidentEventLogDecision + Send + Sync + 'static>;

const DEFAULT_RESIDENT_EVENT_LOG_MAX_ENTRIES: usize = 10_000;
const DEFAULT_RESIDENT_EVENT_LOG_MAX_BYTES: u64 = 50 * 1024 * 1024;

static EVENT_LOG_SINK: OnceLock<ArcSwapOption<ResidentEventLogSinkHolder>> = OnceLock::new();
static EVENT_LOG_POLICIES: OnceLock<ArcSwap<ResidentEventLogPolicies>> = OnceLock::new();
static RESIDENT_REJECTED: AtomicU64 = AtomicU64::new(0);
pub fn resident_rejected() -> u64 {
    RESIDENT_REJECTED.load(Ordering::Relaxed)
}
static EVENT_LOG_APPEND_COUNT: AtomicU64 = AtomicU64::new(0);

/// Per-event admission decision produced by the resident event log policy.
///
/// `max_entries` / `max_bytes` are **advisory** retention bounds carried for
/// the sink consumer (e.g. the daemon product log, which enforces its own
/// limits from its configuration). The resident events module is
/// dispatch-only: it retains no log file or buffer, so it does not hard-enforce
/// these bounds itself.
#[derive(Clone, Debug)]
pub struct ResidentEventLogDecision {
    pub persist: bool,
    pub level: Option<String>,
    pub max_entries: usize,
    pub max_bytes: u64,
}

#[derive(Default)]
struct ResidentEventLogPolicies {
    value: Option<ResidentEventLogPolicy>,
    prefilter: Option<ResidentEventLogPrefilter>,
}

type CheckedSink = dyn Fn(&Value, bool) -> io::Result<()> + Send + Sync;

struct ResidentEventLogSinkHolder {
    sink: Box<CheckedSink>,
}

impl Default for ResidentEventLogDecision {
    fn default() -> Self {
        Self {
            persist: true,
            level: None,
            max_entries: DEFAULT_RESIDENT_EVENT_LOG_MAX_ENTRIES,
            max_bytes: DEFAULT_RESIDENT_EVENT_LOG_MAX_BYTES,
        }
    }
}

pub fn set_event_log_sink(sink: Option<ResidentEventLogSink>) {
    if let Some(sink) = sink {
        set_checked_event_log_sink(move |value, _| {
            sink(value);
            Ok(())
        });
    } else if let Some(slot) = EVENT_LOG_SINK.get() {
        slot.store(None);
    }
}

/// Install a sink that can report admission failures. The flag requests
/// acknowledgement for critical records on the dedicated worker only.
/// A caller using the direct fallback must not wait for the product queue.
pub fn set_checked_event_log_sink(
    sink: impl Fn(&Value, bool) -> io::Result<()> + Send + Sync + 'static,
) {
    EVENT_LOG_SINK
        .get_or_init(ArcSwapOption::empty)
        .store(Some(Arc::new(ResidentEventLogSinkHolder {
            sink: Box::new(sink),
        })));
}

pub fn set_event_log_policies(
    policy: Option<ResidentEventLogPolicy>,
    prefilter: Option<ResidentEventLogPrefilter>,
) {
    EVENT_LOG_POLICIES
        .get_or_init(|| ArcSwap::from_pointee(ResidentEventLogPolicies::default()))
        .store(Arc::new(ResidentEventLogPolicies {
            value: policy,
            prefilter,
        }));
}

/// No-op retained for control-plane compatibility; see
/// [`prune_resident_event_log_file_direct`].
///
/// File-based persistence was removed: resident events are dispatch-only to the
/// configured sink and the module retains no log file or buffer to clear. The
/// only in-module state is the (informational) append counter, which is reset
/// here. Reports success so the clear control-plane contract is preserved;
/// actual log retention is owned by the sink consumer (daemon product log).
fn clear_resident_event_log_file_direct(path: &Path) -> io::Result<()> {
    let _ = path;
    EVENT_LOG_APPEND_COUNT.store(0, Ordering::Relaxed);
    Ok(())
}

pub fn append_event(path: &Path, lock: &Mutex<()>, value: Value) {
    let event = ResidentEvent::new(value);
    append_resident_event(path, lock, event);
}

pub fn append_event_with_metadata<F>(
    path: &Path,
    lock: &Mutex<()>,
    metadata: ResidentEventMetadata,
    build: F,
) where
    F: FnOnce() -> Value,
{
    let Some(admission) = admit_event(metadata) else {
        return;
    };
    append_admitted_event(path, lock, admission, build());
}

/// A self-contained record. Never retain a session, runtime or I/O buffer.
pub trait ResidentEventRecord: Send + std::fmt::Debug + 'static {
    fn metadata(&self) -> ResidentEventMetadata;
    fn retained_bytes(&self) -> usize;
    fn into_value(self: Box<Self>) -> Value;
}

pub fn append_event_record(path: &Path, lock: &Mutex<()>, record: impl ResidentEventRecord) {
    let metadata = record.metadata();
    let Some(admission) = admit_event(metadata) else {
        return;
    };
    let event = match admission {
        ResidentEventAdmission::Legacy => ResidentEvent::new(Box::new(record).into_value()),
        ResidentEventAdmission::Typed { metadata, decision } => {
            ResidentEvent::from_record(Box::new(record), metadata, decision)
        }
    };
    append_resident_event(path, lock, event);
}

pub enum ResidentEventAdmission {
    Legacy,
    Typed {
        metadata: ResidentEventMetadata,
        decision: ResidentEventLogDecision,
    },
}

pub fn admit_event(metadata: ResidentEventMetadata) -> Option<ResidentEventAdmission> {
    let Some(decision) = event_log_decision_from_metadata(metadata) else {
        return Some(ResidentEventAdmission::Legacy);
    };
    (decision.persist || metadata.lossless())
        .then_some(ResidentEventAdmission::Typed { metadata, decision })
}

pub fn append_admitted_event(
    path: &Path,
    lock: &Mutex<()>,
    admission: ResidentEventAdmission,
    value: Value,
) {
    let event = match admission {
        ResidentEventAdmission::Legacy => ResidentEvent::new(value),
        ResidentEventAdmission::Typed { metadata, decision } => {
            ResidentEvent::from_metadata(value, metadata, decision)
        }
    };
    append_resident_event(path, lock, event);
}

fn append_resident_event(path: &Path, lock: &Mutex<()>, event: ResidentEvent) {
    if !event.should_persist() {
        return;
    }
    let event = match writer::submit_to_active_resident_event_writer(path, event) {
        Ok(()) => return,
        Err(event) => event,
    };
    let _ = persist_resident_event_direct(lock, event, false);
}

pub fn path_string(path: &Path) -> String {
    path.display().to_string()
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn dispatch_to_event_log_sink(value: &Value, confirm: bool) -> io::Result<()> {
    if let Some(slot) = EVENT_LOG_SINK.get()
        && let Some(sink) = slot.load().as_ref()
    {
        (sink.sink)(value, confirm)?;
    }
    Ok(())
}

fn event_log_decision(value: &Value) -> ResidentEventLogDecision {
    let Some(slot) = EVENT_LOG_POLICIES.get() else {
        return ResidentEventLogDecision::default();
    };
    let policies = slot.load();
    policies
        .value
        .as_ref()
        .map(|policy| normalize_event_log_decision(policy(value)))
        .unwrap_or_default()
}

fn event_log_decision_from_metadata(
    metadata: ResidentEventMetadata,
) -> Option<ResidentEventLogDecision> {
    let slot = EVENT_LOG_POLICIES.get()?;
    let policies = slot.load();
    policies
        .prefilter
        .as_ref()
        .map(|prefilter| normalize_event_log_decision(prefilter(metadata)))
}

/// Normalizes a policy decision to non-degenerate values.
///
/// `max_entries` / `max_bytes` are advisory retention bounds (see
/// [`ResidentEventLogDecision`]); the clamps guarantee that any consumer of a
/// decision never observes a zero or empty bound, even if the policy function
/// returns one.
fn normalize_event_log_decision(
    mut decision: ResidentEventLogDecision,
) -> ResidentEventLogDecision {
    decision.max_entries = decision.max_entries.max(1);
    decision.max_bytes = decision.max_bytes.max(1024);
    decision
}

/// No-op retained for control-plane compatibility.
///
/// File-based persistence was removed: resident events are dispatch-only to the
/// configured sink and the module retains no log file or buffer to prune.
/// Retention limits (`max_entries` / `max_bytes`) are enforced by the sink
/// consumer (daemon product log), not by this module. Reports success so the
/// prune control-plane contract is preserved.
fn prune_resident_event_log_file_direct(path: &Path) -> io::Result<()> {
    let _ = path;
    Ok(())
}

/// Dispatches a resident event to the configured sink; no file is written.
///
/// File persistence was replaced by sink dispatch: this counts the append and
/// forwards the serialized event to [`dispatch_to_event_log_sink`]. The caller
/// (writer thread or the no-writer fallback) observes
/// [`ResidentEventPersistOutcome`] to drive the persisted/filtered metrics.
fn persist_resident_event_direct(
    lock: &Mutex<()>,
    event: ResidentEvent,
    confirm: bool,
) -> io::Result<ResidentEventPersistOutcome> {
    let persist = event.should_persist();
    if !persist {
        return Ok(ResidentEventPersistOutcome {
            persisted: false,
            pruned: false,
        });
    }
    let value = event.into_serializable_value();
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    dispatch_to_event_log_sink(&value, confirm)?;
    EVENT_LOG_APPEND_COUNT.fetch_add(1, Ordering::Relaxed);

    Ok(ResidentEventPersistOutcome {
        persisted: true,
        pruned: false,
    })
}

#[cfg(test)]
#[path = "../tests/unit/events.rs"]
mod tests;
