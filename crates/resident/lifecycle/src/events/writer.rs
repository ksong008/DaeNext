use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use serde_json::{Value, json};
use tokio::sync::mpsc::{self as commands, error::TrySendError};

use super::writer_metrics::ResidentEventWriterMetrics;
use super::{
    ResidentEvent, clear_resident_event_log_file_direct, persist_resident_event_direct,
    prune_resident_event_log_file_direct,
};

mod control;

#[cfg(test)]
use self::control::deadline_after;

const RESIDENT_EVENT_WRITER_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

static ACTIVE_EVENT_WRITER: OnceLock<ArcSwapOption<ResidentEventWriterInner>> = OnceLock::new();

#[derive(Debug)]
pub struct ResidentEventWriterRuntime {
    handle: ResidentEventWriterHandle,
    thread: Option<JoinHandle<()>>,
    completion: Option<Receiver<ResidentEventWriterExit>>,
}

#[derive(Clone, Debug)]
pub struct ResidentEventWriterHandle {
    inner: Arc<ResidentEventWriterInner>,
}

#[derive(Debug)]
struct ResidentEventWriterInner {
    stopping: AtomicBool,
    path: PathBuf,
    lock: Arc<Mutex<()>>,
    sender: commands::Sender<ResidentEventWriterCommand>,
    metrics: Arc<ResidentEventWriterMetrics>,
}

#[derive(Debug)]
enum ResidentEventWriterCommand {
    Event(ResidentEvent, super::writer_metrics::EventBytes),
    Prune(ResidentEventWriterAck),
    Clear(ResidentEventWriterAck),
    Stop,
}

type ResidentEventWriterAck = SyncSender<Result<(), String>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResidentEventWriterExit {
    Completed,
    Panicked,
}

impl ResidentEventWriterInner {
    fn request_stop(&self) {
        // The flag survives a full queue. If the worker is asleep, wake it.
        // A full channel already has work that will wake the receiver.
        if !self.stopping.swap(true, Ordering::AcqRel) {
            let _ = self.sender.try_send(ResidentEventWriterCommand::Stop);
        }
    }
}

impl Drop for ResidentEventWriterRuntime {
    fn drop(&mut self) {
        // Construction failures may bypass shutdown_until. Never join here.
        if self.thread.is_some() {
            clear_active_resident_event_writer(&self.handle.inner);
            self.handle.inner.request_stop();
        }
    }
}

impl ResidentEventWriterRuntime {
    pub fn start(path: PathBuf, lock: Arc<Mutex<()>>, queue_capacity: usize) -> Self {
        let queue_capacity = queue_capacity.max(1);
        let (sender, mut receiver) = commands::channel(queue_capacity);
        let metrics = Arc::new(ResidentEventWriterMetrics::new(queue_capacity as u64));
        let inner = Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path,
            lock,
            sender,
            metrics,
        });
        let handle = ResidentEventWriterHandle {
            inner: Arc::clone(&inner),
        };
        let thread_inner = Arc::clone(&inner);
        let (completion_tx, completion_rx) = mpsc::sync_channel(1);
        let thread = thread::spawn(move || {
            let exit = match catch_unwind(AssertUnwindSafe(|| {
                run_event_writer(&thread_inner, &mut receiver)
            })) {
                Ok(exit) => exit,
                Err(_) => {
                    thread_inner
                        .metrics
                        .record_error("resident event writer thread panicked");
                    clear_active_resident_event_writer(&thread_inner);
                    ResidentEventWriterExit::Panicked
                }
            };
            let _ = completion_tx.send(exit);
        });
        let runtime = Self {
            handle: handle.clone(),
            thread: Some(thread),
            completion: Some(completion_rx),
        };
        set_active_resident_event_writer(Some(&handle));
        runtime
    }

    pub fn metrics_snapshot(&self) -> Value {
        self.handle.metrics_snapshot()
    }

    pub fn read_handle(&self) -> ResidentEventWriterHandle {
        self.handle.clone()
    }

    /// Clears the resident event log; documented no-op in dispatch-only mode
    /// (see [`ResidentEventWriterHandle::clear`]).
    pub fn clear(&self) -> std::io::Result<()> {
        self.handle.clear()
    }

    /// Prunes the resident event log; documented no-op in dispatch-only mode
    /// (see [`ResidentEventWriterHandle::prune`]).
    pub fn prune(&self) -> std::io::Result<()> {
        self.handle.prune()
    }

    pub fn shutdown_until(&mut self, deadline: Instant) -> Value {
        clear_active_resident_event_writer(&self.handle.inner);
        if self.thread.is_none() {
            return json!({
                "schemaVersion": 1,
                "owner": "resident-event-writer",
                "status": "pass",
                "criticalDeliveryPassed": !self.handle.inner.metrics.has_critical_failure(),
                "stopError": Value::Null,
                "threadJoined": true,
                "threadTimedOut": false,
                "threadPanicked": false,
                "alreadyStopped": true,
                "metrics": self.metrics_snapshot(),
            });
        }
        self.handle.inner.request_stop();
        let thread_exit = self.wait_for_completion_until(deadline);
        let thread_joined = thread_exit.is_some();
        let thread_panicked = thread_exit == Some(ResidentEventWriterExit::Panicked);
        let thread_timed_out = !thread_joined;
        let stop_error = match thread_exit {
            Some(ResidentEventWriterExit::Completed) => None,
            Some(ResidentEventWriterExit::Panicked) => Some("resident event writer panicked"),
            None => Some("resident event writer drain timed out"),
        };
        json!({
            "schemaVersion": 1,
            "owner": "resident-event-writer",
            "status": if stop_error.is_none() { "pass" } else { "fail" },
            "criticalDeliveryPassed": stop_error.is_none() && !self.handle.inner.metrics.has_critical_failure(),
            "stopError": stop_error,
            "threadJoined": thread_joined,
            "threadTimedOut": thread_timed_out,
            "threadPanicked": thread_panicked,
            "alreadyStopped": false,
            "metrics": self.metrics_snapshot(),
        })
    }

    fn wait_for_completion_until(&mut self, deadline: Instant) -> Option<ResidentEventWriterExit> {
        let mut reported_exit = None;
        loop {
            if reported_exit.is_none() {
                reported_exit = self.completion.as_ref().and_then(|completion| {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        completion.try_recv().ok()
                    } else {
                        completion.recv_timeout(remaining).ok()
                    }
                });
            }
            let thread_finished = self.thread.as_ref().is_none_or(JoinHandle::is_finished);
            if thread_finished {
                let join_panicked = self
                    .thread
                    .take()
                    .is_some_and(|thread| thread.join().is_err());
                self.completion.take();
                return Some(if join_panicked {
                    ResidentEventWriterExit::Panicked
                } else {
                    reported_exit.unwrap_or(ResidentEventWriterExit::Completed)
                });
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::yield_now();
        }
    }
}

impl ResidentEventWriterHandle {
    pub fn metrics_snapshot(&self) -> Value {
        self.inner.metrics.snapshot()
    }

    /// Requests a clear of the resident event log.
    ///
    /// Resident events are dispatch-only: the module retains no log file or
    /// buffer, so this is a documented no-op that reports success. Retention
    /// limits are enforced by the sink consumer (daemon product log).
    pub fn clear(&self) -> std::io::Result<()> {
        self.control(ResidentEventWriterCommand::Clear)
    }

    /// Requests a prune of the resident event log.
    ///
    /// Resident events are dispatch-only: the module retains no log file or
    /// buffer, so this is a documented no-op that reports success. Retention
    /// limits are enforced by the sink consumer (daemon product log).
    pub fn prune(&self) -> std::io::Result<()> {
        self.control(ResidentEventWriterCommand::Prune)
    }
}

/// Packet traffic cannot exhaust the lifecycle reserve. A stalled sink
/// cannot be given unlimited memory or allowed to block a Tokio worker.
/// Exhausting the reserve is a visible delivery failure, including at stop.
fn submit_event(
    inner: &ResidentEventWriterInner,
    event: ResidentEvent,
) -> Result<(), ResidentEvent> {
    let class = event.class();
    let critical = event.is_critical();
    let metrics = &inner.metrics;
    let reject = |reason: &str| {
        super::RESIDENT_REJECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        metrics.dropped(class);
        if critical {
            metrics.critical_failure(format!(
                "critical {} event rejected: {reason}",
                class.as_str()
            ));
        }
    };
    let Some(bytes) = metrics.reserve_bytes(event.retained_bytes(), critical) else {
        reject("writer byte budget exhausted");
        return Ok(());
    };
    if !metrics.reserve_event(critical) {
        reject("writer queue full");
        return Ok(());
    }
    match inner
        .sender
        .try_send(ResidentEventWriterCommand::Event(event, bytes))
    {
        Ok(()) => Ok(()),
        Err(error) => {
            metrics.command_rejected();
            match error {
                TrySendError::Closed(ResidentEventWriterCommand::Event(event, _)) if critical => {
                    Err(event)
                }
                TrySendError::Closed(_) => {
                    reject("writer closed");
                    metrics.record_error("resident event writer channel disconnected");
                    Ok(())
                }
                TrySendError::Full(_) => {
                    reject("writer queue full");
                    Ok(())
                }
            }
        }
    }
}

pub(super) fn submit_to_active_resident_event_writer(
    path: &Path,
    event: ResidentEvent,
) -> Result<(), ResidentEvent> {
    let Some(slot) = ACTIVE_EVENT_WRITER.get() else {
        return Err(event);
    };
    let active = slot.load();
    let Some(writer) = active.as_ref().filter(|writer| writer.path == path) else {
        return Err(event);
    };
    submit_event(writer, event)
}

fn set_active_resident_event_writer(writer: Option<&ResidentEventWriterHandle>) {
    ACTIVE_EVENT_WRITER
        .get_or_init(ArcSwapOption::empty)
        .store(writer.map(|writer| Arc::clone(&writer.inner)));
}

fn clear_active_resident_event_writer(writer: &Arc<ResidentEventWriterInner>) {
    let Some(slot) = ACTIVE_EVENT_WRITER.get() else {
        return;
    };
    // A replacement may be published between the load and the clear.
    // Compare the Arc identity in the same operation as the removal.
    slot.compare_and_swap(writer, None);
}

fn write_event(inner: &ResidentEventWriterInner, event: ResidentEvent) -> ResidentEventWriterExit {
    let critical = event.is_critical();
    let class = event.class();
    // The sink is external code. On a panic its side effects are unknown:
    // report the failure without replaying it or discarding later records.
    let result = catch_unwind(AssertUnwindSafe(|| {
        persist_resident_event_direct(&inner.lock, event, critical)
    }));
    let (message, exit) = match result {
        Ok(Ok(outcome)) => {
            if outcome.persisted {
                inner.metrics.persisted();
            } else {
                inner.metrics.filtered();
            }
            if outcome.pruned {
                inner.metrics.pruned();
            }
            return ResidentEventWriterExit::Completed;
        }
        Ok(Err(err)) => (
            format!("persist resident event: {err}"),
            ResidentEventWriterExit::Completed,
        ),
        Err(_) => (
            "resident event sink panicked".to_owned(),
            ResidentEventWriterExit::Panicked,
        ),
    };
    inner.metrics.dropped(class);
    if critical {
        inner.metrics.critical_failure(message);
    } else {
        inner.metrics.record_error(message);
    }
    exit
}

fn run_event_writer(
    inner: &Arc<ResidentEventWriterInner>,
    receiver: &mut commands::Receiver<ResidentEventWriterCommand>,
) -> ResidentEventWriterExit {
    let mut exit = ResidentEventWriterExit::Completed;
    while let Some(command) = receiver.blocking_recv() {
        // Close admission first, then drain even the records sent by producers
        // that loaded the old Arc just before the runtime was unpublished.
        if inner.stopping.load(Ordering::Acquire) && !receiver.is_closed() {
            receiver.close();
        }
        if !matches!(command, ResidentEventWriterCommand::Stop) {
            inner.metrics.command_dequeued();
        }
        match command {
            ResidentEventWriterCommand::Event(event, bytes) => {
                drop(bytes);
                if write_event(inner, event) == ResidentEventWriterExit::Panicked {
                    exit = ResidentEventWriterExit::Panicked;
                    clear_active_resident_event_writer(inner);
                    receiver.close();
                }
            }
            ResidentEventWriterCommand::Prune(ack) => {
                let result = prune_resident_event_log_file_direct(&inner.path)
                    .map(|()| inner.metrics.pruned())
                    .map_err(|err| err.to_string());
                let _ = ack.send(result);
            }
            ResidentEventWriterCommand::Clear(ack) => {
                let result = clear_resident_event_log_file_direct(&inner.path)
                    .map_err(|err| err.to_string());
                let _ = ack.send(result);
            }
            ResidentEventWriterCommand::Stop => {}
        }
    }
    exit
}

#[cfg(test)]
#[path = "../../tests/unit/events/writer.rs"]
mod tests;
