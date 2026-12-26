use lifecycle::CleanupMode;
use serde_json::{Value, json};
type OwnerReports = Arc<Mutex<BTreeMap<&'static str, (CleanupMode, Value)>>>;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Default)]
pub struct ResidentRuntimeCleanupInventory {
    reports: OwnerReports,
    concurrent: Arc<Mutex<BTreeMap<&'static str, ConcurrentCleanup>>>,
}

#[derive(Debug, Default)]
struct ConcurrentCleanup {
    active: usize,
    completed: u64,
    failed: u64,
    worst: Option<CleanupMode>,
}

pub struct ResidentConcurrentCleanupReporter {
    owner: &'static str,
    groups: Arc<Mutex<BTreeMap<&'static str, ConcurrentCleanup>>>,
    finished: bool,
}

pub struct ResidentRuntimeCleanupReporter {
    owner: &'static str,
    reports: OwnerReports,
    finished: bool,
}

impl ResidentRuntimeCleanupInventory {
    /// Aggregate concurrent resource owners without storing one entry per reload.
    pub fn concurrent_reporter(&self, owner: &'static str) -> ResidentConcurrentCleanupReporter {
        self.concurrent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(owner)
            .or_default()
            .active += 1;
        ResidentConcurrentCleanupReporter {
            owner,
            groups: Arc::clone(&self.concurrent),
            finished: false,
        }
    }
    pub fn reporter(&self, owner: &'static str) -> ResidentRuntimeCleanupReporter {
        if let Ok(mut reports) = self.reports.lock() {
            reports.insert(
                owner,
                (CleanupMode::Incomplete, json!({"status": "pending"})),
            );
        }
        ResidentRuntimeCleanupReporter {
            owner,
            reports: Arc::clone(&self.reports),
            finished: false,
        }
    }

    pub fn snapshot(&self) -> Value {
        self.snapshot_with_mode().1
    }

    pub fn snapshot_with_mode(&self) -> (CleanupMode, Value) {
        let mut mode = CleanupMode::Graceful;
        let mut owners = serde_json::Map::new();
        if let Ok(reports) = self.reports.lock() {
            for (&name, (outcome, report)) in reports.iter() {
                mode = mode.max(*outcome);
                owners.insert(name.to_owned(), report.clone());
            }
        } else {
            mode = CleanupMode::Incomplete;
            owners.insert(
                "cleanup-inventory".into(),
                json!({"status":"fail","error":"cleanup inventory lock poisoned"}),
            );
        }
        let concurrent = self.concurrent.lock().unwrap_or_else(|p| p.into_inner());
        for (&name, group) in concurrent.iter() {
            let result = if group.active == 0 {
                group.worst.unwrap_or(CleanupMode::Graceful)
            } else {
                CleanupMode::Incomplete
            };
            mode = mode.max(result);
            owners.insert(
                name.to_owned(),
                json!({"status":result.status(),"active":group.active,
                "completedTotal":group.completed,"failedTotal":group.failed}),
            );
        }
        drop(concurrent);
        let mut report = json!({"status":mode.status(),"safetyStatus":mode.status(),"graceful":mode.graceful(),"completionMode":mode.as_str()});
        report["owners"] = Value::Object(owners);
        (mode, report)
    }
}

impl ResidentConcurrentCleanupReporter {
    pub fn finish(mut self, report: &Value) {
        self.complete(CleanupMode::from_report(report));
    }

    fn complete(&mut self, mode: CleanupMode) {
        let mut groups = self.groups.lock().unwrap_or_else(|p| p.into_inner());
        let group = groups.entry(self.owner).or_default();
        group.active -= 1;
        group.completed += 1;
        group.failed += u64::from(!mode.safe());
        group.worst = Some(group.worst.map_or(mode, |last| last.max(mode)));
        self.finished = true;
    }
}

impl Drop for ResidentConcurrentCleanupReporter {
    fn drop(&mut self) {
        if !self.finished {
            self.complete(CleanupMode::Incomplete);
        }
    }
}

impl ResidentRuntimeCleanupReporter {
    pub fn finish(self, report: Value) {
        self.record(CleanupMode::from_report(&report), report);
    }

    pub fn finish_with_mode(self, mode: CleanupMode, mut details: Value) {
        if let Some(fields) = details.as_object_mut() {
            fields.insert("status".into(), json!(mode.status()));
            fields.insert("safetyStatus".into(), json!(mode.status()));
            fields.insert("graceful".into(), json!(mode.graceful()));
            fields.insert("completionMode".into(), json!(mode.as_str()));
            self.record(mode, details);
        }
        // A malformed diagnostic leaves the reporter armed: Drop records failure.
    }

    fn record(mut self, mode: CleanupMode, report: Value) {
        if let Ok(mut reports) = self.reports.lock() {
            reports.insert(self.owner, (mode, report));
        }
        self.finished = true;
    }
}

impl Drop for ResidentRuntimeCleanupReporter {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Ok(mut reports) = self.reports.lock() {
            reports.insert(
                self.owner,
                (
                    CleanupMode::Incomplete,
                    json!({
                        "status": "fail",
                        "error": "runtime owner exited before publishing cleanup report",
                    }),
                ),
            );
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/cleanup_inventory.rs"]
mod tests;
