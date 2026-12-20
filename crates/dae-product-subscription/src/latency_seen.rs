use std::collections::HashSet;

use serde_json::Value;

use crate::{runtime_latency_snapshot_link_hash, runtime_link_hash};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LatencyProbeSeenLinks {
    link_hashes: HashSet<String>,
}

impl LatencyProbeSeenLinks {
    pub fn record_snapshot(&mut self, snapshot: &Value) {
        if let Some(link_hash) = runtime_latency_snapshot_link_hash(snapshot) {
            self.link_hashes.insert(link_hash.to_owned());
        }
    }

    pub fn record_snapshots(&mut self, snapshots: &[Value]) {
        for snapshot in snapshots {
            self.record_snapshot(snapshot);
        }
    }

    pub fn contains_link(&self, link: &str) -> bool {
        self.link_hashes.contains(&runtime_link_hash(link))
    }

    pub fn len(&self) -> usize {
        self.link_hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.link_hashes.is_empty()
    }
}

#[cfg(test)]
#[path = "../tests/unit/latency_seen/tests.rs"]
mod tests;
