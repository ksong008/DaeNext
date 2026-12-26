use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

mod files;
use self::files::*;
mod location;
use self::location::*;
mod snapshot;
pub use self::snapshot::CgroupMemoryUsage;
use self::snapshot::read_cgroup_memory_snapshot;
#[cfg(test)]
#[path = "../tests/unit/cgroup_memory.rs"]
mod tests;

const CGROUP_MEMORY_SNAPSHOT_TTL: Duration = Duration::from_secs(1);
const CGROUP_MEMORY_LOCATION_SUCCESS_TTL: Duration = Duration::from_secs(5);
const CGROUP_MEMORY_LOCATION_FAILURE_TTL: Duration = Duration::from_secs(1);
const CGROUP_V2_VERSION: &str = "v2";

#[derive(Clone, Debug)]
struct CachedCgroupMemorySnapshot {
    observed_at: Instant,
    value: Arc<CgroupMemorySnapshot>,
}

#[derive(Clone, Debug)]
struct CachedCgroupMemoryLocation {
    observed_at: Instant,
    generation: u64,
    result: Result<CgroupMemoryLocation, String>,
}

#[derive(Clone, Debug)]
struct CgroupMemoryLocationResolution {
    generation: u64,
    result: Result<CgroupMemoryLocation, String>,
}

#[derive(Debug, Default)]
struct CgroupMemoryLocationCache {
    entry: Option<CachedCgroupMemoryLocation>,
}

impl CgroupMemoryLocationCache {
    fn resolve(
        &mut self,
        now: Instant,
        force: bool,
        resolver: impl FnOnce() -> Result<CgroupMemoryLocation, String>,
    ) -> CgroupMemoryLocationResolution {
        if !force && let Some(entry) = self.entry.as_ref() {
            let ttl = if entry.result.is_ok() {
                CGROUP_MEMORY_LOCATION_SUCCESS_TTL
            } else {
                CGROUP_MEMORY_LOCATION_FAILURE_TTL
            };
            if now.saturating_duration_since(entry.observed_at) < ttl {
                return CgroupMemoryLocationResolution {
                    generation: entry.generation,
                    result: entry.result.clone(),
                };
            }
        }

        let result = resolver();
        let previous_generation = self
            .entry
            .as_ref()
            .map(|entry| entry.generation)
            .unwrap_or(0);
        let changed = self
            .entry
            .as_ref()
            .is_none_or(|entry| entry.result != result);
        let generation = if changed {
            previous_generation.saturating_add(1)
        } else {
            previous_generation.max(1)
        };
        self.entry = Some(CachedCgroupMemoryLocation {
            observed_at: now,
            generation,
            result: result.clone(),
        });
        CgroupMemoryLocationResolution { generation, result }
    }
}

static CGROUP_MEMORY_LOCATION_CACHE: OnceLock<Mutex<CgroupMemoryLocationCache>> = OnceLock::new();
// A reader clones the generation handle under the mutex. Only its first
// reader performs I/O, outside the lock. An in-flight generation cannot expire.
#[derive(Default)]
struct SnapshotCache(Mutex<Arc<OnceLock<CachedCgroupMemorySnapshot>>>);

impl SnapshotCache {
    fn get(
        &self,
        now: Instant,
        load: impl FnOnce() -> CgroupMemorySnapshot,
    ) -> Arc<CgroupMemorySnapshot> {
        let slot = {
            let mut slot = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.get().is_some_and(|entry| {
                now.saturating_duration_since(entry.observed_at) >= CGROUP_MEMORY_SNAPSHOT_TTL
            }) {
                *slot = Arc::default();
            }
            Arc::clone(&slot)
        };
        let cached = slot.get_or_init(|| CachedCgroupMemorySnapshot {
            observed_at: now,
            value: Arc::new(load()),
        });
        Arc::clone(&cached.value)
    }
}

pub fn cgroup_memory_snapshot() -> Arc<CgroupMemorySnapshot> {
    static CACHE: OnceLock<SnapshotCache> = OnceLock::new();
    CACHE
        .get_or_init(SnapshotCache::default)
        .get(Instant::now(), || {
            cgroup_memory_snapshot_from_resolver(resolve_cached_cgroup_memory_location)
        })
}

pub fn cgroup_memory_snapshot_json() -> Value {
    cgroup_memory_snapshot().json()
}

#[derive(Debug)]
pub struct CgroupMemorySnapshot {
    generation: u64,
    location: Option<CgroupMemoryLocation>,
    reading: Result<CgroupMemoryUsage, String>,
}

impl CgroupMemorySnapshot {
    pub fn usage(&self) -> Option<&CgroupMemoryUsage> {
        self.reading.as_ref().ok()
    }

    pub fn json(&self) -> Value {
        let mut value = match &self.reading {
            Ok(usage) => usage.json(),
            Err(reason) => json!({"available":false, "reason":reason}),
        };
        value["version"] = CGROUP_V2_VERSION.into();
        value["locationGeneration"] = self.generation.into();
        if let Some(location) = &self.location {
            value["path"] = location.path.display().to_string().into();
            value["cgroupPath"] = location.cgroup_path.as_str().into();
            value["mountPoint"] = location.mount_point.as_str().into();
        }
        value
    }
}

fn cgroup_memory_snapshot_from_resolver(
    mut resolve: impl FnMut(bool) -> CgroupMemoryLocationResolution,
) -> CgroupMemorySnapshot {
    let first = resolve(false);
    let mut generation = first.generation;
    let mut location = match first.result {
        Ok(location) => location,
        Err(reason) => {
            return CgroupMemorySnapshot {
                generation,
                location: None,
                reading: Err(reason),
            };
        }
    };
    let reading = read_cgroup_memory_snapshot(&location).or_else(|first_error| {
        let refreshed = resolve(true);
        match refreshed.result {
            Ok(new_location) => {
                location = new_location;
                generation = refreshed.generation;
                read_cgroup_memory_snapshot(&location).map_err(|error| format!(
                    "read cached cgroup location: {first_error}; read refreshed location: {error}"
                ))
            }
            Err(reason) => Err(format!(
                "read cached cgroup location: {first_error}; refresh cgroup location: {reason}"
            )),
        }
    });
    CgroupMemorySnapshot {
        generation,
        location: Some(location),
        reading,
    }
}

fn resolve_cached_cgroup_memory_location(force: bool) -> CgroupMemoryLocationResolution {
    let cache = CGROUP_MEMORY_LOCATION_CACHE
        .get_or_init(|| Mutex::new(CgroupMemoryLocationCache::default()));
    match cache.lock() {
        Ok(mut cache) => cache.resolve(Instant::now(), force, resolve_cgroup_memory_location),
        Err(_) => CgroupMemoryLocationResolution {
            generation: 0,
            result: resolve_cgroup_memory_location(),
        },
    }
}
