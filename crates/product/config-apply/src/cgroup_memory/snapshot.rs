use super::*;

const CGROUP_MEMORY_CURRENT_FILE: &str = "memory.current";
const CGROUP_MEMORY_PEAK_FILE: &str = "memory.peak";
const CGROUP_MEMORY_MAX_FILE: &str = "memory.max";
const CGROUP_MEMORY_HIGH_FILE: &str = "memory.high";
const CGROUP_MEMORY_EVENTS_FILE: &str = "memory.events";
const CGROUP_MEMORY_PRESSURE_FILE: &str = "memory.pressure";
const CGROUP_MEMORY_STAT_FILE: &str = "memory.stat";
const CGROUP_MEMORY_STAT_FIELDS: &[&str] = &[
    "anon",
    "file",
    "kernel",
    "kernel_stack",
    "pagetables",
    "percpu",
    "sock",
    "shmem",
    "slab",
    "vmalloc",
    "file_mapped",
    "file_dirty",
    "file_writeback",
];

#[derive(Debug, Default)]
pub struct CgroupMemoryUsage {
    pub current_bytes: u64,
    pub peak_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub high_bytes: Option<u64>,
    pub events: BTreeMap<String, u64>,
    pub stat: BTreeMap<String, u64>,
    pub pressure: String,
}

impl CgroupMemoryUsage {
    pub(super) fn json(&self) -> Value {
        let usage_ratio = self
            .max_bytes
            .filter(|limit| *limit > 0)
            .map(|limit| (self.current_bytes as f64 / limit as f64 * 10_000.0).round() / 10_000.0);
        json!({
            "available": true,
            "currentBytes": self.current_bytes.to_string(),
            "peakBytes": self.peak_bytes.map(|bytes|bytes.to_string()),
            "maxBytes": self.max_bytes.map(|bytes|bytes.to_string()),
            "highBytes": self.high_bytes.map(|bytes|bytes.to_string()),
            "usageRatio": usage_ratio,
            "events": self.events,
            "pressure": self.pressure,
            "stat": self.stat,
        })
    }
}

pub(super) fn read_cgroup_memory_snapshot(
    location: &CgroupMemoryLocation,
) -> io::Result<CgroupMemoryUsage> {
    let current_bytes = read_cgroup_required_bytes(&location.path, CGROUP_MEMORY_CURRENT_FILE)?;
    let peak_bytes = read_cgroup_required_bytes(&location.path, CGROUP_MEMORY_PEAK_FILE).ok();
    let max_bytes = read_cgroup_optional_limit(&location.path, CGROUP_MEMORY_MAX_FILE)?;
    let high_bytes = read_cgroup_optional_limit(&location.path, CGROUP_MEMORY_HIGH_FILE)?;
    let events =
        read_cgroup_key_values(&location.path, CGROUP_MEMORY_EVENTS_FILE).unwrap_or_default();
    let pressure = read_bounded_cgroup_file(&location.path.join(CGROUP_MEMORY_PRESSURE_FILE))
        .unwrap_or_default();
    let stat = read_cgroup_memory_stat(&location.path).unwrap_or_default();
    Ok(CgroupMemoryUsage {
        current_bytes,
        peak_bytes,
        max_bytes,
        high_bytes,
        events,
        pressure,
        stat,
    })
}

fn read_cgroup_memory_stat(path: &Path) -> io::Result<BTreeMap<String, u64>> {
    let content = read_bounded_cgroup_file(&path.join(CGROUP_MEMORY_STAT_FILE))?;
    let mut raw = parse_cgroup_key_values(&content);
    raw.retain(|name, _| CGROUP_MEMORY_STAT_FIELDS.contains(&name.as_str()));
    Ok(raw)
}
