use super::{
    Arc, Duration, Instant, MAX_LOG_LINE_BYTES, ProductHttpProfile, ProductLogContentVersion,
    ProductLogEntry, ProductLogStore, VecDeque, fs, io, log_cache_lock, parse_log_entry_line,
};

const PARSED_LOG_CACHE_MAX_ENTRIES: usize = 8;
const PARSED_LOG_CACHE_IDLE: Duration = Duration::from_secs(30);
const PARSED_LOG_ENTRY_MAX_BYTES: usize = 512 * 1024;
const PARSED_LOG_ENTRY_MAX_ENTRIES: usize = 512;
const PARSED_LOG_LOW_MEMORY_BYTES: usize = 2 * 1024 * 1024;
const PARSED_LOG_STANDARD_BYTES: usize = 4 * 1024 * 1024;

struct CachedParsedLog {
    version: ProductLogContentVersion,
    entries: Arc<[ProductLogEntry]>,
    retained_bytes: usize,
    last_used: Instant,
}

pub(super) struct ParsedLogCache {
    entries: VecDeque<CachedParsedLog>,
    retained_bytes: usize,
    max_bytes: usize,
}

impl Default for ParsedLogCache {
    fn default() -> Self {
        let max_bytes = match ProductHttpProfile::from_env().0 {
            ProductHttpProfile::LowMemory => PARSED_LOG_LOW_MEMORY_BYTES,
            ProductHttpProfile::Standard => PARSED_LOG_STANDARD_BYTES,
        };
        Self {
            entries: VecDeque::new(),
            retained_bytes: 0,
            max_bytes,
        }
    }
}

impl ParsedLogCache {
    fn evict_front(&mut self) {
        if let Some(entry) = self.entries.pop_front() {
            self.retained_bytes -= entry.retained_bytes;
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while self.entries.front().is_some_and(|entry| {
            now.saturating_duration_since(entry.last_used) >= PARSED_LOG_CACHE_IDLE
        }) {
            self.evict_front();
        }
    }

    fn get(
        &mut self,
        version: ProductLogContentVersion,
        now: Instant,
    ) -> Option<Arc<[ProductLogEntry]>> {
        self.expire(now);
        let index = self
            .entries
            .iter()
            .position(|entry| entry.version == version)?;
        let mut entry = self.entries.remove(index).expect("cache index");
        entry.last_used = now;
        let result = Arc::clone(&entry.entries);
        self.entries.push_back(entry);
        Some(result)
    }

    fn insert(
        &mut self,
        version: ProductLogContentVersion,
        entries: Arc<[ProductLogEntry]>,
        retained_bytes: usize,
        scan_started: Instant,
        now: Instant,
    ) {
        if retained_bytes > PARSED_LOG_ENTRY_MAX_BYTES
            || entries.len() > PARSED_LOG_ENTRY_MAX_ENTRIES
        {
            return;
        }
        self.expire(now);
        while self.entries.len() >= PARSED_LOG_CACHE_MAX_ENTRIES
            || self.retained_bytes + retained_bytes > self.max_bytes
        {
            // A deep scan should retain the segments it already used on this pass.
            if self
                .entries
                .front()
                .is_some_and(|entry| entry.last_used >= scan_started)
            {
                return;
            }
            self.evict_front();
        }
        self.retained_bytes += retained_bytes;
        self.entries.push_back(CachedParsedLog {
            version,
            entries,
            retained_bytes,
            last_used: now,
        });
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.retained_bytes = 0;
    }
}

pub(super) fn sealed_entries(
    store: &ProductLogStore,
    input: &mut Option<std::io::Take<fs::File>>,
    version: Option<ProductLogContentVersion>,
    scan_started: Instant,
) -> io::Result<Option<Arc<[ProductLogEntry]>>> {
    let Some(version) = version else {
        return Ok(None);
    };
    // Reuse the version already checked by open + fstat.
    if input.as_ref().expect("opened snapshot file").limit() > 256 * 1024 {
        return Ok(None);
    }
    if let Some(entries) = log_cache_lock(&store.parsed_cache).get(version, Instant::now()) {
        return Ok(Some(entries));
    }
    let mut reader = super::reverse_reader::ReverseFileLineReader::new(
        input.take().expect("opened file"),
        MAX_LOG_LINE_BYTES * 2,
    );
    let mut line = Vec::new();
    let mut entries = Vec::new();
    let mut retained = 0;
    while reader.read_line(&mut line)? {
        if let Some(entry) = std::str::from_utf8(&line)
            .ok()
            .and_then(parse_log_entry_line)
        {
            retained += std::mem::size_of::<ProductLogEntry>()
                + entry.ts.capacity()
                + entry.level.capacity()
                + entry.message.capacity()
                + entry
                    .fields
                    .iter()
                    .map(|(k, v)| k.capacity() + v.capacity() + 96)
                    .sum::<usize>();
            entries.push(entry);
        }
    }
    if ProductLogContentVersion::from_metadata(&reader.metadata()?) != version {
        return Err(super::store::snapshot_changed());
    }
    let mut lo = u64::MAX;
    let mut hi = 0;
    for ts in entries.iter().filter_map(|e| super::log_seconds(&e.ts)) {
        lo = lo.min(ts);
        hi = hi.max(ts);
    }
    if lo <= hi {
        let mut index = log_cache_lock(&store.time_index);
        if index.len() >= 2048 {
            index.pop_front();
        }
        index.push_back((version, lo, hi));
    }
    let entries: Arc<[ProductLogEntry]> = entries.into();
    log_cache_lock(&store.parsed_cache).insert(
        version,
        Arc::clone(&entries),
        retained,
        scan_started,
        Instant::now(),
    );
    Ok(Some(entries))
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/logs/parsed_cache.rs"]
mod tests;
