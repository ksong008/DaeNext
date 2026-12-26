use super::{
    AppState, Arc, GroupFrame, HttpRequest, Mutex, Value, VecDeque, io, json,
    overview_is_telemetry, query_u64, query_usize, runtime_overview_delta_report,
    runtime_overview_report,
};

const RUNTIME_OVERVIEW_FEED_CAPACITY: usize = 8;
const RUNTIME_OVERVIEW_FULL_CACHE_ENTRIES: usize = 2;
const RUNTIME_OVERVIEW_FULL_CACHE_MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProductRuntimeOverviewFullCacheKey {
    telemetry: bool,
    window_sec: u64,
    max_points: usize,
    sequence: u64,
    reload_count: u64,
    publication_id: u64,
}

struct ProductRuntimeOverviewFullCacheEntry {
    key: ProductRuntimeOverviewFullCacheKey,
    payload: Arc<[u8]>,
}

#[derive(Default)]
pub(super) struct ProductRuntimeOverviewFullCache {
    entries: Mutex<VecDeque<ProductRuntimeOverviewFullCacheEntry>>,
    latest: Mutex<Option<Arc<ProductRuntimeOverviewTick>>>,
}

impl ProductRuntimeOverviewFullCache {
    pub(super) fn latest(&self) -> Option<Arc<ProductRuntimeOverviewTick>> {
        self.latest.lock().ok()?.clone()
    }

    // The single SSE runtime thread is the only writer. No cache lock is
    // held across a manager read, sampling, serialization or socket I/O.
    pub(super) fn sample(
        &self,
        app: &AppState,
        sequence: u64,
    ) -> io::Result<Arc<ProductRuntimeOverviewTick>> {
        let previous = self.latest();
        // Retry once across a generation handover. If publication keeps
        // moving, skip this tick; the sequence gap triggers a full resync.
        let mut tick = runtime_overview_tick(app, sequence, previous.as_deref())?;
        if tick.revision != app.runtime.sample_revision()? {
            tick = runtime_overview_tick(app, sequence, previous.as_deref())?;
            if tick.revision != app.runtime.sample_revision()? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "runtime changed during SSE sample",
                ));
            }
        }
        if previous.is_some_and(|p| p.runtime_version != tick.runtime_version) {
            self.invalidate_overviews();
        }
        *self
            .latest
            .lock()
            .map_err(|_| io::Error::other("SSE cache poisoned"))? = Some(tick.clone());
        Ok(tick)
    }

    pub(super) fn invalidate_overviews(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }
    pub(super) fn clear(&self) {
        if let Ok(mut latest) = self.latest.lock() {
            *latest = None;
        }
        self.invalidate_overviews();
    }

    pub(super) fn serialized(
        &self,
        app: &AppState,
        request: &HttpRequest,
    ) -> io::Result<Arc<[u8]>> {
        let window_sec = query_u64(request, "windowSec")
            .unwrap_or(60)
            .clamp(1, 3_600);
        let max_points = query_usize(request, "maxPoints")
            .unwrap_or(120)
            .clamp(1, 1_000);
        let key = ProductRuntimeOverviewFullCacheKey {
            telemetry: overview_is_telemetry(request),
            window_sec,
            max_points,
            sequence: app
                .runtime_sampler
                .as_ref()
                .map(|sampler| sampler.sequence())
                .unwrap_or_default(),
            reload_count: app.runtime.runtime_overview_delta_state().reload_count,
            publication_id: app.runtime.allocator_publication_id(),
        };
        if let Ok(entries) = self.entries.lock()
            && let Some(entry) = entries.iter().find(|entry| entry.key == key)
        {
            return Ok(Arc::clone(&entry.payload));
        }
        let payload: Arc<[u8]> = serde_json::to_vec(&runtime_overview_report(app, request))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            .into();
        if payload.len() <= RUNTIME_OVERVIEW_FULL_CACHE_MAX_BYTES
            && let Ok(mut entries) = self.entries.lock()
        {
            if let Some(entry) = entries.iter().find(|entry| entry.key == key) {
                return Ok(Arc::clone(&entry.payload));
            }
            entries.push_back(ProductRuntimeOverviewFullCacheEntry {
                key,
                payload: Arc::clone(&payload),
            });
            while entries.len() > RUNTIME_OVERVIEW_FULL_CACHE_ENTRIES {
                entries.pop_front();
            }
        }
        Ok(payload)
    }
}

pub(super) struct ProductRuntimeOverviewTick {
    pub(super) sequence: u64,
    pub(super) revision: (u64, u64, u64),
    identity: control_api::runtime::ProductRuntimeEventIdentity,
    pub(super) runtime_version: u64,
    pub(super) group: GroupFrame,
    pub(super) payload: Arc<[u8]>,
}

pub(super) fn runtime_overview_feed() -> (
    tokio::sync::broadcast::Sender<Arc<ProductRuntimeOverviewTick>>,
    tokio::sync::broadcast::Receiver<Arc<ProductRuntimeOverviewTick>>,
) {
    tokio::sync::broadcast::channel(RUNTIME_OVERVIEW_FEED_CAPACITY)
}

pub(super) fn runtime_overview_tick(
    app: &AppState,
    sequence: u64,
    previous: Option<&ProductRuntimeOverviewTick>,
) -> io::Result<Arc<ProductRuntimeOverviewTick>> {
    let revision = app.runtime.sample_revision()?;
    let mut delta = runtime_overview_delta_report(app);
    if let Value::Object(delta) = &mut delta {
        delta.insert("sequence".to_owned(), json!(sequence));
    }
    let identity = app.runtime.runtime_event_identity();
    let runtime_version = previous
        .filter(|p| p.identity == identity && p.revision == revision)
        .map_or(sequence, |p| p.runtime_version);
    let digest = app
        .runtime
        .group_selector_digest()
        .map_err(io::Error::other)?;
    let group = GroupFrame::sample(previous.map(|p| &p.group), sequence, digest);
    let payload = serde_json::to_vec(&delta)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(Arc::new(ProductRuntimeOverviewTick {
        sequence,
        revision,
        identity,
        runtime_version,
        group,
        payload: payload.into(),
    }))
}
