use super::{
    AppState, Arc, HttpRequest, Instant, LOG_STREAM_HEARTBEAT_INTERVAL, LOG_STREAM_POLL_INTERVAL,
    PRODUCT_HTTP_SSE_WRITE_TIMEOUT, ProductLogScanCursor, ProductRuntimeOverviewFullCache,
    ProductRuntimeOverviewTick, cached_last_log_id, io, log_entry_matches_filter, log_entry_value,
    log_event_after_id_from_request, log_level_filter_from_request, product_log_file,
    product_log_update_receiver, read_log_entry_batch_from_cursor, reset_log_id_cache_to_last,
    wait_sse_peer_closed, write_sse_bytes, write_sse_event, write_sse_headers, write_sse_heartbeat,
    write_sse_retry, write_sse_serialized_runtime_delta, write_sse_serialized_runtime_overview,
};

const LOG_SSE_SCAN_BATCH_SIZE: usize = 256;
const LOG_SSE_SCAN_BATCHES_PER_TICK: usize = 4;

/// Classify log-scan IO errors that are expected to be momentary (log
/// rotation, transient IO hiccups) versus fatal.  A transient error must not
/// tear down a long-lived SSE connection: skip the poll cycle and retry on
/// the next tick.  Fatal errors (e.g. persistent permission problems) still
/// close the stream so the failure surfaces to the client.
fn is_transient_log_stream_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

pub(super) async fn stream_runtime_events_async(
    stream: &mut tokio::net::TcpStream,
    app: &AppState,
    request: &HttpRequest,
    mut stop: tokio::sync::watch::Receiver<bool>,
    mut overview: tokio::sync::broadcast::Receiver<Arc<ProductRuntimeOverviewTick>>,
    overview_full_cache: Arc<ProductRuntimeOverviewFullCache>,
) -> io::Result<()> {
    write_sse_headers(stream, request).await?;
    write_sse_retry(stream).await?;
    let mut cursor =
        resync_runtime(stream, app, request, &mut overview, &overview_full_cache).await?;
    loop {
        let tick = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
                continue;
            }
            peer = wait_sse_peer_closed(stream) => return peer,
            tick = overview.recv() => tick,
        };
        let tick = match tick {
            Ok(tick) => tick,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                cursor = resync_runtime(stream, app, request, &mut overview, &overview_full_cache)
                    .await?;
                continue;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
        };
        if tick.sequence != cursor.sequence.saturating_add(1)
            || tick.runtime_version != cursor.runtime_version
        {
            cursor =
                resync_runtime(stream, app, request, &mut overview, &overview_full_cache).await?;
            continue;
        }
        write_sse_serialized_runtime_delta(stream, &tick.payload).await?;
        if tick.group.version != cursor.group_version {
            write_sse_bytes(stream, &tick.group.bytes).await?;
        }
        cursor = RuntimeCursor::from_tick(&tick);
    }
}

pub(super) struct RuntimeCursor {
    sequence: u64,
    runtime_version: u64,
    group_version: u64,
}

impl RuntimeCursor {
    fn from_tick(tick: &ProductRuntimeOverviewTick) -> Self {
        Self {
            sequence: tick.sequence,
            runtime_version: tick.runtime_version,
            group_version: tick.group.version,
        }
    }
}

pub(super) async fn resync_runtime(
    stream: &mut tokio::net::TcpStream,
    app: &AppState,
    request: &HttpRequest,
    overview: &mut tokio::sync::broadcast::Receiver<Arc<ProductRuntimeOverviewTick>>,
    cache: &ProductRuntimeOverviewFullCache,
) -> io::Result<RuntimeCursor> {
    // Resubscribe before reading the cached baseline. A concurrent reload
    // may make the cached group older than the new full overview. In that
    // case wait for the single sampler, never rebuild a digest per client.
    let (tick, full) = tokio::time::timeout(PRODUCT_HTTP_SSE_WRITE_TIMEOUT, async {
        loop {
            *overview = overview.resubscribe();
            if let Some(tick) = cache.latest()
                && tick.revision == app.runtime.sample_revision()?
            {
                let full = cache.serialized(app, request)?;
                if tick.revision == app.runtime.sample_revision()? {
                    break Ok::<_, io::Error>((tick, full));
                }
            }
            if matches!(
                overview.recv().await,
                Err(tokio::sync::broadcast::error::RecvError::Closed)
            ) {
                break Err(io::Error::other("runtime feed closed"));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "runtime changed during SSE resync"))??;
    write_sse_serialized_runtime_overview(stream, &full).await?;
    write_sse_bytes(stream, &tick.group.bytes).await?;
    Ok(RuntimeCursor::from_tick(&tick))
}

pub(super) async fn stream_log_events_async(
    stream: &mut tokio::net::TcpStream,
    app: &AppState,
    request: &HttpRequest,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let level = log_level_filter_from_request(request)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let after_id = log_event_after_id_from_request(request)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let range = super::LogRange::new(request);
    let query = super::log_query_text(request);
    let generation = request
        .query
        .get("generation")
        .and_then(|v| v.first())
        .and_then(|s| s.parse::<u64>().ok());
    write_sse_headers(stream, request).await?;
    write_sse_retry(stream).await?;

    let log_file = product_log_file(&app.config_dir);
    let replay_from_cursor = after_id.is_some();
    let mut last_seen_id = after_id.unwrap_or_else(|| cached_last_log_id(&log_file).unwrap_or(0));
    let mut cursor = if replay_from_cursor {
        ProductLogScanCursor::start()
    } else {
        ProductLogScanCursor::at_end(&app.config_dir)?
    };
    let mut last_heartbeat = Instant::now();
    // Watch gives immediate delivery; polling is only a slow reconciliation
    // path for external filesystem changes or a stopped writer runtime.
    let mut interval = tokio::time::interval(LOG_STREAM_POLL_INTERVAL * 10);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut backlog = false;
    let mut log_updates = product_log_update_receiver(&app.config_dir);
    loop {
        let mut reconcile = false;
        if backlog {
            backlog = false;
            tokio::task::yield_now().await;
        } else if let Some(updates) = log_updates.as_mut() {
            enum LogStreamWake {
                Stop,
                Peer(io::Result<()>),
                Update(Result<(), tokio::sync::watch::error::RecvError>),
                Poll,
            }
            let wake = tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        LogStreamWake::Stop
                    } else {
                        LogStreamWake::Poll
                    }
                }
                peer = wait_sse_peer_closed(stream) => LogStreamWake::Peer(peer),
                changed = updates.changed() => LogStreamWake::Update(changed),
                _ = interval.tick() => LogStreamWake::Poll,
            };
            match wake {
                LogStreamWake::Stop => return Ok(()),
                LogStreamWake::Peer(result) => return result,
                LogStreamWake::Update(Err(_)) => log_updates = None,
                LogStreamWake::Update(Ok(())) => {}
                LogStreamWake::Poll => reconcile = true,
            }
        } else {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                peer = wait_sse_peer_closed(stream) => return peer,
                _ = interval.tick() => reconcile = true,
            }
        }
        if reconcile && let Err(error) = reset_log_id_cache_to_last(&log_file) {
            if is_transient_log_stream_error(&error) {
                continue;
            }
            return Err(error);
        }
        let current_last_id = match cached_last_log_id(&log_file) {
            Ok(id) => id,
            Err(error) if is_transient_log_stream_error(&error) => continue,
            Err(error) => return Err(error),
        };
        if let Some(g) = generation
            && reset_needed(stream, app, g, last_seen_id).await?
        {
            return Ok(());
        }
        if current_last_id < last_seen_id {
            last_seen_id = 0;
            cursor = ProductLogScanCursor::start();
        }
        if current_last_id != last_seen_id {
            for _ in 0..LOG_SSE_SCAN_BATCHES_PER_TICK {
                let batch = match read_log_entry_batch_from_cursor(
                    &app.config_dir,
                    cursor,
                    last_seen_id,
                    LOG_SSE_SCAN_BATCH_SIZE,
                ) {
                    Ok(batch) => batch,
                    Err(error) if is_transient_log_stream_error(&error) => break,
                    Err(error) => return Err(error),
                };
                if let Some(g) = generation
                    && reset_needed(stream, app, g, last_seen_id).await?
                {
                    return Ok(());
                }
                let previous = last_seen_id;
                cursor = batch.state.cursor;
                if batch.state.max_seen_id > last_seen_id {
                    last_seen_id = batch.state.max_seen_id;
                }
                for entry in batch.entries {
                    if range.contains(&entry)
                        && log_entry_matches_filter(&entry, level.as_deref(), query.as_deref())
                    {
                        write_sse_event(stream, "log.entry", &log_entry_value(entry)).await?;
                    }
                }
                if let Some(g) = generation
                    && last_seen_id > previous
                {
                    let b = read_bounds(|| super::log_bounds(&app.config_dir, &app.state)).await?;
                    if b.generation != g {
                        reset_needed(stream, app, g, last_seen_id).await?;
                        return Ok(());
                    }
                    // write_sse_event flushes every complete frame, including prior matches.
                    write_sse_event(stream,"log.cursor",&serde_json::json!({"generation":g.to_string(),"afterId":last_seen_id,"visibleCount":b.count,"droppedCount":super::log_losses()})).await?;
                }
                backlog = !batch.reached_eof && last_seen_id < current_last_id;
                if batch.reached_eof || last_seen_id >= current_last_id {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        if last_heartbeat.elapsed() >= LOG_STREAM_HEARTBEAT_INTERVAL {
            write_sse_heartbeat(stream).await?;
            last_heartbeat = Instant::now();
        }
    }
}

async fn reset_needed(
    stream: &mut tokio::net::TcpStream,
    app: &AppState,
    g: u64,
    id: u64,
) -> io::Result<bool> {
    let b = read_bounds(|| super::log_bounds(&app.config_dir, &app.state)).await?;
    let reason = if g != b.generation {
        "generation"
    } else if id > b.latest {
        "ahead"
    } else if id.saturating_add(1) < b.earliest {
        "pruned"
    } else {
        return Ok(false);
    };
    write_sse_event(stream,"log.reset",&serde_json::json!({"generation":b.generation.to_string(),"reason":reason,"earliestId":b.earliest,"latestId":b.latest})).await?;
    Ok(true)
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/sse_runtime/streams.rs"]
mod tests;

pub(super) async fn stream_latency_events(
    stream: &mut tokio::net::TcpStream,
    app: &AppState,
    request: &HttpRequest,
    mut stop: tokio::sync::watch::Receiver<bool>,
    job_id: u64,
    mut after: u64,
) -> io::Result<()> {
    write_sse_headers(stream, request).await?;
    let mut heartbeat = Instant::now();
    loop {
        let Some((frames, terminal)) = app.latency_jobs.latency_events(job_id, after) else {
            write_sse_event(
                stream,
                "latency.reset",
                &serde_json::json!({"job_id":job_id.to_string()}),
            )
            .await?;
            return Ok(());
        };
        for frame in frames {
            write_sse_event(stream, "latency.progress", &frame).await?;
            after += 1;
        }
        if terminal {
            return Ok(());
        }
        if heartbeat.elapsed() >= LOG_STREAM_HEARTBEAT_INTERVAL {
            write_sse_heartbeat(stream).await?;
            heartbeat = Instant::now();
        }
        tokio::select! {
            _=stop.changed()=>return Ok(()),
            peer=wait_sse_peer_closed(stream)=>return peer,
            _=tokio::time::sleep(std::time::Duration::from_millis(30))=>{}
        }
    }
}

// Clearing the log briefly hides the generation. Use the same bounded
// wait before emitting a cursor as before deciding whether to send reset.
pub(super) async fn read_bounds<T>(mut read: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut retries = 0;
    loop {
        match read() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && retries < 100 => {
                retries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
}
