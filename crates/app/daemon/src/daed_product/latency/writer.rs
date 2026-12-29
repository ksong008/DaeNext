use super::super::*;
use control_api::subscription::NODE_LATENCY_DB_WRITE_BATCH_SIZE as BATCH;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};

const WINDOW: Duration = Duration::from_millis(500);

pub(super) fn channel() -> (SyncSender<NodeLatencyWrite>, Receiver<NodeLatencyWrite>) {
    sync_channel(BATCH)
}

pub(super) fn drain(
    rx: Receiver<NodeLatencyWrite>,
    mut conn: Connection,
    jobs: &LatencyJobManager,
    id: u64,
    current: impl Fn() -> bool,
) -> io::Result<()> {
    // Only this task-private connection has a shorter lock wait. The shared
    // store's synchronous level, auto-checkpoint and busy policy stay intact.
    conn.busy_timeout(Duration::from_millis(200))
        .map_err(io::Error::other)?;
    collect_batches(rx, |batch| {
        let mut write = || {
            if !current() {
                return Err(io::Error::other("latency generation changed"));
            }
            jobs.persist_latency_batch(id, &mut conn, batch)
        };
        match write() {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
                write()
            }
        }
    })
}

fn collect_batches<T>(
    rx: Receiver<T>,
    mut flush: impl FnMut(&[T]) -> io::Result<()>,
) -> io::Result<()> {
    let mut batch = Vec::with_capacity(BATCH);
    while let Ok(first) = rx.recv() {
        let start = Instant::now();
        batch.push(first);
        while batch.len() < BATCH {
            let Some(wait) = WINDOW.checked_sub(start.elapsed()) else {
                break;
            };
            match rx.recv_timeout(wait) {
                Ok(row) => batch.push(row),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        flush(&batch)?;
        batch.clear();
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/latency/writer.rs"]
mod tests;
