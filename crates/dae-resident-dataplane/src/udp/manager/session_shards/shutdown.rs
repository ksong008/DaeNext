use futures_util::{StreamExt, stream::FuturesUnordered};

use super::*;

pub(super) async fn join_udp_tasks_until_deadline<T>(
    tasks: &mut Vec<JoinHandle<T>>,
    deadline: time::Instant,
) -> (usize, usize, usize) {
    let abort_handles = tasks
        .iter()
        .map(JoinHandle::abort_handle)
        .collect::<Vec<_>>();
    let mut pending = tasks.drain(..).collect::<FuturesUnordered<_>>();
    let mut joined = 0_usize;
    let mut panicked = 0_usize;

    loop {
        match time::timeout_at(deadline, pending.next()).await {
            Ok(Some(Ok(_))) => joined = joined.saturating_add(1),
            Ok(Some(Err(_))) => panicked = panicked.saturating_add(1),
            Ok(None) => return (joined, panicked, 0),
            Err(_) => {
                let timed_out = pending.len();
                for handle in &abort_handles {
                    handle.abort();
                }
                while pending.next().await.is_some() {}
                return (joined, panicked, timed_out);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/shutdown/tests.rs"]
mod tests;
