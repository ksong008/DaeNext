//! TCP-only overflow onto one additional physical connection per busy owner.
//! The normal endpoint admission, stream limits and generation still apply.
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use ::lifecycle::{ResidentRuntimeProfile, ResidentRuntimeProfileSelection};
use runtime_control::AbsoluteDeadline;
use tokio::time;

const IDLE: Duration = Duration::from_secs(30);
const PARALLEL_AT: usize = 4;
static EXTRAS: AtomicUsize = AtomicUsize::new(0);

fn limit(profile: ResidentRuntimeProfile, cpus: usize) -> usize {
    if cpus < 2 {
        return 0;
    }
    // At most one additional connection window (32 MiB) on balanced,
    // three (64 MiB each) on high. Sockets and slabs are charged separately.
    match profile {
        ResidentRuntimeProfile::LowMemory => 0,
        ResidentRuntimeProfile::Balanced => 1,
        ResidentRuntimeProfile::HighPerformance => 3,
    }
}

fn extra_capacity() -> usize {
    if ::lifecycle::quic_growth_paused() {
        return 0;
    }
    limit(
        ResidentRuntimeProfileSelection::selected().profile,
        std::thread::available_parallelism().map_or(1, usize::from),
    )
}

#[derive(Default)]
struct State {
    primary: usize,
    extra: Weak<Extra>,
}

#[derive(Default)]
pub(super) struct Demand(Mutex<State>);

pub(super) struct Extra {
    activity: Mutex<Activity>,
}

struct Activity {
    users: usize,
    idle_since: Instant,
    retiring: bool,
}

impl Extra {
    fn reserve(max: usize) -> Option<Arc<Self>> {
        EXTRAS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Arc::new(Self {
            activity: Mutex::new(Activity {
                users: 0,
                idle_since: Instant::now(),
                retiring: false,
            }),
        }))
    }

    fn acquire(self: &Arc<Self>, primary: usize) -> Option<Stream> {
        let mut state = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        if state.retiring || primary <= state.users || primary + state.users + 1 < PARALLEL_AT {
            return None;
        }
        state.users += 1;
        Some(Stream::Extra(Arc::clone(self)))
    }

    // An already-open Juicity connection still contributes to the original
    // pool capacity when ordinary transports are full.
    pub(super) fn spill(self: &Arc<Self>) -> Option<Stream> {
        let mut state = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        if state.retiring {
            return None;
        }
        state.users += 1;
        Some(Stream::Extra(Arc::clone(self)))
    }

    fn retire_if_idle(&self, now: Instant) -> bool {
        let mut state = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        if state.users == 0 && now.saturating_duration_since(state.idle_since) >= IDLE {
            state.retiring = true;
        }
        state.retiring
    }
}

impl Drop for Extra {
    fn drop(&mut self) {
        EXTRAS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) enum Stream {
    Primary(Arc<Demand>),
    Extra(Arc<Extra>),
}

impl Drop for Stream {
    fn drop(&mut self) {
        match self {
            Self::Primary(demand) => {
                demand.0.lock().unwrap_or_else(|p| p.into_inner()).primary -= 1
            }
            Self::Extra(extra) => {
                let mut state = extra.activity.lock().unwrap_or_else(|p| p.into_inner());
                state.users -= 1;
                if state.users == 0 {
                    state.idle_since = Instant::now();
                }
            }
        }
    }
}

impl Demand {
    pub(super) fn can_spill(&self, owner_has_room: impl FnOnce() -> bool) -> bool {
        // choose publishes the reservation before dialing. An in-flight dial
        // and a live secondary both remain usable at the global limit.
        let reserved = || {
            let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
            state.extra.upgrade().map(|extra| {
                !extra
                    .activity
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .retiring
            })
        };
        if let Some(usable) = reserved() {
            return usable;
        }
        // Check admission outside the demand lock. Another caller may have
        // reserved the last slot while we checked the registry.
        (EXTRAS.load(Ordering::Acquire) < extra_capacity() && owner_has_room())
            || reserved().unwrap_or(false)
    }

    pub(super) fn primary(self: &Arc<Self>) -> Stream {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).primary += 1;
        Stream::Primary(Arc::clone(self))
    }

    fn choose(self: &Arc<Self>, avoid_primary: bool, capacity: impl FnOnce() -> usize) -> Stream {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let extra = state.extra.upgrade().or_else(|| {
            if !avoid_primary && state.primary + 1 < PARALLEL_AT {
                return None;
            }
            let extra = Extra::reserve(capacity())?;
            state.extra = Arc::downgrade(&extra);
            Some(extra)
        });
        if let Some(stream) = extra.and_then(|x| {
            if avoid_primary {
                x.spill()
            } else {
                x.acquire(state.primary)
            }
        }) {
            return stream;
        }
        state.primary += 1;
        Stream::Primary(Arc::clone(self))
    }

    // The primary lease is already usable. A speculative handshake must
    // leave time for stream setup, even if the peer refuses a second session.
    pub(super) async fn select<T, L>(
        self: &Arc<Self>,
        deadline: AbsoluteDeadline,
        open: impl FnOnce(Arc<Extra>, AbsoluteDeadline) -> T,
    ) -> (Stream, Option<L>)
    where
        T: Future<Output = Result<L, String>>,
    {
        self.select_with_pressure(deadline, false, open).await
    }

    pub(super) async fn select_with_pressure<T, L>(
        self: &Arc<Self>,
        deadline: AbsoluteDeadline,
        avoid_primary: bool,
        open: impl FnOnce(Arc<Extra>, AbsoluteDeadline) -> T,
    ) -> (Stream, Option<L>)
    where
        T: Future<Output = Result<L, String>>,
    {
        let stream = self.choose(avoid_primary, extra_capacity);
        if let Stream::Extra(extra) = &stream {
            let now = Instant::now();
            if let Some(remaining) = deadline.remaining_at(now) {
                let wait = (remaining / 2).min(Duration::from_millis(250));
                let future = open(Arc::clone(extra), AbsoluteDeadline::from_now(now, wait));
                if let Ok(Ok(lease)) = time::timeout(wait, future).await {
                    return (stream, Some(lease));
                }
            }
            return (self.primary(), None);
        }
        (stream, None)
    }
}

// Run inside the existing owner task. Cancellation, remote close and
// generation shutdown all release the slot without a detached reaper.
pub(super) async fn watch<T>(
    extra: Option<Arc<Extra>>,
    connection: quinn::Connection,
    reader: impl Future<Output = T>,
) -> T {
    let Some(extra) = extra else {
        return reader.await;
    };
    tokio::pin!(reader);
    loop {
        tokio::select! {
            event = &mut reader => return event,
            _ = time::sleep(IDLE) => {
                if extra.retire_if_idle(Instant::now()) {
                    connection.close(0_u32.into(), b"idle parallel transport");
                    return reader.await;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/quic_parallel.rs"]
mod tests;
