use runtime_control::AbsoluteDeadline;
use std::time::{Duration, Instant};

const LOW_CREDIT: u64 = 2 * 1024 * 1024;
pub(crate) const RESAMPLE: Duration = Duration::from_millis(8);

// A low advertised limit alone may mean a pending MAX_DATA update.
// Pair the two readings on the same connection, without retaining a flag.
pub(crate) struct CreditCheck(u64);

impl CreditCheck {
    pub(crate) fn start((remaining, limit): (u64, u64)) -> Option<Self> {
        (remaining < LOW_CREDIT).then_some(Self(limit))
    }

    pub(crate) fn stalled(&self, (remaining, limit): (u64, u64)) -> bool {
        remaining < LOW_CREDIT && limit == self.0
    }
}

pub(crate) fn credit(connection: &quinn::Connection) -> (u64, u64) {
    let stats = connection.stats();
    (stats.receive_credit, stats.local_receive_limit)
}

pub(crate) async fn pressure(
    deadline: AbsoluteDeadline,
    sample: impl FnMut() -> (u64, u64),
) -> bool {
    pressure_if(deadline, sample, || true).await
}

pub(crate) async fn pressure_if(
    deadline: AbsoluteDeadline,
    mut sample: impl FnMut() -> (u64, u64),
    can_reroute: impl FnOnce() -> bool,
) -> bool {
    let Some(check) = CreditCheck::start(sample()) else {
        return false;
    };
    if deadline
        .remaining_at(Instant::now())
        .is_none_or(|d| d <= RESAMPLE * 4)
        || !can_reroute()
    {
        return false;
    }
    tokio::time::sleep(RESAMPLE).await;
    check.stalled(sample())
}
