//! A group owns its members' first attempts. Extra exchanges and the
//! reserved TCP fallback belong to the logical query, across all redirects.
use super::*;
use crate::outcome::{Failure, Kind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

tokio::task_local! {pub(super) static TCP_FALLBACK: ();}
tokio::task_local! {static ALLOWANCE: Mutex<Allowance>;}
static EXHAUSTED: AtomicU64 = AtomicU64::new(0);
static CHARGED: AtomicU64 = AtomicU64::new(0);
// Keep the previous first-stage retry headroom, even for a very wide group.
const NORMAL_EXCHANGES: usize = 11;

struct Allowance {
    first: [u64; 4],
    spare: usize,
    fallback: bool,
}

impl Allowance {
    fn new(action: &ResidentDnsRequestAction) -> Self {
        let mut budget = Self {
            first: [0; 4],
            spare: 0,
            fallback: true,
        };
        match action {
            ResidentDnsRequestAction::Group(g) => budget.enter_group(g),
            ResidentDnsRequestAction::Upstream(u) => budget.reserve(u.index),
            _ => budget.reserve(u8::MAX),
        }
        let count = budget
            .first
            .iter()
            .map(|n| n.count_ones() as usize)
            .sum::<usize>();
        budget.spare = NORMAL_EXCHANGES.saturating_sub(count).max(1);
        budget
    }

    fn reserve(&mut self, id: u8) {
        self.first[usize::from(id / 64)] |= 1u64 << (id % 64);
    }

    fn enter_group(&mut self, group: &upstream_model::ResidentDnsUpstreamGroup) {
        // A staggered race can finish without trying every member. Discard
        // unused rights instead of carrying them to the next stage.
        self.first = [0; 4];
        for member in &group.members {
            self.reserve(member.index);
        }
    }

    fn take(&mut self, id: Option<u8>, tcp_fallback: bool) -> bool {
        if let Some(i) = id {
            let word = &mut self.first[usize::from(i / 64)];
            let bit = 1u64 << (i % 64);
            if *word & bit != 0 {
                *word &= !bit;
                return true;
            }
        }
        if tcp_fallback && self.fallback {
            self.fallback = false;
            return true;
        }
        if self.spare == 0 {
            return false;
        }
        self.spare -= 1;
        true
    }
}

// Return the scoped future directly. An async wrapper would store both
// the input and the scoped exchange in every cache miss.
pub(super) fn scope<F: std::future::Future>(
    action: &ResidentDnsRequestAction,
    f: F,
) -> impl std::future::Future<Output = F::Output> {
    ALLOWANCE.scope(Mutex::new(Allowance::new(action)), f)
}

// Only the coordinator may switch stages, after the old race has dropped.
pub(super) fn enter_group(group: &upstream_model::ResidentDnsUpstreamGroup) -> Result<(), Failure> {
    let updated =
        ALLOWANCE.try_with(|s| s.lock().map(|mut budget| budget.enter_group(group)).is_ok());
    if matches!(updated, Ok(true)) {
        Ok(())
    } else {
        Err(Kind::Capacity.error("DNS exchange allowance unavailable"))
    }
}

pub(super) fn charge(id: Option<u8>, fallback: bool) -> Result<(), ResidentDnsTransportError> {
    let allowed = ALLOWANCE.try_with(|s| s.lock().is_ok_and(|mut s| s.take(id, fallback)));
    if matches!(allowed, Ok(false)) {
        EXHAUSTED.fetch_add(1, Relaxed);
        return Err(ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Retry,
            ProxyDnsRequestFailure::Capacity,
            "DNS exchange allowance exhausted".to_owned(),
        )));
    }
    CHARGED.fetch_add(1, Relaxed);
    Ok(())
}

pub(super) fn retry() -> Result<(), ProxyDnsRequestError> {
    charge(None, false).map_err(|e| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Retry,
            ProxyDnsRequestFailure::Capacity,
            e.to_string(),
        )
    })
}

pub(crate) fn metrics() -> Value {
    serde_json::json!({"attempts":CHARGED.load(Relaxed),"denied":EXHAUSTED.load(Relaxed)})
}
