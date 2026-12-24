//! One allowance spans all addresses, retries, redirects and transports.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

tokio::task_local! {pub(super) static TCP_FALLBACK: ();}
tokio::task_local! {static ALLOWANCE: Mutex<Allowance>;}
static EXHAUSTED: AtomicU64 = AtomicU64::new(0);
static CHARGED: AtomicU64 = AtomicU64::new(0);
struct Allowance {
    first: [u64; 4],
    spare: usize,
    fallback: bool,
}

impl Allowance {
    fn new(action: &ResidentDnsRequestAction) -> Self {
        let mut first = [0; 4];
        let mut reserve = |id: u8| first[usize::from(id / 64)] |= 1u64 << (id % 64);
        match action {
            ResidentDnsRequestAction::Group(g) => {
                for member in &g.members {
                    reserve(member.index)
                }
            }
            ResidentDnsRequestAction::Upstream(u) => reserve(u.index),
            _ => reserve(255),
        }
        let count = first.iter().map(|n| n.count_ones() as usize).sum::<usize>();
        Self {
            first,
            spare: count.saturating_add(2).max(12) - count - 1,
            fallback: true,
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
