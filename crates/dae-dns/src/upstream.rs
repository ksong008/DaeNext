use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::error::DnsError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Upstream {
    pub scheme: String,
    pub hostname: String,
    pub port: u16,
    pub path: String,
    pub ip4: Option<String>,
    pub ip6: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UpstreamResolverStats {
    pub refresh_success_total: u64,
    pub refresh_failure_total: u64,
    pub stale_reuse_total: u64,
}

struct ResolverState {
    upstream: Option<Arc<Upstream>>,
    init: bool,
    refreshing: bool,
    next_refresh_unix: i64,
    last_error: Option<String>,
    stats: UpstreamResolverStats,
}

type ResolveFn = dyn FnMut() -> Result<Upstream, DnsError> + Send;
type FinishFn = dyn FnMut(&Upstream) -> Result<(), DnsError> + Send;

pub struct UpstreamResolver {
    state: Mutex<ResolverState>,
    cond: Condvar,
    refresh_interval_secs: i64,
    retry_interval_secs: i64,
    resolve: Mutex<Box<ResolveFn>>,
    finish: Mutex<Option<Box<FinishFn>>>,
}

impl UpstreamResolver {
    pub fn new(resolve: impl FnMut() -> Result<Upstream, DnsError> + Send + 'static) -> Self {
        Self {
            state: Mutex::new(ResolverState {
                upstream: None,
                init: false,
                refreshing: false,
                next_refresh_unix: 0,
                last_error: None,
                stats: UpstreamResolverStats::default(),
            }),
            cond: Condvar::new(),
            refresh_interval_secs: 600,
            retry_interval_secs: 60,
            resolve: Mutex::new(Box::new(resolve)),
            finish: Mutex::new(None),
        }
    }

    pub fn with_intervals(mut self, refresh_interval_secs: i64, retry_interval_secs: i64) -> Self {
        self.refresh_interval_secs = refresh_interval_secs;
        self.retry_interval_secs = retry_interval_secs;
        self
    }

    pub fn with_finish(
        mut self,
        finish: impl FnMut(&Upstream) -> Result<(), DnsError> + Send + 'static,
    ) -> Self {
        *self
            .finish
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(finish));
        self
    }

    pub fn get_upstream(&self, now_unix: i64) -> Result<Arc<Upstream>, DnsError> {
        let old_upstream = loop {
            let mut state = self
                .state
                .lock()
                .map_err(|_| DnsError::Resolve("dns upstream state lock poisoned".to_owned()))?;
            if state.init && now_unix < state.next_refresh_unix {
                return state.upstream.clone().ok_or_else(|| {
                    DnsError::Resolve(
                        state
                            .last_error
                            .clone()
                            .unwrap_or_else(|| "dns upstream is unavailable".to_owned()),
                    )
                });
            }
            if state.refreshing {
                let wait_for = Duration::from_secs(self.retry_interval_secs.max(1) as u64);
                let (state, timeout) = self.cond.wait_timeout(state, wait_for).map_err(|_| {
                    DnsError::Resolve("dns upstream state lock poisoned while waiting".to_owned())
                })?;
                if timeout.timed_out() && state.refreshing {
                    return Err(DnsError::Resolve(
                        "dns upstream refresh did not finish before the retry deadline".to_owned(),
                    ));
                }
                continue;
            }
            state.refreshing = true;
            break state.upstream.clone();
        };

        let resolved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut resolve = self.resolve.lock().map_err(|_| {
                DnsError::Resolve("dns upstream resolve callback lock poisoned".to_owned())
            })?;
            resolve()
        }))
        .unwrap_or_else(|_| {
            Err(DnsError::Resolve(
                "dns upstream resolve callback panicked".to_owned(),
            ))
        });

        let result = match resolved {
            Ok(upstream) => {
                let finish_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut finish = self.finish.lock().map_err(|_| {
                        DnsError::Resolve("dns upstream finish callback lock poisoned".to_owned())
                    })?;
                    match finish.as_mut() {
                        Some(finish) => finish(&upstream),
                        None => Ok(()),
                    }
                }))
                .unwrap_or_else(|_| {
                    Err(DnsError::Resolve(
                        "dns upstream finish callback panicked".to_owned(),
                    ))
                });
                finish_result.map(|_| Arc::new(upstream))
            }
            Err(err) => Err(err),
        };

        let mut state = self
            .state
            .lock()
            .map_err(|_| DnsError::Resolve("dns upstream state lock poisoned".to_owned()))?;
        state.refreshing = false;
        match result {
            Ok(new_upstream) => {
                state.stats.refresh_success_total =
                    state.stats.refresh_success_total.saturating_add(1);
                state.upstream = Some(new_upstream.clone());
                state.init = true;
                state.next_refresh_unix = now_unix.saturating_add(self.refresh_interval_secs);
                state.last_error = None;
                self.cond.notify_all();
                Ok(new_upstream)
            }
            Err(err) => {
                state.stats.refresh_failure_total =
                    state.stats.refresh_failure_total.saturating_add(1);
                if let Some(old) = old_upstream {
                    state.stats.stale_reuse_total = state.stats.stale_reuse_total.saturating_add(1);
                    state.init = true;
                    state.next_refresh_unix = now_unix.saturating_add(self.retry_interval_secs);
                    state.last_error = Some(err.to_string());
                    self.cond.notify_all();
                    Ok(old)
                } else {
                    state.init = true;
                    state.next_refresh_unix = now_unix.saturating_add(self.retry_interval_secs);
                    state.last_error = Some(err.to_string());
                    self.cond.notify_all();
                    Err(DnsError::Resolve(format!(
                        "failed to init dns upstream: {err}"
                    )))
                }
            }
        }
    }

    pub fn stats(&self) -> UpstreamResolverStats {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stats
    }

    pub fn next_refresh_unix(&self) -> i64 {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_refresh_unix
    }
}

#[cfg(test)]
#[path = "../tests/unit/upstream/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/upstream/poison_tests.rs"]
mod poison_tests;
