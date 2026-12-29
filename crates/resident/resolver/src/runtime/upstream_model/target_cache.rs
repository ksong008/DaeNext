use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::Notify;

use super::target_refresh::ResidentDnsTargetRefreshHandle;

const DNS_UPSTREAM_STALE_RETRY_DIVISOR: u32 = 10;
const DNS_UPSTREAM_STALE_RETRY_MIN: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentDnsTargetRefreshError {
    Deadline,
    Resolver(String),
}

impl std::fmt::Display for ResidentDnsTargetRefreshError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deadline => formatter.write_str("DNS upstream target refresh deadline expired"),
            Self::Resolver(error) => formatter.write_str(error),
        }
    }
}

#[derive(Debug)]
pub struct ResidentDnsResolvedTargetCache {
    pub(crate) health: health::Health,
    state: RwLock<Option<ResidentDnsResolvedTargetEntry>>,
    initial_refresh: AsyncMutex<()>,
    refresh_handle: OnceLock<ResidentDnsTargetRefreshHandle>,
    refreshing: AtomicBool,
    refresh_changed: Notify,
    next_epoch: AtomicU64,
    refresh_interval: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentDnsResolvedTargetSnapshot {
    addrs: Arc<[SocketAddr]>,
    epoch: u64,
    stale: bool,
}

impl ResidentDnsResolvedTargetSnapshot {
    pub fn literal(addr: SocketAddr) -> Self {
        Self {
            addrs: Arc::from([addr]),
            epoch: 0,
            stale: false,
        }
    }

    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.addrs
    }

    pub fn to_vec(&self) -> Vec<SocketAddr> {
        self.addrs.to_vec()
    }
}

#[derive(Clone, Debug)]
struct ResidentDnsResolvedTargetEntry {
    addrs: Arc<[SocketAddr]>,
    refresh_at: time::Instant,
    epoch: u64,
    invalidated: bool,
    invalidated_refresh_attempted: bool,
}

impl ResidentDnsResolvedTargetCache {
    pub fn new(refresh_interval: Duration) -> Self {
        Self {
            health: Default::default(),
            state: RwLock::new(None),
            initial_refresh: AsyncMutex::new(()),
            refresh_handle: OnceLock::new(),
            refreshing: AtomicBool::new(false),
            refresh_changed: Notify::new(),
            next_epoch: AtomicU64::new(1),
            refresh_interval,
        }
    }

    pub fn install_refresh_handle(&self, handle: ResidentDnsTargetRefreshHandle) {
        let _ = self.refresh_handle.set(handle);
    }

    pub async fn resolve<F, Fut>(
        self: &Arc<Self>,
        resolver: F,
    ) -> Result<ResidentDnsResolvedTargetSnapshot, String>
    where
        F: FnOnce(Duration) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<ResolvedHostAddrs, String>> + Send + 'static,
    {
        let now = time::Instant::now();
        if let Some(entry) = self.cached_entry()
            && !entry.invalidated
            && now < entry.refresh_at
        {
            return Ok(Self::snapshot(entry, false));
        }
        if let Some(stale) = self.cached_entry()
            && !stale.invalidated
            && let Some(handle) = self.refresh_handle.get()
        {
            if self.begin_background_refresh() {
                handle.try_schedule(self, resolver);
            }
            return Ok(Self::snapshot(stale, true));
        }
        self.resolve_while_waiting(resolver).await
    }

    async fn resolve_while_waiting<F, Fut>(
        &self,
        resolver: F,
    ) -> Result<ResidentDnsResolvedTargetSnapshot, String>
    where
        F: FnOnce(Duration) -> Fut,
        Fut: std::future::Future<Output = Result<ResolvedHostAddrs, String>>,
    {
        if self.cached_entry().is_some_and(|entry| entry.invalidated) {
            self.wait_for_background_refresh().await;
        }
        let _refresh = self.initial_refresh.lock().await;
        let now = time::Instant::now();
        if let Some(entry) = self.cached_entry()
            && !entry.invalidated
            && now < entry.refresh_at
        {
            return Ok(Self::snapshot(entry, false));
        }
        if self.cached_entry().is_some_and(|entry| entry.invalidated) {
            if let Ok(attempt_guard) = self.prepare_invalidated_refresh(now, None) {
                attempt_guard.commit();
            }
            return Err(
                "DNS upstream target refresh is deferred after a failed stale-address refresh"
                    .to_owned(),
            );
        }
        let stale = self.cached_entry();
        match resolver(self.refresh_interval).await {
            Ok(resolved) => Ok(self.store_resolved(resolved)),
            Err(error) => match stale.filter(|entry| !entry.invalidated) {
                Some(stale) => {
                    self.defer_stale_retry();
                    Ok(Self::snapshot(stale, true))
                }
                None => Err(error),
            },
        }
    }

    fn snapshot(
        entry: ResidentDnsResolvedTargetEntry,
        stale: bool,
    ) -> ResidentDnsResolvedTargetSnapshot {
        ResidentDnsResolvedTargetSnapshot {
            addrs: entry.addrs,
            epoch: entry.epoch,
            stale,
        }
    }

    pub(crate) fn fresh_addresses(&self) -> Option<Arc<[SocketAddr]>> {
        let item = self.cached_entry()?;
        (!item.invalidated && time::Instant::now() < item.refresh_at).then_some(item.addrs)
    }

    fn cached_entry(&self) -> Option<ResidentDnsResolvedTargetEntry> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn store_resolved(&self, resolved: ResolvedHostAddrs) -> ResidentDnsResolvedTargetSnapshot {
        let addrs = Arc::<[SocketAddr]>::from(resolved.addrs);
        let epoch = self.next_epoch.fetch_add(1, Ordering::AcqRel);
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(ResidentDnsResolvedTargetEntry {
                addrs: Arc::clone(&addrs),
                refresh_at: time::Instant::now() + resolved.valid_for,
                epoch,
                invalidated: false,
                invalidated_refresh_attempted: false,
            });
        ResidentDnsResolvedTargetSnapshot {
            addrs,
            epoch,
            stale: false,
        }
    }

    fn defer_stale_retry(&self) {
        let retry = self
            .refresh_interval
            .checked_div(DNS_UPSTREAM_STALE_RETRY_DIVISOR)
            .unwrap_or(Duration::ZERO)
            .max(DNS_UPSTREAM_STALE_RETRY_MIN)
            .min(self.refresh_interval);
        if let Some(entry) = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
        {
            entry.refresh_at = time::Instant::now() + retry;
        }
    }

    fn defer_invalidated_retry(&self, expected_epoch: Option<u64>) {
        let retry = self
            .refresh_interval
            .checked_div(DNS_UPSTREAM_STALE_RETRY_DIVISOR)
            .unwrap_or(Duration::ZERO)
            .max(DNS_UPSTREAM_STALE_RETRY_MIN)
            .min(self.refresh_interval);
        if let Some(entry) = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
        {
            if expected_epoch.is_some_and(|epoch| epoch != entry.epoch) {
                return;
            }
            entry.invalidated = true;
            entry.invalidated_refresh_attempted = true;
            entry.refresh_at = time::Instant::now() + retry;
        }
    }

    fn begin_background_refresh(&self) -> bool {
        self.refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn prepare_invalidated_refresh(
        &self,
        now: time::Instant,
        expected_epoch: Option<u64>,
    ) -> Result<RefreshAttemptGuard<'_>, ()> {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = state.as_mut() else {
            return Err(());
        };
        if expected_epoch.is_some_and(|epoch| epoch != entry.epoch) || !entry.invalidated {
            return Err(());
        }
        if entry.invalidated_refresh_attempted && now < entry.refresh_at {
            return Err(());
        }
        entry.invalidated_refresh_attempted = true;
        Ok(RefreshAttemptGuard {
            cache: self,
            epoch: entry.epoch,
            armed: true,
        })
    }

    /// Invalidate the snapshot that produced a target-specific connect/initial-send
    /// failure, singleflight the forced refresh, and return the newly published
    /// snapshot to the caller.  The snapshot may still be fresh by TTL: an immediate
    /// refusal is sufficient evidence that the currently cached address is unusable.
    /// The epoch check prevents an older failure from evicting a newer publication.
    /// Callers use this method for a single bounded retry of that same request.
    pub async fn refresh_after_stale_failure_and_resolve<F, Fut>(
        &self,
        snapshot: &ResidentDnsResolvedTargetSnapshot,
        deadline: time::Instant,
        resolver: F,
    ) -> Result<Option<ResidentDnsResolvedTargetSnapshot>, ResidentDnsTargetRefreshError>
    where
        F: FnOnce(Duration) -> Fut,
        Fut: std::future::Future<Output = Result<ResolvedHostAddrs, String>>,
    {
        if time::Instant::now() >= deadline {
            self.defer_invalidated_retry(Some(snapshot.epoch));
            return Err(ResidentDnsTargetRefreshError::Deadline);
        }
        {
            let mut state = self
                .state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = state.as_mut() else {
                return Ok(None);
            };
            if entry.epoch != snapshot.epoch {
                return Ok(Some(Self::snapshot(entry.clone(), false)));
            }
            if !entry.invalidated {
                entry.invalidated = true;
                entry.invalidated_refresh_attempted = false;
            }
        }

        if tokio::time::timeout_at(deadline, self.wait_for_background_refresh())
            .await
            .is_err()
        {
            self.defer_invalidated_retry(Some(snapshot.epoch));
            return Err(ResidentDnsTargetRefreshError::Deadline);
        }
        let _refresh = match tokio::time::timeout_at(deadline, self.initial_refresh.lock()).await {
            Ok(refresh) => refresh,
            Err(_) => {
                self.defer_invalidated_retry(Some(snapshot.epoch));
                return Err(ResidentDnsTargetRefreshError::Deadline);
            }
        };
        let Ok(attempt_guard) =
            self.prepare_invalidated_refresh(time::Instant::now(), Some(snapshot.epoch))
        else {
            return Ok(self
                .cached_entry()
                .filter(|entry| !entry.invalidated)
                .map(|entry| Self::snapshot(entry, false)));
        };
        if time::Instant::now() >= deadline {
            self.defer_invalidated_retry(Some(snapshot.epoch));
            attempt_guard.commit();
            return Err(ResidentDnsTargetRefreshError::Deadline);
        }
        match tokio::time::timeout_at(deadline, resolver(self.refresh_interval)).await {
            Ok(Ok(resolved)) => {
                attempt_guard.commit();
                Ok(Some(self.store_resolved(resolved)))
            }
            Ok(Err(error)) => {
                self.defer_invalidated_retry(Some(snapshot.epoch));
                attempt_guard.commit();
                Err(ResidentDnsTargetRefreshError::Resolver(error))
            }
            Err(_) => {
                self.defer_invalidated_retry(Some(snapshot.epoch));
                attempt_guard.commit();
                Err(ResidentDnsTargetRefreshError::Deadline)
            }
        }
    }

    async fn wait_for_background_refresh(&self) {
        loop {
            let changed = self.refresh_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if !self.refreshing.load(Ordering::Acquire) {
                return;
            }
            changed.await;
        }
    }

    pub fn complete_background_refresh(&self, result: Result<ResolvedHostAddrs, String>) {
        match result {
            Ok(resolved) => {
                self.store_resolved(resolved);
            }
            Err(_) => self.defer_stale_retry(),
        }
        self.cancel_background_refresh();
    }

    pub fn cancel_background_refresh(&self) {
        self.refreshing.store(false, Ordering::Release);
        self.refresh_changed.notify_waiters();
    }

    pub const fn refresh_interval(&self) -> Duration {
        self.refresh_interval
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/upstream_model/target_cache.rs"]
mod tests;

struct RefreshAttemptGuard<'a> {
    cache: &'a ResidentDnsResolvedTargetCache,
    epoch: u64,
    armed: bool,
}

impl RefreshAttemptGuard<'_> {
    fn commit(mut self) {
        self.armed = false;
    }
}

impl Drop for RefreshAttemptGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(entry) = self
            .cache
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
            && entry.epoch == self.epoch
            && entry.invalidated_refresh_attempted
        {
            entry.invalidated_refresh_attempted = false;
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../tests/support/runtime/upstream_model/target_cache/helpers.rs"]
mod test_support;
