use super::*;
use std::time::Instant;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ResidentHealthTargetFamily {
    Present(Vec<SocketAddr>),
    Absent,
    Unknown(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResidentHealthTargetFamilies {
    pub(crate) ipv4: ResidentHealthTargetFamily,
    pub(crate) ipv6: ResidentHealthTargetFamily,
}

#[derive(Clone, Debug)]
struct CachedResidentHealthTargetFamilies {
    value: ResidentHealthTargetFamilies,
    valid_until: Instant,
}

/// One in-flight cache refresh.
///
/// The leader publishes its outcome to followers through a watch channel so
/// concurrent callers that observed the same expired cache wait for one shared
/// A+AAAA resolution instead of each firing its own query and UDP socket pair.
#[derive(Debug)]
struct ResidentHealthTargetRefreshFlight {
    result: tokio::sync::watch::Sender<Option<ResidentHealthTargetFamilies>>,
}

impl ResidentHealthTargetRefreshFlight {
    fn new() -> Self {
        let (result, _) = tokio::sync::watch::channel(None);
        Self { result }
    }
}

/// Clears the in-flight marker when the leader's resolution future is dropped
/// (including cancellation).
///
/// Without this, a leader cancelled mid-await would leave `self.refresh`
/// holding the flight forever: followers wait on `changed()` which never
/// completes because the leader's sender is still alive, so the "degrade to
/// resolving directly" fallback is unreachable and every caller hangs.
struct RefreshFlightGuard<'a> {
    refresh: &'a Mutex<Option<Arc<ResidentHealthTargetRefreshFlight>>>,
    flight: Arc<ResidentHealthTargetRefreshFlight>,
}

impl Drop for RefreshFlightGuard<'_> {
    fn drop(&mut self) {
        if self.flight.result.borrow().is_none() {
            // Followers keep an Arc to the flight (and therefore to this
            // Sender), so merely clearing `refresh` does not close the watch
            // channel. Bump its version explicitly to wake them immediately.
            self.flight.result.send_replace(None);
        }
        if let Ok(mut refresh) = self.refresh.lock()
            && let Some(current) = refresh.as_ref()
            && Arc::ptr_eq(current, &self.flight)
        {
            *refresh = None;
        }
    }
}

/// Follower bound on waiting for a refresh leader.  Beyond this the follower
/// resolves directly so a stuck or cancelled leader cannot hang probes.
const REFRESH_FOLLOWER_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub(crate) struct ResidentHealthTargetResolver {
    host: String,
    port: u16,
    literal_addrs: Vec<SocketAddr>,
    fallback_resolver: SocketAddr,
    resolver_mark: u32,
    refresh_interval: Duration,
    cache: Arc<Mutex<Option<CachedResidentHealthTargetFamilies>>>,
    refresh: Arc<Mutex<Option<Arc<ResidentHealthTargetRefreshFlight>>>>,
    #[cfg(test)]
    test_result: Option<ResidentHealthTargetFamilies>,
    #[cfg(test)]
    test_refresh: Option<Arc<TestHealthTargetRefreshHook>>,
}

#[cfg(test)]
#[derive(Default, Debug)]
struct TestHealthTargetRefreshHook {
    calls: std::sync::atomic::AtomicUsize,
    release: tokio::sync::Notify,
}

impl ResidentHealthTargetResolver {
    pub(crate) fn new(
        host: String,
        port: u16,
        literal_addrs: Vec<SocketAddr>,
        fallback_resolver: SocketAddr,
        resolver_mark: u32,
        refresh_interval: Duration,
    ) -> Self {
        Self {
            host,
            port,
            literal_addrs,
            fallback_resolver,
            resolver_mark,
            refresh_interval,
            cache: Arc::new(Mutex::new(None)),
            refresh: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            test_result: None,
            #[cfg(test)]
            test_refresh: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_result(mut self, result: ResidentHealthTargetFamilies) -> Self {
        self.test_result = Some(result);
        self
    }

    #[cfg(test)]
    fn with_test_refresh(mut self, hook: Arc<TestHealthTargetRefreshHook>) -> Self {
        self.test_refresh = Some(hook);
        self
    }

    pub(crate) async fn resolve(&self) -> ResidentHealthTargetFamilies {
        #[cfg(test)]
        if let Some(result) = self.test_result.as_ref() {
            return result.clone();
        }
        if !self.literal_addrs.is_empty() {
            return classify_resident_health_target_addrs(self.literal_addrs.clone());
        }
        let now = Instant::now();
        if let Ok(cache) = self.cache.lock()
            && let Some(cached) = cache.as_ref()
            && cached.valid_until > now
        {
            return cached.value.clone();
        }

        // Single-flight refresh: the first caller that observed the expired
        // cache becomes the leader and performs the DNS resolution; concurrent
        // callers wait for its outcome. Without this, every concurrent probe
        // firing around the cache-expiry boundary triggers its own A+AAAA
        // lookup (thundering herd of queries and sockets).
        let (flight, is_leader) = {
            let Ok(mut refresh) = self.refresh.lock() else {
                // Poisoned refresh lock: degrade to resolving directly.
                return self.refresh_resolution().await;
            };
            if let Some(flight) = refresh.as_ref() {
                (Arc::clone(flight), false)
            } else {
                let flight = Arc::new(ResidentHealthTargetRefreshFlight::new());
                *refresh = Some(Arc::clone(&flight));
                (flight, true)
            }
        };
        // The refresh lock is dropped here so the leader's resolution await
        // below does not hold a `MutexGuard` across an await (which would make
        // this future `!Send`).
        if is_leader {
            return self.resolve_as_refresh_leader(flight).await;
        }
        let mut receiver = flight.result.subscribe();
        if receiver.borrow().is_none() {
            // Wait for the leader to publish (or for the flight to be dropped).
            // `changed` completes immediately if the leader sent between the
            // check and the await, so the notification cannot be missed.
            // The wait is bounded: a leader that is cancelled mid-resolution
            // (without the guard having run yet) or that wedges on DNS must
            // not hang followers forever — after the bound the follower
            // resolves directly.
            let notified = receiver.changed();
            tokio::pin!(notified);
            let _ = tokio::time::timeout(REFRESH_FOLLOWER_WAIT, notified.as_mut()).await;
        }
        if let Some(result) = receiver.borrow().clone() {
            return result;
        }
        // The leader never published (e.g. it was cancelled mid-flight or the
        // wait timed out): resolve directly so the caller still gets an
        // outcome.
        self.refresh_resolution().await
    }

    async fn resolve_as_refresh_leader(
        &self,
        flight: Arc<ResidentHealthTargetRefreshFlight>,
    ) -> ResidentHealthTargetFamilies {
        // If this future is cancelled mid-await, the guard's Drop clears the
        // in-flight marker so the next caller becomes a fresh leader instead
        // of waiting on a dead flight.
        let _guard = RefreshFlightGuard {
            refresh: &self.refresh,
            flight: Arc::clone(&flight),
        };
        let value = self.refresh_resolution().await;
        let _ = flight.result.send(Some(value.clone()));
        // The guard's Drop clears the in-flight marker (it still matches by
        // Arc::ptr_eq); followers already hold their own `Arc` to this flight.
        value
    }

    async fn refresh_resolution(&self) -> ResidentHealthTargetFamilies {
        #[cfg(test)]
        if let Some(hook) = self.test_refresh.as_ref() {
            hook.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hook.release.notified().await;
            return ResidentHealthTargetFamilies {
                ipv4: ResidentHealthTargetFamily::Present(vec![SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    80,
                )]),
                ipv6: ResidentHealthTargetFamily::Absent,
            };
        }
        let resolved = resolve_host_addrs_with_configured_fallback_dns_ttl(
            &self.host,
            self.port,
            self.fallback_resolver,
            self.resolver_mark,
            "resolve health check target",
            self.refresh_interval,
        )
        .await;
        match resolved {
            Ok(resolved) => {
                let value = classify_resident_health_target_addrs(resolved.addrs);
                if !resolved.valid_for.is_zero()
                    && let Some(valid_until) = Instant::now().checked_add(resolved.valid_for)
                    && let Ok(mut cache) = self.cache.lock()
                {
                    *cache = Some(CachedResidentHealthTargetFamilies {
                        value: value.clone(),
                        valid_until,
                    });
                }
                value
            }
            Err(err) => ResidentHealthTargetFamilies {
                ipv4: ResidentHealthTargetFamily::Unknown(err.clone()),
                ipv6: ResidentHealthTargetFamily::Unknown(err),
            },
        }
    }

    pub(crate) fn identity(&self) -> String {
        let literal_addrs = self
            .literal_addrs
            .iter()
            .map(SocketAddr::to_string)
            .collect::<Vec<_>>()
            .join(",");
        link_hash(&format!(
            "health-target|{}|{}|{}|{}|{}",
            self.host, self.port, literal_addrs, self.fallback_resolver, self.resolver_mark
        ))
    }
}

impl PartialEq for ResidentHealthTargetResolver {
    fn eq(&self, other: &Self) -> bool {
        self.host == other.host
            && self.port == other.port
            && self.literal_addrs == other.literal_addrs
            && self.fallback_resolver == other.fallback_resolver
            && self.resolver_mark == other.resolver_mark
            && self.refresh_interval == other.refresh_interval
            && {
                #[cfg(test)]
                {
                    self.test_result == other.test_result
                }
                #[cfg(not(test))]
                {
                    true
                }
            }
    }
}

impl Eq for ResidentHealthTargetResolver {}

fn classify_resident_health_target_addrs(addrs: Vec<SocketAddr>) -> ResidentHealthTargetFamilies {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for addr in addrs {
        let targets = if addr.is_ipv6() { &mut ipv6 } else { &mut ipv4 };
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    ResidentHealthTargetFamilies {
        ipv4: if ipv4.is_empty() {
            ResidentHealthTargetFamily::Absent
        } else {
            ResidentHealthTargetFamily::Present(ipv4)
        },
        ipv6: if ipv6.is_empty() {
            ResidentHealthTargetFamily::Absent
        } else {
            ResidentHealthTargetFamily::Present(ipv6)
        },
    }
}

#[cfg(test)]
#[path = "../../tests/unit/plan/health_target/tests.rs"]
mod tests;
