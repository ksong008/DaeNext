//! On-demand refresh. The DNS path only consults memory and schedules work.
//! Each registry owns a fixed pair of services for one configuration generation.
use super::snapshot::Snapshot;
use super::*;
use ResidentDnsUpstreamSelection::{Direct, Proxy};
use config::ecs::public_ip;
type Owner = (usize, SocketAddr);
fn owner_for(slot: &policies::Slot, target: SocketAddr) -> Owner {
    // Explicit targets are independent of resolver address rotation.
    let key = if matches!(slot.mode, Mode::Auto) {
        target
    } else if target.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    (slot.id, key)
}
type Listener = (Arc<Snapshot>, ResidentDnsUpstreamSelection);
const RETAIN: Duration = Duration::from_secs(15 * 60);

use tokio::sync::watch;

// A load-balanced group can select another path on every query. A path is
// retired only once all its consumers have stayed away for a short interval.
// A generation shutdown still aborts every task immediately.
const IDLE_GRACE: Duration = Duration::from_millis(120);
type IdleDeadline = Option<tokio::time::Instant>;

async fn abandoned(mut activity: watch::Receiver<IdleDeadline>) {
    loop {
        let deadline = *activity.borrow_and_update();
        if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                changed = activity.changed() => if changed.is_err() { return; },
                _ = tokio::time::sleep_until(deadline) => return,
            }
        } else if activity.changed().await.is_err() {
            return;
        }
    }
}

const LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub(super) struct Path {
    chain: Option<Vec<String>>,
    mark: u32,
    v6: bool,
}
impl Path {
    pub(super) fn new(t: &Target) -> Self {
        let (chain, mark) = match &t.selection {
            Direct { mark } => (None, *mark),
            Proxy { binding } => {
                let mut links = Vec::new();
                let mut plan = Some(binding.plan());
                while let Some(p) = plan {
                    links.push(p.graph_link_hash.clone());
                    plan = p.chain_parent.as_deref();
                }
                (Some(links), binding.effective_socket_mark())
            }
        };
        Self {
            chain,
            mark,
            v6: t.target.is_ipv6(),
        }
    }
}

// Auto follows an actual public DNS path. The echo is HTTPS even when the
// DNS request is carried over UDP. A UDP-only proxy cannot supply this probe.
pub(super) fn eligible(t: &Target, f: &ResidentDnsForwarderCache, proto: L4Proto) -> bool {
    if !public_ip(t.target.ip()) {
        return false;
    }
    match &t.selection {
        Direct { .. } => true,
        Proxy { binding } => {
            f.proxy_tcp_transport.is_some()
                && binding.execution().protocol.runtime_dispatch()
                    != proxy_model::ResidentTcpRuntimeDispatch::PolicyClosed
                && (proto != L4Proto::Udp
                    || (!binding.execution().udp.policy_closed()
                        && proxy_model::resident_udp_chain_admission(binding.plan())
                            .unsupported_reason()
                            .is_none()))
        }
    }
}

#[derive(Debug)]
struct Observation {
    prefix: Option<Prefix>,
    expires: Instant,
    refresh: Instant,
    failures: u8,
    cancellations: u8,
    task: Option<tokio::task::AbortHandle>,
    activity: Option<watch::Sender<IdleDeadline>>,
    last: u64,
    users: BTreeMap<Owner, u64>,
    listeners: BTreeMap<Owner, Listener>,
    idle_since: Option<Instant>,
}
impl Observation {
    fn empty(now: Instant) -> Self {
        Self {
            prefix: None,
            expires: now,
            refresh: now,
            failures: 0,
            cancellations: 0,
            task: None,
            activity: None,
            last: 0,
            users: BTreeMap::new(),
            listeners: Default::default(),
            idle_since: None,
        }
    }
    fn attach(&mut self, owner: Owner, sequence: u64) {
        self.idle_since = None;
        if self.users.is_empty()
            && let Some(tx) = &self.activity
        {
            tx.send_replace(None);
        }
        self.users.insert(owner, sequence);
    }

    fn publish(&self) {
        for (snapshot, selection) in self.listeners.values() {
            snapshot.publish(
                selection,
                self.prefix,
                self.refresh.min(if self.prefix.is_some() {
                    self.expires
                } else {
                    self.refresh
                }),
            );
        }
    }
    // Cancellation is not a network failure. Bound repeated restarts on
    // rapidly alternating routes without delaying the newly selected route.
    fn cancelled(&mut self, now: Instant) {
        self.activity = None;
        self.task = None;
        self.last = timestamp();
        self.refresh = now + Duration::from_millis(250 << self.cancellations);
        self.cancellations = (self.cancellations + 1).min(5);
    }
    fn finish(&mut self, now: Instant, interval: Duration, prefix: Option<Prefix>) {
        self.task = None;
        self.activity = None;
        self.cancellations = 0;
        self.last = timestamp();
        if self.prefix != prefix {
            self.prefix = prefix;
        }
        if prefix.is_some() {
            self.failures = 0;
            self.refresh = now + interval;
            self.expires = self.refresh + LIMIT;
        } else {
            self.expires = now;
            self.failures = (self.failures + 1).min(6);
            // Jitter after capping, so paths remain staggered at the ceiling.
            let cap = interval.min(Duration::from_secs(5 << self.failures));
            self.refresh = now + cap.mul_f64(fastrand::u32(850..=1000) as f64 / 1000.0);
        }
    }
}
fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Debug, Default)]
struct State {
    entries: BTreeMap<Path, Observation>,
    // One consumer per policy and candidate. An older request that resumes
    // after a switch may read its old observation, but never reclaim ownership.
    owners: BTreeMap<Owner, (u64, Path)>,
    sweep: Option<Instant>,
    closed: bool,
}
impl State {
    fn select(&mut self, slot: Owner, sequence: u64, path: &Path) -> bool {
        if let Some((old_seq, old)) = self.owners.get(&slot) {
            if *old_seq > sequence {
                return false;
            }
            if old != path
                && let Some(entry) = self.entries.get_mut(old)
            {
                entry.users.remove(&slot);
                if let Some((s, _)) = entry.listeners.remove(&slot) {
                    s.clear();
                }
                if entry.users.is_empty() {
                    entry.idle_since = Some(Instant::now());
                }
                if entry.users.is_empty()
                    && let Some(tx) = &entry.activity
                {
                    tx.send_replace(Some(tokio::time::Instant::now() + IDLE_GRACE));
                }
            }
        }
        if self.owners.len() >= 2048 && !self.owners.contains_key(&slot) {
            return false;
        }
        self.owners.insert(slot, (sequence, path.clone()));
        true
    }
    fn reap(&mut self, now: Instant) {
        if self.sweep.is_some_and(|d| d > now) {
            return;
        }
        self.sweep = Some(now + Duration::from_secs(30));
        self.entries
            .retain(|_, e| e.task.is_some() || e.idle_since.is_none_or(|t| now < t + RETAIN));
        self.owners.retain(|_, (_, p)| self.entries.contains_key(p));
    }
    fn cancel(&mut self) {
        self.closed = true;
        for v in self.entries.values_mut() {
            for (s, _) in v.listeners.values() {
                s.clear();
            }
            v.activity = None;
            if let Some(h) = v.task.take() {
                h.abort();
            }
        }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.cancel();
    }
}
type Observations = Mutex<State>;

#[derive(Debug)]
pub(super) struct Registry {
    direct: Option<Arc<ResidentDnsUpstream>>,
    proxy: Option<Arc<ResidentDnsUpstream>>,
    masks: [u8; 2],
    interval: Duration,
    slots: [Arc<Semaphore>; 2],
    observations: Arc<Observations>,
    sequence: std::sync::atomic::AtomicU64,
}
impl Registry {
    pub(super) fn new(config: &Config, s: &Settings) -> Result<Self, String> {
        let interval = Duration::from_secs(s.interval);
        let endpoint = |url: &str| -> Result<_, String> {
            let uri = url
                .parse::<http::Uri>()
                .map_err(|_| "invalid dns.ecs URL")?;
            let mut u = routing::parse_dns_upstream_with_refresh_interval(
                0,
                "ecs-probe",
                url,
                config
                    .dns
                    .bootstrap
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                effective_so_mark_from_dae(config.global.so_mark_from_dae),
                interval,
            )
            .map_err(|_| "invalid dns.ecs endpoint")?;
            u.path = uri.path().into();
            if u.target.port == 0 || u.target.literal_addr.is_some_and(|a| !public_ip(a.ip())) {
                return Err("dns.ecs requires a public HTTPS endpoint".into());
            }
            if u.target.literal_addr.is_none() && config.dns.bootstrap.is_none() {
                return Err("dns.ecs probe names require dns.bootstrap".into());
            }
            Ok(Arc::new(u))
        };
        Ok(Self {
            direct: s.direct.as_deref().map(endpoint).transpose()?,
            proxy: s.proxy.as_deref().map(endpoint).transpose()?,
            masks: [s.bits4, s.bits6],
            interval,
            slots: std::array::from_fn(|_| Arc::new(Semaphore::new(4))),
            observations: Arc::default(),
            sequence: Default::default(),
        })
    }

    pub(super) fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed)
    }
    pub(super) fn shutdown(&self) {
        if let Ok(mut table) = self.observations.lock() {
            table.cancel();
        }
    }
    pub(super) fn status(&self, slot: &policies::Slot, target: SocketAddr) -> (&'static str, u64) {
        if let Ok(table) = self.observations.lock()
            && let Some((_, path)) = table.owners.get(&owner_for(slot, target))
            && let Some(e) = table.entries.get(path)
        {
            let status = if e.task.is_some() {
                "probing"
            } else if e.cancellations > 0 {
                "cancelled"
            } else if e.failures > 0 {
                "backoff"
            } else if e.expires > Instant::now() {
                "ok"
            } else {
                "pending"
            };
            (status, e.last)
        } else {
            ("unavailable", 0)
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lookup(
        &self,
        t: &Target,
        f: &Arc<ResidentDnsForwarderCache>,
        u: &ResidentDnsUpstream,
        sequence: u64,
        events: &Events,
        slot: &policies::Slot,
        started: Instant,
    ) -> Option<Prefix> {
        if f.closing.load(Ordering::Acquire) {
            return None;
        }
        let family = usize::from(t.target.is_ipv6());
        let snapshot = &slot.snapshots[family];
        // Recheck time on a later wire attempt after a bootstrap/flight wait.
        let now = if ACTIVE.try_with(|_| ()).is_ok() {
            Instant::now()
        } else {
            started
        };
        if let Some(p) = snapshot.read(t, now) {
            return p;
        }
        let path = Path::new(t);
        let owner = owner_for(slot, t.target);
        let mut state = self.observations.lock().ok()?;
        if state.closed {
            return None;
        }
        state.reap(now);
        if !state.select(owner, sequence, &path) {
            return state
                .entries
                .get(&path)
                .and_then(|e| e.prefix.filter(|_| e.expires > Instant::now()));
        }
        snapshot.clear();
        let source = match &t.selection {
            Direct { .. } => self.direct.as_ref()?,
            Proxy { .. } => self.proxy.as_ref()?,
        };
        if source
            .target
            .literal_addr
            .is_some_and(|ip| ip.is_ipv6() != path.v6)
        {
            return None;
        }
        let now = Instant::now();
        let table = &mut state.entries;
        if table.len() >= 512 && !table.contains_key(&path) {
            if let Some(key) = table
                .iter()
                .filter(|(_, v)| v.task.is_none() && v.users.is_empty())
                .min_by_key(|(_, v)| v.idle_since)
                .map(|(k, _)| k.clone())
            {
                table.remove(&key);
            }
            if table.len() >= 512 {
                return None;
            }
        }
        let entry = table
            .entry(path.clone())
            .or_insert_with(|| Observation::empty(now));
        let prefix = entry.prefix.filter(|_| entry.expires > now);
        entry.attach(owner, sequence);
        entry
            .listeners
            .insert(owner, (Arc::clone(snapshot), t.selection.clone()));
        if now < entry.refresh {
            snapshot.publish(
                &t.selection,
                prefix,
                entry.refresh.min(if prefix.is_some() {
                    entry.expires
                } else {
                    entry.refresh
                }),
            );
        }
        if entry.task.is_some() || now < entry.refresh {
            return prefix;
        }
        let family = usize::from(path.v6);
        let Ok(slot) = self.slots[family].clone().try_acquire_owned() else {
            return prefix;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return prefix;
        };
        let events = events.clone();
        let tag = u.tag.clone();
        let observations = Arc::downgrade(&self.observations);
        let source = Arc::clone(source);
        let forwarders = Arc::downgrade(f);
        let selection = t.selection.clone();
        let interval = self.interval;
        let bits = self.masks[family];
        let (activity, idle) = watch::channel(None);
        entry.activity = Some(activity);
        let task = handle.spawn(async move {
            let _permit = slot;
            let Some(f) = forwarders.upgrade() else {
                return;
            };
            if f.closing.load(Ordering::Acquire) {
                return;
            }
            let outcome = tokio::select! {
                _ = abandoned(idle) => None,
                response = time::timeout(LIMIT, fetch(&source, selection, &f, path.v6)) => {
                    Some(response.ok().flatten().and_then(|b| observed_prefix(&b, path.v6, bits)))
                }
            };
            if let Some(entries) = observations.upgrade()
                && let Ok(mut entries) = entries.lock()
                && let Some(entry) = entries.entries.get_mut(&path)
                && entry
                    .task
                    .as_ref()
                    .is_some_and(|handle| handle.id() == tokio::task::id())
            {
                let now = Instant::now();
                let Some(result) = outcome else {
                    entry.cancelled(now);
                    return;
                };
                entry.finish(now, interval, result);
                entry.publish();
                let (last, retry) = (entry.last, entry.refresh.duration_since(now).as_secs());
                drop(entries);
                events.emit(|| {
                    serde_json::json!({
                        "event":"dns_ecs", "upstream":tag,
                        "probe_status":if result.is_some(){"ok"}else{"backoff"},
                        "last_probe_unix":last, "next_probe_seconds":retry,
                        "ecs_prefix":super::diagnostics::masked(result),
                        "family":if path.v6{6}else{4}
                    })
                });
            }
        });
        entry.task = Some(task.abort_handle());
        prefix
    }
}

fn observed_prefix(raw: &[u8], v6: bool, bits: u8) -> Option<Prefix> {
    let ip = std::str::from_utf8(raw)
        .ok()?
        .trim()
        .parse::<IpAddr>()
        .ok()?;
    if !public_ip(ip) || ip.is_ipv6() != v6 {
        return None;
    }
    Prefix::masked(ip, bits).ok()
}

async fn fetch(
    u: &ResidentDnsUpstream,
    selection: ResidentDnsUpstreamSelection,
    f: &ResidentDnsForwarderCache,
    v6: bool,
) -> Option<Vec<u8>> {
    let dest = &u.target;
    let remote = match dest.literal_addr {
        Some(addr) => addr,
        None => {
            let ips = ::transport::resolve_bootstrap_family(
                &dest.host,
                dest.fallback_resolver,
                dest.resolver_mark,
                v6,
            )
            .await
            .ok()?;
            SocketAddr::new(
                ips.into_iter()
                    .find(|ip| ip.is_ipv6() == v6 && public_ip(*ip))?,
                dest.port,
            )
        }
    };
    if f.closing.load(Ordering::Acquire) {
        return None;
    }
    let ctx = ProxyDnsRequestContext::from_timeout(LIMIT);
    match selection {
        Direct { mark } => {
            let stream = transport::wire::open_dns_tcp_stream_async(u, remote, mark)
                .await
                .ok()?;
            read_echo(u, stream, ctx).await.ok()
        }
        Proxy { binding } => {
            let tcp = f.proxy_tcp_transport.as_ref()?;
            exchange_resident_proxy_dns_tcp_stream(
                tcp.as_ref(),
                binding,
                remote.to_string(),
                true,
                Vec::new(),
                dest.host.clone(),
                ctx,
                |stream| read_echo(u, stream, ctx),
            )
            .await
            .ok()
        }
    }
}
async fn read_echo(
    u: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    ctx: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ProxyDnsRequestError> {
    let error = || {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Protocol,
            "ECS probe failed",
        )
    };
    let mut tls =
        transport::tls_https::open_dns_boring_tls_stream_async(u, stream, &["http/1.1"], ctx)
            .await
            .map_err(|_| error())?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
        u.path, u.target.authority
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|_| error())?;
    tls.flush().await.map_err(|_| error())?;
    transport::wire::echo_body(&mut tls)
        .await
        .map_err(|_| error())
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/ecs/probe.rs"]
mod tests;
