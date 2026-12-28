use super::*;
use crate::quic_pressure::{CreditCheck, RESAMPLE};
use quic::runtime_tls::{QuicSessionCache, new_session_cache};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct XhttpH3GenerationManagers {
    managers: Mutex<HashMap<XhttpXmuxKey, XhttpXmuxManagerHandle<XhttpXmuxH3Manager>>>,
}

impl XhttpH3GenerationManagers {
    pub fn metrics_snapshot(&self) -> Value {
        xmux_manager_metrics(
            &self.managers,
            |state| &state.clients,
            XhttpXmuxH3Manager::client_reusable,
            |client| &client.usage,
        )
    }
}

struct XhttpXmuxH3ClientEntry {
    pub client: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: XhttpH3Connection,
    pub usage: Arc<XhttpXmuxUsage>,
    left_usage: i32,
}

struct PendingXhttpH3Client(Option<XhttpH3EndpointClient>);

struct XhttpXmuxH3Manager {
    config: ResidentXhttpXmuxPlan,
    concurrency: i32,
    connection_capacity: XhttpXmuxConnectionCapacity,
    normal: XhttpXmuxConnectionCapacity,
    clients: Vec<XhttpXmuxH3ClientEntry>,
    lifecycle: Arc<XhttpXmuxManagerLifecycle>,

    session_cache: QuicSessionCache,
}

// One review per acquisition, shared across all low-credit candidates.
// Weak identity survives swap_remove without keeping the connection alive.
#[derive(Default)]
struct H3Acquisition {
    grace: OpeningGrace,
    checks: Vec<(Weak<XhttpXmuxUsage>, CreditCheck)>,
}

impl H3Acquisition {
    fn stalled(&self, usage: &Arc<XhttpXmuxUsage>, sample: impl FnOnce() -> (u64, u64)) -> bool {
        self.checks
            .iter()
            .find(|(id, _)| id.as_ptr() == Arc::as_ptr(usage))
            .is_some_and(|(_, check)| check.stalled(sample()))
    }
}

enum XhttpXmuxH3SelectAction {
    Recheck,
    Selected(XhttpXmuxH3SelectedClient),
    OpenNew {
        opening: XhttpXmuxOpeningLease,

        craftls: QuicSessionCache,
    },
    WaitForState(XhttpXmuxStateWait),
    Closed,
}

impl XhttpXmuxH3Manager {
    fn new(config: ResidentXhttpXmuxPlan, lifecycle: Arc<XhttpXmuxManagerLifecycle>) -> Self {
        let config = config.official_normalized();
        let connection_capacity = XhttpXmuxConnectionCapacity::from_plan(&config);
        Self {
            concurrency: ResidentXhttpXmuxPlan::sample_range(config.max_concurrency),
            connection_capacity,
            normal: connection_capacity,
            config,
            clients: Vec::new(),
            lifecycle,

            session_cache: new_session_cache(),
        }
    }

    fn with_receive_window(mut self, window: quinn::VarInt) -> Self {
        // Reserve overflow slots only if credit pressure is reachable.
        self.normal = if window.into_inner() < 64 * 1024 * 1024 {
            self.connection_capacity.h3_normal(&self.config)
        } else {
            self.connection_capacity
        };
        self
    }

    fn select_or_reserve_new(&mut self, request: &mut H3Acquisition) -> XhttpXmuxH3SelectAction {
        if self.lifecycle.is_closing() {
            return XhttpXmuxH3SelectAction::Closed;
        }
        self.prune();
        let waiter = self.state_waiter();
        self.select_or_reserve_new_with_waiter(request, waiter)
    }

    fn select_or_reserve_new_with_waiter(
        &mut self,
        request: &mut H3Acquisition,
        waiter: XhttpXmuxStateWait,
    ) -> XhttpXmuxH3SelectAction {
        // Re-evaluate under the manager lock, without counting our previous reservation.
        request.grace.pending = None;
        let (reusable_len, mut selected) =
            select_available_client(&self.clients, self.concurrency, |client| {
                self.client_reusable(client)
                    .then_some(client.usage.as_ref())
            });
        let opening = self.lifecycle.opening();
        if self.normal != self.connection_capacity
            && let Some(idx) = selected
        {
            if request.checks.is_empty() {
                if let Some(check) =
                    CreditCheck::start(self.clients[idx].connection.receive_credit())
                {
                    request
                        .checks
                        .push((Arc::downgrade(&self.clients[idx].usage), check));
                    for (i, client) in self.clients.iter().enumerate() {
                        if idx != i
                            && self.client_reusable(client)
                            && let Some(check) =
                                CreditCheck::start(client.connection.receive_credit())
                        {
                            request.checks.push((Arc::downgrade(&client.usage), check));
                        }
                    }
                    return XhttpXmuxH3SelectAction::Recheck;
                }
            } else {
                let (_, healthy) =
                    select_available_client(&self.clients, self.concurrency, |client| {
                        (self.client_reusable(client)
                            && !request
                                .stalled(&client.usage, || client.connection.receive_credit()))
                        .then_some(client.usage.as_ref())
                    });
                if healthy.is_some() {
                    selected = healthy;
                } else if opening > 0 {
                    return XhttpXmuxH3SelectAction::WaitForState(waiter);
                } else if self.connection_capacity.can_open(reusable_len, opening) {
                    return self.reserve_opening();
                }
                // A fully pressured pool at its hard cap can still make progress
                // on the least loaded connection. Never evict an active stream.
            }
        }
        let grace = &mut request.grace;
        if self.connection_capacity.tracks_pending()
            && opening != 0
            && !self.normal.can_start_opening(reusable_len, opening)
            && let Some(until) = grace.reserve(
                Instant::now(),
                &self.lifecycle,
                selected.map_or(i32::MAX, |idx| self.clients[idx].usage.selection_load()),
                self.concurrency,
            )
        {
            return XhttpXmuxH3SelectAction::WaitForState(waiter.until(until));
        }
        if reusable_len == 0 {
            return self.reserve_new_or_wait(reusable_len, waiter);
        }

        if self
            .normal
            .should_fill_preferred(reusable_len, self.lifecycle.opening())
        {
            return self.reserve_opening();
        }

        let Some(index) = selected else {
            return self.reserve_new_or_wait(reusable_len, waiter);
        };
        let client = &mut self.clients[index];
        if !self.connection_capacity.tracks_pending()
            && opening != 0
            && let Some(until) = grace.deadline(
                Instant::now(),
                opening,
                client.usage.open_usage.load(Ordering::Acquire),
            )
        {
            return XhttpXmuxH3SelectAction::WaitForState(waiter.until(until));
        }
        client.usage.consume_reuse(&mut client.left_usage);
        let selected = XhttpXmuxH3SelectedClient {
            client: client.client.clone(),
            lease: XhttpXmuxClientLease::open(Arc::clone(&client.usage)),
        };
        self.lifecycle.notify();
        XhttpXmuxH3SelectAction::Selected(selected)
    }

    fn reserve_new_or_wait(
        &mut self,
        live_len: usize,
        waiter: XhttpXmuxStateWait,
    ) -> XhttpXmuxH3SelectAction {
        let opening = self.lifecycle.opening();
        if !self.normal.can_start_opening(live_len, opening) {
            return XhttpXmuxH3SelectAction::WaitForState(waiter);
        }
        self.reserve_opening()
    }

    fn reserve_opening(&self) -> XhttpXmuxH3SelectAction {
        self.lifecycle
            .reserve_dial(self.connection_capacity.tracks_pending())
            .map(|opening| XhttpXmuxH3SelectAction::OpenNew {
                opening,

                craftls: self.session_cache.clone(),
            })
            .unwrap_or(XhttpXmuxH3SelectAction::Closed)
    }

    fn complete_new_client(
        &mut self,
        mut client: XhttpH3EndpointClient,
        opening: &XhttpXmuxOpeningLease,
    ) -> Result<XhttpXmuxH3SelectedClient, String> {
        if !opening.is_current() || self.lifecycle.is_closing() {
            abort_new_h3_client(&mut client);
            return Err(format!(
                "resident xHTTP H3 xmux manager generation {} closed during open",
                self.lifecycle.generation()
            ));
        }
        let mut left_usage = -1;
        let sampled_left_usage = ResidentXhttpXmuxPlan::sample_range(self.config.c_max_reuse_times);
        if sampled_left_usage > 0 {
            left_usage = sampled_left_usage - 1;
        }
        let mut left_requests = i32::MAX;
        let sampled_left_requests =
            ResidentXhttpXmuxPlan::sample_range(self.config.h_max_request_times);
        if sampled_left_requests > 0 {
            left_requests = sampled_left_requests;
        }
        let sampled_reusable_secs =
            ResidentXhttpXmuxPlan::sample_range(self.config.h_max_reusable_secs);
        let unreusable_at = if sampled_reusable_secs > 0 {
            Some(Instant::now() + Duration::from_secs(sampled_reusable_secs as u64))
        } else {
            None
        };
        let usage = Arc::new(XhttpXmuxUsage {
            pending: opening.pending.clone(),
            open_usage: AtomicI32::new(0),
            left_requests: AtomicI32::new(left_requests),
            accepting_requests: AtomicBool::new(true),
            unreusable_at,
            state_signal: self.lifecycle.signal(),
            release_reaper: OnceLock::new(),
        });
        self.clients.push(XhttpXmuxH3ClientEntry {
            client: client.client.clone(),
            connection: client
                .connection
                .expect("new xmux H3 clients must own their connection"),
            usage: Arc::clone(&usage),
            left_usage,
        });
        Ok(XhttpXmuxH3SelectedClient {
            client: client.client,
            lease: XhttpXmuxClientLease::open(usage),
        })
    }

    fn prune(&mut self) {
        let now = Instant::now();
        let mut index = 0;
        let mut changed = false;
        while index < self.clients.len() {
            let should_retire = {
                let client = &self.clients[index];
                client.connection.is_finished()
                    || !client.usage.accepting_requests.load(Ordering::Acquire)
                    || client.left_usage == 0
                    || client.usage.left_requests.load(Ordering::Acquire) <= 0
                    || client
                        .usage
                        .unreusable_at
                        .is_some_and(|deadline| now > deadline)
            };
            if should_retire
                && can_release_retiring_owner(
                    self.clients[index].usage.open_usage.load(Ordering::Acquire),
                )
            {
                let client = self.clients.swap_remove(index);
                changed = true;
                client
                    .connection
                    .abort_with_reason(b"resident xhttp h3 xmux retire");
            } else {
                index += 1;
            }
        }
        // Return a drained pool to its normal size on the next selection.
        if self.normal != self.connection_capacity
            && self.clients.len() > 2
            && self.lifecycle.opening() == 0
            && self.clients.iter().all(|c| c.usage.selection_load() == 0)
        {
            for client in self.clients.drain(2..) {
                client
                    .connection
                    .abort_with_reason(b"resident xhttp h3 idle overflow");
            }
            changed = true;
        }
        if changed {
            self.lifecycle.notify();
        }
    }

    fn client_reusable(&self, client: &XhttpXmuxH3ClientEntry) -> bool {
        !client.connection.is_finished() && client.usage.reusable(client.left_usage)
    }

    fn state_waiter(&self) -> XhttpXmuxStateWait {
        let deadline = self
            .clients
            .iter()
            .filter_map(|client| client.usage.unreusable_at)
            .min();
        self.lifecycle.waiter(deadline)
    }

    fn take_connections(&mut self) -> Vec<XhttpH3Connection> {
        self.lifecycle.close();

        self.session_cache.clear();
        let connections = self
            .clients
            .drain(..)
            .map(|client| client.connection)
            .collect();
        self.lifecycle.notify();
        connections
    }

    fn force_close(&mut self) -> usize {
        let connections = self.take_connections();
        let closed = connections.len();
        for connection in connections {
            connection.abort_with_reason(b"resident xhttp h3 xmux runtime cleanup");
        }
        closed
    }
}

fn install_h3_release_reaper(
    generation: &XhttpXmuxGenerationOwner,
    manager: &XhttpXmuxManagerHandle<XhttpXmuxH3Manager>,
    lease: &XhttpXmuxClientLease,
) {
    let runtime = generation.runtime.clone();
    let lifecycle = Arc::downgrade(&manager.lifecycle);
    let manager = Arc::downgrade(&manager.manager);
    lease.install_release_reaper(Arc::new(move || {
        let manager = Weak::clone(&manager);
        let lifecycle = Weak::clone(&lifecycle);
        if lifecycle
            .upgrade()
            .is_none_or(|lifecycle| lifecycle.is_closing())
        {
            return;
        }
        runtime.spawn(async move {
            let Some(manager) = manager.upgrade() else {
                return;
            };
            manager.lock().await.prune();
        });
    }));
}

impl Drop for XhttpXmuxH3Manager {
    fn drop(&mut self) {
        let _ = self.force_close();
    }
}

fn abort_new_h3_client(client: &mut XhttpH3EndpointClient) {
    if let Some(connection) = client.connection.take() {
        connection.abort_with_reason(b"resident xhttp h3 xmux generation closed");
    }
}

impl PendingXhttpH3Client {
    fn new(client: XhttpH3EndpointClient) -> Self {
        Self(Some(client))
    }

    fn take(&mut self) -> XhttpH3EndpointClient {
        self.0
            .take()
            .expect("pending xHTTP H3 client must be present")
    }
}

impl Drop for PendingXhttpH3Client {
    fn drop(&mut self) {
        if let Some(client) = &mut self.0 {
            abort_new_h3_client(client);
        }
    }
}

pub async fn clear_xhttp_h3_xmux_managers(
    generation: &XhttpH3GenerationManagers,
    deadline: tokio::time::Instant,
) -> XhttpXmuxManagerClearReport {
    // Keep the inventory until each manager finishes cleanup. Cancellation or
    // a lock deadline must leave a retryable entry behind.
    let drained = cleanup_lock(&generation.managers)
        .iter()
        .map(|(key, manager)| (key.clone(), manager.clone()))
        .collect::<Vec<_>>();

    let mut report = XhttpXmuxManagerClearReport {
        managers: drained.len(),
        ..XhttpXmuxManagerClearReport::default()
    };
    for (_, manager) in &drained {
        manager.lifecycle.close();
    }
    for (key, manager) in drained {
        let (clients, deferred) = close_xhttp_h3_manager(&manager, deadline).await;
        report.clients = report.clients.saturating_add(clients);
        report.locked_managers = report.locked_managers.saturating_add(usize::from(deferred));
        if !deferred {
            let mut managers = cleanup_lock(&generation.managers);
            if managers
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(&current.manager, &manager.manager))
            {
                managers.remove(&key);
            }
        }
    }
    report
}

async fn close_xhttp_h3_manager(
    manager: &XhttpXmuxManagerHandle<XhttpXmuxH3Manager>,
    deadline: tokio::time::Instant,
) -> (usize, bool) {
    manager.lifecycle.close();
    let Ok(mut state) = tokio::time::timeout_at(deadline, manager.manager.lock()).await else {
        return (0, true);
    };
    let connections = state.take_connections();
    let clients = connections.len();
    drop(state);
    let mut released = true;
    for connection in connections {
        released &= connection
            .shutdown_until(b"resident xhttp h3 xmux runtime cleanup", deadline)
            .await;
    }
    (clients, !released)
}

pub(in super::super) async fn select_xhttp_h3_xmux_client<F, Fut>(
    key: XhttpXmuxKey,
    xmux: ResidentXhttpXmuxPlan,
    new_client: F,
) -> Result<XhttpXmuxH3SelectedClient, String>
where
    F: FnOnce(QuicSessionCache) -> Fut,
    Fut: Future<Output = Result<XhttpH3EndpointClient, String>> + Send + 'static,
{
    let generation = xhttp_xmux_generation_owner(key.runtime_generation())?;
    let manager = {
        let mut managers = generation
            .h3
            .managers
            .lock()
            .map_err(|_| "resident xHTTP H3 xmux manager lock poisoned".to_owned())?;
        if generation.closing.load(Ordering::Acquire) {
            return Err("resident xHTTP xmux owner closed before manager registration".to_owned());
        }
        managers
            .entry(key)
            .or_insert_with_key(|key| {
                XhttpXmuxManagerHandle::new(|lifecycle| {
                    XhttpXmuxH3Manager::new(xmux, lifecycle)
                        .with_receive_window(key.h3_receive_window())
                })
            })
            .clone()
    };
    let mut new_client = Some(new_client);
    let mut request = H3Acquisition::default();
    loop {
        if manager.lifecycle.is_closing() {
            return Err(format!(
                "resident xHTTP H3 xmux manager generation {} is closing",
                manager.lifecycle.generation()
            ));
        }
        let action = {
            let mut manager = manager.manager.lock().await;
            manager.select_or_reserve_new(&mut request)
        };
        match action {
            XhttpXmuxH3SelectAction::Recheck => tokio::time::sleep(RESAMPLE).await,
            XhttpXmuxH3SelectAction::Selected(selected) => {
                if manager.lifecycle.is_closing() {
                    return Err(format!(
                        "resident xHTTP H3 xmux manager generation {} closed during selection",
                        manager.lifecycle.generation()
                    ));
                }
                return Ok(selected);
            }
            XhttpXmuxH3SelectAction::OpenNew { opening, craftls } => {
                let Some(new_client) = new_client.take() else {
                    return Err("resident xHTTP H3 xmux new client was already consumed".to_owned());
                };
                let open = new_client(craftls);
                let mut client = execute_xhttp_xmux_owner_task(&generation, async move {
                    open.await.map(PendingXhttpH3Client::new)
                })
                .await??;
                let mut state = manager.manager.lock().await;
                let selected = state.complete_new_client(client.take(), &opening)?;
                drop(opening);
                drop(state);
                install_h3_release_reaper(&generation, &manager, &selected.lease);
                return Ok(selected);
            }
            XhttpXmuxH3SelectAction::WaitForState(waiter) => waiter.wait().await,
            XhttpXmuxH3SelectAction::Closed => {
                return Err(format!(
                    "resident xHTTP H3 xmux manager generation {} is closed",
                    manager.lifecycle.generation()
                ));
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/xhttp/xmux/h3_manager.rs"]
mod tests;
