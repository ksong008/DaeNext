use super::*;

thread_local! {
    static RUNTIME_WORKER: RefCell<Option<Arc<AllocatorWorkerState>>> = const { RefCell::new(None) };
    static PARKED_TCACHE_ENABLED: Cell<Option<bool>> = const { Cell::new(None) };
}

#[derive(Clone)]
pub(crate) struct AllocatorRuntimeReclaimHooks {
    state: Arc<AllocatorRuntimeState>,
}

impl AllocatorRuntimeReclaimHooks {
    pub(crate) fn new(kind: AllocatorWorkerKind, worker_threads: usize) -> Self {
        let reclaim = worker_reclaim();
        let state = Arc::new(AllocatorRuntimeState {
            id: reclaim.next_runtime_id.fetch_add(1, Ordering::Relaxed),
            kind,
            worker_threads: worker_threads.max(1),
            active: AtomicBool::new(false),
            workers: Mutex::new(Vec::new()),
            handle: Mutex::new(None),
        });
        if let Ok(mut runtimes) = reclaim.runtimes.lock() {
            runtimes.retain(|runtime| runtime.strong_count() > 0);
            runtimes.push(Arc::downgrade(&state));
        }
        Self { state }
    }

    pub(crate) fn thread_start(&self) {
        ATTACHED_RUNTIME.with(|runtime| runtime.set(self.state.id));
    }

    pub(crate) fn thread_poll(&self) {
        if ATTACHED_RUNTIME.with(Cell::get) == self.state.id {
            // Tokio also calls thread_start for its blocking pool. Register at
            // scheduler park/unpark hooks so idle blocking-pool threads cannot
            // become unreachable participants in every future flush request.
            RUNTIME_WORKER.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    let worker = Arc::new(AllocatorWorkerState::new(self.state.kind, 0));
                    let mut workers = self.state.workers.lock().unwrap_or_else(|e| e.into_inner());
                    workers.retain(|worker| worker.strong_count() > 0);
                    workers.push(Arc::downgrade(&worker));
                    *slot = Some(worker);
                }
                if self.state.kind != AllocatorWorkerKind::ResidentData
                    && let Some(worker) = slot.as_ref()
                {
                    worker.parked_cache_empty.store(false, Ordering::Release);
                    PARKED_TCACHE_ENABLED.with(|enabled| {
                        if let Some(previous) = enabled.take()
                            && let Err(error) =
                                mallctl::write_bool(b"thread.tcache.enabled\0", previous)
                        {
                            // Keep the original setting for a later retry. A
                            // subsequent park must not replace it with false.
                            enabled.set(Some(previous));
                            worker_reclaim().diagnostics.record_error(
                                diagnostics::CacheOperation::UnparkRestore,
                                worker.kind,
                                worker_reclaim().desired_epoch.load(Ordering::Acquire),
                                error,
                            );
                        }
                    });
                }
            });
            poll_runtime_worker();
        }
    }

    pub(crate) fn thread_park(&self) {
        self.thread_poll();
        if ATTACHED_RUNTIME.with(Cell::get) != self.state.id {
            return;
        }
        // Data workers also park while polling ready I/O. Keep their configured
        // tcache warm and only acknowledge an epoch in the worker's own poll.
        // In particular, a sleeping data thread never counts as cache-empty.
        if self.state.kind == AllocatorWorkerKind::ResidentData {
            return;
        }
        // Control workers can remain parked indefinitely: scheduling N probe
        // tasks cannot wake N distinct Tokio workers. Publish an empty cache
        // before parking, and invalidate it before the worker resumes tasks.
        // Disable tcache until unpark so scheduler maintenance cannot refill it.
        RUNTIME_WORKER.with(|slot| {
            if let Some(worker) = slot.borrow().as_ref() {
                let reclaim = worker_reclaim();
                let epoch = reclaim.desired_epoch.load(Ordering::Acquire);
                let enabled = match mallctl::read_bool(b"thread.tcache.enabled\0") {
                    Ok(enabled) => enabled,
                    Err(error) => {
                        reclaim.diagnostics.record_error(
                            diagnostics::CacheOperation::ParkReadEnabled,
                            worker.kind,
                            epoch,
                            error,
                        );
                        return;
                    }
                };
                if let Err(error) = mallctl::write_bool(b"thread.tcache.enabled\0", false) {
                    reclaim.diagnostics.record_error(
                        diagnostics::CacheOperation::ParkDisable,
                        worker.kind,
                        epoch,
                        error,
                    );
                    return;
                }
                PARKED_TCACHE_ENABLED.with(|previous| {
                    previous.set(Some(previous.get().unwrap_or(enabled)));
                });
                let _guard = reclaim.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
                worker.recover_flush_failure(reclaim);
                worker.parked_cache_empty.store(true, Ordering::Release);
                reclaim.waiter.notify_all();
            }
        });
    }

    pub(crate) fn thread_stop(&self) {
        if ATTACHED_RUNTIME.with(Cell::get) != self.state.id {
            return;
        }
        poll_runtime_worker();
        RUNTIME_WORKER.with(|slot| {
            if let Some(worker) = slot.borrow_mut().take() {
                let reclaim = worker_reclaim();
                let _guard = reclaim.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
                worker.active.store(false, Ordering::Release);
                reclaim.waiter.notify_all();
            }
        });
        ATTACHED_RUNTIME.with(|runtime| runtime.set(0));
    }

    pub(crate) fn activate(&self, handle: tokio::runtime::Handle) {
        if let Ok(mut stored) = self.state.handle.lock() {
            *stored = Some(handle);
            self.state.active.store(true, Ordering::Release);
        }
    }

    pub(crate) fn deactivate(&self) {
        self.state.active.store(false, Ordering::Release);
        if let Ok(mut handle) = self.state.handle.lock() {
            handle.take();
        }
        worker_reclaim().waiter.notify_all();
    }
}

fn poll_runtime_worker() {
    RUNTIME_WORKER.with(|slot| {
        if let Some(worker) = slot.borrow().as_ref() {
            worker.poll(worker_reclaim());
        }
    });
}

impl Drop for AllocatorRuntimeReclaimHooks {
    fn drop(&mut self) {
        if Arc::strong_count(&self.state) == 1 {
            self.deactivate();
        }
    }
}

pub(super) struct AllocatorRuntimeState {
    pub(super) id: u64,
    pub(super) kind: AllocatorWorkerKind,
    pub(super) worker_threads: usize,
    pub(super) active: AtomicBool,
    workers: Mutex<Vec<Weak<AllocatorWorkerState>>>,
    handle: Mutex<Option<tokio::runtime::Handle>>,
}

impl AllocatorRuntimeState {
    pub(super) fn registered_worker_count(&self) -> usize {
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|worker| worker.active.load(Ordering::Acquire))
            .count()
    }
}

pub(super) struct AllocatorRuntimeFlushReport {
    pub(super) kind: AllocatorWorkerKind,
    pub(super) expected: usize,
    pub(super) acknowledged: usize,
    // Workers whose flush failed in this epoch and has not recovered. Attempt
    // errors (including recovered ones) are retained in cacheDiagnostics.
    pub(super) failures: usize,
}

impl AllocatorRuntimeFlushReport {
    pub(super) fn json(self) -> Value {
        json!({
            "class": self.kind.as_str(),
            "expectedWorkers": self.expected,
            "acknowledgedWorkers": self.acknowledged,
            "flushFailures": self.failures,
        })
    }
}

pub(super) fn flush_runtime_workers(
    runtime: &Arc<AllocatorRuntimeState>,
    current_worker: bool,
    deadline: Instant,
) -> AllocatorRuntimeFlushReport {
    if current_worker {
        AllocatorRuntimeReclaimHooks {
            state: Arc::clone(runtime),
        }
        .thread_poll();
    }
    flush_runtime_workers_blocking(runtime, deadline)
}

fn flush_runtime_workers_blocking(
    runtime: &Arc<AllocatorRuntimeState>,
    deadline: Instant,
) -> AllocatorRuntimeFlushReport {
    let reclaim = worker_reclaim();
    let epoch = reclaim.desired_epoch.load(Ordering::Acquire);
    let workers = {
        let mut registered = runtime.workers.lock().unwrap_or_else(|e| e.into_inner());
        registered.retain(|worker| worker.strong_count() > 0);
        registered
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|worker| worker.active.load(Ordering::Acquire))
            .collect::<Vec<_>>()
    };
    if let Some(handle) = runtime.handle.lock().ok().and_then(|handle| handle.clone()) {
        // A single worker can drain the entire injection queue. Let the
        // ordinary hooks run first. If data workers are still asleep, keep
        // work on local queues long enough for peers to steal. Only the
        // coordinator retries, with at most one batch outstanding.
        let peers: Arc<[_]> = workers.clone().into();
        for delay_ms in [2, 8, 32, 128, 256, 512] {
            let now = Instant::now();
            if now >= deadline || workers.iter().all(|w| w.acknowledged(epoch)) {
                break;
            }
            if Arc::strong_count(&peers) == 1 {
                let peers = Arc::clone(&peers);
                let hooks = AllocatorRuntimeReclaimHooks {
                    state: Arc::clone(runtime),
                };
                let fallback = delay_ms > 2 && runtime.worker_threads > 1;
                handle.spawn(async move {
                    if Instant::now() >= deadline {
                        return;
                    }
                    hooks.thread_poll();
                    if peers.iter().all(|w| w.acknowledged(epoch)) {
                        return;
                    }
                    // A cooperative yield alone can send every task back
                    // to the same OS thread. Only on a missed probe, briefly
                    // yield the CPU to sleeping peers. The entire batch shares
                    // one sub-millisecond cutoff and releases on the last ack.
                    let until = deadline.min(Instant::now() + Duration::from_micros(750));
                    for _ in 0..hooks.state.worker_threads * 2 {
                        let peers = Arc::clone(&peers);
                        let hooks = hooks.clone();
                        tokio::spawn(async move {
                            if Instant::now() < until {
                                hooks.thread_poll();
                                if fallback {
                                    wait_for_direct_workers(worker_reclaim(), &peers, epoch, until);
                                } else {
                                    tokio::task::yield_now().await;
                                    hooks.thread_poll();
                                }
                            }
                        });
                    }
                });
            }
            if runtime.kind != AllocatorWorkerKind::ResidentData {
                break;
            }
            let until = deadline.min(now + Duration::from_millis(delay_ms));
            wait_for_direct_workers(reclaim, &workers, epoch, until);
        }
    }
    wait_for_direct_workers(reclaim, &workers, epoch, deadline);
    AllocatorRuntimeFlushReport {
        kind: runtime.kind,
        // A worker may not have reached its first scheduler hook yet. Keep the
        // configured worker count as a floor: incomplete registration must not
        // turn an empty snapshot into a successful flush. Later registrations
        // participate in the next epoch.
        expected: workers.len().max(runtime.worker_threads),
        acknowledged: workers
            .iter()
            .filter(|worker| worker.acknowledged(epoch))
            .count(),
        failures: workers
            .iter()
            .filter(|worker| worker.flush_failed(epoch))
            .count(),
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/allocator/cooperative/runtime/cache.rs"]
mod cache_tests;

#[cfg(test)]
#[path = "../../../tests/unit/allocator/cooperative/runtime.rs"]
mod tests;
