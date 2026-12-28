use super::*;

pub fn start_xhttp_xmux_generation_owner(
    runtime_generation: u64,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(XhttpXmuxGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-xhttp-xmux-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_all()
            .build()
    }
    .map_err(|err| format!("build resident xHTTP xmux owner runtime: {err}"))?;
    let runtime_handle = runtime.handle().clone();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let owner = Arc::new(XhttpXmuxGenerationOwner {
        runtime_generation,
        closing: AtomicBool::new(false),
        runtime: runtime_handle,
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        shutdown: Mutex::new(Some(shutdown)),
        h2: XhttpH2GenerationManagers::default(),
        h3: XhttpH3GenerationManagers::default(),
    });
    let mut owners = XHTTP_XMUX_GENERATION_OWNERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "resident xHTTP xmux generation owner registry lock poisoned".to_owned())?;
    owners.retain(|_, owner| owner.strong_count() > 0);
    if owners
        .get(&runtime_generation)
        .and_then(Weak::upgrade)
        .is_some_and(|owner| !owner.closing.load(Ordering::Acquire))
    {
        return Err(format!(
            "resident xHTTP xmux generation owner {runtime_generation} is already active"
        ));
    }
    owners.insert(runtime_generation, Arc::downgrade(&owner));
    drop(owners);

    let thread = match std::thread::Builder::new()
        .name("resident-xhttp-xmux-owner".to_owned())
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async {
                let _ = shutdown_rx.await;
            });
            runtime.shutdown_timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE);
        }) {
        Ok(thread) => thread,
        Err(err) => {
            unregister_xhttp_xmux_generation_owner(&owner);
            return Err(format!(
                "spawn resident xHTTP xmux owner runtime thread: {err}"
            ));
        }
    };
    Ok((XhttpXmuxGenerationOwnerHandle { owner }, thread))
}

pub fn xhttp_xmux_test_lease(left_requests: i32) -> (XhttpXmuxClientLease, Arc<XhttpXmuxUsage>) {
    let usage = Arc::new(XhttpXmuxUsage {
        pending: None,
        open_usage: AtomicI32::new(0),
        left_requests: AtomicI32::new(left_requests),
        accepting_requests: AtomicBool::new(true),
        unreusable_at: None,
        state_signal: XhttpXmuxStateSignal::new(),
        release_reaper: OnceLock::new(),
    });
    (XhttpXmuxClientLease::open(Arc::clone(&usage)), usage)
}
