use super::*;

pub fn start_h2_carrier_generation_owner(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(H2CarrierGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-h2-carrier-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_io()
            .enable_time()
            .build()
    }
    .map_err(|error| format!("build HTTP/2 carrier owner runtime: {error}"))?;
    let owner = Arc::new(H2CarrierGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.handle().clone(),
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        managers: Mutex::new(HashMap::new()),
        quiescent: Arc::new(Notify::new()),
        builds: Mutex::new(HashMap::new()),
        drivers: Mutex::new(HashMap::new()),
        resources: H2CarrierOwnerResourceProfile::selected(),
        metrics: Arc::new(H2CarrierMetrics::default()),
        next_build_id: AtomicU64::new(1),
        next_instance_id: AtomicU64::new(1),
    });
    register_h2_carrier_generation(&owner)?;
    let thread_owner = Arc::clone(&owner);
    let thread = std::thread::Builder::new()
        .name(format!("resident-h2-carrier-owner-{generation}"))
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async move {
                maintain_h2_keys(&thread_owner, &stop).await;
                thread_owner.closing.store(true, Ordering::Release);
                unregister_h2_carrier_generation(&thread_owner);
                cleanup_h2_carrier_owner(&thread_owner).await;
            });
        })
        .map_err(|error| {
            unregister_h2_carrier_generation(&owner);
            format!("spawn HTTP/2 carrier owner runtime: {error}")
        })?;
    Ok((H2CarrierGenerationOwnerHandle { owner }, thread))
}

impl H2CarrierLease {
    pub fn physical_instance_id(&self) -> u64 {
        self.instance_id
    }

    pub async fn current_max_send_streams(&self) -> usize {
        self.sender.current_max_send_streams()
    }
}
