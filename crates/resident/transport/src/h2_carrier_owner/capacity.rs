use super::*;

pub(super) fn try_acquire_h2_pending_open(
    admission: &Arc<tokio::sync::Semaphore>,
    metrics: &Arc<H2CarrierMetrics>,
    context: &str,
) -> Result<H2PendingOpenPermit, String> {
    let permit = Arc::clone(admission).try_acquire_owned().map_err(|_| {
        metrics
            .pending_open_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        format!("{context} HTTP/2 pending-open capacity is full")
    })?;
    let current = metrics.active_pending_opens.fetch_add(1, Ordering::Relaxed) + 1;
    update_high_water(&metrics.high_water_pending_opens, current);
    Ok(H2PendingOpenPermit {
        _permit: permit,
        metrics: Arc::clone(metrics),
    })
}

impl std::future::Future for H2CarrierResponseFuture {
    type Output = Result<http::Response<h2::RecvStream>, h2::Error>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let result = self.response.as_mut().poll(context);
        if result.is_ready() {
            self.pending_open.take();
        }
        result
    }
}

impl Drop for H2PendingOpenPermit {
    fn drop(&mut self) {
        self.metrics
            .active_pending_opens
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl Drop for H2CarrierLease {
    fn drop(&mut self) {
        self.metrics.logical_closed();
    }
}

impl Drop for H2PhysicalPermit {
    fn drop(&mut self) {
        self.metrics
            .reserved_physical
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn try_reserve_h2_physical(
    owner: &Arc<H2CarrierGenerationOwner>,
) -> Result<H2PhysicalPermit, String> {
    let limit = owner.resources.physical_connection_limit();
    let mut current = owner.metrics.reserved_physical.load(Ordering::Relaxed);
    loop {
        if current >= limit {
            owner
                .metrics
                .physical_limit_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "HTTP/2 carrier physical connection budget is full ({limit})"
            ));
        }
        match owner.metrics.reserved_physical.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                update_high_water(&owner.metrics.high_water_reserved_physical, current + 1);
                return Ok(H2PhysicalPermit {
                    metrics: Arc::clone(&owner.metrics),
                });
            }
            Err(observed) => current = observed,
        }
    }
}

impl Drop for H2BuildMetricGuard {
    fn drop(&mut self) {
        self.owner
            .metrics
            .active_builds
            .fetch_sub(1, Ordering::Relaxed);
        cleanup_lock(&self.owner.builds).remove(&self.build_id);
    }
}

impl Drop for H2PhysicalMetricGuard {
    fn drop(&mut self) {
        self.metrics.physical_closed();
    }
}

impl Drop for H2DriverInventoryGuard {
    fn drop(&mut self) {
        cleanup_lock(&self.owner.drivers).remove(&self.instance_id);
    }
}
