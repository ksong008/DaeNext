use super::*;

struct TuicAssociationState {
    sessions: HashMap<u16, TuicAssociationQueue>,
    quarantine: crate::id_quarantine::IdQuarantine<u16>,
    next_id: u16,
}

struct TuicAssociationQueue {
    sender: mpsc::Sender<TuicQueuedUdpPacket>,
    queued_bytes: Arc<AtomicUsize>,
}

pub(super) struct TuicQueuedUdpPacket {
    packet: Option<TuicUdpPacket>,
    bytes: usize,
    session_queued_bytes: Arc<AtomicUsize>,
    metrics: Arc<TuicOwnerRegistryMetrics>,
}

impl TuicQueuedUdpPacket {
    pub(super) fn into_packet(mut self) -> TuicUdpPacket {
        self.packet
            .take()
            .expect("queued TUIC UDP packet is present until consumed")
    }
}

impl Drop for TuicQueuedUdpPacket {
    fn drop(&mut self) {
        subtract_count(&self.session_queued_bytes, self.bytes);
        self.metrics.queued_bytes_released(self.bytes);
    }
}

pub(super) struct TuicAssociationManager {
    state: Mutex<TuicAssociationState>,
    resources: TuicOwnerResourceProfile,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    control_sender: mpsc::Sender<u16>,
    closed: AtomicBool,
}

impl TuicAssociationManager {
    pub(super) fn new(
        resources: TuicOwnerResourceProfile,
        metrics: Arc<TuicOwnerRegistryMetrics>,
        control_sender: mpsc::Sender<u16>,
    ) -> Self {
        Self {
            state: Mutex::new(TuicAssociationState {
                sessions: HashMap::new(),
                quarantine: Default::default(),
                next_id: fastrand::u16(1..=u16::MAX),
            }),
            resources,
            metrics,
            control_sender,
            closed: AtomicBool::new(false),
        }
    }

    pub(super) fn register(
        self: &Arc<Self>,
    ) -> Result<
        (
            u16,
            mpsc::Receiver<TuicQueuedUdpPacket>,
            TuicAssociationRegistration,
        ),
        String,
    > {
        if self.closed.load(Ordering::Acquire) {
            return Err("TUIC association manager is closed".to_owned());
        }
        let now = Instant::now();
        // Poisoned locks are recovered via into_inner: the critical section
        // below is pure state access, so a single panic must not permanently
        // wedge the association manager.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.purge_quarantine(&mut state, now);
        if state.sessions.len() >= self.resources.udp_association_limit() {
            self.metrics
                .association_limit_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "TUIC UDP association budget is full ({})",
                self.resources.udp_association_limit()
            ));
        }
        let association_id = allocate_association_id(&mut state)?;
        let (sender, receiver) = mpsc::channel(self.resources.udp_association_queue_depth().max(1));
        state.sessions.insert(
            association_id,
            TuicAssociationQueue {
                sender,
                queued_bytes: Arc::new(AtomicUsize::new(0)),
            },
        );
        drop(state);
        self.metrics.association_opened();
        Ok((
            association_id,
            receiver,
            TuicAssociationRegistration {
                manager: Some(Arc::clone(self)),
                association_id,
            },
        ))
    }

    pub(super) fn dispatch(&self, packet: TuicUdpPacket, mode: TuicUdpRelayMode) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        match mode {
            TuicUdpRelayMode::Native => &self.metrics.cumulative_udp_datagrams,
            TuicUdpRelayMode::Quic => &self.metrics.cumulative_udp_stream_packets,
        }
        .fetch_add(1, Ordering::Relaxed);
        let association_id = packet.association_id();
        let bytes = packet.payload().len();
        let now = Instant::now();
        let queue = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.purge_quarantine(&mut state, now);
            let Some(queue) = state.sessions.get(&association_id) else {
                if state.quarantine.contains_key(&association_id) {
                    self.metrics
                        .late_udp_associations
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics
                        .unknown_udp_associations
                        .fetch_add(1, Ordering::Relaxed);
                }
                return;
            };
            TuicAssociationQueue {
                sender: queue.sender.clone(),
                queued_bytes: Arc::clone(&queue.queued_bytes),
            }
        };
        if !reserve_queued_bytes(
            &queue.queued_bytes,
            bytes,
            self.resources.udp_association_queue_bytes(),
        ) {
            self.metrics
                .association_queue_byte_drops
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if !reserve_queued_bytes(
            &self.metrics.current_udp_queued_bytes,
            bytes,
            self.resources.udp_owner_queue_bytes(),
        ) {
            subtract_count(&queue.queued_bytes, bytes);
            self.metrics
                .association_queue_byte_drops
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        update_high_water(
            &self.metrics.high_water_udp_queued_bytes,
            self.metrics
                .current_udp_queued_bytes
                .load(Ordering::Relaxed),
        );
        let queued = TuicQueuedUdpPacket {
            packet: Some(packet),
            bytes,
            session_queued_bytes: Arc::clone(&queue.queued_bytes),
            metrics: Arc::clone(&self.metrics),
        };
        if queue.sender.try_send(queued).is_err() {
            self.metrics
                .association_queue_drops
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remove_association(&self, association_id: u16) {
        let now = Instant::now();
        let removed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.purge_quarantine(&mut state, now);
            let removed = state.sessions.remove(&association_id).is_some();
            if removed {
                self.insert_quarantine(&mut state, association_id, now);
            }
            removed
        };
        if !removed {
            return;
        }
        self.metrics.association_closed();
        if self.control_sender.try_send(association_id).is_err() {
            // The dissociate could not be queued. Do not tear down the whole
            // QUIC connection: only this one UDP association is affected,
            // and it will be reaped by its own inactivity timeout. Closing
            // the connection here would cascade the failure onto every
            // unrelated stream sharing it.
            self.metrics
                .dissociate_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn insert_quarantine(
        &self,
        state: &mut TuicAssociationState,
        association_id: u16,
        now: Instant,
    ) {
        let expiry = now
            .checked_add(self.resources.association_quarantine_ttl())
            .unwrap_or(now);
        if state.quarantine.insert(
            association_id,
            expiry,
            self.resources.association_quarantine_limit(),
        ) {
            self.metrics.quarantine_added();
        }
    }

    fn purge_quarantine(&self, state: &mut TuicAssociationState, now: Instant) {
        let released = state.quarantine.expire(now);
        if released != 0 {
            self.metrics.quarantine_released(released);
        }
    }

    pub(super) fn active_associations(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sessions
            .len()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let (sessions, quarantine) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let sessions = state.sessions.len();
            let quarantine = state.quarantine.len();
            state.sessions.clear();
            state.quarantine.clear();
            (sessions, quarantine)
        };
        subtract_count(&self.metrics.active_udp_associations, sessions);
        self.metrics.quarantine_released(quarantine);
    }
}

fn allocate_association_id(state: &mut TuicAssociationState) -> Result<u16, String> {
    for _ in 0..u16::MAX {
        let candidate = state.next_id.max(1);
        state.next_id = candidate.wrapping_add(1).max(1);
        if !state.sessions.contains_key(&candidate) && !state.quarantine.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    Err("TUIC UDP association ID space is exhausted".to_owned())
}

fn reserve_queued_bytes(active: &AtomicUsize, bytes: usize, limit: usize) -> bool {
    let mut current = active.load(Ordering::Acquire);
    loop {
        let Some(next) = current.checked_add(bytes) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match active.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

pub(super) struct TuicAssociationRegistration {
    manager: Option<Arc<TuicAssociationManager>>,
    association_id: u16,
}

impl Drop for TuicAssociationRegistration {
    fn drop(&mut self) {
        if let Some(manager) = self.manager.take() {
            manager.remove_association(self.association_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_deadline_preserves_replacement_and_boundary() {
        let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
        let (sender, _receiver) = mpsc::channel(1);
        let manager = TuicAssociationManager::new(
            TuicOwnerResourceProfile::selected(),
            Arc::clone(&metrics),
            sender,
        );
        let mut state = manager.state.lock().unwrap();
        let now = Instant::now();
        manager.insert_quarantine(&mut state, 7, now);
        let first = state.quarantine.next_expiry().unwrap();
        manager.insert_quarantine(&mut state, 7, now + std::time::Duration::from_secs(1));
        manager.insert_quarantine(&mut state, 8, now);
        manager.purge_quarantine(&mut state, first - std::time::Duration::from_nanos(1));
        assert_eq!(state.quarantine.len(), 2);
        manager.purge_quarantine(&mut state, first);
        assert!(state.quarantine.contains_key(&7));
        assert!(!state.quarantine.contains_key(&8));
        assert_eq!(
            metrics
                .active_association_quarantine
                .load(Ordering::Relaxed),
            1
        );
        let last = state.quarantine.next_expiry().unwrap();
        manager.purge_quarantine(&mut state, last);
        assert_eq!(state.quarantine.len(), 0);
        assert!(state.quarantine.next_expiry().is_none());
        assert_eq!(
            metrics
                .active_association_quarantine
                .load(Ordering::Relaxed),
            0
        );
        drop(state);
        manager.close();
    }

    #[test]
    fn association_allocator_skips_active_and_quarantined_ids() {
        let mut state = TuicAssociationState {
            sessions: HashMap::new(),
            quarantine: Default::default(),
            next_id: 7,
        };
        let (sender, _receiver) = mpsc::channel(1);
        state.sessions.insert(
            7,
            TuicAssociationQueue {
                sender,
                queued_bytes: Arc::new(AtomicUsize::new(0)),
            },
        );
        state.quarantine.insert(8, Instant::now(), 1);
        assert_eq!(allocate_association_id(&mut state).unwrap(), 9);
    }

    #[test]
    fn logical_lease_and_queue_byte_admission_are_bounded() {
        let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
        let admission = Arc::new(TuicLogicalLeaseAdmission::new(1, Arc::clone(&metrics)));
        let lease = admission.reserve().unwrap();
        assert!(admission.reserve().is_err());
        drop(lease);
        assert!(admission.reserve().is_ok());

        let queued = AtomicUsize::new(0);
        assert!(reserve_queued_bytes(&queued, 5, 8));
        assert!(!reserve_queued_bytes(&queued, 4, 8));
        subtract_count(&queued, 5);
        assert_eq!(queued.load(Ordering::Relaxed), 0);
    }
}
