use super::*;

struct Hysteria2UdpSessionManagerState {
    closed: bool,
    next_session_id: u32,
    sessions: HashMap<u32, Hysteria2UdpSessionQueue>,
    quarantine: crate::id_quarantine::IdQuarantine<u32>,
}

struct Hysteria2UdpSessionQueue {
    sender: mpsc::Sender<Hysteria2QueuedUdpMessage>,
    payload_admission: ResidentUdpPayloadAdmission,
}

pub(super) struct Hysteria2QueuedUdpMessage {
    message: Option<Hysteria2UdpMessage>,
    _owner_payload: ResidentUdpPayloadPermit,
    _session_payload: ResidentUdpPayloadPermit,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    charged_bytes: usize,
}

impl Drop for Hysteria2QueuedUdpMessage {
    fn drop(&mut self) {
        self.metrics.udp_payload_released(self.charged_bytes);
    }
}

impl Hysteria2QueuedUdpMessage {
    pub(super) fn into_message(mut self) -> Hysteria2UdpMessage {
        self.message
            .take()
            .expect("queued Hysteria2 UDP message is present until delivery")
    }
}

pub(super) struct Hysteria2UdpSessionManager {
    generation: OwnerGeneration,
    limit: Option<usize>,
    queue_depth: usize,
    session_queue_bytes: usize,
    quarantine_limit: usize,
    quarantine_ttl: std::time::Duration,
    owner_payload_admission: ResidentUdpPayloadAdmission,
    state: Mutex<Hysteria2UdpSessionManagerState>,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
}

impl Hysteria2UdpSessionManager {
    pub(super) fn new(
        generation: OwnerGeneration,
        resources: Hysteria2OwnerResourceProfile,
        metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            generation,
            limit: resources.udp_session_limit().map(|value| value.max(1)),
            queue_depth: resources.udp_session_queue_depth().max(1),
            session_queue_bytes: resources.udp_session_queue_bytes().max(1),
            quarantine_limit: resources.udp_session_quarantine_limit().max(1),
            quarantine_ttl: resources.udp_session_quarantine_ttl(),
            owner_payload_admission: ResidentUdpPayloadAdmission::new(
                generation.get(),
                resources.udp_owner_queue_bytes(),
            ),
            state: Mutex::new(Hysteria2UdpSessionManagerState {
                closed: false,
                next_session_id: fastrand::u32(1..=u32::MAX),
                sessions: HashMap::new(),
                quarantine: Default::default(),
            }),
            metrics,
        })
    }

    pub(super) fn register(
        self: &Arc<Self>,
    ) -> Result<
        (
            u32,
            mpsc::Receiver<Hysteria2QueuedUdpMessage>,
            Hysteria2UdpSessionRegistration,
        ),
        String,
    > {
        // Poisoned locks are recovered via into_inner: the critical section
        // below is pure state access, so a single panic must not permanently
        // wedge the session manager.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed {
            return Err("Hysteria2 UDP session manager is closed".to_owned());
        }
        self.expire_quarantine(&mut state, Instant::now());
        if self
            .limit
            .is_some_and(|limit| state.sessions.len() >= limit)
        {
            self.metrics
                .udp_session_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err(format!(
                "Hysteria2 UDP session budget is full ({})",
                self.limit.expect("fixed UDP session limit is present")
            ));
        }
        let mut session_id = state.next_session_id;
        let search_limit = state
            .sessions
            .len()
            .saturating_add(state.quarantine.len())
            .saturating_add(1)
            .min(u32::MAX as usize);
        for _ in 0..search_limit {
            session_id = session_id.wrapping_add(1).max(1);
            if !state.sessions.contains_key(&session_id)
                && !state.quarantine.contains_key(&session_id)
            {
                break;
            }
        }
        if state.sessions.contains_key(&session_id) || state.quarantine.contains_key(&session_id) {
            return Err("Hysteria2 UDP SessionID allocation is unavailable".to_owned());
        }
        state.next_session_id = session_id;
        let (sender, receiver) = mpsc::channel(self.queue_depth);
        state.sessions.insert(
            session_id,
            Hysteria2UdpSessionQueue {
                sender,
                payload_admission: ResidentUdpPayloadAdmission::new(
                    self.generation.get(),
                    self.session_queue_bytes,
                ),
            },
        );
        drop(state);
        self.metrics.udp_session_opened();
        Ok((
            session_id,
            receiver,
            Hysteria2UdpSessionRegistration {
                manager: Some(Arc::clone(self)),
                session_id,
            },
        ))
    }

    pub(super) fn dispatch(&self, message: Hysteria2UdpMessage) {
        let session_id = message.session_id();
        let (sender, session_payload_admission) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.expire_quarantine(&mut state, Instant::now());
            let Some(queue) = state.sessions.get(&session_id) else {
                if state.quarantine.contains_key(&session_id) {
                    self.metrics
                        .late_udp_sessions
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics
                        .unknown_udp_sessions
                        .fetch_add(1, Ordering::Relaxed);
                }
                return;
            };
            (queue.sender.clone(), queue.payload_admission.clone())
        };
        let bytes = message.encoded_len();
        let owner_payload = match self.owner_payload_admission.try_acquire(bytes) {
            Ok(permit) => permit,
            Err(_) => {
                self.metrics
                    .udp_session_queue_byte_drops
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let session_payload = match session_payload_admission.try_acquire(bytes) {
            Ok(permit) => permit,
            Err(_) => {
                self.metrics
                    .udp_session_queue_byte_drops
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let queued = Hysteria2QueuedUdpMessage {
            message: Some(message),
            _owner_payload: owner_payload,
            _session_payload: session_payload,
            metrics: Arc::clone(&self.metrics),
            charged_bytes: bytes,
        };
        self.metrics.udp_payload_queued(bytes);
        match sender.try_send(queued) {
            Ok(()) => {
                self.metrics
                    .cumulative_udp_datagrams
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics
                    .udp_session_queue_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.unregister(session_id);
            }
        }
    }

    fn expire_quarantine(&self, state: &mut Hysteria2UdpSessionManagerState, now: Instant) {
        let released = state.quarantine.expire(now);
        if released != 0 {
            self.metrics.udp_session_quarantine_released(released);
        }
    }

    fn insert_quarantine(&self, state: &mut Hysteria2UdpSessionManagerState, session_id: u32) {
        let now = Instant::now();
        self.expire_quarantine(state, now);
        let expiry = now.checked_add(self.quarantine_ttl).unwrap_or(now);
        if state
            .quarantine
            .insert(session_id, expiry, self.quarantine_limit)
        {
            self.metrics.udp_session_quarantined();
        }
    }

    fn unregister(&self, session_id: u32) {
        let removed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let removed = state.sessions.remove(&session_id).is_some();
            if removed && !state.closed {
                self.insert_quarantine(&mut state, session_id);
            }
            removed
        };
        if removed {
            self.metrics.udp_session_closed();
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .closed
    }

    #[cfg(test)]
    fn queued_payload_snapshot(&self) -> Value {
        self.owner_payload_admission.snapshot()
    }

    #[cfg(test)]
    fn quarantine_len(&self) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.expire_quarantine(&mut state, Instant::now());
        state.quarantine.len()
    }

    /*
     * Session removal is synchronous so a dropped logical lease cannot leave a
     * stale SessionID occupying the transport registry while the owner is idle.
     */
    fn remove_session(&self, session_id: u32) {
        self.unregister(session_id);
    }

    pub(super) fn close(&self) {
        let (removed, quarantined) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
            let removed = state.sessions.len();
            let quarantined = state.quarantine.len();
            state.sessions.clear();
            state.quarantine.clear();
            (removed, quarantined)
        };
        for _ in 0..removed {
            self.metrics.udp_session_closed();
        }
        self.metrics.udp_session_quarantine_released(quarantined);
    }
}

pub(super) struct Hysteria2UdpSessionRegistration {
    manager: Option<Arc<Hysteria2UdpSessionManager>>,
    session_id: u32,
}

impl Drop for Hysteria2UdpSessionRegistration {
    fn drop(&mut self) {
        if let Some(manager) = self.manager.take() {
            manager.remove_session(self.session_id);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/hysteria2_owner/udp_sessions/tests.rs"]
mod tests;
