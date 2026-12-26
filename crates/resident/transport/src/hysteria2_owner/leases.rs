use super::*;

impl Hysteria2LogicalLeaseAdmission {
    pub(super) fn new(
        limit: Option<usize>,
        registry_metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.map(|value| value.max(1)),
            active: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            registry_metrics,
        })
    }

    pub(super) fn reserve(self: &Arc<Self>) -> Result<Hysteria2LogicalLeaseReservation, String> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if self.limit.is_some_and(|limit| active >= limit) {
                self.registry_metrics
                    .logical_lease_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "Hysteria2 logical lease budget is full ({})",
                    self.limit.expect("fixed logical lease limit is present")
                ));
            }
            let Some(next_active) = active.checked_add(1) else {
                self.registry_metrics
                    .logical_lease_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err("Hysteria2 logical lease counter is exhausted".to_owned());
            };
            match self.active.compare_exchange_weak(
                active,
                next_active,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => active = observed,
            }
        }
        update_high_water(&self.high_water, active.saturating_add(1));
        self.registry_metrics.lease_opened();
        Ok(Hysteria2LogicalLeaseReservation {
            admission: Some(Arc::clone(self)),
        })
    }
}

impl Drop for Hysteria2LogicalLeaseReservation {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.take() {
            subtract_count(&admission.active, 1);
            admission.registry_metrics.lease_closed();
        }
    }
}

impl Hysteria2TransportLease {
    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn remote(&self) -> SocketAddr {
        self.transport.remote()
    }

    pub fn auth_report(&self) -> &Hysteria2AuthReport {
        self.transport.auth_report()
    }

    pub fn open_udp_session(self) -> Result<Hysteria2UdpSessionLease, String> {
        if !self.auth_report().udp_enabled {
            return Err("Hysteria2 shared transport did not negotiate UDP support".to_owned());
        }
        let manager = Arc::clone(&self.transport.udp_sessions);
        let (session_id, receiver, registration) = manager.register()?;
        Ok(Hysteria2UdpSessionLease {
            transport: self,
            session_id,
            receiver,
            manager,
            _registration: registration,
        })
    }
}

impl Hysteria2UdpSessionLease {
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn try_receive(&mut self) -> Result<Option<Hysteria2UdpMessage>, String> {
        if self.manager.is_closed() {
            return Err("Hysteria2 UDP transport owner is closed".to_owned());
        }
        match self.receiver.try_recv() {
            Ok(message) => Ok(Some(message.into_message())),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err("Hysteria2 UDP transport owner is closed".to_owned())
            }
        }
    }

    pub async fn receive_until(
        &mut self,
        expiration: Option<Instant>,
    ) -> Result<Option<Hysteria2UdpMessage>, String> {
        if self.manager.is_closed() {
            return Err("Hysteria2 UDP transport owner is closed".to_owned());
        }
        let Some(expiration) = expiration else {
            return self
                .receiver
                .recv()
                .await
                .map(Hysteria2QueuedUdpMessage::into_message)
                .map(Some)
                .ok_or_else(|| "Hysteria2 UDP transport owner is closed".to_owned());
        };
        tokio::select! {
            message = self.receiver.recv() => message
                .map(Hysteria2QueuedUdpMessage::into_message)
                .map(Some)
                .ok_or_else(|| "Hysteria2 UDP transport owner is closed".to_owned()),
            _ = time::sleep_until(time::Instant::from_std(expiration)) => Ok(None),
        }
    }
}
