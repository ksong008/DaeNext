use super::*;

impl ResidentDnsRetiredForwarder {
    pub fn from_entry(entry: &ResidentDnsForwarderEntry) -> Self {
        let kind = match &entry.kind {
            ResidentDnsForwarderEntryKind::Quic(forwarder) => {
                ResidentDnsRetiredForwarderKind::Quic(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::ProxyQuic(forwarder) => {
                ResidentDnsRetiredForwarderKind::ProxyQuic(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::ProxyH3(forwarder) => {
                ResidentDnsRetiredForwarderKind::ProxyH3(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::Udp(forwarder) => {
                ResidentDnsRetiredForwarderKind::Udp(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::ProxyUdp(forwarder) => {
                ResidentDnsRetiredForwarderKind::ProxyUdp(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::Tcp(forwarder) => {
                ResidentDnsRetiredForwarderKind::Tcp(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::Tls(forwarder) => {
                ResidentDnsRetiredForwarderKind::Tls(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::Https(forwarder) => {
                ResidentDnsRetiredForwarderKind::Https(Arc::downgrade(forwarder))
            }
            ResidentDnsForwarderEntryKind::H3(forwarder) => {
                ResidentDnsRetiredForwarderKind::H3(Arc::downgrade(forwarder))
            }
        };
        Self {
            kind,
            owner_observation: entry.owner_observation.as_ref().map(Arc::downgrade),
        }
    }

    pub fn is_alive(&self) -> bool {
        match &self.kind {
            ResidentDnsRetiredForwarderKind::Quic(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::ProxyQuic(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::ProxyH3(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::Udp(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::ProxyUdp(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::Tcp(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::Tls(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::Https(forwarder) => forwarder.strong_count() > 0,
            ResidentDnsRetiredForwarderKind::H3(forwarder) => forwarder.strong_count() > 0,
        }
    }

    pub fn upgrade(
        &self,
    ) -> Option<(
        ResidentDnsForwarderEntryKind,
        Option<Arc<ResidentDnsTransportOwnerObservation>>,
    )> {
        let kind = match &self.kind {
            ResidentDnsRetiredForwarderKind::Quic(forwarder) => {
                ResidentDnsForwarderEntryKind::Quic(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::ProxyQuic(forwarder) => {
                ResidentDnsForwarderEntryKind::ProxyQuic(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::ProxyH3(forwarder) => {
                ResidentDnsForwarderEntryKind::ProxyH3(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::Udp(forwarder) => {
                ResidentDnsForwarderEntryKind::Udp(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::ProxyUdp(forwarder) => {
                ResidentDnsForwarderEntryKind::ProxyUdp(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::Tcp(forwarder) => {
                ResidentDnsForwarderEntryKind::Tcp(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::Tls(forwarder) => {
                ResidentDnsForwarderEntryKind::Tls(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::Https(forwarder) => {
                ResidentDnsForwarderEntryKind::Https(forwarder.upgrade()?)
            }
            ResidentDnsRetiredForwarderKind::H3(forwarder) => {
                ResidentDnsForwarderEntryKind::H3(forwarder.upgrade()?)
            }
        };
        Some((
            kind,
            self.owner_observation.as_ref().and_then(Weak::upgrade),
        ))
    }
}

impl ResidentDnsHealthForwarderClose {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            complete: AtomicBool::new(false),
            successful: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    pub async fn wait(&self) -> bool {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        if !self.complete.load(Ordering::Acquire) {
            notified.await;
        }
        self.successful.load(Ordering::Acquire)
    }

    pub fn finish(&self, successful: bool) {
        self.successful.store(successful, Ordering::Release);
        self.complete.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

impl ResidentDnsHealthForwarderLease {
    pub fn new(
        cache: Arc<ResidentDnsForwarderCache>,
        key: ResidentDnsForwarderKey,
        forwarder: Arc<dyn ResidentDnsProxyUdpForwarder>,
    ) -> Self {
        Self {
            cache,
            key: Some(key),
            forwarder,
        }
    }

    pub fn forwarder(&self) -> Arc<dyn ResidentDnsProxyUdpForwarder> {
        Arc::clone(&self.forwarder)
    }

    pub async fn release(mut self) -> Result<(), String> {
        let Some(key) = self.key.take() else {
            return Ok(());
        };
        self.cache.metrics.proxy_dns_health_lease_released();
        Arc::clone(&self.cache)
            .release_health_proxy_udp_forwarder(key, Arc::clone(&self.forwarder))
            .await
    }
}

impl Drop for ResidentDnsHealthForwarderLease {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        self.cache.metrics.proxy_dns_health_lease_released();
        self.cache
            .schedule_health_proxy_udp_forwarder_release(key, Arc::clone(&self.forwarder));
    }
}
