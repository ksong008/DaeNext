use super::*;

pub(super) struct AnyTlsPhysicalPadding {
    scheme: Arc<AnyTlsPaddingScheme>,
    packet_counter: u32,
    enabled: bool,
    sampled_sizes: Vec<i32>,
    scratch: Vec<u8>,
    frame: Vec<u8>,
    key: AnyTlsOwnerKey,
    instance_id: u64,
    events: mpsc::Sender<AnyTlsPhysicalEvent>,
    metrics: Arc<AnyTlsOwnerMetrics>,
}

#[derive(Clone)]
pub(super) struct AnyTlsPaddingUpdateObserver {
    key: AnyTlsOwnerKey,
    instance_id: u64,
    events: mpsc::Sender<AnyTlsPhysicalEvent>,
    metrics: Arc<AnyTlsOwnerMetrics>,
}

impl AnyTlsPaddingUpdateObserver {
    pub(super) async fn observe(&self, raw: &[u8]) {
        match AnyTlsPaddingScheme::parse(raw) {
            Ok(scheme) => {
                let _ = self
                    .events
                    .send(AnyTlsPhysicalEvent::PaddingUpdated {
                        key: self.key,
                        instance_id: self.instance_id,
                        scheme: Arc::new(scheme),
                    })
                    .await;
            }
            Err(_) => {
                self.metrics
                    .cumulative_padding_update_rejections
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl AnyTlsPhysicalPadding {
    pub(super) fn new(
        scheme: Arc<AnyTlsPaddingScheme>,
        key: AnyTlsOwnerKey,
        instance_id: u64,
        events: mpsc::Sender<AnyTlsPhysicalEvent>,
        metrics: Arc<AnyTlsOwnerMetrics>,
    ) -> Self {
        Self {
            scheme,
            packet_counter: 0,
            enabled: true,
            sampled_sizes: Vec::new(),
            scratch: Vec::new(),
            frame: Vec::new(),
            key,
            instance_id,
            events,
            metrics,
        }
    }

    pub(super) fn release_idle_buffers(&mut self) {
        self.frame = Vec::new();
        self.scratch = Vec::new();
    }

    pub(super) fn settings_bytes(&self) -> Vec<u8> {
        self.scheme.settings_bytes()
    }

    pub(super) fn update_observer(&self) -> AnyTlsPaddingUpdateObserver {
        AnyTlsPaddingUpdateObserver {
            key: self.key,
            instance_id: self.instance_id,
            events: self.events.clone(),
            metrics: Arc::clone(&self.metrics),
        }
    }

    pub(super) async fn observe_update(&self, raw: &[u8]) {
        self.update_observer().observe(raw).await;
    }

    pub(super) async fn write_frame<W>(
        &mut self,
        client: &mut W,
        cmd: u8,
        sid: u32,
        data: &[u8],
        label: &str,
        deadline: Option<AbsoluteDeadline>,
    ) -> Result<(), String>
    where
        W: AsyncWrite + Unpin,
    {
        self.write_frame_with_flush(client, cmd, sid, data, label, deadline, true)
            .await
    }

    pub(super) async fn write_frame_coalesced<W>(
        &mut self,
        client: &mut W,
        cmd: u8,
        sid: u32,
        data: &[u8],
        label: &str,
    ) -> Result<(), String>
    where
        W: AsyncWrite + Unpin,
    {
        self.write_frame_with_flush(client, cmd, sid, data, label, None, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_frame_with_flush<W>(
        &mut self,
        client: &mut W,
        cmd: u8,
        sid: u32,
        data: &[u8],
        label: &str,
        deadline: Option<AbsoluteDeadline>,
        flush: bool,
    ) -> Result<(), String>
    where
        W: AsyncWrite + Unpin,
    {
        if data.len() > usize::from(u16::MAX) {
            return Err(format!(
                "{label}: AnyTLS frame payload exceeds {} bytes",
                u16::MAX
            ));
        }
        // Keep the frame allocation on the physical owner.  AnyTLS payloads
        // are already bounded by the relay buffer; allocating a fresh Vec
        // for every PSH/FIN/heartbeat frame needlessly puts that hot path on
        // the allocator while preserving no protocol state.
        let mut frame = std::mem::take(&mut self.frame);
        frame.clear();
        frame.reserve(anytls_contract::HEADER_OVERHEAD_SIZE + data.len());
        frame.push(cmd);
        frame.extend_from_slice(&sid.to_be_bytes());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        let result = self
            .write_bytes(client, &frame, label, deadline, flush)
            .await;
        self.frame = frame;
        result
    }

    async fn write_bytes<W>(
        &mut self,
        client: &mut W,
        frame: &[u8],
        label: &str,
        deadline: Option<AbsoluteDeadline>,
        flush: bool,
    ) -> Result<(), String>
    where
        W: AsyncWrite + Unpin,
    {
        let mut remaining = frame;
        if self.enabled {
            self.packet_counter = self.packet_counter.wrapping_add(1);
            if self.packet_counter < self.scheme.stop() {
                self.scheme
                    .sample_record_payload_sizes(self.packet_counter, &mut self.sampled_sizes);
                for index in 0..self.sampled_sizes.len() {
                    let target = self.sampled_sizes[index];
                    if target == anytls_contract::CHECK_MARK {
                        if remaining.is_empty() {
                            break;
                        }
                        continue;
                    }
                    let target = usize::try_from(target).unwrap_or_default();
                    if remaining.len() > target {
                        write_anytls_physical_plain(client, &remaining[..target], label, deadline)
                            .await?;
                        remaining = &remaining[target..];
                        continue;
                    }
                    if !remaining.is_empty() {
                        let padding_bytes = target
                            .saturating_sub(remaining.len())
                            .saturating_sub(anytls_contract::HEADER_OVERHEAD_SIZE)
                            .min(usize::from(u16::MAX));
                        self.scratch.clear();
                        self.scratch.reserve(
                            remaining
                                .len()
                                .saturating_add(anytls_contract::HEADER_OVERHEAD_SIZE)
                                .saturating_add(padding_bytes),
                        );
                        self.scratch.extend_from_slice(remaining);
                        if padding_bytes > 0 {
                            append_anytls_waste_frame(&mut self.scratch, padding_bytes);
                        }
                        write_anytls_physical_plain(client, &self.scratch, label, deadline).await?;
                        if padding_bytes > 0 {
                            self.metrics
                                .cumulative_padding_waste_frames
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .cumulative_padding_waste_bytes
                                .fetch_add(padding_bytes as u64, Ordering::Relaxed);
                        }
                        remaining = &[];
                        continue;
                    }
                    let padding_bytes = target.min(usize::from(u16::MAX));
                    self.scratch.clear();
                    append_anytls_waste_frame(&mut self.scratch, padding_bytes);
                    write_anytls_physical_plain(client, &self.scratch, label, deadline).await?;
                    self.metrics
                        .cumulative_padding_waste_frames
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .cumulative_padding_waste_bytes
                        .fetch_add(padding_bytes as u64, Ordering::Relaxed);
                }
                if remaining.is_empty() {
                    if flush {
                        flush_anytls_physical(client, label, deadline).await?;
                    }
                    return Ok(());
                }
            } else {
                self.enabled = false;
            }
        }
        write_anytls_physical_plain(client, remaining, label, deadline).await?;
        if flush {
            flush_anytls_physical(client, label, deadline).await?;
        }
        Ok(())
    }
}

fn append_anytls_waste_frame(output: &mut Vec<u8>, padding_bytes: usize) {
    output.push(anytls_contract::CMD_WASTE);
    output.extend_from_slice(&0_u32.to_be_bytes());
    output.extend_from_slice(&(padding_bytes as u16).to_be_bytes());
    output.resize(output.len().saturating_add(padding_bytes), 0);
}

async fn write_anytls_physical_plain<W>(
    client: &mut W,
    payload: &[u8],
    label: &str,
    deadline: Option<AbsoluteDeadline>,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let write = async {
        client
            .write_all(payload)
            .await
            .map_err(|error| format!("{label}: {error}"))
    };
    if let Some(deadline) = deadline {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| format!("{label}: absolute deadline elapsed"))?;
        time::timeout(remaining, write)
            .await
            .map_err(|_| format!("{label}: absolute deadline elapsed"))?
    } else {
        write.await
    }
}

pub(super) async fn flush_anytls_physical<W>(
    client: &mut W,
    label: &str,
    deadline: Option<AbsoluteDeadline>,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let flush = async {
        client
            .flush()
            .await
            .map_err(|error| format!("flush {label}: {error}"))
    };
    if let Some(deadline) = deadline {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| format!("flush {label}: absolute deadline elapsed"))?;
        time::timeout(remaining, flush)
            .await
            .map_err(|_| format!("flush {label}: absolute deadline elapsed"))?
    } else {
        flush.await
    }
}

pub(super) fn observe_anytls_server_settings(data: &[u8], metrics: &AnyTlsOwnerMetrics) {
    let Some(version) = std::str::from_utf8(data).ok().and_then(|settings| {
        settings.lines().find_map(|line| {
            line.strip_prefix("v=")
                .and_then(|value| value.parse::<u8>().ok())
        })
    }) else {
        return;
    };
    metrics
        .peer_version
        .store(u64::from(version), Ordering::Relaxed);
}
