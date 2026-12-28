use super::*;

pub(super) mod backpressure;
use backpressure::{Backpressure, Downlink, DownlinkWake, Finish};

struct VlessMuxSession {
    events: Downlink,
    response_started: bool,
    datagram: bool,
    uplink_abort: tokio::task::AbortHandle,
    downlink_abort: tokio::task::AbortHandle,
    failure: Arc<OnceLock<String>>,
    _permit: VlessMuxLogicalPermit,
}

struct VlessMuxSidAllocator {
    next: u16,
    quarantine: VecDeque<(u16, Instant)>,
    quarantined: HashSet<u16>,
}

impl VlessMuxSidAllocator {
    fn new() -> Self {
        Self {
            next: 0,
            quarantine: VecDeque::new(),
            quarantined: HashSet::new(),
        }
    }

    fn allocate(
        &mut self,
        active: &HashMap<u16, VlessMuxSession>,
        resources: VlessMuxOwnerResourceProfile,
    ) -> Result<u16, String> {
        self.prune(resources, Instant::now());
        for _ in 0..u16::MAX {
            self.next = self.next.wrapping_add(1).max(1);
            if !active.contains_key(&self.next) && !self.quarantined.contains(&self.next) {
                return Ok(self.next);
            }
        }
        Err("VLESS mux Session ID space is saturated".to_owned())
    }

    fn retire(&mut self, sid: u16, resources: VlessMuxOwnerResourceProfile) {
        self.prune(resources, Instant::now());
        if self.quarantined.insert(sid) {
            self.quarantine.push_back((sid, Instant::now()));
        }
        while self.quarantine.len() > resources.sid_quarantine_limit() {
            if let Some((expired, _)) = self.quarantine.pop_front() {
                self.quarantined.remove(&expired);
            }
        }
    }

    fn is_quarantined(&mut self, sid: u16, resources: VlessMuxOwnerResourceProfile) -> bool {
        self.prune(resources, Instant::now());
        self.quarantined.contains(&sid)
    }

    fn prune(&mut self, resources: VlessMuxOwnerResourceProfile, now: Instant) {
        while self.quarantine.front().is_some_and(|(_, retired)| {
            now.saturating_duration_since(*retired) >= resources.sid_quarantine_ttl()
        }) {
            if let Some((sid, _)) = self.quarantine.pop_front() {
                self.quarantined.remove(&sid);
            }
        }
    }
}

#[derive(Default)]
struct VlessMuxResponseHeaderDecoder {
    pending: Vec<u8>,
    done: bool,
}

impl VlessMuxResponseHeaderDecoder {
    fn consume(&mut self, input: &[u8]) -> Result<Vec<u8>, String> {
        if self.done {
            return Ok(input.to_vec());
        }
        self.pending.extend_from_slice(input);
        if self.pending.len() < 2 {
            return Ok(Vec::new());
        }
        if self.pending[0] != VLESS_RESPONSE_VERSION {
            return Err(format!(
                "unexpected VLESS mux response version: {}",
                self.pending[0]
            ));
        }
        let header_len = 2_usize.saturating_add(self.pending[1] as usize);
        if self.pending.len() < header_len {
            return Ok(Vec::new());
        }
        self.done = true;
        Ok(self.pending.split_off(header_len))
    }
}

pub(super) async fn run_vless_mux_physical(
    mut client: VlessMuxPhysicalIo,
    mut commands: mpsc::Receiver<VlessMuxPhysicalCommand>,
    sender: mpsc::Sender<VlessMuxPhysicalCommand>,
    physical: Arc<VlessMuxPhysicalHandle>,
    owner: Arc<VlessMuxGenerationOwner>,
    _key: VlessMuxTransportKey,
    tls_underlay: &'static str,
) {
    let mut sessions = HashMap::<u16, VlessMuxSession>::new();
    let mut pressure = Backpressure::new(owner.resources, Arc::clone(&owner.metrics));
    let mut decoded = Vec::<MuxFrame>::new().into_iter();
    let mut allocator = VlessMuxSidAllocator::new();
    let mut response_header = VlessMuxResponseHeaderDecoder::default();
    let mut decoder = MuxFrameDecoder::default();
    let mut read_buffer = vec![0_u8; owner.resources.frame_bytes().max(1024)];
    let mut terminal_error = None::<String>;
    let relay = async {
        'physical: loop {
            // Do not drop the rest of a coalesced batch when the first SID fills.
            // Open changes this gate immediately without migrating any payloads.
            let mut capacity_deadline = None;
            while sessions.len() != 1 || !pressure.pending() {
                // Leave an over-budget frame in the decoder batch. Commands,
                // cancellation, consumer notifications and the deadline stay live.
                if pressure.pending()
                    && let Some(frame) = decoded.as_slice().first()
                    && matches!(frame.status, SESSION_STATUS_KEEP | SESSION_STATUS_END)
                    && frame.option & OPTION_DATA != 0
                {
                    let sid = u16::from_be_bytes(frame.id);
                    if sessions.contains_key(&sid) {
                        capacity_deadline = pressure.capacity_deadline(sid, frame.payload.len());
                        if capacity_deadline.is_some() {
                            break;
                        }
                    }
                }
                let Some(frame) = decoded.next() else {
                    break;
                };
                if let Err(error) = handle_vless_mux_response_frame(
                    &mut client,
                    frame,
                    &mut sessions,
                    &mut allocator,
                    &mut pressure,
                    &owner,
                )
                .await
                {
                    terminal_error = Some(error);
                    break 'physical;
                }
            }
            let single = sessions.len() == 1;
            let pending = pressure.pending();
            tokio::select! {
                finished = pressure.advance(single, capacity_deadline), if pending => {
                    for (sid, reason) in finished {
                        if let Err(error) = finish_downlink(
                            &mut client, sid, reason, &mut sessions, &mut allocator, &mut pressure, &owner,
                        ).await {
                            terminal_error = Some(error);
                            break 'physical;
                        }
                    }
                }
                command = commands.recv() => {
                    let Some(command) = command else {
                        terminal_error = Some("VLESS mux command channel closed".to_owned());
                        break;
                    };
                    match command {
                        VlessMuxPhysicalCommand::Open(command) => {
                            if let Err(error) = open_vless_mux_session(
                                &mut client,
                                &mut sessions,
                                &mut allocator,
                                &pressure,
                                &sender,
                                &physical,
                                &owner,
                                tls_underlay,
                                command,
                            ).await {
                                terminal_error = Some(error);
                                break;
                            }
                        }
                        VlessMuxPhysicalCommand::Payload { sid, payload } => {
                            if !sessions.contains_key(&sid) {
                                continue;
                            }
                            if let Err(error) = client.write_frame(&payload).await {
                                terminal_error = Some(format!("write VLESS mux logical payload: {error}"));
                                break;
                            }
                        }
                        VlessMuxPhysicalCommand::LocalEnd { sid } => {
                            if let Some(session) = sessions.get(&sid) {
                                // LocalEnd retires BOTH directions in this driver. A plain
                                // End can leave the peer sending an abandoned TCP download.
                                let end = if session.response_started && !session.datagram {
                                    mux_error_frame(sid.to_be_bytes())
                                } else {
                                    mux_end_frame(sid.to_be_bytes())
                                };
                                if let Err(error) = client.write_frame(&end).await
                                {
                                    terminal_error = Some(format!("write VLESS mux logical end: {error}"));
                                    break;
                                }
                                pressure.remove(sid);
                                retire_vless_mux_session(
                                    sid,
                                    &mut sessions,
                                    &mut allocator,
                                    owner.resources,
                                    None,
                                    false,
                                );
                                owner.metrics.cumulative_retirements.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        VlessMuxPhysicalCommand::LogicalFault { sid, error } => {
                            if sessions.contains_key(&sid) {
                                if let Err(write_error) = client
                                    .write_frame(&mux_error_frame(sid.to_be_bytes()))
                                    .await
                                {
                                    terminal_error = Some(format!("write VLESS mux logical error: {write_error}"));
                                    break;
                                }
                                pressure.remove(sid);
                                retire_vless_mux_session(
                                    sid,
                                    &mut sessions,
                                    &mut allocator,
                                    owner.resources,
                                    Some(error),
                                    true,
                                );
                                owner.metrics.cumulative_retirements.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        VlessMuxPhysicalCommand::Close => break,
                    }
                }
                read = client.carrier.read(&mut read_buffer), if (!single || !pending) && capacity_deadline.is_none() => {
                    let read = match read {
                        Ok(0) => {
                            terminal_error = Some("VLESS mux physical closed by peer".to_owned());
                            break;
                        }
                        Ok(read) => read,
                        Err(error) => {
                            terminal_error = Some(format!("read VLESS mux physical: {error}"));
                            break;
                        }
                    };
                    let payload = match response_header.consume(&read_buffer[..read]) {
                        Ok(payload) => payload,
                        Err(error) => {
                            terminal_error = Some(error);
                            break;
                        }
                    };
                    if payload.is_empty() {
                        continue;
                    }
                    let payload = match client.vision.as_mut() {
                        Some(vision) => match vision.unpadder.consume_shared(std::borrow::Cow::Owned(payload)) {
                            Ok(payload) => payload.into_owned(),
                            Err(error) => {
                                terminal_error = Some(error);
                                break;
                            }
                        },
                        None => payload,
                    };
                    let frames = match decoder.push(&payload) {
                        Ok(frames) => frames,
                        Err(error) => {
                            terminal_error = Some(format!("decode VLESS mux response: {error}"));
                            break;
                        }
                    };
                    decoded = frames.into_iter();
                }
            }
        }
    };
    ::lifecycle::run_until_resident_stop(&physical.stop, relay).await;
    drop(pressure);
    physical.accepting.store(false, Ordering::Release);
    commands.close();
    while let Ok(command) = commands.try_recv() {
        if let VlessMuxPhysicalCommand::Open(command) = command {
            let _ = command.response.send(Err(terminal_error
                .clone()
                .unwrap_or_else(|| "VLESS mux physical is closing".to_owned())));
        }
    }
    if let Some(error) = terminal_error.as_ref() {
        owner
            .metrics
            .cumulative_physical_failures
            .fetch_add(1, Ordering::Relaxed);
        fan_out_vless_mux_failure(&mut sessions, &mut allocator, owner.resources, error);
    } else {
        fan_out_vless_mux_failure(
            &mut sessions,
            &mut allocator,
            owner.resources,
            "VLESS mux physical owner closed",
        );
    }
    let _ = ::lifecycle::run_until_resident_stop(&physical.stop, client.carrier.shutdown()).await;
}

#[allow(clippy::too_many_arguments)]
async fn open_vless_mux_session(
    client: &mut VlessMuxPhysicalIo,
    sessions: &mut HashMap<u16, VlessMuxSession>,
    allocator: &mut VlessMuxSidAllocator,
    pressure: &Backpressure,
    sender: &mpsc::Sender<VlessMuxPhysicalCommand>,
    physical: &Arc<VlessMuxPhysicalHandle>,
    owner: &Arc<VlessMuxGenerationOwner>,
    tls_underlay: &'static str,
    command: VlessMuxOpenCommand,
) -> Result<(), String> {
    let datagram = command.first_datagram.is_some();
    let network = if datagram { "udp" } else { "tcp" };
    let metadata = match VMessMetadata::parse(network, &command.target) {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = command
                .response
                .send(Err(format!("build VLESS mux target metadata: {error}")));
            return Ok(());
        }
    };
    let sid = match allocator.allocate(sessions, owner.resources) {
        Ok(sid) => sid,
        Err(error) => {
            let _ = command.response.send(Err(error));
            return Ok(());
        }
    };
    let options = MuxFrameOptions::new(
        sid.to_be_bytes(),
        metadata.hostname(),
        metadata.port(),
        network,
    );
    let frame = match command.first_datagram {
        Some(payload) => mux_new_datagram_frame(&options, &payload),
        None => mux_new_frame(&options),
    };
    let frame = match frame {
        Ok(frame) => frame,
        Err(error) => {
            let _ = command
                .response
                .send(Err(format!("build VLESS mux new frame: {error}")));
            return Ok(());
        }
    };
    if let Err(error) = write_vless_mux_physical_until(
        client,
        &frame,
        "write VLESS mux new frame",
        command.deadline,
    )
    .await
    {
        let _ = command.response.send(Err(error.clone()));
        return Err(error);
    }
    owner
        .metrics
        .cumulative_sid_allocations
        .fetch_add(1, Ordering::Relaxed);
    let (caller, owner_stream) = tokio::io::duplex(owner.resources.logical_buffer_bytes());
    let (owner_read, owner_write) = tokio::io::split(owner_stream);
    let (events, event_receiver) =
        pressure.channel(owner.resources.logical_event_queue_depth().max(1));
    let failure = Arc::new(OnceLock::new());
    let uplink = owner.runtime.spawn(run_vless_mux_uplink(
        owner_read,
        sid,
        sender.clone(),
        owner.resources.frame_bytes(),
        datagram,
    ));
    let downlink = owner.runtime.spawn(run_vless_mux_downlink(
        owner_write,
        event_receiver,
        Arc::clone(&events.wake),
        sid,
        sender.clone(),
        Arc::clone(&failure),
        datagram,
    ));
    sessions.insert(
        sid,
        VlessMuxSession {
            events,
            response_started: false,
            datagram,
            uplink_abort: uplink.abort_handle(),
            downlink_abort: downlink.abort_handle(),
            failure: Arc::clone(&failure),
            _permit: command.permit,
        },
    );
    let lease = VlessMuxLogicalStream {
        stream: caller,
        sid,
        physical_instance_id: physical.instance_id,
        tls_underlay,
        failure,
        eof_observed: false,
    };
    if let Err(lease) = command.response.send(Ok(lease)) {
        drop(lease);
        let _ = client.write_frame(&mux_end_frame(sid.to_be_bytes())).await;
        retire_vless_mux_session(sid, sessions, allocator, owner.resources, None, true);
    }
    Ok(())
}

async fn run_vless_mux_uplink(
    mut stream: ReadHalf<DuplexStream>,
    sid: u16,
    sender: mpsc::Sender<VlessMuxPhysicalCommand>,
    frame_bytes: usize,
    datagram: bool,
) {
    let prefix = ::stream::mux::MUX_DATA_FRAME_HEADER_BYTES;
    loop {
        let mut buffer = PooledBuffer::with_capacity(prefix + frame_bytes.max(1));
        let read = if datagram {
            async {
                let mut length = [0_u8; 2];
                if stream.read(&mut length[..1]).await? == 0 {
                    return Ok(None);
                }
                stream.read_exact(&mut length[1..]).await?;
                let length = usize::from(u16::from_be_bytes(length));
                if length > MUX_MAX_DATAGRAM_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "VLESS mux datagram payload too large",
                    ));
                }
                buffer.resize(prefix + length, 0);
                stream.read_exact(&mut buffer[prefix..]).await?;
                Ok::<_, std::io::Error>(Some(length))
            }
            .await
        } else {
            buffer.resize(prefix + frame_bytes.max(1), 0);
            stream
                .read(&mut buffer[prefix..])
                .await
                .map(|read| (read != 0).then_some(read))
        };
        match read {
            Ok(None) => {
                let _ = sender.send(VlessMuxPhysicalCommand::LocalEnd { sid }).await;
                return;
            }
            Ok(Some(read)) => {
                let header = match ::stream::mux::mux_data_frame_header(sid.to_be_bytes(), read) {
                    Ok(header) => header,
                    Err(error) => {
                        let _ = sender
                            .send(VlessMuxPhysicalCommand::LogicalFault {
                                sid,
                                error: error.to_string(),
                            })
                            .await;
                        return;
                    }
                };
                buffer[..prefix].copy_from_slice(&header);
                buffer.truncate(prefix + read);
                if sender
                    .send(VlessMuxPhysicalCommand::Payload {
                        sid,
                        payload: Bytes::from_owner(buffer),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(error) => {
                let _ = sender
                    .send(VlessMuxPhysicalCommand::LogicalFault {
                        sid,
                        error: format!("read VLESS mux logical uplink: {error}"),
                    })
                    .await;
                return;
            }
        }
    }
}

async fn run_vless_mux_downlink(
    mut stream: WriteHalf<DuplexStream>,
    mut events: mpsc::Receiver<Bytes>,
    wake: Arc<DownlinkWake>,
    sid: u16,
    sender: mpsc::Sender<VlessMuxPhysicalCommand>,
    failure: Arc<OnceLock<String>>,
    datagram: bool,
) {
    while let Some(payload) = events.recv().await {
        wake.consumed();
        let result = async {
            if datagram {
                stream
                    .write_all(&(payload.len() as u16).to_be_bytes())
                    .await?;
            }
            stream.write_all(&payload).await
        }
        .await;
        if let Err(error) = result {
            let message = format!("write VLESS mux logical downlink: {error}");
            let _ = failure.set(message.clone());
            let _ = sender
                .send(VlessMuxPhysicalCommand::LogicalFault {
                    sid,
                    error: message,
                })
                .await;
            return;
        }
    }
    let _ = stream.shutdown().await;
}

async fn handle_vless_mux_response_frame(
    client: &mut VlessMuxPhysicalIo,
    frame: MuxFrame,
    sessions: &mut HashMap<u16, VlessMuxSession>,
    allocator: &mut VlessMuxSidAllocator,
    pressure: &mut Backpressure,
    owner: &Arc<VlessMuxGenerationOwner>,
) -> Result<(), String> {
    let sid = u16::from_be_bytes(frame.id);
    if frame.status == SESSION_STATUS_NEW {
        owner
            .metrics
            .cumulative_server_new_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Err("VLESS mux server sent a forbidden New frame".to_owned());
    }
    // A late XUDP Keep may still carry destination metadata. Once the SID
    // is quarantined its original session is no longer present for validation.
    let session = sessions.get_mut(&sid);
    if session.is_none()
        && matches!(frame.status, SESSION_STATUS_END | SESSION_STATUS_KEEP)
        && allocator.is_quarantined(sid, owner.resources)
    {
        owner
            .metrics
            .cumulative_late_sid_frames
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let datagram = session.as_ref().is_some_and(|session| session.datagram);
    if frame.metadata.len() != 4
        && !(datagram && frame.status == SESSION_STATUS_KEEP && frame.metadata.get(4) == Some(&2))
    {
        return Err(format!(
            "VLESS mux non-New metadata length is {}, expected 4",
            frame.metadata.len()
        ));
    }
    if frame.status == SESSION_STATUS_KEEPALIVE {
        return Ok(());
    }
    let end = frame.status == SESSION_STATUS_END;
    if !end && frame.status != SESSION_STATUS_KEEP {
        return Err(format!(
            "unsupported VLESS mux response status: {}",
            frame.status
        ));
    }
    let Some(session) = session else {
        owner
            .metrics
            .cumulative_unknown_sid_frames
            .fetch_add(1, Ordering::Relaxed);
        client
            .write_frame(&mux_error_frame(frame.id))
            .await
            .map_err(|error| format!("reject unknown VLESS mux Session ID: {error}"))?;
        return Ok(());
    };
    if frame.option & OPTION_DATA != 0 && (datagram || !frame.payload.is_empty()) {
        if !session.response_started {
            session.response_started = true;
        }
        match pressure.deliver(sid, &session.events, frame.payload) {
            Ok(None) => {}
            Err(reason) => {
                return finish_downlink(client, sid, reason, sessions, allocator, pressure, owner)
                    .await;
            }
            Ok(Some(bytes)) => {
                while let Some(victim) = pressure.victim(sid, bytes.len()) {
                    finish_downlink(
                        client,
                        victim,
                        Finish::Slow,
                        sessions,
                        allocator,
                        pressure,
                        owner,
                    )
                    .await?;
                    if victim == sid {
                        return Ok(());
                    }
                }
                if let Some(session) = sessions.get(&sid) {
                    pressure.stage(sid, &session.events, bytes, sessions.len() == 1);
                }
            }
        }
    }
    if end && let Some(reason) = pressure.end(sid) {
        finish_downlink(client, sid, reason, sessions, allocator, pressure, owner).await?;
    }
    Ok(())
}

async fn finish_downlink(
    client: &mut VlessMuxPhysicalIo,
    sid: u16,
    reason: Finish,
    sessions: &mut HashMap<u16, VlessMuxSession>,
    allocator: &mut VlessMuxSidAllocator,
    pressure: &mut Backpressure,
    owner: &VlessMuxGenerationOwner,
) -> Result<(), String> {
    let error = match reason {
        Finish::End => None,
        Finish::Closed => {
            owner.metrics.queue_closed.fetch_add(1, Ordering::Relaxed);
            Some("VLESS mux logical response queue closed".to_owned())
        }
        Finish::Slow => {
            owner
                .metrics
                .cumulative_slow_retirements
                .fetch_add(1, Ordering::Relaxed);
            Some("VLESS mux logical stream exceeded shared backpressure limits".to_owned())
        }
    };
    pressure.remove(sid);
    retire_vless_mux_session(
        sid,
        sessions,
        allocator,
        owner.resources,
        error,
        reason != Finish::End,
    );
    owner
        .metrics
        .cumulative_retirements
        .fetch_add(1, Ordering::Relaxed);
    if reason != Finish::End {
        owner
            .metrics
            .cumulative_logical_queue_rejections
            .fetch_add(1, Ordering::Relaxed);
        client
            .write_frame(&mux_error_frame(sid.to_be_bytes()))
            .await
            .map_err(|error| format!("retire VLESS mux logical stream: {error}"))?;
    }
    Ok(())
}

fn retire_vless_mux_session(
    sid: u16,
    sessions: &mut HashMap<u16, VlessMuxSession>,
    allocator: &mut VlessMuxSidAllocator,
    resources: VlessMuxOwnerResourceProfile,
    error: Option<String>,
    abort_downlink: bool,
) {
    let Some(session) = sessions.remove(&sid) else {
        return;
    };
    allocator.retire(sid, resources);
    if let Some(error) = error {
        let _ = session.failure.set(error);
    }
    session.uplink_abort.abort();
    if abort_downlink {
        session.downlink_abort.abort();
    }
    // Dropping the last sender delivers EOF after every accepted payload.
}

fn fan_out_vless_mux_failure(
    sessions: &mut HashMap<u16, VlessMuxSession>,
    allocator: &mut VlessMuxSidAllocator,
    resources: VlessMuxOwnerResourceProfile,
    error: &str,
) {
    let sids = sessions.keys().copied().collect::<Vec<_>>();
    for sid in sids {
        retire_vless_mux_session(
            sid,
            sessions,
            allocator,
            resources,
            Some(error.to_owned()),
            true,
        );
    }
}

async fn write_vless_mux_physical_until(
    client: &mut VlessMuxPhysicalIo,
    payload: &[u8],
    label: &str,
    deadline: AbsoluteDeadline,
) -> Result<(), String> {
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| format!("{label}: absolute deadline elapsed"))?;
    time::timeout(remaining, client.write_frame(payload))
        .await
        .map_err(|_| format!("{label}: absolute deadline elapsed"))?
        .map_err(|error| format!("{label}: {error}"))
}

#[cfg(test)]
#[path = "../../tests/unit/vless_mux_owner/session.rs"]
mod tests;
