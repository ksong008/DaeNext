use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use sha2::Digest;
use smallvec::SmallVec;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::*;

mod shard;
use shard::DirectProgress;
pub use shard::UdpDirectFlow;

const UDP_DIRECT_OUTBOUND: &str = "direct";
const UDP_DIRECT_HANDLER: &str = "direct-udp";
const UDP_DIRECT_POLICY: &str = "fixed";
const UDP_DIRECT_PROTOCOL: &str = "direct";
const UDP_DIRECT_SESSION_EXECUTOR: &str = "tokio-direct-udp";
const UDP_DIRECT_UNDERLAY_REUSE: &str = "udp-socket-reused";
const UDP_DIRECT_RESPONSE_CAPACITY: usize = 64 * 1024;
const UDP_DIRECT_RESPONSE_DRAIN_BUDGET: usize = 16;

#[derive(Clone, Debug)]
pub struct UdpDirectSessionKey {
    peer: SocketAddr,
    original_destination: SocketAddr,
    mark: u32,
    hash: u64,
}

impl UdpDirectSessionKey {
    pub fn new(peer: SocketAddr, original_destination: SocketAddr, mark: u32) -> Self {
        Self {
            peer,
            original_destination,
            mark,
            hash: super::session_key::stable_udp_session_hash(&(peer, original_destination, mark)),
        }
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn original_destination(&self) -> SocketAddr {
        self.original_destination
    }

    pub fn mark(&self) -> u32 {
        self.mark
    }

    pub fn idle_timeout(&self, session_idle_timeout: Duration) -> Duration {
        if self.original_destination.port() == RESIDENT_DNS_DEFAULT_PORT {
            RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT
        } else {
            session_idle_timeout
        }
    }

    pub fn to_value(&self) -> serde_json::Value {
        let source_display = resident_socket_addr_display(self.peer);
        let destination_display = resident_socket_addr_display(self.original_destination);
        let session_hash = direct_session_hash(self.peer, self.original_destination, self.mark);
        json!({
            "schemaVersion": 1,
            "manager": "resident-udp-session-manager",
            "outbound": UDP_DIRECT_OUTBOUND,
            "peer": source_display,
            "originalDestination": destination_display,
            "sourceDisplay": source_display,
            "destinationDisplay": destination_display,
            "packetSemantics": UdpPacketSemantics::Direct.as_str(),
            "sessionHash": session_hash,
            "limitSource": "resident-udp-session-limit",
            "directMark": self.mark,
            "sourceContract": ResidentUdpSourceContract::direct().json(),
            "sessionIdentity": {
                "schemaVersion": 1,
                "outbound": UDP_DIRECT_OUTBOUND,
                "sourceDisplay": source_display,
                "destinationDisplay": destination_display,
                "packetSemantics": UdpPacketSemantics::Direct.as_str(),
                "sessionHash": session_hash,
            },
        })
    }
}

impl PartialEq for UdpDirectSessionKey {
    fn eq(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.original_destination == other.original_destination
            && self.mark == other.mark
    }
}

impl Eq for UdpDirectSessionKey {}

impl Hash for UdpDirectSessionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

pub type ManagedDirectUdpPacket = ManagedUdpPacket;

pub struct UdpDirectSessionEntry {
    pub sender: mpsc::Sender<ManagedDirectUdpPacket>,
    pub handle: JoinHandle<()>,
}

pub type UdpDirectSessionActorContext = Arc<UdpSessionSharedContext>;

pub fn spawn_udp_direct_session_actor(
    key: UdpDirectSessionKey,
    actor_id: u64,
    context: UdpDirectSessionActorContext,
    receiver: mpsc::Receiver<ManagedDirectUdpPacket>,
    cleanup_tx: impl Into<UdpSessionCleanupSender<UdpDirectSessionKey>>,
) -> JoinHandle<()> {
    let cleanup = UdpSessionCleanupGuard::new(
        key.clone(),
        actor_id,
        cleanup_tx.into(),
        Arc::clone(&context.metrics),
    );
    tokio::spawn(async move {
        let _cleanup = cleanup;
        drive_direct_session(key, context, receiver, None).await;
    })
}

async fn drive_direct_session(
    key: UdpDirectSessionKey,
    context: UdpDirectSessionActorContext,
    mut receiver: mpsc::Receiver<ManagedDirectUdpPacket>,
    progress: Option<Arc<DirectProgress>>,
) {
    let _guard = UdpManagedSessionGuard::new(
        Arc::clone(&context.active_sessions),
        Arc::clone(&context.metrics),
    );
    session_event::append(
        &context.event_file,
        &context.event_lock,
        session_event::Identity::Direct(key.clone()),
        None,
    );

    let mut packets = 0_u64;
    let mut stop_reason = "queue-closed".to_owned();
    let mut session: Option<DirectUdpSession> = None;
    let idle_timeout = key.idle_timeout(context.session_idle_timeout);
    let mut last_activity = time::Instant::now();
    let idle_timer = time::sleep(idle_timeout);
    tokio::pin!(idle_timer);
    let mut stop_listener = context.actor_stop.listener();
    let mut idle_retiring = false;
    'session: loop {
        if let Some(state) = &progress {
            last_activity = state.observe(last_activity, idle_timeout, &mut receiver);
            idle_retiring =
                receiver.is_closed() && time::Instant::now() >= last_activity + idle_timeout;
        } else if !idle_retiring
            && time::Instant::now() >= last_activity + idle_timeout
            && receiver.is_empty()
        {
            receiver.close();
            idle_retiring = true;
        }
        if !idle_retiring {
            idle_timer.as_mut().reset(last_activity + idle_timeout);
        }
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => {
                stop_reason = "generation-stop".to_owned();
                break;
            }
            maybe_managed = receiver.recv() => {
                let mut managed = match maybe_managed {
                    Some(managed) => managed,
                    None => {
                        if idle_retiring { stop_reason = "idle-timeout".to_owned(); }
                        break;
                    }
                };
                if let Some(work) = managed.work.as_mut() {
                    work.transition(ResidentUdpWorkStage::Processing);
                }
                last_activity = time::Instant::now();
                packets += 1;
                if session.is_none() {
                    let opened = tokio::select! {
                        biased;
                        _ = stop_listener.cancelled() => {
                            stop_reason = "generation-stop".to_owned();
                            break 'session;
                        }
                        opened = DirectUdpSession::open(key.original_destination(), key.mark()) => opened,
                    };
                    match opened {
                        Ok(opened) => session = Some(opened),
                        Err(err) => {
                            if let Some(state) = &progress {state.complete(None,1);}
                            append_udp_direct_exchange_failed(
                                &context,
                                &key,
                                key.original_destination(),
                                managed.payload.len(),
                                Some(managed.dscp),
                                err,
                            );
                            continue;
                        }
                    }
                }
                let batch = context.collect_outbound_batch(managed, &mut receiver);
                packets += batch.len().saturating_sub(1) as u64;
                let mut batch: SmallVec<[_; 1]> = batch.into_iter().map(|mut packet| {
                    let mut work = packet.work.take();
                    if let Some(work) = work.as_mut() { work.transition(ResidentUdpWorkStage::Processing); }
                    let queued = super::session_actor::UdpQueuedPacketGuard::new(&context.metrics, packet.payload.len());
                    (packet, work, queued)
                }).collect();
                let Some(session_ref) = session.as_ref() else { stop_reason = "direct-session-missing".to_owned(); break 'session; };
                let send_results = tokio::select! {
                    biased;
                    _ = stop_listener.cancelled() => { stop_reason = "generation-stop".to_owned(); break 'session; }
                    result = time::timeout(RESIDENT_UDP_RESPONSE_TIMEOUT, session_ref.send_batch(&mut batch, |entry| UdpSendMessage {
                        payload: &entry.0.payload, peer: Some(key.original_destination())
                    })) => result,
                };
                let timed_out = send_results.is_err();
                let send_results = send_results.unwrap_or_else(|_| (0..batch.len()).map(|_| Err("direct UDP batch send timed out".to_owned())).collect());
                if !timed_out && let Some(state) = &progress {
                    state.complete(Some(&session_ref.socket), batch.len());
                }
                for ((managed, _work, mut queued), result) in batch.into_iter().zip(send_results) {
                    match result {
                        Ok(()) => context.metrics.add_upload(managed.payload.len()),
                        Err(error) => append_udp_direct_exchange_failed(&context, &key, key.original_destination(),
                            managed.payload.len(), Some(managed.dscp), error),
                    }
                    queued.complete();
                }
                if timed_out { stop_reason = "execute-timeout".to_owned(); break 'session; }
                if let Some(session) = session.as_mut() {
                    let drain = drain_direct_udp_session_responses(&key, &context, session, &mut last_activity);
                    tokio::select! {
                        biased;
                        _ = stop_listener.cancelled() => {
                            stop_reason = "generation-stop".to_owned();
                            break 'session;
                        }
                        result = drain => if let Err(err) = result {
                            stop_reason = err;
                            break 'session;
                        }
                    }
                }
            }
            readiness = wait_direct_udp_session_response(session.as_ref()), if session.is_some() => {
                if let Err(err) = readiness {
                    stop_reason = err;
                    break;
                }
                if let Some(session) = session.as_mut() {
                    let drain = drain_direct_udp_session_responses(&key, &context, session, &mut last_activity);
                    tokio::select! {
                        biased;
                        _ = stop_listener.cancelled() => {
                            stop_reason = "generation-stop".to_owned();
                            break 'session;
                        }
                        result = drain => if let Err(err) = result {
                            stop_reason = err;
                            break 'session;
                        }
                    }
                }
            }
            _ = &mut idle_timer, if !idle_retiring => {}
            _ = wait_direct_udp_response_buffer_reclaim(
                session.as_ref(),
                context.response_buffer_idle_timeout,
            ), if session.as_ref().is_some_and(DirectUdpSession::has_response_buffer) => {
                if let Some(session) = session.as_mut() {
                    session.reclaim_response_buffer_if_idle(
                        time::Instant::now(),
                        context.response_buffer_idle_timeout,
                    );
                }
            }
        }
        if progress.is_some() {
            // Yield to the owner after one send batch or bounded response drain.
            tokio::task::yield_now().await;
        }
    }

    if let Some(state) = &progress {
        packets += state.seal(&mut receiver);
    }
    let queued_dropped = super::session_actor::finish_udp_actor_queue(
        &mut receiver,
        &context.metrics,
        |packet| packet.payload.len(),
        async {},
    )
    .await;
    session_event::append(
        &context.event_file,
        &context.event_lock,
        session_event::Identity::Direct(key),
        Some(session_event::End {
            reason: stop_reason,
            packets,
            queued_dropped,
        }),
    );
}

async fn wait_direct_udp_session_response(
    session: Option<&DirectUdpSession>,
) -> Result<(), String> {
    match session {
        Some(session) => session.wait_readable().await,
        None => std::future::pending().await,
    }
}

async fn wait_direct_udp_response_buffer_reclaim(
    session: Option<&DirectUdpSession>,
    idle_timeout: Duration,
) {
    let Some(deadline) =
        session.and_then(|session| session.response_buffer_reclaim_deadline(idle_timeout))
    else {
        return std::future::pending().await;
    };
    time::sleep_until(deadline).await;
}

async fn drain_direct_udp_session_responses(
    key: &UdpDirectSessionKey,
    context: &UdpDirectSessionActorContext,
    session: &mut DirectUdpSession,
    last_activity: &mut time::Instant,
) -> Result<(), String> {
    let mut bytes = 0;
    for _ in 0..UDP_DIRECT_RESPONSE_DRAIN_BUDGET {
        if bytes >= 128 * 1024 {
            break;
        }
        let Some((upstream_peer, response)) = session.try_recv_response()? else {
            return Ok(());
        };
        let _work = ResidentUdpWorkGuard::new(
            Arc::clone(&context.metrics),
            ResidentUdpWorkStage::Processing,
        );
        context.metrics.udp_response_received();
        let fixed_target =
            validate_direct_udp_response(key.original_destination(), upstream_peer, response);
        let response_len = fixed_target.payload_len();
        bytes += response_len;
        let validation = fixed_target.validation();
        match validation {
            UdpFixedTargetValidation::Validated => context.metrics.udp_response_validated(),
            UdpFixedTargetValidation::CompatibilityUnverified => {
                context.metrics.udp_response_compatibility_unverified()
            }
            UdpFixedTargetValidation::Dropped(_) => {
                context.metrics.udp_response_dropped(response_len);
            }
        }
        if matches!(validation, UdpFixedTargetValidation::Dropped(_)) {
            session.recycle_response_buffer(fixed_target.into_buffer());
            continue;
        }
        let Some(response) = fixed_target.into_payload().ok() else {
            continue;
        };
        *last_activity = time::Instant::now();
        match context
            .udp_reply
            .send_reclaimable(key.original_destination(), key.peer(), response)
            .await
        {
            Ok(response_buffer) => {
                session.recycle_response_buffer(response_buffer);
                context.metrics.add_download(response_len);
                append_udp_direct_packet_finished(context, key, upstream_peer, response_len);
            }
            Err(err) => {
                if err.should_log() {
                    append_event_with_metadata(
                        &context.event_file,
                        &context.event_lock,
                        ResidentEventMetadata::new(ResidentEventKind::UdpReplyFailed),
                        || {
                            json!({
                                "event": ResidentEventKind::UdpReplyFailed.name(),
                                "peer": resident_socket_addr_display(key.peer()),
                                "original_dst": resident_socket_addr_display(key.original_destination()),
                                "upstream_peer": resident_socket_addr_display(upstream_peer),
                                "error": err.to_string(),
                            })
                        },
                    );
                }
                return Err(format!("direct-reply-failed: {err}"));
            }
        }
    }
    Ok(())
}

fn validate_direct_udp_response(
    expected_target: SocketAddr,
    upstream_peer: SocketAddr,
    payload: Vec<u8>,
) -> UdpFixedTargetPayload {
    let mut response = UdpExchangeResult::new(payload, "direct-udp")
        .with_decoded_response_identity(Some(upstream_peer), None);
    response.take_fixed_target_payload(UdpFixedTargetExpectation::decoded_source(expected_target))
}

struct DirectUdpSession {
    socket: Arc<tokio::net::UdpSocket>,
    response_buf: Vec<u8>,
    response_buffer_last_used: Option<time::Instant>,
}

impl DirectUdpSession {
    async fn open(target: SocketAddr, mark: u32) -> Result<Self, String> {
        let bind = udp_unspecified_bind_addr_for_remote(target);
        let socket =
            UdpSocket::bind(bind).map_err(|err| format!("bind direct UDP socket: {err}"))?;
        if mark != 0 {
            set_socket_mark(socket.as_raw_fd(), mark)
                .map_err(|err| format!("set direct UDP SO_MARK {mark}: {err}"))?;
        }
        socket
            .set_nonblocking(true)
            .map_err(|err| format!("set direct UDP socket nonblocking: {err}"))?;
        let socket = tokio::net::UdpSocket::from_std(socket)
            .map_err(|err| format!("adopt direct UDP socket into tokio: {err}"))?;
        Ok(Self {
            socket: Arc::new(socket),
            response_buf: Vec::new(),
            response_buffer_last_used: None,
        })
    }

    async fn send_batch<T>(
        &self,
        batch: &mut [T],
        get: impl Fn(&T) -> UdpSendMessage<'_> + Copy,
    ) -> SmallVec<[Result<(), String>; 1]> {
        let count = batch.len();
        let mut results = SmallVec::with_capacity(count);
        while results.len() < count {
            let start = results.len();
            if count - start == 1 || cfg!(feature = "test-scalar-udp-send") {
                results.push(self.send_datagram(&get(&batch[start])).await);
                continue;
            }
            // UdpPayload can own a Send-only admission guard. Retain an
            // exclusive borrow and project the payload inside the synchronous call.
            let suffix = &mut batch[start..];
            match self
                .socket
                .async_io(tokio::io::Interest::WRITABLE, move || {
                    try_sendmmsg_by(self.socket.as_raw_fd(), suffix.len(), |i| get(&suffix[i]))
                })
                .await
            {
                Ok(sent) if sent > 0 => results.extend((0..sent).map(|_| Ok(()))),
                _ => {
                    // Isolate an invalid datagram without replaying a prefix
                    // already accepted by the kernel.
                    results.push(self.send_datagram(&get(&batch[start])).await);
                }
            }
        }
        results
    }

    async fn send_datagram(&self, datagram: &UdpSendMessage<'_>) -> Result<(), String> {
        let peer = datagram
            .peer
            .ok_or_else(|| "direct UDP target missing".to_owned())?;
        self.socket
            .send_to(datagram.payload, peer)
            .await
            .map(|_| ())
            .map_err(|error| format!("send direct UDP datagram: {error}"))
    }

    async fn wait_readable(&self) -> Result<(), String> {
        self.socket
            .readable()
            .await
            .map_err(|err| format!("await direct UDP response readiness: {err}"))
    }

    fn try_recv_response(&mut self) -> Result<Option<(SocketAddr, Vec<u8>)>, String> {
        let mut response_buf = std::mem::take(&mut self.response_buf);
        response_buf.clear();
        // Keep room for a whole datagram without initializing unused bytes.
        response_buf.reserve_exact(UDP_DIRECT_RESPONSE_CAPACITY);
        self.response_buffer_last_used = Some(time::Instant::now());
        match self.socket.try_recv_buf_from(&mut response_buf) {
            Ok((_, peer)) => Ok(Some((peer, response_buf))),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                self.response_buf = response_buf;
                Ok(None)
            }
            Err(err) => {
                self.response_buf = response_buf;
                Err(format!("receive direct UDP datagram: {err}"))
            }
        }
    }

    fn recycle_response_buffer(&mut self, mut response_buf: Vec<u8>) {
        response_buf.clear();
        if response_buf.capacity() > self.response_buf.capacity() {
            self.response_buf = response_buf;
        }
    }

    fn has_response_buffer(&self) -> bool {
        self.response_buf.capacity() != 0
    }

    fn response_buffer_reclaim_deadline(&self, idle_timeout: Duration) -> Option<time::Instant> {
        self.response_buffer_last_used
            .and_then(|last_used| last_used.checked_add(idle_timeout))
    }

    fn reclaim_response_buffer_if_idle(
        &mut self,
        now: time::Instant,
        idle_timeout: Duration,
    ) -> bool {
        let Some(deadline) = self.response_buffer_reclaim_deadline(idle_timeout) else {
            return false;
        };
        if now < deadline {
            return false;
        }
        self.response_buf = Vec::new();
        self.response_buffer_last_used = None;
        true
    }
}

fn append_udp_direct_packet_finished(
    context: &UdpDirectSessionActorContext,
    key: &UdpDirectSessionKey,
    upstream_peer: SocketAddr,
    response_len: usize,
) {
    append_event_with_metadata(
        &context.event_file,
        &context.event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpPacketFinished).with_route_log_context(),
        || {
            json!({
                "event": ResidentEventKind::UdpPacketFinished.name(),
                "peer": resident_socket_addr_display(key.peer()),
                "original_dst": resident_socket_addr_display(key.original_destination()),
                "upstream_peer": resident_socket_addr_display(upstream_peer),
                "outbound_kind": UDP_DIRECT_OUTBOUND,
                "network": resident_udp_network_name(key.original_destination()),
                "outbound": UDP_DIRECT_OUTBOUND,
                "policy": UDP_DIRECT_POLICY,
                "dialer": UDP_DIRECT_OUTBOUND,
                "ip": resident_socket_addr_display(key.original_destination()),
                "protocol": UDP_DIRECT_PROTOCOL,
                "handler": UDP_DIRECT_HANDLER,
                "request_len": 0,
                "response_len": response_len,
                "reply_forwarded": true,
                "sessionExecutor": UDP_DIRECT_SESSION_EXECUTOR,
                "underlayReuse": UDP_DIRECT_UNDERLAY_REUSE,
                "packetSession": key.to_value(),
            })
        },
    );
}

fn append_udp_direct_exchange_failed(
    context: &UdpDirectSessionActorContext,
    key: &UdpDirectSessionKey,
    original_dst: SocketAddr,
    request_len: usize,
    dscp: Option<u8>,
    err: String,
) {
    append_event_with_metadata(
        &context.event_file,
        &context.event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpExchangeFailed),
        || {
            let mut event = json!({
                "event": ResidentEventKind::UdpExchangeFailed.name(),
                "peer": resident_socket_addr_display(key.peer()),
                "original_dst": resident_socket_addr_display(original_dst),
                "outbound_kind": UDP_DIRECT_OUTBOUND,
                "network": resident_udp_network_name(original_dst),
                "outbound": UDP_DIRECT_OUTBOUND,
                "policy": UDP_DIRECT_POLICY,
                "dialer": UDP_DIRECT_OUTBOUND,
                "ip": resident_socket_addr_display(original_dst),
                "protocol": UDP_DIRECT_PROTOCOL,
                "handler": UDP_DIRECT_HANDLER,
                "request_len": request_len,
                "error": err,
                "packetSession": key.to_value(),
            });
            if let Some(dscp) = dscp {
                event["dscp"] = json!(dscp);
            }
            event
        },
    );
}

fn udp_unspecified_bind_addr_for_remote(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn direct_session_hash(peer: SocketAddr, original_dst: SocketAddr, mark: u32) -> String {
    let mut hasher = sha2::Sha256::new();
    update_direct_hash_part(&mut hasher, "udp-direct-session");
    update_direct_hash_part(&mut hasher, &peer.to_string());
    update_direct_hash_part(&mut hasher, &original_dst.to_string());
    update_direct_hash_part(&mut hasher, &mark.to_string());
    let digest = hasher.finalize();
    let mut out = String::with_capacity("sha256:".len() + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn update_direct_hash_part(hasher: &mut sha2::Sha256, part: &str) {
    use sha2::Digest;
    hasher.update((part.len() as u64).to_be_bytes());
    hasher.update(part.as_bytes());
}

#[cfg(test)]
#[path = "../../tests/unit/udp/direct_session.rs"]
mod tests;
