// DNS listener tasks keep bind sockets, routing, shutdown, and metrics handles explicit.
#![allow(clippy::too_many_arguments)]

use std::collections::BTreeSet;
use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket};
use std::os::fd::AsRawFd;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{
    TcpListener as TokioTcpListener, TcpStream as TokioTcpStream, UdpSocket as TokioUdpSocket,
};
use tokio::sync::Semaphore;
use tokio::time;

use super::dns::{
    DNS_MAX_UDP_MESSAGE_SIZE, ResidentDnsPlan, ResidentDnsTraceSummary, ResidentDnsTransportTrace,
    build_dns_server_failure_response,
};
#[cfg(test)]
use super::dns::{
    DNS_TRANSPORT_OUTCOME_SUCCESS, DNS_TRANSPORT_ROUTE_DIRECT, DNS_TRANSPORT_TARGET_FAMILY_IPV4,
    DNS_TRANSPORT_TARGET_FAMILY_IPV6, build_resident_dns_plan_with_refresh_interval,
};
use super::events::{ResidentEventKind, ResidentEventMetadata, append_event_with_metadata};
use super::*;

mod tcp;
mod tcp_admission;
mod transparent;
pub(crate) use transparent::{TransparentDnsLog, TransparentResolver};
mod udp_dispatcher;

use tcp::run_resident_dns_tcp_bind_listener_async;
use tcp_admission::{ResidentDnsTcpBindAdmission, accept_resident_dns_tcp_bind_connection_async};
use udp_dispatcher::{ResidentDnsUdpBindDispatcher, ResidentDnsUdpBindJob};
const DNS_BIND_READ_LIMIT: usize = DNS_MAX_UDP_MESSAGE_SIZE;
const DNS_BIND_TCP_IO_TIMEOUT: std::time::Duration = RESIDENT_UDP_RESPONSE_TIMEOUT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ResidentDnsBindEndpoint {
    udp: bool,
    tcp: bool,
    addr: SocketAddr,
}

impl ResidentDnsBindEndpoint {
    const fn network(self) -> &'static str {
        match (self.tcp, self.udp) {
            (true, true) => "tcp+udp",
            (true, false) => "tcp",
            (false, true) => "udp",
            (false, false) => "none",
        }
    }
}

pub(super) struct ResidentDnsBindListener {
    udp_socket: Option<UdpSocket>,
    tcp_listener: Option<StdTcpListener>,
    configured: String,
    endpoint: ResidentDnsBindEndpoint,
    udp_local_addr: Option<SocketAddr>,
    tcp_local_addr: Option<SocketAddr>,
    tcp_listen_backlog: Option<usize>,
    resources: ResidentDnsResourceProfile,
}

impl ResidentDnsBindListener {
    pub(super) fn report(&self) -> Value {
        json!({
            "enabled": true,
            "network": self.endpoint.network(),
            "configured": self.configured,
            "udp_local_addr": self.udp_local_addr.map(|addr| addr.to_string()),
            "tcp_local_addr": self.tcp_local_addr.map(|addr| addr.to_string()),
            "tcp_listen_backlog": self.tcp_listen_backlog,
            "status": "pass",
        })
    }
}

pub(super) fn disabled_dns_bind_listener_report() -> Value {
    json!({
        "enabled": false,
        "network": "none",
        "status": "disabled",
        "reason": "dns.bind is empty",
    })
}

pub(super) fn prepare_resident_dns_bind_listener(
    bind: &str,
    resources: ResidentDnsResourceProfile,
) -> Result<Option<ResidentDnsBindListener>, String> {
    let Some(endpoint) = parse_resident_dns_bind_endpoint(bind)? else {
        return Ok(None);
    };
    let udp_socket = if endpoint.udp {
        let socket = UdpSocket::bind(endpoint.addr)
            .map_err(|err| format!("bind resident DNS UDP listener {}: {err}", endpoint.addr))?;
        socket
            .set_nonblocking(true)
            .map_err(|err| format!("set resident DNS UDP listener nonblocking: {err}"))?;
        Some(socket)
    } else {
        None
    };
    let tcp_listener = if endpoint.tcp {
        let listener = StdTcpListener::bind(endpoint.addr)
            .map_err(|err| format!("bind resident DNS TCP listener {}: {err}", endpoint.addr))?;
        set_resident_dns_tcp_listener_backlog(&listener, resources.bind_tcp_listen_backlog())?;
        listener
            .set_nonblocking(true)
            .map_err(|err| format!("set resident DNS TCP listener nonblocking: {err}"))?;
        Some(listener)
    } else {
        None
    };
    let udp_local_addr = udp_socket
        .as_ref()
        .map(UdpSocket::local_addr)
        .transpose()
        .map_err(|err| format!("read resident DNS UDP listener local addr: {err}"))?;
    let tcp_local_addr = tcp_listener
        .as_ref()
        .map(StdTcpListener::local_addr)
        .transpose()
        .map_err(|err| format!("read resident DNS TCP listener local addr: {err}"))?;
    Ok(Some(ResidentDnsBindListener {
        udp_socket,
        tcp_listener,
        configured: bind.trim().to_owned(),
        endpoint,
        udp_local_addr,
        tcp_local_addr,
        tcp_listen_backlog: endpoint.tcp.then(|| resources.bind_tcp_listen_backlog()),
        resources,
    }))
}

fn set_resident_dns_tcp_listener_backlog(
    listener: &StdTcpListener,
    requested: usize,
) -> Result<(), String> {
    let backlog = i32::try_from(requested)
        .map_err(|_| format!("resident DNS TCP listen backlog exceeds i32: {requested}"))?;
    // SAFETY: the listener owns a valid listening socket for the duration of the call;
    // listen does not take ownership of the descriptor. Linux permits updating the
    // backlog of an existing listening socket, and still caps it by net.core.somaxconn.
    let status = unsafe { libc::listen(listener.as_raw_fd(), backlog) };
    if status < 0 {
        return Err(format!(
            "set resident DNS TCP listen backlog to {requested}: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub(super) async fn run_resident_dns_bind_listener_async(
    mut listener: ResidentDnsBindListener,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    executor_worker_threads: usize,
) {
    let active_generation = coordinator.active_generation_slot();
    let configured = listener.configured.clone();
    let resources = listener.resources;
    let mut tasks = tokio::task::JoinSet::new();
    use ::lifecycle::events::EventContext;
    let mut start_failure = None;
    if let Some(socket) = listener.udp_socket.take() {
        if let Some(local_addr) = listener.udp_local_addr {
            match TokioUdpSocket::from_std(socket) {
                Ok(socket) => {
                    tasks.spawn(run_resident_dns_udp_bind_listener_async(
                        socket,
                        configured.clone(),
                        local_addr,
                        active_generation.clone(),
                        Arc::clone(&stop),
                        event_file.clone(),
                        Arc::clone(&event_lock),
                        resources,
                        executor_worker_threads,
                    ));
                }
                Err(_) => start_failure = Some("udp"),
            }
        } else {
            start_failure = Some("udp");
        }
    }
    if let Some(tcp_listener) = listener.tcp_listener.take() {
        if let Some(local_addr) = listener.tcp_local_addr {
            match TokioTcpListener::from_std(tcp_listener) {
                Ok(tcp_listener) => {
                    tasks.spawn(run_resident_dns_tcp_bind_listener_async(
                        tcp_listener,
                        configured.clone(),
                        local_addr,
                        coordinator,
                        Arc::clone(&stop),
                        event_file.clone(),
                        Arc::clone(&event_lock),
                        resources,
                    ));
                }
                Err(_) => start_failure = Some("tcp"),
            }
        } else {
            start_failure = Some("tcp");
        }
    }
    if tasks.is_empty() || start_failure.is_some() {
        let ctx = if tasks.is_empty() {
            EventContext::ServiceLost
        } else {
            EventContext::Alternative
        };
        append_event_with_metadata(
            &event_file,
            &event_lock,
            ResidentEventMetadata::new(ResidentEventKind::DnsBindListenerStartFailed)
                .with_context(ctx),
            || json!({"event":"dns_bind_listener_start_failed","configured":configured,"network":if tasks.is_empty(){"all"}else{start_failure.unwrap_or("unknown")},"available":tasks.len()}),
        );
        if tasks.is_empty() {
            return;
        }
    }
    let mut stop_listener = stop.listener();
    let mut completed_joined = 0_usize;
    let mut completed_cancelled = 0_usize;
    let mut completed_panicked = 0_usize;
    while !tasks.is_empty() && !stop.load(Ordering::Relaxed) {
        tokio::select! {
            _ = stop_listener.cancelled() => break,
            result = tasks.join_next() => {
                let Some(result) = result else {
                    break;
                };
                completed_joined = completed_joined.saturating_add(1);
                let planned=stop.load(Ordering::Relaxed);
                if let Err(error) = &result {
                    completed_cancelled+=usize::from(error.is_cancelled());
                    completed_panicked+=usize::from(error.is_panic());
                }
                if !planned || result.is_err(){
                    let ctx=if planned{EventContext::PlannedStop}else if tasks.is_empty(){EventContext::ServiceLost}else{EventContext::Alternative};
                    append_event_with_metadata(&event_file,&event_lock,ResidentEventMetadata::new(ResidentEventKind::DnsBindListenerTaskFailed).with_context(ctx),
                     ||json!({"event":"dns_bind_listener_task_failed","cancelled":result.as_ref().is_err_and(|e|e.is_cancelled()),"panicked":result.as_ref().is_err_and(|e|e.is_panic()),"available":tasks.len()}));
                }
            }
        }
    }
    let shutdown =
        shutdown_resident_task_set(&mut tasks, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE).await;
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "dns_bind_runtime_stopped",
            "tasksJoined": completed_joined.saturating_add(shutdown.joined),
            "tasksCancelled": completed_cancelled.saturating_add(shutdown.cancelled),
            "tasksPanicked": completed_panicked.saturating_add(shutdown.panicked),
            "tasksForced": shutdown.forced,
            "tasksPending": tasks.len(),
        }),
    );
}

struct BindUdpSocket {
    io: TokioUdpSocket,
    next_error: Mutex<time::Instant>,
}

impl BindUdpSocket {
    fn new(io: TokioUdpSocket) -> Self {
        Self {
            io,
            next_error: Mutex::new(time::Instant::now()),
        }
    }

    // Per listener, allow a burst of 64 protocol errors and refill at 250/s.
    // Only synthetic UDP errors touch this state. No per-source allocations.
    fn allow_error(&self, now: time::Instant) -> bool {
        const STEP: std::time::Duration = std::time::Duration::from_millis(4);
        let Ok(mut next) = self.next_error.lock() else {
            return false;
        };
        let start = (*next).max(now);
        if start.duration_since(now) >= STEP * 64 {
            return false;
        }
        *next = start + STEP;
        true
    }
}

async fn run_resident_dns_udp_bind_listener_async(
    socket: TokioUdpSocket,
    configured: String,
    local_addr: SocketAddr,
    active_generation: ActiveGenerationSlot<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    resources: ResidentDnsResourceProfile,
    executor_worker_threads: usize,
) {
    let dispatcher_shards = executor_worker_threads
        .max(1)
        .min(resources.bind_udp_inflight());
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "dns_bind_listener_started",
            "configured": configured,
            "local_addr": local_addr.to_string(),
            "network": "udp",
            "handler": "resident-dns-udp",
            "max_inflight": resources.bind_udp_inflight(),
            "dispatcher_shards": dispatcher_shards,
            "resources": resources.json(),
        }),
    );
    let socket = Arc::new(BindUdpSocket::new(socket));
    let semaphore = Arc::new(Semaphore::new(resources.bind_udp_inflight()));
    let mut dispatcher = ResidentDnsUdpBindDispatcher::start(
        Arc::clone(&socket),
        local_addr,
        event_file.clone(),
        Arc::clone(&event_lock),
        dispatcher_shards,
        resources.bind_udp_inflight(),
    );
    let mut buf = vec![0_u8; DNS_BIND_READ_LIMIT];
    let mut stop_listener = stop.listener();
    while !stop.load(Ordering::Relaxed) {
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => break,
            received = socket.io.recv_from(&mut buf) => {
                let (read, peer) = match received {
                    Ok(received) => received,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => {
                        if !stop.load(Ordering::Relaxed) {
                            append_event(
                                &event_file,
                                &event_lock,
                                json!({
                                    "event": "dns_bind_receive_failed",
                                    "local_addr": local_addr.to_string(),
                                    "network": "udp",
                                    "error": err.to_string(),
                                }),
                            );
                        }
                        continue;
                    }
                };
                // Never answer a response or allocate a task for an incomplete header.
                if read < ::dns::DNS_HEADER_LEN || buf[2] & 0x80 != 0 {
                    continue;
                }
                let generation = active_generation.load();
                // The bind endpoint owns these queries. Complete non-standard
                // headers locally, without a per-packet task or upstream admission.
                if buf[2] & 0x78 != 0 || buf[4..6] != [0, 1] {
                    let metrics = &generation.physical.metrics;
                    metrics.add_upload(read);
                    let _ = send_resident_dns_udp_bind_failure_response(
                        &socket, peer, &buf[..read], metrics.as_ref(),
                    ).await;
                    continue;
                }
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(tokio::sync::TryAcquireError::NoPermits) => {
                        let metrics = Arc::clone(&generation.physical.metrics);
                        drop(generation);
                        metrics.add_upload(read);
                        let _ = send_resident_dns_udp_bind_failure_response(
                            &socket,
                            peer,
                            &buf[..read],
                            metrics.as_ref(),
                        ).await;
                        append_event_with_metadata(
                            &event_file,
                            &event_lock,
                            ResidentEventMetadata::new(ResidentEventKind::DnsBindOverloaded),||json!({
                                "event": "dns_bind_overloaded",
                                "local_addr": local_addr.to_string(),
                                "peer": peer.to_string(),
                                "network": "udp",
                                "max_inflight": resources.bind_udp_inflight(),
                            }),
                        );
                        continue;
                    }
                    Err(tokio::sync::TryAcquireError::Closed) => break,
                };
                let request=buf[..read].to_vec();
                let dns = generation.services.dns.clone();
                let metrics = Arc::clone(&generation.physical.metrics);
                let flow_stop = generation.drain_control.flow_stop_handle();
                drop(generation);
                let job = ResidentDnsUdpBindJob {
                    peer,
                    dns,
                    metrics,
                    request,
                    flow_stop,
                    permit,
                };
                if let Err(job) = dispatcher.try_dispatch(job) {
                    job.metrics.add_upload(job.request.len());
                    let _ = send_resident_dns_udp_bind_failure_response(
                        &socket,
                        job.peer,
                        &job.request,
                        job.metrics.as_ref(),
                    ).await;
                    append_event_with_metadata(
                        &event_file,
                        &event_lock,
                        ResidentEventMetadata::new(ResidentEventKind::DnsBindDispatchUnavailable),||json!({
                            "event": "dns_bind_dispatch_unavailable",
                            "local_addr": local_addr.to_string(),
                            "peer": job.peer.to_string(),
                            "network": "udp",
                            "dispatcher_shards": dispatcher.shard_count(),
                        }),
                    );
                }
            }
        }
    }
    let shutdown = dispatcher
        .shutdown(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE)
        .await;
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "dns_bind_listener_stopped",
            "local_addr": local_addr.to_string(),
            "network": "udp",
            "dispatcherShards": dispatcher_shards,
            "tasksJoined": shutdown.joined,
            "tasksCancelled": shutdown.cancelled,
            "tasksPanicked": shutdown.panicked,
            "tasksForced": shutdown.forced,
        }),
    );
}

async fn handle_resident_dns_udp_bind_packet_async(
    socket: &BindUdpSocket,
    local_addr: &SocketAddr,
    job: &ResidentDnsUdpBindJob,
    event_file: &std::path::Path,
    event_lock: &Mutex<()>,
) {
    let metrics = &job.metrics;

    let dns = &job.dns.plan;
    let request = job.request.as_slice();
    let _udp_guard = ResidentUdpActivityGuard::new(Arc::clone(metrics));
    metrics.add_upload(request.len());
    let diagnostic = DnsDiagnostic::begin();
    // Keep diagnostics out of the state saved across socket backpressure.
    let result = dns
        .local_udp(*local_addr, job.peer, request, diagnostic.trace)
        .await
        .map(|(wire, trace, limited)| (wire, trace.map(Box::new), limited));
    match result {
        Ok((response, trace, limited)) => {
            let response_len = response.len();
            if limited && !socket.allow_error(time::Instant::now()) {
                return;
            }
            // Multiple in-flight sends can wait on the same socket. Use
            // Tokio's multi-waiter send path only on actual backpressure.
            let sent = match socket.io.try_send_to(&response, job.peer) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    Box::pin(socket.io.send_to(&response, job.peer)).await
                }
                result => result,
            };
            match sent {
                Ok(sent) => {
                    metrics.add_download(sent);
                    diagnostic.complete(
                        event_file,
                        event_lock,
                        *local_addr,
                        job.peer,
                        "udp",
                        request,
                        &response,
                        sent,
                        trace.as_deref(),
                    );
                }
                Err(err) => {
                    let err = err.to_string();
                    append_event_with_metadata(
                        event_file,
                        event_lock,
                        ResidentEventMetadata::new(ResidentEventKind::DnsBindResponseSendFailed),
                        || {
                            json!({
                                "event": "dns_bind_response_send_failed",
                                "local_addr": local_addr.to_string(),
                                "peer": job.peer.to_string(),
                                "network": "udp",
                                "request_bytes": request.len(),
                                "response_bytes": response_len,
                                "error": err,
                            })
                        },
                    );
                }
            }
            dns.recycle_udp_response(response);
        }
        Err(err) => {
            let _ = Box::pin(send_resident_dns_udp_bind_failure_response(
                socket,
                job.peer,
                request,
                metrics.as_ref(),
            ))
            .await;
            append_event_with_metadata(
                event_file,
                event_lock,
                ResidentEventMetadata::new(ResidentEventKind::DnsBindQueryFailed),
                || {
                    json!({
                        "event": "dns_bind_query_failed",
                        "local_addr": local_addr.to_string(),
                        "peer": job.peer.to_string(),
                        "network": "udp",
                        "request_bytes": request.len(),
                        "error": err,
                    })
                },
            );
        }
    }
}

async fn send_resident_dns_udp_bind_failure_response(
    socket: &BindUdpSocket,
    peer: SocketAddr,
    request: &[u8],
    metrics: &ResidentDataplaneMetrics,
) -> Result<(), String> {
    let Some(response) = dns_bind_failure_response(request) else {
        return Ok(());
    };
    if u16::from(response[3]) & ::dns::DNS_RCODE_MASK != ::dns::DNS_RCODE_SERVFAIL
        && !socket.allow_error(time::Instant::now())
    {
        return Ok(());
    }
    let sent = socket
        .io
        .send_to(&response, peer)
        .await
        .map_err(|err| format!("send DNS bind UDP failure response: {err}"))?;
    metrics.add_download(sent);
    Ok(())
}

fn dns_bind_failure_response(request: &[u8]) -> Option<Vec<u8>> {
    build_dns_server_failure_response(request).ok()
}

struct DnsDiagnostic {
    trace: bool,
    started: Option<time::Instant>,
}
impl DnsDiagnostic {
    fn begin() -> Self {
        use ::lifecycle::events::admit_event;
        let trace =
            admit_event(ResidentEventMetadata::new(ResidentEventKind::DnsPathChosen)).is_some();
        let enabled = trace
            || admit_event(ResidentEventMetadata::new(
                ResidentEventKind::DnsBindQueryFinished,
            ))
            .is_some();
        Self {
            trace,
            started: enabled.then(time::Instant::now),
        }
    }
    fn complete(
        self,
        file: &std::path::Path,
        lock: &Mutex<()>,
        local_addr: SocketAddr,
        peer: SocketAddr,
        network: &str,
        request: &[u8],
        response: &[u8],
        sent: impl Into<Option<usize>>,
        path: Option<&ResidentDnsTraceSummary>,
    ) {
        let Some(started) = self.started else { return };
        let sent = sent.into();
        let kind = if self.trace {
            ResidentEventKind::DnsPathChosen
        } else {
            ResidentEventKind::DnsBindQueryFinished
        };
        append_event_with_metadata(file, lock, ResidentEventMetadata::new(kind), || {
            let handler = if network == "tcp" {
                "resident-dns-tcp"
            } else {
                "resident-dns-udp"
            };
            let mut event = if let Some(trace) = path {
                dns_path_chosen_event(DnsPathChosenEventInput {
                    local_addr,
                    peer,
                    network,
                    handler,
                    request_bytes: request.len(),
                    response_bytes: response.len(),
                    sent_bytes: sent,
                    send_error: None,
                    trace,
                })
            } else {
                json!({"event":kind.name(),"local_addr":local_addr,"peer":peer,"network":network,"request_bytes":request.len(),"response_bytes":response.len(),"sent_bytes":sent,"handler":handler,"rcode":response.get(3).map(|v|v&15)})
            };
            if path.is_none()
                && let Ok(packet) = ::dns::DnsPacketView::parse(request)
                && let Some(q) = packet.questions().next()
            {
                event["qname"] = json!(q.qname_to_canonical_string().ok());
                event["qtype"] = json!(q.qtype());
                event["qclass"] = json!(q.qclass());
            }
            if sent.is_none() {
                // The transparent resolver returns the wire before the transport sends it.
                event["service"] = json!("transparent-dns");
                event["original_dst"] = json!(local_addr);
                if let Some(fields) = event.as_object_mut() {
                    fields.remove("local_addr");
                    fields.remove("sent_bytes");
                }
            }
            if self.trace {
                event["path_available"] = json!(path.is_some());
            }
            event["elapsed_ms"] = json!(started.elapsed().as_millis());
            event
        });
    }
}

struct DnsPathChosenEventInput<'a> {
    local_addr: SocketAddr,
    peer: SocketAddr,
    network: &'a str,
    handler: &'a str,
    request_bytes: usize,
    response_bytes: usize,
    sent_bytes: Option<usize>,
    send_error: Option<&'a str>,
    trace: &'a ResidentDnsTraceSummary,
}

fn dns_path_chosen_event(input: DnsPathChosenEventInput<'_>) -> Value {
    let mut event = json!({
        "event": "dns_path_chosen",
        "local_addr": input.local_addr.to_string(),
        "peer": input.peer.to_string(),
        "network": input.network,
        "handler": input.handler,
        "request_bytes": input.request_bytes,
        "response_bytes": input.response_bytes,
        "sent_bytes": input.sent_bytes,
        "qname": &input.trace.qname,
        "qtype": input.trace.qtype,
        "qclass": input.trace.qclass,
        "cache": &input.trace.cache,
        "routing": &input.trace.request_routing,
        "response_routing": &input.trace.response_routing,
        "upstream": &input.trace.upstream,
        "upstream_scheme": input.trace.upstream_scheme,
        "upstream_chain": &input.trace.upstream_chain,
        "reroutes": input.trace.reroutes,
        "fallback": input.trace.fallback,
        "rcode": input.trace.rcode,
        "reason": &input.trace.reason,
        "total_ms": input.trace.total_ms,
        "cache_ms": input.trace.cache_ms,
        "routing_ms": input.trace.routing_ms,
        "upstream_ms": input.trace.upstream_ms,
        "transport_attempts": dns_transport_attempts_value(&input.trace.transport_attempts),
    });
    if let Some(send_error) = input.send_error
        && let Some(map) = event.as_object_mut()
    {
        map.insert(
            "send_error".to_owned(),
            Value::String(send_error.to_owned()),
        );
    }
    event
}

fn dns_transport_attempts_value(attempts: &[ResidentDnsTransportTrace]) -> Value {
    Value::Array(
        attempts
            .iter()
            .map(|attempt| {
                json!({
                    "upstream": &attempt.upstream,
                    "scheme": attempt.scheme,
                    "target": &attempt.target,
                    "target_family": attempt.target_family,
                    "l4proto": attempt.l4proto,
                    "route": attempt.route,
                    "elapsed_ms": attempt.elapsed_ms,
                    "outcome": attempt.outcome,
                    "error": &attempt.error,
                })
            })
            .collect(),
    )
}

fn parse_resident_dns_bind_endpoint(bind: &str) -> Result<Option<ResidentDnsBindEndpoint>, String> {
    let bind = bind.trim();
    if bind.is_empty() {
        return Ok(None);
    }
    let (tcp, udp, addr) = if let Some((scheme, addr)) = bind.split_once("://") {
        let mut tcp = false;
        let mut udp = false;
        for item in scheme.split('+') {
            match item {
                "tcp" => tcp = true,
                "udp" => udp = true,
                other => {
                    return Err(format!(
                        "resident DNS bind listener has unsupported protocol {other:?} in dns.bind {bind:?}"
                    ));
                }
            }
        }
        if !tcp && !udp {
            return Err(format!(
                "resident DNS bind listener has no protocol in dns.bind {bind:?}"
            ));
        }
        (tcp, udp, addr)
    } else {
        (false, true, bind)
    };
    let addr = addr
        .parse::<SocketAddr>()
        .map_err(|err| format!("parse dns.bind {bind:?} as socket addr: {err}"))?;
    Ok(Some(ResidentDnsBindEndpoint { udp, tcp, addr }))
}

#[cfg(test)]
#[path = "../tests/unit/dns_listener.rs"]
mod tests;
