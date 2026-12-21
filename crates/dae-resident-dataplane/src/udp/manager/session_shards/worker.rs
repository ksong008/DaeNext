use super::*;
mod local;
pub(in super::super) use local::LocalSessions;

struct ResidentUdpProxyShardEntry {
    actor_id: u64,
    flow: UdpProxyFlow,
}

// Keep completed drivers within admission limits until collected by the shard.
// Late completions can never remove a newer flow for the same tuple.
enum SessionKey {
    Direct(UdpDirectSessionKey),
    Proxy(Arc<UdpSessionKey>),
}
type Completion = (SessionKey, u64, bool, ResidentUdpSessionPermit);
#[derive(Default)]
struct Drivers {
    local: futures_util::stream::FuturesUnordered<
        futures_util::future::BoxFuture<'static, Completion>,
    >,
    tasks: JoinSet<Completion>,
}

async fn run_driver(
    key: SessionKey,
    actor_id: u64,
    permit: ResidentUdpSessionPermit,
    driver: impl Future<Output = ()>,
) -> Completion {
    use futures_util::FutureExt;
    let failed = std::panic::AssertUnwindSafe(driver)
        .catch_unwind()
        .await
        .is_err();
    (key, actor_id, failed, permit)
}

struct ResidentUdpDirectShardEntry {
    actor_id: u64,
    flow: UdpDirectFlow,
}

enum UdpSessionSend<Packet> {
    Queued,
    Full(Packet),
    Closed(Packet),
}

fn classify_session_send<Packet>(
    result: Result<(), mpsc::error::TrySendError<Packet>>,
) -> UdpSessionSend<Packet> {
    match result {
        Ok(()) => UdpSessionSend::Queued,
        Err(mpsc::error::TrySendError::Full(packet)) => UdpSessionSend::Full(packet),
        Err(mpsc::error::TrySendError::Closed(packet)) => UdpSessionSend::Closed(packet),
    }
}

fn handle_proxy_shard_packet(
    packet: ResidentUdpProxyShardPacket,
    context: &ResidentUdpSessionShardContext,
    drivers: &mut Drivers,
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    next_actor_id: &mut u64,
) {
    let ResidentUdpProxyShardPacket {
        key,
        upstream,
        mut managed,
        route,
        sniffed_domain,
    } = packet;

    let peer = key.peer();
    let original_dst = key.original_destination();
    let dscp = managed.dscp;
    let mut route_event = None;
    for attempt in 0..2 {
        let (existed, result) = if let Some(entry) = sessions.get_mut(key.as_ref()) {
            (true, entry.flow.try_send(managed))
        } else {
            let Some(session) =
                create_proxy_session(&key, &upstream, context, drivers, next_actor_id)
            else {
                append_proxy_route_event(
                    context,
                    route_event.take().or_else(|| {
                        build_proxy_route_event(
                            peer,
                            original_dst,
                            &route,
                            &upstream.proxy,
                            &key,
                            sniffed_domain.as_deref().unwrap_or_default(),
                            dscp,
                        )
                    }),
                    false,
                    UDP_ROUTE_REASON_LIMIT,
                );
                return;
            };
            if route_event.is_none() {
                route_event = build_proxy_route_event(
                    peer,
                    original_dst,
                    &route,
                    &upstream.proxy,
                    &key,
                    sniffed_domain.as_deref().unwrap_or_default(),
                    dscp,
                );
            }
            let result = sessions
                .entry(key.as_ref().clone())
                .or_insert(session)
                .flow
                .try_send(managed);
            (false, result)
        };
        match classify_session_send(result) {
            UdpSessionSend::Queued => {
                if existed {
                    context.metrics.udp_session_reused();
                }
                append_proxy_route_event(
                    context,
                    route_event.take(),
                    true,
                    UDP_ROUTE_REASON_QUEUED,
                );
                return;
            }
            UdpSessionSend::Full(_returned) => {
                context.metrics.udp_session_queue_full();
                append_proxy_route_event(
                    context,
                    route_event.take().or_else(|| {
                        build_proxy_route_event(
                            peer,
                            original_dst,
                            &route,
                            &upstream.proxy,
                            &key,
                            sniffed_domain.as_deref().unwrap_or_default(),
                            dscp,
                        )
                    }),
                    false,
                    UDP_ROUTE_REASON_QUEUE_FULL,
                );
                return;
            }
            UdpSessionSend::Closed(returned) => {
                managed = returned;
                sessions.remove(key.as_ref());
                if attempt == 0 {
                    context.metrics.udp_session_stale_recreated();
                }
            }
        }
    }
    append_proxy_route_event(
        context,
        route_event.or_else(|| {
            build_proxy_route_event(
                peer,
                original_dst,
                &route,
                &upstream.proxy,
                &key,
                sniffed_domain.as_deref().unwrap_or_default(),
                dscp,
            )
        }),
        false,
        UDP_ROUTE_REASON_SESSION_UNAVAILABLE,
    );
}

fn handle_direct_shard_packet(
    packet: ResidentUdpDirectShardPacket,
    context: &ResidentUdpSessionShardContext,
    drivers: &Drivers,
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    next_actor_id: &mut u64,
) {
    let ResidentUdpDirectShardPacket {
        key,
        mut managed,
        route,
        sniffed_domain,
    } = packet;

    let peer = key.peer();
    let original_dst = key.original_destination();
    let dscp = managed.dscp;
    let mut route_event = None;
    for attempt in 0..2 {
        let lookup_key = key.clone();
        let (existed, result) = match sessions.entry(lookup_key) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let result = entry.get_mut().flow.try_send(managed);
                (true, result)
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Some(session) = create_direct_session(&key, context, drivers, next_actor_id)
                else {
                    append_direct_route_event(
                        context,
                        route_event.take().or_else(|| {
                            build_direct_route_event(
                                peer,
                                original_dst,
                                &route,
                                &key,
                                sniffed_domain.as_deref().unwrap_or_default(),
                                dscp,
                            )
                        }),
                        false,
                        UDP_ROUTE_REASON_LIMIT,
                    );
                    return;
                };
                if route_event.is_none() {
                    route_event = build_direct_route_event(
                        peer,
                        original_dst,
                        &route,
                        &key,
                        sniffed_domain.as_deref().unwrap_or_default(),
                        dscp,
                    );
                }
                let result = entry.insert(session).flow.try_send(managed);
                (false, result)
            }
        };
        match classify_session_send(result) {
            UdpSessionSend::Queued => {
                if existed {
                    context.metrics.udp_session_reused();
                }
                append_direct_route_event(
                    context,
                    route_event.take(),
                    true,
                    UDP_ROUTE_REASON_QUEUED,
                );
                return;
            }
            UdpSessionSend::Full(_returned) => {
                context.metrics.udp_session_queue_full();
                append_direct_route_event(
                    context,
                    route_event.take().or_else(|| {
                        build_direct_route_event(
                            peer,
                            original_dst,
                            &route,
                            &key,
                            sniffed_domain.as_deref().unwrap_or_default(),
                            dscp,
                        )
                    }),
                    false,
                    UDP_ROUTE_REASON_QUEUE_FULL,
                );
                return;
            }
            UdpSessionSend::Closed(returned) => {
                managed = returned;
                sessions.remove(&key);
                if attempt == 0 {
                    context.metrics.udp_session_stale_recreated();
                }
            }
        }
    }
    append_direct_route_event(
        context,
        route_event.or_else(|| {
            build_direct_route_event(
                peer,
                original_dst,
                &route,
                &key,
                sniffed_domain.as_deref().unwrap_or_default(),
                dscp,
            )
        }),
        false,
        UDP_ROUTE_REASON_SESSION_UNAVAILABLE,
    );
}

fn build_proxy_route_event(
    peer: SocketAddr,
    original_dst: SocketAddr,
    route: &ResidentUdpRouteSelection,
    proxy: &ResidentProxyPlan,
    key: &UdpSessionKey,
    sniffed_domain: &str,
    dscp: u8,
) -> Option<(ResidentEventAdmission, Value)> {
    admit_event(ResidentEventMetadata::new(
        ResidentEventKind::UdpRouteChosen,
    ))
    .map(|admission| {
        (
            admission,
            udp_route_chosen_event(
                peer,
                original_dst,
                route,
                Some(proxy),
                Some(key),
                sniffed_domain,
                dscp,
                true,
                UDP_ROUTE_REASON_QUEUED,
            ),
        )
    })
}

fn append_proxy_route_event(
    context: &ResidentUdpSessionShardContext,
    route_event: Option<(ResidentEventAdmission, Value)>,
    task_queued: bool,
    reason: &str,
) {
    let Some((admission, mut event)) = route_event else {
        return;
    };
    event["task_queued"] = json!(task_queued);
    event["reason"] = json!(reason);
    append_admitted_event(&context.event_file, &context.event_lock, admission, event);
}

fn build_direct_route_event(
    peer: SocketAddr,
    original_dst: SocketAddr,
    route: &ResidentUdpRouteSelection,
    key: &UdpDirectSessionKey,
    sniffed_domain: &str,
    dscp: u8,
) -> Option<(ResidentEventAdmission, Value)> {
    admit_event(ResidentEventMetadata::new(
        ResidentEventKind::UdpRouteChosen,
    ))
    .map(|admission| {
        (
            admission,
            udp_direct_route_chosen_event(
                peer,
                original_dst,
                route,
                key,
                sniffed_domain,
                dscp,
                true,
                UDP_ROUTE_REASON_QUEUED,
            ),
        )
    })
}

fn append_direct_route_event(
    context: &ResidentUdpSessionShardContext,
    route_event: Option<(ResidentEventAdmission, Value)>,
    task_queued: bool,
    reason: &str,
) {
    let Some((admission, mut event)) = route_event else {
        return;
    };
    event["task_queued"] = json!(task_queued);
    event["reason"] = json!(reason);
    append_admitted_event(&context.event_file, &context.event_lock, admission, event);
}

fn create_proxy_session(
    key: &Arc<UdpSessionKey>,
    upstream: &Arc<UdpSessionUpstream>,
    context: &ResidentUdpSessionShardContext,
    drivers: &mut Drivers,
    next_actor_id: &mut u64,
) -> Option<ResidentUdpProxyShardEntry> {
    let Ok(admission) = context.admission.try_acquire_proxy() else {
        context.metrics.udp_session_admission_rejected();
        return None;
    };
    let actor_id = allocate_actor_id(next_actor_id);
    let (flow, driver) = UdpProxyFlow::new(
        key.as_ref().clone(),
        upstream.clone(),
        context.shared.clone(),
        context.session_queue_depth,
    );
    let local = driver.is_local();
    let future = run_driver(SessionKey::Proxy(key.clone()), actor_id, admission, driver);
    if local {
        drivers.local.push(Box::pin(future));
    } else {
        drivers.tasks.spawn(future);
    }
    context.metrics.udp_session_created();
    Some(ResidentUdpProxyShardEntry { actor_id, flow })
}

fn create_direct_session(
    key: &UdpDirectSessionKey,
    context: &ResidentUdpSessionShardContext,
    drivers: &Drivers,
    next_actor_id: &mut u64,
) -> Option<ResidentUdpDirectShardEntry> {
    let Ok(admission) = try_reserve_session(&context.admission) else {
        context.metrics.udp_session_admission_rejected();
        return None;
    };
    let actor_id = allocate_actor_id(next_actor_id);
    let (flow, driver) = UdpDirectFlow::new(
        key.clone(),
        context.shared.clone(),
        context.session_queue_depth,
    );
    drivers.local.push(Box::pin(run_driver(
        SessionKey::Direct(key.clone()),
        actor_id,
        admission,
        driver,
    )));
    context.metrics.udp_session_created();
    Some(ResidentUdpDirectShardEntry { actor_id, flow })
}

fn try_reserve_session(
    admission: &Arc<ResidentUdpSessionAdmission>,
) -> Result<ResidentUdpSessionPermit, ()> {
    admission.try_acquire().map_err(|_| ())
}

fn allocate_actor_id(next_actor_id: &mut u64) -> u64 {
    *next_actor_id = next_actor_id.wrapping_add(1).max(1);
    *next_actor_id
}

fn cleanup_matches_actor(current_actor_id: u64, cleanup_actor_id: u64) -> bool {
    current_actor_id == cleanup_actor_id
}

fn finish_proxy_session(
    key: &UdpSessionKey,
    id: u64,
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
) {
    if sessions
        .get(key)
        .is_some_and(|entry| cleanup_matches_actor(entry.actor_id, id))
    {
        sessions.remove(key);
    }
}

fn finish_direct_session(
    key: &UdpDirectSessionKey,
    id: u64,
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
) {
    if sessions
        .get(key)
        .is_some_and(|entry| cleanup_matches_actor(entry.actor_id, id))
    {
        sessions.remove(key);
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/worker.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/retirement.rs"]
mod retirement_tests;
