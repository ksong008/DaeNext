use super::*;
mod local;
pub(in super::super) use local::LocalSessions;

struct ResidentUdpProxyShardEntry {
    actor_id: u64,
    session: UdpSessionEntry,
    _admission: ResidentUdpSessionPermit,
}

struct ResidentUdpDirectShardEntry {
    actor_id: u64,
    session: UdpDirectSessionEntry,
    _admission: ResidentUdpSessionPermit,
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
    cleanup_tx: &UdpSessionCleanupSender<UdpSessionKey>,
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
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
        let (existed, result) = if let Some(entry) = sessions.get(key.as_ref()) {
            (true, entry.session.sender.try_send(managed))
        } else {
            let Some(session) =
                create_proxy_session(&key, &upstream, context, cleanup_tx, next_actor_id)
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
                .session
                .sender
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
                if !retire_proxy_session(&key, sessions, retired_sessions) {
                    break;
                }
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
    cleanup_tx: &UdpSessionCleanupSender<UdpDirectSessionKey>,
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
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
            std::collections::hash_map::Entry::Occupied(entry) => {
                let result = entry.get().session.sender.try_send(managed);
                (true, result)
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Some(session) = create_direct_session(&key, context, cleanup_tx, next_actor_id)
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
                let result = entry.insert(session).session.sender.try_send(managed);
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
                if !retire_direct_session(&key, sessions, retired_sessions) {
                    break;
                }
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
    key: &UdpSessionKey,
    upstream: &Arc<UdpSessionUpstream>,
    context: &ResidentUdpSessionShardContext,
    cleanup_tx: &UdpSessionCleanupSender<UdpSessionKey>,
    next_actor_id: &mut u64,
) -> Option<ResidentUdpProxyShardEntry> {
    let Ok(admission) = context.admission.try_acquire_proxy() else {
        context.metrics.udp_session_admission_rejected();
        return None;
    };
    let (sender, receiver) = mpsc::channel(context.session_queue_depth);
    let actor_id = allocate_actor_id(next_actor_id);
    let actor_context = Arc::clone(&context.shared);
    let handle = spawn_udp_session_actor(
        key.clone(),
        Arc::clone(upstream),
        actor_id,
        actor_context,
        receiver,
        cleanup_tx.clone(),
    );
    context.metrics.udp_session_created();
    Some(ResidentUdpProxyShardEntry {
        actor_id,
        session: UdpSessionEntry { sender, handle },
        _admission: admission,
    })
}

fn create_direct_session(
    key: &UdpDirectSessionKey,
    context: &ResidentUdpSessionShardContext,
    cleanup_tx: &UdpSessionCleanupSender<UdpDirectSessionKey>,
    next_actor_id: &mut u64,
) -> Option<ResidentUdpDirectShardEntry> {
    let Ok(admission) = try_reserve_session(&context.admission) else {
        context.metrics.udp_session_admission_rejected();
        return None;
    };
    let (sender, receiver) = mpsc::channel(context.session_queue_depth);
    let actor_id = allocate_actor_id(next_actor_id);
    let actor_context = Arc::clone(&context.shared);
    let handle = spawn_udp_direct_session_actor(
        key.clone(),
        actor_id,
        actor_context,
        receiver,
        cleanup_tx.clone(),
    );
    context.metrics.udp_session_created();
    Some(ResidentUdpDirectShardEntry {
        actor_id,
        session: UdpDirectSessionEntry { sender, handle },
        _admission: admission,
    })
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

fn retire_proxy_session_if_current(
    cleanup: UdpSessionCleanup<UdpSessionKey>,
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) {
    if sessions
        .get(&cleanup.key)
        .is_some_and(|entry| cleanup_matches_actor(entry.actor_id, cleanup.actor_id))
    {
        retire_proxy_session(&cleanup.key, sessions, retired_sessions);
    }
}

fn retire_direct_session_if_current(
    cleanup: UdpSessionCleanup<UdpDirectSessionKey>,
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) {
    if sessions
        .get(&cleanup.key)
        .is_some_and(|entry| cleanup_matches_actor(entry.actor_id, cleanup.actor_id))
    {
        retire_direct_session(&cleanup.key, sessions, retired_sessions);
    }
}

fn retire_proxy_session(
    key: &UdpSessionKey,
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) -> bool {
    if !retired_sessions.has_capacity() {
        return false;
    }
    if let Some(mut entry) = sessions.remove(key)
        && let Err(handle) = retired_sessions.retire(entry.session.handle)
    {
        entry.session.handle = handle;
        sessions.insert(key.clone(), entry);
        return false;
    }
    true
}

fn retire_direct_session(
    key: &UdpDirectSessionKey,
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) -> bool {
    if !retired_sessions.has_capacity() {
        return false;
    }
    if let Some(mut entry) = sessions.remove(key)
        && let Err(handle) = retired_sessions.retire(entry.session.handle)
    {
        entry.session.handle = handle;
        sessions.insert(key.clone(), entry);
        return false;
    }
    true
}

fn reconcile_finished_proxy_sessions(
    sessions: &mut HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) {
    let finished: Vec<UdpSessionKey> = sessions
        .iter()
        .filter(|(_, entry)| entry.session.handle.is_finished())
        .take(retired_sessions.remaining_capacity())
        .map(|(key, _)| key.clone())
        .collect();
    for key in finished {
        if !retire_proxy_session(&key, sessions, retired_sessions) {
            break;
        }
    }
}

fn reconcile_finished_direct_sessions(
    sessions: &mut HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    retired_sessions: &mut UdpSessionReaper,
) {
    let finished: Vec<UdpDirectSessionKey> = sessions
        .iter()
        .filter(|(_, entry)| entry.session.handle.is_finished())
        .take(retired_sessions.remaining_capacity())
        .map(|(key, _)| key.clone())
        .collect();
    for key in finished {
        if !retire_direct_session(&key, sessions, retired_sessions) {
            break;
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/worker.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/retirement.rs"]
mod retirement_tests;
