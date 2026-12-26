use super::*;
use futures_util::FutureExt;
use std::task::Poll;

const BATCH_PACKETS: usize = 8;
const BATCH_BYTES: usize = 128 * 1024;

pub(super) async fn run_resident_udp_session_shard(
    mut receiver: mpsc::Receiver<ResidentUdpShardPacket>,
    stop: oneshot::Receiver<time::Instant>,
    registry: Arc<GenerationRegistry>,
    mut maintenance: tokio::sync::watch::Receiver<()>,
    mut pins: UdpGenerationPins,
    mut generations: HashMap<u64, ResidentUdpGenerationRuntime>,
) -> Value {
    let active_generation = registry.coordinator.active_generation_slot();
    // A pool stop also bounds partitions already draining after a reload.
    let mut stop = stop.map(Result::ok).shared();
    let mut shutdowns = JoinSet::new();
    let expiry = time::sleep(Duration::from_secs(1));
    tokio::pin!(expiry);
    let mut failed = false;
    let actor_deadline = loop {
        let deadline = pins
            .next_expiry()
            .into_iter()
            .chain(
                generations
                    .values()
                    .filter_map(|g| g.sniffers.next_expiry()),
            )
            .min();
        if let Some(deadline) = deadline {
            let deadline = time::Instant::from_std(deadline);
            if expiry.deadline() != deadline {
                expiry.as_mut().reset(deadline);
            }
        }
        tokio::select! {
            deadline = &mut stop => break deadline,
            change = maintenance.changed() => {
                if change.is_err() { break None; }
            }
            _ = &mut expiry, if deadline.is_some() => {}
            _ = std::future::poll_fn(|cx| {
                let mut ready = Poll::Pending;
                for g in generations.values_mut() {
                    if g.sessions.poll_io(cx).is_ready() { ready = Poll::Ready(()); }
                }
                ready
            }) => continue,
            Some(done) = shutdowns.join_next(), if !shutdowns.is_empty() => {
                failed |= done.is_err();
                continue;
            }
            item = receiver.recv() => {
                let Some(first) = item else { break None };
                dispatch_batch(first,&mut receiver,&registry,&active_generation,&mut generations,&mut pins);
                continue;
            }
        }
        retire_idle_udp_generations(
            &active_generation,
            &mut pins,
            &mut generations,
            |runtime| {
                shutdowns.spawn(runtime.shutdown_on(stop.clone()));
            },
            &registry.event_file,
            &registry.event_lock,
        );
    };
    drop(receiver);
    drop(pins);
    for (_, generation) in generations {
        shutdowns.spawn(generation.shutdown_on(std::future::ready(actor_deadline)));
    }
    while let Some(done) = shutdowns.join_next().await {
        failed |= done.is_err();
    }
    json!({"status":if failed {"fail"} else {"pass"}})
}

fn dispatch_batch(
    first: ResidentUdpShardPacket,
    receiver: &mut mpsc::Receiver<ResidentUdpShardPacket>,
    registry: &GenerationRegistry,
    active_generation: &ActiveGenerationSlot<ResidentDataplaneGeneration>,
    generations: &mut HashMap<u64, ResidentUdpGenerationRuntime>,
    pins: &mut UdpGenerationPins,
) {
    let mut bytes = 0;
    let mut first = Some(first);
    let (mut epoch, mut active) = active_generation.load_versioned();
    let now = Instant::now();
    for _ in 0..BATCH_PACKETS {
        if bytes >= BATCH_BYTES {
            break;
        }
        let Some(item) = first.take().or_else(|| receiver.try_recv().ok()) else {
            break;
        };
        let ResidentUdpShardPacket { packet, _work } = item;
        bytes += packet.payload.len();
        if !active_generation.is_current_publication(epoch) {
            (epoch, active) = active_generation.load_versioned();
        }
        let mut pinned = packet.original_dst.and_then(|original_dst| {
            let key = UdpGenerationPinKey {
                peer: packet.peer,
                original_dst,
            };
            let pin = pins.get_mut(&key)?;
            if pin.expires_at <= now {
                retire_expired_udp_route(key, &pin, active.id.get(), generations);
                return None;
            }
            Some(pin)
        });
        let active_id = active.id.get();
        let mut requires_sni = false;
        let mut retired = None;
        if let Some(pin) = pinned.as_ref().filter(|pin| pin.generation != active_id) {
            let owner = generations.get_mut(&pin.generation);
            if owner.is_none() && !pin.follows_active_generation() {
                active.physical.metrics.udp_generation_pin_unavailable();
            }
            retired = owner.filter(|owner| pin.can_reuse_retired_owner(owner));
            if retired.is_none() {
                // Never transfer an old decision to the newly admitted owner.
                requires_sni = pin.requires_sni;
                pinned = None;
            }
        }
        let (generation, current_id) = if let Some(owner) = retired {
            (owner, active_id)
        } else {
            let runtime = if pinned.is_some() {
                generations
                    .get_mut(&active_id)
                    .filter(|owner| !owner.drain_control.udp_stop_is_requested())
            } else {
                admit_new_udp_generation(&registry.coordinator)
                    .and_then(|candidate| attach_admitted(generations, registry, candidate))
            };
            let Some(runtime) = runtime else {
                active.physical.metrics.udp_generation_admission_rejected();
                continue;
            };
            let id = runtime.generation_id;
            (runtime, id)
        };
        let (packet, requires_sni) = match pinned.as_deref_mut() {
            Some(pin) => match generation.dispatch_pinned(
                packet,
                now,
                current_id,
                pin,
                &registry.event_file,
                &registry.event_lock,
            ) {
                None => continue,
                Some(recheck) => recheck,
            },
            None => (packet, requires_sni),
        };
        drop(pinned); // Publish any expiry change before rebinding this tuple.
        generation.bind_packet(
            requires_sni,
            packet,
            now,
            current_id,
            pins,
            &registry.event_file,
            &registry.event_lock,
        );
    }
}

// A reload can race the first attachment of this shard. No dispatch has
// happened yet, so one fresh admission can safely acquire the winning owner.
fn attach_admitted<'a>(
    generations: &'a mut HashMap<u64, ResidentUdpGenerationRuntime>,
    registry: &GenerationRegistry,
    mut candidate: Arc<ResidentDataplaneGeneration>,
) -> Option<&'a mut ResidentUdpGenerationRuntime> {
    use std::collections::hash_map::Entry;
    for attempt in 0..2 {
        let id = candidate.id.get();
        match generations.entry(id) {
            Entry::Occupied(entry) if !entry.get().drain_control.udp_stop_is_requested() => break,
            Entry::Vacant(entry) => {
                if let Some(partition) = registry.attach(&candidate) {
                    entry.insert(partition);
                    break;
                }
            }
            _ => {}
        }
        if attempt == 1 {
            return None;
        }
        candidate
            .physical
            .metrics
            .udp_generation_snapshot_reselected();
        candidate = admit_new_udp_generation(&registry.coordinator)?;
    }
    generations.get_mut(&candidate.id.get())
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/manager/session_shards/ingress.rs"]
mod tests;
