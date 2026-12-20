use super::*;

// Never retire an active-generation session here. Its downstream traffic
// can extend the actor lifetime independently of its routing cache entry.
pub(super) fn retire_expired_udp_route(
    key: UdpGenerationPinKey,
    pin: &UdpGenerationPin,
    active_id: u64,
    generations: &HashMap<u64, ResidentUdpGenerationRuntime>,
) {
    if pin.generation != active_id
        && let Some(route) = pin.route.as_ref()
        && let Some(old) = generations.get(&pin.generation)
        && old.drain_control.stop_is_requested()
        && !old.drain_control.udp_stop_is_requested()
    {
        old.session_shard_handle.retire_expired_route(key, route);
    }
}

pub(super) fn retire_idle_udp_generations(
    active_generation: &ActiveGenerationSlot<ResidentDataplaneGeneration>,
    pins: &mut UdpGenerationPins,
    generations: &mut HashMap<u64, ResidentUdpGenerationRuntime>,
    shutdowns: &mut JoinSet<Value>,
    component_shutdowns: &mut JoinSet<Value>,
    event_file: &Path,
    event_lock: &Arc<Mutex<()>>,
) {
    let now = Instant::now();
    let active_id = active_generation.load().id.get();
    for runtime in generations.values_mut() {
        runtime.dispatch_expired_sniffers(now, active_id, pins, event_file, event_lock);
    }
    pins.retain(|key, pin| {
        if pin.expires_at <= now {
            retire_expired_udp_route(*key, pin, active_id, generations);
            return false;
        }
        if !udp_generation_pin_is_eligible(pin, active_id) {
            return false;
        }
        let runtime = generations.get(&pin.generation);
        if runtime.is_some_and(|runtime| runtime.drain_control.udp_stop_is_requested()) {
            return false;
        }
        udp_generation_pin_is_required(
            pin.generation == active_id,
            pin.route.is_some(),
            runtime.is_some_and(|runtime| runtime.drain_control.stop_is_requested()),
            runtime.is_some_and(|runtime| runtime.has_pending_sniffer(*key)),
        )
    });
    for (generation_id, runtime) in generations.iter_mut() {
        if *generation_id == active_id
            || !runtime.drain_control.stop_is_requested()
            || runtime.drain_control.udp_stop_is_requested()
        {
            continue;
        }
        let retained = retained_udp_resources_for_generation(pins.as_map(), *generation_id);
        if retained.has_pin
            && let Some((dns_runtime, shutdown_timeout)) =
                runtime.detach_retired_resources(retained.router, retained.dns_runtime)
        {
            component_shutdowns.spawn(async move {
                let report = dns_runtime
                    .shutdown(time::Instant::now() + shutdown_timeout)
                    .await;
                request_udp_generation_reclaim();
                report
            });
        }
    }
    let retired = generations
        .keys()
        .copied()
        .filter(|generation| {
            *generation != active_id
                && (generations
                    .get(generation)
                    .is_some_and(|runtime| runtime.drain_control.udp_stop_is_requested())
                    || !pins
                        .as_map()
                        .values()
                        .any(|pin| pin.generation == *generation))
        })
        .collect::<Vec<_>>();
    for generation in retired {
        if let Some(runtime) = generations.remove(&generation) {
            shutdowns.spawn(runtime.shutdown());
        }
    }
}
