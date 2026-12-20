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
        if pin.generation == active_id {
            return true;
        }
        let Some(runtime) = generations.get(&pin.generation) else {
            return false;
        };
        pin.can_reuse_retired_owner(runtime)
            && retired_udp_pin_is_required(
                pin.route.is_some(),
                runtime.drain_control.stop_is_requested(),
                runtime.has_pending_sniffer(*key),
            )
    });
    // The retained pins decide ownership. A stop arriving after retain() will
    // trigger another pass and must not orphan a pin in this one.
    for (_, runtime) in generations.extract_if(|id, runtime| {
        if *id == active_id {
            return false;
        }
        let retained = retained_udp_resources_for_generation(pins.as_map(), *id);
        if !retained.has_pin {
            return true;
        }
        if runtime.drain_control.stop_is_requested()
            && !runtime.drain_control.udp_stop_is_requested()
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
        false
    }) {
        shutdowns.spawn(runtime.shutdown());
    }
}
