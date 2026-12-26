use super::*;

use super::session::run_vless_mux_physical;
use crate::{
    async_resident_tls_underlay_name, open_async_resident_tls_client_with_binding,
    open_vless_carrier,
};

pub(super) async fn build_vless_mux_physical(
    owner: &Arc<VlessMuxGenerationOwner>,
    pool: &Arc<VlessMuxTransportPool>,
    binding: ResidentProxyBinding,
    key: VlessMuxTransportKey,
    deadline: AbsoluteDeadline,
    capacity: VlessMuxPhysicalCapacityGuard,
) -> Result<Arc<VlessMuxPhysicalHandle>, String> {
    let mut task = {
        let mut builds = owner
            .builds
            .lock()
            .map_err(|_| "VLESS mux build inventory lock poisoned".to_owned())?;
        if owner.closing.load(Ordering::Acquire) {
            return Err("VLESS mux owner closed before build".to_owned());
        }
        let build_id = loop {
            let candidate = owner.next_build_id.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 && !builds.contains_key(&candidate) {
                break candidate;
            }
        };
        owner.metrics.active_builds.fetch_add(1, Ordering::Relaxed);
        owner
            .metrics
            .cumulative_builds
            .fetch_add(1, Ordering::Relaxed);
        let guard = VlessMuxBuildGuard {
            _key_pin: capacity.key_pin.clone(),
            owner: Arc::clone(owner),
            build_id,
        };
        let build_owner = Arc::clone(owner);
        let build_pool = Arc::clone(pool);
        let (start_sender, start_receiver) = oneshot::channel();
        let task = owner.runtime.spawn(async move {
            let _guard = guard;
            start_receiver
                .await
                .map_err(|_| "VLESS mux physical build stopped before startup".to_owned())?;
            build_vless_mux_physical_on_owner(
                build_owner,
                build_pool,
                binding,
                key,
                deadline,
                capacity,
            )
            .await
        });
        builds.insert(build_id, task.abort_handle());
        if start_sender.send(()).is_err() {
            task.abort();
            return Err("VLESS mux physical build stopped before startup".to_owned());
        }
        task
    };
    let _abort_on_drop = VlessMuxBuildCancellation(task.abort_handle());
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux physical build deadline elapsed".to_owned())?;
    match time::timeout(remaining, &mut task).await {
        Ok(Ok(Ok(physical))) => Ok(physical),
        Ok(Ok(Err(error))) => {
            owner
                .metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            Err(error)
        }
        Ok(Err(error)) => {
            owner
                .metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            Err(format!("VLESS mux physical build task failed: {error}"))
        }
        Err(_) => {
            task.abort();
            owner
                .metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            Err("VLESS mux physical build deadline elapsed".to_owned())
        }
    }
}

struct VlessMuxBuildCancellation(tokio::task::AbortHandle);
impl Drop for VlessMuxBuildCancellation {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn build_vless_mux_physical_on_owner(
    owner: Arc<VlessMuxGenerationOwner>,
    pool: Arc<VlessMuxTransportPool>,
    binding: ResidentProxyBinding,
    key: VlessMuxTransportKey,
    deadline: AbsoluteDeadline,
    capacity: VlessMuxPhysicalCapacityGuard,
) -> Result<Arc<VlessMuxPhysicalHandle>, String> {
    let proxy = binding.plan();
    let logical_stream_limit = if key.xudp {
        proxy
            .vless_mux
            .and_then(|mux| mux.xudp_limit())
            .ok_or("missing VLESS XUDP mux capacity")?
    } else {
        proxy
            .vless_mux
            .and_then(|mux| mux.tcp_limit())
            .unwrap_or(usize::MAX)
    };
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux physical dial deadline elapsed".to_owned())?;
    let key_bytes = proxy.vless_key()?;
    let (mut client, tls_underlay) = time::timeout(remaining, async {
        if let Some(encryption) = proxy.vless_encryption()? {
            let (client, underlay) = open_vless_carrier(&binding, proxy.mptcp, None).await?;
            let client = VlessEncryptedStream::handshake(client, encryption)
                .await
                .map_err(|error| format!("VLESS mux Encryption handshake: {error}"))?;
            Ok::<_, String>((VlessMuxCarrier::Encrypted(client), underlay))
        } else {
            let client = open_async_resident_tls_client_with_binding(&binding, proxy.mptcp).await?;
            let underlay = async_resident_tls_underlay_name(&client);
            Ok((VlessMuxCarrier::Plain(client), underlay))
        }
    })
    .await
    .map_err(|_| "VLESS mux carrier handshake deadline elapsed".to_owned())??;
    let vision =
        key.xudp && dae_outbound_core::vless::contract::is_xtls_rprx_vision_flow(&proxy.flow);
    let flow = if vision { proxy.flow.as_str() } else { "" };
    let header = packet::request_header(&key_bytes, flow, "tcp", "0.0.0.0:0", true, &[])
        .map_err(|error| format!("build VLESS mux request header: {error}"))?;
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux request header deadline elapsed".to_owned())?;
    time::timeout(remaining, client.write_frame(&header))
        .await
        .map_err(|_| "VLESS mux request header deadline elapsed".to_owned())?
        .map_err(|error| format!("write VLESS mux request header: {error}"))?;
    let client = VlessMuxPhysicalIo {
        carrier: client,
        vision: vision.then(|| VisionMuxFraming {
            uuid_sent: false,
            unpadder: crate::VisionUnpadder::new(key_bytes),
        }),
    };
    let instance_id = owner
        .next_physical_id
        .fetch_add(1, Ordering::Relaxed)
        .max(1);
    let (sender, receiver) = mpsc::channel(owner.resources.command_queue_depth().max(1));
    let physical = Arc::new(VlessMuxPhysicalHandle {
        stop: dae_resident_core::ResidentStopSignal::shared(),
        instance_id,
        sender: sender.clone(),
        logical_stream_limit,
        active_logical: AtomicUsize::new(0),
        cumulative_logical: AtomicUsize::new(0),
        accepting: AtomicBool::new(true),
        closed: AtomicBool::new(false),
        idle: AtomicBool::new(false),
        idle_since: Mutex::new(Instant::now()),
        abort: OnceLock::new(),
        metrics: Arc::clone(&owner.metrics),
    });
    // Register under the same lock as shutdown's inventory scan, and capture
    // the metric/capacity guard before spawn so cancellation before first poll
    // releases every charge. A poisoned inventory must never detach an actor.
    let mut inventory = pool
        .physical
        .lock()
        .map_err(|_| "VLESS mux physical pool lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err("VLESS mux owner closed during handshake".to_owned());
    }
    owner.metrics.physical_opened();
    let actor_physical = Arc::clone(&physical);
    let actor_owner = Arc::clone(&owner);
    let metric_guard = VlessMuxPhysicalMetricGuard {
        physical: Arc::clone(&actor_physical),
        owner: Arc::clone(&actor_owner),
        _capacity: capacity,
    };
    let task = owner.runtime.spawn(async move {
        run_vless_mux_physical(
            client,
            receiver,
            sender,
            actor_physical,
            actor_owner,
            key,
            tls_underlay,
        )
        .await;
        drop(metric_guard);
    });
    let _ = physical.abort.set(task.abort_handle());
    inventory.push(Arc::clone(&physical));
    Ok(physical)
}
