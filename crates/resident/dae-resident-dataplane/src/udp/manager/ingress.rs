use super::*;

pub(super) fn register_socket(socket: UdpSocket) -> io::Result<AsyncFd<UdpSocket>> {
    // SAFETY: The owned std UdpSocket keeps its descriptor open and stable.
    // Batch receives only borrow it and never close or replace the descriptor.
    unsafe { AsyncFd::register(socket) }.map_err(Into::into)
}

pub(super) struct UdpIngressBatch {
    pub(super) truncated: usize,
    pub(super) control_truncated: usize,
    pub(super) invalid: usize,
    pub(super) budget_hit: bool,
    pub(super) syscall_count: usize,
    pub(super) batch_syscalls: usize,
    pub(super) batch_datagrams: usize,
    pub(super) batch_max: usize,
    pub(super) would_block: usize,
    pub(super) fallback_activated: Option<String>,
}

pub(super) async fn recv_udp_batch_with_original_dst_async(
    socket: &AsyncFd<UdpSocket>,
    payload_pool: &UdpPayloadPool,
    batch_receiver: &mut UdpBatchReceiver,
    drain_budget: usize,
    packets: &mut Vec<UdpOriginalDstPacket>,
) -> Result<UdpIngressBatch, String> {
    let drain_budget = drain_budget.max(1);
    packets.clear();
    if packets.capacity() < drain_budget.min(32) {
        packets.reserve(drain_budget.min(32) - packets.capacity());
    }
    let mut truncated = 0_usize;
    let mut control_truncated = 0_usize;
    let mut invalid = 0_usize;
    let mut syscall_count = 0_usize;
    let mut batch_syscalls = 0_usize;
    let mut batch_datagrams = 0_usize;
    let mut batch_max = 0_usize;
    let mut would_block = 0_usize;
    let mut fallback_activated = None;
    loop {
        let mut guard = socket
            .readable()
            .await
            .map_err(|err| format!("await UDP socket readiness: {err}"))?;
        loop {
            let remaining = drain_budget
                .saturating_sub(
                    packets
                        .len()
                        .saturating_add(truncated)
                        .saturating_add(control_truncated)
                        .saturating_add(invalid),
                )
                .max(1);
            let attempt = guard.try_io(|inner| {
                let packets_before = packets.len();
                batch_receiver
                    .try_recv(inner.get_ref(), payload_pool, remaining, packets)
                    .map(|outcome| (packets.len().saturating_sub(packets_before), outcome))
                    .map_err(|err| {
                        if err.is_would_block() {
                            io::Error::from(io::ErrorKind::WouldBlock)
                        } else {
                            io::Error::other(err.to_string())
                        }
                    })
            });
            match attempt {
                Ok(Ok((packet_count, mut outcome))) => {
                    let received = packet_count
                        .saturating_add(outcome.truncated)
                        .saturating_add(outcome.control_truncated)
                        .saturating_add(outcome.invalid);
                    syscall_count = syscall_count.saturating_add(outcome.syscall_count);
                    if outcome.batch_datagrams != 0 {
                        batch_syscalls = batch_syscalls.saturating_add(1);
                        batch_datagrams = batch_datagrams.saturating_add(outcome.batch_datagrams);
                        batch_max = batch_max.max(outcome.batch_datagrams);
                    }
                    truncated = truncated.saturating_add(outcome.truncated);
                    control_truncated = control_truncated.saturating_add(outcome.control_truncated);
                    invalid = invalid.saturating_add(outcome.invalid);
                    if fallback_activated.is_none() {
                        fallback_activated = outcome.fallback_activated.take();
                    }
                    debug_assert_ne!(received, 0, "ready UDP receive made no progress");
                }
                Ok(Err(err)) => {
                    packets.clear();
                    return Err(err.to_string());
                }
                Err(_)
                    if !packets.is_empty()
                        || truncated != 0
                        || control_truncated != 0
                        || invalid != 0 =>
                {
                    would_block = would_block.saturating_add(1);
                    syscall_count = syscall_count.saturating_add(1);
                    return Ok(UdpIngressBatch {
                        truncated,
                        control_truncated,
                        invalid,
                        budget_hit: false,
                        syscall_count,
                        batch_syscalls,
                        batch_datagrams,
                        batch_max,
                        would_block,
                        fallback_activated,
                    });
                }
                Err(_) => {
                    would_block = would_block.saturating_add(1);
                    syscall_count = syscall_count.saturating_add(1);
                    break;
                }
            }
            if packets
                .len()
                .saturating_add(truncated)
                .saturating_add(control_truncated)
                .saturating_add(invalid)
                >= drain_budget
            {
                return Ok(UdpIngressBatch {
                    truncated,
                    control_truncated,
                    invalid,
                    budget_hit: true,
                    syscall_count,
                    batch_syscalls,
                    batch_datagrams,
                    batch_max,
                    would_block,
                    fallback_activated,
                });
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/manager/ingress.rs"]
mod tests;
