use std::collections::HashMap;

use dae_datapath::OUTBOUND_CONTROL_PLANE_ROUTING;
use dae_ebpf_support::BpfRoutingResult;
use dae_resident_core::ResidentDataplaneMetrics;
use dae_sniffing::{
    PACKET_SNIFFER_MAX_BUFFERED_BYTES, QuicInitialSni, QuicInitialSniffer, SniffingError,
};

use super::router::ResidentUdpRouter;
use super::*;

const UDP_PACKET_SNIFFER_TTL: Duration = Duration::from_secs(3);
pub(super) const UDP_PACKET_SNIFFER_MAX_ENTRIES: usize = 1024;
// Leave capacity for flows that cannot select an outbound without SNI.
pub(super) const UDP_PACKET_SNIFFER_REQUIRED_RESERVE: usize = 128;

struct SniffPermit(Arc<AtomicUsize>);

impl Drop for SniffPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UdpPendingSniffer {
    permit: Option<SniffPermit>,
    sniffer: QuicInitialSniffer,
    packets: Vec<UdpOriginalDstPacket>,
    retained_bytes: usize,
    initial: BpfRoutingResult,
    deadline: Instant,
    requires_sni: bool,
}

pub(super) struct UdpSnifferTable {
    pub(super) used: Arc<AtomicUsize>,
    entries: HashMap<UdpGenerationPinKey, UdpPendingSniffer>,
    next_expiry: Option<Instant>,
    optional_wait: Duration,
    metrics: Arc<ResidentDataplaneMetrics>,
}

impl UdpSnifferTable {
    pub(super) fn new(sniffing_timeout: Duration, metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        Self {
            entries: HashMap::new(),
            used: Arc::default(),
            next_expiry: None,
            optional_wait: sniffing_timeout.min(UDP_PACKET_SNIFFER_TTL),
            metrics,
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.next_expiry = None;
    }

    pub(super) fn contains_key(&self, key: &UdpGenerationPinKey) -> bool {
        self.entries.contains_key(key)
    }

    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.next_expiry
    }

    pub(super) fn take_expired(
        &mut self,
        now: Instant,
    ) -> Vec<(UdpGenerationPinKey, UdpSniffReady)> {
        if self.next_expiry.is_none_or(|deadline| deadline > now) {
            return Vec::new();
        }
        let mut next_expiry = None::<Instant>;
        let ready = self
            .entries
            .extract_if(|_, entry| {
                if entry.deadline <= now {
                    return true;
                }
                next_expiry =
                    Some(next_expiry.map_or(entry.deadline, |old| old.min(entry.deadline)));
                false
            })
            .collect::<Vec<_>>();
        self.next_expiry = next_expiry;
        ready
            .into_iter()
            .map(|(key, entry)| (key, self.finish_timed_out(entry)))
            .collect()
    }

    fn finish_timed_out(&self, entry: UdpPendingSniffer) -> UdpSniffReady {
        self.metrics.udp_sniff_timed_out(entry.requires_sni);
        entry.into_ready(String::new())
    }

    fn finish_resource_exhausted(&self, entry: UdpPendingSniffer) -> UdpSniffReady {
        self.metrics
            .udp_sniff_resource_budget_exhausted(entry.requires_sni);
        entry.into_ready(String::new())
    }
}

impl UdpPendingSniffer {
    fn into_ready(self, sniffed_domain: String) -> UdpSniffReady {
        UdpSniffReady {
            packets: self.packets,
            initial: self.initial,
            requires_sni: self.requires_sni,
            sniffed_domain,
            recheck_quic: false,
        }
    }

    fn retained_packet_bytes(packet: &UdpOriginalDstPacket) -> usize {
        packet.payload.retained_capacity() + std::mem::size_of::<UdpOriginalDstPacket>()
    }
}

pub(super) struct UdpSniffReady {
    pub(super) packets: Vec<UdpOriginalDstPacket>,
    pub(super) initial: BpfRoutingResult,
    pub(super) requires_sni: bool,
    pub(super) sniffed_domain: String,
    pub(super) recheck_quic: bool,
}

pub(super) enum UdpSniffDecision {
    Ready(UdpSniffReady),
    Pending,
    CapacityRejected,
}

pub(super) fn udp_sniff_reroute_decision(
    packet: UdpOriginalDstPacket,
    router: &ResidentUdpRouter,
    original_dst: SocketAddr,
    initial: BpfRoutingResult,
    sniffers: &mut UdpSnifferTable,
    now: Instant,
    expired: &mut Vec<(UdpGenerationPinKey, UdpSniffReady)>,
    previous_requires_sni: bool,
) -> UdpSniffDecision {
    let key = UdpGenerationPinKey {
        peer: packet.peer,
        original_dst,
    };
    if !router.needs_sniffed_domain_for_reroute(original_dst, initial) {
        let mut packets = sniffers
            .entries
            .remove(&key)
            .map_or_else(Vec::new, |entry| entry.packets);
        packets.push(packet);
        return UdpSniffDecision::Ready(UdpSniffReady {
            packets,
            initial,
            requires_sni: false,
            sniffed_domain: String::new(),
            recheck_quic: false,
        });
    }

    let pending = sniffers.entries.remove(&key);

    let (mut entry, result) = match pending {
        Some(mut entry) => {
            if entry.deadline <= now {
                entry.packets.push(packet);
                return UdpSniffDecision::Ready(sniffers.finish_timed_out(entry));
            }
            entry.retained_bytes += UdpPendingSniffer::retained_packet_bytes(&packet);
            let already_restarted = entry.sniffer.restarted();
            let result = entry.sniffer.inspect(&packet.payload);
            if !already_restarted && entry.sniffer.restarted() {
                // Datagrams from before Retry belong to the old flight. Drop
                // them when switching, while keeping the original deadline.
                entry.packets.clear();
                entry.retained_bytes = UdpPendingSniffer::retained_packet_bytes(&packet);
            }
            entry.packets.push(packet);
            (entry, result)
        }
        None => {
            let mut sniffer = QuicInitialSniffer::default();
            let error = match sniffer.inspect(&packet.payload) {
                Ok(sni) => {
                    let sniffed_domain = match sni {
                        QuicInitialSni::Name(domain) => domain,
                        QuicInitialSni::Absent => String::new(),
                    };
                    return UdpSniffDecision::Ready(UdpSniffReady {
                        packets: vec![packet],
                        initial,
                        requires_sni: false,
                        sniffed_domain,
                        recheck_quic: false,
                    });
                }
                Err(error) => error,
            };
            let budget_exhausted = error == SniffingError::QuicDecryptionBudgetExhausted;
            if !sniffer.has_initial() && !budget_exhausted {
                return UdpSniffDecision::Ready(UdpSniffReady {
                    packets: vec![packet],
                    initial,
                    requires_sni: previous_requires_sni,
                    sniffed_domain: String::new(),
                    recheck_quic: true,
                });
            }
            let requires_sni = previous_requires_sni
                || router.requires_sni_for_incomplete_initial(packet.peer, original_dst, initial);
            let wait = if initial.outbound == OUTBOUND_CONTROL_PLANE_ROUTING {
                UDP_PACKET_SNIFFER_TTL
            } else {
                sniffers.optional_wait
            };
            let retained_bytes = UdpPendingSniffer::retained_packet_bytes(&packet);
            let entry = UdpPendingSniffer {
                permit: None,
                sniffer,
                packets: vec![packet],
                retained_bytes,
                initial,
                deadline: now + wait,
                requires_sni,
            };
            (entry, Err(error))
        }
    };
    match result {
        Ok(QuicInitialSni::Name(domain)) => UdpSniffDecision::Ready(entry.into_ready(domain)),
        Ok(QuicInitialSni::Absent) => {
            let mut ready = entry.into_ready(String::new());
            ready.requires_sni = false;
            UdpSniffDecision::Ready(ready)
        }
        Err(SniffingError::NeedMore) if entry.deadline <= now => {
            UdpSniffDecision::Ready(sniffers.finish_timed_out(entry))
        }
        Err(SniffingError::NeedMore)
            if entry.retained_bytes > PACKET_SNIFFER_MAX_BUFFERED_BYTES =>
        {
            UdpSniffDecision::Ready(sniffers.finish_resource_exhausted(entry))
        }
        Err(SniffingError::DataTooLarge | SniffingError::QuicDecryptionBudgetExhausted) => {
            UdpSniffDecision::Ready(sniffers.finish_resource_exhausted(entry))
        }
        Err(SniffingError::NeedMore) => {
            let limit = if entry.requires_sni {
                UDP_PACKET_SNIFFER_MAX_ENTRIES
            } else {
                UDP_PACKET_SNIFFER_MAX_ENTRIES - UDP_PACKET_SNIFFER_REQUIRED_RESERVE
            };
            if entry.permit.is_none() {
                if sniffers.used.load(Ordering::Relaxed) >= limit {
                    expired.extend(sniffers.take_expired(now));
                }
                if sniffers
                    .used
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                        (used < limit).then_some(used + 1)
                    })
                    .is_err()
                {
                    if entry.requires_sni {
                        sniffers.metrics.udp_sniff_capacity_rejected();
                        return UdpSniffDecision::CapacityRejected;
                    }
                    sniffers.metrics.udp_sniff_capacity_fallback();
                    return UdpSniffDecision::Ready(entry.into_ready(String::new()));
                }
                entry.permit = Some(SniffPermit(sniffers.used.clone()));
            }
            sniffers.next_expiry = Some(
                sniffers
                    .next_expiry
                    .map_or(entry.deadline, |old| old.min(entry.deadline)),
            );
            sniffers.entries.insert(key, entry);
            UdpSniffDecision::Pending
        }
        Err(_) => UdpSniffDecision::Ready(entry.into_ready(String::new())),
    }
}
