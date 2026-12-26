use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use ::lifecycle::events::{
    ResidentEventAdmission, ResidentEventKind, ResidentEventMetadata, admit_event,
    append_admitted_event, append_event_with_metadata,
};
#[cfg(test)]
use ::quic::{
    hysteria2::{Hysteria2UdpMessage, decode_hysteria2_udp_message, encode_hysteria2_udp_message},
    juicity::{decode_stream_packet_frame, seal_stream_packet_frame},
    tuic::{TuicUdpPacket, decode_tuic_udp_packet, encode_tuic_udp_packet},
};
use ::transport::inherit_quic_endpoint_observation;
#[cfg(test)]
use adapters::{
    ResidentHysteria2ObfsPlan, ResidentProxyProtocolPlan, ResidentXhttpMode, UdpPacketSemantics,
};
use adapters::{ResidentProxyBinding, ResidentProxyPlan, resident_udp_chain_admission};
#[cfg(test)]
use datapath::udp_io::UdpOriginalDstRecvError;
use datapath::udp_io::{UdpBatchReceiver, UdpOriginalDstPacket, UdpPayload, UdpPayloadPool};
#[cfg(test)]
use dialer::socks5::Socks5Address;
use serde_json::json;
#[cfg(test)]
use stream::shared_transport::GrpcMode;
use tokio::time;

#[cfg(test)]
use super::plan::share_resident_proxy_groups;
use super::plan::{ResidentProxyGroupPlan, SharedResidentProxyGroupMap};
use super::*;

fn admit_udp_payload(
    payload: &mut UdpPayload,
    admission: &ResidentUdpPayloadAdmission,
) -> Result<(), ResidentUdpPayloadAdmissionError> {
    let permit = admission.try_acquire(payload.retained_capacity())?;
    let _ = payload.attach_payload_reservation(permit.into_payload_reservation());
    Ok(())
}

#[cfg(test)]
use ::udp::vless_udp_length_frame;
pub(crate) use ::udp::*;

mod worker;
pub(super) use self::worker::*;
mod manager;
pub(crate) use self::manager::UdpGenerationServices;
use self::manager::*;
mod proxy_dns_forwarder;
pub(super) use self::proxy_dns_forwarder::*;
mod probe_dns;
pub(super) use self::probe_dns::*;

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
