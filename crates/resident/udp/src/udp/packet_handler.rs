// UDP packet handlers keep transport-specific context and event metrics explicit.
#![allow(clippy::too_many_arguments)]

use super::*;
use serde_json::Value;

pub fn resident_dns_udp_exchange_result(
    original_dst: SocketAddr,
    response: Vec<u8>,
) -> (ResidentEventKind, UdpExchangeResult) {
    (
        ResidentEventKind::UdpDnsPacketFinished,
        resident_dns_udp_result(original_dst, response),
    )
}

fn resident_dns_udp_result(original_dst: SocketAddr, response: Vec<u8>) -> UdpExchangeResult {
    UdpExchangeResult::new(response, "resident-dns-udp")
        .with_session_executor("tokio-dns-datagram")
        .with_underlay_reuse("not-required-independent-datagram")
        .with_session_bound_response_identity(original_dst, None)
}

pub(super) fn record_udp_exchange_result(
    proxy: &ResidentProxyPlan,
    payload_len: usize,
    dscp: u8,
    event_file: &std::path::Path,
    event_lock: &Mutex<()>,
    metrics: &ResidentDataplaneMetrics,
    udp_reply: &UdpReplyHandle,
    packet_session: &UdpSessionKey,
    exchange: Result<(ResidentEventKind, UdpExchangeResult), String>,
    last_activity: &mut time::Instant,
) -> bool {
    record_udp_session_exchange_result(
        proxy,
        packet_session.peer(),
        packet_session.original_destination(),
        payload_len,
        true,
        Some(dscp),
        event_file,
        event_lock,
        metrics,
        udp_reply,
        packet_session,
        exchange,
        last_activity,
    )
}

pub(super) fn record_udp_session_response_result(
    proxy: &ResidentProxyPlan,
    peer: SocketAddr,
    original_dst: SocketAddr,
    event_file: &std::path::Path,
    event_lock: &Mutex<()>,
    metrics: &ResidentDataplaneMetrics,
    udp_reply: &UdpReplyHandle,
    packet_session: &UdpSessionKey,
    exchange: Result<(ResidentEventKind, UdpExchangeResult), String>,
    last_activity: &mut time::Instant,
) -> bool {
    record_udp_session_exchange_result(
        proxy,
        peer,
        original_dst,
        0,
        false,
        None,
        event_file,
        event_lock,
        metrics,
        udp_reply,
        packet_session,
        exchange,
        last_activity,
    )
}

fn record_udp_session_exchange_result(
    proxy: &ResidentProxyPlan,
    peer: SocketAddr,
    original_dst: SocketAddr,
    request_len: usize,
    count_upload: bool,
    dscp: Option<u8>,
    event_file: &std::path::Path,
    event_lock: &Mutex<()>,
    metrics: &ResidentDataplaneMetrics,
    udp_reply: &UdpReplyHandle,
    packet_session: &UdpSessionKey,
    exchange: Result<(ResidentEventKind, UdpExchangeResult), String>,
    last_activity: &mut time::Instant,
) -> bool {
    if count_upload {
        metrics.add_upload(request_len);
    }
    match exchange {
        Ok((event_kind, mut response)) => {
            if count_upload {
                metrics.udp_proxy_upload_completed();
            }
            let (response_len, response_validation, forwarded_payload) = if response.reply_forwarded
            {
                metrics.udp_response_received();
                let expectation = response.fixed_target_expectation(original_dst);
                let payload = response.take_fixed_target_payload(expectation);
                let response_len = payload.payload_len();
                let validation = payload.validation();
                (response_len, Some(validation), payload.into_payload().ok())
            } else {
                (0, None, None)
            };
            if let Some(validation) = response_validation {
                match validation {
                    UdpFixedTargetValidation::Validated => metrics.udp_response_validated(),
                    UdpFixedTargetValidation::CompatibilityUnverified => {
                        metrics.udp_response_compatibility_unverified()
                    }
                    UdpFixedTargetValidation::Dropped(_) => {
                        metrics.udp_response_dropped(response_len)
                    }
                }
                response.reply_forwarded = validation.should_forward();
            }
            let validated = response_validation == Some(UdpFixedTargetValidation::Validated);
            if let Some(payload) = forwarded_payload {
                *last_activity = time::Instant::now();
                if let Err(err) = udp_reply.try_send_detached(original_dst, peer, payload, true) {
                    if err.should_log() {
                        append_event_with_metadata(
                            event_file,
                            event_lock,
                            ResidentEventMetadata::new(ResidentEventKind::UdpReplyFailed),
                            || json!({"event": ResidentEventKind::UdpReplyFailed.name(), "peer": resident_socket_addr_display(peer), "original_dst": resident_socket_addr_display(original_dst), "error": err.to_string()}),
                        );
                    }
                    return validated;
                }
            }
            let event_kind = if matches!(
                response_validation,
                Some(UdpFixedTargetValidation::Dropped(_))
            ) {
                if event_kind == ResidentEventKind::UdpDnsPacketFinished {
                    ResidentEventKind::DnsReplyDropped
                } else {
                    ResidentEventKind::UdpReplyDropped
                }
            } else {
                event_kind
            };
            append_event_with_metadata(
                event_file,
                event_lock,
                ResidentEventMetadata::new(event_kind).with_route_log_context(),
                || {
                    let handler = resident_udp_proxy_handler_name(proxy);
                    let network = udp_network_name(original_dst);
                    let mut event_json = udp_exchange_base_event(
                        event_kind.name(),
                        proxy,
                        peer,
                        original_dst,
                        handler,
                        network,
                        true,
                        packet_session,
                    );
                    if let Some(map) = event_json.as_object_mut() {
                        map.insert("request_len".to_owned(), Value::from(request_len));
                        map.insert("response_len".to_owned(), Value::from(response_len));
                        map.insert(
                            "reply_forwarded".to_owned(),
                            Value::from(response.reply_forwarded),
                        );
                        if let Some(validation) = response_validation {
                            map.insert(
                                "response_identity_validation".to_owned(),
                                Value::from(validation.label()),
                            );
                            if let Some(reason) = validation.drop_reason() {
                                map.insert(
                                    "response_drop_reason".to_owned(),
                                    Value::from(reason.label()),
                                );
                            }
                        }
                        if let Some(dscp) = dscp {
                            map.insert("dscp".to_owned(), Value::from(dscp));
                        }
                    }
                    response.append_execution_fields(&mut event_json, handler, &proxy.graph_id);
                    if let Some(tls_underlay) = response.tls_underlay {
                        event_json["tls_underlay"] = json!(tls_underlay);
                    }
                    if let Some(quic_underlay) = response.quic_underlay {
                        event_json["quic_underlay"] = json!(quic_underlay);
                    }
                    response.append_session_fields(&mut event_json);
                    event_json
                },
            );
            validated
        }
        Err(err) => {
            append_event_with_metadata(
                event_file,
                event_lock,
                ResidentEventMetadata::new(ResidentEventKind::UdpExchangeFailed),
                || {
                    let handler = resident_udp_proxy_handler_name(proxy);
                    let network = udp_network_name(original_dst);
                    let mut event_json = udp_exchange_base_event(
                        "udp_exchange_failed",
                        proxy,
                        peer,
                        original_dst,
                        handler,
                        network,
                        false,
                        packet_session,
                    );
                    if let Some(map) = event_json.as_object_mut() {
                        map.insert("error".to_owned(), Value::String(err));
                        if let Some(dscp) = dscp {
                            map.insert("dscp".to_owned(), Value::from(dscp));
                        }
                    }
                    event_json
                },
            );
            false
        }
    }
}

fn udp_network_name(addr: SocketAddr) -> &'static str {
    resident_udp_network_name(addr)
}

fn udp_exchange_base_event(
    event: &str,
    proxy: &ResidentProxyPlan,
    peer: SocketAddr,
    original_dst: SocketAddr,
    handler: &'static str,
    network: &'static str,
    include_sniffed: bool,
    packet_session: &UdpSessionKey,
) -> Value {
    let mut map = serde_json::Map::with_capacity(18);
    map.insert("event".to_owned(), Value::String(event.to_owned()));
    map.insert(
        "peer".to_owned(),
        Value::String(resident_socket_addr_display(peer)),
    );
    map.insert(
        "original_dst".to_owned(),
        Value::String(resident_socket_addr_display(original_dst)),
    );
    map.insert(
        "proxy_group".to_owned(),
        Value::String(proxy.group_name.clone()),
    );
    map.insert(
        "group_policy".to_owned(),
        Value::String(proxy.group_policy.clone()),
    );
    map.insert("node_tag".to_owned(), Value::String(proxy.node_tag.clone()));
    map.insert("network".to_owned(), Value::String(network.to_owned()));
    map.insert(
        "outbound".to_owned(),
        Value::String(proxy.group_name.clone()),
    );
    map.insert(
        "policy".to_owned(),
        Value::String(proxy.group_policy.clone()),
    );
    map.insert("dialer".to_owned(), Value::String(proxy.node_tag.clone()));
    if include_sniffed {
        map.insert("sniffed".to_owned(), Value::String(String::new()));
    }
    map.insert(
        "ip".to_owned(),
        Value::String(resident_socket_addr_display(original_dst)),
    );
    map.insert(
        "protocol".to_owned(),
        Value::String(proxy.protocol.to_owned()),
    );
    map.insert("handler".to_owned(), Value::String(handler.to_owned()));
    map.insert("graphId".to_owned(), Value::String(proxy.graph_id.clone()));
    map.insert("packetSession".to_owned(), packet_session.to_value());
    Value::Object(map)
}

#[cfg(test)]
#[path = "../../tests/unit/udp/packet_handler.rs"]
mod tests;
