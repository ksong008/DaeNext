use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use crate::*;

#[path = "outbound/helpers.rs"]
mod helpers;
use helpers::*;

#[path = "outbound/dataplane_anytls_frames.rs"]
mod dataplane_anytls_frames;
#[path = "outbound/dataplane_anytls_stream_lifecycle.rs"]
mod dataplane_anytls_stream_lifecycle;
#[path = "outbound/dataplane_anytls_udp_packet_stream.rs"]
mod dataplane_anytls_udp_packet_stream;
#[path = "outbound/dataplane_base.rs"]
mod dataplane_base;
#[path = "outbound/dataplane_http_proxy_application_protocol.rs"]
mod dataplane_http_proxy_application_protocol;
#[path = "outbound/dataplane_http_proxy_tls.rs"]
mod dataplane_http_proxy_tls;
#[path = "outbound/dataplane_hysteria2_quic.rs"]
mod dataplane_hysteria2_quic;
#[path = "outbound/dataplane_hysteria2_underlay.rs"]
mod dataplane_hysteria2_underlay;
#[path = "outbound/dataplane_juicity_auth_lifecycle.rs"]
mod dataplane_juicity_auth_lifecycle;
#[path = "outbound/dataplane_juicity_auth_stream.rs"]
mod dataplane_juicity_auth_stream;
#[path = "outbound/dataplane_juicity_certchain.rs"]
mod dataplane_juicity_certchain;
#[path = "outbound/dataplane_juicity_client_integration.rs"]
mod dataplane_juicity_client_integration;
#[path = "outbound/dataplane_juicity_congestion.rs"]
mod dataplane_juicity_congestion;
#[path = "outbound/dataplane_juicity_ekm_auth.rs"]
mod dataplane_juicity_ekm_auth;
#[path = "outbound/dataplane_juicity_h3_dependencies.rs"]
mod dataplane_juicity_h3_dependencies;
#[path = "outbound/dataplane_juicity_h3_loopback.rs"]
mod dataplane_juicity_h3_loopback;
#[path = "outbound/dataplane_juicity_live_auth_stream.rs"]
mod dataplane_juicity_live_auth_stream;
#[path = "outbound/dataplane_juicity_live_certchain.rs"]
mod dataplane_juicity_live_certchain;
#[path = "outbound/dataplane_juicity_outbound_selection.rs"]
mod dataplane_juicity_outbound_selection;
#[path = "outbound/dataplane_juicity_packet_conn.rs"]
mod dataplane_juicity_packet_conn;
#[path = "outbound/dataplane_juicity_packet_state.rs"]
mod dataplane_juicity_packet_state;
#[path = "outbound/dataplane_juicity_runtime.rs"]
mod dataplane_juicity_runtime;
#[path = "outbound/dataplane_juicity_stream_packet_conn.rs"]
mod dataplane_juicity_stream_packet_conn;
#[path = "outbound/dataplane_shadowsocks_2022_tcp_multi_psk.rs"]
mod dataplane_shadowsocks_2022_tcp_multi_psk;
#[path = "outbound/dataplane_shadowsocks_2022_tcp_single_psk.rs"]
mod dataplane_shadowsocks_2022_tcp_single_psk;
#[path = "outbound/dataplane_shadowsocks_2022_udp.rs"]
mod dataplane_shadowsocks_2022_udp;
#[path = "outbound/dataplane_shadowsocks_simple_obfs_http.rs"]
mod dataplane_shadowsocks_simple_obfs_http;
#[path = "outbound/dataplane_shadowsocks_simple_obfs_tls.rs"]
mod dataplane_shadowsocks_simple_obfs_tls;
#[path = "outbound/dataplane_shadowsocks_v2ray_plugin.rs"]
mod dataplane_shadowsocks_v2ray_plugin;
#[path = "outbound/dataplane_shadowsocksr_http_simple.rs"]
mod dataplane_shadowsocksr_http_simple;
#[path = "outbound/dataplane_trojan.rs"]
mod dataplane_trojan;
#[path = "outbound/dataplane_trojan_grpc.rs"]
mod dataplane_trojan_grpc;
#[path = "outbound/dataplane_trojan_grpc_cleanup.rs"]
mod dataplane_trojan_grpc_cleanup;
#[path = "outbound/dataplane_trojan_grpc_http2.rs"]
mod dataplane_trojan_grpc_http2;
#[path = "outbound/dataplane_trojan_httpupgrade.rs"]
mod dataplane_trojan_httpupgrade;
#[path = "outbound/dataplane_trojan_inner_shadowsocks.rs"]
mod dataplane_trojan_inner_shadowsocks;
#[path = "outbound/dataplane_trojan_reality_aead.rs"]
mod dataplane_trojan_reality_aead;
#[path = "outbound/dataplane_trojan_tls.rs"]
mod dataplane_trojan_tls;
#[path = "outbound/dataplane_trojan_tls_fragment.rs"]
mod dataplane_trojan_tls_fragment;
#[path = "outbound/dataplane_trojan_utls_fingerprint.rs"]
mod dataplane_trojan_utls_fingerprint;
#[path = "outbound/dataplane_trojan_wss.rs"]
mod dataplane_trojan_wss;
#[path = "outbound/dataplane_trojan_wss_inner_shadowsocks.rs"]
mod dataplane_trojan_wss_inner_shadowsocks;
#[path = "outbound/dataplane_tuic_quic.rs"]
mod dataplane_tuic_quic;
#[path = "outbound/dataplane_tuic_underlay.rs"]
mod dataplane_tuic_underlay;
#[path = "outbound/dataplane_vless.rs"]
mod dataplane_vless;
#[path = "outbound/dataplane_vless_vmess_grpc.rs"]
mod dataplane_vless_vmess_grpc;
#[path = "outbound/dataplane_vless_vmess_tls_wrappers.rs"]
mod dataplane_vless_vmess_tls_wrappers;
#[path = "outbound/dataplane_vless_vmess_utls_builder.rs"]
mod dataplane_vless_vmess_utls_builder;
#[path = "outbound/dataplane_vless_vmess_utls_parser.rs"]
mod dataplane_vless_vmess_utls_parser;
#[path = "outbound/dataplane_vless_vmess_utls_template.rs"]
mod dataplane_vless_vmess_utls_template;
#[path = "outbound/dataplane_vless_vmess_xhttp_h3.rs"]
mod dataplane_vless_vmess_xhttp_h3;
#[path = "outbound/dataplane_vless_vmess_xhttp_http2.rs"]
mod dataplane_vless_vmess_xhttp_http2;
#[path = "outbound/dataplane_vless_xhttp_xmux.rs"]
mod dataplane_vless_xhttp_xmux;
#[path = "outbound/dataplane_vmess.rs"]
mod dataplane_vmess;
#[path = "outbound/group_policy.rs"]
mod group_policy;
#[path = "outbound/matrix_extension_capability.rs"]
mod matrix_extension_capability;
#[path = "outbound/production_matrix.rs"]
mod production_matrix;
#[path = "outbound/protocol_fixture_semantics.rs"]
mod protocol_fixture_semantics;
#[path = "outbound/protocol_modern.rs"]
mod protocol_modern;
#[path = "outbound/protocol_shadowsocks_trojan.rs"]
mod protocol_shadowsocks_trojan;
#[path = "outbound/protocol_socks_http.rs"]
mod protocol_socks_http;
#[path = "outbound/protocol_vmess_vless.rs"]
mod protocol_vmess_vless;
#[path = "outbound/security_underlay_capability.rs"]
mod security_underlay_capability;
#[path = "outbound/shared_transport_contract.rs"]
mod shared_transport_contract;
#[path = "outbound/shared_transport_dataplane.rs"]
mod shared_transport_dataplane;
#[path = "outbound/shared_transport_tls_underlay.rs"]
mod shared_transport_tls_underlay;
#[path = "outbound/source_shape_reconciliation.rs"]
mod source_shape_reconciliation;
#[path = "outbound/source_shape_registry.rs"]
mod source_shape_registry;
#[path = "outbound/stream_wrapper_capability.rs"]
mod stream_wrapper_capability;
