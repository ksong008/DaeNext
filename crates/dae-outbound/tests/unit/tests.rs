use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use crate::*;

#[path = "tests/helpers.rs"]
mod helpers;
use helpers::*;

#[path = "tests/dataplane_anytls_frames.rs"]
mod dataplane_anytls_frames;
#[path = "tests/dataplane_anytls_stream_lifecycle.rs"]
mod dataplane_anytls_stream_lifecycle;
#[path = "tests/dataplane_anytls_udp_packet_stream.rs"]
mod dataplane_anytls_udp_packet_stream;
#[path = "tests/dataplane_base.rs"]
mod dataplane_base;
#[path = "tests/dataplane_http_proxy_application_protocol.rs"]
mod dataplane_http_proxy_application_protocol;
#[path = "tests/dataplane_http_proxy_tls.rs"]
mod dataplane_http_proxy_tls;
#[path = "tests/dataplane_hysteria2_quic.rs"]
mod dataplane_hysteria2_quic;
#[path = "tests/dataplane_hysteria2_underlay.rs"]
mod dataplane_hysteria2_underlay;
#[path = "tests/dataplane_juicity_auth_lifecycle.rs"]
mod dataplane_juicity_auth_lifecycle;
#[path = "tests/dataplane_juicity_auth_stream.rs"]
mod dataplane_juicity_auth_stream;
#[path = "tests/dataplane_juicity_certchain.rs"]
mod dataplane_juicity_certchain;
#[path = "tests/dataplane_juicity_client_integration.rs"]
mod dataplane_juicity_client_integration;
#[path = "tests/dataplane_juicity_congestion.rs"]
mod dataplane_juicity_congestion;
#[path = "tests/dataplane_juicity_ekm_auth.rs"]
mod dataplane_juicity_ekm_auth;
#[path = "tests/dataplane_juicity_h3_dependencies.rs"]
mod dataplane_juicity_h3_dependencies;
#[path = "tests/dataplane_juicity_h3_loopback.rs"]
mod dataplane_juicity_h3_loopback;
#[path = "tests/dataplane_juicity_live_auth_stream.rs"]
mod dataplane_juicity_live_auth_stream;
#[path = "tests/dataplane_juicity_live_certchain.rs"]
mod dataplane_juicity_live_certchain;
#[path = "tests/dataplane_juicity_outbound_selection.rs"]
mod dataplane_juicity_outbound_selection;
#[path = "tests/dataplane_juicity_packet_conn.rs"]
mod dataplane_juicity_packet_conn;
#[path = "tests/dataplane_juicity_packet_state.rs"]
mod dataplane_juicity_packet_state;
#[path = "tests/dataplane_juicity_runtime.rs"]
mod dataplane_juicity_runtime;
#[path = "tests/dataplane_juicity_stream_packet_conn.rs"]
mod dataplane_juicity_stream_packet_conn;
#[path = "tests/dataplane_shadowsocks_2022_tcp_multi_psk.rs"]
mod dataplane_shadowsocks_2022_tcp_multi_psk;
#[path = "tests/dataplane_shadowsocks_2022_tcp_single_psk.rs"]
mod dataplane_shadowsocks_2022_tcp_single_psk;
#[path = "tests/dataplane_shadowsocks_2022_udp.rs"]
mod dataplane_shadowsocks_2022_udp;
#[path = "tests/dataplane_shadowsocks_simple_obfs_http.rs"]
mod dataplane_shadowsocks_simple_obfs_http;
#[path = "tests/dataplane_shadowsocks_simple_obfs_tls.rs"]
mod dataplane_shadowsocks_simple_obfs_tls;
#[path = "tests/dataplane_shadowsocks_v2ray_plugin.rs"]
mod dataplane_shadowsocks_v2ray_plugin;
#[path = "tests/dataplane_shadowsocksr_http_simple.rs"]
mod dataplane_shadowsocksr_http_simple;
#[path = "tests/dataplane_trojan.rs"]
mod dataplane_trojan;
#[path = "tests/dataplane_trojan_grpc.rs"]
mod dataplane_trojan_grpc;
#[path = "tests/dataplane_trojan_grpc_cleanup.rs"]
mod dataplane_trojan_grpc_cleanup;
#[path = "tests/dataplane_trojan_grpc_http2.rs"]
mod dataplane_trojan_grpc_http2;
#[path = "tests/dataplane_trojan_httpupgrade.rs"]
mod dataplane_trojan_httpupgrade;
#[path = "tests/dataplane_trojan_inner_shadowsocks.rs"]
mod dataplane_trojan_inner_shadowsocks;
#[path = "tests/dataplane_trojan_reality_aead.rs"]
mod dataplane_trojan_reality_aead;
#[path = "tests/dataplane_trojan_tls.rs"]
mod dataplane_trojan_tls;
#[path = "tests/dataplane_trojan_tls_fragment.rs"]
mod dataplane_trojan_tls_fragment;
#[path = "tests/dataplane_trojan_utls_fingerprint.rs"]
mod dataplane_trojan_utls_fingerprint;
#[path = "tests/dataplane_trojan_wss.rs"]
mod dataplane_trojan_wss;
#[path = "tests/dataplane_trojan_wss_inner_shadowsocks.rs"]
mod dataplane_trojan_wss_inner_shadowsocks;
#[path = "tests/dataplane_tuic_quic.rs"]
mod dataplane_tuic_quic;
#[path = "tests/dataplane_tuic_underlay.rs"]
mod dataplane_tuic_underlay;
#[path = "tests/dataplane_vless.rs"]
mod dataplane_vless;
#[path = "tests/dataplane_vless_vmess_grpc.rs"]
mod dataplane_vless_vmess_grpc;
#[path = "tests/dataplane_vless_vmess_tls_wrappers.rs"]
mod dataplane_vless_vmess_tls_wrappers;
#[path = "tests/dataplane_vless_vmess_utls_builder.rs"]
mod dataplane_vless_vmess_utls_builder;
#[path = "tests/dataplane_vless_vmess_utls_parser.rs"]
mod dataplane_vless_vmess_utls_parser;
#[path = "tests/dataplane_vless_vmess_utls_template.rs"]
mod dataplane_vless_vmess_utls_template;
#[path = "tests/dataplane_vless_vmess_xhttp_h3.rs"]
mod dataplane_vless_vmess_xhttp_h3;
#[path = "tests/dataplane_vless_vmess_xhttp_http2.rs"]
mod dataplane_vless_vmess_xhttp_http2;
#[path = "tests/dataplane_vless_xhttp_xmux.rs"]
mod dataplane_vless_xhttp_xmux;
#[path = "tests/dataplane_vmess.rs"]
mod dataplane_vmess;
#[path = "tests/group_policy.rs"]
mod group_policy;
#[path = "tests/matrix_extension_capability.rs"]
mod matrix_extension_capability;
#[path = "tests/production_matrix.rs"]
mod production_matrix;
#[path = "tests/protocol_fixture_semantics.rs"]
mod protocol_fixture_semantics;
#[path = "tests/protocol_modern.rs"]
mod protocol_modern;
#[path = "tests/protocol_shadowsocks_trojan.rs"]
mod protocol_shadowsocks_trojan;
#[path = "tests/protocol_socks_http.rs"]
mod protocol_socks_http;
#[path = "tests/protocol_vmess_vless.rs"]
mod protocol_vmess_vless;
#[path = "tests/security_underlay_capability.rs"]
mod security_underlay_capability;
#[path = "tests/shared_transport_contract.rs"]
mod shared_transport_contract;
#[path = "tests/shared_transport_dataplane.rs"]
mod shared_transport_dataplane;
#[path = "tests/shared_transport_tls_underlay.rs"]
mod shared_transport_tls_underlay;
#[path = "tests/source_shape_reconciliation.rs"]
mod source_shape_reconciliation;
#[path = "tests/source_shape_registry.rs"]
mod source_shape_registry;
#[path = "tests/stream_wrapper_capability.rs"]
mod stream_wrapper_capability;
