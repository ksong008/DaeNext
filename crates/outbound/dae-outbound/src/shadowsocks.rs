pub mod aead {
    pub use dae_outbound_stream::shadowsocks::aead::*;
}
pub use dae_outbound_core::shadowsocks::{cipher, contract, link, metadata};
pub mod sip003_dataplane {
    pub use dae_outbound_stream::shadowsocks::sip003_dataplane::*;
}
pub mod sip003_tls_dataplane {
    pub use dae_outbound_stream::shadowsocks::sip003_tls_dataplane::*;
}
#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/shadowsocks/sip003_v2ray_plugin_dataplane.rs"]
mod sip003_v2ray_plugin_dataplane;
pub mod ss2022 {
    pub use dae_outbound_stream::shadowsocks::ss2022::*;
}
pub mod ss2022_tcp_dataplane {
    pub use dae_outbound_stream::shadowsocks::ss2022_tcp_dataplane::*;
}
pub mod ss2022_udp_dataplane {
    pub use dae_outbound_stream::shadowsocks::ss2022_udp_dataplane::*;
}
pub mod ssr_dataplane {
    pub use dae_outbound_stream::shadowsocks::ssr_dataplane::*;
}
pub mod ssr_link {
    pub use dae_outbound_stream::shadowsocks::ssr_link::*;
}
pub mod ssr_stream {
    pub use dae_outbound_stream::shadowsocks::ssr_stream::*;
}

pub use dae_outbound_core::shadowsocks::metadata::{MetadataType, ShadowsocksMetadata};
pub use dae_outbound_core::shadowsocks::{
    CipherFamily, CipherInfo, ShadowsocksLink, Sip003, Sip003Opts, classify_cipher,
};
pub use dae_outbound_stream::shadowsocks::aead::{
    AeadCipherSpec, AeadStreamCodec, AeadStreamFrameReader, AeadTcpSalts,
    SHADOWSOCKS_AEAD_TCP_BATCH_UPLOAD_BUFFER_SIZE, SHADOWSOCKS_AEAD_TCP_DOWNLOAD_BUFFER_SIZE,
    SHADOWSOCKS_AEAD_TCP_UPLOAD_BUFFER_SIZE, SHADOWSOCKS_AEAD_TCP_WIRE_READ_BUFFER_SIZE,
    ShadowsocksAeadTcpExchangeReport, ShadowsocksAeadUdpPacket, TAG_LEN, aead_cipher_specs,
    cipher_spec, decode_client_initial, decode_udp_packet, encode_client_initial,
    encode_server_payload, encode_udp_packet, read_client_initial_from_stream,
    read_encrypted_chunk_from_async_stream, read_encrypted_chunk_from_stream,
    read_encrypted_chunk_in_place_from_async_stream, tcp_exchange, tcp_exchange_over_stream,
};
pub use dae_outbound_stream::shadowsocks::sip003_dataplane::{
    Sip003SimpleObfsHttpExchangeReport, Sip003SimpleObfsHttpOptions, Sip003SimpleObfsHttpRequest,
    decode_simple_obfs_http_shadowsocks_request, encode_simple_obfs_http_shadowsocks_response,
    read_simple_obfs_http_request, simple_obfs_http_request_with_body,
    simple_obfs_http_shadowsocks_aead_exchange_over_stream,
};
pub use dae_outbound_stream::shadowsocks::sip003_tls_dataplane::{
    Sip003SimpleObfsTlsExchangeReport, Sip003SimpleObfsTlsOptions, Sip003SimpleObfsTlsRequest,
    decode_simple_obfs_tls_shadowsocks_request, encode_simple_obfs_tls_shadowsocks_response,
    read_simple_obfs_tls_client_hello, simple_obfs_tls_client_hello_with_body,
    simple_obfs_tls_shadowsocks_aead_exchange_over_stream,
};
pub use dae_outbound_stream::shadowsocks::ss2022_tcp_dataplane::{
    SS2022_TCP_RELAY_PAYLOAD_SIZE, SS2022_TCP_RELAY_UPLOAD_BUFFER_SIZE, Ss2022TcpClientRequest,
    Ss2022TcpClientStreamEncoder, Ss2022TcpExchangeReport, Ss2022TcpSalts,
    Ss2022TcpServerStreamDecoder, Ss2022TcpServerStreamStart,
    client_stream_encoder as ss2022_tcp_client_stream_encoder, decode_client_request,
    encode_client_initial as encode_ss2022_tcp_client_initial,
    encode_multi_psk_client_initial as encode_ss2022_tcp_multi_psk_client_initial,
    encode_multi_psk_server_response as encode_ss2022_tcp_multi_psk_server_response,
    encode_server_response as encode_ss2022_tcp_server_response,
    read_client_request_from_stream as read_ss2022_tcp_client_request_from_stream,
    read_multi_psk_client_request_from_stream as read_ss2022_tcp_multi_psk_client_request_from_stream,
    server_stream_decoder as ss2022_tcp_server_stream_decoder,
    server_stream_decoder_async as ss2022_tcp_server_stream_decoder_async,
    tcp_exchange as ss2022_tcp_exchange,
    tcp_exchange_over_stream as ss2022_tcp_exchange_over_stream,
    tcp_multi_psk_exchange_over_stream as ss2022_tcp_multi_psk_exchange_over_stream,
    unix_timestamp_now as ss2022_tcp_unix_timestamp_now,
};
pub use dae_outbound_stream::shadowsocks::ss2022_udp_dataplane::{
    Ss2022UdpCodec, Ss2022UdpDecodedPacket, Ss2022UdpEncodedPacket, Ss2022UdpReplayMetricsSnapshot,
    Ss2022UdpReplayPolicy, Ss2022UdpReplayTracker,
    decode_client_packet as decode_ss2022_udp_client_packet,
    decode_client_packet_with_replay as decode_ss2022_udp_client_packet_with_replay,
    encode_server_packet as encode_ss2022_udp_server_packet,
    unix_timestamp_now as ss2022_udp_unix_timestamp_now,
};
pub use dae_outbound_stream::shadowsocks::ssr_dataplane::{
    ShadowsocksRThreeLayerExchangeReport, ShadowsocksRThreeLayerOptions,
    ShadowsocksRThreeLayerRequest, encode_shadowsocksr_http_simple_response,
    read_shadowsocksr_http_simple_request, shadowsocksr_three_layer_tcp_exchange_over_stream,
};
pub use dae_outbound_stream::shadowsocks::ssr_link::ShadowsocksRLink;
pub use dae_outbound_stream::shadowsocks::ssr_stream::{
    ShadowsocksRStreamCipherSpec, ShadowsocksRStreamDecoder, ShadowsocksRStreamEncoder,
    shadowsocksr_http_simple_origin_request, shadowsocksr_stream_cipher_specs,
    shadowsocksr_stream_cipher_supported,
};
#[cfg(any(test, feature = "test-support"))]
pub use sip003_v2ray_plugin_dataplane::{
    Sip003V2rayPluginExchangeReport, Sip003V2rayPluginOptions, Sip003V2rayPluginRequest,
    encode_v2ray_plugin_muxed_shadowsocks_response, read_v2ray_plugin_muxed_shadowsocks_request,
    v2ray_plugin_tls_ws_mux_shadowsocks_aead_exchange_over_stream,
};
