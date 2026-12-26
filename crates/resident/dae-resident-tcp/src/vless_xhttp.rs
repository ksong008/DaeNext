use super::*;
use dae_outbound_stream::vless::VlessEncryptionClient;

pub struct EncryptedVlessXhttp {
    pub stream: VlessEncryptedStream<SpawnedLogicalStream>,
    pub(crate) underlay: &'static str,
    pub(crate) version: ResidentXhttpHttpVersion,
    pub(crate) separate: bool,
}

/// Open one logical stream. The caller owns its deadline, cancellation and relay.
pub async fn open_encrypted_vless_xhttp(
    selection: &TcpProxySelection,
    encryption: VlessEncryptionClient,
    request: Vec<u8>,
    native_probe: bool,
) -> Result<EncryptedVlessXhttp, String> {
    let (logical, underlay, version, separate, mode, suffix) = match selection.proxy.xhttp_mode {
        ResidentXhttpMode::PacketUp => {
            let parts = open_xhttp_packet_up_parts(&selection.proxy, selection.mptcp).await?;
            let (underlay, version, separate) = (
                parts.upload_underlay,
                parts.upload_http_version,
                parts.download_separate,
            );
            (
                spawn_xhttp_packet_up_payload_stream(parts),
                underlay,
                version,
                separate,
                "packet-up",
                " packet-up",
            )
        }
        ResidentXhttpMode::StreamUp | ResidentXhttpMode::StreamOne => {
            let parts =
                open_xhttp_stream_parts(&selection.proxy, selection.mptcp, Bytes::new()).await?;
            let (underlay, version, separate) = (
                parts.upload_underlay,
                parts.upload_http_version,
                parts.download_separate,
            );
            (
                spawn_xhttp_stream_payload_stream(parts),
                underlay,
                version,
                separate,
                "stream",
                "",
            )
        }
    };
    let native = if native_probe { "native " } else { "" };
    let mut stream = VlessEncryptedStream::handshake(logical, encryption)
        .await
        .map_err(|err| format!("VLESS Encryption xHTTP {mode} handshake: {err}"))?;
    stream
        .write_all(&request)
        .await
        .map_err(|err| format!("write {native}VLESS encrypted xHTTP{suffix} request: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("flush {native}VLESS encrypted xHTTP{suffix} request: {err}"))?;
    Ok(EncryptedVlessXhttp {
        stream,
        underlay,
        version,
        separate,
    })
}
