use bytes::Buf;
use dae_outbound_stream::{mieru::MieruStream, socks5::Socks5Command};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const EXECUTOR: &str = "mieru-udp-over-tcp";

#[derive(Default)]
pub(in crate::udp) struct MieruUdpSession {
    stream: Option<UdpSharedIo<MieruStream<tokio::net::TcpStream>>>,
    plaintext: bytes::BytesMut,
}

fn frame(target: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    let packet =
        udp_packet::wrap_socket_addr(target, payload).map_err(|error| error.to_string())?;
    let length = u16::try_from(packet.len()).map_err(|_| "Mieru UDP packet is too large")?;
    let mut output = Vec::with_capacity(packet.len() + 4);
    output.push(0);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(&packet);
    output.push(255);
    Ok(output)
}

impl MieruUdpSession {
    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        let wire = frame(target, payload)?;
        if self.stream.is_none() {
            self.stream = Some(
                dae_resident_transport::open_mieru_session(
                    binding,
                    "0.0.0.0:0",
                    Socks5Command::UdpAssociate,
                )
                .await?
                .into(),
            );
        }
        write_async_tls_plain_all(
            self.stream.as_mut().unwrap(),
            &wire,
            "write Mieru UDP packet",
        )
        .await?;
        if let Some(response) = self.poll_response().await? {
            return Ok(response);
        }
        Ok(UdpExchangeResult::pending_response(EXECUTOR).with_session_executor(EXECUTOR))
    }

    pub(super) fn begin_dns_send(
        &mut self,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        let Some(stream) = &mut self.stream else {
            return Ok(None);
        };
        let wire = frame(target, payload)?;
        Ok(Some(ProxyDnsUdpSend::stream(stream.share()?, wire, false)))
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        poll_future_once(self.wait_response())
            .await
            .transpose()
            .map(Option::flatten)
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        let Some(stream) = &mut self.stream else {
            return std::future::pending().await;
        };
        loop {
            if self.plaintext.len() >= 3 {
                if self.plaintext[0] != 0 {
                    return Err("invalid Mieru UDP packet prefix".to_owned());
                }
                let length =
                    usize::from(u16::from_be_bytes([self.plaintext[1], self.plaintext[2]]));
                if self.plaintext.len() >= length + 4 {
                    if self.plaintext[length + 3] != 255 {
                        return Err("invalid Mieru UDP packet suffix".to_owned());
                    }
                    let decoded = udp_packet::unwrap(&self.plaintext[3..3 + length])
                        .map_err(|error| error.to_string())?;
                    let result = UdpExchangeResult::new(decoded.payload, EXECUTOR)
                        .with_session_executor(EXECUTOR);
                    let result = match decoded.target.socket_addr() {
                        Some(source) => result.with_decoded_response_identity(Some(source), None),
                        None => result.with_rejected_response_identity(
                            UdpResponseDropReason::MalformedIdentity,
                        ),
                    };
                    self.plaintext.advance(length + 4);
                    return Ok(Some(result));
                }
            }
            self.plaintext.reserve(4096);
            if stream
                .read_buf(&mut self.plaintext)
                .await
                .map_err(|error| format!("read Mieru UDP packet: {error}"))?
                == 0
            {
                return Err("Mieru UDP stream closed".to_owned());
            }
        }
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.shutdown().await;
        }
    }
}
