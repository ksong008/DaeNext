use super::*;

pub(super) async fn read_vmess_grpc_payload(
    underlay: &mut VmessAeadUdpUnderlay,
    mode: UdpStreamReadMode,
) -> Result<Option<Vec<u8>>, String> {
    let VmessAeadUdpUnderlay::GrpcTls { response_rx, .. } = underlay else {
        return Err("VMess gRPC payload reader received non-gRPC underlay".to_owned());
    };
    let response_rx = response_rx
        .as_mut()
        .ok_or_else(|| "VMess gRPC response reader is not initialized".to_owned())?;
    receive_vmess_grpc_payload(response_rx, mode).await
}

pub(super) async fn receive_vmess_grpc_payload(
    receiver: &mut tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
    mode: UdpStreamReadMode,
) -> Result<Option<Vec<u8>>, String> {
    let received = if mode.waits_for_readiness() {
        receiver.recv().await
    } else {
        match receiver.try_recv() {
            Ok(received) => Some(received),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => return Ok(None),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => None,
        }
    };
    match received {
        Some(Ok(payload)) => Ok(Some(payload)),
        Some(Err(err)) => Err(err),
        None => Err("VMess gRPC response reader disconnected".to_owned()),
    }
}

pub(super) fn start_vmess_grpc_response_reader(
    underlay: &mut VmessAeadUdpUnderlay,
    request: vmess::VMessAeadTcpRequest,
) -> Result<(), String> {
    let VmessAeadUdpUnderlay::GrpcTls {
        response,
        response_rx,
        response_reader,
        ..
    } = underlay
    else {
        return Err("VMess gRPC response reader received non-gRPC underlay".to_owned());
    };
    let response = response
        .take()
        .ok_or_else(|| "VMess gRPC response stream is not available".to_owned())?;
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    *response_rx = Some(rx);
    *response_reader = Some(tokio::spawn(async move {
        run_vmess_grpc_response_reader(response, request, tx).await;
    }));
    Ok(())
}

async fn run_vmess_grpc_response_reader(
    mut response: GrpcH2Response,
    request: vmess::VMessAeadTcpRequest,
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
) {
    let grpc_mode = response.grpc_mode();
    let mut hunk_buffer = GrpcHunkReadBuffer::with_mode(grpc_mode);
    let mut encrypted = Vec::new();
    let mut encrypted_cursor = 0_usize;
    let mut decoder = None;
    let result: Result<(), String> = async {
        loop {
            let bytes = response
                .next_data()
                .await?
                .ok_or_else(|| "VMess gRPC response stream closed".to_owned())?;
            hunk_buffer.extend_from_slice(&bytes);
            while let Some(payload) = hunk_buffer.next_payload()? {
                compact_vmess_response_buffer(&mut encrypted, &mut encrypted_cursor);
                encrypted.extend_from_slice(payload);
                if decoder.is_none() {
                    decoder = vmess::aead_tcp_response_reader_from_buffer(&mut encrypted, &request)
                        .map_err(|err| format!("read VMess gRPC UDP response header: {err}"))?;
                }
                let Some(reader) = decoder.as_mut() else {
                    continue;
                };
                while let Some(payload) = reader
                    .try_read_chunk_in_place_from_buffer(&mut encrypted, &mut encrypted_cursor)
                    .map_err(|err| format!("read VMess gRPC UDP response packet: {err}"))?
                {
                    tx.send(Ok(payload.to_vec()))
                        .await
                        .map_err(|_| "VMess gRPC response consumer stopped".to_owned())?;
                }
                compact_vmess_response_buffer(&mut encrypted, &mut encrypted_cursor);
            }
        }
    }
    .await;
    if let Err(err) = result {
        let _ = tx.send(Err(err)).await;
    }
}
