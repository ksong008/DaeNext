use super::*;

pub(in crate::udp) fn test_reply_handle(
    metrics: Arc<ResidentDataplaneMetrics>,
) -> (UdpReplyHandle, mpsc::Receiver<Vec<u8>>, JoinHandle<()>) {
    let (sender, mut receiver) = mpsc::channel::<UdpReplyRequest>(16);
    let (delivered, packets) = mpsc::channel(64);
    let handle = UdpReplyHandle {
        lanes: Arc::new(vec![ReplyLane::new(sender)]),
        closing: Arc::new(AtomicBool::new(false)),
        metrics: Arc::clone(&metrics),
        payload_admission: ResidentUdpPayloadAdmission::new(1, 1024 * 1024),
    };
    let task = tokio::spawn(async move {
        while let Some(request) = receiver.recv().await {
            metrics.add_download(request.download_bytes_on_success);
            if delivered.send(request.payload.clone()).await.is_err() {
                break;
            }
            match request.response {
                Some(UdpReplyCompletion::Reclaim(sender)) => {
                    let _ = sender.send(Ok(request.payload));
                }
                Some(UdpReplyCompletion::Result(sender)) => {
                    let _ = sender.send(Ok(()));
                }
                None => {}
            }
        }
    });
    (handle, packets, task)
}
