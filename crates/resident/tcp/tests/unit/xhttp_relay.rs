use super::*;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

enum ScriptedRead {
    Data(Bytes),
    Pending,
    Error(io::ErrorKind),
    Eof,
}

struct ScriptedReader {
    reads: VecDeque<ScriptedRead>,
}

impl ScriptedReader {
    fn new(reads: impl IntoIterator<Item = ScriptedRead>) -> Self {
        Self {
            reads: reads.into_iter().collect(),
        }
    }
}

impl AsyncRead for ScriptedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(read) = self.reads.pop_front() else {
            return Poll::Ready(Ok(()));
        };
        match read {
            ScriptedRead::Data(mut data) => {
                let take = data.len().min(buffer.remaining());
                buffer.put_slice(&data.split_to(take));
                if !data.is_empty() {
                    self.reads.push_front(ScriptedRead::Data(data));
                }
                Poll::Ready(Ok(()))
            }
            ScriptedRead::Pending => {
                self.reads.push_front(ScriptedRead::Pending);
                Poll::Pending
            }
            ScriptedRead::Error(kind) => Poll::Ready(Err(io::Error::from(kind))),
            ScriptedRead::Eof => Poll::Ready(Ok(())),
        }
    }
}

#[tokio::test]
async fn packet_up_reader_coalesces_only_immediately_ready_data() {
    let reader = ScriptedReader::new([
        ScriptedRead::Data(Bytes::from_static(b"alpha")),
        ScriptedRead::Data(Bytes::from_static(b"-beta")),
        ScriptedRead::Pending,
    ]);
    let mut reader = XhttpUploadChunkReader::new(reader);

    let chunk = reader.read_chunk(1024).await.unwrap().unwrap();

    assert_eq!(chunk, Bytes::from_static(b"alpha-beta"));
}

#[tokio::test]
async fn packet_up_reader_keeps_overflow_for_the_next_post() {
    let payload = Bytes::from(vec![0x5a; XHTTP_UPLOAD_READ_CHUNK + 97]);
    let reader = ScriptedReader::new([ScriptedRead::Data(payload), ScriptedRead::Eof]);
    let mut reader = XhttpUploadChunkReader::new(reader);

    let first = reader.read_chunk(1024).await.unwrap().unwrap();
    let second = reader.read_chunk(1024).await.unwrap().unwrap();

    assert_eq!(first.len(), 1024);
    assert_eq!(second.len(), 1024);
    assert!(first.iter().chain(second.iter()).all(|byte| *byte == 0x5a));
}

#[tokio::test]
async fn packet_up_reader_delivers_buffer_before_ready_error() {
    let reader = ScriptedReader::new([
        ScriptedRead::Data(Bytes::from_static(b"payload")),
        ScriptedRead::Error(io::ErrorKind::ConnectionReset),
    ]);
    let mut reader = XhttpUploadChunkReader::new(reader);

    let chunk = reader.read_chunk(1024).await.unwrap().unwrap();
    let error = reader.read_chunk(1024).await.unwrap_err();

    assert_eq!(chunk, Bytes::from_static(b"payload"));
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn stream_reader_preserves_one_read_per_chunk() {
    let mut reader = ScriptedReader::new([
        ScriptedRead::Data(Bytes::from_static(b"first")),
        ScriptedRead::Data(Bytes::from_static(b"second")),
        ScriptedRead::Eof,
    ]);
    let mut buffer = BytesMut::with_capacity(XHTTP_UPLOAD_READ_CHUNK);
    let mut upload = XhttpUploadReader::default();

    let first = upload
        .read_chunk(&mut reader, &mut buffer)
        .await
        .unwrap()
        .unwrap();
    let second = upload
        .read_chunk(&mut reader, &mut buffer)
        .await
        .unwrap()
        .unwrap();
    let eof = upload.read_chunk(&mut reader, &mut buffer).await.unwrap();

    assert_eq!(first, Bytes::from_static(b"first"));
    assert_eq!(second, Bytes::from_static(b"second"));
    assert!(eof.is_none());
}

#[tokio::test]
async fn h3_download_flushes_before_waiting_for_the_next_response() {
    let (sink, mut peer) = tokio::io::duplex(64);
    let mut writer = BufWriter::with_capacity(XHTTP_H3_DOWNLOAD_WRITE_BUFFER, sink);
    writer.write_all(b"request").await.unwrap();
    let (send, receive) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut request = [0; 7];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        send.send(Bytes::from_static(b"response")).unwrap();
    });
    let response = time::timeout(
        Duration::from_secs(1),
        read_download_flushing_pending(
            async { Ok(Some(receive.await.unwrap())) },
            &mut writer,
            || {},
        ),
    )
    .await
    .expect("buffered data must reach the peer before waiting for its response")
    .unwrap();
    assert_eq!(response, Some(Bytes::from_static(b"response")));
    peer.await.unwrap();
}

#[tokio::test]
async fn h3_download_preserves_buffered_bytes_across_backpressure_and_terminal_reads() {
    for fail in [false, true] {
        let (sink, mut peer) = tokio::io::duplex(97);
        let expected = (0..100_003).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let output = tokio::spawn(async move {
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            received
        });
        let mut writer = BufWriter::with_capacity(XHTTP_H3_DOWNLOAD_WRITE_BUFFER, sink);
        for chunk in expected.chunks(1408) {
            let ready = read_download_flushing_pending(
                std::future::ready(Ok(Some(Bytes::copy_from_slice(chunk)))),
                &mut writer,
                || panic!("ready data must not force an early flush"),
            )
            .await
            .unwrap()
            .unwrap();
            writer.write_all(&ready).await.unwrap();
        }
        let terminal = if fail {
            Err("remote reset".to_owned())
        } else {
            Ok(None)
        };
        let result = read_download_flushing_pending(
            std::future::ready(terminal.clone()),
            &mut writer,
            || {},
        )
        .await;
        assert_eq!(result, terminal);
        // Drop without shutdown: the terminal read must already have flushed.
        drop(writer);
        assert_eq!(output.await.unwrap(), expected);
    }
}

#[tokio::test]
async fn h2_ready_pair_preserves_order_under_partial_writes() {
    let (mut tx, mut rx) = tokio::io::duplex(3);
    let data = Some(Ok(Some(Bytes::from_static(b"second"))));
    let send = write_h2_pair(&mut tx, b"first", data);
    let mut buf = [0u8; 11];
    let (sent, received) = tokio::join!(send, rx.read_exact(&mut buf));
    assert_eq!(sent.unwrap(), (11, None));
    received.unwrap();
    assert_eq!(&buf, b"firstsecond");
}

#[tokio::test]
async fn h2_last_payload_precedes_eof_or_error() {
    for (next, expected) in [
        (None, None),
        (Some(Ok(None)), Some(Ok(()))),
        (Some(Err("reset".to_owned())), Some(Err("reset".to_owned()))),
    ] {
        let mut written = Vec::new();
        let (count, end) = write_h2_pair(&mut written, b"tail", next).await.unwrap();
        assert_eq!(written, b"tail");
        assert_eq!(count, 4);
        assert_eq!(end, expected);
    }
}

#[tokio::test]
async fn stream_upload_grows_after_full_read_and_keeps_a_short_tail_responsive() {
    let mut input = ScriptedReader::new([
        ScriptedRead::Data(Bytes::from(vec![1; XHTTP_UPLOAD_READ_CHUNK])),
        ScriptedRead::Data(Bytes::from(vec![2; XHTTP_UPLOAD_READ_CHUNK * 2])),
        ScriptedRead::Data(Bytes::from_static(b"end")),
        ScriptedRead::Pending,
    ]);
    let mut reader = StreamUploadReader::new(false);
    reader.limit = 2 * XHTTP_UPLOAD_READ_CHUNK;
    let a = reader.read_chunk(&mut input).await.unwrap().unwrap();
    let b = reader.read_chunk(&mut input).await.unwrap().unwrap();
    let c = reader
        .read_chunk(&mut input)
        .now_or_never()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(a.len(), XHTTP_UPLOAD_READ_CHUNK);
    assert_eq!(b.len(), 2 * XHTTP_UPLOAD_READ_CHUNK);
    assert_eq!(c.as_ref(), b"end");
    assert!(a.iter().all(|&x| x == 1) && b.iter().all(|&x| x == 2));
    assert_eq!(reader.next, XHTTP_UPLOAD_READ_CHUNK);
}

#[tokio::test]
async fn stream_upload_default_size_is_stable_for_other_transports() {
    let mut input = ScriptedReader::new([
        ScriptedRead::Data(Bytes::from(vec![1; 3 * XHTTP_UPLOAD_READ_CHUNK])),
        ScriptedRead::Eof,
    ]);
    let mut reader = StreamUploadReader::new(false);
    for _ in 0..3 {
        assert_eq!(
            reader.read_chunk(&mut input).await.unwrap().unwrap().len(),
            XHTTP_UPLOAD_READ_CHUNK
        );
    }
    assert!(reader.read_chunk(&mut input).await.unwrap().is_none());
}

#[tokio::test]
async fn h3_pending_bytes_are_counted_before_flush_can_block_or_fail() {
    let metrics = ResidentDataplaneMetrics::default();
    let (progress, _) = resident_duplex_progress();
    let (sink, peer) = tokio::io::duplex(1);
    let mut writer = BufWriter::with_capacity(XHTTP_H3_DOWNLOAD_WRITE_BUFFER, sink);
    let mut batch = DownloadBatch {
        progress: progress.clone(),
        metrics: &metrics,
        pending: 0,
    };
    for data in [b"abc", b"def"] {
        batch.write(&mut writer, data, "test").await.unwrap();
        batch.pending += data.len();
    }
    let pending = std::future::pending::<Result<Option<Bytes>, String>>();
    assert!(
        read_download_flushing_pending(pending, &mut writer, || batch.publish())
            .now_or_never()
            .is_none()
    );
    assert_eq!(metrics.traffic_counters().download_total, 6);
    assert_eq!(progress.snapshot().direct_to_client, 6);
    drop(peer);
    batch.publish();
    assert!(writer.flush().await.is_err());
    assert_eq!(metrics.traffic_counters().download_total, 6);
}

#[tokio::test]
async fn h3_capacity_flush_failure_keeps_only_accepted_bytes() {
    let (sink, peer) = tokio::io::duplex(1);
    drop(peer);
    let mut writer = BufWriter::with_capacity(XHTTP_H3_DOWNLOAD_WRITE_BUFFER, sink);
    let metrics = ResidentDataplaneMetrics::default();
    let (progress, _) = resident_duplex_progress();
    let mut batch = DownloadBatch {
        progress,
        metrics: &metrics,
        pending: 0,
    };
    batch.write(&mut writer, b"ok", "test").await.unwrap();
    batch.pending += 2;
    assert!(
        batch
            .write(
                &mut writer,
                &vec![9; XHTTP_H3_DOWNLOAD_WRITE_BUFFER],
                "test"
            )
            .await
            .is_err()
    );
    assert_eq!(metrics.traffic_counters().download_total, 2);
    assert_eq!(batch.pending, 0);
}
