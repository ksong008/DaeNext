use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

struct ChunkedReader {
    chunks: VecDeque<Vec<u8>>,
}

impl ChunkedReader {
    fn new(chunks: impl IntoIterator<Item = &'static [u8]>) -> Self {
        Self {
            chunks: chunks
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect::<VecDeque<_>>(),
        }
    }
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(mut chunk) = self.chunks.pop_front() else {
            return Poll::Ready(Ok(()));
        };
        let read = chunk.len().min(buffer.remaining());
        buffer.put_slice(&chunk[..read]);
        if read < chunk.len() {
            chunk.drain(..read);
            self.chunks.push_front(chunk);
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn http_head_terminator_can_span_one_to_four_reads() {
    let cases: [Vec<&'static [u8]>; 4] = [
        vec![b"HTTP/1.1 200 OK\r\n\r\nbody"],
        vec![b"HTTP/1.1 200 OK\r\n\r", b"\nbody"],
        vec![b"HTTP/1.1 200 OK\r\n", b"\r", b"\nbody"],
        vec![b"HTTP/1.1 200 OK\r", b"\n", b"\r", b"\nbody"],
    ];
    for chunks in cases {
        let mut reader = ChunkedReader::new(chunks);
        let result = read_http_head(
            &mut reader,
            HttpHeadReadOptions {
                max_bytes: 1024,
                read_timeout: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(result.head, b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(result.leftover, b"body");
    }
}

#[tokio::test]
async fn http_head_reports_eof_limit_and_timeout_separately() {
    let options = HttpHeadReadOptions {
        max_bytes: 4,
        read_timeout: None,
    };
    let mut incomplete = ChunkedReader::new([b"abc".as_slice()]);
    assert!(matches!(
        read_http_head(&mut incomplete, options).await,
        Err(HttpHeadReadError::EarlyEof)
    ));

    let mut oversized = ChunkedReader::new([b"abcde".as_slice()]);
    assert!(matches!(
        read_http_head(&mut oversized, options).await,
        Err(HttpHeadReadError::TooLarge)
    ));

    let (_writer, mut pending) = tokio::io::duplex(16);
    assert!(matches!(
        read_http_head(
            &mut pending,
            HttpHeadReadOptions {
                max_bytes: 16,
                read_timeout: Some(Duration::from_millis(10)),
            },
        )
        .await,
        Err(HttpHeadReadError::Timeout)
    ));
}

#[tokio::test]
async fn prefixed_stream_drains_prefix_before_inner_with_small_buffers() {
    let mut stream = AsyncPrefixedStream::new(
        b"prefix".to_vec(),
        ChunkedReader::new([b"inner".as_slice()]),
    );
    let mut output = Vec::new();
    let mut buffer = [0_u8; 2];
    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        if read == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..read]);
    }
    assert_eq!(output, b"prefixinner");
}

#[derive(Default)]
struct VectoredWriteState {
    calls: usize,
    bytes: Vec<u8>,
}

struct VectoredWriter {
    state: Arc<Mutex<VectoredWriteState>>,
}

impl AsyncWrite for VectoredWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.state.lock().unwrap().bytes.extend_from_slice(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        state.calls += 1;
        let mut written = 0;
        for buffer in buffers {
            state.bytes.extend_from_slice(buffer);
            written += buffer.len();
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn prefixed_stream_forwards_vectored_write_capability() {
    let state = Arc::new(Mutex::new(VectoredWriteState::default()));
    let writer = VectoredWriter {
        state: Arc::clone(&state),
    };
    let mut stream = AsyncPrefixedStream::new(Vec::new(), writer);
    assert!(stream.is_write_vectored());
    let written = stream
        .write_vectored(&[IoSlice::new(b"header"), IoSlice::new(b"payload")])
        .await
        .unwrap();
    assert_eq!(written, 13);
    let state = state.lock().unwrap();
    assert_eq!(state.calls, 1);
    assert_eq!(state.bytes, b"headerpayload");
}

#[tokio::test]
async fn http_connect_head_reader_does_not_consume_tunnel_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nraw-tunnel")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    let head = read_http_connect_head_without_overread(&mut client)
        .await
        .unwrap();
    assert_eq!(head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let mut payload = Vec::new();
    client.read_to_end(&mut payload).await.unwrap();
    assert_eq!(payload, b"raw-tunnel");
    server.await.unwrap();
}
