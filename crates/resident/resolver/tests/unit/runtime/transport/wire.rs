use super::*;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;

const CHUNKED_TRAILER_TEST_PENDING_WINDOW: Duration = Duration::from_millis(25);

struct UnexpectedEofReader {
    bytes: &'static [u8],
    offset: usize,
}

impl UnexpectedEofReader {
    fn new(bytes: &'static [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
}

impl AsyncRead for UnexpectedEofReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset >= self.bytes.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing TLS close_notify",
            )));
        }
        let remaining = &self.bytes[self.offset..];
        let len = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..len]);
        self.offset += len;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn read_to_end_capped_accepts_unexpected_eof_after_bytes() {
    let mut reader = UnexpectedEofReader::new(b"HTTP/1.1 200 OK\r\n\r\nbody");

    let response = read_to_end_capped_async(&mut reader, 1024).await.unwrap();

    assert_eq!(response, b"HTTP/1.1 200 OK\r\n\r\nbody");
}

#[tokio::test]
async fn read_to_end_capped_rejects_unexpected_eof_before_bytes() {
    let mut reader = UnexpectedEofReader::new(b"");

    let err = read_to_end_capped_async(&mut reader, 1024)
        .await
        .unwrap_err();

    assert!(err.contains("missing TLS close_notify"));
}

#[tokio::test]
async fn reusable_http1_reader_waits_for_complete_chunk_trailers() {
    let (mut reader, mut writer) = tokio::io::duplex(1024);
    let mut read_task =
        tokio::spawn(
            async move { read_http1_response_message_capped_async(&mut reader, 1024).await },
        );
    let response_prefix = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ndns\r\n0\r\n";
    writer.write_all(response_prefix).await.unwrap();

    assert!(
        time::timeout(CHUNKED_TRAILER_TEST_PENDING_WINDOW, &mut read_task)
            .await
            .is_err(),
        "reader returned before the chunked trailer section was terminated"
    );

    let trailers = b"X-Fixture: complete\r\n\r\n";
    writer.write_all(trailers).await.unwrap();
    let response = read_task.await.unwrap().unwrap();
    let mut expected = response_prefix.to_vec();
    expected.extend_from_slice(trailers);
    assert_eq!(response, expected);
}

#[test]
fn owned_response_preserves_storage_and_matches_borrowed_id_restoration() {
    for id in [0u16, 1, 0xff00, u16::MAX] {
        let mut body = vec![12; 513];
        body[2] = 0x81;
        let ptr = body.as_ptr();
        let expected = restore_dns_response_id(&id.to_be_bytes(), &body).unwrap();
        assert_eq!(&body[..2], &[12, 12]);
        let actual = restore_owned_dns_response_id(&id.to_be_bytes(), body).unwrap();
        assert_eq!(actual.as_ptr(), ptr);
        assert_eq!(actual, expected);
    }
}

#[test]
fn owned_response_rejects_short_headers_with_the_same_errors() {
    for request in [&[][..], &[0], &[0, 0]] {
        for body in [&[][..], &[1], &[1, 2]] {
            assert_eq!(
                restore_owned_dns_response_id(request, body.to_vec()),
                restore_dns_response_id(request, body)
            );
        }
    }
}
