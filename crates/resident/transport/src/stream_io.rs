use std::fmt;
use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time;

const HTTP_HEAD_READ_BUFFER_BYTES: usize = 512;

#[derive(Clone, Copy, Debug)]
pub struct HttpHeadReadOptions {
    pub max_bytes: usize,
    pub read_timeout: Option<Duration>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HttpHeadRead {
    pub head: Vec<u8>,
    pub leftover: Vec<u8>,
}

#[derive(Debug)]
pub enum HttpHeadReadError {
    Io(std::io::Error),
    Timeout,
    EarlyEof,
    TooLarge,
}

impl fmt::Display for HttpHeadReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "{error}"),
            Self::Timeout => formatter.write_str("timeout"),
            Self::EarlyEof => formatter.write_str("early eof"),
            Self::TooLarge => formatter.write_str("response head too large"),
        }
    }
}

impl std::error::Error for HttpHeadReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Timeout | Self::EarlyEof | Self::TooLarge => None,
        }
    }
}

pub async fn read_http_head<S>(
    stream: &mut S,
    options: HttpHeadReadOptions,
) -> Result<HttpHeadRead, HttpHeadReadError>
where
    S: AsyncRead + Unpin,
{
    let mut response = Vec::new();
    let mut buffer = [0_u8; HTTP_HEAD_READ_BUFFER_BYTES];
    loop {
        let read = match options.read_timeout {
            Some(timeout) => time::timeout(timeout, stream.read(&mut buffer))
                .await
                .map_err(|_| HttpHeadReadError::Timeout)?,
            None => stream.read(&mut buffer).await,
        }
        .map_err(HttpHeadReadError::Io)?;
        if read == 0 {
            return Err(HttpHeadReadError::EarlyEof);
        }
        response.extend_from_slice(&buffer[..read]);
        if let Some(index) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            let head_end = index + 4;
            if head_end > options.max_bytes {
                return Err(HttpHeadReadError::TooLarge);
            }
            let leftover = response.split_off(head_end);
            return Ok(HttpHeadRead {
                head: response,
                leftover,
            });
        }
        if response.len() > options.max_bytes {
            return Err(HttpHeadReadError::TooLarge);
        }
    }
}

const HTTP_CONNECT_HEAD_LIMIT: usize = 8 * 1024;
const HTTP_CONNECT_PEEK_CHUNK: usize = 512;

pub(crate) async fn read_http_connect_head_without_overread(
    stream: &mut TcpStream,
) -> Result<Vec<u8>, String> {
    let mut head = Vec::with_capacity(HTTP_CONNECT_PEEK_CHUNK);
    let mut delimiter_match = 0_u8;
    let mut peek = [0_u8; HTTP_CONNECT_PEEK_CHUNK];

    loop {
        let available = stream
            .peek(&mut peek)
            .await
            .map_err(|err| format!("peek HTTP CONNECT response: {err}"))?;
        if available == 0 {
            return Err("incomplete HTTP CONNECT response".to_owned());
        }

        let mut consume = available;
        let mut complete = false;
        for (index, byte) in peek[..available].iter().copied().enumerate() {
            delimiter_match = next_http_head_delimiter_match(delimiter_match, byte);
            if delimiter_match == 4 {
                consume = index + 1;
                complete = true;
                break;
            }
        }

        if head.len().saturating_add(consume) > HTTP_CONNECT_HEAD_LIMIT {
            return Err("HTTP CONNECT response too large".to_owned());
        }
        stream
            .read_exact(&mut peek[..consume])
            .await
            .map_err(|err| format!("read HTTP CONNECT response: {err}"))?;
        head.extend_from_slice(&peek[..consume]);

        if complete {
            return Ok(head);
        }
    }
}

fn next_http_head_delimiter_match(state: u8, byte: u8) -> u8 {
    match (state, byte) {
        (0, b'\r') => 1,
        (1, b'\n') => 2,
        (1, b'\r') => 1,
        (2, b'\r') => 3,
        (3, b'\n') => 4,
        (3, b'\r') => 1,
        _ => 0,
    }
}

pub struct AsyncPrefixedStream<S> {
    prefix: CursorBytes,
    inner: S,
}

impl<S> AsyncPrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: CursorBytes::new(prefix),
            inner,
        }
    }
}

impl<S> AsyncRead for AsyncPrefixedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // A pending inner read would hide bytes already removed from the prefix.
        if buffer.remaining() == 0 || self.prefix.drain_to_read_buf(buffer) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S> AsyncWrite for AsyncPrefixedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Debug, Default)]
pub struct CursorBytes {
    bytes: Vec<u8>,
    offset: usize,
}

impl CursorBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.offset >= self.bytes.len()
    }

    pub fn drain_to_read_buf(&mut self, output: &mut ReadBuf<'_>) -> bool {
        if self.is_empty() || output.remaining() == 0 {
            return false;
        }
        let available = &self.bytes[self.offset..];
        let len = available.len().min(output.remaining());
        output.put_slice(&available[..len]);
        self.offset += len;
        if self.offset >= self.bytes.len() {
            self.bytes.clear();
            self.offset = 0;
        }
        true
    }
}

#[cfg(test)]
#[path = "../tests/unit/stream_io.rs"]
mod tests;
