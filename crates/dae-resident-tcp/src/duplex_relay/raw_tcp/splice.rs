//! A worker may cache one empty, nonblocking pipe. It never lends a pipe
//! across a suspension or passes unread data on to a different connection.
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::net::TcpStream;

use super::RawTcpRelayDirection;

thread_local! {
    static PIPE: RefCell<Slot> = const { RefCell::new(Slot { empty: None, retry: None }) };
}

struct Pipe {
    read: File,
    write: OwnedFd,
}

struct Slot {
    empty: Option<Pipe>,
    retry: Option<Instant>,
}

impl Slot {
    fn take(&mut self) -> Option<Pipe> {
        if let Some(pipe) = self.empty.take() {
            return Some(pipe);
        }
        if self.retry.is_some_and(|at| Instant::now() < at) {
            return None;
        }
        // Check the same reserve as admission, only on pipe creation.
        self.retry = None;
        let mut fds = [-1; 2];
        if dae_resident_core::fd_headroom().unwrap_or(0) < 2
            // SAFETY: pipe2 writes exactly two descriptors on success.
            || unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0
        {
            self.backoff();
            return None;
        }
        // SAFETY: both descriptors are fresh and each is wrapped exactly once.
        Some(unsafe {
            Pipe {
                read: File::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            }
        })
    }

    fn backoff(&mut self) {
        self.retry = Some(Instant::now() + Duration::from_secs(1));
    }
}

fn transfer(src: &impl AsRawFd, dst: &impl AsRawFd, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: both descriptors are borrowed for this call. Pipes and
        // sockets require null offsets. No user memory is accessed.
        let n = unsafe {
            libc::splice(
                src.as_raw_fd(),
                std::ptr::null_mut(),
                dst.as_raw_fd(),
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_NONBLOCK,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn should_fallback(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::EINVAL
                | libc::ENOSYS
                | libc::EOPNOTSUPP
                | libc::EPERM
                | libc::EACCES
                | libc::ENOMEM
                | libc::ENOBUFS
        )
    )
}

// False means no input was consumed. The caller polls ordinary I/O to
// register a waker after WouldBlock and handle EOF and graceful closes.
pub(super) fn try_transfer(
    direction: &mut RawTcpRelayDirection,
    source: &TcpStream,
    sink: &TcpStream,
    limit: usize,
    read_error: &'static str,
    write_error: &'static str,
) -> Result<bool, String> {
    PIPE.with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else {
            return Ok(false);
        };
        let Some(mut pipe) = slot.take() else {
            return Ok(false);
        };
        let n = match source.try_io(Interest::READABLE, || {
            transfer(source, &pipe.write, direction.read_size)
        }) {
            Ok(n) => n,
            Err(e) if should_fallback(&e) => {
                slot.backoff();
                return Ok(false);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) if super::is_graceful_stream_close_error(&e) => {
                direction.source_closed = true;
                return Ok(true);
            }
            Err(e) => return Err(format!("{read_error}: {e}")),
        };
        if n == 0 {
            slot.empty = Some(pipe);
            return Ok(false);
        }
        direction.record_read(n, limit);
        let sent = match sink.try_io(Interest::WRITABLE, || transfer(&pipe.read, sink, n)) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) if should_fallback(&e) => {
                slot.backoff();
                0
            }
            Err(e) => return Err(format!("{write_error}: {e}")),
        };
        direction.delivered_bytes += sent;
        if sent < n {
            // These bytes already left the source. A slow sink must keep its
            // suffix in order, even when the next poll runs on another worker.
            direction.pending.resize(n - sent, 0);
            pipe.read
                .read_exact(&mut direction.pending)
                .map_err(|e| format!("{read_error}: drain splice pipe: {e}"))?;
        }
        if slot.retry.is_none() {
            slot.empty = Some(pipe);
        }
        Ok(true)
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/duplex_relay/raw_tcp/splice.rs"]
mod tests;
