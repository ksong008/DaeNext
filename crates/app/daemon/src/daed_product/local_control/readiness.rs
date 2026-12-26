use super::ProductShutdownWakeHook;
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Instant,
};

/// A stop is permanent. Never drain the eventfd, so both control threads see
/// shutdown even when the signal arrives before they enter poll.
pub(super) struct ControlStop(OwnedFd);

impl ControlStop {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes only integer arguments.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the newly created fd is owned by this object alone.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub(super) fn wait(
        &self,
        socket: &impl AsRawFd,
        events: i16,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut fds = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: socket.as_raw_fd(),
                events,
                revents: 0,
            },
        ];
        loop {
            let timeout = match deadline {
                None => -1,
                Some(end) => {
                    let left = end.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
                }
            };
            // SAFETY: both descriptors stay live and poll only updates revents.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                continue;
            }
            if fds[0].revents != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "local control stopped",
                ));
            }
            if fds[1].revents & libc::POLLNVAL != 0 {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            // Drain pending bytes even on a half-close. The next I/O reports EOF or error.
            return Ok(());
        }
    }
}

impl ProductShutdownWakeHook for ControlStop {
    fn wake(&self) {
        let bytes = 1u64.to_ne_bytes();
        loop {
            // SAFETY: a live eventfd and exactly one native u64.
            let n = unsafe { libc::write(self.0.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                // EAGAIN means a stop is already pending.
                return;
            }
        }
    }
}
