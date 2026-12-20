use dae_product_core::{ProductShutdown, ProductShutdownWakeHook};
use std::{
    io,
    net::TcpListener,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

struct ListenerShutdownWake(TcpListener);

impl ProductShutdownWakeHook for ListenerShutdownWake {
    fn wake(&self) {
        // SAFETY: the cloned listener owns this live descriptor. Shutting down
        // the listening socket wakes poll without touching accepted connections.
        unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_RDWR) };
    }
}

pub fn wake_listener_on_shutdown(
    listener: &TcpListener,
    shutdown: &ProductShutdown,
) -> io::Result<()> {
    shutdown.register_wake_hook(std::sync::Arc::new(ListenerShutdownWake(
        listener.try_clone()?,
    )));
    Ok(())
}

pub const LISTENER_SHUTDOWN_CHECK_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerReadiness {
    Ready,
    TimedOut,
}

pub fn wait_for_listener_readiness(
    listener: &TcpListener,
    timeout: Duration,
) -> io::Result<ListenerReadiness> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let mut descriptor = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(ListenerReadiness::TimedOut);
        }
        descriptor.revents = 0;
        let timeout_millis = duration_to_poll_timeout(remaining);
        // SAFETY: `descriptor` points to one initialized pollfd for the live
        // TcpListener. poll only mutates revents during this call.
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_millis) };
        if result > 0 {
            return Ok(ListenerReadiness::Ready);
        }
        if result == 0 {
            return Ok(ListenerReadiness::TimedOut);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn duration_to_poll_timeout(duration: Duration) -> libc::c_int {
    duration.as_millis().max(1).min(libc::c_int::MAX as u128) as libc::c_int
}

#[cfg(test)]
#[path = "../tests/unit/listener_readiness/tests.rs"]
mod tests;
