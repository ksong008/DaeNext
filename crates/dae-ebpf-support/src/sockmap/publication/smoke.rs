//! Verify loopback listener publication without attaching a dataplane.
use super::*;

fn ipv6_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL)
    )
}

fn publish_loopback(
    map: OwnedFd,
    lock: Option<File>,
) -> io::Result<(ListenerPublication, Option<i32>)> {
    let tcp4 = TcpListener::bind(("127.0.0.1", 0))?;
    let udp4 = UdpSocket::bind(("127.0.0.1", 0))?;
    let ipv6 = TcpListener::bind(("::1", 0))
        .and_then(|tcp| UdpSocket::bind(("::1", 0)).map(|udp| (tcp, udp)));
    let tcp = tcp4.as_raw_fd();
    let udp = udp4.as_raw_fd();
    // Mirror stage_listeners' single-pair layout when IPv6 is unavailable.
    // Permission and resource errors must still fail the smoke.
    let (mut owner, ipv6_errno) = match ipv6 {
        Ok((tcp6, udp6)) => (
            ListenerPublication::stage_with_lock(
                map,
                [tcp, tcp6.as_raw_fd(), udp, udp6.as_raw_fd()],
                lock,
            )?,
            None,
        ),
        Err(err) if ipv6_unavailable(&err) => (
            ListenerPublication::stage_with_lock(map, [tcp, tcp, udp, udp], lock)?,
            err.raw_os_error(),
        ),
        Err(err) => return Err(err),
    };
    if owner.publish()? != ListenerPublicationOutcome::Published {
        return Err(io::Error::other("expected a cold listener map"));
    }
    verify(&owner, owner.transaction.cookies)?;
    Ok((owner, ipv6_errno))
}

fn verify(owner: &ListenerPublication, expected: [u64; 4]) -> io::Result<()> {
    let map = &owner.transaction.map;
    for key in LISTEN_SOCKET_KEYS {
        let slot = key as usize;
        let cookie = validate_socket(owner.transaction.fds[slot], key < LISTEN_SOCKET_KEY_UDP4)?;
        if cookie != expected[slot] || map.cookie(key)? != Some(cookie) {
            return Err(io::Error::other(format!(
                "listener identity changed at key {key}"
            )));
        }
    }
    if map.cookie(LISTEN_SOCKET_KEY_READY)? != Some(expected[0]) {
        return Err(io::Error::other("listener readiness cookie changed"));
    }
    Ok(())
}

fn snapshot(owner: &ListenerPublication) -> ListenSocketMapFdSmoke {
    ListenSocketMapFdSmoke {
        map_type: "SockMap",
        key_size: 4,
        value_size: 8,
        max_entries: LISTEN_SOCKET_MAP_MAX_ENTRIES,
        keys_updated: LISTEN_SOCKET_KEYS.to_vec(),
        tcp_listener_fd: owner.transaction.fds[LISTEN_SOCKET_KEY_TCP4 as usize],
        udp_socket_fd: owner.transaction.fds[LISTEN_SOCKET_KEY_UDP4 as usize],
    }
}

pub fn run_listen_socket_map_fd_smoke() -> io::Result<ListenSocketMapFdSmoke> {
    let (owner, _) = publish_loopback(create_sockmap()?, None)?;
    Ok(snapshot(&owner))
}

pub fn run_loaded_listen_socket_map_fd_smoke(
    before_map_ids: &[u32],
) -> io::Result<LoadedListenSocketMapFdSmoke> {
    let (map_fd, map, new_map_ids) = open_new_loaded_listen_socket_map(before_map_ids)?;
    let (owner, _) = publish_loopback(map_fd, Some(writer_lock()?))?;
    let smoke = snapshot(&owner);
    Ok(LoadedListenSocketMapFdSmoke {
        map,
        new_map_ids,
        keys_updated: smoke.keys_updated,
        tcp_listener_fd: smoke.tcp_listener_fd,
        udp_socket_fd: smoke.udp_socket_fd,
    })
}

// Another thread can reuse a descriptor number immediately after close.
// Only a descriptor that still identifies the old socket indicates a leak.
fn verify_released(fd: i32, expected: u64) -> io::Result<()> {
    match socket_option::<u64>(fd, libc::SO_COOKIE) {
        Ok(cookie) if cookie == expected => Err(io::Error::other(format!(
            "old listener fd {fd} remains open"
        ))),
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) => Ok(()),
        Err(e) => Err(e),
    }
}

#[derive(Default, Debug)]
pub struct ListenerHandoffSmoke {
    pub published: Option<ListenSocketMapFdSmoke>,
    pub ipv6_loopback_errno: Option<i32>,
    pub preserved_on_failure: bool,
    pub swapped: bool,
    pub old_owner_closed: bool,
    pub listeners_reused: bool,
}

impl ListenerHandoffSmoke {
    /// Keep the evidence collected before an error so reports identify the failing stage.
    pub fn run() -> (Self, io::Result<()>) {
        let mut evidence = Self::default();
        let result = evidence.exercise();
        (evidence, result)
    }

    fn exercise(&mut self) -> io::Result<()> {
        let (mut current, ipv6_errno) = publish_loopback(create_sockmap()?, None)?;
        self.ipv6_loopback_errno = ipv6_errno;
        let expected = current.transaction.cookies;
        self.published = Some(snapshot(&current));

        // A competing listener must be refused before any active slot changes.
        let conflict = TcpListener::bind(("127.0.0.1", 0))?;
        let mut fds = current.transaction.fds;
        fds[LISTEN_SOCKET_KEY_TCP4 as usize] = conflict.as_raw_fd();
        match ListenerPublication::stage_with_lock(
            current.transaction.map.0.try_clone()?,
            fds,
            None,
        ) {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
            Ok(_) => return Err(io::Error::other("foreign listener replaced an active slot")),
        }
        verify(&current, expected)?;
        self.preserved_on_failure = true;

        // A new owner must acquire independent descriptors for the same sockets.
        let old_fds = current.transaction.fds;
        let mut next = ListenerPublication::stage_with_lock(
            current.transaction.map.0.try_clone()?,
            old_fds,
            None,
        )?;
        if next.publish()? != ListenerPublicationOutcome::AlreadyPublished {
            return Err(io::Error::other("listener adoption rewrote the map"));
        }
        if next.transaction.fds.iter().any(|fd| old_fds.contains(fd)) {
            return Err(io::Error::other(
                "new owner did not acquire independent listener fds",
            ));
        }
        let previous = std::mem::replace(&mut current, next);
        self.swapped = true;
        drop(previous);
        for (fd, cookie) in old_fds.into_iter().zip(expected) {
            verify_released(fd, cookie)?;
        }
        self.old_owner_closed = true;
        verify(&current, expected)?;
        self.listeners_reused = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_fallback_only_handles_missing_loopback_support() {
        for errno in [
            libc::EAFNOSUPPORT,
            libc::EPROTONOSUPPORT,
            libc::EADDRNOTAVAIL,
        ] {
            assert!(ipv6_unavailable(&io::Error::from_raw_os_error(errno)));
        }
        for errno in [libc::EACCES, libc::EPERM, libc::EMFILE, libc::EADDRINUSE] {
            assert!(!ipv6_unavailable(&io::Error::from_raw_os_error(errno)));
        }
    }

    #[test]
    fn release_check_detects_a_live_descriptor_and_accepts_reuse() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let fd = listener.as_raw_fd();
        let cookie = validate_socket(fd, true).unwrap();
        assert!(verify_released(fd, cookie).is_err());
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        verify_released(other.as_raw_fd(), cookie).unwrap();
        drop(listener);
        verify_released(fd, cookie).unwrap();
    }
}
