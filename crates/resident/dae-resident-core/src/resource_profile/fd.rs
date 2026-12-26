use super::ResidentRuntimeProfile;
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

fn soft_limit() -> Option<usize> {
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes the structure on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrlimit returned success.
    let soft = unsafe { limit.assume_init() }.rlim_cur;
    Some(usize::try_from(soft).unwrap_or(usize::MAX))
}

/// Open descriptors still available after reserving capacity for control and setup.
pub fn fd_headroom() -> Option<usize> {
    let soft = soft_limit()?;
    let fd_path = "/proc/self/fd";
    // Linux exposes the live count as directory size on newer kernels.
    let open = match fs::metadata(fd_path).ok().map(|metadata| metadata.len()) {
        Some(count) if count != 0 => usize::try_from(count).ok()?,
        _ => fs::read_dir(fd_path)
            .ok()?
            .try_fold(0usize, |count, entry| entry.map(|_| count + 1))
            .ok()?
            .saturating_sub(1),
    };
    let reserve = (soft / 8).clamp(16, 256);
    Some(soft.saturating_sub(open).saturating_sub(reserve))
}

fn table_slots() -> Option<usize> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|s| s.strip_prefix("FDSize:")?.trim().parse().ok())
}

fn warm_target(profile: ResidentRuntimeProfile, soft: usize) -> usize {
    // One pointer table, allocated once per process. Bound even an unlimited
    // RLIMIT and leave low limits to the kernel's normal allocation path.
    let slots = profile.tcp_connection_limit_default().min(8192).min(soft);
    if slots < 256 {
        return 0;
    }
    1usize << slots.ilog2()
}

/// Best effort at physical listener startup. Linux retains the expanded table
/// after close. Do not allocate a range of descriptors or change RLIMIT_NOFILE.
pub fn prepare_resident_fd_table(
    listener: &impl AsFd,
    profile: ResidentRuntimeProfile,
) -> serde_json::Value {
    let before = table_slots();
    let target = soft_limit().map(|limit| warm_target(profile, limit));
    let mut after = before;
    let mut error = None;
    if let (Some(size), Some(goal)) = (before, target)
        && goal > size
        && fd_headroom().is_some_and(|available| available > 0)
    {
        // SAFETY: the listener is borrowed for the call, and goal is 256..=8192.
        // CLOEXEC is atomic, including if another thread spawns a child.
        let raw = unsafe {
            libc::fcntl(
                listener.as_fd().as_raw_fd(),
                libc::F_DUPFD_CLOEXEC,
                (goal - 1) as libc::c_int,
            )
        };
        if raw >= 0 {
            // SAFETY: successful F_DUPFD_CLOEXEC transfers a fresh descriptor.
            drop(unsafe { OwnedFd::from_raw_fd(raw) });
            after = table_slots();
        } else {
            error = std::io::Error::last_os_error().raw_os_error();
        }
    }
    serde_json::json!({"before": before, "target": target, "after": after, "errno": error})
}

#[cfg(test)]
#[path = "../../tests/unit/resource_profile/fd.rs"]
mod tests;
