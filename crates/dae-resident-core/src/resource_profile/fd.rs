use std::fs;
use std::mem::MaybeUninit;

/// Open descriptors still available after reserving capacity for control and setup.
pub fn fd_headroom() -> Option<usize> {
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes the structure on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrlimit returned success.
    let soft = unsafe { limit.assume_init() }.rlim_cur;
    let soft = usize::try_from(soft).unwrap_or(usize::MAX);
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
