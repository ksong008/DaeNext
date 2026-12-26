use super::*;

/// Resolve the map's declared key/value sizes, used to validate caller slices
/// before handing raw pointers to the kernel.
///
/// Fails when the sizes cannot be queried (the fd is not a BPF map, or the
/// kernel denies `BPF_OBJ_GET_INFO_BY_FD`).  This is a safe public API: it
/// must not rely on an implicit caller precondition, so an unqueryable map
/// rejects the call instead of degrading to an unchecked syscall that could
/// write past a caller buffer.
fn map_elem_sizes(map_fd: RawFd) -> io::Result<(u32, u32)> {
    let info = map_info(map_fd)?;
    Ok((info.key_size, info.value_size))
}

/// Reject buffers shorter than the map's declared element size.
///
/// The kernel copies exactly `key_size`/`value_size` bytes through the raw
/// pointer passed to the syscall; a shorter caller slice is an out-of-bounds
/// read (update/delete) or write (lookup) on the caller's buffer.  Longer
/// slices are fine — the kernel only touches the first `size` bytes.
fn validate_elem_len(
    op: &str,
    which: &str,
    map_fd: RawFd,
    len: usize,
    size: u32,
) -> io::Result<()> {
    if len >= size as usize {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{op}_map_elem_bytes: {which} slice too short for map fd {map_fd}: \
                 len {len} < map {which}_size {size}"
            ),
        ))
    }
}

pub fn update_map_elem_bytes(map_fd: RawFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    let (key_size, value_size) = map_elem_sizes(map_fd)?;
    update_map_elem_bytes_with_sizes(map_fd, key, value, key_size, value_size)
}

pub(super) fn update_map_elem_bytes_with_sizes(
    map_fd: RawFd,
    key: &[u8],
    value: &[u8],
    key_size: u32,
    value_size: u32,
) -> io::Result<()> {
    update_with_flags(map_fd, key, value, key_size, value_size, BPF_ANY)
}

pub(super) fn update_with_flags(
    map_fd: RawFd,
    key: &[u8],
    value: &[u8],
    key_size: u32,
    value_size: u32,
    flags: u64,
) -> io::Result<()> {
    validate_elem_len("update", "key", map_fd, key.len(), key_size)?;
    validate_elem_len("update", "value", map_fd, value.len(), value_size)?;
    let attr = BpfMapUpdateElemAttr {
        map_fd: map_fd as u32,
        key: key.as_ptr() as u64,
        value: value.as_ptr() as u64,
        flags,
        ..BpfMapUpdateElemAttr::default()
    };
    // SAFETY: The key and value slices remain alive for the syscall and the
    // kernel reads exactly the map key/value sizes from their pointers.
    let status = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            &attr as *const BpfMapUpdateElemAttr,
            size_of::<BpfMapUpdateElemAttr>(),
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn delete_map_elem_bytes(map_fd: RawFd, key: &[u8]) -> io::Result<()> {
    let (key_size, _) = map_elem_sizes(map_fd)?;
    delete_map_elem_bytes_with_size(map_fd, key, key_size)
}

pub(super) fn delete_map_elem_bytes_with_size(
    map_fd: RawFd,
    key: &[u8],
    key_size: u32,
) -> io::Result<()> {
    validate_elem_len("delete", "key", map_fd, key.len(), key_size)?;
    let attr = BpfMapDeleteElemAttr {
        map_fd: map_fd as u32,
        key: key.as_ptr() as u64,
        ..BpfMapDeleteElemAttr::default()
    };
    // SAFETY: The key slice remains alive for the syscall and points to the map
    // key bytes expected by the target map.
    let status = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_DELETE_ELEM,
            &attr as *const BpfMapDeleteElemAttr,
            size_of::<BpfMapDeleteElemAttr>(),
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn lookup_map_elem_bytes(map_fd: RawFd, key: &[u8], value: &mut [u8]) -> io::Result<()> {
    let (key_size, value_size) = map_elem_sizes(map_fd)?;
    lookup_map_elem_bytes_with_sizes(map_fd, key, value, key_size, value_size)
}

pub(super) fn lookup_map_elem_bytes_with_sizes(
    map_fd: RawFd,
    key: &[u8],
    value: &mut [u8],
    key_size: u32,
    value_size: u32,
) -> io::Result<()> {
    validate_elem_len("lookup", "key", map_fd, key.len(), key_size)?;
    validate_elem_len("lookup", "value", map_fd, value.len(), value_size)?;
    let attr = BpfMapLookupElemAttr {
        map_fd: map_fd as u32,
        key: key.as_ptr() as u64,
        value: value.as_mut_ptr() as u64,
        ..BpfMapLookupElemAttr::default()
    };
    // SAFETY: The key and mutable value slices remain alive for the syscall and
    // the kernel writes into the provided value buffer.
    let status = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_ELEM,
            &attr as *const BpfMapLookupElemAttr,
            size_of::<BpfMapLookupElemAttr>(),
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
