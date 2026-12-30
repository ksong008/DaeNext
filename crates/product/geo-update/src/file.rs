use super::{GEODATA_HTTP_BODY_LIMIT, GeodataKind};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub fn summarize_geodata_file(
    kind: GeodataKind,
    path: &Path,
) -> io::Result<geodata::GeoDataSummary> {
    inspect_geodata(kind, path, true, |summary, _, _| summary)
}

// Keep the mapping alive through the last consumer, including the status digest.
pub(super) fn with_geodata_summary<T>(
    kind: GeodataKind,
    path: &Path,
    finish: impl FnOnce(geodata::GeoDataSummary, &[u8], &fs::Metadata) -> T,
) -> io::Result<T> {
    inspect_geodata(kind, path, false, finish)
}

fn inspect_geodata<T>(
    kind: GeodataKind,
    path: &Path,
    validate: bool,
    finish: impl FnOnce(geodata::GeoDataSummary, &[u8], &fs::Metadata) -> T,
) -> io::Result<T> {
    let (file, metadata) = open_geodata_file(path)?;
    let inspect = |bytes: &[u8]| {
        let summary = match (validate, kind) {
            (false, _) => kind.summarize(bytes),
            (true, GeodataKind::Geoip) => geodata::model::validate_geoip_bytes(bytes),
            (true, GeodataKind::Geosite) => geodata::model::validate_geosite_bytes(bytes),
        }
        .map_err(|err| {
            io::Error::new(io::ErrorKind::InvalidData, format!("parse geodata: {err}"))
        })?;
        Ok(finish(summary, bytes, &metadata))
    };
    let len = metadata.len() as usize;
    let result = match MappedGeodataFile::map(&file, len) {
        Ok(mapped) => inspect(mapped.as_slice()),
        Err(_) => {
            let mut data = vec![0; len];
            (&file).read_exact(&mut data).and_then(|()| inspect(&data))
        }
    };
    // Advise the original inode only after the final read and unmap.
    let _ = advise_open_file_dontneed(&file);
    result
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let (mut file, _) = open_geodata_file(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buffer[..read]);
    }
    let _ = advise_open_file_dontneed(&file);
    Ok(hex_encode(&hasher.finalize()))
}

fn open_geodata_file(path: &Path) -> io::Result<(fs::File, fs::Metadata)> {
    // Validate the open inode without blocking on an accidental FIFO.
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular geodata file",
        ));
    }
    let len = metadata.len();
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata asset {} is empty", path.display()),
        ));
    }
    if len > GEODATA_HTTP_BODY_LIMIT as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata asset exceeds {GEODATA_HTTP_BODY_LIMIT} bytes"),
        ));
    }
    Ok((file, metadata))
}

pub fn advise_file_dontneed(path: &Path) -> io::Result<()> {
    let file = fs::File::open(path)?;
    advise_open_file_dontneed(&file)
}

fn advise_open_file_dontneed(file: &fs::File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
    }
    Ok(())
}

struct MappedGeodataFile {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
}

impl MappedGeodataFile {
    fn map(file: &fs::File, len: usize) -> io::Result<Self> {
        // SAFETY: the nonempty length is bounded by the validated file metadata.
        // The updater publishes replacements by rename and never truncates live data.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = std::ptr::NonNull::new(mapped.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned a null pointer"))?;
        Ok(Self { ptr, len })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: this read-only view is bounded by the lifetime of the mapping.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for MappedGeodataFile {
    fn drop(&mut self) {
        // SAFETY: the mapping is private and is no longer borrowed by the reader.
        unsafe {
            #[cfg(target_os = "linux")]
            let _ = libc::madvise(self.ptr.as_ptr().cast(), self.len, libc::MADV_DONTNEED);
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
#[path = "../tests/unit/file.rs"]
mod tests;
