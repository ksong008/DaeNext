use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::GeodataKind;

const GEODATA_STAGING_PATH_CREATE_ATTEMPTS: usize = 64;

#[derive(Debug, Default)]
struct ProductGeodataUpdateState {
    geosite_in_progress: bool,
    geoip_in_progress: bool,
}

#[derive(Debug, Default)]
pub struct ProductGeodataUpdateCoordinator {
    state: Mutex<ProductGeodataUpdateState>,
    next_generation: AtomicU64,
    pub(crate) progress: crate::progress::Progress,
}

#[derive(Debug)]
pub struct ProductGeodataUpdateLease {
    coordinator: Arc<ProductGeodataUpdateCoordinator>,
    kind: GeodataKind,
}

impl ProductGeodataUpdateCoordinator {
    pub fn acquire(self: &Arc<Self>, kind: GeodataKind) -> io::Result<ProductGeodataUpdateLease> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("geodata update coordinator is unavailable"))?;
        let in_progress = match kind {
            GeodataKind::Geosite => &mut state.geosite_in_progress,
            GeodataKind::Geoip => &mut state.geoip_in_progress,
        };
        if *in_progress {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} update is already in progress", kind.response_key()),
            ));
        }
        *in_progress = true;
        Ok(ProductGeodataUpdateLease {
            coordinator: Arc::clone(self),
            kind,
        })
    }

    pub fn reserve_staging_path(
        &self,
        dir: &Path,
        kind: GeodataKind,
        purpose: &str,
    ) -> io::Result<PathBuf> {
        for _ in 0..GEODATA_STAGING_PATH_CREATE_ATTEMPTS {
            let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
            let path = dir.join(format!(
                ".{}.{}.tmp.{}.{}",
                kind.file_name(),
                purpose,
                std::process::id(),
                generation
            ));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    drop(file);
                    return Ok(path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "cannot reserve unique {} staging path for {}",
                purpose,
                kind.response_key()
            ),
        ))
    }

    fn release(&self, kind: GeodataKind) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        match kind {
            GeodataKind::Geosite => state.geosite_in_progress = false,
            GeodataKind::Geoip => state.geoip_in_progress = false,
        }
    }
}

impl Drop for ProductGeodataUpdateLease {
    fn drop(&mut self) {
        self.coordinator.release(self.kind);
    }
}

#[cfg(test)]
#[path = "../tests/unit/admission.rs"]
mod tests;
