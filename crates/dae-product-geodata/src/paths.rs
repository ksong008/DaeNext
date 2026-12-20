use std::io;
use std::path::{Path, PathBuf};

use dae_geodata::paths::{find_geodata_asset, geodata_asset_dirs, geodata_override_dir};

use crate::{GeodataKind, recover_geodata_transaction};

/// Product geodata follows the resident resolver, independently of Web assets.
#[derive(Clone, Debug)]
pub struct ProductGeodataPaths {
    search: Vec<PathBuf>,
    preferred: Option<PathBuf>,
    fallback: PathBuf,
}

impl ProductGeodataPaths {
    pub fn from_environment() -> Self {
        Self {
            search: geodata_asset_dirs("daed", Vec::<PathBuf>::new()),
            preferred: geodata_override_dir(),
            fallback: PathBuf::from("/usr/share/daed"),
        }
    }

    pub fn read_directory(&self, kind: GeodataKind) -> PathBuf {
        find_geodata_asset(&self.search, kind.file_name())
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| self.preferred.as_ref().unwrap_or(&self.fallback).clone())
    }

    pub fn update_directory(&self, kind: GeodataKind) -> PathBuf {
        self.preferred
            .clone()
            .unwrap_or_else(|| self.read_directory(kind))
    }

    pub fn recover(&self, state: &Path, kind: GeodataKind) -> io::Result<()> {
        // An explicit override is the only directory this product instance writes.
        // Fallback files may belong to another instance, including its journals.
        if let Some(dir) = &self.preferred {
            return recover_geodata_transaction(dir, state, kind);
        }
        // Without an override, scan possible write directories even when their
        // live file disappeared. Selecting only an existing file misses its journal.
        for dir in &self.search {
            recover_geodata_transaction(dir, state, kind)?;
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_directory(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            search: vec![dir.clone()],
            preferred: Some(dir.clone()),
            fallback: dir,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_search_directories(search: Vec<PathBuf>, preferred: Option<PathBuf>) -> Self {
        let fallback = search
            .last()
            .expect("at least one geodata directory")
            .clone();
        Self {
            search,
            preferred,
            fallback,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/paths/tests.rs"]
mod tests;
