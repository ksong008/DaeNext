use std::io;
use std::path::Path;

use serde_json::{Value, json};

use crate::{
    GeodataKind, GeodataPreparedDownload, ProductGeodataUpdateCoordinator, advise_file_dontneed,
    commit::{CommitDirectory, NoopFaultCheckpoints, commit_to_directory},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeodataPreparationMode {
    Inline,
    IsolatedProcess,
}

impl GeodataPreparationMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::IsolatedProcess => "isolated-process",
        }
    }
}

pub trait GeodataUpdateCallbacks {
    fn prepare_download(
        &self,
        state: &Path,
        dir: &Path,
        kind: GeodataKind,
        output: &Path,
        mode: GeodataPreparationMode,
    ) -> io::Result<GeodataPreparedDownload>;

    fn active_directory(&self, _kind: GeodataKind) -> Option<std::path::PathBuf> {
        None
    }

    fn runtime_is_running(&self) -> bool;

    fn update_status_cache(&self, kind: GeodataKind, status: Value);
}

pub fn update_geodata_with_lease_using<C: GeodataUpdateCallbacks>(
    callbacks: &C,
    updates: &ProductGeodataUpdateCoordinator,
    state: &Path,
    dir: &Path,
    kind: GeodataKind,
    update_lease: crate::ProductGeodataUpdateLease,
    preparation_mode: GeodataPreparationMode,
) -> io::Result<Value> {
    let _update_lease = update_lease;
    std::fs::create_dir_all(dir)?;
    crate::recover_geodata_transaction(dir, state, kind)?;
    let tmp_path = updates.reserve_staging_path(dir, kind, "download")?;
    let prepared = match callbacks.prepare_download(state, dir, kind, &tmp_path, preparation_mode) {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
    };
    updates.writing(kind, prepared.download_bytes);
    let committed = commit_to_directory(
        updates,
        state,
        CommitDirectory {
            target: dir,
            active: callbacks.active_directory(kind),
        },
        kind,
        crate::PreparedGeodataGeneration {
            data_stage: tmp_path,
            version: prepared.version,
            summary: prepared.summary,
            sha256: prepared.sha256,
        },
        || callbacks.runtime_is_running(),
        &mut NoopFaultCheckpoints,
    )?;
    let path = dir.join(kind.file_name());
    let _ = advise_file_dontneed(&path);
    let status = committed.status;
    callbacks.update_status_cache(kind, status.clone());
    let mut response = serde_json::Map::new();
    response.insert(kind.response_key().to_owned(), status);
    response.insert("updated".to_owned(), json!(kind.response_key()));
    response.insert("changed".to_owned(), json!(committed.changed));
    if committed.runtime_reload_required {
        response.insert("runtimeReloadRequired".to_owned(), json!(true));
    }
    Ok(Value::Object(response))
}
