use std::path::{Path, PathBuf};

use dae_config::Config;
use dae_config::merger::merge_config_file;
use dae_config::schema::build_config;
use dae_resident_dataplane::facade::{ResidentGeodataStore, validate_resident_dns_config};

pub fn validate_config_file(path: impl AsRef<Path>) -> Result<usize, String> {
    let path = path.as_ref();
    let merged = merge_config_file(path.to_path_buf()).map_err(|err| err.to_string())?;
    let config = build_config(&merged.sections).map_err(|err| err.to_string())?;
    config.dns.require_bootstrap()?;
    validate_dns_config(
        &config,
        crate::service_contract::resident_config_geodata_asset_dirs(path),
    )?;
    Ok(merged.entries.len())
}

pub(crate) fn validate_dns_config(
    config: &Config,
    geodata_asset_dirs: Vec<PathBuf>,
) -> Result<(), String> {
    validate_resident_dns_config(config, &ResidentGeodataStore::new(geodata_asset_dirs))
        .map_err(|err| format!("DNS config validation failed: {err}"))
}

pub fn load_config_file(path: impl AsRef<Path>) -> Result<Config, String> {
    let merged = merge_config_file(path.as_ref().to_path_buf()).map_err(|err| err.to_string())?;
    build_config(&merged.sections).map_err(|err| err.to_string())
}

#[cfg(test)]
#[path = "../tests/unit/config_validate.rs"]
mod tests;
