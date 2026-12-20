use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub fn geodata_override_dir() -> Option<PathBuf> {
    env::var_os("DAE_LOCATION_ASSET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub fn geodata_asset_dirs(
    product: &str,
    extra: impl IntoIterator<Item = impl Into<PathBuf>>,
) -> Vec<PathBuf> {
    asset_dirs_with_env(product, extra.into_iter().map(Into::into), |key| {
        env::var_os(key)
    })
}

pub fn product_system_geodata_dirs(product: &str) -> Vec<PathBuf> {
    let product = if product.is_empty() { "dae" } else { product };
    ["/etc", "/usr/local/share", "/usr/share"]
        .into_iter()
        .map(|root| Path::new(root).join(product))
        .collect()
}

fn asset_dirs_with_env(
    product: &str,
    extra: impl IntoIterator<Item = PathBuf>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let product = if product.is_empty() { "dae" } else { product };
    let mut dirs = Vec::new();
    if let Some(dir) = env("DAE_LOCATION_ASSET").filter(|value| !value.is_empty()) {
        dirs.push(PathBuf::from(dir));
    }
    dirs.extend(extra);
    dirs.extend(product_system_geodata_dirs(product));
    if let Some(dir) = env("XDG_DATA_HOME") {
        dirs.push(PathBuf::from(dir).join(product));
    } else if let Some(home) = env("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share").join(product));
    }
    if let Some(paths) = env("XDG_DATA_DIRS") {
        dirs.extend(
            env::split_paths(&paths)
                .filter(|path| !path.as_os_str().is_empty())
                .map(|path| path.join(product)),
        );
    }
    let mut unique = Vec::new();
    for dir in dirs {
        if !unique.contains(&dir) {
            unique.push(dir);
        }
    }
    unique
}

pub fn find_geodata_asset(dirs: &[PathBuf], filename: &str) -> Option<PathBuf> {
    let filename = Path::new(filename);
    if filename.is_absolute() {
        return filename.is_file().then(|| filename.to_path_buf());
    }
    dirs.iter()
        .map(|dir| dir.join(filename))
        .find(|path| path.is_file())
}

#[cfg(test)]
#[path = "../tests/unit/paths/tests.rs"]
mod tests;
