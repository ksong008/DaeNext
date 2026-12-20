use std::path::{Path, PathBuf};

use crate::GoldenError;

pub const GOLDEN_ROOT: &str = "testdata/rebuild-golden";

pub fn repo_root_from_manifest() -> Result<PathBuf, GoldenError> {
    find_repo_root(Path::new(env!("CARGO_MANIFEST_DIR")))
}

pub fn golden_root() -> Result<PathBuf, GoldenError> {
    Ok(repo_root_from_manifest()?.join(GOLDEN_ROOT))
}

pub fn fixture_path(relative: impl AsRef<Path>) -> Result<PathBuf, GoldenError> {
    Ok(golden_root()?.join(relative.as_ref()))
}

pub fn read_fixture(relative: impl AsRef<Path>) -> Result<String, GoldenError> {
    let path = fixture_path(relative)?;
    std::fs::read_to_string(&path).map_err(|source| GoldenError::Read { path, source })
}

pub fn load_json(relative: impl AsRef<Path>) -> Result<serde_json::Value, GoldenError> {
    let path = fixture_path(relative)?;
    let data = std::fs::read_to_string(&path).map_err(|source| GoldenError::Read {
        path: path.clone(),
        source,
    })?;
    serde_json::from_str(&data).map_err(|source| GoldenError::Json { path, source })
}

fn find_repo_root(start: &Path) -> Result<PathBuf, GoldenError> {
    for candidate in start.ancestors() {
        if candidate.join("Cargo.toml").is_file() && candidate.join(GOLDEN_ROOT).is_dir() {
            return Ok(candidate.to_path_buf());
        }
    }

    Err(GoldenError::RepoRootNotFound {
        start: start.to_path_buf(),
    })
}

#[cfg(test)]
#[path = "../tests/unit/fixture/tests.rs"]
mod tests;
