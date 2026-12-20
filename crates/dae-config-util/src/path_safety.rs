use std::fmt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathSafetyError {
    rel: PathBuf,
}

impl fmt::Display for PathSafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file is out of scope: {}", self.rel.display())
    }
}

impl std::error::Error for PathSafetyError {}

pub fn ensure_file_in_sub_dir(
    file_path: impl AsRef<Path>,
    dir: impl AsRef<Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let abs_dir = abs_clean(dir.as_ref())?;
    let abs_file_path = abs_clean(file_path.as_ref())?;
    let file_dir = abs_file_path.parent().unwrap_or(&abs_file_path);

    ensure_path_in_sub_dir(file_dir, &abs_dir)?;

    let real_dir = match std::fs::canonicalize(&abs_dir) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Box::new(err)),
    };

    match std::fs::canonicalize(file_dir) {
        Ok(real_file_dir) => ensure_path_in_sub_dir(&real_file_dir, &real_dir)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(Box::new(err)),
    }

    match std::fs::canonicalize(&abs_file_path) {
        Ok(real_file_path) => ensure_path_in_sub_dir(&real_file_path, &real_dir)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(Box::new(err)),
    }

    Ok(())
}

pub fn open_verified_in_sub_dir(
    file_path: impl AsRef<Path>,
    dir: impl AsRef<Path>,
) -> std::io::Result<std::fs::File> {
    use std::io::{Error, ErrorKind};
    ensure_file_in_sub_dir(file_path.as_ref(), dir.as_ref())
        .map_err(|err| Error::new(ErrorKind::PermissionDenied, err.to_string()))?;
    let file = std::fs::File::open(file_path.as_ref())?;
    let real_dir = std::fs::canonicalize(dir.as_ref())
        .map_err(|err| Error::new(ErrorKind::PermissionDenied, format!("{err}")))?;
    let real_file = fd_real_path(&file).ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "cannot resolve opened file {} via /proc/self/fd",
                file_path.as_ref().display()
            ),
        )
    })?;
    ensure_path_in_sub_dir(&real_file, &real_dir)
        .map_err(|err| Error::new(ErrorKind::PermissionDenied, err.to_string()))?;
    Ok(file)
}

#[cfg(unix)]
fn fd_real_path(file: &std::fs::File) -> Option<std::path::PathBuf> {
    use std::os::unix::io::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

#[cfg(not(unix))]
fn fd_real_path(_file: &std::fs::File) -> Option<std::path::PathBuf> {
    None
}

fn ensure_path_in_sub_dir(path: &Path, dir: &Path) -> Result<(), PathSafetyError> {
    let rel = relative_path(path, dir);
    let escaped = rel == Path::new("..")
        || rel.starts_with(Path::new("../"))
        || rel.starts_with(Path::new("/"));

    if escaped {
        Err(PathSafetyError { rel })
    } else {
        Ok(())
    }
}

fn abs_clean(path: &Path) -> Result<PathBuf, std::io::Error> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    Ok(clean_path(&full))
}

fn clean_path(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::RootDir => cleaned.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::Normal(part) => cleaned.push(part),
        }
    }
    cleaned
}

fn relative_path(path: &Path, base: &Path) -> PathBuf {
    let path_parts = normal_components(path);
    let base_parts = normal_components(base);
    let common = path_parts
        .iter()
        .zip(base_parts.iter())
        .take_while(|(left, right)| left == right)
        .count();

    let mut rel = PathBuf::new();
    for _ in common..base_parts.len() {
        rel.push("..");
    }
    for part in &path_parts[common..] {
        rel.push(part);
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel
}

fn normal_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/path_safety/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/path_safety/path_verification_tests.rs"]
mod path_verification_tests;
