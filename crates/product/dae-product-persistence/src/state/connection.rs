use super::*;

pub fn open_state_connection(path: &Path) -> io::Result<Connection> {
    if let Some(parent) = path.parent()
        && parent.exists()
    {
        set_private_state_dir_permissions(parent)?;
    }
    let conn = open_state_connection_read_write_unchecked(path)?;
    set_private_db_permissions(path)?;
    Ok(conn)
}

/// Read the live database through SQLite, including committed WAL frames.
pub fn open_live_state_reader(path: &Path, cache_kib: Option<u16>) -> io::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite_io_error)?;
    conn.busy_timeout(STATE_DB_BUSY_TIMEOUT)
        .map_err(sqlite_io_error)?;
    if let Some(kib) = cache_kib {
        conn.pragma_update(None, "cache_size", -i32::from(kib))
            .map_err(sqlite_io_error)?;
    }
    Ok(conn)
}

/// A private DB/WAL copy prevents read marks, sidecar creation and checkpoints
/// from changing the source during explicit read-only validation.
pub struct ReadOnlyStateConnection {
    connection: Option<Connection>,
    directory: PathBuf,
}
impl std::ops::Deref for ReadOnlyStateConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.connection.as_ref().expect("live state snapshot")
    }
}
impl Drop for ReadOnlyStateConnection {
    fn drop(&mut self) {
        self.connection.take();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub fn open_state_connection_read_only(path: &Path) -> io::Result<ReadOnlyStateConnection> {
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("state database does not exist: {}", path_string(path)),
        ));
    }
    let directory = std::env::temp_dir().join(format!(
        "daed-state-read-{}-{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    fs::create_dir(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    let mut snapshot = ReadOnlyStateConnection {
        connection: None,
        directory,
    };
    let copy = snapshot.directory.join("state.db");
    copy_stable_snapshot(path, &copy, copy_database_files)?;
    let conn = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite_io_error)?;
    conn.busy_timeout(STATE_DB_BUSY_TIMEOUT)
        .map_err(sqlite_io_error)?;
    snapshot.connection = Some(conn);
    Ok(snapshot)
}

// Keep validation off the live SQLite connection. Consecutive immediate
// copies can all overlap the same commit burst. Only retry changed file
// generations, never a failed read, a corrupt DB or a rejected schema.
fn copy_stable_snapshot(
    source: &Path,
    destination: &Path,
    mut copy: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let started = std::time::Instant::now();
    for delay_ms in [0, 1, 2, 4, 8, 16, 32] {
        if delay_ms != 0 {
            let delay = Duration::from_millis(delay_ms);
            if started.elapsed().saturating_add(delay) >= STATE_DB_BUSY_TIMEOUT {
                break;
            }
            std::thread::sleep(delay);
        }
        let before = pool::database_version(source)?;
        copy(source, destination)?;
        if before == pool::database_version(source)? {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "state kept changing during read-only snapshot",
    ))
}

fn copy_database_files(source: &Path, destination: &Path) -> io::Result<()> {
    fs::copy(source, destination)?;
    let copy_wal = state_sidecar_path(destination, "-wal");
    match fs::copy(state_sidecar_path(source, "-wal"), &copy_wal) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match fs::remove_file(copy_wal) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    }
}

pub(super) fn state_sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

pub fn open_state_connection_read_write_unchecked(path: &Path) -> io::Result<Connection> {
    let conn = Connection::open(path).map_err(sqlite_io_error)?;
    conn.busy_timeout(STATE_DB_BUSY_TIMEOUT)
        .map_err(sqlite_io_error)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(sqlite_io_error)?;
    Ok(conn)
}

pub fn set_private_state_dir_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o7777 != 0o750 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o750))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/state/connection.rs"]
mod tests;
