#[cfg(test)]
use super::observe_log_reader_enumeration;
use super::{
    BufRead, Path, ProductLogContentVersion, ProductLogEntry, ProductLogFileIdentity, Read, Seek,
    SeekFrom, cached_log_visible_first_id, fs, io, parse_log_entry_line, product_log_file,
    product_log_segments_shared, product_log_store,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProductLogScanCursor {
    offset: u64,
    identity: Option<ProductLogFileIdentity>,
    file_index: usize,
}

impl ProductLogScanCursor {
    pub(crate) fn start() -> Self {
        Self::default()
    }

    pub(crate) fn at_end(config_dir: &Path) -> io::Result<Self> {
        let store = product_log_store(config_dir)?;
        let _guard = store.lock()?;
        let path = product_log_file(config_dir);
        match fs::metadata(path) {
            Ok(metadata) => Ok(Self {
                offset: metadata.len(),
                identity: Some(ProductLogFileIdentity::from_metadata(&metadata)),
                file_index: product_log_segments_shared(config_dir)?.len(),
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::start()),
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProductLogScanState {
    pub(crate) cursor: ProductLogScanCursor,
    pub(crate) max_seen_id: u64,
    pub(crate) reset: bool,
}

pub(crate) struct ProductLogScanBatch {
    pub(crate) state: ProductLogScanState,
    pub(crate) entries: Vec<ProductLogEntry>,
    pub(crate) reached_eof: bool,
}

pub(crate) fn read_log_entry_batch_from_cursor(
    config_dir: &Path,
    cursor: ProductLogScanCursor,
    after_id: u64,
    max_scanned_lines: usize,
) -> io::Result<ProductLogScanBatch> {
    let max_scanned_lines = max_scanned_lines.max(1);
    let mut entries = Vec::with_capacity(max_scanned_lines);
    let scan = scan_log_entries_from_cursor_limited(
        config_dir,
        cursor,
        after_id,
        Some(max_scanned_lines),
        |entry| {
            entries.push(entry);
            Ok(())
        },
    )?;
    Ok(ProductLogScanBatch {
        state: scan.state,
        entries,
        reached_eof: scan.reached_eof,
    })
}

struct ProductLogControlledScan {
    state: ProductLogScanState,
    reached_eof: bool,
}

fn scan_log_entries_from_cursor_limited(
    config_dir: &Path,
    cursor: ProductLogScanCursor,
    after_id: u64,
    max_scanned_lines: Option<usize>,
    mut on_entry: impl FnMut(ProductLogEntry) -> io::Result<()>,
) -> io::Result<ProductLogControlledScan> {
    // Only enumerate/open and snapshot the committed length under the writer
    // lock. JSON parsing and callbacks run after releasing it.
    let store = product_log_store(config_dir)?;
    let guard = store.lock()?;
    let log_file = product_log_file(config_dir);
    let segments = product_log_segments_shared(config_dir)?;
    // Pin the active inode and its committed length with the inventory. A
    // rotation can replace the path while we are reading earlier segments.
    let active = match fs::File::open(&log_file) {
        Ok(file) => Some((file.metadata()?, file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let first_visible_id = cached_log_visible_first_id(&log_file)?.unwrap_or(0);
    let mut file_index = cursor.file_index.min(segments.len());
    let mut reset = false;
    let mut next_offset = cursor.offset;
    if cursor == ProductLogScanCursor::start() && !segments.is_empty() {
        file_index = segments
            .iter()
            .position(|segment| segment.last_id > after_id)
            .unwrap_or(segments.len());
    } else if cursor.identity.is_some() {
        let sealed = segments
            .get(file_index)
            .and_then(|segment| fs::metadata(&segment.path).ok());
        let metadata = if file_index == segments.len() {
            active.as_ref().map(|(metadata, _)| metadata)
        } else {
            sealed.as_ref()
        };
        let matches_cursor = metadata.is_some_and(|metadata| {
            cursor.identity == Some(ProductLogFileIdentity::from_metadata(metadata))
                && cursor.offset <= metadata.len()
        });
        if !matches_cursor {
            reset = true;
            file_index = segments
                .iter()
                .position(|segment| segment.last_id > after_id)
                .unwrap_or(segments.len());
            next_offset = 0;
        }
    }
    let mut max_seen_id = after_id;
    let mut scanned_lines = 0_usize;
    let mut line = Vec::new();
    drop(guard);
    #[cfg(test)]
    observe_log_reader_enumeration();
    let mut active = active;
    while file_index <= segments.len() {
        let (metadata, mut file) = if let Some(segment) = segments.get(file_index) {
            let _guard = store.lock()?;
            match fs::File::open(&segment.path) {
                Ok(file) => (file.metadata()?, file),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    file_index += 1;
                    next_offset = 0;
                    reset = true;
                    continue;
                }
                Err(error) => return Err(error),
            }
        } else if let Some(snapshot) = active.take() {
            snapshot
        } else {
            break;
        };
        let identity = ProductLogFileIdentity::from_metadata(&metadata);
        // The path can be replaced after inventory/cursor validation and before
        // open. Validate the opened FD before applying a saved byte offset.
        let changed = segments.get(file_index).is_some_and(|segment| {
            ProductLogContentVersion::from_metadata(&metadata) != segment.version
        }) || (file_index == cursor.file_index
            && cursor.identity.is_some_and(|previous| previous != identity))
            || next_offset > metadata.len();
        if changed {
            next_offset = 0;
            reset = true;
        }
        if next_offset > 0 {
            file.seek(SeekFrom::Start(next_offset))?;
        }
        let snapshot_bytes = metadata.len().saturating_sub(next_offset);
        let mut reader = io::BufReader::new(file.take(snapshot_bytes));
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line)?;
            if read == 0 {
                break;
            }
            // Leave a partial active record at its original offset for the next
            // watch/poll batch, even when its prefix is valid JSON.
            if file_index == segments.len() && line.last() != Some(&b'\n') {
                break;
            }
            scanned_lines = scanned_lines.saturating_add(1);
            next_offset = next_offset.saturating_add(read as u64);
            if let Ok(text) = std::str::from_utf8(&line)
                && let Some(entry) = parse_log_entry_line(text)
                && entry.id >= first_visible_id
            {
                if entry.id > max_seen_id {
                    max_seen_id = entry.id;
                }
                if entry.id > after_id {
                    on_entry(entry)?;
                }
            }
            if max_scanned_lines.is_some_and(|limit| scanned_lines >= limit) {
                break;
            }
        }
        let limited = max_scanned_lines.is_some_and(|limit| scanned_lines >= limit);
        if limited || file_index == segments.len() {
            return Ok(ProductLogControlledScan {
                state: ProductLogScanState {
                    cursor: ProductLogScanCursor {
                        offset: next_offset,
                        identity: Some(identity),
                        file_index,
                    },
                    max_seen_id,
                    reset,
                },
                reached_eof: !limited,
            });
        }
        file_index += 1;
        next_offset = 0;
    }
    Ok(ProductLogControlledScan {
        state: ProductLogScanState {
            cursor: ProductLogScanCursor::start(),
            max_seen_id,
            reset: reset || cursor != ProductLogScanCursor::start(),
        },
        reached_eof: true,
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/logs/scan_cursor.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use test_helpers::*;
