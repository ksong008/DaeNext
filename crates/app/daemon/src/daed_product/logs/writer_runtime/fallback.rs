use super::{
    BTreeMap, Mutex, Path, PathBuf, ProductLogAppendRequest, ProductLogPolicy, ProductLogWriter,
    VecDeque, ensure_product_log_worker_stopped, io, log_cache_lock, log_level_enabled,
    product_log_file, product_log_runtime_for,
};

// Startup/standalone commands reuse a small number of synchronous writers.
// Runtime startup holds this lock through registration, so a fallback writer
// cannot race the ownership handover and mistake runtime writes for replacement.
const FALLBACK_WRITER_LIMIT: usize = 4;
static FALLBACK_WRITERS: Mutex<VecDeque<(PathBuf, ProductLogWriter)>> = Mutex::new(VecDeque::new());

pub(super) fn fallback_writers()
-> std::sync::MutexGuard<'static, VecDeque<(PathBuf, ProductLogWriter)>> {
    // Reopen stale writers under the retained store lock. Check runtime
    // ownership again before fallback opens a replacement.
    log_cache_lock(&FALLBACK_WRITERS)
}

pub(super) fn append_without_runtime(
    config_dir: &Path,
    state: &Path,
    level: String,
    message: &str,
    fields: BTreeMap<String, String>,
    respect_runtime_log_level: bool,
) -> io::Result<()> {
    let policy = ProductLogPolicy::load(state)?;
    if respect_runtime_log_level && !log_level_enabled(&level, &policy.runtime_level) {
        return Ok(());
    }
    let mut writers = fallback_writers();
    if let Some(runtime) = product_log_runtime_for(config_dir) {
        return runtime.append(level, message, fields, respect_runtime_log_level);
    }
    ensure_product_log_worker_stopped(config_dir)?;
    let mut fields = fields;
    if fields.remove("_aggregate").is_some() {
        fields.insert("unaggregated".into(), "true".into());
    }
    let path = product_log_file(config_dir);
    let index = writers.iter().position(|(key, _)| *key == path);
    let mut writer = match index.and_then(|index| writers.remove(index)) {
        Some((_, writer)) => writer,
        None => ProductLogWriter::open(config_dir.to_path_buf(), policy.clone())?,
    };
    let result = writer
        .replace_policy(policy)
        .and_then(|_| {
            writer.append(ProductLogAppendRequest {
                level,
                message: message.to_owned(),
                fields,
                respect_runtime_log_level,
            })
        })
        .map(|_| ());
    if writers.len() >= FALLBACK_WRITER_LIMIT {
        writers.pop_front();
    }
    writers.push_back((path, writer));
    result
}
