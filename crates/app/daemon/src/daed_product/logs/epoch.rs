use super::*;

static PRODUCT_LOST: AtomicU64 = AtomicU64::new(0);
pub(super) fn product_lost() {
    PRODUCT_LOST.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn log_losses() -> u64 {
    PRODUCT_LOST
        .load(Ordering::Relaxed)
        .saturating_add(dataplane::facade::resident_rejected())
}

#[derive(Clone, Default)]
pub(super) struct Epoch {
    pub generation: u64,
    pub summary: Value,
    pub pending: bool,
    database: PathBuf,
}
impl Epoch {
    fn load(state: &Path) -> io::Result<Self> {
        let generation = get_metadata(state, "log_generation")?
            .unwrap_or_else(|| "0".into())
            .parse()
            .map_err(io::Error::other)?;
        let pending = get_metadata(state, "log_clear_pending")?.is_some();
        let summary = get_metadata(state, "last_exit_summary")?
            .filter(|s| s.len() <= 4096)
            .and_then(|s| serde_json::from_str::<ExitSummary>(&s).ok())
            .filter(ExitSummary::valid)
            .map_or(Value::Null, |s| json!(s));
        Ok(Self {
            generation,
            summary,
            pending,
            database: state.into(),
        })
    }
    fn advance(&mut self, state: &Path, clear: bool) -> io::Result<()> {
        let next = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("generation exhausted"))?;
        let mut db = open_state_connection(state)?;
        let tx = db.transaction().map_err(io::Error::other)?;
        tx.execute(
            "INSERT OR REPLACE INTO daed_product_metadata(key,value) VALUES('log_generation',?1)",
            [next.to_string()],
        )
        .map_err(io::Error::other)?;
        if clear {
            tx.execute("DELETE FROM daed_product_metadata WHERE key IN ('log_clear_pending','last_exit_summary')",[]).map_err(io::Error::other)?;
        }
        tx.commit().map_err(io::Error::other)?;
        if clear {
            self.summary = Value::Null;
        }
        self.generation = next;
        self.pending = false;
        Ok(())
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExitSummary {
    ts: String,
    version: String,
    stage: String,
    error_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    op_id: Option<String>,
}
impl ExitSummary {
    fn valid(&self) -> bool {
        [&self.ts, &self.version, &self.stage, &self.error_code]
            .into_iter()
            .chain(self.op_id.iter())
            .all(|x| {
                !x.is_empty()
                    && x.len() <= 96
                    && x.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b))
            })
    }
}
pub(crate) fn save_exit_summary(
    state: &Path,
    stage: &str,
    error_code: &str,
    op: Option<String>,
) -> io::Result<()> {
    let summary = ExitSummary {
        ts: now_text(),
        version: env!("CARGO_PKG_VERSION").into(),
        stage: stage.into(),
        error_code: error_code.into(),
        op_id: op,
    };
    if !summary.valid() {
        return Err(io::Error::other("invalid exit summary"));
    }
    let encoded = json!(summary).to_string();
    if encoded.len() <= 4096
        && !get_metadata(state, "last_exit_summary")?
            .and_then(|raw| serde_json::from_str::<ExitSummary>(&raw).ok())
            .is_some_and(|previous| {
                previous.stage == summary.stage
                    && previous.error_code == summary.error_code
                    && previous.op_id == summary.op_id
                    && (previous.op_id.is_some() || previous.ts == summary.ts)
            })
    {
        set_metadata(state, "last_exit_summary", &encoded)?;
    }
    Ok(())
}
pub(super) fn boot_epoch(dir: &Path, state: &Path) -> io::Result<()> {
    let store = product_log_store(dir)?;
    let mut e = Epoch::load(state)?;
    if e.pending {
        clear_log_file(dir)?;
    } else {
        clear_log_file_preserving_startup_reload_logs(dir)?;
    }
    e.advance(state, e.pending)?;
    *store
        .epoch
        .lock()
        .map_err(|_| io::Error::other("log epoch unavailable"))? = Some(e);
    Ok(())
}
pub(crate) fn clear_product_history(app: &AppState) -> io::Result<()> {
    let _guard = LOG_POLICY_CHANGE
        .lock()
        .map_err(|_| io::Error::other("log policy unavailable"))?;
    let store = product_log_store(&app.config_dir)?;
    let mut e = store.load_epoch(&app.state)?;
    // The resident FIFO barrier drains older handoffs into the product FIFO first.
    app.runtime.clear_resident_event_log()?;
    set_metadata(&app.state, "log_clear_pending", "1")?;
    e.pending = true;
    *log_lock(&store.epoch)? = Some(e.clone());
    clear_log_file(&app.config_dir)?;
    e.advance(&app.state, true)?;
    *log_lock(&store.epoch)? = Some(e);
    if let Some(rt) = product_log_runtime_for(&app.config_dir) {
        rt.wake_readers();
    }
    Ok(())
}
#[derive(Clone, Default)]
pub(crate) struct LogBounds {
    pub generation: u64,
    pub earliest: u64,
    pub latest: u64,
    pub count: usize,
    pub summary: Value,
}
impl ProductLogStore {
    pub(super) fn replace_epoch(&self) -> io::Result<()> {
        if let Some(e) = log_lock(&self.epoch)?.as_mut()
            && !e.pending
        {
            let db = e.database.clone();
            e.advance(&db, false)?;
        }
        Ok(())
    }
    fn load_epoch(&self, state: &Path) -> io::Result<Epoch> {
        let mut guard = log_lock(&self.epoch)?;
        if guard.is_none() {
            *guard = Some(Epoch::load(state)?);
        }
        guard
            .clone()
            .ok_or_else(|| io::Error::other("missing log epoch"))
    }
    pub(super) fn bounds_locked(&self, dir: &Path) -> io::Result<LogBounds> {
        let e = log_lock(&self.epoch)?.clone().unwrap_or_default();
        if e.pending {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "log clear in progress",
            ));
        }
        let path = product_log_file(dir);
        if let Some((identity, bytes, count, first, latest)) = *log_lock(&self.committed)?
            && let Ok(m) = fs::metadata(&path)
            && m.len() == bytes
            && ProductLogFileIdentity::from_metadata(&m) == identity
        {
            return Ok(LogBounds {
                generation: e.generation,
                earliest: if count == 0 { 0 } else { first },
                latest,
                count,
                summary: e.summary,
            });
        }
        let latest = cached_last_log_id(&path)?;
        let first = cached_log_visible_first_id(&path)?.unwrap_or(0).max(1);
        let count = match fs::metadata(path) {
            Ok(m) => match self.cached_count(&m) {
                Some(n) => n as usize,
                None if product_log_runtime_for(dir).is_some() => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "log inventory unavailable",
                    ));
                }
                None => latest.saturating_add(1).saturating_sub(first) as usize,
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        Ok(LogBounds {
            generation: e.generation,
            earliest: if count == 0 { 0 } else { first },
            latest,
            count,
            summary: e.summary,
        })
    }
}
pub(crate) fn log_bounds(dir: &Path, state: &Path) -> io::Result<LogBounds> {
    let store = product_log_store(dir)?;
    store.load_epoch(state)?;
    let _guard = store.lock()?;
    store.bounds_locked(dir)
}
pub(super) fn prepare_inventory(dir: &Path, state: &Path) -> io::Result<Arc<ProductLogStore>> {
    let store = product_log_store(dir)?;
    store.load_epoch(state)?;
    Ok(store)
}
