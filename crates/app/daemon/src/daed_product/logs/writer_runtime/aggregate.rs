use super::*;
const CAP: usize = 64;
const WINDOW: Duration = Duration::from_secs(60);

#[derive(PartialEq, Eq)]
struct Key {
    event: String,
    category: String,
    target: u64,
    kind: String,
}
struct Slot {
    key: Key,
    deadline: Instant,
    first: u64,
    last: u64,
    count: u64,
    level: String,
    sample: String,
}
impl Slot {
    fn from_request(r: &ProductLogAppendRequest, now: Instant) -> Self {
        let field = |k: &str| r.fields.get(k).map_or("", String::as_str);
        let key = Key {
            event: trim_log_string(field("event"), 64),
            category: trim_log_string(field("category"), 16),
            target: field("target_id").parse().unwrap_or_default(),
            kind: trim_log_string(field("error_code"), 64),
        };
        let ts = unix_now();
        let mut sample = BTreeMap::new();
        for k in [
            "stage",
            "outcome",
            "network",
            "service",
            "reply_forwarded",
            "response_drop_reason",
            "request_bytes",
            "response_bytes",
            "elapsed_ms",
        ] {
            if let Some(v) = r.fields.get(k).filter(|v| v.len() <= 64) {
                sample.insert(k, v);
            }
        }
        let sample = json!(sample).to_string();
        Self {
            key,
            deadline: now + WINDOW,
            first: ts,
            last: ts,
            count: 1,
            level: r.level.clone(),
            sample: if sample.len() <= 512 {
                sample.into_boxed_str().into_string()
            } else {
                "{}".into()
            },
        }
    }
    fn summary(self) -> ProductLogAppendRequest {
        let mut fields: BTreeMap<String, String> =
            serde_json::from_str(&self.sample).unwrap_or_default();
        fields.insert("event".into(), self.key.event);
        fields.insert("category".into(), self.key.category);
        if !self.key.kind.is_empty() {
            fields.insert("error_code".into(), self.key.kind);
        }
        if self.key.target != 0 {
            fields.insert("target_id".into(), self.key.target.to_string());
        }
        for (k, n) in [
            ("count", self.count),
            ("additional", self.count - 1),
            ("first_ts", self.first),
            ("last_ts", self.last),
        ] {
            fields.insert(k.into(), n.to_string());
        }
        ProductLogAppendRequest {
            message: "Repeated events".into(),
            level: self.level,
            fields,
            respect_runtime_log_level: false,
        }
    }
}
#[derive(Default)]
pub(super) struct Windows(VecDeque<Slot>);
impl Windows {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.0.front().map(|s| s.deadline)
    }
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
    pub(super) fn settle(
        &mut self,
        now: Instant,
        all: bool,
        writer: &mut ProductLogWriter,
        metrics: &ProductLogRuntimeMetrics,
        updates: &tokio::sync::watch::Sender<u64>,
    ) -> io::Result<()> {
        while self.deadline().is_some_and(|d| all || d <= now) {
            if all && now.elapsed() >= Duration::from_millis(750) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "log summary settlement deadline",
                ));
            }
            self.flush(writer, metrics, updates)?;
        }
        Ok(())
    }
    fn flush(
        &mut self,
        writer: &mut ProductLogWriter,
        metrics: &ProductLogRuntimeMetrics,
        updates: &tokio::sync::watch::Sender<u64>,
    ) -> io::Result<()> {
        let Some(slot) = self.0.pop_front() else {
            return Ok(());
        };
        if slot.count == 1 {
            return Ok(());
        }
        match writer.append(slot.summary()) {
            Ok(ProductLogAppendOutcome::Appended { pruned }) => {
                metrics.appended();
                if pruned {
                    metrics.pruned();
                }
                updates.send_modify(|v| *v = v.wrapping_add(1));
                Ok(())
            }
            Ok(ProductLogAppendOutcome::Filtered) => {
                Err(io::Error::other("unexpected filtered summary"))
            }
            Err(e) => {
                product_lost();
                metrics.failed();
                Err(e)
            }
        }
    }
    pub(super) fn accept(
        &mut self,
        mut r: ProductLogAppendRequest,
        now: Instant,
        writer: &mut ProductLogWriter,
        metrics: &ProductLogRuntimeMetrics,
        updates: &tokio::sync::watch::Sender<u64>,
    ) -> io::Result<()> {
        r.fields.remove("_aggregate");
        if r.respect_runtime_log_level && !log_level_enabled(&r.level, &writer.policy.runtime_level)
        {
            metrics.filtered();
            return Ok(());
        }
        if let Some(slot) = self.0.iter_mut().find(|s| {
            Some(&s.key.event) == r.fields.get("event")
                && Some(&s.key.category) == r.fields.get("category")
                && s.key.kind == r.fields.get("error_code").map_or("", String::as_str)
                && s.key.target
                    == r.fields
                        .get("target_id")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0)
        }) {
            slot.count = slot.count.saturating_add(1);
            slot.last = unix_now();
            metrics.aggregated();
            return Ok(());
        }
        if self.0.len() == CAP {
            self.flush(writer, metrics, updates)?;
        }
        let slot = Slot::from_request(&r, now);
        match writer.append(r)? {
            ProductLogAppendOutcome::Filtered => metrics.filtered(),
            ProductLogAppendOutcome::Appended { pruned } => {
                self.0.push_back(slot);
                metrics.appended();
                if pruned {
                    metrics.pruned();
                }
                updates.send_modify(|v| *v = v.wrapping_add(1));
            }
        }
        Ok(())
    }
}
