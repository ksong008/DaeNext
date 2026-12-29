use super::*;

// These control operations are synchronous. Restore the enclosing ID even on
// early returns, and never carry a scope across an async suspension.
thread_local! {static CURRENT:std::cell::RefCell<Option<String>>=const{std::cell::RefCell::new(None)};}
pub(crate) struct OperationScope(Option<String>, std::marker::PhantomData<std::rc::Rc<()>>);
impl OperationScope {
    pub(crate) fn enter(id: String) -> Self {
        Self(CURRENT.replace(Some(id)), std::marker::PhantomData)
    }
}
impl Drop for OperationScope {
    fn drop(&mut self) {
        CURRENT.replace(self.0.take());
    }
}

pub(crate) fn operation_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!(
        "{}-{}-{}",
        unix_now(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}
pub(crate) fn operation_log(
    dir: &Path,
    state: &Path,
    code: &'static str,
    level: &str,
    message: &str,
    mut fields: BTreeMap<String, String>,
) -> io::Result<()> {
    let failed = matches!(level, "warn" | "error");
    let (category, stage) = match code {
        "startup_result" => ("system", "startup"),
        "startup_step" => ("system", "step"),
        "bpf_loaded" | "bpf_memory_hint" | "routing_set_loaded" | "bpf_binding" => {
            ("system", "load")
        }
        "allocator_reclaim" => ("system", "reclaim"),
        "runtime_stopped" | "shutdown_result" => ("system", "shutdown"),
        "reload_preview" => ("config", "preview"),
        "reload_result" => ("config", "apply"),
        "bundle_import" | "config_import" => ("config", "import"),
        "subscription_refresh" => ("subscription", "refresh"),
        "subscription_create" => ("subscription", "create"),
        "subscription_delete" => ("subscription", "delete"),
        "scheduler_started" | "scheduler_tick_failed" | "scheduler_cron_invalid" => {
            ("subscription", "schedule")
        }
        "probe_summary" => ("health", "probe"),
        _ => return Err(io::Error::other("unknown operation event")),
    };
    let final_result = matches!(code, "startup_result" | "reload_result");
    let retain = final_result
        || failed
            && matches!(
                code,
                "reload_preview" | "shutdown_result" | "runtime_stopped"
            );
    if final_result {
        fields.insert(
            "lifecycle".into(),
            if category == "system" {
                "startup".into()
            } else {
                "reload".into()
            },
        );
    }
    fields.entry("op_id".into()).or_insert_with(|| {
        CURRENT
            .with_borrow(Clone::clone)
            .unwrap_or_else(operation_id)
    });
    fields.insert("retain_on_boot".into(), retain.to_string());
    for (k, v) in [
        ("event", code),
        ("category", category),
        ("stage", stage),
        ("outcome", if failed { "failed" } else { "ok" }),
    ] {
        fields.insert(k.into(), v.into());
    }
    if failed {
        fields.entry("error_code".into()).or_insert_with(|| {
            if code.ends_with("_failed") {
                code.to_owned()
            } else {
                format!("{code}_failed")
            }
        });
    }
    append_log_fields_for_config_with_policy(dir, state, level, message, fields, !final_result)
}
