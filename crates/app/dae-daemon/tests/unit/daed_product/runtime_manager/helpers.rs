use super::*;

impl ProductRuntimeManager {
    pub(in super::super) fn new() -> Self {
        Self::new_with_state(None)
    }

    pub(in super::super) fn reload_with_config_content(
        &self,
        config: impl Into<Arc<Config>>,
        config_content: Option<String>,
        source: &str,
        latency_seed: &[Value],
    ) -> Result<RuntimeStartOutcome, String> {
        let prepared = prepare_product_runtime_candidate(config.into())?;
        self.reload_prepared_with_config_content(
            prepared,
            config_content.as_deref(),
            source,
            latency_seed,
            None,
        )
        .map_err(Into::into)
    }

    pub(in crate::daed_product) fn begin_apply(
        &self,
        intent: RuntimeApplyIntent,
    ) -> Result<RuntimeApplyPermit<'_>, String> {
        self.domain.reconciler().begin_exclusive(intent)
    }
}

impl ProductRuntimeManager {
    pub(in super::super) fn wait_for_cleanup_idle(&self, timeout: Duration) -> bool {
        cleanup::wait_for_cleanup_idle_for_inner(self.inner(), timeout)
    }

    pub(in super::super) fn ensure_cleanup_allows_start(&self) -> Result<(), String> {
        ensure_cleanup_allows_start_for_inner(self.inner())
    }
}
