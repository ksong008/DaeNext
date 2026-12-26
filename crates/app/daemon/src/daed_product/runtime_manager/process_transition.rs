use super::{Config, ProductHttpWorkerConfig, ProductRuntimeManager, Value};

impl ProductRuntimeManager {
    pub(in crate::daed_product) fn set_process_http_config(&self, config: ProductHttpWorkerConfig) {
        if let Ok(mut active) = self.process_http_config.lock() {
            *active = Some(config);
        }
    }

    pub(in crate::daed_product) fn process_transition_for_config(
        &self,
        config: &Config,
    ) -> Option<Value> {
        let active_http = self.process_http_config.lock().ok()?.as_ref().copied();
        let active_process_config = self.inner().lock().ok()?.process_baseline_config.clone();
        control_api::runtime::process_transition_for_config(
            active_http,
            active_process_config.as_deref(),
            config,
        )
    }

    pub(in crate::daed_product) fn publish_process_transition(&self, transition: Option<Value>) {
        if let Ok(mut inner) = self.inner().lock() {
            inner.pending_process_transition = transition;
        }
    }

    pub(in crate::daed_product) fn pending_process_transition(&self) -> Option<Value> {
        self.inner()
            .lock()
            .ok()
            .and_then(|inner| inner.pending_process_transition.clone())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/process_transition.rs"]
mod tests;
