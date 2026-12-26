use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use service_base::product_now_text;

static RUNTIME_APPLY_GENERATION_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default)]
pub struct RuntimeApplyState {
    pub(super) generation: Option<String>,
    pub(super) phase: Option<String>,
    pub(super) rollback_result: Option<String>,
    pub(super) reconciliation_required: bool,
    updated_at: Option<String>,
    identities: Option<serde_json::Value>,
}

impl RuntimeApplyState {
    pub fn begin(&mut self) -> String {
        let sequence = RUNTIME_APPLY_GENERATION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let generation = format!("{}-{timestamp}-{sequence}", std::process::id());
        self.generation = Some(generation.clone());
        self.phase = Some("prepare".to_owned());
        self.rollback_result = None;
        self.identities = None;
        self.updated_at = Some(product_now_text());
        generation
    }

    pub fn record_identity(&mut self, generation: &str, phase: &str, identity: Value) {
        if self.generation.as_deref() == Some(generation) {
            self.identities.get_or_insert_with(|| json!({}))[phase] = identity;
        }
    }

    pub fn set_phase(&mut self, generation: &str, phase: &str) -> bool {
        if self.generation.as_deref() != Some(generation) {
            return false;
        }
        self.phase = Some(phase.to_owned());
        self.updated_at = Some(product_now_text());
        true
    }

    pub fn finish(
        &mut self,
        generation: &str,
        phase: &str,
        rollback_result: Option<&str>,
        reconciliation_required: bool,
    ) -> bool {
        if self.generation.as_deref() != Some(generation) {
            return false;
        }
        self.phase = Some(phase.to_owned());
        self.rollback_result = rollback_result.map(str::to_owned);
        self.reconciliation_required =
            reconciliation_required || (phase != "committed" && self.reconciliation_required);
        self.updated_at = Some(product_now_text());
        true
    }

    pub fn reconciliation_required(&self) -> bool {
        self.reconciliation_required
    }

    pub fn summary(&self) -> Value {
        json!({
            "generationId": self.generation,
            "identities":self.identities,
            "phase": self.phase,
            "rollbackResult": self.rollback_result,
            "reconciliationRequired": self.reconciliation_required,
            "updatedAt": self.updated_at,
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/apply_state.rs"]
mod tests;
