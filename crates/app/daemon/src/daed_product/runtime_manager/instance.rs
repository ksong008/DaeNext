use super::{
    Arc, Config, FakeProductRuntime, PRODUCT_RUNTIME_FAKE_START_ENV,
    PRODUCT_RUNTIME_FAKE_START_LEGACY_ENV, PathBuf, PolicyError, ProductRuntimeInstance,
    ProductRuntimeState, ResidentActiveGenerationSnapshot, ResidentDnsReloadSnapshot,
    ResidentPreparedGeneration, ResidentProductRuntimeSlot, ResidentProductionRuntime,
    RuntimeTransitionClass, RuntimeTransitionIdentity, Value, classify_runtime_transition, json,
    now_text, physical_rebind_reason, prepare_with_previous,
    start_prepared_resident_production_runtime,
    start_resident_production_runtime_with_latency_seed_and_dns_reload_snapshot,
};

#[cfg(test)]
use std::cell::Cell;

pub(in crate::daed_product) fn runtime_started_at_after_success(
    previous_runtime_was_running: bool,
    previous_runtime_started_at: Option<String>,
    transition_at: String,
) -> String {
    if previous_runtime_was_running {
        previous_runtime_started_at.unwrap_or(transition_at)
    } else {
        transition_at
    }
}

pub(in crate::daed_product) fn start_product_runtime_instance_with_dns_reload_snapshot(
    config: &Config,
    source: &str,
    latency_seed: &[Value],
    dns_reload_snapshot: Option<ResidentDnsReloadSnapshot>,
) -> Result<(ProductRuntimeInstance, Value), String> {
    if product_runtime_fake_start_enabled() {
        return Ok(fake_runtime(config, source));
    }

    crate::service_contract::validate_resident_runtime_reload_config(config)?;

    let runtime = start_resident_production_runtime_with_latency_seed_and_dns_reload_snapshot(
        config,
        latency_seed,
        dns_reload_snapshot,
    )?;
    admitted_resident_runtime_report(config, source, runtime)
}

fn fake_runtime(config: &Config, source: &str) -> (ProductRuntimeInstance, Value) {
    let started_at = now_text();
    let report = json!({
        "status": "pass",
        "runtimeControl": "fake-resident-runtime-test-only",
        "source": source,
        "fakeRuntime": true,
        "startedAt": started_at,
        "tproxyPort": config.global.tproxy_port,
    });
    (
        ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at,
            tproxy_port: config.global.tproxy_port,
        }),
        report,
    )
}

pub(in crate::daed_product) struct PreparedProductRuntime {
    config: Arc<Config>,
    resident: Option<ResidentPreparedGeneration>,
    transition_identity: Option<RuntimeTransitionIdentity>,
    renew_transport_trust: bool,
}

impl PreparedProductRuntime {
    pub(in crate::daed_product) fn from_config(config: Arc<Config>) -> Self {
        Self {
            config,
            resident: None,
            transition_identity: None,
            renew_transport_trust: false,
        }
    }

    pub(in crate::daed_product) fn prepare_generation(
        &mut self,
        previous: Option<&ResidentActiveGenerationSnapshot>,
    ) -> Result<(), PolicyError> {
        if self.resident.is_none() && !product_runtime_fake_start_enabled() {
            crate::service_contract::validate_resident_runtime_reload_config(&self.config)?;
            self.resident = Some(dataplane::facade::with_prepared_runtime_profile(
                self.config.global.resident_runtime_profile(),
                || prepare_with_previous(Arc::clone(&self.config), Vec::<PathBuf>::new(), previous),
            )?);
        }
        Ok(())
    }

    pub(super) fn request_topology(&mut self, old: &ResidentProductRuntimeSlot) {
        if let Some(next) = self.resident.as_mut() {
            let _ = old.with_runtime_result("prepare topology transfer", |runtime| {
                next.request_topology(runtime);
                Ok::<_, String>(())
            });
        }
    }

    pub(in crate::daed_product) fn discard_preparation(&mut self) {
        self.resident = None;
    }

    pub(in crate::daed_product) fn config(&self) -> &Arc<Config> {
        &self.config
    }

    pub(in crate::daed_product) fn with_transition_identity(
        mut self,
        transition_identity: RuntimeTransitionIdentity,
    ) -> Self {
        self.transition_identity = Some(transition_identity);
        self
    }

    pub(in crate::daed_product) const fn transition_identity(
        &self,
    ) -> Option<RuntimeTransitionIdentity> {
        self.transition_identity
    }

    pub(in crate::daed_product) fn with_trust_renewal(mut self, renew: bool) -> Self {
        self.renew_transport_trust = renew;
        self
    }

    pub(super) fn can_reuse_transport(&self) -> bool {
        !self.renew_transport_trust
    }

    pub(super) fn transition_from(&self, state: &ProductRuntimeState) -> RuntimeTransitionClass {
        self.transition_decision(state, false).0
    }

    fn transition_decision(
        &self,
        state: &ProductRuntimeState,
        preview: bool,
    ) -> (RuntimeTransitionClass, Option<&'static str>) {
        use RuntimeTransitionClass::*;
        if state.apply.reconciliation_required() {
            return (KernelRebind, Some("reconciliation"));
        }
        let (Some(runtime), Some(active)) = (&state.runtime, state.config.as_deref()) else {
            return (KernelRebind, Some("startup"));
        };
        let transition = classify_runtime_transition(
            active,
            state.transition_identity,
            &self.config,
            self.transition_identity,
        );
        if transition == KernelRebind {
            if let Some(reason) = physical_rebind_reason(active, &self.config) {
                return (KernelRebind, Some(reason));
            }
            // Before compilation keep the conservative decision. Preview may
            // inspect the owner without creating any generation or bindings.
            if (preview || self.resident.is_some())
                && let ProductRuntimeInstance::Resident(slot) = runtime
            {
                return match slot.with_runtime(|r| r.routing_swap_blocker(&self.config)) {
                    Some(None) => (GenerationSwap, None),
                    Some(reason) => (KernelRebind, reason),
                    None => (KernelRebind, Some("routingOwner")),
                };
            }
            return (KernelRebind, Some("routingOwner"));
        }
        if self.renew_transport_trust && matches!(transition, NoChange | ProcessRestart) {
            return (GenerationSwap, None);
        }
        (transition, None)
    }

    pub(super) fn reload_diagnostics(
        &self,
        state: &ProductRuntimeState,
    ) -> (RuntimeTransitionClass, Value) {
        let (transition, reason) = self.transition_decision(state, true);
        let capacity = match (&state.runtime, state.config.as_deref()) {
            (Some(ProductRuntimeInstance::Resident(slot)), Some(active)) => slot
                .with_runtime(|r| r.outbound_capacity(active, &self.config))
                .flatten(),
            _ => None,
        };
        (
            transition,
            json!({"transition":transition.name(),"rebindReason":reason,"outboundIds":capacity,
               "interruptionPossible":transition==RuntimeTransitionClass::KernelRebind && state.runtime.is_some()}),
        )
    }

    pub(in crate::daed_product) fn into_resident_generation(
        self,
    ) -> Result<ResidentPreparedGeneration, String> {
        self.resident.ok_or_else(|| {
            "prepared product runtime is missing its resident generation plan".to_owned()
        })
    }
}

pub(in crate::daed_product) fn prepare_product_runtime_candidate(
    config: Arc<Config>,
) -> Result<PreparedProductRuntime, String> {
    let mut prepared = PreparedProductRuntime::from_config(config);
    prepared.prepare_generation(None)?;
    Ok(prepared)
}

pub(in crate::daed_product) fn start_prepared_product_runtime_instance(
    prepared: PreparedProductRuntime,
    source: &str,
    latency_seed: &[Value],
    dns_reload_snapshot: Option<ResidentDnsReloadSnapshot>,
) -> Result<(ProductRuntimeInstance, Value), String> {
    let PreparedProductRuntime {
        config,
        resident,
        transition_identity: _,
        renew_transport_trust: _,
    } = prepared;
    if product_runtime_fake_start_enabled() {
        return Ok(fake_runtime(&config, source));
    }
    let resident = resident.ok_or_else(|| {
        "prepared product runtime is missing its resident generation plan".to_owned()
    })?;
    let runtime =
        start_prepared_resident_production_runtime(resident, latency_seed, dns_reload_snapshot)?;
    admitted_resident_runtime_report(&config, source, runtime)
}

fn admitted_resident_runtime_report(
    config: &Config,
    source: &str,
    mut runtime: ResidentProductionRuntime,
) -> Result<(ProductRuntimeInstance, Value), String> {
    let state = runtime.product_state_summary();
    let dataplane_enabled = state["residentDataplane"]["enabled"]
        .as_bool()
        .unwrap_or(false);
    let dataplane_status = state["residentDataplane"]["status"].as_str().unwrap_or("");
    if !dataplane_enabled || dataplane_status != "pass" {
        let dataplane_detail = resident_dataplane_admission_detail(&state);
        let _ = runtime.cleanup();
        return Err(format!(
            "resident production runtime started without admitted userspace dataplane: {dataplane_detail}; set {}=1 and require resident_dataplane.status=pass before Rust daed can be the production product path",
            crate::service_contract::RESIDENT_DATAPLANE_ENV
        ));
    }
    let report = json!({
        "status": "pass",
        "runtimeControl": "resident-production-runtime-manager",
        "source": source,
        "fakeRuntime": false,
        "tproxyPort": config.global.tproxy_port,
        "residentDataplane": state["residentDataplane"].clone(),
        "residentStartupEvidence": state["startupEvidence"].clone(),
    });
    Ok((ProductRuntimeInstance::resident(runtime), report))
}

pub(in crate::daed_product) fn preflight_product_runtime_candidate(
    config: &Config,
) -> Result<Value, String> {
    if product_runtime_fake_start_enabled() {
        return Ok(json!({
            "status": "pass",
            "fakeRuntime": true,
            "hostChecks": "skipped-for-test-runtime",
        }));
    }
    crate::service_contract::validate_resident_runtime_reload_config(config)?;
    crate::production_runtime_owner::preflight_resident_runtime_candidate(config)
}

pub(in crate::daed_product) fn product_runtime_fake_start_enabled() -> bool {
    #[cfg(test)]
    if let Some(enabled) = PRODUCT_RUNTIME_FAKE_START_OVERRIDE.with(Cell::get) {
        return enabled;
    }
    std::env::var(PRODUCT_RUNTIME_FAKE_START_ENV)
        .or_else(|_| std::env::var(PRODUCT_RUNTIME_FAKE_START_LEGACY_ENV))
        .map(|value| {
            matches!(
                value.as_str(),
                "1" | "true" | "TRUE" | "on" | "ON" | "yes" | "YES"
            )
        })
        .unwrap_or(false)
}

pub(in crate::daed_product) fn resident_dataplane_admission_detail(state: &Value) -> String {
    let dataplane = &state["residentDataplane"];
    for key in ["error", "reason", "message"] {
        if let Some(value) = dataplane
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return value.to_owned();
        }
    }
    let enabled = dataplane.get("enabled").and_then(Value::as_bool);
    let status = dataplane.get("status").and_then(Value::as_str);
    format!(
        "resident_dataplane.enabled={}, resident_dataplane.status={}",
        enabled
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        status.unwrap_or("unknown")
    )
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/instance/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::PRODUCT_RUNTIME_FAKE_START_OVERRIDE;
#[cfg(test)]
pub(in crate::daed_product) use self::test_helpers::{
    start_product_runtime_instance, with_product_runtime_fake_start_override,
};
