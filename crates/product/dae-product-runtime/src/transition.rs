use dae_config::Config;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeTransitionIdentity {
    pub routing_version: i64,
    pub geodata_input_version: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeTransitionClass {
    NoChange,
    GenerationSwap,
    KernelRebind,
    ProcessRestart,
}

impl RuntimeTransitionClass {
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoChange => "NoChange",
            Self::GenerationSwap => "GenerationSwap",
            Self::KernelRebind => "KernelRebind",
            Self::ProcessRestart => "ProcessRestart",
        }
    }
}

pub fn classify_runtime_transition(
    active: &Config,
    active_identity: Option<RuntimeTransitionIdentity>,
    desired: &Config,
    desired_identity: Option<RuntimeTransitionIdentity>,
) -> RuntimeTransitionClass {
    if active == desired && active_identity == desired_identity {
        return RuntimeTransitionClass::NoChange;
    }
    let geodata_changed = match (active_identity, desired_identity) {
        (Some(active), Some(desired)) if active.routing_version == desired.routing_version => {
            active.geodata_input_version != desired.geodata_input_version
        }
        _ if active_identity == desired_identity => false,
        _ => return RuntimeTransitionClass::KernelRebind,
    };
    if kernel_ownership_changed(active, desired)
        || (geodata_changed && kernel_routing_uses_geodata(desired))
    {
        return RuntimeTransitionClass::KernelRebind;
    }
    if geodata_changed {
        return RuntimeTransitionClass::GenerationSwap;
    }
    classify_generation_change(active, desired)
}

fn kernel_routing_uses_geodata(config: &Config) -> bool {
    config
        .routing
        .rules
        .iter()
        .flat_map(|rule| &rule.and_functions)
        .flat_map(|function| &function.params)
        .any(|param| matches!(param.key.as_str(), "geoip" | "geosite" | "ext"))
}

// A process-owned setting must be ignored for generation equality and
// reported for process changes in the same stable order.
macro_rules! process_fields {
    ($($field:ident),+ $(,)?) => {
        pub fn process_owned_field_changes(active: &Config, desired: &Config) -> Vec<&'static str> {
            let mut changed = Vec::new();
            $(if active.global.$field != desired.global.$field {
                changed.push(stringify!($field));
            })+
            changed
        }

        fn normalize_process_fields(active: &dae_config::Global, normalized: &mut dae_config::Global) -> bool {
            let changed = $(active.$field != normalized.$field)||+;
            $(normalized.$field = active.$field;)+
            changed
        }
    };
}

process_fields! {
    resident_tcp_flow_stack_bytes,
    resident_tcp_runtime_workers,
    resident_event_queue_depth,
    http_queue,
    http_workers,
    http_worker_stack_bytes,
    allocator_idle_reclaim_enabled,
    allocator_idle_reclaim_sample_interval,
    allocator_idle_reclaim_min_interval,
    allocator_idle_reclaim_low_traffic_duration,
    allocator_idle_reclaim_pressure_threshold_bytes,
    allocator_idle_reclaim_max_traffic_rate_bytes_per_second,
}

fn kernel_ownership_changed(active: &Config, desired: &Config) -> bool {
    active.routing != desired.routing || !routing_swap_compatible(active, desired)
}

/// Route-only changes can reuse a verified native owner. A tuple carries
/// a numeric outbound until handoff, so names must retain their positions.
pub fn routing_swap_compatible(active: &Config, desired: &Config) -> bool {
    !physical_bindings_changed(active, desired)
        && active
            .group
            .iter()
            .map(|g| &g.name)
            .eq(desired.group.iter().map(|g| &g.name))
}

pub fn physical_bindings_changed(active: &Config, desired: &Config) -> bool {
    physical_rebind_reason(active, desired).is_some()
}

pub fn physical_rebind_reason(active: &Config, desired: &Config) -> Option<&'static str> {
    let (old, new) = (&active.global, &desired.global);
    if active.dns.bind != desired.dns.bind {
        Some("dnsBind")
    } else if old.resident_runtime_profile() != new.resident_runtime_profile() {
        Some("runtimeProfile")
    } else if old.tproxy_port != new.tproxy_port
        || old.tproxy_port_protect != new.tproxy_port_protect
    {
        Some("tproxyPort")
    } else if old.lan_interface != new.lan_interface || old.wan_interface != new.wan_interface {
        Some("interfaces")
    } else if old.enable_local_tcp_fast_redirect != new.enable_local_tcp_fast_redirect
        || old.auto_config_kernel_parameter != new.auto_config_kernel_parameter
        || old.auto_config_firewall_rule != new.auto_config_firewall_rule
    {
        Some("kernelSettings")
    } else {
        None
    }
}

fn classify_generation_change(active: &Config, desired: &Config) -> RuntimeTransitionClass {
    let Config {
        global,
        subscription,
        link_dns,
        node,
        group,
        routing,
        dns,
    } = desired;
    let mut normalized = global.clone();
    normalized.log_level.clone_from(&active.global.log_level);
    // `pprof_port` is applied by the process-owned listener before the
    // generation decision.  `disable_waiting_network` is consumed by the
    // current startup/reload subscription gate.  Neither changes the
    // resident dataplane or requires a pending process restart transition.
    normalized.pprof_port = active.global.pprof_port;
    normalized.disable_waiting_network = active.global.disable_waiting_network;
    // Kept for parser/API compatibility only.  Resident UDP uses the bounded
    // runtime-profile resources, not the historical endpoint cache knob.
    normalized.udp_endpoint_pool_size = active.global.udp_endpoint_pool_size;
    // An omitted profile and the explicit default are equivalent.
    normalized.resident_runtime_profile = active.global.resident_runtime_profile;
    let process_changed = normalize_process_fields(&active.global, &mut normalized);
    if active.global == normalized
        && &active.subscription == subscription
        && &active.link_dns == link_dns
        && &active.node == node
        && &active.group == group
        && &active.routing == routing
        && &active.dns == dns
    {
        if process_changed {
            RuntimeTransitionClass::ProcessRestart
        } else {
            RuntimeTransitionClass::NoChange
        }
    } else {
        RuntimeTransitionClass::GenerationSwap
    }
}

#[cfg(test)]
#[path = "../tests/unit/transition.rs"]
mod tests;
