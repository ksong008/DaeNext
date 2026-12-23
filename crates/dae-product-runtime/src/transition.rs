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
    if equivalent_without_generation_publication(active, desired) {
        if process_owned_fields_changed(active, desired) {
            return RuntimeTransitionClass::ProcessRestart;
        }
        return RuntimeTransitionClass::NoChange;
    }
    RuntimeTransitionClass::GenerationSwap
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

pub fn process_owned_field_changes(active: &Config, desired: &Config) -> Vec<&'static str> {
    let active = &active.global;
    let desired = &desired.global;
    let mut changed = Vec::new();
    macro_rules! record {
        ($field:ident) => {
            if active.$field != desired.$field {
                changed.push(stringify!($field));
            }
        };
    }
    record!(resident_tcp_flow_stack_bytes);
    record!(resident_tcp_runtime_workers);
    record!(resident_event_queue_depth);
    record!(http_queue);
    record!(http_workers);
    record!(http_worker_stack_bytes);
    record!(allocator_idle_reclaim_enabled);
    record!(allocator_idle_reclaim_sample_interval);
    record!(allocator_idle_reclaim_min_interval);
    record!(allocator_idle_reclaim_low_traffic_duration);
    record!(allocator_idle_reclaim_pressure_threshold_bytes);
    record!(allocator_idle_reclaim_max_traffic_rate_bytes_per_second);
    changed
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
    active.dns.bind != desired.dns.bind
        || active.global.resident_runtime_profile() != desired.global.resident_runtime_profile()
        || active.global.tproxy_port != desired.global.tproxy_port
        || active.global.tproxy_port_protect != desired.global.tproxy_port_protect
        || active.global.lan_interface != desired.global.lan_interface
        || active.global.wan_interface != desired.global.wan_interface
        || active.global.enable_local_tcp_fast_redirect
            != desired.global.enable_local_tcp_fast_redirect
        || active.global.auto_config_kernel_parameter != desired.global.auto_config_kernel_parameter
        || active.global.auto_config_firewall_rule != desired.global.auto_config_firewall_rule
}

fn process_owned_fields_changed(active: &Config, desired: &Config) -> bool {
    !process_owned_field_changes(active, desired).is_empty()
}

fn equivalent_without_generation_publication(active: &Config, desired: &Config) -> bool {
    let Config {
        global,
        subscription,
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
    normalized.resident_tcp_flow_stack_bytes = active.global.resident_tcp_flow_stack_bytes;
    normalized.resident_tcp_runtime_workers = active.global.resident_tcp_runtime_workers;
    normalized.resident_event_queue_depth = active.global.resident_event_queue_depth;
    normalized.http_queue = active.global.http_queue;
    normalized.http_workers = active.global.http_workers;
    normalized.http_worker_stack_bytes = active.global.http_worker_stack_bytes;
    normalized.allocator_idle_reclaim_enabled = active.global.allocator_idle_reclaim_enabled;
    normalized.allocator_idle_reclaim_sample_interval =
        active.global.allocator_idle_reclaim_sample_interval;
    normalized.allocator_idle_reclaim_min_interval =
        active.global.allocator_idle_reclaim_min_interval;
    normalized.allocator_idle_reclaim_low_traffic_duration =
        active.global.allocator_idle_reclaim_low_traffic_duration;
    normalized.allocator_idle_reclaim_pressure_threshold_bytes = active
        .global
        .allocator_idle_reclaim_pressure_threshold_bytes;
    normalized.allocator_idle_reclaim_max_traffic_rate_bytes_per_second = active
        .global
        .allocator_idle_reclaim_max_traffic_rate_bytes_per_second;
    active.global == normalized
        && &active.subscription == subscription
        && &active.node == node
        && &active.group == group
        && &active.routing == routing
        && &active.dns == dns
}

#[cfg(test)]
#[path = "../tests/unit/transition.rs"]
mod tests;
