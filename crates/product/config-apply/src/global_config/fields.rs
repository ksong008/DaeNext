use super::parse_boolish;
use serde_json::Value;
use std::collections::HashMap;

use Kind::{Bool, List, Number, Text};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Bool,
    List,
    Number,
    Text,
}

pub(super) struct Field {
    pub(super) json_key: &'static str,
    pub(super) config_key: &'static str,
    pub(super) kind: Kind,
}

const fn field(json_key: &'static str, config_key: &'static str, kind: Kind) -> Field {
    Field {
        json_key,
        config_key,
        kind,
    }
}

// Declaration order is the canonical order in generated configuration text.
// JSON input prefers the camelCase spelling, even when its value is null.
pub(super) const FIELDS: &[Field] = &[
    field("tproxyPort", "tproxy_port", Number),
    field("tproxyPortProtect", "tproxy_port_protect", Bool),
    field("soMarkFromDae", "so_mark_from_dae", Number),
    field("logLevel", "log_level", Text),
    field("tcpCheckUrl", "tcp_check_url", List),
    field("tcpCheckHttpMethod", "tcp_check_http_method", Text),
    field("tcpCheckHttpStatus", "tcp_check_http_status", Text),
    field("udpCheckDns", "udp_check_dns", List),
    field("checkInterval", "check_interval", Text),
    field("checkTolerance", "check_tolerance", Text),
    field("udpEndpointPoolSize", "udp_endpoint_pool_size", Number),
    field("lanInterface", "lan_interface", List),
    field("wanInterface", "wan_interface", List),
    field("allowInsecure", "allow_insecure", Bool),
    field("dialMode", "dial_mode", Text),
    field("disableWaitingNetwork", "disable_waiting_network", Bool),
    field(
        "enableLocalTcpFastRedirect",
        "enable_local_tcp_fast_redirect",
        Bool,
    ),
    field(
        "autoConfigKernelParameter",
        "auto_config_kernel_parameter",
        Bool,
    ),
    field("autoConfigFirewallRule", "auto_config_firewall_rule", Bool),
    field("sniffingTimeout", "sniffing_timeout", Text),
    field("tlsImplementation", "tls_implementation", Text),
    field("utlsImitate", "utls_imitate", Text),
    field("tlsFragment", "tls_fragment", Bool),
    field("tlsFragmentLength", "tls_fragment_length", Text),
    field("tlsFragmentInterval", "tls_fragment_interval", Text),
    field("pprofPort", "pprof_port", Number),
    field("mptcp", "mptcp", Bool),
    field("fallbackResolver", "fallback_resolver", Text),
    field("bandwidthMaxTx", "bandwidth_max_tx", Text),
    field("bandwidthMaxRx", "bandwidth_max_rx", Text),
    field("udphopInterval", "udphop_interval", Text),
    field("residentRuntimeProfile", "resident_runtime_profile", Text),
    field(
        "residentUdpSessionLimit",
        "resident_udp_session_limit",
        Number,
    ),
    field(
        "residentUdpSessionQueueDepth",
        "resident_udp_session_queue_depth",
        Number,
    ),
    field(
        "residentTcpFlowStackBytes",
        "resident_tcp_flow_stack_bytes",
        Number,
    ),
    field(
        "residentTcpRuntimeWorkers",
        "resident_tcp_runtime_workers",
        Number,
    ),
    field(
        "residentTcpConnectionLimit",
        "resident_tcp_connection_limit",
        Number,
    ),
    field(
        "residentDnsUpstreamRefreshSeconds",
        "resident_dns_upstream_refresh_seconds",
        Number,
    ),
    field(
        "residentEventQueueDepth",
        "resident_event_queue_depth",
        Number,
    ),
    field(
        "residentManualProbeConcurrency",
        "resident_manual_probe_concurrency",
        Number,
    ),
    field(
        "residentTcpProbeTimeoutMs",
        "resident_tcp_probe_timeout_ms",
        Number,
    ),
    field(
        "residentHealthCheckConcurrency",
        "resident_health_check_concurrency",
        Number,
    ),
    field("httpQueue", "http_queue", Number),
    field("httpWorkers", "http_workers", Number),
    field("httpWorkerStackBytes", "http_worker_stack_bytes", Number),
    field(
        "allocatorIdleReclaimEnabled",
        "allocator_idle_reclaim_enabled",
        Bool,
    ),
    field(
        "allocatorIdleReclaimSampleInterval",
        "allocator_idle_reclaim_sample_interval",
        Text,
    ),
    field(
        "allocatorIdleReclaimMinInterval",
        "allocator_idle_reclaim_min_interval",
        Text,
    ),
    field(
        "allocatorIdleReclaimLowTrafficDuration",
        "allocator_idle_reclaim_low_traffic_duration",
        Text,
    ),
    field(
        "allocatorIdleReclaimPressureThresholdBytes",
        "allocator_idle_reclaim_pressure_threshold_bytes",
        Number,
    ),
    field(
        "allocatorIdleReclaimMaxTrafficRateBytesPerSecond",
        "allocator_idle_reclaim_max_traffic_rate_bytes_per_second",
        Number,
    ),
];

impl Field {
    pub(super) fn source_value<'a>(&self, source: &'a Value) -> Option<&'a Value> {
        source
            .get(self.json_key)
            .or_else(|| source.get(self.config_key))
    }

    fn read_json(&self, source: &Value) -> Option<Value> {
        let value = self.source_value(source)?;
        match self.kind {
            Text if self.config_key == "fallback_resolver" && value.as_str() == Some("") => {
                Some(value.clone())
            }
            Text => json_string(value).map(Value::String),
            Bool => json_bool(value).map(Value::Bool),
            Number => json_u64(value).map(Value::from),
            List => json_array_or_split_string(value).map(Value::from),
        }
    }

    fn read_directive(&self, directives: &HashMap<String, String>) -> Option<Value> {
        let raw = directives.get(self.config_key)?;
        match self.kind {
            Text => (!raw.is_empty() || self.config_key == "fallback_resolver")
                .then(|| Value::String(raw.clone())),
            Bool => parse_boolish(raw).map(Value::Bool),
            Number => raw.trim().parse::<u64>().ok().map(Value::from),
            List => nonempty_list(raw).map(Value::from),
        }
    }
}

fn collect_fields(mut read: impl FnMut(&Field) -> Option<Value>) -> Value {
    Value::Object(
        FIELDS
            .iter()
            .filter_map(|field| {
                let mut value = read(field)?;
                if field.json_key == "tcpCheckHttpMethod" && value != "GET" {
                    value = Value::from("HEAD");
                }
                Some((field.json_key.to_owned(), value))
            })
            .collect(),
    )
}

pub(super) fn normalize_json(source: &Value) -> Value {
    collect_fields(|field| field.read_json(source))
}

pub(super) fn normalize_directives(directives: &HashMap<String, String>) -> Value {
    collect_fields(|field| field.read_directive(directives))
}

fn nonempty_list(raw: &str) -> Option<Vec<String>> {
    let values = clean_list(raw.split(','));
    (!values.is_empty()).then_some(values)
}

fn clean_list<'a>(items: impl Iterator<Item = &'a str>) -> Vec<String> {
    items
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn json_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn json_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(value) => parse_boolish(value),
        _ => None,
    }
}

fn json_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(value) => value.as_u64(),
        Value::String(value) => value.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_array_or_split_string(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::Array(values) => {
            let out = clean_list(values.iter().filter_map(Value::as_str));
            (!out.is_empty()).then_some(out)
        }
        Value::String(value) => nonempty_list(value),
        _ => None,
    }
}
