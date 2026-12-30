use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::schema::{DEFAULT_LOG_LEVEL, DEFAULT_UDP_CHECK_DNS};

const OUTLINE_VERSION_PLACEHOLDER: &str = "__DAE_OUTLINE_VERSION_PLACEHOLDER__";

struct OutlineJsonTemplate {
    prefix: String,
    suffix: String,
}

pub(crate) fn export_outline(version: &str) -> Value {
    json!({
        "version": version,
        "leaves": [
            "[]*config_parser.Function",
            "[]*config_parser.Param",
            "bool",
            "config.FunctionListOrString",
            "config.FunctionOrString",
            "config.KeyableString",
            "config_parser.RoutingRule",
            "int",
            "string",
            "time.Duration",
            "uint16",
            "uint32"
        ],
        "structure": [
            global_outline(),
            json!({
                "name": "Subscription",
                "mapping": "subscription",
                "isArray": true,
                "type": "config.KeyableString",
                "desc": "Tag subscriptions to filter their nodes in groups. Optional annotations on a tagged entry select fetch_dns for the URL and redirects and node_dns for its proxy servers. Each accepts one IP:port or DNS URL."
            }),
            json!({
                "name": "Node",
                "mapping": "node",
                "isArray": true,
                "type": "config.KeyableString",
                "desc": "Nodes join the global pool. A tagged node in native syntax can use [node_dns: 'tls://dns.example'] for its proxy server. In DaedNext, set node DNS on the subscription."
            }),
            group_outline(),
            routing_outline(),
            dns_outline()
        ]
    })
}

pub fn export_outline_json(version: &str) -> String {
    let template = outline_json_template();
    let encoded_version = serde_json::to_string(version).expect("outline version should serialize");
    let mut out = String::with_capacity(
        template.prefix.len() + encoded_version.len() + template.suffix.len(),
    );
    out.push_str(&template.prefix);
    out.push_str(&encoded_version);
    out.push_str(&template.suffix);
    out
}

fn global_outline() -> Value {
    json!({
        "name": "Global",
        "mapping": "global",
        "required": true,
        "type": "config.Global",
        "structure": [
            leaf("TproxyPort", "tproxy_port", "uint16", Some("12345"), Some("tproxy port to listen on. It is NOT a HTTP/SOCKS port, and is just used by eBPF program.\nIn normal case, you do not need to use it."), false, false),
            leaf("TproxyPortProtect", "tproxy_port_protect", "bool", Some("true"), Some("Set it true to protect tproxy port from unsolicited traffic. Set it false to allow users to use self-managed iptables tproxy rules."), false, false),
            leaf("SoMarkFromDae", "so_mark_from_dae", "uint32", None, Some("Socket mark for dae-originated traffic. When zero, dae uses its internal control-plane mark to avoid self-capture loops."), false, false),
            leaf("LogLevel", "log_level", "string", Some(DEFAULT_LOG_LEVEL), Some("Log level: error, warn, info, debug, trace."), false, false),
            leaf("TcpCheckUrl", "tcp_check_url", "string", Some("http://cp.cloudflare.com,1.1.1.1,2606:4700:4700::1111"), Some("Node connectivity check.\nHost of URL should have both IPv4 and IPv6 if you have double stack in local.\nConsidering traffic consumption, it is recommended to choose a site with anycast IP and less response."), true, false),
            leaf("TcpCheckHttpMethod", "tcp_check_http_method", "string", Some("HEAD"), Some("Use HEAD (default) or GET for TCP health checks."), false, false),
            leaf("TcpCheckHttpStatus", "tcp_check_http_status", "string", None, Some("Comma-separated expected HTTP status codes. Defaults to 200-499. A generate_N path requires exactly N."), false, false),
            leaf("UdpCheckDns", "udp_check_dns", "string", Some(DEFAULT_UDP_CHECK_DNS), Some("This DNS will be used to check UDP connectivity of nodes. And if dns_upstream below contains tcp, it also be used to check TCP DNS connectivity of nodes.\nSet explicit IPv4/IPv6 addresses here if your health check should avoid resolver-dependent targets."), true, false),
            leaf("CheckInterval", "check_interval", "time.Duration", Some("30s"), Some("Interval of connectivity check for TCP and UDP"), false, false),
            leaf("CheckTolerance", "check_tolerance", "time.Duration", Some("0"), Some("Group will switch node only when new_latency <= old_latency - tolerance."), false, false),
            leaf("UdpEndpointPoolSize", "udp_endpoint_pool_size", "int", Some("4096"), Some("Deprecated compatibility field. Resident UDP admission uses resource headroom or resident_udp_session_limit; this field is not consumed by the production dataplane."), false, false),
            leaf("LanInterface", "lan_interface", "string", None, Some("The LAN interface to bind. Use it if you want to proxy LAN."), true, false),
            leaf("WanInterface", "wan_interface", "string", None, Some("The WAN interface to bind. Use it if you want to proxy localhost. Use \"auto\" to auto detect."), true, false),
            leaf("AllowInsecure", "allow_insecure", "bool", Some("false"), Some("Allow insecure TLS certificates. It is not recommended to turn it on unless you have to."), false, false),
            leaf("DialMode", "dial_mode", "string", Some("domain"), Some(r#"Optional values of dial_mode are:
1. "ip". Dial proxy using the IP from DNS directly. This allows your ipv4, ipv6 to choose the optimal path respectively, and makes the IP version requested by the application meet expectations. For example, if you use curl -4 ip.sb, you will request IPv4 via proxy and get a IPv4 echo. And curl -6 ip.sb will request IPv6. This may solve some weird full-cone problem if your are be your node support that.Sniffing will be disabled in this mode.
2. "domain". Dial proxy using the domain from sniffing. This will relieve DNS pollution problem to a great extent if have impure DNS environment. Generally, this mode brings faster proxy response time because proxy will re-resolve the domain in remote, thus get better IP result to connect. This policy does not impact routing. That is to say, domain rewrite will be after traffic split of routing and dae will not re-route it.
3. "domain+". Based on domain mode but do not check the reality of sniffed domain. It is useful for users whose DNS requests do not go through dae but want faster proxy response time. Notice that, if DNS requests do not go through dae, dae cannot split traffic by domain.
4. "domain++". Based on domain+ mode but force to re-route traffic using sniffed domain to partially recover domain based traffic split ability. It doesn't work for direct traffic and consumes more CPU resources."#), false, false),
            leaf("DisableWaitingNetwork", "disable_waiting_network", "bool", Some("false"), Some("Disable waiting for network before pulling subscriptions."), false, false),
            leaf("EnableLocalTcpFastRedirect", "enable_local_tcp_fast_redirect", "bool", Some("false"), None, false, false),
            leaf("AutoConfigKernelParameter", "auto_config_kernel_parameter", "bool", Some("false"), Some("Automatically configure Linux kernel parameters like ip_forward and send_redirects. Check out https://github.com/daeuniverse/dae/blob/main/docs/en/user-guide/kernel-parameters.md to see what will dae do."), false, false),
            leaf("AutoConfigFirewallRule", "auto_config_firewall_rule", "bool", Some("false"), None, false, false),
            leaf("SniffingTimeout", "sniffing_timeout", "time.Duration", Some("100ms"), Some("Timeout to waiting for first data sending for sniffing. It is always 0 if dial_mode is ip. Set it higher is useful in high latency LAN network."), false, false),
            leaf("TlsImplementation", "tls_implementation", "string", Some("tls"), Some("TLS implementation. \"tls\" is to use standard TLS. \"utls\" is to use uTLS, which can imitate browser's Client Hello."), false, false),
            leaf("UtlsImitate", "utls_imitate", "string", Some("chrome_auto"), Some("The Client Hello ID for uTLS to imitate. This takes effect only if tls_implementation is utls."), false, false),
            leaf("TlsFragment", "tls_fragment", "bool", Some("false"), None, false, false),
            leaf("TlsFragmentLength", "tls_fragment_length", "string", Some("50-100"), None, false, false),
            leaf("TlsFragmentInterval", "tls_fragment_interval", "string", Some("10-20"), None, false, false),
            leaf("PprofPort", "pprof_port", "uint16", Some("0"), None, false, false),
            leaf("Mptcp", "mptcp", "bool", Some("false"), Some("Enable Multipath TCP.  If is true, dae will try to use MPTCP to connect all nodes, but it will only take effects when the node supports MPTCP. It can use for load balance and failover to multiple interfaces and IPs."), false, false),
            leaf("FallbackResolver", "fallback_resolver", "string", Some(""), None, false, false),
            leaf("BandwidthMaxTx", "bandwidth_max_tx", "string", Some("0"), None, false, false),
            leaf("BandwidthMaxRx", "bandwidth_max_rx", "string", Some("0"), None, false, false),
            leaf("UDPHopInterval", "udphop_interval", "time.Duration", Some("30s"), None, false, false),
            leaf("ResidentRuntimeProfile", "resident_runtime_profile", "string", Some("auto"), Some("DaedNext process profile for the dataplane and native eBPF maps. Choose auto, low-memory, balanced or high-performance. Reload to rebuild the dataplane after changing profiles."), false, false),
            leaf("ResidentUdpSessionLimit", "resident_udp_session_limit", "uint64", None, Some("Optional fixed resident UDP session ceiling. Leave empty for automatic admission based on sampled FD and memory headroom, with a profile budget as fallback if sampling is incomplete; bounded queues, payload bytes, socket caches, idle cleanup, and physical transport-owner budgets still apply."), false, false),
            leaf("ResidentUdpSessionQueueDepth", "resident_udp_session_queue_depth", "uint64", None, Some("Optional bounded queue depth per resident UDP session."), false, false),
            leaf("ResidentTcpFlowStackBytes", "resident_tcp_flow_stack_bytes", "uint64", None, Some("Optional stack size for resident TCP runtime OS threads. This does not change Tokio task stack size."), false, false),
            leaf("ResidentTcpRuntimeWorkers", "resident_tcp_runtime_workers", "uint64", None, Some("Optional resident TCP Tokio runtime worker count. Leave empty for the CPU- and profile-aware default."), false, false),
            leaf("ResidentTcpConnectionLimit", "resident_tcp_connection_limit", "uint64", None, Some("Optional fixed maximum number of admitted resident TCP flows. Leave empty for automatic admission starting at the profile default and growing with available FD and memory headroom. Excess connections remain in the kernel listen backlog until capacity is available."), false, false),
            leaf("ResidentDnsUpstreamRefreshSeconds", "resident_dns_upstream_refresh_seconds", "uint64", None, Some("Optional maximum refresh interval for DNS upstream hostname addresses."), false, false),
            leaf("ResidentEventQueueDepth", "resident_event_queue_depth", "uint64", None, Some("Optional resident event writer queue depth."), false, false),
            leaf("ResidentManualProbeConcurrency", "resident_manual_probe_concurrency", "uint64", None, Some("Optional maximum parallel manual latency probes per batch."), false, false),
            leaf("ResidentTcpProbeTimeoutMs", "resident_tcp_probe_timeout_ms", "uint64", None, Some("Optional TCP latency probe timeout in milliseconds."), false, false),
            leaf("ResidentHealthCheckConcurrency", "resident_health_check_concurrency", "uint64", None, Some("Optional maximum parallel health-check candidates per group."), false, false),
            leaf("HttpQueue", "http_queue", "uint64", None, Some("Optional product HTTP worker queue capacity."), false, false),
            leaf("HttpWorkers", "http_workers", "uint64", None, Some("Optional product HTTP worker count."), false, false),
            leaf("HttpWorkerStackBytes", "http_worker_stack_bytes", "uint64", None, Some("Optional product HTTP worker stack size."), false, false),
            leaf("AllocatorIdleReclaimEnabled", "allocator_idle_reclaim_enabled", "bool", None, Some("Optional traffic-idle allocator reclaim toggle."), false, false),
            leaf("AllocatorIdleReclaimSampleInterval", "allocator_idle_reclaim_sample_interval", "time.Duration", None, Some("Optional allocator idle monitor sample interval."), false, false),
            leaf("AllocatorIdleReclaimMinInterval", "allocator_idle_reclaim_min_interval", "time.Duration", None, Some("Optional minimum interval between allocator idle reclaim attempts."), false, false),
            leaf("AllocatorIdleReclaimLowTrafficDuration", "allocator_idle_reclaim_low_traffic_duration", "time.Duration", None, Some("Optional low-traffic duration required before allocator idle reclaim."), false, false),
            leaf("AllocatorIdleReclaimPressureThresholdBytes", "allocator_idle_reclaim_pressure_threshold_bytes", "uint64", None, Some("Optional idle allocator pressure threshold in bytes."), false, false),
            leaf("AllocatorIdleReclaimMaxTrafficRateBytesPerSecond", "allocator_idle_reclaim_max_traffic_rate_bytes_per_second", "uint64", None, Some("Optional maximum realtime traffic rate that still counts as idle."), false, false)
        ]
    })
}

fn group_outline() -> Value {
    json!({
        "name": "Group",
        "mapping": "group",
        "isArray": true,
        "type": "config.Group",
        "desc": "Node group. Groups defined here can be used as outbounds in section \"routing\".",
        "structure": [
            leaf("Name", "_", "string", None, None, false, false),
            leaf("Filter", "filter", "[]*config_parser.Function", None, Some("Filter nodes from the global node pool defined by the \"subscription\" and \"node\" sections.\nAvailable functions: name, subtag. Not operator is supported.\nAvailable keys in name function: keyword, regex. No key indicates full match.\nAvailable keys in subtag function: regex. No key indicates full match."), true, false),
            leaf("FilterAnnotation", "_", "[]*config_parser.Param", None, None, true, false),
            leaf("Policy", "policy", "config.FunctionListOrString", None, Some("Dialer selection policy. For each new connection, select a node as dialer from group by this policy.\nAvailable values: random, fixed, min, min_avg10, min_moving_avg.\nrandom: Select randomly.\nfixed: Select the fixed node. Connectivity check will be disabled.\nmin: Select node by the latency of last check.\nmin_avg10: Select node by the average of latencies of last 10 checks.\nmin_moving_avg: Select node by the moving average of latencies of checks, which means more recent latencies have higher weight.\n"), false, true),
            leaf("TcpCheckUrl", "tcp_check_url", "string", None, Some("Override global config."), true, false),
            leaf("TcpCheckHttpMethod", "tcp_check_http_method", "string", None, Some("Override global config."), false, false),
            leaf("UdpCheckDns", "udp_check_dns", "string", None, Some("Override global config."), true, false),
            leaf("CheckInterval", "check_interval", "time.Duration", None, Some("Override global config."), false, false),
            leaf("CheckTolerance", "check_tolerance", "time.Duration", None, Some("Override global config."), false, false)
        ]
    })
}

fn routing_outline() -> Value {
    json!({
        "name": "Routing",
        "mapping": "routing",
        "required": true,
        "type": "config.Routing",
        "desc": "Traffic follows this routing. See https://github.com/daeuniverse/dae/blob/main/docs/en/configuration/routing.md for full examples.\nNotice: domain traffic split will fail if DNS traffic is not taken over by dae.\nBuilt-in outbound: direct, must_direct, block.\nAvailable functions: domain, sip, dip, sport, dport, ipversion, l4proto, pname, mac.\nAvailable keys in domain function: suffix, keyword, regex, full. No key indicates suffix.\ndomain: Match domain.\nsip: Match source IP. CIDR format is also supported.\ndip: Match dest IP. CIDR format is also supported.\nsport: Match source port. Range like 8000-9000 is also supported.\ndport: Match dest port. Range like 8000-9000 is also supported.\nipversion: Match IP version. Available values: 4, 6.\nl4proto: Match level 4 protocol. Available values: tcp, udp.\npname: Match process name. It only works on WAN mode and for localhost programs.\nmac: Match source MAC address. It works on LAN mode.",
        "structure": [
            leaf("Rules", "_", "config_parser.RoutingRule", None, None, true, false),
            leaf("Fallback", "fallback", "config.FunctionOrString", Some("direct"), None, false, false)
        ]
    })
}

fn dns_outline() -> Value {
    json!({
        "name": "Dns",
        "mapping": "dns",
        "type": "config.Dns",
        "desc": "See docs/dns-policies.md for DNS server addresses, resolver groups, routing and cache settings.",
        "structure": [
            leaf("Bootstrap", "bootstrap", "string", None, Some("Use one UDP unicast IPv4:port or [IPv6]:port to resolve server names in upstream, fetch_dns and node_dns. Required for hostname endpoints. DaedNext pre-fills 119.29.29.29:53 for new DNS configurations."), false, false),
            leaf("IpVersionPrefer", "ipversion_prefer", "int", None, Some("0 means no family preference; 4 prefers IPv4 and 6 prefers IPv6 for internal address ordering and connection establishment while retaining the other family as fallback. Client A/AAAA DNS responses are preserved. Strict family-only modes are not admitted."), false, false),
            leaf("MaxTtl","max_ttl","uint32",Some("0"),Some("Cap DNS answer and route lifetime in seconds. Zero disables the cap."),false,false),
            leaf("Hosts","hosts","config.KeyableString",None,Some("Static DNS names mapped to address lists."),true,false),
            leaf("Ecs","ecs","config.KeyableString",None,Some("Optional DNS subnet policies with independent direct and proxy probes."),true,false),
            leaf("Views","views","config.KeyableString",None,Some("Ordered DNS rules for ingress, client, suffix, type, action and optional ECS prefix."),true,false),
            leaf("Resolver","resolver","config.KeyableString",None,Some("Define DNS aliases or groups with parallel, staggered or ordered. Request and response rules can select a group by name."),true,false),
            leaf("CacheSize", "cache_size", "uint32", Some("0"), Some("DNS response cache entry limit (256 to 262144). Zero follows the runtime profile. The byte budget is 1 KiB per entry."), false, false),
            leaf("CacheTtl", "cache_ttl", "uint32", Some("0"), Some("Seconds to cache positive DNS answers. Zero follows upstream TTL. A matching fixed_domain_ttl takes precedence."), false, false),
            leaf("Prefetch", "prefetch", "bool", Some("false"), Some("Refresh frequently used positive DNS answers shortly before expiry."), false, false),
            leaf("StaleRetention", "stale_retention", "uint32", Some("0"), Some("Seconds an expired positive DNS answer may be reused after an upstream failure. Zero disables stale reuse."), false, false),
            leaf("FixedDomainTtl", "fixed_domain_ttl", "config.KeyableString", None, Some("Give a fixed ttl for domains. Zero means that dae will request to upstream every time and not cache DNS results for these domains."), true, false),
            leaf("Upstream", "upstream", "config.KeyableString", None, Some("Name each DNS server and provide a URL using udp, tcp, tcp+udp, https (DoH), tls (DoT), quic (DoQ) or h3 (HTTP/3). Hostnames require dns.bootstrap. DNS traffic must pass through DaeNext for domain routing."), true, false),
            json!({
                "name": "Routing",
                "mapping": "routing",
                "type": "config.DnsRouting",
                "structure": [
                    dns_rule_set_outline("Request", "request", "config.DnsRequestRouting", "Match qname or qtype. Route requests to an upstream or resolver group, or use asis or reject."),
                    dns_rule_set_outline("Response", "response", "config.DnsResponseRouting", "Match qname, qtype, ip or upstream. Accept, reject or query another upstream or group. upstream(group) matches any member.")
                ]
            }),
            leaf("Bind", "bind", "string", None, None, false, false)
        ]
    })
}

fn dns_rule_set_outline(name: &str, mapping: &str, typ: &str, desc: &str) -> Value {
    json!({
        "name": name,
        "mapping": mapping,
        "type": typ,
        "desc": desc,
        "structure": [
            leaf("Rules", "_", "config_parser.RoutingRule", None, None, true, false),
            leaf("Fallback", "fallback", "config.FunctionOrString", None, None, false, true)
        ]
    })
}

fn leaf(
    name: &str,
    mapping: &str,
    typ: &str,
    default_value: Option<&str>,
    desc: Option<&str>,
    is_array: bool,
    required: bool,
) -> Value {
    let mut value = json!({
        "name": name,
        "mapping": mapping,
        "type": typ
    });
    let object = value.as_object_mut().unwrap();
    if is_array {
        object.insert("isArray".to_owned(), Value::Bool(true));
    }
    if let Some(default_value) = default_value {
        object.insert(
            "defaultValue".to_owned(),
            Value::String(default_value.to_owned()),
        );
    }
    if required {
        object.insert("required".to_owned(), Value::Bool(true));
    }
    if let Some(desc) = desc {
        object.insert("desc".to_owned(), Value::String(desc.to_owned()));
    }
    value
}

fn outline_json_template() -> &'static OutlineJsonTemplate {
    static TEMPLATE: OnceLock<OutlineJsonTemplate> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let template = serde_json::to_string_pretty(&export_outline(OUTLINE_VERSION_PLACEHOLDER))
            .expect("outline json template should serialize");
        let marker =
            serde_json::to_string(OUTLINE_VERSION_PLACEHOLDER).expect("marker should serialize");
        let index = template
            .find(&marker)
            .expect("outline json template should contain version marker");
        OutlineJsonTemplate {
            prefix: template[..index].to_owned(),
            suffix: template[index + marker.len()..].to_owned(),
        }
    })
}

#[cfg(test)]
#[path = "../tests/unit/outline/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use self::test_helpers::export_flat_desc;

#[cfg(test)]
#[path = "../tests/unit/outline.rs"]
mod tests;
