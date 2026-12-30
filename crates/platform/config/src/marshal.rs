use crate::ast::{Function, RoutingRule, quote_string};
use crate::dynamic::DynamicFunctionValue;
use crate::error::ConfigError;
use crate::schema::{Config, Dns, DnsRuleSet, Global, Group, KeyableString, Routing};

pub fn marshal_config(config: &Config, indent_space: usize) -> Result<String, ConfigError> {
    let mut marshaller = Marshaller::new(indent_space);
    marshaller.marshal_config(config)?;
    Ok(marshaller.out)
}

pub fn marshal_global_section(global: &Global, indent_space: usize) -> Result<String, ConfigError> {
    let mut marshaller = Marshaller::new(indent_space);
    marshaller.section("global", 0, |this| this.marshal_global(global))?;
    Ok(marshaller.out)
}

pub fn marshal_routing_section(
    routing: &Routing,
    indent_space: usize,
) -> Result<String, ConfigError> {
    let mut marshaller = Marshaller::new(indent_space);
    marshaller.section("routing", 0, |this| this.marshal_routing(routing, 1))?;
    Ok(marshaller.out)
}

pub fn marshal_dns_section(dns: &Dns, indent_space: usize) -> Result<String, ConfigError> {
    let mut marshaller = Marshaller::new(indent_space);
    marshaller.section("dns", 0, |this| this.marshal_dns(dns))?;
    Ok(marshaller.out)
}

struct Marshaller {
    indent_space: usize,
    out: String,
}

impl Marshaller {
    fn new(indent_space: usize) -> Self {
        Self {
            indent_space,
            out: String::with_capacity(4096),
        }
    }

    fn marshal_config(&mut self, config: &Config) -> Result<(), ConfigError> {
        self.section("global", 0, |this| this.marshal_global(&config.global))?;
        self.section("subscription", 0, |this| {
            this.marshal_links(&config.subscription, 1, Some((&config.link_dns, true)));
            Ok(())
        })?;
        self.section("node", 0, |this| {
            this.marshal_links(&config.node, 1, Some((&config.link_dns, false)));
            Ok(())
        })?;
        self.section("group", 0, |this| this.marshal_groups(&config.group))?;
        self.section("routing", 0, |this| {
            this.marshal_routing(&config.routing, 1)
        })?;
        self.section("dns", 0, |this| this.marshal_dns(&config.dns))?;
        Ok(())
    }

    fn marshal_global(&mut self, global: &Global) -> Result<(), ConfigError> {
        self.leaf("tproxy_port", global.tproxy_port, 1);
        self.leaf("tproxy_port_protect", global.tproxy_port_protect, 1);
        self.leaf("so_mark_from_dae", global.so_mark_from_dae, 1);
        self.leaf("log_level", &global.log_level, 1);
        self.string_slice_leaf("tcp_check_url", &global.tcp_check_url, 1);
        self.leaf("tcp_check_http_method", &global.tcp_check_http_method, 1);
        if !global.tcp_check_http_status.is_empty() {
            self.leaf("tcp_check_http_status", &global.tcp_check_http_status, 1);
        }
        self.string_slice_leaf("udp_check_dns", &global.udp_check_dns, 1);
        self.leaf("check_interval", global.check_interval, 1);
        self.leaf("check_tolerance", global.check_tolerance, 1);
        self.leaf("udp_endpoint_pool_size", global.udp_endpoint_pool_size, 1);
        self.optional_string_slice_leaf("lan_interface", &global.lan_interface, 1);
        self.optional_string_slice_leaf("wan_interface", &global.wan_interface, 1);
        self.leaf("allow_insecure", global.allow_insecure, 1);
        self.leaf("dial_mode", &global.dial_mode, 1);
        self.leaf("disable_waiting_network", global.disable_waiting_network, 1);
        self.leaf(
            "enable_local_tcp_fast_redirect",
            global.enable_local_tcp_fast_redirect,
            1,
        );
        self.leaf(
            "auto_config_kernel_parameter",
            global.auto_config_kernel_parameter,
            1,
        );
        self.leaf(
            "auto_config_firewall_rule",
            global.auto_config_firewall_rule,
            1,
        );
        self.leaf("sniffing_timeout", global.sniffing_timeout, 1);
        self.leaf("tls_implementation", &global.tls_implementation, 1);
        self.leaf("utls_imitate", &global.utls_imitate, 1);
        self.leaf("tls_fragment", global.tls_fragment, 1);
        self.leaf("tls_fragment_length", &global.tls_fragment_length, 1);
        self.leaf("tls_fragment_interval", &global.tls_fragment_interval, 1);
        self.leaf("pprof_port", global.pprof_port, 1);
        self.leaf("mptcp", global.mptcp, 1);
        self.leaf("fallback_resolver", &global.fallback_resolver, 1);
        self.leaf("bandwidth_max_tx", &global.bandwidth_max_tx, 1);
        self.leaf("bandwidth_max_rx", &global.bandwidth_max_rx, 1);
        self.leaf("udphop_interval", global.udphop_interval, 1);
        self.optional_leaf(
            "resident_runtime_profile",
            global.resident_runtime_profile,
            1,
        );
        self.optional_leaf(
            "resident_udp_session_limit",
            global.resident_udp_session_limit,
            1,
        );
        self.optional_leaf(
            "resident_udp_session_queue_depth",
            global.resident_udp_session_queue_depth,
            1,
        );
        self.optional_leaf(
            "resident_tcp_flow_stack_bytes",
            global.resident_tcp_flow_stack_bytes,
            1,
        );
        self.optional_leaf(
            "resident_tcp_runtime_workers",
            global.resident_tcp_runtime_workers,
            1,
        );
        self.optional_leaf(
            "resident_tcp_connection_limit",
            global.resident_tcp_connection_limit,
            1,
        );
        self.optional_leaf(
            "resident_dns_upstream_refresh_seconds",
            global.resident_dns_upstream_refresh_seconds,
            1,
        );
        self.optional_leaf(
            "resident_event_queue_depth",
            global.resident_event_queue_depth,
            1,
        );
        self.optional_leaf(
            "resident_manual_probe_concurrency",
            global.resident_manual_probe_concurrency,
            1,
        );
        self.optional_leaf(
            "resident_tcp_probe_timeout_ms",
            global.resident_tcp_probe_timeout_ms,
            1,
        );
        self.optional_leaf(
            "resident_health_check_concurrency",
            global.resident_health_check_concurrency,
            1,
        );
        self.optional_leaf("http_queue", global.http_queue, 1);
        self.optional_leaf("http_workers", global.http_workers, 1);
        self.optional_leaf("http_worker_stack_bytes", global.http_worker_stack_bytes, 1);
        self.optional_leaf(
            "allocator_idle_reclaim_enabled",
            global.allocator_idle_reclaim_enabled,
            1,
        );
        self.optional_leaf(
            "allocator_idle_reclaim_sample_interval",
            global.allocator_idle_reclaim_sample_interval,
            1,
        );
        self.optional_leaf(
            "allocator_idle_reclaim_min_interval",
            global.allocator_idle_reclaim_min_interval,
            1,
        );
        self.optional_leaf(
            "allocator_idle_reclaim_low_traffic_duration",
            global.allocator_idle_reclaim_low_traffic_duration,
            1,
        );
        self.optional_leaf(
            "allocator_idle_reclaim_pressure_threshold_bytes",
            global.allocator_idle_reclaim_pressure_threshold_bytes,
            1,
        );
        self.optional_leaf(
            "allocator_idle_reclaim_max_traffic_rate_bytes_per_second",
            global.allocator_idle_reclaim_max_traffic_rate_bytes_per_second,
            1,
        );
        Ok(())
    }

    fn marshal_groups(&mut self, groups: &[Group]) -> Result<(), ConfigError> {
        for group in groups {
            self.section(&group.name, 1, |this| this.marshal_group(group))?;
        }
        Ok(())
    }

    fn marshal_group(&mut self, group: &Group) -> Result<(), ConfigError> {
        for filter in &group.filter {
            self.function_list_leaf("filter", filter, 2);
        }
        self.dynamic_leaf("policy", &group.policy, 2)?;
        self.optional_string_slice_leaf("tcp_check_url", &group.tcp_check_url, 2);
        self.leaf("tcp_check_http_method", &group.tcp_check_http_method, 2);
        self.optional_string_slice_leaf("udp_check_dns", &group.udp_check_dns, 2);
        self.leaf("check_interval", group.check_interval, 2);
        self.leaf("check_tolerance", group.check_tolerance, 2);
        Ok(())
    }

    fn marshal_routing(&mut self, routing: &Routing, depth: usize) -> Result<(), ConfigError> {
        for rule in &routing.rules {
            self.routing_rule(rule, depth);
        }
        self.dynamic_leaf("fallback", &routing.fallback, depth)?;
        Ok(())
    }

    fn marshal_dns(&mut self, dns: &Dns) -> Result<(), ConfigError> {
        self.leaf("ipversion_prefer", dns.ipversion_prefer, 1);
        if dns.max_ttl != 0 {
            self.leaf("max_ttl", dns.max_ttl, 1);
        }
        for (name, values) in [
            ("hosts", &dns.hosts),
            ("views", &dns.views),
            ("ecs", &dns.ecs),
        ] {
            if !values.is_empty() {
                self.section(name, 1, |this| {
                    this.marshal_keyable_string_list(values, 2);
                    Ok(())
                })?;
            }
        }
        if !dns.resolver.is_empty() {
            self.section("resolver", 1, |this| {
                this.marshal_keyable_string_list(&dns.resolver, 2);
                Ok(())
            })?;
        }
        if !dns.fixed_domain_ttl.is_empty() {
            self.section("fixed_domain_ttl", 1, |this| {
                this.marshal_keyable_string_list(&dns.fixed_domain_ttl, 2);
                Ok(())
            })?;
        }
        if !dns.upstream.is_empty() {
            self.section("upstream", 1, |this| {
                this.marshal_keyable_string_list(&dns.upstream, 2);
                Ok(())
            })?;
        }
        self.section("routing", 1, |this| {
            this.section("request", 2, |this| {
                this.marshal_dns_rule_set(&dns.routing.request, 3)
            })?;
            this.section("response", 2, |this| {
                this.marshal_dns_rule_set(&dns.routing.response, 3)
            })?;
            Ok(())
        })?;
        if dns.cache_size != 0 {
            self.leaf("cache_size", dns.cache_size, 1);
        }
        if dns.cache_ttl != 0 {
            self.leaf("cache_ttl", dns.cache_ttl, 1);
        }
        if dns.prefetch {
            self.leaf("prefetch", true, 1);
        }
        if dns.stale_retention != 0 {
            self.leaf("stale_retention", dns.stale_retention, 1);
        }
        self.optional_leaf("bootstrap", dns.bootstrap, 1);
        self.leaf("bind", &dns.bind, 1);
        Ok(())
    }

    fn marshal_dns_rule_set(
        &mut self,
        rule_set: &DnsRuleSet,
        depth: usize,
    ) -> Result<(), ConfigError> {
        for rule in &rule_set.rules {
            self.routing_rule(rule, depth);
        }
        self.dynamic_leaf("fallback", &rule_set.fallback, depth)?;
        Ok(())
    }

    fn section<F>(&mut self, name: &str, depth: usize, f: F) -> Result<(), ConfigError>
    where
        F: FnOnce(&mut Self) -> Result<(), ConfigError>,
    {
        self.write_indent(depth);
        self.out.push_str(name);
        self.out.push_str(" {\n");
        f(self)?;
        self.write_line(depth, "}");
        Ok(())
    }

    fn leaf(&mut self, key: &str, value: impl ToString, depth: usize) {
        self.write_indent(depth);
        self.out.push_str(key);
        self.out.push(':');
        self.out.push_str(&quote_string(&value.to_string()));
        self.out.push('\n');
    }

    fn optional_leaf(&mut self, key: &str, value: Option<impl ToString>, depth: usize) {
        if let Some(value) = value {
            self.leaf(key, value, depth);
        }
    }

    fn string_slice_leaf(&mut self, key: &str, values: &[String], depth: usize) {
        if values.is_empty() {
            return;
        }
        self.leaf(key, values.join(","), depth);
    }

    fn optional_string_slice_leaf(
        &mut self,
        key: &str,
        values: &Option<Vec<String>>,
        depth: usize,
    ) {
        if let Some(values) = values {
            self.string_slice_leaf(key, values, depth);
        }
    }

    fn dynamic_leaf(
        &mut self,
        key: &str,
        value: &DynamicFunctionValue,
        depth: usize,
    ) -> Result<(), ConfigError> {
        match value {
            DynamicFunctionValue::Nil => Err(ConfigError::Marshal(format!(
                "unknown leaf type for {key}: nil dynamic value"
            ))),
            DynamicFunctionValue::String(value) => {
                self.leaf(key, value, depth);
                Ok(())
            }
            DynamicFunctionValue::Function(function) => {
                self.write_indent(depth);
                self.out.push_str(key);
                self.out.push(':');
                self.out
                    .push_str(&function.to_config_string(true, true, false));
                self.out.push('\n');
                Ok(())
            }
            DynamicFunctionValue::FunctionList(functions) => {
                self.function_list_leaf(key, functions, depth);
                Ok(())
            }
        }
    }

    fn function_list_leaf(&mut self, key: &str, functions: &[Function], depth: usize) {
        self.write_indent(depth);
        self.out.push_str(key);
        self.out.push(':');
        for (index, function) in functions.iter().enumerate() {
            if index > 0 {
                self.out.push_str("&&");
            }
            self.out
                .push_str(&function.to_config_string(true, true, false));
        }
        self.out.push('\n');
    }

    fn routing_rule(&mut self, rule: &RoutingRule, depth: usize) {
        self.write_line(depth, &rule.to_config_string(false, true, true));
    }

    fn marshal_keyable_string_list(&mut self, values: &[KeyableString], depth: usize) {
        self.marshal_links(values, depth, None);
    }

    fn marshal_links(
        &mut self,
        values: &[KeyableString],
        depth: usize,
        dns: Option<(&crate::schema::LinkDns, bool)>,
    ) {
        for value in values {
            if let Some((tag, after_tag)) = split_link_like_tag(value) {
                let mut line = format!("{tag}:{}", quote_string(after_tag));
                if let Some((dns, sub)) = dns {
                    let (fetch, node) = if sub {
                        let options = dns.subscriptions.get(tag).cloned().unwrap_or_default();
                        (options.fetch_dns, options.node_dns)
                    } else {
                        (None, dns.nodes.get(tag).cloned())
                    };
                    let mut params = Vec::new();
                    if let Some(dns) = fetch {
                        params.push(format!("fetch_dns: '{dns}'"));
                    }
                    if let Some(dns) = node {
                        params.push(format!("node_dns: '{dns}'"));
                    }
                    if !params.is_empty() {
                        line.push_str(&format!(" [{}]", params.join(", ")));
                    }
                }
                self.write_line(depth, &line);
            } else {
                self.write_line(depth, &quote_string(value));
            }
        }
    }

    fn write_line(&mut self, depth: usize, line: &str) {
        self.write_indent(depth);
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn write_indent(&mut self, depth: usize) {
        for _ in 0..depth * self.indent_space {
            self.out.push(' ');
        }
    }
}

fn split_link_like_tag(value: &str) -> Option<(&str, &str)> {
    let index = value.find(':')?;
    if value[index + 1..].starts_with("//") {
        return None;
    }
    Some((&value[..index], &value[index + 1..]))
}

#[cfg(test)]
#[path = "../tests/unit/marshal.rs"]
mod tests;
