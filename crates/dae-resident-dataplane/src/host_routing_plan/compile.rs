use super::*;
pub(super) fn compile_rule(
    plan: &mut ResidentRoutingPlan,
    groups: &BTreeMap<String, u8>,
    resolver: &GeodataResolver,
    rule: &RoutingRule,
) -> Result<(), String> {
    let outbound = parse_outbound(&rule.outbound, groups)?;
    for (function_index, function) in rule.and_functions.iter().enumerate() {
        let grouped = grouped_params(&function.params);
        if grouped.is_empty() {
            return Err(format!("function {} has no params", function.name));
        }
        let group_count = grouped.len();
        for (group_index, (key, values)) in grouped.into_iter().enumerate() {
            let outbound = if group_index == group_count - 1 {
                if function_index == rule.and_functions.len() - 1 {
                    outbound.clone()
                } else {
                    logical_outbound(OutboundIndex::LOGICAL_AND)
                }
            } else {
                logical_outbound(OutboundIndex::LOGICAL_OR)
            };
            add_function_match_sets(plan, resolver, function, key, values, outbound)?;
        }
    }
    Ok(())
}

pub(super) fn add_function_match_sets(
    plan: &mut ResidentRoutingPlan,
    resolver: &GeodataResolver,
    function: &Function,
    param_key: &str,
    values: Vec<&str>,
    outbound: OutboundSpec,
) -> Result<(), String> {
    match function.name.as_str() {
        "domain" => {
            if !matches!(param_key, "full" | "keyword" | "suffix" | "regex") {
                return Err(format!(
                    "unsupported resident domain parameter key: {param_key}"
                ));
            }
            let rule_index = plan.matches.len();
            let values = resolver
                .shared_domain_set(param_key, values.into_iter().map(str::to_owned).collect())?;
            plan.domain_sets
                .push(ResidentDomainSet { rule_index, values });
            let mut raw = [0; 16];
            raw[..4].copy_from_slice(&(plan.domain_sets.len() as u32).to_le_bytes());
            plan.matches.push(match_set(
                raw,
                function.not,
                MATCH_TYPE_DOMAIN_SET,
                outbound,
                "DomainSet",
            ));
            Ok(())
        }
        "ip" | "sip" | "mac" => {
            let prefixes = match function.name.as_str() {
                "mac" => values
                    .iter()
                    .map(|value| parse_mac_prefix(value))
                    .collect::<Result<Vec<_>, _>>()?,
                _ => parse_ip_prefix_group(param_key, &values)?,
            };
            let mut prefixes = prefixes;
            prefixes.sort_unstable_by_key(|prefix| (prefix.addr(), prefix.bits()));
            prefixes.dedup();
            if prefixes.len() > dae_ebpf_support::abi::MAX_LPM_SIZE as usize {
                return Err(format!(
                    "resident LPM prefix limit exceeded: {}",
                    prefixes.len()
                ));
            }
            let prefixes = resolver.shared_prefix_set(prefixes)?;
            // Both address directions can reference the same immutable trie.
            let lpm_index = match plan
                .lpm_sets
                .iter()
                .position(|set| std::sync::Arc::ptr_eq(set, &prefixes) || set == &prefixes)
            {
                Some(index) => index as u32,
                None => {
                    let index = plan.lpm_sets.len() as u32;
                    plan.lpm_sets.push(prefixes);
                    index
                }
            };
            let mut raw = [0_u8; 16];
            raw[..4].copy_from_slice(&lpm_index.to_le_bytes());
            let kind = match function.name.as_str() {
                "sip" => (MATCH_TYPE_SOURCE_IP_SET, "SourceIpSet"),
                "mac" => (MATCH_TYPE_MAC, "Mac"),
                _ => (MATCH_TYPE_IP_SET, "IpSet"),
            };
            plan.matches
                .push(match_set(raw, function.not, kind.0, outbound, kind.1));
            Ok(())
        }
        "port" | "sport" => {
            let ranges = values
                .iter()
                .map(|value| parse_port_range(value))
                .collect::<Result<Vec<_>, _>>()?;
            let kind = if function.name == "sport" {
                (MATCH_TYPE_SOURCE_PORT, "SourcePort")
            } else {
                (MATCH_TYPE_PORT, "Port")
            };
            for (index, (start, end)) in ranges.into_iter().enumerate() {
                let outbound = if index == values.len() - 1 {
                    outbound.clone()
                } else {
                    logical_outbound(OutboundIndex::LOGICAL_OR)
                };
                let mut raw = [0_u8; 16];
                raw[..2].copy_from_slice(&start.to_le_bytes());
                raw[2..4].copy_from_slice(&end.to_le_bytes());
                plan.matches
                    .push(match_set(raw, function.not, kind.0, outbound, kind.1));
            }
            Ok(())
        }
        "l4proto" => {
            let mut raw = [0_u8; 16];
            raw[0] = parse_l4_proto(&values)?;
            plan.matches.push(match_set(
                raw,
                function.not,
                MATCH_TYPE_L4_PROTO,
                outbound,
                "L4Proto",
            ));
            Ok(())
        }
        "ipversion" => {
            let mut raw = [0_u8; 16];
            raw[0] = parse_ip_version(&values)?;
            plan.matches.push(match_set(
                raw,
                function.not,
                MATCH_TYPE_IP_VERSION,
                outbound,
                "IpVersion",
            ));
            Ok(())
        }
        "pname" => {
            for (index, value) in values.iter().enumerate() {
                let outbound = if index == values.len() - 1 {
                    outbound.clone()
                } else {
                    logical_outbound(OutboundIndex::LOGICAL_OR)
                };
                let mut raw = [0_u8; 16];
                let name = value.as_bytes();
                let copy_len = name.len().min(raw.len());
                raw[..copy_len].copy_from_slice(&name[..copy_len]);
                plan.matches.push(match_set(
                    raw,
                    function.not,
                    MATCH_TYPE_PROCESS_NAME,
                    outbound,
                    "ProcessName",
                ));
            }
            Ok(())
        }
        "dscp" => {
            for (index, value) in values.iter().enumerate() {
                let outbound = if index == values.len() - 1 {
                    outbound.clone()
                } else {
                    logical_outbound(OutboundIndex::LOGICAL_OR)
                };
                let mut raw = [0_u8; 16];
                raw[0] = parse_dscp(value)?;
                plan.matches.push(match_set(
                    raw,
                    function.not,
                    MATCH_TYPE_DSCP,
                    outbound,
                    "Dscp",
                ));
            }
            Ok(())
        }
        other => Err(format!("unsupported resident routing function: {other}")),
    }
}
