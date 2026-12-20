use super::*;

pub(crate) fn expand_resident_dns_request_qname_rules_with_resolver(
    rules: &[RoutingRule],
    resolver: &GeodataResolver,
) -> Result<Vec<RoutingRule>, String> {
    expand_resident_dns_qname_rules_with_resolver(rules, resolver, "dns.routing.request qname")
}

pub(crate) fn expand_resident_dns_response_qname_rules_with_resolver(
    rules: &[RoutingRule],
    resolver: &GeodataResolver,
) -> Result<Vec<RoutingRule>, String> {
    expand_resident_dns_qname_rules_with_resolver(rules, resolver, "dns.routing.response qname")
}

fn expand_resident_dns_qname_rules_with_resolver(
    rules: &[RoutingRule],
    resolver: &GeodataResolver,
    context: &str,
) -> Result<Vec<RoutingRule>, String> {
    let mut geodata_report = GeodataResolutionReport::default();
    let mut rules = rules.to_vec();
    for rule in &mut rules {
        for function in &mut rule.and_functions {
            if function.name != "qname" {
                continue;
            }
            expand_resident_dns_qname_function(function, resolver, &mut geodata_report, context)?;
        }
    }
    Ok(rules)
}

fn expand_resident_dns_qname_function(
    function: &mut Function,
    resolver: &GeodataResolver,
    geodata_report: &mut GeodataResolutionReport,
    context: &str,
) -> Result<(), String> {
    let mut expanded = Vec::new();
    for param in &function.params {
        match param.key.as_str() {
            "geosite" => {
                expanded.extend(load_geosite_params(
                    resolver,
                    "geosite",
                    &param.val,
                    geodata_report,
                )?);
            }
            "ext" => {
                let (filename, code) = param.val.split_once(':').ok_or_else(|| {
                    format!(
                        "{context} ext parameter must be file:code, got {}",
                        param.val
                    )
                })?;
                expanded.extend(load_geosite_params(
                    resolver,
                    filename,
                    code,
                    geodata_report,
                )?);
            }
            "geoip" => {
                return Err(format!(
                    "{context} cannot use geoip parameters; use geosite or ext geosite data"
                ));
            }
            _ => expanded.push(param.clone()),
        }
    }
    function.params = expanded;
    Ok(())
}

pub(crate) fn expand_resident_dns_response_ip_params_with_resolver(
    params: &[Param],
    resolver: &GeodataResolver,
) -> Result<Vec<Param>, String> {
    let mut geodata_report = GeodataResolutionReport::default();
    let mut expanded = Vec::new();
    for param in params {
        match param.key.as_str() {
            "geoip" => expanded.extend(load_geoip_params(
                resolver,
                "geoip",
                &param.val,
                &mut geodata_report,
            )?),
            "ext" => {
                let (filename, code) = param.val.split_once(':').ok_or_else(|| {
                    format!(
                        "dns.routing.response ip ext parameter must be file:code, got {}",
                        param.val
                    )
                })?;
                expanded.extend(load_geoip_params(
                    resolver,
                    filename,
                    code,
                    &mut geodata_report,
                )?);
            }
            _ => expanded.push(param.clone()),
        }
    }
    Ok(expanded)
}
