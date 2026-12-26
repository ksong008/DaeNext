use super::*;
use dae_resident_core::{PolicyError, PolicyErrorKind};
#[allow(dead_code)]
pub fn build_routing_plan(config: &Config) -> Result<ResidentRoutingPlan, String> {
    build_routing_plan_with_asset_dirs(config, Vec::<PathBuf>::new())
}

#[allow(dead_code)]
pub fn build_routing_plan_with_asset_dirs(
    config: &Config,
    asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>,
) -> Result<ResidentRoutingPlan, String> {
    let resolver = GeodataResolver::new(asset_dirs);
    build_routing_plan_with_geodata_resolver(config, &resolver)
}

pub fn build_routing_plan_with_geodata_resolver(
    config: &Config,
    resolver: &GeodataResolver,
) -> Result<ResidentRoutingPlan, String> {
    compile_routing_plan(config, resolver).map_err(Into::into)
}

pub(crate) fn compile_routing_plan(
    config: &Config,
    resolver: &GeodataResolver,
) -> Result<ResidentRoutingPlan, PolicyError> {
    let groups = outbound_groups(config)?;
    let mut geodata_report = GeodataResolutionReport::default();
    let rules = optimize_routing_rules(&config.routing.rules, resolver, &mut geodata_report)?;
    let mut plan = ResidentRoutingPlan {
        matches: Vec::new(),
        lpm_sets: Vec::new(),
        domain_sets: Vec::new(),
        geodata_report,
        skipped_rules: Vec::new(),
    };
    let mut lpm_index = LpmIndex::default();
    for (index, rule) in rules.iter().enumerate() {
        if let Err(err) = compile_rule(&mut plan, &mut lpm_index, &groups, resolver, rule) {
            if err.kind == PolicyErrorKind::Limit {
                return Err(err);
            }
            return Err(format!(
                "resident routing rule {index} failed after generic optimization: {err}; rule={}",
                rule.to_config_string(false, false, true)
            )
            .into());
        }
    }
    let fallback = dynamic_to_single_function(&config.routing.fallback)?;
    let fallback = parse_outbound(&fallback, &groups)?;
    plan.matches.push(match_set(
        [0; 16],
        false,
        MATCH_TYPE_FALLBACK,
        fallback,
        "Fallback",
    ));
    if plan.matches.len() > MAX_MATCH_SET_LEN {
        return Err(PolicyError::new(
            PolicyErrorKind::Limit,
            format!(
                "resident routing_map match set overflow: {} > {}",
                plan.matches.len(),
                MAX_MATCH_SET_LEN
            ),
        ));
    }
    Ok(plan)
}
