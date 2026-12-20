use super::*;

pub(crate) fn build_resident_manual_probe_plans(
    config: &Config,
) -> BTreeMap<String, Result<ResidentProxyProbePlan, String>> {
    let profile = manual_probe_profile(config);
    let mut plans = BTreeMap::new();
    for (node_tag, link) in tagged_node_links(config) {
        let plan = profile
            .as_ref()
            .map_err(|error| error.clone())
            .and_then(|profile| {
                build_resident_manual_probe_plan_with_profile(
                    config,
                    node_tag,
                    link.clone(),
                    Arc::clone(profile),
                )
            });
        plans.entry(link).or_insert(plan);
    }
    plans
}
