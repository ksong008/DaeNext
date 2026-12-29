use super::*;
use ::routing::RoutingMatcher;
use std::collections::HashSet;

pub struct ResidentPreparedDataplane {
    pub(crate) plan: ResidentDataplanePlan,
    pub(crate) routing_plan: Arc<crate::host_routing_plan::ResidentRoutingPlan>,
    pub(crate) routing_matcher: RoutingMatcher,
    pub(crate) protocol_owner_specs: ResidentProtocolOwnerSpecs,
}

impl ResidentPreparedDataplane {
    pub fn routing_plan(&self) -> &Arc<crate::host_routing_plan::ResidentRoutingPlan> {
        &self.routing_plan
    }

    /// Translate compiler offsets to physical IDs in both matchers and
    /// in the handoff lookup. Built-in actions never appear in this table.
    pub fn assign_outbound_ids(&mut self, ids: &[u8]) -> Result<(), String> {
        let mut remap = BTreeMap::new();
        for (offset, &id) in ids.iter().enumerate() {
            let old = OutboundIndex::try_from_user_offset(offset)
                .map_err(|e| e.to_string())?
                .value();
            if !(OutboundIndex::USER_DEFINED_MIN.value()..=OutboundIndex::USER_DEFINED_MAX.value())
                .contains(&id)
                || remap.values().any(|&v| v == id)
            {
                return Err("invalid stable outbound assignment".into());
            }
            remap.insert(old, id);
        }
        if remap.iter().all(|(from, to)| from == to) {
            return Ok(());
        }
        let map = |id| remap.get(&id).copied().unwrap_or(id);
        self.plan.proxies = std::mem::take(&mut self.plan.proxies)
            .into_iter()
            .map(|(key, group)| (map(key), group))
            .collect();
        self.plan.default_outbound = self.plan.default_outbound.map(map);
        let plan = Arc::make_mut(&mut self.routing_plan);
        for rule in &mut plan.matches {
            rule.outbound = map(rule.outbound);
            rule.bytes[18] = rule.outbound;
        }
        self.routing_matcher = crate::host_routing_plan::matcher_for_plan(plan)?;
        Ok(())
    }

    /// Reuse only the immutable node descriptions from a compatible generation.
    /// Routing, DNS, health, execution bindings and selectors are always rebuilt.
    pub fn for_reload(
        config: &Config,
        geodata: &ResidentGeodataStore,
        previous: &crate::ResidentDataplaneGeneration,
    ) -> Result<Self, String> {
        Self::prepare_policy(config, geodata, Some(previous)).map_err(Into::into)
    }

    pub fn prepare_policy(
        config: &Config,
        geodata: &ResidentGeodataStore,
        previous: Option<&crate::ResidentDataplaneGeneration>,
    ) -> Result<Self, ::lifecycle::PolicyError> {
        let Some(previous) = previous else {
            return prepare(config, geodata, &[]);
        };
        let old = &previous.plan.source;
        let groups = if old.global == config.global && old.dns == config.dns {
            previous.services.groups.as_ref()
        } else {
            &[]
        };
        prepare(config, geodata, groups)
    }

    pub fn require_enabled(&self) -> Result<(), String> {
        if self.plan.enabled {
            Ok(())
        } else {
            Err(format!(
                "resident production runtime requires an enabled userspace dataplane: {}",
                self.plan
                    .unsupported_reason
                    .as_deref()
                    .unwrap_or("disabled plan")
            ))
        }
    }
}
#[derive(Clone, Debug)]
pub(crate) struct ResidentDataplanePlan {
    pub(crate) enabled: bool,
    pub(crate) unsupported_reason: Option<String>,
    pub(crate) proxies: BTreeMap<u8, ResidentProxyGroupPlan>,
    pub(crate) default_outbound: Option<u8>,
    pub(crate) tcp_dial_mode: TcpDialMode,
    pub(crate) sniffing_timeout: Duration,
    pub(crate) dns: ResidentDnsPlan,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResidentProtocolOwnerSpecs {
    pub(crate) hysteria2: bool,
    pub(crate) tuic: bool,
    pub(crate) juicity: bool,
    pub(crate) anytls: bool,
    pub(crate) h2_carrier: bool,
    pub(crate) meek: bool,
    pub(crate) vless_mux: bool,
    pub(crate) xhttp_xmux: bool,
}

impl ResidentDataplanePlan {
    pub(crate) fn default_proxy_group(&self) -> Option<&ResidentProxyGroupPlan> {
        self.default_outbound
            .and_then(|outbound| self.proxies.get(&outbound))
    }

    pub(crate) fn default_proxy_snapshot(&self) -> Option<Arc<ResidentProxyPlan>> {
        self.default_proxy_binding()
            .map(ResidentProxyBinding::into_shared_plan)
    }

    pub(crate) fn default_proxy_binding(&self) -> Option<ResidentProxyBinding> {
        self.default_proxy_group()
            .and_then(ResidentProxyGroupPlan::default_proxy_snapshot)
    }

    pub(crate) fn protocol_owner_specs(&self) -> ResidentProtocolOwnerSpecs {
        ResidentProtocolOwnerSpecs {
            hysteria2: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_hysteria2_owner),
            tuic: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_tuic_transport_owner),
            juicity: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_juicity_transport_owner),
            anytls: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_anytls_transport_owner),
            h2_carrier: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_h2_carrier_owner),
            meek: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_meek_transport_owner),
            vless_mux: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_vless_mux_owner),
            xhttp_xmux: self
                .proxies
                .values()
                .any(ResidentProxyGroupPlan::requires_xhttp_xmux_owner),
        }
    }
}

pub(crate) fn build_resident_dataplane_plan(
    config: &Config,
) -> Result<ResidentDataplanePlan, String> {
    let geodata = ResidentGeodataStore::new(Vec::<PathBuf>::new());
    build_resident_dataplane_plan_with_geodata(config, &geodata)
}

pub(crate) fn build_resident_dataplane_plan_with_geodata(
    config: &Config,
    geodata: &ResidentGeodataStore,
) -> Result<ResidentDataplanePlan, String> {
    compile_plan(config, geodata, &[])
}

fn compile_plan(
    config: &Config,
    geodata: &ResidentGeodataStore,
    previous: &[Arc<ResidentProxyGroupPlan>],
) -> Result<ResidentDataplanePlan, String> {
    let node_links = tagged_node_links(config);
    let (proxies, default_outbound) = resident_proxy_plans(config, &node_links, previous)?;
    if default_outbound
        .and_then(|outbound| proxies.get(&outbound))
        .and_then(ResidentProxyGroupPlan::default_proxy_snapshot)
        .is_none()
    {
        return Ok(ResidentDataplanePlan {
            enabled: false,
            unsupported_reason: Some(
                "no user-defined routing outbound with a resolvable node link was found".to_owned(),
            ),
            proxies,
            default_outbound: None,
            tcp_dial_mode: parse_tcp_dial_mode(config)?,
            sniffing_timeout: Duration::ZERO,
            dns: ResidentDnsPlan::asis(config.global.so_mark_from_dae),
        });
    };
    let tcp_dial_mode = parse_tcp_dial_mode(config)?;
    let sniffing_timeout = tcp_sniffing_timeout(config, tcp_dial_mode);
    let dns = compile_resident_dns_plan(config, geodata)?;
    Ok(ResidentDataplanePlan {
        enabled: true,
        unsupported_reason: None,
        proxies,
        default_outbound,
        tcp_dial_mode,
        sniffing_timeout,
        dns,
    })
}

fn compile_resident_dns_plan(
    config: &Config,
    geodata: &ResidentGeodataStore,
) -> Result<ResidentDnsPlan, String> {
    build_resident_dns_plan_with_refresh_interval(
        config,
        geodata,
        ResidentRuntimeResourceConfig::from_config(config).dns_upstream_refresh_interval(),
    )
}

pub fn validate_resident_dns_config(
    config: &Config,
    geodata: &ResidentGeodataStore,
) -> Result<(), String> {
    compile_resident_dns_plan(config, geodata).map(drop)
}

pub fn build_resident_prepared_dataplane_with_geodata(
    config: &Config,
    geodata: &ResidentGeodataStore,
) -> Result<ResidentPreparedDataplane, String> {
    prepare(config, geodata, &[]).map_err(Into::into)
}

fn prepare(
    config: &Config,
    geodata: &ResidentGeodataStore,
    previous: &[Arc<ResidentProxyGroupPlan>],
) -> Result<ResidentPreparedDataplane, ::lifecycle::PolicyError> {
    let plan = compile_plan(config, geodata, previous)?;
    let protocol_owner_specs = plan.protocol_owner_specs();
    let routing_plan = Arc::new(crate::host_routing_plan::compile_routing_plan(
        config, geodata,
    )?);
    let routing_matcher = crate::host_routing_plan::matcher_for_plan(&routing_plan)?;
    Ok(ResidentPreparedDataplane {
        routing_plan,
        plan,
        routing_matcher,
        protocol_owner_specs,
    })
}

pub(crate) fn build_resident_manual_probe_plans_for_helper(
    config: &Config,
    requested_links: &[String],
) -> BTreeMap<String, Result<ResidentProxyProbePlan, String>> {
    let profile = manual_probe_profile(config);
    let requested = requested_links
        .iter()
        .filter(|link| !link.is_empty())
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let mut plans = BTreeMap::new();
    for (node_tag, link) in tagged_node_links(config) {
        if !requested.contains(link.as_str()) {
            continue;
        }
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
    for link in requested_links.iter().filter(|link| !link.is_empty()) {
        if plans.contains_key(link.as_str()) {
            continue;
        }
        let node_tag = format!("manual_probe_{}", execution_link_hash(link));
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
        plans.insert(link.clone(), plan);
    }
    for plan in plans.values_mut().filter_map(|plan| plan.as_mut().ok()) {
        plan.apply_latency_probe_control_mark(RESIDENT_CONTROL_PLANE_SO_MARK);
    }
    plans
}

fn manual_probe_profile(config: &Config) -> Result<Arc<ResidentProbeProfile>, String> {
    let group_name = "__manual_native_probe".to_owned();
    let group = Group {
        name: group_name,
        filter: Vec::new(),
        filter_annotation: Vec::new(),
        policy: DynamicFunctionValue::Nil,
        tcp_check_url: None,
        tcp_check_http_method: String::new(),
        udp_check_dns: None,
        check_interval: Default::default(),
        check_tolerance: Default::default(),
    };
    Ok(Arc::new(ResidentProbeProfile::new(
        group_tcp_check_plan(config, &group)?,
        group_udp_check_plan(config, &group)?,
        resident_tcp_latency_probe_timeout_from_config(config),
    )))
}

fn build_resident_manual_probe_plan_with_profile(
    config: &Config,
    node_tag: String,
    link: String,
    profile: Arc<ResidentProbeProfile>,
) -> Result<ResidentProxyProbePlan, String> {
    let mut proxy = build_proxy_plan(
        config,
        "__manual_native_probe".to_owned(),
        node_tag.clone(),
        link.clone(),
    )?;
    proxy.group_policy = "manual_probe".to_owned();
    proxy.compact_allocations();
    Ok(ResidentProxyProbePlan::new(
        node_tag,
        link_hash(&link),
        execution_link_hash(&link),
        redacted_link_source(&link),
        profile,
        ResidentProxyBinding::configuration(Arc::new(proxy))?.without_persistent_xhttp_reuse(),
    ))
}

fn reuse_candidate<'a>(
    group: &'a ResidentProxyGroupPlan,
    tag: &str,
    link: &str,
) -> Option<&'a ResidentProxyCandidatePlan> {
    let index = *group.candidate_index_by_node_tag.get(tag)?;
    let candidate = group.candidates.get(index)?;
    // Compare the complete chain, including credentials and inline trust
    // parameters. Display hashes and redacted links are not cache keys.
    (candidate.link.as_ref() == link).then_some(candidate)
}

fn resident_proxy_plans(
    config: &Config,
    node_links: &BTreeMap<String, String>,
    previous: &[Arc<ResidentProxyGroupPlan>],
) -> Result<(BTreeMap<u8, ResidentProxyGroupPlan>, Option<u8>), String> {
    let mut proxies = BTreeMap::new();
    let mut default_outbound = None;
    let mut outbounds = referenced_user_outbounds(config);
    for group in config::ecs::groups(&config.dns)? {
        if !outbounds.contains(&group) {
            outbounds.push(group);
        }
    }
    for outbound in outbounds {
        if node_links.contains_key(&outbound) {
            return Err(format!(
                "resident dataplane cannot assign direct node outbound {outbound} to a stable compatible outbound index; put the node behind a group before enabling Rust resident dataplane",
            ));
        }
        let Some((group_index, group)) = config
            .group
            .iter()
            .enumerate()
            .find(|(_, group)| group.name == outbound)
        else {
            continue;
        };
        let outbound_index = OutboundIndex::try_from_user_offset(group_index)
            .map_err(|err| format!("resident dataplane group {}: {err}", group.name))?
            .value();
        if proxies.contains_key(&outbound_index) {
            continue;
        }
        let group_policy = parse_group_policy(&group.policy)
            .map_err(|err| format!("resident dataplane group {} policy: {err}", group.name))?;
        let matched_nodes = match select_group_nodes(group, node_links)? {
            GroupNodeSelection::Selected(nodes) => nodes,
            GroupNodeSelection::NoCandidate {
                explicit_name_filter,
                unresolved_names,
            } => {
                let names = if unresolved_names.is_empty() {
                    "<empty>".to_owned()
                } else {
                    unresolved_names.join(", ")
                };
                let reason = if explicit_name_filter {
                    format!(
                        "resident dataplane cannot resolve group {} name filter node(s): {names}; subscription-backed groups must be materialized before Rust resident dataplane can own runtime",
                        group.name
                    )
                } else {
                    format!(
                        "resident dataplane cannot resolve any node for referenced group {}",
                        group.name
                    )
                };
                return Err(reason);
            }
        };
        let matched_candidate_count = matched_nodes.len();
        let build_nodes = if let Some(index) = group_policy.fixed_index() {
            let Some(node) = matched_nodes.get(index) else {
                return Err(format!(
                    "resident dataplane group {} fixed policy index {} is out of range for {} matched node(s)",
                    group.name, index, matched_candidate_count
                ));
            };
            vec![node.clone()]
        } else {
            matched_nodes
        };
        let mut candidates = Vec::with_capacity(build_nodes.len());
        let old = previous.iter().find(|old| {
            old.group_name == group.name && old.group_policy_name() == group_policy.as_str()
        });
        for node in build_nodes {
            if let Some(candidate) = old.and_then(|old| reuse_candidate(old, &node.tag, &node.link))
            {
                candidates.push(ResidentProxyCandidatePlan {
                    match_index: node.match_index,
                    annotation_add_latency_ms: node.annotation_add_latency_ms,
                    link_hash: candidate.link_hash.clone(),
                    execution_identity: candidate.execution_identity.clone(),
                    redacted_link_source: candidate.redacted_link_source.clone(),
                    link: Arc::clone(&candidate.link),
                    binding: ResidentProxyBinding::configuration(Arc::clone(
                        candidate.binding.shared_plan(),
                    ))?,
                    data_udp_observation: Arc::new(ResidentDataUdpObservation::default()),
                });
                continue;
            }
            let link = Arc::<str>::from(node.link.as_str());
            let mut proxy =
                build_proxy_plan(config, group.name.clone(), node.tag.clone(), node.link)?;
            proxy.group_policy = group_policy.as_str().to_owned();
            proxy.compact_allocations();
            candidates.push(ResidentProxyCandidatePlan {
                match_index: node.match_index,
                annotation_add_latency_ms: node.annotation_add_latency_ms,
                link_hash: link_hash(link.as_ref()),
                execution_identity: execution_link_hash(link.as_ref()),
                redacted_link_source: redacted_link_source(link.as_ref()),
                link,
                binding: ResidentProxyBinding::configuration(Arc::new(proxy))?,
                data_udp_observation: Arc::new(ResidentDataUdpObservation::default()),
            });
        }
        if candidates.is_empty() {
            return Err(format!(
                "resident dataplane cannot resolve any admitted candidate for referenced group {}",
                group.name
            ));
        }
        let selector = build_resident_group_selector(
            &group.name,
            &group_policy,
            &candidates,
            group_check_tolerance_ms(config, group),
        );
        let admitted_candidate_count = candidates.len();
        let probe_profile = Arc::new(ResidentProbeProfile::new(
            group_tcp_check_plan(config, group)?,
            group_udp_check_plan(config, group)?,
            resident_tcp_health_probe_timeout(),
        ));
        let probe_candidates = share_group_probe_plans(&candidates, Arc::clone(&probe_profile));
        let mut candidate_index_by_node_tag =
            std::collections::HashMap::with_capacity(candidates.len());
        for (index, candidate) in candidates.iter().enumerate() {
            candidate_index_by_node_tag
                .entry(candidate.binding.plan().node_tag.clone())
                .or_insert(index);
        }
        let group_plan = ResidentProxyGroupPlan {
            health_generation: 0,
            observed: (0..candidates.len() * NETWORK_TYPE_COLLECTION_COUNT)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect(),
            group_name: group.name.clone(),
            group_policy,
            matched_candidate_count,
            selector: Arc::new(std::sync::RwLock::new(selector)),
            candidates,
            candidate_index_by_node_tag: Arc::new(candidate_index_by_node_tag),
            check_interval: group_check_interval(config, group),
            probe_profile,
            probe_candidates,
            resuscitation_last_unix_ms: Arc::new(
                (0..NETWORK_TYPE_COLLECTION_COUNT)
                    .map(|_| AtomicI64::new(0))
                    .collect(),
            ),
            health_bootstrap: ResidentGroupHealthBootstrap::new(admitted_candidate_count),
        };
        default_outbound.get_or_insert(outbound_index);
        proxies.insert(outbound_index, group_plan);
    }
    Ok((proxies, default_outbound))
}

#[cfg(test)]
#[path = "../../tests/unit/plan/dataplane_builder/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use self::test_helpers::build_resident_manual_probe_plans;

#[cfg(test)]
#[path = "../../tests/unit/plan/dataplane_builder/reload.rs"]
mod reload;
