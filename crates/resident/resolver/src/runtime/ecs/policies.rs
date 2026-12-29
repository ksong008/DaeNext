//! Action metadata is compiled separately. Routing, resolver aliases and DNS
//! transport pools see only the original outbound, including on fallback.
use super::*;

use config::ecs::route;

pub(in crate::runtime) fn unwrap_routes(config: &Config) -> Result<Option<Config>, String> {
    let request = &config.dns.routing.request;
    let fallback = routing::dynamic_to_optional_single_function(&request.fallback)?;
    if !request
        .rules
        .iter()
        .map(|r| &r.outbound)
        .chain(fallback.iter())
        .any(|f| f.name == "route" && !f.params.is_empty())
    {
        return Ok(None);
    }
    if config.dns.ecs.is_empty() {
        return Err("DNS route with ecs requires a dns.ecs section".into());
    }
    let mut output = config.clone();
    let request = &mut output.dns.routing.request;
    let unwrap = |f: &mut Function| -> Result<(), String> {
        if let Some((name, _)) = route(f)? {
            *f = Function {
                name: name.into(),
                ..Default::default()
            };
        }
        Ok(())
    };
    for rule in &mut request.rules {
        unwrap(&mut rule.outbound)?;
    }
    if let Some(mut f) = fallback {
        unwrap(&mut f)?;
        request.fallback = DynamicFunctionValue::Function(f);
    }
    Ok(Some(output))
}

#[derive(Debug)]
pub(super) struct Policies {
    slots: Vec<Slot>,
    rules: Vec<Option<usize>>,
    upstreams: Vec<usize>,
}

#[derive(Debug)]
pub(super) struct Slot {
    pub(super) mode: Mode,
    pub(super) id: usize,
    pub(super) snapshots: [Arc<snapshot::Snapshot>; 2],
}

impl Policies {
    pub(super) fn compile(config: &Config, s: &Settings) -> Result<Self, String> {
        let mut slots = Vec::new();
        let mut seen = BTreeMap::new();
        let mut intern = |name: &str, mode: &Mode| -> Result<usize, String> {
            s.validate(mode)?;
            if let Mode::ProxyGroup(group) = mode
                && !config.group.iter().any(|g| g.name == *group)
            {
                return Err(format!("unknown dns.ecs proxy group {group}"));
            }
            Ok(*seen
                .entry((name.to_owned(), mode.clone()))
                .or_insert_with(|| {
                    let id = slots.len();
                    slots.push(Slot {
                        id,
                        mode: mode.clone(),
                        snapshots: Default::default(),
                    });
                    id
                }))
        };
        let mut upstreams = Vec::new();
        for raw in &config.dns.upstream {
            let tag = raw
                .split_once(':')
                .ok_or("missing ECS upstream tag")?
                .0
                .trim();
            upstreams.push(intern(tag, s.for_tag(tag))?);
        }
        let request = &config.dns.routing.request;
        let fallback =
            routing::dynamic_to_optional_single_function(&request.fallback)?.unwrap_or_default();
        let mut rules = Vec::new();
        for f in request.rules.iter().map(|r| &r.outbound).chain([&fallback]) {
            rules.push(match route(f)? {
                Some((name, Some(mode))) => Some(intern(name, &mode)?),
                _ => None,
            });
        }
        Ok(Self {
            slots,
            rules,
            upstreams,
        })
    }
    pub(super) fn get(&self, rule: usize, u: &ResidentDnsUpstream) -> &Slot {
        &self.slots[self
            .rule_slot(rule)
            .unwrap_or_else(|| self.upstreams[u.index as usize])]
    }
    pub(super) fn targets(&self) -> impl Iterator<Item = &Mode> {
        self.slots.iter().map(|s| &s.mode)
    }
    fn rule_slot(&self, rule: usize) -> Option<usize> {
        self.rules[rule].filter(|_| REDIRECT.try_with(|_| ()).is_err())
    }
    pub(super) fn override_at(&self, rule: usize) -> bool {
        self.rule_slot(rule).is_some()
    }
}

impl ResidentDnsPlan {
    pub fn validate_ecs_targets(
        &self,
        selector: &dyn ResidentDnsProxySelector,
    ) -> Result<(), String> {
        if let Some(policy) = &self.ecs {
            for mode in policy.policies.targets() {
                if matches!(mode, Mode::Node(_) | Mode::ProxyGroup(_)) {
                    selector.validate_ecs(mode)?;
                }
            }
        }
        Ok(())
    }
}
