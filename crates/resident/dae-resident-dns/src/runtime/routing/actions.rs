use super::*;

pub fn request_action_from_index(
    plan: &ResidentDnsPlan,
    outbound: DnsRequestOutboundIndex,
) -> Result<&ResidentDnsRequestAction, String> {
    if outbound == DnsRequestOutboundIndex::ASIS {
        return Ok(&ResidentDnsRequestAction::AsIs);
    }
    if outbound == DnsRequestOutboundIndex::REJECT {
        return Ok(&ResidentDnsRequestAction::Reject);
    }
    if outbound == DnsRequestOutboundIndex::LOGICAL_OR
        || outbound == DnsRequestOutboundIndex::LOGICAL_AND
    {
        return Err(format!(
            "dns.routing.request returned internal logical outbound {outbound}"
        ));
    }
    plan.request_actions
        .get(outbound.value() as usize)
        .ok_or_else(|| {
            format!(
                "dns.routing.request selected unknown upstream index {}",
                outbound.value()
            )
        })
}

pub fn request_index_for_dynamic(
    value: &DynamicFunctionValue,
    upstreams: &ResidentDnsUpstreams,
    context: &str,
) -> Result<DnsRequestOutboundIndex, String> {
    let Some(function) = dynamic_to_optional_single_function(value)? else {
        return Ok(DnsRequestOutboundIndex::ASIS);
    };
    request_index_for_function(&function, upstreams, context)
}

pub fn request_index_for_function(
    function: &Function,
    upstreams: &ResidentDnsUpstreams,
    context: &str,
) -> Result<DnsRequestOutboundIndex, String> {
    if !function.params.is_empty() {
        let group = parse_group(function, &upstreams.by_tag, context)?;
        let index = upstreams
            .request_actions
            .iter()
            .position(|action| {
                matches!(action,
            ResidentDnsRequestAction::Group(existing) if existing.scope == group.scope)
            })
            .ok_or_else(|| format!("{context} missing upstream group"))?;
        return DnsRequestOutboundIndex::try_from(index)
            .map_err(|_| format!("{context} too many actions"));
    }
    match function.name.as_str() {
        "asis" => Ok(DnsRequestOutboundIndex::ASIS),
        "reject" => Ok(DnsRequestOutboundIndex::REJECT),
        tag => upstreams
            .tag_to_index
            .get(tag)
            .copied()
            .map(DnsRequestOutboundIndex)
            .ok_or_else(|| format!("{context} references unknown upstream {tag:?}")),
    }
}

pub fn response_index_for_dynamic(
    value: &DynamicFunctionValue,
    upstreams: &ResidentDnsUpstreams,
    context: &str,
) -> Result<DnsResponseOutboundIndex, String> {
    let Some(function) = dynamic_to_optional_single_function(value)? else {
        return Ok(DnsResponseOutboundIndex::ACCEPT);
    };
    response_index_for_function(&function, upstreams, context)
}

pub fn response_index_for_function(
    function: &Function,
    upstreams: &ResidentDnsUpstreams,
    context: &str,
) -> Result<DnsResponseOutboundIndex, String> {
    if !function.params.is_empty() {
        let group = parse_group(function, &upstreams.by_tag, context)?;
        let index = upstreams
            .response_actions
            .iter()
            .position(
                |a| matches!(a, ResidentDnsResponseAction::Group(g) if g.scope == group.scope),
            )
            .ok_or_else(|| format!("{context} missing upstream group"))?;
        return DnsResponseOutboundIndex::try_from(index)
            .map_err(|_| format!("{context} too many actions"));
    }
    match function.name.as_str() {
        "accept" => Ok(DnsResponseOutboundIndex::ACCEPT),
        "reject" => Ok(DnsResponseOutboundIndex::REJECT),
        tag => upstreams
            .tag_to_index
            .get(tag)
            .copied()
            .map(DnsResponseOutboundIndex)
            .ok_or_else(|| format!("{context} references unknown upstream {tag:?}")),
    }
}

pub(super) fn parse_group(
    function: &Function,
    upstreams: &BTreeMap<String, ResidentDnsUpstream>,
    context: &str,
) -> Result<upstream_model::ResidentDnsUpstreamGroup, String> {
    let staggered = match function.name.as_str() {
        "parallel" | "ordered" => false,
        "staggered" => true,
        _ => return Err(format!("{context} does not admit action parameters")),
    };
    if function.params.len() < 2 {
        return Err(format!("{context} requires at least two DNS upstream tags"));
    }
    let resolve = |p: &Param| {
        if function.not
            || !p.key.is_empty()
            || !p.annotation.is_empty()
            || !p.and_functions.is_empty()
            || matches!(p.val.as_str(), "asis" | "reject" | "")
        {
            return Err(format!("{context} requires plain upstream tags"));
        }
        upstreams
            .get(&p.val)
            .cloned()
            .ok_or_else(|| format!("{context} references unknown upstream {:?}", p.val))
    };
    let members = function
        .params
        .iter()
        .map(resolve)
        .collect::<Result<Vec<_>, _>>()?;
    let mut unique = BTreeSet::new();
    for member in &members {
        if !unique.insert((
            member.scheme.as_str(),
            &member.target.authority,
            &member.path,
        )) {
            return Err(format!("{context} requires distinct DNS upstreams"));
        }
    }
    let scope = ResidentDnsResponseCacheScope::Group {
        ordered: function.name == "ordered",
        staggered,
        upstreams: members.iter().map(response_cache::upstream_scope).collect(),
    };
    Ok(upstream_model::ResidentDnsUpstreamGroup {
        ordered: function.name == "ordered",
        staggered,
        members,
        scope,
    })
}

pub fn parse_request_action_function(
    function: &Function,
    upstreams: &BTreeMap<String, ResidentDnsUpstream>,
    context: &str,
) -> Result<ResidentDnsRequestAction, String> {
    if !function.params.is_empty() {
        return Ok(ResidentDnsRequestAction::Group(Arc::new(parse_group(
            function, upstreams, context,
        )?)));
    }
    match function.name.as_str() {
        "asis" => Ok(ResidentDnsRequestAction::AsIs),
        "reject" => Ok(ResidentDnsRequestAction::Reject),
        tag => upstreams
            .get(tag)
            .cloned()
            .map(ResidentDnsRequestAction::Upstream)
            .ok_or_else(|| format!("{context} references unknown upstream {tag:?}")),
    }
}

pub fn parse_response_action_function(
    function: &Function,
    upstreams: &BTreeMap<String, ResidentDnsUpstream>,
    context: &str,
) -> Result<ResidentDnsResponseAction, String> {
    if !function.params.is_empty() {
        return Ok(ResidentDnsResponseAction::Group(Arc::new(parse_group(
            function, upstreams, context,
        )?)));
    }
    match function.name.as_str() {
        "accept" => Ok(ResidentDnsResponseAction::Accept),
        "reject" => Ok(ResidentDnsResponseAction::Reject),
        tag => upstreams
            .get(tag)
            .cloned()
            .map(ResidentDnsResponseAction::Upstream)
            .ok_or_else(|| format!("{context} references unknown upstream {tag:?}")),
    }
}

pub fn response_action_from_index(
    plan: &ResidentDnsPlan,
    outbound: DnsResponseOutboundIndex,
) -> Result<&ResidentDnsResponseAction, String> {
    if outbound == DnsResponseOutboundIndex::ACCEPT {
        return Ok(&ResidentDnsResponseAction::Accept);
    }
    if outbound == DnsResponseOutboundIndex::REJECT {
        return Ok(&ResidentDnsResponseAction::Reject);
    }
    if outbound == DnsResponseOutboundIndex::LOGICAL_OR
        || outbound == DnsResponseOutboundIndex::LOGICAL_AND
    {
        return Err(format!(
            "dns.routing.response returned internal logical outbound {outbound}"
        ));
    }
    plan.response_actions
        .get(outbound.value() as usize)
        .ok_or_else(|| {
            format!(
                "dns.routing.response selected unknown upstream index {}",
                outbound.value()
            )
        })
}

pub fn dynamic_to_optional_single_function(
    value: &DynamicFunctionValue,
) -> Result<Option<Function>, String> {
    match value {
        DynamicFunctionValue::Nil => Ok(None),
        DynamicFunctionValue::String(name) => Ok(Some(Function {
            name: name.clone(),
            not: false,
            params: Vec::new(),
        })),
        DynamicFunctionValue::Function(function) => Ok(Some(function.clone())),
        DynamicFunctionValue::FunctionList(functions) if functions.len() == 1 => {
            Ok(Some(functions[0].clone()))
        }
        DynamicFunctionValue::FunctionList(_) => {
            Err("default action function list is not admitted".to_owned())
        }
    }
}
