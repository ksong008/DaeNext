use std::collections::BTreeMap;

use serde_json::Value;

pub fn runtime_health_seed_snapshots(values: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let mut snapshots = BTreeMap::new();
    for value in values {
        if value["seedSource"] != "runtime" {
            continue;
        }
        let [
            Some(execution),
            Some(group),
            Some(target),
            Some(dim),
            Some(family),
            Some(proto),
        ] = [
            "executionIdentity",
            "group",
            "targetIdentity",
            "networkDimension",
            "family",
            "probeType",
        ]
        .map(|k| value[k].as_str().filter(|v| !v.is_empty()))
        else {
            continue;
        };
        if !matches!(
            (dim, family, proto),
            ("tcp4" | "dns-tcp4", "ipv4", "tcp")
                | ("tcp6" | "dns-tcp6", "ipv6", "tcp")
                | ("dns-udp4", "ipv4", "udp")
                | ("dns-udp6", "ipv6", "udp")
        ) {
            continue;
        }
        let key = [execution, group, target, dim].map(str::to_owned);
        let order = |v: &Value| (v["generation"].as_u64(), v["obsSeq"].as_u64());
        if snapshots
            .get(&key)
            .is_none_or(|old| order(&value) > order(old))
        {
            snapshots.insert(key, value);
        }
    }
    snapshots.into_values().collect()
}

#[cfg(test)]
#[path = "../tests/unit/health_seed.rs"]
mod tests;
