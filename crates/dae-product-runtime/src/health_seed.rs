use std::collections::BTreeMap;

use serde_json::Value;

pub fn runtime_health_seed_snapshots(values: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let mut snapshots = BTreeMap::<String, Value>::new();
    for value in values {
        let Some(execution_identity) = value
            .get("executionIdentity")
            .and_then(Value::as_str)
            .or_else(|| {
                value.get("linkHash").and_then(Value::as_str).or_else(|| {
                    value
                        .pointer("/linkIdentity/linkHash")
                        .and_then(Value::as_str)
                })
            })
        else {
            continue;
        };
        if execution_identity.is_empty() {
            continue;
        }
        let dimension = value
            .get("networkDimension")
            .and_then(Value::as_str)
            .or_else(|| value.get("networkType").and_then(Value::as_str))
            .unwrap_or("tcp4");
        let key = format!("{execution_identity}|{dimension}");
        let replace = snapshots
            .get(&key)
            .map(|current| {
                value
                    .get("checkedAtUnix")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    >= current
                        .get("checkedAtUnix")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
            })
            .unwrap_or(true);
        if replace {
            snapshots.insert(key, value);
        }
    }
    snapshots.into_values().collect()
}

#[cfg(test)]
#[path = "../tests/unit/health_seed/tests.rs"]
mod tests;
