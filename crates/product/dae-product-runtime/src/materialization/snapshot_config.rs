//! The generated node and name-filter lists can dominate a large document.
//! Feed them to the same schema builder without tokenizing them a second time.
use super::*;
use dae_config::parser::parse_generated_prefix;
use dae_config::{Function, Item, Param, Section};

pub(super) fn build(
    content: &str,
    header_len: usize,
    resources: RuntimeResources,
) -> Result<Config, String> {
    let Some(sections) = sections(content, header_len, resources) else {
        return build_runtime_config_from_content(content);
    };
    build_config_owned(sections).map_err(|e| e.to_string())
}

fn sections(content: &str, header_len: usize, resources: RuntimeResources) -> Option<Vec<Section>> {
    // Single quotes and backslashes have legacy literal semantics. Leave
    // these and unusual policy expressions to the original document parser.
    let mut longest = 0;
    let mut literal = |value: &str| {
        longest = longest.max(value.len());
        !value.contains(['\'', '\\'])
    };
    let mut overrides = 0;
    for node in &resources.nodes {
        if node.node_dns.is_some() {
            overrides += 1;
        }
        if !literal(&node.link) || !literal(&node.runtime_tag) {
            return None;
        }
    }
    // Two section headers/braces, then key : literal for each node.
    // Each optional [node_dns: 'resolver'] consumes five more tokens.
    let mut tokens = 6 + 3 * resources.nodes.len() + 5 * overrides;
    let mut items = 2 + resources.nodes.len();
    for group in &resources.groups {
        if !literal(&group.name) || group.name.trim().is_empty() {
            return None;
        }
        // A group item, nested section, filter and policy. Charge one
        // token per policy byte as an upper bound, including parameters.
        tokens += 10 + 2 * resources.node_tags(group).iter().len() + group.policy.len();
        items += 4;
    }
    if overrides > 0 {
        longest = longest.max("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535".len());
    }
    let mut sections = parse_generated_prefix(content, header_len, tokens, items, longest)?;
    let mut groups = Vec::with_capacity(resources.groups.len());
    for group in &resources.groups {
        // Use the actual grammar for policies, including function parameters.
        let mut parsed = parse_config(&format!("g {{ policy: {}\n}}", group.policy)).ok()?;
        let [section] = parsed.as_mut_slice() else {
            return None;
        };
        let [Item::Param(_)] = section.items.as_slice() else {
            return None;
        };
        let policy = section.items.pop()?;
        let params = resources
            .node_tags(group)
            .iter()
            .map(|tag| Param {
                val: tag.to_owned(),
                ..Param::default()
            })
            .collect();
        let filter = Item::Param(Param {
            key: "filter".into(),
            and_functions: vec![Function {
                name: "name".into(),
                params,
                not: false,
            }],
            ..Param::default()
        });
        groups.push(Item::Section(Box::new(Section {
            name: group.name.clone(),
            items: vec![filter, policy],
        })));
    }
    let nodes = resources
        .nodes
        .into_iter()
        .filter(|node| !node.link.trim().is_empty())
        .map(|node| {
            Item::Param(Param {
                key: node.runtime_tag,
                val: node.link,
                annotation: node
                    .node_dns
                    .into_iter()
                    .map(|dns| Param {
                        key: "node_dns".into(),
                        val: dns.to_string(),
                        ..Param::default()
                    })
                    .collect(),
                ..Param::default()
            })
        })
        .collect();
    sections.push(Section {
        name: "node".into(),
        items: nodes,
    });
    sections.push(Section {
        name: "group".into(),
        items: groups,
    });
    Some(sections)
}

#[cfg(test)]
#[path = "../../tests/unit/materialization/snapshot_config.rs"]
mod tests;
