use super::*;
use crate::{
    render_group_policy, render_runtime_config, runtime_group_node_tags, runtime_node_tag,
};

#[test]
fn compact_snapshot_preserves_fingerprint_bytes_and_config() {
    let conn = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&conn).unwrap();
    conn.execute_batch(
        "
        INSERT INTO groups(id,name,policy,version) VALUES
            (4,'off','fixed',100),(3,'second','fixed',6),(1,'first','min',3);
        INSERT INTO group_policy_params(group_id,key,value) VALUES (1,'tolerance','10ms');
        INSERT INTO subscriptions(id,link) VALUES (7,'a'),(2,'b');
        INSERT INTO nodes(id,link,name,address,protocol,subscription_id) VALUES
            (1,'socks5://a:111','%41','a','socks5',7),
            (2,'socks5://b:222','A','b','socks5',2),
            (3,'socks5://c:333','filtered','c','socks5',7),
            (4,'socks5://d:444','A','d','socks5',7);
        INSERT INTO group_nodes(group_id,node_id) VALUES (1,4),(3,1),(4,3);
        INSERT INTO group_subscriptions(group_id,subscription_id,name_filter_regex) VALUES (1,7,'^A$'),(1,2,NULL),(4,2,'[');
    ",
    )
    .unwrap();
    let routing = "routing {\ndport(53) -> second\nfallback: first\n}";
    let data = runtime_resources(&conn, routing, "").unwrap();
    let full = load_active_runtime_resources(&conn, routing).unwrap();
    assert_eq!(data.group_ids, vec![1, 3]);
    assert_eq!(data.group_version_sum, 9);
    let tags = data.node_tags(&data.groups[0]);
    let first_group_tags: Vec<_> = tags.iter().collect();
    assert_eq!(
        data.groups[0].node_indices[2],
        data.groups[1].node_indices[0]
    );
    assert_eq!(
        first_group_tags,
        [4, 2, 1].map(|id| RuntimeNodeTag::from_node_id(id).into_string())
    );
    assert_eq!(data.nodes.len(), 3);
    let groups: Vec<_> = full.groups["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            let tags: Vec<_> = runtime_group_node_tags(group)
                .into_iter()
                .map(RuntimeNodeTag::into_string)
                .collect();
            json!({"name":group["name"],"policy":render_group_policy(group),"nodeTags":tags})
        })
        .collect();
    let nodes: Vec<_> = full.nodes["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| json!({"runtimeTag":runtime_node_tag(node).as_str(),"link":node["link"]}))
        .collect();
    assert_eq!(
        serde_json::to_vec(&GroupFingerprints(&data)).unwrap(),
        serde_json::to_vec(&groups).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&data.nodes).unwrap(),
        serde_json::to_vec(&nodes).unwrap()
    );
    let expected = render_runtime_config(
        "fixed",
        Some("global {}".into()),
        Some("dns {}"),
        Some(routing),
        &full.groups,
        &full.nodes,
    )
    .unwrap();
    let (actual, _) =
        crate::rendering::render_snapshot("fixed", "global {}".into(), "dns {}", routing, &data)
            .unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn ordered_tags_preserve_legacy_fallback_and_first_occurrence_across_threshold() {
    for n in [0, 64, 121, 122, 127, 128, 4096] {
        let nodes: Vec<_> = (0..n).map(|id| json!({"id":id})).collect();
        let group = json!({
            "nodes":[{"runtimeTag":" tag "},{"id":1},{"runtimeTag":" ","tag":"tag"},{"name":"legacy"}],
            "subscriptions":[{"matchedNodes":nodes},{"matchedNodes":[{"tag":"legacy"},{}]}],
        });
        let mut expected = Vec::new();
        for node in group["nodes"].as_array().unwrap().iter().chain(
            group["subscriptions"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|sub| sub["matchedNodes"].as_array().unwrap()),
        ) {
            crate::push_unique(&mut expected, runtime_node_tag(node));
        }
        assert_eq!(runtime_group_node_tags(&group), expected);
    }
}

#[test]
fn ecs_only_references_extend_the_selected_snapshot() {
    let conn = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&conn).unwrap();
    conn.execute_batch("INSERT INTO groups(id,name,policy,version) VALUES (1,'dns_only','fixed',7),(2,'ignored','fixed',9);
        INSERT INTO nodes(id,link,name,address,protocol) VALUES (1,'socks5://a:111','A','a','socks5');
        INSERT INTO group_nodes(group_id,node_id) VALUES (1,1);").unwrap();
    let dns = "upstream {\n main: 'tcp://8.8.8.8'\n}\necs {\n enabled: 'true'\n proxy_probe: 'https://1.1.1.1'\n}\nrouting {\n request {\n # proxy_group:ignored\n fallback: route(main, ecs:'proxy_group:dns_only')\n }\n}";
    let data = runtime_resources(&conn, "fallback: direct", dns).unwrap();
    assert_eq!(data.group_ids, [1]);
    assert_eq!(data.group_version_sum, 7);
    assert_eq!(data.nodes[0].runtime_tag, "__daed_node_1");
    assert!(
        runtime_resources(&conn, "fallback: direct", &dns.replace("'true'", "'false'"))
            .unwrap()
            .groups
            .is_empty()
    );
}
