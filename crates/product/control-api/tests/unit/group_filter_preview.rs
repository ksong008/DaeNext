use super::*;
struct Fixture(std::path::PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn setup() -> (Fixture, std::path::PathBuf, Connection) {
    let dir = std::env::temp_dir().join(format!(
        "filter-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("state.db");
    let db = open_state_connection(&path).unwrap();
    ::storage::apply_state_schema(&db).unwrap();
    db.execute_batch(
        "INSERT INTO groups(id,name,policy) VALUES(1,'asia','min'),(2,'one','fixed');
    INSERT INTO subscriptions(id,link) VALUES(1,'demo'),(2,'two');
    INSERT INTO nodes(id,name,address,protocol,link,subscription_id) VALUES
    (1,'HK-X1','','vless','link1',1),(2,'HK-X1','','trojan','link2',1),
    (3,'HK-X1','','ss','link3',1),(4,'香港 过期','','vless','link4',1),
    (5,'JP-X02','','vless','link5',1),(6,'HK 1x','','trojan','link6',2);
    INSERT INTO routings(routing,selected) VALUES('routing {
    fallback: asia
    }',1);",
    )
    .unwrap();
    (Fixture(dir), path, db)
}
#[test]
fn typed_rules_match_preview_summary_details_and_active_snapshot() {
    let (_dir, path, db) = setup();
    let filter = json!({"version":1,"include":"(?i)hk|香港","exclude":"过期","protocols":["VLESS","trojan"]});
    let mut request = json!({"filterVersion":2,"bindings":[{"subscriptionId":1,"nameFilter":filter}],"expectedVersion":0});
    let mut check = request.clone();
    check["groupId"] = json!(1);
    let response = preview(&path, &check).unwrap();
    assert_eq!(response["finalCount"], 2);
    assert_eq!(response["items"][0]["excludedCount"], 1);
    assert!(
        response["items"][0]["sampleMatchedNodes"][0]
            .get("link")
            .is_none()
    );
    let result = modify(&path, 1, None, &request).unwrap();
    assert_eq!(result["subscriptions"][0]["matchedCount"], 2);
    assert_eq!(
        modify(&path, 1, None, &request).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    request["expectedVersion"] = json!(1);
    assert_eq!(modify(&path, 1, None, &request).unwrap()["version"], 1);
    let groups = ::subscription::list_group_summaries_batched(&db, &Default::default()).unwrap();
    assert_eq!(groups["items"][0]["materializedCandidateCount"], 2);
    let rows =
        config_apply::load_active_runtime_resources(&db, "routing {\nfallback: asia\n}").unwrap();
    assert_eq!(rows.nodes["totalCount"], 2);
    db.execute_batch("INSERT INTO configs(global,selected) VALUES('{}',1);INSERT INTO dns(dns,selected) VALUES('dns {}',1)").unwrap();
    assert_eq!(
        config_apply::prepare_runtime_materialization_plan_with_connection(&db)
            .unwrap()
            .node_count,
        2
    );
    assert!(modify(&path, 1, Some(true), &json!({"subscriptionIds":[1]})).is_err());
    db.execute_batch("INSERT INTO group_nodes(group_id,node_id) VALUES(1,1),(1,5)")
        .unwrap();
    assert_eq!(
        preview(&path, &check_with_version(check, 1)).unwrap()["finalCount"],
        3
    );
}
fn check_with_version(mut v: Value, n: i64) -> Value {
    v["expectedVersion"] = json!(n);
    v
}
#[test]
fn rejects_bad_input_and_rolls_back_batch() {
    let (_dir, path, db) = setup();
    for body in [
        json!({"subscriptionIds":[1],"nameFilterRegex":{}}),
        json!({"subscriptionIds":[1],"filter":{}}),
        json!({"subscriptionIds":[1],"nameFilterRegex":"(?=HK)"}),
        json!({"subscriptionIds":[999]}),
        json!({"subscriptionIds":[1,"bad"]}),
        json!({"subscriptionIds":[1],"filterVersion":2,"nameFilter":{"version":1,"exclude":{}}}),
    ] {
        assert!(preview(&path, &body).is_err());
        assert!(modify(&path, 1, Some(true), &body).is_err());
    }
    db.execute_batch("CREATE TRIGGER stop_batch BEFORE INSERT ON group_subscriptions WHEN NEW.subscription_id=2 BEGIN SELECT RAISE(ABORT,'test rollback'); END;").unwrap();
    assert!(modify(&path, 1, Some(true), &json!({"subscriptionIds":[1,2]})).is_err());
    let group = get_group_value_with_conn(&db, 1).unwrap().unwrap();
    assert_eq!(group["version"], 0);
    assert_eq!(group["subscriptions"], json!([]));
}
#[test]
fn fixed_replaces_one_with_one_and_empty_active_needs_confirmation() {
    let (_dir, path, db) = setup();
    assert!(
        modify(
            &path,
            2,
            Some(true),
            &json!({"subscriptionIds":[1],"nameFilterRegex":"^JP"})
        )
        .is_err()
    );
    assert!(
        preview(
            &path,
            &json!({"groupId":2,"filterVersion":3,"subscriptionScope":"all","bindings":[]})
        )
        .is_err()
    );
    ::subscription::apply_group_node_ids(&db, 2, &[5], true).unwrap();
    assert!(::subscription::apply_group_node_ids(&db, 2, &[4], true).is_err());
    let mut empty = json!({"subscriptionIds":[1],"nameFilterRegex":"absent"});
    assert_eq!(
        modify(&path, 1, Some(true), &empty).unwrap()["confirmationRequired"],
        true
    );
    assert_eq!(
        get_group_value_with_conn(&db, 1).unwrap().unwrap()["version"],
        0
    );
    empty["confirmEmpty"] = json!(true);
    assert_eq!(
        modify(&path, 1, Some(true), &empty).unwrap()["warning"]["group"],
        "asia"
    );
    db.execute_batch("INSERT INTO configs(global,selected) VALUES('{}',1);INSERT INTO dns(dns,selected) VALUES('dns {}',1)").unwrap();
    assert!(
        config_apply::prepare_runtime_materialization_plan_with_connection(&db)
            .err()
            .unwrap()
            .to_string()
            .contains("group asia has no matched nodes")
    );
}
#[test]
fn nested_filter_limits_and_protocol_disjunction() {
    let v = json!({"nameFilter":{"version":1,"condition":{"any":[{"all":[{"protocol":"vless"},{"nameRegex":"HK"}]},{"not":{"nameRegex":"HK"}}]}}});
    let f = NameFilter::parse(&v).unwrap().compile().unwrap();
    assert!(f.matches("HK", "vless"));
    assert!(!f.matches("HK", "ss"));
    assert!(f.matches("JP", "ss"));
    for c in [
        json!({"all":[]}),
        json!({"bad":"x"}),
        json!({"not":{"not":{"not":{"not":{"protocol":"ss"}}}}}),
    ] {
        assert!(NameFilter::parse(&json!({"nameFilter":{"version":1,"condition":c}})).is_err());
    }
    assert!(
        NameFilter::parse(&json!({"nameFilterRegex":"a".repeat(1025)}))
            .unwrap()
            .compile()
            .is_err()
    );
}
#[test]
fn multiplier_preset_leaves_standard_rates_and_line_ids_alone() {
    let re = r"(?i)(?:^|[^a-z0-9.])(?:[2-9][0-9]*(?:\.[0-9]+)?|1[0-9]+(?:\.[0-9]+)?|1\.0*[1-9][0-9]*)\s*[x×倍](?:[^a-z0-9]|$)";
    let f = NameFilter::parse(&json!({"nameFilterRegex":re}))
        .unwrap()
        .compile()
        .unwrap();
    for name in [
        "1x",
        "1.0x",
        "1倍",
        "HK-X1",
        "JP-X02",
        "IEPL-X1",
        "0.5x",
        "0.25x",
        "HK 1.00倍",
    ] {
        assert!(!f.matches(name, "ss"), "{name}")
    }
    for name in ["HK 1.05x", "1.2x", "2.5×", "3倍", "10X", "20x"] {
        assert!(f.matches(name, "ss"), "{name}")
    }
}

#[test]
fn all_pool_tracks_new_sources_and_deduplicates_deletion() {
    let (_dir, path, db) = setup();
    let body = json!({"filterVersion":3,"subscriptionScope":"all","expectedVersion":0,
        "excludedSubscriptionIds":[2],"bindings":[],"nodeFilter":{"version":1,"rules":[
          {"include":"^HK","protocols":["vless","trojan"]},{"include":"JP","protocols":["vless"]}],
          "globalExclude":{"presets":["info_nodes","high_multiplier"],"regex":"JP"}}});
    let mut request = body.clone();
    request["groupId"] = json!(1);
    assert_eq!(preview(&path, &request).unwrap()["finalCount"], 2);
    let data = modify(&path, 1, None, &body).unwrap();
    assert_eq!(data["subscriptionScope"], "all");
    assert_eq!(
        data["nodeFilter"]["globalExclude"],
        body["nodeFilter"]["globalExclude"]
    );
    assert_eq!(data["subscriptions"].as_array().unwrap().len(), 1);
    db.execute_batch(
        "INSERT INTO subscriptions(id,link) VALUES (3,'new');
      INSERT INTO nodes(id,name,address,protocol,link,subscription_id) VALUES
      (7,'HK 1.05x','','trojan','link7',3),(8,'HK 1x','','trojan','link8',3);
      INSERT INTO group_nodes(group_id,node_id) VALUES(1,1);",
    )
    .unwrap();
    let s = ::subscription::list_group_summaries_batched(&db, &Default::default()).unwrap();
    assert_eq!(s["items"][0]["materializedCandidateCount"], 3);
    assert_eq!(s["items"][0]["referenced"], true);
    let active =
        config_apply::load_active_runtime_resources(&db, "routing { fallback: asia }").unwrap();
    assert_eq!(active.nodes["totalCount"], 3);
    let rejected = ::subscription::delete_checked(&path, &[1, 1, 2, 3, 999], None).unwrap();
    let warning = rejected.warning.unwrap();
    assert_eq!(warning["groups"][0]["name"], "asia");
    assert_eq!(
        get_group_value_with_conn(&db, 1).unwrap().unwrap()["version"],
        1
    );
    assert!(
        ::subscription::delete_checked(&path, &[1, 2, 3], Some("wrong"))
            .unwrap()
            .warning
            .is_some()
    );
    let result =
        ::subscription::delete_checked(&path, &[1, 2, 3, 999], warning["confirmation"].as_str())
            .unwrap();
    assert_eq!(result.removed, 3);
    let g = get_group_value_with_conn(&db, 1).unwrap().unwrap();
    assert_eq!(g["version"], 2);
    assert_eq!(g["excludedSubscriptionIds"], json!([]));
    assert_eq!(g["subscriptions"], json!([]));
}
#[test]
fn fixed_pin_survives_rename_but_never_retargets_and_only_blocks_if_used() {
    let (_dir, path, db) = setup();
    db.execute_batch(
        "INSERT INTO configs(global,selected) VALUES('global {}',1);
    INSERT INTO dns(dns,selected) VALUES('dns {}',1);
    UPDATE nodes SET link='trojan://demo@192.0.2.1:443#HK' WHERE id=2",
    )
    .unwrap();
    modify(
        &path,
        1,
        Some(true),
        &json!({"subscriptionIds":[1],"nameFilterRegex":"JP"}),
    )
    .unwrap();
    ::subscription::apply_group_node_ids(&db, 2, &[2], true).unwrap();
    let pin: String = db
        .query_row(
            "SELECT stable_identity FROM group_nodes WHERE group_id=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pin.len(), 67);
    ::subscription::verify_pin_change(
        &db,
        2,
        "trojan://demo@192.0.2.1:443#renamed",
        "trojan",
        "",
        false,
    )
    .unwrap();
    assert_eq!(
        get_group_value_with_conn(&db, 2).unwrap().unwrap()["nodes"][0]["id"],
        2
    );
    ::subscription::verify_pin_change(
        &db,
        2,
        "trojan://demo@192.0.2.2:443#HK",
        "trojan",
        "",
        false,
    )
    .unwrap();
    let invalid = get_group_value_with_conn(&db, 2).unwrap().unwrap();
    assert_eq!(invalid["fixedIssue"], "identity_changed");
    assert_eq!(invalid["nodes"], json!([]));
    assert_eq!(
        config_apply::prepare_runtime_materialization_plan_with_connection(&db)
            .unwrap()
            .node_count,
        1
    );
    db.execute(
        "UPDATE routings SET routing='routing { fallback: one }'",
        [],
    )
    .unwrap();
    assert!(
        config_apply::prepare_runtime_materialization_plan_with_connection(&db)
            .err()
            .unwrap()
            .to_string()
            .contains("one")
    );
    ::subscription::apply_group_node_ids(&db, 2, &[3], true).unwrap();
    assert!(get_group_value_with_conn(&db, 2).unwrap().unwrap()["fixedIssue"].is_null());
    assert_eq!(
        config_apply::prepare_runtime_materialization_plan_with_connection(&db)
            .unwrap()
            .node_count,
        1
    );
}

#[test]
fn excluded_source_keeps_its_extra_filter_through_edit_and_reactivation() {
    let (_dir, path, db) = setup();
    let mut body = json!({"filterVersion":3,"subscriptionScope":"all","expectedVersion":0,
         "bindings":[{"subscriptionId":2,"nameFilter":{"version":1,"protocols":["vless"]}}],
         "excludedSubscriptionIds":[2]});
    let first = modify(&path, 1, None, &body).unwrap();
    let summary = ::subscription::list_group_summaries_batched(&db, &Default::default()).unwrap();
    assert_eq!(first["dormantSourceFilters"][0]["subscriptionId"], 2);
    assert_eq!(
        summary["items"][0]["dormantSourceFilters"],
        first["dormantSourceFilters"]
    );
    body["expectedVersion"] = json!(1);
    body["bindings"] = first["dormantSourceFilters"].clone();
    body["excludedSubscriptionIds"] = json!([]);
    let edited = modify(&path, 1, None, &body).unwrap();
    assert_eq!(edited["subscriptions"][1]["matchedCount"], 0);
    assert_eq!(edited["version"], 2);
    body["expectedVersion"] = json!(2);
    body["bindings"] = json!([{"subscriptionId":99}]);
    assert!(preview(&path, &body).is_err());
    assert!(modify(&path, 1, None, &body).is_err());
    assert_eq!(
        get_group_value_with_conn(&db, 1).unwrap().unwrap()["version"],
        2
    );
}

#[test]
fn selected_dns_alone_requires_confirmation_and_fixed_issues_hide_members() {
    let (_dir, path, db) = setup();
    db.execute_batch(
        "DELETE FROM routings;
        INSERT INTO dns(name,dns,selected) VALUES('test','dns {
        ecs {
          enabled: true
          default: proxy_group:asia
          proxy_probe: https://8.8.8.8/ip
        }
        }',1);
        INSERT INTO group_nodes(group_id,node_id) VALUES(2,1);
        UPDATE groups SET fixed_issue='ambiguous' WHERE id=2;",
    )
    .unwrap();
    let mut b = json!({"filterVersion":2,"bindings":[],"groupId":1});
    assert_eq!(
        preview(&path, &b).unwrap()["warning"]["code"],
        "empty_referenced_group"
    );
    b["groupId"] = json!(2);
    assert_eq!(preview(&path, &b).unwrap()["finalCount"], 0);
    let r = modify(
        &path,
        1,
        None,
        &json!({"filterVersion":2,"bindings":[],"expectedVersion":0}),
    )
    .unwrap();
    assert_eq!(r["confirmationRequired"], true);
}
#[test]
fn incremental_v3_edits_keep_pool_filters_and_reactivate_exclusions() {
    let (_dir, path, db) = setup();
    let create = json!({"filterVersion":3,"expectedVersion":0,"subscriptionScope":"all","bindings":[{"subscriptionId":1,"nameFilterRegex":"JP"}]});
    modify(&path, 1, None, &create).unwrap();
    let op = json!({"filterVersion":3,"subscriptionIds":[1]});
    modify(&path, 1, Some(false), &op).unwrap();
    assert!(
        Pool::read(&db, 1)
            .unwrap()
            .excluded_subscription_ids
            .contains(&1)
    );
    let mut check = op.clone();
    check["groupId"] = json!(1);
    let p = preview(&path, &check).unwrap();
    assert_eq!(p["filterVersion"], 3);
    assert_eq!(p["finalCount"], 2);
    modify(&path, 1, Some(true), &op).unwrap();
    let g = Group::read(&db, 1).unwrap();
    assert!(g.pool.all() && g.pool.excluded_subscription_ids.is_empty());
    assert_eq!(g.rules[&1].legacy(), Some("JP"));
    for key in ["filter", "excludeRegex", "excludeNameRegex"] {
        let mut body = json!({});
        body[key] = json!("JP");
        assert!(
            initialize_group_bindings(&db, 1, &body)
                .unwrap_err()
                .to_string()
                .contains("alias")
        );
    }
}
