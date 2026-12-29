use super::*;
use crate::RuntimeReloadPrepareError;

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&db).unwrap();
    db.execute_batch(
        "
        INSERT INTO configs(id,name,global,selected,version) VALUES(1,'global','global {}',1,1);
        INSERT INTO dns(id,name,dns,selected,version) VALUES(1,'dns','dns {}',1,1);
        INSERT INTO routings(id,name,routing,selected,version)
            VALUES(1,'routing','routing { dport(53) -> backup fallback: first }',1,1);
        INSERT INTO groups(id,name,policy,version) VALUES(1,'first','min',1),(2,'backup','fixed',1);
        INSERT INTO group_policy_params(group_id,key,value) VALUES(1,'tolerance','10ms');
        INSERT INTO subscriptions(id,link) VALUES(1,'one');
        WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<300)
            INSERT INTO nodes(id,link,name,address,protocol,subscription_id)
            SELECT i,'socks5://a:111#测试, ' || i,'same','a','socks5',1 FROM seq;
        INSERT INTO group_nodes(group_id,node_id) VALUES(1,299),(2,1);
        INSERT INTO group_subscriptions(group_id,subscription_id,name_filter_regex) VALUES(1,1,NULL);
    ",
    )
    .unwrap();
    db
}

fn compare(db: &Connection, fast: bool) {
    let (plan, resources, header) = RuntimeInputs::read(db).unwrap().render().unwrap();
    let expected = parse_config(&plan.content);
    let typed = sections(&plan.content, header, resources);
    assert_eq!(typed.is_some(), fast);
    if let Some(typed) = typed {
        assert_eq!(&typed, expected.as_ref().unwrap());
    }
    let legacy = expected
        .and_then(|sections| config::schema::build_config(&sections))
        .map_err(|e| e.to_string());
    let actual = RuntimeInputs::read(db)
        .unwrap()
        .prepare_reload()
        .map(|(_, config)| config)
        .map_err(|e| match e {
            RuntimeReloadPrepareError::BuildConfig(message) => message,
            e => panic!("unexpected reload failure: {e:?}"),
        });
    assert_eq!(actual, legacy);
}

#[test]
fn typed_plan_matches_full_parser_and_borrowed_schema() {
    let db = fixture();
    compare(&db, true);
    db.execute("UPDATE nodes SET link=' ' WHERE id=40", [])
        .unwrap();
    db.execute("UPDATE groups SET policy='' WHERE id=2", [])
        .unwrap();
    compare(&db, true);
    db.execute("UPDATE groups SET name='分 组' WHERE id=1", [])
        .unwrap();
    db.execute(
        "UPDATE routings SET routing=?1",
        ["routing { dport(53) -> backup fallback: '分 组' }"],
    )
    .unwrap();
    compare(&db, true);
}

#[test]
fn escaped_and_oversized_inputs_keep_full_parser_diagnostics() {
    let db = fixture();
    for link in [
        r"socks5://a:111#x\y".to_owned(),
        "socks5://a:111#x'y".into(),
        "x".repeat(1024 * 1024 + 1),
    ] {
        db.execute("UPDATE nodes SET link=?1 WHERE id=1", [link])
            .unwrap();
        compare(&db, false);
    }
    db.execute("UPDATE nodes SET link='socks5://a:111' WHERE id=1", [])
        .unwrap();
    db.execute("UPDATE groups SET policy='broken(' WHERE id=2", [])
        .unwrap();
    compare(&db, false);
}

#[test]
fn invalid_group_membership_remains_a_materialization_error() {
    let db = fixture();
    db.execute("UPDATE groups SET policy='fixed' WHERE id=1", [])
        .unwrap();
    // A legacy fixed subscription is invalid even if a single direct member remains.
    assert!(RuntimeInputs::read(&db).unwrap().prepare_reload().is_err());
    db.execute_batch("DELETE FROM group_subscriptions; UPDATE groups SET fixed_issue=NULL WHERE id=1; INSERT INTO group_nodes(group_id,node_id) VALUES(1,2)").unwrap();
    for expected in ["can match only one node", "has no matched nodes"] {
        let err = RuntimeInputs::read(&db)
            .unwrap()
            .prepare_reload()
            .unwrap_err();
        assert!(matches!(err, RuntimeReloadPrepareError::Materialize(s) if s.contains(expected)));
        db.execute_batch("DELETE FROM group_nodes; DELETE FROM group_subscriptions;")
            .unwrap();
    }
}
