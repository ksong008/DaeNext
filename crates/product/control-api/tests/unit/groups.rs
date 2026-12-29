use super::*;

#[test]
fn acknowledge_only_current_event_without_affecting_runtime_revision() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    ::storage::apply_state_schema(&db).unwrap();
    db.execute_batch("INSERT INTO groups(id,name,policy,version,fixed_follow) VALUES(1,'pin','fixed',8,1);
        INSERT INTO subscriptions(id,link) VALUES(1,'source');
        INSERT INTO nodes(id,name,link,address,protocol,subscription_id) VALUES(1,'HK','demo','192.0.2.1','trojan',1);
        INSERT INTO group_nodes(group_id,node_id,source_subscription_id,stable_identity) VALUES(1,1,1,'v1:fixture');").unwrap();
    let current = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let warning = json!({"changeId":current,"updatedAt":"now","changedFields":["auth"]});
    db.execute(
        "UPDATE group_nodes SET pending_warning=?1",
        [warning.to_string()],
    )
    .unwrap();
    let before = ::subscription::get_group_value_with_conn(&db, 1)
        .unwrap()
        .unwrap();
    assert_eq!(before["pendingWarning"], warning);
    assert!(!clear_fixed_warning(&db, 1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap());
    assert_eq!(
        ::subscription::get_group_value_with_conn(&db, 1)
            .unwrap()
            .unwrap(),
        before
    );
    assert!(clear_fixed_warning(&db, 1, current).unwrap());
    let mut expected = before;
    expected["pendingWarning"] = Value::Null;
    assert_eq!(
        ::subscription::get_group_value_with_conn(&db, 1)
            .unwrap()
            .unwrap(),
        expected
    );
    assert!(!clear_fixed_warning(&db, 1, current).unwrap());
    let identity: String = db
        .query_row("SELECT stable_identity FROM group_nodes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(identity, "v1:fixture");
}
