use super::*;

#[test]
fn batch_list_matches_single_group_reads_in_open_transaction() {
    let mut conn = Connection::open_in_memory().unwrap();
    storage::apply_state_schema(&conn).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute_batch("
        INSERT INTO groups(id,name,policy) VALUES (8,'empty','fixed'), (2,'both','random'),(5,'shared','min');
        INSERT INTO group_policy_params(group_id,key,value) VALUES (5,'tolerance','5ms');
        INSERT INTO subscriptions(id,link,tag) VALUES (1,'one','first'),(3,'two',NULL);
        INSERT INTO nodes(id,name,link,address,protocol,subscription_id) VALUES
            (4,'A','four','a','socks5',1),(3,'%42','three','b','socks5',1),(2,'B','two','c','socks5',3);
        INSERT INTO group_nodes(group_id,node_id) VALUES (2,4),(2,2);
        INSERT INTO group_subscriptions(group_id,subscription_id,name_filter_regex) VALUES (2,3,NULL),(2,1,'^B$'),(5,1,NULL);
    ").unwrap();
    let expected = [2, 5, 8].map(|id| get_group_value_with_conn(&tx, id).unwrap().unwrap());
    let list = list_groups_value_with_connection(&tx).unwrap();
    assert_eq!(list, json!({"items":expected}));
    assert_eq!(list["items"][0]["subscriptions"][0]["matchedCount"], 1);
    tx.execute("UPDATE group_subscriptions SET name_filter_regex = '['", [])
        .unwrap();
    assert_eq!(
        list_groups_value_with_connection(&tx).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    tx.rollback().unwrap();
    assert_eq!(
        list_groups_value_with_connection(&conn).unwrap(),
        json!({"items":[]})
    );
}
