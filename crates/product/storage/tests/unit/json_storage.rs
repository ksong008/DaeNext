use super::*;

#[test]
fn json_storage_round_trips_nested_values() {
    let mut storage = r#"{"profile":{"name":"old"},"keep":true}"#.to_owned();
    let paths = vec!["profile.name".to_owned(), "profile.id".to_owned()];
    let values = vec!["new".to_owned(), "42".to_owned()];

    assert_eq!(set_json_storage(&mut storage, &paths, &values), Ok(2));
    assert_eq!(
        query_json_storage(&storage, &paths),
        vec!["new".to_owned(), "42".to_owned()]
    );
    assert_eq!(
        remove_json_storage(&mut storage, &[paths[0].clone()]),
        Ok(1)
    );
    assert_eq!(
        query_json_storage(&storage, &[paths[0].clone()]),
        vec![String::new()]
    );
    assert_eq!(query_json_storage(&storage, &[]), vec![storage]);
}

#[test]
fn json_storage_rejects_empty_paths() {
    let mut root = json!({});
    assert!(set_value_at_path(&mut root, "", json!(true)).is_err());
    assert!(delete_value_at_path(&mut root, "").is_err());
}
