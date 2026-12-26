use super::*;

#[test]
fn group_selection_event_is_initially_emitted_and_then_only_on_change() {
    let mut tracker = RuntimeGroupSelectionEventTracker::default();
    let initial = BTreeMap::from([(
        "proxy".to_owned(),
        json!({
            "selectedNodeTag": "node-a",
            "selectedLatencyMs": 40,
            "aliveCandidateCount": 2,
        }),
    )]);

    let first = tracker.observe(initial.clone()).unwrap();
    assert!(
        first["generation"]
            .as_str()
            .is_some_and(|value| value.starts_with("sha256:"))
    );
    assert_eq!(first.as_object().map(serde_json::Map::len), Some(1));
    assert!(tracker.observe(initial.clone()).is_none());

    let changed = BTreeMap::from([(
        "proxy".to_owned(),
        json!({
            "selectedNodeTag": "node-b",
            "selectedLatencyMs": 20,
            "aliveCandidateCount": 2,
        }),
    )]);
    let second = tracker.observe(changed).unwrap();
    assert_ne!(second["generation"], first["generation"]);
    assert!(tracker.observe(initial).is_some());
}

#[test]
fn group_selection_generation_is_stable_for_group_map_order() {
    let first = BTreeMap::from([
        ("alpha".to_owned(), json!({"selectedNodeTag": "node-a"})),
        ("beta".to_owned(), json!({"selectedNodeTag": "node-b"})),
    ]);
    let mut second = BTreeMap::new();
    second.insert("beta".to_owned(), json!({"selectedNodeTag": "node-b"}));
    second.insert("alpha".to_owned(), json!({"selectedNodeTag": "node-a"}));

    assert_eq!(
        group_selection_generation(&first),
        group_selection_generation(&second)
    );
}
