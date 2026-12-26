use super::*;

#[test]
fn group_selection_event_is_initially_emitted_and_then_only_on_change() {
    let first = GroupFrame::sample(None, 1, [0x12; 32]);
    let same = GroupFrame::sample(Some(&first), 2, [0x12; 32]);
    assert!(Arc::ptr_eq(&first.bytes, &same.bytes));
    assert_eq!(same.version, 1);
    let changed = GroupFrame::sample(Some(&same), 3, [0x22; 32]);
    assert_ne!(changed.bytes, first.bytes);
    assert_eq!(changed.version, 3);
    let back = GroupFrame::sample(Some(&changed), 4, [0x12; 32]);
    assert_eq!(back.bytes, first.bytes);
    assert_eq!(back.version, 4);
    let frame = std::str::from_utf8(&first.bytes).unwrap();
    let data = frame
        .strip_prefix("event: runtime.group-selection\ndata: ")
        .unwrap()
        .strip_suffix("\n\n")
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(data).unwrap(),
        json!({"generation":format!("sha256:{}","12".repeat(32))})
    );
}
