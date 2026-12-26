use super::*;

#[test]
fn unordered_duplicates_use_last_value_and_never_delete_before_update() {
    let calls = std::cell::RefCell::new(Vec::new());
    let report = apply_runtime_map_update_diff(
        [(3, 9), (1, 4), (2, 1), (2, 2), (5, 3)],
        [(4, 6), (2, 2), (3, 7), (4, 8)],
        |&k, &v| {
            calls.borrow_mut().push((k, Some(v)));
            Ok(())
        },
        |&k| {
            calls.borrow_mut().push((k, None));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(report.entries_unchanged, 1);
    assert_eq!(
        calls.into_inner(),
        [(3, Some(7)), (4, Some(8)), (1, None), (5, None)]
    );
}
