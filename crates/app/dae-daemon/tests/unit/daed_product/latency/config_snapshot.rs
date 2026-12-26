use super::super::super::tests::support::FreshProductState;
use super::*;

#[test]
fn selected_state_snapshot_is_read_only_and_revision_bound() {
    let fixture = FreshProductState::new("manual-probe-config-snapshot");
    fixture.seed_selected_resources();
    let snapshot = ManualProbeConfigSnapshot::capture(fixture.state()).unwrap();

    assert!(snapshot.is_current(fixture.state()).unwrap());
    assert_eq!(
        fixture
            .connection()
            .query_row("SELECT COUNT(*) FROM systems", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );

    fixture
        .connection()
        .execute(
            "UPDATE dns SET version = version + 1 WHERE selected = 1",
            [],
        )
        .unwrap();
    assert!(!snapshot.is_current(fixture.state()).unwrap());
}
