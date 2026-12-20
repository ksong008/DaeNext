use super::*;

#[test]
fn production_name_blocker_can_be_deferred_without_hiding_other_failures() {
    let checks = vec![
        json!({
            "name": PRODUCTION_NAMES_FREE_CHECK,
            "status": "fail",
            "blocker": "names are in use",
        }),
        json!({
            "name": "resident-cgroup-preflight",
            "status": "fail",
            "blocker": "cgroup conflict",
        }),
    ];

    assert!(production_names_check_failed(&checks));
    assert_eq!(
        preflight_blockers(&checks, false),
        ["cgroup conflict".to_owned()]
    );
    assert_eq!(
        preflight_blockers(&checks, true),
        ["names are in use".to_owned(), "cgroup conflict".to_owned()]
    );
    assert_eq!(
        preflight_nonexclusive_blockers(&checks),
        ["cgroup conflict".to_owned()]
    );
}

#[test]
fn candidate_preflight_defers_only_exclusive_owner_checks() {
    let checks = vec![
        json!({
            "name": PRODUCTION_NAMES_FREE_CHECK,
            "status": "fail",
            "blocker": "names are in use",
        }),
        json!({
            "name": TPROXY_PORT_FREE_CHECK,
            "status": "fail",
            "blocker": "port is in use",
        }),
        json!({
            "name": "tool-ip-available",
            "status": "fail",
            "blocker": "required host tool is missing",
        }),
    ];
    assert_eq!(
        preflight_nonexclusive_blockers(&checks),
        ["required host tool is missing".to_owned()]
    );
}
