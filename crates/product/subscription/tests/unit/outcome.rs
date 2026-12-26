use super::*;
use serde_json::json;

#[test]
fn only_a_fetched_runtime_change_requests_apply() {
    for (report, expected) in [
        (
            json!({"fetched": false, "runtimeInputChanged": false}),
            false,
        ),
        (
            json!({"fetched": false, "runtimeInputChanged": true}),
            false,
        ),
        (
            json!({"fetched": true, "runtimeInputChanged": false}),
            false,
        ),
        (json!({"fetched": true, "runtimeInputChanged": true}), true),
        (json!({}), false),
    ] {
        assert_eq!(
            SubscriptionRefreshOutcome::from_report(&report).requests_runtime_apply(),
            expected,
            "{report}"
        );
    }
}
