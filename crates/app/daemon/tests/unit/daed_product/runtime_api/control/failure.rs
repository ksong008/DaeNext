use super::super::Value;
use super::*;
use control_api::runtime::{
    CoordinatedRuntimeReloadError as Failure, ReloadGateError as Gate,
    RuntimeReloadPrepareError as Prepare,
};
use dataplane::facade::{PolicyError, PolicyErrorKind as Kind};

#[test]
fn policy_status_and_counters_survive_reload_failures() {
    for (kind, status, code) in [
        (Kind::Limit, 422, "POLICY_LIMIT_EXCEEDED"),
        (Kind::SwapConflict, 409, "POLICY_SWAP_CONFLICT"),
        (Kind::SlotsBusy, 503, "POLICY_SLOTS_BUSY"),
        (Kind::MemoryBusy, 503, "POLICY_MEMORY_BUSY"),
        (Kind::Other, 500, "RELOAD_FAILED"),
        (Kind::Reconciliation, 500, "RELOAD_RECONCILIATION_REQUIRED"),
    ] {
        for message in [
            "发布失败",
            "resident LPM cleanup pending: fake [LPM demand 5/9]",
        ] {
            let mut err = PolicyError::new(kind, message);
            err.demand = Some((1, 2));
            let failure = if kind == Kind::Limit {
                Failure::Prepare(Prepare::Policy(err))
            } else {
                Failure::Policy(err)
            };
            let reconcile = kind == Kind::Reconciliation;
            let r = reload_error(&failure, Some((1, 2)), Some(((1, 2), (5, 10))), reconcile);
            assert_eq!(r.status, status);
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["errorCode"], code);
            assert_eq!(body["error"], message);
            assert_eq!(body["active_slots"], 5);
            assert_eq!(body["quarantined_slots"], 10);
            assert_eq!(
                body["active_policy_preserved"],
                json!((!reconcile).then_some(true))
            );
            assert_eq!(body["reconciliationRequired"], reconcile);
            assert_eq!(body["retryable"], status == 503);
            assert_eq!(
                r.extra_headers
                    .contains(&("Retry-After".into(), "1".into())),
                status == 503
            );
            assert_eq!(body["required_new_slots"], 2);
            assert_eq!(body["reused_slots"], 1);
        }
    }
}

#[test]
fn gate_codes_are_independent_of_text_and_unknown_policy_is_not_preserved() {
    for (error, status, code) in [
        (Gate::Busy("繁忙".into()), 503, "RELOAD_BUSY"),
        (Gate::Superseded("已取代"), 409, "RELOAD_SUPERSEDED"),
        (Gate::Cancelled, 408, "RELOAD_CANCELLED"),
    ] {
        let r = reload_error(&Failure::Gate(error), None, None, false);
        assert_eq!(r.status, status);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["errorCode"], code);
        assert_eq!(body["retryable"], status == 503);
        assert!(body["active_policy_preserved"].is_null());
    }
    let r = reload_error(
        &Failure::Apply("resident LPM cleanup pending: [LPM demand 1/2]".into()),
        Some((1, 1)),
        Some(((2, 1), (0, 0))),
        false,
    );
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["active_policy_preserved"], false);
    assert_eq!(r.status, 500);
    assert!(body["reused_slots"].is_null());
}
