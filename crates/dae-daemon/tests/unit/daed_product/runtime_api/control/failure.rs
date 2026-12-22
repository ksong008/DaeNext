use super::*;
use dae_product_control::runtime::{
    CoordinatedRuntimeReloadError as Failure, RuntimeReloadPrepareError as Prepare,
};

#[test]
fn policy_status_and_counters_survive_reload_failures() {
    for (message, status, code) in [
        (
            "runtime apply gate busy; intent rejected after 5s",
            503,
            "RELOAD_BUSY",
        ),
        (
            "runtime apply intent was superseded by stop",
            409,
            "RELOAD_SUPERSEDED",
        ),
        (
            "resident routing_map match set overflow: 1025 > 1024",
            422,
            "POLICY_LIMIT_EXCEEDED",
        ),
        (
            "insufficient LPM slots for atomic routing update (capacity 2, union 3)",
            409,
            "POLICY_SWAP_CONFLICT",
        ),
        (
            "resident LPM cleanup pending: 10 unavailable slots",
            503,
            "POLICY_SLOTS_BUSY",
        ),
        (
            "routing update would consume over half of remaining memory (estimated 9, available 10)",
            503,
            "POLICY_MEMORY_BUSY",
        ),
        (
            "runtime reload preparation was superseded by stop",
            409,
            "RELOAD_SUPERSEDED",
        ),
        (
            "select routing generation 2: operation not permitted",
            500,
            "RELOAD_FAILED",
        ),
    ] {
        let err = if status == 422 {
            Failure::Prepare(Prepare::Preflight(message.to_owned()))
        } else if message.starts_with("runtime ") {
            Failure::Apply(message.into())
        } else {
            Failure::Apply(format!("{message} [LPM demand 1/2]"))
        };
        let r = reload_error(
            err.http_status(),
            &err.to_string(),
            Some((1, 2)),
            Some(((1, 2), (5, 10))),
        );
        assert_eq!(r.status, status);
        let json: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(json["errorCode"], code);
        assert_eq!(json["error"], message);
        assert_eq!(json["active_slots"], 5);
        assert_eq!(json["quarantined_slots"], 10);
        assert_eq!(json["active_policy_preserved"], true);
        assert_eq!(json["retryable"], status == 503);
        assert_eq!(
            r.extra_headers
                .contains(&("Retry-After".into(), "1".into())),
            status == 503
        );
        if status == 422 || message.starts_with("runtime ") {
            assert!(json["required_new_slots"].is_null())
        } else {
            assert_eq!(json["required_new_slots"], 2);
            assert_eq!(json["reused_slots"], 1);
        }
    }
    for (current, expected) in [(None, Value::Null), (Some(((2, 1), (0, 0))), json!(false))] {
        let r = reload_error(500, "failed", Some((1, 1)), current);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["active_policy_preserved"], expected);
    }
}
