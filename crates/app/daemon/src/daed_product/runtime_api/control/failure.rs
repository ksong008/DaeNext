use super::{CoordinatedRuntimeReloadError, HttpResponse, json};
use ::support::abi::MAX_LPM_NUM;

type PolicyId = (u64, u32);

pub(super) fn reload_error(
    failure: &CoordinatedRuntimeReloadError,
    before: Option<PolicyId>,
    after: Option<(PolicyId, (usize, usize))>,
    reconciliation_required: bool,
) -> HttpResponse {
    let (status, code) = failure.classification();
    let demand = failure.demand();
    let preserved = if reconciliation_required {
        None
    } else {
        before.zip(after).map(|(old, (active, _))| old == active)
    };
    let mut response = HttpResponse::json(
        status,
        json!({
            "error":failure.to_string(),"reconciliationRequired":reconciliation_required,"errorCode":code,"retryable":status==503,
            "capacity":MAX_LPM_NUM,
            "active_slots":after.map(|(_,counts)|counts.0),
            "quarantined_slots":after.map(|(_,counts)|counts.1),
            "reused_slots":demand.map(|d|d.0),
            "required_new_slots":demand.map(|d|d.1),
            "active_policy_preserved":preserved
        }),
    );
    if status == 503 {
        response
            .extra_headers
            .push(("Retry-After".to_owned(), "1".to_owned()));
    }
    response
}

#[cfg(test)]
#[path = "../../../../tests/unit/daed_product/runtime_api/control/failure.rs"]
mod tests;
