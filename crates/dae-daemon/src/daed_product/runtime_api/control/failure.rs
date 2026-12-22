use super::*;

type PolicyId = (u64, u32);

fn demand(message: &str) -> Option<(&str, usize, usize)> {
    let (message, fields) = message.strip_suffix(']')?.rsplit_once(" [LPM demand ")?;
    let (reused, required) = fields.split_once('/')?;
    Some((message, reused.parse().ok()?, required.parse().ok()?))
}

pub(super) fn reload_error(
    status: u16,
    message: &str,
    before: Option<PolicyId>,
    after: Option<(PolicyId, (usize, usize))>,
) -> HttpResponse {
    let demand = demand(message);
    let error = demand.map_or(message, |d| d.0);
    let code = match status {
        422 => "POLICY_LIMIT_EXCEEDED",
        409 if error.starts_with("insufficient LPM slots for atomic routing update ") => {
            "POLICY_SWAP_CONFLICT"
        }
        409 if error.starts_with("runtime reload preparation was superseded by ")
            || error == "runtime apply intent was superseded by stop" =>
        {
            "RELOAD_SUPERSEDED"
        }
        409 => "RELOAD_CONFLICT",
        503 if error.starts_with("resident LPM cleanup pending:") => "POLICY_SLOTS_BUSY",
        503 if error.starts_with("routing update would consume")
            || error.starts_with("resident policy allocation") =>
        {
            "POLICY_MEMORY_BUSY"
        }
        503 if error.starts_with("runtime apply gate busy;") => "RELOAD_BUSY",
        503 => "RELOAD_UNAVAILABLE",
        408 => "RELOAD_CANCELLED",
        400 => "RELOAD_INVALID_CONFIG",
        _ => "RELOAD_FAILED",
    };
    let preserved = before.zip(after).map(|(old, (active, _))| old == active);
    let mut response = HttpResponse::json(
        status,
        json!({
            "error":error,"errorCode":code,"retryable":status==503,
            "capacity":dae_ebpf_support::abi::MAX_LPM_NUM,
            "active_slots":after.map(|(_,counts)|counts.0),
            "quarantined_slots":after.map(|(_,counts)|counts.1),
            "reused_slots":demand.map(|d|d.1),
            "required_new_slots":demand.map(|d|d.2),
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
