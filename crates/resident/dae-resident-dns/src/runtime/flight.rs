use super::*;
use crate::{ResidentDnsFlightPermit, ResidentDnsFlightWaitError};

pub(super) enum Acquired<'a> {
    Leader {
        permit: ResidentDnsFlightPermit<'a>,
        recovered: bool,
    },
    Response {
        response: Vec<u8>,
        recovered: bool,
    },
}

pub(super) async fn acquire<'a>(
    plan: &'a ResidentDnsPlan,
    key: &'a ResidentDnsResponseCacheKey,
    request: &DnsPacketView<'_>,
    context: ProxyDnsRequestContext,
) -> Result<Acquired<'a>, String> {
    let mut recovered = false;
    loop {
        context
            .ensure(ProxyDnsRequestStage::Queued)
            .map_err(|error| error.to_string())?;
        let mut permit = plan.cache.acquire_flight(std::borrow::Cow::Borrowed(key))?;
        if permit.is_leader() {
            // Another leader may have published and left the registry between
            // the initial miss and our admission. Wake any new followers too.
            match request::lookup(plan, key, request, context).await {
                Ok(Some((response, _))) => {
                    plan.cache
                        .activity
                        .recheck_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    permit.publish(Ok(&response))?;
                    return Ok(Acquired::Response {
                        response,
                        recovered,
                    });
                }
                Err(error) => {
                    let _ = permit.publish(Err(&error));
                    return Err(error);
                }
                Ok(None) => {}
            }
            return Ok(Acquired::Leader { permit, recovered });
        }
        match permit.wait_recoverable(context, request.id()).await {
            Ok(mut response) => {
                dae_dns::restore_dns_response_for_request(request, &mut response)
                    .map_err(|error| format!("restore shared DNS response: {error}"))?;
                return Ok(Acquired::Response {
                    response,
                    recovered,
                });
            }
            Err(ResidentDnsFlightWaitError::LeaderTerminated) if !recovered => {
                drop(permit);
                recovered = true;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../tests/unit/runtime/flight.rs"]
mod tests;
