use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use super::candidate_error::{SocketAddressResolutionError, SocketCandidateAttemptError};

pub(super) const SOCKET_CANDIDATE_ERROR_DETAIL_LIMIT: usize = 8;

pub async fn resolve_socket_addr_candidates(
    authority: &str,
    timeout: Duration,
    context: &str,
) -> Result<Vec<SocketAddr>, SocketAddressResolutionError> {
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host(authority))
        .await
        .map_err(|_| SocketAddressResolutionError::timed_out(context, authority))?
        .map_err(|err| SocketAddressResolutionError::resolve(context, authority, err))?;
    let candidates = unique_socket_addr_candidates(resolved);
    if candidates.is_empty() {
        return Err(SocketAddressResolutionError::no_address(context, authority));
    }
    Ok(candidates)
}

pub async fn try_socket_addr_candidates<T, F, Fut, E>(
    candidates: &[SocketAddr],
    context: &str,
    mut attempt: F,
) -> Result<(SocketAddr, T), SocketCandidateAttemptError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: fmt::Display,
{
    if candidates.is_empty() {
        return Err(SocketCandidateAttemptError::empty(context));
    }
    let mut failures =
        Vec::with_capacity(candidates.len().min(SOCKET_CANDIDATE_ERROR_DETAIL_LIMIT));
    for &candidate in candidates {
        match attempt(candidate).await {
            Ok(value) => return Ok((candidate, value)),
            Err(err) if failures.len() < SOCKET_CANDIDATE_ERROR_DETAIL_LIMIT => {
                failures.push((candidate, err.to_string()));
            }
            Err(_) => {}
        }
    }
    Err(SocketCandidateAttemptError::all_failed(
        context,
        candidates.len(),
        failures,
    ))
}

fn unique_socket_addr_candidates(
    candidates: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    let mut unique = Vec::new();
    for candidate in candidates {
        if !unique.contains(&candidate) {
            unique.push(candidate);
        }
    }
    unique
}

#[cfg(test)]
#[path = "../../tests/unit/resolver/candidates/tests.rs"]
mod tests;
