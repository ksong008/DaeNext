#[cfg(test)]
pub(super) use super::*;
#[cfg(test)]
#[path = "tests/shared.rs"]
mod shared;
#[cfg(test)]
use self::shared::*;
#[cfg(test)]
#[path = "tests/binding.rs"]
mod binding;
#[cfg(test)]
#[path = "tests/exact_shape_fixture_contract.rs"]
mod exact_shape_fixture_contract;
#[cfg(test)]
#[path = "tests/fingerprint.rs"]
mod fingerprint;
#[cfg(test)]
#[path = "tests/group_selection.rs"]
mod group_selection;
#[cfg(test)]
#[path = "tests/http_proxy_application_protocol.rs"]
mod http_proxy_application_protocol;
#[cfg(test)]
#[path = "tests/hysteria2_tls.rs"]
mod hysteria2_tls;
#[cfg(test)]
#[path = "tests/matrix_blocked.rs"]
mod matrix_blocked;
#[cfg(test)]
#[path = "tests/resident_handlers.rs"]
mod resident_handlers;
#[cfg(test)]
#[path = "tests/socket_mark.rs"]
mod socket_mark;
#[cfg(test)]
#[path = "tests/source_shape_reconciliation.rs"]
mod source_shape_reconciliation;
#[cfg(test)]
#[path = "tests/tls_overrides.rs"]
mod tls_overrides;
#[cfg(test)]
#[path = "tests/xhttp_compatibility.rs"]
mod xhttp_compatibility;
#[cfg(test)]
#[path = "tests/xhttp_official.rs"]
mod xhttp_official;
