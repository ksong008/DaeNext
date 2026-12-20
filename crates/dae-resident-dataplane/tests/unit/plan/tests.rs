pub(super) use super::*;
#[path = "tests/shared.rs"]
mod shared;
use self::shared::*;
#[path = "tests/binding.rs"]
mod binding;
#[path = "tests/exact_shape_fixture_contract.rs"]
mod exact_shape_fixture_contract;
#[path = "tests/fingerprint.rs"]
mod fingerprint;
#[path = "tests/group_selection.rs"]
mod group_selection;
#[path = "tests/http_proxy_application_protocol.rs"]
mod http_proxy_application_protocol;
#[path = "tests/hysteria2_tls.rs"]
mod hysteria2_tls;
#[path = "tests/matrix_blocked.rs"]
mod matrix_blocked;
#[path = "tests/resident_handlers.rs"]
mod resident_handlers;
#[path = "tests/socket_mark.rs"]
mod socket_mark;
#[path = "tests/source_shape_reconciliation.rs"]
mod source_shape_reconciliation;
#[path = "tests/tls_overrides.rs"]
mod tls_overrides;
#[path = "tests/xhttp_compatibility.rs"]
mod xhttp_compatibility;
#[path = "tests/xhttp_official.rs"]
mod xhttp_official;
