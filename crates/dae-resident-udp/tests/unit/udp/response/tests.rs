use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::fixed_target::UdpSessionFixedTarget;
use super::*;

fn target(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)), port)
}

fn token(value: &[u8]) -> UdpResponseIdentityToken {
    UdpResponseIdentityToken::from_protocol_identity(b"fixture-protocol", value).unwrap()
}

fn compatibility(source: SocketAddr) -> UdpFixedTargetExpectation {
    UdpFixedTargetExpectation::compatibility(source)
}

#[test]
fn fixed_target_source_and_protocol_identity_must_both_match() {
    let expected_target = target(1, 443);
    let expected_identity = token(b"expected-session");
    let expectation =
        UdpFixedTargetExpectation::with_protocol_identity(expected_target, expected_identity);
    let response = UdpExchangeResult::new(vec![1, 2, 3], "fixture")
        .with_decoded_response_identity(Some(expected_target), Some(expected_identity));
    assert_eq!(
        response.validate_fixed_target(expectation),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn wrong_or_missing_wire_source_is_dropped() {
    let expected_target = target(1, 443);
    for (wire_source, reason) in [
        (None, UdpResponseDropReason::MissingWireSource),
        (
            Some(target(2, 443)),
            UdpResponseDropReason::UnexpectedWireSource,
        ),
    ] {
        let validation = UdpResponseIdentityEvidence::Decoded {
            wire_source,
            observed_identity: None,
        }
        .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(expected_target));
        assert_eq!(validation, UdpFixedTargetValidation::Dropped(reason));
        assert!(!validation.should_forward());
    }
}

#[test]
fn ipv4_mapped_wire_sources_match_the_equivalent_ipv4_target() {
    let ipv4 = target(1, 443);
    let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
    for (wire_source, expected_target) in [(mapped, ipv4), (ipv4, mapped)] {
        assert_eq!(
            UdpResponseIdentityEvidence::Decoded {
                wire_source: Some(wire_source),
                observed_identity: None,
            }
            .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(expected_target)),
            UdpFixedTargetValidation::Validated
        );
    }

    let different_port: SocketAddr = "[::ffff:192.0.2.1]:444".parse().unwrap();
    assert_eq!(
        UdpResponseIdentityEvidence::Decoded {
            wire_source: Some(different_port),
            observed_identity: None,
        }
        .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(ipv4)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

#[test]
fn native_ipv6_sources_do_not_alias_ipv4_targets() {
    let ipv4 = target(1, 443);
    let ipv6: SocketAddr = "[2001:db8::c000:201]:443".parse().unwrap();
    assert_eq!(
        UdpResponseIdentityEvidence::Decoded {
            wire_source: Some(ipv6),
            observed_identity: None,
        }
        .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(ipv4)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

#[test]
fn missing_or_cross_session_identity_is_dropped() {
    let expected_target = target(1, 443);
    let expected_identity = token(b"expected-session");
    let expectation =
        UdpFixedTargetExpectation::with_protocol_identity(expected_target, expected_identity);
    for (observed_identity, reason) in [
        (None, UdpResponseDropReason::MissingProtocolIdentity),
        (
            Some(token(b"different-session")),
            UdpResponseDropReason::UnexpectedProtocolIdentity,
        ),
    ] {
        assert_eq!(
            UdpResponseIdentityEvidence::Decoded {
                wire_source: Some(expected_target),
                observed_identity,
            }
            .validate_fixed_target(expectation),
            UdpFixedTargetValidation::Dropped(reason)
        );
    }
}

#[test]
fn observed_identity_without_an_expected_session_contract_is_dropped() {
    let expected_target = target(1, 443);
    assert_eq!(
        UdpResponseIdentityEvidence::Decoded {
            wire_source: Some(expected_target),
            observed_identity: Some(token(b"unexpected-session")),
        }
        .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(expected_target)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedProtocolIdentity)
    );
}

#[test]
fn protocol_decoder_rejections_remain_typed() {
    let expected_target = target(1, 443);
    for reason in [
        UdpResponseDropReason::LateResponse,
        UdpResponseDropReason::MalformedIdentity,
        UdpResponseDropReason::CrossSessionIdentity,
    ] {
        let validation = UdpExchangeResult::new(vec![1, 2, 3], "fixture")
            .with_rejected_response_identity(reason)
            .validate_fixed_target(compatibility(expected_target));
        assert_eq!(validation.drop_reason(), Some(reason));
        assert!(!validation.should_forward());
    }
}

#[test]
fn compatibility_state_is_visible_without_changing_transparent_reply_source() {
    let expected_target = target(1, 443);
    let validation = UdpResponseIdentityEvidence::CompatibilityUnverified
        .validate_fixed_target(compatibility(expected_target));
    assert_eq!(
        validation,
        UdpFixedTargetValidation::CompatibilityUnverified
    );
    assert!(validation.should_forward());
    assert_eq!(validation.label(), "compatibility-unverified");
}

#[test]
fn fixed_target_adapter_moves_the_existing_payload_without_copying() {
    let expected_target = target(1, 443);
    let payload = vec![0x5a; 1500];
    let original_ptr = payload.as_ptr();
    let mut response = UdpExchangeResult::new(payload, "fixture");

    let accepted = response.take_fixed_target_payload(compatibility(expected_target));
    assert_eq!(
        accepted.validation(),
        UdpFixedTargetValidation::CompatibilityUnverified
    );
    let payload = accepted.into_payload().unwrap();
    assert_eq!(payload.as_ptr(), original_ptr);
    assert_eq!(payload.len(), 1500);
    assert!(response.payload_for_test().is_empty());
}

#[test]
fn response_owned_expectation_preserves_compatibility_and_verified_modes() {
    let expected_target = target(1, 443);
    let expected_identity =
        UdpResponseIdentityToken::from_protocol_identity(b"fixture", b"session-a").unwrap();

    let compatibility = UdpExchangeResult::new(vec![1], "fixture");
    assert_eq!(
        compatibility
            .validate_fixed_target(compatibility.fixed_target_expectation(expected_target)),
        UdpFixedTargetValidation::CompatibilityUnverified
    );

    let verified = UdpExchangeResult::new(vec![1], "fixture")
        .with_session_bound_response_identity(expected_target, Some(expected_identity));
    assert_eq!(
        verified.validate_fixed_target(verified.fixed_target_expectation(expected_target)),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn session_bound_source_uses_the_same_fixed_target_gate() {
    let expected_target = target(1, 443);
    let other_target = target(2, 443);
    let response = UdpExchangeResult::new(vec![1], "fixture")
        .with_session_bound_response_identity(other_target, None);
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(expected_target)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

#[test]
fn prevalidated_session_identity_does_not_require_expected_identity_from_the_consumer() {
    let expected_target = target(1, 443);
    let response = UdpExchangeResult::new(vec![1], "fixture")
        .with_session_bound_response_identity(expected_target, Some(token(b"session-a")));
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(expected_target)),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn session_fixed_target_is_idempotent_and_rejects_retargeting() {
    let first = target(1, 443);
    let second = target(2, 443);
    let mut binding = UdpSessionFixedTarget::default();
    binding.bind(first, "fixture session").unwrap();
    binding.bind(first, "fixture session").unwrap();
    assert!(binding.bind(second, "fixture session").is_err());
    assert_eq!(binding.source(), Some(first));
    binding.clear();
    assert_eq!(binding.source(), None);
}

#[test]
fn session_fixed_target_accepts_an_equivalent_ipv4_mapped_target() {
    let ipv4 = target(1, 443);
    let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
    let different_port: SocketAddr = "[::ffff:192.0.2.1]:444".parse().unwrap();
    let mut binding = UdpSessionFixedTarget::default();
    binding.bind(ipv4, "fixture session").unwrap();
    binding.bind(mapped, "fixture session").unwrap();
    assert!(binding.bind(different_port, "fixture session").is_err());
    assert_eq!(binding.source(), Some(ipv4));
}

#[test]
fn session_fixed_target_decorates_the_response_envelope() {
    let expected = target(1, 443);
    let mut binding = UdpSessionFixedTarget::default();
    binding.bind(expected, "fixture session").unwrap();
    let response = UdpExchangeResult::new(vec![1], "fixture").with_session_fixed_target(binding);
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(expected)),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn rejected_fixed_target_payload_is_consumed_before_forwarding() {
    let expected_target = target(1, 443);
    let mut response = UdpExchangeResult::new(vec![0x33; 4096], "fixture")
        .with_decoded_response_identity(Some(target(2, 443)), None);

    let rejected = response
        .take_fixed_target_payload(UdpFixedTargetExpectation::decoded_source(expected_target));
    assert_eq!(rejected.payload_len(), 4096);
    assert_eq!(
        rejected.validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
    assert_eq!(
        rejected.into_payload(),
        Err(UdpResponseDropReason::UnexpectedWireSource)
    );
    assert!(response.payload_for_test().is_empty());
}

#[test]
fn opaque_identity_debug_output_does_not_expose_wire_identity() {
    let wire_identity = b"private-session-material";
    let rendered = format!("{:?}", token(wire_identity));
    assert!(!rendered.contains(std::str::from_utf8(wire_identity).unwrap()));
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn producer_identity_api_does_not_accept_expected_identity() {
    assert!(
        !include_str!("../../../../src/udp/response/envelope.rs").contains("expected_identity")
    );
}

#[test]
fn decoded_expectations_reject_compatibility_evidence() {
    let expected_target = target(1, 443);
    assert_eq!(
        UdpResponseIdentityEvidence::CompatibilityUnverified
            .validate_fixed_target(UdpFixedTargetExpectation::decoded_source(expected_target)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::MissingWireSource)
    );
    assert_eq!(
        UdpResponseIdentityEvidence::CompatibilityUnverified.validate_fixed_target(
            UdpFixedTargetExpectation::with_protocol_identity(
                expected_target,
                token(b"expected-session"),
            ),
        ),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::MissingProtocolIdentity)
    );
}

#[test]
fn compatibility_expectation_rejects_decoded_evidence() {
    let expected_target = target(1, 443);
    assert_eq!(
        UdpResponseIdentityEvidence::Decoded {
            wire_source: Some(expected_target),
            observed_identity: None,
        }
        .validate_fixed_target(compatibility(expected_target)),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedIdentityEvidence)
    );
}
