use super::*;
use crate::tcp_route_dial::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT};

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

#[test]
fn tcp_handoff_uses_sniffed_domain_only_through_dial_mode_and_keeps_outbound_adapter_boundary() {
    let mut state = ActiveHandoffState::default();
    let key = ActiveHandoffKey {
        l4: ActiveL4::Tcp,
        source: addr("192.0.2.10:50123"),
        destination: addr("198.51.100.20:443"),
    };
    let decision = state
        .apply_tcp(ActiveTcpHandoffInput {
            key,
            dial_mode: TcpDialMode::DomainPlusPlus,
            initial_outbound: 2,
            sniffed_domain: Some("example.com".to_owned()),
            domain_is_real: true,
            initial_mark: 0,
            so_mark_from_dae: 1234,
            mptcp: true,
            route_rules: vec![RouteRule {
                kind: "Fallback".to_owned(),
                outbound: OUTBOUND_DIRECT,
                mark: 4321,
                must: false,
                matched: true,
            }],
        })
        .unwrap();
    let ActiveHandoffDecision::Tcp {
        sniff_used,
        plan,
        requires_outbound_adapter,
        ..
    } = decision
    else {
        panic!("expected TCP handoff decision")
    };
    assert!(sniff_used);
    assert!(requires_outbound_adapter);
    assert_eq!(plan.first_choose.dial_target, "example.com:443");
    assert!(plan.first_choose.should_reroute);
    assert_eq!(plan.final_outbound, OUTBOUND_DIRECT);
    assert_eq!(plan.final_mark, 4321);
    assert!(plan.userspace_route_executed);
}

#[test]
fn udp_handoff_records_sniffed_domain_without_protocol_specific_outbound_logic() {
    let mut state = ActiveHandoffState::default();
    let key = ActiveHandoffKey {
        l4: ActiveL4::Udp,
        source: addr("192.0.2.10:50123"),
        destination: addr("198.51.100.53:443"),
    };
    let decision = state
        .apply_udp(ActiveUdpHandoffInput {
            key,
            outbound: OUTBOUND_CONTROL_PLANE_ROUTING,
            sniffed_domain: Some("video.example".to_owned()),
            mark: 0,
            must: false,
        })
        .unwrap();
    assert_eq!(state.len(), 1);
    let ActiveHandoffDecision::Udp {
        outbound,
        sniff_used,
        requires_outbound_adapter,
        ..
    } = decision
    else {
        panic!("expected UDP handoff decision")
    };
    assert_eq!(outbound, OUTBOUND_CONTROL_PLANE_ROUTING);
    assert!(sniff_used);
    assert!(requires_outbound_adapter);
    assert!(state.remove(&key).is_some());
    assert!(state.is_empty());
}

#[test]
fn tcp_handoff_keeps_ip_mode_when_sniffed_domain_is_absent() {
    let mut state = ActiveHandoffState::default();
    let key = ActiveHandoffKey {
        l4: ActiveL4::Tcp,
        source: addr("192.0.2.10:50123"),
        destination: addr("198.51.100.20:443"),
    };
    let decision = state
        .apply_tcp(ActiveTcpHandoffInput {
            key,
            dial_mode: TcpDialMode::Domain,
            initial_outbound: OUTBOUND_BLOCK,
            sniffed_domain: None,
            domain_is_real: false,
            initial_mark: 0,
            so_mark_from_dae: 1234,
            mptcp: false,
            route_rules: Vec::new(),
        })
        .unwrap();
    let ActiveHandoffDecision::Tcp {
        sniff_used, plan, ..
    } = decision
    else {
        panic!("expected TCP handoff decision")
    };
    assert!(!sniff_used);
    assert_eq!(plan.final_dial_target, "198.51.100.20:443");
    assert_eq!(plan.final_mark, 1234);
    assert!(!plan.userspace_route_executed);
}

#[test]
fn l4_mismatch_returns_error_without_recording_a_decision() {
    let mut state = ActiveHandoffState::default();
    let key = ActiveHandoffKey {
        l4: ActiveL4::Udp,
        source: addr("192.0.2.10:50123"),
        destination: addr("198.51.100.20:443"),
    };
    let error = state
        .apply_tcp(ActiveTcpHandoffInput {
            key,
            dial_mode: TcpDialMode::Ip,
            initial_outbound: OUTBOUND_DIRECT,
            sniffed_domain: None,
            domain_is_real: false,
            initial_mark: 0,
            so_mark_from_dae: 0,
            mptcp: false,
            route_rules: Vec::new(),
        })
        .unwrap_err();
    assert_eq!(error.expected, ActiveL4::Tcp);
    assert_eq!(error.actual, ActiveL4::Udp);
    assert!(state.is_empty());
}
