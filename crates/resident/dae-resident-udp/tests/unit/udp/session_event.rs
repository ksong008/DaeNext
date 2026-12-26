use super::*;

#[test]
fn direct_event_fields_and_identity_match_legacy_values() {
    let key = UdpDirectSessionKey::new(
        "127.0.0.1:11111".parse().unwrap(),
        "[::1]:22222".parse().unwrap(),
        91,
    );
    let start = Box::new(SessionEvent {
        identity: Identity::Direct(key.clone()),
        end: None,
    });
    assert_eq!(
        start.into_value(),
        json!({"event":ResidentEventKind::UdpSessionStarted.name(),"packetSession":key.to_value()})
    );
    let finish = Box::new(SessionEvent {
        identity: Identity::Direct(key.clone()),
        end: Some(End {
            reason: "idle-timeout".into(),
            packets: 79,
            queued_dropped: 2,
        }),
    });
    assert_eq!(
        finish.into_value(),
        json!({"event":ResidentEventKind::UdpSessionStopped.name(),"reason":"idle-timeout","packet_count":79,"queued_dropped":2,"packetSession":key.to_value()})
    );
}

#[test]
fn proxy_events_keep_dispatch_lane_and_redacted_identity() {
    let proxy = crate::udp::tests::test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: "user".into(),
        password: "private-password".into(),
    });
    let key = UdpSessionKey::with_dispatch_lane(
        &proxy,
        "127.0.0.1:33333".parse().unwrap(),
        "127.0.0.1:53".parse().unwrap(),
        7,
    );
    let expected = key.to_value();
    let start = Box::new(SessionEvent {
        identity: Identity::Proxy(key.clone()),
        end: None,
    });
    assert_eq!(
        start.into_value(),
        json!({"event":ResidentEventKind::UdpSessionStarted.name(),"packetSession":expected})
    );
    let end = Box::new(SessionEvent {
        identity: Identity::Proxy(key),
        end: Some(End {
            reason: "generation-stop".into(),
            packets: 42,
            queued_dropped: 3,
        }),
    });
    let actual = end.into_value();
    assert_eq!(
        actual,
        json!({"event":ResidentEventKind::UdpSessionStopped.name(),"reason":"generation-stop","packet_count":42,"queued_dropped":3,"packetSession":expected})
    );
    assert!(!actual.to_string().contains("private-password"));
}
