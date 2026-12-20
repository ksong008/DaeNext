use super::*;

const UDP_SESSION_OWNERSHIP_MANAGER_OWNED: &str = "manager-owned";
const UDP_SESSION_OWNERSHIP_INDEPENDENT_DATAGRAM: &str = "independent-datagram";

#[test]
fn udp_exchange_result_uses_structured_session_execution_fields() {
    let mut event = json!({
        "packetSession": {
            "schemaVersion": 1,
            "manager": "resident-udp-session-manager",
            "packetSemantics": "dns",
        },
    });
    let result = UdpExchangeResult::new(Vec::new(), "resident-dns-udp")
        .with_session_executor("tokio-dns-datagram")
        .with_underlay_reuse("not-required-independent-datagram");
    result.append_execution_fields(&mut event, "resident-dns", "resident-graph:test");
    result.append_session_fields(&mut event);

    assert_eq!(event["packetSession"]["schemaVersion"], 1);
    assert_eq!(
        event["packetSession"]["manager"],
        "resident-udp-session-manager"
    );
    assert_eq!(event["packetSession"]["packetSemantics"], "dns");
    assert_eq!(event["executionDescriptor"]["schemaVersion"], 1);
    assert!(
        event["executionDescriptor"]["executor"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(
        event["executionDescriptor"]["capability"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert_eq!(event["executionDescriptor"]["network"], "udp");
    assert_eq!(event["executionDescriptor"]["packetSemantics"], "dns");
    assert_eq!(
        event["executionDescriptor"]["sessionOwnership"],
        UDP_SESSION_OWNERSHIP_MANAGER_OWNED
    );
    assert_eq!(
        event["executionDescriptor"]["protocolFraming"],
        "resident-dns"
    );
    assert_eq!(
        event["executionDescriptor"]["graphId"],
        "resident-graph:test"
    );
    assert_eq!(event["sessionExecutor"], "tokio-dns-datagram");
    assert_eq!(event["underlayReuse"], "not-required-independent-datagram");
}

#[test]
fn udp_exchange_result_can_report_independent_datagram_ownership() {
    let mut event = json!({});
    let result = UdpExchangeResult::new(Vec::new(), "resident-dns-udp")
        .with_session_ownership(UDP_SESSION_OWNERSHIP_INDEPENDENT_DATAGRAM);
    result.append_execution_fields(&mut event, "resident-dns", "resident-graph:test");

    assert_eq!(
        event["executionDescriptor"]["sessionOwnership"],
        UDP_SESSION_OWNERSHIP_INDEPENDENT_DATAGRAM
    );
}
