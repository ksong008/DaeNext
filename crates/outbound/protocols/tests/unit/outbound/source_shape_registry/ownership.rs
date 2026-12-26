use super::*;

#[test]
fn runtime_ownership_ledger_keeps_raw_streams_intentionally_per_flow() {
    for shape_id in [
        "baseline-aead-cipher-endpoint",
        "baseline-aead-2022-cipher-endpoint",
        "baseline-tls-auth-endpoint",
        "baseline-aead-framed-endpoint",
        "vless-native-tcp-endpoint",
        "baseline-tls-vision-endpoint",
        "baseline-connect-endpoint",
        "baseline-socks-endpoint",
        "stream-wrapper-websocket",
        "plain-websocket-framed-endpoint",
        "stream-wrapper-httpupgrade",
        "plain-httpupgrade-framed-endpoint",
        "secure-websocket-framed-endpoint",
        "secure-httpupgrade-framed-endpoint",
        "reality-security-underlay",
        "inner-encryption-stream-wrapper",
        "tls-websocket-plugin-wrapper",
        "obfs-tls-plugin-wrapper",
        "aead-2022-plugin-wrapper",
    ] {
        let row = source_shape_registry_rows()
            .iter()
            .find(|row| row.shape_id == shape_id)
            .unwrap();
        let ledger = row.runtime_ownership_ledger();
        assert_eq!(
            ledger["disposition"], "intentionally-per-flow",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["physicalCarrier"], "per-flow-stream",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["lifecycleOwner"], "flow",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["logicalLease"], "byte-stream",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["budgetContract"], "flow-concurrency",
            "{shape_id}"
        );
    }
}

#[test]
fn runtime_ownership_ledger_exposes_generation_owned_quic_cost_boundary() {
    for (shape_id, model, packet_lease) in [
        (
            "baseline-quic-auth-endpoint",
            "generation-owned-hysteria2-transport",
            "hysteria2-session",
        ),
        (
            "baseline-quic-uuid-endpoint",
            "generation-owned-tuic-transport",
            "tuic-association",
        ),
        (
            "quic-port-hopping-surface",
            "generation-owned-hysteria2-transport",
            "hysteria2-session",
        ),
        (
            "verified-quic-security-underlay",
            "generation-owned-tuic-transport",
            "tuic-association",
        ),
    ] {
        let row = source_shape_registry_rows()
            .iter()
            .find(|row| row.shape_id == shape_id)
            .unwrap();
        let ledger = row.runtime_ownership_ledger();
        assert_eq!(ledger["model"], model, "{shape_id}");
        assert_eq!(ledger["disposition"], "implemented", "{shape_id}");
        assert_eq!(
            ledger["callers"]["dataUdp"]["logicalLease"], packet_lease,
            "{shape_id}"
        );
        for caller in [
            "dataTcp",
            "dataUdp",
            "healthTcp",
            "healthDns",
            "manual",
            "configuredDns",
            "forcedManagedDns",
        ] {
            assert_eq!(
                ledger["callers"][caller]["physicalCarrier"], "quic-endpoint-and-connection",
                "{shape_id} {caller}"
            );
            assert_eq!(
                ledger["callers"][caller]["budgetContract"],
                "physical-owner-count-and-charged-bytes",
                "{shape_id} {caller}"
            );
            assert_eq!(
                ledger["callers"][caller]["lifecycleOwner"], "generation-runtime-owner",
                "{shape_id} {caller}"
            );
            assert_eq!(
                ledger["callers"][caller]["keyContract"], "generation-graph-and-transport",
                "{shape_id} {caller}"
            );
        }
    }
}

#[test]
fn runtime_ownership_ledger_records_generation_owned_juicity_transport() {
    let row = source_shape_registry_rows()
        .iter()
        .find(|row| row.shape_id == "baseline-quic-password-endpoint")
        .unwrap();
    let ledger = row.runtime_ownership_ledger();
    assert_eq!(ledger["model"], "generation-owned-juicity-transport");
    assert_eq!(ledger["disposition"], "implemented");
    assert_eq!(
        ledger["callers"]["dataUdp"]["logicalLease"],
        "juicity-packet-stream"
    );
    assert_eq!(
        ledger["callers"]["dataUdp"]["budgetContract"],
        "physical-owner-count-and-charged-bytes"
    );
    assert_eq!(
        ledger["callers"]["dataUdp"]["lifecycleOwner"],
        "generation-runtime-owner"
    );
    assert_eq!(
        ledger["callers"]["dataUdp"]["keyContract"],
        "generation-graph-and-transport"
    );
}

#[test]
fn runtime_ownership_source_evidence_does_not_claim_materialized_execution() {
    for row in source_shape_registry_rows()
        .iter()
        .filter(|row| row.resident_status == "admitted-baseline")
    {
        let source = row.runtime_ownership_ledger();
        assert_eq!(
            source["evidence"]["scope"], "source-contract",
            "{}",
            row.shape_id
        );
        assert_eq!(
            source["evidence"]["configurationMaterialization"], "pending",
            "{}",
            row.shape_id
        );
        assert_eq!(
            source["evidence"]["localExecutablePath"], "pending",
            "{}",
            row.shape_id
        );

        let materialized = row
            .runtime_ownership
            .to_materialized_value(row.redacted_identity);
        assert_eq!(materialized["evidence"]["scope"], "materialized-runtime");
        assert_eq!(
            materialized["evidence"]["configurationMaterialization"],
            "verified"
        );
        assert_eq!(materialized["evidence"]["localExecutablePath"], "verified");
    }
}

#[test]
fn shared_quic_dns_callers_use_generation_owner_contract() {
    let row = source_shape_registry_rows()
        .iter()
        .find(|row| row.shape_id == "baseline-quic-auth-endpoint")
        .unwrap();
    let ledger = row.runtime_ownership_ledger();
    let callers = &ledger["callers"];
    assert_eq!(
        callers["configuredDns"]["lifecycleOwner"],
        "generation-runtime-owner"
    );
    assert_eq!(
        callers["configuredDns"]["keyContract"],
        "generation-graph-and-transport"
    );
    assert_eq!(
        callers["forcedManagedDns"]["lifecycleOwner"],
        "generation-runtime-owner"
    );
    assert_eq!(
        callers["forcedManagedDns"]["keyContract"],
        "generation-graph-and-transport"
    );
}

#[test]
fn xhttp_owner_records_generation_carriers_and_byte_charging() {
    for shape_id in [
        "stream-wrapper-xhttp",
        "xhttp-h3-wrapper",
        "xhttp-extended-settings-wrapper",
    ] {
        let row = source_shape_registry_rows()
            .iter()
            .find(|row| row.shape_id == shape_id)
            .unwrap();
        let ledger = row.runtime_ownership_ledger();
        assert_eq!(
            ledger["model"], "generation-owned-xhttp-transport",
            "{shape_id}"
        );
        assert_eq!(ledger["disposition"], "implemented", "{shape_id}");
        assert_eq!(
            ledger["callers"]["dataTcp"]["budgetContract"],
            "physical-connection-logical-stream-and-buffer-bytes",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["lifecycleOwner"], "generation-runtime-owner",
            "{shape_id}"
        );
    }
}

#[test]
fn anytls_and_h2_ledgers_match_generation_transport_owners() {
    for (shape_id, model, carrier, lease) in [
        (
            "baseline-frame-stream-endpoint",
            "generation-owned-anytls-transport",
            "reusable-frame-stream-connection",
            "framed-byte-stream",
        ),
        (
            "insecure-frame-stream-underlay",
            "generation-owned-anytls-transport",
            "reusable-frame-stream-connection",
            "framed-byte-stream",
        ),
        (
            "stream-wrapper-grpc",
            "generation-owned-h2-transport",
            "multiplexed-stream-connection",
            "http2-stream",
        ),
        (
            "vless-h2-stream-wrapper",
            "generation-owned-h2-transport",
            "multiplexed-stream-connection",
            "http2-stream",
        ),
        (
            "vmess-h2-stream-wrapper",
            "generation-owned-h2-transport",
            "multiplexed-stream-connection",
            "http2-stream",
        ),
    ] {
        let row = source_shape_registry_rows()
            .iter()
            .find(|row| row.shape_id == shape_id)
            .unwrap();
        let ledger = row.runtime_ownership_ledger();
        assert_eq!(ledger["model"], model, "{shape_id}");
        assert_eq!(ledger["disposition"], "implemented", "{shape_id}");
        assert_eq!(
            ledger["callers"]["dataTcp"]["physicalCarrier"], carrier,
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["logicalLease"], lease,
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["lifecycleOwner"], "generation-runtime-owner",
            "{shape_id}"
        );
        assert_eq!(
            ledger["callers"]["dataTcp"]["budgetContract"],
            "physical-connection-logical-stream-and-buffer-bytes",
            "{shape_id}"
        );
    }
}

#[test]
fn meek_owner_records_generation_http1_exchange_and_closed_packet_routes() {
    let row = source_shape_registry_rows()
        .iter()
        .find(|row| row.shape_id == "vless-meek-tls-stream-wrapper")
        .unwrap();
    let ledger = row.runtime_ownership_ledger();
    assert_eq!(ledger["model"], "generation-owned-meek-transport");
    assert_eq!(ledger["disposition"], "implemented");
    for caller in ["dataTcp", "healthTcp", "manual"] {
        assert_eq!(
            ledger["callers"][caller]["admission"], "admitted",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["physicalCarrier"], "configured-http-connection",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["logicalLease"], "http-stream-or-exchange",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["lifecycleOwner"], "generation-runtime-owner",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["budgetContract"],
            "physical-connection-count-and-bounded-exchange-bytes",
            "{caller}"
        );
    }
    for caller in ["dataUdp", "healthDns", "configuredDns", "forcedManagedDns"] {
        assert_eq!(
            ledger["callers"][caller]["admission"], "fail-closed",
            "{caller}"
        );
    }
}

#[test]
fn vless_mux_owner_records_generation_carrier_and_lightweight_stream_leases() {
    let row = source_shape_registry_rows()
        .iter()
        .find(|row| row.shape_id == "mux-transport-wrapper")
        .unwrap();
    let ledger = row.runtime_ownership_ledger();
    assert_eq!(ledger["model"], "generation-owned-vless-mux-transport");
    assert_eq!(ledger["disposition"], "implemented");
    for caller in ["dataTcp", "healthTcp", "manual"] {
        assert_eq!(
            ledger["callers"][caller]["admission"], "admitted",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["physicalCarrier"], "multiplexed-stream-connection",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["logicalLease"], "multiplexed-byte-stream",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["lifecycleOwner"], "generation-runtime-owner",
            "{caller}"
        );
        assert_eq!(
            ledger["callers"][caller]["budgetContract"],
            "physical-connection-logical-stream-and-buffer-bytes",
            "{caller}"
        );
    }
    for (caller, owner) in [
        ("dataUdp", "udp-session-manager"),
        ("healthDns", "health-attempt"),
        ("configuredDns", "configured-dns-forwarder"),
        ("forcedManagedDns", "udp-session-manager"),
    ] {
        let route = &ledger["callers"][caller];
        assert_eq!(route["admission"], "admitted", "{caller}");
        assert_eq!(route["logicalLease"], "packet-session", "{caller}");
        assert_eq!(route["lifecycleOwner"], owner, "{caller}");
    }
}
