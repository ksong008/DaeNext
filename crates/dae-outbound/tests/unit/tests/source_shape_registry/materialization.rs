use super::*;

#[test]
fn materialized_owner_models_require_explicit_source_allow_lists() {
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::FlowStreamAndPacketSession)
    );
    assert!(
        !MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::ConfiguredHttpTransport)
    );
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedAnyTlsTransport)
    );
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedH2Transport)
    );
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedMeekTransport)
    );
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedVlessMuxTransport)
    );
    assert!(
        MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedXhttpTransport)
    );
    assert!(
        !MATERIALIZED_STREAM_SECURITY_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::GenerationOwnedHysteria2Transport)
    );
    assert!(
        !MATERIALIZED_CHAIN_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::SourceAdmissionRejected)
    );
    assert!(
        MATERIALIZED_CHAIN_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::FlowStreamAndPacketSession)
    );
    assert!(
        MATERIALIZED_CHAIN_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::FlowStreamWithPacketPolicyClosed)
    );
    for impossible_chain_model in [
        RuntimeOwnershipModel::FlowStreamAndAssociation,
        RuntimeOwnershipModel::GenerationOwnedHysteria2Transport,
        RuntimeOwnershipModel::GenerationOwnedTuicTransport,
        RuntimeOwnershipModel::GenerationOwnedJuicityTransport,
        RuntimeOwnershipModel::GenerationOwnedAnyTlsTransport,
        RuntimeOwnershipModel::GenerationOwnedH2Transport,
        RuntimeOwnershipModel::GenerationOwnedMeekTransport,
        RuntimeOwnershipModel::GenerationOwnedVlessMuxTransport,
        RuntimeOwnershipModel::GenerationOwnedXhttpTransport,
        RuntimeOwnershipModel::GenerationConnectUdpTransport,
        RuntimeOwnershipModel::ConfiguredHttpTransport,
    ] {
        assert!(
            !MATERIALIZED_CHAIN_OWNERSHIP.accepts_materialized(impossible_chain_model),
            "nested chain must not admit {impossible_chain_model:?}"
        );
    }
    assert!(
        !QUIC_FAMILY_MATERIALIZED_OWNERSHIP
            .accepts_materialized(RuntimeOwnershipModel::ConfiguredHttpTransport)
    );
}

#[test]
fn materialized_shape_rejection_records_no_carrier_and_is_not_source_rejection() {
    let rejection = MATERIALIZED_SHAPE_REJECTED_OWNERSHIP;

    assert_eq!(
        rejection.model,
        RuntimeOwnershipModel::MaterializedShapeRejected
    );
    assert_eq!(
        rejection.disposition,
        RuntimeOwnershipDisposition::FailClosed
    );
    assert_eq!(
        rejection.data_tcp.admission,
        RuntimeRouteAdmission::FailClosed
    );
    assert_eq!(
        rejection.data_tcp.physical_carrier,
        PhysicalCarrierKind::None
    );
    assert_eq!(rejection.data_tcp.logical_lease, LogicalLeaseKind::None);
    assert_eq!(
        rejection.data_tcp.lifecycle_owner,
        RuntimeLifecycleOwner::ResolvedAtMaterialization
    );
    assert!(rejection.accepts_materialized(RuntimeOwnershipModel::MaterializedShapeRejected));
    assert!(!rejection.accepts_materialized(RuntimeOwnershipModel::SourceAdmissionRejected));
    assert!(source_shape_registry_rows().iter().all(|row| {
        !row.runtime_ownership
            .accepts_materialized(RuntimeOwnershipModel::MaterializedShapeRejected)
    }));

    let ledger = rejection.to_materialization_rejected_value("runtime:redacted");
    assert_eq!(ledger["evidence"]["scope"], "materialized-runtime");
    assert_eq!(
        ledger["evidence"]["configurationMaterialization"],
        "rejected"
    );
    assert_eq!(ledger["evidence"]["localExecutablePath"], "rejected");
}
