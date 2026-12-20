use super::*;

#[test]
fn runtime_state_evidence_accepts_complete_fixture() {
    let evidence = runtime_state_evidence_from_value(None, complete_fixture());

    assert!(evidence.ready);
    assert!(evidence.blockers.is_empty());
    assert!(evidence.product_package_ready);
    assert!(evidence.live_host_contract_ready);
    assert!(evidence.final_state_artifact_ready);
    assert_eq!(evidence.report["ready"].as_bool(), Some(true));
}

#[test]
fn runtime_state_evidence_rejects_missing_state_validation() {
    let mut fixture = complete_fixture();
    fixture["finalStateValidationAppliedOnLiveHost"] = json!(false);
    let evidence = runtime_state_evidence_from_value(None, fixture);

    assert!(!evidence.ready);
    assert!(!evidence.final_state_artifact_ready);
    assert!(evidence.blockers.iter().any(|blocker| {
        blocker.contains("final-state validation on live host is not recorded")
    }));
}

fn complete_fixture() -> Value {
    json!({
        "schema": RUNTIME_STATE_EVIDENCE_SCHEMA,
        "schemaVersion": 1,
        "status": "pass",
        "evidenceDate": "2026-06-06",
        "liveHost": "external-live-validation-path",
        "protocolMatrixLiveEvidenceRecorded": true,
        "nativeBenchmarkEvidenceRecorded": true,
        "productPackageReady": true,
        "nativeProductShellReady": true,
        "nativeOrchestrationReady": true,
        "nativeControlRuntimeApiServiceReleaseReady": true,
        "nativeOutboundDependencyReady": true,
        "userlandNativeAbiReady": true,
        "rustProductBinaryContractReady": true,
        "rustProductLifecycleContractReady": true,
        "rustProductWebApiPackageReleaseContractReady": true,
        "liveHostReplacementApplied": true,
        "liveHostRuntimeValidated": true,
        "finalStateArtifactMaterialized": true,
        "finalStateArtifactGuardValidated": true,
        "finalStateValidationAppliedOnLiveHost": true,
        "finalStateCleanHostState": true,
        "artifacts": {
            "finalStateSummary": "/tmp/runtime-state/state.json",
            "liveHostSummary": "/tmp/runtime-state/summary.json"
        },
        "checks": {
            "ipRuleDefaultOnly": true,
            "noDaedProcess": true,
            "noNativeLinksOrNetns": true
        }
    })
}
