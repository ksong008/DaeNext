use super::super::{
    ProductRuntimeManager, build_runtime_config_from_content,
    with_product_runtime_fake_start_override,
};
use super::*;

fn request(revision: u64) -> ResidentInterfaceRecoveryRequest {
    ResidentInterfaceRecoveryRequest {
        lifecycle_epoch: 7,
        active_generation: Some("active-generation".to_owned()),
        host_observation_revision: revision,
    }
}

#[test]
fn failed_recovery_is_rate_limited_only_for_the_same_host_observation() {
    let now = Instant::now();
    let failed = FailedInterfaceRecoveryAttempt {
        identity: request(11).identity(),
        failed_at: now,
    };

    assert!(!interface_recovery_retry_ready(
        Some(&failed),
        &request(11),
        now
    ));
    assert!(interface_recovery_retry_ready(
        Some(&failed),
        &request(12),
        now
    ));
    assert!(interface_recovery_retry_ready(
        Some(&failed),
        &request(11),
        now + PRODUCT_RUNTIME_INTERFACE_RECOVERY_RETRY
    ));
}

#[test]
fn prepared_recovery_cannot_replace_a_reloaded_or_stopped_runtime() {
    with_product_runtime_fake_start_override(true, || {
        for stop in [false, true] {
            let manager = ProductRuntimeManager::new();
            let config =
                Arc::new(build_runtime_config_from_content("global {}\nrouting {}").unwrap());
            manager
                .reload_with_config_content(Arc::clone(&config), None, "test-start", &[])
                .unwrap();
            let request = {
                let state = manager.inner().lock().unwrap();
                ResidentInterfaceRecoveryRequest {
                    lifecycle_epoch: state.lifecycle_epoch,
                    active_generation: state.active_generation.clone(),
                    host_observation_revision: 1,
                }
            };
            let prepared = prepare_product_runtime_candidate(Arc::clone(&config)).unwrap();
            if stop {
                manager.stop_and_wait_for_cleanup("test-stop").unwrap();
            } else {
                manager
                    .reload_with_config_content(config, None, "test-reload", &[])
                    .unwrap();
            }

            let error = activate_interface_recovery(
                manager.lifecycle(),
                manager.inner(),
                &request,
                prepared,
                None,
                None,
            )
            .unwrap_err();
            assert!(error.contains("superseded by a newer runtime"), "{error}");
            assert_eq!(manager.is_running(), !stop);
        }
    });
}
