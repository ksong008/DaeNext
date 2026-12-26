use super::*;
use std::time::Duration;

#[tokio::test]
async fn generation_force_stop_wakes_flow_waiters() {
    let control = ResidentGenerationDrainControl::new(
        LogicalGenerationId::new(1),
        ResidentStopSignal::shared(),
    );
    let mut flow_stop = control.flow_stop_handle().listener();

    control.request_force_stop();

    tokio::time::timeout(Duration::from_secs(1), flow_stop.cancelled())
        .await
        .expect("generation stop must wake active flows");
    assert!(control.flow_stop_is_requested());
    assert!(control.udp_stop_is_requested());
}
