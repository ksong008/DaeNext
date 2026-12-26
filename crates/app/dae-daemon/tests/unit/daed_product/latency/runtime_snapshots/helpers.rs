use super::*;

pub(crate) fn fake_runtime_tcp_latency_snapshot(link: &str) -> Value {
    let control_runtime = product_test_control_runtime();
    fake_runtime_tcp_latency_snapshot_on_control(&control_runtime, link)
}
