use super::*;
use std::time::Duration;

#[tokio::test(flavor = "current_thread")]
async fn xmux_waiter_observes_state_change_without_polling() {
    let signal = XhttpXmuxStateSignal::new();
    let waiter = signal.waiter(None);
    signal.notify();
    tokio::time::timeout(Duration::from_millis(50), waiter.wait())
        .await
        .expect("xmux state change was lost before waiter polling");
}

#[tokio::test(flavor = "current_thread")]
async fn xmux_waiter_observes_reuse_deadline() {
    let signal = XhttpXmuxStateSignal::new();
    let waiter = signal.waiter(Some(Instant::now() + Duration::from_millis(10)));
    tokio::time::timeout(Duration::from_millis(50), waiter.wait())
        .await
        .expect("xmux reuse deadline did not wake waiter");
}
