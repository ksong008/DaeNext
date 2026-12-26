use super::*;

pub fn shutdown_xhttp_xmux_generation_owner(
    owner: &XhttpXmuxGenerationOwnerHandle,
    thread: JoinHandle<()>,
    grace: Duration,
) -> XhttpXmuxClearReport {
    let mut report = stop_xhttp_xmux_generation_owner(owner, grace);
    report.owner_thread_joined = thread.join().is_ok();
    report
}
