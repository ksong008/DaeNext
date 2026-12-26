// UDP worker startup keeps socket, routing, session, shutdown, and metrics ownership explicit.
#![allow(clippy::too_many_arguments)]

use serde_json::Value;

use super::super::{ResidentDataplaneGeneration, ResidentRuntimeCoordinator};
use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resident_udp_loop_async(
    socket: std::net::UdpSocket,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    active_sessions: Arc<AtomicUsize>,
    ready: std::sync::mpsc::SyncSender<&'static str>,
) -> (lifecycle::CleanupMode, Value) {
    run_resident_udp_session_manager_async(
        socket,
        coordinator,
        stop,
        event_file,
        event_lock,
        active_sessions,
        ready,
    )
    .await
}
