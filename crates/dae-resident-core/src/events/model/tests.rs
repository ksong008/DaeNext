use super::*;
use serde_json::json;

#[test]
fn resident_event_classifier_matches_ascii_case_insensitive_names() {
    let fatal = ResidentEvent::new(json!({"event": "RESIDENT_FATAL_ERROR"}));
    assert_eq!(fatal.class(), ResidentEventLifecycleClass::Error);
    assert_eq!(fatal.severity, ResidentEventSeverity::Fatal);

    let packet = ResidentEvent::new(json!({"event": "UDP_EXCHANGE_FINISHED"}));
    assert_eq!(packet.class(), ResidentEventLifecycleClass::Packet);
    assert_eq!(packet.severity, ResidentEventSeverity::Debug);

    let warning = ResidentEvent::new(json!({"event": "tcp_probe_timeout"}));
    assert_eq!(warning.class(), ResidentEventLifecycleClass::Flow);
    assert_eq!(warning.severity, ResidentEventSeverity::Warning);

    let startup = ResidentEvent::new(json!({"event": "TCP_WORKER_STARTED"}));
    assert_eq!(startup.class(), ResidentEventLifecycleClass::Startup);
    assert_eq!(startup.severity, ResidentEventSeverity::Info);
}
