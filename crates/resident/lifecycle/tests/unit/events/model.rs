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

#[derive(Debug)]
struct SessionStart;

impl super::super::ResidentEventRecord for SessionStart {
    fn metadata(&self) -> ResidentEventMetadata {
        ResidentEventMetadata::new(ResidentEventKind::UdpSessionStarted)
    }
    fn retained_bytes(&self) -> usize {
        0
    }
    fn into_value(self: Box<Self>) -> Value {
        json!({"event":"udp_session_started"})
    }
}

#[test]
fn udp_flow_start_keeps_public_metadata_without_using_lifecycle_reserve() {
    use super::super::ResidentEventRecord;
    let metadata = SessionStart.metadata();
    let event = json!({"event":metadata.name()});
    // Legacy name-based classification is Info, typed records are Debug.
    let records = [
        ResidentEvent::new(event.clone()),
        ResidentEvent::from_metadata(event, metadata, ResidentEventLogDecision::default()),
        ResidentEvent::from_record(
            Box::new(SessionStart),
            metadata,
            ResidentEventLogDecision::default(),
        ),
    ];
    for (record, (severity, priority)) in
        records
            .into_iter()
            .zip([("info", 50), ("debug", 10), ("debug", 10)])
    {
        assert!(!record.lossless());
        assert!(!record.is_critical());
        let value = record.into_serializable_value();
        assert_eq!(value["lifecycleClass"], "startup");
        assert_eq!(value["severity"], severity);
        assert_eq!(value["priority"], priority);
    }
    assert!(ResidentEvent::new(json!({"event":"udp_session_manager_started"})).is_critical());
}
