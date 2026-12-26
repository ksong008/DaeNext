use super::TcpSniffReport;

#[test]
fn taking_initial_payload_releases_report_capacity_and_preserves_metadata() {
    let mut report = TcpSniffReport {
        payload: vec![7_u8; 64 * 1024],
        domain: "example.com".to_owned(),
        error: Some("evidence".to_owned()),
    };

    let payload = report.take_payload();

    assert_eq!(payload.len(), 64 * 1024);
    assert_eq!(report.payload.capacity(), 0);
    assert_eq!(report.domain, "example.com");
    assert_eq!(report.error.as_deref(), Some("evidence"));
}
