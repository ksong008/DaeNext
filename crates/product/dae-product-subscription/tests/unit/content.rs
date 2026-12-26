use super::*;

#[test]
fn content_report_distinguishes_empty_invalid_and_partial_sip008() {
    let empty = parse_subscription_content("  \n# comment\n");
    assert!(empty.empty);
    assert_eq!(empty.kind, SubscriptionContentKind::Unrecognized);
    assert_eq!(empty.source_node_count, 0);

    let invalid = parse_subscription_content("not-a-node\nstill-not-a-node\n");
    assert!(!invalid.empty);
    assert_eq!(invalid.kind, SubscriptionContentKind::Unrecognized);
    assert_eq!(invalid.source_node_count, 2);
    assert_eq!(invalid.invalid_source_count, 2);

    let sip008 = parse_subscription_content(
        r#"{
                "version": 1,
                "servers": [
                    {"server":"127.0.0.1","server_port":8388,"method":"aes-128-gcm","password":"secret"},
                    {"server":"missing-fields"}
                ]
            }"#,
    );
    assert_eq!(sip008.kind, SubscriptionContentKind::Sip008);
    assert_eq!(sip008.source_node_count, 2);
    assert_eq!(sip008.links.len(), 1);
    assert_eq!(sip008.invalid_source_count, 1);
}
