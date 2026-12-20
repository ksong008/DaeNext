use super::*;

fn source() -> SubscriptionSourceIdentity {
    SubscriptionSourceIdentity {
        id: 41,
        link: "https://example.test/subscription".to_owned(),
        tag: Some("fixture".to_owned()),
        use_proxy: false,
    }
}

#[test]
fn helper_protocol_round_trips_prepared_nodes_without_reparsing_links() {
    let parsed = crate::parse_node_link("socks://127.0.0.1:1080#fixture", None);
    let prepared = PreparedSubscriptionRefresh {
        content_kind: SubscriptionContentKind::PlainText,
        source_node_count: 1,
        invalid_source_count: 0,
        empty: false,
        nodes: PreparedSubscriptionNodes {
            admitted: vec![PreparedSubscriptionNode {
                stored_link: "socks://127.0.0.1:1080#fixture".to_owned(),
                parsed,
            }],
            invalid: Vec::new(),
            not_admitted: Vec::new(),
        },
        persist_content: false,
    };
    let encoded =
        serde_json::to_vec(&encode_subscription_helper_success(&source(), &prepared)).unwrap();
    let DecodedSubscriptionHelperOutcome::Prepared(decoded) =
        decode_subscription_helper_response(encoded.as_slice(), &source()).unwrap()
    else {
        panic!("expected prepared helper result")
    };
    assert_eq!(decoded.source_node_count, 1);
    assert_eq!(decoded.nodes.admitted.len(), 1);
    assert_eq!(
        decoded.nodes.admitted[0].parsed.stable_key,
        prepared.nodes.admitted[0].parsed.stable_key
    );
}

#[test]
fn helper_protocol_round_trips_safe_fetch_failure_codes() {
    let failure = SubscriptionFetchFailure::from_io_error(&io::Error::new(
        io::ErrorKind::TimedOut,
        "fixture timeout",
    ));
    let encoded =
        serde_json::to_vec(&encode_subscription_helper_failure(&source(), &failure)).unwrap();
    let DecodedSubscriptionHelperOutcome::FetchFailed(decoded) =
        decode_subscription_helper_response(encoded.as_slice(), &source()).unwrap()
    else {
        panic!("expected failed helper result")
    };
    assert_eq!(decoded.response_value(), failure.response_value());
}
