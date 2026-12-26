use super::*;

fn source() -> SubscriptionSourceIdentity {
    SubscriptionSourceIdentity {
        fetch_dns: Some("192.0.2.53:53".parse().unwrap()),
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

#[test]
fn subscription_dns_helper_preserves_download_resolver() {
    let request = SubscriptionHelperRequest {
        state: "state".into(),
        config_dir: "config".into(),
        response: "response".into(),
        persist_staging: "staging".into(),
        source: source(),
    };
    let encoded = encode_subscription_helper_request(&request).unwrap();
    assert_eq!(
        decode_subscription_helper_request(&encoded).unwrap().source,
        request.source
    );
}

#[test]
fn subscription_dns_helper_carries_only_bound_download_policy() {
    let mut source = source();
    source.fetch_dns = Some(
        "https://resolver.invalid/dns-query"
            .parse::<dae_product_core::DedicatedDns>()
            .unwrap()
            .bind(Some("127.0.0.1:5353".parse().unwrap()))
            .unwrap(),
    );
    let request = SubscriptionHelperRequest {
        state: "state".into(),
        config_dir: "config".into(),
        response: "response".into(),
        persist_staging: "staging".into(),
        source,
    };
    let bytes = encode_subscription_helper_request(&request).unwrap();
    assert_eq!(
        decode_subscription_helper_request(&bytes).unwrap().source,
        request.source
    );
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(value["source"].get("nodeDns").is_none());
    value["source"]["fetchBootstrap"] = serde_json::Value::Null;
    assert!(decode_subscription_helper_request(&serde_json::to_vec(&value).unwrap()).is_err());
}
