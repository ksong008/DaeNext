use super::*;

#[test]
fn response_distinguishes_record_creation_from_nested_node_failure() {
    let value = subscription_import_response_value(
        7,
        "https://example.invalid/subscription",
        &json!({
            "nodeImportResult": [
                {"link": "one", "error": null, "node": {"id": 11}},
                {"link": "two", "error": "bad node", "node": null}
            ]
        }),
    );
    assert_eq!(value["subscriptionCreated"], json!(true));
    assert_eq!(value["importedNodeCount"], json!(1));
    assert_eq!(value["failedNodeCount"], json!(1));
    assert_eq!(value["partialFailure"], json!(true));
    assert!(value["error"].as_str().unwrap().contains("bad node"));
}

#[test]
fn response_keeps_fetch_failure_out_of_node_import_counts() {
    let value = subscription_import_response_value(
        9,
        "https://example.invalid/subscription",
        &json!({
            "fetched": false,
            "fetchError": {
                "code": "tls_unknown_issuer",
                "message": "subscription TLS certificate is not issued by a trusted authority",
                "retryable": false,
            },
            "nodeImportResult": [],
        }),
    );
    assert_eq!(value["subscriptionCreated"], true);
    assert_eq!(value["importedNodeCount"], 0);
    assert_eq!(value["failedNodeCount"], 0);
    assert_eq!(value["partialFailure"], true);
    assert_eq!(value["fetchError"]["code"], "tls_unknown_issuer");
    assert!(value["nodeImportResult"].as_array().unwrap().is_empty());
    assert!(
        value["error"]
            .as_str()
            .unwrap()
            .contains("initial fetch failed")
    );
    assert!(!value["error"].as_str().unwrap().contains("node import"));
}
