use super::{HttpRequest, ProductHttpRequestContext, integer_array, json_body, string_array};
use serde_json::json;
use std::collections::HashMap;

#[test]
fn request_context_defaults_without_peer_identity() {
    assert_eq!(ProductHttpRequestContext::default().peer_ip, None);
}

#[test]
fn request_body_helpers_preserve_product_parsing_contracts() {
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/test".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"ids":[1,"2","invalid"],"names":["a",2]}"#.to_vec(),
    };
    let body = json_body(&request).unwrap();
    assert_eq!(integer_array(&body, "ids"), vec![1, 2]);
    assert_eq!(string_array(&body, "names"), vec!["a"]);
    assert_eq!(super::required_str(&body, "missing"), None);
    assert_eq!(body, json!({"ids": [1, "2", "invalid"], "names": ["a", 2]}));
}
