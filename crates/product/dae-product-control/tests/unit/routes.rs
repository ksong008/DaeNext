use super::*;

#[test]
fn public_routes_are_explicit_and_everything_else_requires_authentication() {
    assert!(!classify_product_api_route("POST", "/auth/token").requires_authentication());
    assert!(classify_product_api_route("GET", "/runtime/overview").requires_authentication());
    assert!(classify_product_api_route("GET", "/unknown").requires_authentication());
}

#[test]
fn collections_match_only_at_component_boundaries() {
    assert_eq!(
        classify_product_api_route("GET", "/nodes/7"),
        ProductApiRoute::Nodes
    );
    assert_eq!(
        classify_product_api_route("GET", "/nodes-extra"),
        ProductApiRoute::NotFound
    );
}
