use super::*;

#[test]
fn route_audit_covers_declared_routes() {
    let patterns = webui_route_patterns();
    assert!(!patterns.is_empty());
    let report = webui_route_audit_report();
    assert_eq!(report["pass"], true);
    assert_eq!(report["missing"], json!([]));
}

#[test]
fn audit_rejects_missing_wrong_method_duplicate_and_unknown_children() {
    let mut routes = webui_route_patterns();
    let close = ("POST", "/api/ui/session/close");
    routes.retain(|&route| route != close);
    assert_eq!(audit_routes(&routes)["pass"], false);
    routes.push(close);
    assert_eq!(audit_routes(&routes)["pass"], true);
    for extra in [
        close,
        ("GET", close.1),
        ("POST", "/api/nodes/latencies/job"),
        ("GET", "/api/subscriptions/{id}/refresh"),
        ("GET", "/api/groups/{id}/unknown"),
    ] {
        routes.push(extra);
        let report = audit_routes(&routes);
        assert_eq!(report["pass"], false);
        assert_eq!(report["missing"][0]["path"], extra.1);
        routes.pop();
    }
}

#[test]
fn audit_rejects_a_missing_collection_operation() {
    let mut routes = webui_route_patterns();
    routes.retain(|&route| route != ("POST", "/api/nodes/capabilities"));
    let report = audit_routes(&routes);
    assert_eq!(report["pass"], false);
    assert_eq!(report["missing"][0]["path"], "/api/nodes/capabilities");
}
