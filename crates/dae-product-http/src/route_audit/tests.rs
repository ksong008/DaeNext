use super::*;

#[test]
fn route_audit_covers_declared_routes() {
    let patterns = webui_route_patterns();
    assert!(!patterns.is_empty());
    let report = webui_route_audit_report();
    assert_eq!(report["pass"], true);
    assert_eq!(report["missing"], json!([]));
}
