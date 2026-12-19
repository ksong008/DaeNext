use super::*;
use crate::fixtures::OUTLINE_EXPORT_OUTLINE;

#[test]
fn outline_matches_native_export_outline_golden() {
    let fixture = dae_golden::load_json(OUTLINE_EXPORT_OUTLINE).unwrap();
    assert_eq!(export_outline("test"), fixture["outline"]);

    let reparsed: Value = serde_json::from_str(&export_outline_json("test")).unwrap();
    assert_eq!(reparsed, fixture["outline"]);
    assert_eq!(
        export_outline_json("te\"st\n"),
        serde_json::to_string_pretty(&export_outline("te\"st\n")).unwrap()
    );
}

#[test]
fn flat_desc_exposes_stable_paths() {
    let flat = export_flat_desc("test");
    let rows = flat.as_array().unwrap();
    assert!(rows.iter().any(|row| row["path"] == "global.tproxy_port"));
    assert!(rows.iter().any(|row| row["path"] == "routing.fallback"));
    assert!(
        rows.iter()
            .any(|row| row["path"] == "dns.routing.request.fallback")
    );
}
