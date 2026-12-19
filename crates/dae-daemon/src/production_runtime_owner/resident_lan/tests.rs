use super::*;

#[test]
fn lan_start_plan_separates_plan_backend_from_actual_backend() {
    let attach = vec![json!({
        "interface": "daerust0",
        "backend": "tcx",
        "command_backend_used": false,
        "native_attached": true,
    })];

    let plan = lan_start_plan_json(&["daerust0".to_owned()], true, &attach);

    assert_eq!(plan["backend"], json!("native-aya-with-tc-command"));
    assert_eq!(plan["backend_scope"], json!("plan"));
    assert_eq!(
        plan["actual_backend_source"],
        json!("resident_lan_attach[].backend")
    );
    assert_eq!(plan["actual_backends"][0]["backend"], json!("tcx"));
    assert_eq!(plan["actual_backends"][0]["interface"], json!("daerust0"));
    assert_eq!(plan["actual_backends"][0]["native_attached"], json!(true));
}
