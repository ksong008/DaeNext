use super::*;

#[test]
fn bootstrap_default_only_seeds_a_new_dns_resource_without_a_template() {
    let root = std::env::temp_dir().join(format!(
        "dae-default-bootstrap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let state = root.join("daed.db");
    ensure_default_resources(&state, &json!({})).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let selected = || {
        selected_section_raw(&conn, SectionKind::Dns)
            .unwrap()
            .unwrap()
            .2
    };
    assert_eq!(
        dae_product_core::subscription_bootstrap(&selected()).unwrap(),
        Some("119.29.29.29:53".parse().unwrap())
    );

    for text in ["bootstrap: '192.0.2.53:5353'", ""] {
        conn.execute("UPDATE dns SET dns = ?1 WHERE selected = 1", [text])
            .unwrap();
        ensure_default_resources(&state, &json!({})).unwrap();
        assert_eq!(selected(), text);
    }
    ensure_default_resources(&state, &json!({"dnsName": "custom", "dns": "dns {}"})).unwrap();
    let custom: String = conn
        .query_row("SELECT dns FROM dns WHERE name = 'custom'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(custom, "dns {}");
    drop(conn);
    std::fs::remove_dir_all(root).unwrap();
}
