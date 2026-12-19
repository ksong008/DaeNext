use super::*;

#[test]
fn subscription_persist_cleanup_matches_golden_fixture() {
    let fixture = dae_golden::load_json("engine/subscription/persist_cleanup.json").unwrap();
    assert_eq!(
        SUBSCRIPTION_RESOLVE_CONCURRENCY,
        fixture["concurrency_limit"].as_u64().unwrap() as usize
    );
    let root = std::env::temp_dir().join(format!(
        "dae-config-util-subscription-cleanup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let persist_dir = root.join("persist.d");
    fs::create_dir_all(&persist_dir).unwrap();
    for file in fixture["input_files"].as_array().unwrap() {
        fs::write(persist_dir.join(file.as_str().unwrap()), "payload").unwrap();
    }
    let active = fixture["active_tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<HashSet<_>>();
    let remaining = cleanup_subscription_persist_files(&root, &active).unwrap();
    assert_eq!(
        remaining,
        fixture["remaining_files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    );
    assert!(
        cleanup_subscription_persist_files(root.join("missing"), &HashSet::new())
            .unwrap()
            .is_empty()
    );
    fs::remove_dir_all(root).unwrap();
}
