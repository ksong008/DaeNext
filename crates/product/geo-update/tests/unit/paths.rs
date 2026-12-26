use super::*;

#[test]
fn explicit_override_does_not_recover_unrelated_fallback_transactions() {
    let root =
        std::env::temp_dir().join(format!("daed-geodata-recovery-scope-{}", fastrand::u64(..)));
    let preferred = root.join("override");
    let fallback = root.join("fallback");
    std::fs::create_dir_all(&preferred).unwrap();
    std::fs::create_dir_all(&fallback).unwrap();
    let other_journal = fallback.join(".geosite.dat.update-journal.json");
    std::fs::write(&other_journal, b"another instance owns this journal").unwrap();
    let paths = ProductGeodataPaths::for_search_directories(
        vec![preferred.clone(), fallback],
        Some(preferred),
    );
    paths
        .recover(&root.join("state.db"), GeodataKind::Geosite)
        .unwrap();
    assert_eq!(
        std::fs::read(&other_journal).unwrap(),
        b"another instance owns this journal"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_override_files_fall_back_independently_but_updates_use_override() {
    let root = std::env::temp_dir().join(format!("daed-geodata-paths-{}", fastrand::u64(..)));
    let preferred = root.join("override");
    let fallback = root.join("fallback");
    std::fs::create_dir_all(&preferred).unwrap();
    std::fs::create_dir_all(&fallback).unwrap();
    std::fs::write(preferred.join("geoip.dat"), b"geoip").unwrap();
    std::fs::write(fallback.join("geosite.dat"), b"geosite").unwrap();
    let paths = ProductGeodataPaths {
        search: vec![preferred.clone(), fallback.clone()],
        preferred: Some(preferred.clone()),
        fallback: fallback.clone(),
    };
    assert_eq!(paths.read_directory(GeodataKind::Geoip), preferred);
    assert_eq!(paths.read_directory(GeodataKind::Geosite), fallback);
    assert_eq!(paths.update_directory(GeodataKind::Geosite), preferred);
    std::fs::write(preferred.join("geosite.dat"), b"updated").unwrap();
    assert_eq!(paths.read_directory(GeodataKind::Geosite), preferred);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn without_override_updates_the_file_the_runtime_will_load() {
    let root = std::env::temp_dir().join(format!("daed-geodata-current-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("geoip.dat"), b"geoip").unwrap();
    let paths = ProductGeodataPaths {
        search: vec![root.clone()],
        preferred: None,
        fallback: root.join("new"),
    };
    assert_eq!(paths.update_directory(GeodataKind::Geoip), root);
    assert_eq!(
        paths.update_directory(GeodataKind::Geosite),
        root.join("new")
    );
    std::fs::remove_dir_all(root).unwrap();
}
