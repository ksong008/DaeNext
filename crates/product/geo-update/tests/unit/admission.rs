use super::*;

#[test]
fn geodata_update_admission_is_independent_per_kind() {
    let coordinator = Arc::new(ProductGeodataUpdateCoordinator::default());
    let geosite = coordinator.acquire(GeodataKind::Geosite).unwrap();
    let geoip = coordinator.acquire(GeodataKind::Geoip).unwrap();
    assert_eq!(
        coordinator
            .acquire(GeodataKind::Geosite)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(geosite);
    assert!(coordinator.acquire(GeodataKind::Geosite).is_ok());
    drop(geoip);
}

#[test]
fn staging_paths_are_atomically_unique_and_skip_stale_files() {
    let dir = std::env::temp_dir().join(format!(
        "dae-product-geodata-staging-path-{}",
        fastrand::u64(..)
    ));
    fs::create_dir_all(&dir).unwrap();
    let coordinator = ProductGeodataUpdateCoordinator::default();
    let stale = dir.join(format!(
        ".{}.download.tmp.{}.1",
        GeodataKind::Geosite.file_name(),
        std::process::id()
    ));
    fs::write(&stale, b"stale").unwrap();
    let first = coordinator
        .reserve_staging_path(&dir, GeodataKind::Geosite, "download")
        .unwrap();
    let second = coordinator
        .reserve_staging_path(&dir, GeodataKind::Geosite, "download")
        .unwrap();
    assert_ne!(first, stale);
    assert_ne!(first, second);
    fs::remove_dir_all(dir).unwrap();
}
