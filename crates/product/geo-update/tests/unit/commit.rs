use super::*;

#[test]
fn identical_bundled_and_online_versions_do_not_change_runtime_inputs() {
    use std::os::unix::fs::MetadataExt;
    let root = std::env::temp_dir().join(format!("geo-overlay-{}", fastrand::u64(..)));
    let overlay = root.join("override");
    let state = root.join("state.db");
    fs::create_dir_all(&overlay).unwrap();
    let kind = GeodataKind::Geoip;
    let updates = ProductGeodataUpdateCoordinator::default();
    let bundled = root.join(kind.file_name());
    fs::write(&bundled, b"original").unwrap();
    let update = |tag: &str, bytes: &[u8]| {
        let stage = updates
            .reserve_staging_path(&overlay, kind, "download")
            .unwrap();
        fs::write(&stage, bytes).unwrap();
        let candidate = PreparedGeodataGeneration {
            sha256: crate::sha256_file(&stage).unwrap(),
            data_stage: stage,
            version: tag.to_owned(),
            summary: geodata::GeoDataSummary {
                category_count: 1,
                item_count: 1,
            },
        };
        commit_to_directory(
            &updates,
            &state,
            CommitDirectory {
                target: &overlay,
                active: Some(root.clone()),
            },
            kind,
            candidate,
            || true,
            &mut NoopFaultCheckpoints,
        )
        .unwrap()
    };
    let before = crate::read_runtime_input_versions(&state).unwrap();
    let result = update("tag1", b"original");
    assert!(!result.changed && !result.runtime_reload_required);
    let file = overlay.join(kind.file_name());
    let inode = fs::metadata(&file).unwrap().ino();
    let result = update("tag2", b"original");
    assert!(!result.changed && !result.runtime_reload_required);
    assert_eq!(result.status["version"], "tag2");
    assert_eq!(fs::metadata(&file).unwrap().ino(), inode);
    let same = crate::read_runtime_input_versions(&state).unwrap();
    assert_eq!(
        (same.external, same.geodata),
        (before.external, before.geodata)
    );
    let result = update("tag3", b"replacement");
    assert!(result.changed && result.runtime_reload_required);
    let after = crate::read_runtime_input_versions(&state).unwrap();
    assert_eq!(
        (after.external, after.geodata),
        (before.external + 1, before.geodata + 1)
    );
    assert_eq!(fs::read(bundled).unwrap(), b"original");
    fs::remove_dir_all(root).unwrap();
}
