use super::*;
use dae_product_persistence::{ensure_state_schema, set_metadata};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE_ID: AtomicU64 = AtomicU64::new(1);

struct RuntimeJournalFixture {
    root: PathBuf,
    state: PathBuf,
    config_dir: PathBuf,
}

impl Drop for RuntimeJournalFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn interrupted_apply_fixture(scope: &str, committed: bool) -> RuntimeJournalFixture {
    let root = std::env::temp_dir().join(format!(
        "dae-product-runtime-journal-{scope}-{}-{}",
        std::process::id(),
        NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let state = root.join("daed.db");
    let config_dir = root.join("config");
    let runtime_dir = config_dir.join("runtime");
    fs::create_dir_all(&runtime_dir).unwrap();
    ensure_state_schema(&state).unwrap();
    let generation = "test-generation";
    let output = runtime_dir.join("generated.dae");
    let candidate = runtime_dir.join(format!(".generated.dae.{generation}.candidate"));
    fs::write(&output, b"old-generation").unwrap();
    fs::write(&candidate, b"new-generation").unwrap();
    let parts = prepare_runtime_apply_transaction(
        &runtime_dir,
        generation,
        &output,
        &candidate,
        Some(b"old-generation"),
    )
    .unwrap();
    let mut transaction = parts.transaction;
    transaction.activate().unwrap();
    std::mem::forget(transaction);
    set_metadata(
        &state,
        RUNTIME_GENERATION_METADATA_KEY,
        if committed {
            generation
        } else {
            "old-generation"
        },
    )
    .unwrap();
    RuntimeJournalFixture {
        root,
        state,
        config_dir,
    }
}

#[test]
fn recovery_restores_previous_file_when_database_commit_is_missing() {
    let fixture = interrupted_apply_fixture("rollback", false);

    recover_runtime_apply_transaction(&fixture.state, &fixture.config_dir).unwrap();
    recover_runtime_apply_transaction(&fixture.state, &fixture.config_dir).unwrap();

    assert_eq!(
        fs::read(fixture.config_dir.join("runtime/generated.dae")).unwrap(),
        b"old-generation"
    );
}

#[test]
fn recovery_keeps_new_file_when_database_commit_completed() {
    let fixture = interrupted_apply_fixture("commit", true);

    recover_runtime_apply_transaction(&fixture.state, &fixture.config_dir).unwrap();
    recover_runtime_apply_transaction(&fixture.state, &fixture.config_dir).unwrap();

    assert_eq!(
        fs::read(fixture.config_dir.join("runtime/generated.dae")).unwrap(),
        b"new-generation"
    );
    assert!(
        fs::read_dir(fixture.config_dir.join("runtime"))
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
    );
}
