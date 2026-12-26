use super::*;
struct FreshProductState {
    root: PathBuf,
    state: PathBuf,
}

impl FreshProductState {
    fn new(scope: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "dae-product-subscription-{scope}-{}",
            fastrand::u64(..)
        ));
        fs::create_dir_all(&root).unwrap();
        let state = root.join("state.db");
        let connection = rusqlite::Connection::open(&state).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE daed_product_metadata (
                        key TEXT PRIMARY KEY NOT NULL,
                        value TEXT NOT NULL
                    );",
            )
            .unwrap();
        Self { root, state }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn state(&self) -> &Path {
        &self.state
    }

    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.state).unwrap()
    }
}

impl Drop for FreshProductState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn interrupted_persist_fixture(
    scope: &str,
    database_committed: bool,
) -> (FreshProductState, PathBuf) {
    let fixture = FreshProductState::new(scope);
    let config_dir = fixture.root().join("config");
    let target = config_dir.join("persist.d/source.sub");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"old-content").unwrap();
    let content = PersistedSubscriptionContent::Bytes {
        path: &target,
        bytes: b"new-content",
    };
    let mut prepared = PreparedSubscriptionPersist::prepare(7, content).unwrap();
    prepared.activate().unwrap();
    if database_committed {
        let conn = fixture.connection();
        prepared.record_generation(&conn).unwrap();
    }
    std::mem::forget(prepared);
    (fixture, config_dir)
}

#[test]
fn recovery_restores_old_content_without_database_generation() {
    let (fixture, config_dir) = interrupted_persist_fixture("subscription-persist-rollback", false);

    recover_subscription_persist_transaction(fixture.state(), &config_dir).unwrap();
    recover_subscription_persist_transaction(fixture.state(), &config_dir).unwrap();

    assert_eq!(
        fs::read(config_dir.join("persist.d/source.sub")).unwrap(),
        b"old-content"
    );
}

#[test]
fn dropping_uncommitted_persist_restores_old_content() {
    let fixture = FreshProductState::new("subscription-persist-drop-rollback");
    let target = fixture.root().join("config/persist.d/source.sub");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"old-content").unwrap();
    let content = PersistedSubscriptionContent::Bytes {
        path: &target,
        bytes: b"new-content",
    };
    let mut prepared = PreparedSubscriptionPersist::prepare(7, content).unwrap();
    prepared.activate().unwrap();

    drop(prepared);

    assert_eq!(fs::read(&target).unwrap(), b"old-content");
    assert!(
        fs::read_dir(target.parent().unwrap())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
    );
}

#[test]
fn recovery_keeps_new_content_with_committed_database_generation() {
    let (fixture, config_dir) = interrupted_persist_fixture("subscription-persist-commit", true);

    recover_subscription_persist_transaction(fixture.state(), &config_dir).unwrap();
    recover_subscription_persist_transaction(fixture.state(), &config_dir).unwrap();

    assert_eq!(
        fs::read(config_dir.join("persist.d/source.sub")).unwrap(),
        b"new-content"
    );
    assert!(
        fs::read_dir(config_dir.join("persist.d"))
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
    );
}
