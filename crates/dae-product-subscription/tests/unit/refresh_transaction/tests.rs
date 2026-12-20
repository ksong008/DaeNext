use super::*;
use crate::{PreparedSubscriptionNodes, SubscriptionContentKind};
use dae_product_persistence::{ensure_state_schema, open_state_connection};
use rusqlite::params;
use std::sync::atomic::{AtomicUsize, Ordering};

struct PreparedCallback {
    calls: AtomicUsize,
}

impl SubscriptionRefreshCallbacks for PreparedCallback {
    fn fetch_subscription(
        &self,
        _state: &Path,
        _config_dir: &Path,
        _source: &SubscriptionSourceIdentity,
    ) -> io::Result<SubscriptionRefreshFetch> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(SubscriptionRefreshFetch::Prepared {
            prepared: PreparedSubscriptionRefresh {
                content_kind: SubscriptionContentKind::PlainText,
                source_node_count: 0,
                invalid_source_count: 0,
                empty: true,
                nodes: PreparedSubscriptionNodes::default(),
                persist_content: false,
            },
            persist: None,
        })
    }
}

#[test]
fn refresh_callback_owns_fetch_and_product_owns_commit() {
    let directory = std::env::temp_dir().join(format!(
        "dae-product-subscription-refresh-{}",
        fastrand::u64(..)
    ));
    let state = directory.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let connection = open_state_connection(&state).unwrap();
    connection
        .execute(
            "INSERT INTO subscriptions(link, tag, use_proxy) VALUES(?1, ?2, 0)",
            params!["file://source", "source"],
        )
        .unwrap();
    let id = connection.last_insert_rowid();
    drop(connection);

    let callbacks = PreparedCallback {
        calls: AtomicUsize::new(0),
    };
    let report =
        refresh_subscription_from_remote_with_callbacks(&callbacks, &state, &directory, id)
            .unwrap();

    assert_eq!(callbacks.calls.load(Ordering::Relaxed), 1);
    assert_eq!(report["fetched"], true);
    let connection = open_state_connection(&state).unwrap();
    assert_eq!(
        connection
            .query_row(
                "SELECT status FROM subscriptions WHERE id = ?1",
                params![id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "fetched"
    );
    drop(connection);
    std::fs::remove_dir_all(directory).unwrap();
}
