pub(crate) fn replace_subscription_nodes(
    conn: &rusqlite::Connection,
    subscription_id: i64,
    links: &[String],
) -> std::io::Result<Vec<serde_json::Value>> {
    let prepared = super::super::node_stage::prepare_subscription_nodes(links);
    control_api::subscription::replace_prepared_subscription_nodes(
        conn,
        subscription_id,
        &prepared.admitted,
    )
    .map(|result| result.items)
}
