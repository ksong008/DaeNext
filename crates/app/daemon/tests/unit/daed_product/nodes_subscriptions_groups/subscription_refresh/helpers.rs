use super::*;

pub(in crate::daed_product) fn apply_subscription_refresh_result(
    state: &Path,
    id: i64,
    fetched_at: &str,
    links: &[String],
) -> io::Result<(bool, Vec<Value>)> {
    let content = content::SubscriptionContentReport::from_links(links);
    let source = control_api::subscription::subscription_source_by_id(state, id)?;
    let prepared = node_stage::prepare_subscription_refresh(&content);
    match control_api::subscription::apply_prepared_subscription_refresh_report(
        state, &source, fetched_at, &prepared, None,
    )? {
        control_api::subscription::SubscriptionCommitResult::Applied(applied) => {
            Ok((applied.runtime_input_changed, applied.node_import_result))
        }
        control_api::subscription::SubscriptionCommitResult::Stale => Ok((false, Vec::new())),
    }
}
