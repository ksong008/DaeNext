use super::*;

pub(crate) fn list_group_summaries_value(state: &Path) -> io::Result<Value> {
    list_group_summaries_value_with_runtime_selection(state, &BTreeMap::new())
}
