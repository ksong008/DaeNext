use super::*;
use sha2::Sha256;

pub(in crate::daed_product) const RUNTIME_GROUP_SELECTION_EVENT: &str = "runtime.group-selection";

#[derive(Default)]
pub(super) struct RuntimeGroupSelectionEventTracker {
    previous: Option<BTreeMap<String, Value>>,
}

impl RuntimeGroupSelectionEventTracker {
    pub(super) fn observe_app(&mut self, app: &AppState) -> Option<Value> {
        self.observe(app.runtime.group_selector_snapshot_map())
    }

    fn observe(&mut self, snapshot: BTreeMap<String, Value>) -> Option<Value> {
        if self.previous.as_ref() == Some(&snapshot) {
            return None;
        }
        let generation = group_selection_generation(&snapshot);
        self.previous = Some(snapshot);
        Some(json!({"generation": generation}))
    }
}

pub(in crate::daed_product) fn initial_group_selection_event(app: &AppState) -> Value {
    let snapshot = app.runtime.group_selector_snapshot_map();
    json!({"generation": group_selection_generation(&snapshot)})
}

fn group_selection_generation(snapshot: &BTreeMap<String, Value>) -> String {
    let mut hasher = Sha256::default();
    for (group_name, selection) in snapshot {
        update_length_prefixed(&mut hasher, group_name.as_bytes());
        let selection = selection.to_string();
        update_length_prefixed(&mut hasher, selection.as_bytes());
    }
    format!("sha256:{}", hex_encode(&sha2::Digest::finalize(hasher)))
}

fn update_length_prefixed(hasher: &mut Sha256, value: &[u8]) {
    sha2::Digest::update(hasher, (value.len() as u64).to_be_bytes());
    sha2::Digest::update(hasher, value);
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/sse_runtime/group_selection_events/tests.rs"]
mod tests;
