use super::{AppState, Arc, Value, hex_encode, json};

pub(in crate::daed_product) const RUNTIME_GROUP_SELECTION_EVENT: &str = "runtime.group-selection";

#[derive(Clone)]
pub(super) struct GroupFrame {
    digest: [u8; 32],
    pub(super) version: u64,
    pub(super) bytes: Arc<[u8]>,
}

impl GroupFrame {
    pub(super) fn sample(previous: Option<&Self>, version: u64, digest: [u8; 32]) -> Self {
        if let Some(last) = previous
            && last.digest == digest
        {
            return last.clone();
        }
        // The sole variable field is a hex digest, safe to insert verbatim.
        let bytes = format!(
            "event: {RUNTIME_GROUP_SELECTION_EVENT}\ndata: {{\"generation\":\"sha256:{}\"}}\n\n",
            hex_encode(&digest)
        );
        Self {
            digest,
            version,
            bytes: bytes.into_bytes().into(),
        }
    }
}

pub(in crate::daed_product) fn initial_group_selection_event(app: &AppState) -> Value {
    match app.runtime.group_selector_digest() {
        Ok(digest) => json!({"generation":format!("sha256:{}",hex_encode(&digest))}),
        Err(_) => Value::Null,
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/sse_runtime/group_selection_events.rs"]
mod tests;
