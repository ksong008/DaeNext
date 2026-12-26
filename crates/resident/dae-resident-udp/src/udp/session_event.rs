use super::*;
use dae_resident_core::events::{ResidentEventRecord, append_event_record};
use serde_json::Value;
use std::path::Path;

#[derive(Debug)]
pub(super) enum Identity {
    Proxy(UdpSessionKey),
    Direct(UdpDirectSessionKey),
}

#[derive(Debug)]
pub(super) struct End {
    pub(super) reason: String,
    pub(super) packets: u64,
    pub(super) queued_dropped: usize,
}

#[derive(Debug)]
struct SessionEvent {
    identity: Identity,
    end: Option<End>,
}

pub(super) fn append(path: &Path, lock: &Mutex<()>, identity: Identity, end: Option<End>) {
    append_event_record(path, lock, SessionEvent { identity, end });
}

impl ResidentEventRecord for SessionEvent {
    fn metadata(&self) -> ResidentEventMetadata {
        ResidentEventMetadata::new(if self.end.is_some() {
            ResidentEventKind::UdpSessionStopped
        } else {
            ResidentEventKind::UdpSessionStarted
        })
    }
    fn retained_bytes(&self) -> usize {
        let strings = match &self.identity {
            Identity::Proxy(key) => key.identity_bytes(),
            Identity::Direct(_) => 0,
        };
        size_of::<Self>() + strings + self.end.as_ref().map_or(0, |end| end.reason.capacity())
    }
    fn into_value(self: Box<Self>) -> Value {
        let mut event = json!({"event":self.metadata().name()});
        event["packetSession"] = match &self.identity {
            Identity::Proxy(key) => key.to_value(),
            Identity::Direct(key) => key.to_value(),
        };
        if let Some(end) = self.end {
            event["reason"] = Value::String(end.reason);
            event["packet_count"] = end.packets.into();
            event["queued_dropped"] = end.queued_dropped.into();
        }
        event
    }
}

#[cfg(test)]
#[path = "../../tests/unit/udp/session_event.rs"]
mod tests;
