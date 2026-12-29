use serde_json::{Value, json};

use super::{ResidentEventLogDecision, current_unix, event_log_decision};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentEventKind {
    HealthTransition,
    ProbeDetail,
    TcpConnectionFailed,
    UdpAdmissionFailed,
    UdpReplyDropped,
    DnsReplyDropped,
    RetiredResourceTasksJoined,
    DnsBindListenerStartFailed,
    DnsBindListenerTaskFailed,
    DnsBindQueryFailed,
    DnsBindResponseSendFailed,
    DnsBindOverloaded,
    DnsBindDispatchUnavailable,

    DnsEcs,
    DnsBindQueryFinished,
    DnsPathChosen,
    TcpRouteChosen,
    TcpConnectionFinished,
    TcpConnectionBlocked,
    UdpDnsPacketFinished,
    UdpPacketFinished,
    UdpPacketDropped,
    UdpPacketSkipped,
    UdpReplyFailed,
    UdpExchangeFailed,
    UdpReceiveFailed,
    UdpRecvmmsgFallback,
    UdpRouteChosen,
    UdpSessionManagerStarted,
    UdpSessionStarted,
    UdpSessionManagerStopped,
    UdpSessionStopped,
    UdpSocketNonblockingFailed,
    UdpSessionManagerAsyncFdFailed,
}

impl ResidentEventKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::HealthTransition => "health_transition",
            Self::ProbeDetail => "probe_detail",
            Self::TcpConnectionFailed => "tcp_connection_failed",
            Self::UdpAdmissionFailed => "udp_admission_failed",
            Self::UdpReplyDropped => "udp_reply_dropped",
            Self::DnsReplyDropped => "dns_reply_dropped",
            Self::RetiredResourceTasksJoined => "retired_resource_tasks_joined",
            Self::DnsBindListenerStartFailed => "dns_bind_listener_start_failed",
            Self::DnsBindListenerTaskFailed => "dns_bind_listener_task_failed",
            Self::DnsBindQueryFailed => "dns_bind_query_failed",
            Self::DnsBindResponseSendFailed => "dns_bind_response_send_failed",
            Self::DnsBindOverloaded => "dns_bind_overloaded",
            Self::DnsBindDispatchUnavailable => "dns_bind_dispatch_unavailable",

            Self::DnsEcs => "dns_ecs",
            Self::DnsBindQueryFinished => "dns_bind_query_finished",
            Self::DnsPathChosen => "dns_path_chosen",
            Self::TcpRouteChosen => "tcp_route_chosen",
            Self::TcpConnectionFinished => "tcp_connection_finished",
            Self::TcpConnectionBlocked => "tcp_connection_blocked",
            Self::UdpDnsPacketFinished => "udp_dns_packet_finished",
            Self::UdpPacketFinished => "udp_packet_finished",
            Self::UdpPacketDropped => "udp_packet_dropped",
            Self::UdpPacketSkipped => "udp_packet_skipped",
            Self::UdpReplyFailed => "udp_reply_failed",
            Self::UdpExchangeFailed => "udp_exchange_failed",
            Self::UdpReceiveFailed => "udp_receive_failed",
            Self::UdpRecvmmsgFallback => "udp_recvmmsg_fallback",
            Self::UdpRouteChosen => "udp_route_chosen",
            Self::UdpSessionManagerStarted => "udp_session_manager_started",
            Self::UdpSessionStarted => "udp_session_started",
            Self::UdpSessionManagerStopped => "udp_session_manager_stopped",
            Self::UdpSessionStopped => "udp_session_stopped",
            Self::UdpSocketNonblockingFailed => "udp_socket_nonblocking_failed",
            Self::UdpSessionManagerAsyncFdFailed => "udp_session_manager_async_fd_failed",
        }
    }

    const fn lifecycle_class(self) -> ResidentEventLifecycleClass {
        match self {
            Self::HealthTransition | Self::ProbeDetail => ResidentEventLifecycleClass::Health,
            Self::TcpConnectionFailed
            | Self::UdpAdmissionFailed
            | Self::UdpReplyDropped
            | Self::DnsReplyDropped
            | Self::RetiredResourceTasksJoined
            | Self::DnsBindListenerStartFailed
            | Self::DnsBindListenerTaskFailed
            | Self::DnsBindQueryFailed
            | Self::DnsBindResponseSendFailed
            | Self::DnsBindOverloaded
            | Self::DnsBindDispatchUnavailable => ResidentEventLifecycleClass::Error,
            Self::TcpRouteChosen | Self::TcpConnectionFinished | Self::TcpConnectionBlocked => {
                ResidentEventLifecycleClass::Flow
            }
            Self::UdpDnsPacketFinished | Self::UdpPacketFinished => {
                ResidentEventLifecycleClass::Packet
            }
            Self::UdpPacketDropped | Self::UdpPacketSkipped => ResidentEventLifecycleClass::Packet,
            Self::UdpReplyFailed
            | Self::UdpExchangeFailed
            | Self::UdpReceiveFailed
            | Self::UdpSocketNonblockingFailed
            | Self::UdpSessionManagerAsyncFdFailed => ResidentEventLifecycleClass::Error,
            Self::UdpRecvmmsgFallback => ResidentEventLifecycleClass::Debug,
            Self::UdpSessionManagerStarted | Self::UdpSessionStarted => {
                ResidentEventLifecycleClass::Startup
            }
            Self::UdpSessionManagerStopped => ResidentEventLifecycleClass::Debug,
            Self::DnsEcs
            | Self::DnsBindQueryFinished
            | Self::DnsPathChosen
            | Self::UdpRouteChosen
            | Self::UdpSessionStopped => ResidentEventLifecycleClass::Debug,
        }
    }

    const fn severity(self) -> ResidentEventSeverity {
        match self {
            Self::UdpReplyFailed
            | Self::UdpExchangeFailed
            | Self::UdpReceiveFailed
            | Self::UdpSocketNonblockingFailed
            | Self::UdpSessionManagerAsyncFdFailed => ResidentEventSeverity::Error,
            Self::UdpPacketSkipped => ResidentEventSeverity::Warning,
            _ => ResidentEventSeverity::Debug,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentEventMetadata {
    kind: ResidentEventKind,
    route_log_context: bool,
    ctx: super::EventContext,
}

impl ResidentEventMetadata {
    pub const fn new(kind: ResidentEventKind) -> Self {
        Self {
            kind,
            route_log_context: false,
            ctx: super::EventContext::Unknown,
        }
    }

    pub const fn with_context(mut self, ctx: super::EventContext) -> Self {
        self.ctx = ctx;
        self
    }
    pub fn spec(self) -> Option<super::EventSpec> {
        super::EventSpec::resolve(self.name(), self.ctx)
    }
    pub const fn with_route_log_context(mut self) -> Self {
        self.route_log_context = true;
        self
    }

    pub const fn name(self) -> &'static str {
        self.kind.name()
    }

    pub const fn has_route_log_context(self) -> bool {
        self.route_log_context
    }

    const fn class(self) -> ResidentEventLifecycleClass {
        self.kind.lifecycle_class()
    }

    const fn severity(self) -> ResidentEventSeverity {
        self.kind.severity()
    }

    /// Whether the event is retained even when filtered by the log level.
    pub fn lossless(self) -> bool {
        self.spec().is_some_and(|s| s.is_critical)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResidentEventLifecycleClass {
    Startup,
    Reload,
    Error,
    Packet,
    Flow,
    Health,
    Debug,
}

impl ResidentEventLifecycleClass {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Reload => "reload",
            Self::Error => "error",
            Self::Packet => "packet",
            Self::Flow => "flow",
            Self::Health => "health",
            Self::Debug => "debug",
        }
    }

    fn from_event_name(event_name: &str) -> Self {
        if contains_ascii_ignore_case(event_name, "fatal")
            || contains_ascii_ignore_case(event_name, "failed")
            || contains_ascii_ignore_case(event_name, "error")
            || contains_ascii_ignore_case(event_name, "panic")
        {
            Self::Error
        } else if contains_ascii_ignore_case(event_name, "reload") {
            Self::Reload
        } else if contains_ascii_ignore_case(event_name, "startup")
            || contains_ascii_ignore_case(event_name, "started")
        {
            Self::Startup
        } else if contains_ascii_ignore_case(event_name, "health")
            || contains_ascii_ignore_case(event_name, "check")
        {
            Self::Health
        } else if contains_ascii_ignore_case(event_name, "packet")
            || contains_ascii_ignore_case(event_name, "udp_exchange")
            || contains_ascii_ignore_case(event_name, "dns_udp")
        {
            Self::Packet
        } else if contains_ascii_ignore_case(event_name, "tcp")
            || contains_ascii_ignore_case(event_name, "connection")
            || contains_ascii_ignore_case(event_name, "relay")
            || contains_ascii_ignore_case(event_name, "flow")
        {
            Self::Flow
        } else {
            Self::Debug
        }
    }

    pub(super) const fn is_lossless(self, severity: ResidentEventSeverity) -> bool {
        matches!(self, Self::Startup | Self::Reload | Self::Error)
            || matches!(
                severity,
                ResidentEventSeverity::Error | ResidentEventSeverity::Fatal
            )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResidentEventSeverity {
    Trace,
    Debug,
    Info,
    Warning,
    Error,
    Fatal,
}

impl ResidentEventSeverity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::Trace => 5,
            Self::Debug => 10,
            Self::Info => 50,
            Self::Warning => 70,
            Self::Error => 90,
            Self::Fatal => 100,
        }
    }

    fn from_event_name(event_name: &str, class: ResidentEventLifecycleClass) -> Self {
        if contains_ascii_ignore_case(event_name, "fatal") {
            Self::Fatal
        } else if matches!(class, ResidentEventLifecycleClass::Error) {
            Self::Error
        } else if contains_ascii_ignore_case(event_name, "dropped")
            || contains_ascii_ignore_case(event_name, "skipped")
            || contains_ascii_ignore_case(event_name, "timeout")
            || contains_ascii_ignore_case(event_name, "timed_out")
        {
            Self::Warning
        } else if matches!(
            class,
            ResidentEventLifecycleClass::Startup
                | ResidentEventLifecycleClass::Reload
                | ResidentEventLifecycleClass::Health
        ) {
            Self::Info
        } else if contains_ascii_ignore_case(event_name, "trace") {
            Self::Trace
        } else {
            Self::Debug
        }
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|candidate| candidate.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
#[path = "../../tests/unit/events/model.rs"]
mod tests;

#[derive(Debug)]
enum EventBody {
    Ready(Value),
    Deferred(Box<dyn super::ResidentEventRecord>),
}

// Charge retained container slots and string storage. This is an accounting
// budget, not a prediction of allocator metadata or process RSS.
fn value_bytes(value: &Value) -> usize {
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(items) => {
            items.capacity() * size_of::<Value>() + items.iter().map(value_bytes).sum::<usize>()
        }
        Value::Object(items) => items
            .iter()
            .map(|(name, item)| size_of::<(String, Value)>() + name.capacity() + value_bytes(item))
            .sum(),
        _ => 0,
    }
}

#[derive(Debug)]
pub(super) struct ResidentEvent {
    value: EventBody,
    decision: ResidentEventLogDecision,
    class: ResidentEventLifecycleClass,
    severity: ResidentEventSeverity,
    ctx: super::EventContext,
    critical: bool,
    known: bool,
}

impl ResidentEvent {
    pub(super) fn new(value: Value) -> Self {
        let event_name = value.get("event").and_then(Value::as_str).unwrap_or("");
        let class = ResidentEventLifecycleClass::from_event_name(event_name);
        let severity = ResidentEventSeverity::from_event_name(event_name, class);
        let decision = event_log_decision(&value);
        let ctx = super::EventContext::from_value(&value);
        let spec = super::EventSpec::resolve(event_name, ctx);
        let critical = spec.map_or_else(
            || {
                severity == ResidentEventSeverity::Fatal
                    || matches!(
                        class,
                        ResidentEventLifecycleClass::Reload | ResidentEventLifecycleClass::Startup
                    )
            },
            |s| s.is_critical,
        );
        Self {
            value: EventBody::Ready(value),
            decision,
            class,
            severity,
            ctx,
            critical,
            known: spec.is_some(),
        }
    }

    pub(super) fn from_metadata(
        value: Value,
        metadata: ResidentEventMetadata,
        decision: ResidentEventLogDecision,
    ) -> Self {
        debug_assert_eq!(
            value.get("event").and_then(Value::as_str),
            Some(metadata.name())
        );
        let class = metadata.class();
        let severity = metadata.severity();
        Self {
            value: EventBody::Ready(value),
            decision,
            class,
            severity,
            ctx: metadata.ctx,
            critical: metadata.lossless(),
            known: true,
        }
    }

    pub(super) fn from_record(
        value: Box<dyn super::ResidentEventRecord>,
        metadata: ResidentEventMetadata,
        decision: ResidentEventLogDecision,
    ) -> Self {
        let severity = metadata.severity();
        Self {
            value: EventBody::Deferred(value),
            decision,
            class: metadata.class(),
            severity,
            ctx: metadata.ctx,
            critical: metadata.lossless(),
            known: true,
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        let body = match &self.value {
            EventBody::Ready(value) => value_bytes(value),
            EventBody::Deferred(record) => record.retained_bytes(),
        };
        size_of::<Self>()
            .saturating_add(body)
            .saturating_add(self.decision.level.as_ref().map_or(0, String::capacity))
    }

    pub(super) fn class(&self) -> ResidentEventLifecycleClass {
        self.class
    }

    pub(super) fn lossless(&self) -> bool {
        self.critical || (!self.known && self.class.is_lossless(self.severity))
    }

    /// Retain the public Startup classification and filtering of per-flow UDP
    /// starts without letting them take the runtime's lifecycle reserve.
    pub(super) fn is_critical(&self) -> bool {
        self.critical
    }
    pub(super) fn should_persist(&self) -> bool {
        self.decision.persist || self.lossless()
    }

    pub(super) fn into_serializable_value(self) -> Value {
        let mut value = match self.value {
            EventBody::Ready(value) => value,
            EventBody::Deferred(record) => record.into_value(),
        };
        if let Value::Object(map) = &mut value {
            if self.ctx != super::EventContext::Unknown {
                map.insert("event_context".into(), json!(format!("{:?}", self.ctx)));
            }
            map.entry("eventSchemaVersion".to_owned())
                .or_insert_with(|| json!(1));
            map.entry("timestampUnix".to_owned())
                .or_insert_with(|| json!(current_unix()));
            map.entry("severity".to_owned())
                .or_insert_with(|| json!(self.severity.as_str()));
            map.entry("priority".to_owned())
                .or_insert_with(|| json!(self.severity.priority()));
            map.entry("lifecycleClass".to_owned())
                .or_insert_with(|| json!(self.class.as_str()));
            if let Some(level) = self.decision.level.as_deref() {
                map.entry("residentLogLevel".to_owned())
                    .or_insert_with(|| json!(level));
            }
        }
        value
    }
}

#[derive(Debug)]
pub(super) struct ResidentEventPersistOutcome {
    pub(super) persisted: bool,
    pub(super) pruned: bool,
}
