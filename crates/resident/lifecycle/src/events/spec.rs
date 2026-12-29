use serde_json::Value;

#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EventContext {
    #[default]
    Unknown,
    Recovered,
    ClientCancel,
    PeerReset,
    PolicyBlock,
    Alternative,
    ServiceLost,
    PlannedStop,
    Clean,
    Incomplete,
}
const _: () = assert!(size_of::<EventContext>() == 1);
impl EventContext {
    pub fn from_value(v: &Value) -> Self {
        match v.get("event_context").and_then(Value::as_str) {
            Some("Recovered") => Self::Recovered,
            Some("ClientCancel") => Self::ClientCancel,
            Some("PeerReset") => Self::PeerReset,
            Some("PolicyBlock") => Self::PolicyBlock,
            Some("Alternative") => Self::Alternative,
            Some("ServiceLost") => Self::ServiceLost,
            Some("PlannedStop") => Self::PlannedStop,
            Some("Clean") => Self::Clean,
            Some("Incomplete") => Self::Incomplete,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSpec {
    pub code: &'static str,
    pub category: &'static str,
    pub stage: &'static str,
    pub level: &'static str,
    pub is_critical: bool,
    pub retain_on_boot: bool,
    pub always_record: bool,
    pub hidden: bool,
    pub flow: bool,
    pub aggregate: bool,
}
macro_rules! registry {
    ($($code:literal,$category:literal,$stage:literal,$level:literal,$flags:literal;)*)=>{
        pub const EVENT_CODES:&[&str]=&[$($code,)*];
        fn lookup(code:&str)->Option<EventSpec> {
            let (code,category,stage,level,flags)=match code {
                $($code=>($code,$category,$stage,$level,$flags),)*
                _=>return None
            };
            Some(EventSpec{code,category,stage,level,is_critical:flags.contains('K'),retain_on_boot:flags.contains('R'),
                hidden:flags.contains('H'),aggregate:flags.contains('A'),flow:flags.contains('F'),always_record:false})
        }
    }
}
// K critical reserve, R retain on boot, H internal, A aggregate, F flow projection.
registry! {
    "health_transition","health","probe","warn","";
    "probe_detail","health","probe","debug","";
    "tcp_listener_nonblocking_failed", "tcp", "listen", "error", "KR";
    "tcp_async_listener_adopt_failed", "tcp", "listen", "error", "KR";
    "tcp_listener_readiness_failed", "tcp", "listen", "error", "KR";
    "tcp_admission_failed", "tcp", "admit", "error", "KR";
    "tcp_flow_commit_failed", "tcp", "admit", "warn", "A";
    "tcp_accept_failed", "tcp", "accept", "warn", "A";
    "tcp_route_chosen", "tcp", "route", "trace", "";
    "tcp_connection_finished", "tcp", "close", "info", "F";
    "tcp_connection_blocked", "tcp", "policy", "info", "F";
    "tcp_connection_failed", "tcp", "connect", "warn", "AF";
    "tcp_worker_started", "tcp", "start", "debug", "KH";
    "tcp_worker_stopped", "tcp", "stop", "debug", "H";
    "udp_socket_nonblocking_failed", "udp", "listen", "error", "KR";
    "udp_session_manager_async_fd_failed", "udp", "listen", "error", "KR";
    "udp_recvmmsg_fallback", "udp", "receive", "debug", "";
    "udp_receive_failed", "udp", "receive", "warn", "A";
    "udp_packet_skipped", "udp", "admit", "warn", "AF";
    "udp_packet_dropped", "udp", "policy", "warn", "A";
    "udp_route_chosen", "udp", "route", "trace", "";
    "udp_session_started", "udp", "open", "debug", "";
    "udp_session_stopped", "udp", "close", "info", "";
    "udp_packet_finished", "udp", "exchange", "trace", "F";
    "udp_reply_failed", "udp", "reply", "warn", "AF";
    "udp_exchange_failed", "udp", "exchange", "warn", "AF";
    "udp_session_manager_started", "udp", "start", "debug", "KH";
    "udp_session_manager_stopped", "udp", "stop", "debug", "H";
    "udp_dns_packet_finished", "dns", "exchange", "trace", "F";
    "dns_bind_listener_start_failed", "dns", "listen", "error", "KR";
    "dns_bind_listener_started", "dns", "listen", "info", "K";
    "dns_bind_listener_stopped", "dns", "stop", "info", "";
    "dns_bind_listener_task_failed", "dns", "listen", "warn", "A";
    "dns_bind_runtime_stopped", "dns", "stop", "debug", "";
    "dns_bind_admission_wait", "dns", "admit", "debug", "";
    "dns_bind_accept_failed", "dns", "accept", "warn", "A";
    "dns_bind_receive_failed", "dns", "receive", "warn", "A";
    "dns_bind_overloaded", "dns", "admit", "warn", "A";
    "dns_bind_dispatch_unavailable", "dns", "dispatch", "warn", "A";
    "dns_ecs", "dns", "ecs", "debug", "";
    "dns_bind_query_finished", "dns", "query", "debug", "";
    "dns_bind_response_send_failed", "dns", "reply", "warn", "A";
    "dns_bind_query_failed", "dns", "query", "warn", "A";
    "dns_path_chosen", "dns", "route", "trace", "";
    "dns_resources_stopped", "dns", "cleanup", "debug", "";
    "resident_health_scheduler_task_failed", "health", "schedule", "warn", "A";
    "resident_health_scheduler_started", "health", "start", "debug", "KH";
    "resident_health_scheduler_stopped", "health", "stop", "debug", "H";
    "resident_health_checker_started", "health", "start", "debug", "KH";
    "retired_resource_tasks_joined", "system", "cleanup", "warn", "A";
    "udp_admission_failed", "udp", "admit", "warn", "A";
    "udp_reply_dropped", "udp", "reply", "warn", "A";
    "dns_reply_dropped", "dns", "reply", "warn", "A";
}

impl EventSpec {
    pub fn resolve(code: &str, ctx: EventContext) -> Option<Self> {
        use EventContext::*;
        let mut s = lookup(code)?;
        match (code, ctx) {
            ("health_transition", Recovered) => s.level = "info",
            ("tcp_connection_failed" | "udp_exchange_failed", ClientCancel)
            | (
                "dns_bind_listener_task_failed"
                | "udp_packet_skipped"
                | "tcp_listener_readiness_failed"
                | "tcp_admission_failed",
                PlannedStop,
            )
            | ("retired_resource_tasks_joined", Clean) => {
                s.level = "debug";
                s.aggregate = false;
                s.is_critical = false;
                s.retain_on_boot = false;
            }
            ("tcp_connection_failed" | "udp_exchange_failed", PeerReset) => {
                s.level = "info";
                s.aggregate = false;
            }
            ("udp_packet_dropped", PolicyBlock) => s.level = "info",
            ("dns_bind_listener_start_failed", Alternative) => {
                s.level = "warn";
                s.aggregate = true;
                s.is_critical = false;
                s.retain_on_boot = false;
            }
            ("dns_bind_listener_task_failed", ServiceLost) => {
                s.level = "error";
                s.aggregate = false;
                s.is_critical = true;
                s.retain_on_boot = true;
            }
            _ => {}
        }
        Some(s)
    }
}
