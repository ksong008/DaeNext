use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;

use crate::route::RouteRule;
use crate::tcp_route_dial::{
    RouteDialTcpPlan, RouteDialTcpPlanInput, TcpDialMode, route_dial_tcp_plan,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ActiveL4 {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ActiveHandoffKey {
    pub l4: ActiveL4,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveTcpHandoffInput {
    pub key: ActiveHandoffKey,
    pub dial_mode: TcpDialMode,
    pub initial_outbound: u8,
    pub sniffed_domain: Option<String>,
    pub domain_is_real: bool,
    pub initial_mark: u32,
    pub so_mark_from_dae: u32,
    pub mptcp: bool,
    pub route_rules: Vec<RouteRule>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveUdpHandoffInput {
    pub key: ActiveHandoffKey,
    pub outbound: u8,
    pub sniffed_domain: Option<String>,
    pub mark: u32,
    pub must: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActiveHandoffDecision {
    Tcp {
        key: ActiveHandoffKey,
        sniffed_domain: Option<String>,
        sniff_used: bool,
        plan: Box<RouteDialTcpPlan>,
        requires_outbound_adapter: bool,
    },
    Udp {
        key: ActiveHandoffKey,
        outbound: u8,
        sniffed_domain: Option<String>,
        sniff_used: bool,
        mark: u32,
        must: bool,
        requires_outbound_adapter: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveHandoffError {
    pub expected: ActiveL4,
    pub actual: ActiveL4,
}

impl fmt::Display for ActiveHandoffError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "active handoff L4 mismatch: expected {:?}, got {:?}",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for ActiveHandoffError {}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ActiveHandoffState {
    decisions: HashMap<ActiveHandoffKey, ActiveHandoffDecision>,
}

impl ActiveHandoffState {
    pub fn apply_tcp(
        &mut self,
        input: ActiveTcpHandoffInput,
    ) -> Result<ActiveHandoffDecision, ActiveHandoffError> {
        if input.key.l4 != ActiveL4::Tcp {
            return Err(ActiveHandoffError {
                expected: ActiveL4::Tcp,
                actual: input.key.l4,
            });
        }
        let domain = input.sniffed_domain.clone().unwrap_or_default();
        let plan = route_dial_tcp_plan(&RouteDialTcpPlanInput {
            dial_mode: input.dial_mode,
            initial_outbound: input.initial_outbound,
            destination: input.key.destination,
            domain,
            domain_is_real: input.domain_is_real,
            initial_mark: input.initial_mark,
            so_mark_from_dae: input.so_mark_from_dae,
            mptcp: input.mptcp,
            route_rules: input.route_rules,
        });
        let decision = ActiveHandoffDecision::Tcp {
            key: input.key,
            sniffed_domain: input.sniffed_domain.clone(),
            sniff_used: input.sniffed_domain.is_some(),
            plan: Box::new(plan),
            requires_outbound_adapter: true,
        };
        self.decisions.insert(input.key, decision.clone());
        Ok(decision)
    }

    pub fn apply_udp(
        &mut self,
        input: ActiveUdpHandoffInput,
    ) -> Result<ActiveHandoffDecision, ActiveHandoffError> {
        if input.key.l4 != ActiveL4::Udp {
            return Err(ActiveHandoffError {
                expected: ActiveL4::Udp,
                actual: input.key.l4,
            });
        }
        let decision = ActiveHandoffDecision::Udp {
            key: input.key,
            outbound: input.outbound,
            sniffed_domain: input.sniffed_domain.clone(),
            sniff_used: input.sniffed_domain.is_some(),
            mark: input.mark,
            must: input.must,
            requires_outbound_adapter: true,
        };
        self.decisions.insert(input.key, decision.clone());
        Ok(decision)
    }

    pub fn remove(&mut self, key: &ActiveHandoffKey) -> Option<ActiveHandoffDecision> {
        self.decisions.remove(key)
    }

    pub fn get(&self, key: &ActiveHandoffKey) -> Option<&ActiveHandoffDecision> {
        self.decisions.get(key)
    }

    pub fn len(&self) -> usize {
        self.decisions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.decisions.is_empty()
    }
}

#[cfg(test)]
#[path = "../tests/unit/active_handoff/tests.rs"]
mod tests;
