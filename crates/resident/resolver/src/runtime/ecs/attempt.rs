//! A tcp+udp hedge or TC retry must use the same option and half-open permit.
//! The scope covers one upstream exchange, never a redirect or plain retry.
use super::*;

#[derive(Clone, Default)]
pub(super) struct Decision {
    pub(super) prefix: Option<Prefix>,
    pub(super) changed: bool,
    pub(super) trial: Option<Arc<cooldown::Trial>>,
}

pub(super) struct Frozen {
    v6: bool,
    path: Option<probe::Path>,
    decision: Decision,
}
tokio::task_local! {
    pub(super) static FROZEN: std::cell::OnceCell<Frozen>;
}

pub(super) fn decide(s: &Session, u: &ResidentDnsUpstream, t: &Target, wire: &[u8]) -> Decision {
    let compute = || {
        let mut trial = None;
        let mut changed = false;
        let mut current = s.prefix(u, t);
        if let Some(expected) = s.expected(u.index)
            && *expected != current
        {
            // A background probe may complete between cache lookup and
            // dispatch. The in-flight plain lookup stays plain.
            if expected.is_none() {
                current = None;
            } else {
                changed = true;
            }
        }
        // An expired gate may have many contenders already admitted under
        // the original prefix. The winner probes. Others send plain and
        // share with their own flight, never cache under that prefix.
        if let Some(p) = current
            && s.policy.cooldown.active(u.index)
        {
            let Some(key) = question_key(wire) else {
                s.downgraded.store(true, Ordering::Release);
                return Decision::default();
            };
            match s
                .policy
                .cooldown
                .check(u.index, p, &key, std::time::Instant::now(), true)
            {
                cooldown::Decision::Plain => {
                    s.downgraded.store(true, Ordering::Release);
                    current = None;
                }
                cooldown::Decision::Trial(permit) => trial = Some(Arc::new(permit)),
                cooldown::Decision::Normal => {}
            }
        }
        Decision {
            prefix: current,
            changed,
            trial,
        }
    };
    if !matches!(u.scheme, ResidentDnsUpstreamScheme::TcpUdp) {
        return compute();
    }
    FROZEN
        .try_with(|cell| {
            let auto = matches!(s.policy.policies.get(s.rule, u).mode, Mode::Auto);
            let v6 = t.target.is_ipv6();
            let path = auto.then(|| probe::Path::new(t));
            let original = cell.get_or_init(|| Frozen {
                v6,
                path: path.clone(),
                decision: compute(),
            });
            // A TCP policy can choose a different chain or mark. A new DNS
            // address can also be local. Never send the first path's IP there.
            if original.v6 != v6
                || original.path != path
                || (auto
                    && original.decision.prefix.is_some()
                    && !config::ecs::public_ip(t.target.ip()))
            {
                return Decision {
                    changed: true,
                    ..Decision::default()
                };
            }
            original.decision.clone()
        })
        .unwrap_or_else(|_| compute())
}
