use super::*;
use crate::plan::ResidentUdpExecutorFactory;
use mpsc::error::TrySendError;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

type Packet = ManagedUdpPacket;
type Driver = Pin<Box<dyn Future<Output = ()> + Send>>;
type Shared = Arc<Mutex<Local>>;

// Only offer directly when the protocol is waiting for input. No packet may
// cross an earlier send, a channel backlog or a pending handshake.
#[derive(Default)]
pub(super) enum Input {
    #[default]
    Busy,
    Waiting,
    Offered(Packet),
}
pub(super) type Handoff = Arc<Mutex<Input>>;

// The handoff only swaps complete enum values. Even after an unwind the
// current variant still identifies who owns the packet.
fn lock_input(handoff: &Handoff) -> std::sync::MutexGuard<'_, Input> {
    handoff
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) async fn receive(
    rx: &mut mpsc::Receiver<Packet>,
    handoff: Option<&Handoff>,
) -> Option<Packet> {
    let Some(handoff) = handoff else {
        return rx.recv().await;
    };
    std::future::poll_fn(|cx| {
        let mut input = lock_input(handoff);
        if let Input::Offered(packet) = std::mem::take(&mut *input) {
            return Poll::Ready(Some(packet));
        }
        let polled = rx.poll_recv(cx);
        if polled.is_pending() {
            *input = Input::Waiting;
        }
        polled
    })
    .await
}

struct Local {
    future: Option<Driver>,
    panic: Option<Box<dyn std::any::Any + Send>>,
    waker: Option<Waker>,
    input: Handoff,
}

impl Local {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(driver) = self.future.as_mut() else {
            self.waker = None;
            return Poll::Ready(());
        };
        // An offer polls outside run_driver. Report an inline panic through
        // the same isolated completion path as a readiness-driven panic.
        let polled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driver.as_mut().poll(cx)));
        if !matches!(polled, Ok(Poll::Pending)) {
            self.panic = polled.err();
            self.future = None;
            self.waker = None;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn offer(&mut self, packet: Packet) -> Result<(), Packet> {
        let Some(waker) = self.waker.take() else {
            return Err(packet);
        };
        {
            let mut input = lock_input(&self.input);
            if !matches!(*input, Input::Waiting) {
                self.waker = Some(waker);
                return Err(packet);
            }
            *input = Input::Offered(packet);
        }
        // Poll with the owning shard's child waker, including on the first
        // WouldBlock. A completed driver must still be collected by its owner.
        if self.poll(&mut Context::from_waker(&waker)).is_ready() {
            waker.wake();
        } else {
            self.waker = Some(waker);
        }
        let mut input = lock_input(&self.input);
        match std::mem::take(&mut *input) {
            Input::Offered(packet) => Err(packet),
            state => {
                *input = state;
                Ok(())
            }
        }
    }
}

pub struct UdpProxyFlow {
    startup: Option<std::sync::Weak<cold::Startup>>,
    sender: mpsc::Sender<Packet>,
    local: Option<std::sync::Weak<Mutex<Local>>>,
}

pub struct UdpProxyDriver(Execution);
enum Execution {
    Local(Shared),
    Task(Driver),
}

impl UdpProxyDriver {
    pub fn is_local(&self) -> bool {
        matches!(self.0, Execution::Local(_))
    }
}

impl Future for UdpProxyDriver {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match &mut self.get_mut().0 {
            Execution::Task(driver) => driver.as_mut().poll(cx),
            Execution::Local(driver) => {
                // A partially polled future cannot safely be resumed after an
                // unwind through the driver lock. Retire only this flow.
                let Ok(mut driver) = driver.lock() else {
                    return Poll::Ready(());
                };
                if driver
                    .waker
                    .as_ref()
                    .is_none_or(|w| !w.will_wake(cx.waker()))
                {
                    driver.waker = Some(cx.waker().clone());
                }
                let result = driver.poll(cx);
                if let Some(panic) = driver.panic.take() {
                    drop(driver);
                    std::panic::resume_unwind(panic);
                }
                result
            }
        }
    }
}

impl UdpProxyFlow {
    pub fn new(
        key: UdpSessionKey,
        upstream: Arc<UdpSessionUpstream>,
        context: UdpSessionActorContext,
        depth: usize,
    ) -> (Self, UdpProxyDriver) {
        Self::with_cold_start(key, upstream, context, depth, false)
    }

    pub fn with_cold_start(
        key: UdpSessionKey,
        upstream: Arc<UdpSessionUpstream>,
        context: UdpSessionActorContext,
        depth: usize,
        enable: bool,
    ) -> (Self, UdpProxyDriver) {
        let (sender, rx) = mpsc::channel(depth);
        let startup = (enable
            && depth == ResidentRuntimeProfile::LowMemory.udp_session_queue_depth_default()
            && !upstream.force_proxy_packet
            && key.original_destination().port() != RESIDENT_DNS_DEFAULT_PORT
            && matches!(
                upstream.proxy.execution().udp,
                ResidentUdpExecutorFactory::VlessStandard(_)
                    | ResidentUdpExecutorFactory::VlessMuxXudp
                    | ResidentUdpExecutorFactory::VlessVisionXudp
            ))
        .then(|| cold::Startup::new(Arc::clone(&context.metrics)));
        let watch = startup.as_ref().map(|s| (Arc::downgrade(s), s.deadline));
        let local = !upstream.force_proxy_packet
            && key.original_destination().port() != RESIDENT_DNS_DEFAULT_PORT
            && upstream.proxy.chain_parent.is_none()
            && matches!(
                upstream.proxy.execution().udp,
                ResidentUdpExecutorFactory::Hysteria2Datagram
                    | ResidentUdpExecutorFactory::TuicPacket(TuicUdpRelayMode::Native)
            );
        let input = local.then(Handoff::default);
        let run = drive_proxy(
            key,
            upstream,
            context,
            cold::Inbox::new(rx, startup),
            input.clone(),
        );
        let (future, startup): (Driver, _) = match watch {
            Some((state, deadline)) => (
                Box::pin(cold::Startup::watch(state.clone(), deadline, run)),
                Some(state),
            ),
            None => (Box::pin(run), None),
        };
        if let Some(input) = input {
            let shared = Arc::new(Mutex::new(Local {
                future: Some(future),
                panic: None,
                waker: None,
                input,
            }));
            (
                Self {
                    startup,
                    sender,
                    local: Some(Arc::downgrade(&shared)),
                },
                UdpProxyDriver(Execution::Local(shared)),
            )
        } else {
            (
                Self {
                    startup,
                    sender,
                    local: None,
                },
                UdpProxyDriver(Execution::Task(future)),
            )
        }
    }

    pub fn try_send(&mut self, mut packet: Packet) -> Result<(), TrySendError<Packet>> {
        if let Some(local) = self.local.as_ref().and_then(std::sync::Weak::upgrade)
            && !self.sender.is_closed()
            && self.sender.capacity() == self.sender.max_capacity()
        {
            let Ok(mut driver) = local.lock() else {
                return Err(TrySendError::Closed(packet));
            };
            packet = match driver.offer(packet) {
                Ok(()) => return Ok(()),
                Err(returned) => returned,
            };
        }
        if let Some(start) = &self.startup {
            if let Some(start) = start.upgrade() {
                return start.send(&self.sender, packet);
            }
            self.startup = None;
        }
        self.sender.try_send(packet)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_actor/input.rs"]
mod tests;
