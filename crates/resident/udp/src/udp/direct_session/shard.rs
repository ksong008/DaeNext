use super::*;

type Packet = ManagedDirectUdpPacket;

#[derive(Default)]
enum Phase {
    #[default]
    Opening,
    Ready(Arc<tokio::net::UdpSocket>),
    Draining,
}

#[derive(Default)]
struct State {
    phase: Phase,
    outstanding: usize,
    fast_packets: u64,
    last_send: Option<time::Instant>,
}

// The sender and the socket driver are polled by the same physical shard.
// Protect the short nonblocking send/close boundary even if the two halves
// are driven by different executors. Never hold this lock across an await.
#[derive(Default)]
pub(super) struct DirectProgress(Mutex<State>);

impl DirectProgress {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn complete(&self, socket: Option<&Arc<tokio::net::UdpSocket>>, count: usize) {
        let mut state = self.lock();
        state.outstanding -= count;
        if let Some(socket) = socket
            && matches!(state.phase, Phase::Opening)
        {
            state.phase = Phase::Ready(socket.clone());
        }
    }

    pub(super) fn observe(
        &self,
        last: time::Instant,
        timeout: Duration,
        rx: &mut mpsc::Receiver<Packet>,
    ) -> time::Instant {
        let mut state = self.lock();
        let last = last.max(state.last_send.unwrap_or(last));
        if state.outstanding == 0 && time::Instant::now() >= last + timeout {
            state.phase = Phase::Draining;
            rx.close();
        }
        last
    }

    pub(super) fn seal(&self, rx: &mut mpsc::Receiver<Packet>) -> u64 {
        let mut state = self.lock();
        state.phase = Phase::Draining;
        rx.close();
        state.fast_packets
    }
}

/// One fixed-target logical flow. Poll the returned driver on its owning shard.
/// Only opening, backpressure and ordered retries use the bounded queue.
pub struct UdpDirectFlow {
    progress: Arc<DirectProgress>,
    key: UdpDirectSessionKey,
    context: UdpDirectSessionActorContext,
    sender: mpsc::Sender<Packet>,
}

impl UdpDirectFlow {
    pub fn new(
        key: UdpDirectSessionKey,
        context: UdpDirectSessionActorContext,
        depth: usize,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (sender, receiver) = mpsc::channel(depth.max(1));
        let progress = Arc::new(DirectProgress::default());
        let flow = Self {
            progress: progress.clone(),
            key: key.clone(),
            context: context.clone(),
            sender,
        };
        (
            flow,
            drive_direct_session(key, context, receiver, Some(progress)),
        )
    }

    pub fn try_send(
        &mut self,
        mut packet: Packet,
    ) -> Result<(), mpsc::error::TrySendError<Packet>> {
        let mut state = self.progress.lock();
        if matches!(state.phase, Phase::Draining)
            || self.sender.is_closed()
            || self.context.actor_stop.load(Ordering::Acquire)
        {
            return Err(mpsc::error::TrySendError::Closed(packet));
        }
        // A dequeued, still pending send also counts. Testing only queue
        // emptiness would permit a later datagram to overtake it.
        if state.outstanding == 0
            && let Phase::Ready(socket) = &state.phase
        {
            match socket.try_send_to(&packet.payload, self.key.original_destination()) {
                Ok(sent) => {
                    state.fast_packets += 1;
                    state.last_send = Some(time::Instant::now());
                    self.context.metrics.add_upload(sent);
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    drop(state);
                    self.report_error(packet, error);
                    return Ok(());
                }
            }
        }
        if let Some(work) = packet.work.as_mut() {
            work.transition(ResidentUdpWorkStage::Session);
        }
        self.sender.try_send(packet)?;
        state.outstanding += 1;
        Ok(())
    }

    fn report_error(&self, packet: Packet, error: std::io::Error) {
        // Only WouldBlock is retryable. Surface permanent errors in the same
        // event as a queued send; the datagram has already been consumed.
        append_udp_direct_exchange_failed(
            &self.context,
            &self.key,
            self.key.original_destination(),
            packet.payload.len(),
            Some(packet.dscp),
            format!("send direct UDP datagram: {error}"),
        );
    }
}
