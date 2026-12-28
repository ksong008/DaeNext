use std::time::Instant;

#[derive(Clone)]
pub struct XhttpXmuxStateSignal {
    sender: tokio::sync::watch::Sender<()>,
}

pub struct XhttpXmuxStateWait {
    receiver: tokio::sync::watch::Receiver<()>,
    deadline: Option<Instant>,
}

impl XhttpXmuxStateSignal {
    pub fn new() -> Self {
        let (sender, _) = tokio::sync::watch::channel(());
        Self { sender }
    }

    pub fn waiter(&self, deadline: Option<Instant>) -> XhttpXmuxStateWait {
        XhttpXmuxStateWait {
            receiver: self.sender.subscribe(),
            deadline,
        }
    }

    pub fn notify(&self) {
        self.sender.send_modify(|_| {});
    }
}

impl XhttpXmuxStateWait {
    pub(super) fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(self.deadline.map_or(deadline, |d| d.min(deadline)));
        self
    }

    pub async fn wait(mut self) {
        if let Some(deadline) = self.deadline {
            tokio::select! {
                _ = self.receiver.changed() => {}
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
            }
        } else {
            let _ = self.receiver.changed().await;
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/xhttp/xmux/state_signal.rs"]
mod tests;
