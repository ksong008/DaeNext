use std::future::Future;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::watch;

pub type SharedResidentStopSignal = Arc<ResidentStopSignal>;

pub struct ResidentStopSignal {
    requested: AtomicBool,
    sender: watch::Sender<bool>,
}

impl ResidentStopSignal {
    pub fn shared() -> SharedResidentStopSignal {
        let (sender, _receiver) = watch::channel(false);
        Arc::new(Self {
            requested: AtomicBool::new(false),
            sender,
        })
    }

    pub fn load(&self, ordering: Ordering) -> bool {
        self.requested.load(ordering)
    }

    pub fn store(&self, requested: bool, ordering: Ordering) {
        if self.requested.swap(requested, ordering) != requested {
            self.sender.send_replace(requested);
        }
    }

    pub fn listener(&self) -> ResidentStopListener {
        ResidentStopListener {
            receiver: self.sender.subscribe(),
        }
    }
}

pub struct ResidentStopListener {
    receiver: watch::Receiver<bool>,
}

impl ResidentStopListener {
    pub async fn cancelled(&mut self) {
        loop {
            if *self.receiver.borrow() {
                return;
            }
            if self.receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

pub async fn run_until_resident_stop<F>(
    stop: &SharedResidentStopSignal,
    future: F,
) -> Option<F::Output>
where
    F: Future,
{
    if stop.load(Ordering::Acquire) {
        return None;
    }
    let mut listener = stop.listener();
    tokio::select! {
        biased;
        _ = listener.cancelled() => None,
        output = future => Some(output),
    }
}

#[cfg(test)]
#[path = "../tests/unit/stop_signal/tests.rs"]
mod tests;
