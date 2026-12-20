use std::pin::Pin;
use std::time::Duration;

use tokio::time::{self, Sleep};

pub fn resident_relay_idle_deadline(timeout: Duration) -> Sleep {
    time::sleep(timeout)
}

pub fn reset_resident_relay_idle_deadline(deadline: Pin<&mut Sleep>, timeout: Duration) {
    deadline.reset(time::Instant::now() + timeout);
}

#[cfg(test)]
#[path = "../tests/unit/relay_deadline/tests.rs"]
mod tests;
