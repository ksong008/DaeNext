use tokio::task::JoinHandle;

use super::RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE;

pub struct ResidentOwnedTaskShutdown<T> {
    pub output: Option<T>,
    pub joined: bool,
    pub forced: bool,
    pub cancelled: bool,
    pub panicked: bool,
    pub error: Option<String>,
}

impl<T> ResidentOwnedTaskShutdown<T> {
    pub fn status(&self) -> &'static str {
        if self.completed_safely() {
            "pass"
        } else {
            "fail"
        }
    }

    pub fn safety_status(&self) -> &'static str {
        self.status()
    }

    pub fn graceful(&self) -> bool {
        self.completed_safely() && !self.forced
    }

    pub fn completion_mode(&self) -> &'static str {
        if !self.completed_safely() {
            "incomplete"
        } else if self.forced {
            "forced-bounded"
        } else if self.graceful() {
            "graceful"
        } else {
            "completed-degraded"
        }
    }

    fn completed_safely(&self) -> bool {
        self.joined && !self.panicked && (!self.cancelled || self.forced)
    }
}

pub async fn shutdown_resident_owned_task<T>(
    task: &mut JoinHandle<T>,
    deadline: tokio::time::Instant,
) -> ResidentOwnedTaskShutdown<T> {
    match tokio::time::timeout_at(deadline, &mut *task).await {
        Ok(result) => completed_task_shutdown(result, false),
        Err(_) => {
            task.abort();
            let forced_deadline =
                tokio::time::Instant::now() + RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE;
            match tokio::time::timeout_at(forced_deadline, &mut *task).await {
                Ok(result) => completed_task_shutdown(result, true),
                Err(_) => ResidentOwnedTaskShutdown {
                    output: None,
                    joined: false,
                    forced: true,
                    cancelled: false,
                    panicked: false,
                    error: Some(format!(
                        "task did not join within {}ms after abort",
                        RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE.as_millis()
                    )),
                },
            }
        }
    }
}

fn completed_task_shutdown<T>(
    result: Result<T, tokio::task::JoinError>,
    forced: bool,
) -> ResidentOwnedTaskShutdown<T> {
    match result {
        Ok(output) => ResidentOwnedTaskShutdown {
            output: Some(output),
            joined: true,
            forced,
            cancelled: false,
            panicked: false,
            error: None,
        },
        Err(error) => ResidentOwnedTaskShutdown {
            output: None,
            joined: true,
            forced,
            cancelled: error.is_cancelled(),
            panicked: error.is_panic(),
            error: Some(error.to_string()),
        },
    }
}

#[cfg(test)]
#[path = "../../tests/unit/udp/task_shutdown/tests.rs"]
mod tests;
