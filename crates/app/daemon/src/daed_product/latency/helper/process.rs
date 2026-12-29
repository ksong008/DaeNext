use super::*;

pub(super) struct LatencyProbeHelperProcess {
    child: std::process::Child,
    reaped: bool,
}

impl LatencyProbeHelperProcess {
    pub(super) fn new(child: std::process::Child) -> Self {
        Self {
            child,

            reaped: false,
        }
    }

    pub(super) fn child_mut(&mut self) -> &mut std::process::Child {
        &mut self.child
    }

    pub(super) fn supervise(
        mut self,
        cancel: &LatencyJobCancellation,
        timeout: Duration,
    ) -> Result<std::process::ExitStatus, String> {
        let start = Instant::now();
        let mut term = None;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| "helper wait failed")? {
                self.reaped = true;
                return Ok(status);
            }
            if cancel.should_stop() && term.is_none() {
                // SAFETY: this object owns the unreaped child throughout.
                unsafe {
                    libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
                }
                term = Some(Instant::now());
            }
            let forced = term.is_some_and(|t| t.elapsed() >= Duration::from_secs(1));
            if forced || (term.is_none() && start.elapsed() >= timeout) {
                if self.child.kill().is_ok() && forced {
                    cancel.mark_forced();
                }
                self.child.wait().map_err(|_| "helper reap failed")?;
                self.reaped = true;
                return Err(if forced {
                    "helper killed"
                } else {
                    "helper timed out"
                }
                .to_owned());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for LatencyProbeHelperProcess {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

pub(super) fn spawn_bounded_stdout_reader(
    stdout: impl Read + Send + 'static,
    sender: std::sync::mpsc::SyncSender<Result<String, String>>,
    line_limit: usize,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = io::BufReader::new(stdout);
        loop {
            let mut line = String::new();
            let read = reader
                .by_ref()
                .take(line_limit.saturating_add(1) as u64)
                .read_line(&mut line);
            let message = match read {
                Ok(0) => return,
                Ok(_) if line.len() > line_limit => Err(format!(
                    "latency probe helper stdout line exceeds {line_limit} bytes"
                )),
                Ok(_) => Ok(line),
                Err(err) => Err(format!("read latency probe helper stdout: {err}")),
            };
            let stop = message.is_err();
            if sender.send(message).is_err() || stop {
                return;
            }
        }
    })
}

pub(super) fn spawn_bounded_stderr_reader(
    stderr: impl Read + Send + 'static,
    limit: usize,
) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = io::BufReader::new(stderr)
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes);
        if bytes.len() > limit {
            bytes.truncate(limit);
            bytes.extend_from_slice(b"\n[stderr truncated]");
        }
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

#[cfg(test)]
#[path = "../../../../tests/unit/daed_product/latency/helper/process.rs"]
mod tests;
