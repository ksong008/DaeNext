use crate::{GeodataKind, ProductGeodataUpdateCoordinator};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// One bounded snapshot per resource. Only the admitted generation can finish it.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    entries: Mutex<[Value; 2]>,
}

impl Progress {
    fn edit(&self, kind: GeodataKind, f: impl FnOnce(&mut Value)) {
        if let Ok(mut entries) = self.entries.lock() {
            f(&mut entries[kind as usize]);
        }
    }

    pub(crate) fn begin(&self, kind: GeodataKind, generation: u64) {
        self.edit(kind, |v| {
            *v = json!({"generation":generation,"phase":"connecting","bytes":0})
        });
    }

    pub(crate) fn finish(&self, kind: GeodataKind, generation: u64, result: &io::Result<Value>) {
        self.edit(kind, |v| {
            if v["generation"] != generation {
                return;
            }
            match result {
                Ok(response) => {
                    v["phase"] = json!("done");
                    v["changed"] = response["changed"].clone();
                    v["runtimeReloadRequired"] = json!(response["runtimeReloadRequired"] == true);
                }
                Err(err) => {
                    v["phase"] = json!("failed");
                    // Do not expose source URLs or proxy details through status polling.
                    v["reason"] = json!(match err.kind() {
                        io::ErrorKind::TimedOut => "timeout",
                        io::ErrorKind::InvalidData => "invalid",
                        _ => "transfer",
                    });
                }
            }
        })
    }
}

impl ProductGeodataUpdateCoordinator {
    pub fn progress(&self) -> Value {
        let Ok(entries) = self.progress.entries.lock() else {
            return Value::Null;
        };
        json!({"geosite":entries[GeodataKind::Geosite as usize],"geoip":entries[GeodataKind::Geoip as usize]})
    }

    pub(crate) fn writing(&self, kind: GeodataKind, bytes: u64) {
        self.progress.edit(kind, |v| {
            if !v.is_null() {
                v["phase"] = json!("writing");
                v["bytes"] = json!(bytes);
            }
        });
    }
}

// The helper process handles exactly one download. Its stdout is a private
// socket. A lost progress notification cannot affect the result file.
static HELPER: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

pub fn enable_geodata_progress() {
    HELPER.get_or_init(|| Mutex::new(None));
}

pub fn report_geodata_progress(phase: &str, bytes: u64, total: Option<u64>) {
    let Some(clock) = HELPER.get() else { return };
    let Ok(mut last) = clock.lock() else { return };
    if phase == "downloading"
        && bytes != 0
        && last.is_some_and(|t| t.elapsed() < Duration::from_millis(150))
    {
        return;
    }
    *last = Some(Instant::now());
    let _ = writeln!(
        io::stdout().lock(),
        "{} {} {}",
        phase,
        bytes,
        total.unwrap_or(0)
    );
}

pub(crate) struct ProgressReader {
    socket: UnixStream,
    partial: Vec<u8>,
}

impl ProgressReader {
    pub(crate) fn pair() -> io::Result<(Self, std::process::Stdio)> {
        let (socket, writer) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        let fd: std::os::fd::OwnedFd = writer.into();
        Ok((
            Self {
                socket,
                partial: Vec::new(),
            },
            fd.into(),
        ))
    }

    pub(crate) fn poll(
        &mut self,
        coordinator: &ProductGeodataUpdateCoordinator,
        kind: GeodataKind,
    ) {
        let mut buffer = [0u8; 512];
        while let Ok(n) = self.socket.read(&mut buffer) {
            if n == 0 {
                break;
            }
            for &b in &buffer[..n] {
                if b == b'\n' {
                    self.apply(coordinator, kind);
                    self.partial.clear();
                } else if self.partial.len() < 80 {
                    self.partial.push(b);
                }
            }
        }
    }

    fn apply(&self, coordinator: &ProductGeodataUpdateCoordinator, kind: GeodataKind) {
        let Ok(msg) = std::str::from_utf8(&self.partial) else {
            return;
        };
        let mut fields = msg.split_whitespace();
        let Some(phase @ ("downloading" | "validating")) = fields.next() else {
            return;
        };
        let Some(bytes) = fields.next().and_then(|s| s.parse::<u64>().ok()) else {
            return;
        };
        let total = fields
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v > 0);
        coordinator.progress.edit(kind, |v| {
            // Proxy downloads replay the buffered body through the same file writer.
            if !v.is_null() && bytes >= v["bytes"].as_u64().unwrap_or(0) {
                v["phase"] = json!(phase);
                v["bytes"] = json!(bytes);
                if total.is_some() || bytes == 0 {
                    v["total"] = json!(total);
                }
            }
        });
    }
}

#[cfg(test)]
#[path = "../tests/unit/progress.rs"]
mod tests;
