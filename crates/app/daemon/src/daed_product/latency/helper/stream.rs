use super::*;
pub(super) struct Frames {
    remaining: std::collections::HashMap<String, String>,
    job: String,
    generation: u64,
    bytes: usize,
    byte_limit: usize,
    seq: u64,
    ended: bool,
}
impl Frames {
    pub(super) fn new(links: &[String], id: u64, generation: u64) -> Self {
        Self {
            remaining: links
                .iter()
                .map(|link| {
                    (
                        runtime_link_hash(link),
                        control_api::subscription::runtime_execution_identity(link),
                    )
                })
                .collect(),
            job: id.to_string(),
            generation,
            bytes: 0,
            byte_limit: LATENCY_PROBE_HELPER_MAX_IO_BYTES
                .max(links.len().saturating_mul(16 * 1024)),
            seq: 0,
            ended: false,
        }
    }
    pub(super) fn consume(
        &mut self,
        line: &str,
        receive: &mut impl FnMut(&Value),
    ) -> Result<(), String> {
        self.bytes = self.bytes.saturating_add(line.len());
        if self.ended || !line.ends_with('\n') || self.bytes > self.byte_limit {
            return Err("invalid helper framing".into());
        }
        let frame: Value = serde_json::from_str(line).map_err(|_| "invalid helper json")?;
        if frame["job_id"] != self.job {
            return Err("wrong helper job".into());
        }
        if frame["type"] == "end" && frame["seq"] == self.seq && frame["reason"] == "completed" {
            self.ended = true;
            return Ok(());
        }
        let row = &frame["snapshot"];
        if frame["type"] != "result"
            || frame["seq"] != self.seq + 1
            || row["reloadGeneration"] != self.generation
        {
            return Err("invalid helper sequence or generation".into());
        }
        let hash = row["linkHash"].as_str().ok_or("missing link hash")?;
        if self
            .remaining
            .remove(hash)
            .as_deref()
            .is_none_or(|expected| row["executionIdentity"] != expected)
        {
            return Err("unknown or duplicate helper result".into());
        }
        self.seq += 1;
        receive(row);
        Ok(())
    }
    pub(super) fn finish(&self) -> Result<(), String> {
        if !self.ended || !self.remaining.is_empty() {
            return Err("incomplete helper stream".into());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/daed_product/latency/helper/stream.rs"]
mod tests;
