use std::io::{self, Read, Write};
use std::thread;
use std::time::Duration;

use super::{SharedTlsFragmentStats, TlsFragmentOptions, TlsFragmentPlan, TlsFragmentPlanner};

pub struct TlsFragmentingStream<S> {
    inner: S,
    planner: TlsFragmentPlanner,
    stats: SharedTlsFragmentStats,
}

impl<S> TlsFragmentingStream<S> {
    pub fn new(inner: S, options: TlsFragmentOptions, stats: SharedTlsFragmentStats) -> Self {
        Self {
            inner,
            planner: TlsFragmentPlanner::with_reports(options),
            stats,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> Read for TlsFragmentingStream<S>
where
    S: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S> Write for TlsFragmentingStream<S>
where
    S: Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let plan = self
            .planner
            .push(buf)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        write_tls_fragment_plan(&mut self.inner, &plan)?;
        self.record_reports(&plan);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let plan = self.planner.finish_incomplete();
        write_tls_fragment_plan(&mut self.inner, &plan)?;
        self.record_reports(&plan);
        self.inner.flush()
    }
}

impl<S> TlsFragmentingStream<S> {
    fn record_reports(&self, plan: &TlsFragmentPlan) {
        if plan.reports().is_empty() {
            return;
        }
        let mut stats = self.stats.lock().unwrap_or_else(|poisoned| {
            let mut stats = poisoned.into_inner();
            *stats = super::TlsFragmentStats::default();
            self.stats.clear_poison();
            stats
        });
        stats.writes.extend_from_slice(plan.reports());
    }
}

fn write_tls_fragment_plan<S>(inner: &mut S, plan: &TlsFragmentPlan) -> io::Result<()>
where
    S: Write,
{
    let mut start = 0;
    for segment in plan.segments() {
        if segment.delay_before_ms != 0 {
            thread::sleep(Duration::from_millis(segment.delay_before_ms));
        }
        inner.write_all(&plan.bytes()[start..segment.end])?;
        start = segment.end;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/shared_transport/tls_fragment/sync_writer/tests.rs"]
mod tests;
