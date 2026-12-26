use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use core_types::{PayloadByteReservation, PayloadByteReservationOwner};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct ResidentUdpPayloadAdmission {
    generation: u64,
    state: Arc<ResidentUdpPayloadAdmissionState>,
}

struct ResidentUdpPayloadAdmissionState {
    limit: usize,
    current: AtomicUsize,
    peak: AtomicUsize,
    rejected_packets: AtomicU64,
    rejected_bytes: AtomicU64,
}

#[derive(Debug)]
pub struct ResidentUdpPayloadPermit {
    reservation: PayloadByteReservation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentUdpPayloadAdmissionError {
    pub requested: usize,
    pub current: usize,
    pub limit: usize,
}

impl ResidentUdpPayloadAdmission {
    pub fn new(generation: u64, limit: usize) -> Self {
        Self {
            generation,
            state: Arc::new(ResidentUdpPayloadAdmissionState {
                limit: limit.max(1),
                current: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                rejected_packets: AtomicU64::new(0),
                rejected_bytes: AtomicU64::new(0),
            }),
        }
    }

    pub fn try_acquire(
        &self,
        bytes: usize,
    ) -> Result<ResidentUdpPayloadPermit, ResidentUdpPayloadAdmissionError> {
        let mut current = self.state.current.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return Err(self.reject(bytes, current));
            };
            if next > self.state.limit {
                return Err(self.reject(bytes, current));
            }
            match self.state.current.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.state.peak.fetch_max(next, Ordering::Relaxed);
                    return Ok(ResidentUdpPayloadPermit {
                        reservation: PayloadByteReservation::new(
                            Arc::clone(&self.state) as Arc<dyn PayloadByteReservationOwner>,
                            bytes,
                        ),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn reject(&self, requested: usize, current: usize) -> ResidentUdpPayloadAdmissionError {
        self.state.rejected_packets.fetch_add(1, Ordering::Relaxed);
        self.state
            .rejected_bytes
            .fetch_add(requested.min(u64::MAX as usize) as u64, Ordering::Relaxed);
        ResidentUdpPayloadAdmissionError {
            requested,
            current,
            limit: self.state.limit,
        }
    }

    pub fn limit(&self) -> usize {
        self.state.limit
    }

    pub fn current(&self) -> usize {
        self.state.current.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> Value {
        self.sample().into_report()
    }

    pub fn sample(&self) -> UdpPayloadSample {
        UdpPayloadSample {
            generation: self.generation,
            limit: self.state.limit,
            current: self.current(),
            peak: self.state.peak.load(Ordering::Relaxed),
            rejected_packets: self.state.rejected_packets.load(Ordering::Relaxed),
            rejected_bytes: self.state.rejected_bytes.load(Ordering::Relaxed),
        }
    }
}

pub struct UdpPayloadSample {
    generation: u64,
    limit: usize,
    current: usize,
    peak: usize,
    rejected_packets: u64,
    rejected_bytes: u64,
}
impl UdpPayloadSample {
    pub fn into_report(self) -> Value {
        json!({
            "generation": self.generation, "limitBytes":self.limit, "currentBytes":self.current,
            "peakBytes":self.peak, "rejectedPackets":self.rejected_packets,"rejectedBytes":self.rejected_bytes,
        })
    }
}

impl PayloadByteReservationOwner for ResidentUdpPayloadAdmissionState {
    fn release(&self, bytes: usize) {
        let _ = self
            .current
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(bytes))
            });
    }
}

impl ResidentUdpPayloadPermit {
    pub fn into_payload_reservation(self) -> PayloadByteReservation {
        self.reservation
    }
}

impl PartialEq for ResidentUdpPayloadAdmission {
    fn eq(&self, other: &Self) -> bool {
        self.generation == other.generation && self.state.limit == other.state.limit
    }
}

impl Eq for ResidentUdpPayloadAdmission {}

impl fmt::Debug for ResidentUdpPayloadAdmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentUdpPayloadAdmission")
            .field("generation", &self.generation)
            .field("limit", &self.state.limit)
            .field("current", &self.current())
            .finish()
    }
}

#[cfg(test)]
#[path = "../tests/unit/payload_admission.rs"]
mod tests;
