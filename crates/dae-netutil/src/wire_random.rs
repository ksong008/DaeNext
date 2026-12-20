use std::io;

thread_local! {
    static RANDOM: std::cell::RefCell<WireRandomPool<4096>> = std::cell::RefCell::default();
}

pub fn fill_wire_random_pooled(out: &mut [u8]) -> io::Result<()> {
    if out.len() > 4096 {
        return fill_wire_random(out);
    }
    RANDOM.with(|pool| pool.borrow_mut().fill(out))
}

/// Cryptographic wire material must fail closed when the OS entropy source fails.
pub fn fill_wire_random(out: &mut [u8]) -> io::Result<()> {
    getrandom::fill(out).map_err(|error| {
        out.fill(0);
        io::Error::other(format!("secure random source failed: {error}"))
    })
}

/// Bounded, lazily allocated OS-random pool for per-packet salt and nonce material.
/// Consumed bytes are never reused, including after a partially failed refill.
#[derive(Default)]
pub struct WireRandomPool<const CAPACITY: usize> {
    bytes: Vec<u8>,
    offset: usize,
    process: u32,
}

impl<const CAPACITY: usize> WireRandomPool<CAPACITY> {
    pub fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        // A child after fork must not consume its parent's buffered entropy.
        let process = std::process::id();
        if self.process != process {
            self.bytes.fill(0);
            self.bytes.clear();
            self.offset = 0;
            self.process = process;
        }
        self.fill_with(out, fill_wire_random)
    }

    fn fill_with(
        &mut self,
        out: &mut [u8],
        refill: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if out.len() > CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "random request exceeds pool capacity",
            ));
        }
        if self.bytes.len().saturating_sub(self.offset) < out.len() {
            self.bytes.resize(CAPACITY, 0);
            if let Err(error) = refill(&mut self.bytes) {
                self.bytes.fill(0);
                self.bytes.clear();
                self.offset = 0;
                return Err(error);
            }
            self.offset = 0;
        }
        let end = self.offset + out.len();
        out.copy_from_slice(&self.bytes[self.offset..end]);
        self.bytes[self.offset..end].fill(0);
        self.offset = end;
        Ok(())
    }
}

impl<const CAPACITY: usize> Drop for WireRandomPool<CAPACITY> {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

#[cfg(test)]
#[path = "../tests/unit/wire_random/tests.rs"]
mod tests;
