use super::*;

impl ResidentDnsUdpMultiplexHandle {
    pub async fn exchange_once(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.exchange_once_until(payload, time::Instant::now() + self.attempt_timeout)
            .await
            .map_err(|error| error.to_string())
    }
}
