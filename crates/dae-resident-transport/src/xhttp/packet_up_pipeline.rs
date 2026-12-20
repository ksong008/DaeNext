use super::client_io::{
    begin_xhttp_packet_up_request, replace_xhttp_packet_up_client, reserve_xhttp_packet_up_post,
};
use super::*;
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};

pub struct XhttpPacketUpPipeline {
    completions: FuturesUnordered<XhttpPacketUpCompletion>,
    completion_error: Option<String>,
    max_in_flight: usize,
    max_post_bytes: usize,
    min_post_interval_ms: (i32, i32),
    last_post_started: Option<time::Instant>,
}

impl XhttpPacketUpPipeline {
    pub fn for_upload(upload: &XhttpUploadClient) -> Self {
        let settings = match upload {
            XhttpUploadClient::H1 { endpoint, .. }
            | XhttpUploadClient::H2 { endpoint, .. }
            | XhttpUploadClient::H3 { endpoint, .. } => &endpoint.settings,
        };
        let max_in_flight = match upload {
            XhttpUploadClient::H1 { pool, .. } => pool.limit(),
            _ => ResidentXhttpSettingsPlan::client_max_in_flight_posts(),
        };
        let max_post_bytes = usize::try_from(ResidentXhttpSettingsPlan::sample_range(
            settings.normalized_sc_max_each_post_bytes(),
        ))
        .unwrap_or(usize::MAX)
        .clamp(1, ResidentXhttpSettingsPlan::client_max_post_bytes());
        Self {
            completions: FuturesUnordered::new(),
            completion_error: None,
            max_in_flight,
            max_post_bytes,
            min_post_interval_ms: settings.normalized_sc_min_posts_interval_ms(),
            last_post_started: None,
        }
    }

    pub async fn send(
        &mut self,
        upload: &mut XhttpUploadClient,
        session_id: &str,
        seq: &mut u64,
        mut payload: Bytes,
    ) -> Result<(), String> {
        loop {
            let chunk = self.take_post_chunk(&mut payload);
            self.send_one(upload, session_id, seq, chunk).await?;
            self.poll_ready()?;
            if payload.is_empty() {
                return Ok(());
            }
        }
    }

    /// Submit every POST body. Its HTTP completion is observed separately.
    pub async fn submit(
        &mut self,
        upload: &mut XhttpUploadClient,
        session_id: &str,
        seq: &mut u64,
        mut payload: Bytes,
        submitted: &mut usize,
    ) -> Result<(), String> {
        let total = payload.len();
        *submitted = 0;
        loop {
            let chunk = self.take_post_chunk(&mut payload);
            let size = chunk.len();
            let result = if let Some(error) = self.completion_error() {
                Err(error.to_owned())
            } else {
                self.send_one(upload, session_id, seq, chunk).await
            };
            if let Err(error) = result {
                let cause = if self.completion_error().is_some() {
                    "interrupted by an earlier POST failure"
                } else {
                    &error
                };
                return Err(format!(
                    "xHTTP PacketUp submitted {submitted}/{total} bytes before upload failed: {cause}"
                ));
            }
            *submitted += size;
            if payload.is_empty() {
                return Ok(());
            }
        }
    }

    fn take_post_chunk(&self, payload: &mut Bytes) -> Bytes {
        let take = payload.len().min(self.max_post_bytes);
        payload.split_to(take)
    }

    async fn send_one(
        &mut self,
        upload: &mut XhttpUploadClient,
        session_id: &str,
        seq: &mut u64,
        payload: Bytes,
    ) -> Result<(), String> {
        self.prepare(upload).await?;
        self.send_prepared(upload, session_id, seq, payload).await
    }

    async fn prepare(&mut self, upload: &mut XhttpUploadClient) -> Result<(), String> {
        self.poll_ready()?;
        if reserve_xhttp_packet_up_post(upload) {
            self.finish().await?;
            replace_xhttp_packet_up_client(upload).await?;
        }
        self.wait_for_capacity().await?;
        self.wait_post_interval().await;
        self.poll_ready()
    }

    async fn send_prepared(
        &mut self,
        upload: &mut XhttpUploadClient,
        session_id: &str,
        seq: &mut u64,
        payload: Bytes,
    ) -> Result<(), String> {
        let completion = begin_xhttp_packet_up_request(upload, session_id, *seq, payload).await?;
        *seq = seq.saturating_add(1);
        self.last_post_started = Some(time::Instant::now());
        self.completions.push(completion);
        Ok(())
    }

    /// Keep reading during capacity/interval waits, bounded by one POST. Reads
    /// use AsyncRead's cancellation-safe single-read operation; ordering and
    /// HTTP concurrency remain owned by this pipeline.
    pub async fn send_coalescing(
        &mut self,
        upload: &mut XhttpUploadClient,
        session_id: &str,
        seq: &mut u64,
        payload: Bytes,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Result<usize, String> {
        if payload.len() >= self.max_post_bytes {
            let len = payload.len();
            self.send(upload, session_id, seq, payload).await?;
            return Ok(len);
        }
        let maximum = self.max_post_bytes;
        let payload = coalesce_until_ready(self.prepare(upload), reader, payload, maximum).await?;
        let len = payload.len();
        self.send_prepared(upload, session_id, seq, payload).await?;
        self.poll_ready()?;
        Ok(len)
    }

    async fn wait_for_capacity(&mut self) -> Result<(), String> {
        while self.completions.len() >= self.max_in_flight {
            self.wait_one().await?;
        }
        Ok(())
    }

    /// Earliest legal start of a new POST. Sampling and final enforcement
    /// stay in prepare(), including random intervals and multi-POST writes.
    pub fn earliest_post_start(&self) -> Option<time::Instant> {
        let minimum = u64::try_from(self.min_post_interval_ms.0).ok()?;
        let last = self.last_post_started?;
        (minimum != 0).then(|| last + Duration::from_millis(minimum))
    }

    async fn wait_post_interval(&mut self) {
        let Some(last_started) = self.last_post_started else {
            return;
        };
        let interval_ms = ResidentXhttpSettingsPlan::sample_range(self.min_post_interval_ms).max(0);
        if interval_ms == 0 {
            return;
        }
        let deadline = last_started + Duration::from_millis(interval_ms as u64);
        if deadline > time::Instant::now() {
            time::sleep_until(deadline).await;
        }
    }

    pub fn poll_ready(&mut self) -> Result<(), String> {
        loop {
            let Some(completion) = self.completions.next().now_or_never() else {
                return Ok(());
            };
            let Some(result) = completion else {
                return Ok(());
            };
            self.check_completion(result)?;
        }
    }

    pub async fn wait_one(&mut self) -> Result<bool, String> {
        match self.completions.next().await {
            Some(result) => {
                self.check_completion(result)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub async fn finish(&mut self) -> Result<(), String> {
        while self.wait_one().await? {}
        Ok(())
    }

    pub fn has_in_flight(&self) -> bool {
        !self.completions.is_empty()
    }

    fn check_completion(&mut self, result: Result<(), String>) -> Result<(), String> {
        if let Err(error) = &result {
            self.completion_error.get_or_insert_with(|| error.clone());
        }
        result
    }

    pub fn completion_error(&self) -> Option<&str> {
        self.completion_error.as_deref()
    }

    pub fn max_post_bytes(&self) -> usize {
        self.max_post_bytes
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(max_in_flight: usize) -> Self {
        Self {
            completions: FuturesUnordered::new(),
            completion_error: None,
            max_in_flight,
            max_post_bytes: usize::MAX,
            min_post_interval_ms: (0, 0),
            last_post_started: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn push_test_completion(&self, completion: XhttpPacketUpCompletion) {
        self.completions.push(completion);
    }
}

async fn coalesce_until_ready(
    ready: impl std::future::Future<Output = Result<(), String>>,
    reader: &mut (impl AsyncRead + Unpin),
    mut payload: Bytes,
    maximum: usize,
) -> Result<Bytes, String> {
    tokio::pin!(ready);
    let mut combined = bytes::BytesMut::new();
    let mut scratch = PooledBuffer::default();
    while payload.len() + combined.len() < maximum {
        let remaining = maximum - payload.len() - combined.len();
        scratch.resize(remaining.min(16 * 1024), 0);
        tokio::select! {
            biased;
            result = &mut ready => { result?; return Ok(if combined.is_empty() { payload } else { combined.freeze() }); }
            read = reader.read(&mut scratch) => {
                let read = read.map_err(|error| format!("read xHTTP upload while awaiting POST: {error}"))?;
                if read == 0 { break; }
                if !payload.is_empty() { combined.extend_from_slice(&payload); payload = Bytes::new(); }
                combined.extend_from_slice(&scratch[..read]);
            }
        }
    }
    ready.await?;
    Ok(if combined.is_empty() {
        payload
    } else {
        combined.freeze()
    })
}

#[cfg(test)]
#[path = "../../tests/unit/xhttp/packet_up_pipeline/tests.rs"]
mod tests;
