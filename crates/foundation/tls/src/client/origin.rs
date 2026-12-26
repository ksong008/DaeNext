use super::*;
use boring::ssl::{SslSession, SslSessionCacheMode};
use std::sync::Mutex;

/// A verified client for a single server name and ALPN list. The caller
/// partitions origins by port and trust snapshot as well as by hostname.
pub struct BoringTlsOrigin {
    context: SslContext,
    name: String,
    ticket: Arc<Mutex<Option<SslSession>>>,
}

impl BoringTlsOrigin {
    pub fn new(snapshot: &SystemCaSnapshot, name: &str, alpn: &[&[u8]]) -> io::Result<Self> {
        let mut builder =
            context_builder(BoringTlsVerification::SystemRoots, alpn, Some(snapshot))?;
        let ticket = Arc::new(Mutex::new(None));
        // MTC checkpoint freshness requires a new certificate verification.
        if !snapshot.has_mtc_trust() {
            builder.set_session_cache_mode(
                SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL,
            );
            let slot = Arc::downgrade(&ticket);
            builder.set_new_session_callback(move |_, session| {
                if let Some(slot) = slot.upgrade()
                    && let Ok(mut saved) = slot.lock()
                {
                    *saved = Some(session);
                }
            });
        }
        Ok(Self {
            context: builder.build(),
            name: name.to_owned(),
            ticket,
        })
    }

    pub async fn connect<S>(&self, stream: S) -> io::Result<tokio_boring::SslStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut ssl = configure_boring_tls_client(&self.context, &self.name)?;
        let ticket = self.ticket.lock().ok().and_then(|mut entry| entry.take());
        if let Some(ticket) = ticket {
            // SAFETY: the only producer is the callback installed on self.context.
            // This origin fixes the verification name and ALPN for its entire lifetime.
            if unsafe { ssl.set_session(&ticket) }.is_err() {
                ssl = configure_boring_tls_client(&self.context, &self.name)?;
            }
        }
        tokio_boring::SslStreamBuilder::new(ssl, stream)
            .connect()
            .await
            .map_err(async_handshake_error)
    }
}
