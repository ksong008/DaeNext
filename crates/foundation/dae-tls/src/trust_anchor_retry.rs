use std::sync::{Arc, Mutex};

/// Certificate selection feedback for a single, normally verified TLS handshake.
#[derive(Clone, Debug)]
pub struct TrustAnchorRetry {
    trusted_ids: Arc<[u8]>,
    selected: Arc<Mutex<Option<Vec<u8>>>>,
}

impl TrustAnchorRetry {
    pub fn new(trusted_ids: Arc<[u8]>) -> Option<Self> {
        (!trusted_ids.is_empty()).then(|| Self {
            trusted_ids,
            selected: Arc::default(),
        })
    }

    /// The first locally trusted ID in the peer's order, with its wire length.
    pub fn take_selected(&self) -> Option<Vec<u8>> {
        self.selected
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take()
    }

    fn record_offered(&self, offered: &[u8]) {
        *self.selected.lock().unwrap_or_else(|err| err.into_inner()) =
            select_trusted_id(offered, &self.trusted_ids).map(<[u8]>::to_vec);
    }
}

impl rustls::client::TrustAnchorOfferObserver for TrustAnchorRetry {
    fn unknown_issuer(&self, ids: &[u8]) {
        self.record_offered(ids);
    }
}

fn entries(mut list: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let len = usize::from(*list.first()?);
        if len == 0 || len >= list.len() {
            list = &[];
            return None;
        }
        let (id, rest) = list.split_at(len + 1);
        list = rest;
        Some(id)
    })
}

/// Return the first offered ID that matches local trust, including its wire length.
pub fn select_trusted_id<'a>(offered: &'a [u8], trusted: &[u8]) -> Option<&'a [u8]> {
    entries(offered).find(|offered_id| entries(trusted).any(|trusted_id| offered_id == &trusted_id))
}
