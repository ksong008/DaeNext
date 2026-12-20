use std::collections::HashMap;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
pub struct ProductHttpConnectionRegistry {
    closing: AtomicBool,
    next_id: AtomicU64,
    connections: Mutex<HashMap<u64, TcpStream>>,
}

#[derive(Debug)]
pub struct ProductHttpConnectionLease {
    id: u64,
    registry: Arc<ProductHttpConnectionRegistry>,
}

impl ProductHttpConnectionRegistry {
    pub fn register(
        self: &Arc<Self>,
        stream: &TcpStream,
    ) -> io::Result<ProductHttpConnectionLease> {
        let owned = stream.try_clone()?;
        let mut connections = self
            .connections
            .lock()
            .map_err(|_| io::Error::other("HTTP connection registry lock poisoned"))?;
        if self.closing.load(Ordering::Acquire) {
            drop(connections);
            let _ = owned.shutdown(Shutdown::Both);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "product HTTP server is shutting down",
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        connections.insert(id, owned);
        Ok(ProductHttpConnectionLease {
            id,
            registry: Arc::clone(self),
        })
    }

    pub fn shutdown_all(&self) -> io::Result<usize> {
        self.closing.store(true, Ordering::Release);
        let connections = {
            let mut connections = self
                .connections
                .lock()
                // Preserve the socket inventory so poison cannot skip shutdown.
                // Registration still fails closed on this poisoned mutex.
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            connections
                .drain()
                .map(|(_, stream)| stream)
                .collect::<Vec<_>>()
        };
        let count = connections.len();
        let mut first_error = None;
        for stream in connections {
            if let Err(err) = stream.shutdown(Shutdown::Both)
                && first_error.is_none()
            {
                first_error = Some(err);
            }
        }
        match first_error {
            Some(err) => Err(io::Error::new(
                err.kind(),
                format!("close {count} active HTTP connections during shutdown: {err}"),
            )),
            None => Ok(count),
        }
    }

    fn unregister(&self, id: u64) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
    }

    pub fn active_count(&self) -> usize {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

impl Drop for ProductHttpConnectionLease {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
    }
}

#[cfg(test)]
#[path = "../tests/unit/connections/poison_tests.rs"]
mod poison_tests;

#[cfg(test)]
#[path = "../tests/unit/connections/tests.rs"]
mod tests;
