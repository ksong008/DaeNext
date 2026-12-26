use super::*;

impl<T> UdpSharedIo<T> {
    pub(in super::super) fn inspect<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, String> {
        match self {
            Self::Exclusive(Some(io)) => Ok(f(io)),
            Self::Shared(io) => io
                .lock()
                .map(|io| f(&io))
                .map_err(|_| "UDP transport lock poisoned".to_owned()),
            Self::Exclusive(None) => Err("UDP transport has no owner".to_owned()),
        }
    }
}
