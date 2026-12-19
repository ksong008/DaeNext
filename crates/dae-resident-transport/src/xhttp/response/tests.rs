use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct ReaderGuard(Arc<AtomicUsize>);

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn cancelling_a_read_preserves_the_pending_response() {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let mut body = XhttpResponseBody::pending("test", async move {
        receiver.await.map_err(|error| error.to_string())
    });
    assert!(
        time::timeout(Duration::from_millis(5), body.resolve())
            .await
            .is_err()
    );
    sender.send(42).unwrap();
    assert_eq!(*body.resolve().await.unwrap(), 42);
    assert_eq!(*body.resolve().await.unwrap(), 42);
}

#[tokio::test]
async fn dropping_an_unread_response_releases_its_reader() {
    let released = Arc::new(AtomicUsize::new(0));
    let reader = ReaderGuard(Arc::clone(&released));
    let body = XhttpResponseBody::<()>::pending("test", async move {
        let _reader = reader;
        std::future::pending().await
    });
    drop(body);
    assert_eq!(released.load(Ordering::SeqCst), 1);
}
