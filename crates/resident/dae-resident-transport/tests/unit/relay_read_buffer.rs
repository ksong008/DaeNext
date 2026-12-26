use std::future::{Future, poll_fn};

use tokio::io::{AsyncWriteExt, duplex};

use super::*;

#[tokio::test(start_paused = true)]
async fn a_pending_read_releases_the_grown_buffer_and_resumes_in_order() {
    const INITIAL: usize = 16 * 1024;
    const LIMIT: usize = 64 * 1024;
    let (mut writer, mut reader) = duplex(LIMIT);
    let mut buffer = RelayReadBuffer::new(INITIAL);
    writer.write_all(&[1; INITIAL]).await.unwrap();
    let read = buffer.read_available(&mut reader).await.unwrap();
    assert_eq!(read, INITIAL);
    buffer.grow_after_write(read, LIMIT);
    assert_eq!(buffer.size, INITIAL);
    writer.write_all(&[1; INITIAL]).await.unwrap();
    let read = buffer.read_available(&mut reader).await.unwrap();
    buffer.grow_after_write(read, LIMIT);
    assert_eq!(buffer.size, LIMIT);
    writer.write_all(&[2; LIMIT]).await.unwrap();
    assert_eq!(buffer.read_available(&mut reader).await.unwrap(), LIMIT);

    {
        let mut pending = std::pin::pin!(buffer.read_available(&mut reader));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        time::advance(GROWN_IDLE_TIMEOUT).await;
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert_eq!(buffer.bytes.capacity(), 0);
    assert_eq!(buffer.size, INITIAL);
    writer.write_all(&[3; 24]).await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(buffer.read_available(&mut reader).await.unwrap(), 24);
    assert_eq!(buffer.bytes(24), &[3; 24]);
    assert_eq!(buffer.read_available(&mut reader).await.unwrap(), 0);
}

#[tokio::test]
async fn denied_growth_keeps_base_reads_working_and_allows_a_smaller_retry() {
    const BASE: usize = 16 * 1024;
    assert_eq!(growth_bytes(BASE + 1, BASE * 4 + 4), 96 * 1024);
    let mut buffer = RelayReadBuffer::new(BASE);
    for _ in 0..2 {
        buffer.grow_after_write(BASE, 512 << 20);
    }
    assert_eq!(buffer.size, BASE);
    let (mut tx, mut rx) = duplex(BASE);
    for _ in 0..2 {
        tx.write_all(&[3; BASE]).await.unwrap();
        let n = buffer.read(&mut rx).await.unwrap();
        assert_eq!(buffer.bytes(n), &[3; BASE]);
        buffer.grow_after_write(n, 4 * BASE);
    }
    assert_eq!(buffer.size, 4 * BASE);
    buffer.release();
    buffer.release();
    assert_eq!(buffer.size, BASE);
}
