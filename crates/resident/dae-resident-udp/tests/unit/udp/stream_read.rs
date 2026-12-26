use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::*;

#[tokio::test(flavor = "current_thread")]
async fn waiting_stream_read_stays_pending_until_io_is_ready() {
    let (mut reader, mut writer) = tokio::io::duplex(64);
    let task = tokio::spawn(async move {
        let mut out = [0_u8; 8];
        read_udp_stream_once(
            &mut reader,
            &mut out,
            UdpStreamReadMode::Wait,
            "fixture stream read",
        )
        .await
        .map(|read| (read, out))
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !task.is_finished(),
        "idle stream read must not poll-complete"
    );
    writer.write_all(b"ready").await.unwrap();

    let (read, out) = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("readiness-driven stream read timeout")
        .unwrap()
        .unwrap();
    assert_eq!(read, Some(5));
    assert_eq!(&out[..5], b"ready");
}

#[tokio::test(flavor = "current_thread")]
async fn ready_only_stream_read_returns_without_a_timer() {
    let (mut reader, _writer) = tokio::io::duplex(64);
    let mut out = [0_u8; 8];
    assert_eq!(
        read_udp_stream_once(
            &mut reader,
            &mut out,
            UdpStreamReadMode::ReadyOnly,
            "fixture stream read",
        )
        .await
        .unwrap(),
        None
    );
}
