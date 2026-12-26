use super::*;

#[tokio::test(start_paused = true)]
async fn idle_upload_releases_empty_storage_while_a_frame_remains_owned() {
    let (mut peer, mut reader) = tokio::io::duplex(64);
    let mut buffer = BytesMut::new();
    let mut upload = XhttpUploadReader::default();
    peer.write_all(b"first").await.unwrap();
    let first = upload
        .read_chunk(&mut reader, &mut buffer)
        .await
        .unwrap()
        .unwrap();

    assert!(
        time::timeout(
            Duration::from_secs(31),
            upload.read_chunk(&mut reader, &mut buffer),
        )
        .await
        .is_err()
    );
    assert_eq!(buffer.capacity(), 0);

    peer.write_all(b"second").await.unwrap();
    let second = upload
        .read_chunk(&mut reader, &mut buffer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&first[..], b"first");
    assert_eq!(&second[..], b"second");
}
