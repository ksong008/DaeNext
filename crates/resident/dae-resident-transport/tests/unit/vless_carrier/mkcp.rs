use super::*;

fn data_frame(conversation: u16, number: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 18];
    frame[..2].copy_from_slice(&conversation.to_be_bytes());
    frame[2] = DATA;
    frame[3] = 1; // Xray marks in-flight DATA while in StateReadyToClose.
    frame[8..12].copy_from_slice(&number.to_be_bytes());
    frame[16..18].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[tokio::test]
async fn close_option_allows_missing_data_to_arrive_before_termination() {
    time::timeout(Duration::from_secs(2), async {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.connect(socket.local_addr().unwrap()).await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let conversation = 7;
        let (mut client, stream) = tokio::io::duplex(32);
        let task = tokio::spawn(drive(socket, conversation, stream));

        peer.send(&data_frame(conversation, 1, b"def"))
            .await
            .unwrap();
        let mut ack = [0; 21];
        assert_eq!(peer.recv(&mut ack).await.unwrap(), ack.len());
        assert_eq!(ack[2], ACK);
        assert_eq!(&ack[17..21], &1u32.to_be_bytes());

        peer.send(&data_frame(conversation, 0, b"abc"))
            .await
            .unwrap();
        let mut data = [0; 6];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"abcdef");

        let mut terminate = [0; 16];
        terminate[..2].copy_from_slice(&conversation.to_be_bytes());
        terminate[2] = TERMINATE;
        terminate[4..8].copy_from_slice(&2u32.to_be_bytes());
        peer.send(&terminate).await.unwrap();
        assert_eq!(client.read(&mut data).await.unwrap(), 0);
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
