use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn tcp_multiplex_dispatches_out_of_order_responses_to_original_ids() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let first = read_frame(&mut stream).await;
        let second = read_frame(&mut stream).await;
        write_response(&mut stream, &second, [192, 0, 2, 2]).await;
        write_response(&mut stream, &first, [192, 0, 2, 1]).await;
    });
    let stream = TokioTcpStream::connect(target).await.unwrap();
    let (handle, registration) = ResidentDnsTcpMultiplexHandle::new(16);
    let actor = tokio::spawn(registration.run(stream));
    let first = build_dns_query_packet(0x1111, "first.example", DNS_QTYPE_A).unwrap();
    let second = build_dns_query_packet(0x2222, "second.example", DNS_QTYPE_A).unwrap();
    let context = ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(1));
    let (first, second) = tokio::join!(
        handle.exchange(&first, context),
        handle.exchange(&second, context),
    );
    assert_eq!(&first.unwrap()[0..2], &0x1111_u16.to_be_bytes());
    assert_eq!(&second.unwrap()[0..2], &0x2222_u16.to_be_bytes());
    handle.close();
    let _ = actor.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn tcp_multiplex_quarantines_a_late_response_after_request_timeout() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let first = read_frame(&mut stream).await;
        time::sleep(std::time::Duration::from_millis(50)).await;
        write_response(&mut stream, &first, [192, 0, 2, 10]).await;
        let second = read_frame(&mut stream).await;
        write_response(&mut stream, &second, [192, 0, 2, 11]).await;
    });
    let stream = TokioTcpStream::connect(target).await.unwrap();
    let (handle, registration) = ResidentDnsTcpMultiplexHandle::new(1);
    let actor = tokio::spawn(registration.run(stream));
    let first = build_dns_query_packet(0x3111, "late.example", DNS_QTYPE_A).unwrap();
    let first_error = handle
        .exchange(
            &first,
            ProxyDnsRequestContext::from_timeout(std::time::Duration::from_millis(20)),
        )
        .await
        .unwrap_err();
    assert_eq!(first_error.failure(), ProxyDnsRequestFailure::Deadline);
    time::timeout(std::time::Duration::from_millis(200), async {
        while handle.pending() != 0 {
            time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("timed out DNS TCP request retained its multiplex slot");
    let second = build_dns_query_packet(0x3222, "current.example", DNS_QTYPE_A).unwrap();
    let response = handle
        .exchange(
            &second,
            ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(1)),
        )
        .await
        .unwrap();
    assert_eq!(&response[0..2], &0x3222_u16.to_be_bytes());
    assert_eq!(handle.pending(), 0);
    handle.close();
    let _ = actor.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn tcp_multiplex_saturation_is_local_and_shutdown_releases_the_slot() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = listener.local_addr().unwrap();
    let request_received = Arc::new(tokio::sync::Notify::new());
    let server_notify = Arc::clone(&request_received);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_frame(&mut stream).await;
        server_notify.notify_one();
        std::future::pending::<()>().await;
    });
    let stream = TokioTcpStream::connect(target).await.unwrap();
    let (handle, registration) = ResidentDnsTcpMultiplexHandle::new(1);
    let actor = tokio::spawn(registration.run(stream));
    let first_query = build_dns_query_packet(0x4111, "held.example", DNS_QTYPE_A).unwrap();
    let first_handle = handle.clone();
    let first = tokio::spawn(async move {
        first_handle
            .exchange(
                &first_query,
                ProxyDnsRequestContext::from_timeout(Duration::from_secs(2)),
            )
            .await
    });
    time::timeout(Duration::from_millis(200), request_received.notified())
        .await
        .expect("DNS TCP fixture did not receive the first request");
    assert_eq!(handle.pending(), 1);

    let second_query = build_dns_query_packet(0x4222, "saturated.example", DNS_QTYPE_A).unwrap();
    let second_error = handle
        .exchange(
            &second_query,
            ProxyDnsRequestContext::from_timeout(Duration::from_millis(100)),
        )
        .await
        .unwrap_err();
    assert_eq!(second_error.failure(), ProxyDnsRequestFailure::Capacity);
    assert_eq!(handle.pending(), 1);

    handle.close();
    assert!(first.await.unwrap().is_err());
    assert_eq!(handle.pending(), 0);
    assert!(actor.await.unwrap().is_ok());
    server.abort();
}

#[tokio::test]
async fn tcp_multiplex_connection_failure_releases_all_pending_requests() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_frame(&mut stream).await;
        let _ = read_frame(&mut stream).await;
    });
    let stream = TokioTcpStream::connect(target).await.unwrap();
    let (handle, registration) = ResidentDnsTcpMultiplexHandle::new(4);
    let actor = tokio::spawn(registration.run(stream));
    let first = build_dns_query_packet(0x5111, "closed-first.example", DNS_QTYPE_A).unwrap();
    let second = build_dns_query_packet(0x5222, "closed-second.example", DNS_QTYPE_A).unwrap();
    let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(1));
    let (first_result, second_result) = tokio::join!(
        handle.exchange(&first, context),
        handle.exchange(&second, context),
    );

    assert!(first_result.is_err());
    assert!(second_result.is_err());
    assert_eq!(handle.pending(), 0);
    assert!(handle.is_closed());
    assert!(actor.await.unwrap().is_err());
    server.await.unwrap();
}

async fn read_frame(stream: &mut TokioTcpStream) -> Vec<u8> {
    let len = stream.read_u16().await.unwrap() as usize;
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

async fn write_response(stream: &mut TokioTcpStream, request: &[u8], ip: [u8; 4]) {
    let view = DnsPacketView::parse(request).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&request[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&request[12..view.answer_offset()]);
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&ip);
    stream.write_u16(response.len() as u16).await.unwrap();
    stream.write_all(&response).await.unwrap();
}

#[tokio::test]
async fn repeated_read_timeouts_retire_only_the_unresponsive_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TokioTcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_blackhole, _) = listener.accept().await.unwrap();
    let (handle, reg) = ResidentDnsTcpMultiplexHandle::new(4);
    let actor = tokio::spawn(reg.run(stream));
    let query = build_dns_query_packet(42, "silent.example", DNS_QTYPE_A).unwrap();
    for n in 1..=3 {
        let context = ProxyDnsRequestContext::from_timeout(Duration::from_millis(30));
        assert_eq!(
            handle
                .exchange(&query, context)
                .await
                .unwrap_err()
                .failure(),
            ProxyDnsRequestFailure::Deadline
        );
        assert_eq!(handle.is_closed(), n == 3);
    }
    actor.await.unwrap().unwrap();
    assert_eq!(handle.pending(), 0);
}
