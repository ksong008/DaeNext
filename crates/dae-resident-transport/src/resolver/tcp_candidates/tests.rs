use super::*;
use tokio::io::AsyncReadExt;

#[test]
fn candidate_order_alternates_families_without_reordering_each_family() {
    let v6_first = "[2001:db8::1]:443".parse().unwrap();
    let v6_second = "[2001:db8::2]:443".parse().unwrap();
    let v4_first = "192.0.2.1:443".parse().unwrap();
    let v4_second = "192.0.2.2:443".parse().unwrap();
    assert_eq!(
        interleave_address_families(&[v6_first, v6_second, v4_first, v4_second]),
        [v6_first, v4_first, v6_second, v4_second]
    );
}

#[tokio::test]
async fn successful_candidate_closes_the_losing_tcp_socket() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = listener.local_addr().unwrap();
    let second = "127.0.0.1:9".parse().unwrap();
    let result = try_tcp_socket_addr_candidates(
        &[first, second],
        "race TCP candidates",
        TcpCandidateRacePolicy::new(Duration::from_millis(5), Duration::from_secs(1), 2),
        move |candidate| async move {
            if candidate == first {
                let _stream = tokio::net::TcpStream::connect(candidate)
                    .await
                    .map_err(|err| err.to_string())?;
                std::future::pending::<Result<&'static str, String>>().await
            } else {
                Ok("connected")
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(result, (second, "connected"));
    let (mut accepted, _) = listener.accept().await.unwrap();
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(1), accepted.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
}
