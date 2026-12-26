use super::*;

#[tokio::test]
async fn tuic_receive_queue_preserves_a_multiplexed_udp_burst() {
    crate::datagram_tests::assert_receive_burst(tuic_transport_config(None).unwrap()).await;
}
