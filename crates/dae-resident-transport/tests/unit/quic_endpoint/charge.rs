use super::*;

#[test]
fn pre_socket_charge_covers_wrapped_socket_segment_counts() {
    let config = quinn_boring::helpers::default_endpoint_config();
    let ordinary =
        QuicEndpointCharge::before_socket(&config, QuicEndpointUnderlay::Ordinary, true).unwrap();
    let single = QuicEndpointCharge::for_socket(&config, 1, true).unwrap();
    let maximum =
        QuicEndpointCharge::for_socket(&config, conservative_platform_receive_segments(), true)
            .unwrap();
    assert!(ordinary.total_bytes >= single.total_bytes);
    assert_eq!(ordinary, maximum);

    let salamander =
        QuicEndpointCharge::before_socket(&config, QuicEndpointUnderlay::Salamander, true).unwrap();
    assert_eq!(salamander.receive_segments, 1);
}

#[test]
fn port_hopping_charges_one_receive_slab_and_independent_underlay_sockets() {
    let config = quinn_boring::helpers::default_endpoint_config();
    for (receive_segments, ordinary, hopping) in [
        (
            conservative_platform_receive_segments(),
            QuicEndpointUnderlay::Ordinary,
            QuicEndpointUnderlay::PortHopping {
                transition_socket_limit: 3,
            },
        ),
        (
            QUINN_SINGLE_DATAGRAM_RECEIVE_SEGMENTS,
            QuicEndpointUnderlay::Salamander,
            QuicEndpointUnderlay::SalamanderPortHopping {
                transition_socket_limit: 3,
            },
        ),
    ] {
        let ordinary =
            QuicEndpointCharge::for_wrapped_underlay(&config, receive_segments, ordinary, true)
                .unwrap();
        let hopping =
            QuicEndpointCharge::for_wrapped_underlay(&config, receive_segments, hopping, true)
                .unwrap();

        assert_eq!(ordinary.receive_slab_bytes, hopping.receive_slab_bytes);
        assert_eq!(ordinary.udp_socket_count, 1);
        assert_eq!(hopping.udp_socket_count, 3);
        assert_eq!(
            hopping.underlay_socket_bytes,
            ordinary.underlay_socket_bytes * 3
        );
        assert_eq!(
            hopping.total_bytes - ordinary.total_bytes,
            hopping.underlay_socket_bytes - ordinary.underlay_socket_bytes
        );
    }
}

impl QuicEndpointCharge {
    pub(in super::super) fn for_socket(
        endpoint_config: &quinn::EndpointConfig,
        max_receive_segments: usize,
        uses_http3: bool,
    ) -> Result<Self, String> {
        Self::for_socket_count(endpoint_config, max_receive_segments, 1, uses_http3)
    }
}

#[test]
fn socket_reserve_includes_the_selected_receive_and_send_request() {
    let model = charge_model_json();
    let expected = 2
        * (model["udpSocketReceiveRequestBytes"].as_u64().unwrap()
            + model["udpSocketSendRequestBytes"].as_u64().unwrap())
        + model["groScratchBytesEach"].as_u64().unwrap();
    assert_eq!(model["safetyReserve"]["underlaySocketBytesEach"], expected);
    let charge = QuicEndpointCharge::before_socket(
        &quinn_boring::helpers::default_endpoint_config(),
        QuicEndpointUnderlay::Ordinary,
        false,
    )
    .unwrap();
    assert_eq!(charge.underlay_socket_bytes, expected);
}
