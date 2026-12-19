use super::*;

#[test]
fn successful_data_udp_observations_publish_once_per_family_and_second() {
    let observation = ResidentDataUdpObservation::default();

    assert!(!observation.should_publish(NetworkType::TCP4, 1));
    assert!(observation.should_publish(NetworkType::DATA_UDP4, 10));
    assert!(!observation.should_publish(NetworkType::DATA_UDP4, 10));
    assert!(!observation.should_publish(NetworkType::DATA_UDP4, 9));
    assert!(observation.should_publish(NetworkType::DATA_UDP6, 10));
    assert!(!observation.should_publish(NetworkType::DATA_UDP6, 10));
    assert!(observation.should_publish(NetworkType::DATA_UDP4, 11));
}
