use super::*;

#[test]
fn round_trips_all_address_kinds() {
    for input in ["127.0.0.1:80", "example.com:443", "[::1]:53"] {
        let address = Socks5Address::parse(input).unwrap();
        let encoded = address.encode().unwrap();
        let (decoded, consumed) = Socks5Address::decode(&encoded).unwrap();
        assert_eq!(decoded, address);
        assert_eq!(consumed, encoded.len());
    }
}
