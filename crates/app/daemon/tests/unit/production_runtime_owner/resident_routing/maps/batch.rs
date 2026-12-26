use super::*;

#[test]
#[ignore = "requires a kernel with CAP_BPF; run on the isolated validation host"]
fn native_lpm_batch_populates_all_prefixes_before_publication() {
    let prefixes = (1..=1537)
        .map(|i| {
            format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255)
                .parse::<IpPrefix>()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let map = create_lpm_map(&prefixes).unwrap();
    for prefix in &prefixes {
        let mut value = [0_u8; 4];
        map.lookup_elem_bytes(&prefix_to_lpm_key(prefix), &mut value)
            .unwrap();
        assert_eq!(u32::from_ne_bytes(value), 1);
    }
}
