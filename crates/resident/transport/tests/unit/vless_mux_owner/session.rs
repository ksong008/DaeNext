use super::*;

#[test]
fn vless_mux_sid_allocator_skips_active_and_quarantined_ids() {
    let resources =
        VlessMuxOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let mut allocator = VlessMuxSidAllocator::new();
    allocator.next = u16::MAX;
    allocator.quarantined.insert(1);
    allocator.quarantine.push_back((1, Instant::now()));
    let active = HashMap::new();
    assert_eq!(allocator.allocate(&active, resources).unwrap(), 2);
}

#[test]
fn vless_mux_response_header_decoder_preserves_coalesced_frames() {
    let mut decoder = VlessMuxResponseHeaderDecoder::default();
    assert!(decoder.consume(&[0]).unwrap().is_empty());
    assert_eq!(decoder.consume(&[1, 9, 7]).unwrap(), vec![7]);
}
