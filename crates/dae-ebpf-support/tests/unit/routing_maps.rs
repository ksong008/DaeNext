use super::*;

fn entry(ip: u32, bit: usize) -> DomainRoutingMapEntry {
    let mut value = BpfDomainRouting::default();
    value.bitmap[bit / 32] = 1 << (bit % 32);
    DomainRoutingMapEntry {
        key: [0, 0, 0, ip],
        value,
    }
}

#[test]
fn domain_width_checks_every_update_before_writing() {
    let compact = entry(1, 255);
    assert_eq!(domain_value_width(32, &[compact]).unwrap(), 32);
    for bit in [256, 1023] {
        let batch = [compact, entry(2, bit)];
        assert_eq!(
            domain_value_width(32, &batch).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(domain_value_width(128, &batch).unwrap(), 128);
    }
    assert!(domain_value_width(64, &[]).is_err());
}

#[test]
#[ignore = "requires kernel BPF access to create isolated hash maps"]
fn domain_diff_restores_prior_value_after_partial_kernel_failure() {
    for width in [32, 128] {
        // A bounded HASH gives a deterministic second-write failure without
        // evicting anything. These maps are never pinned or attached.
        let attr = BpfMapCreateAttr {
            map_type: 1,
            key_size: 16,
            value_size: width,
            max_entries: 1,
            ..Default::default()
        };
        // SAFETY: initialized kernel map creation request with the matching size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                &attr,
                size_of::<BpfMapCreateAttr>(),
            )
        };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: successful BPF_MAP_CREATE returns a new descriptor.
        let map =
            ValidatedRuntimeMapHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) })
                .unwrap();
        let id = map.info().id;
        let original = entry(1, width as usize * 8 - 1);
        let changed = entry(1, 0);
        let read = || {
            let mut bytes = vec![0; width as usize];
            map.lookup_elem_bytes(plain_bytes(&original.key), &mut bytes)
                .unwrap();
            bytes
        };
        let report = apply_domain_routing_map_diff_by_id(id, &[], &[original]).unwrap();
        assert_eq!(report.entries_inserted, 1);
        let expected = &plain_bytes(&original.value)[..width as usize];
        assert_eq!(read(), expected);
        let failure = apply_domain_routing_map_diff_by_id(id, &[original], &[changed, entry(2, 1)])
            .unwrap_err();
        assert_eq!(failure.raw_os_error(), Some(libc::E2BIG));
        assert_eq!(read(), expected);
        if width == 32 {
            let invalid =
                apply_domain_routing_map_diff_by_id(id, &[original], &[changed, entry(2, 256)])
                    .unwrap_err();
            assert_eq!(invalid.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(read(), expected);
        }
        let report = apply_domain_routing_map_diff_by_id(id, &[original], &[changed]).unwrap();
        assert_eq!(report.entries_updated, 1);
        assert_eq!(read(), &plain_bytes(&changed.value)[..width as usize]);
        let report = apply_domain_routing_map_diff_by_id(id, &[changed], &[]).unwrap();
        assert_eq!(report.entries_deleted, 1);
    }
}
