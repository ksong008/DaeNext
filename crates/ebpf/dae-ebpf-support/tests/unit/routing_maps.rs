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

fn private_map(kind: u32, width: u32, capacity: u32) -> ValidatedRuntimeMapHandle {
    let attr = BpfMapCreateAttr {
        map_type: kind,
        key_size: 16,
        value_size: width,
        max_entries: capacity,
        ..Default::default()
    };
    // SAFETY: The initialized create payload is live until the syscall returns.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            &attr,
            size_of::<BpfMapCreateAttr>(),
        )
    };
    assert!(fd >= 0, "{}", io::Error::last_os_error());
    // SAFETY: MAP_CREATE returns a new descriptor owned by this test.
    ValidatedRuntimeMapHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) }).unwrap()
}

fn readonly(map: &ValidatedRuntimeMapHandle) -> ValidatedRuntimeMapHandle {
    const BPF_MAP_GET_FD_BY_ID: u32 = 14;
    const BPF_F_RDONLY: u32 = 1 << 3;
    let attr = [map.info().id, 0, BPF_F_RDONLY];
    // SAFETY: the ID, next_id and flags form the complete initialized input.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_GET_FD_BY_ID,
            attr.as_ptr(),
            size_of_val(&attr),
        )
    };
    assert!(fd >= 0, "{}", io::Error::last_os_error());
    // SAFETY: MAP_GET_FD_BY_ID returns a new descriptor, independent of map.
    ValidatedRuntimeMapHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) }).unwrap()
}

#[test]
#[ignore = "requires kernel BPF access to private maps"]
fn domain_conditional_insert_restores_orphans_and_reports_failed_undo() {
    const BPF_MAP_FREEZE: u32 = 22;
    for width in [32, 128] {
        let map = private_map(9, width, 128);
        let denied = readonly(&map);
        let old = entry(1, 0);
        let new = entry(2, 1);
        let orphan = entry(2, width as usize * 8 - 1);
        let read =
            |e: &DomainRoutingMapEntry| domain_snapshot(&map, &e.key, width as usize).unwrap();
        let check = |e: &DomainRoutingMapEntry| {
            assert_eq!(
                &read(e).unwrap()[..width as usize],
                &plain_bytes(&e.value)[..width as usize]
            );
        };
        map.apply_domain_routes(&[old], &[]).unwrap();
        let denied_delete = || denied.delete_elem_bytes(plain_bytes(&old.key));
        let fail = || replace_domain_route(&map, &new, width as usize, denied_delete).unwrap_err();
        assert_eq!(fail().raw_os_error(), Some(libc::EPERM));
        assert!(read(&new).is_none());
        check(&old);
        map.apply_domain_routes(&[orphan], &[]).unwrap();
        assert_eq!(fail().raw_os_error(), Some(libc::EPERM));
        check(&orphan);
        check(&old);
        map.replace_new_domain_route(&new, &old.key).unwrap();
        check(&new);
        assert!(read(&old).is_none());
        map.replace_new_domain_route(&new, &old.key).unwrap();
        check(&new);
        let failed = replace_domain_route(&map, &old, width as usize, || {
            let fd = map.as_raw_fd() as u32;
            // SAFETY: only this private unpinned map is frozen. The descriptor
            // and initialized attr are live for the whole syscall.
            let rc = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_FREEZE, &fd, size_of_val(&fd)) };
            assert_eq!(rc, 0, "{}", io::Error::last_os_error());
            map.delete_elem_bytes(plain_bytes(&new.key))
        })
        .unwrap_err();
        assert!(
            failed.to_string().contains("rollback also failed"),
            "{failed}"
        );
        check(&new);
        check(&old);
        eprintln!("width={width} insert/delete, orphan restore, ENOENT, freeze: {failed}");
    }
}

#[test]
#[ignore = "requires kernel BPF access to private maps"]
fn domain_conditional_insert_at_capacity() {
    for width in [32, 128] {
        let bounded = private_map(1, width, 1);
        let old = entry(1, 0);
        let fresh = entry(2, 2);
        bounded.apply_domain_routes(&[old], &[]).unwrap();
        let err = bounded
            .replace_new_domain_route(&fresh, &old.key)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::E2BIG));
        assert_eq!(bounded.keys(16).unwrap(), [plain_bytes(&old.key)]);

        // LRU_HASH can reclaim in batches and keep per-CPU free lists.
        // Observe actual displacement, not a presumed fill count.
        for cap in [1, 128] {
            let lru = private_map(9, width, cap);
            let absent = entry(10000, 0);
            let mut peak = 0;
            for i in 0..cap * 3 {
                let new = entry(i, 2);
                lru.replace_new_domain_route(&new, &absent.key).unwrap();
                let keys = lru.keys(16).unwrap();
                assert!(keys.len() <= cap as usize);
                assert!(keys.iter().any(|k| k == plain_bytes(&new.key)));
                peak = peak.max(keys.len());
            }
            let retained = lru.keys(16).unwrap().len();
            assert!(retained < cap as usize * 3);
            eprintln!(
                "width={width} HASH full={err} LRU cap={cap} peak={peak} retained={retained} inserted={}",
                cap * 3
            );
        }
    }
}
