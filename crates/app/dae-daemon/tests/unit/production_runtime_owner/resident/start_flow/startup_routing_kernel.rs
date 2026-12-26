//! Runs the real startup call site in private mount/network namespaces.
use super::*;
use std::process::Command;

pub(super) fn command(args: &[&str]) {
    let output = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn enter_private_namespace(test_name: &str) -> bool {
    const CHILD: &str = "DAE_RESIDENT_STARTUP_TEST_CHILD";
    assert_eq!(unsafe { libc::geteuid() }, 0);
    if env::var_os(CHILD).is_none() {
        let cgroup = dae_ebpf_support::detect_cgroup2_mount()
            .unwrap()
            .join(format!("dae-startup-test-{}", std::process::id()));
        fs::create_dir(&cgroup).unwrap();
        let output = Command::new("unshare")
            .args(["--mount", "--net", "--fork"])
            .arg(env::current_exe().unwrap())
            .args([
                "--exact",
                test_name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, &cgroup)
            .env("RESIDENT_DATAPLANE", "1")
            .output();
        let removed = fs::remove_dir(&cgroup);
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "real startup child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
            "child did not execute the test"
        );
        removed.unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        return false;
    }
    command(&["mount", "--make-rprivate", "/"]);
    command(&["mount", "-t", "tmpfs", "tmpfs", "/run"]);
    fs::create_dir_all("/run/netns").unwrap();
    // sysfs must reflect this network namespace, rather than its parent's
    // interface list. Retain the private cgroup across the sysfs remount.
    let cgroup = fs::File::open(env::var(CHILD).unwrap()).unwrap();
    use std::os::fd::AsRawFd;
    let cgroup_fd = format!("/proc/{}/fd/{}", std::process::id(), cgroup.as_raw_fd());
    command(&["mount", "-t", "sysfs", "sysfs", "/sys"]);
    command(&["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"]);
    command(&["mount", "--bind", &cgroup_fd, "/sys/fs/cgroup"]);
    command(&["ip", "link", "set", "lo", "up"]);
    for iface in ["route-lan0", "route-lan1", "route-wan0"] {
        command(&["ip", "link", "add", iface, "type", "dummy"]);
        command(&["ip", "link", "set", iface, "up"]);
    }
    true
}

#[test]
#[ignore = "requires root, BPF, private cgroup and network namespaces"]
fn stale_pin_cleanup_checks_omitted_interfaces_and_pending_owners() {
    let test_name = concat!(
        module_path!(),
        "::stale_pin_cleanup_checks_omitted_interfaces_and_pending_owners"
    );
    if !enter_private_namespace(test_name.split_once("::").unwrap().1) {
        return;
    }
    use dae_ebpf_support::{
        AyaUserspaceBytesLoaderOptions, TcAttachDirection, TcAttachTarget, TcBpfAttachSpec,
        load_attach_aya_sched_classifier, load_aya_userspace_object_bytes, tc_handle,
    };

    let owner = Command::new("true").spawn().unwrap();
    let pid = owner.id();
    assert!(owner.wait_with_output().unwrap().status.success());
    let pin_root = dae_ebpf_support::default_bpffs_mount().unwrap();
    let stale = pin_root.join(format!("dae-native-runtime-{pid}-0"));
    let pending = pin_root.join(format!("dae-native-runtime-{pid}-1"));
    fs::create_dir(&stale).unwrap();
    fs::create_dir_all(pending.join("cleanup-pending")).unwrap();
    use std::os::unix::fs::MetadataExt;
    let netns = fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
    let old_marker = pin_root.join(format!("dae-stale-native-pins-{netns}"));
    fs::create_dir_all(old_marker.join(stale.file_name().unwrap())).unwrap();
    fs::create_dir(old_marker.join(pending.file_name().unwrap())).unwrap();
    let mut options = AyaUserspaceBytesLoaderOptions::new(
        EMBEDDED_NATIVE_OBJECT_IDENTITY,
        dae_ebpf_loader::embedded_native_aya_object(),
    );
    options.map_pin_path = Some(&stale);
    let mut loaded = load_aya_userspace_object_bytes(options).unwrap();
    let spec = TcBpfAttachSpec::new(
        TcAttachTarget::host("route-lan1", TcAttachDirection::Egress),
        "1",
        "unused",
        "classifier/lan_egress_l2",
    )
    .native_attach_spec("tproxy_lan_egress_l2", 1, tc_handle(0x2023, 2));
    load_attach_aya_sched_classifier(&mut loaded, &spec, AttachBackend::TcNetlink).unwrap();

    let cleanup = || {
        cleanup_stale_production_owner_after_crash(&["route-lan0".into()], &[], true).unwrap();
    };
    cleanup();
    assert!(stale.exists());
    assert!(pending.exists());
    assert!(!old_marker.exists());

    loaded.cleanup_retained_links(None).unwrap();
    cleanup();
    assert!(!stale.exists());
    assert!(pending.join("cleanup-pending").exists());
}

#[test]
#[ignore = "requires root, BPF, private cgroup and network namespaces"]
fn real_resident_start_prepares_before_attach_and_reuses_the_kernel_map_cache() {
    let test_name = concat!(
        module_path!(),
        "::real_resident_start_prepares_before_attach_and_reuses_the_kernel_map_cache"
    );
    if !enter_private_namespace(test_name.split_once("::").unwrap().1) {
        return;
    }
    let config = dae_config::schema::build_config(&dae_config::parser::parse_config(
        "global { lan_interface: 'route-lan0,route-lan1'\nwan_interface: 'route-wan0' }\ndns {}\nnode { local: 'socks5://127.0.0.1:1080#local' }\ngroup { proxy { filter: name(local) policy: fixed(0) } }\nrouting { dip(198.51.100.0/24) -> block\nl4proto(tcp) -> proxy\nfallback: direct }"
    ).unwrap()).unwrap();
    for backend in [AttachBackend::Tcx, AttachBackend::TcNetlink] {
        let prepared =
            prepare_resident_production_generation(Arc::new(config.clone()), Vec::<PathBuf>::new())
                .unwrap();
        let artifact_dir = PathBuf::from(format!("/run/startup-{backend:?}"));
        fs::create_dir(&artifact_dir).unwrap();
        let start_file = artifact_dir.join("start.json");
        let options = ProductionRuntimeOwnerOptions {
            execute: true,
            ack_root_gate: true,
            native_ebpf_requested: true,
            native_ebpf_embedded_object: true,
            native_ebpf_local_admission: true,
            native_ebpf_backend: backend,
            source_object: PathBuf::from(EMBEDDED_NATIVE_OBJECT_IDENTITY),
            netns_link_mode: super::super::super::netns_link::NetnsLinkMode::Veth,
            ..ProductionRuntimeOwnerOptions::default()
        };
        let mut runtime = start_with_options(ResidentRuntimeStartContext {
            options,
            artifacts: ResidentRuntimeArtifactPaths {
                artifact_dir: artifact_dir.clone(),
                start_file: start_file.clone(),
                cleanup_file: artifact_dir.join("cleanup.json"),
            },
            config: prepared.config,
            geodata: prepared.geodata,
            dataplane: prepared.dataplane,
            interfaces: ResidentRuntimeStartInterfaces {
                lan: vec!["route-lan0".into(), "route-lan1".into()],
                wan: vec!["route-wan0".into()],
            },
            latency_seed: &[],
            dns_reload_snapshot: None,
        })
        .unwrap();
        if let Some(writer) = runtime.start_evidence_writer.take() {
            writer.join().unwrap().unwrap();
        }
        let report: Value = serde_json::from_slice(&fs::read(&start_file).unwrap()).unwrap();
        assert_eq!(report["status"], "pass");
        let steps = report["executed_steps"].as_array().unwrap();
        let preparations: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, x)| x["name"] == "prepare-native-routing-before-physical-attach")
            .collect();
        assert_eq!(preparations.len(), 1);
        let (prepare_index, preparation) = preparations[0];
        assert_eq!(
            preparation["physical_generation"],
            report["runtime_generation"]
        );
        assert_physical_attach_evidence(steps, prepare_index, backend);
        assert_eq!(report["resident_native_cgroup_attached"], true);
        let rows = report["resident_lan_routing"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(
                row["routing_map_update"]["routing_map_update_skipped"],
                true
            );
            assert_eq!(
                row["routing_map_update"]["map"]["id"],
                preparation["routing_map_id"]
            );
        }
        verify_live_reload(&mut runtime, &config, steps);
        // Exercise the real cache and writer. Freeze the routing map after the
        // first write: a repeated write would now fail with EPERM in-kernel.
        let id = runtime.native_runtime.loaded_map_id("routing_map").unwrap();
        let lpm = runtime.native_runtime.loaded_map_id("lpm_array_map");
        let connectivity = runtime
            .native_runtime
            .loaded_map_id("outbound_connectivity_map");
        let mut cache = ResidentRoutingApplyCache::default();
        let geodata = ResidentGeodataStore::new(Vec::<PathBuf>::new());
        let (first, _) = update_existing_resident_routing_map(
            id,
            lpm,
            connectivity,
            &config,
            &geodata,
            &mut cache,
        )
        .unwrap();
        assert_eq!(first["routing_map_update_skipped"], false);
        let map = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(id).unwrap();
        let attr = [map.as_raw_fd() as u32];
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    22,
                    attr.as_ptr(),
                    std::mem::size_of_val(&attr),
                )
            },
            0
        );
        for _ in 0..2 {
            let (cached, _) = update_existing_resident_routing_map(
                id,
                lpm,
                connectivity,
                &config,
                &geodata,
                &mut cache,
            )
            .unwrap();
            assert_eq!(cached["routing_map_update_skipped"], true);
        }
        assert!(
            update_existing_resident_routing_map(
                id,
                lpm,
                connectivity,
                &config,
                &geodata,
                &mut ResidentRoutingApplyCache::default()
            )
            .is_err(),
            "a fresh cache must attempt the frozen map write"
        );
        drop(map);
        super::cleanup_retry_tests::check_cleanup_retry(&mut runtime, backend);
        eprintln!(
            "real resident startup {backend:?}: ordered attach and frozen-map cache reuse verified"
        );
    }
}

fn assert_physical_attach_evidence(steps: &[Value], prepare_index: usize, backend: AttachBackend) {
    let publications: Vec<_> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step["name"] == "validate-listener-publication-before-host-attach")
        .collect();
    assert_eq!(
        publications.len(),
        1,
        "missing/duplicate listener publication evidence"
    );
    let (ready_index, publication) = publications[0];
    assert_eq!(publication["status"], "pass");
    assert_eq!(publication["published"], true);
    assert!(publication["map_id"].as_u64().unwrap() > 0);
    let cookies = publication["socket_cookies"].as_array().unwrap();
    assert_eq!(cookies.len(), 5);
    assert!(
        cookies
            .iter()
            .all(|cookie| cookie.as_u64().is_some_and(|value| value > 0))
    );
    assert_eq!(cookies[1], cookies[0]);
    assert_eq!(cookies[3], cookies[2]);
    assert_eq!(cookies[4], cookies[0]);
    assert!(ready_index > prepare_index);
    let expected = [
        ("host_ingress", "dae0", "tproxy_dae0_ingress", "ingress"),
        (
            "resident_lan_ingress",
            "route-lan0",
            "tproxy_lan_ingress_l2",
            "ingress",
        ),
        ("lan_egress", "route-lan0", "tproxy_lan_egress_l2", "egress"),
        (
            "resident_lan_ingress",
            "route-lan1",
            "tproxy_lan_ingress_l2",
            "ingress",
        ),
        ("lan_egress", "route-lan1", "tproxy_lan_egress_l2", "egress"),
        (
            "wan_ingress",
            "route-wan0",
            "tproxy_wan_ingress_l2",
            "ingress",
        ),
        ("wan_egress", "route-wan0", "tproxy_wan_egress_l2", "egress"),
    ];
    for (role, iface, program, direction) in expected {
        let matches: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step["role"] == role && step["native_attach"]["iface"] == iface)
            .collect();
        assert_eq!(matches.len(), 1, "expected exactly one {role} on {iface}");
        let (index, step) = matches[0];
        let attach = &step["native_attach"];
        assert_eq!(step["status"], "pass");
        assert_eq!(attach["program_name"], program);
        assert_eq!(attach["direction"], direction);
        assert_eq!(attach["attached"], true);
        assert_eq!(attach["detached"], false);
        assert_eq!(attach["backend"], backend.as_str());
        assert!(attach["program_id"].as_u64().unwrap() > 0);
        assert!(attach["ifindex"].as_u64().unwrap() > 0);
        assert!(index > prepare_index, "{role} preceded routing preparation");
        if role == "host_ingress" {
            assert!(index > ready_index, "host preceded ready publication");
        }
    }
    let cgroup: Vec<_> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| {
            step["name"] == "attach-native-ebpf-cgroup-programs" && step["status"] == "pass"
        })
        .collect();
    assert_eq!(cgroup.len(), 1);
    assert!(cgroup[0].0 > prepare_index);
}

fn verify_live_reload(runtime: &mut ResidentProductionRuntime, config: &Config, steps: &[Value]) {
    let snapshot = runtime.active_generation_snapshot().unwrap();
    let selector = runtime
        .native_runtime
        .loaded_map_id("active_policy")
        .unwrap();
    let selected = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(selector).unwrap();
    let outer = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(
        runtime
            .native_runtime
            .loaded_map_id("lpm_array_map")
            .unwrap(),
    )
    .unwrap();
    let lookup = |map: &dae_ebpf_support::ValidatedRuntimeMapHandle, index: u32| {
        let mut id = [0; 4];
        match map.lookup_elem_bytes(&index.to_ne_bytes(), &mut id) {
            Ok(()) => Some(u32::from_ne_bytes(id)),
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(libc::ENOENT));
                None
            }
        }
    };
    let first = lookup(&outer, 0).unwrap();
    let iface = || fs::read_to_string("/sys/class/net/dae0/ifindex").unwrap();
    let index = iface();
    let program = steps
        .iter()
        .find(|step| {
            step["role"] == "resident_lan_ingress" && step["native_attach"]["iface"] == "route-lan0"
        })
        .unwrap()["native_attach"]["program_id"]
        .as_u64()
        .unwrap();
    let assert_action = |dest: u8, expected: u32| {
        let mut data = [0u8; 54];
        data[12..14].copy_from_slice(&[8, 0]);
        data[14] = 0x45;
        data[16..18].copy_from_slice(&40u16.to_be_bytes());
        data[22] = 64;
        data[23] = 17;
        data[26..30].copy_from_slice(&[192, 0, 2, 1]);
        data[30..34].copy_from_slice(&[198, 51, dest, 2]);
        data[34..36].copy_from_slice(&1234u16.to_be_bytes());
        data[36..38].copy_from_slice(&443u16.to_be_bytes());
        data[38..40].copy_from_slice(&20u16.to_be_bytes());
        fs::write("/run/route-test.dat", data).unwrap();
        let out = Command::new("bpftool")
            .args([
                "-j",
                "prog",
                "run",
                "id",
                &program.to_string(),
                "data_in",
                "/run/route-test.dat",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            result["retval"].as_i64().unwrap() as u32,
            expected,
            "{result}"
        );
    };
    let prepare = |dest: u8| {
        let mut changed = config.clone();
        let src = format!(
            "global {{}}\nrouting {{ dip(198.51.{dest}.0/24) -> block\nl4proto(tcp) -> proxy\nfallback: direct }}"
        );
        changed.routing =
            dae_config::schema::build_config(&dae_config::parser::parse_config(&src).unwrap())
                .unwrap()
                .routing;
        prepare_resident_production_generation(Arc::new(changed), Vec::<PathBuf>::new()).unwrap()
    };
    assert_eq!(lookup(&selected, 0), None);
    assert_action(100, 2);
    assert_action(101, u32::MAX);
    let next = prepare(101);
    assert!(runtime.routing_swap_blocker(&next.config).is_none());
    let report = runtime
        .publish_prepared_generation(next, &[], true)
        .unwrap();
    assert_eq!(report["routingSwapped"], true);
    let old_id = lookup(&selected, 0).unwrap();
    assert_eq!(lookup(&outer, 0), Some(first));
    assert!(lookup(&outer, 1).is_some());
    assert_action(100, u32::MAX);
    assert_action(101, 2);
    runtime.restore_active_generation(&snapshot).unwrap();
    assert_action(100, 2);
    assert_action(101, u32::MAX);
    assert_eq!(lookup(&selected, 0), None);
    assert_eq!(lookup(&outer, 1), None);
    assert!(dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(old_id).is_err());
    let mut times = Vec::new();
    for i in 0..8 {
        let dest = 101 - i % 2;
        let start = std::time::Instant::now();
        let report = runtime
            .publish_prepared_generation(prepare(dest), &[], true)
            .unwrap();
        assert_eq!(report["routingSwapped"], true);
        runtime.commit_generation_publication();
        times.push(start.elapsed().as_micros());
        assert_eq!(iface(), index);
        assert_action(dest, 2);
        assert_action(201 - dest, u32::MAX);
        assert_eq!(
            (0..3)
                .filter(|slot| lookup(&outer, *slot).is_some())
                .count(),
            1
        );
    }
    // A new bitmap bank is invisible before publication. Restoring the
    // previous generation must also restore its negative cache and free the bank.
    let banks = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(
        runtime
            .native_runtime
            .loaded_map_id("domain_small")
            .unwrap(),
    )
    .unwrap();
    let previous = runtime.active_generation_snapshot().unwrap();
    let mut domain_config = config.clone();
    domain_config.routing=dae_config::schema::build_config(&dae_config::parser::parse_config(
        "global {}\nrouting { domain(full: bank.example) -> block\nl4proto(tcp) -> proxy\nfallback: direct }"
    ).unwrap()).unwrap().routing;
    let domain_candidate = || {
        prepare_resident_production_generation(
            Arc::new(domain_config.clone()),
            Vec::<PathBuf>::new(),
        )
        .unwrap()
    };
    runtime
        .publish_prepared_generation(domain_candidate(), &[], true)
        .unwrap();
    assert_action(100, u32::MAX);
    let bank_id = lookup(&banks, 0).unwrap();
    let bank = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(bank_id).unwrap();
    let mut key = [0u8; 16];
    key[10..].copy_from_slice(&[255, 255, 198, 51, 100, 2]);
    assert_eq!(bank.info().value_size, 32);
    let address =
        std::array::from_fn(|i| u32::from_ne_bytes(key[4 * i..4 * i + 4].try_into().unwrap()));
    let mut high = dae_ebpf_support::DomainRoutingMapEntry {
        key: address,
        value: Default::default(),
    };
    high.value.bitmap[8] = 1;
    assert_eq!(
        dae_ebpf_support::apply_domain_routing_map_by_id(bank_id, std::slice::from_ref(&high), &[])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    let mut bitmap = [0u8; 32];
    bitmap[..4].copy_from_slice(&1u32.to_ne_bytes());
    bank.update_elem_bytes(&key, &bitmap).unwrap();
    assert_action(100, 2);
    drop(bank);
    runtime.restore_active_generation(&previous).unwrap();
    assert_eq!(lookup(&banks, 0), None);
    assert!(dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(bank_id).is_err());
    assert_action(100, 2);
    let full = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(
        runtime
            .native_runtime
            .loaded_map_id("domain_banks")
            .unwrap(),
    )
    .unwrap();
    let bootstrap = lookup(&banks, 1).unwrap();
    let mut wide = config.clone();
    let mut src = String::from("global {}\nrouting {\n");
    for i in 0..257 {
        src.push_str(&format!(
            "domain(full: d{i}.example) -> {}\n",
            if i % 2 == 0 { "block" } else { "direct" }
        ));
    }
    src.push_str("l4proto(tcp) -> proxy\nfallback: direct }");
    wide.routing =
        dae_config::schema::build_config(&dae_config::parser::parse_config(&src).unwrap())
            .unwrap()
            .routing;
    let wide =
        prepare_resident_production_generation(Arc::new(wide), Vec::<PathBuf>::new()).unwrap();
    runtime
        .publish_prepared_generation(wide, &[], true)
        .unwrap();
    let large = lookup(&full, 0).unwrap();
    let large_map = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(large).unwrap();
    assert_eq!(large_map.info().value_size, 128);
    assert_action(100, u32::MAX);
    dae_ebpf_support::apply_domain_routing_map_by_id(large, &[high], &[]).unwrap();
    assert_action(100, 2);
    drop(large_map);
    runtime.commit_generation_publication();
    assert_eq!(lookup(&banks, 1), None);
    assert!(dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(bootstrap).is_err());
    runtime
        .publish_prepared_generation(prepare(100), &[], true)
        .unwrap();
    runtime.commit_generation_publication();
    assert_eq!(lookup(&full, 0), None);
    assert!(dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(large).is_err());
    let compact = lookup(&banks, 1).unwrap();
    assert_ne!(compact, bootstrap);
    assert_eq!(iface(), index);
    eprintln!(
        "domain 32B id={bootstrap} -> 128B id={large} bit 256 matched -> 32B id={compact}, retired IDs released"
    );
    // A disabled selector must fail the publication, drop every staged
    // trie, and leave the current generation and its cache authoritative.
    let active = runtime.active_generation_snapshot().unwrap();
    let image_id = lookup(&selected, 0).unwrap();
    let attr = [selected.as_raw_fd() as u32];
    // SAFETY: BPF_MAP_FREEZE consumes a single initialized descriptor.
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                22,
                attr.as_ptr(),
                std::mem::size_of_val(&attr),
            )
        },
        0
    );
    assert!(
        runtime
            .publish_prepared_generation(prepare(101), &[], true)
            .unwrap_err()
            .message
            .contains("select routing generation")
    );
    assert!(
        runtime
            .publish_prepared_generation(domain_candidate(), &[], true)
            .unwrap_err()
            .message
            .contains("select routing generation")
    );
    assert_eq!(lookup(&banks, 0), None);
    assert_eq!(lookup(&selected, 0), Some(image_id));
    assert_eq!(
        (0..3)
            .filter(|slot| lookup(&outer, *slot).is_some())
            .count(),
        1
    );
    assert!(Arc::ptr_eq(
        &active.generation,
        &runtime.active_generation_snapshot().unwrap().generation
    ));
    assert_action(100, 2);
    assert_action(101, u32::MAX);
    eprintln!(
        "live routing program={program} dae0={} publish_us={times:?}",
        index.trim()
    );
}
