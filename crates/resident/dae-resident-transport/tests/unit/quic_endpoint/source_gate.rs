use std::path::{Path, PathBuf};

const CENTRAL_CONSTRUCTOR: &str = "crates/resident/dae-resident-transport/src/quic_endpoint.rs";
const XHTTP_H3_OWNER_TEST: &str =
    "crates/resident/dae-resident-transport/tests/unit/xhttp/h3_transport/owner_live.rs";
const XHTTP_H3_PACKET_UP_TEST: &str =
    "crates/resident/dae-resident-transport/tests/unit/xhttp/h3_transport/packet_up.rs";
const SOURCE_GATE_TEST: &str =
    "crates/resident/dae-resident-transport/tests/unit/quic_endpoint/source_gate.rs";
const EXPLICIT_NON_PRODUCTION_CONSTRUCTORS: &[&str] = &[
    "crates/outbound/dae-outbound-quic/tests/support/test_support/rustls_fixture.rs",
    "crates/resident/dae-resident-dns/tests/unit/runtime/transport/h3/rustls.rs",
    "crates/resident/dae-resident-dns/tests/unit/runtime/transport/wire/quic_tls.rs",
    XHTTP_H3_OWNER_TEST,
    XHTTP_H3_PACKET_UP_TEST,
    "crates/resident/dae-resident-transport/tests/unit/xhttp/h3_transport/packet_up/resumption.rs",
    SOURCE_GATE_TEST,
    "crates/resident/dae-resident-dataplane/tests/unit/runtime/hysteria2_owner_live.rs",
    "crates/resident/dae-resident-dataplane/tests/unit/runtime/tuic_owner_live.rs",
    "crates/resident/dae-resident-dataplane/tests/unit/runtime/juicity_owner_live.rs",
    "crates/resident/dae-resident-dataplane/tests/unit/udp/manager/sniffing.rs",
    "crates/resident/dae-resident-transport/tests/unit/xhttp/h3_tls.rs",
    "crates/outbound/dae-outbound/tests/support/hysteria2/quic_loopback.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/auth_lifecycle.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/auth_stream_ekm.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/auth_stream_live.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/h3_loopback.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/stream_packet_congestion/runner.rs",
    "crates/outbound/dae-outbound/tests/support/juicity/stream_packet_conn.rs",
    "crates/outbound/dae-outbound/tests/support/shared_transport/xhttp_h3.rs",
    "crates/outbound/dae-outbound/tests/support/tuic/quic_loopback.rs",
];

#[test]
fn production_quinn_endpoint_constructors_are_centralized() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();
    // The UDP sniffing fixtures create real loopback endpoints only in tests.
    assert!(
        include_str!("../../../../dae-resident-dataplane/src/udp/manager.rs")
            .contains("#[cfg(test)]\n#[path = \"../../tests/unit/udp/manager.rs\"]\nmod tests;")
    );
    let mut files = Vec::new();
    collect_rust_files(&repo.join("crates"), &mut files);
    let constructors = [
        "Endpoint::new(",
        "Endpoint::new_with_abstract_socket(",
        "Endpoint::client(",
        "Endpoint::server(",
    ];
    let mut offenders = Vec::new();
    for file in files {
        let relative = file.strip_prefix(&repo).unwrap().to_string_lossy();
        let source = std::fs::read_to_string(&file).unwrap();
        for constructor in constructors {
            if source.contains(constructor)
                && relative != CENTRAL_CONSTRUCTOR
                && !EXPLICIT_NON_PRODUCTION_CONSTRUCTORS.contains(&relative.as_ref())
            {
                offenders.push(format!("{relative} contains {constructor}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "production Quinn Endpoint constructors must use the tagged central constructor; explicit test constructors require allow-list review:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn quic_fixture_modules_stay_behind_test_support() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();
    let modules = [
        (
            "crates/outbound/dae-outbound-quic/src/lib.rs",
            "test_support",
        ),
        ("crates/outbound/dae-outbound/src/hysteria2.rs", "dataplane"),
        (
            "crates/outbound/dae-outbound/src/hysteria2.rs",
            "quic_loopback",
        ),
        ("crates/outbound/dae-outbound/src/tuic.rs", "dataplane"),
        ("crates/outbound/dae-outbound/src/tuic.rs", "quic_loopback"),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "auth_lifecycle",
        ),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "auth_stream_ekm",
        ),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "auth_stream_live",
        ),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "client_integration",
        ),
        ("crates/outbound/dae-outbound/src/juicity.rs", "h3_loopback"),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "outbound_dataplane",
        ),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "stream_packet_congestion",
        ),
        (
            "crates/outbound/dae-outbound/src/juicity.rs",
            "stream_packet_conn",
        ),
        (
            "crates/outbound/dae-outbound/src/shared_transport.rs",
            "test_support",
        ),
        (
            "crates/outbound/dae-outbound/src/shared_transport.rs",
            "tls",
        ),
        (
            "crates/outbound/dae-outbound/src/shared_transport.rs",
            "xhttp_h3",
        ),
    ];

    for (relative, module) in modules {
        let source = std::fs::read_to_string(repo.join(relative))
            .unwrap_or_else(|err| panic!("read {relative}: {err}"));
        let owner = Path::new(relative).file_stem().unwrap().to_str().unwrap();
        let directory = if owner == "lib" {
            String::new()
        } else {
            format!("{owner}/")
        };
        let attributes = format!(
            "#[cfg(any(test, feature = \"test-support\"))]\n#[path = \"../tests/support/{directory}{module}.rs\"]"
        );
        let private = format!("{attributes}\nmod {module};");
        let public = format!("{attributes}\npub mod {module};");
        assert!(
            source.contains(&private) || source.contains(&public),
            "{relative} must compile-gate module {module} behind test-support"
        );
    }
}

fn assert_registry_owned(protocol: &str, name: &str, owner_file: &str) {
    let owner = format!("crates/resident/dae-resident-transport/src/{owner_file}");
    let allowed = [
        "crates/resident/dae-resident-transport/src/quic_connections.rs",
        &owner,
        SOURCE_GATE_TEST,
    ];
    let restricted = [
        format!("open_{protocol}_quic_connection_candidates_async("),
        format!("authenticate_{protocol}_connection("),
    ];
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();
    let mut offenders = Vec::new();
    for file in collect_resident_production_files(&repo) {
        let relative = file.strip_prefix(&repo).unwrap().to_string_lossy();
        if allowed.contains(&relative.as_ref()) {
            continue;
        }
        let source = std::fs::read_to_string(&file).unwrap();
        for constructor in &restricted {
            if source.contains(constructor) {
                offenders.push(format!("{relative} contains {constructor}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "production {name} Endpoint/auth construction must remain behind the generation-owned registry:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn production_hysteria2_transport_construction_is_registry_owned() {
    assert_registry_owned("hysteria2", "Hysteria2", "hysteria2_owner/connect.rs");
}

#[test]
fn production_tuic_transport_construction_is_registry_owned() {
    assert_registry_owned("tuic", "TUIC", "tuic_owner.rs");
}

#[test]
fn production_juicity_transport_construction_is_registry_owned() {
    assert_registry_owned("juicity", "Juicity", "juicity_owner/build.rs");
}

fn collect_resident_production_files(repo: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for crate_name in [
        "dae-resident-dataplane",
        "dae-resident-dns",
        "dae-resident-tcp",
        "dae-resident-transport",
    ] {
        collect_rust_files(
            &repo.join("crates/resident").join(crate_name).join("src"),
            &mut files,
        );
    }
    files
}

fn collect_rust_files(root: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rust_files(&path, files);
        } else if path.extension().and_then(|value| value.to_str()) == Some("rs") {
            files.push(path);
        }
    }
}
