use super::*;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(name: &str) -> Self {
        let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "daenext-system-ca-{name}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CertificateChain {
    root_pem: Vec<u8>,
    leaf: rcgen::Certificate,
}

fn signed_certificate_chain(server_name: &str, expired: bool) -> CertificateChain {
    let mut root = rcgen::CertificateParams::default();
    root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = root.self_signed(&key).unwrap();
    let issuer = rcgen::Issuer::new(root, key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec![server_name.to_owned()]).unwrap();
    if expired {
        leaf.not_after = rcgen::date_time_ymd(2000, 1, 1);
    }
    let leaf = leaf.signed_by(&leaf_key, &issuer).unwrap();
    CertificateChain {
        root_pem: cert.pem().into_bytes(),
        leaf,
    }
}

fn ca_pem() -> Vec<u8> {
    signed_certificate_chain("fixture.test", false).root_pem
}

fn verify(snapshot: &SystemCaSnapshot, chain: &CertificateChain, host: &str) -> bool {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::clone(snapshot.rustls_roots()),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    verifier
        .verify_server_cert(
            chain.leaf.der(),
            &[],
            &ServerName::try_from(host).unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
}

#[test]
fn explicit_path_is_authoritative() {
    let directory = TestDirectory::new("explicit");
    let explicit = directory.path("explicit.pem");
    let fallback = directory.path("fallback.pem");
    fs::write(&explicit, ca_pem()).unwrap();
    fs::write(&fallback, ca_pem()).unwrap();

    assert_eq!(
        select_bundle_path(Some(explicit.as_os_str()), &[fallback]).unwrap(),
        explicit
    );
}

#[test]
fn invalid_explicit_path_does_not_fall_back() {
    let directory = TestDirectory::new("invalid-explicit");
    let explicit = directory.path("missing.pem");
    let fallback = directory.path("fallback.pem");
    fs::write(&fallback, ca_pem()).unwrap();

    assert_eq!(
        select_bundle_path(Some(explicit.as_os_str()), &[fallback]),
        Err(SystemCaError::ExplicitPathMissing { path: explicit })
    );
}

#[test]
fn candidates_use_fixed_order() {
    let directory = TestDirectory::new("order");
    let first = directory.path("first.pem");
    let second = directory.path("second.pem");
    fs::write(&first, ca_pem()).unwrap();
    fs::write(&second, ca_pem()).unwrap();

    assert_eq!(
        select_bundle_path(None, &[first.clone(), second]).unwrap(),
        first
    );
}

#[test]
fn valid_bundle_builds_root_store_and_identity() {
    let directory = TestDirectory::new("valid");
    let path = directory.path("roots.pem");
    let pem = ca_pem();
    fs::write(&path, &pem).unwrap();

    let snapshot = SystemCaSnapshot::load_from_path(path.clone()).unwrap();
    assert_eq!(snapshot.identity().path, path);
    assert_eq!(snapshot.identity().certificate_count, 1);
    assert_eq!(
        snapshot.identity().sha256,
        encode_hex(Sha256::digest(&pem).as_ref())
    );
}

#[test]
fn webpki_enforces_trust_validity_and_hostname_contract() {
    const SERVER_NAME: &str = "trusted.system-ca.test";

    let directory = TestDirectory::new("provider-contract");
    let path = directory.path("roots.pem");
    let trusted = signed_certificate_chain(SERVER_NAME, false);
    let unknown = signed_certificate_chain(SERVER_NAME, false);
    let expired = signed_certificate_chain(SERVER_NAME, true);
    let mut roots = trusted.root_pem.clone();
    roots.extend_from_slice(&expired.root_pem);
    fs::write(&path, roots).unwrap();
    let snapshot = SystemCaSnapshot::load_from_path(path).unwrap();

    assert!(verify(&snapshot, &trusted, SERVER_NAME));
    assert!(!verify(&snapshot, &unknown, SERVER_NAME));
    assert!(!verify(&snapshot, &expired, SERVER_NAME));
    assert!(!verify(&snapshot, &trusted, "wrong.system-ca.test"));
}

#[test]
fn duplicate_certificates_do_not_inflate_effective_count() {
    let directory = TestDirectory::new("duplicates");
    let path = directory.path("roots.pem");
    let pem = ca_pem();
    let mut duplicate = pem.clone();
    duplicate.extend_from_slice(&pem);
    fs::write(&path, duplicate).unwrap();

    assert_eq!(
        SystemCaSnapshot::load_from_path(path)
            .unwrap()
            .identity()
            .certificate_count,
        1
    );
}

#[test]
fn cache_invalidation_rereads_bundle_without_invalidating_old_snapshot() {
    let directory = TestDirectory::new("cache-reload");
    let path = directory.path("roots.pem");
    fs::write(&path, ca_pem()).unwrap();
    let cache = SystemCaCache::default();
    let first =
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .unwrap();
    let first_hash = first.identity().sha256.clone();
    fs::write(&path, ca_pem()).unwrap();
    let cached =
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .unwrap();
    assert!(Arc::ptr_eq(&first, &cached));

    assert!(invalidate_cached_system_ca_snapshot(&cache).unwrap());
    let reloaded =
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .unwrap();
    assert_ne!(reloaded.identity().sha256, first_hash);
    assert_eq!(first.identity().sha256, first_hash);
}

#[test]
fn cache_retries_missing_and_invalid_bundles_without_invalidation() {
    let directory = TestDirectory::new("cache-retry");
    let path = directory.path("roots.pem");
    let cache = SystemCaCache::default();
    assert!(
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .is_err()
    );
    fs::write(&path, b"invalid certificate bundle").unwrap();
    assert!(
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .is_err()
    );
    fs::write(&path, ca_pem()).unwrap();
    let recovered =
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .unwrap();
    assert_eq!(recovered.identity().certificate_count, 1);
}

#[test]
fn refresh_replaces_trust_and_failed_refresh_cannot_reuse_stale_roots() {
    let directory = TestDirectory::new("cache-refresh");
    let path = directory.path("roots.pem");
    fs::write(&path, ca_pem()).unwrap();
    let cache = SystemCaCache::default();
    let old = cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
        .unwrap();
    let old_config = old.https_client_config().unwrap();
    let refresh = || refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), None);
    let identical = refresh().unwrap();
    assert!(Arc::ptr_eq(old.rustls_roots(), identical.rustls_roots()));
    assert!(Arc::ptr_eq(
        &old_config,
        &identical.https_client_config().unwrap()
    ));
    fs::write(&path, ca_pem()).unwrap();
    let new = refresh().unwrap();
    assert_ne!(old.identity(), new.identity());
    assert!(!Arc::ptr_eq(old.rustls_roots(), new.rustls_roots()));
    assert!(!Arc::ptr_eq(
        &old_config,
        &new.https_client_config().unwrap()
    ));
    fs::remove_file(&path).unwrap();
    assert!(refresh().is_err());
    assert!(
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .is_err()
    );
    assert_eq!(old.identity().certificate_count, 1);
    fs::write(&path, ca_pem()).unwrap();
    assert!(
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .is_ok()
    );
}

#[test]
fn published_snapshot_remains_readable_during_refresh() {
    let directory = TestDirectory::new("concurrent-refresh");
    let path = directory.path("roots.pem");
    fs::write(&path, ca_pem()).unwrap();
    let cache = SystemCaCache::default();
    let previous =
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
            .unwrap();
    fs::write(&path, ca_pem()).unwrap();

    let new = std::thread::scope(|scope| {
        let (started, wait_started) = std::sync::mpsc::channel();
        let (finish, wait_finish) = std::sync::mpsc::channel();
        let refresh = scope.spawn(|| {
            refresh_system_ca_snapshot_from(
                &cache,
                move || {
                    started.send(()).unwrap();
                    wait_finish.recv().unwrap();
                    Ok(path)
                },
                None,
            )
            .unwrap()
        });
        wait_started.recv().unwrap();
        let (observed, wait_observed) = std::sync::mpsc::channel();
        let cache = &cache;
        scope.spawn(move || {
            let snapshot = cached_system_ca_snapshot(cache, || panic!("cache miss")).unwrap();
            observed.send(snapshot).unwrap();
        });
        let snapshot = wait_observed.recv_timeout(std::time::Duration::from_secs(2));
        finish.send(()).unwrap();
        assert!(Arc::ptr_eq(&previous, &snapshot.unwrap()));
        refresh.join().unwrap()
    });
    assert_ne!(previous.identity(), new.identity());
    assert!(Arc::ptr_eq(
        &new,
        &cached_system_ca_snapshot(&cache, || panic!("cache miss")).unwrap()
    ));
}

#[test]
fn refresh_tracks_trust_metadata_and_reuses_identical_snapshot() {
    let directory = TestDirectory::new("metadata-refresh");
    let path = directory.path("roots.pem");
    let metadata = directory.path("trust.json");
    fs::write(&path, ca_pem()).unwrap();
    fs::write(&metadata, b"{}").unwrap();
    let cache = SystemCaCache::default();
    let refresh =
        || refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), Some(metadata.clone()));
    let first = refresh().unwrap();
    assert!(Arc::ptr_eq(&first, &refresh().unwrap()));
    assert!(!first.has_mtc_trust());

    fs::write(
        &metadata,
        include_bytes!("../../../../../testdata/tls_trust/mtc.json"),
    )
    .unwrap();
    let changed = refresh().unwrap();
    assert_eq!(changed.identity().sha256, first.identity().sha256);
    assert_ne!(
        changed.identity().trust_metadata_sha256,
        first.identity().trust_metadata_sha256
    );
    assert!(changed.has_mtc_trust());
    assert!(Arc::ptr_eq(&changed, &refresh().unwrap()));

    fs::write(&metadata, b"truncated").unwrap();
    assert!(matches!(
        refresh(),
        Err(SystemCaError::TrustMetadata { .. })
    ));
    assert!(cache.snapshot.load().is_none());
    assert!(changed.has_mtc_trust());
}

#[test]
fn poisoned_cache_reloads_validated_bundle_and_preserves_live_snapshot() {
    let directory = TestDirectory::new("poison-reload");
    let path = directory.path("roots.pem");
    fs::write(&path, ca_pem()).unwrap();
    let cache = SystemCaCache::default();
    let old = cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
        .unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = cache.writer.lock().unwrap();
        panic!("injected CA cache poison");
    }));
    fs::write(&path, b"invalid certificate bundle").unwrap();
    assert!(matches!(
        cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone())),
        Err(SystemCaError::Parse { .. } | SystemCaError::NoUsableCertificates { .. })
    ));
    assert!(!cache.writer.is_poisoned());
    assert_eq!(old.identity().certificate_count, 1);
    fs::write(&path, ca_pem()).unwrap();
    let new = cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
        .unwrap();
    assert!(!Arc::ptr_eq(&old, &new));
}

#[test]
fn empty_and_damaged_bundles_fail_closed() {
    let directory = TestDirectory::new("invalid");
    let empty = directory.path("empty.pem");
    let damaged = directory.path("damaged.pem");
    fs::write(&empty, []).unwrap();
    fs::write(&damaged, b"not a PEM certificate").unwrap();

    assert!(matches!(
        SystemCaSnapshot::load_from_path(empty.clone()),
        Err(SystemCaError::Empty { path }) if path == empty
    ));
    assert!(matches!(
        SystemCaSnapshot::load_from_path(damaged.clone()),
        Err(SystemCaError::Parse { path, .. }) | Err(SystemCaError::NoUsableCertificates { path })
            if path == damaged
    ));
}

#[test]
fn system_snapshot_builds_a_nonempty_root_store() {
    let snapshot = system_ca_snapshot().unwrap();
    assert!(snapshot.identity().path.is_file());
    assert!(!snapshot.identity().sha256.is_empty());
    assert!(snapshot.identity().certificate_count > 0);
}

#[test]
fn missing_candidates_fail_closed() {
    let directory = TestDirectory::new("missing");
    let candidates = vec![directory.path("one.pem"), directory.path("two.pem")];
    assert_eq!(
        select_bundle_path(None, &candidates),
        Err(SystemCaError::NoBundleFound { candidates })
    );
}
