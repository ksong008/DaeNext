use super::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

#[test]
fn validate_dns_rules_resolve_assets_beside_the_config() {
    let asset = format!("dae-validate-dns-{}", fastrand::u64(..));
    let dir = std::env::temp_dir().join(&asset);
    fs::create_dir(&dir).unwrap();
    let path = dir.join("config.dae");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    write!(
        file,
        r#"
global {{}}
routing {{}}
dns {{
routing {{
    request {{
        qname(ext:'{asset}:test') -> reject
        fallback: asis
    }}
}}
}}
"#
    )
    .unwrap();
    let error = validate_config_file(&path).unwrap_err();
    assert!(error.contains(&asset), "{error}");
    // A GeoSite list with code TEST and one domain, example.invalid.
    fs::write(
        dir.join(format!("{asset}.dat")),
        b"\x0a\x1b\x0a\x04TEST\x12\x13\x08\x02\x12\x0fexample.invalid",
    )
    .unwrap();
    assert_eq!(validate_config_file(&path), Ok(1));
    fs::remove_dir_all(dir).unwrap();
}
