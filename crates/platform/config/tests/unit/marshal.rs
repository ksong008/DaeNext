use super::*;
use crate::fixtures::MARSHAL_EXAMPLE_ROUNDTRIP;
use crate::merger::merge_config_file;
use crate::parser::parse_config;
use crate::schema::build_config;

#[test]
fn marshals_example_like_native_and_roundtrips_without_annotations() {
    let tree = TempTree::new();
    tree.write_mode(
        "example.dae",
        include_str!("../../../../../example.dae"),
        0o640,
    );
    let merged = merge_config_file(tree.path("example.dae")).unwrap();
    let config = build_config(&merged.sections).unwrap();
    let text = marshal_config(&config, 2).unwrap();
    let fixture = golden::load_json(MARSHAL_EXAMPLE_ROUNDTRIP).unwrap();
    assert_eq!(text, fixture["marshal"]["text"].as_str().unwrap());

    tree.write_mode("roundtrip.dae", &text, 0o640);
    let roundtrip = merge_config_file(tree.path("roundtrip.dae")).unwrap();
    let roundtrip = build_config(&roundtrip.sections).unwrap();
    assert_eq!(without_annotations(config), without_annotations(roundtrip));
}

#[test]
fn keyable_string_tag_split_matches_native_helper_contract() {
    assert_eq!(
        split_link_like_tag("tag:https://example.com"),
        Some(("tag", "https://example.com"))
    );
    assert_eq!(split_link_like_tag("https://example.com"), None);
    assert_eq!(
        split_link_like_tag("persist_sub:https-file://example.com/sub"),
        Some(("persist_sub", "https-file://example.com/sub"))
    );
}

#[test]
fn marshaled_text_is_parseable() {
    let tree = TempTree::new();
    tree.write_mode(
        "example.dae",
        include_str!("../../../../../example.dae"),
        0o640,
    );
    let merged = merge_config_file(tree.path("example.dae")).unwrap();
    let config = build_config(&merged.sections).unwrap();
    let text = marshal_config(&config, 2).unwrap();
    let sections = parse_config(&text).unwrap();
    assert!(sections.iter().any(|section| section.name == "routing"));
}

#[test]
fn individual_sections_rebuild_the_same_typed_config() {
    let tree = TempTree::new();
    tree.write_mode(
        "example.dae",
        include_str!("../../../../../example.dae"),
        0o640,
    );
    let merged = merge_config_file(tree.path("example.dae")).unwrap();
    let config = build_config(&merged.sections).unwrap();
    let text = format!(
        "{}{}{}",
        marshal_global_section(&config.global, 2).unwrap(),
        marshal_routing_section(&config.routing, 2).unwrap(),
        marshal_dns_section(&config.dns, 2).unwrap(),
    );
    let rebuilt = build_config(&parse_config(&text).unwrap()).unwrap();
    assert_eq!(rebuilt.global, config.global);
    assert_eq!(rebuilt.routing, config.routing);
    assert_eq!(rebuilt.dns, config.dns);
}

fn without_annotations(mut config: Config) -> Config {
    for group in &mut config.group {
        group.filter_annotation.clear();
    }
    config
}

struct TempTree {
    root: std::path::PathBuf,
}

impl TempTree {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "dae-config-marshal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, rel: &str) -> std::path::PathBuf {
        self.root.join(rel)
    }

    fn write_mode(&self, rel: &str, text: &str, mode: u32) {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn dns_prefetch_and_ordered_upstream_actions_round_trip() {
    let original = build_config(
        &parse_config(
            r#"
        global {}
        routing {}
        dns {
          prefetch: true
          upstream {
            one: 'udp://127.0.0.1:53'
            two: 'udp://127.0.0.1:54'
            three: 'udp://127.0.0.1:55'
          }
          routing {
            request {
              qtype(a) -> staggered(three,two,one)
              fallback: parallel(one,two,three)
            }
            response {
              upstream(two,three) -> accept
              qtype(aaaa) -> ordered(two,three)
              fallback: parallel(two,three)
            }
          }
        }
    "#,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(original.dns.prefetch);
    let marshaled = marshal_config(&original, 2).unwrap();
    let rebuilt = build_config(&parse_config(&marshaled).unwrap()).unwrap();
    assert_eq!(rebuilt.dns, original.dns);
}

#[test]
fn dns_ecs_config_roundtrips_and_rejects_unsafe_settings() {
    let parse = |options: &str| {
        let source = format!(
            "global {{}}\nrouting {{}}\ndns {{\nupstream {{\nmain: 'https://8.8.8.8:8443/dns-query'\n}}\necs {{\n{options}\n}}\n}}"
        );
        build_config(&parse_config(&source).unwrap())
    };
    let cfg = parse(
        "enabled: 'true'\nclient: 'strip'\nupstream.main: 'manual 8.8.8.0/24 2606:4700::/56'",
    )
    .unwrap();
    let text = marshal_config(&cfg, 2).unwrap();
    let rebuilt = build_config(&parse_config(&text).unwrap()).unwrap();
    assert_eq!(cfg.dns.ecs, rebuilt.dns.ecs);
    for bad in [
        "direct_probe: 'https://127.0.0.1'",
        "direct_probe: 'https://[::1]'",
        "proxy_probe: 'https://8.8.8.8:0'",
        "direct_probe: 'https://echo.example/ip'",
        "enabled: 'true'\ndefault: 'auto'",
        "upstream.missing: 'off'",
        "ipv6: '64'",
        "refresh: '1'",
        "client: 'replace'",
        "default: 'manual 192.168.0.1'",
        "default: 'manual 8.8.8.8/32'",
        "proxy_probe: 'http://example.org'",
        "direct_probe: 'https://user@example.org/'",
        "enabled: 'true'\nenabled: 'false'",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
