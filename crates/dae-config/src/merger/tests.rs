use super::*;
use crate::schema::build_config;

#[test]
fn merges_relative_glob_and_child_append_like_native() {
    let tree = TempTree::new();
    tree.mkdir("config.d");
    tree.mkdir("config.d/dir.dae");
    tree.write_mode(
        "entry.dae",
        r#"
include {
    config.d/*
    missing/*.dae
}
global {
    log_level: info
}
routing {
    fallback: parent
}
"#,
        0o640,
    );
    tree.write_mode(
        "config.d/child.dae",
        r#"
include {
    nested.dae
}
global {
    log_level: debug
}
routing {
    domain(child.example) -> child
}
"#,
        0o640,
    );
    tree.write_mode(
        "nested.dae",
        r#"
global {
    tcp_check_http_method: POST
}
node {
    nested: 'socks5://nested'
}
routing {
    domain(nested.example) -> nested
    fallback: nested
}
"#,
        0o640,
    );
    tree.write_mode("config.d/ignored.txt", "global {}", 0o640);

    let output = merge_config_file(tree.path("entry.dae")).unwrap();
    let mut entries = output
        .entries
        .iter()
        .map(|entry| {
            entry
                .strip_prefix(&tree.root)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(entries, ["config.d/child.dae", "entry.dae", "nested.dae"]);

    let config = build_config(&output.sections).unwrap();
    assert_eq!(config.global.log_level, "debug");
    assert_eq!(config.global.tcp_check_http_method, "POST");
    assert_eq!(config.node, ["nested:socks5://nested"]);
    assert_eq!(config.routing.rules.len(), 2);
    assert_eq!(
        config.routing.fallback,
        crate::DynamicFunctionValue::String("nested".to_owned())
    );
}

#[test]
fn rejects_duplicate_suffix_escape_and_open_permissions() {
    let duplicate = TempTree::new();
    duplicate.mkdir("config.d");
    duplicate.write_mode(
        "entry.dae",
        "include { config.d/child.dae config.d/child.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    duplicate.write_mode("config.d/child.dae", "global {}\nrouting {}\n", 0o640);
    let err = merge_config_file(duplicate.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("duplicate include is not allowed"),
        "err = {err}"
    );

    let suffix = TempTree::new();
    suffix.write_mode("entry.conf", "global {}\nrouting {}\n", 0o640);
    let err = merge_config_file(suffix.path("entry.conf"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("must has suffix .dae"));

    let open = TempTree::new();
    open.mkdir("config.d");
    open.write_mode(
        "entry.dae",
        "include { config.d/open.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    open.write_mode("config.d/open.dae", "global {}\nrouting {}\n", 0o644);
    let err = merge_config_file(open.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("permissions 0644"));
}

#[test]
fn rejects_missing_explicit_include_but_allows_empty_glob() {
    let explicit = TempTree::new();
    explicit.write_mode(
        "entry.dae",
        "include { missing.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    let err = merge_config_file(explicit.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("included config file not found"), "got: {err}");

    let wildcard = TempTree::new();
    wildcard.write_mode(
        "entry.dae",
        "include { missing/*.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    assert!(merge_config_file(wildcard.path("entry.dae")).is_ok());
}

#[test]
fn detects_cycle_across_dot_and_parent_dir_path_spellings() {
    let dot = TempTree::new();
    dot.write_mode(
        "entry.dae",
        "include { ./child.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    dot.write_mode(
        "child.dae",
        "include { child.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    let err = merge_config_file(dot.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("circular include is not allowed"),
        "got: {err}"
    );

    let dotdot = TempTree::new();
    dotdot.mkdir("config.d");
    dotdot.write_mode(
        "entry.dae",
        "include { config.d/child.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    dotdot.write_mode(
        "config.d/child.dae",
        "include { config.d/../config.d/child.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    let err = merge_config_file(dotdot.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("circular include is not allowed"),
        "got: {err}"
    );
}

#[test]
fn rejects_include_depth_beyond_limit() {
    let tree = TempTree::new();
    tree.mkdir("config.d");
    // Chain entry -> f0 -> f1 -> ... -> f_{MAX-1}; the file at depth
    // MAX_MERGE_DEPTH must produce an error instead of overflowing.
    for i in 0..MAX_MERGE_DEPTH {
        let text = if i + 1 < MAX_MERGE_DEPTH {
            format!(
                "include {{ config.d/f{}.dae }}\nglobal {{}}\nrouting {{}}\n",
                i + 1
            )
        } else {
            "global {}\nrouting {}\n".to_owned()
        };
        tree.write_mode(&format!("config.d/f{i}.dae"), &text, 0o640);
    }
    tree.write_mode(
        "entry.dae",
        "include { config.d/f0.dae }\nglobal {}\nrouting {}\n",
        0o640,
    );
    let err = merge_config_file(tree.path("entry.dae"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("depth exceeds limit"), "got: {err}");
}

#[test]
fn wildcard_match_boundary_cases() {
    assert!(wildcard_match("*", ""));
    assert!(wildcard_match("*", "anything"));
    assert!(!wildcard_match("", "a"));
    assert!(wildcard_match("", ""));
    assert!(!wildcard_match("?", ""));
    assert!(wildcard_match("?", "a"));
    assert!(!wildcard_match("a?b", "ab"));
    assert!(wildcard_match("a?b", "aXb"));
    assert!(wildcard_match("a*b", "ab"));
    assert!(wildcard_match("a*b", "a123b"));
    assert!(!wildcard_match("a*b", "ac"));
    // '*' matches any byte sequence, including '/'.
    assert!(wildcard_match("*.dae", "config.d/child.dae"));
    // '[' is a literal here (only the directory walk treats it as meta).
    assert!(wildcard_match("a[b]", "a[b]"));
    assert!(!wildcard_match("a[b]", "ab"));
    assert!(wildcard_match("***", ""));
    assert!(wildcard_match("a**b", "ab"));
    assert!(wildcard_match("*?*", "x"));
    assert!(!wildcard_match("*?*", ""));
}

#[test]
fn wildcard_match_matches_native_recursive_semantics() {
    let patterns = [
        "",
        "*",
        "?",
        "a",
        "a*",
        "*a",
        "a*b",
        "*a*b*",
        "a?b",
        "?a?b",
        "*.dae",
        "config.d/*",
        "a[b]c",
        "*[x]*",
        "**a**",
        "*a*a*a*",
        "????",
        "a*b*c",
        "x*y*z*w",
        "*?*",
        "?*?",
        "*?a",
    ];
    let names = [
        "",
        "a",
        "b",
        "ab",
        "abc",
        "aXb",
        "axby",
        "acb",
        "config.d/child.dae",
        "a[b]c",
        "[x]",
        "x",
        "zzz",
        "aaaa",
        "aabb",
        "wxyz",
        "child.dae",
        "aa",
        "abcabc",
        "bca",
        "q",
        "qq",
        "a.a",
        "a.b.dae",
    ];
    for pattern in patterns {
        for name in names {
            let got = wildcard_match_bytes(pattern.as_bytes(), name.as_bytes());
            let want = wildcard_match_bytes_recursive(pattern.as_bytes(), name.as_bytes());
            assert_eq!(got, want, "pattern {pattern:?} vs name {name:?}");
        }
    }
}

fn wildcard_match_bytes_recursive(pattern: &[u8], name: &[u8]) -> bool {
    if pattern.is_empty() {
        return name.is_empty();
    }
    match pattern[0] {
        b'*' => {
            wildcard_match_bytes_recursive(&pattern[1..], name)
                || (!name.is_empty() && wildcard_match_bytes_recursive(pattern, &name[1..]))
        }
        b'?' => !name.is_empty() && wildcard_match_bytes_recursive(&pattern[1..], &name[1..]),
        byte => {
            !name.is_empty()
                && byte == name[0]
                && wildcard_match_bytes_recursive(&pattern[1..], &name[1..])
        }
    }
}

struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "dae-config-merger-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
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
