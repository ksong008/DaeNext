use super::*;

#[test]
fn base_name_is_held_to_the_same_traversal_rules_as_the_relative_path() {
    for base_name in [
        "", ".", "..", "/", "/etc", "\\etc", "a/..", "a//b", "a/./b", "a\\..\\b",
    ] {
        assert!(
            !is_safe_archive_relative_path(base_name),
            "base name {base_name:?} must be rejected"
        );
        let err = archive_header_name(base_name, "routing.txt").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("unsafe sysdump archive base name"),
            "base name {base_name:?} produced: {err}"
        );
    }
}

#[test]
fn safe_base_names_pass_through_unchanged() {
    for base_name in ["sysdump-source", "dump-2026", "a_b.c"] {
        assert!(is_safe_archive_relative_path(base_name));
        assert_eq!(
            archive_header_name(base_name, "routing.txt").unwrap(),
            format!("{base_name}/routing.txt")
        );
    }
}

#[test]
fn relative_path_component_checks_reject_dot_dotdot_and_double_slash() {
    for relative_path in [
        "",
        ".",
        "..",
        "/etc/passwd",
        "\\etc\\passwd",
        "../routing.txt",
        "a/../b",
        "a/./b",
        "a//b",
        "a/b/",
        "a\\b\\..\\c",
    ] {
        assert!(
            !is_safe_archive_relative_path(relative_path),
            "relative path {relative_path:?} must be rejected"
        );
    }
    assert!(is_safe_archive_relative_path("routing.txt"));
    assert!(is_safe_archive_relative_path("nested/interfaces.txt"));
    assert!(is_safe_archive_relative_path("a\\b\\c.txt"));
}

#[test]
fn backslash_spellings_are_normalized_and_still_safe() {
    assert_eq!(
        archive_header_name("base", "nested\\interfaces.txt").unwrap(),
        "base/nested/interfaces.txt"
    );
}
