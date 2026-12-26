use super::*;

#[test]
fn locates_repo_root_and_reads_known_fixtures() {
    let root = repo_root_from_manifest().unwrap();

    assert!(root.join("Cargo.toml").is_file());
    assert!(golden_root().unwrap().is_dir());
    assert_eq!(
        load_json("abi/consts/reserved_indices.json").unwrap()["name"],
        "reserved-indices"
    );
    assert_eq!(
        load_json("abi/magic_network/mark_mptcp.json").unwrap()["name"],
        "magic-network-mark-mptcp"
    );
    assert_eq!(
        load_json("config/fuzzy/basic.json").unwrap()["name"],
        "fuzzy-decode-basic"
    );
    assert_eq!(
        load_json("config/parse/basic.json").unwrap()["name"],
        "config-parse-basic"
    );
    assert_eq!(
        load_json("config/utils/basic.json").unwrap()["name"],
        "config-utils-basic"
    );
    assert_eq!(
        load_json("config/utils/common.json").unwrap()["name"],
        "common-utils-basic"
    );
    assert_eq!(
        load_json("config/parser/ast_basic.json").unwrap()["name"],
        "config-parser-ast-basic"
    );
    assert_eq!(
        load_json("config/schema/default_patch.json").unwrap()["name"],
        "config-schema-default-patch"
    );
    assert_eq!(
        load_json("config/include/merger.json").unwrap()["name"],
        "config-include-merger"
    );
    assert_eq!(
        load_json("config/marshal/example_roundtrip.json").unwrap()["name"],
        "config-marshal-example-roundtrip"
    );
}
