use super::*;

#[test]
fn ensure_file_in_sub_dir_matches_golden_fixture() {
    let fixture = dae_golden::load_json("config/utils/basic.json").unwrap();
    let base = TempTree::new();

    for case in fixture["path_safety"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (file_path, dir) = base.case_paths(name);
        let got = ensure_file_in_sub_dir(&file_path, &dir);
        assert_eq!(got.is_ok(), case["ok"].as_bool().unwrap(), "{name}");
        if let Err(err) = got {
            assert_eq!(err.to_string(), case["error"].as_str().unwrap(), "{name}");
        }
    }
}

struct TempTree {
    base: PathBuf,
    root: PathBuf,
    missing_root: PathBuf,
}

impl TempTree {
    fn new() -> Self {
        let unique = format!(
            "dae-config-util-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        let root = base.join("root");
        let child = root.join("child");
        let dotdot_sibling = root.join("..sibling");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir_all(&dotdot_sibling).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(child.join("file.txt"), b"child").unwrap();
        std::fs::write(dotdot_sibling.join("file.txt"), b"dotdot sibling").unwrap();
        std::fs::write(base.join("outside.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside_dir, root.join("linkdir")).unwrap();
        std::os::unix::fs::symlink(base.join("outside.txt"), root.join("linkfile")).unwrap();
        let missing_root = base.join("missing-root");
        Self {
            base,
            root,
            missing_root,
        }
    }

    fn case_paths(&self, name: &str) -> (PathBuf, PathBuf) {
        match name {
            "normal-child-existing" => (self.root.join("child/file.txt"), self.root.clone()),
            "dotdot-sibling-name" => (self.root.join("..sibling/file.txt"), self.root.clone()),
            "lexical-parent-escape" => (self.root.join("../outside.txt"), self.root.clone()),
            "missing-child-allowed" => (self.root.join("missing/file.txt"), self.root.clone()),
            "missing-root-allowed" => (
                self.missing_root.join("file.txt"),
                self.missing_root.clone(),
            ),
            "symlink-dir-escape" => (self.root.join("linkdir/file.txt"), self.root.clone()),
            "symlink-file-escape" => (self.root.join("linkfile"), self.root.clone()),
            other => panic!("unknown path safety fixture case {other}"),
        }
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}
