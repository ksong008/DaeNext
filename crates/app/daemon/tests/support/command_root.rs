//! Some smoke commands reject roots outside their own /tmp/dae-* namespace.
//! They also derive sibling workspaces from the original file name. Track only
//! those exact paths, never a glob or a scan of the shared temporary directory.
use std::path::{Path, PathBuf};

pub(crate) struct CommandRoot {
    paths: Vec<PathBuf>,
}

impl CommandRoot {
    pub(crate) fn new(label: &str) -> Self {
        assert!(label.starts_with("dae-") && !label.contains('/'));
        let leaf = format!("{label}-{:016x}", fastrand::u64(..));
        let mut paths = Vec::new();
        collect(&leaf, &mut paths);
        assert!(paths.iter().all(|path| !path.try_exists().unwrap()));
        Self { paths }
    }
}

fn collect(leaf: &str, paths: &mut Vec<PathBuf>) {
    paths.push(Path::new("/tmp").join(leaf));
    let prefixes: &[&str] = if leaf.starts_with("dae-daemon-run-") {
        &[
            "dae-listener-ebpf-preflight-run",
            "dae-reload-owner-handoff-run",
        ]
    } else if leaf.starts_with("dae-control-plane-entrypoint-") {
        &[
            "dae-product-run-identity-entrypoint",
            "dae-control-plane-owner-entrypoint",
        ]
    } else if leaf.starts_with("dae-product-run-identity-") {
        &["dae-run-entrypoint-product-run-identity"]
    } else if leaf.starts_with("dae-run-entrypoint-") {
        &[
            "dae-lifecycle-smoke-entrypoint",
            "dae-signal-control-plane-entrypoint",
        ]
    } else if leaf.starts_with("dae-signal-control-plane-") {
        &["dae-control-plane-owner"]
    } else {
        &[]
    };
    for prefix in prefixes {
        collect(&format!("{prefix}-{leaf}"), paths);
    }
}

impl std::ops::Deref for CommandRoot {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.paths[0]
    }
}

impl Drop for CommandRoot {
    fn drop(&mut self) {
        for path in self.paths.iter().rev() {
            if let Err(err) = std::fs::remove_dir_all(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("failed to remove test workspace {}: {err}", path.display());
            }
        }
    }
}
