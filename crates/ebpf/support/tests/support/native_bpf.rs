use std::path::Path;

pub(crate) fn build_aya_compatible_bpf_object(root: &Path, output: &Path) {
    if let Some(object) = std::env::var_os("DAE_TEST_NATIVE_BPF_OBJECT") {
        std::fs::copy(&object, output).expect("copy explicitly supplied native BPF test object");
        return;
    }
    let workspace_root = root;
    let target_dir = std::env::temp_dir().join(format!(
        "dae-ebpf-support-test-target-{}",
        std::process::id()
    ));
    let mut cargo = if let Some(toolchain) =
        std::env::var_os("DAE_RUST_NATIVE_BPF_TOOLCHAIN").filter(|v| !v.is_empty())
    {
        let mut command = std::process::Command::new("rustup");
        command.arg("run").arg(toolchain).arg("cargo");
        command
    } else {
        std::process::Command::new("cargo")
    };
    let status = cargo
        .current_dir(workspace_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTC_BOOTSTRAP", "1")
        .env_remove("CARGO")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTFLAGS")
        .arg("build")
        .arg("--locked")
        .arg("-Z")
        .arg("build-std=core")
        .arg("--manifest-path")
        .arg(workspace_root.join("Cargo.toml"))
        .arg("-p")
        .arg("dae-ebpf-program")
        .arg("--target")
        .arg("bpfel-unknown-none")
        .arg("--release")
        .output()
        .unwrap_or_else(|err| panic!("failed to build Rust native eBPF test object: {err}"));
    if !status.status.success() {
        panic!(
            "Rust native eBPF test object build failed: status={} stdout={} stderr={}",
            status.status,
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    }
    let built = target_dir
        .join("bpfel-unknown-none")
        .join("release")
        .join("libdae_ebpf_program.so");
    std::fs::copy(&built, output).unwrap_or_else(|err| {
        panic!(
            "failed to copy Rust native eBPF test object from {} to {}: {err}",
            built.display(),
            output.display()
        )
    });
    let _ = std::fs::remove_dir_all(&target_dir);
}
