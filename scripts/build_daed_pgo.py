#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build a Linux x86-64 daed training binary or optimize from its local profiles."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-gnu"


def source_digest(root):
    """Include local changes and untracked Rust sources, independent of git state."""
    digest = hashlib.sha256()
    files = [root / f for f in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml")]
    for subtree in ("crates", "vendor"):
        files.extend(sorted(p for p in (root / subtree).rglob("*")
                            if p.suffix in (".rs", ".toml", ".lock", ".c", ".h", ".cc", ".S")
                            and "target" not in p.relative_to(root).parts and p.is_file()))
    for path in files:
        digest.update(os.fsencode(path.relative_to(root)) + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def llvm_major(version):
    match = re.search(r"LLVM version:? (\d+)\.", version)
    if not match:
        raise ValueError("cannot identify LLVM version")
    return int(match.group(1))


def profile_tool(rustc):
    tool = os.environ.get("LLVM_PROFDATA")
    if not tool:
        sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
        host = re.search(r"^host: (.+)$", rustc, re.M).group(1)
        bundled = sysroot / "lib/rustlib" / host / "bin/llvm-profdata"
        tool = str(bundled) if bundled.is_file() else "llvm-profdata"
    version = subprocess.check_output([tool, "--version"], text=True)
    if llvm_major(version) != llvm_major(rustc):
        raise ValueError("set LLVM_PROFDATA to the llvm-profdata matching rustc -vV")
    return tool


def build_id(binary):
    notes = subprocess.check_output(["readelf", "-n", binary], text=True,
                                    env=dict(os.environ, LC_ALL="C"))
    match = re.search(r"Build ID: ([0-9a-f]+)", notes)
    if not match:
        raise ValueError("training executable needs a GNU build ID")
    return match.group(1)


def merge_profiles(work, tool, expected_id):
    raw = list((work / "profiles").glob("*.profraw"))
    if not raw or any(not p.is_file() or p.stat().st_size == 0 for p in raw):
        raise ValueError("expected nonempty .profraw files under profiles/")
    with tempfile.TemporaryDirectory(dir=work) as temp:
        merged = Path(temp) / "merged.profdata"
        subprocess.run([tool, "merge", "-o", merged, *sorted(raw)], check=True)
        info = subprocess.check_output([tool, "show", "--binary-ids", merged], text=True)
        # llvm-profdata can silently combine unrelated programs, including TLS backends.
        ids = set(re.findall(r"^([0-9a-f]+)$", info, re.MULTILINE))
        if not expected_id or ids != {expected_id}:
            raise ValueError("profile binary IDs must match only the training executable")
        if not re.search(r"Maximum function count:\s*[1-9]", info):
            raise ValueError("no execution counts in merged profile")
        # A new path invalidates Cargo caches even on versions that only track flags.
        # Preserve the mtime on identical merges for versions tracking the file itself.
        digest = hashlib.sha256(merged.read_bytes()).hexdigest()
        profile = work / (digest + ".profdata")
        if not profile.is_file() or hashlib.sha256(profile.read_bytes()).hexdigest() != digest:
            merged.replace(profile)
        print(info.rstrip(), file=sys.stderr)
        return profile


def build(work, cpu, ui, stage, flags):
    target_dir = work / ("pgo-target" if stage == "instrument" else "use-target")
    env = dict(os.environ, RUST_TARGET=TARGET, CARGO_TARGET_DIR=str(target_dir),
               RUSTFLAGS=f"-C target-cpu={cpu} {flags}", CARGO_PROFILE_RELEASE_LTO="fat",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1")
    if ui is None:
        command = ["bash", "scripts/build_release.sh", "daed"]
        result = subprocess.check_output(command, env=env, text=True)
        return Path(result.strip())
    binary = work / ("daed-" + stage)
    command = ["make", "-C", ui, "daed-rust-native", f"RUST_WORKSPACE={ROOT}",
               f"RUST_MANIFEST={ROOT / 'Cargo.toml'}", f"RUST_TARGET_DIR={target_dir}",
               f"RUST_TARGET={TARGET}",
               "TARGET_OS=linux", "TARGET_ARCH=x86_64", f"CPU_LEVEL={cpu.rsplit('-', 1)[1]}",
               f"OUTPUT={binary}"]
    subprocess.run(command, env=env, stdout=sys.stderr, check=True)
    return binary


def run(stage, work, cpu, ui):
    if not re.fullmatch(r"[a-zA-Z0-9_+./-]+", str(work)):
        raise ValueError("choose a simple absolute work path without spaces or shell metacharacters")
    if work == ROOT or work == ui or work == Path("/"):
        raise ValueError("choose a dedicated local work directory")
    if ui and not (ui / "Makefile").is_file():
        raise ValueError("--ui must point to the DaedNext directory containing Makefile")
    if os.environ.get("CARGO_ENCODED_RUSTFLAGS") is not None or os.environ.get("RUSTFLAGS"):
        raise ValueError("unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS and use --cpu")
    rustc = subprocess.check_output(["rustc", "-vV"], text=True)
    identity = dict(rustc=rustc, target=TARGET, cpu=cpu, source=source_digest(ROOT),
                    build_std=os.environ.get("RUST_BUILD_STD", ""),
                    ui_makefile=hashlib.sha256((ui / "Makefile").read_bytes()).hexdigest() if ui else None,
                    features=os.environ.get("RUST_FEATURES", "native-ebpf") if ui else None)
    manifest = work / "training.json"
    if stage == "instrument":
        raw = work / "profiles"
        if manifest.exists() or any(raw.glob("*.profraw")) or (work / "daed-instrument").exists():
            raise ValueError("use a fresh work directory for each training run")
        raw.mkdir(parents=True, exist_ok=True)
        binary = build(work, cpu, ui, stage, f"-Cprofile-generate={raw}")
        identity["binary_id"] = build_id(binary)
        manifest.write_text(json.dumps(identity, indent=2) + "\n")
    else:
        saved = json.loads(manifest.read_text())
        changed = [key for key in identity if identity[key] != saved.get(key)]
        if changed:
            raise ValueError("training inputs changed, retrain with matching " + ", ".join(changed))
        profile = merge_profiles(work, profile_tool(rustc), saved.get("binary_id"))
        flags = f"-Cprofile-use={profile} -Cllvm-args=-enable-split-machine-functions"
        binary = build(work, cpu, ui, stage, flags)
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("instrument", "optimize"))
    parser.add_argument("work", type=Path, help="dedicated local work directory")
    parser.add_argument("--cpu", choices=("x86-64-v2", "x86-64-v3"), required=True)
    parser.add_argument("--ui", type=Path, help="build using the DaedNext daed Makefile")
    args = parser.parse_args()
    work = args.work.resolve()
    ui = args.ui.resolve() if args.ui else None
    os.chdir(ROOT)
    try:
        print(run(args.stage, work, args.cpu, ui))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"daed PGO: {error}\n")


if __name__ == "__main__":
    main()
