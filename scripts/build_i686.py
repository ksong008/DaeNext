#!/usr/bin/env python3
"""Build i686 with a temporary Cargo path override for aya-obj 0.6.0."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


def prepare(source, destination):
    shutil.copytree(source, destination)
    generated = destination / "src/generated"
    module = generated / "mod.rs"
    module.write_text(module.read_text() + """
#[cfg(target_arch = "x86")]
mod linux_bindings_i686;
#[cfg(target_arch = "x86")]
pub use linux_bindings_i686::*;
""")
    # The 32-bit little-endian Linux UAPI uses the same pointer-sized ioctl
    # numbers. i686 aligns u64 to 4 bytes, but BPF syscall addresses need 8.
    data = (generated / "linux_bindings_armv7.rs").read_text()

    def align_fields(match):
        return re.sub(
            r"(?m)^    pub (\w+): __[us]64,$",
            r"    pub _align_\1: [BpfAlignment; 0],\n\g<0>",
            match.group(),
        )

    data = re.sub(
        r"(?ms)^pub (?:struct|union) bpf_(?:attr|(?:prog|map|btf|link)_info)\w* \{.*?^\}",
        align_fields,
        data,
    )
    data += """
#[repr(align(8))]
#[derive(Debug, Copy, Clone)]
pub struct BpfAlignment;
const _: () = {
    use core::mem::offset_of;
    assert!(align_of::<bpf_attr>() == 8);
    assert!(offset_of!(bpf_attr__bindgen_ty_2, key) == 8);
    assert!(offset_of!(bpf_attr__bindgen_ty_2, flags) == 24);
    assert!(offset_of!(bpf_attr__bindgen_ty_4, log_buf) == 32);
    assert!(offset_of!(bpf_link_info, __bindgen_anon_1) == 16);
};
"""
    (generated / "linux_bindings_i686.rs").write_text(data)


def main():
    metadata = subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--filter-platform", "i686-unknown-linux-gnu",
    ])
    packages = json.loads(metadata)["packages"]
    aya = next(p for p in packages if p["name"] == "aya-obj")
    if aya["version"] != "0.6.0":
        sys.exit("Recheck i686 bindings for the new aya-obj version")
    with TemporaryDirectory(prefix="dae-i686-") as tmp:
        path = Path(tmp) / "aya-obj"
        prepare(Path(aya["manifest_path"]).parent, path)
        config = "paths=" + json.dumps([str(path)])
        return subprocess.call(["cargo", *sys.argv[1:], "--config", config])


if __name__ == "__main__":
    sys.exit(main())
