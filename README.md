# DaeNext

<img src="https://github.com/daeuniverse/dae/blob/main/logo.png" border="0" width="25%">

<p align="left">
    <img src="https://github.com/ksong008/DaeNext/actions/workflows/ci.yml/badge.svg" alt="Rust CI"/>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-orange" alt="License: AGPL-3.0-only"/></a>
    <img src="https://custom-icon-badges.herokuapp.com/github/v/release/ksong008/DaeNext?logo=rocket" alt="version">
    <img src="https://custom-icon-badges.herokuapp.com/github/issues-pr-closed/ksong008/DaeNext?color=purple&logo=git-pull-request&logoColor=white"/>
    <img src="https://custom-icon-badges.herokuapp.com/github/last-commit/ksong008/DaeNext?logo=history&logoColor=white" alt="lastcommit"/>
</p>

**_DaeNext_** is the Rust-native dae core workspace.

dae, which means goose, is a high-performance transparent proxy solution. To
keep traffic split fast, dae uses Linux eBPF and transparent proxying so direct
traffic can bypass userspace forwarding while proxied traffic is handled by the
runtime.

DaeNext keeps that architecture while moving the daemon, routing, DNS,
configuration, outbound protocols, native eBPF loader, and shared runtime
contracts into a Rust workspace.

## Features

- [x] Rust-native workspace for the dae core runtime, CLI, daemon, routing, DNS,
  datapath, outbound protocols, and product contracts.
- [x] Native Aya/eBPF datapath support for transparent proxy routing, cgroup
  ownership checks, listener handoff, routing maps, and runtime map diagnostics.
- [x] Real transparent proxy semantics for direct and proxied traffic instead of
  endpoint-only or synthetic routing shortcuts.
- [x] Configuration parsing, materialization, and golden fixture coverage for
  dae-compatible runtime behavior.
- [x] Resident TCP/UDP dataplane workers for policy-based forwarding, health
  checks, latency probing, and group strategy state.
- [x] Support for DNS routing, domain routing map updates, geodata matching, and
  runtime connectivity state.
- [x] Support for common proxy protocols through the Rust outbound stack,
  including TLS, uTLS/BoringSSL paths, HTTP/2, HTTP/3, QUIC, xHTTP, VLESS,
  VMess, Shadowsocks, Trojan, SOCKS, and related transports where implemented.
- [x] Build, release, benchmark, and golden-test tooling rooted at the repository
  top level.

## Supported Protocol Combinations

The resident runtime currently supports the combinations below. “UDP over
stream” means that UDP packets are carried inside the protocol's ordered stream;
it does not imply that the network underlay itself is UDP.

| Protocol | Transport and security | Supported traffic |
| --- | --- | --- |
| Shadowsocks AEAD | Native | TCP stream and AEAD UDP datagram |
| Shadowsocks 2022 | Native | TCP stream and 2022 UDP datagram |
| SOCKS5 | CONNECT / UDP ASSOCIATE | TCP and UDP |
| Mieru | TCP with the standard Mieru handshake | TCP and UDP over stream |
| HTTP proxy | CONNECT | TCP |
| VLESS Vision | TLS over TCP | TCP and XUDP |
| VLESS | TLS over WebSocket | TCP and UDP over stream |
| VLESS | TLS over HTTPUpgrade | TCP and UDP over stream |
| VLESS | TLS over gRPC | TCP and UDP over stream |
| VLESS Vision | Reality over TCP | TCP and XUDP |
| VLESS xHTTP | TLS, H2/H3, auto/stream-up/packet-up | TCP and UDP |
| VLESS xHTTP | Reality, packet-up | TCP and UDP |
| VMess AEAD | TCP | TCP and UDP over stream |
| VMess AEAD | WebSocket | TCP and UDP over stream |
| VMess AEAD | HTTPUpgrade | TCP and UDP over stream |
| VMess AEAD | TLS over gRPC | TCP and UDP over stream |
| Trojan | TLS over TCP | TCP and UDP over TCP |
| Trojan | TLS over WebSocket | TCP and UDP over stream |
| Trojan | TLS over HTTPUpgrade | TCP and UDP over stream |
| Trojan | TLS over gRPC | TCP and UDP over stream |
| Hysteria2 | QUIC | TCP over QUIC stream and QUIC datagram UDP |
| TUIC | QUIC | TCP and UDP |
| Juicity | QUIC | TCP and UDP |
| AnyTLS | TLS | TCP and packet-stream UDP |

Current limits:

- Ordinary HTTP CONNECT does not provide UDP relay semantics. CONNECT-UDP or
  MASQUE would require a separate implementation.
- gRPC wrappers accept uncompressed inbound hunks. Compressed inbound hunks are
  fail-closed.
- xHTTP uses the same-listener session model. A separately configured download
  endpoint must carry its complete transport and security settings.
- Fingerprint-aware TLS is supported through the resident underlay, but this
  project does not claim complete Go-uTLS wire parity for every fingerprint
  mode.
- With uTLS enabled, `chrome` and `chrome_auto` select `chrome_155`,
  `firefox` and `firefox_auto` select `firefox_150`, and `safari` and
  `safari_auto` select `safari_27_2`. A link fingerprint overrides the
  global setting. Plain TLS remains the default.
- Chrome 155 follows the [uTLS preferences](https://github.com/refraction-networking/utls/blob/360383f893fbe954ff12a701b87295406abbc156/u_parrots.go)
  supported by the local TLS provider. Firefox 150 and Safari 27.2 follow
  the existing DaeNext BoringSSL profiles, with Brotli and zlib certificate
  compression respectively. These profiles retain local certificate validation
  and do not send a browser vendor's trust anchor list. Only the Chrome
  family supports xHTTP over HTTP/3. Explicit versions remain available,
  including `chrome_132`, `chrome_152`, `firefox_105` and `safari_16_0`.
- Explicit `chrome_152` profiles support locally configured trust anchor
  groups and Merkle Tree Certificate checkpoints. See the
  [trust metadata configuration](docs/tls-trust-metadata.md).
- Unsupported packet chains fail closed instead of silently falling back to a
  direct connection or a different transport.
- Mieru uses a separate TCP connection for each session. Use a `mierus://`
  link with one TCP port and `MULTIPLEXING_OFF`. Native UDP carriers, custom
  traffic patterns, and full `mieru://` configuration links are unsupported.
  An optional `mtu` accepts `0` or `1280–1500`. The TCP stream carrier uses
  the protocol PDU limit regardless of MTU, as in Mieru v3.41.0.

For a Mieru outbound, add a node like this and select it from a routing group.

```text
node {
    mieru: 'mierus://user:password@proxy.example?profile=default&port=30775&protocol=TCP&multiplexing=MULTIPLEXING_OFF'
}
```

Percent-encode reserved characters in the username and password.

### TCP and UDP tracking capacity

In DaedNext, open **Config → Software Options → Performance profile**.
New and existing configurations default to `auto`. The automatic selection
and the shared relay growth budget use the smallest of host memory and all
visible hard cgroup limits at startup (v2 `memory.max` or v1
`memory.limit_in_bytes`). Soft limits only affect runtime pressure checks.
Up to 512 MiB selects low memory, 8 GiB or more selects high performance,
and intermediate or unknown capacities select balanced.

Set `global.resident_runtime_profile` to `auto`, `low-memory`, `balanced` or
`high-performance`. Save the selected configuration and reload to switch.
A profile change replaces the dataplane, including the kernel maps, so active
connections may close. The DaedNext process and dashboard stay up.
An explicit `RESIDENT_RUNTIME_PROFILE` environment variable takes precedence.
Individual resource limits and the separate map profile still apply.

For DaedNext, the HTTP worker and SSE limits use a separate profile. Set
`HTTP_PROFILE=low-memory` in the service environment before starting a
memory-constrained instance. A 256 MiB cgroup limit alone leaves HTTP at
`standard` unless an HTTP profile is configured. Check both profiles after
startup when sizing the service.

Plain TCP relays (direct, SOCKS5 and HTTP CONNECT) reuse a read buffer per
worker. Each direction keeps only bytes waiting for a slow destination.
Reads start at 16 KiB. Balanced and high performance allow growth up to
64 KiB. On Linux, sustained transfers can use one nonblocking splice pipe
per worker after two full reads. Each pipe uses two file descriptors.
If the descriptor reserve is too low or splice is unavailable, the relay
uses buffered I/O. An empty pipe can stay cached until the worker exits.

TLS and Shadowsocks AEAD relays using adaptive read buffers share a process
budget for optional growth. The budget is one sixteenth of effective memory
at startup, capped at 256 MiB, with an 8 MiB fallback for unknown capacity.
Charges use buffer pool size classes. When the budget runs out, relays keep
their current read size. Base buffers, protocol state, pending writes and
kernel socket memory still need separate headroom.

The low-memory profile defaults to two UDP shards when at least two CPUs
and two shared data-plane workers are available. Otherwise it uses one.
Balanced and high-performance profiles retain their default caps of four
and eight shards. Set `RESIDENT_UDP_RUNTIME_SHARDS` to override the default.
The running pool is limited by available CPUs and persists across in-place
generation reloads.

The default UDP dispatch queue depth is 256 for low memory, 512 for
balanced and 2,048 for high performance. Each shard gets the total divided
by the running shard count, rounded up. Low memory gets 128 slots per
shard with two shards or 256 with one. `RESIDENT_UDP_DISPATCH_QUEUE_DEPTH`
overrides the total for both dispatch and replies. The low-memory profile
keeps its separate 32-slot session queue and 8 MiB queued payload budget.

| Profile | TUIC UDP associations per connection | Juicity connections per pool | Usable streams per connection | Reserved streams per connection | Usable streams per pool |
| --- | ---: | ---: | ---: | ---: | ---: |
| Low memory | 64 | 2 | 32 | 1 | 64 |
| Balanced | 256 | 4 | 64 | 3 | 256 |
| High performance | 1,024 | 8 | 128 | 5 | 1,024 |

Juicity shares its usable stream slots between TCP and UDP. These are local
admission limits. Peer flow control, active leases, memory pressure and
endpoint budgets can reduce actual concurrency. Hysteria2 uses automatic
admission with separate soft watermarks.

Automatic TCP and UDP admission responds to resource pressure at runtime.
Aya sets map limits when it loads the BPF object. The runtime profile supplies
the defaults and `RESIDENT_EBPF_MAP_PROFILE` can select a different map profile.
The native eBPF object allocates UDP direction and reply entries on demand
up to these fixed limits.
A proxied session can use two direction records, one for the client and one
for the upstream socket. Direct traffic also draws from this budget. Each
table has its own capacity and idle timeout. When a packet creates both
records, the first direction timer callback also checks the reply deadline.
It removes an idle reply or starts a separate timer for the remaining time.
A packet that finds an existing reply keeps that record's expiry independent.
Forward and return traffic both refresh the reply mapping, so a downstream
packet can keep the mapping alive after the original direction has expired.

TCP and UDP each get the full redirect limit in separate maps. The TCP
LRU reserves memory at load time and can evict older TCP mappings under
pressure. UDP traffic cannot evict a TCP redirect mapping.

Once a proxy TCP socket is established, the first non-SYN packet observed
at the peer or return hook can save the redirect and WAN decision in
`tcp_owner` (BPF socket storage). The kernel allocates this copy on demand
and releases it with the socket. An LRU miss can then use the socket copy
even after a long idle period. SYN packets always need a fresh handoff.
A listener, pending handshake or missing socket cannot supply a backup.
If allocation fails, the normal LRU path remains available. A metadata
change requires another successful save. The LRU value is 32 bytes and
the socket copy is 36 bytes, excluding kernel bookkeeping. Upgrade the
loader and object together. The kernel must support SK_STORAGE in TC.

For locally initiated WAN TCP, the native loader enables DIRECT hints
only after verifying its own connect4 and connect6 hooks. A plain DIRECT
SYN with no mark or mandatory routing can record the socket cookie in
the existing process identity entry. Established packets still check the
routing handoff first. Missing, evicted or stale hints fall back to the
proxy socket lookup. Reconnecting clears the hint. Rule updates preserve
an existing connection's decision, and managed hook teardown disables
hints before detaching either hook.

The cookie_pid_map value is now 48 bytes. Normal package upgrades restart
the daemon with fresh runtime pins. No cache migration is needed. Custom
loaders using a persistent pin directory must use a new directory for the
new ABI. An incompatible 36-byte pin is rejected and left intact.

| Profile | Redirect limit per protocol | UDP direction limit | UDP direction idle | UDP reply idle |
| --- | ---: | ---: | ---: | ---: |
| Low memory | 16,384 | 32,768 | 60 s | 120 s |
| Balanced | 65,536 | 131,072 | 120 s | 120 s |
| High performance | 131,072 | 262,144 | 300 s | 300 s |

Full UDP tables preserve existing entries. If the kernel cannot allocate a
new reply entry or arrange expiry, the redirect fails closed and increments
`redirectTrackUpdateFailureTotal`. If a later timer handoff fails, the callback
retires the reply and increments the same counter. Dynamic allocation reduces
idle memory use but adds work when opening a new flow. Keep enough kernel memory for
both maps and their timers at peak load. Upgrade the daemon and BPF object
together. Each UDP direction value uses 40 bytes, including an 8-byte
routing decision. The native loader reserves an extra slot after the 1,024
routing rules for policy updates. For up to one second a busy flow can skip
direction timestamp writes and redundant forward writes to the UDP reply
map. Both idle deadlines include one second of slack.
See [UDP routing and expiry](docs/native-udp-direction.md) for the cache
dependencies and update protocol. Both direction and reply
maps allow the first observer to finish timer setup. The timer marks an
idle entry as retiring under the same lock used for activity updates.
Packets arriving after that decision cannot revive the entry during deletion.

### Transparent IPv4 UDP fragments

The native loader attaches `sk_lookup` in the peer namespace for reassembled
UDP datagrams. With `DAE_NATIVE_EBPF=0`, builds without `native-ebpf`, or
external tc-only attachment, transparent fragmented UDP is unsupported and
can be dropped. Inspect `ebpf_backend_capabilities.native_backend_runtime.ipv4_udp_fragments`
for the startup decision. A planned attachment still requires a successful
peer attach (`reassembled_udp_sk_lookup_attached`). A native owner using
tc-command internally can still install the lookup program.

The first fragment must arrive first. Later fragments need the cached route
within **2 seconds** of the first fragment, subject to LRU eviction. This
bounds stale mark and port reuse when 16-bit IPv4 IDs wrap. The kernel's
`ipfrag_time` controls a separate reassembly queue. LAN/WAN drop later
fragments without a live route. The dae0 reply path passes them through.
The tproxy counters `fragmentForwardMissTotal`, `fragmentForwardExpiredTotal`,
`fragmentReplyMissTotal`, `fragmentReplyExpiredTotal` and
`fragmentUpdateFailureTotal` count these events and failed route writes.
Upgrade the BPF object and daemon together and restart to recreate the
expanded per-CPU metrics map.

## Getting Started

DaeNext is a Cargo workspace. Build, test, fixture, and release paths are rooted
at the repository root. See the [crate directory guide](crates/README.md)
for package locations and common changes.

**The native eBPF service runs without the `ip` and `tc` executables.** It
configures interfaces, addresses, routes, and policy rules through Linux
kernel interfaces. Both TCX and TC netlink attach eBPF programs directly.

For troubleshooting, `ip` shows interfaces, routes, and network namespaces.
`tc` shows queueing disciplines, TC netlink filters, and their counters.
Development network fixtures and legacy command-backend diagnostics still
require these tools when they invoke them.

The `dae` CLI and native eBPF builds follow the toolchain pinned in
`rust-toolchain.toml`. Run `rustup toolchain install` from the repository
root to install it with its components. The workspace requires Rust 1.101
or later. Builds require a native C/C++ toolchain. A production `daed`
build with the default features additionally requires:

- the pinned toolchain's `rust-src` component to build the embedded eBPF objects;
- `bpf-linker`, `clang`, LLVM, and libelf development headers;
- CMake, Perl, `pkg-config`, and a C/C++ compiler for BoringSSL and native
  dependencies.

The BPF target does not ship a precompiled `core`. Its build needs the unstable
`-Z build-std=core` option, and Aya uses experimental BPF inline assembly.
The nested eBPF build sets `RUSTC_BOOTSTRAP=1` for that command only, so the
pinned Rust compiler can use those interfaces. This does not make the
interfaces stable. Ordinary user-space builds do not enable bootstrap. MIPS
release targets that build `std` from source also enable it for that command.

For dependency maintenance, follow the [update and cooldown policy](docs/dependency-updates.md).

Format the workspace:

```bash
cargo fmt --all
```

Check all targets:

```bash
cargo check --workspace --all-targets
```

Run library tests:

```bash
cargo test --workspace --lib
```

Cargo's `--lib` selection skips integration tests. The release gate also runs
these checks against the public APIs of the three crates.

```bash
cargo test --locked -p quic --test quic_protocols
cargo test --locked -p resolver --test dns_responses
cargo test --locked -p dataplane --test dataplane_facade
```

Run the service contract tests:

```bash
cargo test -p daemon --test service_contract
```

Build the Rust `dae` binary:

```bash
bash scripts/build_release.sh dae
```

Build the Rust-native `daed` product binary:

```bash
bash scripts/build_release.sh daed
```

The release script builds a Linux static PIE and prints the checked binary path.
It uses `RUST_TARGET`, then `CARGO_BUILD_TARGET`, then the host triple. Passing
an explicit Cargo target confines the static flags to target crates. GNU
`readelf` verifies the PIE flag and rejects an interpreter or shared dependencies.
Direct Cargo commands keep their usual development settings.

Release builds use GNU libc on i686, x86-64 v1/v2/v3 and ARM64. RISC-V and
both byte orders of MIPS32 and MIPS64 use musl with a locally built Rust standard library.
The release workflow runs `scripts/prepare_musl_pie.sh` with the target triple
to prepare a temporary sysroot, LLVM libunwind and the compiler environment.

The i686 build uses the core's `scripts/build_i686.py` helper. It prepares a
temporary Cargo path override for `aya-obj` 0.6.0, which lacks x86 bindings.
The helper adapts the 32-bit little-endian Linux bindings, checks BPF field
offsets at compile time and leaves the Cargo registry untouched.

The default `daemon` feature set is the production set. It includes the
product API, resident runtime, native Aya/eBPF loader, jemalloc, and the
BoringSSL TCP-TLS and QUIC providers. Rustls and AWS-LC are not part of the
production dependency graph.

### Optional profile-guided layout for daed

The normal release build needs no training data. To try profile-guided
optimization (PGO) on Linux x86-64-v2 or v3, run both steps from the core
workspace. Use a fresh local directory with a simple path for each training
run. Keep the training executable, raw counters and merged profiles private.

```bash
pgo=$(mktemp -d)
args=("$pgo" --cpu x86-64-v3)
# For the DaedNext product build, also set this before both steps.
# args+=(--ui /absolute/path/to/DaedNext/daed)
instrumented=$(python3 scripts/build_daed_pgo.py instrument "${args[@]}")
mkdir "$pgo/state"
LLVM_PROFILE_FILE="$pgo/profiles/%m-%p.profraw" \
  "$instrumented" run -c "$pgo/state" --api-only --listen 127.0.0.1:17987 \
  --control-socket "$pgo/runtime.sock"
```

Use an isolated test host and adapt the example to its configuration. Replace
`--api-only` with `--web-root /path/to/dist` to include the UI. Exercise startup,
reload and representative TCP and UDP traffic, then shut down cleanly.
On a separate test machine, set `LLVM_PROFILE_FILE`
to a writable path there and copy only that binary's `.profraw` files back
to `$pgo/profiles/`. Never mix profiles across binaries or TLS backends.

```bash
# If needed, point LLVM_PROFDATA at the tool matching rustc -vV.
optimized=$(python3 scripts/build_daed_pgo.py optimize "${args[@]}")
```

The script uses the existing static PIE build with Fat LTO. It checks the
Rust compiler, CPU, core sources and build options against `training.json`,
then checks the LLVM major version and merges nonempty execution counts.
The training executable needs a GNU build ID. The merged profile must report
that ID alone. Missing or foreign IDs stop the build before optimization.
Each changed profile gets a new path so Cargo rebuilds with the new data.
The optimized build enables LLVM machine function splitting. Check its log
for profile mismatches and compare file-backed RSS, CPU per GiB, throughput
and latency with a normal build, including protocols outside the training set.
Keep `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` unset for both steps.

### Build Parameters

| Parameter | Meaning |
| --- | --- |
| `--locked` | Requires the dependency versions recorded in `Cargo.lock`; use it for reproducible builds. |
| `--release` | Uses Cargo's optimized release profile: optimization level 3, fat LTO, one codegen unit, and an unstripped output. |
| `--target <triple>` | Selects the Rust compilation target, for example `aarch64-unknown-linux-gnu`. The matching Rust target and cross linker must be installed. |
| `--profile production-performance` | Uses the workspace production profile: optimization level 3, fat LTO, one codegen unit, and an unstripped output. |
| `--profile production-size` | Uses the size profile: `opt-level=z`, one codegen unit, no LTO, stripped output. |
| `CARGO_TARGET_DIR` | Moves Cargo artifacts to a separate cache/output directory. Use separate directories when building different CPU levels concurrently. |
| `CARGO_PROFILE_RELEASE_LTO=fat` | Selects the default release LTO mode. Override only for a controlled comparison build. |
| `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` | Selects the default release codegen-unit count. Override only for a controlled comparison build. |
| `RUSTFLAGS="-C target-cpu=..."` | Selects the minimum CPU instruction baseline. It affects compatibility and must match the artifact label. |
| `DAE_DAEMON_VERSION` | Overrides the complete version text embedded in `daed --version`; product builds normally set this automatically. |
| `DAE_RUST_NATIVE_BPF_TOOLCHAIN` | Overrides the active Rust toolchain for the embedded eBPF objects. By default the nested build reuses the outer Cargo. An explicit `DAE_RUST_NATIVE_BPF_CARGO` takes precedence. |
| `DAE_RUST_BUILD_STD_TOOLCHAIN` | Overrides the project toolchain for the release workflow's musl standard-library builds. Bootstrap is enabled only for that build. |
| `DAE_RUST_NATIVE_BPF_OBJECT` | Reuses a prebuilt generic native eBPF object instead of rebuilding it. The object is still validated before embedding. |
| `DAE_RUST_NATIVE_BPF_PNAME_CORE_OBJECT` | Reuses the corresponding prebuilt process-name CO-RE eBPF object. |

Recommended distributable CPU baselines:

| Artifact | `RUSTFLAGS` | Compatibility |
| --- | --- | --- |
| x86_64 v1 | `-C target-cpu=x86-64` | Baseline x86-64 systems. |
| x86_64 v2 | `-C target-cpu=x86-64-v2` | Modern x86-64 systems with the v2 ISA level; no AVX2 requirement. |
| x86_64 v3 | `-C target-cpu=x86-64-v3` | AVX2-class systems; do not install on v1/v2-only CPUs. |
| ARM64 generic | `-C target-cpu=generic` | Baseline AArch64/ARMv8-A, including Cortex-A53 at the ISA level. |

For example, build a reproducible x86_64-v2 daemon with the default Fat LTO profile:

```bash
CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
RUSTFLAGS="-C target-cpu=x86-64-v2" \
bash scripts/build_release.sh daed
```

Do not use `target-cpu=native` for a redistributable binary: it may enable
instructions that are unavailable on the destination host. OpenWrt package
architecture names such as `aarch64_generic` and `aarch64_cortex-a53` are
package-manager labels, not Rust CPU tuning values.

### Daemon Features

| Feature | Purpose |
| --- | --- |
| `default` | Production daemon graph: product API, resident runtime, native eBPF, jemalloc, and BoringSSL providers. Keep this for normal builds. |
| `product-api` | Enables the `daed` product API and its persistence/authentication dependencies. The `daed` binary requires it. |
| `resident-runtime` | Enables the production resident dataplane runtime. |
| `native-ebpf` | Builds and embeds the Aya eBPF objects and enables the native loader. |
| `allocator-jemalloc` | Selects jemalloc and its runtime statistics/reclaim controls; this is the production default. |
| `allocator-system` | Selects the system allocator for controlled comparison builds. It is mutually exclusive with `allocator-jemalloc`, so it requires a complete `--no-default-features` feature list. |

On Linux with glibc, `daed run` limits glibc to two arenas before starting
worker threads. Explicit `MALLOC_ARENA_MAX` or `glibc.malloc.arena_max` in
`GLIBC_TUNABLES` takes precedence. This also applies to C dependencies in
jemalloc builds.

Jemalloc uses one automatic arena on a single effective CPU and two otherwise.
It allows one background worker and uses 5,000 ms decay for both dirty and
muzzy pages to reuse memory between bursts. On memory-constrained hosts,
`_RJEM_MALLOC_CONF=dirty_decay_ms:1000,muzzy_decay_ms:0` favors quicker
release at the cost of more minor faults and potentially slower downloads
after a pause. The interval does not guarantee a deadline for RSS to fall.
An explicit `_RJEM_MALLOC_CONF` bypasses automatic arena selection. Omitted
settings inherit the build defaults, including two automatic arenas. Add
`,narenas:1` for a single effective CPU if needed.

The shared relay buffer pool retains up to 4 MiB of idle capacity. After the
low-traffic window (60 seconds by default) and the reclaim cooldown, periodic
idle reclaim trims the pool to at most 512 KiB. A busy pool is retried on a
later evaluation. The full runtime overview reports idle capacity, cumulative
trimmed capacity and reuse ratio in `relayBufferPool`. Returning buffers to
the allocator can precede a reduction in RSS.

Setting `allocator_idle_reclaim_enabled: false` disables periodic idle reclaim;
explicit lifecycle and control-plane requests still run through the coordinator's
activity checks. A stopped runtime counts as zero traffic once cleanup finishes.
Emergency cgroup usage bypasses the ordinary reclaim cooldown even when
`memory.high` is unset. Application objects that remain live are not freed by
allocator reclaim.

Global idle reclaim treats traffic above 1 MiB/s as active by default. It also
checks the UDP packet rate and the combined rate of accepted TCP connections
and completed DNS fast-path requests. Both rate limits default to 128/s.
`allocator_idle_reclaim_max_traffic_rate_bytes_per_second` or its environment
override sets the byte rate. `ALLOCATOR_IDLE_RECLAIM_MAX_PACKET_QPS` overrides
the UDP packet rate for global idle reclaim. The linked-C allocator's separate
light-traffic trim uses its own packet limit. The runtime report lists the
activity checks that deferred a reclaim attempt.

TCP raw relay buffers are released after 30 seconds without progress once their
pending bytes have been written, and allocated again when data becomes readable.
UDP session idle deadlines follow accepted traffic in both directions, including
empty datagrams. Rejected responses do not renew a session. Datagram scratch
buffers use the profile's 15/30/60-second idle timeout; stream framing buffers
retain incomplete messages. UDP queued work and downstream packet rates also
participate in allocator activity checks. Runtime workers acknowledge cache flush
epochs without waiting for their peers; missing acknowledgments produce a bounded
partial result.

In automatic mode, the low-memory, balanced and high-performance profiles
start with TCP connection targets of 512, 4,096 and 8,192. The corresponding
UDP session soft watermarks are 256, 1,024 and 2,048. These also size the
UDP reply socket cache. The runtime can admit sessions above the watermark.

Automatic TCP admission grows with demand and available file descriptors.
Both modes pause new TCP flows when available host memory or the headroom
of any visible cgroup in the process hierarchy falls to 20% of capacity.
They resume once all of them reach 25%.
Between the two thresholds, the effective limit can shrink and stays in place
if already paused. The thresholds are capped at 1 GiB and 1.25 GiB, respectively.
For cgroup v2, headroom uses the lower finite `memory.high`/`memory.max` limit.
On systems without a memory controller, the gate uses host memory only. A missing
memory sample preserves an existing pause. In automatic mode incomplete
samples also cap growth at the profile default. Established flows continue
through a pause. Explicit TCP limits resume at the configured value, without
automatic descriptor-based resizing. Changing modes cannot clear a pause.

The current runtime overview exposes `runtime.residentDataplane.metrics`.
During a pause, `tcpSocketBudget.limit` is zero and `configuredLimit` retains
the selected value. `tcpRelayGrowth` reports the process-wide `usedBytes`
and `limitBytes` for optional TLS and Shadowsocks read buffer growth. The
limit is one sixteenth of startup capacity, capped at 256 MiB, with an 8 MiB
fallback. It excludes base buffers, pending writes and kernel socket memory.
An exhausted budget keeps reads at their current size.

Automatic UDP session admission sizes the limit from available descriptors and
memory headroom. Host headroom reserves one eighth of `MemTotal`, capped at
1 GiB, from `MemAvailable`. The low-memory/balanced/high-performance fallback
budgets are 32/128/512 MiB, yielding fallback limits of 256/1024/4096 sessions.
With sampled memory headroom, new direct sessions charge 64 KiB and new proxied
sessions charge 128 KiB against a shared budget. Recent starts remain charged
through the next sample to cover work still opening sockets or buffers.
Visible cgroup limits reserve one eighth of `memory.max` and one thirty-second
of `memory.high` (with the soft reserve capped at 16 MiB). The tighter target
limits new sessions. `RESIDENT_UDP_SESSION_LIMIT` overrides the automatic count
limit. The sampled memory budget and pressure checks also apply to fixed counts.
Reaching a cgroup admission target or 85% of the process cgroup's lower finite
limit pauses new sessions and clears the idle UDP payload pool. Established
sessions continue. Queued payloads and shared transports have separate budgets.
Normal idle pool maintenance retains
at most one warm buffer per shard after 30 seconds. Pressure sampling continues
when automatic allocator reclaim is disabled. Retired generations keep their
independent deadlines and count limits; session activity does not extend them.

On Linux glibc, `allocator-system` builds now execute `malloc_trim` by default for
explicit requests and urgent cgroup pressure after activity checks. They do not
have jemalloc statistics or dedicated control-plane arenas, so these trims are
process-wide. Set `ALLOCATOR_SYSTEM_TRIM=0` to opt out for comparison runs; the
legacy `DAED_ALLOCATOR_SYSTEM_TRIM` variable remains a fallback. Other system
allocator targets report trim as unsupported.

Features prefixed with `test-` are internal A/B or regression switches. The
historically named `test-boringssl-tcp-tls` and `test-boringssl-quic` gates are
already part of the current production default and select the sole admitted
BoringSSL providers. Other `test-*` switches must not be enabled in release
artifacts unless running the corresponding controlled experiment.

Inspect the effective feature graph when changing a build configuration:

```bash
cargo tree -p daemon -e features
```

Run the same gate used by CI and release:

```bash
scripts/release_gate.sh
```

For product-level usage documentation, refer to the upstream dae documentation:
[Quick Start Guide](https://github.com/daeuniverse/dae/blob/main/docs/en/README.md).

### Listener and reload checks

The bounded `daed-contract-runner run --exit-after-ready` report enables both
checks by default. Normal resident service startup follows a separate path.
Read each `*_executed` flag before interpreting its matching `*_passed` flag.

| Check | Executed | Passed |
| --- | --- | --- |
| Listener | `listener_smoke_executed` | `listener_smoke_passed` |
| Reload | `reload_owner_handoff_smoke_executed` | `reload_owner_handoff_smoke_passed` |

With `--no-listener-smoke` or `--no-reload-smoke`, the corresponding pair is
now `false, false` and the nested report contains `"skipped": true`. Older
reports treated disabled checks as passed. Consumers that allow optional
checks can use `!executed || passed`. Require `executed && passed` for evidence.
A successful command exit means a report was produced. Check the JSON for
individual failures.

The reload check uses a private SockMap and requires BPF access and IPv4
loopback. The nested `reload_owner_handoff.reload_owner_handoff.loopback_mode`
in the bounded report records `dual-stack` or `ipv4-only` after publication.
When IPv6 loopback is unavailable, the IPv4 TCP and UDP listeners also fill
slots 1 and 3. The adjacent `ipv6_loopback_errno` records the reason. Require
`dual-stack` for IPv6 coverage. Permission and resource failures remain errors.

The private check and its benchmark report
`evidence_scope = private-loopback-sockmap`. They do not attach TC programs.
The default library suite leaves kernel tests marked as ignored. CI on pushes, non-draft
pull requests and manual runs requires the native eBPF job. The release
workflow also requires it for the selected commit before building artifacts.

The job runs `scripts/run_isolated_native_ebpf_gate.sh` as root on Linux with
cgroup v2, BPF, TCX, iproute2 and namespace support. The host must allow
root to create a temporary cgroup under `/sys/fs/cgroup` before isolation.
The workflow runs `sudo scripts/run_isolated_native_ebpf_gate.sh --preflight`
before installing build tools. The job stops with a diagnostic if cgroup v2
is missing or its root is read-only. The script leaves host mounts unchanged.

The gate uses a private network, BPF filesystem, cgroup and writable
`/run/lock`. Before invoking it locally, populate the Cargo cache with
`cargo fetch --locked --target "$(rustc --print host-tuple)"` and build
the BPF object as shown in
[the workflow](.github/workflows/native-ebpf.yml). The isolated network
has only loopback.

The wrapper calls `scripts/run_native_ebpf_runtime_gate.sh`. It runs the
kernel tests explicitly, disables IPv6 in a child network namespace and
requires an IPv4-only handoff. The separate runtime check loads the native
BPF object, attaches TC programs and verifies that a reload reuses the same
physical owner and the same five SockMap cookies. The legacy
`production_bpf_owner_transferred` field aliases
`production_bpf_owner_continuity_verified`. Neither check demonstrates
transfer to a different physical owner.

## Groups, health checks and diagnostics

Verified TCP TLS nodes support [custom CAs and leaf pins](docs/tls-trust-metadata.md#node-specific-tcp-tls-verification).

- Dynamic groups can filter subscription nodes by name. Fixed groups can track
  a node across refreshes and flag ambiguous changes for review. Subscription
  exclusions run at import and refresh, before group selection.
- During migration, a fixed group can retain a single explicit node when
  its old subscription filters match no other node. Review ambiguous groups
  and explicitly select a node before applying a configuration that uses them.
- Set `tcp_check_http_method` globally or per group. Set the global
  `tcp_check_http_status` to a list such as `'200,302'` to accept either code.
  By default, HTTP status codes 200–499 pass the connectivity check. A `generate_N` path expects exactly N.
  The first route waits for health data only up to a bounded deadline.
- Manual latency jobs support scoped runs and cancellation. Runtime log
  snapshots and live events share filters, including transparent DNS traces
  and operation outcomes.

## DNS configuration

See [DNS policies](docs/dns-policies.md) for Bootstrap, upstream protocols,
resolver groups, [GeoIP routing with two groups](docs/dns-policies.md#geoip-routing-with-two-resolver-groups)
and [per-subscription DNS](docs/dns-policies.md#subscription-download-and-node-dns).
The [example configuration](example.dae) shows where each setting belongs.

New DaedNext global settings leave [emergency DNS](docs/dns-policies.md#emergency-dns)
disabled. To opt in, enter a fallback address independent of your primary resolvers.

### EDNS Client Subnet

ECS is opt-in. A resolver can use the supplied network prefix to select a CDN
edge. The prefix also reveals part of an egress address to that resolver.
Enable it only for trusted upstreams. If response rules can redirect a query,
check each destination's upstream and default settings. A redirected query
uses its destination policy. The request rule's override ends at the first
response redirect, including a redirect to a resolver group.

This example sends queries to one DoH server. For `media.example`, the resolver
gets a prefix from the `media` proxy group. The DNS connection still follows
the normal routing policy for the DoH server. Replace `media` with an existing
group and set the probe URL to a trusted HTTPS service that returns the caller's
public IP as plain text.

```dae
dns {
  bootstrap: '119.29.29.29:53'
  upstream {
    remote: 'https://8.8.8.8/dns-query'
  }
  ecs {
    enabled: 'true'
    default: 'off'
    client: 'keep'
    proxy_probe: 'https://api64.ipify.org/'
    upstream.remote: 'auto'
  }
  routing {
    request {
      qname(suffix:media.example) -> route(remote, ecs:'proxy_group:media')
      qname(full:private.example) -> route(remote, ecs:'off')
      fallback: remote
    }
  }
}
```

- A request rule or `fallback` can use `route(resolver, ecs:'target')`.
  It overrides `upstream.<tag>`, which overrides `default`. `inherit` uses
  the parent policy. `off` disables injection. With `client: 'keep'`, the
  resolver still forwards an existing client prefix.
- `auto` follows the DNS transport's egress. Use `direct`, `proxy_group:<name>`
  or `node:<id>` to choose another egress, or `manual:<public CIDR>` for a
  fixed prefix. Set `direct_probe` for direct paths and `proxy_probe` for proxy
  paths. The example only configures proxy probing. For a group target,
  choose a group with one active node. Multi-node random groups cannot
  supply a single representative prefix.
- Automatic probing runs in the background for eligible public UDP, TCP,
  TCP+UDP, DoT, DoH, DoQ and DoH3 upstreams. Local upstream addresses and paths
  without HTTPS probe support are excluded from `auto`. If no valid observation
  is available, the query proceeds without a generated prefix. Check that
  bootstrap returns AAAA records for the probe hostname before relying on
  IPv6. Defaults are /24 for IPv4, /56 for IPv6 and a 600-second refresh
  interval.
- Automatic injection applies to Internet-class queries outside DNS views.
  Views can supply their own fixed prefix. Client privacy limits also apply
  to views, pass-through forwarding and other query classes.
- `client: 'keep'` preserves an incoming ECS option. `strip` removes the
  supplied subnet before applying policy, preserves a client's /0 opt-out
  and limits any replacement to the same family and prefix length or shorter.
- The cache separates effective request prefixes, including negative answers.
  Each name, type and resolver context holds up to eight prefix slots.
  Queries with a retained client option or an uncertain egress can bypass
  cache reuse.
  Debug events named `dns_ecs` report the policy source, target, masked prefix,
  probe status and cache outcome. A resolver may infer a subnet even without
  an ECS option, so a TXT echo alone cannot prove injection.

Encrypted queries use 128-byte padding blocks after ECS processing. Proxied
DoH can reuse HTTP/2 across prefixes on the same upstream and proxy path.
If ALPN selects HTTP/1.1, the request uses the negotiated tunnel. DoQ sends
a zero DNS ID and checks the response ID before restoring the client's ID.

## DNS Cache

Add these settings to the existing `dns` block. The two duration fields accept
whole seconds from `0` to `4294967295` and default to `0`.

```text
dns {
    cache_size: 32768
    cache_ttl: 3600
    stale_retention: 30
}
```

- `cache_size` limits the response cache to 256–262144 entries. Omit it or set
  it to `0` to follow the runtime profile (8192 for low memory, 16384 for
  balanced, 65536 for high performance). Each shard also has a byte budget
  of 1 KiB per slot, so large answers or uneven load can cause earlier
  evictions. This setting leaves the domain routing cache unchanged.
- `cache_ttl` overrides the cache lifetime for cacheable positive answers.
  Use `0` to follow the upstream TTL. Matching `fixed_domain_ttl` settings take
  precedence.
- `stale_retention` sets how long after expiry a positive answer can be reused
  when an upstream query fails, for example when it times out. Use `0` to
  disable fallback.

## Notes

1. DaeNext is the Rust-native core workspace. Product packaging and the `daed`
   WebUI release remain owned by the product release workflow that consumes this
   workspace as its core.
1. Linux eBPF availability and kernel feature gates matter for resident
   transparent proxy mode. The runtime performs preflight checks before attaching
   production dataplane programs.
1. UDP is stateful in the dataplane through kernel maps and timer-backed cleanup.
   Map capacity should be tuned through profile/load-time configuration and
   occupancy diagnostics, not by changing live BPF map sizes at runtime.
1. Keep behavior-compatible changes aligned with dae's user-facing semantics:
   parser support, admission support, and real wire/proxy behavior are separate
   validation layers.

## How it works

DaeNext follows dae's transparent proxy model:

1. eBPF programs classify traffic, perform direct/proxy split decisions, and
   maintain routing, redirect, process, domain, and UDP state maps.
1. The Rust daemon owns runtime configuration, resident dataplane workers,
   health checks, latency probes, DNS behavior, outbound protocol execution, and
   product-facing contracts.
1. Direct traffic remains on the kernel fast path where possible, while proxied
   traffic is handed to userspace workers with the same policy and protocol
   semantics expected by dae.

For the original product architecture, see upstream dae's
[How it works](https://github.com/daeuniverse/dae/blob/main/docs/en/how-it-works.md).

## Repository Layout

- `crates/`: Rust crates for the daemon, control plane, routing, DNS, datapath,
  outbound protocols, eBPF support, CLI tools, and shared contracts.
- `build/`: shared build helpers used by crate build scripts.
- `scripts/`: repository maintenance and validation scripts.
- `testdata/`: golden fixtures and common test inputs.
- `example.dae`: example runtime configuration.

## TODO

- [ ] Keep Rust-native dataplane behavior aligned with dae's Go/eBPF contract.
- [ ] Continue expanding protocol parity and live evidence coverage.
- [ ] Improve runtime map occupancy diagnostics and profile guidance.
- [ ] Keep product packaging boundaries explicit between this workspace and the
  `daed` product release.

## Contributors

Special thanks goes to the dae community and all contributors. For upstream dae
contribution guidance, see the
[contribution instructions](https://github.com/daeuniverse/dae/blob/main/docs/en/development/contribute.md)
and the
[commit message guide](https://github.com/daeuniverse/dae/blob/main/docs/en/development/commit-msg-guide.md).

## License

[AGPL-3.0-only](./LICENSE)

## Stargazers over time

[![Stargazers over time](https://starchart.cc/ksong008/DaeNext.svg)](https://starchart.cc/ksong008/DaeNext)

## Original Source

This project originates from the dae project:
[https://github.com/daeuniverse/dae](https://github.com/daeuniverse/dae).
