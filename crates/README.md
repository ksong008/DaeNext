# Workspace packages

Start at the repository root. Use the package name from this table for Cargo
commands, for example `cargo test --locked -p tcp --tests`. Rust replaces
hyphens with underscores in library names, so `proxy-model` is imported as
`proxy_model`. All 43 package names match their leaf directories. [Dependency policy](../scripts/architecture/dependency_policy.json)
determines which packages may import each other.

| Directory | Responsibilities | Cargo packages |
| --- | --- | --- |
| [app/](app/) | Command line, daemon and benchmarks | [bench](app/bench/), [cli](app/cli/), [daemon](app/daemon/) |
| [product/](product/) | Management API, identity, storage and configuration changes | [control-api](product/control-api/), [service-base](product/service-base/), [geo-update](product/geo-update/), [web-server](product/web-server/), [identity](product/identity/), [storage](product/storage/), [config-apply](product/config-apply/), [subscription](product/subscription/) |
| [resident/](resident/) | Live connections, resolution, sessions and generation lifetimes | [lifecycle](resident/lifecycle/), [dataplane](resident/dataplane/), [resolver](resident/resolver/), [proxy-model](resident/proxy-model/), [adapters](resident/adapters/), [executor](resident/executor/), [tcp](resident/tcp/), [transport](resident/transport/), [udp](resident/udp/) |
| [outbound/](outbound/) | Proxy protocols, dialers and shared protocol interfaces | [protocols](outbound/protocols/), [dialer](outbound/dialer/), [quic](outbound/quic/), [stream](outbound/stream/) |
| [ebpf/](ebpf/) | Native kernel programs, ABI, userspace support and build tools | [abi](ebpf/abi/), [build](ebpf/build/), [loader](ebpf/loader/), [program](ebpf/program/), [support](ebpf/support/) |
| [platform/](platform/) | Configuration, packet I/O, common DNS logic and routing | [config](platform/config/), [datapath](platform/datapath/), [dns](platform/dns/), [routing](platform/routing/), [runtime-control](platform/runtime-control/), [sniffing](platform/sniffing/) |
| [foundation/](foundation/) | Shared types, network utilities, data formats and fixtures | [config-util](foundation/config-util/), [core-types](foundation/core-types/), [geodata](foundation/geodata/), [golden](foundation/golden/), [netutil](foundation/netutil/), [sysdump](foundation/sysdump/), [tls](foundation/tls/), [trace](foundation/trace/) |

## Where to start

- **DNS**. Start with `dns` for wire format and routing. Follow active
  lookups, cache ownership and upstream transports in `resolver`.
- **Proxy traffic**. Start with `tcp` or `udp`. Follow sessions in
  `transport` and the outbound implementation in `stream` or `quic`.
  The third-party Quinn UDP library is `quinn-udp` (`quinn_udp` in Rust).
- **Reload**. Follow `control-api` and `config-apply` into the daemon.
  It coordinates `dataplane`, `lifecycle` and the kernel routing owner.
- **Native eBPF**. The loader invokes `build` to build
  `program`. Userspace and kernel code share `abi`.

## Adding a package

Use a unique, descriptive leaf name for both the directory and internal
package. Register it in the root manifest and the [architecture checks](../scripts/architecture/README.md).
Keep tests and fixtures next to the owning source. When names overlap,
qualify an external path as `::tcp::Item` and a local path as
`crate::tcp::Item`. Public CLI ownership identifiers such as
`dae-resident-dataplane` remain stable across crate renames.

## Build and runtime names

| Cargo package | Stable output |
| --- | --- |
| `cli` | `dae`, `dae-cli-runtime` |
| `daemon` | `daed`, `daed-contract-runner` |
| `bench` | `dae-bench` |
| `loader` | `dae-ebpf-loader` |
| `program` | `libdae_ebpf_program.so` (cdylib) |

Use `cargo build --locked -p daemon --bin daed` for the daemon. The
`identity` package retains the published daemon identity strings
`dae-daemon` and `dae-product-identity` for existing consumers.
