# Workspace packages

DaeNext has one Cargo workspace. Run Cargo from the repository root with the
package name, for example `cargo test --locked -p dae-resident-dns --tests`.
The [dependency policy](../scripts/architecture/dependency_policy.json) controls
which packages may import each other, including packages in the same directory.

| Directory | Responsibilities | Packages |
| --- | --- | --- |
| [app/](app/) | Process entry points, daemon integration and benchmarks | [dae-bench](app/dae-bench/), [dae-cli](app/dae-cli/), [dae-daemon](app/dae-daemon/) |
| [product/](product/) | Management API, identity, storage, subscriptions and configuration changes | [dae-product-control](product/dae-product-control/), [dae-product-core](product/dae-product-core/), [dae-product-geodata](product/dae-product-geodata/), [dae-product-http](product/dae-product-http/), [dae-product-identity](product/dae-product-identity/), [dae-product-persistence](product/dae-product-persistence/), [dae-product-runtime](product/dae-product-runtime/), [dae-product-subscription](product/dae-product-subscription/) |
| [resident/](resident/) | Live generations, requests, connections and transport ownership | [dae-resident-core](resident/dae-resident-core/), [dae-resident-dataplane](resident/dae-resident-dataplane/), [dae-resident-dns](resident/dae-resident-dns/), [dae-resident-model](resident/dae-resident-model/), [dae-resident-plan](resident/dae-resident-plan/), [dae-resident-runtime](resident/dae-resident-runtime/), [dae-resident-tcp](resident/dae-resident-tcp/), [dae-resident-transport](resident/dae-resident-transport/), [dae-resident-udp](resident/dae-resident-udp/) |
| [outbound/](outbound/) | Proxy protocol implementations and outbound interfaces | [dae-outbound](outbound/dae-outbound/), [dae-outbound-core](outbound/dae-outbound-core/), [dae-outbound-quic](outbound/dae-outbound-quic/), [dae-outbound-stream](outbound/dae-outbound-stream/) |
| [ebpf/](ebpf/) | Kernel programs, shared ABI, userspace loader and native object build | [dae-build-support](ebpf/dae-build-support/), [dae-ebpf-abi](ebpf/dae-ebpf-abi/), [dae-ebpf-loader](ebpf/dae-ebpf-loader/), [dae-ebpf-program](ebpf/dae-ebpf-program/), [dae-ebpf-support](ebpf/dae-ebpf-support/) |
| [platform/](platform/) | Configuration, routing, DNS, packet handling and runtime control | [dae-config](platform/dae-config/), [dae-datapath](platform/dae-datapath/), [dae-dns](platform/dae-dns/), [dae-routing](platform/dae-routing/), [dae-runtime-control](platform/dae-runtime-control/), [dae-sniffing](platform/dae-sniffing/) |
| [foundation/](foundation/) | Shared types, TLS, network utilities, data, diagnostics and fixtures | [dae-config-util](foundation/dae-config-util/), [dae-core-types](foundation/dae-core-types/), [dae-geodata](foundation/dae-geodata/), [dae-golden](foundation/dae-golden/), [dae-netutil](foundation/dae-netutil/), [dae-sysdump](foundation/dae-sysdump/), [dae-tls](foundation/dae-tls/), [dae-trace](foundation/dae-trace/) |

## Where to start

- **DNS resolution**. Start with `dae-dns` for shared DNS and routing logic.
  Trace live queries, cache ownership and upstream transports in
  `dae-resident-dns`.
- **Proxy traffic**. Start with `dae-resident-tcp` or `dae-resident-udp`.
  Follow connection pools and shared sessions into `dae-resident-transport`,
  then the protocol implementation into `dae-outbound-stream` or
  `dae-outbound-quic`.
- **Reload**. Follow the management request through `dae-product-control`
  and `dae-product-runtime`. The daemon coordinates publication with
  `dae-resident-dataplane` and the kernel routing owner.
- **Native eBPF**. The loader invokes `dae-build-support` to build
  `dae-ebpf-program`. Userspace and kernel code share `dae-ebpf-abi`.

Keep the complete package name as the directory name. Register new packages
in the root manifest and the [architecture checks](../scripts/architecture/README.md).
Keep each package's tests and fixtures next to its own source.
