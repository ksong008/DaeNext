# QUIC congestion control candidate

The Hysteria2 and Juicity `bbr` path uses the local BBRv2 controller. Hysteria2
still negotiates Brutal when a positive upload budget is agreed. TUIC selects
Quinn's own controller. The configuration schema, TLS provider and Quinn
pacing algorithm are unchanged.

The initial window is 240,000 bytes. The minimum is four current MTUs.
After full bandwidth is reached, only ProbeBW on a path with minimum RTT
below 1 ms can raise the target window to the smaller of half a millisecond
of estimated delivery and 64 MTUs. ACK growth and the current mode's limits
still apply. This allowance does not apply in Startup, Drain or ProbeRTT.

## Source and upgrade notes

- The sampler and model under
  `crates/dae-outbound-quic/src/congestion/bbr2/` derive from the Rust
  `quiche 0.30.2` release, in `src/recovery/gcongestion`. The crate archive's
  SHA-256 is `33a0ad317bb10dfd300574a429f47c9b8e887fe26912721d86b0e0affe31b488`.
  The build needs neither the quiche crate nor its TLS backend. Preserve the
  notices in these files and reproduce the quiche, Cloudflare and Chromium
  notices in material accompanying binary distributions.
- The root Cargo patch uses a local copy of `quinn-proto 0.11.16`. The crates.io
  archive's SHA-256 is `2f4bfc015262b9df63c8845072ce59068853ff5872180c2ce2f13038b970e560`.
  Preserve its MIT or Apache-2.0 license. Review the patch against the new
  upstream version before updating the workspace lockfile.
- The Quinn changes are in `src/congestion.rs`, `src/connection/{mod,paths,packet_builder,spaces}.rs`
  and the feedback tests. Congestion-controlled packets may carry one 64-bit
  token. Only opt-in controllers return a nonzero token. Controllers never
  infer packet identity from a timestamp or a datagram's last packet number.
- A token is local to one path and spans all three packet number spaces.
  Lost MTU probes, discarded spaces and old paths release samples without
  counting a delivery. Only the current path settles ACK and loss batches,
  after loss detection and ECN. A loss-only timeout also settles a batch.
  Path resets retire the old tokens. The sampler keeps at most 65,536
  consecutive send positions per connection and allocates them on demand.
  Very late ACKs outside that span cannot generate a rate sample.
- ProbeRTT can start its exit timer at the minimum window. ProbeBW checks
  expired minimum RTT outside Down when a fresh sample exists.

## Validation

Run the workspace and vendored tests separately because the vendor directory
is excluded from the workspace. The release gate runs the independent Quinn
suite with AWS-LC. The second command below checks its default features.

```sh
cargo test --locked -p dae-outbound-quic --all-features --tests
cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml --lib
```

Check both protocols with download followed by upload. Include sub-millisecond
paths, a shallow queue with delay and loss, and a bandwidth change. Verify
negotiated Brutal separately. Compare completed bytes, timeouts and client CPU
alongside throughput. Do not infer a congestion controller's loss estimate
from a relay's drop counters.
