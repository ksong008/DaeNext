# DNS policies

The following example uses two local recursive resolvers on different ports.
Both must support UDP and TCP for upstream truncation recovery.

```dae
dns {
  bind: 'tcp+udp://127.0.0.1:15354'
  max_ttl: 120
  stale_retention: 20
  prefetch: true
  upstream {
    one: 'tcp+udp://127.0.0.1:15401'
    two: 'tcp+udp://127.0.0.1:15402'
  }
  resolver {
    normal: 'staggered(one,two)'
    preferred: 'ordered(one,two)'
  }
  hosts {
    printer.example.test: '192.0.2.5'
  }
  views {
    local: 'bind 127.0.0.1/32 internal.example.test A ip=192.0.2.8'
    single: 'bind 127.0.0.1/32 v4.example.test AAAA empty'
    region: 'transparent 192.0.2.0/24 cdn.example.test A preferred ecs=192.0.2.0/24'
  }
  routing {
    request {
      fallback: normal
    }
  }
}
```

## Selection

The first matching view wins. Each named view has an ingress, client prefix,
domain suffix, record type and action, followed by an optional fixed ECS
prefix. Use `*` to match any value in the first four positions.

- Ingress is `bind` for the DNS listener or `transparent` for intercepted DNS.
- A suffix matches the name itself and its subdomains at a label boundary.
- Record types are `A`, `AAAA`, `HTTPS` and `SVCB`.
- An upstream or resolver name selects a forwarding policy. Only use `ecs=`
  when disclosing that exact prefix to the selected resolver is intentional.
  This option requires a simple query. It does not infer a subnet from the
  client's address.
- `ip=` returns a comma-separated list of addresses of the requested family.
  `empty` returns a local empty NOERROR for AAAA, HTTPS or SVCB. Suppressing
  service discovery can break ECH or HTTP/3. Local empty answers have no SOA.

After views, exact hosts apply to IN A and AAAA. Other questions continue
to request routing. A view has separate answer, request coalescing and owner
keys. Clients within a view may share results. Kernel routing still combines
all owners for a destination IP. Distinct views cannot force different
outbounds for the same destination IP.

## Resolver groups and cache

- `parallel` starts candidates subject to the shared budget. `staggered`
  starts one candidate and probes alternatives after a delay or immediately
  on explicit failure. `ordered` allows a preferred candidate a bounded
  opportunity to finish after an acceptable alternative arrives, up to
  200 ms. Named groups can reference aliases or groups of the same kind.
- `max_ttl` caps TTLs in seconds. Zero disables the cap. TTL-zero addresses
  can briefly contribute routing information without caching the DNS reply.
- `stale_retention` is optional. Eligible expired positive answers can cover
  temporary upstream failures for the configured number of seconds. The
  reply TTL is bounded by the remaining window and five seconds. The short
  SERVFAIL suppression cache is separate.
- `prefetch` is opt-in. Eligible frequently requested positive answers
  outside policy views may be refreshed before expiry. Background jobs
  yield to foreground load. A foreground miss can start a new request
  while an older refresh is outstanding.
- On a terminating upstream policy a nonrecursive question can read a
  matching fresh answer. A miss returns REFUSED without upstream work.
  Transparent `asis` forwarding preserves the original request semantics.
- Reusable EDNS queries sent over a path with full answer recovery advertise
  1232 bytes upstream. Each downstream UDP reply is fitted independently.
  For raw UDP-only upstreams, configure `tcp+udp` where TCP fallback is
  needed. The response cache admits complete wire images up to 4096 bytes.
