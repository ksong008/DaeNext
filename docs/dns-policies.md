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

## Bootstrap for new DNS configurations

DaedNext pre-fills `119.29.29.29:53` (UDP) on first setup and when creating a
DNS configuration. You can change it. Existing and imported configurations
keep their settings. DNS server hostnames still require a Bootstrap address.

## GeoIP routing with two resolver groups

This example requires response-group support and a GeoIP database with the
`cn` and `private` sets. It uses the bootstrap server to resolve the two
DoH endpoints. Keep any existing listener and unrelated DNS settings when
merging this example.

```dae
dns {
  bootstrap: '119.29.29.29:53'
  upstream {
    ali: 'tcp+udp://223.5.5.5:53'
    dnspod: 'tcp+udp://119.29.29.29:53'
    cf: 'https://cloudflare-dns.com/dns-query'
    google: 'https://dns.google/dns-query'
  }
  resolver {
    domestic: 'parallel(ali,dnspod)'
    world: 'parallel(cf,google)'
  }
  routing {
    request {
      qtype(a,aaaa) -> domestic
      fallback: world
    }
    response {
      upstream(world) -> accept
      ip(geoip:private) -> accept
      ip(geoip:cn) -> accept
      ip(0.0.0.0/0,'::/0') -> world
      fallback: accept
    }
  }
}
```

A and AAAA questions go to the domestic pair first. If an answer matches
a private or CN address, the entire answer is accepted. An answer with
other addresses requests a second race. An address-free NODATA or
NXDOMAIN can be accepted without a second race. Other question types
go straight to the world pair. This policy sends each uncached address
question to domestic resolvers, including questions for foreign names.

Both response rules and their `fallback` accept a resolver name or an
inline `parallel(cf,google)`, `staggered(cf,google)` or `ordered(cf,google)`.
`upstream(world)` matches a reply from either member, including a reply
to a direct request. Keep that rule first so the world pair cannot send
its own answers back into the same race.

- A group redirect waits briefly for a directly acceptable answer from
  the current group. With candidates still pending, the window uses
  their recent latency, bounded to 25–200 ms and capped at half of the
  remaining time. Once the candidates finish, the next stage can start
  immediately. Two redirects to the same pair start just one race.
- If candidates select different groups, the first redirect wins unless
  the current group uses `ordered`, which favors the earlier member.
  The first attempt of each member is reserved separately in every
  group reached. Unused reservations expire when the race ends. Extra
  attempts and one dedicated TCP fallback share the original query's
  allowance across stages. A redirect never resets the deadline.
  Revisiting a group fails the query. Only the final answer can populate the cache
  and update routing. A failed second race cannot publish the address
  that triggered it.

A first attempt is an opportunity to send. A winner can cancel slower
members, and resource limits can delay a launch. A foreground group runs
at most 16 candidates concurrently. With two groups of eight and no
early winner, the second group can try all eight even after eight sends
in the first group. A direct answer in the first group sends no queries
to the second. Background refresh uses one member per stage.

## Subscription download and node DNS

In DaedNext edit an individual subscription or fill the two fields on its
import row. Each field accepts one direct DNS endpoint. The corresponding
native annotations are shown below.

```dae
dns {
  bootstrap: '119.29.29.29:53'
}
subscription {
  work: 'https://feed.example/list' [fetch_dns: 'https://download-dns.example/dns-query', node_dns: 'quic://node-dns.example:853']
}
```

| Setting | Names sent to this resolver |
|---|---|
| `dns.bootstrap` | Hostnames of DNS servers, including both dedicated servers above |
| `fetch_dns` | The subscription URL host and each redirect host |
| `node_dns` | Proxy server hosts from this subscription during connection, latency checks and health checks |

The subscription stays associated with its nodes even when a node is added
to a group individually. If the subscription download uses a proxy, the
proxy's own node policy resolves that proxy's server. The download policy
still applies to the feed destination. The website used for a latency
test retains its usual DNS policy.

Leave either field empty to keep its existing default. A blank field never
inherits the other field. A configured resolver failure does not trigger
a switch to the system resolver. Literal destination IPs bypass lookup.
Changing the node resolver takes effect when the new runtime plan is applied.

Use a literal UDP address such as `223.5.5.5:53` or `[::1]:5353`, or a URL
with `udp://`, `tcp://`, `tcp+udp://`, `https://` (DoH), `tls://` (DoT),
`quic://` (DoQ) or `h3://` (DoH over HTTP/3). For resolver hostnames, set
Bootstrap in the selected DNS settings first. Bootstrap accepts a unicast
IP and port. The TLS server name and certificate check use the original
resolver host. The product API uses `fetchDns` and `nodeDns`. Omitting a
field on update preserves it, while an empty string or null clears it.
