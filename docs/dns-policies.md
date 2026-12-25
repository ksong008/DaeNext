# DNS policies

For a quick start, choose [Bootstrap and upstreams](#bootstrap-for-new-dns-configurations),
[GeoIP routing](#geoip-routing-with-two-resolver-groups) or
[subscription and node DNS](#subscription-download-and-node-dns).
The examples show sections to merge into an existing configuration.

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

- Define servers in `upstream` and give each one a unique name. In
  `resolver`, use a name such as `pair` for a group of distinct upstreams.
  Select it in request or response rules, including `fallback`. Defining
  a group alone does not send queries to its members.
- `parallel` races candidates and takes the first acceptable answer. `staggered`
  starts one candidate and probes alternatives after a delay or immediately
  on explicit failure. `ordered` allows a preferred candidate a bounded
  opportunity to finish after an acceptable alternative arrives, up to
  200 ms. Named groups can reference aliases or groups of the same kind.
- `ipversion_prefer` controls internal address ordering. Choose `0` for no
  preference, `4` for IPv4 or `6` for IPv6. Clients still receive A and AAAA
  answers. To suppress AAAA for a particular client or suffix, use a view.
- `cache_ttl` sets the lifetime of cacheable positive answers in seconds.
  Zero follows the upstream TTL. A matching `fixed_domain_ttl` takes precedence.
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

## Emergency DNS

New DaedNext configurations leave **Fallback Resolver** empty. The native
template writes `global { fallback_resolver: '' }` to disable emergency DNS.
To opt in, enter an independent resolver such as `9.9.9.9:53` in the form
or set `fallback_resolver: 'tcp+udp://9.9.9.9:53'` in the file. Both editors
warn when the fallback and a configured upstream share a literal IP, even
on different ports or protocols. The warning allows saving. It does not
resolve hostnames or detect common providers behind different addresses.

A plain IP:port retains the legacy health-check and
bootstrap behavior. An omitted directive in an old file retains 8.8.8.8:53
for those legacy uses. Re-enter the address in the Web form to opt in.

Normal operation sends no probes or queries to the emergency resolver.
After three consecutive failed foreground resolutions, the daemon checks
the distinct upstreams selected by request and response routing, including
group members. It probes public example names, never the client's name.
A usable negative response counts as a working resolver. Unknown health,
unused definitions, and local admission failures cannot establish an outage.

Only confirmed failure of every primary enables emergency service for
subsequent recursive public queries. Initial requests can still fail during
detection. Fresh answers and eligible retained primary answers take precedence.
Single-label names, private suffixes such as .lan and .local, reverse lookups,
policy views, local hosts, request rejects, asis traffic and non-reusable
queries stay on their existing paths. Use a view for private names under
public suffixes. Response deny rules and normal outbound routing still apply.
Bootstrap and dedicated subscription and node DNS stay separate.

The daemon checks primaries again five seconds after each failed check.
Recovery of one primary ends the outage. Emergency answers have a separate
cache scope per outage, a maximum TTL of 30 seconds and no stale extension.
They are excluded from reload snapshots.

## Bootstrap for new DNS configurations

DaedNext pre-fills `119.29.29.29:53` (UDP) on first setup and when creating a
DNS configuration. You can change it. Existing and imported configurations
keep their settings. In a native file, set `dns.bootstrap` explicitly
when a DNS server has a hostname.

Bootstrap looks up the server names in `dns.upstream`, `fetch_dns` and
`node_dns`. Use a single UDP unicast address with a nonzero port, such as
`119.29.29.29:53` or `'[2400:3200::1]:53'` in the DSL. Avoid the local UDP
listener in `dns.bind`. Literal server IPs skip this step. You can omit
Bootstrap when all three settings use only IP addresses or are unset.

In DaedNext, save and select a DNS configuration with Bootstrap before
entering a dedicated resolver hostname. While any subscription needs it,
removing Bootstrap from the selected configuration or switching to one
without it fails validation. An older configuration with hostname upstreams
and no Bootstrap can still start with a legacy plain IP:port resolver. Supply
Bootstrap when saving those upstreams. If an explicit Bootstrap fails,
the lookup does not switch to the system or global resolver.

### DNS server addresses

Use the following URL schemes for upstreams and dedicated resolvers.
The port is optional in a URL. Only DoH and DoH over HTTP/3 accept a path.

| Protocol | Example | Default port |
|---|---|---|
| UDP | `udp://119.29.29.29` | 53 |
| TCP | `tcp://223.5.5.5` | 53 |
| UDP with TCP fallback | `tcp+udp://223.5.5.5` | 53 |
| DoH | `https://dns.google/dns-query` | 443 |
| DoT | `tls://dns.google` | 853 |
| DoQ | `quic://dns.example` | 853 |
| DoH over HTTP/3 | `h3://dns.example/dns-query` | 443 |

`udp+tcp://` and `http3://` are aliases for `tcp+udp://` and `h3://`.
The dedicated fields also accept `doh://`, `dot://` and `doq://`. In
`dns.upstream`, use `https://`, `tls://` and `quic://` for those protocols.
Replace `.example` names with reachable servers.

## GeoIP routing with two resolver groups

This example requires a GeoIP database with the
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

In DaedNext, edit a subscription or set these fields on its import row.
Each field accepts one directly reachable DNS server. Group names and
upstream tags belong in DNS routing rules.

The native configuration syntax uses a tagged entry with optional
annotations. Omit unused annotations. DaedNext's full `.dae` importer
rejects embedded subscriptions and standalone nodes with `node_dns`.
Use the subscription form in DaedNext to configure these fields.

```dae
dns {
  bootstrap: '119.29.29.29:53'
}
subscription {
  work: 'https://feed.example/list' [fetch_dns: 'https://download-dns.example/dns-query', node_dns: 'quic://node-dns.example:853']
}
node {
  standalone: 'socks5://proxy.example:1080' [node_dns: 'tls://node-dns.example:853']
}
```

| Setting | Names sent to this resolver |
|---|---|
| `dns.bootstrap` | Hostnames of DNS servers, including both dedicated servers above |
| `fetch_dns` | The subscription URL host and each redirect host |
| `node_dns` | Proxy server hosts from this subscription during connection, latency checks and health checks |

For example, Bootstrap looks up `download-dns.example` and `node-dns.example`.
The first server resolves `feed.example`. If the feed lists a proxy at
`edge.example`, only the second server receives that lookup.

The subscription stays associated with its nodes even when a node is added
to a group individually. If the subscription download uses a proxy, the
proxy's own node policy resolves that proxy's server. The download policy
still applies to the feed destination. The website used for a latency
test retains its usual DNS policy.

Leave either field empty to keep its existing default. A blank field never
inherits the other field. A configured resolver failure does not trigger
a switch to the system resolver. Literal destination IPs bypass lookup.
Changing the node resolver takes effect when the new runtime plan is applied.

Use a [DNS server URL](#dns-server-addresses) or a UDP address with an
explicit port such as `223.5.5.5:53`, `[::1]:5353` or `dns.example:53`.
TLS certificate checks use the original resolver host.

The product API and backups use `fetchDns` and `nodeDns`. Omitting a field
on update preserves it. An empty string or null clears it. Upgrades add
missing optional columns automatically and leave existing subscriptions
without overrides unless you configure them.
