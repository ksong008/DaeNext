# Native UDP direction ownership

The UDP state map records the direction chosen by the first observer of a tuple.
LAN client traffic creates client-owned state. Ordinary traffic sent toward a
LAN client creates reverse-key inbound state. Later observations refresh the
timer without overwriting that direction. A client packet matching inbound
state continues the chain, allowing ordinary replies without proxying them.
After expiry, the next observer can establish a new direction.

## Cached forwarding decisions

The private direction value stores an aligned 64-bit decision with the
policy generation, address family, LAN/WAN side, domain dependency flag,
must bit and action. A hit skips rule evaluation. The control-plane
exemption, current packet metadata, outbound health and user-space handoff
still run. A missing handoff is republished, including after LRU eviction.

Only rules evaluated on this path affect eligibility. A tested MAC, DSCP
or WAN process name prevents caching even when that test failed. A later
rule skipped by an earlier match has no effect. A domain test that found
no row can reuse the decision while a lookup for that destination still
misses. If the evaluated domain rules inspect a single 32-bit word of an
existing bitmap, the cache stores that exact word in place of the mark.
The logical OR code, which cannot be a terminal outbound, identifies this
format. Two spare bytes in the direction value hold the word index and
terminal rule number. The direction lock protects the pair. A hit checks
the current word, reads the terminal action and rechecks the policy
generation. Any changed or deleted bitmap word forces evaluation. Rules
that consult multiple words of a present bitmap take the full path.
DNS writes, deletions and eviction never invalidate unrelated flows.

The owner serializes routing writes. Writers must begin a
`RoutingPolicyUpdate` before changing rules or LPM maps and publish it only
after all writes succeed. Array slot 1,024 is outside the 1,024 rule slots.
Its first native-endian u32 is zero before publication, has bit 31 set
during an update, and contains a nonzero 20-bit generation after success.
An interrupted update disables reuse. Once all generation values have been
used, caching stays off until the object is replaced. A legacy map lacking
the extra slot and a 32-bit loader keep the full evaluation path. Raw rule
writes outside the owner must follow the same protocol once caching is on.

## Activity refresh

With the standard profiles, each packet uses one coarse monotonic timestamp.
A published direction touched less than one second ago can skip the
timestamp lock. A forward packet can also skip the reply map lock if its
mapping is less than one second old and all interface, MAC, VLAN and
direction metadata is unchanged. Pending and retiring values always follow
the synchronized path. Both idle deadlines include an extra second to cover
the skipped refresh interval.

A metadata change takes the lock immediately. Reply restoration always reads
the complete entry under the lock. The unlocked comparison only skips
redundant writes. Direction timeouts below five seconds use precise
timestamps and per-packet direction refreshes. Activity counters count
packets even when writes are skipped.

## Initial deadline

For standard timeouts the first timer targets the packet arrival timestamp
plus the idle window and refresh allowance. An older kernel that rejects
the absolute timer flag with `EINVAL` gets one relative start attempt.
Other errors follow the normal initialization failure path. Short diagnostic
timeouts and timer handoffs using a remaining interval use relative time.

## First timer callback

The direction and reply hashes belong to the same loaded object. A packet
that wins both insertions can register its reply with the running direction
timer. Both records use the same packet arrival timestamp. An older
packet finishing late cannot move either timestamp backwards. The reply
idle timeout is always at least as long as the direction timeout. The
direction spin lock serializes registration with the first callback.
The callback closes registration even if traffic has refreshed the
direction and its timer will run again.

The callback releases the direction lock before accessing the reply.
It rebuilds the generation-specific key and checks the reply's own timestamp
under the reply lock. An idle reply is retired. A live reply gets its own
timer for the remaining interval, and a reply awaiting publication gets a
full interval. A failed timer handoff retires the mapping and increments
`redirectTrackUpdateFailureTotal`. The direction timer still follows its
own deadline.

If registration closes first, the inserter starts an independent reply
timer. A concurrent observer can also complete pending initialization.
When an earlier direction expires and a new one finds the old reply, the
new direction cannot claim that mapping's timer. Changes to the routing
policy still take effect on the next packet.

## Proxy replies and private topology

On LAN egress, a packet whose nonzero `ingress_ifindex` matches the loaded
object's `dae0_ifindex` PARAM does not establish reverse-key inbound state. This
prevents a delayed proxy reply from taking ownership after the client's state
expires. The next client packet still undergoes routing, including proxy and
block rules. Existing client-owned state is also preserved when an ordinary
reverse packet collides with it.

`dae0_ifindex` is a load-time parameter. Rebuilding an object gives the new
object its own parameter; it does not mutate or revoke an older live object's
parameter. Compatible logical reloads retain their physical owner and parameter.
Addresses and ports alone never authenticate a proxy reply.

The private `dae0` interface and daemon network namespace are managed data-plane
resources, not general-purpose workload forwarding interfaces. Provenance is
the interface metadata, not an inspection of the sending application's identity.
A non-proxy application using that private path is consequently treated the
same way: its outgoing packet does not establish inbound ownership. A following
LAN response undergoes the configured routing and may be proxied or blocked,
rather than returning directly to that application. Deploy ordinary inbound
services outside this private path when they require normal inbound ownership.

## Limits and regression coverage

An ordinary inbound packet that arrives first after expiry can still establish
inbound ownership. This is the existing first-writer contract; the proxy-reply
exception does not solve arbitrary external tuple reuse or authenticate ordinary
incoming services. Changing it requires a separate connection-ownership design.

The native gate runs real kernel tests for expiry followed by a proxy reply,
proxy/block policy, ordinary inbound traffic, load-time provenance, and reverse
traffic colliding with client-owned state. The collision test covers the Ethernet
classifier with IPv4 and IPv6. Raw-IP paths need separate wire validation; a
packet-only test must not imply that an actual raw-IP device was exercised. Root
tests require the explicit gate environment; a local opt-out run is not evidence that the kernel cases ran.

Wire validation additionally needs to check the actual classifier and preserved
`ingress_ifindex` on the topology in use. VLAN metadata, in-band tags, bridges,
raw-IP devices, and internal link modes cannot be inferred from packet-only
test runs. Successful tested topologies do not imply support for every device,
encapsulation, namespace arrangement, or external owner of the private path.
