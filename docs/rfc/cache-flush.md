# Cache-Flush Bit

In a Resource Record Section of a multicast response, the top bit of the rrclass
field marks a record as a member of a unique RRSet: the sender asserts that its
records of this name, type and class are the whole truth. A receiver that sees
the bit set shortens the lifetime of the older records of that name, type and
class, whichever host sent them, so that a changed address or port replaces its
predecessor instead of piling up beside it.

**RFC Reference:** RFC 6762 §10.2

## The receive rule

RFC 6762 §10.2 states the rule:

> Instead of merging this new record additively into the cache in addition to any previous records with the same name, rrtype, and rrclass, all old records with that name, rrtype, and rrclass that were received more than one second ago are declared invalid, and marked to expire from the cache in one second.

`record_cache` implements exactly that, and the rule has no origin qualifier:

- **Scope.** The older records of the same name, type and class (the bit is not part of the class). A record of another class under the same name and type is left alone.
- **Any sender.** The sender of the older record does not matter, the sender of the flushing record included. Another host, another interface and the same host all flush alike.
- **Age.** Only records received strictly more than one second ago are marked. A record aged exactly one second is spared; one nanosecond more is marked.
- **Deadline.** A marked record expires one second after the flush. The deadline is fixed: it does not read `cache_options::goodbye_grace`, and it never lengthens a lifetime. A record that expires within the second anyway keeps its own deadline and is not reported.
- **The record that carried the bit** is never marked, and neither is a record of the same name, type, class and rdata: that is a refresh of the stored record, whichever origin sent it, and it clears any pending mark.
- **Zero-TTL and PTR records never flush.** A record with TTL 0 is a goodbye and never reaches the flush rule, whatever its bit says. The bit is ignored on a PTR record, because RFC 6762 §10.2 forbids it on shared records:

> The cache-flush bit MUST NOT ever be set in any shared resource record.  To do so would cause all the other shared versions of this resource record with different rdata from different responders to be immediately deleted from all the caches on the network.

## Why one second

The delay and the age limit exist for two reasons RFC 6762 §10.2 gives. First, a unique RRSet may not fit one packet:

> To accommodate the case where the set of records from one host constituting a single unique RRSet is too large to fit in a single packet, only cache records that are more than one second old are flushed.  This allows the announcing host to generate a quick burst of packets back-to-back on the wire containing all the members of the RRSet.  When receiving records with the cache-flush bit set, all records older than one second are marked to be deleted one second in the future.  One second after the end of the little packet burst, any records not represented within that packet burst will then be expired from all peer caches.

The members of one burst arrive within the second, so none of them marks another. Second, bridged networks:

> Another reason for waiting one second before deleting stale records from the cache is to accommodate bridged networks.  For example, a host's address record announcement on a wireless interface may be bridged onto a wired Ethernet and may cause that same host's Ethernet address records to be flushed from peer caches.  The one-second delay gives the host the chance to see its own announcement arrive on the wired Ethernet, and immediately re-announce its Ethernet interface's address records so that both sets remain valid and live in peer caches.

## Example

Cache-flush handling is automatic in `record_cache`. To observe flush events,
register an `on_cache_flush` callback in `cache_options`:

```cpp
#include <mdnspp/record_cache.h>
#include <mdnspp/cache_options.h>

#include <iostream>

int main()
{
    mdnspp::cache_options opts;
    opts.on_cache_flush = [](const mdnspp::cache_entry &authoritative,
                              std::vector<mdnspp::cache_entry> affected)
    {
        std::cout << "cache flush: " << affected.size()
                  << " older record(s) marked to expire in one second" << std::endl;
        std::cout << "  record with the bit from: " << authoritative.origin.address << std::endl;
        for (const auto &e : affected)
            std::cout << "  marked, received from: " << e.origin.address << std::endl;
    };

    mdnspp::record_cache cache{std::move(opts)};

    // A record inserted with cache_flush = true fires the callback above
    // when it marks at least one older record of its name, type and class.
}
```

See also: [examples/record_cache/](../../examples/record_cache/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Cache-flush bit extraction from wire format | Top bit of rrclass; actual class preserved in lower 15 bits |
| Implemented | Propagation through all record types to cache | All five record types carry `cache_flush` field |
| Implemented | Receive rule: older records of name, type and class, from any sender | Records received more than one second ago are marked to expire one second later |
| Implemented | One-second age limit and fixed one-second deadline | Strict comparison; the deadline never lengthens a lifetime and does not read `goodbye_grace` |
| Implemented | Record carrying the bit spared; identical rdata is a refresh | The members of one burst never flush each other |
| Implemented | Zero-TTL and PTR records never flush | A goodbye is not a flush; the bit on a PTR record is ignored |
| Implemented | `on_cache_flush` callback notification | Fired once per inserted record, after the lock is released, only when a record was marked |
| Related | Goodbye (TTL 0) handling in cache (section 10.1) | See [goodbye.md](goodbye.md) |

## In-Depth

### Bit extraction

On the wire, DNS rrclass is a 16-bit field. The top bit is repurposed by
mDNS as the cache-flush indicator. When parsing, mdnspp extracts the class
value from bits 14–0 and stores the cache-flush flag separately as a `bool`
field on every record type (`record_a`, `record_aaaa`, `record_ptr`,
`record_srv`, `record_txt`).

### Flush semantics

When `record_cache::insert()` stores a record with `cache_flush = true` and a
TTL above zero, it examines the other entries of the same `(name, type, class)`
key:

1. The entry that carries the current record is spared.
2. An entry received one second ago or less is spared.
3. Every other entry whose own deadline lies more than one second away gets a
   flush deadline of now plus one second. An entry that expires sooner keeps its
   deadline.

The entries that received a flush deadline are the `affected` list of
`on_cache_flush`. The callback fires once per inserted record, after the
internal lock is released, and only when the list is not empty.

### Eviction timing

The marked entry stays visible (`find`, `snapshot`) for the second it has left,
with `ttl_remaining` of at most one second, and is removed by the next
`erase_expired()` after its deadline. The removal is reported through
`on_expired`; it is a flush, not a capacity eviction, so `on_evicted` never
sees it.

### Re-announcement path

The flush logic runs on both the new-insert path and the refresh path (an
identical record already cached). A host that re-announces a unique record it
already owns still marks the stale copies of other rdata that are older than
one second.

### The service monitor

A flush never makes the monitor report a loss. The monitor derives its
instances from the cache and skips an entry that carries a pending flush mark
while an unmarked entry of the same name and type exists, so a replacement
announced with the bit is visible at once (as `on_updated`, removed before
added) and does not wait for the second to pass. The bit is ignored on PTR
records, which end an instance, so a flush cannot produce `on_lost`. See
[service_monitor](../api/service_monitor.md) and [monitor_options](../api/monitor_options.md#event-contract).

### Implementation references

- `mdnspp/record_cache.h` — `record_cache<Clock>`, `insert`, `erase_expired`
- `mdnspp/cache_options.h` — `cache_options::on_cache_flush` callback signature
- `mdnspp/cache_entry.h` — `cache_entry` struct returned to callbacks

## See Also

- [record-cache](../record-cache.md) — full `record_cache` usage guide
- [Goodbye Packets](goodbye.md) — TTL 0 handling (section 10.1)
- [record_cache API](../api/record_cache.md)
