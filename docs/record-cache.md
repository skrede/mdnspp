# Record Cache

`record_cache` is a standalone, policy-free type that stores mDNS records with
TTL tracking. It has no dependency on sockets, timers, or any `basic_*` type
from mdnspp &mdash; it holds records and lets you query or expire them at any time.
It is bounded: by default it holds at most 4096 records, 1024 from one sender
address (see [Bound and eviction](#bound-and-eviction)).

`record_cache` is not included from `<mdnspp/defaults.h>`. Include it directly:

```cpp
#include <mdnspp/record_cache.h>
```

## Primer

### Quick start

```cpp
#include <mdnspp/record_cache.h>
#include <mdnspp/cache_options.h>

mdnspp::record_cache<> cache; // uses std::chrono::steady_clock

// Insert a record received from the network
mdnspp::endpoint origin{"192.168.1.1", 5353};
cache.insert(some_record_variant, origin);

// Look up all SRV records for a known instance
auto entries = cache.find("MyServer._http._tcp.local.", mdnspp::dns_type::srv);
for (const auto &e : entries)
    std::cout << "TTL remaining: " << e.ttl_remaining.count() / 1'000'000'000 << "s\n";

// Full snapshot of every record in the cache
auto all = cache.snapshot();

// Evict all expired records (call periodically or after advancing test_clock)
auto expired = cache.erase_expired();
```

### Observer wiring (promiscuous record collection)

A common pattern is to wire `record_cache` to an `observer` to collect every
record seen on the network, without caring about any particular service type:

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/record_cache.h>
#include <mdnspp/observer_options.h>

mdnspp::context ctx;
mdnspp::record_cache<> cache;

mdnspp::observer obs{ctx,
    mdnspp::observer_options{
        .on_record = [&cache](const mdnspp::endpoint &sender,
                               const mdnspp::mdns_record_variant &rec)
        {
            cache.insert(rec, sender);
        }
    }
};

obs.async_observe([&ctx](std::error_code) { ctx.stop(); });
ctx.run();

// After ctx.run() returns, inspect the cache
auto snap = cache.snapshot();
```

This wiring is entirely manual &mdash; `record_cache` does not know about `observer`
and `observer` does not know about `record_cache`. Any code that receives
`mdns_record_variant` values can feed them in.

## In-Depth

### Template parameter

```cpp
template <typename Clock = std::chrono::steady_clock>
class record_cache;
```

The `Clock` parameter controls how insertion time and expiry are computed.
The default `std::chrono::steady_clock` is correct for production use.

Substitute `mdnspp::testing::test_clock` in unit tests to advance time
deterministically without real sleeps:

```cpp
#include <mdnspp/testing/test_clock.h>
mdnspp::record_cache<mdnspp::testing::test_clock> cache;
// Advance time without sleeping:
mdnspp::testing::test_clock::advance(std::chrono::seconds{30});
auto expired = cache.erase_expired();
```

### cache_options

Pass `cache_options` at construction to receive notifications:

```cpp
mdnspp::cache_options opts{
    .on_expired = [](std::vector<mdnspp::cache_entry> expired) {
        for (const auto &e : expired)
            std::cout << "expired\n";
    },
    .on_cache_flush = [](const mdnspp::cache_entry &authoritative,
                          std::vector<mdnspp::cache_entry> affected) {
        // A cache-flush record shortened `affected`, older records of its
        // name, type and class from any origin, to one second.
    },
    .on_evicted = [](std::vector<mdnspp::cache_entry> evicted) {
        // A record was dropped before its time to stay within the bound.
    },
};

mdnspp::record_cache<> cache{std::move(opts)};
```

`on_expired` fires inside `erase_expired()` after the expired entries have
been removed from the internal storage. Callbacks are made with the lock
released. In a service monitor, the monitor's own expiry handling (loss
detection) runs first and the `on_expired` passed in its `cache_options` is
called after it with the same entries.

`on_cache_flush` fires once per inserted record, when a record with the
cache-flush bit set shortens at least one older record. The `affected`
entries expire one second after the flush and have not been removed yet at
callback time.

`on_evicted` fires when an insert drops a record to stay within the bound, and
never reports an expiry (see below).

A service monitor inserts every answer and additional record of every response
into its cache, whatever its type or name, and derives its services from the
cache; the bound below is what limits that. The `on_expired` and `on_evicted`
callbacks passed in its `cache_options` therefore also see records of unrelated
traffic. See [Service Monitor](service-monitor.md#cached-records).

### Insert semantics

`insert(record, origin)` uses record identity (name + type + class + rdata)
for deduplication, whichever origin sent the record:

- If an identical record is already cached, the insert is a refresh: the
  stored record takes the new record's data, origin, cache-flush flag and
  TTL, its insertion time restarts, and any goodbye or flush mark on it is
  cleared.
- If the record is new, it is inserted fresh.
- A record with TTL 0 is a goodbye and is handled separately (below).

### Goodbye handling

A record with TTL 0 (RFC 6762 section 10.1) never creates an entry and never
lengthens one. It matches a cached record by name, type, class and rdata, from
any origin, and shortens that record's remaining lifetime to at most
`cache_options::goodbye_grace` (one second by default, the second the RFC says a
querier SHOULD keep the record; another value is a library choice). The entry reports
`cache_entry::goodbye == true` and keeps its original `wire_ttl`; `find()` and
`snapshot()` still return it with a small `ttl_remaining`. A positive record of
the same identity that arrives before the second has passed rescues it. The
next `erase_expired()` after the deadline removes it and fires `on_expired`.
A goodbye never flushes other records, whatever its cache-flush bit says. See
[Goodbye Packets](rfc/goodbye.md).

### Cache-flush semantics (RFC 6762 section 10.2)

When a record with the cache-flush bit set and a TTL above zero arrives, every
other record of the same name, type and class that was received more than one
second ago, from any origin, is marked to expire one second later. The sender
does not matter, the sender of the new record included. The new record, a
record received within the last second and a record that would expire sooner
anyway are left alone, and the deadline is a fixed second that never lengthens
a lifetime and does not depend on `goodbye_grace`. A record of another class
under the same name and type is left alone. The bit is ignored on PTR records,
which are shared (the RFC says the bit MUST NOT be set on shared records; ignoring
it on a received PTR is a library choice). `on_cache_flush` fires once, with the marked records, when at
least one was marked. See [Cache-Flush Bit](rfc/cache-flush.md).

### Bound and eviction

The cache holds at most `max_entries` records (4096 by default) and at most
`max_entries_per_origin` records from one sender address (1024 by default),
and at most `max_entries_per_rrset` records with one name, type and class (32 by
default; a PTR set is shared and not capped per set).
All three must be positive, and the per-origin cap must not exceed the total, so
lowering `max_entries` below 1024 means lowering `max_entries_per_origin` too;
invalid options make the throwing constructor throw and the `error_code`
constructor report and clamp them. When an insert would add a record past a
cap, a record is evicted first. A full record set gives up the soonest-expiring
record of the origin holding most of the set; then the soonest-expiring record
of the inserting origin is evicted at the per-origin cap, else of the origin
holding the most records at the total cap, so one insert evicts at most two
records. A record is never evicted by the insert that adds it, a refresh that
keeps its origin never evicts, and a sender that floods the cache evicts its own
records first. Choosing the record to evict does not scan the cache: each
origin's records are kept in eviction order and the origins are ranked by record
count. `snapshot()` and `erase_expired()` return records in name, type and class
order. Evictions are reported through `on_evicted` after the lock is
released, never through `on_expired`. See
[record_cache](api/record_cache.md#bound-and-eviction).

### Record class

Records are keyed by name, type and class. Records of any class are cached;
none is dropped. `find(name, type)` returns class IN records, and
`find(name, type, rclass)` returns the records of the given class:

```cpp
auto in_records = cache.find("myhost.local.", mdnspp::dns_type::a);
auto other = cache.find("myhost.local.", mdnspp::dns_type::a, static_cast<mdnspp::dns_class>(3));
```

### Non-copyable, non-movable

`record_cache` is neither copyable nor movable. Construct it in place and
pass it by pointer or reference.

```cpp
// OK: construct in place
mdnspp::record_cache<> cache;

// OK: pass by reference
void process(mdnspp::record_cache<> &cache) { ... }

// Compile error: copy/move not supported
// mdnspp::record_cache<> cache2 = cache;
```

### Thread safety

`record_cache` uses an internal `std::shared_mutex`. `find()` and `snapshot()`
are safe to call concurrently from multiple reader threads. `insert()` and
`erase_expired()` take an exclusive lock.

Concurrent calls to `insert()` + `erase_expired()` are safe. Callbacks
(`on_expired`, `on_evicted`, `on_cache_flush`) are called with the internal lock released,
so they may call `find()` or `snapshot()` without deadlock.

## See Also

- [examples/record_cache/](../examples/record_cache/) &mdash; runnable examples
- [API reference: record_cache](api/record_cache.md) &mdash; full type documentation
- [Service Monitor](service-monitor.md) &mdash; higher-level continuous service tracking built on top of record_cache
