# record_cache

Standalone TTL-aware record cache for mDNS records, usable without sockets or policies.

## Header

```cpp
#include <mdnspp/record_cache.h>
```

`record_cache` is **not** included in `<mdnspp/defaults.h>`. Include the header directly.

## Template Parameters

```cpp
template <typename Clock = std::chrono::steady_clock>
class record_cache;
```

| Parameter | Default | Description |
|-----------|---------|-------------|
| `Clock` | `std::chrono::steady_clock` | Clock used to compute TTL expiry and `ttl_remaining`. Substitute `mdnspp::testing::test_clock` in unit tests for deterministic TTL control. |

## Constructors

```cpp
explicit record_cache(cache_options opts = {});
record_cache(cache_options opts, std::error_code &ec);
```

Constructs an empty cache. The optional [`cache_options`](cache_options.md) provides callbacks for record expiry, eviction and cache-flush events, the goodbye grace and the size bound.

Options are validated at construction: a non-positive `goodbye_grace`, a zero `max_entries`, `max_entries_per_origin` or `max_entries_per_rrset`, and a `max_entries_per_origin` above `max_entries` are invalid. The default per-origin cap is 1024, so lowering `max_entries` below 1024 requires lowering `max_entries_per_origin` too. The throwing constructor throws `std::system_error` with `std::errc::invalid_argument`; the non-throwing overload sets `ec` to `std::errc::invalid_argument` and clamps the options so the cache remains safe to use: `goodbye_grace` to one second, a zero `max_entries` to 4096, a zero `max_entries_per_origin` to 1024, a zero `max_entries_per_rrset` to 32, and `max_entries_per_origin` to `max_entries` when it is larger.

The cache is bounded (see [Bound and eviction](#bound-and-eviction)); it was unbounded before the caps existed.

**Note:** `record_cache` is non-copyable and non-movable. Construct in place. If you need to wire callbacks that capture the cache itself (e.g., for use with `basic_service_monitor`), use the `make_cache_options()` helper pattern: create a `cache_options` whose callbacks capture `this` or a pointer/reference to the cache.

## Methods

### insert

```cpp
void insert(mdns_record_variant rec, endpoint origin);
```

Inserts or updates a record in the cache.

- If a record with the same name, type, DNS class, and rdata already exists, the stored record is replaced by the new one: its data (including `sender_address`), origin, cache-flush flag and `wire_ttl` are taken from the new record, its insertion time is restarted, and any goodbye on it is cleared (deduplication by identity).
- If `rec.cache_flush == true` and the record is not a PTR, every other record of the same name, type and class that was received more than one second ago, from any origin, is marked to expire one second later (RFC 6762 §10.2: "all old records with that name, rrtype, and rrclass that were received more than one second ago are declared invalid, and marked to expire from the cache in one second"). The deadline is a fixed second and does not read `goodbye_grace`; a record that expires sooner anyway is left alone. The record that carried the bit is never marked, and a record received within the last second is spared, so the members of a burst do not flush each other. `cache_options::on_cache_flush` is fired once, after the lock is released, when at least one record was marked. The bit on a PTR record is ignored: the record is shared (RFC 6762 §10.2).
- A goodbye record (`rec.ttl == 0`) only shortens a cached record with the same name, type, DNS class and rdata, from any origin: its remaining lifetime becomes the smaller of what is left and `goodbye_grace` (RFC 6762 §10.1), and the entry reports `cache_entry::goodbye == true`. A goodbye never lengthens a lifetime, never creates an entry for a record that is not cached, and never triggers cache-flush handling, whatever its cache-flush bit. A later positive record of the same identity clears the goodbye.
- A record that adds a new entry while a cap is reached evicts another entry first (see [Bound and eviction](#bound-and-eviction)). The record being inserted is never the one evicted.

| Parameter | Type | Description |
|-----------|------|-------------|
| `rec` | `mdns_record_variant` | The record to insert (A, AAAA, PTR, SRV, or TXT). |
| `origin` | `endpoint` | The sender's address and port, stored with the record. The address, without the port, is the origin that the per-origin cap counts. |

**Thread-safety:** Internal `std::shared_mutex` protects all state. Concurrent `insert()` and `find()` calls are safe.

### find

```cpp
std::vector<cache_entry> find(dns_name name, dns_type type, dns_class rclass = dns_class::in) const;
```

Returns all cached entries matching the given name, DNS type and DNS class. Returns an empty vector if no matching records are cached. Records are keyed by the class they carry (`rec.rclass`, the cache-flush bit already removed), so a record built by hand with the default `dns_class::none` is found only with `find(name, type, dns_class::none)`.

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | `dns_name` | The DNS name to look up (e.g. `"_http._tcp.local."`; `dns_name` converts implicitly from string types). Comparison is ASCII case-insensitive. |
| `type` | `dns_type` | The record type (e.g. `dns_type::srv`, `dns_type::a`). |
| `rclass` | `dns_class` | The record class; defaults to `dns_class::in`. `dns_class::any` is not a wildcard here: it matches only records stored with class 255. |

**Returns:** A vector of [`cache_entry`](cache_entry.md) values with `ttl_remaining` computed at the moment of the call. Does not remove expired entries; call `erase_expired()` separately.

**Thread-safety:** Acquires a shared read lock. Safe to call concurrently with other `find()` or `snapshot()` calls.

### snapshot

```cpp
std::vector<cache_entry> snapshot() const;
```

Returns a snapshot of all currently-cached records, in name, type and class order (names compare ASCII case-insensitively; records of one name, type and class are in the order they were inserted). Each [`cache_entry`](cache_entry.md) has `ttl_remaining` computed at the moment of the call.

Does not evict expired entries. Records whose `ttl_remaining` is negative or zero are included in the snapshot but will be removed by the next `erase_expired()` call.

**Thread-safety:** Acquires a shared read lock. Safe to call concurrently with `find()` and other `snapshot()` calls.

### erase_expired

```cpp
std::vector<cache_entry> erase_expired();
```

Removes all expired records from the cache and returns them, in name, type and class order. An entry is expired when:
- The current time exceeds `inserted_at + wire_ttl` (normal TTL expiry),
- A goodbye deadline was set and has elapsed (RFC 6762 §10.1 goodbye expiry; the returned entry has `goodbye == true`), or
- A cache-flush deadline was set and has elapsed (RFC 6762 §10.2 flush expiry).

If `cache_options::on_expired` is set it fires with the expired entries after the lock is released.

**Returns:** The removed entries (same as what was passed to `on_expired`).

**Thread-safety:** Acquires an exclusive write lock. Safe to call concurrently with any other method; the lock is released before `on_expired` fires.

## Bound and eviction

The cache holds at most `cache_options::max_entries` records (4096 by default) and at most `cache_options::max_entries_per_origin` records from one origin (1024 by default). The origin is the sender's address without the port. It also holds at most `cache_options::max_entries_per_rrset` records (32 by default) with one name, type and class, for every type except PTR: a PTR is shared (RFC 6762 section 10.2), so the PTR set of a service type holds one record per instance and is not capped per set.

Eviction happens only when an insert is about to add a new entry, or a refresh moves an entry to an origin that is at its cap:

- The set cap is checked first. If the set of the new record's name, type and class (not a PTR set) holds `max_entries_per_rrset` records, one record of that set is evicted: from the origin that holds most of the set (ties as at the total cap), its soonest-expiring record (a service monitor that owns its cache takes the records of published instances last).
- The per-origin cap is checked next, on the counts after that eviction. If the inserting origin holds `max_entries_per_origin` records, one of its records is evicted.
- Otherwise, if the cache holds `max_entries` records, one record is evicted from the origin that holds the most; when origins are tied, the inserting origin is chosen if it is among them, else the origin with the smallest address.
- The victim is the origin's record with the soonest deadline (a goodbye or cache-flush mark counts as its deadline, and a record that expired but was not swept goes first); of equal deadlines, the one inserted or refreshed earlier goes first.
- At most two records are evicted per insert, one from a full record set and one for the per-origin or total cap. The insert that reaches a cap evicts nothing; the next one evicts one.
- A refresh of an entry that keeps its origin never evicts.

Choosing the record to evict does not scan the cache. Each origin's records are kept in eviction order (soonest deadline first, then the one inserted or refreshed earlier) and the origins are ranked by how many records they hold, so a victim is found by key and an insert at a cap costs the same whatever the cache holds. The one residual is a chosen origin whose records are all pinned: the search then passes over that origin's records, at most `max_entries_per_origin` of them. The expiry sweep in `erase_expired()` still visits every record once per call.

Evicted entries are reported through `cache_options::on_evicted` after the lock is released and before `on_cache_flush`. They are never reported through `on_expired`: `on_expired` means a record ran out of time, `on_evicted` that it was dropped with time left. A service monitor that owns its cache evicts the records of published instances last; see [service_monitor](service_monitor.md#cache-bound).

## Thread-Safety Summary

`record_cache` has internal `std::shared_mutex` synchronization. All methods are safe to call concurrently from multiple threads.

| Operation | Concurrency |
|-----------|-------------|
| `insert()` | Exclusive write lock |
| `find()` | Shared read lock |
| `snapshot()` | Shared read lock |
| `erase_expired()` | Exclusive write lock |

Multiple concurrent readers (`find()`, `snapshot()`) proceed in parallel; writers (`insert()`, `erase_expired()`) are serialized against each other and against readers by the mutex. The `on_expired`, `on_evicted` and `on_cache_flush` callbacks are invoked with the lock released, so callbacks may call back into the cache.

## Usage Example

```cpp
// Wire an observer to a standalone cache for promiscuous record collection:
// observe for 10 seconds on a worker thread, then introspect the cache.

#include <mdnspp/defaults.h>
#include <mdnspp/record_cache.h>

#include <thread>
#include <iostream>

int main()
{
    mdnspp::context ctx;
    mdnspp::record_cache<> cache;

    mdnspp::observer obs{
        ctx,
        mdnspp::observer_options{
            .on_record = [&cache](const mdnspp::endpoint &sender,
                                  const mdnspp::mdns_record_variant &rec)
            {
                cache.insert(rec, sender);
            }
        }
    };

    std::thread w([&]()
    {
        obs.async_observe();
        ctx.run();
    });
    std::this_thread::sleep_for(std::chrono::seconds(10));
    ctx.stop();
    w.join();

    auto entries = cache.snapshot();
    std::cout << "cached " << entries.size() << " record(s)" << std::endl;
    for(const auto &e : entries)
    {
        std::visit([&e](const auto &r)
        {
            std::cout << "  " << r.name
                      << " ttl=" << e.wire_ttl << "s"
                      << " remaining="
                      << std::chrono::duration_cast<std::chrono::seconds>(e.ttl_remaining).count()
                      << "s" << std::endl;
        }, e.record);
    }
}
```

See also the full [record_cache examples](../../examples/record_cache/) directory.

## See Also

- [record-cache](../record-cache.md) &mdash; conceptual guide: standalone vs wired usage, cache-flush semantics
- [cache_options](cache_options.md) &mdash; expiry, eviction and cache-flush callbacks, goodbye grace and size bound
- [cache_entry](cache_entry.md) -- the value type returned by `find()`, `snapshot()`, `erase_expired()`
- [service_monitor](service_monitor.md) -- uses `record_cache` internally for TTL-aware service tracking
