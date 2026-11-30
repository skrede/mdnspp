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

Constructs an empty cache. The optional [`cache_options`](cache_options.md) provides callbacks for record expiry and cache-flush events.

Options are validated at construction: a non-positive `goodbye_grace` is invalid. The throwing constructor throws `std::system_error` with `std::errc::invalid_argument`; the non-throwing overload sets `ec` to `std::errc::invalid_argument` and clamps `goodbye_grace` to one second so the cache remains safe to use.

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

| Parameter | Type | Description |
|-----------|------|-------------|
| `rec` | `mdns_record_variant` | The record to insert (A, AAAA, PTR, SRV, or TXT). |
| `origin` | `endpoint` | The sender's address and port, stored with the record. |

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

Returns a snapshot of all currently-cached records. Each [`cache_entry`](cache_entry.md) has `ttl_remaining` computed at the moment of the call.

Does not evict expired entries. Records whose `ttl_remaining` is negative or zero are included in the snapshot but will be removed by the next `erase_expired()` call.

**Thread-safety:** Acquires a shared read lock. Safe to call concurrently with `find()` and other `snapshot()` calls.

### erase_expired

```cpp
std::vector<cache_entry> erase_expired();
```

Removes all expired records from the cache and returns them. An entry is expired when:
- The current time exceeds `inserted_at + wire_ttl` (normal TTL expiry),
- A goodbye deadline was set and has elapsed (RFC 6762 §10.1 goodbye expiry; the returned entry has `goodbye == true`), or
- A cache-flush deadline was set and has elapsed (RFC 6762 §10.2 flush expiry).

If `cache_options::on_expired` is set it fires with the expired entries after the lock is released.

**Returns:** The removed entries (same as what was passed to `on_expired`).

**Thread-safety:** Acquires an exclusive write lock. Safe to call concurrently with any other method; the lock is released before `on_expired` fires.

## Thread-Safety Summary

`record_cache` has internal `std::shared_mutex` synchronization. All methods are safe to call concurrently from multiple threads.

| Operation | Concurrency |
|-----------|-------------|
| `insert()` | Exclusive write lock |
| `find()` | Shared read lock |
| `snapshot()` | Shared read lock |
| `erase_expired()` | Exclusive write lock |

Multiple concurrent readers (`find()`, `snapshot()`) proceed in parallel; writers (`insert()`, `erase_expired()`) are serialized against each other and against readers by the mutex. The `on_expired` and `on_cache_flush` callbacks are invoked with the lock released, so callbacks may call back into the cache.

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
- [cache_options](cache_options.md) &mdash; expiry and cache-flush callbacks
- [cache_entry](cache_entry.md) -- the value type returned by `find()`, `snapshot()`, `erase_expired()`
- [service_monitor](service_monitor.md) -- uses `record_cache` internally for TTL-aware service tracking
