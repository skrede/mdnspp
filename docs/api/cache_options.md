# cache_options

Configuration struct for `record_cache` expiry, cache-flush and eviction callbacks, goodbye grace period, and the cache size bound.

## Header

```cpp
#include <mdnspp/cache_options.h>
```

## Fields

```cpp
struct cache_options {
    move_only_function<void(std::vector<cache_entry>)>                       on_expired{};
    move_only_function<void(const cache_entry &, std::vector<cache_entry>)>  on_cache_flush{};
    move_only_function<void(std::vector<cache_entry>)>                       on_evicted{};
    std::chrono::seconds                                                     goodbye_grace{1};
    std::size_t                                                              max_entries{4096};
    std::size_t                                                              max_entries_per_origin{1024};
    std::size_t                                                              max_entries_per_rrset{32};
};
```

| Field | Type | Default | RFC Section | Description |
|-------|------|---------|-------------|-------------|
| `on_expired` | `move_only_function<void(std::vector<cache_entry>)>` | `{}` | RFC 6762 §5.2 | Fires after `erase_expired()` removes one or more entries. Receives the expired entries. Called with the cache lock released. If not set, expired entries are silently discarded. In a service monitor it is called after the monitor's own expiry handling (loss detection), with the same entries. A monitor caches every record it hears, so the entries include records of unrelated services. |
| `on_cache_flush` | `move_only_function<void(const cache_entry &, std::vector<cache_entry>)>` | `{}` | RFC 6762 §10.2 | Fires when a cache-flush record shortens the lifetime of older records of its name, type and class. The first argument is the authoritative record (with `cache_flush == true`); the second is the list of records, from any origin, whose lifetime was shortened to one second. Records received within the last second are exempt (the §10.2 young-record exemption) and do not appear in the list. Called with the cache lock released. If not set, cache-flush events are silently handled (the records are still flushed). |
| `on_evicted` | `move_only_function<void(std::vector<cache_entry>)>` | `{}` | | Fires when an insert evicts a record to stay within `max_entries`, `max_entries_per_origin` or `max_entries_per_rrset`. Receives the evicted entries. Only capacity evictions are reported, never expiries, which go to `on_expired`. Called with the cache lock released, before `on_cache_flush`. If not set, evictions are silent. A monitor caches every record it hears, so the entries include records of unrelated services. See [on_evicted](options/on_evicted_in_cache_options.md). |
| `goodbye_grace` | `std::chrono::seconds` | `1s` | RFC 6762 §10.1 | Retention of a goodbye record (TTL=0): the most a cached record has left once its goodbye arrived. It never lengthens a lifetime. The default of one second is the retention RFC 6762 §10.1 describes (a receiver SHOULD NOT delete a record at once on a goodbye); any other value is a library choice. Must be positive: the `record_cache` constructors reject a non-positive value with `std::errc::invalid_argument`. See [goodbye_grace](options/goodbye_grace_in_cache_options.md). |
| `max_entries` | `std::size_t` | `4096` | | The most records the cache holds over all origins. At the cap an insert evicts one record, taken from the origin that holds the most records. See [max_entries](options/max_entries_in_cache_options.md). |
| `max_entries_per_origin` | `std::size_t` | `1024` | | The most records the cache holds for one sender address (without the port). At the cap an insert from that origin evicts that origin's soonest-expiring record. See [max_entries_per_origin](options/max_entries_per_origin_in_cache_options.md). |
| `max_entries_per_rrset` | `std::size_t` | `32` | | The most records the cache holds with one name, type and class, for every type except PTR. A library choice: a unique record set is one host's set, and 32 leaves room for several interfaces and the one-second overlap of a cache-flush replacement. At the cap an insert that adds a record evicts one record of that set first, taken from the origin that holds most of it. See [max_entries_per_rrset](options/max_entries_per_rrset_in_cache_options.md). |

## Bounded cache

The cache is bounded. Before the size caps existed it grew without limit; it now holds at most `max_entries` records, at most `max_entries_per_origin` from one sender address and at most `max_entries_per_rrset` of one name, type and class, 4096, 1024 and 32 by default, so an application that kept more records than that must raise the caps.

All three caps must be positive and `max_entries_per_origin` must not exceed `max_entries`; `max_entries_per_rrset` has no relation to the other two. The throwing `record_cache` constructors reject other values with `std::errc::invalid_argument`, as do the constructors of a `service_monitor` that is given such options. The default per-origin cap is 1024, so lowering `max_entries` below 1024 requires lowering `max_entries_per_origin` as well; lowering only the total makes the options invalid.

The `error_code` constructor of `record_cache` reports `std::errc::invalid_argument` for invalid options and clamps them so the cache stays usable: a non-positive `goodbye_grace` becomes one second, a zero `max_entries` becomes 4096, a zero `max_entries_per_origin` becomes 1024, a zero `max_entries_per_rrset` becomes 32, and `max_entries_per_origin` is lowered to `max_entries` when it is larger.

An insert that adds a record to a full record set evicts a record of that set, from the origin holding most of it, before the other caps are checked. An insert that adds a record to a capped origin evicts that origin's record with the soonest deadline. An insert at the total cap evicts from the origin holding the most records. At most two records are evicted per insert. Inside a service monitor, the records of published instances are taken last. The details are in [record_cache](record_cache.md#bound-and-eviction).

A PTR record set is not capped per set. RFC 6762 section 10.2: "The cache-flush bit MUST NOT ever be set in any shared resource record." A PTR is shared, so the PTR set of a service type holds one record per instance on the link, and only `max_entries` and `max_entries_per_origin` bound it.

**Note:** All callbacks are optional. If not set, the cache still correctly implements RFC 6762 TTL expiry, cache-flush semantics, and goodbye handling &mdash; the callbacks are pure observation hooks.

The callback fields are move-only (`mdnspp::move_only_function`). Use `std::move` when passing a named `cache_options` to the `record_cache` constructor.

Use C++20 designated initializers for readability:

```cpp
mdnspp::cache_options opts{
    .on_expired = [](std::vector<mdnspp::cache_entry> expired)
    {
        for (const auto &e : expired)
            std::visit([](const auto &r) { std::cout << "expired: " << r.name << std::endl; }, e.record);
    },
};
```

## Usage Example

```cpp
#include <mdnspp/record_cache.h>

#include <iostream>

int main()
{
    mdnspp::cache_options opts{
        .on_expired = [](std::vector<mdnspp::cache_entry> expired)
        {
            for (const auto &e : expired)
            {
                std::visit([&e](const auto &r)
                {
                    std::cout << "TTL expired: " << r.name
                              << " (was " << e.wire_ttl << "s)" << std::endl;
                }, e.record);
            }
        },
        .on_cache_flush = [](const mdnspp::cache_entry &auth,
                             std::vector<mdnspp::cache_entry> flushed)
        {
            std::visit([](const auto &r) {
                std::cout << "cache flush from " << r.name << std::endl;
            }, auth.record);
            std::cout << "  flushing " << flushed.size() << " stale record(s)" << std::endl;
        },
        .on_evicted = [](std::vector<mdnspp::cache_entry> evicted)
        {
            std::cout << "evicted " << evicted.size() << " record(s) to stay within the cache bound" << std::endl;
        },
        .goodbye_grace = std::chrono::seconds{2},
        .max_entries = 2048,
        .max_entries_per_origin = 512,
        .max_entries_per_rrset = 16,
    };

    mdnspp::record_cache<> cache{std::move(opts)};

    // ... insert and use the cache ...
}
```

## See Also

- [record_cache](record_cache.md) &mdash; the cache that consumes these options
- [Options deep-dive pages](options/README.md) &mdash; one page per field
- [cache_entry](cache_entry.md) &mdash; the value type passed to both callbacks
- [record-cache](../record-cache.md) &mdash; conceptual guide to cache semantics
