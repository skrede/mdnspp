# max_entries in cache_options

| | |
|---|---|
| **Type** | `std::size_t` |
| **Default** | `4096` |
| **One-liner** | The most records the cache holds, over all origins; an insert at the cap evicts one. |

## What

`max_entries` bounds the number of records the cache holds. An insert that would add a record while the cache already holds `max_entries` records evicts one first, so the insert that reaches the cap evicts nothing and the next insert evicts exactly one. A refresh of a record that is already cached adds nothing and evicts nothing for the total.

The record to evict is taken from the origin that holds the most records (the origin is the sender's address without the port). When two origins hold the same number, the inserting origin is chosen if it is one of them, otherwise the origin with the lexicographically smallest address. Within that origin the record with the soonest deadline goes first; of equal deadlines, the one inserted or refreshed earlier goes first. A goodbye or a cache flush that shortened a record's life counts as its deadline, and a record that has already expired but was not swept is taken first. The eviction is reported through [`on_evicted`](on_evicted_in_cache_options.md).

The cache was unbounded before this option existed; it is now bounded by default. A service monitor, which keeps its own cache, is bounded too and prefers to keep the records of published instances (see [service_monitor](../service_monitor.md#cache-bound)).

## Validation

`max_entries` must be positive and at least [`max_entries_per_origin`](max_entries_per_origin_in_cache_options.md). The throwing `record_cache` constructors, and the constructors of a `service_monitor`, reject anything else with `std::errc::invalid_argument`. The `error_code` constructor of `record_cache` reports that code and clamps: a zero `max_entries` becomes 4096, then `max_entries_per_origin` is lowered to `max_entries` if it is larger.

Because the default per-origin cap is 1024, lowering `max_entries` below 1024 without also lowering `max_entries_per_origin` makes the options invalid.

## Why

Raise `max_entries` when:

- The network carries more than a few thousand records that the application needs at once.

Lower `max_entries` when:

- Memory is tight. Set `max_entries_per_origin` to the same value or lower.

## Danger

- **A value too low for the network evicts records that are still live,** and the application sees services disappear and return when they are announced again.
- A single sender cannot fill the cache past its own per-origin cap, but many senders can; the total cap is the last line of defense against that.

See [cache_options](../cache_options.md) for the other options.
