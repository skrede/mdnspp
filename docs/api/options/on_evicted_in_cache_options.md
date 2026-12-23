# on_evicted in cache_options

| | |
|---|---|
| **Type** | `void(std::vector<cache_entry>)` |
| **Default** | `{}` (empty — no notification) |
| **One-liner** | Fired when an insert evicts a record to stay within [`max_entries`](max_entries_in_cache_options.md) or [`max_entries_per_origin`](max_entries_per_origin_in_cache_options.md). |

## What

`on_evicted` is a `move_only_function` callback invoked by the record cache when an insert needs room and a cached record is removed to make it. The callback receives a `std::vector<cache_entry>` with the evicted entries; one insert evicts at most one record. The entry is reported as it was at eviction, so `ttl_remaining` is what it had left, which can be zero or negative for a record that expired but was not yet swept.

Only capacity evictions are reported here. An entry that expires, whether by TTL, after a goodbye or after a cache flush, is reported through [`on_expired`](on_expired_in_cache_options.md) and never through `on_evicted`; an evicted entry never reaches `on_expired`. The two callbacks therefore tell a record that ran out of time from a record that was dropped while it still had time left.

The callback is called after the cache lock is released and before [`on_cache_flush`](on_cache_flush_in_cache_options.md) when the same insert also flushes records. It is invoked from the thread that called `insert()`, so it may read the cache.

Given to a service monitor, the callback is called after the monitor handled the evicted entries. The monitor keeps the records of published instances longest and turns no eviction into an event before the evicted record's own deadline; see [service_monitor](../service_monitor.md#cache-bound).

## Why

Use `on_evicted` when:

- The application wants to know that the cache is full and records are being dropped early, for example to raise `max_entries` or to log a flooding sender.
- Tracking eviction rates per origin for diagnostics.

## Danger

- **Blocking inside the callback is unsafe.** It runs on the thread that inserted the record.
- **Throwing inside the callback propagates the exception to the caller of `insert()`.** Wrap callback bodies in `try/catch`.
- The record that was just inserted is never the one evicted, but a record the application still relies on may be. A sender that floods the cache evicts its own records first, since the per-origin cap is checked first.
- Without a callback an eviction is silent.

See [cache_options](../cache_options.md) for the other options.
