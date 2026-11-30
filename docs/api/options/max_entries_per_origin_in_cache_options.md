# max_entries_per_origin in cache_options

| | |
|---|---|
| **Type** | `std::size_t` |
| **Default** | `1024` |
| **One-liner** | The most records the cache holds for one sender address; an insert from that sender at the cap evicts one of its records. |

## What

`max_entries_per_origin` bounds the records that came from one origin, so that one host cannot fill the cache. The origin of a record is its sender's address without the port. An insert that would add a record for an origin that already holds `max_entries_per_origin` records evicts that origin's record with the soonest deadline first; records of other origins are left alone. The insert that reaches the cap evicts nothing and the next insert from that origin evicts exactly one.

This cap is checked before [`max_entries`](max_entries_in_cache_options.md). A refresh that keeps a record's origin never evicts. A refresh that moves a record to another origin counts as an insert for that origin: if the new origin is at its cap, one of its records is evicted. Evictions are reported through [`on_evicted`](on_evicted_in_cache_options.md).

## Validation

`max_entries_per_origin` must be positive and at most [`max_entries`](max_entries_in_cache_options.md). The throwing `record_cache` constructors, and the constructors of a `service_monitor`, reject anything else with `std::errc::invalid_argument`. The `error_code` constructor of `record_cache` reports that code and clamps: a zero value becomes 1024, then it is lowered to `max_entries` if it is larger.

The default is 1024, so lowering `max_entries` below 1024 requires lowering this option too.

## Why

Lower `max_entries_per_origin` when:

- One host, such as a bridge or a proxy that answers for many services, should not hold more than a share of the cache.
- Senders are not trusted: a flooding sender then evicts its own records before any other origin's.

Raise it, together with `max_entries`, when one legitimate origin announces more than 1024 records.

## Danger

- **Hosts behind one address share one origin.** A router, a bridge or a container host that forwards the records of many machines is counted as a single origin, so its cap is reached sooner than the number of machines suggests.
- Senders that vary their source address are not limited by this cap, only by [`max_entries`](max_entries_in_cache_options.md).

See [cache_options](../cache_options.md) for the other options.
