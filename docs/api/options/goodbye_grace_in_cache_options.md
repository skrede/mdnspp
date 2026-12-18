# goodbye_grace in cache_options

| | |
|---|---|
| **Type** | `std::chrono::seconds` |
| **Default** | `1` (1 second) |
| **RFC** | RFC 6762 §10.1 |
| **One-liner** | Retention of a goodbye record (TTL=0): the longest a cached record outlives its goodbye. |

## What

When the library receives an mDNS record with TTL set to 0 (a goodbye announcement, RFC 6762 §10.1), it does not remove the matching cached record immediately. RFC 6762 §10.1 says:

> Queriers receiving a Multicast DNS response with a TTL of zero SHOULD NOT immediately delete the record from the cache, but instead record a TTL of 1 and then delete the record one second later.

`goodbye_grace` is that one second. A TTL 0 record sets the remaining lifetime of the cached record with the same name, type, class and rdata to the smaller of what is left and `goodbye_grace`. It never lengthens a lifetime, and it never creates an entry: a goodbye for a record that is not cached is ignored. It does not trigger cache-flush handling either, whatever its cache-flush bit. The affected entry reports `cache_entry::goodbye == true` and keeps its original `wire_ttl`. After the grace period the record is evicted and `on_expired` fires with the expired entry. A positive record of the same identity received before then clears the goodbye and restores the full TTL.

The default of 1 second is the RFC value. Any other value is a departure from it.

The option does not affect cache-flush handling: a record flushed by a cache-flush record (RFC 6762 §10.2) always expires one second after the flush, whatever `goodbye_grace` is.

## Why

Increase `goodbye_grace` when:

- The application processes cache events on a delayed or batched schedule and needs more time to consume goodbye notifications before the record is removed.
- The executor tick rate is slow and a 1-second grace window may be too tight.

Reduce `goodbye_grace` when:

- Very rapid service lifecycle (sub-second goodbye-to-removal) is required for testing purposes.

## Danger

- **Reducing below 1 second removes a goodbye'd record before another responder has the second the RFC gives it to rescue the record.** If `on_expired` processing is delayed (e.g., deferred handlers), the callback may also fire with a record that `goodbye_grace` has already evicted.
- **Increasing keeps a goodbye'd record visible longer, up to the time it had left.** A larger value never extends a record beyond its own TTL, so it only matters for records with more than `goodbye_grace` left.
- `goodbye_grace` must be positive. A value of zero or less is rejected by the constructor.
