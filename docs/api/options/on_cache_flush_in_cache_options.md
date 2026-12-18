# on_cache_flush in cache_options

| | |
|---|---|
| **Type** | `void(const cache_entry&, std::vector<cache_entry>)` |
| **Default** | `{}` (empty — no notification) |
| **One-liner** | Fired once when a record with the cache-flush bit shortens the lifetime of older records of its name, type and class. |

## What

`on_cache_flush` is a `move_only_function` callback invoked when a record with the cache-flush bit set (RFC 6762 §10.2) shortens the lifetime of records already in the cache. RFC 6762 §10.2 says:

> all old records with that name, rrtype, and rrclass that were received more than one second ago are declared invalid, and marked to expire from the cache in one second.

The rule has no origin qualifier: the older records are flushed whichever host sent them, the sender of the flush-bit record included. A record with the same name, type, class and rdata is a refresh of the stored record and is never flushed. The callback delivers:

- `authoritative` (first argument, `const cache_entry&`): the record that carried the bit, as just inserted or just refreshed.
- `affected` (second argument, `std::vector<cache_entry>`): the entries of the same name, type and class received more than one second ago whose lifetime this flush shortened to one second. An entry that already expires within the second, or that an earlier flush already marked, is not in the list. Every entry reports `ttl_remaining` of at most one second.

The callback fires once per inserted record, when the marks are set, and only when `affected` is not empty. The removal itself is reported one second later through [`on_expired`](on_expired_in_cache_options.md). It does not fire for a record with TTL 0, and the bit is ignored on a PTR record, which is a shared record (RFC 6762 §10.2: "The cache-flush bit MUST NOT ever be set in any shared resource record").

Cache flushes occur when a host re-announces its address or other unique records, ensuring stale records are purged from caches network-wide.

## Why

Use `on_cache_flush` when:

- The application needs to know when a host's address or records have changed (not just expired).
- Tracking which records were replaced to update UI state or routing tables.
- Diagnosing unexpected cache evictions caused by misbehaving hosts.

## Danger

- **Blocking inside the callback is unsafe.** The callback runs on the executor thread.
- **Throwing inside the callback propagates the exception through the executor.** Wrap callback bodies in `try/catch`.
- The callback does not fire when the incoming flush record displaced nothing: no older record of its key, only records younger than one second, or only records that expire sooner than the flush would.
- The callback runs with the cache lock released, so it may read the cache.
- Any on-link host can send flush-flagged records for any name and expire other hosts' records of that key one second later; that is the RFC behavior. `on_cache_flush` fires for each such event regardless of the record's legitimacy.
