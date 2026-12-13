# max_entries_per_rrset in cache_options

| | |
|---|---|
| **Type** | `std::size_t` |
| **Default** | `32` |
| **One-liner** | The most records the cache holds with one name, type and class, except PTR; an insert that adds a record to a full set evicts one record of that set. |

## What

`max_entries_per_rrset` bounds one record set: the records with the same name, type and class, such as the addresses of one host or the TXT variants of one instance. An insert that would add a record to a set that already holds `max_entries_per_rrset` records first evicts one record of that set. The victim comes from the origin that holds the most records of the set (on a tie the inserting origin, else the origin with the smallest address), and is that origin's soonest-expiring record; a service monitor that owns its cache takes the records of published instances last.

The set cap is checked before [`max_entries_per_origin`](max_entries_per_origin_in_cache_options.md) and [`max_entries`](max_entries_in_cache_options.md), which are then checked on the counts after the eviction, so one insert evicts at most two records. A refresh of a record that is already cached never evicts. Evictions are reported through [`on_evicted`](on_evicted_in_cache_options.md).

A PTR set is not capped. RFC 6762 section 10.2: "The cache-flush bit MUST NOT ever be set in any shared resource record." A PTR is shared, so the PTR set of a service type holds one record per instance on the link and is bounded only by the other two caps.

## Validation

`max_entries_per_rrset` must be positive and has no relation to the other caps. The throwing `record_cache` constructors, and the constructors of a `service_monitor`, reject zero with `std::errc::invalid_argument`. The `error_code` constructor of `record_cache` reports that code and clamps a zero value to 32.

## Why

The value is a library choice, not an RFC value. A unique record set is one host's set, and 32 leaves room for several interfaces and for the one-second overlap of a cache-flush replacement. The cap bounds the work of a derivation: at most 32 TXT variants of an instance and 32 addresses per family of a host are read, however many were announced.

Raise it when one host legitimately announces more than 32 addresses of one family. Lower it to keep derivations cheaper on a host with little memory or CPU to spare.

## Danger

- A host with more addresses than the cap loses the soonest-expiring ones from the cache, and so from the monitor's view of it.
- Senders that vary their source address share the set and can push out the records of a host: the victim is taken from the origin holding most of the set, so one flooding origin evicts its own records first, but several origins each holding fewer records than the host's do not.

See [cache_options](../cache_options.md) for the other options.
