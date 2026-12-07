# fallback_record_ttl in service_options

| | |
|---|---|
| **Type** | `std::chrono::seconds` |
| **Default** | `4500` (75 minutes) |
| **RFC** | RFC 6762 §10 |
| **One-liner** | Fallback TTL for meta-query and subtype PTR records when no per-record-type TTL applies. |

## What

`fallback_record_ttl` is the last-resort TTL applied to outgoing records that do not have a dedicated per-type TTL field (`ptr_ttl`, `srv_ttl`, `txt_ttl`, `a_ttl`, `aaaa_ttl`). Currently this applies to:

- PTR records sent in response to meta-queries (`_services._dns-sd._udp.local.`)
- subtype PTR records sent in response to subtype queries

RFC 6762 §10 recommends 4500 seconds for records that do not contain a host name. The default matches the RFC.

## Why

Reduce `fallback_record_ttl` when:

- The service announcements are frequent and you want secondary records to expire sooner in caches.
- Consistency with reduced per-type TTLs is desired — if all per-type TTLs are reduced, reducing `fallback_record_ttl` keeps meta-query PTR records aligned.

Increase `fallback_record_ttl` when:

- Stable long-term infrastructure and minimal re-query traffic is prioritized.

## Danger

- **This is the last-resort TTL.** Reducing it increases re-query frequency for meta-query PTR records.
- Reducing `fallback_record_ttl` without also reducing `ptr_ttl` (and other per-type TTLs) produces inconsistent TTLs across the service's records, which may confuse cache TTL accounting in some resolvers.
- Records currently classified under `fallback_record_ttl` may be reclassified to a dedicated per-type field in future library versions.

NSEC records do not use it: an NSEC takes the smallest TTL of the types it lists.
