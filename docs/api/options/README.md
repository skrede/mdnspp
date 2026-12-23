# Options Deep-Dive Pages

This directory contains one deep-dive page per field for the three RFC-tuning options structs:

- [`mdns_options`](../mdns_options.md) — protocol tunables for querying, TTL refresh, and TC accumulation
- [`service_options`](../service_options.md) — service announcement, probing, and TTL configuration
- [`cache_options`](../cache_options.md) — cache expiry, eviction, size bound and goodbye grace behavior

The remaining options structs (`query_options`, `observer_options`, `monitor_options`, `socket_options`, `nic_group_options`) are small enough to be covered on their own API pages.

Each page covers **What** the field controls, **Why** you would change it from the default, and **Danger** (risks and failure modes).

## Start here

Six options account for most real-world configuration; everything else in this directory is RFC tuning that ships with RFC-compliant defaults.

| Option | Where | Why it matters |
|--------|-------|----------------|
| [`query_options::silence_timeout`](../query_options.md#silence_timeout) | querier, service_discovery | How long a one-shot operation waits for stragglers before completing (default 3 s). |
| [`query_options::max_duration`](../query_options.md#max_duration) | querier, service_discovery | The longest a one-shot operation runs however often relevant packets restart the silence wait (default 30 s, a library choice). |
| [`monitor_options::mode`](../monitor_options.md#monitor_mode) | service_monitor | Passive observation vs TTL refresh vs full active discovery. |
| [`socket_options::interface_address`](../../socket-options.md) | every peer | Which network interface to bind; unset lets the OS routing table choose (frequently wrong on multi-homed/VPN hosts). |
| [`socket_options::multicast_loopback`](../../socket-options.md) | every peer | Default `enabled`; required for same-host discovery between processes. |
| [`service_options::on_conflict`](on_conflict_in_service_options.md) | service_server | Without it, any name conflict permanently fails startup. |

---

## mdns_options fields

| Page | One-liner |
|------|-----------|
| [initial_interval](initial_interval_in_mdns_options.md) | Starting interval for the exponential query backoff (RFC 6762 §5.2) |
| [max_interval](max_interval_in_mdns_options.md) | Upper bound on the exponential backoff interval |
| [backoff_multiplier](backoff_multiplier_in_mdns_options.md) | Multiplicative factor applied on each backoff step |
| [ttl_refresh_thresholds](ttl_refresh_thresholds_in_mdns_options.md) | Fractional TTL thresholds at which refresh queries are issued |
| [refresh_jitter_pct](refresh_jitter_pct_in_mdns_options.md) | Maximum jitter applied to refresh query fire points |
| [tc_wait_min](tc_wait_min_in_mdns_options.md) | Minimum wait for accumulating TC continuation packets |
| [tc_wait_max](tc_wait_max_in_mdns_options.md) | Maximum wait for accumulating TC continuation packets |
| [tc_wait_cap](tc_wait_cap_in_mdns_options.md) | Upper bound on the delay that continuation packets add to a truncated query |
| [response_delay_min](response_delay_min_in_mdns_options.md) | Minimum random delay before sending a multicast response |
| [response_delay_max](response_delay_max_in_mdns_options.md) | Maximum random delay before sending a multicast response |
| [legacy_unicast_ttl](legacy_unicast_ttl_in_mdns_options.md) | TTL cap for records sent in legacy unicast responses |
| [ka_suppression_fraction](ka_suppression_fraction_in_mdns_options.md) | Known-answer suppression threshold fraction for standard queries |
| [tc_suppression_fraction](tc_suppression_fraction_in_mdns_options.md) | Known-answer suppression threshold fraction on the TC path |
| [max_query_payload](max_query_payload_in_mdns_options.md) | Maximum UDP payload before TC packet splitting |
| [max_known_answers](max_known_answers_in_mdns_options.md) | Maximum number of known answers an outgoing query lists per question |
| [tc_continuation_delay](tc_continuation_delay_in_mdns_options.md) | Delay between successive TC continuation packets |
| [receive_ttl_minimum](receive_ttl_minimum_in_mdns_options.md) | Minimum IP TTL for received mDNS packets |
| [unknown_ttl_policy](unknown_ttl_policy_in_mdns_options.md) | Disposition for received packets whose IP TTL could not be extracted |
| [qu_response_window](qu_response_window_in_mdns_options.md) | How long after a QU question unicast responses that answer it are accepted (RFC 6762 §6) |

---

## service_options fields

| Page | One-liner |
|------|-----------|
| [on_conflict](on_conflict_in_service_options.md) | Invoked when a name conflict is detected; returns the replacement name or `std::nullopt` to give up |
| [on_query](on_query_in_service_options.md) | Fired each time the service receives an incoming query matching its records |
| [on_tc_continuation](on_tc_continuation_in_service_options.md) | Fired when a TC continuation batch is processed |
| [on_error](on_error_in_service_options.md) | Invoked on fire-and-forget send failures and other errors without a completion handler |
| [announce_count](announce_count_in_service_options.md) | Number of unsolicited announcement packets sent after probing completes |
| [announce_interval](announce_interval_in_service_options.md) | Wait after the first announcement packet, at least one second |
| [announce_growth_factor](announce_growth_factor_in_service_options.md) | How much each announcement wait grows over the previous one |
| [respond_while_announcing](respond_while_announcing_in_service_options.md) | Whether queries are answered while the server announces, once probing has finished |
| [send_goodbye](send_goodbye_in_service_options.md) | Whether to send a goodbye packet (TTL=0) on graceful shutdown |
| [suppress_known_answers](suppress_known_answers_in_service_options.md) | Whether the service honors known-answer suppression |
| [respond_to_meta_queries](respond_to_meta_queries_in_service_options.md) | Whether to respond to DNS-SD meta-queries |
| [announce_subtypes](announce_subtypes_in_service_options.md) | Whether to announce sub-type PTR records alongside the primary PTR |
| [probe_count](probe_count_in_service_options.md) | Number of probe packets sent before announcing begins |
| [probe_interval](probe_interval_in_service_options.md) | Interval between successive probe packets |
| [probe_initial_delay_max](probe_initial_delay_max_in_service_options.md) | Upper bound on the random initial delay before the first probe |
| [respond_to_legacy_unicast](respond_to_legacy_unicast_in_service_options.md) | Whether to respond to legacy unicast queries (source port ≠ 5353) |
| [rate_limit_additionals](rate_limit_additionals_in_service_options.md) | Whether additional records count toward the one-second multicast limit |
| [ptr_ttl](ptr_ttl_in_service_options.md) | TTL for PTR records in outgoing responses |
| [srv_ttl](srv_ttl_in_service_options.md) | TTL for SRV records in outgoing responses |
| [txt_ttl](txt_ttl_in_service_options.md) | TTL for TXT records in outgoing responses |
| [a_ttl](a_ttl_in_service_options.md) | TTL for A (IPv4 address) records in outgoing responses |
| [aaaa_ttl](aaaa_ttl_in_service_options.md) | TTL for AAAA (IPv6 address) records in outgoing responses |
| [fallback_record_ttl](fallback_record_ttl_in_service_options.md) | Fallback TTL for NSEC, meta-query PTR and subtype PTR records |
| [probe_authority_ttl](probe_authority_ttl_in_service_options.md) | TTL for records in probe authority sections (tiebreaking) |
| [probe_defer_delay](probe_defer_delay_in_service_options.md) | Delay before re-probing after losing a simultaneous-probe tiebreak |
| [max_probe_payload](max_probe_payload_in_service_options.md) | The most DNS payload a probe may have (8952 bytes by default, up to 8972 on an IPv4 group) |

---

## cache_options fields

| Page | One-liner |
|------|-----------|
| [on_expired](on_expired_in_cache_options.md) | Fired when cache entries expire naturally |
| [on_cache_flush](on_cache_flush_in_cache_options.md) | Fired when a Cache Flush record evicts conflicting cached entries |
| [on_evicted](on_evicted_in_cache_options.md) | Fired when an insert evicts a record to stay within the size caps |
| [goodbye_grace](goodbye_grace_in_cache_options.md) | Grace period for goodbye records (TTL=0) before cache eviction |
| [max_entries](max_entries_in_cache_options.md) | Most records the cache holds over all origins (default 4096) |
| [max_entries_per_origin](max_entries_per_origin_in_cache_options.md) | Most records the cache holds for one sender address (default 1024) |
| [max_entries_per_rrset](max_entries_per_rrset_in_cache_options.md) | Most records the cache holds with one name, type and class, except PTR (default 32) |
