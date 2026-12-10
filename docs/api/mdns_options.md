# mdns_options

Protocol timing tunables for mDNS query backoff, TTL refresh, TC handling, response delays, and receive-side response filtering (IP TTL and the unicast-response window).

## Header

```cpp
#include <mdnspp/mdns_options.h>
```

## Fields

```cpp
struct mdns_options {
    std::chrono::milliseconds initial_interval{std::chrono::seconds(1)};
    std::chrono::milliseconds max_interval{std::chrono::hours(1)};
    double                    backoff_multiplier{2.0};
    std::vector<double>       ttl_refresh_thresholds{0.80, 0.85, 0.90, 0.95};
    double                    refresh_jitter_pct{0.02};
    std::chrono::milliseconds tc_wait_min{400};
    std::chrono::milliseconds tc_wait_max{500};
    std::chrono::milliseconds tc_wait_cap{2000};
    std::chrono::milliseconds response_delay_min{20};
    std::chrono::milliseconds response_delay_max{120};
    std::chrono::seconds      legacy_unicast_ttl{10};
    double                    ka_suppression_fraction{0.5};
    double                    tc_suppression_fraction{0.5};
    std::size_t               max_query_payload{1452};
    std::size_t               max_known_answers{0};
    std::chrono::microseconds tc_continuation_delay{0};
    uint32_t                  receive_ttl_minimum{255};
    ttl_unknown_policy        unknown_ttl_policy{ttl_unknown_policy::accept};
    std::chrono::milliseconds qu_response_window{std::chrono::seconds(2)};
};
```

| Field | Type | Default | RFC Section | Description |
|-------|------|---------|-------------|-------------|
| `initial_interval` | `std::chrono::milliseconds` | `1s` | RFC 6762 §5.2 | Starting interval for the service monitor's exponential query backoff. The first PTR query of a watched type waits a random delay drawn from `[response_delay_min, response_delay_max]` (20 to 120 ms by default); the next follows after `initial_interval`, and each later interval is multiplied by `backoff_multiplier` until `max_interval` is reached. RFC 6762 §5.2 requires at least one second between the first two queries (MUST); the library accepts any positive value up to `max_interval`, so a smaller one departs from the RFC. |
| `max_interval` | `std::chrono::milliseconds` | `1h` | RFC 6762 §5.2 | Upper bound on the backoff interval. Once the computed interval exceeds this value it is clamped here and the backoff stops growing. RFC 6762 §5.2 allows a querier to cap the interval at 60 minutes (MAY); the one-hour default is that cap, a lower bound is a library choice, and a larger value is rejected. |
| `backoff_multiplier` | `double` | `2.0` | RFC 6762 §5.2 | Multiplicative factor applied to the current interval on each backoff step. RFC 6762 §5.2 requires the intervals to increase by at least a factor of two (MUST); the library accepts any value of 1.0 or more, so a factor below 2.0 departs from the RFC. Validation rejects values below 1.0, which would shrink the interval. |
| `ttl_refresh_thresholds` | `std::vector<double>` | `{0.80, 0.85, 0.90, 0.95}` | RFC 6762 §5.2 | Fractional TTL thresholds at which refresh queries are issued. Each value represents the fraction of the wire TTL elapsed since record insertion. Values must be in (0, 1) and strictly increasing. The default is the strategy RFC 6762 §5.2 recommends (a query at 80%, 85%, 90% and 95% of the record lifetime); the RFC words it as a recommendation, not a MUST. |
| `refresh_jitter_pct` | `double` | `0.02` | RFC 6762 §5.2 | Maximum jitter applied to each refresh query fire point as a fraction of the wire TTL. A uniform random offset in `[0, wire_ttl * refresh_jitter_pct]` is added to desynchronize simultaneous queriers. RFC 6762 §5.2 recommends a random variation of 2% of the record TTL (lowercase "should"); disabling it with `0.0` is a library choice. |
| `tc_wait_min` | `std::chrono::milliseconds` | `400ms` | RFC 6762 §6 | Minimum of the wait before a truncated query is answered. The default range of 400 to 500 ms is the one RFC 6762 §6 says responders SHOULD use. The wait is drawn from `[tc_wait_min, tc_wait_max]` after the first packet and again after each continuation packet with the TC bit set, up to `tc_wait_cap` from the first packet. |
| `tc_wait_max` | `std::chrono::milliseconds` | `500ms` | RFC 6762 §6 | Maximum of the wait before a truncated query is answered. Must not exceed one hour. See `tc_wait_min`. |
| `tc_wait_cap` | `std::chrono::milliseconds` | `2000ms` | RFC 6762 §7.2 | Upper bound, measured from the first packet, on the delay that continuation packets with the TC bit set add to a truncated query. A deliberate departure from RFC 6762 §7.2, which sets no bound. Must not be less than `tc_wait_max` nor exceed one hour; raising `tc_wait_max` above `2000ms` requires raising this too. See `tc_wait_min`. |
| `response_delay_min` | `std::chrono::milliseconds` | `20ms` | RFC 6762 §5.2, §6 | Minimum random delay before sending a multicast response. A random delay uniformly drawn from `[response_delay_min, response_delay_max]` is applied to avoid simultaneous replies from multiple responders. The same range delays the multicast (QM) query of the querier and service discovery and the service monitor's first PTR query per watched type. |
| `response_delay_max` | `std::chrono::milliseconds` | `120ms` | RFC 6762 §5.2, §6 | Maximum random delay before sending a multicast response or the first multicast query. See `response_delay_min`. |
| `legacy_unicast_ttl` | `std::chrono::seconds` | `10s` | RFC 6762 §6.7 | TTL cap applied to all records sent in legacy unicast responses. When a query arrives from a port other than the configured multicast port (5353 by default), all answer record TTLs are capped at this value to prevent aggressive caching by non-mDNS resolvers. RFC 6762 §6.7 says the TTL in a legacy unicast response SHOULD NOT be greater than ten seconds; the default is that value, and a larger one departs from the SHOULD NOT. A value above 2^31 - 1 s is taken as 2^31 - 1 s (RFC 2181 section 8). The reply repeats the whole question section; a query whose questions cannot all be repeated gets no reply. |
| `ka_suppression_fraction` | `double` | `0.5` | RFC 6762 §7.1 | Fraction of the wire TTL used as the known-answer suppression threshold for standard multicast queries. A responder treats a known answer as valid (and does not answer it again) when its remaining TTL is at least `wire_ttl * ka_suppression_fraction`; a querier of the library lists a cached record as a known answer only while its remaining TTL exceeds that value. RFC 6762 §7.1 sets the threshold at half the TTL (a responder MUST NOT answer a known answer with at least half the TTL left; a querier SHOULD NOT list one with less); other fractions are a library choice. |
| `tc_suppression_fraction` | `double` | `0.5` | RFC 6762 §7.1 | Fraction of the wire TTL used as the suppression threshold on the TC accumulation path. Applied independently from `ka_suppression_fraction` so TC-path suppression can be tuned separately; RFC 6762 §7.1 gives one threshold (half the TTL), so a separate setting is a library choice. |
| `max_query_payload` | `std::size_t` | `1452` bytes | RFC 6762 §7.2 | Maximum UDP payload size for an outgoing query packet before its known answers continue in further packets with the TC bit set on all but the last. Every outgoing query that carries known answers is split at this size. The default is the Ethernet MTU of 1500 bytes minus the IPv6 and UDP headers, the same size a server's responses are built to (1472 in earlier releases). Reduce for lower-MTU links. See [max_query_payload](options/max_query_payload_in_mdns_options.md). |
| `max_known_answers` | `std::size_t` | `0` (unlimited) | RFC 6762 §7.1 | Maximum number of known answers an outgoing query lists for one question. The cap applies after the half-TTL filter of `ka_suppression_fraction` and keeps the records with the most remaining TTL; records with equal remaining TTL keep their cache order. Every value is valid. The cap is querier-side only; it never limits the known answers a server honors. See [max_known_answers](options/max_known_answers_in_mdns_options.md). |
| `tc_continuation_delay` | `std::chrono::microseconds` | `0` | RFC 6762 §7.2 | Delay between a truncated query packet and its continuation packet. Zero, the default, sends them back to back: RFC 6762 §7.2 says the querier MUST immediately follow a truncated packet with the next one. A non-zero value rate-limits TC continuation bursts on congested links and is a library choice that departs from "immediately"; it is rounded up to whole milliseconds, so a sub-millisecond delay waits one millisecond. The delay separates the continuation packets of one truncated query only; independent question packets of one send are never delayed. |
| `receive_ttl_minimum` | `uint32_t` | `255` | none (hardening; RFC 6762 §11 has only a send-side SHOULD) | Minimum IP TTL (hop limit) for received mDNS responses. Responses arriving with an IP TTL below this value are silently discarded; any forwarded response has its IP TTL decremented below 255. Queries are never dropped for their TTL, so legacy one-shot resolvers that send with TTL 1 are answered (RFC 6762 §6.7). |
| `unknown_ttl_policy` | `ttl_unknown_policy` | `ttl_unknown_policy::accept` | none (hardening) | Disposition for responses where the IP TTL could not be extracted. `accept` passes such responses through (default, for transports without TTL extraction support, e.g. custom policies and the inproc bus). `reject` discards them. Queries are exempt. |
| `qu_response_window` | `std::chrono::milliseconds` | `2s` | RFC 6762 §6 | How long after sending a question with the unicast-response (QU) bit a peer accepts unicast responses that answer it. A response sent to a unicast address passes only if a record of its answer section answers such a question (name, type unless ANY, class unless ANY); every other unicast response is silently ignored. A response whose destination is unknown skips the rule. The two seconds are the example RFC 6762 §6 gives ("e.g., sent within the last two seconds"), not a fixed requirement. See [qu_response_window](options/qu_response_window_in_mdns_options.md). |

**Note:** The defaults follow RFC 6762 where it specifies a value; `receive_ttl_minimum` and `unknown_ttl_policy` are hardening beyond the RFC. Changing a field that follows the RFC is an advanced operation: incorrect settings may violate interoperability guarantees or cause excessive network traffic.

## Usage

`mdns_options` accepts C++20 designated initializers:

```cpp
mdnspp::mdns_options opts{
    .initial_interval = std::chrono::seconds{2},
    .max_interval     = std::chrono::minutes{5},
};
```

`mdns_options` is passed as a constructor parameter in `basic_*` types (throwing form: as last positional parameter; non-throwing form: before `ec`):

```cpp
// service_monitor (throwing)
mdnspp::service_monitor mon{ctx, std::move(monitor_opts), sock_opts, mdns_opts};

// service_server (throwing)
mdnspp::service_server srv{ctx, info, service_opts, sock_opts, mdns_opts};

// service_discovery (throwing)
mdnspp::service_discovery sd{ctx, query_opts, sock_opts, mdns_opts};

// querier (throwing)
mdnspp::querier q{ctx, query_opts, sock_opts, mdns_opts};

// observer (throwing)
mdnspp::observer obs{ctx, observer_opts, sock_opts, mdns_opts};
```

## Validation

The observer, querier, service discovery, service monitor and service server constructors validate `mdns_options`: the throwing forms throw `std::system_error` and the non-throwing forms set `ec` to `mdns_error::invalid_argument` (which also compares equal to `std::errc::invalid_argument`) when

- `initial_interval`, `max_interval`, `response_delay_max`, `tc_wait_max`, `tc_wait_cap`, `qu_response_window` or `tc_continuation_delay` is greater than one hour (3 600 000 ms), the limit every interval, delay and wait shares: each is added to a reading of the policy clock, and the limit keeps that sum far inside the range of a 64-bit nanosecond clock;
- `response_delay_min` is negative or greater than `response_delay_max`;
- `tc_wait_min` is negative or greater than `tc_wait_max`;
- `tc_wait_cap` is less than `tc_wait_max`;
- `initial_interval` is not positive, or `max_interval` is less than `initial_interval`;
- `tc_continuation_delay` is negative;
- `backoff_multiplier` is not in [1, the largest finite `double`];
- `refresh_jitter_pct` is not in [0, 1), or the last entry of `ttl_refresh_thresholds` plus `refresh_jitter_pct` is not below 1;
- `ka_suppression_fraction` or `tc_suppression_fraction` lies outside the open interval (0, 1);
- any entry of `ttl_refresh_thresholds` lies outside the open interval (0, 1), or an entry is not greater than the one before it (equal neighbors included). An empty list is valid and disables TTL refresh;
- `qu_response_window` is not positive;
- `max_query_payload` is less than 17 bytes (the 12-byte header plus the smallest question) or greater than 9000 bytes (RFC 6762 §17);
- `receive_ttl_minimum` is greater than 255, the largest IP TTL.

Every floating-point field is checked against a range that NaN fails, so NaN and infinity are rejected in every one of them. Builds with `-ffast-math` or `-ffinite-math-only` are unsupported, because these checks rely on NaN comparing false (see [CMake Integration](../cmake-integration.md#floating-point-flags)).

Every value of `max_known_answers` is valid; `0` means unlimited.

The service server constructors also reject a `legacy_unicast_ttl` that is not positive or above one hour; their full list is in [service_server](service_server.md#throwing).

## Removed fields

`record_ttl` has been removed. It had no effect on the wire: outgoing record TTLs come from the per-type fields of [`service_options`](service_options.md), never from `record_ttl`, and it took part in no validation. Code that sets it no longer compiles; drop the assignment.

`max_known_answers` was removed at the same time, when it had no effect, and has been reintroduced with a real one: it now caps the known answers of each outgoing question (see the field table). It is declared after `max_query_payload`, so positional aggregate initialization of the fields after `max_query_payload` shifts by one; designated initializers are unaffected.

## Common Tuning Scenarios

**Dense, fast-changing network (e.g. robotics middleware):** Reduce `max_interval` to seconds or minutes, but be aware this increases steady-state query traffic proportionally.

**Disable TTL refresh (passive observation):** Clear `ttl_refresh_thresholds`:
```cpp
mdnspp::mdns_options opts{.ttl_refresh_thresholds = {}};
```

**Disable TTL refresh jitter (deterministic testing):** Set `refresh_jitter_pct` to zero:
```cpp
mdnspp::mdns_options opts{.refresh_jitter_pct = 0.0};
```

**Configure legacy unicast TTL cap (reduce cache pollution from non-mDNS resolvers):**
```cpp
mdnspp::mdns_options opts{.legacy_unicast_ttl = std::chrono::seconds{5}};
```

**Adjust response delay range (narrow window for low-latency discovery):**
```cpp
mdnspp::mdns_options opts{
    .response_delay_min = std::chrono::milliseconds{20},
    .response_delay_max = std::chrono::milliseconds{40},
};
```

## See Also

- [mdns-options](../mdns-options.md) &mdash; conceptual guide: how backoff, TTL refresh, and TC handling interact
- [query-backoff](../rfc/query-backoff.md) &mdash; RFC 6762 §5.2 continuous querying implementation details
- [tc-handling](../rfc/tc-handling.md) &mdash; RFC 6762 §6 and §7.2 truncated-query accumulation
- [service_monitor](service_monitor.md) &mdash; primary consumer of `mdns_options` tunables
