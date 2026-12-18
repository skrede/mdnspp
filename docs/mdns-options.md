# mDNS Options

> **Warning: The defaults in `mdns_options` follow RFC 6762 where it specifies or
> recommends a value; `receive_ttl_minimum` and `unknown_ttl_policy` are hardening
> beyond the RFC. This struct exists for non-standard mDNS use cases such as
> custom multicast namespaces, tuned timing, and testing.
> Changing a field that follows the RFC can mean departing from an RFC 6762
> requirement or recommendation and may break interoperability with standard mDNS
> implementations (Apple Bonjour, Avahi, Windows mDNS, etc.).**

## Primer

`mdns_options` is a plain struct of protocol timing tunables passed to `basic_*`
constructors in mdnspp. It controls how often queries are sent, when TTL
refresh queries fire, how long to wait for truncated-response packets, the
receive-side IP TTL threshold for responses, and how long unicast replies to a
QU question are accepted.

Fields default to the values RFC 6762 specifies or recommends, except the two
hardening fields named above and the library's own bounds such as `tc_wait_cap`. Use
designated initializers to override specific fields:

```cpp
#include <mdnspp/mdns_options.h>

// All defaults (equivalent to not passing mdns_options at all)
mdnspp::mdns_options opts{};

// Override only the fields you need
mdnspp::mdns_options opts{
    .initial_interval = std::chrono::seconds{2},
};
```

### Passing mdns_options to basic_* types

`mdns_options` is the last-before-`ec` parameter in all five throwing and
non-throwing constructors:

```cpp
mdnspp::context ctx;

// Throwing constructors (last positional parameter):
mdnspp::service_monitor mon{ctx, std::move(monitor_opts), sock_opts, mdns_opts};
mdnspp::service_discovery sd{ctx, query_opts, sock_opts, mdns_opts};
mdnspp::observer obs{ctx, observer_opts, sock_opts, mdns_opts};

// Non-throwing overloads (mdns_opts before std::error_code):
std::error_code ec;
mdnspp::service_monitor mon2{ctx, std::move(monitor_opts), sock_opts, mdns_opts, {}, ec}; // cache_options then ec
```

Pass `{}` for any earlier parameter you want to leave at its default:

```cpp
// Use all socket defaults, only change initial_interval
mdnspp::service_monitor mon{ctx, std::move(monitor_opts), {}, mdns_opts};
```

### Validation

Every peer constructor validates `mdns_options` and fails with
`mdns_error::invalid_argument` (which also compares equal to
`std::errc::invalid_argument`) when a field lies outside its range. Every
interval, delay and wait (`initial_interval`, `max_interval`,
`response_delay_max`, `tc_wait_max`, `tc_wait_cap`, `qu_response_window` and
`tc_continuation_delay`) shares one limit of one hour, which keeps each wait
added to a clock reading far inside the range of a 64-bit nanosecond clock.
Every floating-point field is checked against a range that NaN fails, so NaN
and infinity are rejected. `max_query_payload` lies in [17, 9000] bytes and
`receive_ttl_minimum` is at most 255. The full list is in
[mdns_options](api/mdns_options.md#validation). Builds with `-ffast-math` or
`-ffinite-math-only` are unsupported, because these checks rely on NaN
comparing false.

## In-Depth

### Query backoff (RFC 6762 section 5.2)

These three parameters control the exponential backoff schedule for continuous
discovery queries.

#### initial_interval

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | 1 second |
| **RFC section** | 6762 §5.2 |

The first re-query fires at this interval after the initial query burst. Each
subsequent re-query doubles the interval until `max_interval` is reached. RFC 6762
§5.2 requires at least one second between the first two queries (MUST); the library
accepts any positive value up to `max_interval`, so a smaller one departs from the RFC.

Risk of changing: Reducing below 1 s departs from that MUST and may produce
excessive query traffic on busy networks and may be treated as a query storm by
other mDNS implementations. Increasing delays the first re-query and slows
rediscovery after the initial pass.

#### max_interval

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | 1 hour |
| **RFC section** | 6762 §5.2 |

The exponential backoff interval is capped at this value. Once reached, the
monitor sends one query per `max_interval` indefinitely (until stopped). RFC 6762
§5.2 allows a querier to cap the interval at 60 minutes (MAY); the one-hour default
is that cap, and a lower bound is a library choice.

Risk of changing: Reducing to seconds or minutes is appropriate for networks
with rapid service churn &mdash; the monitor will re-query more frequently at
steady state. This increases query traffic proportionally and should only be
done when the extra traffic is acceptable.

#### backoff_multiplier

| | |
|---|---|
| **Type** | `double` |
| **Default** | 2.0 |
| **RFC section** | 6762 §5.2 |

Applied to the current backoff interval on each step: `next = min(current * multiplier, max_interval)`.
RFC 6762 §5.2 requires the intervals to increase by at least a factor of two
(MUST); the library accepts any value of 1.0 or more, so a factor below 2.0 departs
from the RFC.

Risk of changing: Validation rejects values below 1.0, which would shrink the
interval each step. Values between 1.0 and 2.0 depart from the MUST and send more
queries than the RFC allows. Values much larger than 2.0 reach `max_interval` in
very few steps, making the backoff effectively binary (one fast burst then one
slow rate).

---

### TTL refresh (RFC 6762 section 5.2)

These parameters control when proactive refresh queries are sent to keep
known services alive before their records expire.

#### ttl_refresh_thresholds

| | |
|---|---|
| **Type** | `std::vector<double>` |
| **Default** | `{0.80, 0.85, 0.90, 0.95}` |
| **RFC section** | 6762 §5.2 |

Each value is a fraction of the wire TTL. When that fraction of the record's
lifetime has elapsed since insertion, a refresh query is sent. The schedule
covers the last 20% of the TTL window by default, giving four attempts before
expiry. The default is the strategy RFC 6762 §5.2 recommends (a query at 80%, 85%,
90% and 95% of the record lifetime); the RFC words it as a recommendation, not a
MUST. Values must lie in (0, 1) and be strictly increasing; construction
fails with `mdns_error::invalid_argument` otherwise.

The service monitor keeps one schedule per tracked service instance and
rebuilds it on every SRV record with a positive TTL that arrives for the
instance, so a received SRV record resets the refresh clock. Each fire point
sends one query for the instance's SRV and TXT records and the A and AAAA
records of its SRV target. The PTR record of each instance of a watched service
type has a schedule of its own, built the same way from the PTR's wire TTL; its
fire point sends a PTR query for the service type, which renews the PTR records
of every instance of the type that is due.

Risk of changing: Fewer thresholds means fewer retries before expiry --
acceptable on stable networks but risky on unreliable links. Earlier thresholds
(e.g., `{0.50}`) trigger unnecessary traffic long before records are at risk.
An empty vector disables TTL refresh entirely.

```cpp
// Disable TTL refresh (records expire at wire TTL, no proactive queries)
mdnspp::mdns_options opts{
    .ttl_refresh_thresholds = {},
};

// Single refresh attempt at 90%
mdnspp::mdns_options opts{
    .ttl_refresh_thresholds = {0.90},
};
```

#### refresh_jitter_pct

| | |
|---|---|
| **Type** | `double` |
| **Default** | 0.02 (2%) |
| **RFC section** | 6762 §5.2 |

A uniform random offset in `[0, wire_ttl * refresh_jitter_pct]` is added to
each threshold-derived fire point to desynchronize simultaneous queriers on the
same network segment. RFC 6762 §5.2 recommends a random variation of 2% of the
record TTL (lowercase "should"); disabling it is a library choice.

The value must lie in [0, 1), and the last refresh threshold plus the jitter
must stay below 1, so that no fire point reaches the end of the record's
lifetime; NaN and infinity are rejected.

Risk of changing: Setting to `0.0` disables jitter entirely, which may cause
query storms when many nodes monitor the same records and all refresh at the
same threshold tick. Only disable in controlled test environments.

---

### TC handling (RFC 6762 sections 6 and 7.2)

These parameters control how an outgoing known-answer list is bounded and split,
and how the service server accumulates truncated-query (TC-bit) continuation
packets.

#### max_known_answers and max_query_payload

| | |
|---|---|
| **Type** | `std::size_t` each |
| **Default** | 0 (unlimited) and 1452 bytes |
| **RFC section** | 6762 §7.1 and §7.2 |

The service monitor is the only querier that sends known answers: with its PTR
queries, its instance and follow-up questions and the PTR queries of a
reconfirmation. For each question it lists the cached records whose remaining
TTL exceeds `wire_ttl * ka_suppression_fraction`; when `max_known_answers` is not
0, only that many are kept, those with the most remaining TTL first. Every
outgoing query with known answers is split at `max_query_payload` bytes, with
the TC bit on every packet but the last. 1452 bytes is the same size a server
builds its responses to and fits a 1500-byte link over IPv6; earlier releases
used 1472 bytes.

The cap is querier-side only: a server honors every known answer it receives
in one packet, and up to 256 across truncated packets, whatever its own
`max_known_answers` holds.

Risk of changing: A low `max_known_answers` leaves records out of the list, and
every responder holding such a record answers the query again. See
[max_known_answers](api/options/max_known_answers_in_mdns_options.md) and
[max_query_payload](api/options/max_query_payload_in_mdns_options.md).

#### tc_wait_min and tc_wait_max

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | 400 ms and 500 ms |
| **RFC section** | 6762 §6 |

When a query arrives with the TC (Truncation) bit set, the server holds it and
waits a random duration in `[tc_wait_min, tc_wait_max]`, drawn after the first
packet. Every further packet with the TC bit set that the sequence keeps starts
a fresh wait of the same kind after that packet, so the answer comes a pause of
that length after the last such packet, never earlier than the current
deadline and never later than `tc_wait_cap` after the first packet. The wait
collects continuation packets that carry the remaining questions and
known-answer records. A packet without the TC bit from the same source ends
the wait: its contents join the sequence and the sequence is answered at once
(unique records immediately, shared records after the 20-120 ms response
delay). The sequence is answered for the questions of its packets.

RFC 6762 §6 says responders SHOULD wait 400-500 ms, so it is
configurable. See [TC handling](rfc/tc-handling.md) for the behavior in full.

Risk of changing: Reducing `tc_wait_min` below 400 ms may cause the server to
respond before all continuation packets have arrived on slow or congested links,
resulting in unnecessary re-announcements. Increasing `tc_wait_max` beyond
500 ms lengthens responses and may affect UX in interactive discovery scenarios.
`tc_wait_max` must not exceed `tc_wait_cap` or one hour.

#### tc_wait_cap

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | 2000 ms |
| **RFC section** | none (a departure from 6762 §7.2) |

The bound on the total delay of a truncated-query sequence, measured from its
first packet. Extensions by continuation packets stop at `tc_wait_cap`, and a
sequence that outlasts it is answered with the packets it holds. RFC 6762 §7.2
sets no upper bound and accepts the risk of an indefinite delay; the cap
protects the server from a source that sends continuation packets without end
and is a departure, not an RFC requirement.

The default is a fixed 2000 ms, not derived from `tc_wait_max`. It must be
greater than or equal to `tc_wait_max`; a smaller value is rejected when the
object is constructed. Raising `tc_wait_max` above 2000 ms therefore requires
raising `tc_wait_cap` as well. `tc_wait_cap` must not exceed one hour, the limit
every interval, delay and wait shares.

Risk of changing: A lower cap shortens the longest time a truncated query can
hold back an answer, at the cost of answering with an incomplete known-answer
set when the sequence takes longer. A higher cap lets a source hold a sequence
open longer.

---

### Receive-side TTL filtering (responses only)

These two fields control a receive-side IP TTL check on **responses**. No RFC rule
requires it: RFC 6762 §11 has only the send-side SHOULD that responses carry IP
TTL 255. The check is hardening, and queries are never dropped for their TTL.

Queries are exempt so that legacy queriers are answered. A query whose source
port is not the configured multicast port (`socket_options::multicast_group.port`,
5353 by default) is a legacy query, and RFC 6762 §6.7 requires a unicast reply to
its source address and port. A query from port 0 is a legacy query too. Such
one-shot resolvers often send with the operating system's default multicast TTL,
commonly 1, and with default options a service server answers them.

#### receive_ttl_minimum

| | |
|---|---|
| **Type** | `uint32_t` |
| **Default** | `255` |
| **RFC section** | none (RFC 6762 §11 covers only the send-side TTL) |

Minimum IP TTL (or IPv6 hop limit) for accepted incoming mDNS responses.
Responses with a TTL below this value are silently discarded. A response
forwarded by a router has its TTL decremented below 255, so the default drops
forwarded responses.

Risk of changing: reducing below 255 accepts forwarded responses and makes
cross-segment spoofing easier. Plain mDNS responses are not authenticated; the
`mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay
window), used with `encrypt_options::accept_cleartext = false`, drops responses from hosts that do not hold the key;
it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the
[threat model](encrypt/threat-model.md)).

#### unknown_ttl_policy

| | |
|---|---|
| **Type** | `ttl_unknown_policy` |
| **Default** | `ttl_unknown_policy::accept` |

Disposition for responses where the IP TTL could not be extracted. Both
`default_socket` and `asio_socket` extract the TTL natively on Linux, macOS
(`recvmsg` ancillary data) and Windows (`WSARecvMsg`); extraction is
unavailable only on transports without an IP layer (e.g. custom policies,
the inproc bus) or when the platform call fails.

| Value | Behavior |
|-------|-----------|
| `ttl_unknown_policy::accept` | Responses without extractable TTL are accepted. Default. |
| `ttl_unknown_policy::reject` | Responses without extractable TTL are discarded. Not suitable on transports without TTL extraction support. Queries are still answered. |

See [recv_metadata](api/recv_metadata.md) and [Receive-Side TTL](rfc/receive-ttl.md)
for platform extraction capabilities.

---

### Unicast responses (RFC 6762 section 6)

#### qu_response_window

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `2s` |
| **RFC section** | RFC 6762 §6 |

The two seconds are the example RFC 6762 §6 gives ("e.g., sent within the last two
seconds"), not a fixed requirement. A response sent to a unicast address is accepted only if a record of its answer
section answers a question this peer sent with the unicast-response (QU) bit
within the window. Queriers and service discovery started with
`response_mode::unicast`, and service server probes, record their QU
questions; every other unicast response is silently ignored. A response whose
destination the platform does not report skips the rule and keeps only the
on-link source test.

Risk of changing: a longer window gives an on-link host more time to unicast
unsolicited answers; a shorter one drops late replies, including a defender's
reply to a probe. See [qu_response_window](api/options/qu_response_window_in_mdns_options.md).

---

### Combining options

```cpp
mdnspp::mdns_options opts{
    // A lower ceiling than the RFC's 60 minute cap, for a fast-changing environment
    .initial_interval = std::chrono::seconds{1},
    .max_interval     = std::chrono::seconds{30},

    // Single refresh attempt at 90%
    .ttl_refresh_thresholds = {0.90},

    // No jitter (test environment only)
    .refresh_jitter_pct = 0.0,
};
```

## See Also

- [RFC 6762 section 5.2](rfc/query-backoff.md) &mdash; query backoff specification
- [RFC 6762 sections 6 and 7.2](rfc/tc-handling.md) &mdash; TC handling specification
- [Service Monitor](service-monitor.md) &mdash; uses mdns_options for continuous discovery
- [Policies](policies.md) &mdash; how mdns_options fits into the constructor signature
