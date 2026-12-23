# Continuous Querying and Backoff

When a service monitor performs continuous querying it must not flood the
network with repeated queries at a fixed rate. RFC 6762 section 5.2 requires the
interval between the first two queries to be at least one second (MUST) and each
further interval to grow by at least a factor of two (MUST); the library's default
schedule is 1 s, then 2 s, 4 s, 8 s, and so on up to a 60-minute ceiling, which
section 5.2 allows as a cap (MAY). Additionally, records of active interest close to
expiry trigger TTL refresh queries once 80%, 85%, 90%, and 95% of the record lifetime has
elapsed, each offset by a small random jitter to desynchronize simultaneous
queriers. Section 5.2 recommends that strategy and the 2% variation (lowercase
"should plan", "should be added"); neither is a MUST.

**RFC Reference:** RFC 6762 section 5.2

## Example

Backoff and TTL refresh are automatic when using `service_monitor`. The default
`mdns_options` values meet the section 5.2 minimums:

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    // Backoff and TTL refresh happen automatically with default options
    mdnspp::monitor_options opts{
        .on_found = [](const mdnspp::resolved_service &svc)
        {
            std::cout << "found: " << svc.instance_name << std::endl;
        },
        .on_lost = [](const mdnspp::resolved_service &svc, mdnspp::loss_reason)
        {
            std::cout << "lost: " << svc.instance_name << std::endl;
        },
    };

    mdnspp::service_monitor monitor{ctx, std::move(opts)};
    monitor.watch("_http._tcp.local.");
    monitor.async_start();

    ctx.run();
}
```

To adjust the backoff schedule (advanced use):

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/mdns_options.h>

int main()
{
    mdnspp::context ctx;

    mdnspp::mdns_options mdns_opts{
        .initial_interval = std::chrono::seconds{2},  // start at 2 s (the RFC minimum is 1 s)
        .max_interval     = std::chrono::minutes{10}, // cap at 10 min (the RFC's cap is 60 min)
        .backoff_multiplier = 2.0,
    };

    mdnspp::service_monitor monitor{ctx, {}, {}, mdns_opts};
    monitor.watch("_http._tcp.local.");
    monitor.async_start();

    ctx.run();
}
```

See also: [examples/service_monitor/](../../examples/service_monitor/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Exponential backoff 1 s → 60 min | Configurable via `mdns_options` |
| Implemented | Per-watch scheduling | Each watched type carries its own deadline; one timer fires at the earliest deadline and only due watches are queried |
| Implemented | Randomized first-query delay (20–120 ms) | Per RFC 6762 section 5.2, drawn from `[response_delay_min, response_delay_max]` |
| Implemented | TTL refresh queries at 80/85/90/95% | The strategy section 5.2 recommends, with the recommended 2% random jitter per threshold |
| Implemented | PTR refresh queries for known instances | `discover` and `ttl_refresh` mode: the same thresholds and jitter as the SRV refresh, for the PTR records of the instances of watched types; no refresh in `observe` mode or for a type nobody watches (section 5.2) |
| Library choice | One PTR refresh query per type | Instances of a type that are due within a second share one query, none before half of its PTR's lifetime has passed; a refresh query waits until a second has passed since the previous PTR query of its type |
| Implemented | Configurable backoff parameters | `initial_interval`, `max_interval`, `backoff_multiplier` |
| Implemented | Client-side known-answer continuation (TC bit on queries) | Scheduled PTR queries, instance queries (TTL refresh, follow-ups, `query_service_instance()`) carry cached known answers, split across TC continuations when needed; see [tc-handling.md](tc-handling.md) |
| Implemented | Follow-up queries for missing records | `discover` and `ttl_refresh` mode: SRV and TXT of an instance a PTR names, A and AAAA of an SRV target without an address; first-query delay, then 1 s, 2 s and 4 s, at most four sends per question |
| Library choice | Follow-up send count and capacity | Four sends per question, 256 live questions (at most 64 of the 256 for one sender address) and 256 kept for when slots free; the spacing follows the section 5.2 intervals, the counts are not RFC values |

## In-Depth

### Backoff algorithm

The backoff state is maintained per watched service type in
`detail::query_backoff_state`. The function `detail::advance_backoff` computes
the next interval:

- **First call:** returns `opts.initial_interval` (default 1 s).
- **Subsequent calls:** multiplies the current interval by `opts.backoff_multiplier`
  (default 2.0) using floating-point arithmetic to avoid integer truncation at
  fractional multipliers (e.g., 1.5× of 1000 ms = 1500 ms, not 1000 ms).
- **Cap:** the result is clamped to `opts.max_interval` (default 1 hour, the cap
  section 5.2 allows with a MAY; a lower cap is a library choice). The product is
  compared with the cap before it is converted to milliseconds, so the backoff
  saturates at `max_interval` for every accepted multiplier, up to the largest
  finite `double`.

A multiplier below 2.0 or an `initial_interval` below one second is accepted and
departs from the section 5.2 MUSTs; validation rejects only a multiplier below
1.0.

The sequence with default options is: 1 s, 2 s, 4 s, 8 s, 16 s, 32 s, 64 s,
128 s, 256 s, 512 s, 1024 s, … 3600 s (60 min, then constant).

The monitor tracks a separate deadline per watched service type (and per TTL
refresh fire point) and arms a single timer for the earliest deadline. When
the timer fires, only the watches whose deadlines have actually passed are
advanced and queried — a refresh fire point or a second watched type never
triggers a premature query for an unrelated watch, preserving the section
5.2 minimum-one-second and doubling requirements per name. The first query
of each watch is additionally delayed by a random 20–120 ms interval (a section 5.2
SHOULD).

### TTL refresh scheduling

The monitor keeps one refresh schedule per tracked service instance, in the
`discover` and `ttl_refresh` modes. Every SRV record with a positive TTL that
arrives for the instance rebuilds it: `make_refresh_schedule` computes a set of
absolute time points from the SRV record's wire TTL and the thresholds in
`mdns_options::ttl_refresh_thresholds` (default: 0.80, 0.85, 0.90, 0.95, the
strategy section 5.2 recommends). An empty threshold list builds no schedule.

For each threshold `t`, the fire time is:

```
fire_time = inserted_at + wire_ttl * t + jitter
```

where `jitter` is uniform-random in `[0, wire_ttl * refresh_jitter_pct]`
(default 2% of the wire TTL, the variation section 5.2 recommends). Jitter
desynchronizes simultaneous queriers that monitor the same record on the same
network segment.

The thresholds must be strictly increasing (each peer rejects any other list
with `mdns_error::invalid_argument`), and fire points are consumed in list order.
Only jitter larger than the spacing of two thresholds can put a fire point before
its predecessor; such a point is sent at the same wakeup as that predecessor.

When a fire time is reached, the monitor sends one query for the instance's
SRV and TXT records and the A and AAAA records of its SRV target (never the
A and AAAA records of the instance name, which owns none), with the cached
records above `ka_suppression_fraction` of their TTL as known answers. A query
whose known answers exceed `max_query_payload` continues in truncated packets
(RFC 6762 section 7.2; see [tc-handling.md](tc-handling.md)), and the same
query serves `query_service_instance()`. If a fresh SRV record arrives before all
thresholds fire, the remaining refresh schedule is replaced by a new one
computed from the arrival time. A schedule whose fire points are all spent
sends nothing more until the next SRV record arrives. The fire points one wakeup has passed
go out as one query, and the refresh queries of an instance are at least a
second apart: a due point waits until a second has passed since the previous
refresh query of the instance, so an SRV TTL below about twenty seconds, whose
fire points lie closer together, sends fewer refresh queries. When an
instance becomes tracked while its SRV record is already cached, because `watch()`
adds its type, its PTR arrives after the SRV or `query_service_instance()` names
it, it gets a schedule computed from the time that SRV arrived: of the fire points
already passed only the last is kept, so an SRV close to its expiry is asked for
once at once, and an SRV that received a goodbye or that a cache flush superseded gets none. A type watched again
after `unwatch()` therefore keeps refreshing the SRV records of its instances.

#### PTR refresh

The PTR record is what keeps an instance listed, so it has a schedule of its
own, in the same modes. Every PTR record with a positive TTL that arrives for an
instance of a watched service type rebuilds the schedule of that instance:
`make_refresh_schedule` computes the fire points from the PTR's wire TTL with the
same thresholds and jitter as above, and a PTR that arrives before the last
point starts the process over from the new TTL, as section 5.2 describes. When
`watch()` adds a type whose PTR records are already cached, each of them gets a
schedule computed from the time it arrived; a fire point that has already passed
is due at once (or a second after the type's previous PTR query), so a PTR close to its expiry is still asked for, and a PTR that
received a goodbye gets none. The schedule ends when the instance's
PTR goodbye arrives, when the PTR leaves the cache or when the type is unwatched. An
instance that lost only its SRV record keeps it. A PTR whose fire points are all
spent and unanswered expires at 100% of its lifetime, and the instance is lost
(see [Loss follows the PTR](../api/monitor_options.md#loss-follows-the-ptr)).

Section 5.2 allows this maintenance only for records with a local client that has
an active interest in them. The monitor therefore builds a PTR schedule only for a
type that is watched, and never in `observe` mode or with an empty threshold list.

When a fire point is reached, the monitor sends one PTR query for the instance's
service type. Because one answer renews every PTR of the type, the instances of
a type that are due share the query: a type with a fire point due also takes the
fire points of its instances within the next second, but a point that is not yet
due is taken only once half of its record's lifetime has passed (the earliest
point section 5.2 recommends for a refresh). A refresh query is never sent
within a second of the previous PTR query of its type, whether that was a
refresh query, a reconfirmation query or, in `discover` mode, the discovery
query; a due refresh waits
until the second has passed, also when the type was unwatched and watched again
in between. The PTR queries of one type are therefore at least a second apart,
the spacing section 5.2 requires between the first two queries of a name, for
every TTL. A discovery or reconfirmation query due within that second waits for
it as well, without spending a query of its backoff. Grouping by type and the one-second window are library choices. The PTR records of the due instances are left out of
the known answers, since listing them would suppress the answer that renews them
(section 7.1); the other PTR records of the type above `ka_suppression_fraction` of
their TTL are listed as for any PTR query. The PTR schedules are bounded by the
cache: one per cached PTR record of a watched type.

### Follow-up queries

A responder may answer a PTR query without the SRV, TXT and address records of
the instance, and RFC 6763 section 12 requires a client to function without those records by asking
for them (MUST).
In `discover` and `ttl_refresh` mode the monitor keeps one question per missing
record: the SRV and the TXT of an instance a PTR record names, and the A and
AAAA of an SRV target without a cached address. A question is sent after the
first-query delay (a random time in `[response_delay_min, response_delay_max]`),
then 1 s, 2 s and 4 s later, so at about 0, 1, 3 and 7 seconds, and then given
up silently. The spacing is fixed and does not follow `initial_interval`; it
keeps the section 5.2 rule that the first two queries are at least a second apart
and the intervals at least double. Questions due at one moment share
multi-question packets (RFC 6762 section 5.3), each question once even when
several instances need it, and a question stops when its record is cached or
the instance ends. At most 256 questions are live (a library choice): a question
that used its four sends no longer counts but is not asked again while its
instance stays tracked, and questions that did not fit are kept, at most 256, and
asked as slots free. One sender address holds at most 64 of the 256 live
questions (a library choice). Every question of an instance is charged to the
sender whose packet first planned a question for it, until the instance holds
none, and the monitor's own questions (after `watch()`, after
`query_service_instance()` and when an eviction hold ends) are charged to one
local sender with the same share; a question planned after a cached record
expired is charged to the sender of that record unless the instance already
holds a question; a browse has no local sender, as every
question comes from an admitted packet. So one responder with many unanswered
PTR-only instances cannot take every slot; its further questions wait for its
own to be spent, and promotion of kept questions stays within the share. When
the 256 kept questions are full, a question of a lightly loaded sender takes the
place of the youngest kept question of the sender holding the most. RFC 6762
section 5.2 sets only the spacing of the questions, so none of these counts or
shares is an RFC value. `observe` mode sends none. `query_service_instance()` of a name no PTR names is followed up in the
same way; if its questions give up with no SRV record cached, the monitor stops
tracking the name.

An instance tracked without a PTR whose SRV record expires is reconfirmed by SRV
queries at 0, 1, 3 and 7 seconds with a ten-second deadline. RFC 6762 section 10.4
asks for two or more queries (MUST) and a flush after ten seconds without a
response (SHOULD); the SRV expiry as the trigger and the 0, 1, 3 and 7 second
schedule are library choices. The follow-up questions do not ask the same SRV
question meanwhile. `async_browse` paces its follow-ups the same way (see
[service_discovery](../api/service_discovery.md#async_browse)). The monitor does
not suppress a question because another host just asked it: RFC 6762 section 7.3
says a host SHOULD treat its own query as sent in that case, so not applying it is
a library choice.

### Implementation references

- `mdnspp/detail/query_backoff.h` — `query_backoff_state`, `advance_backoff`
- `mdnspp/mdns_options.h` — all tunables with RFC-sourced defaults and risk notes

## See Also

- [mdns-options](../mdns-options.md) — full `mdns_options` struct reference
- [service_monitor API](../api/service_monitor.md)
- [Traffic Reduction](traffic-reduction.md) — response delay and duplicate question suppression
