# Service Monitor

`service_monitor` continuously tracks services on the network. Unlike
`service_discovery`, which queries once and returns a list of records after a
silence timeout, `service_monitor` runs indefinitely: it fires callbacks when
services appear, change, or disappear, and maintains a live snapshot of all
currently-resolved services.

The monitor handles exponential backoff querying (RFC 6762 section 5.2), TTL
refresh, and loss detection (PTR goodbye, PTR expiry and reconfirm of a
vanished SRV record) automatically. No polling or manual re-querying is
required.

## Primer

### Quick start

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/monitor_options.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::monitor_options opts{
        .on_found = [](const mdnspp::resolved_service &svc) {
            std::cout << "found: " << svc.instance_name << " @ "
                      << svc.hostname << ":" << svc.port << "\n";
        },
        .on_lost = [](const mdnspp::resolved_service &svc,
                      mdnspp::loss_reason reason) {
            std::cout << "lost: " << svc.instance_name << "\n";
        },
    };

    mdnspp::service_monitor mon{ctx, std::move(opts)};

    mon.watch("_http._tcp.local.");
    mon.async_start();

    ctx.run(); // runs until ctx.stop() is called
}
```

`monitor_options` callbacks are move-only (`mdnspp::move_only_function` internally),
so use `std::move(opts)` when passing to the constructor &mdash; do not copy.

### Lifecycle callbacks

`on_found` fires once per newly-discovered service instance, but only after
the complete minimum record set has been collected: PTR + SRV + at least one
A or AAAA address record. Partial records accumulate silently; the callback
always delivers a fully usable `resolved_service`.

`on_updated` fires when an already-resolved service changes: a new address was
added, an existing address was removed, TXT entries changed, or the hostname
or port changed. It receives the updated `resolved_service`, an `update_event`
discriminator (`added` or `removed`), and the `dns_type` of the changed record.
When an SRV record vanishes while the PTR stays, that is an
`on_updated(removed, type)` for every record type the instance had, not a
loss; when it returns, `on_updated(added, type)` for every record type it has,
not a second `on_found`. Within one change every
`removed` event comes before any `added` event, each group in SRV, TXT, A,
AAAA order. A `removed` event of any record type carries the superseded
state and an `added` event the new state; a changed TXT record is reported as
`removed`, then `added`.

`on_lost` fires when the instance's PTR record leaves the cache (it expired
or its goodbye ran out), when a reconfirm of a vanished SRV record goes
unanswered, or on `unwatch()`. It delivers the last-known `resolved_service`
and a `loss_reason` explaining why. An instance that only
`query_service_instance()` tracks, with no PTR record, is lost through its SRV
record instead (see [Explicit query functions](#explicit-query-functions)).

### Difference from service_discovery

| | `service_discovery` | `service_monitor` |
|---|---|---|
| Runs until | Silence timeout | `stop()` |
| Callbacks | Single completion handler | Per-event on_found / on_updated / on_lost |
| Live snapshot | No | `services()` |
| Query scheduling | Single burst | Continuous backoff + TTL refresh |
| Use case | Enumerate once | Continuously track |

## In-Depth

### Monitor modes

The `mode` field in `monitor_options` controls how the monitor issues queries.

| Mode | Queries sent | Use case |
|------|-------------|----------|
| `discover` (default) | Exponential backoff PTR queries + TTL refresh queries (PTR, SRV, TXT, address) + reconfirm + follow-up queries | Continuous querying as in RFC 6762 section 5.2 |
| `ttl_refresh` | TTL refresh queries (PTR of watched types, SRV, TXT, address) + reconfirm + follow-up queries (no initial burst) | Keep known services alive; do not actively hunt for new ones |
| `observe` | None | Passive listener; rely entirely on overheard multicast traffic |

In `observe` mode nothing is sent automatically; `query_service_type()` and
`query_service_instance()` are the only ways to send a query.

```cpp
mdnspp::monitor_options opts{
    .mode = mdnspp::monitor_mode::observe,
    .on_found = [](const mdnspp::resolved_service &svc) { ... },
};
```

### watch() and unwatch()

`watch(service_type)` registers interest in a service type and derives its
instances from the cache at once: every complete instance already cached fires
`on_found` without a new packet.

```cpp
mon.watch("_http._tcp.local.");
mon.watch("_ssh._tcp.local.");
```

`unwatch(service_type)` deregisters a service type. All currently-tracked
services of that type are immediately reported as lost via `on_lost` with
`loss_reason::unwatched`, and the type's backoff, refresh, eviction-hold and
reconfirm state is dropped. Cached records are not purged; they expire as
usual.

```cpp
mon.unwatch("_http._tcp.local.");
// on_lost fires for every live _http._tcp service with loss_reason::unwatched
```

Re-watching a previously unwatched type starts fresh: the backoff resets and
its cached complete instances fire `on_found` again.

A service type that is not a valid DNS name, the empty name and the root name
are rejected before anything is posted: the throwing overloads throw
`std::system_error` carrying `mdns_error::invalid_name`, and the
`std::error_code &` overloads set it. `query_service_type()` and
`query_service_instance()` validate the same way, and
`query_service_instance()` also needs a name with at least two labels.

Both `watch()` and `unwatch()` are thread-safe. They post their work to the
executor thread via `P::post()` with a weak-ptr guard &mdash; safe to call from any
thread, including before `async_start()`.

### services() snapshot

`services()` returns a `std::vector<resolved_service>` representing all
currently-live services. The snapshot is updated atomically on every state
change (service found, updated, or lost).

```cpp
auto live = mon.services();
for (const auto &svc : live)
{
    std::cout << svc.instance_name << " TTL remaining: "
              << svc.ttl_remaining.count() / 1'000'000'000 << "s\n";
}
```

Each `resolved_service` in the snapshot has `wire_ttl` (the original TTL from
the wire) and `ttl_remaining` (the SRV record's remaining lifetime) populated.
The snapshot is replaced when an instance appears, disappears or its listed
state changes (host name, port, priority, weight, wire TTL, TXT entries,
addresses), and also when an instance that is not listed ends or its SRV names a
new target, which republishes the same content once. A re-announcement that
changes none of these, of a listed instance or of one that is not listed,
publishes nothing and fires no event. This is a library choice: republishing on
every re-announcement would copy every listed service per packet.
`ttl_remaining` is the SRV's remaining lifetime when the monitor last derived the
instance (a record of it arrived or expired) before the snapshot was last
replaced. A re-announcement that changes nothing listed refreshes the stored
value without replacing the snapshot, so the next replacement, whatever instance
causes it, carries the newer value. The value is therefore not as of the call and
can be newer than the instance's last listed change; an instance that is not
listed keeps the state it was last listed with.

The snapshot is safe to read from any thread without holding any lock &mdash; it
uses a mutex-guarded `shared_ptr` swap internally. It is updated before the
callbacks of a change run, so a callback that calls `services()` sees the
state its event describes. An instance is listed only while it has an SRV
record and at least one address record of that SRV's target; when its SRV or
its last address is gone, or its SRV names a target without an address, it is
not listed until it is complete again.

### State derived from the cache

The monitor keeps no list of instances of its own. Its `record_cache` holds the
records, and each service is derived from the cache again at every event: an
instance exists while its PTR is cached (or, for an instance that only
`query_service_instance()` tracks, while its SRV is), is published once it also
has an SRV record and at least one address of the SRV's target, stays listed
while both remain, and its fields come from the cached records. That is
why a cache-flush replacement is visible at once (an SRV, TXT or address
record that supersedes older ones replaces them as soon as the packet is
processed, reported as `removed` then `added`), why the records of one packet
give the same result in any order (across packets the monitor follows arrival time), and why a flush, a replacement or an
eviction never reports a false loss. When several SRV records are cached for
one instance, the lowest priority wins, then the highest weight, then the
lowest target, then the lowest port (a deterministic library choice; RFC 6763
section 5 selects among equal priorities randomly in proportion to weight); the
service reports that SRV record's `priority` and `weight`, and the addresses of its
target only. One TXT record
is used whole, never merged with another. `aggregate()` and `async_browse` use
the same rules and treat the records they collect as one snapshot, in which a goodbye wins wherever it sits and the
order of the records does not matter (see
[DNS-SD resolution](rfc/dns-sd.md#resolution-sections-42-and-5)).

An address record updates the instances whose SRV targets its host only when the
host's address set changes: an address that is new, one that supersedes the
host's others through the cache-flush bit, or one that expires. A repeated
address record, such as the re-announcement of a cached address, derives nothing
again, republishes nothing and leaves `ttl_remaining` of the instances on that
host as it was. This is the library's behavior, not a rule of the RFC.

### Visibility

An instance is listed in `services()` and reported by `on_found` only while it
is complete: an SRV record and at least one address record of that SRV's target.
Records may arrive in any order (a goodbye is the exception, see
[Cached records](#cached-records)); the instance is listed when the last of them
arrives. An instance that stops being complete (its SRV record leaves, its last
address expires, or its SRV now names a target without an address) fires
`on_updated(removed, type)` for every record type it had, carrying the last
listed state, and leaves `services()`. While it is hidden, changes to its
records are not reported. When it is complete again it returns with
`on_updated(added, type)` for every record type it has, carrying the new state,
never a second `on_found`; the removed and added sets of an unchanged instance
are the same. An instance that is hidden and still incomplete fires nothing. See
[monitor_options](api/monitor_options.md#visibility).

### Expiry sweep and reconfirm

Expired records are removed by a sweep that runs at least once a second, so a
loss or an SRV removal is reported at most about a second after the record's
deadline. A responder that disappears without a goodbye keeps its PTR cached
for the PTR's whole TTL, so in `ttl_refresh` and `discover` mode the monitor
reconfirms (RFC 6762 section 10.4 asks for two or more queries and a flush after ten
seconds without a response; starting when an SRV record expires and the schedule are
library choices): when the SRV record of a published
instance expires by TTL while its PTR is still cached, PTR queries go out when
the sweep notices the expiry and one, three and seven seconds later, and the instance is lost with
`loss_reason::timeout` ten seconds after the start unless a PTR answer, a
returning SRV record, the PTR leaving or `unwatch()` ends it. The disputed PTR
is not listed as a known answer. A reconfirm query is a PTR query of its type, so
it keeps the one-second floor of the PTR refresh: it waits until a second has
passed since the type's previous PTR query, and a refresh or discovery query
waits a second after it (see [PTR refresh](rfc/query-backoff.md#ptr-refresh)). An instance no PTR names, tracked through
`query_service_instance()`, is reconfirmed by SRV queries for its instance name
the same way when its SRV record expires, and is lost with `timeout` after ten
seconds without an SRV answer. `observe` mode sends no automatic queries, so it never
reconfirms and waits for the PTR's expiry or goodbye. See
[service_monitor](api/service_monitor.md#expiry-and-reconfirm).

### Cache bound

The monitor's cache is bounded (`cache_options::max_entries` 4096 and
`max_entries_per_origin` 1024 by default). A third cap,
`max_entries_per_rrset` (32 by default, a library choice), bounds the records of
one name, type and class, such as the addresses of one host or the TXT variants
of one instance, so a derivation reads at most that many of them. A PTR set is
exempt: RFC 6762 section 10.2 says "The cache-flush bit MUST NOT ever be set in
any shared resource record.", a PTR is shared, and the PTR set of a service type
holds one record per instance on the link, so only the other two caps bound it
(see [max_entries_per_rrset](api/options/max_entries_per_rrset_in_cache_options.md)).
When the cache is full, the records of
published instances are evicted last, and an eviction becomes no event by itself:
the instance stays listed with its last-known state until the evicted record is
announced again, the PTR of its own service type leaves the cache, a goodbye
arrives for that PTR while it is evicted (an immediate `goodbye` loss; a PTR of
another owner, such as a subtype, does not end the hold), or the first sweep after the latest
deadline of the evicted records. A missing SRV record is then reconfirmed in
`ttl_refresh` and `discover` mode. A replacement with other data and a goodbye
for an evicted SRV, TXT or address record wait for the deadline; see
[service_monitor](api/service_monitor.md#cache-bound).

### Query scheduling

In `discover` mode the first PTR query for each watched type waits a random
delay drawn from [`mdns_options::response_delay_min`, `response_delay_max`]
(20 to 120 ms by default). The monitor then re-queries on an exponentially
increasing schedule per RFC 6762 section 5.2, which requires at least one second
between the first two queries and an increase by at least a factor of two (both
MUST):

- First re-query at `mdns_options::initial_interval` (default 1 s)
- Each subsequent interval doubles (multiplier 2.0) until capped at
  `mdns_options::max_interval` (default 1 hour, the cap the section allows with a MAY)

In `discover` and `ttl_refresh` modes, each newly-resolved service's SRV
record TTL is tracked. Refresh queries are sent at 80%, 85%, 90%, and 95% of
the wire TTL to prevent expiry (the strategy RFC 6762 section 5.2 recommends); each one asks for the SRV and TXT of the
instance and the A and AAAA of its SRV target, with the cached records above
half their TTL as known answers. An instance tracked through
`query_service_instance()` without a PTR is refreshed the same way. The PTR
record of each instance of a watched type has a schedule of its own, built from
the PTR's wire TTL: the monitor asks for the service type at the same
thresholds, one query for all instances that are due, with their PTR records
left out of the known answers, so a service that answers is never reported lost
because its PTR record ran out. A type that is not watched is never asked for,
and `observe` mode sends nothing. Thresholds and jitter are controlled by
`mdns_options::ttl_refresh_thresholds` and `mdns_options::refresh_jitter_pct`.

See [mDNS Options](mdns-options.md) for tuning details.

### Follow-up queries

A responder may leave out the records that complete an instance, and RFC 6763
section 12 requires a client to function without them by asking for what it needs (see
[DNS-SD resolution](rfc/dns-sd.md#clients-work-without-additional-records-section-12)).
In `discover` and `ttl_refresh` mode the monitor does so after each response:
the SRV record of an instance a watched type's PTR names but that has none, its
TXT record when it has none (also for an otherwise complete instance), and the
A and AAAA records of an SRV target without a cached address, never of the
instance name. The first question goes out after the first-query delay, the next
ones 1 s, 2 s and 4 s later, each question at most four times; due questions
share packets and carry known answers, and at most 256 questions are pending, of
which one sender address holds at most 64, so one responder with many unanswered
PTR-only instances cannot take every slot and another sender's instance is asked
at its first due point (the send count, the cap and the share are library
choices, not RFC values). The questions the monitor plans on its own (after
`watch()`, after `query_service_instance()` and when an eviction hold ends) are
charged to one local sender with the same share as any sender address, and an
instance's questions stay charged to the sender whose packet first planned a
question for it. A question planned after a cached record expired is charged to the
sender of that record, unless the instance already holds a question. A
question that nobody answers is given up silently. `observe` mode sends no
follow-up queries. The details and the pacing are in
[service_monitor](api/service_monitor.md#follow-up-queries) and
[Continuous Querying and Backoff](rfc/query-backoff.md#follow-up-queries).

### Explicit query functions

Two methods bypass backoff entirely and send queries immediately:

`query_service_type(service_type)` sends a PTR query for the given type.
Available in all modes; in `discover` mode it supplements automatic queries.

`query_service_instance(instance_name)` resolves a specific instance without a
PTR: it sends one query asking for its SRV and TXT and, once an SRV is cached,
the A and AAAA of the SRV target, with known answers, in every mode. The
instance is tracked under the type taken from its name, listed once its SRV and
an address of its target are cached, and followed up in `discover` and
`ttl_refresh` mode like a browsed one. `unwatch` of its type ends the tracking.

Until a PTR record names such an instance, its SRV record stands in for the PTR:
an SRV goodbye ends it with `goodbye`, and an expired SRV record is reconfirmed
by SRV queries for ten seconds in `discover` and `ttl_refresh` mode before
`on_lost(timeout)` (`observe` mode loses it at once). If its follow-up questions
go unanswered with no SRV record cached, the monitor stops tracking it silently:
no event and no error, and a later answer for that name is not reported; call
`query_service_instance()` again to track the name anew.

Both are thread-safe (post to executor thread).

```cpp
// Force an immediate re-query for a known type
mon.query_service_type("_http._tcp.local.");

// Force an immediate refresh for a known instance
mon.query_service_instance("MyServer._http._tcp.local.");
```

### Cached records

Every answer and additional record of every response is cached within the cache
bound, whatever its type or name; the Authority section and query packets are
left out. Only watched service types produce events and queries, so an SRV, TXT
or address record that arrives before its PTR, or a record of an unwatched type,
fires nothing until a PTR of a watched type completes the instance. Within one
packet a goodbye wins over its own record in any order; across packets the monitor follows arrival time, so a record
that arrives after its goodbye lists the instance again. Unrelated traffic is
evicted before the records of published instances.

### loss_reason enum

| Value | Meaning |
|-------|---------|
| `timeout` | The PTR record's TTL expired without a refresh, or the reconfirm after an SRV expiry went unanswered; service presumed gone. For an instance that no PTR names (tracked through `query_service_instance()`), its SRV record expired |
| `goodbye` | A goodbye packet (TTL 0) for the PTR record was received; the PTR's one-second grace passed. A goodbye for the SRV alone is an `on_updated`, not a loss, except for an instance that no PTR names, which it ends |
| `unwatched` | `unwatch()` was called for the service type |

### update_event enum

| Value | Meaning |
|-------|---------|
| `added` | A record was added or an existing field changed (new address, TXT change, a returning SRV record, etc.) |
| `removed` | A record was removed while the instance is still published (address expired, SRV record vanished while the PTR stays) |

## See Also

- [examples/service_monitor/](../examples/service_monitor/) &mdash; runnable examples
- [API reference: service_monitor](api/service_monitor.md) &mdash; full type documentation
- [mDNS Options](mdns-options.md) &mdash; tuning query backoff and TTL refresh
- [Custom Policies](custom-policies.md) &mdash; swap the executor or I/O backend
