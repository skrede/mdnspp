# monitor_options

Configuration struct for `service_monitor` lifecycle callbacks and monitoring mode.

## Header

```cpp
#include <mdnspp/monitor_options.h>
```

## Fields

```cpp
struct monitor_options {
    move_only_function<void(const resolved_service &)>                         on_found{};
    move_only_function<void(const resolved_service &, update_event, dns_type)> on_updated{};
    move_only_function<void(const resolved_service &, loss_reason)>            on_lost{};
    error_handler                                                              on_error{};
    monitor_mode                                                               mode{monitor_mode::discover};
};
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `on_found` | `move_only_function<void(const resolved_service &)>` | `{}` | Fires once per fully-resolved service instance (PTR + SRV + at least one address record). Partial records are accumulated silently; the callback always receives a usable `resolved_service`. It does not fire again for an instance whose SRV left and returned while its PTR stayed (that is `on_updated`); it fires again after `on_lost` once the instance resolves anew. An instance named by `query_service_instance()` needs no PTR: its SRV and an address of its target are enough. |
| `on_updated` | `move_only_function<void(const resolved_service &, update_event, dns_type)>` | `{}` | Fires when a record change alters an already-published service, including an SRV that leaves (`removed`, `dns_type::srv`) and returns (`added`, `dns_type::srv`) while the PTR stays. Delivers the service state (the superseded state for `removed`, the new state for `added`), the direction of change (`update_event`), and the record type that changed (`dns_type`). Does not fire on TTL refreshes with identical rdata. See [Event contract](#event-contract) for order and payload. |
| `on_lost` | `move_only_function<void(const resolved_service &, loss_reason)>` | `{}` | Fires once per PTR lifetime when the instance's PTR record leaves the cache (it expired, or its goodbye ran out) or when its type is unwatched. A vanished SRV, TXT or address record never fires it, except for an instance that no PTR names (see [An instance no PTR names](#an-instance-no-ptr-names)). Delivers the last-known `resolved_service` and the reason for loss. |
| `on_error` | `error_handler` (`move_only_function<void(std::error_code, std::string_view)>`) | `{}` | Optional handler invoked on fire-and-forget send failures (context `"query send"`). A fatal receive error is not reported here; it completes the `async_start` handler. |
| `mode` | `monitor_mode` | `monitor_mode::discover` | Controls whether and how the monitor issues automatic mDNS queries. |

Any monitor callback may destroy the monitor, for example through `nic_group::stop()`: `on_found`, `on_updated`, `on_lost` and `on_error` here, and `on_expired`, `on_evicted` and `on_cache_flush` of the monitor's [cache_options](cache_options.md). The monitor reads none of its state after such a callback returns: the rest of that event batch is not delivered, the rest of the packet being cached is not cached, and no further packet of that send goes out.

**Note:** `monitor_options` is a move-only struct (the function fields are non-copyable). Use `std::move` when passing a named variable to the `service_monitor` constructor.

Use C++20 designated initializers for readability:

```cpp
mdnspp::monitor_options opts{
    .mode     = mdnspp::monitor_mode::observe,
    .on_found = [](const auto &svc) { /* ... */ },
};
```

## Enums

### monitor_mode

```cpp
enum class monitor_mode {
    observe,
    ttl_refresh,
    discover,
};
```

Controls the query scheduling strategy used by `service_monitor`.

| Value | Description |
|-------|-------------|
| `observe` | Passive only. Nothing is transmitted: no discovery queries, no refresh queries, no reconfirm queries and no follow-up queries. Records are accumulated solely from overheard multicast traffic and expire naturally at TTL, so `on_lost` waits for the PTR record's expiry or goodbye. `query_service_type()` and `query_service_instance()` still send their queries in this mode. |
| `ttl_refresh` | No discovery queries, but the records of known instances are renewed before they expire, at 80/85/90/95% of their wire TTL (configurable via `mdns_options::ttl_refresh_thresholds`): a PTR query for the service type renews the PTR records of the watched type's instances, and an instance query renews the SRV, TXT and address records. A type that is not watched is never asked for; a new service that answers a renewal query is found like any other. Reconfirms an instance whose SRV record expired (see [Reconfirm](#reconfirm)) and asks for the SRV, TXT and address records an instance is missing (see [Follow-up queries](service_monitor.md#follow-up-queries)). Records expire if the remote stops responding. |
| `discover` | Full RFC 6762 §5.2 continuous discovery (default). Per-type PTR queries with exponential backoff plus the same renewal of known instances as `ttl_refresh` (PTR, SRV, TXT and address records), and the same reconfirm and follow-up queries. Explicit query functions layer additional manual queries on top of automatic scheduling. |

### update_event

```cpp
enum class update_event {
    added,
    removed,
};
```

Discriminator for `on_updated` callbacks. Indicates the direction of change for a record that altered a resolved service.

| Value | Description |
|-------|-------------|
| `added` | A record was added or replaced by a changed one (e.g., new address, new TXT record, new port), or the SRV record of an instance whose PTR stayed returned. |
| `removed` | A record was removed or replaced without the instance being lost (e.g., an address was lost or replaced while the SRV record is still alive, a TXT record changed, or the SRV record left while the PTR stayed). |

### loss_reason

```cpp
enum class loss_reason {
    timeout,
    goodbye,
    unwatched,
};
```

Reason code delivered to `on_lost` callbacks.

| Value | Description |
|-------|-------------|
| `timeout` | The PTR record's TTL expired without a refresh, or the reconfirm that followed an SRV expiry went unanswered for ten seconds. The service is presumed gone. |
| `goodbye` | A goodbye packet (TTL 0) was received for the instance's PTR record. When the `cache_options::goodbye_grace` period (1 s by default, RFC 6762 §10.1) has passed and the sweep removes the PTR, the service is lost. A goodbye for the SRV record alone is not a loss; it is an `on_updated` with `update_event::removed` for `dns_type::srv`. |
| `unwatched` | The user called `unwatch()` for the service type. All published services of that type are reported as lost with this reason. Their cached records are not purged; they expire as usual. |

## Event contract

### Loss follows the PTR

An instance that a PTR names is lost when its PTR record leaves the cache, and only then (an instance no PTR names follows [its SRV record](#an-instance-no-ptr-names)). `on_lost` fires once per PTR lifetime, with `goodbye` when the PTR expired after a goodbye, `timeout` when it expired by TTL or when a reconfirm went unanswered, and `unwatched` from `unwatch()`. An SRV, TXT or address record that expires, receives a goodbye or is replaced never fires `on_lost`.

The PTR record is a shared record: any number of responders may publish a PTR under one service type, and a goodbye is how one of them withdraws it. RFC 6762 §8.4 separates that from unique records:

> In the case of shared records, a host MUST send a "goodbye" announcement with RR TTL zero (see Section 10.1, "Goodbye Packets") for the old rdata, to cause it to be deleted from peer caches, before announcing the new rdata.  In the case of unique records, a host SHOULD omit the "goodbye" announcement, since the cache-flush bit on the newly announced records will cause old rdata to be flushed from peer caches anyway.

A host that follows the SHOULD announces the new SRV, TXT or address records with the cache-flush bit and sends no goodbye. The monitor reads that as a change of the instance, not as its loss; that reading is a library choice. The bit is never valid on a shared record (RFC 6762 §10.2):

> The cache-flush bit MUST NOT ever be set in any shared resource record.  To do so would cause all the other shared versions of this resource record with different rdata from different responders to be immediately deleted from all the caches on the network.

The cache ignores the bit on a PTR record, so a cache-flush announcement can never end an instance. That guard is a library choice against a sender that breaks the rule above.

A PTR record that nobody renewed would end every instance at its TTL, so in `discover` and `ttl_refresh` mode the monitor renews it: for each instance of a watched type it asks for the service type again at each of the `mdns_options::ttl_refresh_thresholds` points of the PTR's wire TTL (RFC 6762 §5.2), with the PTR of the instance left out of the known answers. A responder that answers keeps its instance listed with no event, whatever the TTLs of its PTR and SRV records. A PTR that arrives starts the schedule over, and a PTR that was cached before its type was watched is renewed on the schedule of its original arrival; a goodbye, the PTR leaving the cache and `unwatch()` end it, and an instance that lost only its SRV record keeps it. A responder that stays silent is lost when its PTR expires, or ten seconds after its SRV record expired, whichever comes first. `observe` mode sends no renewal query.

### An instance no PTR names

An instance tracked through `query_service_instance()` is refreshed in `discover` and `ttl_refresh` mode like one a PTR names: the instance query goes out at each `mdns_options::ttl_refresh_thresholds` point of its SRV record's TTL, and an answered refresh keeps the instance listed with no event at the SRV's old expiry. It is lost by its SRV record while no PTR names it: `on_lost(goodbye)` when the SRV record received a goodbye and the grace period ran out, `on_lost(timeout)` when it expired by TTL. In `observe` mode the expiry is reported at once. In `discover` and `ttl_refresh` mode an SRV expiry is first reconfirmed (see [Reconfirm](#reconfirm)): `on_updated(removed, type)` reports it for every record type the instance had, SRV queries for the instance name go out, and `on_lost(timeout)` follows ten seconds later when no SRV record answered. Once a PTR names the instance the rules of [Loss follows the PTR](#loss-follows-the-ptr) apply unchanged: `on_found` does not fire a second time, and the PTR's goodbye or expiry ends the instance even while its SRV record is cached. `on_found` and `on_lost` stay paired. An instance that was never listed is not reported lost. When its follow-up questions give up with no SRV record cached, the monitor stops tracking it without an event, and a later answer for that name is not reported; an instance that has an SRV record but no address, or that a PTR names, stays tracked and completes on a later answer (see [Follow-up queries](service_monitor.md#follow-up-queries)).

### Visibility

An instance is listed only while it is complete: its PTR record is cached, it has an SRV record, and at least one address record of that SRV's target is cached. `on_found` fires when an instance first becomes complete and guarantees an address.

- When a listed instance stops being complete, `on_updated(last_known, update_event::removed, type)` fires with the last listed state for every record type the instance had, in SRV, TXT, A, AAAA order (TXT only when it had entries, A and AAAA only when it had an address of that family), and the instance leaves `services()`. This holds when its SRV record left (it expired, or its goodbye ran out) while the PTR stays, when no address record of its target is cached any more (the last address expired), and when its SRV now names a target without an address.
- A hidden instance is withheld: an SRV that returns, or a retarget to a host without an address, lists nothing and fires nothing, and neither does any other change while the instance stays incomplete. It is not listed until an address of its target is cached.
- When the instance is complete again, `on_updated(state, update_event::added, type)` fires with the new state for every record type the instance now has, in the same order, and the instance is listed again. `on_found` does not fire a second time.

Hiding and returning are a symmetric pair: for an instance whose records did not change in between, the `added` set of the return equals the `removed` set of the hide, so a consumer that follows the per-type events never keeps a removed type that is not added back. That pairing is a library choice; RFC 6763 defines no events.

A retarget replaces the addresses: only the addresses of the new target are listed, and the address records of the old target are no longer kept against eviction.

### Order and payload

- Within one change, every `removed` event is reported before any `added` event, each group in SRV, TXT, A, AAAA order. A changed SRV target, port, priority or weight is `removed` for the old SRV, then `added` for the new one, so a priority or weight change alone is reported as an SRV change.
- The service passed to a `removed` event of any record type is the superseded state, the one before the change; the service passed to an `added` event is the new state. TTL fields never count as a change.
- A TXT record is one unit. When the TXT entries change and the instance had entries before and has entries after, the change is `removed` for the old TXT record, then `added` for the new one. A TXT record that appears is only `added`; one that disappears is only `removed`. The entry lists are compared exactly, so a changed value, a gained or dropped key, or a different entry order is a change.
- When one response or one expiry sweep changes several instances, their events are reported instance by instance in instance-name order (ASCII case-insensitive), each instance's events in the order above.
- `services()` is updated before the first callback of a change runs, so a callback that calls `services()` sees the state its event describes. Inside `on_lost` the lost instance is already absent.

### Replacement and packet order

A cache-flush announcement hides the records it supersedes at once. When another origin announces an SRV, TXT or address record that replaces older records of the same name and type, the older records are no longer used the moment the packet is processed, although the cache keeps them for one more second (RFC 6762 §10.2). The change is reported as `removed` then `added` right away, not a second later. A superseded record that is received again within that second counts again beside its replacement, and any resulting change is reported. When several SRV records are cached for one instance, the one with the lowest priority is used, then the highest weight, then the lowest target, then the lowest port. This deterministic choice is a library choice: RFC 6763 §5 has a client select among servers of equal priority at random in proportion to their weights.

The records of one response are applied together: every record with a positive TTL first, then the goodbyes, so a goodbye wins over its own record whatever their order in the packet. One set of events is reported per response, and the events of several instances changed in one response come in instance-name order. The state and the events do not depend on the order of the records inside the packet.

### Expiry sweep

Expired records are removed by a sweep that runs at least once a second, so a loss or an SRV removal is reported at most about one second after the record's deadline. See [service_monitor](service_monitor.md#expiry-and-reconfirm).

### Reconfirm

RFC 6762 §10.4 describes the reconfirm:

> When the cache receives this hint that it should reconfirm some record, it MUST issue two or more queries for the resource record in dispute.  If no response is received within ten seconds, then, even though its TTL may indicate that it is not yet due to expire, that record SHOULD be promptly flushed from the cache.

In `ttl_refresh` and `discover` mode, an SRV record that expires by TTL while the PTR stays starts a reconfirm of that instance: PTR queries for its service type go out when the sweep notices the expiry and one, three and seven seconds later, and the instance is lost with `timeout` after ten seconds without an answer. Taking the SRV expiry as the hint to reconfirm and the schedule of the queries are library choices within that rule. A PTR answer with a TTL above zero, a returning SRV record, the PTR leaving or `unwatch()` ends the reconfirm. An SRV goodbye does not start one. An instance that no PTR names (see [An instance no PTR names](#an-instance-no-ptr-names)) is reconfirmed the same way by SRV queries for its instance name when its SRV record expires by TTL; an SRV answer lists it again with `on_updated(added, type)` for every record type it has and ten seconds without one lose it with `timeout`. `observe` mode transmits nothing, so it never reconfirms. See [service_monitor](service_monitor.md#expiry-and-reconfirm).

## Usage Example

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

mdnspp::monitor_options make_opts()
{
    return mdnspp::monitor_options{
        .on_found = [](const mdnspp::resolved_service &svc)
        {
            std::cout << "found: " << svc.instance_name << std::endl;
        },
        .on_lost = [](const mdnspp::resolved_service &svc, mdnspp::loss_reason reason)
        {
            std::cout << "lost: " << svc.instance_name
                      << (reason == mdnspp::loss_reason::goodbye ? " (goodbye)" : " (timeout)")
                      << std::endl;
        },
        .mode = mdnspp::monitor_mode::discover,
    };
}
```

## See Also

- [service_monitor](service_monitor.md) -- the monitor that consumes these options
- [service-monitor](../service-monitor.md) -- conceptual guide: monitoring modes and loss detection
- [mdns_options](mdns_options.md) -- query backoff and TTL refresh tunables
