# service_monitor

Continuously tracks mDNS services with automatic discovery, TTL refresh, and loss detection.

## Header and Alias

| Form | Header |
|------|--------|
| `basic_service_monitor<P, Clock>` | `#include <mdnspp/basic_service_monitor.h>` |
| `mdnspp::service_monitor` (default_policy alias) | `#include <mdnspp/defaults.h>` |

```cpp
// Template form
template <policy_like P, typename Clock = /* P::clock_type, else std::chrono::steady_clock */>
class basic_service_monitor;

// default_policy alias (from defaults.h)
using service_monitor = basic_service_monitor<default_policy>;
```

## Template Parameters

| Parameter | Constraint | Description |
|-----------|------------|-------------|
| `P` | satisfies `policy_like` | Provides `executor_type`, `socket_type`, and `timer_type`. See [policies](../policies.md). |
| `Clock` | `std::chrono::is_clock_v<Clock>` | Clock used for TTL expiry and query and refresh scheduling. Default: the policy's `clock_type` when it declares one, else `std::chrono::steady_clock`. The default and asio policies declare none; `inproc_test_policy` and `mock_policy` declare `mdnspp::testing::test_clock`, so their monitors, including those of a `nic_group`, follow the test clock. |

## Type Aliases

```cpp
using executor_type = typename P::executor_type;
using socket_type   = typename P::socket_type;
using timer_type    = typename P::timer_type;
```

## Constructors

### Throwing

```cpp
explicit basic_service_monitor(executor_type ex,
                               monitor_options opts = {},
                               const policy_socket_options_t<P> &sock_opts = {},
                               mdns_options mdns_opts = {},
                               cache_options copts = {});
```

Constructs the monitor from an executor. The optional [`monitor_options`](monitor_options.md) supplies discovery callbacks, the error handler, and the monitoring mode. The optional `sock_opts` controls network interface selection and multicast group (see [Socket Options](../socket-options.md)); its type is `policy_socket_options_t<P>` — plain `socket_options` for the default and asio policies. The optional [`mdns_options`](mdns_options.md) controls query backoff timing, TTL refresh thresholds, and TC accumulation windows. The optional [`cache_options`](cache_options.md) controls the goodbye grace period, the cache bound and the cache callbacks. Throws `std::system_error` on socket construction failure or invalid options (`mdns_error::invalid_argument` for `mdns_options`, `std::errc::invalid_argument` for `cache_options`).

Options are invalid when `copts.goodbye_grace` is not positive, when `copts.max_entries`, `copts.max_entries_per_origin` or `copts.max_entries_per_rrset` is zero, when `copts.max_entries_per_origin` is larger than `copts.max_entries`, or when `mdns_opts` fails [validation](mdns_options.md#validation). The monitor's cache is bounded by default (4096 records, 1024 per origin, 32 per record set), so lowering `max_entries` below 1024 also requires a lower `max_entries_per_origin`; otherwise the constructor fails. Expiry drives loss detection and the scheduler wakes at least once a second to sweep expired records, so `on_lost` follows an expiry by at most a second (see [Expiry and reconfirm](#expiry-and-reconfirm)). The monitor handles each expired batch first (`on_lost` when a PTR record expired, `on_updated` with `update_event::removed` for the other records); an `on_expired` supplied in `copts` is called after that with the same entries. An `on_evicted` supplied in `copts` is called after the monitor handled the evicted entries (see [Cache bound](#cache-bound)). `on_cache_flush` and `goodbye_grace` are kept.

**Note:** `monitor_options` is move-only. Use `std::move` when passing a named variable.

### Non-throwing

```cpp
basic_service_monitor(executor_type ex,
                      monitor_options opts,
                      const policy_socket_options_t<P> &sock_opts,
                      mdns_options mdns_opts,
                      cache_options copts,
                      std::error_code &ec);
```

Same as the throwing constructor, but sets `ec` instead of throwing on failure (both for socket construction and for invalid options). All parameters must be provided explicitly (no defaults). `ec` is cleared on success. After a socket construction failure the object is safe to destroy but unusable; check `ec` before calling `async_start()`.

`basic_service_monitor` is non-copyable and non-movable (receive-loop and timer handlers capture `this`).

## Methods

### async_start

```cpp
void async_start(monitor_completion_handler on_done = {});
```

Begins receiving mDNS multicast traffic and, depending on the configured [`monitor_mode`](monitor_options.md#monitor_mode), issues automatic discovery queries for watched service types. Only records carried in response packets (QR=1) feed the cache; known-answer lists and probe proposals in query packets are ignored.

- The `on_done` handler fires once with `std::error_code{}` after `stop()` has torn the monitor down. That is a stop, not a natural completion: the monitor has none. May be empty.
- **Fatal receive error** (`std::errc::bad_file_descriptor` or `std::errc::operation_canceled` reported by the socket): the monitor stops as `stop()` would (timers cancelled, receive loop stopped) and `on_done` fires once with that error. It is not reported through `on_error`. Whichever of `stop()` and a fatal error comes first decides the code. `services()` keeps the snapshot it held when the error arrived.
- **Destruction with a pending operation**: the destructor posts `on_done` with `std::errc::operation_canceled` to the executor; it runs on the next drain, never inside the destructor. An executor destroyed without running it destroys `on_done` uninvoked.
- In `discover` mode: issues per-type PTR queries, each watch on its own exponential-backoff schedule per RFC 6762 §5.2 (a fire point for one watch never triggers a premature query for another), and schedules TTL refresh queries at 80/85/90/95% of each record's wire TTL (`mdns_options::ttl_refresh_thresholds`): a PTR query for the service type renews the PTR records of its known instances, and an instance query renews their SRV, TXT and address records. Reconfirms an instance whose SRV record expired and asks for the records an instance is missing (see [Follow-up queries](#follow-up-queries)).
- In `ttl_refresh` mode: refreshes the cached records of known instances proactively, the PTR records by a PTR query for their watched service type and the SRV, TXT and address records by an instance query, reconfirms an instance whose SRV record expired and asks for the records an instance is missing, but does not issue discovery queries. A service type that is not watched is never asked for.
- In `observe` mode: passively accumulates records from overheard multicast traffic only. Nothing is transmitted, so it never reconfirms and sends no follow-up queries.

`async_start` is one-shot: a second call while the monitor runs completes the supplied handler with `std::errc::operation_in_progress`; a call after `stop()`, or after a fatal receive error stopped the monitor, completes it with `std::errc::invalid_argument`, also when the monitor ran before. The running monitor is unaffected. These completions are posted by value: they run on the next drain even if the monitor is destroyed meanwhile. Unlike `async_observe` and `async_query`, `async_start` returns nothing.

### stop

```cpp
void stop();
```

Idempotent. Cancels all timers and the receive loop. Fires `on_done` with `std::error_code{}`. Destroying the monitor stops it too and posts a still-pending handler with `std::errc::operation_canceled` rather than dropping it (see above).

**Thread-safety:** May be called from any thread. Internally posts teardown to the executor thread via a weak-pointer guard.

### watch

```cpp
void watch(std::string_view service_type, std::error_code &ec);
void watch(std::string_view service_type);
```

Registers interest in a service type (e.g., `"_http._tcp.local."`). In `discover` mode the monitor issues PTR queries for this type with exponential backoff, beginning after the random first-query delay described below. Records of the type that arrived earlier are not lost: `watch()` derives the type's instances from the cache at once, so every complete instance already cached fires `on_found` without a new packet, and in `discover` and `ttl_refresh` mode their cached PTR records are renewed before they expire. Re-watching a previously unwatched type starts fresh: backoff resets and its cached complete instances fire `on_found` again.

The first PTR query of a watch waits a random delay in [`mdns_options::response_delay_min`, `response_delay_max`] (20--120 ms by default, RFC 6762 §5.2). The delay is measured from `async_start()` for a watch whose posted registration ran before it, otherwise from the moment the registration runs.

The name is validated synchronously (see [Request validation](#request-validation)). The error-code overload sets `ec` to `mdns_error::invalid_name` and posts nothing for a rejected name, and clears `ec` otherwise; the throwing overload wraps it and throws `std::system_error` carrying `mdns_error::invalid_name`.

**Thread-safety:** May be called from any thread. Posts the registration to the executor thread via a weak-pointer guard. Safe to call before `async_start()`.

| Parameter | Description |
|-----------|-------------|
| `service_type` | Fully-qualified DNS-SD service type (e.g. `"_http._tcp.local."`) |
| `ec` | Set to `mdns_error::invalid_name` for an invalid, empty or root name, cleared otherwise |

### unwatch

```cpp
void unwatch(std::string_view service_type, std::error_code &ec);
void unwatch(std::string_view service_type);
```

Deregisters interest in a service type. Fires `on_lost(service, loss_reason::unwatched)` for every published service of this type, including one tracked through `query_service_instance()`, and drops the type's backoff and refresh schedules, its eviction holds, its reconfirms and its instance tracking. A type that was never watched is accepted as well, for the instances that `query_service_instance()` tracks under it. Cached records are not purged; they expire as usual, and records of the type that arrive afterwards fire nothing. A service that another watched type also names, such as the base type of a watched subtype, stays listed without an event as long as its SRV record is cached; the same holds when the PTR of one of the two types receives a goodbye or expires.

The name is validated like the one of `watch()`; a rejected name posts nothing and is reported through `ec` or `std::system_error`. Names compare ASCII case-insensitively, so unwatching a case variant of a watched type removes the watch.

**Thread-safety:** May be called from any thread. Posts to the executor thread.

| Parameter | Description |
|-----------|-------------|
| `service_type` | Same fully-qualified type string passed to `watch()` |
| `ec` | Set to `mdns_error::invalid_name` for an invalid, empty or root name, cleared otherwise |

### services

```cpp
std::vector<resolved_service> services() const;
```

Returns a snapshot of all currently-resolved services. Thread-safe via a mutex-guarded `shared_ptr` copy (the lock is held only long enough to copy the pointer). Always returns a consistent, immutable vector. Empty before any services are discovered. An instance is listed only while it has an SRV record and at least one address record of that SRV's target; one whose SRV record left, whose last address left or whose SRV now names a target without an address is not listed until it is complete again (see [Visibility](monitor_options.md#visibility)). The snapshot is updated before the callbacks of a change run, so a callback sees the state its event describes (see the [event contract](monitor_options.md#event-contract)).

The returned [`resolved_service`](resolved_service.md) values include `wire_ttl` and `ttl_remaining` populated from the SRV record's cached entry. The snapshot is replaced when an instance appears, disappears or its listed state changes (host name, port, priority, weight, wire TTL, TXT entries, addresses), and also when an instance that is not listed ends or its SRV names a new target, which republishes the same content once. A re-announcement that changes none of these, of a listed instance or of one that is not listed, publishes nothing and fires no event. This is a library choice: republishing on every re-announcement would copy every listed service per packet. `ttl_remaining` is the SRV's remaining lifetime when the monitor last derived the instance (a record of it arrived or expired) before the snapshot was last replaced. A re-announcement that changes nothing listed refreshes the stored value without replacing the snapshot, so the next replacement, whatever instance causes it, carries the newer value. The value is therefore not as of the call and can be newer than the instance's last listed change; an instance that is not listed keeps the state it was last listed with. The address lists of each service are sorted.

**Thread-safety:** May be called from any thread.

### query_service_type

```cpp
void query_service_type(std::string_view service_type, std::error_code &ec);
void query_service_type(std::string_view service_type);
```

Sends an immediate PTR query for a service type, bypassing backoff. Available in all `monitor_mode` values. In `discover` mode this supplements the automatic schedule; in `observe` and `ttl_refresh` modes it is the only way to trigger a discovery query.

**Thread-safety:** May be called from any thread. Posts to the executor thread.

### query_service_instance

```cpp
void query_service_instance(std::string_view instance_name, std::error_code &ec);
void query_service_instance(std::string_view instance_name);
```

Resolves a specific service instance by name. The call tracks the instance under the service type taken from the labels after its first label, so an escaped dot (`\.`) stays inside the instance label. The type need not be watched. RFC 6763 describes resolving a saved name this way (§4.2 and §5):

> Once the user has selected the desired named instance, the Service Instance Name may then be used immediately, or saved away in some persistent user-preference data structure for future use, depending on what is appropriate for the application in question.

> When a client needs to contact a particular service, identified by a Service Instance Name, previously discovered via Service Instance Enumeration (browsing), it queries for the SRV and TXT records of that name.  The SRV record for a service gives the port number and target host name where the service may be found.  The TXT record gives additional information about the service, as described in Section 6, "Data Syntax for DNS-SD TXT Records".

- The instance is resolved without a PTR. Once an SRV record of the instance and an address record of its target are cached it is listed in `services()` and `on_found` fires, as for a browsed instance; `on_updated` and `on_lost` follow the same rules (see the [event contract](monitor_options.md#event-contract)). An instance that is already complete in the cache when the call runs is found at once, without waiting for a packet.
- One query goes out in every `monitor_mode`, `observe` included. It asks for the SRV and TXT records of the instance. Once an SRV record of the instance is cached it also asks for A and AAAA of the cached SRV target, because the address records are owned by the target, not by the instance name. Several questions share a packet as long as `mdns_options::max_query_payload` allows (RFC 6762 §5.3); a query too large for one packet continues in further packets.
- Every question carries the cached records of its name and type as known answers (RFC 6762 §7.1) when their remaining TTL exceeds `mdns_options::ka_suppression_fraction` of their wire TTL; a record awaiting a cache flush is never listed. Known answers that do not fit are sent in follow-up packets, the previous one marked truncated (RFC 6762 §7.2). The same query is used internally for the TTL refresh of resolved instances, so TXT records are refreshed alongside SRV and addresses.
- In `discover` and `ttl_refresh` mode an instance that is still missing records is followed up like a browsed one (see [Follow-up queries](#follow-up-queries)). In `observe` mode nothing is sent after the first query; an answer that is overheard still lists the instance.
- In `discover` and `ttl_refresh` mode an instance that no PTR names gets the TTL refresh queries of its SRV record like one a PTR names, at each of the `mdns_options::ttl_refresh_thresholds` points of the SRV's TTL, so an answered refresh keeps it listed through the SRV's original expiry without a `removed` or `added` event. The refresh stops when the instance loses its SRV record or its tracking.
- Until a PTR names the instance, its SRV record stands in for the PTR. The instance is lost with `goodbye` when its SRV record received a goodbye and with `timeout` when it expired. In `discover` and `ttl_refresh` mode an expired SRV record is first reconfirmed by SRV queries for the instance name (see [Expiry and reconfirm](#expiry-and-reconfirm)); in `observe` mode the loss is reported at once. Once a PTR names the instance the PTR rules apply: a PTR that arrives later fires no second `on_found`, and the PTR's goodbye ends the instance even while the SRV record is cached, as does its expiry when the type is watched. The PTR of an unwatched type is never asked for, so its expiry says nothing about the host: the SRV record stands in for the PTR again.
- In `discover` and `ttl_refresh` mode the monitor stops tracking an instance whose follow-up questions give up with no SRV record cached: nobody answered, so no event fires, no error is reported, and a later answer for that name is not reported. A PTR-named instance, or one that has an SRV record but no address yet, is not affected (see [Follow-up queries](#follow-up-queries)); call the function again to track the name anew. In `observe` mode nothing is asked, so the tracking waits for the instance to appear.
- The tracking ends with the instance (it is lost), when the follow-ups give up as described above, or when `unwatch()` is called for its type, which fires `on_lost(unwatched)` for a listed instance. `unwatch()` also clears tracking of a type that was never watched. Calling the function again for a tracked instance sends the query again and keeps one tracking entry.
- Records are unauthenticated: without a PTR the SRV record is the only evidence, so a forged SRV record or goodbye can list or end such an instance, as a forged PTR can for a browsed one. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

**Thread-safety:** May be called from any thread. Posts to the executor thread.

### Request validation

`watch()`, `unwatch()`, `query_service_type()` and `query_service_instance()` validate their name before anything is posted. A name is rejected with `mdns_error::invalid_name` when it fails name validation (a bad escape, RFC 1035 §5.1; an empty label; a label over 63 octets or a name over 255 octets, RFC 1035 §2.3.4), and the empty name and the root name (`"."`) are always rejected. `query_service_instance()` also rejects a name with fewer than two labels, because the service type is taken from the labels after the instance label. An escaped dot (`\.`) stays inside its label and UTF-8 bytes are accepted. The error-code overloads set `ec` and return without posting; the throwing overloads wrap them and throw `std::system_error`. The `dns_name` constructors are unchanged and stay implicit; the validation lives in these entry points.

### Accessors

```cpp
const socket_type& socket() const noexcept;
      socket_type& socket()       noexcept;
```

### Test support

```cpp
void        tick_expired_for_test();
timer_type& scheduler_timer_for_test() noexcept;
std::size_t refresh_schedule_count_for_test() const noexcept;
std::size_t follow_up_count_for_test() const noexcept;
std::size_t interest_count_for_test() const noexcept;
std::size_t tc_chain_count_for_test() const noexcept;
void        fire_tc_chains_for_test();
```

Hooks for deterministic unit tests (with `mdnspp::testing::test_clock` and `mock_policy`); call them from the executor thread. `tick_expired_for_test()` evicts expired cache entries now, which fires the same loss and update callbacks as the periodic sweep. `scheduler_timer_for_test()` is the timer that drives the query schedule and the expiry sweep; it is armed for at most a second at a time, so the scheduler wakes at least once a second to sweep expired records. `refresh_schedule_count_for_test()` is the number of instances with a pending TTL-refresh schedule; `follow_up_count_for_test()` the number of follow-up questions the monitor still keeps, live, retired and kept; `follow_up_pending_for_test()` the number of live follow-up questions (at most 256); `interest_count_for_test()` the number of instances tracked through `query_service_instance()`; `published_count_for_test()` the number of instances the monitor holds state for, listed or hidden; `hold_count_for_test()` the number of eviction holds; `reconfirm_count_for_test()` the number of pending reconfirms; `tc_chain_count_for_test()` the number of in-flight known-answer continuation chains (RFC 6762 §7.2). `fire_tc_chains_for_test()` fires every in-flight continuation timer once and is only instantiable with a timer that exposes `fire()`.

### Error reporting

Fire-and-forget send failures are reported through the `monitor_options::on_error` field (`error_handler`, `void(std::error_code, std::string_view)`). The context string identifies the failure site: `"query send"` (a PTR query, an instance query, whether explicit or a TTL refresh, a follow-up query, or one of their known-answer continuation packets). Without a handler, these errors are silently ignored. A fatal receive error ends the monitor and arrives in `on_done` instead (see [async_start](#async_start)).

## Expiry and reconfirm

The scheduler timer is armed for at most a second in every mode, whether or not the cache holds entries, and each wake removes the expired records and reports what their expiry means. A PTR expiry gives `on_lost`, any other expiry gives `on_updated` with `update_event::removed`, and the report follows the record's deadline by at most about a second. A `removed` event carries the superseded state (the record is still part of it) and an `added` event the new state; a changed TXT record is `removed` then `added` (see [Event contract](monitor_options.md#event-contract)).

A responder that disappears without a goodbye leaves its PTR record cached for the PTR's whole TTL, which is long. In `ttl_refresh` and `discover` mode the monitor does not wait for it. When the SRV record of a visible published instance expires by TTL while the instance's PTR record is still cached, the monitor reconfirms the PTR, as RFC 6762 §10.4 describes (taking the SRV expiry as the hint to reconfirm is a library choice):

> When the cache receives this hint that it should reconfirm some record, it MUST issue two or more queries for the resource record in dispute.  If no response is received within ten seconds, then, even though its TTL may indicate that it is not yet due to expire, that record SHOULD be promptly flushed from the cache.

The same happens when an eviction hold ends with the SRV record still missing; see [Cache bound](#cache-bound).

- A PTR query for the instance's service type goes out on the sweep that notices the expiry and again one, three and seven seconds after the first; the RFC rule above asks only for two or more queries and a ten-second deadline, so the schedule is a library choice. The spacing is fixed and does not follow `mdns_options::initial_interval`, so at least two queries always precede the deadline. A later query can go out up to one sweep late.
- The disputed PTR record is left out of the known answers, so the responder is not told to stay silent. Instances of one service type that are under reconfirm share one query per tick.
- Ten seconds after the start, if no SRV record of the instance exists and the PTR is still cached, the PTR is removed from the cache (an `on_expired` supplied in `copts` receives it) and the monitor reports `on_lost(loss_reason::timeout)`. A responder that died without a goodbye is therefore lost about its SRV TTL plus ten seconds after its last refresh, not after its PTR TTL.
- A PTR answer with a TTL above zero, a returning SRV record, the PTR leaving the cache, or `unwatch()` ends the reconfirm. An SRV goodbye does not start one: it is reported as the SRV's removal and the instance waits for its PTR.
- `observe` mode never transmits, so it never reconfirms; its `on_lost` waits for the PTR's expiry or goodbye.

An instance that no PTR names, tracked through [`query_service_instance()`](#query_service_instance), is reconfirmed the same way, because its SRV record is the only evidence it has. When that SRV record expires by TTL in `ttl_refresh` or `discover` mode, the instance is reported with `on_updated(removed, type)` for every record type it had and leaves `services()`, and the monitor sends SRV queries for the instance name:

- The SRV queries go out on the sweep that notices the expiry and again one, three and seven seconds after the first, with the same fixed spacing and ten-second deadline as the PTR reconfirm. The follow-up queries do not ask the instance's SRV question while the reconfirm runs; its TXT and address questions still go out.
- An SRV answer ends the reconfirm and lists the instance again with `on_updated(added, type)` for every record type it has; no second `on_found` fires.
- Ten seconds after the start, with no SRV record cached, the instance is lost with `on_lost(loss_reason::timeout)` and its tracking ends. The loss of the instance or `unwatch()` of its type also ends the reconfirm. An SRV goodbye does not start one.
- `observe` mode never transmits, so such an instance is lost with `timeout` as soon as the sweep notices the SRV expiry.

## Follow-up queries

A responder may leave out the records that complete an instance. RFC 6763 §12 does not allow a client to depend on them:

> Clients MUST be capable of functioning correctly with DNS servers (and Multicast DNS Responders) that fail to generate these additional records automatically, by issuing subsequent queries for any further record(s) they require.

In `ttl_refresh` and `discover` mode the monitor asks for what is missing. After each response, for every instance that a PTR of a watched type names:

- without an SRV record, it asks for the SRV record of the instance;
- without a TXT record, it asks for the TXT record of the instance (every instance has one, RFC 6763 §6), including an instance that is otherwise complete;
- with an SRV record whose target has no cached address, it asks for the A and AAAA records of the target, never of the instance name.

The timing follows RFC 6762 §5.2:

> Therefore, when retransmitting Multicast DNS queries to implement this kind of continuous monitoring, the interval between the first two queries MUST be at least one second, the intervals between successive queries MUST increase by at least a factor of two, and the querier MUST implement Known-Answer Suppression, as described below in Section 7.1.

- The first question of an instance goes out after the first-query delay, a random time between `mdns_options::response_delay_min` and `response_delay_max` (20 to 120 ms by default). All questions that one response created share that delay.
- The next questions follow one, two and four seconds later, so a question goes out at most four times, at about 0, 1, 3 and 7 seconds (the count is a library choice; the RFC rule above sets only the minimum spacing). The spacing is fixed and does not follow `mdns_options::initial_interval`. A later send can go out up to one sweep late.
- Every question due at one moment is packed with the others into as few queries as `mdns_options::max_query_payload` allows, each question once even when several instances share it (the address questions of instances on one host). A query carries the cached records that answer its questions as known answers when more than `ka_suppression_fraction` of their TTL remains (RFC 6762 §7.1), continued in truncated packets as in RFC 6762 §7.2. A response with a hundred PTR records and nothing else therefore costs a handful of queries, not one per instance.
- A question stops as soon as the record is cached or the instance stops being tracked (its PTR expired or received a goodbye, the type was unwatched). A question that was sent four times without an answer is given up silently: it fires no event and reports no error, the instance stays unlisted, and a later answer that completes it lists it as usual. A PTR that arrives again does not start the questions anew. The one exception is an instance named only by `query_service_instance()` that has no SRV record cached when its questions give up: the monitor stops tracking it, and a later answer for it is not reported.
- At most 256 questions are live at once (a library choice). A question that used its four sends is retired: it no longer counts against the 256, but it is not asked again while its instance stays tracked, so a repeated PTR cannot start it anew. One sender address holds at most 64 of the 256 live questions (a library choice, a quarter as for the cache's per-origin cap), a sender with many unanswered PTR-only instances is therefore asked 64 questions at a time, and another sender's instance is asked at its first due point. The questions the monitor plans on its own (after `watch()` derives the cached instances of a type, after `query_service_instance()` and when an eviction hold ends) are charged to one local sender, which has the same share of 64 of the 256 live questions as any sender address, so a `watch()` that finds many cached instances lacking records asks 64 of their questions at a time and keeps the rest. Every question of an instance is charged to the sender whose packet, expired record or local action first planned a question for it, also when a later packet from another sender adds questions, until the instance holds no question (live, kept or spent); the host that announces an instance name first therefore decides whose share its questions use. A question planned after a cached record expired is charged to the sender of that record, unless the instance already holds a question. All three rules are the library's choice. Questions that did not fit are kept, at most 256 of them, and asked as slots free, oldest first and after the first-query delay, without waiting for another response, once their sender is under its share; a kept question whose record has arrived meanwhile is dropped instead of asked. When the 256 kept questions are full, a question of a lightly loaded sender takes the place of the youngest kept question of the sender holding the most; otherwise it is not kept and waits for the next response that touches its instance. Senders that vary their source address are bounded only by the totals.
- An instance that lost its SRV by expiry is asked for its SRV while the PTR reconfirm runs; a PTR answer without an SRV leaves it unlisted until the SRV arrives.
- `observe` mode sends no follow-up queries.

RFC 6762 §7.3 says a host SHOULD treat its own query as sent when it sees another host send the same question with no known answers it would not also list (duplicate question suppression). The monitor does not apply that: it does not suppress a question because another host asked the same one a moment earlier, and sends its own.

## Records the monitor caches

Every answer and additional record of every response is cached, whatever its type or name; only the Authority section and query packets are left out. Only watched service types produce events and queries: a record of an unwatched type, or one that arrives before the PTR that names its instance, fires nothing until a PTR of a watched type completes the instance. The instance then resolves from the cached records whichever arrived first. Within one packet the records with a positive TTL are cached before the goodbyes, so a goodbye wins over its own record whatever the order within the packet. Across packets the monitor follows arrival time: a goodbye that arrives before its record changes nothing, and a record that arrives after its goodbye lists the instance again, whereas `aggregate()` and a browse treat their collected records as one snapshot in which a goodbye wins wherever it sits. An address record changes the instances whose SRV targets its host only when the host's address set changes: an address that is new, one that supersedes the host's others through the cache-flush bit, or one that expires. A repeated address record, such as a re-announcement of an address that is already cached, derives nothing again, republishes nothing and does not change `ttl_remaining` of the instances on that host. This is the library's behavior, not a rule of the RFC. Plain mDNS records are not authenticated, so any host on the link can fill the cache; the bound below limits that. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

## Cache bound

The monitor's cache is bounded by `cache_options::max_entries`, `max_entries_per_origin` and `max_entries_per_rrset` (4096, 1024 and 32 by default; an origin is the sender's address without the port, and a record set is the records of one name, type and class, except PTR). The set cap bounds the addresses of one host and the TXT variants of one instance that a derivation reads. When a cap is hit, the cache evicts a record as described in [record_cache](record_cache.md#bound-and-eviction) and reports it through `on_evicted`, never through `on_expired`. Unrelated traffic is cached too and is evicted before the records of published instances; an eviction alone never causes an event for a listed instance (see below).

The monitor keeps the records of published instances longest. Eviction takes the records of other instances first: it spares the PTR, SRV and TXT records of a published instance and the address records of every host a published instance uses, and takes one of them only when every record of the origin chosen for eviction is of that kind.

An eviction never becomes an event by itself. The instance that used the evicted records stays published and listed with its last-known state, and fires nothing, until the first of these:

- every evicted record of the instance is cached again, which an announcement of the same record from any sender does (name, type, class and data equal); changes that follow are then reported as they happen;
- the PTR record of the instance's own service type leaves the cache by expiry, after a goodbye or after an unanswered reconfirm, which gives `on_lost` at once with that reason, or a goodbye arrives for that PTR record while it is no longer cached, which gives `on_lost(goodbye)` at once. A PTR record of another owner that names the instance, such as one of a subtype (`_printer._sub._http._tcp.local`), neither ends the hold nor fires anything;
- the first sweep after the latest deadline of the evicted records, which derives the instance from the cache again and reports what is missing as its expiry would have been. An SRV record that is still missing is reported as removed and, in `ttl_refresh` and `discover` mode, starts a reconfirm (see [Expiry and reconfirm](#expiry-and-reconfirm)); `observe` mode transmits nothing.

A record that replaces an evicted one with other data, for example an SRV record with another port, does not end the hold and is reported at the deadline. A goodbye for an evicted SRV, TXT or address record finds no cached record and changes nothing; at the deadline the missing record is reported as its removal (an evicted SRV is also reconfirmed in `ttl_refresh` and `discover` mode, and the instance is lost only if the reconfirm goes unanswered). `unwatch()` drops the holds of its type.

## Lifecycle

```
construct -> watch() -> async_start() -> [running] -> stop() -> [stopped]
```

1. Construct with an executor and optional options.
2. Call `watch()` for each service type of interest (may be called before or after `async_start()`).
3. Call `async_start()` to begin the receive loop and automatic query scheduling.
4. Call `stop()` (or let the destructor do it) when done.

Destruction stops the monitor for RAII safety and posts a pending `on_done` with `std::errc::operation_canceled`.

Any monitor callback may destroy the monitor, for example through `nic_group::stop()`: `on_found`, `on_updated`, `on_lost` and `on_error` of the `monitor_options`, and `on_expired`, `on_evicted` and `on_cache_flush` of the `cache_options`. The monitor does not touch itself after such a callback returns: the rest of that event batch is not delivered, the rest of the packet being cached is not cached, and no further packet of that send goes out. A destroying `on_error` ends the failed send's whole sequence, including the remaining packets of a split known-answer query. The `on_done` handler may destroy the monitor as well, including when a fatal receive error completes it.

## Supporting Types

| Type | Description |
|------|-------------|
| [`monitor_options`](monitor_options.md) | Discovery callbacks and monitoring mode |
| [`monitor_mode`](monitor_options.md#monitor_mode) | Enum: `observe`, `ttl_refresh`, `discover` |
| [`update_event`](monitor_options.md#update_event) | Enum: `added`, `removed` |
| [`loss_reason`](monitor_options.md#loss_reason) | Enum: `timeout`, `goodbye`, `unwatched` |
| [Event contract](monitor_options.md#event-contract) | When `on_found`, `on_updated` and `on_lost` fire, their order and payload |
| [`mdns_options`](mdns_options.md) | Query backoff, TTL refresh thresholds, TC wait |
| [`resolved_service`](resolved_service.md) | The aggregated service value type |

## Usage Example

```cpp
// Continuously discover HTTP services on the local network.

#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::monitor_options opts{
        .on_found = [](const mdnspp::resolved_service &svc)
        {
            std::cout << "found: " << svc.instance_name.str()
                      << " at " << svc.hostname.str() << ":" << svc.port << std::endl;
        },
        .on_updated = [](const mdnspp::resolved_service &svc,
                         mdnspp::update_event event,
                         mdnspp::dns_type type)
        {
            std::cout << "updated: " << svc.instance_name.str()
                      << " event=" << (event == mdnspp::update_event::added ? "added" : "removed")
                      << " type=" << to_string(type) << std::endl;
        },
        .on_lost = [](const mdnspp::resolved_service &svc, mdnspp::loss_reason reason)
        {
            const char *why = reason == mdnspp::loss_reason::timeout   ? "timeout"
                            : reason == mdnspp::loss_reason::goodbye   ? "goodbye"
                                                                       : "unwatched";
            std::cout << "lost: " << svc.instance_name.str() << " reason=" << why << std::endl;
        },
    };

    mdnspp::service_monitor mon{ctx, std::move(opts)};

    mon.watch("_http._tcp.local.");

    mon.async_start([&ctx](std::error_code ec)
    {
        if(ec)
        {
            std::cerr << "monitor error: " << ec.message() << std::endl;
            ctx.stop();
        }
    });

    ctx.run();
}
```

See also the full [service_monitor examples](../../examples/service_monitor/) directory.

## See Also

- [service-monitor](../service-monitor.md) -- conceptual guide: one-shot vs continuous, monitoring modes, loss detection
- [monitor_options](monitor_options.md) -- discovery callbacks and monitoring mode reference
- [mdns_options](mdns_options.md) -- query backoff and TTL refresh tunables
- [resolved_service](resolved_service.md) -- the aggregated service value type
- [service_discovery](service_discovery.md) -- one-shot service browser (simpler API for single queries)
- [Socket Options](../socket-options.md) -- network interface selection, multicast group
