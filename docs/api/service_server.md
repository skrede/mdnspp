# service_server

Announces an mDNS service on the local network and responds to matching queries with DNS records. Implements the full RFC 6762 service lifecycle: probing for name uniqueness, announcing, per-question answering with NSEC negative responses, sending goodbye packets on shutdown, known-answer suppression, and unicast responses when the QU bit is set. Multicast responses containing shared records (PTR) are delayed by a random 20--120 ms interval (RFC 6762 section 6); responses carrying only unique, probe-verified records are sent immediately.

## Header and Alias

| Form | Header |
|------|--------|
| `basic_service_server<P>` | `#include <mdnspp/basic_service_server.h>` |
| `mdnspp::service_server` (default_policy alias) | `#include <mdnspp/defaults.h>` |

```cpp
// Template form
template <policy_like P>
class basic_service_server;

// default_policy alias (from defaults.h)
using service_server = basic_service_server<default_policy>;
```

## Template Parameters

| Parameter | Constraint | Description |
|-----------|------------|-------------|
| `P` | satisfies `policy_like` | Provides `executor_type`, `socket_type`, and `timer_type`. See [policies](../policies.md). |

## Type Aliases

```cpp
using executor_type  = typename P::executor_type;
using socket_type    = typename P::socket_type;
using timer_type     = typename P::timer_type;
using query_callback = move_only_function<void(const endpoint&, dns_type, response_mode)>;
```

Callback types are defined in `<mdnspp/callback_types.h>` (included transitively):

```cpp
using completion_handler = mdnspp::server_completion_handler; // void(std::error_code)
```

`query_callback` is retained as a type alias for the query notification signature. Set it via [`service_options::on_query`](service_options.md) rather than as a constructor parameter.

## Constructors

### Throwing

```cpp
explicit basic_service_server(executor_type ex, service_info info,
                              service_options opts = {},
                              const policy_socket_options_t<P> &sock_opts = {},
                              mdns_options mdns_opts = {});
```

Constructs the server from an executor and a [`service_info`](#service_info) describing the service to announce. The optional [`service_options`](service_options.md) controls probing, announcing, goodbye, query notification, and error reporting behavior. The optional `sock_opts` controls network interface selection, multicast TTL, and loopback (see [Socket Options](../socket-options.md)); its type is `policy_socket_options_t<P>` — plain `socket_options` for the default and asio policies, the policy's derived options type otherwise (e.g. `encrypt_socket_options`). The optional [`mdns_options`](mdns_options.md) controls the truncated-query delay and known-answer suppression limits.

Options are validated at construction. The constructor fails with `mdns_error::invalid_name`, thrown as `std::system_error`, when `service_name`, `service_type` or `hostname` of `info` is empty; `dns_name` turns invalid presentation text (a label over 63 octets, a name over 255 octets) into the empty name, so invalid names and the root name are rejected as well.

It fails with `mdns_error::invalid_argument`, thrown the same way, when

- `max_probe_payload` is 0 or above its limit: 8972 bytes when `socket_options::multicast_group` is an IPv4 address, 8952 bytes for any other group, so no probe packet exceeds 9000 bytes with its IP and UDP headers;
- `probe_count` is zero, `announce_count` is outside 2 to 8 (RFC 6762 section 8.3: at least two, up to eight), `probe_interval` is not positive or above one hour, `announce_interval` is below one second (RFC 6762 section 8.3) or above one hour, `announce_growth_factor` is outside 1.0 to 4.0 (NaN and infinity included), or `probe_initial_delay_max` or `probe_defer_delay` is negative or above one hour;
- `ptr_ttl`, `srv_ttl`, `txt_ttl`, `a_ttl`, `aaaa_ttl`, `fallback_record_ttl` or `probe_authority_ttl` is not positive;
- in `mdns_opts`, `legacy_unicast_ttl` is not positive or above one hour;
- `mdns_opts` breaks any of the [`mdns_options` rules](mdns_options.md#validation) that the other peers apply, so a server rejects every `mdns_options` the observer, querier, service discovery and service monitor reject.

Both codes also compare equal to the condition `std::errc::invalid_argument`. One hour is the limit every interval, delay and wait of the library shares.

The constructor fails with `mdns_error::probe_too_large` when the probe of `info` (the questions plus the SRV, TXT and owned address records) exceeds `service_options::max_probe_payload` bytes of DNS payload, 8952 by default: the 9000-byte limit of RFC 6762 section 17 less the IPv6 and UDP headers, which is arithmetic, not an RFC figure (see [max_probe_payload](options/max_probe_payload_in_service_options.md)). TXT data over 65535 bytes, which no record can carry, counts in full and is rejected the same way. Invalid names are reported first, then an invalid `max_probe_payload`, then the probe size, then the options, then `mdns_options`. Construction sees the configured addresses only; addresses resolved at `async_start` are checked when the probe is built (see `async_start`).

Socket construction failure also throws.

### Throwing, for the servers of a NIC group

```cpp
basic_service_server(executor_type ex, service_info info,
                     service_options opts, const policy_socket_options_t<P> &sock_opts,
                     mdns_options mdns_opts,
                     std::shared_ptr<detail::sibling_records> siblings, std::size_t element);
```

Same as the throwing constructor. [`basic_nic_group`](nic_group.md) uses it for its per-NIC servers: each passes the group's shared registry and the index of the `server_peer_options` element it was built from, so the servers of one group recognize each other's records instead of reporting them as conflicts (RFC 6762 section 14; see [NIC group](../nic-group.md)). A received record is skipped by the probing and live conflict checks only when another member currently publishes it: address records of any member, SRV and TXT records only of a member with the same `element`. A null `siblings` makes a standalone server, which is what the first constructor builds. The registry is internal; applications use the first constructor.

### Non-throwing

```cpp
basic_service_server(executor_type ex, service_info info,
                     service_options opts, const policy_socket_options_t<P> &sock_opts,
                     mdns_options mdns_opts, std::error_code &ec);
```

Same as the throwing constructor, but sets `ec` instead of throwing — both for socket construction failure and for invalid names (`mdns_error::invalid_name`) and invalid options (`mdns_error::invalid_argument`). All parameters must be provided explicitly (no defaults).

### Non-throwing, for the servers of a NIC group

```cpp
basic_service_server(executor_type ex, service_info info,
                     service_options opts, const policy_socket_options_t<P> &sock_opts,
                     mdns_options mdns_opts,
                     std::shared_ptr<detail::sibling_records> siblings, std::size_t element,
                     std::error_code &ec);
```

The sibling constructor above, reporting through `ec` like the non-throwing constructor. [`basic_nic_group`](nic_group.md) builds its per-NIC servers with it and reports a failure through `nic_group_options::on_error` as `"service_server construction"`, so a server that cannot be built on one interface does not stop the group. The non-throwing constructor without siblings is this one with a null `siblings`.

`basic_service_server` is non-copyable and non-movable: completion handlers capture `this`.

**TC handling and duplicate answer suppression** are automatic when the server is constructed with `mdns_options`. A query with the TC (truncation) bit set is held and answered for its own questions, with the known answers of all its packets, after a random delay in `[tc_wait_min, tc_wait_max]` that each continuation packet with the TC bit extends, up to `tc_wait_cap` after the first packet; a final packet without the TC bit answers it at once. See [tc-handling](../rfc/tc-handling.md) and [duplicate-suppression](../rfc/duplicate-suppression.md) for details.

## Methods

### async_start

```cpp
bool async_start(completion_handler on_ready = {}, completion_handler on_done = {});
```

Begins the probe -> announce -> live sequence and returns immediately. Returns `true` when the server starts and `false` when the call is rejected (a second call or a call after `stop()`); a rejected call still completes `on_ready` and then `on_done`, as described below. The asio adapters (`async_start`, `async_run`) bind the handler's cancellation slot only to a call that started, so cancelling a rejected call has no effect on the running server.

- **Probing:** sends 3 probe queries at 250 ms intervals (with a random 0--250 ms initial delay per RFC 6762 section 8.1), probing both the service instance name and the hostname. If a conflicting response is detected, `service_options::on_conflict` is called with the contested name and whether it is the instance or the hostname.
- **Announcing:** sends `announce_count` unsolicited announcements; the wait after the first is `announce_interval` and each later wait grows by `announce_growth_factor` (doubling by default, RFC 6762 section 8.3), so four announcements with the defaults go out at 0 s, 1 s, 3 s and 7 s. Probing has verified the names, so the server answers queries while it announces, the same way as once it is live, unless `service_options::respond_while_announcing` is `false` (RFC 6762 section 8.3 does not say whether a responder answers while announcing). An `update_service_info()` while announcing sends the new records at once and starts the round over.
- **Live:** the server responds to matching queries and continues conflict monitoring (RFC 6762 section 9). A conflicting response puts the server back into probing under the same names without calling `on_conflict`; the callback is called only if that probing meets a conflict.

Completion semantics:

- `on_ready` fires once with the startup outcome: `std::error_code{}` when the server reaches the live state; `mdns_error::probe_conflict` when conflict resolution fails permanently (the `on_conflict` callback returned `std::nullopt` or was not set); `mdns_error::invalid_name` when the service names cannot be encoded; `mdns_error::probe_too_large` when the probe grew past `max_probe_payload` (8952 bytes of DNS payload by default) after construction (addresses resolved at start, a group rename, or a name returned by `on_conflict`), in which case the probe is not sent; `std::errc::operation_canceled` when `stop()` is called before the server is live; the socket's code when a fatal receive error stops the server before it is live (see below). An `update_service_info()` while announcing starts the round over, so `on_ready` follows the last announcement of that fresh round. A server that was already live and is stopped because its re-probe grew past the limit reports `mdns_error::probe_too_large` through `on_error` with the context `"probe send"` instead, since `on_ready` has already fired; `on_done` follows as on every stop.
- `on_done` ALWAYS fires after teardown completes: with `std::error_code{}` on `stop()` and on the permanent-probe-failure path, with the socket's code after a fatal receive error. For a rejected call it fires with the rejection code right after `on_ready`. A program waiting for `on_done` therefore never hangs after a conflict dead-end, a dead socket or a rejected start.
- **Fatal receive error** (`std::errc::bad_file_descriptor` or `std::errc::operation_canceled` reported by the socket): the server stops as `stop()` would (the goodbye for the announced records is attempted, pending answers are dropped, timers cancelled, the receive loop stopped), then `on_ready` (while probing or announcing) and `on_done` fire once each with that error. It is not reported through `on_error`; a goodbye the dead socket cannot send is reported there with `"goodbye send"` and does not change the completion code. Whichever of `stop()`, a fatal error and an oversize-probe stop comes first decides the codes. Without handlers the error only stops the server.
- **Destruction with pending handlers**: the destructor posts `on_ready` (when not yet completed) and then `on_done` with `std::errc::operation_canceled` to the executor; they run on the next drain, never inside the destructor. An executor destroyed without running them destroys them uninvoked. A destroyed server sends no goodbye. A server destroyed from `on_ready` still completes `on_done` with `std::errc::operation_canceled` on the next drain; one destroyed from `on_done` has nothing further to complete.

`async_start` is one-shot: a second call completes `on_ready` and then `on_done` with `std::errc::operation_in_progress`; a call after `stop()` completes them with `std::errc::invalid_argument`. Misuse is detected through atomic flags only, so a misusing call is safe from any thread. Both handlers of a rejected call are posted to the executor by value as one completion that runs `on_ready` before `on_done`, never inline on the caller thread: it runs on the next drain even if the server is destroyed meanwhile. The running sequence is unaffected.

### stop

```cpp
void stop();
```

Idempotent and callable from any thread. Posts the teardown to the executor, so all state mutations -- including building the goodbye packet (when `service_options::send_goodbye` is `true`) and sending it -- happen on the executor thread. The goodbye is built from the records of the server's last announcement and sends them at TTL 0 (RFC 6762 section 10.1); a server stopped during its first probing sends none, and a server re-probing after a live conflict or a renaming update withdraws the records it announced before. Consequently a goodbye goes out only if the executor runs after `stop()`. If the server is still probing or announcing, `on_ready` fires with `std::errc::operation_canceled`; `on_done` then fires with `std::error_code{}` after teardown. The destructor does not run the teardown; it posts still-pending handlers with `std::errc::operation_canceled` rather than dropping them (see `async_start`).

### update_service_info

```cpp
void update_service_info(service_info new_info);
```

Replaces the service's metadata at runtime. A change of port, priority, weight, TXT records or addresses under the same names sends an unsolicited announcement burst with all records (PTR, SRV, TXT, A/AAAA) per RFC 6762 section 8.4; the number of announcements and their first interval are controlled by `service_options::announce_count` and `service_options::announce_interval`, and the waits grow by `service_options::announce_growth_factor` (doubling by default) after each announcement as they do after probing. An update while the server is still announcing does not wait for the pending announcement: it sends the new records at once and starts a fresh round of `announce_count` announcements (RFC 6762 section 8.4: "the host MUST repeat the Announcing step described above to update neighboring caches."), and `on_ready` fires after the last announcement of that round. The one-second [rate limit](#rate-limit) still holds an unchanged record that was multicast less than a second before the update; the records whose data changed go out with the round. A changed `service_name`, `service_type` or `subtypes`, a changed `hostname` of an owned host, or a host that turns from `external` to `owned` is a new record set and re-enters probing first (RFC 6762 section 8.1). When the replacement info carries `auto_address` (a `service_info::make()` result with an explicit `hostname`), its unset address fields are re-resolved under the `async_start` rule before the announcement (see [service_info](service_info.md)).

Goodbyes (TTL 0, multicast) go out before the new identity is probed or announced, whatever `service_options::send_goodbye` says; that option governs only `stop()`:

- The PTR of the service type that names the old instance, and with `announce_subtypes` the PTR of every removed subtype, are withdrawn, as are the SRV and TXT of an old instance name.
- A host that turns from `owned` to `external` with the same hostname withdraws its A and AAAA records without probing; an owned server that drops its IPv6 address withdraws its AAAA record.
- A record whose data changes under the same name and type, such as a new port, is not withdrawn; the cache-flush bit of the next announcement replaces it.
- Only records that were announced are withdrawn: an update during the first probing sends nothing, and the `_services._dns-sd._udp` PTR is never withdrawn. A rename accepted from `on_conflict` withdraws the server's own addresses after a hostname conflict and nothing after an instance name conflict, because a goodbye would remove the winner's identical PTR from every cache.

An update with an empty or root `service_name`, `service_type` or `hostname` is refused: nothing is sent, the current identity stays, and `on_error` receives `mdns_error::invalid_name` with the context `"update_service_info"`. An update whose probe would exceed `max_probe_payload` (8952 bytes of DNS payload by default) is refused the same way with `mdns_error::probe_too_large`.

**Thread-safety:** May be called from any thread. Internally uses `P::post()` to schedule the update on the server's event loop, ensuring no data races with the receive loop.

**Liveness guard:** The posted work captures a `std::weak_ptr` to the server's internal liveness sentinel. If the server is destroyed or stopped before the posted work executes, the update is silently discarded &mdash; no dangling pointer access.

**Precondition:** Must only be called on a running server (after `async_start()`, before `stop()`).

**Example:**

```cpp
mdnspp::service_server srv{ctx, std::move(info)};
srv.async_start();

// From another thread:
srv.update_service_info(mdnspp::service_info{
    .service_name = "MyApp._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "myhost.local.",
    .port         = 9090,  // port changed
    .addresses    = {mdnspp::make_ip_address("192.168.1.69")},
});
// Announcement is multicast automatically after the update executes on the event loop.
```

### Response size

A response to a query is built as packets whose DNS payload is at most 1452 bytes each (1500 minus the IPv6 and UDP headers). A record that is larger than that goes alone in a packet of its own, and a packet is never larger than 9000 bytes including the IP and UDP headers (8952 bytes of DNS payload); a record that cannot fit even alone is left out and reported through `on_error` with `std::errc::message_size` and the context `"record too large to send"`, and the rest of the response is still sent. A probe is never split, because every probed record must be in its one Authority section (RFC 6762 section 8.2); a service whose probe exceeds `service_options::max_probe_payload` (8952 bytes of DNS payload by default) is rejected instead (`mdns_error::probe_too_large`). The option bounds probes only; responses keep the 1452-byte target and the 8952-byte ceiling.

A set of unique records (SRV, TXT, A, AAAA under one name) stays whole in one packet when it fits one. A set too large for one packet is spread over consecutive packets sent back to back, with the cache-flush bit on every member (RFC 6762 section 10.2). Answers keep their order across packets. An additional record set (for example the SRV, TXT and address records that follow a PTR answer) goes whole into the first packet with room, or is left out; it never opens a packet while there are answers and is never split.

The additional section of a response carries the records a querier needs next: a PTR answer is followed by the SRV, TXT and address records, an SRV answer by the address records, and an A or AAAA answer by the host's records of the other address type (RFC 6762 section 6.2). A record already in the Answer section is not repeated, a host with a single address family adds nothing, and a service whose `host_ownership` is `external` has no address records to add. Additional records that do not fit are left out whole.

The TC bit is never set on a multicast or QU response (RFC 6762 section 18.5). A legacy unicast reply cannot be split: it is one packet that repeats the question, takes whole record sets in order while they fit 1452 bytes including the question, and sets TC when any record set was left out.

Announcements and goodbyes are packed the same way. Each announcement round is one burst: the PTR, SRV, TXT and address records, the subtype PTRs when `announce_subtypes` is set and the service type enumeration PTR when `respond_to_meta_queries` is set all travel together in the Answer section, in one packet when they fit and in several sent back to back when they do not. The exception is a record held by the [rate limit](#rate-limit), which follows in a later burst when its second is up. The stop goodbye and the goodbye for a changed identity are bursts of TTL 0 records in the same way, and every announced record is withdrawn exactly once; the enumeration PTR is never withdrawn.

### Rate limit

A record is multicast at most once a second per interface (RFC 6762 section 6). The history is kept per server, which is per interface, and covers every record a multicast response or announcement carried, additional records included. Answers sent while the server announces share that history with the announcements, so an answer and an announcement never multicast the same record within a second. A response whose records were multicast less than a second ago is delayed, never dropped: it stays pending on the one delay timer and goes out as soon as its records may be multicast again. A response that mixes records that may go out with records that may not is split: the first are sent at their normal time and the others in a later packet burst, and an RRset never waits longer than its own limit. The members of a unique RRset are never sent apart, so the RRset waits for its most recently multicast member. An additional record multicast within the last second is left out of the response, unless `service_options::rate_limit_additionals` is `false`, which adds it whatever the limit and still records it as multicast (see [rate_limit_additionals](options/rate_limit_additionals_in_service_options.md)). When another responder multicasts one of the server's records with identical data but less than half the server's own TTL for it, the live server multicasts the record again so that caches keep it for its full TTL (RFC 6762 section 6.6); a record with TTL 0 is a goodbye and is ignored. The correction joins the pending response, so it takes the response delay and the one-second limit and is never sent at once.

A query with a non-empty Authority section is a probe. Answering a probe by multicast waits only until 250 ms have passed since the last multicast for the record sets the probe asks for; every other record in the same send, ordinary answers and announcements alike, keeps the one-second limit, and RRsets stay whole. A record set that the probe and another query or an announcement both ask for goes out once, at the 250 ms floor. This is not configurable: one send at the floor answers the probe and the other ask at the earliest moment, with the least traffic. A probe question with the QU bit is always answered by unicast. Goodbyes and unicast answers (QU and legacy unicast) are never delayed by the limit. Every other multicast obeys it, announcements included; there is no announcement exemption. An announcement round sends at once the records not multicast in the last second and holds the others, whole per RRset, until their second is up, also while the server is still announcing. A record answered by multicast shortly before `update_service_info()` therefore goes out up to a second after the update's round, while the records the update changed go out with the round. Stopping the server, resetting it to probing and a re-probe discard the delayed answers and the held announcement records.

### Error reporting

Fire-and-forget send failures (probe, announce, response, goodbye sends) and the other failures listed below are reported through the `service_options::on_error` field:

```cpp
mdnspp::service_options opts{
    .on_error = [](std::error_code ec, std::string_view context)
    {
        std::cerr << context << ": " << ec.message() << std::endl;
    },
};
```

The handler receives the error code and a context string identifying the failure site. Without a handler, send errors are silently ignored. A fatal receive error is not reported here; it completes `on_ready` and `on_done` (see [async_start](#async_start)).

| Context | Failure |
|---------|---------|
| `"probe send"` | sending a probe query; also `mdns_error::probe_too_large` when a live server's re-probe grew past `max_probe_payload` (8952 bytes of DNS payload by default) and the server stopped instead of sending it |
| `"announcement send"` | sending an announcement round at its scheduled time, with its meta-query and subtype PTRs |
| `"response send"` | sending a multicast or QU unicast answer, or announcement records the rate limit held and sent later |
| `"legacy unicast response"` | answering a legacy unicast query (RFC 6762 section 6.7) |
| `"record too large to send"` | a record that cannot fit a packet of at most 9000 bytes including the IP and UDP headers; the record is left out (`std::errc::message_size`), once per response |
| `"goodbye send"` | sending the goodbye on `stop()` or after a fatal receive error |
| `"interface enumeration"` | enumerating interfaces to resolve the families `auto_address` asks for; the addresses stay unresolved |
| `"egress interface lookup"` | opening, connecting or reading the local address of the throwaway socket that finds the interface an unbound server sends on, for example `network_unreachable` on a host with no route to the group; the addresses stay unresolved |

### Accessors

```cpp
const socket_type& socket()     const noexcept;
      socket_type& socket()           noexcept;
const timer_type&  timer()       const noexcept;  // probe and announce schedule
      timer_type&  timer()             noexcept;
const timer_type&  delay_timer() const noexcept;  // delayed multicast responses
      timer_type&  delay_timer()       noexcept;
const timer_type&  tc_timer()    const noexcept;  // truncated-query delay
      timer_type&  tc_timer()          noexcept;
const timer_type&  recv_timer()  const noexcept;  // receive loop timer
      timer_type&  recv_timer()        noexcept;
```

The server uses four timers: `timer()` for the probe and announce schedule (initial probe delay, probe and announce intervals, update announcements, the deferred re-probe), `delay_timer()` for the RFC 6762 section 6 random delay of multicast responses (20--120 ms), `tc_timer()` for the delay of truncated queries (the earliest deadline of the pending sequences), and `recv_timer()` for the internal receive loop.

## Lifecycle

The server progresses through five states:

| State | Description | Handler activity |
|-------|-------------|------------------|
| **idle** | Constructed but `async_start()` not yet called. | — |
| **probing** | Sending probe queries (3 probes at 250 ms intervals) for the instance name and hostname. Incoming responses and simultaneous probes are checked for conflicts (§8.1, §8.2.1). | `stop()` here fires `on_ready` with `operation_canceled`; the first probing sends no goodbye, while re-probing (after a live conflict or a renaming update) a goodbye withdraws the last announcement. |
| **announcing** | Sending the unsolicited announcement burst (`announce_count` packets; the waits start at `announce_interval` and grow by `announce_growth_factor`, doubling by default, after each one). An update starts the round over. | Answering matching queries, unless `respond_while_announcing` is `false`; `stop()` here fires `on_ready` with `operation_canceled`; a goodbye is sent. |
| **live** | Responding to matching queries; post-probe conflict monitoring active (§9): a conflicting response re-enters probing under the same names. | `on_ready` has fired with `std::error_code{}`. |
| **stopped** | `stop()` called, conflict resolution failed permanently, or a fatal receive error. | `on_done` has fired after teardown, with `std::error_code{}` or the fatal receive error. |

```
idle -> probing -> announcing -> live -> stopped
           |   \                  |        ^
           |    -> (rename) ------+--------|   <- on_conflict returned a new name for the contested field: re-probe
           |                      |        |
            -> (give up) ---------+--------    <- on_conflict returned std::nullopt or an unusable name:
                                                  on_ready(probe_conflict), teardown, on_done({})
```

A conflict during probing invokes `service_options::on_conflict`. A conflict seen while announcing or live first resets the server to probing under the same names, without the callback; if that probing finds no conflict the server goes live again with its names unchanged, and, as in every round of probing, a response that arrives before the first probe is ignored. If the re-probe meets a conflict, the callback is invoked as during startup. The callback reports which name is contested (`conflict_info::owner`). If it returns a replacement name, the name replaces that owner's field, the instance name for `service_instance` or `service_info::hostname` for `hostname`, and probing restarts with it (rate-limited per §8.1). A returned name that is empty, the root name or not encodable is refused: the server reports `mdns_error::invalid_name` through `on_error` with the context `"conflict rename"` and tears down as below. If the callback returns `std::nullopt` (or no callback is set), the server tears down: `on_ready` fires with `mdns_error::probe_conflict`, the full teardown runs (no goodbye is sent, since this teardown is not `stop()`), and `on_done` fires with `std::error_code{}`.

### Threading and callback contract

- All callbacks (`on_ready`, `on_done`, `on_conflict`, `on_query`, `on_tc_continuation`, `on_error`) fire on the executor.
- A callback may call `stop()`. Only the completion handlers `on_ready` and `on_done`, and so a coroutine awaiting `async_start` or `async_run`, may destroy the server from within themselves; `on_query`, `on_conflict`, `on_error` and `on_tc_continuation` must NOT.
- `stop()` and destruction complete a pending `on_ready` with `std::errc::operation_canceled` (when not yet live) and always complete `on_done` — pending handlers are never silently dropped. Destruction posts them through the executor, so they run after the destructor returned.

## Supporting Types

### service_info

```cpp
struct service_info {
    dns_name                   service_name;   // e.g. "MyApp._http._tcp.local."
    dns_name                   service_type;   // e.g. "_http._tcp.local."
    dns_name                   hostname;       // e.g. "myhost.local."
    uint16_t                   port{0};
    uint16_t                   priority{0};    // SRV priority (lower = preferred)
    uint16_t                   weight{0};      // SRV weight (load balancing)
    std::vector<ip_address>    addresses;      // both families, e.g. {make_ip_address("192.168.1.10")}
    std::vector<service_txt>   txt_records;    // RFC 6763 key/value entries
    std::vector<std::string>   subtypes;       // e.g. {"_printer"} for subtype enumeration
    bool                       auto_address{false}; // set by make() for an owned host; see service_info docs
    host_ownership             host_ownership{host_ownership::owned}; // owned or external; see service_info docs
};
```

Defined in `<mdnspp/service_info.h>`; full reference in [service_info](service_info.md). Describes the service to announce. The `subtypes` field lists DNS-SD subtype labels (RFC 6763 section 7.1) for subtype-filtered discovery and optional subtype announcement (see `service_options::announce_subtypes`).

The validated factory `service_info::make()` derives `service_name`, `service_type`, and `hostname` from an instance label and a service type, and chooses the host ownership. Given a `hostname` option it returns an `owned` host and sets `auto_address`: the server then resolves each address family missing from `addresses` from the announcing interface at `async_start` and after every `update_service_info()` (RFC 6762 section 6.2; see [service_info](service_info.md)). Without a `hostname` option the host is `external`: the service publishes PTR, SRV and TXT only and the OS responder publishes the host's addresses:

```cpp
auto info = mdnspp::service_info::make("MyApp", "_http._tcp", 8080);
```

Alternatively, use C++20 designated initializers for the fully explicit form:

```cpp
mdnspp::service_info info{
    .service_name = "MyApp._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "myhost.local.",
    .port         = 8080,
    .addresses    = {mdnspp::make_ip_address("192.168.1.10")},
    .txt_records  = {{"path", "/index.html"}},
    .subtypes     = {"_printer"},
};
```

### query_callback

```cpp
using query_callback = move_only_function<void(const endpoint&, dns_type, response_mode)>;
```

Called when a matching mDNS query is received. Set via [`service_options::on_query`](service_options.md).

| Parameter | Type | Description |
|-----------|------|-------------|
| `sender` | `endpoint` | The querier's address and port |
| `qtype` | `dns_type` | The record type requested (PTR, SRV, A, etc.) |
| `mode` | `response_mode` | `unicast` if the QU bit was set (RFC 6762 section 5.4), `multicast` otherwise |

### service_txt

```cpp
struct service_txt {
    std::string                key;
    std::optional<std::string> value;
};
```

Defined in `<mdnspp/records.h>`. Represents a single RFC 6763 TXT key/value pair. Key-only entries have `value == std::nullopt`.

## Usage Example

```cpp
// Announce an HTTP service on port 8080, print incoming queries.

#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

#include <iostream>
#include <thread>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_info info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname     = "myhost.local.",
        .port         = 8080,
        .addresses    = {mdnspp::make_ip_address("192.168.1.69")},
        .txt_records  = {{"path", "/index.html"}},
    };

    mdnspp::service_options opts;
    opts.on_query = [](const mdnspp::endpoint &sender, mdnspp::dns_type qtype, mdnspp::response_mode mode)
    {
        std::cout << sender << " queried qtype=" << to_string(qtype)
                  << " (" << to_string(mode) << ")" << std::endl;
    };

    mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};

    std::thread shutdown{[&srv] {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        srv.stop(); // safe from any thread; goodbye is sent on the executor
    }};

    std::cout << "Serving MyApp._http._tcp.local. on port 8080 (30s then auto-stop)" << std::endl;
    srv.async_start(
        [](std::error_code ec)
        {
            if (ec)
                std::cerr << "start failed: " << ec.message() << std::endl;
        },
        [&ctx](std::error_code)
        {
            ctx.stop(); // teardown complete, goodbye sent
        });
    ctx.run();

    shutdown.join();
}
```

## Multiple Servers on One Context

Multiple `service_server` instances can share the same executor. Each server
creates its own socket, and the context multiplexes all of them. This works
with both default_policy and asio_policy.

```cpp
mdnspp::context ctx;

mdnspp::service_server http_srv{ctx, http_info};
mdnspp::service_server ssh_srv{ctx, ssh_info};

http_srv.async_start();
ssh_srv.async_start();
ctx.run(); // drives both servers
```

Servers on one context may share a hostname. Standalone owned servers must advertise identical address sets, and
stopping one of them withdraws the shared host records from peer caches. Use `host_ownership::external` or a
`nic_group` to share a host without those limits; see
[Several services on one hostname](service_info.md#several-services-on-one-hostname).

The same applies to mixing types -- an `observer` and a `service_server` can
share a context, as can any combination of mdnspp components.

## See Also

- [service_options](service_options.md) -- controls probing, announcing, goodbye, conflict resolution
- [mdns_options](mdns_options.md) -- TC accumulation, known-answer suppression, query backoff tunables
- [service_discovery](service_discovery.md) -- discover services announced by servers
- [resolved_service](resolved_service.md) -- the aggregated service type
- [observer](observer.md) -- passively listen to all mDNS traffic
- [Socket Options](../socket-options.md) -- network interface selection, multicast TTL, loopback control
- [tc-handling](../rfc/tc-handling.md) -- RFC 6762 §6 truncated-response accumulation
- [duplicate-suppression](../rfc/duplicate-suppression.md) -- RFC 6762 §7.4 known-answer suppression
