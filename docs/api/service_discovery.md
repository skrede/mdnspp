# service_discovery

Discovers mDNS services by type on the local network. Offers three levels of abstraction: `async_discover` returns raw DNS records, `async_browse` returns fully-resolved [`resolved_service`](resolved_service.md) values, and `async_enumerate_types` returns the available service types on the network. Subtype-filtered discovery is supported via `async_discover_subtype`.

## Header and Alias

| Form | Header |
|------|--------|
| `basic_service_discovery<P>` | `#include <mdnspp/basic_service_discovery.h>` |
| `mdnspp::service_discovery` (default_policy alias) | `#include <mdnspp/defaults.h>` |

```cpp
// Template form
template <policy_like P>
class basic_service_discovery;

// default_policy alias (from defaults.h)
using service_discovery = basic_service_discovery<default_policy>;
```

## Template Parameters

| Parameter | Constraint | Description |
|-----------|------------|-------------|
| `P` | satisfies `policy_like` | Provides `executor_type`, `socket_type`, and `timer_type`. See [policies](../policies.md). |

## Type Aliases

```cpp
using executor_type     = typename P::executor_type;
using socket_type       = typename P::socket_type;
using timer_type        = typename P::timer_type;
using enumerate_handler = move_only_function<void(std::error_code, std::vector<service_type_info>)>;
```

Callback types are defined in `<mdnspp/callback_types.h>` (included transitively):

```cpp
using record_callback    = mdnspp::record_callback;              // void(const endpoint&, const mdns_record_variant&)
using completion_handler = mdnspp::discovery_completion_handler; // void(std::error_code, std::vector<mdns_record_variant>)
using browse_handler     = mdnspp::browse_completion_handler;    // void(std::error_code, std::vector<resolved_service>)
using error_handler      = mdnspp::error_handler;                // void(std::error_code, std::string_view)
```

## Constructors

### Throwing

```cpp
explicit basic_service_discovery(executor_type ex,
                                 query_options opts = {},
                                 const policy_socket_options_t<P> &sock_opts = {},
                                 mdns_options mdns_opts = {});
```

Constructs the service discovery from an executor, optional [`query_options`](query_options.md) (per-record callback, error handler, silence timeout and maximum duration), optional socket options (network interface, multicast TTL, loopback; type `policy_socket_options_t<P>` — plain `socket_options` for the default and asio policies), and optional [`mdns_options`](mdns_options.md) (query backoff, TTL refresh tunables). Construct with just an executor for a 3-second silence timeout, a 30-second maximum duration and no per-record callback. Throws `std::system_error` on socket construction failure or invalid options (`mdns_error::invalid_argument`, e.g. a `silence_timeout` or `max_duration` that is not positive or exceeds 365 days).

### Non-throwing

```cpp
basic_service_discovery(executor_type ex,
                        query_options opts,
                        const policy_socket_options_t<P> &sock_opts,
                        mdns_options mdns_opts,
                        std::error_code &ec);
```

Same as the throwing constructor, but sets `ec` instead of throwing on failure. All parameters must be provided explicitly (no defaults).

`basic_service_discovery` is non-copyable and non-movable (receive-loop and timer handlers capture `this`).

## Methods

### async_discover

```cpp
bool async_discover(std::string_view service_type, completion_handler on_done,
                    response_mode mode = response_mode::multicast);
```

Returns `true` when the discovery starts and `false` when it is rejected (an invalid `service_type`, a second operation, or a call after `stop()`); a rejected call still completes `on_done`, as described under One operation per instance. The asio adapter binds the handler's cancellation slot only to an operation that started, so cancelling a rejected call has no effect on the running one.

Sends a PTR query for `service_type` to the mDNS multicast group and collects **raw DNS records** until the silence timeout expires or `max_duration` has passed since the start, whichever comes first. The `on_done` handler receives all accumulated records (PTR, SRV, A, AAAA, TXT) as a flat vector. The query carries no known answers: a one-shot discovery starts with an empty result buffer, so its Answer section is always empty. Only records carried in response packets (QR=1) are collected — known-answer lists and probe proposals in query packets are ignored. When `mode` is `response_mode::unicast`, the QU bit (RFC 6762 section 5.4) is set in the outgoing query; multicast (QM) queries are delayed by a random 20–120 ms interval per section 5.2. A discovery keeps at most 1024 records from one sender address (the address without the port) and at most 4096 in total, counting every record of a relevant packet, duplicates included; both are library choices equal to the record cache's default `max_entries_per_origin` and `max_entries`. A record past either bound is not collected, is not reported through `on_record` and does not restart the silence wait, which a packet that collects nothing leaves running. Senders that vary their source address are limited only by the total, as for the cache.

An invalid `service_type` (failing name validation: escapes per RFC 1035 §5.1, length limits per RFC 1035 §2.3.4) is rejected up front: the handler completes with `mdns_error::invalid_name` and no query is sent. The empty name and the root name (`"."`) are rejected the same way.

Use this when you need access to individual DNS records. To get fully-resolved services instead, use `async_browse`.

### async_browse

```cpp
bool async_browse(std::string_view service_type,
                  browse_handler on_done,
                  response_mode mode = response_mode::multicast);
```

Returns `true` when the browse starts and `false` when it is rejected, with the same rules and the same asio slot binding as `async_discover`.

Higher-level alternative to `async_discover`. Sends the same PTR query, but internally calls [`aggregate()`](resolved_service.md) on the collected records at the silence timeout, delivering fully-resolved [`resolved_service`](resolved_service.md) values with hostname, port, addresses, and TXT entries already correlated by the rules of `aggregate()`: a goodbye (TTL 0) seen during the browse removes its instance, and the services are sorted by instance name. When `mode` is `response_mode::unicast`, the QU bit (RFC 6762 section 5.4) is set in the outgoing query. Invalid service types, including the empty name and the root name, are rejected up front with `mdns_error::invalid_name`.

**Follow-up queries.** RFC 6763 section 12: "Clients MUST be capable of functioning correctly with DNS servers (and Multicast DNS Responders) that fail to generate these additional records automatically, by issuing subsequent queries for any further record(s) they require." A browse therefore asks for what a responder left out of its answer:

- an instance of the browsed type without an SRV or a TXT record is asked for both;
- an SRV target without an A or AAAA record is asked for both.

The first follow-up of a question goes out after the random delay of RFC 6762 section 5.2 (`response_delay_min` to `response_delay_max` of [`mdns_options`](mdns_options.md), 20-120 ms by default), then again after 1 s, 2 s and 4 s: a question is sent four times at most (the schedule and the count are library choices; RFC 6762 section 5.2 sets only the minimum spacing). At most 256 questions are live at once (a library choice); one sender address holds at most 64 of the 256 (a library choice), charged to the sender whose packet first planned a question for the instance (every question of an instance stays charged to that sender until the instance holds none; a browse has no local sender, as every question comes from an admitted packet), so one responder with many unanswered instances cannot take every slot and another sender's questions go out at their first due point. A question that used its four sends no longer counts but is not asked again, and questions that did not fit (at most 256 are kept) are asked as slots free, oldest first, within their sender's share, and skipped if their record has arrived. When the kept list is full, a question of a lightly loaded sender takes the place of the youngest kept question of the sender holding the most. Questions are batched into multi-question packets that stay within `max_query_payload`, and a question whose record has arrived is not sent. A failed follow-up send is reported through `query_options::on_error` with the context `"follow-up send"`. `async_discover` and `async_enumerate_types` send no follow-up queries.

**Silence.** The silence timeout restarts only when a received response is relevant: it carries a record owned by the browsed name, a record about an instance of the browsed type, an address of such an instance's SRV target, or the answer to a follow-up question. Sending a follow-up does not restart it. A responder that never answers its follow-ups therefore ends the browse at the silence timeout with its partial result (the instance name without hostname, port or addresses); with the default 3 s timeout that is after two follow-up sends. The browse also ends at `max_duration` after it started (see [`query_options`](query_options.md#max_duration)), so a host that keeps sending relevant records cannot keep it open.

**Admission.** A browse collects only the records of a response that bear on the browsed type: a record owned by the browsed name, an SRV or TXT record of an instance a PTR record of the browsed name names or whose service type is the browsed name, an address of the SRV target of such an instance, and the answer to a follow-up question. The other records of a relevant packet are neither collected, reported through `on_record` nor counted. A record identical to one already collected (same name, type, class and data), a repeated goodbye and a record a collected goodbye cancels are neither collected nor reported, use no part of the cap and do not restart the silence wait; the result uses the longest lifetime seen for a record. A browse keeps at most 1024 records from one sender address (the address without the port) and at most 4096 in total; both are library choices equal to the record cache's default `max_entries_per_origin` and `max_entries`. A record from a sender at its share, or any record once the total is reached, goodbyes included, is dropped, is not reported through `on_record` and does not restart the silence wait. Senders that vary their source address are limited only by the total, as for the cache.

**Address changes.** The address records of a host re-plan the follow-ups of the instances that target it for the first four changes of whether the host has an address (a library choice); later changes leave those plans as they are, so a host that alternates an address and its goodbye cannot make every packet re-plan all its instances. The result still lists every collected address.

**Scope.** The result lists the instances that a PTR record owned by the browsed name names. An instance no PTR names is listed when its service type, the labels after its first, is the browsed name, so an SRV record of such an instance lists it without a PTR. Instances of other service types that arrive in the same response packets are not listed. A browse of a subtype name (`async_discover_subtype` builds one for the raw records) lists only the instances its PTR names.

**Order.** A browse resolves the records it collected as one snapshot with [`aggregate()`](resolved_service.md): a goodbye wins wherever it sits among them, and the order of arrival does not change the result. The service monitor, in contrast, follows arrival time across packets, so a record that arrives after its goodbye lists the instance again there. Plain mDNS records are not authenticated: any host on the link can answer a browse. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

### One operation per instance

The three operations (`async_discover` — including `async_discover_subtype` — `async_browse`, and `async_enumerate_types`) are mutually exclusive: exactly ONE operation per instance lifetime. Starting a second operation while the first runs or after it completed completes the supplied handler with `std::errc::operation_in_progress`; starting after `stop()`, or after a fatal receive error stopped the discovery, completes it with `std::errc::invalid_argument`, also when an operation ran before. The running operation is unaffected, and the buffers behind `results()` and `services()` are never shared between operations. Construct a new instance per operation. Every rejection, an invalid service type or subtype label included, is posted by value: it runs on the next drain even if the discovery is destroyed meanwhile.

### async_enumerate_types

```cpp
void async_enumerate_types(enumerate_handler on_done,
                           response_mode mode = response_mode::multicast);
```

DNS-SD service type enumeration (RFC 6763 section 9). Queries `_services._dns-sd._udp.local.` and collects PTR responses until the silence timeout expires or `max_duration` has passed since the start, whichever comes first. Each PTR response is parsed into a [`service_type_info`](#service_type_info) value. The `on_done` handler receives the complete list of discovered service types. At most 1024 types from one sender address and 4096 in total are listed (library choices equal to the record cache's default caps); a type past either bound, one that is not a well-formed service type (see [`make_service_type`](#make_service_type)), or one in the subtype form (section 9 defines the answer as the two-label service name plus the domain) is not listed and does not restart the silence wait. Service types that differ only in ASCII case are one type and are listed once, with the spelling received first (DNS names compare without regard to ASCII case, RFC 6762 section 16).

Subject to the same one-operation-per-instance rule as `async_discover` and `async_browse`. It returns nothing: a rejected call is reported only through `on_done`.

```cpp
mdnspp::context ctx;
mdnspp::service_discovery sd{ctx};

sd.async_enumerate_types(
    [&ctx](std::error_code ec, std::vector<mdnspp::service_type_info> types)
    {
        if (!ec)
        {
            for (const auto &t : types)
                std::cout << t.type_name << "." << t.protocol << " (" << t.domain << ")" << std::endl;
        }
        ctx.stop();
    });

ctx.run();
```

### async_discover_subtype

```cpp
void async_discover_subtype(std::string_view service_type,
                            std::string_view subtype_label,
                            completion_handler on_done,
                            response_mode mode = response_mode::multicast);
```

Subtype-filtered discovery (RFC 6763 section 7.1). Constructs the subtype query name `_subtype._sub._service._tcp.local.` and delegates to `async_discover`. The `on_done` handler receives raw DNS records matching the subtype. An invalid, empty or root `service_type` completes the handler with `mdns_error::invalid_name` and sends no query, as does a `subtype_label` that is not exactly one label in presentation form (a dot that belongs to the subtype is written `\.`, as in `service_type_info::subtype`) or that makes the query name longer than 255 octets. It returns nothing, although the `async_discover` it delegates to returns whether the discovery started.

```cpp
mdnspp::context ctx;
mdnspp::service_discovery sd{ctx};

sd.async_discover_subtype("_http._tcp.local.", "_printer",
    [&ctx](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
    {
        if (!ec)
            std::cout << "Found " << results.size() << " subtype records" << std::endl;
        ctx.stop();
    });

ctx.run();
```

### Completion

When the silence timeout elapses, or `max_duration` has passed since the operation started (whichever comes first; this holds for `async_discover`, `async_discover_subtype`, `async_browse` and `async_enumerate_types` alike), the receive loop and the pending first-query delay are stopped and the handler completes once with a default-constructed (success) `std::error_code`. Silence, the deadline, `stop()` and a fatal receive error share one completion: whichever comes first completes the operation, and the others find nothing pending. A host that keeps sending relevant records can therefore no longer keep an operation open past `max_duration`.

**Fatal receive error** (`std::errc::bad_file_descriptor` or `std::errc::operation_canceled` reported by the socket): the discovery stops as at the silence timeout and the handler completes once with that error and the payload collected so far: the records in arrival order for `async_discover`, the services aggregated as at a natural completion for `async_browse`, the types in arrival order for `async_enumerate_types`. A fatal error before any answer completes with the error and an empty payload. It is not reported through `on_error`.

**Destruction with a pending operation**: the destructor posts the handler with `std::errc::operation_canceled` and the payload collected so far (for `async_browse`, the services aggregated at destruction) to the executor; it runs on the next drain, never inside the destructor, and holds no reference to the discovery. An executor destroyed without running it destroys the handler uninvoked (`asio::use_future` then reports `std::future_errc::broken_promise`).

The completion handler may destroy the `service_discovery`. Work the backend has already queued for it (a silence, receive or delayed-send completion, which an asio backend still runs with success after the timer or socket was cancelled) then finds the object gone and does nothing.

`on_record` may destroy the `service_discovery` during `async_discover`, `async_discover_subtype` and `async_browse`: nothing further is reported, and the destructor posts the pending operation's completion with `std::errc::operation_canceled`. During `async_discover` and `async_discover_subtype` the remaining records of that packet are neither reported nor collected. During `async_browse` they are not reported either, but the browse has already admitted the records of the packet it keeps (see Admission) when `on_record` runs, so the services its canceled completion lists are derived from every record it admitted from that packet, including records `on_record` never saw. During `async_browse`, an `on_error` that reports a failed follow-up send may also destroy the discovery: no further follow-up is sent, nothing is re-armed, and the operation completes with `operation_canceled`. An `on_error` that calls `stop()` there instead ends the send the same way: no further packet of that follow-up batch is sent and `on_error` is not called for it again. A callback invoked during `async_discover`, `async_discover_subtype`, `async_browse` or `async_enumerate_types` itself (`on_error` for a failed unicast query, which is sent inside the call) must not destroy the discovery. No destroy claim is made for any other `on_error` context.

### stop

```cpp
void stop();
```

Idempotent; posts teardown to the executor. The pending completion handler fires with `std::errc::operation_canceled` and the partial results accumulated so far. If `async_browse` was used, the services of the browsed type are derived from the records the browse holds before invoking the handler. If `async_enumerate_types` was used, the enumerated types collected so far are delivered. Destruction with a pending operation posts the handler with `operation_canceled` instead (see Completion) — pending handlers are never silently dropped.

### Error reporting

Fire-and-forget send failures are reported through the `query_options::on_error` field (`error_handler`, `void(std::error_code, std::string_view)`). The context string identifies the failure site (`"query send"`, `"enumerate send"`, `"follow-up send"`). Without a handler, these errors are silently ignored. A fatal receive error is not reported there: it completes the pending operation (see Completion).

### results

```cpp
const std::vector<mdns_record_variant>& results() const noexcept;
```

Returns accumulated raw records. Populated during either `async_discover` or `async_browse`; a browse holds only the records it admitted, each once (see Admission under `async_browse`). The buffer remains valid after completion; the completion handler receives a copy.

Thread safety: the buffer is mutated on the executor thread while the operation is in flight. Read it only after completion or from the executor thread.

### services

```cpp
const std::vector<resolved_service>& services() const noexcept;
```

Returns aggregated resolved services produced by `async_browse`. Empty until browse completes (either via silence timeout or `stop()`). Same thread-safety contract as `results()`.

### Accessors

```cpp
const socket_type& socket() const noexcept;
      socket_type& socket()       noexcept;
const timer_type&  timer()  const noexcept;
      timer_type&  timer()        noexcept;
const timer_type&  delay_timer() const noexcept;
      timer_type&  delay_timer()       noexcept;
      timer_type&  follow_up_timer_for_test() noexcept;
```

`timer()` drives the silence timeout of the receive loop; `delay_timer()` holds the random 20--120 ms delay before a multicast (QM) query is sent (RFC 6762 section 5.2). `follow_up_timer_for_test()` returns the timer that schedules the follow-up queries of a browse and `deadline_timer_for_test()` the timer that ends an operation at `max_duration`; both exist for tests.

## async_discover vs async_browse

| | `async_discover` | `async_browse` |
|-|------------------|----------------|
| **Returns** | `std::vector<mdns_record_variant>` | `std::vector<resolved_service>` |
| **Aggregation** | Manual -- call `aggregate()` yourself | Automatic -- handled internally |
| **Follow-up queries** | None | SRV, TXT, A and AAAA of instances the responder left incomplete |
| **Use when** | You need raw DNS records | You want service details ready to use |

## Supporting Types

### service_type_info

```cpp
struct service_type_info
{
    std::string service_type; // "_http._tcp.local", without a trailing dot or subtype
    std::string type_name;    // "_http"
    std::string protocol;     // "_tcp"
    std::string domain;       // "local"
    std::string subtype;      // "_printer" for "_printer._sub._http._tcp.local", else empty
};
```

Defined in `<mdnspp/service_type.h>` (in namespace `mdnspp`), included transitively by `<mdnspp/basic_service_discovery.h>`. Represents a parsed DNS-SD service type name. `service_type` holds the base type without the subtype prefix; `subtype` holds the subtype label in presentation form (a dot inside it stays escaped) and is empty when the name has none. Subtype labels compare without regard to ASCII case (RFC 6763 section 7.1), so compare `subtype` values with that rule, not with `==`.

### make_service_type

```cpp
service_type_info make_service_type(std::string_view text, std::error_code &ec);
service_type_info make_service_type(std::string_view text);
```

Free functions in namespace `mdnspp`, declared in `<mdnspp/service_type.h>`. The first overload carries the logic: it decomposes a DNS-SD service type name (e.g. `"_http._tcp.local."`) into type name, protocol, domain and optional subtype. It clears `ec` on success. On a malformed name it sets `ec` to `mdns_error::invalid_name` and returns a default-constructed `service_type_info`. The second overload calls the first and throws `std::system_error` carrying the same code. One trailing dot is accepted and is not part of `service_type` or `domain`.

A name is accepted when it follows RFC 6763 section 7:

- The service label is an underscore followed by 1 to 15 letters, digits or hyphens. The part after the underscore begins and ends with a letter or digit, has no two consecutive hyphens and contains at least one letter.
- The protocol label is `_tcp` or `_udp`. `_tcp`, `_udp` and `_sub` match without regard to ASCII case.
- The domain is one or more labels; every label is 1 to 63 octets and the name is at most 255 octets (RFC 1035 section 2.3.4).
- Label lengths and characters are those of the unescaped bytes, so a non-ASCII byte in the service label is rejected.
- The subtype form `<subtype>._sub.<service>.<proto>.<domain>` (RFC 6763 section 7.1) is accepted, and the subtype label need not begin with an underscore. [`service_info::make()`](service_info.md) rejects that form, because subtypes are the separate `subtypes` field.

```cpp
auto info = mdnspp::make_service_type("_http._tcp.local.");
// info.type_name == "_http"
// info.protocol  == "_tcp"
// info.domain    == "local"

std::error_code ec;
mdnspp::make_service_type("http.tcp.local", ec);
// ec == mdnspp::mdns_error::invalid_name
```

`async_enumerate_types` lists only the names this function accepts without a subtype; a response naming anything else is ignored.

## Usage Example

### Using async_browse (recommended)

```cpp
// Discover HTTP services and print resolved details.

#include <mdnspp/defaults.h>
#include <mdnspp/resolved_service.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_discovery sd{ctx};

    sd.async_browse("_http._tcp.local.",
        [&ctx](std::error_code ec, std::vector<mdnspp::resolved_service> services)
        {
            if (ec)
            {
                std::cerr << "browse error: " << ec.message() << std::endl;
            }
            else
            {
                std::cout << "Found " << services.size() << " service(s):" << std::endl;
                for (const auto& svc : services)
                    std::cout << "  " << svc.instance_name.str()
                              << " at " << svc.hostname.str() << ":" << svc.port << std::endl;
            }

            ctx.stop();
        });

    ctx.run();
}
```

### Using async_discover (raw records)

```cpp
// Discover HTTP services and manually aggregate records.

#include <mdnspp/defaults.h>
#include <mdnspp/records.h>
#include <mdnspp/resolved_service.h>

#include <iostream>
#include <variant>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_discovery sd{ctx,
        mdnspp::query_options{
            .on_record = [](const mdnspp::endpoint& sender,
                            const mdnspp::mdns_record_variant& rec)
            {
                std::visit([&](const auto& r) {
                    std::cout << sender << " -> " << r << std::endl;
                }, rec);
            }
        }
    };

    sd.async_discover("_http._tcp.local.",
        [&ctx](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
        {
            if (!ec)
            {
                auto services = mdnspp::aggregate(results);
                std::cout << "Resolved " << services.size() << " service(s) from "
                          << results.size() << " raw record(s)" << std::endl;
            }

            ctx.stop();
        });

    ctx.run();
}
```

## See Also

- [query_options](query_options.md) -- per-record callback and silence timeout configuration
- [resolved_service](resolved_service.md) -- the aggregated service type and `aggregate()` function
- [querier](querier.md) -- lower-level query for any record type
- [observer](observer.md) -- passively listen to all mDNS traffic
- [service_server](service_server.md) -- announce a service
- [service_options](service_options.md) -- server lifecycle and behavior control
- [Socket Options](../socket-options.md) -- network interface selection, multicast TTL, loopback control
