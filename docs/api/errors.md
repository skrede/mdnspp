# Errors

How mdnspp reports failures: the `mdns_error` enum, the `std::error_code`
conventions shared by all peers, and where errors surface.

## Header

```cpp
#include <mdnspp/mdns_error.h>
```

Included transitively by every `basic_*` header.

## mdns_error enum

```cpp
namespace mdnspp {

enum class mdns_error : uint32_t
{
    socket_error    = 1,
    no_interfaces   = 2,
    parse_error     = 3,
    send_failed     = 4,
    receive_failed  = 5,
    timeout         = 6,
    not_implemented = 7,
    probe_conflict       = 8,
    invalid_ipv4_address = 9,
    invalid_ipv6_address = 10,
    invalid_name         = 11,
    invalid_argument     = 12,
    probe_too_large      = 13
};

}
```

`mdns_error` is registered as a `std::error_code` enum
(`std::is_error_code_enum`), so values convert implicitly:

```cpp
std::error_code ec = mdnspp::mdns_error::probe_conflict;
if (ec == mdnspp::mdns_error::probe_conflict) { /* ... */ }
```

The category name is `"mdns"`; `ec.message()` yields a human-readable string
(e.g. `"name conflict detected during probing"`).

`invalid_name` and `invalid_argument` map to the generic condition
`std::errc::invalid_argument`: `ec == std::errc::invalid_argument` holds for
them as it does for a standard `invalid_argument` code, while
`ec == mdnspp::mdns_error::invalid_argument` matches only the library code. Every
other `mdns_error` value has no generic equivalent.

| Value | Meaning |
|-------|---------|
| `socket_error` | Socket construction or configuration failed. |
| `no_interfaces` | No usable network interfaces were found. |
| `parse_error` | A DNS message or record could not be parsed. |
| `send_failed` | A send operation failed. |
| `receive_failed` | A receive operation failed. |
| `timeout` | An operation timed out. |
| `not_implemented` | The requested operation is not implemented. |
| `probe_conflict` | RFC 6762 §8/§9 conflict resolution failed permanently; delivered to `basic_service_server`'s `on_ready` handler. |
| `invalid_ipv4_address` | `make_ip_address()` was given text without a colon that is not a dotted-quad IPv4 address. Reported to the caller of `make_ip_address()`; a server never reports it, since `service_info` holds typed addresses. |
| `invalid_ipv6_address` | `make_ip_address()` was given text with a colon that is not an IPv6 address, or an IPv6 address with a `%` zone. Reported to the caller of `make_ip_address()`; a server never reports it. |
| `invalid_name` | A DNS name failed validation: a bad escape (RFC 1035 §5.1), an empty label, a label over 63 octets or a name over 255 octets (RFC 1035 §2.3.4). The empty name and the root name are also rejected where a service or instance name is required. Also set for a service type that breaks the RFC 6763 §7 label rules. Returned by `dns_name::parse()`, `service_info::make()` and the name-taking `async_*` initiating functions; set on `ec` or thrown as `std::system_error` by both `basic_service_server` constructors for an empty, root or invalid `service_name`, `service_type` or `hostname`; delivered to server `on_ready` when the names cannot be encoded at start; reported through `on_error` with the context `"update_service_info"` when `update_service_info()` is refused for its names; and set on `ec` or thrown as `std::system_error` by `make_service_type()`, `watch()`, `unwatch()`, `query_service_type()` and `query_service_instance()` of the monitor and `watch()` and `unwatch()` of both group types. |
| `invalid_argument` | A non-name argument failed validation. Returned by `service_info::make()` for `port == 0`; set on `ec` or thrown as `std::system_error` by the observer, querier, service discovery, service monitor and service server constructors for invalid `mdns_options`, by the service server constructors for invalid `service_options`, and by the querier and service discovery constructors for a `query_options` `silence_timeout` or `max_duration` outside (0, 365 days]. |
| `probe_too_large` | The probe of a service does not fit in one packet: its questions plus the proposed SRV, TXT and owned address records exceed `service_options::max_probe_payload` bytes of DNS payload (8952 by default, the 9000-byte limit of RFC 6762 §17 less the IPv6 and UDP headers), or its TXT data exceeds 65535 bytes. A probe is never split, because RFC 6762 §8.2 requires that "the Authority Section must contain *all* the records and proposed rdata being probed for uniqueness". Set on `ec` or thrown as `std::system_error` by both `basic_service_server` constructors; reported through `on_error` with the context `"update_service_info"` when `update_service_info()` is refused; delivered to `on_ready` when the probe grows past the limit at start (addresses resolved at start, a group rename) or after an `on_conflict` rename; reported through `on_error` with the context `"probe send"` when that happens to a server that was already live; reported by `nic_group` through `nic_group_options::on_error` as `"service_server construction"`. |

## std::error_code conventions

All completion handlers receive a `std::error_code` as their first argument.
The library uses generic `std::errc` values for lifecycle conditions and
`mdns_error` for protocol-specific failures:

| Condition | Error code | Where |
|-----------|------------|-------|
| Natural completion | `std::error_code{}` (falsy) | Querier/discovery at the silence timeout; server `on_ready` when live; server and monitor `on_done` after `stop()` (completion with `std::error_code{}` once teardown has run: a stop, not a natural completion). |
| Cancelled by `stop()` or destruction | `std::errc::operation_canceled` | Observer `on_done`; monitor `on_done` on destruction; querier/discovery handlers (with the partial results accumulated so far); server `on_ready` when stopped before live, and server `on_ready` (when pending) and `on_done` on destruction. Pending handlers are never silently dropped while the executor runs; a destroyed peer posts its completion, which an executor destroyed undrained destroys uninvoked. |
| Fatal receive error | the socket's code (`std::errc::bad_file_descriptor` or `std::errc::operation_canceled`) | Every peer, never through `on_error`: querier and discovery handlers, with the payload collected so far (records, aggregated services or types); observer and monitor `on_done`; server `on_ready` (while probing or announcing) and then `on_done`, after the goodbye a `stop()` would send. The peer is stopped. |
| One-shot misuse: second start while running or after natural completion | `std::errc::operation_in_progress` | Every `async_*` initiating function; the running operation is unaffected. |
| One-shot misuse: start after `stop()` or a fatal receive error | `std::errc::invalid_argument` | Every `async_*` initiating function, also when an operation ran before; the stopped state is checked first. |
| Invalid `mdns_options` or query durations at construction | `mdns_error::invalid_argument` (equal to the condition `std::errc::invalid_argument`) | Thrown as `std::system_error` from the throwing constructors; set on `ec` in the non-throwing overloads. Covers every `mdns_options` rule (see [mdns_options](mdns_options.md#validation)) and the `query_options` `silence_timeout` and `max_duration` limits. |
| Invalid `service_options` at server construction | `mdns_error::invalid_argument` (equal to the condition `std::errc::invalid_argument`) | Thrown as `std::system_error` from the throwing constructors; set on `ec` in the non-throwing overloads. Validated fields include positive record TTLs, `probe_count >= 1`, the announce schedule, the probe ceiling and the probe waits up to one hour (see [service_options](service_options.md)). |
| Invalid service names at server construction, start or update | `mdns_error::invalid_name` (equal to the condition `std::errc::invalid_argument`) | Constructors: thrown or set on `ec`, reported before any option. Start: server `on_ready` when the names cannot be encoded. Update: `update_service_info()` refused through `on_error` (`"update_service_info"`). |
| Cache, socket, interface, encryption and one-shot misuse failures | `std::errc` values | `cache_options`, socket and interface options, encryption keys and options, and the one-shot misuse rows above keep the standard codes. |
| Invalid DNS name passed to an initiating function | `mdns_error::invalid_name` | `async_query`, `async_discover`, `async_browse`, `async_discover_subtype` reject the name up front and complete the handler with this code. |
| Invalid service or instance name passed to a request function | `mdns_error::invalid_name` | `watch`, `unwatch`, `query_service_type`, `query_service_instance` of the monitor and `watch`, `unwatch` of both group types validate synchronously: the error-code overload sets `ec` and posts nothing, the throwing overload throws `std::system_error`. |
| Permanent probe conflict | `mdns_error::probe_conflict` | Server `on_ready`; `on_done` then fires with `std::error_code{}` after teardown. |
| Probe of the service does not fit in one packet | `mdns_error::probe_too_large` | Server constructors (thrown or set on `ec`); `update_service_info()` refused through `on_error` (`"update_service_info"`); server `on_ready` when the probe grows past the limit while starting, or `on_error` (`"probe send"`) when the server was already live; `on_done` then fires with `std::error_code{}` after teardown. |

The asio socket's receive, send and construction errors and the asio timer's
ended waits are standard codes as well: asio's abort arrives as
`std::errc::operation_canceled`, a bad descriptor (a send after `close()`) as
`std::errc::bad_file_descriptor` in `std::generic_category()`, and any other
asio system error as a `std::system_category()` code with the native error
value. The throwing send and the throwing constructors throw the same codes
inside `std::system_error`. Compare them with `std::errc`, not with
`asio::error` enumerators.

A peer's socket must never be closed outside the library: not the native
handle of an `asio_socket` or a `default_socket`, and not the inner socket of
the encrypted socket. A close under a pending receive may never be reported
(on Linux with epoll the pending wait does not complete), so the peer never
completes its operation. Call `stop()`, or destroy the peer, to end it.

## Where errors surface

1. **Constructors.** Socket construction failures and invalid options
   (`mdns_error::invalid_argument` for `mdns_options` and query durations):
   throwing constructors throw `std::system_error`; each peer also provides
   a non-throwing overload with a trailing `std::error_code &ec` (ASIO
   convention).
2. **Completion handlers.** Lifecycle outcomes (success, cancellation,
   misuse, probe conflict, and a fatal receive error of any peer) arrive in
   the handler passed to the `async_*` initiating function, on the executor.
3. **`on_error` options fields.** Fire-and-forget send failures and the
   other failures that do not end the operation are reported through
   the `error_handler on_error{}`
   field of `service_options`, `monitor_options` and `query_options`
   (`observer_options` has none; an observer reports a fatal receive error
   through its `async_observe` handler). The handler receives the error code and a context
   string identifying the failure site. Without a handler these errors are
   silently ignored.
4. **`expected` returns.** Validation utilities return
   `mdnspp::expected<T, mdns_error>` instead of completing a handler:
   `dns_name::parse()` returns `mdns_error::invalid_name` on malformed input,
   and `make_service_type()` sets it on `ec` (or throws a `std::system_error`). (`mdnspp::expected`
   is the library's own type in every language standard, with the C++23 `std::expected` interface.)

## Example

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::querier q{ctx, mdnspp::query_options{
        .on_error = [](std::error_code ec, std::string_view context)
        {
            std::cerr << context << ": " << ec.message() << std::endl;
        },
    }};

    q.async_query("_http._tcp.local.", mdnspp::dns_type::ptr,
        [&ctx](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
        {
            if (ec == mdnspp::mdns_error::invalid_name)
                std::cerr << "malformed service type" << std::endl;
            else if (ec == std::errc::operation_canceled)
                std::cout << "stopped early with " << results.size() << " record(s)" << std::endl;
            else if (!ec)
                std::cout << "done: " << results.size() << " record(s)" << std::endl;
            ctx.stop();
        });

    ctx.run();
}
```

## See Also

- [callback_types](callback_types.md) -- the threading/re-entrancy/lifetime contract for handlers
- [service_server](service_server.md) -- `on_ready`/`on_done` outcome semantics
- [querier](querier.md), [service_discovery](service_discovery.md), [observer](observer.md) -- per-peer completion semantics
