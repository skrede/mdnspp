# query_options

## Overview

`query_options` controls the behavior of a querier or service discovery
instance: an optional per-record callback invoked as records arrive, an
optional error handler, a silence timeout that determines how long to
wait after the last relevant packet before completing, and a maximum duration
that bounds the whole operation. Construct with `query_options{}` and the
silence timeout is 3 seconds, the maximum duration 30 seconds, with no callbacks.

**Header:**

```cpp
#include <mdnspp/query_options.h>
```

Included transitively by `#include <mdnspp/defaults.h>`.

## query_options struct

```cpp
#include <mdnspp/callback_types.h>

namespace mdnspp {

struct query_options
{
    using record_callback = mdnspp::record_callback;
    using error_handler = mdnspp::error_handler;

    record_callback on_record{};
    error_handler on_error{};
    std::chrono::milliseconds silence_timeout{3000};
    std::chrono::milliseconds max_duration{30000};
};

}
```

`record_callback` and `error_handler` are defined in `<mdnspp/callback_types.h>` (included transitively).

## Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `on_record` | `record_callback` | `{}` (none) | Called once per parsed DNS record of each relevant response, one that carries at least one record named after the query (the queried name, or the service type for service discovery), with the sender endpoint and record variant. Records of other responses are not reported. A browse reports only the records it admits, each collected record once (see [`async_browse`](service_discovery.md#async_browse)). Records past an operation's bound (1024 from one sender address and 4096 in total, for a discovery, a query and a browse alike) are not reported. The callback may destroy the discovery or querier that calls it (see [`on_record`](#on_record)). |
| `on_error` | `error_handler` | `{}` (none) | Called on errors that do not end the operation, fire-and-forget send failures, with the error code and a context string (e.g. `"query send"`). A querier delivers a fatal receive error to its completion handler, not here; a service discovery still reports it here with the context `"receive"`. |
| `silence_timeout` | `std::chrono::milliseconds` | `3000` (3 seconds) | How long to wait after the last relevant packet before completing. Must be positive and at most 365 days: the peer constructors validate the options and reject any other value with `mdns_error::invalid_argument`, which also compares equal to `std::errc::invalid_argument`. |
| `max_duration` | `std::chrono::milliseconds` | `30000` (30 seconds) | The longest an operation runs, counted from its start, however often relevant packets restart the silence wait. Must be positive and at most 365 days: the peer constructors reject any other value with `mdns_error::invalid_argument`. The default and the limit are library choices. |

### on_record

Called each time a DNS record is parsed from a relevant mDNS response (see the
table above). The
callback receives the sender endpoint (address and port) and the record
variant. Use this for streaming output &mdash; printing or processing records as
they arrive rather than waiting for the final result set.

`on_record` may destroy the `service_discovery` or `querier` that calls it.
Nothing further is received, and the destructor completes the pending operation
with `std::errc::operation_canceled`, as any destruction with a pending
operation does. For `querier::async_query` and for the discovery's
`async_discover` and `async_discover_subtype`, the remaining records of that
packet are neither reported nor collected. `async_browse` does not report them
either, but it has already admitted the records of the packet it keeps when
`on_record` runs, so the services its canceled completion lists are derived
from records `on_record` never saw as well (see
[Completion](service_discovery.md#completion)).

**Default:** None (records are still accumulated internally).

```cpp
mdnspp::query_options opts{
    .on_record = [](const mdnspp::endpoint &sender,
                    const mdnspp::mdns_record_variant &rec)
    {
        std::visit([&](const auto &r) {
            std::cout << sender << " -> " << r << std::endl;
        }, rec);
    }
};
```

### on_error

Called when a fire-and-forget send fails or the receive loop encounters a
fatal error. The error code describes the failure; the string view names the
failure site. Without a handler, these errors are silently ignored.

An `on_error` that reports a failed browse follow-up send (`"follow-up send"`) or
a failed querier query sent after its delay (`"query send"` of a multicast
query) may destroy its owner. A callback invoked during an `async_*` call itself
must not destroy the object; this applies to `on_error` reporting a failed
unicast (QU) query, which is sent inside the call. No other context is covered.

**Default:** None.

```cpp
mdnspp::query_options opts{
    .on_error = [](std::error_code ec, std::string_view context)
    {
        std::cerr << context << ": " << ec.message() << std::endl;
    }
};
```

### silence_timeout

The silence timeout determines how long the querier or discovery instance
waits after receiving the last relevant packet before firing the completion
handler. A shorter timeout completes faster but may miss late responders; a
longer timeout catches slow devices but delays completion.

**Default:** `3000ms` (3 seconds) &mdash; a conventional mDNS default.

**Limit:** at most 365 days, the same limit as `max_duration` (see below).

```cpp
mdnspp::query_options opts{.silence_timeout = std::chrono::seconds(5)};
```

### max_duration

A one-shot operation ends at the silence timeout or at `max_duration` after it
started, whichever comes first, and then completes with what it collected and a
default-constructed (success) `std::error_code`. Without the bound a host on
the link that keeps sending relevant records would keep the operation open
without end, because every relevant packet restarts the silence wait. It
applies to every operation that takes `query_options`: the querier's
`async_query` and the `async_discover`, `async_discover_subtype`,
`async_browse` and `async_enumerate_types` operations of the service
discovery. The number of results is not capped, only the time.

**Default:** `30000ms` (30 seconds) &mdash; about ten default silence windows
and well past the last browse follow-up; a library choice, not an RFC value.

**Limit:** at most 365 days, a library choice: it is the receive loop's own
stand-in for no timeout, and a longer wait could overflow the clock a timer
computes its deadline with. A larger value, `std::chrono::milliseconds::max()`
included, is rejected with `mdns_error::invalid_argument` by the constructors of
the querier and the service discovery. To end an operation by silence only,
set a long `max_duration` within the limit, for example
`std::chrono::hours(24 * 365)`.

```cpp
mdnspp::query_options opts{.max_duration = std::chrono::seconds(10)};
```

## Usage Examples

### Minimal (all defaults)

```cpp
mdnspp::context ctx;

mdnspp::querier q{ctx};

q.async_query("_http._tcp.local.", mdnspp::dns_type::ptr,
    [&ctx](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
    {
        std::cout << results.size() << " record(s)" << std::endl;
        ctx.stop();
    });

ctx.run();
```

### With per-record callback

```cpp
mdnspp::context ctx;

mdnspp::service_discovery sd{ctx,
    mdnspp::query_options{
        .on_record = [](const mdnspp::endpoint &sender,
                        const mdnspp::mdns_record_variant &rec)
        {
            std::visit([&](const auto &r) {
                std::cout << sender << " -> " << r << std::endl;
            }, rec);
        }
    }
};

sd.async_discover("_http._tcp.local.",
    [&ctx](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
    {
        std::cout << "complete -- " << results.size() << " record(s)" << std::endl;
        ctx.stop();
    });

ctx.run();
```

### Custom silence timeout

```cpp
mdnspp::context ctx;

mdnspp::querier q{ctx,
    mdnspp::query_options{.silence_timeout = std::chrono::milliseconds(500)}
};
```

## See Also

- [querier](querier.md) -- the querier that uses `query_options`
- [service_discovery](service_discovery.md) -- service discovery that uses `query_options`
- [observer_options](observer_options.md) -- options for the observer (no silence timeout)
- [Socket Options](../socket-options.md) -- network-level configuration
