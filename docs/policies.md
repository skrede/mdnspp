# Policies

## Why policies?

mdnspp is policy-parameterized. Every public class template takes a policy
parameter:

```cpp
mdnspp::basic_observer<P>
mdnspp::basic_querier<P>
mdnspp::basic_service_discovery<P>
mdnspp::basic_service_server<P>
```

where `P` satisfies the `policy_like` concept.

This design exists for two reasons:

1. **Testability.** `mock_policy` replaces real sockets and timers with
   in-process fakes, so unit tests run without network access.
2. **Framework independence.** Swapping the policy swaps the entire I/O
   backend &mdash; native sockets, ASIO, or any custom executor &mdash; without
   changing application code.

## The policy_like concept

A policy must provide three associated types: an executor, a socket, and a
timer. Both socket and timer must be constructible from the executor (matching
ASIO convention). The socket-options constraints use
`policy_socket_options_t<P>`, which resolves to `P::socket_options_type` when
the policy declares one derived from `socket_options` (as the encrypted
policy does), and to plain `socket_options` otherwise.

```cpp
// policy_like<P>: the unified policy concept.
// A policy bundles an executor type with a socket type and timer type,
// both constructible from the executor (matching ASIO convention).
//
// Semantic requirements (not expressible in the concept):
//   - P::post(ex, fn) must be callable from any thread; the peers use it to
//     marshal stop()/update_* requests onto the executor.
//   - Work posted via P::post runs on the executor, serialized with socket
//     receive handlers and timer wait handlers.
template <typename P>
concept policy_like = requires
    {
        typename P::executor_type;
        typename P::socket_type;
        typename P::timer_type;
    }
    && socket_like<typename P::socket_type>
    && timer_like<typename P::timer_type>
    && std::constructible_from<typename P::socket_type, typename P::executor_type>
    && std::constructible_from<typename P::timer_type, typename P::executor_type>
    && std::constructible_from<typename P::socket_type, typename P::executor_type, std::error_code&>
    && std::constructible_from<typename P::timer_type, typename P::executor_type, std::error_code&>
    && std::constructible_from<typename P::socket_type, typename P::executor_type, const policy_socket_options_t<P>&>
    && std::constructible_from<typename P::socket_type, typename P::executor_type, const policy_socket_options_t<P>&, std::error_code&>
    && requires(typename P::executor_type ex, move_only_function<void()> fn)
    {
        P::post(ex, std::move(fn));
    };
```

`socket_like` requires `async_receive`, both `send` overloads (throwing and
`std::error_code&`), and `close`. A peer owns its socket: never close it from
outside the library (the native handle of `asio_socket` or `default_socket`,
or the inner socket of the encrypted socket). A close under a pending receive
may never be reported on Linux with epoll, so the peer never completes; call
`stop()`, or destroy the peer, instead. The `async_receive` handler is invoked with
the error code first (asio convention):

```cpp
move_only_function<void(std::error_code, const recv_metadata &, std::span<std::byte>)>
```

On error the metadata is empty and the data span is empty. `timer_like`
requires `expires_after`, `async_wait`, and `cancel`; `expires_after()` on a
pending wait, `cancel()` and destroying the timer complete that wait once with
an error equal to `operation_canceled`, posted through the executor (the asio
timer translates asio's abort to the generic `operation_canceled` code), never
inline and never dropped; every wait handler tests the error first. The contract is stated in full in
[Custom Policies](custom-policies.md#timer_like-concept). All handlers fire
on the policy executor; the library never locks around handler invocation
and relies on executor serialization.

## recv_metadata

Every received packet is accompanied by a `recv_metadata` value carrying
per-packet metadata extracted by the socket implementation:

```cpp
struct recv_metadata
{
    endpoint                  sender;
    std::optional<uint8_t>    ttl;
    uint32_t                  recv_ifindex{0};
    std::optional<ip_address> destination;
};
```

| Field | Type | Description |
|-------|------|-------------|
| `sender` | `endpoint` | Source address and port of the packet sender. |
| `ttl` | `std::optional<uint8_t>` | IP TTL (IPv4) or hop limit (IPv6) of the received packet. Extracted natively by both `default_socket` and `asio_socket` on Linux, macOS (`recvmsg` ancillary data), and Windows (`WSARecvMsg`). `std::nullopt` only when extraction is unavailable on the transport (e.g. custom policies, the inproc bus). |
| `recv_ifindex` | `uint32_t` | OS interface index on which the packet arrived (`IP_PKTINFO`). Zero when not available. |
| `destination` | `std::optional<ip_address>` | Destination address from the IP header of the received packet: the multicast group, or the local unicast address. `std::nullopt` when the platform reports none. See [ip_address](api/ip_address.md). |

The `ttl` field enables the receive TTL check (hardening; no RFC rule requires it):
responses with a TTL below `mdns_options::receive_ttl_minimum` (default 255) are silently
discarded, and queries are never dropped for their TTL. Responses where TTL extraction failed are handled according to
`mdns_options::unknown_ttl_policy` (`accept` by default for backward
compatibility with platforms that do not support TTL extraction).

See [recv_metadata API reference](api/recv_metadata.md) and
[Receive-Side TTL](rfc/receive-ttl.md) for platform extraction details.

## Policy-parameterized types

The following public types are parameterized on a policy:

```cpp
mdnspp::basic_observer<P>
mdnspp::basic_querier<P>
mdnspp::basic_service_discovery<P>
mdnspp::basic_service_server<P>
mdnspp::basic_service_monitor<P>
mdnspp::basic_nic_monitor<P>
mdnspp::basic_nic_group<P, Peers...>
```

`basic_nic_monitor<P>` monitors OS-level NIC change events (interface up/down,
address changes) and invokes callbacks on the policy executor.
`basic_nic_group<P, Peers...>` uses an owned `basic_nic_monitor` to
automatically create and destroy per-NIC instances of each peer type
(basic_service_monitor, basic_service_server, basic_observer) as interfaces
appear and disappear. See [NIC Group guide](nic-group.md) and
[nic_group API reference](api/nic_group.md).

## default_policy

**When to use:** standalone applications, no external dependencies, quick
prototyping.

- Include: `#include <mdnspp/defaults.h>`
- CMake target: `mdnspp::mdnspp`
- Type aliases: `mdnspp::observer`, `mdnspp::querier`,
  `mdnspp::service_discovery`, `mdnspp::service_server`,
  `mdnspp::service_monitor`, `mdnspp::nic_monitor`, `mdnspp::nic_group<Peers...>`,
  `mdnspp::dynamic_nic_group`, `mdnspp::nic_group_options` (each the `basic_*`
  template on `default_policy`) and `mdnspp::context` (`default_context`)
- Including `<mdnspp/defaults.h>` pulls in `default_policy` and its platform and
  system socket headers. A translation unit that must stay free of them, such as
  one written for `asio_policy` or a custom policy, includes the `basic_*.h`
  headers directly.
- Executor: `mdnspp::context` (wraps native sockets and a poll loop)

> **Important:** `ctx.run()` blocks until `ctx.stop()` is called. Without a
> `ctx.stop()` call, your program hangs indefinitely. Every completion
> callback must call `ctx.stop()` when work is done. This is the single most
> important thing to know about default_policy.

`ctx.run(std::error_code &)` and `ctx.poll_one(std::error_code &)` report an OS
poll failure other than signal interruption through `ec` and return; `ctx.run()`
and `ctx.poll_one()` throw `std::system_error` carrying the same code. A signal
interruption is retried and never reported. An exception thrown by a completion
handler or posted work propagates out of both forms. In debug builds, the
executor's thread check applies only while a thread is inside `run` or
`poll_one`, so a context may be run on a worker thread and its timers destroyed
on another thread after the worker joins.

A `default_timer` ended by `expires_after`, `cancel` or its destructor posts the
`operation_canceled` completion to the context. It runs in a later `run()` or
`poll_one()` (a stopped context keeps it queued until then) and is destroyed
uninvoked with the context. Queued work may own timers, sockets or peers of that
context; they are destroyed with it while the context is still usable.

`mdnspp::context ctx(ec)` reports a failure to create the context's wakeup
descriptor (on Windows also a Winsock start-up failure) through `ec`, and clears
`ec` on success; `mdnspp::context ctx` throws `std::system_error` carrying the
same code. A context whose construction reported an error is not usable:
`run(ec)` and `poll_one(ec)` report `std::errc::bad_file_descriptor`, and
`run()` and `poll_one()` throw it as `std::system_error`.

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/records.h>

#include <iostream>
#include <variant>

int main()
{
    mdnspp::context ctx;

    mdnspp::observer obs{ctx,
        mdnspp::observer_options{
            .on_record = [&](const mdnspp::endpoint &sender,
                             const mdnspp::mdns_record_variant &rec)
            {
                std::visit([&](const auto &r) {
                    std::cout << sender << " -> " << r << std::endl;
                }, rec);
                obs.stop(); // stop after first record
            }
        }
    };

    obs.async_observe([&ctx](std::error_code) {
        ctx.stop(); // ctx.stop() ends ctx.run()
    });

    ctx.run();
}
```

Multiple mdnspp components can share the same `mdnspp::context`. Each
component creates its own socket, and the context multiplexes all of them:

```cpp
mdnspp::context ctx;

mdnspp::service_server http_srv{ctx, http_info};
mdnspp::service_server ssh_srv{ctx, ssh_info};
mdnspp::observer       obs{ctx, mdnspp::observer_options{.on_record = on_record}};

http_srv.async_start();
ssh_srv.async_start();
obs.async_observe([&ctx](std::error_code) { ctx.stop(); });
ctx.run(); // drives all three
```

## asio_policy

**When to use:** ASIO-based applications that need completion tokens
(futures, coroutines, deferred operations).

- Include: `#include <mdnspp/asio.h>`
- CMake target: `mdnspp::asio`
- Executor: `asio::io_context&`

asio_policy types are written with the `basic_*` templates directly:

```cpp
mdnspp::basic_observer<mdnspp::asio_policy>
mdnspp::basic_querier<mdnspp::asio_policy>
```

ASIO free-function adapters accept any standard completion token:

| Adapter | Completion signature | Completes |
|---------|---------------------|-----------|
| `async_observe` | `void(std::error_code)` | On `stop()` (`operation_canceled`) |
| `async_query` | `void(std::error_code, std::vector<mdns_record_variant>)` | At the silence timeout |
| `async_discover` | `void(std::error_code, std::vector<mdns_record_variant>)` | At the silence timeout |
| `async_browse` | `void(std::error_code, std::vector<resolved_service>)` | At the silence timeout |
| `async_start` | `void(std::error_code)` | When the server is live (or on probe failure) |
| `async_run` | `void(std::error_code)` | After full teardown (`stop()` or probe failure) |

```cpp
#include <mdnspp/asio.h>
#include <mdnspp/basic_querier.h>
#include <mdnspp/records.h>

#include <iostream>

int main()
{
    asio::io_context io;

    mdnspp::basic_querier<mdnspp::asio_policy> q{io};

    mdnspp::async_query(q, "_http._tcp.local.", mdnspp::dns_type::ptr,
        [](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
        {
            if (ec)
                std::cerr << "query error: " << ec.message() << std::endl;
            else
                std::cout << "query complete -- " << results.size() << " record(s)" << std::endl;
        });

    io.run();
}
```

See [Async Patterns](async-patterns.md) for all completion token forms.

## mock_policy

**When to use:** unit testing without network access.

- Include: `#include <mdnspp/testing/mock_policy.h>`
- Namespace: `mdnspp::testing`
- Executor: `mdnspp::testing::mock_executor`

mock_policy provides `mock_socket` (with packet enqueue/send inspection) and
`mock_timer` (with manual fire/cancel control). The mock timer is built from
the executor and completes an aborted wait through it, like every shipped
timer, so a test runs `ex.drain_posted()` before it observes the abort.
Its `clock_type` is `mdnspp::testing::test_clock`, which only the test advances
(`test_clock::advance`), so the deadlines a peer takes from its policy clock are
deterministic.

```cpp
#include <mdnspp/testing/mock_policy.h>
#include <mdnspp/basic_observer.h>

mdnspp::testing::mock_executor ex;
mdnspp::basic_observer<mdnspp::testing::mock_policy> obs{ex};
```

## inproc_policy

**When to use:** in-process multicast simulation, deterministic multi-party
testing, process-local service registry, CI environments without multicast
networking.

- Include: `#include <mdnspp/inproc/inproc_policy.h>`
- CMake target: `mdnspp::inproc`
- Type alias: `mdnspp::inproc_policy` (steady_clock)
- Test alias: `mdnspp::inproc_test_policy` (test_clock) comes from
  `#include <mdnspp/inproc/inproc_test_policy.h>` and the CMake target
  `mdnspp::testing`, which links `mdnspp::inproc`
- Executor: `mdnspp::inproc::inproc_executor<>`

`inproc_policy` uses an explicit `inproc_bus` as the shared multicast medium.
No real sockets or OS networking is involved. The executor is created from the
bus and passed to each component.

```cpp
#include <mdnspp/inproc/inproc_policy.h>
#include <mdnspp/basic_service_server.h>
#include <mdnspp/basic_service_monitor.h>

mdnspp::inproc::inproc_bus<>      bus;
mdnspp::inproc::inproc_executor<> executor{bus};

mdnspp::basic_service_server<mdnspp::inproc_policy>  srv{executor, info};
mdnspp::basic_service_monitor<mdnspp::inproc_policy> mon{executor, opts};

srv.async_start();
mon.watch("_http._tcp.local.");
mon.async_start([&executor](std::error_code) { executor.stop(); });

executor.run();   // blocks until executor.stop() — same as ctx.run()
```

All components must share the same `executor` (and by extension the same `bus`).
An `inproc_timer` ended by `expires_after`, `cancel` or its destructor posts the
`operation_canceled` completion to the executor; it runs in the next `drain()`
or `run()` and is destroyed uninvoked with the executor. Queued work may own
timers or peers of that executor; they are destroyed with it while the executor
is still usable.

See [In-Process Bus guide](inproc-bus.md) for architecture, bus topology, and full
usage patterns.

## Thread-safe work scheduling: post()

Every policy provides a static `post(executor_type, move_only_function<void()>)`
for thread-safe work scheduling. This is how mdnspp dispatches work onto the
correct event loop from any thread.

### default_policy

```cpp
static void post(executor_type ex, detail::move_only_function<void()> fn)
{
    ex.post(std::move(fn));
}
```

Queues the function onto the `default_context` poll loop. The work executes on
the thread calling `ctx.run()`. An exception thrown by posted work propagates
out of `run()` or `poll_one()`; the work queued after it stays queued, in
order, and runs on the next call.

### asio_policy

```cpp
static void post(executor_type ex, detail::move_only_function<void()> fn)
{
    asio::post(ex, std::move(fn));
}
```

Uses ASIO's strand-safe posting mechanism.

### mock_policy

```cpp
static void post(executor_type ex, detail::move_only_function<void()> fn)
{
    ex.post(std::move(fn));
}
```

`mock_executor::post` locks, then appends to a deque for deterministic testing,
so posting is thread-safe. Drain posted work with `ex.drain_posted()`, which
runs each function outside the lock; a function that posts again is drained by
the same call.

### inproc_policy

```cpp
static void post(executor_type ex, detail::move_only_function<void()> fn)
{
    ex.post(std::move(fn));
}
```

Enqueues the function onto the `inproc_executor` posted-work deque. Work is
processed in the next `drain()` or `run()` cycle on the thread driving the
executor.

### Usage

`post()` is used internally by `update_service_info()` to safely modify a
running service server from any thread. Application code can also use it
directly for custom thread-safe operations on the executor.

## Server Lifecycle

When using `basic_service_server`, the server progresses through a defined
state machine after `async_start()` is called:

- **idle** &mdash; constructed but not yet started.
- **probing** &mdash; sends 3 probe queries at 250 ms intervals (with a random
  0--250 ms initial delay) to verify name uniqueness (RFC 6762 section 8.1).
  Any conflicting response triggers the `service_options::on_conflict`
  callback.
- **announcing** &mdash; sends a configurable burst of unsolicited announcements
  (`announce_count` packets, 2 to 8; the waits start at `announce_interval`,
  one second to one hour, and grow by `announce_growth_factor`, 1.0 to 4.0,
  after each packet; default 2 packets 1 second apart, doubling) per RFC 6762
  section 8.3. An interval other than one second and a factor below 2.0 depart
  from that section. Queries are answered while announcing, under the same
  one-second limit as the announcements, unless
  `service_options::respond_while_announcing` is `false`. An
  `update_service_info()` while announcing starts the round over at once.
- **live** -- the server responds to matching queries (shared records take
  the 20--120 ms random multicast delay; responses consisting solely of
  probe-verified unique records go immediately) and keeps monitoring for
  conflicts (RFC 6762 section 9). The `on_ready` handler fires with
  `std::error_code{}` at this point.
- **stopped** -- `stop()` was called or conflict resolution failed
  permanently. After `stop()` a goodbye packet is sent if
  `service_options::send_goodbye` is `true`; it withdraws the records of the
  last announcement and is empty during the first probing. On the conflict
  dead-end no goodbye is sent, `on_ready` fires with
  `mdns_error::probe_conflict`; in every case `on_done` fires with
  `std::error_code{}` after teardown completes.

See [`service_options`](api/service_options.md) for controlling probing,
announcing, goodbye, and conflict resolution behavior.

## Choosing a policy

| Need | Use | CMake target |
|------|-----|--------------|
| Standalone, no dependencies | default_policy | `mdnspp::mdnspp` |
| ASIO integration | asio_policy | `mdnspp::asio` |
| Unit testing | mock_policy | `mdnspp::testing` |
| In-process simulation / testing | inproc_policy | `mdnspp::inproc` |
| PSK-encrypted mDNS multicast | `encrypted_policy<Inner>` | `mdnspp::encrypt` |

See [Encrypted mDNS](encrypt/README.md) for setup and the [encrypted_policy API reference](encrypt/api/encrypted_policy.md).

## Next steps

- [Async Patterns](async-patterns.md) -- ASIO completion token forms
- [CMake Integration](cmake-integration.md) -- linking targets and build options
- [API Reference](api/) -- full type signatures
