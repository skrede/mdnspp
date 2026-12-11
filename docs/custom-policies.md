# Custom Policies

Every `basic_*` class template in mdnspp is parameterized on a policy. A
policy is a struct (or class) that provides an executor type, a socket type, and
a timer type &mdash; letting you plug in any I/O backend without changing any mdnspp
internals.

Four built-in policies cover most use cases:

| Policy | Header | Use case |
|--------|--------|----------|
| `default_policy` | `<mdnspp/defaults.h>` | Standalone, no external dependencies |
| `asio_policy` | `<mdnspp/asio.h>` | Integration with ASIO (Boost.Asio or standalone Asio) |
| `mock_policy` | `<mdnspp/testing/mock_policy.h>` | Unit testing without network access |
| `inproc_policy` | `<mdnspp/inproc/inproc_policy.h>` | In-process multicast simulation |

## Primer

All mdnspp `basic_*` types are on a policy type satisfying `policy_like`:

```cpp
template <policy_like P>
class basic_observer;

template <policy_like P>
class basic_querier;

template <policy_like P>
class basic_service_discovery;

template <policy_like P>
class basic_service_server;

template <policy_like P, typename Clock = std::chrono::steady_clock>
class basic_service_monitor;

template <policy_like P>
class basic_nic_monitor;

template <policy_like P, template <typename...> class... Peers>
class basic_nic_group;
```

A policy struct must provide:

1. `executor_type` &mdash; the executor associated type
2. `socket_type` &mdash; satisfies `socket_like<socket_type>`
3. `timer_type` &mdash; satisfies `timer_like<timer_type>`
4. A static `post(executor_type, move_only_function<void()>)` function

All `basic_*` classes construct their socket and timer from the executor.
That constructor form (e.g., `socket_type{ex}`) must be available.

An optional fifth member is supported:

5. `socket_options_type` &mdash; a type derived from `socket_options` that the `basic_*` constructors accept instead of the base `socket_options` when present. Detected via the `policy_socket_options_t<P>` trait. Policies without this member use the base `socket_options` (the default). `encrypted_policy<Inner>` sets this to `encrypt_socket_options`.

See [policies.md](policies.md) for default_policy, asio_policy, and mock_policy
usage examples and the `post()` threading model.

## In-Depth

### Full concept requirements

#### The policy_like concept

```cpp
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

A policy bundles an executor type with a socket type and a timer type, both
constructible from the executor (the Asio convention). All four socket
constructor forms are required to support both throwing and non-throwing
construction, with and without explicit socket options. The socket-options
constraints use `policy_socket_options_t<P>`: when the policy declares a
`socket_options_type` derived from `socket_options`, that type is required;
otherwise the base `socket_options` is.

Two requirements cannot be expressed in the concept:

- `P::post(ex, fn)` must be callable from any thread; the peers use it to
  marshal `stop()` and `update_*` requests onto the executor.
- Work posted through `P::post` runs on the executor, serialized with the socket
  receive handlers and the timer wait handlers.

#### socket_like concept

```cpp
template <typename S>
concept socket_like = requires(S &s, const endpoint &ep, std::span<const std::byte> send_data, std::error_code &ec, move_only_function<void(std::error_code, const recv_metadata &, std::span<std::byte>)> handler)
{
    { s.async_receive(std::move(handler)) } -> std::same_as<void>;
    { s.send(ep, send_data) } -> std::same_as<void>;
    { s.send(ep, send_data, ec) } -> std::same_as<void>;
    { s.close() } -> std::same_as<void>;
};
```

`async_receive` delivers one datagram by calling `handler(ec, metadata, data)`,
error code first (the Asio convention). On success `ec` is falsy, `metadata` is a
`recv_metadata` containing the sender endpoint, the optional IP TTL, the
receiving interface index and the optional destination address, and `data`
spans the payload. On error `ec` carries the failure, the metadata is empty,
and the data span is empty.

A custom socket fills `recv_metadata::destination` with the address the packet
was sent to (the multicast group or the local unicast address, as an
[ip_address](api/ip_address.md)) when its transport reports it, and leaves it
`std::nullopt` otherwise. Build the metadata with designated initializers
(`recv_metadata{.sender = from, .ttl = ttl, .destination = dst}`) so a field
added later keeps its default.

A socket bound to one interface may expose `uint32_t interface_index() const
noexcept`, returning the index it is bound to (`0` when unbound), as the
default, asio and mock sockets do; `encrypted_socket` forwards it when its
inner socket has it. The peers read it once at construction and then drop
multicast that arrived on another interface (see
[Receive interface attribution](socket-options.md#receive-interface-attribution)).
A socket without the member is treated as unbound and receives from every
interface.

Receive is one-shot. The concept cannot express this contract, which every
socket must honor:

- One `async_receive` yields at most one completion. The pending handler is
  cleared before it runs, so the handler may call `async_receive` again; the
  socket is disarmed after a completion until it is re-armed. The library's
  receive loop re-arms after every packet and after a transient error (with a
  backoff from the second consecutive one); the socket does not re-arm itself.
- After `close()` no handler fires, success or error, including completions the
  OS or the executor had already queued. A handler passed to `async_receive`
  after `close()` never fires.
- The data span and the metadata are valid only during the handler call.
- A buffering backend may complete inline from `async_receive` when a datagram
  is already queued (the in-process socket does), so callers tolerate that
  recursion.
- Receive handlers fire on the policy executor; the library never locks around
  handler invocation and relies on executor serialization.
- `close()` and `async_receive()` are confined to the executor; no cross-thread
  `close()` guarantee is made.
- A receive error equal to `std::errc::operation_canceled` or
  `std::errc::bad_file_descriptor` is fatal: the peer stops and completes with
  it. Every other receive error is transient and the loop re-arms. A custom
  socket therefore reports codes that compare with `std::errc`; the asio socket
  translates asio's codes (its abort to `operation_canceled`, a bad descriptor
  to `bad_file_descriptor`, other system errors to `std::system_category()`
  codes with the native value).

The library calls only the `std::error_code&` overload of `send` and reports its
failures through the peers' `on_error` handlers. The default, asio and encrypted
sockets implement the other overload as a thin wrapper that calls it and throws
`std::system_error` when `ec` is set.

#### timer_like concept

```cpp
template <typename T>
concept timer_like = requires(T &t, std::chrono::milliseconds dur, move_only_function<void(std::error_code)> handler)
{
    t.expires_after(dur);
    { t.async_wait(std::move(handler)) } -> std::same_as<void>;
    { t.cancel() } -> std::same_as<void>;
};
```

`expires_after` sets the timer deadline (no return constraint; ASIO timers
return `std::size_t`) and ends a pending wait; `cancel` ends a pending wait
without a new deadline; `async_wait` calls `handler` with success when the
deadline passes. An ended wait completes exactly once with an error equal to
`std::errc::operation_canceled`, posted through the timer's executor; it is
never inline (before `expires_after` or `cancel` returns) and never dropped.
Destroying a timer with a pending wait posts the same completion; an executor
destroyed before it runs that work destroys the handler uninvoked. A timer
never completes an ended wait with success. Every shipped timer (default, asio,
inproc and mock) posts the aborted completion through its executor with the
generic code `std::make_error_code(std::errc::operation_canceled)`; `asio_timer`
translates asio's abort to that code, whatever asio release it is built with.
A custom timer must post a code equal to `std::errc::operation_canceled`.

Because the completion runs later, its handler may re-arm or destroy the timer,
and it may run after the wait's owner re-armed the timer or was destroyed.
Every wait handler therefore tests the error before it touches any state of its
owner; the library's handlers all do. Wait handlers fire on the policy
executor.

---

### Implementing a minimal custom policy

The following shows a minimal policy that wraps a hypothetical custom event
loop. It is illustrative &mdash; real implementations will follow the pattern of
`default_policy` or `asio_policy`.

**Step 1: Define executor, socket, and timer types**

Your socket must satisfy `socket_like`, your timer must satisfy `timer_like`, and
both must be constructible from your executor type.

```cpp
// Forward declarations
struct MyExecutor;
struct MySocket;
struct MyTimer;
```

**Step 2: Implement MySocket**

```cpp
struct MySocket
{
    // Constructors required by the policy_like concept
    explicit MySocket(MyExecutor ex);
    MySocket(MyExecutor ex, std::error_code &ec);
    MySocket(MyExecutor ex, const mdnspp::socket_options &opts);
    MySocket(MyExecutor ex, const mdnspp::socket_options &opts, std::error_code &ec);

    // socket_like interface -- handler is invoked with the error code first
    void async_receive(
        mdnspp::move_only_function<void(std::error_code, const mdnspp::recv_metadata &, std::span<std::byte>)> handler);

    void send(const mdnspp::endpoint &ep, std::span<const std::byte> data);
    void send(const mdnspp::endpoint &ep, std::span<const std::byte> data,
              std::error_code &ec);

    void close();
};
```

Inside `async_receive`, store the handler and have your I/O loop call
`handler({}, metadata, data)` once, for the next incoming packet; the library
calls `async_receive` again for the packet after it. Receive failures are
reported by invoking the handler with the error code and empty metadata/data;
after `close()` no handler may fire.

**Step 3: Implement MyTimer**

```cpp
struct MyTimer
{
    explicit MyTimer(MyExecutor ex);
    MyTimer(MyExecutor ex, std::error_code &ec);

    void expires_after(std::chrono::milliseconds duration);
    void async_wait(mdnspp::move_only_function<void(std::error_code)> handler);
    void cancel();
};
```

**Step 4: Define the policy struct**

```cpp
struct MyPolicy
{
    using executor_type = MyExecutor;
    using socket_type   = MySocket;
    using timer_type    = MyTimer;

    static void post(executor_type ex,
                     mdnspp::move_only_function<void()> fn)
    {
        ex.schedule(std::move(fn)); // schedule on your event loop
    }
};
```

**Step 5: Use the custom policy**

```cpp
MyExecutor ex{...};

mdnspp::basic_observer<MyPolicy> obs{ex,
    mdnspp::observer_options{
        .on_record = [](const auto &, const auto &) { ... }
    }
};

obs.async_observe([](std::error_code ec) { ... });
ex.run();
```

---

### post() contract

`post()` must be thread-safe and must queue. mdnspp calls it from arbitrary
threads (e.g., when `watch()` or `unwatch()` are called from a background
thread). It never runs the function inline: the posted function executes on the
correct executor thread &mdash; the same thread that drives the event loop. The
shipped default, asio, inproc and mock executors all meet this, and the default
context's `restart()` keeps work queued before it for the next `run()` or
`poll_one()`.

A peer requests its own `stop()` under a lock that its destructor also takes,
and `stop()` posts. A `post()` that runs the function inline, and so lets the
posted work destroy the peer from inside that call, deadlocks.

Internally, every `post()` call goes through a `std::weak_ptr<bool>` guard. If
the `basic_*` object has been destroyed before the posted work executes, the
guard check fails silently and the work is discarded.

---

### When to use a custom policy

Custom policies are most useful when:

- **Embedding in an existing event loop.** A game engine, GUI framework, or
  service daemon may have its own event loop that cannot be blocked. Wrap your
  loop's async primitives in a custom policy to drive mdnspp without spawning
  threads or running a separate loop.

- **Custom logging or monitoring.** Wrap a real socket/timer pair to intercept
  every send/receive for diagnostic purposes.

- **Alternative I/O libraries.** If you use libuv, libev, libevent, or another
  event library, a custom policy bridges that library to mdnspp without any
  mdnspp changes.

- **Strict testability.** mock_policy is provided for unit testing, but a custom
  policy can add richer injection capabilities (packet recording, simulated
  latency, error injection).

---

### inproc_policy as a worked example

`inproc_policy` is the clearest in-tree example of how to satisfy the `policy_like`
concept with a custom executor model. Source:
`lib/mdnspp-inproc/include/mdnspp/inproc/inproc_policy.h`

```cpp
template <typename Clock = std::chrono::steady_clock>
struct inproc_policy
{
    using executor_type = inproc_executor<Clock> &;
    using socket_type   = inproc_socket<Clock>;
    using timer_type    = inproc_timer<Clock>;

    static void post(executor_type ex, detail::move_only_function<void()> fn)
    {
        ex.post(std::move(fn));
    }
};
```

**`executor_type = inproc_executor<Clock>&`**

The executor is a reference, not a value. This is the same pattern as
`asio_policy` (whose `executor_type` is `asio::io_context&`). Every `basic_*`
component stores the reference and constructs its socket and timer from it.
The `inproc_bus` is not part of `executor_type` directly — it is reachable via
`ex.bus()`.

`default_policy` follows the same pattern: its `executor_type` is
`default_context&`, a reference to an externally owned context.
`inproc_policy` likewise requires an externally constructed `inproc_executor`
because the bus must be shared across all components and its lifetime must
outlast all of them.

**`socket_type = inproc_socket<Clock>`**

`inproc_socket<Clock>` satisfies `socket_like`. On construction it registers
itself with the bus via `ex.bus().register_socket(*this, opts, ec)` and receives an
assigned endpoint: a distinct `127.x.y.z` address, counting up from
`127.0.0.1`, with the bus's port (or `port_override`); registration fails with
`std::errc::address_not_available` once the bus has handed out all of
`127.0.0.0/8`. It implements the bus's `inproc_receiver`
interface, through which the bus calls `deliver(from, to, data)` with the packet's source and destination
endpoints. `send()` enqueues packets onto the bus
queue rather than delivering inline — this prevents re-entrancy when a receive
callback triggers a send. `async_receive()` stores the handler; `deliver()` is
called by the bus when a packet arrives for this socket's endpoint.

**`timer_type = inproc_timer<Clock>`**

`inproc_timer<Clock>` satisfies `timer_like`. It implements the executor's
`inproc_timer_base<Clock>` interface, registers with `ex.register_timer(*this)` on
construction and deregisters in its destructor. `expires_after()` sets the
deadline and ends a pending wait, as `cancel()` and the destructor do: the wait
completes with `operation_canceled` through `ex.post`; `try_fire(now)` is called by the executor on each `step()` and
fires the stored handler if the deadline has passed.

**`post()` threading model**

`inproc_policy::post()` delegates to `ex.post()`, which may be called from any
thread. The callable enters a mutex-protected ingress, and the next `step()` on
the driving thread moves it into the executor's queue; callables posted from one
thread run in their posting order. `stop()` may also be called from any thread
and ends `run()`. Everything else (`step()`, `drain()`, `run()`, the sockets,
the timers and the bus) belongs to the one thread that drives the executor.

**Bus parameter vs. context model**

The key structural difference from `default_policy`: `inproc_policy` separates the
shared medium (the bus) from the executor. Multiple components sharing the same
bus can be driven by a single executor, but the bus itself is not owned by the
executor — it is passed in by reference. This makes it straightforward to test
multi-party scenarios where components need to exchange packets without any real
network.

See [inproc-bus.md](inproc-bus.md) for the full production usage guide.

### default_policy and asio_policy as examples

- `default_policy` source: `lib/mdnspp/include/mdnspp/default/default_policy.h`
- `asio_policy` source: `lib/mdnspp-asio/include/mdnspp/asio/asio_policy.h`

Both are real, production policy implementations and are the best reference
for building your own.

## See Also

- [policies.md](policies.md) &mdash; default_policy, asio_policy, and mock_policy usage; the policy_like concept and recv_metadata
- `lib/mdnspp/include/mdnspp/policy.h` &mdash; authoritative socket_like, timer_like, and policy_like concept definitions
- [Async Patterns](async-patterns.md) -- ASIO completion token forms (asio_policy)
