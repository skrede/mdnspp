# nic_group

Multi-NIC mDNS peer orchestrator. Automatically creates and destroys per-interface
instances of mDNS peers when network interfaces are added or removed. Discovery and
observation events are surfaced through group-level, interface-stamped callbacks in
[`nic_group_options`](nic_group_options.md).

## Header and Aliases

| Form | Header |
|------|--------|
| `basic_nic_group<P, Peers...>` | `#include <mdnspp/basic_nic_group.h>` |
| `mdnspp::nic_group<Peers...>` (default_policy alias) | `#include <mdnspp/defaults.h>` |
| `basic_nic_monitor<P>` | `#include <mdnspp/basic_nic_monitor.h>` |
| `mdnspp::nic_monitor` (default_policy alias) | `#include <mdnspp/defaults.h>` |
| `basic_dynamic_nic_group<P>` | `#include <mdnspp/basic_nic_group.h>` |
| `mdnspp::dynamic_nic_group` (default_policy alias) | `#include <mdnspp/defaults.h>` |

```cpp
// Template forms
template <policy_like P, template <typename...> class... Peers>
class basic_nic_group;

template <policy_like P>
class basic_nic_monitor;

template <policy_like P>
class basic_dynamic_nic_group;

// default_policy aliases (from defaults.h)
template <template <typename...> class... Peers>
using nic_group = basic_nic_group<default_policy, Peers...>;

using nic_monitor  = basic_nic_monitor<default_policy>;
using dynamic_nic_group = basic_dynamic_nic_group<default_policy>;
```

## Template Parameters

### basic_nic_group<P, Peers...>

| Parameter | Constraint | Description |
|-----------|------------|-------------|
| `P` | satisfies `policy_like` | Provides `executor_type`, `socket_type`, and `timer_type`. See [policies](../policies.md). |
| `Peers...` | template template parameters | Any combination of `basic_service_monitor`, `basic_service_server`, and `basic_observer`. At least one must be provided. |

### basic_nic_monitor<P>

| Parameter | Constraint | Description |
|-----------|------------|-------------|
| `P` | satisfies `policy_like` | Same policy as the owning `basic_nic_group`. |

## Type Aliases

```cpp
// basic_nic_group
using executor_type = typename P::executor_type;

// basic_nic_monitor
using executor_type = typename P::executor_type;
using timer_type    = typename P::timer_type;

// basic_dynamic_nic_group
using executor_type = typename P::executor_type;
```

---

## basic_nic_group

### Callback contract

Group-level callbacks (`nic_group_options::on_found`, `on_updated`, `on_lost`,
`on_record`, `on_error`) fire per interface, with the originating
`network_interface` as the leading parameter. The group performs no cross-interface
deduplication of events: a service instance visible on two interfaces produces two
`on_found` events with distinct interfaces. Applications that require one event per
logical service filter by `resolved_service::instance_name`. `services()` is unaffected
and remains the merged snapshot.

Address families are invisible to the monitor callbacks: the IPv4 and IPv6 instances of
an interface report one service. `on_found` fires when the first family finds it,
`on_lost` when the last family has lost it, and `on_updated` only when the service united
across both families changes (an SRV change includes a change of its priority or weight);
each carries the united service, with the addresses of both families, sorted. The group forwards
the difference between the united state before and after a change, with the rule of the
monitor callbacks: removals come first, in SRV, TXT, A, AAAA order, a `removed` event carries
the superseded united state, and an `added` event the new united state. A replaced address
in one family therefore reaches the group as `removed`, then `added`. The `priority` and
`weight` of a service are those of the anchor SRV of the monitor that found it and are
passed through unchanged. The group does not forward one family's hide events
(`on_updated(removed, type)` of a family's monitor for every record type of an instance whose
SRV record leaves while the PTR stays): the group callbacks report nothing for them, and the
`added` events of an instance that returns unchanged are silent too. The loss is reported by `on_lost` once the last family has lost the PTR record,
as for any other instance. The same holds when a family stops listing an instance because
its last address is gone or its SRV names a target without an address: nothing is forwarded
until the instance is lost or that family lists it again. `services()` is the merged snapshot
of the monitors and lists an instance of a family only while that family lists it. `on_record`
fires per received packet, so on an interface with both families a record announced on both
groups is reported once per family.

Per-NIC `monitor_options` / `observer_options` elements carry tuning only; elements with
callback fields set are rejected at construction (`std::system_error`,
`std::errc::invalid_argument`). `server_peer_options::service` callbacks are forwarded
faithfully to every per-NIC server through a shared callable invoked on the group
executor; a multi-threaded executor may invoke it concurrently from different per-NIC
instances.

### Constructor

```cpp
explicit basic_nic_group(executor_type ex,
                         basic_nic_group_options<P> grp_opts,
                         std::vector<typename detail::peer_traits<Peers, P>::options_type>... peer_opts);
```

Constructs the group. One `std::vector<options_type>` must be provided per `Peers...`
entry, in the same order as the pack. Each vector element corresponds to one instance
created per interface and address family: an interface with IPv4 and IPv6 addresses gets
one instance on `224.0.0.251` and one on `ff02::fb`, an interface with addresses of one
family gets the instances of that family only. The socket options of each family come
from `nic_group_options::socket_options_factory`:

```cpp
move_only_function<policy_socket_options_t<P>(const network_interface &, address_family)> socket_options_factory;
```

called once per family the interface has; without it the options bind the interface by
index and join the family's mDNS group (see [nic_group_options](nic_group_options.md)).

Throws `std::system_error` with `std::errc::invalid_argument` when a `monitor_options`
or `observer_options` element carries callbacks (see the callback contract above), and
with `mdns_error::invalid_argument` when `grp_opts.mdns_opts` breaks a rule of
[mdns_options](mdns_options.md).

**Note:** `basic_nic_group` is non-copyable and non-movable (because the internal
`basic_nic_monitor` stores references to lambda captures). Construct in place.

| Parameter | Description |
|-----------|-------------|
| `ex` | Executor for all async operations. For default_policy this is `default_context &`. |
| `grp_opts` | Group-level options: dedup mode, interface filter, socket factory, shared mdns_options, interface-stamped callbacks. |
| `peer_opts...` | One options vector per peer type, in pack order. |

**Options type per peer:**

| Peer template | `options_type` |
|---------------|---------------|
| `basic_service_monitor` | `monitor_options` |
| `basic_service_server` | `server_peer_options` |
| `basic_observer` | `observer_options` |

### Methods

#### start

```cpp
void start();
```

Begins NIC monitoring and queues the creation of per-NIC instances for all currently-active
interfaces: the instances, and the sockets they register with the executor's context, are
built when the executor runs that work, not inside `start()`. A group stopped or destroyed
before then builds none. Subsequent interface additions and removals are handled automatically; instances created
for interfaces appearing at runtime are wired to the same group-level callbacks.

Nothing is thrown when an instance fails to construct, in the work `start()` queues or when
an interface appears later: the group reports the failure through `nic_group_options::on_error`
(context `"service_monitor construction"`, `"service_server construction"` or
`"observer construction"`) and builds no instances for that interface and family. A
factory result whose `multicast_group` is not of the requested family is reported as
`"socket_options_factory"` with `std::errc::invalid_argument`.

Calling `start()` on a running group is a no-op (instances are not duplicated). Calling
`start()` after `stop()` restarts the group with fresh per-NIC instances.

`watch()` calls made before `start()` are accumulated and applied to every
`basic_service_monitor` instance created.

**Thread-safety:** Call on the executor thread, or while the executor is not running.
Destroying the group follows the same rule.

#### stop

```cpp
void stop();
```

Stops all per-interface peer instances and the internal NIC monitor. Idempotent.
The destructor calls `stop()` automatically for RAII safety.

Each per-NIC `basic_service_server` sends its goodbye (TTL 0, governed by
`service_options::send_goodbye`) once the executor runs the teardown that `stop()` queued; the
removal of an interface does the same for that interface's servers. A goodbye that cannot be
sent is reported through `nic_group_options::on_error` (context `"goodbye send"`) and the
teardown completes. A group destroyed before the executor has run the teardowns drops the
goodbyes still queued, as a standalone server destroyed right after `stop()` does.

**Thread-safety:** Call on the executor thread, or while the executor is not running, as
`start()` and the destructor.

#### services

```cpp
std::vector<resolved_service> services() const
    requires ((detail::peer_traits<Peers, P>::provides_services || ...));
```

Returns a snapshot of all currently-known services across all monitored interfaces.
Only available when `basic_service_monitor` is in the `Peers` pack.

Behavior is controlled by `nic_group_options::dedup`:
- `dedup_mode::merged` (default): one entry per `instance_name`. Names are compared
  ASCII case-insensitively (RFC 6762 section 16), so case variants of one instance seen on
  different interfaces merge into one entry. The entry holds the addresses found on every
  interface and in both address families; its other fields and `source_interface` come
  from one of the interfaces that found it.
- `dedup_mode::per_interface`: one entry per `instance_name` and interface, holding the
  addresses that interface's IPv4 and IPv6 instances found.

**Thread-safety:** May be called from any thread.

#### watch

```cpp
void watch(std::string_view service_type, std::error_code &ec)
    requires ((detail::peer_traits<Peers, P>::provides_services || ...));
void watch(std::string_view service_type)
    requires ((detail::peer_traits<Peers, P>::provides_services || ...));
```

Registers interest in a service type across all current and future per-interface
`basic_service_monitor` instances. Only available when `basic_service_monitor` is in
the `Peers` pack. Thread-safe.

The name is validated before any state changes. An invalid, empty or root name sets `ec` to
`mdns_error::invalid_name` (the throwing overload throws `std::system_error` with that code) and is
neither stored, forwarded to an existing monitor nor replayed into a monitor built later; a valid name clears `ec`.

Service types are compared as DNS names: the comparison is case-insensitive and a trailing dot is ignored, so two
spellings of one type are one watch and are replayed into a later monitor once.

| Parameter | Description |
|-----------|-------------|
| `service_type` | Fully-qualified DNS-SD service type, e.g. `"_http._tcp.local."` |
| `ec` | Set to `mdns_error::invalid_name` for a rejected name, cleared otherwise |

#### unwatch

```cpp
void unwatch(std::string_view service_type, std::error_code &ec)
    requires ((detail::peer_traits<Peers, P>::provides_services || ...));
void unwatch(std::string_view service_type)
    requires ((detail::peer_traits<Peers, P>::provides_services || ...));
```

Deregisters interest in a service type across all per-interface `basic_service_monitor`
instances. Only available when `basic_service_monitor` is in the `Peers` pack. Thread-safe.
A name `watch()` would reject is rejected the same way, with `mdns_error::invalid_name`.
The type is matched as a DNS name (case-insensitive, trailing dot ignored), so an `unwatch()` in any spelling removes
the type from monitors built later.

---

## basic_nic_monitor

`basic_nic_monitor` is owned internally by `basic_nic_group`. Users do not construct it
directly in normal usage. It is documented here for completeness.

### Constructor

```cpp
explicit basic_nic_monitor(executor_type ex, nic_monitor_options opts = {});
```

Constructs and takes an initial interface snapshot (through
`nic_monitor_options::enumerator` when set, otherwise `enumerate_interfaces()`).
A failed initial enumeration counts as an empty interface list, so the first
successful enumeration after `start()` reports every interface through `on_added`.
Callbacks are not yet active.

| Parameter | Description |
|-----------|-------------|
| `ex` | Executor to deliver callbacks on. |
| `opts` | Monitor options; controls the fallback poll interval and the optional custom enumerator. |

### Methods

#### on_added

```cpp
void on_added(move_only_function<void(const network_interface &)> cb);
```

Registers a callback fired on the executor when an interface is added or its state changes
(treated as a remove then add). The state is the `is_up` flag and the set of `addresses`
with their prefix lengths; a reordering of the same addresses is not a change. Registration is marshalled through `P::post` and takes
effect once the executor processes it; it may be called from any thread. Called by
`basic_nic_group` internally.

#### on_removed

```cpp
void on_removed(move_only_function<void(const network_interface &)> cb);
```

Registers a callback fired on the executor when an interface is removed or its state
changes. Same registration semantics as `on_added`. Called by `basic_nic_group` internally.

#### start

```cpp
void start();
```

Begins NIC change detection. Tries the platform-native backend first; falls back to
timer-based polling if unavailable. A custom `nic_monitor_options::enumerator` forces
the polling path. On Linux the netlink socket is drained by a 100 ms timer, so change
detection has a latency floor of 100 ms. A drain ends at the first `ENOBUFS` (the kernel
dropped notifications) and re-enumerates the interfaces.
Calling `start()` on a running monitor is a no-op: it opens no second backend and does not
add a second poll. `start()` after `stop()` starts a fresh backend.
Call on the executor thread, or while the executor is not running; destroying the monitor
follows the same rule.

#### stop

```cpp
void stop();
```

Stops monitoring. Idempotent. Cancels timers and platform-native handles. Callbacks already
posted to the executor but not yet run are dropped. On macOS, `stop()` waits until the
system path monitor has finished its last update. Call on the executor thread, or while the
executor is not running.

#### current

```cpp
std::vector<network_interface> current() const;
```

Returns a snapshot of the current interface list. Thread-safe: the lock is held only
long enough to copy the internal `shared_ptr`.

---

## basic_dynamic_nic_group

Type-erased wrapper that selects the concrete `basic_nic_group` instantiation at `start()`
time based on which builder methods were called. The `basic_nic_group` callback contract
applies unchanged: register interface-stamped callbacks in `basic_nic_group_options`;
interfaces appearing at runtime receive instances wired to the same callbacks.

### Constructor

```cpp
explicit basic_dynamic_nic_group(executor_type ex, basic_nic_group_options<P> opts = {});
```

| Parameter | Description |
|-----------|-------------|
| `ex` | Executor for all async operations. |
| `opts` | Group-level options (dedup, filter, socket factory, mdns_opts, callbacks). |

Throws `std::system_error` with `mdns_error::invalid_argument` when `opts.mdns_opts` breaks a
rule of [mdns_options](mdns_options.md).

### Builder Methods (call before start())

#### monitor

```cpp
void monitor(std::vector<monitor_options> opts);
```

Adds a `basic_service_monitor` peer with the given options. Throws `std::system_error`
(`std::errc::invalid_argument`) when an element carries callbacks.

#### announce

```cpp
void announce(std::vector<server_peer_options> opts);
```

Adds a `basic_service_server` peer with the given options. The
`server_peer_options::service` callbacks are forwarded to every per-NIC server instance.

#### observe

```cpp
void observe(std::vector<observer_options> opts);
```

Adds a `basic_observer` peer with the given options. Throws `std::system_error`
(`std::errc::invalid_argument`) when an element carries callbacks.

### Lifecycle Methods

#### start

```cpp
void start();
```

The first call constructs the concrete `basic_nic_group` instantiation based on which
builder methods were called, then starts it. Subsequent calls delegate to the constructed
group: a no-op while running, a restart after `stop()`. Builder state is consumed by the
first call; builder methods invoked afterwards have no effect on the running group.

All seven combinations of the three peer types are supported.

#### stop

```cpp
void stop();
```

Stops the underlying group. Idempotent.

### Service Methods

```cpp
std::vector<resolved_service> services() const;
void watch(std::string_view service_type, std::error_code &ec);
void watch(std::string_view service_type);
void unwatch(std::string_view service_type, std::error_code &ec);
void unwatch(std::string_view service_type);
```

Forwarded to the underlying group. `services()` and `watch()`/`unwatch()` return empty
or have no effect if the group has no monitor peer or if `start()` has not been called.
`watch()` and `unwatch()` validate the name first, whether or not the group is built: an invalid,
empty or root name is reported through `ec` or `std::system_error` as `mdns_error::invalid_name`.

---

## Lifecycle

### basic_nic_group

```
construct -> watch() -> start() -> [running] -> stop() -> [stopped]
```

`watch()` may be called before or after `start()`. Watches are accumulated and applied
to each per-interface monitor instance when it is created. `start()` on a running group
is a no-op; `start()` after `stop()` restarts the group.

### basic_dynamic_nic_group

```
construct -> monitor()/announce()/observe() -> start() -> watch() -> [running] -> stop()
```

Builder methods must precede the first `start()`. `watch()` must follow `start()`.

---

## Usage Example

```cpp
#include <mdnspp/defaults.h>

#include <vector>
#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::nic_group_options grp_opts{
        .on_found = [](const mdnspp::network_interface &nic, const mdnspp::resolved_service &svc)
        {
            std::cout << "found: " << svc.instance_name << " on " << nic.name << std::endl;
        },
        .on_lost = [](const mdnspp::network_interface &nic, const mdnspp::resolved_service &svc, mdnspp::loss_reason)
        {
            std::cout << "lost: " << svc.instance_name << " on " << nic.name << std::endl;
        },
    };

    std::vector<mdnspp::monitor_options> mon_opts;
    mon_opts.push_back(mdnspp::monitor_options{});

    mdnspp::nic_group<mdnspp::basic_service_monitor> grp{
        ctx,
        std::move(grp_opts),
        std::move(mon_opts)
    };

    grp.watch("_http._tcp.local.");
    grp.start();

    ctx.run();
}
```

## See Also

- [nic-group guide](../nic-group.md) — conceptual guide: patterns, callback contract, dedup modes, interface filtering
- [nic_group_options](nic_group_options.md) — all option structs and supporting types
- [resolved_service](resolved_service.md) — service value type with `source_interface` field
- [service_monitor](service_monitor.md) — single-interface continuous discovery
