# NIC Group

`nic_group` manages a set of mDNS peers — monitors, servers, and observers — across all
active network interfaces simultaneously. When a network interface is added or removed at
runtime, `nic_group` creates or destroys the corresponding per-interface instances
automatically.

The internal NIC change detector (`basic_nic_monitor`) is owned by `nic_group` and is not
directly accessible to users. All per-interface lifecycle management is handled internally.

## Primer

### Monitor-only pattern

The most common use case: discover services across all active interfaces. Discovery
callbacks are registered at group level in `nic_group_options` and fire once per
interface, with the originating `network_interface` as the leading parameter.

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

    // monitor_options is move-only; build the vector with push_back.
    // Per-NIC options carry tuning only — callbacks belong in nic_group_options.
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

`nic_group<basic_service_monitor>` takes template template parameters — the peer types to
instantiate per interface.

### Event callback contract

Events are delivered with per-interface semantics:

- Each group-level callback (`on_found`, `on_updated`, `on_lost`, `on_record`,
  `on_error`) fires per interface, with the originating `network_interface` as
  the leading parameter.
- Any callback may stop the group, and `on_error`, `interface_filter` and
  `socket_options_factory` may call `watch()`, `services()` and `stop()`: none of them
  runs while the group holds its lock. A group stopped this way adds no further interface.
- Address families are invisible to `on_found`, `on_updated` and `on_lost`: the
  IPv4 and IPv6 monitors of one interface report one service. `on_found` fires
  when the first family finds it, `on_lost` when the last family has lost it, and
  `on_updated` only when the service united across both families changes (an
  address one family adds that the other already reported is no update). Every
  event carries the united service, whose addresses are those of both families.
- The group forwards the difference between the united state before and after a
  change, with the payload rule of the monitor: removals first (SRV, TXT, A,
  AAAA), a `removed` event carries the superseded united state and an `added`
  event the new united state. An address one family replaces therefore reaches
  the group as `removed`, then `added`, and a changed SRV priority or weight is
  an SRV change. The `priority` and `weight` of a service are those of the
  anchor SRV record of the monitor that found it.
- The group does not forward one family's hide events
  (`on_updated(removed, type)` of a family's monitor for every record type of an
  instance whose SRV record leaves while the PTR stays). The group callbacks
  report nothing for them, and the `added` events of an instance that returns
  unchanged are silent too. The same holds when a family stops
  listing an instance because its last address is gone or its SRV names a target
  without an address: nothing is forwarded until the instance is lost or that
  family lists it again. `on_lost` fires once the last family has lost the PTR
  record, as for any other instance, and `services()` lists an instance of a
  family only while that family lists it.
- `on_record` fires per received packet, so on an interface with both families a
  record announced on both groups is reported once per family.
- The group performs no cross-interface deduplication of events: the same
  service instance visible on two interfaces produces **two** `on_found` events
  with distinct interfaces. Applications that want one event per logical service
  filter by `resolved_service::instance_name` themselves.
- The `resolved_service` passed to callbacks does not have `source_interface`
  populated; the leading `network_interface` parameter is authoritative.
- `services()` is unaffected: it remains the merged snapshot (see
  [dedup_mode](#dedup_mode)).

Per-NIC `monitor_options` and `observer_options` elements carry per-instance tuning only
(for example `monitor_options::mode`). The group constructor — and the
`basic_dynamic_nic_group` builder methods — reject elements whose callback fields are set
by throwing `std::system_error` with `std::errc::invalid_argument`. The group installs its
own interface-stamped forwarding callbacks into every per-NIC instance; rejecting
callback-bearing options at configure time prevents user callbacks from being silently
displaced.

`server_peer_options::service` callbacks (`on_conflict`, `on_query`, `on_tc_continuation`,
`on_error`) are per-service rather than per-NIC and are forwarded faithfully: every
per-NIC server instance invokes the same shared callable. The callable runs on the group
executor; if that executor is driven from multiple threads, it may be invoked concurrently
from different per-NIC instances.

Per-NIC servers built by one group recognize each other's records. RFC 6762 section 14
describes the case this serves, a host with two interfaces on one bridged link whose
announcements arrive on each other; that servers of a group treat each other's records as
no conflict is the library's way of handling it, not a requirement of the RFC. When two
interfaces of the host sit on one link, each per-NIC server hears the others' probes, probe
answers and announcements; these are not conflicts, as the host that "sees its own Ethernet
address records arrive on its wireless interface" knows them for its own.
Address records (A/AAAA) are shared by every server of the group, so services that share a
hostname, or per-NIC servers that each advertise their own interface address
(`service_info::make`), go live side by side. SRV and TXT records are shared only by the
servers built from the same `server_peer_options` element, so two elements that claim one
instance name with different data still conflict and `on_conflict` fires. A standalone
`basic_service_server` is unaffected: it does not recognize the records of another server,
even one on the same host with the same hostname. A group that shares a host with another
responder, such as Avahi or systemd-resolved, gives its services `host_ownership` `external`
(the default of `service_info::make()` without a `hostname`), so the group leaves the address
records to that responder instead of contesting them.
A group member sends no hostname NSEC unless its records hold both address families: a member
holding one family would otherwise tell peers that the other family does not exist, which a
sibling serving that family contradicts (RFC 6762 section 6.2). A standalone server still
answers a question for its missing family with an NSEC.

Every `service_options` field of a `server_peer_options` element reaches every per-NIC server;
a field added to `service_options` that the group does not forward fails the build.

### Goodbyes on stop and interface removal

`stop()` and the removal of an interface send each affected per-NIC server's goodbye (RFC 6762
section 10.1, TTL 0 for the records of the server's last announcement) once the executor runs the queued
teardown, so peers drop the services at once instead of after the record TTL.
`service_options::send_goodbye` governs these goodbyes like it governs a standalone server's.
A goodbye that cannot be sent on an interface that has vanished is reported through
`nic_group_options::on_error` (context `"goodbye send"`) and the teardown completes. Stopped
servers stay alive until their teardown ran. Destroying the group before the executor has run
the teardowns drops the goodbyes still queued, as for a standalone server destroyed right after
`stop()`.

### Conflict renames

A name conflict is resolved for the whole group. `on_conflict` is asked once for the contested
instance name or hostname, and every per-NIC server holding that name announces the answer: an
instance rename covers the servers of one service element, a hostname rename every server that
uses the hostname. After a hostname conflict the servers withdraw their own addresses before
probing the new name; a lost instance name gets no goodbye, because that would remove the winner's
identical PTR from every cache. Interfaces added later start with the settled names while another interface holds them;
a name that no interface holds is forgotten, and the next conflict asks `on_conflict` again.
See [nic_group_options](api/nic_group_options.md) for the details.

### Announce and monitor pattern

Announce a service and discover others simultaneously on all interfaces:

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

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
    };

    mdnspp::server_peer_options srv_opts{
        .info = {
            .service_name = "MyApp._http._tcp.local.",
            .service_type = "_http._tcp.local.",
            .hostname     = "myhost.local.",
            .port         = 8080,
            .addresses    = {mdnspp::make_ip_address("0.0.0.0")},
        },
    };

    std::vector<mdnspp::monitor_options> mon_opts;
    mon_opts.push_back(mdnspp::monitor_options{});

    std::vector<mdnspp::server_peer_options> srv_opts_vec;
    srv_opts_vec.push_back(std::move(srv_opts));

    mdnspp::nic_group<mdnspp::basic_service_monitor, mdnspp::basic_service_server> grp{
        ctx,
        std::move(grp_opts),
        std::move(mon_opts),
        std::move(srv_opts_vec)
    };

    grp.watch("_http._tcp.local.");
    grp.start();

    ctx.run();
}
```

One `basic_service_server` and one `basic_service_monitor` are created per active
interface and address family (see [Address families](#address-families)). The constructor
takes one options vector per peer type, in the same order as the template parameter list.

### NIC monitor internals

`nic_group` owns a `basic_nic_monitor` instance that detects interface changes. Users do
not interact with it directly. The monitor uses platform-native APIs where available:

| Platform | Backend | Notes |
|----------|---------|-------|
| Linux | AF_NETLINK | RTMGRP_LINK + RTMGRP_IPV4_IFADDR + RTMGRP_IPV6_IFADDR; the socket is drained by a 100 ms timer, so change detection has a latency floor of 100 ms. A netlink buffer overflow (ENOBUFS) forces a full interface-list resynchronization. |
| macOS | nw_path_monitor | Requires Network.framework; macOS 10.14+ |
| Windows | NotifyIpInterfaceChange | |
| Other | Timer polling | `poll_interval` from `nic_monitor_options` (default 5 s) |

A custom `nic_monitor_options::enumerator` bypasses the native backends and forces the
polling path against the supplied interface list — see
[nic_group_options](api/nic_group_options.md).

Whatever the backend, `start()` enumerates the interfaces once more after it armed the backend and
reports what changed since the previous enumeration (the constructor's before the first start, the last
one before a restart). The change is delivered from the executor, never inside `start()`: an
interface that appeared between construction and `start()`, or between `stop()` and a restart, is
reported through `on_added` and one that vanished through `on_removed`, and nothing is reported when
nothing changed. A group seeds from the refreshed list, so it builds the instances of such an interface
once.

When an interface changes state (same index, a different up/down state or a different first
address of a family), `nic_group` treats it as a remove-then-add sequence: existing peer
instances are stopped and new ones are created with updated socket options. The first address
of a family is the one the peers bind: for IPv4 the first address outside 169.254/16 in
`network_interface::addresses`, falling back to the first; for IPv6 the first. A change to
any other address, such as an IPv6 temporary address rotating, restarts nothing, so the
servers keep advertising the addresses they resolved when they started.

## In-Depth

### Template parameter pack (Peers...)

`basic_nic_group<P, Peers...>` accepts any combination of `basic_service_monitor`,
`basic_service_server`, and `basic_observer` as the `Peers...` pack. The constructor
takes one `std::vector<options_type>` per peer type, in pack order:

| Peer template | options_type |
|---------------|-------------|
| `basic_service_monitor` | `monitor_options` |
| `basic_service_server` | `server_peer_options` |
| `basic_observer` | `observer_options` |

Each element in the options vector corresponds to one instance created per interface and
address family. An empty vector means no instance of that type is created per interface; a
vector of three elements means three instances per interface and family.

### basic_dynamic_nic_group builder pattern

When the peer composition is not known at compile time, use `dynamic_nic_group` (a
default_policy alias for `basic_dynamic_nic_group<default_policy>`). The same callback
contract applies; interfaces appearing at runtime are wired to the same group-level
callbacks:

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
    };

    mdnspp::dynamic_nic_group grp{ctx, std::move(grp_opts)};

    std::vector<mdnspp::monitor_options> mon_opts;
    mon_opts.push_back(mdnspp::monitor_options{});
    grp.monitor(std::move(mon_opts));

    grp.start();          // selects and constructs the concrete nic_group type
    grp.watch("_http._tcp.local.");

    ctx.run();
}
```

Builder methods (`monitor`, `announce`, `observe`) must be called before `start()`.
The first `start()` selects the concrete `basic_nic_group` instantiation based on which
builder methods were called and constructs the type-erased implementation; subsequent
`start()` calls delegate to the constructed group (no-op while running, restart after
`stop()`). Calling `watch()` or `services()` before `start()` is safe but has no effect
(the internal implementation pointer is null until `start()` is called).

All seven combinations of the three peer types are supported.

### Address families

The group runs one set of instances per address family per interface: the IPv4 instances
send to and receive on `224.0.0.251`, the IPv6 instances on `ff02::fb`, each with its own
socket. An interface with addresses of both families gets both sets, an IPv6-only
interface gets only the IPv6 set, an IPv4-only interface only the IPv4 set. Each family
probes and announces on its own group, since a listener of one family does not hear the
other.

The IPv4 and IPv6 servers of one interface are siblings: they publish the same records and
recognize each other's records, so neither treats the other as a conflict. For a
`service_info` that asks for automatic addresses (`service_info::make`), both advertise the
interface's addresses of both families: every address of `network_interface::addresses`,
link-local included, sorted by bytes within a family and each once. RFC 6762 section 6.2
requires them all: a response "MUST include all addresses that are valid on the interface on
which it is sending the message". The group takes them from the `network_interface` it was
given, not from the host's interface table, so a custom enumerator decides what is advertised.
Addresses set in `service_info` are advertised as given.

### Per-interface socket options via socket_options_factory

By default, `nic_group` binds each socket to the interface by `interface_index` and sets
`multicast_group` to `224.0.0.251:5353` for the IPv4 instances and `[ff02::fb]:5353` for the
IPv6 instances. To customize socket options per interface and family, provide a factory:

```cpp
mdnspp::nic_group_options grp_opts{
    .socket_options_factory = [](const mdnspp::network_interface &nic, mdnspp::address_family family)
        -> mdnspp::socket_options
    {
        mdnspp::socket_options s;
        s.interface_index = nic.index;
        if(family == mdnspp::address_family::ipv6)
            s.multicast_group = {"ff02::fb", 5353};
        // additional per-interface customization
        return s;
    },
};
```

`socket_options_factory` is a `move_only_function<socket_options(const network_interface &,
address_family)>`. It is invoked once for each family the interface has an address of, when
the instances of that family are created. The `multicast_group` it returns must belong to
the requested family: options whose group is of the other family (for example the default
`224.0.0.251` returned for `address_family::ipv6`) are reported through `on_error` with
`std::errc::invalid_argument` and the context `"socket_options_factory"`, and that family
gets no instances.

### Construction errors

`nic_group` builds every per-NIC instance with its `std::error_code` constructor. When an
instance fails to construct (a socket that cannot be opened, an invalid server option),
the group reports it through `nic_group_options::on_error` with the interface, the error
and a context naming the peer (`"service_monitor construction"`,
`"service_server construction"`, `"observer construction"`), discards the instances it
built for that interface and family, and carries on. Nothing is thrown out of `start()` or
out of the event loop that delivers interface changes. A family that failed is tried again
when its interface changes.

### Receive errors

A per-NIC instance whose socket reports a fatal receive error completes its operation with
that error. The group then removes the whole interface (every instance of both families),
reports the error once through `nic_group_options::on_error` with the interface and the
context `"receive"`, and keeps every other interface running. The interface is built again
when the NIC monitor reports it again, after it left the interface list and came back.
`std::errc::operation_canceled` is what stopping an instance produces, so the group does not
treat it as a failure; completions that arrive after `stop()`, after destruction or after the
interface was already removed are ignored.

### Interface attribution

Each instance's socket is bound to its NIC (the default factory binds by the NIC's
index), so each instance processes only multicast received on its own NIC, even though
the operating system delivers every joined group to all sockets on the port. A custom
factory that leaves the socket unbound gives up this filtering. See
[Receive interface attribution](socket-options.md#receive-interface-attribution) for the
rule and its platform status (verified end to end on Linux; on macOS and Windows the same
rule runs, implemented but not CI-verified with several interfaces, and the receive probes
there confirm its input).

### Unicast replies

The per-NIC instances of one address family bind the same UDP port 5353, and mdnspp does
not tie them to a device. The operating system hands a unicast datagram addressed to the
host's port 5353 to only one of these sockets, not necessarily the one of the interface
that asked: Linux picks one by a hash of the addresses and ports, macOS and the BSDs pick
the socket that bound first, and the result on Windows is undefined (Microsoft's
documentation of `SO_REUSEADDR`).

Inside a group only server probes ask for unicast replies. Servers in a group therefore
send their probes without the unicast-response bit, so a defense arrives by multicast and
reaches the instance of the link it arrived on. The cost is that a defender that multicast
the name within the last second may answer later than it would by unicast, which is the
reason RFC 6762 §8.1 gives for probing with the unicast-response bit (a SHOULD, so a
group's probes without it are a library choice). A standalone server sets the
unicast-response bit in the first probe of a round only, so a defense that reached another
socket sharing the port is repeated by multicast for its later probes.

Between processes the limit remains: a unicast reply reaches one process on the host, and
RFC 6762 §15.1 describes the same limit for several responders sharing the port.

### dedup_mode

`nic_group_options::dedup` controls how `services()` aggregates results across interfaces.
It affects only the `services()` snapshot — event callbacks always fire per interface.

| Value | Behavior |
|-------|----------|
| `dedup_mode::merged` (default) | One entry per `instance_name`, holding the addresses found on every interface and in both address families. Its other fields and `source_interface` come from one of the interfaces that found it. |
| `dedup_mode::per_interface` | One entry per `instance_name` and interface, holding the addresses that interface's IPv4 and IPv6 instances found. |

```cpp
mdnspp::nic_group_options grp_opts{
    .dedup = mdnspp::dedup_mode::per_interface,
};
```

### interface_filter

To restrict which interfaces receive peer instances, provide a filter predicate:

```cpp
mdnspp::nic_group_options grp_opts{
    .interface_filter = [](const mdnspp::network_interface &nic) -> bool
    {
        return nic.is_up && !nic.is_loopback;
    },
};
```

The filter is called for every interface reported by `basic_nic_monitor`. Returning
`false` suppresses instance creation for that interface; the interface is simply ignored.
`interface_filter` is a `move_only_function<bool(const network_interface &)>`.

### mdns_options propagation

`nic_group_options::mdns_opts` is forwarded to every `basic_service_monitor`,
`basic_service_server` and `basic_observer` instance that `nic_group` creates. This
controls query backoff, TTL refresh thresholds, response delays, `receive_ttl_minimum`,
`unknown_ttl_policy` and `qu_response_window` for all per-interface instances uniformly.

### Lifecycle

```
construct -> watch() -> start() -> [running] -> stop() -> [stopped]
```

1. Construct with an executor, `nic_group_options`, and one options vector per peer type.
   The constructor throws `std::system_error` (`std::errc::invalid_argument`) when a
   per-NIC `monitor_options` or `observer_options` element carries callbacks.
2. Optionally call `watch()` before `start()` — the watch set is accumulated and applied
   to every monitor instance created when `start()` is called.
3. Call `start()` to begin NIC monitoring. The initial per-NIC instances are built when the
   executor runs the work `start()` queues, not inside `start()`, from the interface list the
   monitor read once more when it started; a group stopped or destroyed before then builds none. `start()` on a running group is a no-op; `start()`
   after `stop()` restarts the group.
   A per-NIC instance that fails to construct is reported through `on_error`, not thrown
   (see [Construction errors](#construction-errors)).
   An interface whose instance fails to receive is removed, reported through `on_error` and
   built again when the NIC monitor reports it again (see [Receive errors](#receive-errors)).
4. Call `stop()` (or let the destructor do it) when done. `stop()` is idempotent.

`start()`, `stop()` and destruction run on the executor thread, or while the executor is not
running; the same holds for `nic_monitor`. Calling them from another thread while the
executor runs is not supported.

`watch()` and `unwatch()` are thread-safe and may be called from any thread after
construction. They are forwarded to all current and future per-interface monitor instances.
Each validates the service type first: a name that is not a valid DNS name, the empty name and
the root name are rejected with `mdns_error::invalid_name` (the throwing overload throws
`std::system_error`, the `std::error_code &` overload sets the code) and are neither stored
nor forwarded. `basic_dynamic_nic_group` validates before and after `start()`.

The group compares service types as DNS names, case-insensitive and with the trailing dot ignored, for the types it
replays into monitors built later. An `unwatch()` in any spelling therefore removes the type, and two spellings of one
type are one watch.

`nic_monitor_options::poll_interval` (default 5 s) controls the fallback polling rate
used on platforms without a native backend.

## See Also

- [API reference: nic_group](api/nic_group.md) — constructor signatures, method tables, basic_dynamic_nic_group
- [API reference: nic_group_options](api/nic_group_options.md) — all option structs, group-level callbacks, dedup_mode, interface_filter, socket_options_factory
- [examples/nic_group/](../examples/nic_group/) — runnable examples
