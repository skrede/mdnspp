# mDNSpp

[![Linux](https://github.com/skrede/mdnspp/actions/workflows/linux.yml/badge.svg?branch=master)](https://github.com/skrede/mdnspp/actions/workflows/linux.yml)
[![macOS](https://github.com/skrede/mdnspp/actions/workflows/macos.yml/badge.svg?branch=master)](https://github.com/skrede/mdnspp/actions/workflows/macos.yml)
[![Windows](https://github.com/skrede/mdnspp/actions/workflows/windows.yml/badge.svg?branch=master)](https://github.com/skrede/mdnspp/actions/workflows/windows.yml)
[![codecov](https://codecov.io/gh/skrede/mdnspp/branch/master/graph/badge.svg)](https://codecov.io/gh/skrede/mdnspp)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)

**mdnspp** is a C++20 mDNS/DNS-SD library with a policy-based architecture. The library is fully standalone -- no Boost dependency -- and creates no threads of its own. Two platform notification backends run on operating-system threads and post to your executor: on macOS the NIC monitor receives path updates on a private serial dispatch queue, and on Windows the interface-change callback runs on an operating-system thread. The policy design lets it compose with any executor that models the policy concepts: the built-in default, standalone Asio, the in-process bus, or your own. Use the built-in native sockets for standalone applications, or plug in Asio for completion token support. Cross-platform on Linux, macOS, and Windows.

## Features

- **Cross-platform** &mdash; Linux, macOS, and Windows.
- **Standalone native networking** &mdash; no third-party dependencies for the default policy (system libraries only).
- **Network interface selection** &mdash; run mDNS services on any NIC or bind to a specific NIC.
- **Multi-NIC orchestration** &mdash; `nic_group` and `dynamic_nic_group` manage peer instances across all active interfaces automatically; `nic_monitor` detects interface changes at runtime (on Linux the netlink socket is polled on your executor; the macOS and Windows backends deliver on operating-system threads and post to your executor).
- **Receive-side TTL verification** &mdash; a hardening check on the IP TTL of responses, on by default (`receive_ttl_minimum` = 255; RFC 6762 §11 only asks responders to send TTL 255, it does not require receivers to check) via `recv_metadata::ttl` with platform-native extraction (`IP_RECVTTL`, `IP_PKTINFO`, `WSARecvMsg`).
- **Thread-safe service updates** &mdash; safely modify the records of a running mDNS service server from any thread.
- **Policy-based architecture** &mdash; swap socket/timer/executor implementations at compile time.
- **Optional ASIO support** &mdash; networking and completion token support (callbacks, futures, coroutines, and deferred operations), with per-operation cancellation via cancellation slots (`asio::cancel_after`).
- **[RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762)/[6763](https://datatracker.ietf.org/doc/html/rfc6763) conformance** &mdash; probing, goodbye packets, known-answer suppression, traffic reduction, and [DNS-SD](docs/rfc/README.md); the [status table](docs/rfc/README.md) lists what is implemented, partial and missing.

## Quick Start

This section presents a short mDNS primer and short examples on how to use mdnspp. The examples show how to announce a service, discover the service, how to query for the service, and the observer that observes all this traffic.

### mDNS primer

mDNS (Multicast DNS) lets devices discover each other on a local network without a central DNS server. Every device joins a multicast group and can both ask and answer questions using the `.local.` domain — for example, resolving `printer.local.` to an IP address.

DNS-SD (DNS Service Discovery) builds on top of mDNS to advertise and find *services*. A service type like `_http._tcp.local.` groups all HTTP servers on the network; each one publishes a set of DNS records (PTR, SRV, A/AAAA, TXT) that tell browsers where to connect and what options are available.

The main record types you will encounter:

| Record | Purpose |
|--------|---------|
| **PTR** | Maps a service type to one or more named instances |
| **SRV** | Gives the hostname and port for a specific instance |
| **A / AAAA** | Resolves a hostname to an IPv4 / IPv6 address |
| **TXT** | Carries key-value metadata for a service instance |

A typical discovery flow looks like this: query for PTR records of a service type → follow each PTR to its SRV → resolve the SRV hostname via A/AAAA → optionally read TXT metadata.

### Choosing a peer type

mdnspp provides four record-consuming peer types plus the service server. They differ along three axes: whether they send queries, how long they run, and what they deliver.

| Type | Sends queries? | Lifetime | Output | Use when |
|------|----------------|----------|--------|----------|
| `observer` | No | Until `stop()` | Every parsed record (raw, unfiltered) | Passive traffic inspection, debugging, feeding a `record_cache` |
| `querier` | Yes (one query, any record type) | One-shot, ends at silence timeout | Raw records matching the query | A single targeted question (e.g. one PTR or SRV lookup) |
| `service_discovery` | Yes (PTR / meta-query; a browse asks for the SRV, TXT and address records a responder left out) | One-shot, ends at silence timeout | Raw records (`async_discover`) or aggregated `resolved_service` values, resolved by the same order-independent rules as the monitor (`async_browse`) | "What is on the network right now?" snapshots, type enumeration |
| `service_monitor` | Yes (scheduled, with backoff, TTL refresh and follow-ups for missing records) | Continuous, until `stop()` | `on_found` / `on_updated` / `on_lost` callbacks plus a `services()` snapshot, derived from its cache in any record order | Long-running tracking with liveness detection (PTR goodbye, PTR expiry, reconfirm of a vanished SRV) |
| `service_server` | No (it answers them) | Continuous, until `stop()` | — (announces and responds) | Publishing a service |

### Announce a Service

`service_info::make()` builds the full record set from an instance label and
a service type: the hostname is derived from the OS and ".local." is appended
to a bare type. The OS responder publishes the host's A/AAAA records; give
`make()` an explicit `hostname` to publish them from the library.

```cpp
#include <mdnspp/defaults.h>

#include <thread>
#include <iostream>

int main()
{
    mdnspp::context ctx;

    auto info = mdnspp::service_info::make("MyApp", "_http._tcp", 8080,
                                           {.txt_records = {{"path", "/index.html"}}});
    if(!info.has_value())
        return 1; // mdns_error::invalid_name or mdns_error::invalid_argument

    mdnspp::service_server srv{ctx, std::move(*info)};

    srv.async_start(
        [](std::error_code ec)
        {
            if(ec)
                std::cerr << "Start failed: " << ec.message() << std::endl;
            else
                std::cout << "Service is live" << std::endl;
        },
        [&ctx](std::error_code)
        {
            ctx.stop();
        });

    std::thread shutdown([&srv]
    {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        srv.stop();
    });

    std::cout << "Serving MyApp._http._tcp.local. on port 8080 (30s then auto-stop)" << std::endl;
    ctx.run();

    shutdown.join();
}
```

```console
[mdnspp@dev ~]$ ./serve
Serving MyApp._http._tcp.local. on port 8080 (30s then auto-stop)
Service is live
```

Every field can also be specified explicitly with an aggregate-initialized
`service_info`; addresses are then announced exactly as given (a family
without an address is omitted):

```cpp
mdnspp::service_info info{
    .service_name = "MyApp._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "myhost.local.",
    .port         = 8080,
    .addresses    = {mdnspp::make_ip_address("192.168.1.69")},
    .txt_records  = {{"path", "/index.html"}},
};
```

### Discover Services

```cpp
// Discover HTTP services on the local network using default_policy.
// Self-terminates after 3 seconds of silence.

#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_discovery sd{
        ctx,
        mdnspp::query_options{
            .on_record = [](const mdnspp::endpoint &sender,
                            const mdnspp::mdns_record_variant &rec)
            {
                std::visit([&](const auto &r)
                {
                    std::cout << sender << " -> " << r << std::endl;
                }, rec);
            }
        }
    };

    sd.async_discover("_http._tcp.local.",
    [&ctx](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
    {
        if(ec)
            std::cerr << "Discovery error: " << ec.message() << std::endl;
        else
            std::cout << "Discovery complete: " << results.size() << " record(s)" << std::endl;
        ctx.stop();
    });

    ctx.run();
}
```

```console
[mdnspp@dev ~]$ ./discover
192.168.1.67:5353 -> 192.168.1.67: PTR _http._tcp.local -> MyApp._http._tcp.local rclass IN ttl 4500 length 24
192.168.1.67:5353 -> 192.168.1.67: SRV MyApp._http._tcp.local -> myhost.local port 8080 weight 0 priority 0 rclass IN ttl 120 length 20
192.168.1.67:5353 -> 192.168.1.67: A myhost.local -> 192.168.1.67 rclass IN ttl 120 length 4
192.168.1.67:5353 -> 192.168.1.67: TXT MyApp._http._tcp.local path=/index.html rclass IN ttl 4500 length 17
Discovery complete: 4 record(s)
```

### Query for Records

```cpp
// Query for mDNS PTR records using default_policy.
// Self-terminates after 3 seconds of silence.

#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::querier q{
        ctx,
        mdnspp::query_options{
            .on_record = [](const mdnspp::endpoint &sender,
                            const mdnspp::mdns_record_variant &rec)
            {
                std::visit([&](const auto &r)
                {
                    std::cout << sender << " -> " << r << std::endl;
                }, rec);
            }
        }
    };

    q.async_query("_http._tcp.local.", mdnspp::dns_type::ptr,
    [&ctx](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
    {
        if(ec)
            std::cerr << "query error: " << ec.message() << std::endl;
        else
            std::cout << "Query complete -- " << results.size() << " record(s)" << std::endl;
        ctx.stop();
    });

    ctx.run();
}
```

```console
[mdnspp@dev ~]$ ./query
192.168.1.67:5353 -> 192.168.1.67: PTR _http._tcp.local -> MyApp._http._tcp.local rclass IN ttl 4500 length 24
192.168.1.67:5353 -> 192.168.1.67: SRV MyApp._http._tcp.local -> myhost.local port 8080 weight 0 priority 0 rclass IN ttl 120 length 20
192.168.1.67:5353 -> 192.168.1.67: A myhost.local -> 192.168.1.67 rclass IN ttl 120 length 4
192.168.1.67:5353 -> 192.168.1.67: TXT MyApp._http._tcp.local path=/index.html rclass IN ttl 4500 length 17
Query complete -- 4 record(s)
```

### Observe mDNS Traffic

```cpp
// Observe mDNS multicast traffic using default_policy.
// Prints each record to stdout, stops after 10 records.

#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;
    int count = 0;

    mdnspp::observer obs{
        ctx,
        mdnspp::observer_options{
            .on_record = [&](const mdnspp::endpoint &sender,
                             const mdnspp::mdns_record_variant &rec)
            {
                std::visit([&](const auto &r)
                {
                    std::cout << sender << " -> " << r << std::endl;
                }, rec);

                if(++count >= 10)
                    obs.stop();
            }
        }
    };

    obs.async_observe([&ctx](std::error_code) { ctx.stop(); });
    ctx.run();
}
```

```console
[mdnspp@dev ~]$ ./observe
192.168.1.67:5353 -> 192.168.1.67: PTR _http._tcp.local -> MyApp._http._tcp.local rclass IN ttl 4500 length 24
192.168.1.67:5353 -> 192.168.1.67: SRV MyApp._http._tcp.local -> myhost.local port 8080 weight 0 priority 0 rclass IN ttl 120 length 20
192.168.1.67:5353 -> 192.168.1.67: A myhost.local -> 192.168.1.67 rclass IN ttl 120 length 4
192.168.1.67:5353 -> 192.168.1.67: TXT MyApp._http._tcp.local path=/index.html rclass IN ttl 4500 length 17
192.168.1.67:5353 -> 192.168.1.67: PTR _http._tcp.local -> MyApp._http._tcp.local rclass IN ttl 4500 length 24
192.168.1.67:5353 -> 192.168.1.67: SRV MyApp._http._tcp.local -> myhost.local port 8080 weight 0 priority 0 rclass IN ttl 120 length 20
192.168.1.67:5353 -> 192.168.1.67: A myhost.local -> 192.168.1.67 rclass IN ttl 120 length 4
192.168.1.67:5353 -> 192.168.1.67: TXT MyApp._http._tcp.local path=/index.html rclass IN ttl 4500 length 17
```

### Unicast responses (QU bit)

All mDNS traffic is multicast by default &mdash; every device on the network sees every response.
However, a querier can set the QU bit (RFC 6762 §5.4) to request a unicast reply sent directly back to it, skipping the multicast group entirely.
This can be useful when a device first joins the network and wants a fast answer without waiting for the usual multicast delay.

On the client side, pass `response_mode::unicast` to `async_query`, `async_discover`, or `async_browse` to set the QU bit in the outgoing query:

```cpp
q.async_query("_http._tcp.local.", mdnspp::dns_type::ptr,
    [&ctx](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
    {
        std::cout << results.size() << " record(s)" << std::endl;
        ctx.stop();
    },
    mdnspp::response_mode::unicast);
```

On the server side, `service_server` detects the QU bit automatically and routes the response accordingly.
To log incoming queries, set `service_options::on_query` &mdash; `service_server` handles responses internally:

```cpp
mdnspp::service_options opts;
opts.on_query = [](const mdnspp::endpoint &sender,
                   mdnspp::dns_type qtype,
                   mdnspp::response_mode mode)
{
    std::cout << sender << " queried qtype=" << to_string(qtype)
              << " (" << to_string(mode) << ")" << std::endl;
};

mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};
```

```console
[mdnspp@dev ~]$ ./serve
Serving MyApp._http._tcp.local. on port 8080 (30s then auto-stop)
Service is live
192.168.1.67:5353 queried qtype=PTR (multicast)
192.168.1.42:5353 queried qtype=SRV (unicast)
```

### Enumerate Service Types

DNS-SD defines a meta-query that discovers all service types advertised on the local network.
`async_enumerate_types` sends this query and returns parsed `service_type_info` values:

```cpp
mdnspp::service_discovery sd{ctx, mdnspp::query_options{.silence_timeout = std::chrono::seconds(3)}};

sd.async_enumerate_types(
    [&ctx](std::error_code ec, std::vector<mdnspp::service_type_info> types)
    {
        for(const auto &t : types)
            std::cout << t.type_name << "." << t.protocol << "." << t.domain << std::endl;
        ctx.stop();
    });

ctx.run();
```

```console
[mdnspp@dev ~]$ ./enumerate
_http._tcp.local
_ssh._tcp.local
_ipp._tcp.local
```

## CMake Integration

The quickest way to add mdnspp to your project is with FetchContent:

```cmake
include(FetchContent)
FetchContent_Declare(
    mdnspp
    GIT_REPOSITORY https://github.com/skrede/mdnspp.git
    GIT_TAG        master  # pin to a specific commit for reproducibility
)
FetchContent_MakeAvailable(mdnspp)

target_link_libraries(my_app PRIVATE mdnspp::mdnspp)
# or: target_link_libraries(my_app PRIVATE mdnspp::asio)
# (mdnspp::asio requires -DMDNSPP_ENABLE_ASIO_POLICY=ON)
```

For `find_package`, building from source, and all available CMake targets, see the [CMake Integration](docs/cmake-integration.md) guide.

## Documentation

- [Getting Started](docs/getting-started.md) &mdash; Install mdnspp and run your first query or service announcement
- [Policies](docs/policies.md) &mdash; Understand default_policy, asio_policy, and mock_policy
- [Socket Options](docs/socket-options.md) &mdash; Network interface selection, multicast TTL, and loopback control
- [Async Patterns](docs/async-patterns.md) &mdash; ASIO completion tokens: callbacks, futures, coroutines, deferred
- [CMake Integration](docs/cmake-integration.md) &mdash; FetchContent, find_package, and building from source
- [Service Options](docs/api/service_options.md) &mdash; Conflict resolution, goodbye, announcement tuning
- [RFC Compliance](docs/rfc/README.md) &mdash; RFC 6762/6763 conformance status and feature documentation
- [Troubleshooting](docs/troubleshooting.md) &mdash; Port 5353 conflicts, firewalls, VPNs, IGMP snooping, same-host setups
- [API Reference](docs/api/)

## License

Apache 2.0 License &mdash; see [LICENSE](LICENSE) for details.
