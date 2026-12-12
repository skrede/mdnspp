#ifndef HPP_GUARD_MDNSPP_INPROC_RFC_HELPERS_H
#define HPP_GUARD_MDNSPP_INPROC_RFC_HELPERS_H

#include "mdnspp/inproc/inproc_socket.h"
#include "mdnspp/inproc/inproc_harness.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/service_options.h"
#include "mdnspp/observer_options.h"
#include "mdnspp/resolved_service.h"

#include <span>
#include <chrono>
#include <string>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <string_view>

using mdnspp::inproc::inproc_harness;
using mdnspp::inproc::inproc_socket;
using mdnspp::testing::test_clock;

using inproc_server = mdnspp::basic_service_server<mdnspp::inproc_test_policy>;
using inproc_monitor = mdnspp::basic_service_monitor<mdnspp::inproc_test_policy, test_clock>;
using inproc_observer = mdnspp::basic_observer<mdnspp::inproc_test_policy>;

inline mdnspp::service_info make_service(std::string_view name, std::string_view type, std::string_view host,
                                         uint16_t port, std::string_view ipv4 = "192.168.1.1")
{
    mdnspp::service_info info;
    info.service_name = std::string(name);
    info.service_type = std::string(type);
    info.hostname = std::string(host);
    info.port = port;
    info.addresses = {mdnspp::make_ip_address(ipv4)};
    return info;
}

// Capping both intervals at 200 ms keeps erase_expired() running often enough within the advance window.
inline mdnspp::mdns_options fast_scheduler_opts()
{
    mdnspp::mdns_options opts;
    opts.initial_interval = std::chrono::milliseconds{200};
    opts.max_interval = std::chrono::milliseconds{200};
    return opts;
}

inline mdnspp::mdns_options fast_response_opts(std::chrono::milliseconds delay = std::chrono::milliseconds{1})
{
    mdnspp::mdns_options opts = fast_scheduler_opts();
    opts.response_delay_min = delay;
    opts.response_delay_max = delay;
    return opts;
}

inline mdnspp::endpoint mdns_multicast_ep()
{
    return mdnspp::endpoint{"224.0.0.251", 5353};
}

// The transient injector deregisters from the bus on destruction; the packet stays queued until the next drain().
inline void inject(inproc_harness &h, std::span<const std::byte> data)
{
    inproc_socket<test_clock> injector{h.executor};
    injector.send(mdns_multicast_ep(), data);
}

// Sockets queue bus traffic from construction on, so a server built and brought live here, before the fixture's
// monitors or observers exist, keeps its probes and announcements out of their receive queues.
inline constexpr std::chrono::milliseconds past_multicast_limit = std::chrono::milliseconds{1000};

struct live_server
{
    inproc_server server;

    live_server(inproc_harness &h, mdnspp::service_info info, mdnspp::service_options opts,
                mdnspp::mdns_options mdns_opts, mdnspp::inproc::inproc_socket_options sock_opts = {})
        : server{h.make_server(std::move(info), std::move(opts), std::move(sock_opts), std::move(mdns_opts))}
    {
        server.async_start();
        h.advance_to_live(server);
        h.advance(past_multicast_limit);
        h.executor.drain();
    }
};

inline mdnspp::monitor_options count_found(int32_t &found)
{
    mdnspp::monitor_options opts;
    opts.mode = mdnspp::monitor_mode::discover;
    opts.on_found = [&found](const mdnspp::resolved_service &) { ++found; };
    return opts;
}

inline mdnspp::observer_options count_service_ptrs(int32_t &count)
{
    mdnspp::observer_options opts;
    opts.on_record = [&count](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &rec)
    {
        if(std::holds_alternative<mdnspp::record_ptr>(rec)
           && std::get<mdnspp::record_ptr>(rec).name == "_http._tcp.local.")
            ++count;
    };
    return opts;
}

#endif
