#ifndef HPP_GUARD_MDNSPP_INPROC_BUS_HELPERS_H
#define HPP_GUARD_MDNSPP_INPROC_BUS_HELPERS_H

#include "mdnspp/inproc/inproc_harness.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/cache_options.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/observer_options.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"

#include "mdnspp/testing/test_clock.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <algorithm>
#include <string_view>

using mdnspp::inproc::inproc_harness;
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

inline mdnspp::monitor_options discover_opts()
{
    mdnspp::monitor_options opts;
    opts.mode = mdnspp::monitor_mode::discover;
    opts.on_found = [](const mdnspp::resolved_service &) {};
    return opts;
}

inline mdnspp::observer_options record_sink(std::vector<mdnspp::mdns_record_variant> &records)
{
    mdnspp::observer_options opts;
    opts.on_record = [&records](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &rec)
    { records.push_back(rec); };
    return opts;
}

inline mdnspp::observer_options record_counter(std::size_t &count)
{
    mdnspp::observer_options opts;
    opts.on_record = [&count](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &) { ++count; };
    return opts;
}

template <typename T>
bool holds_record(const std::vector<mdnspp::mdns_record_variant> &records)
{
    return std::ranges::any_of(records,
                               [](const mdnspp::mdns_record_variant &rec) { return std::holds_alternative<T>(rec); });
}

// The probe 2, probe 3, conflict window and second announcement steps of inproc_harness::advance_to_live with
// default service_options, for peers the test holds no server object of.
inline void finish_ceremony(inproc_harness &h)
{
    h.advance(std::chrono::milliseconds{250});
    h.advance(std::chrono::milliseconds{250});
    h.advance(std::chrono::milliseconds{250});
    h.advance(std::chrono::milliseconds{1000});
}

struct service_events
{
    mdnspp::monitor_options options()
    {
        mdnspp::monitor_options opts;
        opts.mode = mdnspp::monitor_mode::discover;
        opts.on_found = [this](const mdnspp::resolved_service &svc) { found.push_back(svc); };
        opts.on_lost = [this](const mdnspp::resolved_service &svc, mdnspp::loss_reason reason)
        {
            lost.push_back(svc);
            reasons.push_back(reason);
        };
        return opts;
    }

    std::vector<mdnspp::resolved_service> found;
    std::vector<mdnspp::resolved_service> lost;
    std::vector<mdnspp::loss_reason> reasons;
};

// A server answers right after going live as if its announcements were long ago, past the one-second multicast limit.
inline constexpr std::chrono::milliseconds past_multicast_limit = std::chrono::milliseconds{1000};

struct live_server
{
    inproc_server server;

    live_server(inproc_harness &h, mdnspp::service_info info)
        : server{h.make_server(std::move(info))}
    {
        server.async_start();
        h.advance_to_live(server);
        h.advance(past_multicast_limit);
        h.executor.drain();
    }
};

struct live_monitor
{
    inproc_monitor monitor;

    live_monitor(inproc_harness &h, std::string_view type, mdnspp::monitor_options opts, mdnspp::mdns_options mdns_opts,
                 mdnspp::cache_options copts = {})
        : monitor{h.make_monitor(std::move(opts), {}, std::move(mdns_opts), std::move(copts))}
    {
        monitor.watch(type);
        monitor.async_start();
        h.executor.drain();
    }
};

struct live_observer
{
    inproc_observer observer;

    live_observer(inproc_harness &h, mdnspp::observer_options opts)
        : observer{h.make_observer(std::move(opts))}
    {
        observer.async_observe();
        h.executor.drain();
    }
};

#endif
