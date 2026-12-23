#ifndef HPP_GUARD_MDNSPP_RESOLVER_FOLLOW_UP_H
#define HPP_GUARD_MDNSPP_RESOLVER_FOLLOW_UP_H

#include "monitor/fixture.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>

namespace follow_up_support {

inline constexpr const char *http = "_http._tcp.local";
inline constexpr const char *instance = "Svc._http._tcp.local";
inline constexpr const char *host = "svc.local";

inline mdnspp::monitor_options with_mode(mdnspp::monitor_mode mode)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    return opts;
}

inline mdnspp::mdns_options fixed_delay_options()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.response_delay_min = std::chrono::milliseconds{50};
    opts.response_delay_max = std::chrono::milliseconds{50};
    opts.initial_interval = std::chrono::seconds{100};
    return opts;
}

inline void start_quiet(monitor_fixture &f)
{
    f.watch_and_start({http});
    f.run_scheduler_for(std::chrono::milliseconds{100});
    f.socket().clear_sent();
}

inline void announce_ptr_only(monitor_fixture &f, uint32_t ttl = 4500)
{
    f.inject(mdnspp::test_support::response_packet({mdnspp::test_support::ptr_record(http, instance, ttl)}));
}

inline std::vector<test_clock::time_point> send_times(monitor_fixture &f, std::chrono::milliseconds total)
{
    std::vector<test_clock::time_point> times;
    std::size_t seen = f.socket().sent_packets().size();
    auto end = test_clock::now() + total;
    while(test_clock::now() < end)
    {
        f.fire_after(std::max(f.timer().last_duration(), std::chrono::milliseconds{1}));
        for(; seen < f.socket().sent_packets().size(); ++seen)
            times.push_back(test_clock::now());
    }
    return times;
}

inline std::vector<mdnspp::test_support::decoded_query> sent_queries(monitor_fixture &f)
{
    std::vector<mdnspp::test_support::decoded_query> queries;
    for(const auto &packet : f.socket().sent_packets())
        queries.push_back(mdnspp::test_support::decode_query(packet.data));
    return queries;
}

}

#endif
