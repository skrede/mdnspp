#ifndef HPP_GUARD_MDNSPP_MONITOR_PTR_REFRESH_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_PTR_REFRESH_HELPERS_H

#include "fixture.h"

#include "support/query_packets.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace {

constexpr std::string_view http_type{"_http._tcp.local"};
constexpr std::string_view ftp_type{"_ftp._tcp.local"};

inline mdnspp::mdns_options exact_options()
{
    mdnspp::mdns_options opts;
    opts.refresh_jitter_pct = 0.0;
    return opts;
}

inline std::string instance_of(const std::string &label, std::string_view type)
{
    return label + "." + std::string{type};
}

inline void learn(monitor_fixture &f, const std::string &label, uint32_t ttl, std::string_view type = http_type)
{
    f.inject(make_ptr_packet(std::string{type}, instance_of(label, type), label + ".local", "10.0.0.1", ttl));
}

inline std::size_t ptr_queries_for(monitor_fixture &f, std::string_view type)
{
    std::size_t count = 0;
    for(const auto &packet : f.socket().sent_packets())
    {
        auto query = mdnspp::test_support::decode_query(packet.data);
        if(mdnspp::test_support::asks(query, type, mdnspp::dns_type::ptr))
            ++count;
    }
    return count;
}

inline std::vector<test_clock::time_point> ptr_query_times(monitor_fixture &f, std::string_view type,
                                                           std::chrono::seconds total)
{
    std::vector<test_clock::time_point> times;
    std::size_t before = ptr_queries_for(f, type);
    auto end = test_clock::now() + total;
    for(std::size_t step = 0; step < 200000 && test_clock::now() < end && f.timer().has_pending(); ++step)
    {
        f.fire_after(f.timer().last_duration());
        std::size_t seen = ptr_queries_for(f, type);
        times.insert(times.end(), seen - before, test_clock::now());
        before = seen;
    }
    return times;
}

}

#endif
