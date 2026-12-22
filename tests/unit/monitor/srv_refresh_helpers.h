#ifndef HPP_GUARD_MDNSPP_MONITOR_SRV_REFRESH_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_SRV_REFRESH_HELPERS_H

#include "ptr_refresh_helpers.h"

#include "support/response_packets.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

namespace {

using query_times = std::vector<test_clock::time_point>;

inline const std::string web = instance_of("web", http_type);

inline void learn_service(monitor_fixture &f, uint32_t ptr_ttl, uint32_t srv_ttl)
{
    namespace ts = mdnspp::test_support;
    f.inject(
        ts::response_packet({ts::ptr_record(http_type, web, ptr_ttl), ts::srv_record(web, "web.local", 80, srv_ttl),
                             ts::txt_record(web, {}, 4500), ts::a_record("web.local", "10.0.0.7", 4500)}));
}

inline void learn_srv(monitor_fixture &f, uint32_t srv_ttl)
{
    learn_service(f, 4500, srv_ttl);
}

inline std::size_t srv_queries(monitor_fixture &f)
{
    std::size_t count = 0;
    for(const auto &packet : f.socket().sent_packets())
    {
        auto query = mdnspp::test_support::decode_query(packet.data);
        if(mdnspp::test_support::asks(query, web, mdnspp::dns_type::srv))
            ++count;
    }
    return count;
}

inline query_times srv_query_times(monitor_fixture &f, std::chrono::milliseconds total)
{
    query_times times;
    std::size_t before = srv_queries(f);
    auto end = test_clock::now() + total;
    for(std::size_t step = 0; step < 200000 && test_clock::now() < end && f.timer().has_pending(); ++step)
    {
        f.fire_after(f.timer().last_duration());
        std::size_t seen = srv_queries(f);
        times.insert(times.end(), seen - before, test_clock::now());
        before = seen;
    }
    return times;
}

}

#endif
