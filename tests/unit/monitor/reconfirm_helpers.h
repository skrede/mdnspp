#ifndef HPP_GUARD_MDNSPP_MONITOR_RECONFIRM_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_RECONFIRM_HELPERS_H

#include "fixture.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include "mdnspp/testing/mock_socket.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <algorithm>
#include <string_view>

namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

struct reconfirm_log
{
    std::vector<test_clock::time_point> losses;
    std::vector<mdnspp::loss_reason> reasons;
    std::vector<std::string> updates;
    std::vector<mdnspp::cache_entry> expired;
};

inline mdnspp::monitor_options reconfirm_options(mdnspp::monitor_mode mode, reconfirm_log &log)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    opts.on_updated = [&log](const mdnspp::resolved_service &, mdnspp::update_event event, mdnspp::dns_type type)
    {
        if(type == mdnspp::dns_type::srv)
            log.updates.push_back(event == mdnspp::update_event::added ? "added srv" : "removed srv");
    };
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason reason)
    {
        log.losses.push_back(test_clock::now());
        log.reasons.push_back(reason);
    };
    return opts;
}

inline mdnspp::cache_options expiry_log(reconfirm_log &log)
{
    mdnspp::cache_options opts;
    opts.on_expired = [&log](std::vector<mdnspp::cache_entry> expired)
    {
        log.expired.insert(log.expired.end(), expired.begin(), expired.end());
    };
    return opts;
}

inline mdnspp::mdns_options long_interval_options()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.initial_interval = seconds{30};
    return opts;
}

inline std::string instance_of(std::string_view label)
{
    return std::string{label} + "._http._tcp.local";
}

inline std::vector<std::byte> instance_packet(std::string_view label, uint32_t srv_ttl)
{
    auto host = std::string{label} + ".local";
    return mdnspp::test_support::response_packet(
        {mdnspp::test_support::ptr_record("_http._tcp.local", instance_of(label), 4500),
         mdnspp::test_support::srv_record(instance_of(label), host, 8080, srv_ttl),
         mdnspp::test_support::a_record(host, "192.0.2.10", 4500)});
}

inline std::vector<std::byte> ptr_answer(std::string_view label, uint32_t ttl)
{
    return mdnspp::test_support::response_packet(
        {mdnspp::test_support::ptr_record("_http._tcp.local", instance_of(label), ttl)});
}

inline bool lists_instance(const mdnspp::testing::sent_packet &packet, std::string_view label)
{
    std::string needle(1, static_cast<char>(label.size()));
    needle += label;
    std::string haystack;
    for(std::byte b : packet.data)
        haystack.push_back(static_cast<char>(b));
    return haystack.find(needle) != std::string::npos;
}

inline void start_expiring(monitor_fixture &f, std::string_view label = "Alpha")
{
    f.watch_and_start({"_http._tcp.local"});
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet(label, 3));
    f.socket().clear_sent();
}

inline bool asks_ptr(const mdnspp::testing::sent_packet &packet)
{
    auto query = mdnspp::test_support::decode_query(packet.data);
    return std::ranges::any_of(query.questions, [](const mdnspp::test_support::sent_question &q)
                               { return q.type == mdnspp::dns_type::ptr; });
}

inline std::vector<mdnspp::testing::sent_packet> ptr_queries(monitor_fixture &f)
{
    std::vector<mdnspp::testing::sent_packet> packets;
    std::ranges::copy_if(f.socket().sent_packets(), std::back_inserter(packets), asks_ptr);
    return packets;
}

inline std::vector<test_clock::time_point> record_sends(monitor_fixture &f, milliseconds total)
{
    std::vector<test_clock::time_point> times;
    std::size_t seen = f.socket().sent_packets().size();
    auto end = test_clock::now() + total;
    while(test_clock::now() < end)
    {
        f.fire_after(std::max(f.timer().last_duration(), milliseconds{1}));
        for(; seen < f.socket().sent_packets().size(); ++seen)
        {
            if(asks_ptr(f.socket().sent_packets()[seen]))
                times.push_back(test_clock::now());
        }
    }
    return times;
}

inline bool within(test_clock::time_point at, test_clock::time_point origin, milliseconds low, milliseconds high)
{
    auto elapsed = std::chrono::duration_cast<milliseconds>(at - origin);
    return elapsed >= low && elapsed <= high;
}

inline std::size_t answer_count(const mdnspp::testing::sent_packet &packet)
{
    return (static_cast<std::size_t>(std::to_integer<uint8_t>(packet.data[6])) << 8)
         | static_cast<std::size_t>(std::to_integer<uint8_t>(packet.data[7]));
}

}

#endif
