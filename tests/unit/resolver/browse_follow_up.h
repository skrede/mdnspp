#ifndef HPP_GUARD_MDNSPP_RESOLVER_BROWSE_FOLLOW_UP_H
#define HPP_GUARD_MDNSPP_RESOLVER_BROWSE_FOLLOW_UP_H

#include "browse.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace browse_support {

inline std::vector<std::byte> ptr_only()
{
    return mdnspp::test_support::response_packet({mdnspp::test_support::ptr_record(http, instance, 4500)});
}

inline std::vector<std::byte> srv_and_txt()
{
    return mdnspp::test_support::response_packet({mdnspp::test_support::srv_record(instance, host, 8080, 4500),
                                                  mdnspp::test_support::txt_record(instance, {{"k", "v"}}, 4500)});
}

inline std::vector<std::byte> address()
{
    return mdnspp::test_support::response_packet({mdnspp::test_support::a_record(host, "192.0.2.5", 4500)});
}

inline void fire_follow_up_after(browse_rig &rig, std::chrono::milliseconds delay)
{
    test_clock::advance(delay);
    rig.sd.follow_up_timer_for_test().fire();
    rig.ex.drain_posted();
}

inline void fire_silence_after(browse_rig &rig, std::chrono::milliseconds delay)
{
    test_clock::advance(delay);
    rig.fire_silence();
}

inline void run_follow_ups_until(browse_rig &rig, std::chrono::milliseconds end)
{
    auto &timer = rig.sd.follow_up_timer_for_test();
    auto limit = test_clock::time_point{} + end;
    while(timer.has_pending() && test_clock::now() + timer.last_duration() <= limit)
        fire_follow_up_after(rig, std::max(timer.last_duration(), std::chrono::milliseconds{1}));
}

inline void check_complete(const browse_rig &rig)
{
    REQUIRE(rig.done);
    REQUIRE_FALSE(rig.ec);
    REQUIRE(rig.services.size() == 1);
    const auto &service = rig.services[0];
    CHECK(service.hostname == host);
    CHECK(service.port == 8080);
    CHECK(service.ipv4_addresses == std::vector<std::string>{"192.0.2.5"});
    CHECK(service.txt_entries.size() == 1);
}

}

#endif
