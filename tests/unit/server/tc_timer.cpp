#include "tc_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

using mdnspp::testing::test_clock;
using mdnspp::test_support::tc_packet_spec;

namespace {

tc_packet_spec ptr_question()
{
    return asks({{"_http._tcp.local.", dns_type::ptr, false}});
}

}

TEST_CASE("a timer completion queued before a re-arm drains only what was due at its own deadline",
          "[service_server][tc][timer]")
{
    tc_server s;
    s.inject(ptr_question());
    test_clock::advance(std::chrono::milliseconds{400});
    auto stale = s.f.server.tc_timer().expire();
    s.inject(tc_packet_spec{});

    stale();

    CHECK(s.calls.order.empty());
    CHECK(s.f.server.tc_timer().has_pending());
    test_clock::advance(std::chrono::milliseconds{400});
    s.fire_tc();
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 1);
    CHECK(s.calls.order == std::vector{tc_callback::continuation, tc_callback::query});
}

TEST_CASE("a timer completion just before the deadline drains the sequence due at the armed deadline",
          "[service_server][tc][timer]")
{
    tc_server s;
    s.inject(ptr_question());
    test_clock::advance(std::chrono::milliseconds{399});

    s.fire_tc();

    CHECK(s.calls.continuations.size() == 1);
}
