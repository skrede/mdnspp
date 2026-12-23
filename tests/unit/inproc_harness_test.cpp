#include "mdnspp/inproc/inproc_timer.h"
#include "mdnspp/inproc/inproc_harness.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <system_error>

using namespace std::chrono_literals;
using mdnspp::inproc::inproc_harness;
using mdnspp::inproc::inproc_timer;
using mdnspp::testing::test_clock;

namespace {

mdnspp::service_info harness_service()
{
    mdnspp::service_info info;
    info.service_name = "Harness._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "harness.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.1")};
    return info;
}

mdnspp::service_options scheduled(uint8_t probe_count, uint8_t announce_count, double growth_factor = 2.0)
{
    mdnspp::service_options opts;
    opts.probe_count = probe_count;
    opts.announce_count = announce_count;
    opts.announce_growth_factor = growth_factor;
    return opts;
}

std::optional<std::error_code> outcome_after_advance_to_live(uint8_t probe_count, uint8_t announce_count = 2,
                                                             double growth_factor = 2.0)
{
    inproc_harness h;
    std::optional<std::error_code> outcome;
    auto server = h.make_server(harness_service(), scheduled(probe_count, announce_count, growth_factor));
    server.async_start([&outcome](std::error_code ec) { outcome = ec; });
    h.advance_to_live(server, scheduled(probe_count, announce_count, growth_factor));
    // A copy, so the cancellation the server's destructor reports does not reach the caller's value.
    return std::optional<std::error_code>{outcome};
}

void rearm_forever(inproc_timer<test_clock> &timer)
{
    timer.expires_after(0ms);
    timer.async_wait([&timer](std::error_code ec)
    {
        if(!ec)
            rearm_forever(timer);
    });
}

void post_forever(mdnspp::inproc::inproc_executor<test_clock> &executor)
{
    executor.post([&executor] { post_forever(executor); });
}

}

TEST_CASE("advance_to_live brings a server with five probes live", "[inproc][harness]")
{
    const std::optional<std::error_code> outcome = outcome_after_advance_to_live(5);
    REQUIRE(outcome.has_value());
    CHECK_FALSE(*outcome);
}

TEST_CASE("advance_to_live brings a server with three probes live", "[inproc][harness]")
{
    const std::optional<std::error_code> outcome = outcome_after_advance_to_live(3);
    REQUIRE(outcome.has_value());
    CHECK_FALSE(*outcome);
}

TEST_CASE("advance_to_live brings a server with one probe live", "[inproc][harness]")
{
    const std::optional<std::error_code> outcome = outcome_after_advance_to_live(1);
    REQUIRE(outcome.has_value());
    CHECK_FALSE(*outcome);
}

TEST_CASE("advance_to_live brings a server with four announcements live", "[inproc][harness]")
{
    const std::optional<std::error_code> outcome = outcome_after_advance_to_live(3, 4);
    REQUIRE(outcome.has_value());
    CHECK_FALSE(*outcome);
}

TEST_CASE("advance_to_live brings a server with a growth factor of 3.0 live", "[inproc][harness]")
{
    const std::optional<std::error_code> outcome = outcome_after_advance_to_live(3, 4, 3.0);
    REQUIRE(outcome.has_value());
    CHECK_FALSE(*outcome);
}

TEST_CASE("a timer re-armed at zero delay under the frozen clock fails the drain instead of hanging",
          "[inproc][harness][drain]")
{
    inproc_harness h;
    inproc_timer<test_clock> timer{h.executor};
    rearm_forever(timer);
    std::error_code ec;
    h.executor.drain(ec);
    CHECK(ec == mdnspp::mdns_error::timeout);
    CHECK_THROWS_AS(h.advance(1ms), std::system_error);
}

TEST_CASE("a callable that keeps posting itself fails the drain", "[inproc][harness][drain]")
{
    inproc_harness h;
    post_forever(h.executor);
    std::error_code ec;
    h.executor.drain(ec);
    CHECK(ec == mdnspp::mdns_error::timeout);
}

TEST_CASE("a drain that settles reports no error", "[inproc][harness][drain]")
{
    inproc_harness h;
    uint32_t ran = 0;
    for(uint32_t i = 0; i < 1000; ++i)
        h.executor.post([&ran] { ++ran; });
    std::error_code ec = mdnspp::mdns_error::timeout;
    h.executor.drain(ec);
    CHECK_FALSE(ec);
    CHECK(ran == 1000);
}
