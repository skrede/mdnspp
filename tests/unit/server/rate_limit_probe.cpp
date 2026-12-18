#include "rate_limit_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace mdnspp::detail;

using namespace std::chrono_literals;

namespace {

void probe(server_fixture &f, response_mode mode)
{
    f.inject(asker(), build_probe_query(make_test_info(), 120, mode));
}

server_fixture &answered_probe(server_fixture &f)
{
    live(f);
    probe(f, response_mode::multicast);
    REQUIRE(responses_to(f, mdns_group()).size() == 1);
    return f;
}

}

TEST_CASE("a probe defense waits until 250 ms after the last multicast, not a second", "[server_rate_limit_probe]")
{
    server_fixture f{make_test_info()};
    answered_probe(f);

    advance(100ms);
    f.clear_sent();
    probe(f, response_mode::multicast);

    CHECK(responses_to(f, mdns_group()).empty());
    REQUIRE(f.server.delay_timer().has_pending());
    CHECK(f.server.delay_timer().last_duration() == 150ms);

    advance(150ms);
    fire_delay(f);
    CHECK(responses_to(f, mdns_group()).size() == 1);
}

TEST_CASE("a probe defense exactly 250 ms after the last multicast is sent at once", "[server_rate_limit_probe]")
{
    server_fixture f{make_test_info()};
    answered_probe(f);

    advance(250ms);
    f.clear_sent();
    probe(f, response_mode::multicast);

    CHECK(responses_to(f, mdns_group()).size() == 1);
    CHECK_FALSE(f.server.delay_timer().has_pending());
}

TEST_CASE("a probe defense 249 ms after the last multicast waits a millisecond", "[server_rate_limit_probe]")
{
    server_fixture f{make_test_info()};
    answered_probe(f);

    advance(249ms);
    f.clear_sent();
    probe(f, response_mode::multicast);

    CHECK(responses_to(f, mdns_group()).empty());
    REQUIRE(f.server.delay_timer().has_pending());
    CHECK(f.server.delay_timer().last_duration() == 1ms);
}

TEST_CASE("an ordinary query for the same records still waits a second", "[server_rate_limit_probe]")
{
    server_fixture f{make_test_info()};
    answered_probe(f);

    advance(250ms);
    f.clear_sent();
    ask(f, instance_name, dns_type::any);

    CHECK(responses_to(f, mdns_group()).empty());
    REQUIRE(f.server.delay_timer().has_pending());
    CHECK(f.server.delay_timer().last_duration() == 750ms);
}

TEST_CASE("a probe question with the QU bit is answered by unicast whenever it arrives", "[server_rate_limit_probe]")
{
    server_fixture f{make_test_info()};
    answered_probe(f);

    advance(100ms);
    f.clear_sent();
    probe(f, response_mode::unicast);
    CHECK(responses_to(f, asker()).size() == 1);

    advance(40s);
    f.clear_sent();
    probe(f, response_mode::unicast);

    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK_FALSE(f.server.delay_timer().has_pending());
}
