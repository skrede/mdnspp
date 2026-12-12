#include "rate_limit_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

using namespace mdnspp;

using namespace std::chrono_literals;

TEST_CASE("a repeated query within a second waits until the record may be multicast again", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);
    REQUIRE(responses_to(f, mdns_group()).size() == 1);

    advance(500ms);
    f.clear_sent();
    ask_srv(f);

    CHECK(responses_to(f, mdns_group()).empty());
    REQUIRE(f.server.delay_timer().has_pending());
    CHECK(f.server.delay_timer().last_duration() == 500ms);

    advance(500ms);
    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(contains_record<record_srv>(sent.front()));
}

TEST_CASE("a record multicast exactly a second ago is multicast at once", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);

    advance(1000ms);
    f.clear_sent();
    ask_srv(f);

    CHECK(responses_to(f, mdns_group()).size() == 1);
    CHECK_FALSE(f.server.delay_timer().has_pending());
}

TEST_CASE("a record multicast 999 ms ago is delayed by a millisecond", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);

    advance(999ms);
    f.clear_sent();
    ask_srv(f);

    CHECK(responses_to(f, mdns_group()).empty());
    REQUIRE(f.server.delay_timer().has_pending());
    CHECK(f.server.delay_timer().last_duration() == 1ms);
}

TEST_CASE("a goodbye is not delayed by the limit", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);

    advance(100ms);
    f.clear_sent();
    f.stop();

    CHECK(count_goodbye_packets(f.sent()) == 1);
}

TEST_CASE("a QU query shortly after a multicast is answered by unicast at once", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);

    advance(100ms);
    f.clear_sent();
    ask_srv(f, response_mode::unicast);

    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK_FALSE(f.server.delay_timer().has_pending());
}
