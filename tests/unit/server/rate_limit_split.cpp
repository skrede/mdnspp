#include "rate_limit_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <variant>

using namespace mdnspp;

using namespace std::chrono_literals;

TEST_CASE("a mixed response sends the eligible RRsets first and the limited ones later", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask(f, enumeration_name, dns_type::ptr);
    fire_delay(f);

    advance(300ms);
    f.clear_sent();
    ask(f, enumeration_name, dns_type::ptr);
    ask_srv(f);
    fire_delay(f);

    const auto first = responses_to(f, mdns_group());
    REQUIRE(first.size() == 1);
    CHECK(contains_record<record_srv>(first.front()));
    CHECK_FALSE(contains_record<record_ptr>(first.front()));
    CHECK(f.server.delay_timer().last_duration() == 700ms);

    advance(700ms);
    fire_delay(f);
    const auto all = responses_to(f, mdns_group());
    REQUIRE(all.size() == 2);
    CHECK(answers_owner(all.back(), enumeration_name));
}

TEST_CASE("RRsets that become eligible at the same instant go out in one packet in plan order",
          "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask(f, instance_name, dns_type::any);

    advance(400ms);
    f.clear_sent();
    ask(f, instance_name, dns_type::any);
    CHECK(responses_to(f, mdns_group()).empty());

    advance(600ms);
    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    const auto records = parse_response(sent.front());
    REQUIRE(records.size() >= 2);
    CHECK(std::holds_alternative<record_srv>(records[0]));
    CHECK(std::holds_alternative<record_txt>(records[1]));
}

TEST_CASE("a limited answer is not sent after stop", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);
    advance(400ms);
    ask_srv(f);
    REQUIRE(f.server.delay_timer().has_pending());

    f.stop();
    f.clear_sent();
    advance(600ms);
    f.server.delay_timer().fire();

    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("a limited answer is dropped when a conflict sends the server back to probing", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);
    advance(400ms);
    ask_srv(f);
    REQUIRE(f.server.delay_timer().has_pending());

    f.inject(endpoint{"192.168.1.60", 5353}, make_conflict_response(make_test_info()));
    f.clear_sent();
    advance(600ms);
    f.server.delay_timer().fire();

    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("an additional record multicast within the last second is left out of a response", "[server_rate_limit]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);

    advance(300ms);
    f.clear_sent();
    ask(f, "_http._tcp.local.", dns_type::ptr);
    fire_delay(f);

    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(contains_record<record_ptr>(sent.front()));
    CHECK(contains_record<record_txt>(sent.front()));
    CHECK_FALSE(contains_record<record_srv>(sent.front()));
    CHECK_FALSE(contains_record<record_a>(sent.front()));
}
