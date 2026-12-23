#include "rate_limit_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

std::size_t count_type(const std::vector<std::vector<std::byte>> &sent, dns_type type)
{
    std::size_t count = 0;
    for(const auto &packet : sent)
        count += static_cast<std::size_t>(std::ranges::count(parse_response(packet), type, record_type));
    return count;
}

test_clock::time_point answer_then_update(server_fixture &f, std::chrono::milliseconds gap)
{
    live(f);
    ask_srv(f);
    REQUIRE(count_type(responses_to(f, mdns_group()), dns_type::srv) == 1);
    const test_clock::time_point answered = test_clock::now();
    advance(gap);
    f.clear_sent();
    f.update(make_test_service());
    return answered;
}

void check_without_srv_and_a(const std::vector<std::vector<std::byte>> &round)
{
    REQUIRE(round.size() == 1);
    CHECK(answers_owner(round.front(), "_http._tcp.local."));
    CHECK(answers_owner(round.front(), enumeration_name));
    CHECK(count_type(round, dns_type::txt) == 1);
    CHECK(count_type(round, dns_type::srv) + count_type(round, dns_type::a) == 0);
}

void check_held_pair(server_fixture &f)
{
    f.clear_sent();
    fire_delay(f);
    const auto held = responses_to(f, mdns_group());
    REQUIRE(held.size() == 1);
    CHECK(count_type(held, dns_type::srv) == 1);
    CHECK(count_type(held, dns_type::a) == 1);
    CHECK(std::ranges::all_of(parse_response(held.front()), [](const mdns_record_variant &rv)
    {
        return std::visit([](const auto &r) { return r.cache_flush; }, rv);
    }));
}

void note_srv_or_a(server_fixture &f, std::vector<test_clock::time_point> &times)
{
    const auto sent = responses_to(f, mdns_group());
    if(count_type(sent, dns_type::srv) + count_type(sent, dns_type::a) > 0)
        times.push_back(test_clock::now());
    f.clear_sent();
}

}

TEST_CASE("an update 100 ms after an SRV answer holds SRV and A to their second in both rounds",
          "[server_announce_limit]")
{
    server_fixture f;
    std::vector<test_clock::time_point> times{answer_then_update(f, 100ms)};
    check_without_srv_and_a(responses_to(f, mdns_group()));
    CHECK(f.server.delay_timer().last_duration() == 900ms);
    note_srv_or_a(f, times);
    advance(900ms);
    check_held_pair(f);
    note_srv_or_a(f, times);
    advance(100ms);
    f.fire();
    check_without_srv_and_a(responses_to(f, mdns_group()));
    note_srv_or_a(f, times);
    advance(900ms);
    check_held_pair(f);
    note_srv_or_a(f, times);

    REQUIRE(times.size() == 3);
    CHECK(times[1] - times[0] >= 1s);
    CHECK(times[2] - times[1] >= 1s);
}

TEST_CASE("an update exactly a second after an SRV answer carries SRV and A in its round", "[server_announce_limit]")
{
    server_fixture f;
    answer_then_update(f, 1000ms);

    const auto round = responses_to(f, mdns_group());
    REQUIRE(round.size() == 1);
    CHECK(count_type(round, dns_type::srv) + count_type(round, dns_type::a) == 2);
    CHECK_FALSE(f.server.delay_timer().has_pending());
}

TEST_CASE("an update dropping an AAAA record multicast 100 ms ago sends its goodbye at once",
          "[server_announce_limit][goodbye]")
{
    service_info dual = make_test_info();
    dual.addresses.push_back(make_ip_address("2001:db8::10"));
    server_fixture f{dual};
    live(f);
    ask(f, "myhost.local.", dns_type::aaaa);
    REQUIRE(count_type(responses_to(f, mdns_group()), dns_type::aaaa) == 1);
    advance(100ms);
    f.clear_sent();

    f.update(make_test_info());

    REQUIRE(count_goodbye_packets(f.sent()) == 1);
    CHECK(count_type(responses_to(f, mdns_group()), dns_type::aaaa) == 1);
}

TEST_CASE("going live through the test helper sends two full announcement rounds", "[server_announce_limit]")
{
    server_fixture f;
    f.go_live();

    REQUIRE(responses_to(f, mdns_group()).size() == 2);
    CHECK(count_type(responses_to(f, mdns_group()), dns_type::ptr) == 4);
    for(const dns_type type : {dns_type::srv, dns_type::txt, dns_type::a})
        CHECK(count_type(responses_to(f, mdns_group()), type) == 2);
}

TEST_CASE("records a re-announcement holds go out at their second while the server still announces",
          "[server_announce_limit][conflict]")
{
    server_fixture f;
    live(f);
    ask_srv(f);
    f.inject(endpoint{"192.0.2.99", 5353}, make_conflict_response(make_test_info()));
    f.clear_sent();
    f.finish_probing();

    check_without_srv_and_a(responses_to(f, mdns_group()));
    advance(1000ms);
    check_held_pair(f);
    CHECK(f.server.timer().has_pending());
}
