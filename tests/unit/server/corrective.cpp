#include "rate_limit_helpers.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>

using namespace mdnspp;

using namespace std::chrono_literals;
using mdnspp::test_support::srv_record;
using mdnspp::test_support::response_packet;

namespace {

void repeat_srv(server_fixture &f, uint32_t ttl)
{
    f.inject(endpoint{"192.0.2.7", 5353}, response_packet({srv_record(instance_name, "myhost.local.", 8080, ttl)}));
}

bool answers_flushed_srv(const std::vector<std::byte> &packet, uint32_t ttl)
{
    const auto records = parse_response(packet);
    for(std::size_t i = 0; i < ancount_of(packet) && i < records.size(); ++i)
    {
        const auto *srv = std::get_if<record_srv>(&records[i]);
        if(srv != nullptr && srv->ttl == ttl && srv->cache_flush)
            return true;
    }
    return false;
}

void check_nothing_scheduled(server_fixture &f)
{
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK_FALSE(f.server.delay_timer().has_pending());
}

std::vector<std::byte> own_goodbye()
{
    server_fixture f{make_test_info()};
    f.go_live();
    f.clear_sent();
    f.stop();
    const auto packets = response_packets(f.sent());
    REQUIRE(packets.size() == 1);
    return packets.front();
}

}

TEST_CASE("a peer repeating our SRV with less than half its TTL makes the server announce it after the delay",
          "[server_corrective]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(2s);
    repeat_srv(f, 50);
    CHECK(responses_to(f, mdns_group()).empty());

    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(answers_flushed_srv(sent.front(), 120));
}

TEST_CASE("a peer repeating our SRV with exactly half its TTL changes nothing", "[server_corrective]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(2s);
    repeat_srv(f, 60);
    check_nothing_scheduled(f);
}

TEST_CASE("a peer's goodbye for our SRV changes nothing", "[server_corrective]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(2s);
    repeat_srv(f, 0);
    check_nothing_scheduled(f);
}

TEST_CASE("our own goodbye coming back changes nothing", "[server_corrective]")
{
    const std::vector<std::byte> goodbye = own_goodbye();
    server_fixture f{make_test_info()};
    live(f);
    advance(2s);
    f.inject(endpoint{"192.168.1.10", 5353}, goodbye);
    check_nothing_scheduled(f);
}

TEST_CASE("a correction for a record multicast 300 ms ago waits until a second has passed", "[server_corrective]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask_srv(f);
    advance(300ms);
    f.clear_sent();
    repeat_srv(f, 10);

    fire_delay(f);
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK(f.server.delay_timer().last_duration() == 700ms);

    advance(700ms);
    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(answers_flushed_srv(sent.front(), 120));
}

TEST_CASE("a correction arriving while a PTR answer is pending goes out in the same packet", "[server_corrective]")
{
    server_fixture f{make_test_info()};
    live(f);
    ask(f, "_http._tcp.local.", dns_type::ptr);
    REQUIRE(responses_to(f, mdns_group()).empty());
    repeat_srv(f, 10);

    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(answers_owner(sent.front(), "_http._tcp.local."));
    CHECK(answers_flushed_srv(sent.front(), 120));
}
