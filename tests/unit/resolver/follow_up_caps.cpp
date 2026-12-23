#include "follow_up.h"

#include "mdnspp/endpoint.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using namespace follow_up_support;
using mdnspp::dns_type;
using std::chrono::milliseconds;
using std::chrono::seconds;

std::string instance_n(std::size_t index)
{
    return "Svc" + std::to_string(index) + "._http._tcp.local";
}

std::vector<std::byte> ptr_flood(std::size_t first, std::size_t count, uint32_t ttl)
{
    std::vector<mdnspp::mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(ptr_record(http, instance_n(i), ttl));
    return response_packet(records);
}

void flood_over(monitor_fixture &f, std::size_t count, uint32_t ttl, std::size_t senders)
{
    std::size_t each = count / senders;
    for(std::size_t sender = 0; sender < senders; ++sender)
        f.inject_from(mdnspp::endpoint{"192.0.2." + std::to_string(sender + 1), 5353},
                      ptr_flood(sender * each, each, ttl));
}

std::size_t times_asked(const std::vector<decoded_query> &queries, const std::string &name, dns_type type)
{
    std::size_t asked = 0;
    for(const auto &query : queries)
        asked += static_cast<std::size_t>(std::ranges::count_if(query.questions, [&](const sent_question &q) {
            return q.name == mdnspp::dns_name{name} && q.type == type;
        }));
    return asked;
}

}

TEST_CASE("100 PTR-only instances cost a handful of packets and every question once", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    flood_over(f, 100, 4500, 5);
    f.fire_after(milliseconds{50});

    auto queries = sent_queries(f);
    CHECK(queries.size() < 10);
    for(const auto &packet : f.socket().sent_packets())
        CHECK(packet.data.size() <= mdnspp::mdns_options{}.max_query_payload);
    for(std::size_t i = 0; i < 100; ++i)
    {
        CHECK(times_asked(queries, instance_n(i), dns_type::srv) == 1);
        CHECK(times_asked(queries, instance_n(i), dns_type::txt) == 1);
    }
}

TEST_CASE("150 PTR-only instances leave at most 256 pending follow-ups", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    flood_over(f, 150, 4500, 5);

    CHECK(f.mon.follow_up_pending_for_test() == 256);
}

TEST_CASE("a PTR-only instance announced after 128 unanswered ones is asked once their questions are spent",
          "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    flood_over(f, 128, 4500, 4);
    f.run_scheduler_for(seconds{20});
    REQUIRE(f.mon.follow_up_pending_for_test() == 0);
    f.socket().clear_sent();

    f.inject(response_packet({ptr_record(http, "Late._http._tcp.local", 4500)}));
    f.fire_after(milliseconds{50});

    auto queries = sent_queries(f);
    CHECK(times_asked(queries, "Late._http._tcp.local", dns_type::srv) == 1);
    CHECK(times_asked(queries, "Late._http._tcp.local", dns_type::txt) == 1);
}

TEST_CASE("instances beyond the pending cap are asked once earlier questions are spent", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    flood_over(f, 150, 4500, 5);

    for(std::size_t second = 0; second < 40; ++second)
    {
        f.run_scheduler_for(seconds{1});
        CHECK(f.mon.follow_up_pending_for_test() <= 256);
    }

    auto queries = sent_queries(f);
    for(std::size_t i = 0; i < 150; ++i)
    {
        CHECK(times_asked(queries, instance_n(i), dns_type::srv) >= 1);
        CHECK(times_asked(queries, instance_n(i), dns_type::txt) >= 1);
        CHECK(times_asked(queries, instance_n(i), dns_type::srv) <= 4);
        CHECK(times_asked(queries, instance_n(i), dns_type::txt) <= 4);
    }
}

TEST_CASE("unwatching a type erases its follow-ups", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(ptr_flood(0, 150, 4500));
    REQUIRE(f.mon.follow_up_count_for_test() > 0);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    CHECK(f.mon.follow_up_count_for_test() == 0);
}

TEST_CASE("follow-ups end with their PTR records", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(ptr_flood(0, 150, 3));
    REQUIRE(f.mon.follow_up_count_for_test() > 0);

    f.run_scheduler_for(seconds{5});

    CHECK(f.mon.follow_up_count_for_test() == 0);
}
