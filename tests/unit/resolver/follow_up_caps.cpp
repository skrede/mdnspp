#include "follow_up.h"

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

std::vector<std::byte> ptr_flood(std::size_t count, uint32_t ttl)
{
    std::vector<mdnspp::mdns_record_variant> records;
    for(std::size_t i = 0; i < count; ++i)
        records.push_back(ptr_record(http, instance_n(i), ttl));
    return response_packet(records);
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

    f.inject(ptr_flood(100, 4500));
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

    f.inject(ptr_flood(150, 4500));

    CHECK(f.mon.follow_up_count_for_test() == 256);
}

TEST_CASE("unwatching a type erases its follow-ups", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(ptr_flood(150, 4500));
    REQUIRE(f.mon.follow_up_count_for_test() > 0);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    CHECK(f.mon.follow_up_count_for_test() == 0);
}

TEST_CASE("follow-ups end with their PTR records", "[resolver_follow_up_caps]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(ptr_flood(150, 3));
    REQUIRE(f.mon.follow_up_count_for_test() > 0);

    f.run_scheduler_for(seconds{5});

    CHECK(f.mon.follow_up_count_for_test() == 0);
}
