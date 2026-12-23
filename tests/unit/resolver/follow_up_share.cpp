#include "follow_up.h"
#include "browse_follow_up.h"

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
using std::chrono::seconds;
using std::chrono::milliseconds;

const char *const flooder = "192.0.2.66";
const char *const newcomer = "192.0.2.7";

constexpr const char *senders[] = {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"};

std::string instance_of(const std::string &sender, std::size_t index)
{
    return "S" + sender + "-" + std::to_string(index) + "._http._tcp.local";
}

std::vector<std::byte> announcement(const std::string &sender, std::size_t first, std::size_t count)
{
    std::vector<mdnspp::mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(ptr_record(http, instance_of(sender, i), 4500));
    return response_packet(records);
}

void announce_from(monitor_fixture &f, const std::string &sender, std::size_t first, std::size_t count)
{
    f.inject_from(mdnspp::endpoint{sender, 5353}, announcement(sender, first, count));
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

TEST_CASE("one sender's unanswered PTR-only instances hold at most 64 live follow-up questions",
          "[resolver_follow_up_share]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    announce_from(f, flooder, 0, 128);

    CHECK(f.mon.follow_up_pending_for_test() == 64);
}

TEST_CASE("another sender's PTR-only instance is asked at its first due point while one sender holds its share",
          "[resolver_follow_up_share]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    announce_from(f, flooder, 0, 128);

    announce_from(f, newcomer, 0, 1);
    f.fire_after(milliseconds{150});

    auto queries = sent_queries(f);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::srv) == 1);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::txt) == 1);
}

TEST_CASE("one sender's 128 PTR-only instances are all asked within their share and the scheduler ends normally",
          "[resolver_follow_up_share]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    announce_from(f, flooder, 0, 128);

    f.run_scheduler_for(seconds{70});

    auto queries = sent_queries(f);
    CHECK(f.mon.follow_up_pending_for_test() == 0);
    for(std::size_t i = 0; i < 128; ++i)
    {
        CHECK(times_asked(queries, instance_of(flooder, i), dns_type::srv) >= 1);
        CHECK(times_asked(queries, instance_of(flooder, i), dns_type::txt) >= 1);
        CHECK(times_asked(queries, instance_of(flooder, i), dns_type::srv) <= 4);
        CHECK(times_asked(queries, instance_of(flooder, i), dns_type::txt) <= 4);
    }
}

TEST_CASE("a full list of kept questions sheds its heaviest senders for a lightly loaded one",
          "[resolver_follow_up_share]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    for(const char *sender : senders)
        announce_from(f, sender, 0, 64);

    announce_from(f, newcomer, 0, 1);
    f.run_scheduler_for(seconds{40});

    auto queries = sent_queries(f);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::srv) >= 1);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::txt) >= 1);
}

TEST_CASE("a browse holds at most 64 live follow-up questions for one sender and asks another sender's at once",
          "[resolver_follow_up_share]")
{
    browse_support::browse_rig rig;
    rig.browse();
    rig.inject_from(flooder, announcement(flooder, 0, 128));

    rig.inject_from(newcomer, announcement(newcomer, 0, 1));
    browse_support::fire_follow_up_after(rig, milliseconds{150});

    auto queries = rig.sent_queries();
    std::size_t asked = 0;
    for(const auto &query : queries)
        asked += query.questions.size();
    CHECK(asked == 66);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::srv) == 1);
    CHECK(times_asked(queries, instance_of(newcomer, 0), dns_type::txt) == 1);
}
