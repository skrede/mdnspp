#include "interest.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using namespace interest_support;
using mdnspp::dns_type;
using mdnspp::monitor_mode;
using std::chrono::milliseconds;
using std::chrono::seconds;

struct refresh_trace
{
    interest_log log;
    std::size_t updates;

    refresh_trace()
        : log()
        , updates(0)
    {
    }
};

mdnspp::monitor_options traced_options(monitor_mode mode, refresh_trace &trace)
{
    auto opts = logging_options(mode, trace.log);
    opts.on_updated = [&trace](const mdnspp::resolved_service &, mdnspp::update_event, dns_type) { ++trace.updates; };
    return opts;
}

mdnspp::mdns_options refreshing_options()
{
    mdnspp::mdns_options opts;
    opts.response_delay_min = milliseconds{50};
    opts.response_delay_max = milliseconds{50};
    opts.initial_interval = seconds{100};
    opts.refresh_jitter_pct = 0.0;
    return opts;
}

bool asks_srv(const mdnspp::testing::sent_packet &packet)
{
    return asks(decode_query(packet.data), instance, dns_type::srv);
}

std::vector<test_clock::time_point> run_collecting_srv_questions(monitor_fixture &f, milliseconds total)
{
    std::vector<test_clock::time_point> times;
    std::size_t seen = f.socket().sent_packets().size();
    auto end = test_clock::now() + total;
    while(test_clock::now() < end)
    {
        f.fire_after(std::max(f.timer().last_duration(), milliseconds{1}));
        for(; seen < f.socket().sent_packets().size(); ++seen)
        {
            if(asks_srv(f.socket().sent_packets()[seen]))
                times.push_back(test_clock::now());
        }
    }
    return times;
}

bool answered_when_asked(monitor_fixture &f, milliseconds limit)
{
    auto times = run_collecting_srv_questions(f, limit);
    if(times.empty())
        return false;
    f.inject(complete_answer(instance, 10));
    return true;
}

void resolve_short_lived(monitor_fixture &f)
{
    start_and_query(f);
    f.inject(complete_answer(instance, 10));
    f.socket().clear_sent();
}

void check_listed_through_old_expiry(monitor_mode mode)
{
    refresh_trace trace;
    monitor_fixture f{traced_options(mode, trace), refreshing_options()};
    resolve_short_lived(f);

    answered_when_asked(f, milliseconds{9000});
    f.run_scheduler_for(seconds{4});

    CHECK(trace.log.found == 1);
    CHECK(trace.updates == 0);
    CHECK(trace.log.lost.names.empty());
    CHECK(f.mon.services().size() == 1);
}

}

TEST_CASE("an interest-only instance in ttl_refresh mode is asked again before its SRV expires",
          "[resolver_interest_refresh]")
{
    refresh_trace trace;
    monitor_fixture f{traced_options(monitor_mode::ttl_refresh, trace), refreshing_options()};
    resolve_short_lived(f);
    auto origin = test_clock::now();

    auto times = run_collecting_srv_questions(f, milliseconds{9000});

    REQUIRE_FALSE(times.empty());
    CHECK(times[0] - origin >= milliseconds{7900});
}

TEST_CASE("an answered refresh keeps an interest-only instance listed with no event at the old expiry",
          "[resolver_interest_refresh]")
{
    check_listed_through_old_expiry(monitor_mode::ttl_refresh);
}

TEST_CASE("discover mode refreshes an interest-only instance too", "[resolver_interest_refresh]")
{
    check_listed_through_old_expiry(monitor_mode::discover);
}

TEST_CASE("unwatching the type forgets the refresh schedule of an interest instance", "[resolver_interest_refresh]")
{
    refresh_trace trace;
    monitor_fixture f{traced_options(monitor_mode::ttl_refresh, trace), refreshing_options()};
    resolve_short_lived(f);
    REQUIRE(f.mon.refresh_schedule_count_for_test() == 1);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("a name no PTR or interest names gets no refresh schedule", "[resolver_interest_refresh]")
{
    refresh_trace trace;
    monitor_fixture f{traced_options(monitor_mode::ttl_refresh, trace), refreshing_options()};
    f.start();

    f.inject(response_packet({srv_record("Other._ipp._tcp.local", "other.local", 631, 100)}));

    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
}
