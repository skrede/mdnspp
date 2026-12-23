#include "interest.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using namespace interest_support;
using mdnspp::dns_type;
using mdnspp::loss_reason;
using mdnspp::monitor_mode;
using std::chrono::milliseconds;
using std::chrono::seconds;

struct reconfirm_trace
{
    interest_log log;
    std::vector<std::string> updates;
    std::vector<test_clock::time_point> loss_times;
};

mdnspp::monitor_options traced_options(monitor_mode mode, reconfirm_trace &trace)
{
    auto opts = logging_options(mode, trace.log);
    auto on_lost = std::move(opts.on_lost);
    opts.on_lost = [&trace, on_lost = std::move(on_lost)](const mdnspp::resolved_service &svc, loss_reason reason) mutable
    {
        trace.loss_times.push_back(test_clock::now());
        on_lost(svc, reason);
    };
    opts.on_updated = [&trace](const mdnspp::resolved_service &, mdnspp::update_event event, dns_type type)
    {
        if(type == dns_type::srv)
            trace.updates.push_back(event == mdnspp::update_event::added ? "added srv" : "removed srv");
    };
    return opts;
}

bool asks_srv(const mdnspp::testing::sent_packet &packet)
{
    return asks(decode_query(packet.data), instance, dns_type::srv);
}

std::vector<test_clock::time_point> srv_question_times(monitor_fixture &f, milliseconds total)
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

void resolve_expiring(monitor_fixture &f)
{
    start_and_query(f);
    f.inject(complete_answer(instance, 2));
    f.socket().clear_sent();
}

bool within(test_clock::time_point at, test_clock::time_point origin, milliseconds low, milliseconds high)
{
    auto elapsed = std::chrono::duration_cast<milliseconds>(at - origin);
    return elapsed >= low && elapsed <= high;
}

}

TEST_CASE("an interest-only instance whose SRV expires is reconfirmed by SRV queries and lost with timeout",
          "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::discover, trace), fixed_delay_options()};
    resolve_expiring(f);
    REQUIRE(trace.log.found == 1);

    auto times = srv_question_times(f, seconds{13});

    CHECK(trace.updates == std::vector<std::string>{"removed srv"});
    REQUIRE(times.size() >= 2);
    CHECK(times[1] - times[0] >= seconds{1});
    CHECK(times.back() - times[0] < seconds{10});
    REQUIRE(trace.loss_times.size() == 1);
    CHECK(within(trace.loss_times[0], times[0], seconds{10}, seconds{11}));
    check_single_loss(trace.log.lost, "Svc._http._tcp.local.", loss_reason::timeout);
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("an SRV answer during the reconfirm lists the instance again", "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::discover, trace), fixed_delay_options()};
    resolve_expiring(f);
    REQUIRE(srv_question_times(f, seconds{4}).size() >= 2);

    f.inject(response_packet({srv_record(instance, host, 8080, 4500)}));
    f.socket().clear_sent();
    auto later = srv_question_times(f, seconds{15});

    CHECK(trace.updates == std::vector<std::string>{"removed srv", "added srv"});
    CHECK(later.empty());
    CHECK(trace.log.lost.names.empty());
    CHECK(f.mon.services().size() == 1);
    CHECK(f.mon.interest_count_for_test() == 1);
}

TEST_CASE("SRV questions are not doubled while the reconfirm runs", "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::discover, trace), fixed_delay_options()};
    resolve_expiring(f);

    auto times = srv_question_times(f, seconds{13});

    REQUIRE(times.size() == 4);
    CHECK(within(times[1], times[0], seconds{1}, seconds{2}));
    CHECK(within(times[2], times[0], seconds{3}, seconds{4}));
    CHECK(within(times[3], times[0], seconds{7}, seconds{8}));
}

TEST_CASE("an interest-only instance is reconfirmed in ttl_refresh mode too", "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::ttl_refresh, trace), fixed_delay_options()};
    resolve_expiring(f);

    auto times = srv_question_times(f, seconds{13});

    CHECK(trace.updates == std::vector<std::string>{"removed srv"});
    REQUIRE(times.size() >= 2);
    REQUIRE(trace.loss_times.size() == 1);
    CHECK(within(trace.loss_times[0], times[0], seconds{10}, seconds{11}));
    CHECK(trace.log.lost.reasons[0] == loss_reason::timeout);
}

TEST_CASE("an unwatch of the type cancels the SRV reconfirm", "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::discover, trace), fixed_delay_options()};
    resolve_expiring(f);
    REQUIRE(srv_question_times(f, seconds{4}).size() >= 2);

    f.mon.unwatch(http);
    f.ex.drain_posted();
    f.socket().clear_sent();

    CHECK(srv_question_times(f, seconds{15}).empty());
    CHECK(f.mon.interest_count_for_test() == 0);
    CHECK(std::ranges::count(trace.log.lost.reasons, loss_reason::timeout) == 0);
}

TEST_CASE("observe still loses an interest-only instance at once", "[resolver_interest_reconfirm]")
{
    reconfirm_trace trace;
    monitor_fixture f{traced_options(monitor_mode::observe, trace), fixed_delay_options()};
    resolve_expiring(f);

    f.tick_expired_after(seconds{3});

    check_single_loss(trace.log.lost, "Svc._http._tcp.local.", loss_reason::timeout);
    CHECK(f.socket().sent_packets().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}
