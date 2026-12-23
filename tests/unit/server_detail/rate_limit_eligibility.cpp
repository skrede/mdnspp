#include "helpers.h"

#include "mdnspp/testing/test_clock.h"

#include "mdnspp/detail/multicast_history.h"
#include "mdnspp/detail/server_rate_split.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

using mdnspp::testing::test_clock;

namespace {

using namespace std::chrono_literals;
using history_type = multicast_history<test_clock>;

server_record record_of(std::string_view owner, dns_type type, uint8_t rdata)
{
    return server_record{encode_dns_name(owner).value(), type, {std::byte{rdata}}, 120, false};
}

test_clock::time_point after(std::chrono::nanoseconds elapsed)
{
    return test_clock::time_point{} + elapsed;
}

answer_plan srv_and_txt()
{
    answer_plan plan;
    plan.srv = true;
    plan.txt = true;
    return plan;
}

void stamp_plan(history_type &history, const answer_plan &plan, test_clock::time_point at)
{
    for(const server_record &record : planned_records(make_test_info(), plan, service_options{}))
        history.stamp(record, at);
}

}

TEST_CASE("a record without a history entry has no eligibility time", "[server_rate_limit_eligibility]")
{
    const history_type history;
    CHECK_FALSE(history.eligible_at(record_of("a.local.", dns_type::srv, 1), false).has_value());
    CHECK_FALSE(history.eligible_at(record_of("a.local.", dns_type::srv, 1), true).has_value());
}

TEST_CASE("a multicast record is eligible a second later, or 250 ms later for a probe defense",
          "[server_rate_limit_eligibility]")
{
    history_type history;
    const server_record record = record_of("a.local.", dns_type::srv, 1);
    history.stamp(record, after(5s));

    CHECK(history.eligible_at(record, false) == after(6s));
    CHECK(history.eligible_at(record, true) == after(5250ms));
}

TEST_CASE("an RRset is eligible when its most recently multicast member is", "[server_rate_limit_eligibility]")
{
    history_type history;
    const server_record first = record_of("a.local.", dns_type::a, 1);
    const server_record second = record_of("a.local.", dns_type::a, 2);
    const server_record unseen = record_of("a.local.", dns_type::a, 3);
    history.stamp(first, after(1s));
    history.stamp(second, after(3s));

    CHECK(eligible_set_at<history_type>({first, second, unseen}, history, false) == after(4s));
    CHECK(eligible_set_at<history_type>({first, unseen}, history, false) == after(2s));
    CHECK_FALSE(eligible_set_at<history_type>({unseen}, history, false).has_value());
}

TEST_CASE("a plan splits into the RRsets that may go out and those that may not", "[server_rate_limit_eligibility]")
{
    history_type history;
    answer_plan srv;
    srv.srv = true;
    stamp_plan(history, srv, after(10s));

    const auto split = split_by_eligibility(srv_and_txt(), history, after(10400ms), answer_plan{}, make_test_info(),
                                            service_options{});

    CHECK(split.ready.txt);
    CHECK_FALSE(split.ready.srv);
    CHECK(split.limited.srv);
    CHECK_FALSE(split.limited.txt);
    CHECK(split.due == after(11s));
}

TEST_CASE("the probe floor shortens the wait of every limited RRset", "[server_rate_limit_eligibility]")
{
    history_type history;
    stamp_plan(history, srv_and_txt(), after(10s));

    const auto split = split_by_eligibility(srv_and_txt(), history, after(10100ms), srv_and_txt(), make_test_info(),
                                            service_options{});

    CHECK(split.due == after(10250ms));
    CHECK(split.limited.srv);
    CHECK(split.limited.txt);
    CHECK(split.ready.empty());
}

TEST_CASE("the probe floor reaches only the RRsets the probe asks for", "[server_rate_limit_eligibility]")
{
    history_type history;
    const answer_plan plan{.ptr = true, .srv = true, .txt = true};
    stamp_plan(history, plan, after(10s));

    const auto split = split_by_eligibility(plan, history, after(10100ms), answer_plan{.srv = true}, make_test_info(),
                                            service_options{});

    CHECK(split.ready.empty());
    CHECK(split.limited == plan);
    CHECK(split.limited_probe == answer_plan{.srv = true});
    CHECK(split.due == after(10250ms));

    const auto later = split_by_eligibility(split.limited, history, after(10250ms), split.limited_probe,
                                            make_test_info(), service_options{});
    CHECK(later.ready == answer_plan{.srv = true});
    CHECK(later.limited == answer_plan{.ptr = true, .txt = true});
    CHECK(later.due == after(11s));
}

TEST_CASE("an RRset eligible exactly now is ready", "[server_rate_limit_eligibility]")
{
    history_type history;
    stamp_plan(history, srv_and_txt(), after(10s));

    const auto split = split_by_eligibility(srv_and_txt(), history, after(11s), answer_plan{}, make_test_info(),
                                            service_options{});

    CHECK(split.limited.empty());
    CHECK_FALSE(split.due.has_value());
    CHECK(split.ready.srv);
    CHECK(split.ready.txt);
}
